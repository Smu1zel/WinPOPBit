"""Bounded installation records and transactional CPU operation validation.

Records detect incomplete/stale installations; they are not authentication or
a proof of runtime CPU emulation. Start from a clean binary for older installs
which have a payload marker but no verifiable record.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import struct

import pefile

from .pattern import parse_byte_block

RECORD_MAGIC = b"WPB_INSTALL_V1!"
MAX_RECORD = 1024 * 1024


def backed_range(img, rva, size, *, executable=False, writable=False):
    if rva < 0 or size < 1:
        raise ValueError("Invalid RVA range")
    for section in img.sections:
        delta = rva - section.VirtualAddress
        if delta < 0 or delta + size > section.SizeOfRawData:
            continue
        if executable and not section.Characteristics & 0x20000000:
            raise ValueError("Expected executable section")
        if writable and not section.Characteristics & 0x80000000:
            raise ValueError("Expected writable section")
        offset = section.PointerToRawData + delta
        if offset + size > len(img.data):
            break
        return offset
    raise ValueError(f"RVA range 0x{rva:X}+0x{size:X} is not file-backed")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _spec_digest(params):
    return _digest(json.dumps(params, sort_keys=True).encode())


def dispatcher_entrypoints(img, params):
    """Follow only the known CPUID template, exposing original code anchors."""
    template = parse_byte_block(params.get("dispatcher_payload", ""))
    fixups = params.get("dispatcher_fixups", [])
    next_fixups = [
        f
        for f in fixups
        if f["target"] == "@orig_ep" and f.get("kind", "rel32") == "rel32"
    ]
    current, seen = img.entrypoint_rva(), set()
    for _ in range(64):
        if current in seen:
            break
        seen.add(current)
        yield current
        if len(next_fixups) != 1 or not template:
            break
        try:
            offset = backed_range(img, current, len(template), executable=True)
        except ValueError:
            # A normal, short function near a raw-section boundary is a valid
            # code anchor; it simply cannot contain this dispatcher template.
            return
        code, expected = (
            bytearray(img.data[offset : offset + len(template)]),
            bytearray(template),
        )
        for fixup in fixups:
            pos = int(fixup["offset"])
            if pos < 0 or pos + 4 > len(template):
                return
            code[pos : pos + 4] = expected[pos : pos + 4] = b"\0" * 4
        if code != expected:
            break
        pos = int(next_fixups[0]["offset"])
        current = (
            current + pos + 4 + struct.unpack_from("<i", img.data, offset + pos)[0]
        )


def _dispatcher_reachable(img, target, params):
    return target in dispatcher_entrypoints(img, params)


def _records(img):
    for section in img.sections:
        if section.Name.rstrip(b"\0") != b".wprec":
            continue
        if section.Characteristics != 0x48000040:
            raise ValueError(
                "Installation metadata must remain nonpaged read-only data"
            )
        off, size = section.PointerToRawData, section.SizeOfRawData
        if (
            size < len(RECORD_MAGIC) + 4
            or img.data[off : off + len(RECORD_MAGIC)] != RECORD_MAGIC
        ):
            raise ValueError("Invalid installation record header")
        length = struct.unpack_from("<I", img.data, off + len(RECORD_MAGIC))[0]
        start = off + len(RECORD_MAGIC) + 4
        if not 0 < length <= min(
            MAX_RECORD, off + size - start
        ) or start + length > len(img.data):
            raise ValueError("Invalid installation record bounds")
        record = json.loads(bytes(img.data[start : start + length]))
        if not isinstance(record, dict):
            raise ValueError("Installation record must be an object")
        yield record


def _verify(img, kind, marker, params, options):
    records = [record for record in _records(img) if record.get("kind") == kind]
    if not records:
        if marker in img.data:
            raise ValueError(
                "Unverified older installation marker; use a clean original binary"
            )
        return False
    if len(records) != 1 or marker not in img.data:
        raise ValueError("Incomplete installation record/payload")
    record = records[0]
    if record["spec_sha256"] != _spec_digest(params):
        raise ValueError(
            "Installed assembly differs from the requested .popf specification"
        )
    if bool(record["runtime_cpuid"]) != _option_bool(
        options.get("runtime_cpuid", True)
    ):
        raise ValueError("Installed runtime_cpuid mode differs from the requested mode")
    if not 0 < len(record["regions"]) <= 16384:
        raise ValueError("Invalid installation region count")
    for expected in record["sections"]:
        sections = [
            section
            for section in img.sections
            if section.VirtualAddress == expected["rva"]
        ]
        if len(sections) != 1 or sections[0].Characteristics != expected["flags"]:
            raise ValueError("Installed section memory protections changed")
    for region in record["regions"]:
        offset = backed_range(img, region["rva"], region["size"])
        if _digest(img.data[offset : offset + region["size"]]) != region["sha256"]:
            raise ValueError("Incomplete or modified installed payload/detour")
    if record["dispatcher_rva"] is not None and not _dispatcher_reachable(
        img, record["dispatcher_rva"], params
    ):
        raise ValueError("Installed CPUID dispatcher is detached from the entrypoint")
    return True


def _option_bool(value):
    if isinstance(value, str):
        return value.lower().strip() not in ("", "0", "false", "no", "off")
    return bool(value)


def _record(img, original, kind, params, options):
    if not img.ensure_section_header_room():
        raise ValueError("No safe section-header space for installation record")
    # Header growth shifts raw file offsets while preserving RVAs. Compare
    # each section against its original RVA mapping, not its old file position.
    with pefile.PE(data=original, fast_load=True) as before:
        original_sections = {
            section.VirtualAddress: (section.PointerToRawData, section.SizeOfRawData)
            for section in before.sections
        }
    regions = []
    # Only record changed file-backed data, allowing unrelated later .popf
    # operations and section-table growth. Include the unchanged runtime hook
    # sites explicitly when the operation supplies them.
    for section in img.sections:
        start, size = section.PointerToRawData, section.SizeOfRawData
        old_start, old_size = original_sections.get(section.VirtualAddress, (0, 0))

        def changed(position):
            delta = position - start
            return (
                delta >= old_size or img.data[position] != original[old_start + delta]
            )

        end, pos = start + size, start
        while pos < end:
            if not changed(pos):
                pos += 1
                continue
            first = pos
            last = pos + 1
            pos += 1
            while pos < end and pos - last < 16:
                if changed(pos):
                    last = pos + 1
                pos += 1
            regions.append(
                {
                    "rva": section.VirtualAddress + first - start,
                    "size": last - first,
                    "sha256": _digest(img.data[first:last]),
                }
            )
            if len(regions) > 16384:
                raise ValueError(
                    "Installation region count exceeds bounded record budget"
                )
    for rva, size in getattr(img, "_install_guard_sites", []):
        offset = backed_range(img, rva, size, executable=True)
        regions.append(
            {
                "rva": rva,
                "size": size,
                "sha256": _digest(img.data[offset : offset + size]),
            }
        )
    if len(regions) > 16384:
        raise ValueError("Installation region count exceeds bounded record budget")
    old_ep = struct.unpack_from(
        "<I", original, img.pe.OPTIONAL_HEADER.get_file_offset() + 16
    )[0]
    ep = img.entrypoint_rva()
    record = {
        "kind": kind,
        "spec_sha256": _spec_digest(params),
        "regions": regions,
        "sections": [
            {"rva": section.VirtualAddress, "flags": section.Characteristics}
            for section in img.sections
            if any(
                section.VirtualAddress
                <= region["rva"]
                < section.VirtualAddress + section.SizeOfRawData
                for region in regions
            )
        ],
        "runtime_cpuid": _option_bool(options.get("runtime_cpuid", True)),
        "dispatcher_rva": ep if ep != old_ep else None,
    }
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    if len(data) > MAX_RECORD:
        raise ValueError("Installation record exceeds bounded metadata budget")
    payload = RECORD_MAGIC + struct.pack("<I", len(data)) + data
    cave = img.append_exec_section(
        len(payload), section_name=b".wprec", characteristics=0x48000040
    )
    if cave is None:
        raise ValueError("No section-header space for installation validation record")
    _, offset, _, _ = cave
    img.data[offset : offset + len(payload)] = payload


def transactional_install(kind, marker):
    """Restore the buffer/parser on reported failure, exception or interruption."""

    def decorate(operation):
        signature = inspect.signature(operation)

        @functools.wraps(operation)
        def wrapped(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            img, params, options = (
                bound.arguments[key] for key in ("img", "params", "options")
            )
            original = bytes(img.data)
            img._install_guard_sites = []
            try:
                if _verify(img, kind, marker, params, options):
                    return (
                        "already_patched",
                        "Assembly, detours and runtime dispatcher installation verified.",
                    )
                status, message = operation(*args, **kwargs)
                if status == "patched":
                    _record(img, original, kind, params, options)
                    return status, message
                if status not in ("error", "not_found"):
                    return status, message
            except (
                ValueError,
                KeyError,
                IndexError,
                TypeError,
                OverflowError,
                UnicodeError,
                struct.error,
            ) as error:
                status, message = "error", f"Installation validation failed: {error}"
            except BaseException:
                img.data[:] = original
                img.reload()
                raise
            finally:
                img._install_guard_sites = []
            img.data[:] = original
            img.reload()
            return status, message

        return wrapped

    return decorate
