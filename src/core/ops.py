"""
Registry of algorithmic built-in engine operations invoked from `.popf` files.

Only genuine algorithmic passes that cannot be cleanly expressed in pure
declarative byte patterns (e.g. table-stride bit clears, dead-tail wrapper
installation, or multi-ABI cave dispatch) belong here. Every machine-code
payload used by these ops is assembled from `patches/asm/*.s` via GNU `as` +
`objcopy` and passed in through `.popf` `params` (zero hardcoded shellcode).

Every op has signature:

    op(img: PEImage, params: dict, options: dict) -> tuple[str, str]

returning `(status_name, message)` where `status_name` is one of:
`"patched"`, `"already_patched"`, `"skipped"`, `"not_found"`, `"error"`.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Callable
from typing import Any

from . import legacy_cpu, symbols
from .fixups import apply_cave_fixups
from .pattern import parse_byte_block
from .pe_image import IMAGE_SCN_MEM_EXECUTE, PEImage

OP_REGISTRY: dict[
    str, Callable[[PEImage, dict[str, Any], dict[str, Any]], tuple[str, str]]
] = {}


def register_op(name: str):
    def decorator(
        fn: Callable[[PEImage, dict[str, Any], dict[str, Any]], tuple[str, str]],
    ):
        OP_REGISTRY[name] = fn
        return fn

    return decorator


def early_bugcheck_section_priority(name: str) -> int:
    if name == ".text":
        return 0
    if name in ("PAGER32C", "PAGE", "PAGECMRC"):
        return 1
    if name == "TRANSIT":
        return 2
    return 3


@register_op("clear_table_bit63")
def op_clear_table_bit63(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Clears bit 63 (high byte `&= 0x7F`) across `entry_count` 8-byte table entries
    starting at `signature` (used for x86 PAE `MmProtectToPteMask`).
    """
    sig = parse_byte_block(params["signature"])
    already_sig = (
        parse_byte_block(params["already_signature"])
        if params.get("already_signature")
        else None
    )
    entry_count = int(params.get("entry_count", 32))
    entry_size = int(params.get("entry_size", 8))
    byte_offset = int(params.get("byte_offset", 7))

    data = img.data
    pos = data.find(sig)
    if pos != -1:
        cleared = 0
        for i in range(entry_count):
            off = pos + i * entry_size + byte_offset
            if off < len(data) and (data[off] & 0x80):
                data[off] &= 0x7F
                cleared += 1
        return (
            "patched",
            f"Cleared bit 63 from {cleared} entries at offset 0x{pos:X}.",
        )

    if already_sig and data.find(already_sig) != -1:
        return ("already_patched", "Table already has bit 63 clear.")

    return ("not_found", "Table signature not found.")


@register_op("win10_legacy_pte_mask_populator")
def op_win10_legacy_pte_mask_populator(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Windows 10 1507-1607 x86 INIT dynamic MmProtectToPteMask bit-63 populator:
      1. Zeroes the 0x80000000 immediate in `or dword ptr [ecx*8 + table_va+4], 0x80000000`
      2. Scans references to `table_va + 0x14` (MmProtectToPteMask[2].HighPart) and NOPs
         NOT-guarded `or reg/mem, 0x80000000` PTE builders in the surrounding window.
    """
    data = img.data
    prot_loop_pat = re.compile(
        rb"\x8B\x04\xCD(.{4})\x81\x0C\xCD(.{4})\x00\x00\x00([\x80\x00])\x89\x04\xCD(.{4})",
        re.DOTALL,
    )
    pm = prot_loop_pat.search(data)
    if not pm or pm.group(1) != pm.group(4):
        return (
            "not_found",
            "Legacy 1507-1607 MmProtectToPteMask populator not present.",
        )

    tva = int.from_bytes(pm.group(1), "little")
    tva4 = int.from_bytes(pm.group(2), "little")
    if tva4 != tva + 4:
        return (
            "not_found",
            "Matched loop operands do not reference contiguous table_va+4.",
        )

    imm_off = pm.start(3)
    patched = False
    if data[imm_off] == 0x80:
        data[imm_off] = 0x00
        patched = True

    va14_bytes = (tva + 0x14).to_bytes(4, "little")
    va14_or_pat = re.compile(
        rb"\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80|\x81\x4D.\x00\x00\x00\x80",
        re.DOTALL,
    )
    not_guard_pat = re.compile(rb"\xF7[\xD0-\xD7\x55\x54]")
    sites: set[tuple[int, int]] = set()
    pos = 0
    while True:
        idx = data.find(va14_bytes, pos)
        if idx == -1:
            break
        pos = idx + 1
        ws = max(0, idx - 48)
        we = min(len(data), idx + 128)
        for mo in va14_or_pat.finditer(data, ws, we):
            s_off, e_off = mo.span()
            if not_guard_pat.search(
                data, max(0, s_off - 24), min(len(data), e_off + 24)
            ):
                sites.add((s_off, e_off))

    for s_off, e_off in sorted(sites):
        data[s_off:e_off] = b"\x90" * (e_off - s_off)
        patched = True

    if patched:
        return (
            "patched",
            f"Disabled runtime MmProtectToPteMask populator (VA 0x{tva:08X}) and NOPed {len(sites)} legacy XD write(s).",
        )
    return (
        "already_patched",
        f"Runtime MmProtectToPteMask populator (VA 0x{tva:08X}) already patched.",
    )


@register_op("winload_legacy_efer_skip")
def op_winload_legacy_efer_skip(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Windows 10 1507-1607 direct OslpMain/RmMain EFER.NXE enablement bypass:
    rewrites `jne +disp8` to `jmp +(disp8 + efer_block_len)` so both IA32_MISC_ENABLE
    and IA32_EFER writes are skipped cleanly.
    """
    data = img.data
    direct_efer_pat = re.compile(
        rb"(\xF7(?:\x45.|\x84\x24.{4})\x00\x00\x10\x00[\xBE\xBF]\xA0\x01\x00\x00)"
        rb"(\x75|\xEB)(.)"
        rb"(.{16,48})"
        rb"([\xBE\xBF]\x80\x00\x00\xC0\x8B[\xCE\xCF]\xE8.{4}"
        rb"(?:\x52\x0D\x00\x08\x00\x00\x50[\x56\x57]\xE8.{4}|\x90{13}))",
        re.DOTALL,
    )
    m = direct_efer_pat.search(data)
    if not m:
        return ("not_found", "Legacy 1507-1607 direct EFER.NXE setup not present.")

    jmp_off = m.start(2)
    opcode = data[jmp_off]
    disp = data[jmp_off + 1]
    expected_orig = m.start(5) - (jmp_off + 2)
    expected_patched = m.end(5) - (jmp_off + 2)

    if opcode == 0x75 and disp == expected_orig and expected_patched <= 0x7F:
        data[jmp_off] = 0xEB
        data[jmp_off + 1] = expected_patched
        return (
            "patched",
            f"Patched legacy OslpMain/RmMain direct EFER.NXE setup at 0x{jmp_off:X} (75 {disp:02X} -> EB {expected_patched:02X}).",
        )
    if opcode == 0xEB and disp == expected_patched:
        return (
            "already_patched",
            "Legacy OslpMain/RmMain direct EFER.NXE setup already bypassed.",
        )
    return ("not_found", "Direct EFER.NXE jump displacement mismatch.")


@register_op("hwreqchk_hook_sysinfo")
def op_hwreqchk_hook_sysinfo(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Installs assembled V1 & V3 SysInfo sanitizer wrappers into the dead executable
    tails of stubbed EvaluateHardwareRequirement / EvaluateHardwareRequirementV2
    and redirects CopyToUserStructV1 / V3 calls inside GetHardwareRequirementSystemInfo / V3.
    """
    exports = img.exports()
    needed = (
        "EvaluateHardwareRequirement",
        "EvaluateHardwareRequirementV2",
        "GetHardwareRequirementSystemInfo",
        "GetHardwareRequirementSystemInfoV3",
    )
    if any(name not in exports for name in needed):
        return (
            "skipped",
            "24H2+ GetHardwareRequirementSystemInfo/V3 exports not present.",
        )

    eval1_fr = img.find_pdata_func(exports["EvaluateHardwareRequirement"])
    eval2_fr = img.find_pdata_func(exports["EvaluateHardwareRequirementV2"])
    v1_fr = img.find_pdata_func(exports["GetHardwareRequirementSystemInfo"])
    v3_fr = img.find_pdata_func(exports["GetHardwareRequirementSystemInfoV3"])
    if not (eval1_fr and eval2_fr and v1_fr and v3_fr):
        return ("skipped", "Missing .pdata bounds for hwreqchk exports.")

    data = img.data
    call_prefix = parse_byte_block(params["call_prefix"], resolver=img)
    stub_size = int(params.get("stub_size", 44))

    v1_off = img.rva_to_offset(v1_fr[0])
    v3_off = img.rva_to_offset(v3_fr[0])
    v1_buf = bytes(data[v1_off : v1_off + (v1_fr[1] - v1_fr[0])])
    v3_buf = bytes(data[v3_off : v3_off + (v3_fr[1] - v3_fr[0])])

    idx1 = v1_buf.find(call_prefix)
    idx3 = v3_buf.find(call_prefix)
    if idx1 < 0 or idx3 < 0:
        return ("not_found", "CopyToUserStructV1/V3 call sites not found.")

    call_delta = len(call_prefix) - 1  # offset of 0xE8 byte
    call1_rva = v1_fr[0] + idx1 + call_delta
    call3_rva = v3_fr[0] + idx3 + call_delta
    call1_off = v1_off + idx1 + call_delta
    call3_off = v3_off + idx3 + call_delta

    cur_tgt1 = call1_rva + 5 + struct.unpack_from("<i", data, call1_off + 1)[0]
    cur_tgt3 = call3_rva + 5 + struct.unpack_from("<i", data, call3_off + 1)[0]

    w1_rva = (eval1_fr[0] + stub_size + 0xF) & ~0xF
    w3_rva = (eval2_fr[0] + stub_size + 0xF) & ~0xF
    w1_avail = eval1_fr[1] - w1_rva
    w3_avail = eval2_fr[1] - w3_rva

    if cur_tgt1 == w1_rva and cur_tgt3 == w3_rva:
        return (
            "already_patched",
            f"GetHardwareRequirementSystemInfo/V3 already hooked (V1 @ 0x{w1_rva:X}, V3 @ 0x{w3_rva:X}).",
        )

    w1_bytes = bytearray(parse_byte_block(params["v1_payload"], resolver=img))
    w3_bytes = bytearray(parse_byte_block(params["v3_payload"], resolver=img))
    if len(w1_bytes) > w1_avail or len(w3_bytes) > w3_avail:
        return (
            "error",
            f"Insufficient tail space for V1/V3 wrappers ({len(w1_bytes)}/{w1_avail}, {len(w3_bytes)}/{w3_avail}).",
        )

    err = apply_cave_fixups(
        w1_bytes, w1_rva, params.get("v1_fixups", []), {"@orig_copy_v1": cur_tgt1}, img
    )
    if err:
        return ("error", f"V1 wrapper fixup error: {err}")

    v1_body_rva = w1_rva + int(params["v1_exports"]["sanitize_body"])
    err = apply_cave_fixups(
        w3_bytes,
        w3_rva,
        params.get("v3_fixups", []),
        {"@orig_copy_v3": cur_tgt3, "@v1_sanitize_body": v1_body_rva},
        img,
    )
    if err:
        return ("error", f"V3 wrapper fixup error: {err}")

    w1_off = img.rva_to_offset(w1_rva)
    w3_off = img.rva_to_offset(w3_rva)
    data[w1_off : w1_off + len(w1_bytes)] = w1_bytes
    data[w3_off : w3_off + len(w3_bytes)] = w3_bytes
    struct.pack_into("<i", data, call1_off + 1, w1_rva - (call1_rva + 5))
    struct.pack_into("<i", data, call3_off + 1, w3_rva - (call3_rva + 5))

    return (
        "patched",
        f"Hooked GetHardwareRequirementSystemInfo (V1 @ 0x{w1_rva:X}, {len(w1_bytes)}B) "
        f"& V3 (@ 0x{w3_rva:X}, {len(w3_bytes)}B).",
    )


@register_op("early_bugcheck_winload_fb_hook")
def op_early_bugcheck_winload_fb_hook(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Expands winload's Phase -1 scratch buffer (16 KB -> 128 KB) and installs the
    assembled framebuffer pre-mapping cave inside BgGetContext (x86 and x64).
    """
    scratch_pages = int(params.get("scratch_pages", 0x20))
    scratch_total = scratch_pages * 0x1000
    data = img.data

    if img.is_x86:
        m_bg = None
        for m_tag in re.finditer(rb"\x0E\x00\x00\xD0", data):
            pos = m_tag.start()
            win_start = max(0, pos - 16)
            win_end = min(len(data), pos + 320)
            window = data[win_start:win_end]

            if b"\xc6\x43\x11\x01\x89\x43\x28" in window:
                return (
                    "already_patched",
                    "winload already natively pre-maps the framebuffer (Windows 8.0/8.1).",
                )

            m_map = re.search(
                rb"\xBE(\x00\x40\x00\x00|\x00\x00\x02\x00).{0,60}?\xE8(.{4})\x85\xC0\x79.{1,28}?\x89\xB3.\x00\x00\x00",
                window,
                re.DOTALL,
            )
            if m_map:
                m_bg = (win_start, pos, m_map)
                break

        if m_bg is None:
            return ("not_found", "Could not locate BgGetContext in 32-bit winload.")

        win_start, tag_pos, m_map = m_bg
        map_size_off = win_start + m_map.start(1)
        call_disp_off = win_start + m_map.start(2)
        after_scratch_off = win_start + m_map.end()
        msgs: list[str] = []
        any_patched = False

        alloc_slice = data[tag_pos:map_size_off]
        m_alloc = re.search(
            rb"\x6A(\x04|\x20).{0,12}?\xE8.{4}\x85\xC0\x78", alloc_slice, re.DOTALL
        )
        if m_alloc:
            pages_off = tag_pos + m_alloc.start(1)
            if data[pages_off] == 0x04 and data[
                map_size_off : map_size_off + 4
            ] == struct.pack("<I", 0x4000):
                data[pages_off] = scratch_pages
                data[map_size_off : map_size_off + 4] = struct.pack("<I", scratch_total)
                any_patched = True
                msgs.append(
                    f"Expanded 32-bit winload scratch buffer at 0x{pages_off:X}/0x{map_size_off:X} (16 KB -> 128 KB)."
                )
            elif data[pages_off] == scratch_pages and data[
                map_size_off : map_size_off + 4
            ] == struct.pack("<I", scratch_total):
                msgs.append("32-bit winload scratch buffer already expanded.")

        tail = data[after_scratch_off : after_scratch_off + 16]
        if len(tail) < 12 or tail[0] != 0xA1:
            return (
                "patched" if any_patched else "not_found",
                " ".join(msgs)
                or "Unexpected bytes after scratch map in 32-bit winload.",
            )

        hook_off = after_scratch_off + 5
        if tail[5] == 0xE9 and tail[10:12] == b"\x90\x90":
            return (
                "patched" if any_patched else "already_patched",
                " ".join(
                    msgs
                    + ["32-bit winload framebuffer pre-mapping hook already applied."]
                ),
            )

        if tail[5:12] == bytes.fromhex("C6431100894328"):
            patch_len = 7
        elif tail[5:13] == bytes.fromhex("33C9884B11894328"):
            patch_len = 8
        else:
            return (
                "error",
                f"Unrecognized 32-bit framebuffer store sequence at 0x{hook_off:X}: {tail[:13].hex()}.",
            )

        map_fn_rva, map_fn_off = img.follow_rel32(call_disp_off)
        m_ret = re.search(rb"\xC2(.)\x00", data[map_fn_off : map_fn_off + 0x500])
        if not m_ret:
            return (
                "error",
                f"Could not detect BlMmMapPhysicalAddressEx convention at RVA 0x{map_fn_rva:X}.",
            )

        ret_bytes = m_ret.group(1)[0]
        conv_map = {0x18: "stdcall_18", 0x14: "fastcall_14", 0x10: "fastcall_10"}
        if ret_bytes not in conv_map:
            return (
                "error",
                f"Unsupported BlMmMapPhysicalAddressEx ret 0x{ret_bytes:X}.",
            )
        conv = conv_map[ret_bytes]

        payload = bytearray(
            parse_byte_block(params[f"x86_{conv}_payload"], resolver=img)
        )
        fixups = params.get(f"x86_{conv}_fixups", [])
        cave_info = img.find_exec_cave(
            len(payload),
            padding_bytes=(0x00,),
            section_priority=early_bugcheck_section_priority,
        )
        if cave_info is None:
            return (
                "error",
                f"No {len(payload)}-byte executable code cave available in 32-bit winload.",
            )

        sec, cave_off, cave_rva, sec_name = cave_info
        hook_rva = img.offset_to_rva(hook_off)
        return_rva = hook_rva + patch_len
        err = apply_cave_fixups(
            payload,
            cave_rva,
            fixups,
            {"@map_fn": map_fn_rva, "@return": return_rva},
            img,
        )
        if err:
            return ("error", f"32-bit winload cave fixup error: {err}")

        img.write_cave(sec, cave_off, bytes(payload))
        jmp_rel = cave_rva - (hook_rva + 5)
        data[hook_off : hook_off + patch_len] = (
            b"\xe9" + struct.pack("<i", jmp_rel) + (b"\x90" * (patch_len - 5))
        )
        msgs.append(
            f"Patched 32-bit winload BgGetContext framebuffer pre-mapping at 0x{hook_off:X} -> "
            f"{sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes, {conv})."
        )
        return ("patched", " ".join(msgs))

    if img.is_x64:
        m_bg = None
        for m_tag in re.finditer(rb"\x41\xB8\x0E\x00\x00\xD0", data):
            pos = m_tag.start()
            win_start = max(0, pos - 48)
            win_end = min(len(data), pos + 380)
            window = data[win_start:win_end]

            if (
                b"\xc6\x47\x21\x01\x48\x89\x47\x40" in window
                or b"\xc6\x43\x21\x01\x48\x89\x43\x40" in window
            ):
                return (
                    "already_patched",
                    "64-bit winload already natively pre-maps the framebuffer (Windows 8.0/8.1).",
                )

            m_map = re.search(
                rb"[\xBE\xBF](\x00\x40\x00\x00|\x00\x00\x02\x00).{0,48}?\xE8(.{4})\x85\xC0\x79.{1,24}?\x89[\xB3\xBB]\xF8\x00\x00\x00",
                window,
                re.DOTALL,
            )
            if m_map:
                m_bg = (win_start, pos, m_map)
                break

        if m_bg is None:
            return ("not_found", "Could not locate BgGetContext in 64-bit winload.")

        win_start, tag_pos, m_map = m_bg
        map_size_off = win_start + m_map.start(1)
        call_disp_off = win_start + m_map.start(2)
        after_scratch_off = win_start + m_map.end()
        msgs = []
        any_patched = False

        pre_slice = data[win_start:tag_pos]
        m_pages = re.search(rb"\xBA(\x04|\x20)\x00\x00\x00", pre_slice)
        if m_pages:
            pages_off = win_start + m_pages.start(1)
            if data[pages_off] == 0x04 and data[
                map_size_off : map_size_off + 4
            ] == struct.pack("<I", 0x4000):
                data[pages_off] = scratch_pages
                data[map_size_off : map_size_off + 4] = struct.pack("<I", scratch_total)
                any_patched = True
                msgs.append(
                    f"Expanded 64-bit winload scratch buffer at 0x{pages_off:X}/0x{map_size_off:X} (16 KB -> 128 KB)."
                )
            elif data[pages_off] == scratch_pages and data[
                map_size_off : map_size_off + 4
            ] == struct.pack("<I", scratch_total):
                msgs.append("64-bit winload scratch buffer already expanded.")

        tail = data[after_scratch_off : after_scratch_off + 16]
        if len(tail) < 15 or tail[:3] != b"\x48\x8b\x05":
            return (
                "patched" if any_patched else "not_found",
                " ".join(msgs)
                or f"Unexpected bytes after scratch map in 64-bit winload: {tail[:15].hex()}.",
            )

        hook_off = after_scratch_off + 7
        if tail[7] == 0xE9 and tail[12:15] == b"\x90\x90\x90":
            return (
                "patched" if any_patched else "already_patched",
                " ".join(
                    msgs
                    + ["64-bit winload framebuffer pre-mapping hook already applied."]
                ),
            )

        if not (
            tail[7:11] == b"\x48\x89\x43\x40"
            and tail[11:13] == b"\x40\x88"
            and tail[13] in (0x6B, 0x7B)
            and tail[14] == 0x21
        ):
            return (
                "error",
                f"Unrecognized 64-bit framebuffer store sequence at 0x{hook_off:X}: {tail[7:15].hex()}.",
            )

        patch_len = 8
        map_fn_rva, _ = img.follow_rel32(call_disp_off)
        payload = bytearray(parse_byte_block(params["x64_payload"], resolver=img))
        fixups = params.get("x64_fixups", [])
        cave_info = img.find_exec_cave(
            len(payload),
            padding_bytes=(0x00,),
            section_priority=early_bugcheck_section_priority,
        )
        if cave_info is None:
            return (
                "error",
                f"No {len(payload)}-byte executable code cave available in 64-bit winload.",
            )

        sec, cave_off, cave_rva, sec_name = cave_info
        hook_rva = img.offset_to_rva(hook_off)
        return_rva = hook_rva + patch_len
        err = apply_cave_fixups(
            payload,
            cave_rva,
            fixups,
            {"@map_fn": map_fn_rva, "@return": return_rva},
            img,
        )
        if err:
            return ("error", f"64-bit winload cave fixup error: {err}")

        img.write_cave(sec, cave_off, bytes(payload))
        jmp_rel = cave_rva - (hook_rva + 5)
        data[hook_off : hook_off + patch_len] = (
            b"\xe9" + struct.pack("<i", jmp_rel) + b"\x90\x90\x90"
        )
        msgs.append(
            f"Patched 64-bit winload BgGetContext framebuffer pre-mapping at 0x{hook_off:X} -> "
            f"{sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes)."
        )
        return ("patched", " ".join(msgs))

    return (
        "skipped",
        f"Unsupported machine 0x{img.machine:04X} for winload early bugcheck.",
    )


@register_op("setupplatform_bcd_hook")
def op_setupplatform_bcd_hook(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """
    Hooks BcdSetElementData / BcdSetElementDataWithFlags in setupplatform.dll,
    setupplatform.exe, and Win8.0/8.1 winsetup.dll/install.exe/upglayer.exe
    using assembled payloads selected by (architecture/mode, patch_nointegritychecks, patch_nx_policy).
    """
    patch_ni = bool(options.get("patch_nointegritychecks", True))
    patch_nx = bool(options.get("patch_nx_policy", False))
    if not patch_ni and not patch_nx:
        return (
            "skipped",
            "Both patch_nointegritychecks and patch_nx_policy are disabled.",
        )

    tag = f"ni{int(patch_ni)}_nx{int(patch_nx)}"
    magic = str(params.get("magic", "WPBD")).encode("latin1")
    data = img.data

    def _load_payload(mode: str) -> tuple[bytearray, list[dict[str, Any]]]:
        p_key = f"{mode}_{tag}_payload"
        f_key = f"{mode}_{tag}_fixups"
        return (
            bytearray(parse_byte_block(params[p_key], resolver=img)),
            list(params.get(f_key, [])),
        )

    if img.is_x86:
        raw_bytes = bytes(data)

        # Mode 1: statically linked __fastcall BcdSetElementDataWithFlags (Win8.1 / Win10 1507-22H2)
        fastcall_fn_rva = None
        for m_nx in re.finditer(
            rb"\x6A\x08.{0,16}?\xBA\x20\x00\x00\x25.{0,12}?\xE8(.{4})",
            raw_bytes,
            re.DOTALL,
        ):
            try:
                cand_rva, cand_off = img.follow_rel32(m_nx.start(1))
            except Exception:
                continue
            if bytes(data[cand_off : cand_off + 4]) == b"\x55\x89\xe5\xe9":
                continue
            fastcall_fn_rva = cand_rva
            break
        if fastcall_fn_rva is None:
            for m_sr in re.finditer(
                rb"\xBA\x02\x00\x00\x22.{0,24}?\xE8(.{4})", raw_bytes, re.DOTALL
            ):
                try:
                    cand_rva, cand_off = img.follow_rel32(m_sr.start(1))
                except Exception:
                    continue
                body_sig = bytes(data[cand_off : cand_off + 64])
                if (
                    (body_sig[:5] == b"\x8b\xff\x55\x8b\xec" or body_sig[0] == 0xE9)
                    and (
                        body_sig[5:8] == b"\x83\xe4\xf8" or body_sig[5:7] == b"\x83\xec"
                    )
                    and b"\xb8\x0d\x00\x00\xc0" in body_sig
                ):
                    fastcall_fn_rva = cand_rva
                    break

        if fastcall_fn_rva is not None:
            fn_rva = fastcall_fn_rva
            fn_off = img.rva_to_offset(fn_rva)
            pro = bytes(data[fn_off : fn_off + 16])

            if (
                pro[0] == 0xE9
                and (pro[5:8] == b"\x83\xe4\xf8" or pro[5:7] == b"\x83\xec")
                and magic in data
            ):
                return (
                    "already_patched",
                    f"BcdSetElementDataWithFlags at RVA 0x{fn_rva:X} is already hooked.",
                )

            if pro[:5] == b"\x8b\xff\x55\x8b\xec" and (
                pro[5:8] == b"\x83\xe4\xf8" or pro[5:7] == b"\x83\xec"
            ):
                payload, fixups = _load_payload("x86_fastcall")
                cave_info = img.alloc_exec_cave(len(payload))
                if cave_info is None:
                    return (
                        "error",
                        "Could not allocate executable code cave in 32-bit BCD binary.",
                    )

                sec, cave_off, cave_rva, sec_name = cave_info
                err = apply_cave_fixups(
                    payload, cave_rva, fixups, {"@orig_body": fn_rva + 5}, img
                )
                if err:
                    return ("error", f"x86_fastcall fixup error: {err}")

                img.write_cave(sec, cave_off, bytes(payload))
                data[fn_off : fn_off + 5] = b"\xe9" + struct.pack(
                    "<i", cave_rva - (fn_rva + 5)
                )
                return (
                    "patched",
                    f"Hooked 32-bit BcdSetElementDataWithFlags (__fastcall) at RVA 0x{fn_rva:X} "
                    f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes, "
                    f"nointegritychecks={patch_ni}, nx_alwaysoff={patch_nx}).",
                )

        # Mode 1B: Windows 8.0 LTCG BcdSetElementDataWithFlags
        for m_w80 in re.finditer(
            rb"\x68\x02\x00\x00\x22.{0,28}?\xE8(.{4})", raw_bytes, re.DOTALL
        ):
            try:
                fn_rva, fn_off = img.follow_rel32(m_w80.start(1))
            except Exception:
                continue
            body_sig = bytes(data[fn_off : fn_off + 64])
            if b"\x85\xc9\x75\x0e\x85\xff\x74\x0a\xb8\x0d\x00\x00\xc0" not in body_sig:
                continue
            if not (body_sig[5:8] == b"\x83\xe4\xf8" or body_sig[5:7] == b"\x83\xec"):
                continue

            if body_sig[0] == 0xE9 and magic in data:
                return (
                    "already_patched",
                    f"Win8.0 BcdSetElementDataWithFlags at RVA 0x{fn_rva:X} is already hooked.",
                )

            if body_sig[:5] == b"\x8b\xff\x55\x8b\xec":
                payload, fixups = _load_payload("x86_win80_ltcg")
                cave_info = img.alloc_exec_cave(len(payload))
                if cave_info is None:
                    return (
                        "error",
                        "Could not allocate executable code cave in Win8.0 BCD binary.",
                    )

                sec, cave_off, cave_rva, sec_name = cave_info
                err = apply_cave_fixups(
                    payload, cave_rva, fixups, {"@orig_body": fn_rva + 5}, img
                )
                if err:
                    return ("error", f"x86_win80_ltcg fixup error: {err}")

                img.write_cave(sec, cave_off, bytes(payload))
                data[fn_off : fn_off + 5] = b"\xe9" + struct.pack(
                    "<i", cave_rva - (fn_rva + 5)
                )
                return (
                    "patched",
                    f"Hooked 32-bit Win8.0 BcdSetElementDataWithFlags (LTCG) at RVA 0x{fn_rva:X} "
                    f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes, "
                    f"nointegritychecks={patch_ni}, nx_alwaysoff={patch_nx}).",
                )

        # Mode 2: Windows 10 21390+ delay-imported __stdcall bcd.dll!BcdSetElementData
        iat_va = img.find_import_iat_va(
            b"BcdSetElementData", dll_substr=b"bcd", delay_first=True
        )
        if iat_va:
            if magic in data:
                return (
                    "already_patched",
                    "32-bit setupplatform.dll BcdSetElementData IAT calls are already hooked.",
                )

            iat_rva = iat_va - img.image_base
            call_pat = b"\xff\x15" + struct.pack("<I", iat_va)
            call_offs = [m.start() for m in re.finditer(re.escape(call_pat), data)]
            if not call_offs:
                return (
                    "not_found",
                    "No FF 15 [BcdSetElementData] call sites found in 32-bit binary.",
                )

            payload, fixups = _load_payload("x86_stdcall_iat")
            cave_info = img.alloc_exec_cave(len(payload))
            if cave_info is None:
                return (
                    "error",
                    "Could not allocate executable code cave in 32-bit setupplatform.dll.",
                )

            sec, cave_off, cave_rva, sec_name = cave_info
            err = apply_cave_fixups(
                payload, cave_rva, fixups, {"@iat_bcd": iat_rva}, img
            )
            if err:
                return ("error", f"x86_stdcall_iat fixup error: {err}")

            img.write_cave(sec, cave_off, bytes(payload))

            reloc_rvas = set()
            for off in call_offs:
                call_rva = img.offset_to_rva(off)
                rel = cave_rva - (call_rva + 5)
                data[off : off + 6] = b"\xe8" + struct.pack("<i", rel) + b"\x90"
                reloc_rvas.add(call_rva + 2)

            stripped = img.strip_reloc_rvas(reloc_rvas)
            return (
                "patched",
                f"Hooked {len(call_offs)} BcdSetElementData calls in 32-bit setupplatform.dll "
                f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes, stripped {stripped} relocs, "
                f"nointegritychecks={patch_ni}, nx_alwaysoff={patch_nx}).",
            )

        return (
            "not_found",
            "Could not locate BcdSetElementData(WithFlags) in 32-bit binary.",
        )

    if img.is_x64:
        iat_va = img.find_import_iat_va(
            b"BcdSetElementData", dll_substr=b"bcd", delay_first=True
        )
        if not iat_va:
            return (
                "not_found",
                "Delay-imported bcd.dll!BcdSetElementData not found in 64-bit binary.",
            )

        if magic in data:
            return (
                "already_patched",
                "64-bit setupplatform.dll BcdSetElementData calls are already hooked.",
            )

        iat_rva = iat_va - img.image_base
        call_sites = []
        for sec in img.sections:
            if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE):
                continue
            va = sec.VirtualAddress
            raw_ptr = sec.PointerToRawData
            dat = data[raw_ptr : raw_ptr + sec.SizeOfRawData]
            pos = 0
            while True:
                idx = dat.find(b"\xff\x15", pos)
                if idx == -1 or idx > len(dat) - 6:
                    break
                disp = struct.unpack_from("<i", dat, idx + 2)[0]
                if va + idx + 6 + disp == iat_rva:
                    call_sites.append((raw_ptr + idx, va + idx))
                pos = idx + 1

        if not call_sites:
            return (
                "not_found",
                "No RIP-relative FF 15 [BcdSetElementData] calls found in 64-bit binary.",
            )

        payload, fixups = _load_payload("x64_iat")
        cave_info = img.alloc_exec_cave(len(payload))
        if cave_info is None:
            return (
                "error",
                "Could not allocate executable code cave in 64-bit setupplatform.dll.",
            )

        sec, cave_off, cave_rva, sec_name = cave_info
        err = apply_cave_fixups(payload, cave_rva, fixups, {"@iat_bcd": iat_rva}, img)
        if err:
            return ("error", f"x64_iat fixup error: {err}")

        img.write_cave(sec, cave_off, bytes(payload))
        for off, call_rva in call_sites:
            rel = cave_rva - (call_rva + 5)
            data[off : off + 6] = b"\xe8" + struct.pack("<i", rel) + b"\x90"

        return (
            "patched",
            f"Hooked {len(call_sites)} BcdSetElementData calls in 64-bit setupplatform.dll "
            f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes, "
            f"nointegritychecks={patch_ni}, nx_alwaysoff={patch_nx}).",
        )

    return (
        "skipped",
        f"Unsupported machine 0x{img.machine:04X} for setupplatform_bcd.",
    )


# ---------------------------------------------------------------------------
# Legacy-CPU operations (CMPXCHG16B / PREFETCHW / CET / XSAVE / KVA-shadow)
# ---------------------------------------------------------------------------
def _legacy_symbols(img: PEImage, options: dict[str, Any]) -> dict[str, int]:
    use = options.get("use_symbols", True)
    if isinstance(use, str):
        use = use.strip().lower() not in ("", "0", "false", "no", "off")
    if not use:
        return {}
    return symbols.resolve(img)


@register_op("prefetchw_scan")
def op_prefetchw_scan(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Rewrite real PREFETCHW instructions to length-preserving NOPs."""
    verify = options.get("verify_prefetchw", True)
    if isinstance(verify, str):
        verify = verify.strip().lower() not in ("", "0", "false", "no", "off")
    fallback = options.get("prefetchw_fallback", False)
    if isinstance(fallback, str):
        fallback = fallback.strip().lower() not in ("", "0", "false", "no", "off")
    return legacy_cpu.neutralize_prefetchw(
        img, verify=bool(verify), allow_heuristic_fallback=bool(fallback)
    )


@register_op("legacy_cpu_features")
def op_legacy_cpu_features(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Disable XSAVE/CET/shadow-stack/KVA-shadow/RDRAND use on pre-2006 CPUs."""
    return legacy_cpu.patch_cpu_features(img, _legacy_symbols(img, options), options)


@register_op("kernel_feature_gates")
def op_kernel_feature_gates(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """NOP the KiSetFeatureBits branches that bugcheck 0x5D on unsupported CPUs."""
    return legacy_cpu.patch_feature_gates(img, _legacy_symbols(img, options), options)


@register_op("kernel_cx16_emulation")
def op_kernel_cx16_emulation(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Install the ring-0 CMPXCHG16B/LAHF/SAHF emulation shim and #UD hook."""
    return legacy_cpu.patch_cx16_emulation(
        img, _legacy_symbols(img, options), params, options
    )


@register_op("kernel_timer_patches")
def op_kernel_timer_patches(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Apply legacy 24H2..27H2 timer patches (HPET/APIC/no-HLT/8254 PIT)."""
    return legacy_cpu.apply_timer_patches_op(img, params, options)


@register_op("kernel_legacy_24h2")
def op_kernel_legacy_24h2(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Apply the recovered 24H2..26H2 legacy CPU bundle (POPCNT/UD24/CX16...)."""
    return legacy_cpu.apply_legacy_24h2_op(img, params, options)


@register_op("kernel_ssse3_sse41_27h2")
def op_kernel_ssse3_sse41_27h2(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Install the recovered Windows 11 27H2 (29712) SSSE3/SSE4.1 stubs."""
    return legacy_cpu.apply_ssse3_sse41_27h2_op(img, params, options)
