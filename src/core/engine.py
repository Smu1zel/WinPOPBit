"""
Declarative `.popf` v1 execution engine for WinPOPBit.

Evaluates `.popf` specs against an in-memory `PEImage`, handles batching
multiple `.popf` specs into a single file read/write/checksum pass, performs
auto-idempotency checking, and supports cave injection + symbolic fixups.
"""

from __future__ import annotations

import os
import struct
import pefile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from .ops import OP_REGISTRY, apply_cave_fixups, early_bugcheck_section_priority
from .pattern import BytePattern, PatternMatch, parse_byte_block
from .pe_image import PEImage, fix_pe_checksum
from .popf_loader import PatchRule, PopfSpec, discover_popf_files, load_popf

ENGINE_FEATURES = frozenset({"call_caves_v1", "bounded_exec_caves_v1"})


class PatchStatus(Enum):
    PATCHED = "patched"
    ALREADY_PATCHED = "already_patched"
    SKIPPED_DISABLED = "skipped_disabled"
    SKIPPED_NOT_APPLICABLE = "skipped_not_applicable"
    FAILED_NOT_FOUND = "failed_not_found"
    FAILED_AMBIGUOUS = "failed_ambiguous"
    FAILED_ERROR = "failed_error"


@dataclass
class RuleResult:
    rule_name: str
    title: str
    status: PatchStatus
    sites: int = 0
    message: str = ""


@dataclass
class PopfResult:
    popf_id: str
    rule_results: list[RuleResult] = field(default_factory=list)

    @property
    def patched_count(self) -> int:
        return sum(1 for r in self.rule_results if r.status == PatchStatus.PATCHED)

    @property
    def already_patched_count(self) -> int:
        return sum(
            1 for r in self.rule_results if r.status == PatchStatus.ALREADY_PATCHED
        )

    @property
    def failed(self) -> bool:
        return any(
            r.status
            in (
                PatchStatus.FAILED_NOT_FOUND,
                PatchStatus.FAILED_AMBIGUOUS,
                PatchStatus.FAILED_ERROR,
            )
            for r in self.rule_results
        )


def _arch_matches(img: PEImage, required_arch: str) -> bool:
    if required_arch == "any":
        return True
    if required_arch == "x86":
        return img.is_x86
    if required_arch == "x64":
        return img.is_x64
    return False


def _rule_enabled(rule: PatchRule, options: dict[str, Any]) -> bool:
    if rule.option:
        if rule.option in options:
            return bool(options[rule.option])
        for alias in rule.option_aliases:
            if alias in options:
                return bool(options[alias])
    return rule.enabled


def _section_bounds(img: PEImage, section_name: str | None) -> tuple[int, int]:
    if not section_name:
        return (0, len(img.data))
    for sec in img.sections:
        name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
        if name == section_name:
            start = sec.PointerToRawData
            end = min(start + sec.SizeOfRawData, len(img.data))
            return (start, end)
    return (0, 0)


def _check_exclusions(
    data: bytearray,
    match: PatternMatch,
    rule: PatchRule,
    img: PEImage,
    *,
    require_after_pat: BytePattern | None = None,
) -> bool:
    """Returns True if `match` should be excluded by an exclude_* or require_after guard."""
    if require_after_pat is not None:
        if require_after_pat.match_at(data, match.end) is None:
            return True

    for exc in rule.exclude_before:
        mark = exc.get("mark")
        if mark and mark not in match.marks:
            continue
        pat = BytePattern.compile(exc["pattern"], resolver=img)
        win = int(exc.get("distance", 16))
        ref = match.marks[mark][0] if mark else match.start
        lo = max(0, ref - win)
        if pat.search(data, lo, ref) is not None:
            return True

    for exc in rule.exclude_after:
        mark = exc.get("mark")
        if mark and mark not in match.marks:
            continue
        pat = BytePattern.compile(exc["pattern"], resolver=img)
        win = int(exc.get("distance", 16))
        ref = match.marks[mark][1] if mark else match.end
        hi = min(len(data), ref + win)
        if pat.search(data, ref, hi) is not None:
            return True

    for exc in rule.exclude_window:
        mark = exc.get("mark")
        if mark and mark not in match.marks:
            continue
        pat = BytePattern.compile(exc["pattern"], resolver=img)
        before = int(exc.get("before", 24))
        after = int(exc.get("after", 24))
        s_ref, e_ref = match.marks[mark] if mark else (match.start, match.end)
        lo = max(0, s_ref - before)
        hi = min(len(data), e_ref + after)
        if pat.search(data, lo, hi) is not None:
            return True

    return False


def _apply_pattern_actions(
    img: PEImage,
    match: PatternMatch,
    writes: dict[str, bytes],
    nops: list[str],
    bit_and: list[dict[str, Any]],
    bit_or: list[dict[str, Any]],
    strip_reloc: list[dict[str, Any]],
) -> None:
    data = img.data
    for mark_name, payload in writes.items():
        if mark_name not in match.marks:
            continue
        s, e = match.marks[mark_name]
        if len(payload) != (e - s):
            raise ValueError(
                f"write.{mark_name} length ({len(payload)}) != captured span length ({e - s})"
            )
        data[s:e] = payload

    for mark_name in nops:
        if mark_name not in match.marks:
            continue
        s, e = match.marks[mark_name]
        if e > s:
            data[s:e] = b"\x90" * (e - s)

    for op in bit_and:
        s, _ = match.marks[op["mark"]]
        off = s + int(op.get("offset", 0))
        data[off] &= int(op["mask"])

    for op in bit_or:
        s, _ = match.marks[op["mark"]]
        off = s + int(op.get("offset", 0))
        data[off] |= int(op["mask"])

    for sr in strip_reloc:
        s, _ = match.marks[sr["mark"]]
        rva = img.offset_to_rva(s + int(sr.get("offset", 0)))
        img.strip_reloc_rvas(rva)


def _execute_pattern_spec(
    img: PEImage,
    rule: PatchRule,
    find_str: str,
    write_spec: Any,
    nop_list: list[str],
    verify_patched_str: str | None,
    search_start: int,
    search_end: int,
    label: str,
) -> tuple[PatchStatus, int, str]:
    data = img.data
    try:
        pat = BytePattern.compile(find_str, resolver=img)
    except LookupError as e:
        return (PatchStatus.SKIPPED_NOT_APPLICABLE, 0, str(e))

    writes: dict[str, bytes] = {}
    if isinstance(write_spec, dict):
        for k, v in write_spec.items():
            writes[k] = parse_byte_block(v, resolver=img)

    req_after_pat = (
        BytePattern.compile(rule.require_after, resolver=img)
        if rule.require_after
        else None
    )

    matches = [
        m
        for m in pat.finditer(data, search_start, search_end)
        if not _check_exclusions(data, m, rule, img, require_after_pat=req_after_pat)
    ]

    # Optional follow_rel32 indirection (e.g. PGO cold-block branches)
    if rule.follow_rel32:
        fr_cfg = rule.follow_rel32
        rel_mark = fr_cfg.get("mark", "rel")
        win_len = int(fr_cfg.get("window", 24))
        at_start = bool(fr_cfg.get("at_start", False))
        tgt_pat = BytePattern.compile(fr_cfg["find"], resolver=img)
        tgt_patched_pat = (
            BytePattern.compile(fr_cfg["verify_patched"], resolver=img)
            if fr_cfg.get("verify_patched")
            else tgt_pat.derive_patched(writes=writes, nops=set(nop_list))
        )
        patched_sites = 0
        already_sites = 0
        seen_targets: set[int] = set()
        for m in matches:
            if rel_mark not in m.marks:
                continue
            disp_off, disp_end = m.marks[rel_mark]
            if disp_end - disp_off != 4:
                continue
            rel = struct.unpack_from("<i", data, disp_off)[0]
            tgt = disp_end + rel
            if not (0 <= tgt < len(data)):
                continue
            hi = min(len(data), tgt + win_len)
            tm = (
                tgt_pat.match_at(data, tgt, hi)
                if at_start
                else tgt_pat.search(data, tgt, hi)
            )
            if tm is not None:
                if tm.start not in seen_targets:
                    seen_targets.add(tm.start)
                    _apply_pattern_actions(
                        img,
                        tm,
                        writes,
                        nop_list,
                        rule.bit_and,
                        rule.bit_or,
                        rule.strip_reloc,
                    )
                    patched_sites += 1
            elif tgt_patched_pat is not None:
                am = (
                    tgt_patched_pat.match_at(data, tgt, hi)
                    if at_start
                    else tgt_patched_pat.search(data, tgt, hi)
                )
                if am is not None:
                    already_sites += 1
        if patched_sites:
            return (
                PatchStatus.PATCHED,
                patched_sites,
                f"{label} ({patched_sites} cold-block site(s)).",
            )
        if already_sites:
            return (
                PatchStatus.ALREADY_PATCHED,
                already_sites,
                f"{label} ({already_sites} cold-block site(s)) already patched.",
            )
        return (
            PatchStatus.FAILED_NOT_FOUND,
            0,
            f"{label} cold-block target not found.",
        )

    if matches:
        if rule.match == "unique" and len(matches) > 1:
            offs = ", ".join(f"0x{m.start:X}" for m in matches[:6])
            return (
                PatchStatus.FAILED_AMBIGUOUS,
                0,
                f"Multiple candidates ({len(matches)}: {offs}); refusing to corrupt binary.",
            )
        chosen = [matches[0]] if rule.match in ("unique", "first") else matches
        for m in chosen:
            _apply_pattern_actions(
                img, m, writes, nop_list, rule.bit_and, rule.bit_or, rule.strip_reloc
            )
        first_off = chosen[0].start
        if len(chosen) == 1:
            return (PatchStatus.PATCHED, 1, f"{label} at offset 0x{first_off:X}.")
        return (
            PatchStatus.PATCHED,
            len(chosen),
            f"{label} ({len(chosen)} site(s), first at 0x{first_off:X}).",
        )

    # Auto-idempotency or explicit verify_patched check
    patched_pat = None
    if verify_patched_str:
        try:
            patched_pat = BytePattern.compile(verify_patched_str, resolver=img)
        except LookupError:
            patched_pat = None
    elif writes or nop_list:
        patched_pat = pat.derive_patched(writes=writes, nops=set(nop_list))

    if patched_pat is not None:
        hit = patched_pat.search(data, search_start, search_end)
        if hit is not None:
            return (
                PatchStatus.ALREADY_PATCHED,
                1,
                f"{label} at offset 0x{hit.start:X} is already patched.",
            )

    return (PatchStatus.FAILED_NOT_FOUND, 0, f"{label} signature not found.")


def _execute_anchor_rule(img: PEImage, rule: PatchRule) -> tuple[PatchStatus, int, str]:
    anchor = rule.anchor
    data = img.data

    # 1. Entrypoint anchor
    if anchor.get("entrypoint"):
        ep_rva = img.entrypoint_rva()
        ep_off = img.rva_to_offset(ep_rva)
        if not isinstance(rule.write, str):
            return (
                PatchStatus.FAILED_ERROR,
                0,
                "entrypoint anchor requires string 'write'",
            )
        payload = parse_byte_block(rule.write, resolver=img)
        if ep_off + len(payload) > len(data):
            return (
                PatchStatus.FAILED_ERROR,
                0,
                f"entrypoint offset 0x{ep_off:X} out of bounds",
            )
        if bytes(data[ep_off : ep_off + len(payload)]) == payload:
            return (
                PatchStatus.ALREADY_PATCHED,
                1,
                f"Entry point at offset 0x{ep_off:X} is already patched.",
            )
        data[ep_off : ep_off + len(payload)] = payload
        return (
            PatchStatus.PATCHED,
            1,
            f"Patched entry point at offset 0x{ep_off:X} (RVA 0x{ep_rva:X}, {len(payload)} bytes).",
        )

    # 2. Export anchor
    if "export" in anchor:
        exports = img.exports()
        req_exp = anchor.get("require_export")
        if req_exp:
            req_list = [req_exp] if isinstance(req_exp, str) else list(req_exp)
            if any(name not in exports for name in req_list):
                return (
                    PatchStatus.SKIPPED_NOT_APPLICABLE,
                    0,
                    f"Required export(s) {req_list} not present.",
                )
        forbid_exp = anchor.get("forbid_export")
        if forbid_exp:
            forbid_list = (
                [forbid_exp] if isinstance(forbid_exp, str) else list(forbid_exp)
            )
            if any(name in exports for name in forbid_list):
                return (
                    PatchStatus.SKIPPED_NOT_APPLICABLE,
                    0,
                    f"Forbidden export(s) {forbid_list} present.",
                )

        exp_name = anchor["export"]
        exp_rva = exports.get(exp_name)
        if exp_rva is None:
            return (
                PatchStatus.FAILED_NOT_FOUND,
                0,
                f"Export '{exp_name}' not found in binary.",
            )
        exp_off = img.rva_to_offset(exp_rva)

        if rule.stub is not None:
            stub = parse_byte_block(rule.stub, resolver=img)
            if img.is_x64:
                fr = img.find_pdata_func(exp_rva)
                if fr and (fr[1] - fr[0]) < len(stub):
                    return (
                        PatchStatus.FAILED_ERROR,
                        0,
                        f"Export '{exp_name}' too small ({fr[1] - fr[0]} < {len(stub)} bytes).",
                    )
            if bytes(data[exp_off : exp_off + len(stub)]) == stub:
                return (
                    PatchStatus.ALREADY_PATCHED,
                    1,
                    f"Export '{exp_name}' at RVA 0x{exp_rva:X} is already patched.",
                )
            data[exp_off : exp_off + len(stub)] = stub
            return (
                PatchStatus.PATCHED,
                1,
                f"Patched export '{exp_name}' at offset 0x{exp_off:X} (RVA 0x{exp_rva:X}, {len(stub)} bytes).",
            )

        if isinstance(rule.write, str):
            payload = parse_byte_block(rule.write, resolver=img)
            if bytes(data[exp_off : exp_off + len(payload)]) == payload:
                return (
                    PatchStatus.ALREADY_PATCHED,
                    1,
                    f"Export '{exp_name}' at offset 0x{exp_off:X} (RVA 0x{exp_rva:X}) is already patched.",
                )
            data[exp_off : exp_off + len(payload)] = payload
            return (
                PatchStatus.PATCHED,
                1,
                f"Patched export '{exp_name}' at offset 0x{exp_off:X} (RVA 0x{exp_rva:X}).",
            )

        return (PatchStatus.FAILED_ERROR, 0, "export anchor requires 'write' or 'stub'")

    # 3. String-xref anchor -> function entry or scoped body search
    if "string_xref" in anchor:
        sx = anchor["string_xref"]
        text = sx["text"]
        utf16 = sx.get("encoding", "utf16").lower() == "utf16"
        exact = bool(sx.get("exact", True))
        scope = sx.get("scope", "func_entry")

        if img.is_x64:
            funcs = img.find_x64_string_xref_funcs(text, exact=exact, utf16=utf16)
            if not funcs:
                return (
                    PatchStatus.FAILED_NOT_FOUND,
                    0,
                    f"String xref '{text}' not found.",
                )
            fn_rva, fn_end = funcs[0]
            fn_off = img.rva_to_offset(fn_rva)
            fn_len = fn_end - fn_rva
        elif img.is_x86:
            xrefs = img.find_x86_string_xrefs(text, utf16=utf16)
            if not xrefs:
                return (
                    PatchStatus.FAILED_NOT_FOUND,
                    0,
                    f"String xref '{text}' not found.",
                )
            fn_off, fn_end_off = img.find_x86_func_bounds(
                xrefs[0],
                max_back=int(sx.get("max_back", 0x500)),
                max_fwd=int(sx.get("max_fwd", 0x600)),
            )
            fn_rva = img.offset_to_rva(fn_off)
            fn_len = fn_end_off - fn_off
        else:
            return (
                PatchStatus.SKIPPED_NOT_APPLICABLE,
                0,
                "Unsupported machine for string_xref.",
            )

        # Optional caller-site byte check (e.g. distinguish 21H2 r8 vs 22H2+ rdx ABI)
        if "caller_has" in sx or "caller_not_has" in sx:
            raw_bytes = bytes(data)
            caller_win = int(sx.get("caller_window", 24))
            sites = img.find_direct_call_sites(fn_rva)
            if "caller_has" in sx:
                cpat = BytePattern.compile(sx["caller_has"], resolver=img)
                if not any(
                    cpat.search(raw_bytes, max(0, coff - caller_win), coff) is not None
                    for _, coff in sites
                ):
                    return (
                        PatchStatus.SKIPPED_NOT_APPLICABLE,
                        0,
                        f"Caller pattern for '{text}' did not match.",
                    )
            if "caller_not_has" in sx:
                cpat = BytePattern.compile(sx["caller_not_has"], resolver=img)
                if any(
                    cpat.search(raw_bytes, max(0, coff - caller_win), coff) is not None
                    for _, coff in sites
                ):
                    return (
                        PatchStatus.SKIPPED_NOT_APPLICABLE,
                        0,
                        f"Caller exclusion pattern for '{text}' matched.",
                    )

        if scope == "func_entry" and rule.stub is not None:
            stub = parse_byte_block(rule.stub, resolver=img)
            if fn_len < len(stub):
                return (
                    PatchStatus.FAILED_ERROR,
                    0,
                    f"Function for '{text}' too small ({fn_len} < {len(stub)} bytes).",
                )
            if bytes(data[fn_off : fn_off + len(stub)]) == stub:
                return (
                    PatchStatus.ALREADY_PATCHED,
                    1,
                    f"{rule.title} @ RVA 0x{fn_rva:X} is already patched.",
                )
            data[fn_off : fn_off + len(stub)] = stub
            return (
                PatchStatus.PATCHED,
                1,
                f"Patched {rule.title} @ RVA 0x{fn_rva:X} (offset 0x{fn_off:X}, {len(stub)} bytes).",
            )

        if scope == "func_body":
            if rule.variants:
                total_p = 0
                total_a = 0
                msgs = []
                for idx, var in enumerate(rule.variants):
                    v_label = var.get("label", f"{rule.title} [variant {idx + 1}]")
                    v_nop = var.get("nop", rule.nop)
                    if isinstance(v_nop, str):
                        v_nop = [v_nop]
                    st, sites, msg = _execute_pattern_spec(
                        img,
                        rule,
                        var["find"],
                        var.get("write", rule.write),
                        list(v_nop),
                        var.get("verify_patched"),
                        fn_off,
                        fn_off + fn_len,
                        v_label,
                    )
                    if st == PatchStatus.PATCHED:
                        total_p += sites
                        msgs.append(msg)
                        if rule.variant_mode == "first":
                            return (PatchStatus.PATCHED, sites, msg)
                    elif st == PatchStatus.ALREADY_PATCHED:
                        total_a += sites
                        msgs.append(msg)
                        if rule.variant_mode == "first":
                            return (PatchStatus.ALREADY_PATCHED, sites, msg)
                if total_p:
                    return (PatchStatus.PATCHED, total_p, " ".join(msgs))
                if total_a:
                    return (PatchStatus.ALREADY_PATCHED, total_a, " ".join(msgs))
                return (
                    PatchStatus.FAILED_NOT_FOUND,
                    0,
                    f"{rule.title}: no site found in function.",
                )
            if rule.find:
                return _execute_pattern_spec(
                    img,
                    rule,
                    rule.find,
                    rule.write,
                    rule.nop,
                    rule.verify_patched,
                    fn_off,
                    fn_off + fn_len,
                    rule.title,
                )

    # 4. Fixed-bytes anchor + nearest match within lookback window
    if "bytes_anchor" in anchor:
        anchor_bytes = parse_byte_block(anchor["bytes_anchor"], resolver=img)
        a_idx = data.find(anchor_bytes)
        if a_idx == -1:
            return (
                PatchStatus.FAILED_NOT_FOUND,
                0,
                f"{rule.title}: anchor bytes not found.",
            )
        lookback = int(anchor.get("lookback", 64))
        win_start = max(0, a_idx - lookback)
        if not rule.find:
            return (PatchStatus.FAILED_ERROR, 0, "bytes_anchor requires 'find'")
        pat = BytePattern.compile(rule.find, resolver=img)
        writes: dict[str, bytes] = {}
        if isinstance(rule.write, dict):
            for k, v in rule.write.items():
                writes[k] = parse_byte_block(v, resolver=img)
        patched_pat = (
            BytePattern.compile(rule.verify_patched, resolver=img)
            if rule.verify_patched
            else pat.derive_patched(writes=writes, nops=set(rule.nop))
        )
        unpatched_matches = list(pat.finditer(data, win_start, a_idx))
        patched_matches = (
            list(patched_pat.finditer(data, win_start, a_idx)) if patched_pat else []
        )
        last_unpatched = unpatched_matches[-1] if unpatched_matches else None
        last_patched = patched_matches[-1] if patched_matches else None

        if last_patched is not None and (
            last_unpatched is None or last_patched.start > last_unpatched.start
        ):
            return (
                PatchStatus.ALREADY_PATCHED,
                1,
                f"{rule.title} at offset 0x{last_patched.start:X} is already patched.",
            )
        if last_unpatched is not None:
            _apply_pattern_actions(
                img,
                last_unpatched,
                writes,
                rule.nop,
                rule.bit_and,
                rule.bit_or,
                rule.strip_reloc,
            )
            return (
                PatchStatus.PATCHED,
                1,
                f"Patched {rule.title} at offset 0x{last_unpatched.start:X}.",
            )
        return (
            PatchStatus.FAILED_NOT_FOUND,
            0,
            f"{rule.title}: target not found before anchor.",
        )

    return (
        PatchStatus.FAILED_ERROR,
        0,
        f"Unsupported anchor configuration: {anchor!r}",
    )


_SECTION_PRIORITIES = {
    "early_bugcheck": early_bugcheck_section_priority,
}


def _execute_cave_rule(img: PEImage, rule: PatchRule) -> tuple[PatchStatus, int, str]:
    """Allocates an executable cave, resolves symbolic fixups, and installs a detour."""
    cave = rule.cave
    detour = rule.detour or {}
    kind = detour.get("kind", "jmp")
    if kind not in ("jmp", "call"):
        return (PatchStatus.FAILED_ERROR, 0, f"Unsupported detour kind {kind!r}.")
    expected_targets = {
        str(item["target"]): int(item["rva"])
        for item in cave.get("expected_targets", [])
    }
    if kind == "call" and set(expected_targets) != {
        str(fx["target"]) for fx in cave.get("fixups", [])
    }:
        return (PatchStatus.FAILED_ERROR, 0, "CALL cave fixups require exact expected_targets.")
    magic = cave.get("magic", "").encode("latin1")
    if magic and magic in img.data:
        if kind == "call":
            # A marker alone is insufficient: verify the call, companion writes,
            # and payload at the actual destination before reporting idempotency.
            if not rule.verify_patched:
                return (PatchStatus.FAILED_ERROR, 0, "CALL cave requires verify_patched.")
            start, end = _section_bounds(img, rule.section)
            hits = list(BytePattern.compile(rule.verify_patched, resolver=img).finditer(img.data, start, end))
            if len(hits) != 1:
                return (PatchStatus.FAILED_ERROR, 0, "CALL cave marker has no unique patched call site.")
            hook = hits[0].marks.get(detour.get("from", "hook"))
            if hook is None or hook[1] - hook[0] != 5 or img.data[hook[0]] != 0xE8:
                return (PatchStatus.FAILED_ERROR, 0, "Invalid installed CALL cave hook.")
            try:
                target_rva, target_off = img.follow_rel32(hook[0] + 1)
            except (ValueError, IndexError, pefile.PEFormatError):
                return (PatchStatus.FAILED_ERROR, 0, "Installed CALL cave target is invalid.")
            expected = bytearray(parse_byte_block(cave["payload"], resolver=img))
            if not expected.endswith(magic):
                expected.extend(magic)
            if target_off < 0 or target_off + len(expected) > len(img.data):
                return (PatchStatus.FAILED_ERROR, 0, "Installed CALL cave is outside the image.")
            ignored = set()
            for fx in cave.get("fixups", []):
                offset = int(fx["offset"])
                if not (0 <= offset <= len(expected) - 4):
                    return (PatchStatus.FAILED_ERROR, 0, "CALL cave fixup is outside its payload.")
                fixup_kind = fx.get("kind", "rel32")
                if fixup_kind == "rel32":
                    resolved = target_rva + offset + 4 + struct.unpack_from("<i", img.data, target_off + offset)[0]
                elif fixup_kind == "rva32":
                    resolved = struct.unpack_from("<I", img.data, target_off + offset)[0]
                elif fixup_kind == "delta32" and "base" in fx:
                    resolved = target_rva + int(fx["base"]) + struct.unpack_from("<i", img.data, target_off + offset)[0]
                else:
                    return (PatchStatus.FAILED_ERROR, 0, "Unsupported installed CALL cave fixup.")
                if resolved != expected_targets[str(fx["target"])] + int(fx.get("addend", 0)):
                    return (PatchStatus.FAILED_ERROR, 0, "Installed CALL cave external target changed.")
                ignored.update(range(offset, offset + 4))
            if any(img.data[target_off + i] != byte for i, byte in enumerate(expected) if i not in ignored):
                return (PatchStatus.FAILED_ERROR, 0, "Installed CALL cave payload does not match.")
            required_flags = int(cave.get("required_characteristics", 0))
            forbidden_flags = int(cave.get("forbidden_characteristics", 0))
            if not any(
                s.Characteristics & 0x20000000
                and s.Characteristics & required_flags == required_flags
                and not s.Characteristics & forbidden_flags
                and s.Name.decode("latin1").rstrip("\x00") not in cave.get("excluded_sections", [])
                and s.VirtualAddress <= target_rva
                and target_rva + len(expected) <= s.VirtualAddress + s.Misc_VirtualSize
                for s in img.sections
            ):
                return (PatchStatus.FAILED_ERROR, 0, "Installed CALL cave is not mapped executable code.")
        return (
            PatchStatus.ALREADY_PATCHED,
            1,
            f"{rule.title} cave ({magic.decode()}) already installed.",
        )

    if not rule.find:
        return (
            PatchStatus.FAILED_ERROR,
            0,
            "cave rule currently requires 'find' hook anchor",
        )

    start, end = _section_bounds(img, rule.section)
    pat = BytePattern.compile(rule.find, resolver=img)
    matches = [
        m
        for m in pat.finditer(img.data, start, end)
        if not _check_exclusions(img.data, m, rule, img)
    ]
    if not matches:
        if rule.verify_patched and kind != "call":
            vp = BytePattern.compile(rule.verify_patched, resolver=img)
            hit = vp.search(img.data, start, end)
            if hit is not None:
                return (
                    PatchStatus.ALREADY_PATCHED,
                    1,
                    f"{rule.title} at offset 0x{hit.start:X} is already applied.",
                )
        return (PatchStatus.FAILED_NOT_FOUND, 0, f"{rule.title} hook site not found.")
    if rule.match == "unique" and len(matches) > 1:
        return (
            PatchStatus.FAILED_AMBIGUOUS,
            0,
            f"Multiple {rule.title} hook sites found.",
        )

    m = matches[0]
    hook_mark = detour.get("from", "hook")
    hook_off, hook_end = m.marks[hook_mark]
    hook_rva = img.offset_to_rva(hook_off)
    patch_len = int(detour.get("len", hook_end - hook_off))
    if patch_len < 5:
        return (PatchStatus.FAILED_ERROR, 0, f"detour length {patch_len} < 5 bytes")
    if kind == "call" and (patch_len != 5 or hook_end - hook_off != 5):
        return (PatchStatus.FAILED_ERROR, 0, "CALL detours must replace exactly one five-byte site.")
    if kind == "call" and (not magic or not rule.verify_patched):
        return (PatchStatus.FAILED_ERROR, 0, "CALL detours require magic and verify_patched.")

    companion_writes = {}
    if kind == "call":
        if rule.write is not None and not isinstance(rule.write, dict):
            return (PatchStatus.FAILED_ERROR, 0, "CALL cave writes must reference named spans.")
        spans = [(hook_off, hook_off + patch_len)]
        for name, text in (rule.write or {}).items():
            if name not in m.marks:
                return (PatchStatus.FAILED_ERROR, 0, f"Missing CALL cave write mark {name!r}.")
            lo, hi = m.marks[name]
            data = parse_byte_block(text, resolver=img)
            if len(data) != hi - lo or not (0 <= lo <= hi <= len(img.data)):
                return (PatchStatus.FAILED_ERROR, 0, f"Invalid CALL cave write span {name!r}.")
            if any(lo < b and a < hi for a, b in spans):
                return (PatchStatus.FAILED_ERROR, 0, "CALL cave write spans overlap.")
            spans.append((lo, hi))
            companion_writes[name] = data

    payload = bytearray(parse_byte_block(cave["payload"], resolver=img))
    if kind == "call" and any(not (0 <= int(fx["offset"]) <= len(payload) - 4) for fx in cave.get("fixups", [])):
        return (PatchStatus.FAILED_ERROR, 0, "CALL cave fixup is outside its payload.")
    if magic and not payload.endswith(magic):
        payload.extend(magic)

    alloc_mode = cave.get("alloc", "alloc_exec_cave")
    pad_bytes = tuple(int(b) for b in cave.get("padding_bytes", (0x00, 0xCC)))
    sec_prio = _SECTION_PRIORITIES.get(cave.get("section_priority", ""))
    if alloc_mode == "find_exec_cave":
        cave_info = img.find_exec_cave(
            len(payload), padding_bytes=pad_bytes, section_priority=sec_prio,
            required_characteristics=int(cave.get("required_characteristics", 0)),
            forbidden_characteristics=int(cave.get("forbidden_characteristics", 0)),
            excluded_sections=tuple(cave.get("excluded_sections", ())),
        )
    else:
        cave_info = img.alloc_exec_cave(
            len(payload),
            allow_append_section=bool(cave.get("allow_append", True)),
            section_name=str(cave.get("section", ".wpop")).encode("latin1"),
        )
    if cave_info is None:
        return (
            PatchStatus.FAILED_ERROR,
            0,
            f"No {len(payload)}-byte executable cave available.",
        )

    sec, cave_off, cave_rva, sec_name = cave_info

    # Apply symbolic fixups inside payload
    symbols: dict[str, int] = {"hook_rva": hook_rva, "return_rva": hook_rva + patch_len}
    for m_name, (ms, me) in m.marks.items():
        symbols[f"@{m_name}"] = img.offset_to_rva(ms)
        symbols[f"@{m_name}_end"] = img.offset_to_rva(me)
        if me - ms == 4:
            tgt_rva, _ = img.follow_rel32(ms)
            symbols[f"$FOLLOW_REL32(@{m_name})"] = tgt_rva
            symbols[f"@{m_name}_target"] = tgt_rva

    if kind == "call" and any(symbols.get(target) != rva for target, rva in expected_targets.items()):
        return (PatchStatus.FAILED_ERROR, 0, "CALL cave original external target changed.")

    err = apply_cave_fixups(payload, cave_rva, cave.get("fixups", []), symbols, img)
    if err:
        return (PatchStatus.FAILED_ERROR, 0, err)

    img.write_cave(sec, cave_off, bytes(payload))
    jmp_rel = cave_rva - (hook_rva + 5)
    img.data[hook_off : hook_off + patch_len] = (
        (b"\xe8" if kind == "call" else b"\xe9")
        + struct.pack("<i", jmp_rel)
        + (b"\x90" * (patch_len - 5))
    )
    for name, data in companion_writes.items():
        lo, hi = m.marks[name]
        img.data[lo:hi] = data
    return (
        PatchStatus.PATCHED,
        1,
        f"Hooked {rule.title} at 0x{hook_off:X} -> {sec_name} cave RVA 0x{cave_rva:X} ({len(payload)} bytes).",
    )


def _execute_rule(
    img: PEImage,
    spec: PopfSpec,
    rule: PatchRule,
    options: dict[str, Any],
) -> RuleResult:
    if not _rule_enabled(rule, options):
        return RuleResult(rule.name, rule.title, PatchStatus.SKIPPED_DISABLED)

    if not _arch_matches(img, rule.arch):
        return RuleResult(
            rule.name,
            rule.title,
            PatchStatus.SKIPPED_NOT_APPLICABLE,
            message="",
        )

    for req_hex in rule.require_bytes:
        if parse_byte_block(req_hex, resolver=img) not in img.data:
            return RuleResult(rule.name, rule.title, PatchStatus.SKIPPED_NOT_APPLICABLE)

    for forb_hex in rule.forbid_bytes:
        if parse_byte_block(forb_hex, resolver=img) in img.data:
            return RuleResult(rule.name, rule.title, PatchStatus.SKIPPED_NOT_APPLICABLE)

    # Delegated sub-.popf include (e.g. `debug_loop` inside `ntoskrnl/sse42.popf`)
    if rule.include_popf:
        inc_path = (spec.path.parent / rule.include_popf).resolve()
        sub_spec = load_popf(inc_path)
        # Keep the caller's options (so sub-rule toggles can be disabled), while
        # preserving the traditional include behaviour of enabling option-bearing
        # sub-rules by default.
        sub_options = dict(options)
        for sub_rule in sub_spec.rules:
            if sub_rule.option:
                sub_options.setdefault(sub_rule.option, True)
        sub_res = apply_popf_to_image(img, sub_spec, options=sub_options)
        if sub_res.failed:
            return RuleResult(
                rule.name,
                rule.title,
                PatchStatus.FAILED_ERROR,
                message=f"Included {rule.include_popf} failed.",
            )
        if sub_res.patched_count:
            return RuleResult(
                rule.name, rule.title, PatchStatus.PATCHED, sites=sub_res.patched_count
            )
        if sub_res.already_patched_count:
            return RuleResult(
                rule.name,
                rule.title,
                PatchStatus.ALREADY_PATCHED,
                sites=sub_res.already_patched_count,
            )
        status = (
            PatchStatus.FAILED_NOT_FOUND
            if rule.required
            else PatchStatus.SKIPPED_NOT_APPLICABLE
        )
        return RuleResult(
            rule.name,
            rule.title,
            status,
            message=f"Included {rule.include_popf} did not match.",
        )

    # Algorithmic built-in op
    if rule.op:
        op_fn = OP_REGISTRY.get(rule.op)
        if op_fn is None:
            return RuleResult(
                rule.name,
                rule.title,
                PatchStatus.FAILED_ERROR,
                message=f"Unknown built-in op '{rule.op}'.",
            )
        st_name, msg = op_fn(img, rule.params, options)
        status_map = {
            "patched": PatchStatus.PATCHED,
            "already_patched": PatchStatus.ALREADY_PATCHED,
            "skipped": PatchStatus.SKIPPED_NOT_APPLICABLE,
            "not_found": PatchStatus.FAILED_NOT_FOUND
            if rule.required
            else PatchStatus.SKIPPED_NOT_APPLICABLE,
            "error": PatchStatus.FAILED_ERROR,
        }
        return RuleResult(
            rule.name,
            rule.title,
            status_map.get(st_name, PatchStatus.FAILED_ERROR),
            sites=1 if st_name in ("patched", "already_patched") else 0,
            message=msg,
        )

    # Cave + detour rule
    if rule.cave is not None:
        st, sites, msg = _execute_cave_rule(img, rule)
        if st == PatchStatus.FAILED_NOT_FOUND and not rule.required:
            st = PatchStatus.SKIPPED_NOT_APPLICABLE
        return RuleResult(rule.name, rule.title, st, sites=sites, message=msg)

    # Export / Entrypoint / String-xref anchor rule
    if rule.anchor:
        st, sites, msg = _execute_anchor_rule(img, rule)
        if st == PatchStatus.FAILED_NOT_FOUND and not rule.required:
            st = PatchStatus.SKIPPED_NOT_APPLICABLE
        return RuleResult(rule.name, rule.title, st, sites=sites, message=msg)

    start, end = _section_bounds(img, rule.section)

    # Multi-variant pattern rule
    if rule.variants:
        total_patched = 0
        total_already = 0
        msgs: list[str] = []
        for idx, var in enumerate(rule.variants):
            v_label = var.get("label", f"{rule.title} [variant {idx + 1}]")
            v_nop = var.get("nop", rule.nop)
            if isinstance(v_nop, str):
                v_nop = [v_nop]
            st, sites, msg = _execute_pattern_spec(
                img,
                rule,
                var["find"],
                var.get("write", rule.write),
                list(v_nop),
                var.get("verify_patched"),
                start,
                end,
                v_label,
            )
            if st == PatchStatus.FAILED_AMBIGUOUS:
                return RuleResult(rule.name, rule.title, st, 0, msg)
            if st == PatchStatus.PATCHED:
                total_patched += sites
                msgs.append(msg)
                if rule.variant_mode == "first":
                    return RuleResult(
                        rule.name, rule.title, PatchStatus.PATCHED, sites, msg
                    )
            elif st == PatchStatus.ALREADY_PATCHED:
                total_already += sites
                msgs.append(msg)
                if rule.variant_mode == "first":
                    return RuleResult(
                        rule.name, rule.title, PatchStatus.ALREADY_PATCHED, sites, msg
                    )

        if total_patched:
            return RuleResult(
                rule.name,
                rule.title,
                PatchStatus.PATCHED,
                total_patched,
                " ".join(msgs),
            )
        if total_already:
            return RuleResult(
                rule.name,
                rule.title,
                PatchStatus.ALREADY_PATCHED,
                total_already,
                " ".join(msgs),
            )
        st = (
            PatchStatus.FAILED_NOT_FOUND
            if rule.required
            else PatchStatus.SKIPPED_NOT_APPLICABLE
        )
        return RuleResult(
            rule.name, rule.title, st, 0, f"{rule.title}: no variant matched."
        )

    # Single-pattern rule
    st, sites, msg = _execute_pattern_spec(
        img,
        rule,
        rule.find,
        rule.write,
        rule.nop,
        rule.verify_patched,
        start,
        end,
        rule.title,
    )
    if st == PatchStatus.FAILED_NOT_FOUND and not rule.required:
        st = PatchStatus.SKIPPED_NOT_APPLICABLE
    return RuleResult(rule.name, rule.title, st, sites, msg)


def apply_popf_to_image(
    img: PEImage,
    spec: PopfSpec,
    options: dict[str, Any] | None = None,
    *,
    verbose: bool = True,
) -> PopfResult:
    """Applies all matching rules of `spec` to an open in-memory `PEImage`."""
    opts = options or {}
    result = PopfResult(popf_id=spec.id)

    if not _arch_matches(img, spec.arch):
        if verbose:
            print(
                f"[*] Notice: '{spec.id}' targets {spec.arch} "
                f"(binary machine 0x{img.machine:04X}). Skipping."
            )
        return result

    snapshot = bytes(img.data)
    try:
        for rule in spec.rules:
            rr = _execute_rule(img, spec, rule, opts)
            result.rule_results.append(rr)
            if verbose and rr.status != PatchStatus.SKIPPED_DISABLED and rr.message:
                if rr.status == PatchStatus.PATCHED:
                    print(f"[+] {rr.message}")
                elif rr.status == PatchStatus.ALREADY_PATCHED:
                    print(f"[*] Notice: {rr.message}")
                elif rr.status == PatchStatus.SKIPPED_NOT_APPLICABLE:
                    print(f"[-] Notice: {rr.message}")
                else:
                    print(f"[-] Warning: {rr.message}")
            if rr.status in (PatchStatus.FAILED_ERROR, PatchStatus.FAILED_NOT_FOUND):
                break
    except BaseException:
        img.data[:] = snapshot
        img.reload()
        raise

    if result.failed:
        img.data[:] = snapshot
        img.reload()

    return result


def apply_popf_batch_to_file(
    input_path: str,
    output_path: str | None,
    specs_and_options: list[tuple[PopfSpec, dict[str, Any]]],
    *,
    verbose: bool = True,
) -> bool:
    """
    Applies one or more `.popf` specs to `input_path` in a SINGLE PE load,
    write, and PE CheckSum recalculation pass.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Binary not found: {input_path}")
        return False

    out_path = output_path or input_path
    if verbose:
        names = ", ".join(s.id for s, _ in specs_and_options)
        print(f"[*] Reading binary ({names}): {input_path}")

    with PEImage.from_file(input_path) as img:
        all_results: list[tuple[PopfSpec, PopfResult]] = []
        for spec, opts in specs_and_options:
            res = apply_popf_to_image(img, spec, opts, verbose=verbose)
            all_results.append((spec, res))
            if res.failed:
                return False
            if (
                spec.require_any_match
                and res.patched_count == 0
                and res.already_patched_count == 0
            ):
                if spec.allow_skip or bool(opts.get("optional", False)):
                    if verbose:
                        print(
                            f"[*] Skipping '{spec.id}' (not applicable to this Windows version)."
                        )
                    return True
                print(
                    f"[-] Error: No target sites matched for '{spec.id}' in {input_path}."
                )
                return False

        modified_data = img.data

    with open(out_path, "wb") as f:
        f.write(modified_data)

    if verbose:
        print(f"[+] Written patched binary to: {out_path}")

    strict = any(s.strict_checksum for s, _ in specs_and_options)
    if not fix_pe_checksum(out_path):
        if strict:
            print("[-] Error: Failed to recalculate PE Checksum.")
            return False
        print("[-] Warning: Failed to recalculate PE Checksum.")
    elif verbose:
        print("[+] Recalculated and updated PE Checksum successfully.")

    return True


def make_popf_handler(spec: PopfSpec):
    """Wraps a `PopfSpec` as a callable compatible with `PATCHER_REGISTRY`."""

    def handler(input_path: str, output_path: str | None = None, **options) -> bool:
        return apply_popf_batch_to_file(input_path, output_path, [(spec, options)])

    handler.__popf_spec__ = spec
    return handler


def load_all_popf_handlers(patches_dir: str | Path) -> dict[str, Any]:
    """Loads all `.popf` specs under `patches_dir` and returns registry callables."""
    specs = discover_popf_files(patches_dir)
    handlers: dict[str, Any] = {}
    for spec in specs.values():
        fn = make_popf_handler(spec)
        handlers[spec.id] = fn
        if spec.legacy_name:
            handlers[spec.legacy_name] = fn
    return handlers
