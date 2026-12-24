"""Legacy-CPU support helpers (PREFETCHW, CMPXCHG16B, LAHF/SAHF, POPCNT, CET, ...).

These passes require Capstone for x86-64 instruction-boundary verification and
feature-gate discovery, and live behind the ``op = "..."`` hooks used by the
declarative ``patches/ntoskrnl/*.popf`` and ``patches/winload/*.popf`` specs.
All machine code is assembled from ``patches/asm/*.s`` and supplied through
``params``.

By default, emulation workarounds are installed behind the boot-time runtime
CPUID dispatcher (``patches/asm/cpuid_patch_dispatcher_x64.s``), so CPUs that
natively support an instruction (for example AMD K10 for PREFETCHW, CMPXCHG16B,
LAHF/SAHF, and POPCNT) automatically disable those workarounds at boot and run
native instructions with zero emulation overhead.
"""

from __future__ import annotations

import struct
from typing import Any

from . import legacy_native, symbols
from .fixups import apply_cave_fixups
from .install_guard import backed_range, dispatcher_entrypoints, transactional_install
from .legacy_native import (
    MISSING_AMD_SVM,
    MISSING_CET,
    MISSING_CX16,
    MISSING_LAHF,
    MISSING_POPCNT,
    MISSING_PREFETCHW,
    MISSING_RDRAND,
    MISSING_SSE41,
    MISSING_SSE42,
    MISSING_SSSE3,
    MISSING_XSAVE,
    RuntimePatchTable,
)
from .pattern import parse_byte_block
from .pe_image import IMAGE_SCN_MEM_EXECUTE, PEImage, align_up

IMAGE_SCN_MEM_WRITE = 0x80000000
CX16_MAGIC = b"WINPOPBIT_CX16!"
LEGACY24_MAGIC = b"WINPOPBIT_L24!"
PREFETCHW_RT_MAGIC = b"WPB_PW_RT!"
LEGACY_CPU_RT_MAGIC = b"WPB_LCPU_RT!"
TIMER_MODES = ("hpet", "apic", "apic-nohlt", "8254", "none")
PREFETCHW_MODES = ("auto", "force", "none")

BUGCHECK_5D = b"\xb9\x5d\x00\x00\x00"

CET_OPCODES = (
    bytes.fromhex("f30f01e8"),  # setssbsy
    bytes.fromhex("f30f01ea"),  # saveprevssp
    bytes.fromhex("f30f0128"),  # rstorssp
    bytes.fromhex("f30f0129"),  # rstorssp (variant encoding)
    bytes.fromhex("f3410f0128"),  # rstorssp (r8)
    bytes.fromhex("f3410f0129"),  # rstorssp (r8, variant)
    bytes.fromhex("f3480f1eca"),  # rdsspq rdx
    bytes.fromhex("f3480f1ec8"),  # rdsspq rax
    bytes.fromhex("f3480f1ec9"),  # rdsspq rcx
    bytes.fromhex("f3480faee8"),  # incsspq rax
    bytes.fromhex("f30faee8"),  # incsspq eax
    bytes.fromhex("0f01cb"),  # stac
    bytes.fromhex("0f01ca"),  # clac
)

BAD_SECTIONS = {
    "POOLCODE",
    "INIT",
    "INITKDBG",
    "INITDATA",
    "PAGEVRFB",
    "KVASCODE",
    "PAGEVRFY",
    "PAGEBGFX",
}

REGS = [
    "rax",
    "rcx",
    "rdx",
    "rbx",
    "rsp",
    "rbp",
    "rsi",
    "rdi",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
]

FORMS = {
    ("rdi", 0): "rdi",
    ("rdi", 0x20): "rdi20",
    ("rsi", 0): "rsi",
    ("r8", 0): "r8",
    ("r8", 0x10): "r8d10",
    ("r8", 0x20): "r8d20",
    ("r8", 0x100): "r8d100",
    ("r8", 0x150): "r8d150",
    ("r8", 0x160): "r8d160",
    ("r14", 0x20): "r14d20",
    ("r9", 0x20): "r9d20",
    ("r10", 0): "r10",
    ("r11", 0): "r11",
    ("r14", 0): "r14",
    ("r15", 0): "r15",
}

SITE_LEN = {
    "r8": 5,
    "rdi": 5,
    "rsi": 5,
    "r10": 5,
    "r11": 5,
    "r14": 5,
    "r15": 5,
    "rdi20": 6,
    "r8d10": 6,
    "r8d20": 6,
    "r9d20": 6,
    "r8d100": 9,
    "r8d150": 9,
    "r8d160": 9,
    "r14d20": 6,
}

FORM_TO_EXPORT = {
    "rdi": "rdi",
    "rsi": "rsi",
    "r8": "r8",
    "r10": "r10",
    "r11": "r11",
    "r14": "r14",
    "r15": "r15",
    "rdi20": "rdi_20",
    "r9d20": "r9_20",
    "r8d10": "r8_10",
    "r8d20": "r8_20",
    "r8d100": "r8_100",
    "r8d150": "r8_150",
    "r8d160": "r8_160",
    "r14d20": "r14_20",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _opt_bool(options: dict[str, Any], name: str, default: bool) -> bool:
    val = options.get(name, default)
    if isinstance(val, str):
        return val.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(val)


def _opt_int(
    options: dict[str, Any], name: str, default: int | None = None
) -> int | None:
    if name not in options:
        return default
    val = options[name]
    if isinstance(val, int):
        return val
    return int(str(val).strip(), 0)


def _parse_int_list(value: Any) -> list[int]:
    if value is None:
        return []
    if isinstance(value, int):
        return [value]
    if isinstance(value, (list, tuple)):
        return [int(v, 0) if isinstance(v, str) else int(v) for v in value]
    text = str(value)
    for sep in (",", ";", " "):
        text = text.replace(sep, " ")
    return [int(tok, 0) for tok in text.split() if tok]


def normalize_prefetchw_mode(options: dict[str, Any], default: str = "auto") -> str:
    raw = options.get("prefetchw", options.get("mode", default))
    if isinstance(raw, bool):
        return "auto" if raw else "none"
    val = str(raw).strip().lower().replace("_", "-")
    if val in ("true", "yes", "on", "1", "runtime", "cpuid", "auto"):
        return "auto"
    if val in ("force", "static", "always"):
        return "force"
    if val in ("false", "no", "off", "0", "none", "skip", "disabled"):
        return "none"
    return val


def _sections(img: PEImage) -> list[dict[str, Any]]:
    out = []
    for s in img.sections:
        out.append(
            {
                "name": s.Name.rstrip(b"\x00").decode("latin1"),
                "va": s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "raw": s.PointerToRawData,
                "rawsize": s.SizeOfRawData,
                "chars": s.Characteristics,
            }
        )
    out.sort(key=lambda x: x["va"])
    return out


def _rva_to_off(secs: list[dict[str, Any]], rva: int) -> int | None:
    for s in secs:
        if s["rawsize"] and s["va"] <= rva < s["va"] + s["rawsize"]:
            return s["raw"] + (rva - s["va"])
    return None


def _section_for_rva(secs: list[dict[str, Any]], rva: int) -> dict[str, Any] | None:
    for s in secs:
        if s["rawsize"] and s["va"] <= rva < s["va"] + s["rawsize"]:
            return s
    return None


def _exec_sections(secs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        s
        for s in secs
        if (s["chars"] & IMAGE_SCN_MEM_EXECUTE)
        and s["rawsize"]
        and s["name"] not in (".udshim", ".wpop", ".p4c")
    ]


def _nonpaged_exec_cave(
    img: PEImage, needed: int, section_name: bytes = b".wpop"
) -> tuple[Any, int, int, str] | None:
    """Only reuse a `.text` tail cave (non-pageable); otherwise append a non-paged section."""
    found = img.find_exec_cave(
        needed,
        padding_bytes=(0x00, 0xCC, 0x90),
        section_priority=lambda name: 0 if name == ".text" else 10,
    )
    if found is not None and found[3] == ".text":
        return found
    return img.append_exec_section(needed, section_name=section_name)


def install_runtime_cpuid_dispatcher(
    img: PEImage,
    table: RuntimePatchTable,
    params: dict[str, Any],
    *,
    marker: bytes = b"",
    section_name: bytes = b".wpop",
) -> tuple[int, str] | tuple[None, str]:
    """Installs `cpuid_patch_dispatcher_x64.s` + serialized `table` at AddressOfEntryPoint."""
    if "dispatcher_payload" not in params:
        return (
            None,
            "Missing required param 'dispatcher_payload' for runtime CPUID gating.",
        )
    dispatcher = bytearray(parse_byte_block(params["dispatcher_payload"]))
    dispatcher_fixups = list(params.get("dispatcher_fixups", []))
    table_rel_off = align_up(len(dispatcher), 4)
    dummy_table = table.serialize(0)
    total = table_rel_off + len(dummy_table) + len(marker)

    cave = _nonpaged_exec_cave(img, total, section_name=section_name)
    if cave is None:
        return (
            None,
            f"No executable cave available for {total}-byte CPUID dispatcher.",
        )

    sec, cave_file_off, cave_rva, sec_name = cave
    table_rva = cave_rva + table_rel_off
    orig_ep = img.entrypoint_rva()

    err = apply_cave_fixups(
        dispatcher,
        cave_rva,
        dispatcher_fixups,
        {"@table": table_rva, "@orig_ep": orig_ep},
        img,
    )
    if err:
        return (None, f"Runtime CPUID dispatcher fixup failed: {err}")

    table_bytes = table.serialize(cave_rva)
    combined = bytearray(total)
    combined[0 : len(dispatcher)] = dispatcher
    combined[table_rel_off : table_rel_off + len(table_bytes)] = table_bytes
    if marker:
        combined[
            table_rel_off + len(table_bytes) : table_rel_off
            + len(table_bytes)
            + len(marker)
        ] = marker

    img.write_cave(sec, cave_file_off, bytes(combined))
    img.set_entrypoint_rva(cave_rva)
    return (cave_rva, sec_name)


# ---------------------------------------------------------------------------
# Capstone-verified PREFETCHW discovery & neutralisation
# ---------------------------------------------------------------------------
def find_verified_prefetchw_rvas(img: PEImage, params=None) -> tuple[list[int], int]:
    """Returns `(verified_0f0d_rvas, total_raw_candidates)` using Capstone recursive disassembly.

    Capstone is required. Handles both bare `0F 0D /1` and REX-prefixed
    `4x 0F 0D /1` (`prefetchw [r8..r15]`) instructions by inspecting decoded
    instruction mnemonics and locating the exact `0F 0D` byte offset within each
    decoded instruction.
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM

    secs = _sections(img)
    data = bytes(img.data)

    # Count raw candidates for diagnostic reporting
    raw_count = 0
    for s in _exec_sections(secs):
        blob = data[s["raw"] : s["raw"] + s["rawsize"]]
        i = 0
        while True:
            j = blob.find(b"\x0f\x0d", i)
            if j < 0:
                break
            i = j + 1
            if j + 2 >= len(blob):
                break
            modrm = blob[j + 2]
            if ((modrm >> 3) & 7) == 1 and (modrm >> 6) != 3:
                raw_count += 1

    if raw_count == 0:
        return [], 0

    visited = bytearray(len(data))
    verified_rvas: set[int] = set()

    entries = {img.entrypoint_rva()}
    if params:
        entries.update(dispatcher_entrypoints(img, params))
    entries.update(img.exports().values())
    entries.update(r[0] for r in img.pdata_ranges())

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    work = list(entries)
    while work:
        start = work.pop()
        off = _rva_to_off(secs, start)
        if off is None or visited[off]:
            continue
        sec = _section_for_rva(secs, start)
        if sec is None or not (sec["chars"] & IMAGE_SCN_MEM_EXECUTE):
            continue
        if sec["name"] in (".udshim", ".wpop", ".p4c"):
            continue
        visited[off] = 1

        rng = img.find_pdata_func(start)
        end_rva = min(rng[1], start + 0x2000) if rng else start + 0x2000
        end_rva = min(end_rva, sec["va"] + sec["rawsize"])
        if end_rva <= start:
            continue

        blob = data[off : off + (end_rva - start)]
        for insn in md.disasm(blob, start):
            mn = insn.mnemonic
            if mn == "prefetchw":
                raw = bytes(insn.bytes)
                rel_idx = raw.find(b"\x0f\x0d")
                if rel_idx >= 0 and rel_idx + 2 < len(raw):
                    modrm = raw[rel_idx + 2]
                    if ((modrm >> 3) & 7) == 1 and (modrm >> 6) != 3:
                        verified_rvas.add(insn.address + rel_idx)
            if mn in ("ret", "int3", "ud2", "hlt", "iret", "iretq"):
                break
            if mn.startswith("j"):
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    work.append(insn.operands[0].imm)
                if mn == "jmp":
                    break
            elif mn == "call" and insn.operands and insn.operands[0].type == X86_OP_IMM:
                work.append(insn.operands[0].imm)

    return sorted(verified_rvas), raw_count


def neutralize_prefetchw(
    img: PEImage,
    params: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Neutralise verified PREFETCHW instructions.

    Modes (via `-O prefetchw=...` or `-O mode=...`):
      - `auto`  (default): installs the boot-time runtime CPUID dispatcher so
        CPUs with native PREFETCHW (`CPUID.80000001h:ECX[8] == 1`, e.g. AMD K10)
        execute native PREFETCHW with zero rewrites, while CPUs lacking it
        rewrite all verified sites to `0F 1F /0` at entry point.
      - `force`: rewrites all verified PREFETCHW sites statically to `0F 1F /0`.
      - `none`:  skips the PREFETCHW pass completely.
    """
    params = params or {}
    options = options or {}

    if not img.is_x64:
        return ("skipped", "PREFETCHW neutralisation is only implemented for x64.")

    mode = normalize_prefetchw_mode(
        options, default=str(params.get("default_mode", "auto"))
    )
    if mode not in PREFETCHW_MODES:
        return (
            "error",
            f"Unknown prefetchw mode '{mode}' (expected auto, force, or none).",
        )
    if mode == "none":
        return ("skipped", "PREFETCHW pass disabled (prefetchw=none).")

    if mode == "auto" and PREFETCHW_RT_MAGIC in img.data:
        return (
            "already_patched",
            "Runtime CPUID-gated PREFETCHW dispatcher is already installed.",
        )

    try:
        verified, raw_count = find_verified_prefetchw_rvas(img, params)
    except ImportError:
        return (
            "error",
            "Capstone is required for verified PREFETCHW analysis (`pip install capstone`).",
        )

    if raw_count == 0:
        return ("not_found", "No PREFETCHW (0F 0D /1) candidate was found.")
    if not verified:
        return (
            "error",
            f"No verifiable PREFETCHW instruction remains ({raw_count} byte candidate(s) were data/mid-instruction).",
        )

    skipped_note = (
        f" ({raw_count - len(verified)} data/mid-instruction candidate(s) skipped)"
    )

    if mode == "auto":
        table = RuntimePatchTable()
        table.add_prefetchw_rvas(MISSING_PREFETCHW, verified)
        cave_rva, info = install_runtime_cpuid_dispatcher(
            img,
            table,
            params,
            marker=PREFETCHW_RT_MAGIC,
            section_name=b".wpop",
        )
        if cave_rva is None:
            return ("error", info)
        return (
            "patched",
            f"Installed runtime CPUID-gated PREFETCHW dispatcher in {info} @ RVA 0x{cave_rva:X} "
            f"covering {len(verified)} verified site(s){skipped_note} "
            "(disabled automatically when CPUID.80000001h:ECX[8] == 1).",
        )

    secs = _sections(img)
    patched = 0
    for rva in verified:
        off = _rva_to_off(secs, rva)
        if off is None:
            continue
        modrm = img.data[off + 2]
        img.data[off + 1] = 0x1F
        img.data[off + 2] = modrm & 0xC7
        patched += 1
    if not patched:
        return ("not_found", "No PREFETCHW candidates were patched.")
    return (
        "patched",
        f"Statically neutralised {patched} verified PREFETCHW site(s){skipped_note}.",
    )


# ---------------------------------------------------------------------------
# KiSetFeatureBits bugcheck-gate discovery (Capstone required)
# ---------------------------------------------------------------------------
def _find_5d_blocks(secs: list[dict[str, Any]], data: bytes) -> list[int]:
    out = []
    for s in _exec_sections(secs):
        blob = data[s["raw"] : s["raw"] + s["rawsize"]]
        i = 0
        while True:
            j = blob.find(BUGCHECK_5D, i)
            if j < 0:
                break
            out.append(s["va"] + j)
            i = j + 1
    return out


def _linear_reaches(
    secs: list[dict[str, Any]], data: bytes, start: int, goal: int, limit: int = 0x400
) -> bool:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    off = _rva_to_off(secs, start)
    if off is None:
        return False
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    addr = start
    for insn in md.disasm(data[off : off + limit], start):
        if insn.address == goal:
            return True
        addr = insn.address + insn.size
        if insn.mnemonic in ("ret", "int3", "ud2", "hlt"):
            return addr == goal
    return addr == goal


def _is_call_result_branch(secs: list[dict[str, Any]], data: bytes, addr: int) -> bool:
    off = _rva_to_off(secs, addr)
    if off is None or off < 2:
        return False
    return data[off - 2 : off] in (b"\x84\xc0", b"\x85\xc0")


def _inside_cold_block(addr: int, block: int, span: int = 0x200) -> bool:
    return block <= addr < block + span


def _find_bugcheck_branches(
    secs: list[dict[str, Any]],
    data: bytes,
    func_start: int,
    func_end: int,
) -> list[int]:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM

    blocks = _find_5d_blocks(secs, data)
    if not blocks:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    off = _rva_to_off(secs, func_start)
    if off is None:
        return []
    gates = []
    prev = None
    for insn in md.disasm(data[off : off + (func_end - func_start)], func_start):
        if (
            prev is not None
            and prev.mnemonic == "call"
            and insn.mnemonic.startswith("j")
        ):
            prev = insn
            continue
        if not insn.mnemonic.startswith("j") or not insn.operands:
            prev = insn
            continue
        if insn.operands[0].type != X86_OP_IMM:
            prev = insn
            continue
        target = insn.operands[0].imm
        for blk in blocks:
            if not (blk - 0x80 <= target <= blk + 0x10):
                continue
            if target > blk or (blk - target) > 0x30:
                continue
            if target <= insn.address < blk:
                continue
            if blk - 0x40 <= insn.address < blk:
                continue
            if target == blk or _linear_reaches(secs, data, target, blk):
                if _inside_cold_block(insn.address, blk):
                    break
                if _is_call_result_branch(secs, data, insn.address):
                    break
                gates.append(insn.address)
                break
        prev = insn
    return gates


def discover_kernel_layout(
    img: PEImage, syms: dict[str, int], *, verbose: bool = False
) -> dict[str, Any]:
    """Returns ``{'handler': rva|None, 'func': rva|None, 'gates': [...]}``."""
    handler = syms.get("KiInvalidOpcodeFault")
    func = syms.get("KiSetFeatureBits")
    gates: list[int] = []
    if func is not None:
        secs = _sections(img)
        data = bytes(img.data)
        rng = img.find_pdata_func(func)
        if rng is not None:
            end = rng[1]
        else:
            later = sorted(v for v in syms.values() if v > func)
            end = later[0] if later else func + 0x2000
        gates = _find_bugcheck_branches(secs, data, func, end)
    if verbose:
        print(
            "[*] symbols: handler=0x%X KiSetFeatureBits=0x%X gates=%d"
            % (handler or 0, func or 0, len(gates))
        )
    return {"handler": handler, "func": func, "gates": gates}


def patch_feature_gates(
    img: PEImage,
    syms: dict[str, int],
    options: dict[str, Any],
) -> tuple[str, str]:
    use_symbols = _opt_bool(options, "use_symbol_gates", True)
    signature_gates = _opt_bool(options, "signature_gates", False)
    gates = _parse_int_list(options.get("gates"))
    func = syms.get("KiSetFeatureBits")

    if not gates and use_symbols:
        try:
            layout = discover_kernel_layout(img, syms)
        except ImportError:
            return (
                "error",
                "Capstone is required for KiSetFeatureBits gate discovery (`pip install capstone`).",
            )
        gates = layout["gates"]
        func = layout["func"]
    if not gates:
        return (
            "not_found",
            "No feature-gate branch was discovered (or supplied via gates=...).",
        )

    if not signature_gates and func is not None:
        kept = [g for g in gates if abs(g - func) <= 0x800]
        if len(kept) != len(gates):
            print(
                "    [*] keeping %d KiSetProcessorSignature gate(s)"
                % (len(gates) - len(kept))
            )
        gates = kept

    secs = _sections(img)
    patched = 0
    already = 0
    skipped = 0
    for gate in gates:
        off = _rva_to_off(secs, gate)
        if off is None:
            skipped += 1
            continue
        if img.data[off : off + 6] == b"\x90" * 6:
            already += 1
            continue
        if img.data[off] != 0x0F or not (0x80 <= img.data[off + 1] <= 0x8F):
            skipped += 1
            continue
        img.data[off : off + 6] = b"\x90" * 6
        patched += 1

    msg = f"Feature gates: {patched} NOPed, {already} already NOPed, {skipped} skipped."
    if patched:
        return ("patched", msg)
    if already:
        return ("already_patched", msg)
    return ("not_found", msg)


# ---------------------------------------------------------------------------
# Non-CX16 legacy CPU feature patches (runtime CPUID-gated by default)
# ---------------------------------------------------------------------------
def _ret_zero() -> bytes:
    return bytes.fromhex("33c0c3")  # xor eax,eax ; ret


def _ret_one() -> bytes:
    return bytes.fromhex("b001c3")  # mov al,1 ; ret


def _collect_symbol_patch(
    img: PEImage,
    secs: list[dict[str, Any]],
    syms: dict[str, int],
    name: str,
    payload: bytes,
    mask: int,
    runtime_table: RuntimePatchTable | None,
    *,
    pad_to: int | None = 5,
) -> str:
    rva = syms.get(name)
    if rva is None:
        return "missing"
    off = _rva_to_off(secs, rva)
    if off is None:
        return "missing"
    target = bytearray(payload)
    if pad_to is not None and len(target) < pad_to:
        target.extend(b"\x90" * (pad_to - len(target)))
    if runtime_table is not None:
        runtime_table.add_write(mask, rva, bytes(target))
        return "patched"
    if bytes(img.data[off : off + len(target)]) == bytes(target):
        return "already"
    img.data[off : off + len(target)] = target
    return "patched"


def _patch_cet_wrmsr(
    img: PEImage,
    secs: list[dict[str, Any]],
    runtime_table: RuntimePatchTable | None,
) -> tuple[int, int, list[int]]:
    pat = bytes.fromhex("b9a2060000")  # mov ecx, 0x6A2
    patched = 0
    already = 0
    sites = []
    for s in _exec_sections(secs):
        blob = bytes(img.data[s["raw"] : s["raw"] + s["rawsize"]])
        i = 0
        while True:
            j = blob.find(pat, i)
            if j < 0:
                break
            i = j + 1
            if blob[j + 5 : j + 7] != b"\x0f\x30":  # wrmsr
                continue
            off = s["raw"] + j
            rva = s["va"] + j
            if runtime_table is not None:
                runtime_table.add_write(MISSING_CET, rva, b"\x90" * 7)
                sites.append(rva)
                patched += 1
            elif img.data[off : off + 7] == b"\x90" * 7:
                already += 1
            else:
                img.data[off : off + 7] = b"\x90" * 7
                sites.append(rva)
                patched += 1
    return patched, already, sites


def _instruction_starts_in_range(
    secs: list[dict[str, Any]], data: bytes, begin: int, end: int
) -> set[int]:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    off = _rva_to_off(secs, begin)
    if off is None:
        return set()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return {insn.address for insn in md.disasm(data[off : off + (end - begin)], begin)}


def _patch_cet_instructions(
    img: PEImage,
    secs: list[dict[str, Any]],
    syms: dict[str, int],
    runtime_table: RuntimePatchTable | None,
    extra_anchors: list[int] | None = None,
) -> tuple[int, int]:
    """NOP CET instructions inside KiInvalidOpcodeFault (and given anchors)."""
    anchors = [syms.get("KiInvalidOpcodeFault")]
    anchors.extend(extra_anchors or [])
    anchors = [a for a in anchors if a is not None]
    if not anchors:
        return 0, 0

    all_ranges = img.pdata_ranges()
    ranges = []
    for a in anchors:
        hit = [r for r in all_ranges if r[0] <= a < r[1]]
        ranges.extend(hit if hit else [(a, a + 0x400)])

    starts: dict[tuple[int, int], set[int]] = {}
    data = bytes(img.data)
    patched = 0
    already = 0
    for s in _exec_sections(secs):
        blob = bytes(img.data[s["raw"] : s["raw"] + s["rawsize"]])
        for op in CET_OPCODES:
            i = 0
            while True:
                j = blob.find(op, i)
                if j < 0:
                    break
                i = j + 1
                rva = s["va"] + j
                owner = next((r for r in ranges if r[0] <= rva < r[1]), None)
                if owner is None:
                    continue
                if owner not in starts:
                    starts[owner] = _instruction_starts_in_range(secs, data, *owner)
                if rva not in starts[owner]:
                    continue
                off = s["raw"] + j
                if runtime_table is not None:
                    runtime_table.add_write(MISSING_CET, rva, b"\x90" * len(op))
                    patched += 1
                elif img.data[off : off + len(op)] == b"\x90" * len(op):
                    already += 1
                else:
                    img.data[off : off + len(op)] = b"\x90" * len(op)
                    patched += 1
    return patched, already


def _patch_rdrand(
    img: PEImage,
    secs: list[dict[str, Any]],
    runtime_table: RuntimePatchTable | None,
) -> tuple[int, int]:
    pat = bytes.fromhex("33c9bf010000000fc7f2")  # xor ecx,ecx; mov edi,1; rdrand edx
    patched = 0
    already = 0
    for s in _exec_sections(secs):
        blob = bytes(img.data[s["raw"] : s["raw"] + s["rawsize"]])
        i = 0
        while True:
            j = blob.find(pat, i)
            if j < 0:
                break
            i = j + 1
            if j < 2:
                continue
            off = s["raw"] + j - 2
            rva = s["va"] + j - 2
            if img.data[off] == 0xEB:
                already += 1
            elif img.data[off] == 0x73 and img.data[off + 1] < 0x80:
                if runtime_table is not None:
                    runtime_table.add_write(MISSING_RDRAND, rva, b"\xeb")
                else:
                    img.data[off] = 0xEB
                patched += 1
    return patched, already


def patch_cpu_features(
    img: PEImage,
    syms: dict[str, int],
    params: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> tuple[str, str]:
    params = params or {}
    options = options or {}

    if "xsave_stub" in options and "patch_xsave" not in options:
        options = {**options, "patch_xsave": options["xsave_stub"]}
    if "kva_enable_stub" in options and "patch_kva_shadow" not in options:
        options = {**options, "patch_kva_shadow": options["kva_enable_stub"]}

    runtime_cpuid = _opt_bool(options, "runtime_cpuid", True)
    if runtime_cpuid and LEGACY_CPU_RT_MAGIC in img.data:
        return (
            "already_patched",
            "Runtime CPUID-gated legacy CPU feature dispatcher is already installed.",
        )

    runtime_table = RuntimePatchTable() if runtime_cpuid else None
    secs = _sections(img)
    parts = []
    patched = 0
    already = 0
    missing = []

    if _opt_bool(options, "patch_xsave", True):
        st = _collect_symbol_patch(
            img,
            secs,
            syms,
            "KiInitializeXSave",
            _ret_zero(),
            MISSING_XSAVE,
            runtime_table,
        )
        parts.append(f"xsave={st}")
        patched += st == "patched"
        already += st == "already"
        if st == "missing":
            missing.append("xsave")

    if _opt_bool(options, "patch_shadow_stacks", True):
        st = _collect_symbol_patch(
            img,
            secs,
            syms,
            "KiInitializeKernelShadowStacks",
            _ret_zero(),
            MISSING_CET,
            runtime_table,
            pad_to=None,
        )
        parts.append(f"shadow_stacks={st}")
        patched += st == "patched"
        already += st == "already"
        if st == "missing":
            missing.append("shadow_stacks")

    if _opt_bool(options, "patch_kva_shadow", True):
        kva_mask = MISSING_CX16 | MISSING_LAHF | MISSING_PREFETCHW
        st = _collect_symbol_patch(
            img,
            secs,
            syms,
            "KiIsKvaShadowDisabled",
            _ret_one(),
            kva_mask,
            runtime_table,
            pad_to=11,
        )
        parts.append(f"kva_shadow={st}")
        patched += st == "patched"
        already += st == "already"
        if st == "missing":
            missing.append("kva_shadow")

    if _opt_bool(options, "patch_cet", True):
        try:
            wp, wa, sites = _patch_cet_wrmsr(img, secs, runtime_table)
            ip, ia = _patch_cet_instructions(
                img, secs, syms, runtime_table, extra_anchors=sites
            )
        except ImportError:
            return (
                "error",
                "Capstone is required for CET instruction verification (`pip install capstone`).",
            )
        parts.append(f"cet_wrmsr={wp}+{wa}")
        parts.append(f"cet_insns={ip}+{ia}")
        patched += wp + ip
        already += wa + ia

    if _opt_bool(options, "patch_rdrand", True):
        rp, ra = _patch_rdrand(img, secs, runtime_table)
        parts.append(f"rdrand={rp}+{ra}")
        patched += rp
        already += ra

    if runtime_table is not None and not runtime_table.is_empty:
        cave_rva, info = install_runtime_cpuid_dispatcher(
            img,
            runtime_table,
            params,
            marker=LEGACY_CPU_RT_MAGIC,
            section_name=b".wpop",
        )
        if cave_rva is None:
            return ("error", info)
        parts.append(f"cpuid_dispatcher={info}@0x{cave_rva:X}")

    msg = "Legacy CPU features: " + ", ".join(parts)
    if patched:
        return ("patched", msg)
    if already:
        return ("already_patched", msg)
    if missing:
        return (
            "error",
            msg
            + " (missing PDB symbols; ensure internet/local PDB cache is available)",
        )
    return ("not_found", msg)


# ---------------------------------------------------------------------------
# CMPXCHG16B / LAHF emulation (Win10 x64 / Win11 21H2..23H2)
# ---------------------------------------------------------------------------
def _find_lock_slot(img: PEImage, secs: list[dict[str, Any]]) -> int | None:
    best = None
    for s in secs:
        if not (s["chars"] & IMAGE_SCN_MEM_WRITE) or s["name"] in BAD_SECTIONS:
            continue
        if s["name"].startswith("PAGE"):
            continue
        end = s["va"] + s["vsize"]
        page_end = (end + 0xFFF) & ~0xFFF
        slot = (end + 15) & ~0xF
        if page_end - slot < 32:
            continue
        if best is None or s["vsize"] > best[1]:
            best = (slot, s["vsize"], s["name"])
    return best[0] if best else None


def _scan_cx16_sites(
    img: PEImage, secs: list[dict[str, Any]], anchors=()
) -> list[dict[str, Any]]:
    """Discover reached CX16 instructions; never redirect matching data bytes."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM

    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    work = [img.entrypoint_rva(), *img.exports().values(), *anchors]
    work.extend(begin for begin, _ in img.pdata_ranges())
    # One byte per file offset bounds workspace by the validated input size.
    # A fixed instruction-count ceiling rejects real kernels with >1M reached
    # instructions even though their file-backed traversal is finite.
    visited, sites = bytearray(len(img.data)), {}
    while work:
        rva = work.pop()
        section = _section_for_rva(secs, rva)
        if not section or not section["chars"] & IMAGE_SCN_MEM_EXECUTE:
            continue
        if section["name"] in (".udshim", ".wpop", ".p4c", ".wprec"):
            continue
        offset = backed_range(img, rva, 1, executable=True)
        if visited[offset]:
            continue
        bounds = img.find_pdata_func(rva)
        end = min(
            bounds[1] if bounds else rva + 0x2000, section["va"] + section["rawsize"]
        )
        for insn in decoder.disasm(bytes(img.data[offset : offset + end - rva]), rva):
            instruction_offset = offset + insn.address - rva
            if visited[instruction_offset]:
                break
            visited[instruction_offset] = 1
            if "cmpxchg16b" in insn.mnemonic:
                operand = insn.operands[0]
                if operand.type != X86_OP_MEM or not bytes(insn.bytes).startswith(
                    b"\xf0"
                ):
                    raise ValueError("Unsupported CX16 operand/lock encoding")
                memory = operand.mem
                form = FORMS.get((insn.reg_name(memory.base), memory.disp))
                if (
                    memory.index
                    or memory.segment
                    or form not in SITE_LEN
                    or insn.size != SITE_LEN[form]
                ):
                    raise ValueError(
                        f"No CX16 thunk for instruction at 0x{insn.address:X}"
                    )
                sites[insn.address] = {
                    "rva": insn.address,
                    "form": form,
                    "len": insn.size,
                }
            mnemonic = insn.mnemonic
            if mnemonic in ("ret", "int3", "ud2", "hlt", "iret", "iretq"):
                break
            if mnemonic.startswith("j") or mnemonic == "call":
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    work.append(insn.operands[0].imm)
                if mnemonic == "jmp":
                    break
    return list(sites.values())


def _parse_sites_option(value: Any) -> list[dict[str, Any]]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        items = [str(x) for x in value]
    else:
        items = str(value).replace(" ", "").split(",")
    out = []
    for item in items:
        if not item:
            continue
        rva_s, form = item.split(":", 1)
        out.append({"rva": int(rva_s, 0), "form": form, "len": SITE_LEN[form]})
    return out


@transactional_install("cx16", CX16_MAGIC)
def patch_cx16_emulation(
    img: PEImage,
    syms: dict[str, int],
    params: dict[str, Any],
    options: dict[str, Any],
) -> tuple[str, str]:
    if LEGACY24_MAGIC in img.data:
        return (
            "error",
            "This kernel already has the ntoskrnl.legacy_24h2 bundle; do not "
            "combine ntoskrnl.cx16 with ntoskrnl.legacy_24h2.",
        )

    for key in ("shim_payload", "shim_exports", "tramp_payload", "lahf_payload"):
        if key not in params:
            return ("error", f"cx16 operation missing required param '{key}'")

    if not _opt_bool(options, "hook_ud", True):
        return ("error", "hook_ud=false cannot install a complete LAHF/SAHF route.")
    if any(
        options.get(key) for key in ("shim_blob", "tramp_blob", "lahf_blob", "lock_rva")
    ):
        return (
            "error",
            "Use .popf assembly and owned lock storage, not external blobs/pinned slots.",
        )
    runtime_cpuid = _opt_bool(options, "runtime_cpuid", True)
    handler_rva = _opt_int(options, "handler_rva")
    if handler_rva is None:
        handler_rva = syms.get("KiInvalidOpcodeFault")
    if handler_rva is None:
        try:
            handler_rva = legacy_native.find_ki_invalid_opcode_fault(
                legacy_native.PEImage(img.data), syms
            )
        except Exception:
            handler_rva = None
    if handler_rva is None:
        return (
            "error",
            "Cannot locate KiInvalidOpcodeFault; supply -O handler_rva=0x... "
            "or ensure a matching PDB is available.",
        )
    handler_back = _opt_int(options, "handler_back", handler_rva + 5)

    handler_offset = backed_range(img, handler_rva, 5, executable=True)
    if bytes(img.data[handler_offset : handler_offset + 5]) != bytes.fromhex(
        "4883ec0855"
    ):
        return ("error", "#UD prologue does not match the assembly fallback.")
    if handler_back != handler_rva + 5:
        return (
            "error",
            "handler_back must follow the verified five-byte #UD prologue.",
        )
    secs = _sections(img)
    try:
        sites = _scan_cx16_sites(
            img,
            secs,
            [handler_rva, *syms.values(), *dispatcher_entrypoints(img, params)],
        )
    except ImportError:
        return ("error", "Capstone is required for verified CX16 discovery.")
    requested = _parse_sites_option(options.get("sites"))
    if requested and {(s["rva"], s["form"]) for s in requested} != {
        (s["rva"], s["form"]) for s in sites
    }:
        return (
            "error",
            "Explicit CX16 sites must exactly match verified instructions and operands.",
        )
    lock = img.append_exec_section(
        16, section_name=b".p4lock", characteristics=0xC8000040
    )
    if lock is None:
        return ("error", "No room to reserve owned, nonpaged RW lock storage.")
    _, _, lock_rva, _ = lock

    shim = bytearray(parse_byte_block(params["shim_payload"]))
    shim_fixups = list(params.get("shim_fixups", []))
    shim_exports = dict(params["shim_exports"])
    for required_export in ("r10", "r11"):
        if required_export not in shim_exports:
            return ("error", f"CMPXCHG16B shim export '{required_export}' is missing.")
    tramp = bytearray(parse_byte_block(params["tramp_payload"]))
    tramp_fixups = list(params.get("tramp_fixups", []))
    lahf = bytearray(parse_byte_block(params["lahf_payload"]))

    for payload, fixups, required in (
        (tramp, tramp_fixups, {"@r10", "@r11", "@lahf", "@back"}),
        (shim, shim_fixups, {"@lock"}),
    ):
        if {fx["target"] for fx in fixups} != required or len(fixups) != len(required):
            return (
                "error",
                "Missing, duplicate or unexpected CX16/LAHF assembly link.",
            )
        for fixup in fixups:
            position = int(fixup["offset"])
            if (
                fixup.get("kind", "rel32") != "rel32"
                or not 0 <= position <= len(payload) - 4
            ):
                return ("error", "Invalid CX16/LAHF fixup bounds or kind.")
    if (
        not lahf
        or not tramp
        or any(not 0 <= int(value) < len(shim) for value in shim_exports.values())
    ):
        return ("error", "Empty assembly payload or invalid thunk export.")
    if CX16_MAGIC not in shim:
        return ("error", "Assembled CMPXCHG16B shim is missing its staleness marker.")

    shim_off = 0
    lahf_off = align_up(len(shim), 16)
    tramp_off = align_up(lahf_off + len(lahf), 16)
    total = tramp_off + len(tramp)

    cave = _nonpaged_exec_cave(img, total, b".p4c")
    if cave is None:
        return (
            "error",
            "No executable code cave and no room to append a .p4c section.",
        )
    sec, cave_file_off, cave_rva, section = cave
    shim_rva = cave_rva + shim_off
    lahf_rva = cave_rva + lahf_off
    tramp_rva = cave_rva + tramp_off

    sym_map = {
        "@lock": lock_rva,
        "@worker": shim_rva,
        "@r11": shim_rva + int(shim_exports["r11"]),
        "@r10": shim_rva + int(shim_exports["r10"]),
        "@lahf": lahf_rva,
        "@back": handler_back,
    }

    for payload, base, fixups, label in (
        (shim, shim_rva, shim_fixups, "shim"),
        (lahf, lahf_rva, [], "lahf"),
        (tramp, tramp_rva, tramp_fixups, "tramp"),
    ):
        err = apply_cave_fixups(payload, base, fixups, sym_map, img)
        if err:
            return ("error", f"cx16 {label} fixup failed: {err}")

    combined = bytearray(total)
    combined[shim_off : shim_off + len(shim)] = shim
    combined[lahf_off : lahf_off + len(lahf)] = lahf
    combined[tramp_off : tramp_off + len(tramp)] = tramp
    img.write_cave(sec, cave_file_off, bytes(combined))

    # Re-read sections after cave allocation
    secs = _sections(img)
    runtime_table = RuntimePatchTable() if runtime_cpuid else None

    patched_sites = 0
    skipped_sites = 0
    for site in sites:
        form = site.get("form")
        export_key = FORM_TO_EXPORT.get(form, form)
        if export_key not in shim_exports or form not in SITE_LEN:
            skipped_sites += 1
            continue
        site_rva = int(site["rva"])
        off = _rva_to_off(secs, site_rva)
        if off is None:
            skipped_sites += 1
            continue
        site_len = int(site.get("len", SITE_LEN[form]))
        rel = (shim_rva + int(shim_exports[export_key])) - (site_rva + 5)
        call_bytes = b"\xe8" + struct.pack("<i", rel) + b"\x90" * (site_len - 5)
        if runtime_table is not None:
            runtime_table.add_write(MISSING_CX16, site_rva, call_bytes)
        else:
            img.data[off : off + site_len] = call_bytes
        patched_sites += 1

    hooked = False
    if _opt_bool(options, "hook_ud", True):
        off = _rva_to_off(secs, handler_rva)
        if off is None:
            return ("error", f"#UD handler RVA 0x{handler_rva:X} is not mapped.")
        jmp_bytes = b"\xe9" + struct.pack("<i", tramp_rva - (handler_rva + 5))
        if runtime_table is not None:
            runtime_table.add_write(
                MISSING_CX16 | MISSING_LAHF | MISSING_PREFETCHW, handler_rva, jmp_bytes
            )
        else:
            img.data[off : off + 5] = jmp_bytes
        hooked = True

    img._install_guard_sites = [(handler_rva, 5)] + [
        (int(site["rva"]), int(site["len"])) for site in sites
    ]
    disp_note = ""
    if runtime_table is not None and not runtime_table.is_empty:
        disp_rva, disp_sec = install_runtime_cpuid_dispatcher(
            img, runtime_table, params, section_name=b".wpop"
        )
        if disp_rva is None:
            return ("error", disp_sec)
        disp_note = f"; runtime CPUID dispatcher in {disp_sec} @ 0x{disp_rva:X}"

    msg = (
        f"Installed CMPXCHG16B/LAHF emulation in {section} cave RVA "
        f"0x{cave_rva:X}: redirected {patched_sites} lock cmpxchg16b site(s), "
        f"skipped {skipped_sites}; #UD hook={'yes' if hooked else 'no'}{disp_note}."
    )
    return ("patched", msg)


# ---------------------------------------------------------------------------
# Timer / 8254 PIT patches and the unified Win11 24H2..27H2 legacy CPU bundle
# ---------------------------------------------------------------------------
def apply_timer_patches_op(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    mode = str(options.get("timer", params.get("default_timer", "hpet")))
    mode = mode.strip().lower().replace("_", "-")
    if mode not in TIMER_MODES:
        return ("error", f"Unknown timer mode '{mode}'.")
    if mode == "none":
        return ("skipped", "Timer patches disabled (timer=none).")
    if mode == "8254" and legacy_native.TIMER_8254_MAGIC in img.data:
        return ("already_patched", "8254 PIT restoration marker already present.")

    pe = legacy_native.PEImage(img.data)
    syms: dict[str, int] = {}
    if _opt_bool(options, "use_symbols", True):
        try:
            syms = symbols.resolve(img)
        except Exception:  # noqa: BLE001 - PDB is an optional accelerator
            syms = {}
    try:
        notes = legacy_native.apply_timer_patches(pe, mode, syms)
    except Exception as exc:  # noqa: BLE001
        return ("error", f"Timer patch failed: {exc}")
    finally:
        img.reload()

    changed = [n for n in notes if "[WARN]" not in n]
    if changed:
        return ("patched", "; ".join(notes))
    if notes:
        return ("not_found", "; ".join(notes))
    return ("not_found", "No timer patch was applied.")


@transactional_install("legacy24", LEGACY24_MAGIC)
def apply_legacy_24h2_op(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    if CX16_MAGIC in img.data:
        return (
            "error",
            "This kernel already has the ntoskrnl.cx16 emulation shim; do not "
            "combine ntoskrnl.cx16 with ntoskrnl.legacy_24h2.",
        )

    required = (
        "shim_payload",
        "ud24_payload",
        "popcnt_core_payload",
        "sse_cores_payload",
        "ud27_ext_payload",
    )
    missing_params = [key for key in required if key not in params]
    if missing_params:
        return (
            "error",
            "legacy_24h2 op missing payload(s): " + ", ".join(missing_params),
        )
    try:
        shim = parse_byte_block(params["shim_payload"])
        ud24 = parse_byte_block(params["ud24_payload"])
        popcnt_core = parse_byte_block(params["popcnt_core_payload"])
        sse_cores = parse_byte_block(params["sse_cores_payload"])
        ud27_ext = parse_byte_block(params["ud27_ext_payload"])
    except Exception as exc:  # noqa: BLE001
        return ("error", f"legacy_24h2 payload parse failed: {exc}")
    if not shim or not ud24 or not popcnt_core or not sse_cores or not ud27_ext:
        return ("error", "legacy_24h2 payloads must be non-empty.")

    pe_probe = legacy_native.PEImage(img.data)
    build = legacy_native.get_pe_build_number(pe_probe)
    enable_27h2 = _opt_bool(options, "enable_27h2", True)
    is_27h2 = build >= 29529
    if build and build < 26100:
        return (
            "skipped",
            f"Build {build} is not a Windows 11 24H2+ kernel; use "
            "ntoskrnl.cx16 for Windows 10 / 11 21H2-23H2 builds.",
        )
    if is_27h2 and not enable_27h2:
        return (
            "error",
            f"Build {build} is a Win11 27H2+ kernel; enable_27h2=true is required.",
        )

    pw_mode = normalize_prefetchw_mode(options, default="auto")
    if pw_mode not in PREFETCHW_MODES:
        return (
            "error",
            f"Unknown prefetchw mode '{pw_mode}' (expected auto, force, or none).",
        )

    timer = str(options.get("timer", "hpet")).strip().lower().replace("_", "-")
    if timer not in TIMER_MODES:
        return ("error", f"Unknown timer mode '{timer}'.")

    runtime_cpuid = _opt_bool(options, "runtime_cpuid", True)

    # Scan Capstone-verified PREFETCHW sites BEFORE allocating new caves.
    pw_rvas: list[int] = []
    pw_raw_count = 0
    if pw_mode != "none":
        try:
            pw_rvas, pw_raw_count = find_verified_prefetchw_rvas(img, params)
        except ImportError:
            return (
                "error",
                "Capstone is required for verified PREFETCHW analysis (`pip install capstone`).",
            )

    if pw_raw_count and not pw_rvas:
        return ("error", "PREFETCHW candidates exist but no instruction is verifiable.")

    pop_sites = legacy_native.scan_ring0_popcnt64(pe_probe)
    if not pop_sites:
        return (
            "not_found",
            "No Ring 0 64-bit POPCNT sites were found; not a 24H2+ kernel.",
        )

    raw_missing = options.get("missing")
    if raw_missing is None:
        feats = {"cx16", "lahf", "popcnt", "ssse3", "sse4.1"}
    else:
        feats = {x.strip().lower() for x in str(raw_missing).split(",") if x.strip()}
    cfg = {
        "cx16": "cx16" in feats,
        "lahf": ("lahf" in feats or "lahf_lm" in feats),
        "prefetchw": pw_mode != "none",
        "popcnt": ("popcnt" in feats or "sse4.2" in feats),
        "ssse3": ("ssse3" in feats) and is_27h2,
        "sse41": ("sse4.1" in feats or "sse41" in feats) and is_27h2,
    }

    handler = _opt_int(options, "handler_rva")
    if handler is None:
        handler = _opt_int(options, "ud_rva")

    syms: dict[str, int] = {}
    if _opt_bool(options, "use_symbols", True):
        try:
            syms = symbols.resolve(img)
        except Exception:  # noqa: BLE001 - PDB is an optional accelerator
            syms = {}

    runtime_table = RuntimePatchTable() if runtime_cpuid else None

    if pw_mode == "auto" and runtime_table is not None and pw_rvas:
        runtime_table.add_prefetchw_rvas(MISSING_PREFETCHW, pw_rvas)
    elif (
        pw_mode != "none" and pw_rvas and (pw_mode == "force" or runtime_table is None)
    ):
        secs = _sections(img)
        for rva in pw_rvas:
            off = _rva_to_off(secs, rva)
            if off is not None:
                img.data[off + 1] = 0x1F
                img.data[off + 2] &= 0xC7

    # Put the staleness marker after the 24H2 #UD handler (unreachable bytes).
    legacy_native.set_runtime_blobs(
        shim,
        ud24 + LEGACY24_MAGIC,
        popcnt_core,
        sse_cores + LEGACY24_MAGIC,
        ud27_ext,
    )
    pe = legacy_native.PEImage(img.data)
    try:
        res = legacy_native.patch_24h2_26h2_kernel(
            pe,
            pop_sites,
            timer,
            handler,
            cfg,
            syms,
            runtime_table=runtime_table,
            is_27h2=is_27h2,
        )
    except Exception as exc:  # noqa: BLE001
        img.reload()
        return ("error", f"Legacy 24H2 patch failed: {exc}")

    # Synchronize outer PEImage with any section additions/expansions performed by legacy_native
    img.reload()

    if LEGACY24_MAGIC not in img.data:
        return ("error", "Legacy 24H2 patch did not install its marker.")

    notes = list(res.get("extra", []))
    if pw_mode == "none":
        notes.append("PREFETCHW: skipped (prefetchw=none)")
    elif pw_rvas:
        notes.append(
            f"PREFETCHW ({pw_mode}): {len(pw_rvas)} verified site(s) "
            f"({pw_raw_count - len(pw_rvas)} data/mid-insn skipped)"
        )

    if runtime_table is not None and not runtime_table.is_empty:
        disp_rva, disp_sec = install_runtime_cpuid_dispatcher(
            img, runtime_table, params, section_name=b".wpop"
        )
        if disp_rva is None:
            return ("error", disp_sec)
        notes.append(
            f"Runtime CPUID dispatcher in {disp_sec} @ 0x{disp_rva:X} "
            f"(active_mask=0x{runtime_table.active_mask:04X}, "
            f"{runtime_table.write_count} patch records, "
            f"{runtime_table.prefetchw_count} PREFETCHW sites)"
        )

    if res.get("ki_ud_rva"):
        img._install_guard_sites = [(int(res["ki_ud_rva"]), 5)]
    msg = (
        f"Win11 24H2..27H2 legacy CPU bundle: {res.get('cx_patched', 0)} CX16 "
        f"site(s), {len(pop_sites)} POPCNT site(s), UD handler at "
        f"0x{res.get('ud_rva', 0):X}, #UD target 0x{res.get('ki_ud_rva', 0):X}"
    )
    if notes:
        msg += "; " + "; ".join(notes)
    return ("patched", msg)
