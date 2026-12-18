"""Legacy-CPU support helpers (PREFETCHW, CMPXCHG16B, LAHF/SAHF, CET, ...).

These passes need instruction-level analysis (Capstone) and PDB-derived
symbols, so they live behind the ``op = "..."`` hooks used by the declarative
``patches/ntoskrnl/*.popf`` and ``patches/winload/*.popf`` specs.  All machine
code is assembled from ``patches/asm/*.s`` and supplied through ``params``.
"""

from __future__ import annotations

import struct
from typing import Any

from .fixups import apply_cave_fixups
from .pattern import parse_byte_block
from .pe_image import IMAGE_SCN_MEM_EXECUTE, PEImage, align_up
from . import legacy_native
from . import symbols

IMAGE_SCN_MEM_WRITE = 0x80000000
CX16_MAGIC = b"WINPOPBIT_CX16!"
LEGACY24_MAGIC = b"WINPOPBIT_L24!"
TIMER_MODES = ("hpet", "apic", "apic-nohlt", "8254", "none")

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

# Old kernel_cx16 build safety lists.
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
        if (s["chars"] & IMAGE_SCN_MEM_EXECUTE) and s["rawsize"]
    ]


# ---------------------------------------------------------------------------
# PREFETCHW neutralisation
# ---------------------------------------------------------------------------
def _prefetch_candidates(secs: list[dict[str, Any]], data: bytes) -> list[int]:
    out = []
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
            # /1 == PREFETCHW, and it must be a memory operand (mod != 11b).
            if ((modrm >> 3) & 7) != 1 or (modrm >> 6) == 3:
                continue
            out.append(s["va"] + j)
    return out


def _instruction_boundaries(img: PEImage, secs: list[dict[str, Any]]) -> bytearray:
    """Marks every recursive-disassembly instruction start (by file offset).

    Unlike the old per-function 0x2000-byte window, this walks each ``.pdata``
    range once and still follows direct call/jump targets.  The returned
    bytearray is indexed by file offset and avoids holding millions of Python
    integers for large kernels.
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM

    data = bytes(img.data)
    decoded = bytearray(len(data))
    visited = bytearray(len(data))

    entries = {img.entrypoint_rva()}
    entries.update(img.exports().values())
    entries.update(r[0] for r in img.pdata_ranges())

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    work = list(entries)
    while work:
        start = work.pop()
        off = _rva_to_off(secs, start)
        if off is None:
            continue
        if decoded[off] or visited[off]:
            continue
        visited[off] = 1

        rng = img.find_pdata_func(start)
        end_rva = min(rng[1], start + 0x2000) if rng else start + 0x2000
        sec = _section_for_rva(secs, start)
        if sec is None:
            continue
        end_rva = min(end_rva, sec["va"] + sec["rawsize"])
        if end_rva <= start:
            continue
        blob = data[off : off + (end_rva - start)]
        for insn in md.disasm(blob, start):
            # The region lies inside one file-backed section, so mapping is linear.
            decoded[off + (insn.address - start)] = 1
            mn = insn.mnemonic
            if mn in ("ret", "int3", "ud2", "hlt", "iret", "iretq"):
                break
            if mn.startswith("j"):
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    work.append(insn.operands[0].imm)
                if mn == "jmp":
                    break
            elif mn == "call" and insn.operands and insn.operands[0].type == X86_OP_IMM:
                work.append(insn.operands[0].imm)
    return decoded


def _inside_call_jmp(secs: list[dict[str, Any]], data: bytes, rva: int) -> bool:
    for back in range(1, 5):
        off = _rva_to_off(secs, rva - back)
        if off is not None and data[off] in (0xE8, 0xE9):
            return True
    return False


def neutralize_prefetchw(
    img: PEImage,
    *,
    verify: bool = True,
    allow_heuristic_fallback: bool = False,
) -> tuple[str, str]:
    if not img.is_x64:
        return ("skipped", "PREFETCHW neutralisation is only implemented for x64.")
    secs = _sections(img)
    data = bytes(img.data)
    candidates = _prefetch_candidates(secs, data)
    if not candidates:
        return ("not_found", "No PREFETCHW (0F 0D /1) candidate was found.")

    verified: list[int]
    if verify:
        try:
            decoded = _instruction_boundaries(img, secs)
        except ImportError:
            return (
                "error",
                "Capstone is required to verify PREFETCHW candidates. "
                "Install capstone or pass -O verify_prefetchw=false to use the "
                "legacy heuristic explicitly.",
            )
        verified = []
        for rva in candidates:
            off = _rva_to_off(secs, rva)
            if off is not None and decoded[off]:
                verified.append(rva)
        if not verified:
            if not allow_heuristic_fallback:
                return (
                    "not_found",
                    "No verifiable PREFETCHW instruction remains "
                    f"({len(candidates)} byte candidate(s) were data/mid-instruction); "
                    "if the image is already patched this is expected. Use "
                    "-O verify_prefetchw=false explicitly for the legacy heuristic.",
                )
            verified = [
                rva
                for rva in candidates
                if not _inside_call_jmp(secs, data, rva)
            ]
            note = " (verified map empty; fell back to the legacy CALL/JMP heuristic)"
        else:
            note = (
                f" ({len(candidates) - len(verified)} candidate(s) skipped as "
                "data/mid-instruction)"
            )
    else:
        verified = [
            rva for rva in candidates if not _inside_call_jmp(secs, data, rva)
        ]
        note = ""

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
        f"Neutralised {patched} PREFETCHW site(s) across {len(candidates)} "
        f"candidate(s){note}.",
    )


# ---------------------------------------------------------------------------
# KiSetFeatureBits bugcheck-gate discovery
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
    if off is None:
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
        # A branch testing the *return value* of a call must not be skipped:
        # the callee is reporting a failure, and continuing with that failure
        # state crashes later (observed on 1511/1607).
        if prev is not None and prev.mnemonic == "call" and insn.mnemonic.startswith("j"):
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
        try:
            gates = _find_bugcheck_branches(secs, data, func, end)
        except ImportError:
            if verbose:
                print("[-] Capstone unavailable; cannot auto-discover feature gates.")
            gates = []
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
        layout = discover_kernel_layout(img, syms)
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

    msg = (
        f"Feature gates: {patched} NOPed, {already} already NOPed, "
        f"{skipped} skipped."
    )
    if patched:
        return ("patched", msg)
    if already:
        return ("already_patched", msg)
    return ("not_found", msg)


# ---------------------------------------------------------------------------
# Non-CX16 legacy CPU feature patches
# ---------------------------------------------------------------------------
def _ret_zero() -> bytes:
    return bytes.fromhex("33c0c3")  # xor eax,eax ; ret


def _ret_one() -> bytes:
    return bytes.fromhex("b001c3")  # mov al,1 ; ret


def _patch_symbol_bytes(
    img: PEImage,
    syms: dict[str, int],
    name: str,
    payload: bytes,
    *,
    pad_to: int | None = 5,
) -> str:
    rva = syms.get(name)
    if rva is None:
        return "missing"
    off = _rva_to_off(_sections(img), rva)
    if off is None:
        return "missing"
    target = bytearray(payload)
    if pad_to is not None and len(target) < pad_to:
        target.extend(b"\x90" * (pad_to - len(target)))
    if bytes(img.data[off : off + len(target)]) == bytes(target):
        return "already"
    img.data[off : off + len(target)] = target
    return "patched"


def _patch_cet_wrmsr(
    img: PEImage, secs: list[dict[str, Any]]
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
            if img.data[off : off + 7] == b"\x90" * 7:
                already += 1
                continue
            img.data[off : off + 7] = b"\x90" * 7
            sites.append(s["va"] + j)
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
    extra_anchors: list[int] | None = None,
) -> tuple[int, int]:
    """NOP CET instructions only inside the #UD handler (and given anchors)."""
    try:
        anchors = [syms.get("KiInvalidOpcodeFault")]
    except Exception:
        anchors = []
    anchors.extend(extra_anchors or [])
    anchors = [a for a in anchors if a is not None]
    if not anchors:
        return 0, 0

    all_ranges = img.pdata_ranges()
    ranges = []
    for a in anchors:
        hit = [r for r in all_ranges if r[0] <= a < r[1]]
        ranges.extend(hit if hit else [(a, a + 0x400)])

    starts = {}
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
                if img.data[off : off + len(op)] == b"\x90" * len(op):
                    already += 1
                    continue
                img.data[off : off + len(op)] = b"\x90" * len(op)
                patched += 1
    return patched, already


def _patch_rdrand(
    img: PEImage, secs: list[dict[str, Any]]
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
            if img.data[off] == 0xEB:
                already += 1
            elif img.data[off] == 0x73 and img.data[off + 1] < 0x80:
                img.data[off] = 0xEB
                patched += 1
    return patched, already


def patch_cpu_features(
    img: PEImage,
    syms: dict[str, int],
    options: dict[str, Any],
) -> tuple[str, str]:
    # Backwards-compatible aliases from the original kernel_cx16 patcher.
    if "xsave_stub" in options and "patch_xsave" not in options:
        options = {**options, "patch_xsave": options["xsave_stub"]}
    if "kva_enable_stub" in options and "patch_kva_shadow" not in options:
        options = {**options, "patch_kva_shadow": options["kva_enable_stub"]}
    secs = _sections(img)
    parts = []
    patched = 0
    already = 0
    missing = []

    if _opt_bool(options, "patch_xsave", True):
        st = _patch_symbol_bytes(img, syms, "KiInitializeXSave", _ret_zero())
        parts.append("xsave=%s" % st)
        patched += st == "patched"
        already += st == "already"
        missing += [st] if st == "missing" else []

    if _opt_bool(options, "patch_shadow_stacks", True):
        st = _patch_symbol_bytes(
            img, syms, "KiInitializeKernelShadowStacks", _ret_zero(), pad_to=None
        )
        parts.append("shadow_stacks=%s" % st)
        patched += st == "patched"
        already += st == "already"
        missing += [st] if st == "missing" else []

    if _opt_bool(options, "patch_kva_shadow", True):
        rva = syms.get("KiIsKvaShadowDisabled")
        st = "missing"
        if rva is not None:
            off = _rva_to_off(secs, rva)
            if off is not None:
                target = bytearray(_ret_one()) + b"\x90" * 8  # 3 + 8 = 11 bytes
                if bytes(img.data[off : off + 11]) == bytes(target):
                    st = "already"
                else:
                    img.data[off : off + 11] = target
                    st = "patched"
        parts.append("kva_shadow=%s" % st)
        patched += st == "patched"
        already += st == "already"
        missing += [st] if st == "missing" else []

    if _opt_bool(options, "patch_cet", True):
        try:
            wp, wa, sites = _patch_cet_wrmsr(img, secs)
            ip, ia = _patch_cet_instructions(img, secs, syms, extra_anchors=sites)
        except ImportError:
            parts.append("cet=needs-capstone")
            missing.append("missing")
        else:
            parts.append("cet_wrmsr=%d+%d" % (wp, wa))
            parts.append("cet_insns=%d+%d" % (ip, ia))
            patched += wp + ip
            already += wa + ia

    if _opt_bool(options, "patch_rdrand", True):
        rp, ra = _patch_rdrand(img, secs)
        parts.append("rdrand=%d+%d" % (rp, ra))
        patched += rp
        already += ra

    msg = "Legacy CPU features: " + ", ".join(parts)
    if patched:
        return ("patched", msg)
    if already:
        return ("already_patched", msg)
    if missing:
        return (
            "error",
            msg + " (missing PDB symbols; use_symbols=false or a valid ntoskrnl PDB is required)",
        )
    return ("not_found", msg)


# ---------------------------------------------------------------------------
# CMPXCHG16B / LAHF emulation
# ---------------------------------------------------------------------------
def _find_lock_slot(img: PEImage, secs: list[dict[str, Any]]) -> int | None:
    best = None
    for s in secs:
        if not (s["chars"] & IMAGE_SCN_MEM_WRITE) or s["name"] in BAD_SECTIONS:
            continue
        # The lock word must never be pageable while held.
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


def _scan_cx16_sites(img: PEImage, secs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sites = []
    for s in _exec_sections(secs):
        blob = bytes(img.data[s["raw"] : s["raw"] + s["rawsize"]])
        i = 0
        while i < len(blob) - 10:
            j = blob.find(b"\xf0", i)
            if j < 0:
                break
            i = j + 1
            if blob[j + 1] not in (0x48, 0x49, 0x4C, 0x4D):
                continue
            if blob[j + 2] != 0x0F or blob[j + 3] != 0xC7:
                continue
            modrm = blob[j + 4]
            mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
            if reg != 1:
                continue
            base = REGS[rm | ((blob[j + 1] & 1) << 3)]
            ln, disp = 5, 0
            if mod == 0 and rm == 5:
                continue
            if mod == 1:
                disp = blob[j + 5] if blob[j + 5] < 0x80 else blob[j + 5] - 0x100
                ln = 6
            elif mod == 2:
                disp = int.from_bytes(blob[j + 5 : j + 9], "little", signed=True)
                ln = 9
            elif mod == 0 and rm == 4:
                continue
            form = FORMS.get((base, disp))
            if form:
                sites.append({"rva": s["va"] + j, "form": form, "len": ln})
    return sites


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
        out.append(
            {
                "rva": int(rva_s, 0),
                "form": form,
                "len": SITE_LEN[form],
            }
        )
    return out


def _cx16_safe_cave(
    img: PEImage, needed: int, section_name: bytes
) -> tuple[Any, int, int, str] | None:
    # Only reuse a .text tail cave (non-pageable); otherwise append a fresh
    # executable section.  Pageable caves caused IRQL_NOT_LESS_OR_EQUAL.
    found = img.find_exec_cave(
        needed,
        padding_bytes=(0x00, 0xCC, 0x90),
        section_priority=lambda name: 0 if name == ".text" else 10,
    )
    if found is not None and found[3] == ".text":
        return found
    return img.append_exec_section(needed, section_name=section_name)


def patch_cx16_emulation(
    img: PEImage,
    syms: dict[str, int],
    params: dict[str, Any],
    options: dict[str, Any],
) -> tuple[str, str]:
    if CX16_MAGIC in img.data:
        return ("already_patched", "CMPXCHG16B emulation cave is already installed.")
    if LEGACY24_MAGIC in img.data:
        return (
            "error",
            "This kernel already has the ntoskrnl.legacy_24h2 bundle; do not "
            "combine ntoskrnl.cx16 with ntoskrnl.legacy_24h2.",
        )

    for key in ("shim_payload", "shim_exports", "tramp_payload", "lahf_payload"):
        if key not in params:
            return ("error", f"cx16 operation missing required param '{key}'")

    handler_rva = _opt_int(options, "handler_rva")
    if handler_rva is None:
        handler_rva = syms.get("KiInvalidOpcodeFault")
    if handler_rva is None:
        return (
            "error",
            "Cannot locate KiInvalidOpcodeFault; supply -O handler_rva=0x... "
            "or ensure a matching PDB is available.",
        )
    handler_back = _opt_int(options, "handler_back", handler_rva + 5)

    secs = _sections(img)
    sites = _parse_sites_option(options.get("sites")) or _scan_cx16_sites(img, secs)
    lock_rva = _opt_int(options, "lock_rva")
    if lock_rva is None:
        lock_rva = _find_lock_slot(img, secs)
    if lock_rva is None:
        return ("error", "No writable slot for the emulation shim lock was found.")

    shim = bytearray(parse_byte_block(params["shim_payload"]))
    shim_fixups = list(params.get("shim_fixups", []))
    shim_exports = dict(params["shim_exports"])
    for required_export in ("r10", "r11"):
        if required_export not in shim_exports:
            return (
                "error",
                f"CMPXCHG16B shim export '{required_export}' is missing.",
            )
    tramp = bytearray(parse_byte_block(params["tramp_payload"]))
    tramp_fixups = list(params.get("tramp_fixups", []))
    lahf = bytearray(parse_byte_block(params["lahf_payload"]))

    if CX16_MAGIC not in shim:
        return ("error", "Assembled CMPXCHG16B shim is missing its staleness marker.")

    shim_off = 0
    lahf_off = align_up(len(shim), 16)
    tramp_off = align_up(lahf_off + len(lahf), 16)
    total = tramp_off + len(tramp)

    cave = _cx16_safe_cave(img, total, b".p4c")
    if cave is None:
        return (
            "error",
            "No executable code cave and no room to append a .p4c section.",
        )
    sec, cave_file_off, cave_rva, section = cave
    shim_rva = cave_rva + shim_off
    lahf_rva = cave_rva + lahf_off
    tramp_rva = cave_rva + tramp_off

    symbols = {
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
        err = apply_cave_fixups(payload, base, fixups, symbols, img)
        if err:
            return ("error", f"cx16 {label} fixup failed: {err}")

    combined = bytearray(total)
    combined[shim_off : shim_off + len(shim)] = shim
    combined[lahf_off : lahf_off + len(lahf)] = lahf
    combined[tramp_off : tramp_off + len(tramp)] = tramp
    img.write_cave(sec, cave_file_off, bytes(combined))

    patched_sites = 0
    skipped_sites = 0
    for site in sites:
        form = site.get("form")
        if form not in shim_exports or form not in SITE_LEN:
            skipped_sites += 1
            continue
        off = _rva_to_off(secs, int(site["rva"]))
        if off is None:
            skipped_sites += 1
            continue
        site_len = int(site.get("len", SITE_LEN[form]))
        rel = (shim_rva + int(shim_exports[form])) - (int(site["rva"]) + 5)
        img.data[off] = 0xE8
        struct.pack_into("<i", img.data, off + 1, rel)
        for k in range(5, site_len):
            img.data[off + k] = 0x90
        patched_sites += 1

    hooked = False
    if _opt_bool(options, "hook_ud", True):
        off = _rva_to_off(secs, handler_rva)
        if off is None:
            return ("error", f"#UD handler RVA 0x{handler_rva:X} is not mapped.")
        img.data[off] = 0xE9
        struct.pack_into("<i", img.data, off + 1, tramp_rva - (handler_rva + 5))
        hooked = True

    msg = (
        f"Installed CMPXCHG16B/LAHF emulation in {section} cave RVA "
        f"0x{cave_rva:X}: redirected {patched_sites} lock cmpxchg16b site(s), "
        f"skipped {skipped_sites}; #UD hook={'yes' if hooked else 'no'}."
    )
    return ("patched", msg)


# ---------------------------------------------------------------------------
# Timer / 8254 PIT patches and the 24H2..26H2 legacy CPU bundle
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
    except Exception as exc:  # noqa: BLE001 - surfaced as an op error
        return ("error", f"Timer patch failed: {exc}")

    changed = [n for n in notes if "[WARN]" not in n]
    if changed:
        return ("patched", "; ".join(notes))
    if notes:
        return ("not_found", "; ".join(notes))
    return ("not_found", "No timer patch was applied.")


def apply_legacy_24h2_op(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    if LEGACY24_MAGIC in img.data:
        return (
            "already_patched",
            "The Windows 11 24H2..26H2 legacy CPU bundle is already installed.",
        )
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
    missing = [key for key in required if key not in params]
    if missing:
        return ("error", "legacy_24h2 op missing payload(s): " + ", ".join(missing))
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

    pe = legacy_native.PEImage(img.data)
    build = legacy_native.get_pe_build_number(pe)
    enable_27h2 = _opt_bool(options, "enable_27h2", False)
    if build and build < 26100:
        return (
            "skipped",
            f"Build {build} is not a Windows 11 24H2..26H2 kernel; use "
            "ntoskrnl.cx16 for the older builds.",
        )
    if build >= 29529 and not enable_27h2:
        return (
            "error",
            f"Build {build} is a Win11 27H2+ kernel; pass -O enable_27h2=true "
            "to apply the dynamic 27H2 legacy layer explicitly.",
        )

    pop_sites = legacy_native.scan_ring0_popcnt64(pe)
    if not pop_sites:
        return (
            "not_found",
            "No Ring 0 64-bit POPCNT sites were found; not a 24H2..26H2 kernel "
            "(or an unexpected build).",
        )

    raw_missing = options.get("missing")
    if raw_missing is None:
        feats = {"cx16", "lahf", "popcnt"}
    else:
        feats = {x.strip().lower() for x in str(raw_missing).split(",") if x.strip()}
    cfg = {
        "cx16": "cx16" in feats,
        "lahf": ("lahf" in feats or "lahf_lm" in feats),
        # The verified .popf PREFETCHW rule handles this separately; the old
        # monolithic patcher's heuristic scan must not be used here.
        "prefetchw": False,
        "popcnt": ("popcnt" in feats or "sse4.2" in feats),
        "ssse3": "ssse3" in feats,
        "sse41": ("sse4.1" in feats or "sse41" in feats),
    }
    if not (
        cfg["cx16"]
        or cfg["lahf"]
        or cfg["popcnt"]
        or cfg["ssse3"]
        or cfg["sse41"]
    ):
        return (
            "skipped",
            "No legacy 24H2 CPU feature selected (prefetchw is covered by the "
            "separate verified rule).",
        )

    timer = str(options.get("timer", "hpet")).strip().lower().replace("_", "-")
    if timer not in TIMER_MODES:
        return ("error", f"Unknown timer mode '{timer}'.")
    handler = _opt_int(options, "handler_rva")
    if handler is None:
        handler = _opt_int(options, "ud_rva")

    syms: dict[str, int] = {}
    if _opt_bool(options, "use_symbols", True):
        try:
            syms = symbols.resolve(img)
        except Exception:  # noqa: BLE001 - PDB is an optional accelerator
            syms = {}

    # Put the staleness marker after the recovered 24H2 #UD handler.  It is
    # never executed (the handler ends in a jump) and is present in the image
    # whenever any of cx16/lahf/popcnt was enabled.
    legacy_native.set_runtime_blobs(
        shim,
        ud24 + LEGACY24_MAGIC,
        popcnt_core,
        sse_cores + LEGACY24_MAGIC,
        ud27_ext,
    )
    try:
        res = legacy_native.patch_24h2_26h2_kernel(
            pe, pop_sites, timer, handler, cfg, syms
        )
    except Exception as exc:  # noqa: BLE001
        return ("error", f"Legacy 24H2 patch failed: {exc}")
    if LEGACY24_MAGIC not in img.data:
        return ("error", "Legacy 24H2 patch did not install its marker.")

    notes = res.get("extra", [])
    msg = (
        f"Win11 24H2..26H2 legacy CPU bundle: {res.get('cx_patched', 0)} CX16 "
        f"site(s), {len(pop_sites)} POPCNT site(s), UD handler at "
        f"0x{res.get('ud_rva', 0):X}, #UD target 0x{res.get('ki_ud_rva', 0):X}"
    )
    if notes:
        msg += "; " + "; ".join(notes)
    return ("patched", msg)


def apply_ssse3_sse41_27h2_op(
    img: PEImage, params: dict[str, Any], options: dict[str, Any]
) -> tuple[str, str]:
    """Install the recovered Windows 11 27H2 build 29712 SSSE3/SSE4.1 stubs."""
    if "stub_blob" not in params or "sites" not in params:
        return ("error", "ssse3_sse41_27h2 op requires stub_blob and sites params.")
    try:
        blob = parse_byte_block(params["stub_blob"])
        sites = list(params["sites"])
        expected_build = int(params.get("build", 29712))
    except Exception as exc:  # noqa: BLE001
        return ("error", f"ssse3_sse41_27h2 params parse failed: {exc}")

    build = legacy_native.get_pe_build_number(legacy_native.PEImage(img.data))
    if expected_build and build and build != expected_build:
        return (
            "skipped",
            f"SSSE3/SSE4.1 stubs are build-specific to {expected_build}; "
            f"this kernel reports build {build}.",
        )

    secs = _sections(img)
    blob_cursor = 0
    patched = 0
    already = 0
    for index, site in enumerate(sites):
        try:
            stub_rva = int(site["stub"])
            stub_size = int(site["size"])
            site_rva = int(site["site"])
            site_size = int(site["site_size"])
        except Exception as exc:  # noqa: BLE001
            return ("error", f"ssse3_sse41_27h2 site {index} is malformed: {exc}")
        if stub_size <= 0 or site_size < 5:
            return ("error", f"ssse3_sse41_27h2 site {index} has invalid sizes.")
        if blob_cursor + stub_size > len(blob):
            return ("error", "ssse3_sse41_27h2 stub_blob is too short for sites.")
        stub = bytearray(blob[blob_cursor : blob_cursor + stub_size])
        blob_cursor += stub_size

        ph = stub.find(b"\x44\x33\x22\x11")
        if ph < 0 or stub.find(b"\x44\x33\x22\x11", ph + 1) != -1:
            return (
                "error",
                f"ssse3_sse41_27h2 stub {index} must contain exactly one rel32 placeholder.",
            )

        stub_off = _rva_to_off(secs, stub_rva)
        site_off = _rva_to_off(secs, site_rva)
        stub_sec = _section_for_rva(secs, stub_rva)
        site_sec = _section_for_rva(secs, site_rva)
        if stub_off is None or site_off is None or stub_sec is None or site_sec is None:
            return (
                "error",
                f"ssse3_sse41_27h2 site {index} RVA is not mapped: stub "
                f"0x{stub_rva:X}, site 0x{site_rva:X}.",
            )
        if not (stub_sec["chars"] & IMAGE_SCN_MEM_EXECUTE) or not (
            site_sec["chars"] & IMAGE_SCN_MEM_EXECUTE
        ):
            return (
                "error",
                f"ssse3_sse41_27h2 site {index} is not in an executable section.",
            )

        # Already redirected?  (The jump target must be our stub exactly.)
        if img.data[site_off] == 0xE9:
            rel = struct.unpack_from("<i", img.data, site_off + 1)[0]
            if (site_rva + 5 + rel) & 0xFFFFFFFF == stub_rva:
                already += 1
                continue

        # The stub ends in `jmp rel32`; return to the byte immediately after
        # the original instruction at the site.
        struct.pack_into("<i", stub, ph, (site_rva + site_size) - (stub_rva + stub_size))
        img.data[stub_off : stub_off + stub_size] = stub

        rel_site = stub_rva - (site_rva + 5)
        img.data[site_off] = 0xE9
        struct.pack_into("<i", img.data, site_off + 1, rel_site)
        for k in range(5, site_size):
            img.data[site_off + k] = 0x90
        patched += 1

    if blob_cursor != len(blob):
        return (
            "error",
            f"ssse3_sse41_27h2 stub_blob has {len(blob) - blob_cursor} unused bytes.",
        )
    if patched == 0 and already:
        return (
            "already_patched",
            f"SSSE3/SSE4.1 29712 stubs: {already} site(s) already redirected.",
        )
    if patched:
        return (
            "patched",
            f"SSSE3/SSE4.1 29712 stubs: {patched} site(s) patched, "
            f"{already} already patched.",
        )
    return ("not_found", "SSSE3/SSE4.1 29712: no site was patched.")
