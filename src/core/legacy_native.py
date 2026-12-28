"""Core Win11 24H2..27H2 legacy ntoskrnl patching algorithms.

Handles the algorithmic passes that cannot be expressed in declarative `.popf`
patterns alone: dynamic Ring 0 POPCNT thunks, 24H2/27H2 `#UD` handler wiring,
runtime CPUID-gated patch table generation, dynamic Ring 0 SSSE3/SSE4.1
emulation, and legacy timer/8254 PIT workarounds.

All base machine-code blobs are assembled from ``patches/asm/*.s`` and passed
in through ``.popf`` ``params``.
"""

from __future__ import annotations

import struct
from typing import Any

# Bitmask flags matching `patches/asm/cpuid_patch_dispatcher_x64.s`
# (bit = 1 means the running CPU LACKS that feature -> workaround activates).
MISSING_PREFETCHW = 0x0001
MISSING_CX16 = 0x0002
MISSING_LAHF = 0x0004
MISSING_POPCNT = 0x0008
MISSING_SSSE3 = 0x0010
MISSING_SSE41 = 0x0020
MISSING_SSE42 = 0x0040
MISSING_XSAVE = 0x0080
MISSING_RDRAND = 0x0100
MISSING_CET = 0x0200
MISSING_AMD_SVM = 0x0400

DEFAULT_SHIM = b""
UD_24H2_BIN = b""
POPCNT_CORE_BIN = b""
SSE_CORES_BIN = b""
UD_SSE_EXT_BIN = b""
PIT8254_BIN = b""
PIT8254_FIXUPS: list[dict[str, Any]] = []
PIT8254_EXPORTS: dict[str, int] = {}
TIMER_8254_MAGIC = b"WINPOPBIT_8254!"


class RuntimePatchTable:
    """Collects CPUID-gated runtime patch records for `cpuid_patch_dispatcher_x64.s`."""

    def __init__(self) -> None:
        self._raw_writes: list[tuple[int, int, bytes]] = []
        self._prefetchw_groups: list[tuple[int, list[int]]] = []

    def add_write(self, mask: int, target_rva: int, patch_bytes: bytes) -> None:
        if not mask or not patch_bytes:
            return
        data = bytes(patch_bytes)
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + 255]
            self._raw_writes.append((mask & 0xFFFF, target_rva + offset, chunk))
            offset += len(chunk)

    def add_prefetchw_rvas(self, mask: int, rvas: list[int]) -> None:
        if not mask or not rvas:
            return
        unique_sorted = sorted(set(int(r) for r in rvas))
        for i in range(0, len(unique_sorted), 0xFFFF):
            self._prefetchw_groups.append(
                (mask & 0xFFFF, unique_sorted[i : i + 0xFFFF])
            )

    @property
    def is_empty(self) -> bool:
        return not self._raw_writes and not self._prefetchw_groups

    @property
    def active_mask(self) -> int:
        mask = 0
        for rec_mask, _, _ in self._raw_writes:
            mask |= rec_mask
        for rec_mask, _ in self._prefetchw_groups:
            mask |= rec_mask
        return mask

    @property
    def write_count(self) -> int:
        return len(self._raw_writes)

    @property
    def prefetchw_count(self) -> int:
        return sum(len(rvas) for _, rvas in self._prefetchw_groups)

    def serialize(self, self_rva: int) -> bytes:
        out = bytearray()
        out.extend(struct.pack("<II", self.active_mask, self_rva & 0xFFFFFFFF))
        for mask, target_rva, chunk in self._raw_writes:
            out.extend(
                struct.pack("<HBBI", mask, 0, len(chunk), target_rva & 0xFFFFFFFF)
            )
            out.extend(chunk)
        for mask, rvas in self._prefetchw_groups:
            out.extend(struct.pack("<HBBHH", mask, 2, 0, len(rvas), 0))
            for rva in rvas:
                out.extend(struct.pack("<I", rva & 0xFFFFFFFF))
        out.extend(struct.pack("<H", 0))  # end-of-table terminator
        return bytes(out)


def set_pit8254_blob(
    payload: bytes,
    fixups: list[dict[str, Any]],
    exports: dict[str, int],
) -> None:
    global PIT8254_BIN, PIT8254_FIXUPS, PIT8254_EXPORTS
    PIT8254_BIN = bytes(payload)
    PIT8254_FIXUPS = list(fixups)
    PIT8254_EXPORTS = {k: int(v) for k, v in exports.items()}


def set_runtime_blobs(
    shim: bytes,
    ud24: bytes,
    popcnt_core: bytes,
    sse_cores: bytes = b"",
    ud_sse_ext: bytes = b"",
) -> None:
    global DEFAULT_SHIM, UD_24H2_BIN, POPCNT_CORE_BIN, SSE_CORES_BIN, UD_SSE_EXT_BIN
    DEFAULT_SHIM = bytes(shim)
    UD_24H2_BIN = bytes(ud24)
    POPCNT_CORE_BIN = bytes(popcnt_core)
    SSE_CORES_BIN = bytes(sse_cores)
    UD_SSE_EXT_BIN = bytes(ud_sse_ext)


CX16_PATTERNS = [
    (bytes.fromhex("f0480fc70f"), bytes.fromhex("41514c8d0f"), "[rdi]"),
    (bytes.fromhex("f0480fc70e"), bytes.fromhex("41514c8d0e"), "[rsi]"),
    (bytes.fromhex("f0490fc708"), bytes.fromhex("41514d8d08"), "[r8]"),
    (bytes.fromhex("f0490fc70a"), bytes.fromhex("41514d8d0a"), "[r10]"),
    (bytes.fromhex("f0490fc70b"), bytes.fromhex("41514d8d0b"), "[r11]"),
    (bytes.fromhex("f0490fc70e"), bytes.fromhex("41514d8d0e"), "[r14]"),
    (bytes.fromhex("f0490fc70f"), bytes.fromhex("41514d8d0f"), "[r15]"),
    (bytes.fromhex("f0480fc74f20"), bytes.fromhex("41514c8d4f20"), "[rdi+0x20]"),
    (bytes.fromhex("f0490fc74920"), bytes.fromhex("41514d8d4920"), "[r9+0x20]"),
    (bytes.fromhex("f0490fc74810"), bytes.fromhex("41514d8d4810"), "[r8+0x10]"),
    (bytes.fromhex("f0490fc74820"), bytes.fromhex("41514d8d4820"), "[r8+0x20]"),
    (
        bytes.fromhex("f0490fc78800010000"),
        bytes.fromhex("41514d8d8800010000"),
        "[r8+0x100]",
    ),
    (
        bytes.fromhex("f0490fc78850010000"),
        bytes.fromhex("41514d8d8850010000"),
        "[r8+0x150]",
    ),
    (
        bytes.fromhex("f0490fc78860010000"),
        bytes.fromhex("41514d8d8860010000"),
        "[r8+0x160]",
    ),
    (bytes.fromhex("f0490fc74e20"), bytes.fromhex("41514d8d4e20"), "[r14+0x20]"),
]

# Extra 24H2..26H2+ Ring 0 LOCK CMPXCHG16B encodings appended dynamically to shim
EXTRA_CX16 = [
    (
        bytes.fromhex("f0490fc78840010000"),
        bytes.fromhex("41514d8d8840010000"),
        "[r8+0x140]",
    ),
    (bytes.fromhex("f0490fc74910"), bytes.fromhex("41514d8d4910"), "[r9+0x10]"),
]

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_DISCARD = 0x02000000
IMAGE_SCN_CNT_CODE = 0x00000020

# Must match the __popf_export_core_* labels in patches/asm/sse_cores_x64.s
SSE_CORE_OFFS = {
    "core_pmaddubsw": 46,
    "core_pshufb": 0,
    "core_ptest": 130,
}


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def _emit_or_defer(
    pe: PEImage,
    runtime_table: RuntimePatchTable | None,
    mask: int,
    file_off: int,
    target_rva: int,
    patch_bytes: bytes,
) -> None:
    if runtime_table is not None:
        runtime_table.add_write(mask, target_rva, patch_bytes)
    else:
        off = pe.rva_to_off(target_rva)
        pe.data[off : off + len(patch_bytes)] = patch_bytes


class PEImage:
    """Lightweight in-place PE32+ helper for section-slack / BSS allocation."""

    def __init__(self, data: bytearray):
        self.data = data
        self.pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.pe_off : self.pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Not a valid PE file")
        self.opt_off = self.pe_off + 24
        mach = struct.unpack_from("<H", data, self.pe_off + 4)[0]
        magic = struct.unpack_from("<H", data, self.opt_off)[0]
        if mach == 0x014C or magic == 0x010B:
            raise ValueError(
                f"32-bit x86 PE detected (Machine=0x{mach:04X}, Magic=0x{magic:04X}); "
                "a 64-bit x64 ntoskrnl.exe is required."
            )
        if mach != 0x8664 or magic != 0x020B:
            raise ValueError(
                f"Not a valid 64-bit x64 PE image (Machine=0x{mach:04X}, Magic=0x{magic:04X})."
            )
        self.num_sec = struct.unpack_from("<H", data, self.pe_off + 6)[0]
        self.opt_size = struct.unpack_from("<H", data, self.pe_off + 20)[0]
        self.sec_off = self.opt_off + self.opt_size
        self.image_base = struct.unpack_from("<Q", data, self.opt_off + 24)[0]
        self.sec_align = struct.unpack_from("<I", data, self.opt_off + 32)[0]
        self.file_align = struct.unpack_from("<I", data, self.opt_off + 36)[0]
        self.size_of_image_off = self.opt_off + 56
        self.size_of_headers = struct.unpack_from("<I", data, self.opt_off + 60)[0]
        self.csum_off = self.opt_off + 64
        self.sections: list[dict[str, Any]] = []
        self._load_sections()

    def _load_sections(self) -> None:
        self.sections = []
        for i in range(self.num_sec):
            o = self.sec_off + i * 40
            name = self.data[o : o + 8].rstrip(b"\x00").decode("latin1")
            vsz, rva, rsz, roff = struct.unpack_from("<IIII", self.data, o + 8)
            ch = struct.unpack_from("<I", self.data, o + 36)[0]
            self.sections.append(
                {
                    "idx": i,
                    "hdr_off": o,
                    "name": name,
                    "vsz": vsz,
                    "rva": rva,
                    "rsz": rsz,
                    "roff": roff,
                    "ch": ch,
                }
            )

    def get_section(self, name: str) -> dict[str, Any] | None:
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def rva_to_off(self, rva: int) -> int:
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + max(s["vsz"], s["rsz"]):
                return s["roff"] + (rva - s["rva"])
        raise ValueError(f"RVA 0x{rva:X} not mapped")

    def alloc_data_bss_lock(self) -> int:
        sec = self.get_section(".data")
        if sec is None:
            raise RuntimeError(".data section not found")
        lock_rva = align_up(sec["rva"] + sec["vsz"], 16)
        new_vsz = (lock_rva + 16) - sec["rva"]
        page_end = align_up(sec["rva"] + sec["vsz"], self.sec_align)
        if lock_rva + 16 > page_end:
            raise RuntimeError(
                ".data BSS page is full; cannot reserve 16-byte lock without moving sections"
            )
        struct.pack_into("<I", self.data, sec["hdr_off"] + 8, new_vsz)
        sec["vsz"] = new_vsz
        return lock_rva

    def _strip_certificate_if_tail(self) -> None:
        sec_dir_off = self.opt_off + 112 + 4 * 8
        cert_off, cert_sz = struct.unpack_from("<II", self.data, sec_dir_off)
        if cert_off and cert_sz and cert_off + cert_sz == len(self.data):
            del self.data[cert_off:]
        struct.pack_into("<II", self.data, sec_dir_off, 0, 0)

    def _expand_section_raw_in_page(self, s: dict[str, Any], new_vsz: int) -> None:
        """Grow section SizeOfRawData within its existing virtual page (0 RVA changes)."""
        new_rsz = align_up(new_vsz, self.file_align)
        delta = new_rsz - s["rsz"]
        if delta <= 0:
            return
        self._strip_certificate_if_tail()
        insert_pos = s["roff"] + s["rsz"]
        self.data[insert_pos:insert_pos] = b"\x00" * delta
        struct.pack_into("<I", self.data, s["hdr_off"] + 16, new_rsz)
        s["rsz"] = new_rsz
        for other in self.sections:
            if (
                other["idx"] != s["idx"]
                and other["roff"] >= insert_pos
                and other["rsz"] > 0
            ):
                new_roff = other["roff"] + delta
                struct.pack_into("<I", self.data, other["hdr_off"] + 20, new_roff)
                other["roff"] = new_roff
        dbg_dir_off = self.opt_off + 112 + 6 * 8
        dbg_rva, dbg_sz = struct.unpack_from("<II", self.data, dbg_dir_off)
        if dbg_rva and dbg_sz:
            try:
                doff = self.rva_to_off(dbg_rva)
                for j in range(dbg_sz // 28):
                    eoff = doff + j * 28
                    ptr_raw = struct.unpack_from("<I", self.data, eoff + 24)[0]
                    if ptr_raw >= insert_pos:
                        struct.pack_into("<I", self.data, eoff + 24, ptr_raw + delta)
            except Exception:
                pass

    def find_or_alloc_exec_cave(
        self, size: int, preferred_names: list[str]
    ) -> tuple[int, int, str]:
        """Return (rva, file_off, section_name) for a 16-byte aligned non-paged executable cave."""
        ordered = []
        for pname in list(preferred_names) + [".udshim"]:
            s = self.get_section(pname)
            if s is not None and s not in ordered:
                ordered.append(s)

        # Pass 1: use existing raw slack without changing file layout
        for s in ordered:
            if s["rsz"] == 0:
                continue
            start_rel = align_up(s["vsz"], 16)
            if start_rel + size > s["rsz"] and s["name"] in ("DRVPRX", "fothk"):
                sec_bytes = self.data[s["roff"] : s["roff"] + s["rsz"]]
                last_nz = len(sec_bytes) - 1
                while last_nz >= 0 and sec_bytes[last_nz] in (0x00, 0xCC):
                    last_nz -= 1
                start_rel = align_up(last_nz + 1, 16)
            if start_rel + size <= s["rsz"]:
                off = s["roff"] + start_rel
                region = self.data[off : off + size]
                if all(b in (0x00, 0xCC) for b in region):
                    new_vsz = max(s["vsz"], start_rel + size)
                    new_ch = (
                        s["ch"]
                        | IMAGE_SCN_MEM_NOT_PAGED
                        | IMAGE_SCN_MEM_EXECUTE
                        | IMAGE_SCN_MEM_READ
                    )
                    struct.pack_into("<I", self.data, s["hdr_off"] + 8, new_vsz)
                    struct.pack_into("<I", self.data, s["hdr_off"] + 36, new_ch)
                    s["vsz"] = new_vsz
                    s["ch"] = new_ch
                    return (s["rva"] + start_rel, off, s["name"])

        # Pass 2: grow SizeOfRawData within the section's existing virtual page
        for s in ordered:
            if s["rsz"] == 0 or s["name"] == ".udshim":
                continue
            if not (s["ch"] & IMAGE_SCN_MEM_NOT_PAGED):
                continue
            start_rel = align_up(s["vsz"], 16)
            page_limit = align_up(max(s["vsz"], 1), self.sec_align)
            if start_rel + size <= page_limit:
                new_vsz = start_rel + size
                self._expand_section_raw_in_page(s, new_vsz)
                off = s["roff"] + start_rel
                new_ch = (
                    s["ch"]
                    | IMAGE_SCN_MEM_NOT_PAGED
                    | IMAGE_SCN_MEM_EXECUTE
                    | IMAGE_SCN_MEM_READ
                )
                struct.pack_into("<I", self.data, s["hdr_off"] + 8, new_vsz)
                struct.pack_into("<I", self.data, s["hdr_off"] + 36, new_ch)
                s["vsz"] = new_vsz
                s["ch"] = new_ch
                return (s["rva"] + start_rel, off, s["name"])

        # Pass 3: if `.udshim` is already the last section (at EOF), grow it in-place
        last = max(self.sections, key=lambda x: x["rva"])
        if last["name"] == ".udshim" and last["roff"] + last["rsz"] >= len(self.data):
            start_rel = align_up(last["vsz"], 16)
            new_vsz = start_rel + size
            new_rsz = align_up(new_vsz, self.file_align)
            self._strip_certificate_if_tail()
            if last["roff"] + new_rsz > len(self.data):
                self.data.extend(b"\x00" * (last["roff"] + new_rsz - len(self.data)))
            struct.pack_into("<I", self.data, last["hdr_off"] + 8, new_vsz)
            struct.pack_into("<I", self.data, last["hdr_off"] + 16, new_rsz)
            last["vsz"] = new_vsz
            last["rsz"] = new_rsz
            new_img_sz = align_up(last["rva"] + max(new_vsz, new_rsz), self.sec_align)
            struct.pack_into("<I", self.data, self.opt_off + 56, new_img_sz)
            return (last["rva"] + start_rel, last["roff"] + start_rel, ".udshim")

        # Fallback: append a clean non-paged executable `.udshim` section
        hdr_end = self.sec_off + self.num_sec * 40
        if hdr_end + 40 > self.size_of_headers:
            raise RuntimeError(
                "No free space in PE section header table to append .udshim"
            )
        new_ch = (
            IMAGE_SCN_CNT_CODE
            | IMAGE_SCN_MEM_EXECUTE
            | IMAGE_SCN_MEM_READ
            | IMAGE_SCN_MEM_NOT_PAGED
        )
        new_rva = align_up(
            last["rva"] + max(last["vsz"], last["rsz"]), self.sec_align
        )
        # Preserve Windows 11 24H2+ MiVerifyKernelSectionLayout 2 MB large-page
        # alignment whenever RWX permissions change or a non-discardable section
        # follows a discardable section (e.g. .reloc).
        has_2mb_layout = any(
            s["rva"] == 0x200000 or s["name"].startswith("Pad")
            for s in self.sections
        )
        if has_2mb_layout:
            rwx_changed = (last["ch"] & 0xE0000000) != (new_ch & 0xE0000000)
            disc_to_nondisc = bool(last["ch"] & IMAGE_SCN_MEM_DISCARD)
            if (rwx_changed or disc_to_nondisc) and (new_rva & 0x1FFFFF) != 0:
                new_rva = align_up(new_rva, 0x200000)
                padded_last_vsz = new_rva - last["rva"]
                struct.pack_into("<I", self.data, last["hdr_off"] + 8, padded_last_vsz)
                last["vsz"] = padded_last_vsz

        self._strip_certificate_if_tail()
        new_roff = align_up(len(self.data), self.file_align)
        if len(self.data) < new_roff:
            self.data.extend(b"\x00" * (new_roff - len(self.data)))
        sec_raw_sz = align_up(max(size, 0x1000), self.file_align)
        self.data.extend(b"\x00" * sec_raw_sz)

        hdr = struct.pack(
            "<8sIIIIIIHHI",
            b".udshim\x00",
            size,
            new_rva,
            sec_raw_sz,
            new_roff,
            0,
            0,
            0,
            0,
            new_ch,
        )
        self.data[hdr_end : hdr_end + 40] = hdr
        self.num_sec += 1
        struct.pack_into("<H", self.data, self.pe_off + 6, self.num_sec)
        new_soi = align_up(new_rva + sec_raw_sz, self.sec_align)
        struct.pack_into("<I", self.data, self.size_of_image_off, new_soi)
        self._load_sections()
        return (new_rva, new_roff, ".udshim")


def find_ki_invalid_opcode_fault(
    pe: PEImage, pdb_syms: dict[str, int] | None = None
) -> int:
    """Locate KiInvalidOpcodeFault via PDB or trap prologue pattern + INITDATA cross-check."""
    if pdb_syms and "KiInvalidOpcodeFault" in pdb_syms:
        return pdb_syms["KiInvalidOpcodeFault"]
    text = pe.get_section(".text")
    if text is None:
        raise RuntimeError(".text section not found")
    tb = pe.data[text["roff"] : text["roff"] + text["rsz"]]
    pat = b"\x48\x81\xec\x58\x01\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00"
    traps = []
    pos = 0
    while True:
        idx = tb.find(pat, pos)
        if idx == -1:
            break
        if idx >= 5:
            traps.append(text["rva"] + idx - 5)
        pos = idx + 1

    if len(traps) <= 6:
        raise RuntimeError(
            f"Expected >= 7 trap prologues in .text, found {len(traps)}"
        )

    candidate = traps[6]
    if (
        pe.data[pe.rva_to_off(candidate) : pe.rva_to_off(candidate) + 5]
        != b"\x48\x83\xec\x08\x55"
    ):
        initdata_s = pe.get_section("INITDATA")
        if initdata_s is not None:
            idb_s = pe.data[
                initdata_s["roff"] : initdata_s["roff"] + initdata_s["rsz"]
            ]
            valid_set = {
                t
                for t in traps
                if pe.data[pe.rva_to_off(t) : pe.rva_to_off(t) + 5]
                == b"\x48\x83\xec\x08\x55"
            }
            for p_i in range(0, len(idb_s) - 16, 8):
                if struct.unpack_from("<Q", idb_s, p_i)[0] == 6:
                    va = struct.unpack_from("<Q", idb_s, p_i + 8)[0]
                    rva_c = va - pe.image_base
                    if rva_c in valid_set:
                        candidate = rva_c
                        break
    off = pe.rva_to_off(candidate)
    if pe.data[off : off + 5] != b"\x48\x83\xec\x08\x55":
        raise RuntimeError(
            f"KiInvalidOpcodeFault candidate 0x{candidate:X} prologue is "
            f"{pe.data[off : off + 5].hex()}, expected 4883ec0855 (already patched?)"
        )

    initdata = pe.get_section("INITDATA")
    if initdata is not None:
        va_bytes = struct.pack("<Q", pe.image_base + candidate)
        idb = pe.data[initdata["roff"] : initdata["roff"] + initdata["rsz"]]
        if idb.find(va_bytes) == -1:
            print(
                f"[WARN] 0x{candidate:X} not found in INITDATA table; proceeding with traps[6]"
            )
    return candidate


def find_mi_get_pte_address(
    pe: PEImage, pdb_syms: dict[str, int] | None = None
) -> int | None:
    """Locate standalone `MiGetPteAddress(va)` in `.text` (returns RVA or None).

    Matches `shr rcx, 9; mov rax, 0x7FFFFFFFF8; and rcx, rax; mov rax, <PteBase>;
    add rax, rcx; ret`, falling back to `pdb_syms["MiGetPteAddress"]`.
    """
    text = pe.get_section(".text")
    if text is not None:
        tx_off = text["roff"]
        tx_end = tx_off + min(text["vsz"], text["rsz"])
        prefix = bytes.fromhex("48c1e90948b8f8ffffff7f0000004823c848b8")
        suffix = bytes.fromhex("4803c1c3")
        pos = tx_off
        while pos < tx_end:
            idx = pe.data.find(prefix, pos, tx_end)
            if idx == -1:
                break
            if idx + 31 <= tx_end and pe.data[idx + 27 : idx + 31] == suffix:
                return text["rva"] + (idx - tx_off)
            pos = idx + 1
    if pdb_syms and "MiGetPteAddress" in pdb_syms:
        return pdb_syms["MiGetPteAddress"]
    return None


def decode_popcnt64_insn(buf: bytes, pos: int):
    """Decode 64-bit `F3 4x 0F B8 ModRM [SIB] [disp]` for register-passed POPCNT thunks.

    Returns `(insn_len, load_src_to_rax, store_rax_to_dst)` or `None`.
    When `dst == rax`, `store_rax_to_dst` is empty so the thunk tail-jumps to
    `popcnt_core` (or sites with `popcnt rax, rax` call `popcnt_core` directly).
    """
    rex = buf[pos + 1]
    if not (0x48 <= rex <= 0x4F):
        return None
    modrm = buf[pos + 4]
    mod = (modrm >> 6) & 3
    reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
    rm = (modrm & 7) | ((rex & 1) << 3)
    stack_adj = 8 if reg == 0 else 16  # call (+8), plus push rax (+8) when dst != rax

    if reg == 0:
        store_dst = b""
    else:
        store_dst = bytes(
            [0x48 | (4 if reg >= 8 else 0), 0x8B, 0xC0 | ((reg & 7) << 3)]
        )  # mov dst, rax

    if mod == 3:
        if rm == 0:
            load_src = b""  # source is already in rax
        elif rm == 4:
            load_src = bytes([0x48, 0x8D, 0x44, 0x24, stack_adj])  # lea rax, [rsp+adj]
        else:
            load_src = bytes(
                [0x48 | (1 if rm >= 8 else 0), 0x8B, 0xC0 | (rm & 7)]
            )  # mov rax, rm
        return (5, load_src, store_dst)

    cur = 5
    has_sib = (rm & 7) == 4
    sib = 0
    if has_sib:
        if pos + cur >= len(buf):
            return None
        sib = buf[pos + cur]
        cur += 1
    disp_len = 0
    if mod == 0:
        if (rm & 7) == 5:
            return None  # RIP-relative not needed for thunks
        if has_sib and (sib & 7) == 5:
            disp_len = 4
    elif mod == 1:
        disp_len = 1
    elif mod == 2:
        disp_len = 4

    if pos + cur + disp_len > len(buf):
        return None
    disp_bytes = bytes(buf[pos + cur : pos + cur + disp_len])
    total_len = cur + disp_len

    new_rex = 0x48 | (rex & 0x03)  # REX.W=1, REX.R=0 (rax), keep X/B
    new_modrm = (mod << 6) | (modrm & 7)  # reg=0 (rax)

    # Adjust [rsp + disp] / [rsp] by +8 (dst==rax) or +16 (dst!=rax, after push rax)
    if has_sib and ((sib & 7) | ((rex & 1) << 3)) == 4:
        if mod == 0:
            new_modrm = (1 << 6) | 4
            disp_bytes = struct.pack("b", stack_adj)
        elif mod == 1:
            d = struct.unpack("b", disp_bytes)[0] + stack_adj
            if -128 <= d <= 127:
                disp_bytes = struct.pack("b", d)
            else:
                new_modrm = (2 << 6) | 4
                disp_bytes = struct.pack("<i", d)
        elif mod == 2:
            d = struct.unpack("<i", disp_bytes)[0] + stack_adj
            disp_bytes = struct.pack("<i", d)

    load_src = bytearray([new_rex, 0x8B, new_modrm])  # mov rax, [mem]
    if has_sib:
        load_src.append(sib)
    load_src.extend(disp_bytes)
    return (total_len, bytes(load_src), store_dst)


def scan_ring0_popcnt64(pe: PEImage) -> list[tuple[int, int, int, tuple[bytes, bytes]]]:
    sites = []
    for s in pe.sections:
        if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE):
            continue
        if s["name"] in (".udshim", ".wpop"):
            continue
        end = s["roff"] + min(s["vsz"], s["rsz"])
        pos = s["roff"]
        while pos < end - 4:
            if (
                pe.data[pos] == 0xF3
                and 0x48 <= pe.data[pos + 1] <= 0x4F
                and pe.data[pos + 2] == 0x0F
                and pe.data[pos + 3] == 0xB8
            ):
                dec = decode_popcnt64_insn(pe.data, pos)
                if dec is not None:
                    tlen, push_src, pop_dst = dec
                    sites.append(
                        (
                            pos,
                            s["rva"] + (pos - s["roff"]),
                            tlen,
                            (push_src, pop_dst),
                        )
                    )
                    pos += tlen
                    continue
            pos += 1
    return sites


def get_pe_build_number(pe: PEImage) -> int:
    """Read Windows build number from .rsrc VS_FIXEDFILEINFO (e.g. 26100, 26200, 26300, 29712)."""
    rsrc = pe.get_section(".rsrc")
    search_buf = pe.data[rsrc["roff"] : rsrc["roff"] + rsrc["rsz"]] if rsrc else pe.data
    idx = search_buf.find(b"\xbd\x04\xef\xfe")
    if idx != -1 and idx + 16 <= len(search_buf):
        _, ls = struct.unpack_from("<II", search_buf, idx + 8)
        return (ls >> 16) & 0xFFFF
    return 0


def apply_timer_patches(
    pe: PEImage, timer_mode: str, pdb_syms: dict[str, int] | None = None
) -> list[str]:
    """Apply HPET un-blacklist, APIC-invariant (+ optional No-HLT), or 8254 PIT restoration."""
    notes: list[str] = []
    if timer_mode == "none":
        return notes
    if timer_mode == "8254" and TIMER_8254_MAGIC in pe.data:
        return notes

    text = pe.get_section(".text")
    if text is None:
        raise RuntimeError(".text section not found")
    tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])

    pdb_syms = pdb_syms or {}
    if timer_mode == "hpet":
        # Un-blacklist NVIDIA 0x10DE HPET in HalpHpetDiscover:
        # `cmp ebx, 0x10DE` (`81 FB DE 10 00 00`) -> `cmp ebx, 0x0000` (`81 FB 00 00 00 00`).
        sig = bytes.fromhex("81fbde100000")
        hpet_s, hpet_e = tx_off, tx_end
        if "HalpHpetDiscover" in pdb_syms:
            h_off = pe.rva_to_off(pdb_syms["HalpHpetDiscover"])
            if h_off is not None:
                hpet_s, hpet_e = h_off, min(tx_end, h_off + 0x500)
        idx = pe.data.find(sig, hpet_s, hpet_e)
        if idx != -1:
            pe.data[idx + 2 : idx + 6] = b"\x00\x00\x00\x00"
            rva = text["rva"] + (idx - tx_off)
            notes.append(
                f"HalpHpetDiscover NVIDIA 0x10DE un-blacklisted @ RVA 0x{rva:08X}"
            )
        else:
            notes.append("[WARN] HalpHpetDiscover 0x10DE signature not found")
        return notes

    if timer_mode in ("apic", "apic-nohlt"):
        apic_done = False
        if "HalpApicTimerIsInvariant" in pdb_syms:
            rva = pdb_syms["HalpApicTimerIsInvariant"]
            fn_start = pe.rva_to_off(rva)
            if fn_start is not None:
                pe.data[fn_start : fn_start + 3] = bytes.fromhex("b001c3")
                notes.append(
                    f"HalpApicTimerIsInvariant -> mov al,1;ret @ RVA 0x{rva:08X} (PDB)"
                )
                apic_done = True
        if not apic_done:
            sig_fam = bytes.fromhex("80784015")
            idx = pe.data.find(sig_fam, tx_off, tx_end)
            if idx != -1:
                fn_start = pe.data.rfind(
                    bytes.fromhex("4055488bec"), max(tx_off, idx - 0x180), idx
                )
                if fn_start != -1:
                    pe.data[fn_start : fn_start + 3] = bytes.fromhex("b001c3")
                    rva = text["rva"] + (fn_start - tx_off)
                    notes.append(
                        f"HalpApicTimerIsInvariant -> mov al,1;ret @ RVA 0x{rva:08X}"
                    )
                else:
                    notes.append("[WARN] HalpApicTimerIsInvariant prologue not found")
            else:
                notes.append(
                    "[WARN] HalpApicTimerIsInvariant Family<0x15 signature not found"
                )

        if timer_mode == "apic":
            return notes

        hlt1 = pe.data.find(bytes.fromhex("fbf4c3"), tx_off, tx_end)
        if hlt1 != -1 and pe.data[hlt1 - 1] in (0x28, 0x90, 0xCC):
            pe.data[hlt1 + 1] = 0x90
            rva = text["rva"] + (hlt1 - tx_off)
            notes.append(f"HalProcessorIdle HLT->NOP @ RVA 0x{rva:08X}")

        miniex = pe.get_section("MINIEX")
        if miniex is not None:
            m_off, m_end = (
                miniex["roff"],
                miniex["roff"] + min(miniex["vsz"], miniex["rsz"]),
            )
            p = m_off
            m_cnt = 0
            while True:
                k = pe.data.find(bytes.fromhex("fbf4fac3"), p, m_end)
                if k == -1:
                    break
                if k > m_off and pe.data[k - 1] == 0x90:
                    pe.data[k - 1 : k + 4] = bytes.fromhex("fb9090fac3")
                else:
                    pe.data[k + 1] = 0x90
                m_cnt += 1
                p = k + 4
            if m_cnt:
                notes.append(f"MINIEX idle HLT->NOP ({m_cnt} sites)")
        return notes

    if timer_mode == "8254":
        # Restore PC/AT 8254 PIT (keeps native HLT) from `patches/asm/pit_8254_x64.s`:
        #   - Hijacks HalpHvWatchdogDiscover -> stack-built TIMER_INITIALIZATION_BLOCK -> HalpTimerRegister
        #   - CFG-valid hosts: Init, Ack, Arm -> jmp pit8254_arm, Stop -> jmp pit8254_stop
        #   - SMP spinlock in `.data` BSS tail serializes all 8254 port 0x43/0x40 I/O
        #   - Clamps 64-bit TickCount to [0x4A9, 0xFFFF]; Mode 2 (periodic) & Mode 0 (one-shot)
        #   - Skips faulty BIOS MADT Type 2 override for ISA IRQ 0 on NVIDIA 0x10DE chipsets
        if not PIT8254_BIN or not PIT8254_EXPORTS:
            raise RuntimeError(
                "8254 PIT: missing assembled pit_8254_x64.s payload/exports."
            )
        for req_exp in ("discover", "arm", "stop", "madt_hook"):
            if req_exp not in PIT8254_EXPORTS:
                raise RuntimeError(f"8254 PIT: missing export '{req_exp}'.")

        def _pdb_off(name: str) -> int:
            r = pdb_syms.get(name)
            return pe.rva_to_off(r) if r is not None else -1

        init_off = _pdb_off("HalpHvWatchdogInit")
        if init_off == -1:
            init_off = pe.data.find(
                bytes.fromhex("b80200000033d2b9100100400f30"), tx_off, tx_end
            )
        stop_off = _pdb_off("HalpHvWatchdogStop")
        if stop_off == -1:
            stop_off = pe.data.find(
                bytes.fromhex("33c0b91001004033d20f30c3"), tx_off, tx_end
            )
        arm_off = _pdb_off("HalpHvWatchdogArm")
        if arm_off == -1:
            arm_off = pe.data.find(
                bytes.fromhex("498bd0498bc048c1ea20b9110100400f30"), tx_off, tx_end
            )
        ack_off = _pdb_off("HalpHvTimerAcknowledgeInterrupt")
        if ack_off == -1:
            ack_off = pe.data.find(
                bytes.fromhex("658b0425a4010000488d0440488b44c1"), tx_off, tx_end
            )
        if min(init_off, stop_off, arm_off, ack_off) == -1:
            raise RuntimeError(
                "8254 PIT: required HalpHvWatchdog*/Ack signatures not found in this kernel."
            )

        disc_off = _pdb_off("HalpHvWatchdogDiscover")
        if disc_off == -1:
            cpuid_off = pe.data.rfind(
                bytes.fromhex("b8030000400fa2"), max(tx_off, init_off - 0x200), init_off
            )
            disc_off = (
                pe.data.rfind(
                    bytes.fromhex("48895c240855"),
                    max(tx_off, cpuid_off - 0x80),
                    cpuid_off,
                )
                if cpuid_off != -1
                else -1
            )

        def off_to_rva(off: int) -> int:
            return text["rva"] + (off - tx_off)

        halp_timer_reg_rva = pdb_syms.get("HalpTimerRegister")
        if halp_timer_reg_rva is None and disc_off != -1:
            caps_off = pe.data.find(
                bytes.fromhex("20800200"), disc_off, min(tx_end, disc_off + 0x180)
            )
            reg_call_off = (
                pe.data.find(b"\xe8", caps_off, caps_off + 0x10)
                if caps_off != -1
                else -1
            )
            if reg_call_off != -1:
                reg_call_rva = off_to_rva(reg_call_off)
                halp_timer_reg_rva = (
                    reg_call_rva
                    + 5
                    + struct.unpack_from("<i", pe.data, reg_call_off + 1)[0]
                )
        if disc_off == -1 or halp_timer_reg_rva is None:
            raise RuntimeError(
                "8254 PIT: HalpHvWatchdogDiscover / HalpTimerRegister not found."
            )

        init_rva = off_to_rva(init_off)
        stop_rva = off_to_rva(stop_off)
        arm_rva = off_to_rva(arm_off)
        ack_rva = off_to_rva(ack_off)
        disc_rva = off_to_rva(disc_off)

        # Locate MADT Type 2 override call site BEFORE allocating caves
        madt_call_off = -1
        p_m = tx_off
        while True:
            k = pe.data.find(bytes.fromhex("8b4f04488d542470e8"), p_m, tx_end)
            if k == -1:
                break
            if pe.data[k - 9 : k - 7] == bytes.fromhex("80f9") and pe.data[
                k - 18 : k - 16
            ] == bytes.fromhex("80fa"):
                madt_call_off = k + 8
                break
            p_m = k + 1
        if madt_call_off == -1:
            p_m = tx_off
            while True:
                k = pe.data.find(bytes.fromhex("8b4f04488d9424"), p_m, tx_end)
                if k == -1:
                    break
                if (
                    pe.data[k + 11] == 0xE8
                    and pe.data[k - 9 : k - 7] == bytes.fromhex("80f9")
                    and pe.data[k - 17 : k - 15] == bytes.fromhex("3c02")
                ):
                    madt_call_off = k + 11
                    break
                p_m = k + 1

        # Reserve an unused 16-byte BSS slot in `.data` tail for the SMP spinlock
        # (never overwrites live `.data` globals; descriptor lives on the stack).
        lock_rva = pe.alloc_data_bss_lock()

        pit_blob = bytearray(PIT8254_BIN)
        cave_rva, cave_off, cave_sec = pe.find_or_alloc_exec_cave(
            len(pit_blob), ["fothk", "KVASCODE", ".text", "PAGELK"]
        )
        stub_disc_rva = cave_rva + PIT8254_EXPORTS["discover"]
        stub_arm_rva = cave_rva + PIT8254_EXPORTS["arm"]
        stub_stop_rva = cave_rva + PIT8254_EXPORTS["stop"]
        stub_madt_rva = cave_rva + PIT8254_EXPORTS["madt_hook"]

        gsi_to_line_rva = cave_rva
        if madt_call_off != -1:
            madt_call_rva = off_to_rva(madt_call_off)
            gsi_to_line_rva = (
                madt_call_rva
                + 5
                + struct.unpack_from("<i", pe.data, madt_call_off + 1)[0]
            )

        sym_map = {
            "@init": init_rva,
            "@ack": ack_rva,
            "@arm": arm_rva,
            "@stop": stop_rva,
            "@register": halp_timer_reg_rva,
            "@lock": lock_rva,
            "@gsi_to_line": gsi_to_line_rva,
        }
        for fx in PIT8254_FIXUPS:
            kind = fx.get("kind", "rel32")
            if kind != "rel32":
                raise RuntimeError(f"8254 PIT: unsupported fixup kind '{kind}'")
            tgt_name = fx["target"]
            if tgt_name not in sym_map:
                raise RuntimeError(f"8254 PIT: unknown fixup target '{tgt_name}'")
            pos = int(fx["offset"])
            addend = int(fx.get("addend", 0))
            rel = (sym_map[tgt_name] + addend) - (cave_rva + pos + 4)
            struct.pack_into("<i", pit_blob, pos, rel)

        pe.data[cave_off : cave_off + len(pit_blob)] = pit_blob

        # Re-resolve file offsets in case cave allocation expanded an earlier section
        init_off = pe.rva_to_off(init_rva)
        stop_off = pe.rva_to_off(stop_rva)
        arm_off = pe.rva_to_off(arm_rva)
        ack_off = pe.rva_to_off(ack_rva)
        disc_off = pe.rva_to_off(disc_rva)

        pe.data[init_off : init_off + 3] = bytes.fromhex("33c0c3")
        pe.data[ack_off : ack_off + 1] = b"\xc3"
        pe.data[stop_off : stop_off + 5] = b"\xe9" + struct.pack(
            "<i", stub_stop_rva - (stop_rva + 5)
        )
        pe.data[arm_off : arm_off + 5] = b"\xe9" + struct.pack(
            "<i", stub_arm_rva - (arm_rva + 5)
        )
        pe.data[disc_off : disc_off + 5] = b"\xe9" + struct.pack(
            "<i", stub_disc_rva - (disc_rva + 5)
        )

        if madt_call_off != -1:
            madt_call_off = pe.rva_to_off(madt_call_rva)
            pe.data[madt_call_off : madt_call_off + 5] = b"\xe8" + struct.pack(
                "<i", stub_madt_rva - (madt_call_rva + 5)
            )
            notes.append(
                f"MADT IRQ0->Inti00 skip hook (NVIDIA 0x10DE auto-detect) @ RVA 0x{madt_call_rva:08X} -> 0x{stub_madt_rva:08X}"
            )
        else:
            notes.append("[WARN] MADT Type 2 override site not found")

        notes.append(
            f"8254 PIT restored (Caps=0x160, Mode2/Mode0+SMP lock): Discover 0x{disc_rva:08X} -> 0x{stub_disc_rva:08X} ({cave_sec}), "
            f"Lock .data BSS 0x{lock_rva:08X}, Arm 0x{arm_rva:08X} -> 0x{stub_arm_rva:08X}, Stop 0x{stop_rva:08X} -> 0x{stub_stop_rva:08X}"
        )
        return notes

    raise ValueError(f"Unknown timer mode: {timer_mode}")


def patch_disable_kva_shadow(
    pe: PEImage,
    runtime_table: RuntimePatchTable | None = None,
    mask: int = 0,
) -> int | None:
    """Disable Meltdown KVA Shadow in-kernel (KiInitializeKvaShadowing -> mov eax, 1; ret)."""
    if not pe.get_section("KVASCODE"):
        return None
    pagelk = pe.get_section("PAGELK")
    pdata = pe.get_section(".pdata")
    if not pagelk or not pdata:
        return None
    pk_s, pk_e = pagelk["roff"], pagelk["roff"] + min(pagelk["vsz"], pagelk["rsz"])
    anchor_pat = bytes.fromhex("488b820410000048898278100000")
    pos = pe.data.find(anchor_pat, pk_s, pk_e)
    if pos == -1:
        return None
    anchor_rva = pagelk["rva"] + (pos - pk_s)
    pd_s, pd_e = pdata["roff"], pdata["roff"] + min(pdata["vsz"], pdata["rsz"])
    fn_start = None
    for off in range(pd_s, pd_e - 12, 12):
        s, e, _ = struct.unpack_from("<III", pe.data, off)
        if s <= anchor_rva < e:
            fn_start = s
            break
    if fn_start is None:
        return None
    fn_off = pe.rva_to_off(fn_start)
    if fn_off is None:
        return None
    _emit_or_defer(
        pe, runtime_table, mask, fn_off, fn_start, b"\xb8\x01\x00\x00\x00\xc3"
    )
    return fn_start


def _emit_movdqu_store_rsp(xmm: int, disp8: int) -> bytes:
    b = bytearray([0xF3])
    if xmm >= 8:
        b.append(0x44)
    b.extend([0x0F, 0x7F])
    if disp8 == 0:
        b.extend([0x04 | ((xmm & 7) << 3), 0x24])
    else:
        b.extend([0x44 | ((xmm & 7) << 3), 0x24, disp8 & 0xFF])
    return bytes(b)


def _emit_movdqu_load_rsp(xmm: int, disp8: int) -> bytes:
    b = bytearray([0xF3])
    if xmm >= 8:
        b.append(0x44)
    b.extend([0x0F, 0x6F])
    if disp8 == 0:
        b.extend([0x04 | ((xmm & 7) << 3), 0x24])
    else:
        b.extend([0x44 | ((xmm & 7) << 3), 0x24, disp8 & 0xFF])
    return bytes(b)


def _decode_sse_insn(buf: bytes, start: int) -> dict[str, Any] | None:
    """Decode `66 [4x] 0F {38|3A} op ModRM [SIB] [disp] [imm8]`. Returns dict or None."""
    n = len(buf)
    if start + 5 > n or buf[start] != 0x66:
        return None
    p = start + 1
    rex = 0
    if 0x40 <= buf[p] <= 0x4F:
        rex = buf[p]
        p += 1
    if p + 4 > n or buf[p] != 0x0F or buf[p + 1] not in (0x38, 0x3A):
        return None
    is_3a = buf[p + 1] == 0x3A
    op = buf[p + 2]
    modrm_off = p + 3
    modrm = buf[modrm_off]
    mod, reg, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
    end = modrm_off + 1
    sib_off = -1
    if mod != 3 and rm == 4:
        if end >= n:
            return None
        sib_off = end
        sib = buf[end]
        end += 1
        if mod == 0 and (sib & 7) == 5:
            end += 4
    disp_off = end
    disp_sz = 0
    if mod == 0 and rm == 5:
        disp_sz = 4
    elif mod == 1:
        disp_sz = 1
    elif mod == 2:
        disp_sz = 4
    end += disp_sz
    imm8 = 0
    if is_3a:
        if end >= n:
            return None
        imm8 = buf[end]
        end += 1
    if end > n:
        return None
    return {
        "start": start,
        "len": end - start,
        "rex": rex,
        "is_3a": is_3a,
        "op": op,
        "modrm_off": modrm_off,
        "mod": mod,
        "reg": reg,
        "rm": rm,
        "sib_off": sib_off,
        "disp_off": disp_off,
        "disp_sz": disp_sz,
        "imm8": imm8,
        "mem_tail": bytes(buf[modrm_off : end - (1 if is_3a else 0)]),
    }


def _emit_movdqu_load_from_mem(
    xmm: int, info: dict[str, Any], site_rva: int, cur_rva: int, stack_adj: int
) -> bytes:
    rex_in = info["rex"]
    rex_out = 0x40 | ((1 << 2) if xmm >= 8 else 0) | (rex_in & 0x03)
    tail = bytearray(info["mem_tail"])
    tail[0] = (tail[0] & 0xC7) | ((xmm & 7) << 3)
    b = bytearray([0xF3])
    if rex_out != 0x40:
        b.append(rex_out)
    b.extend([0x0F, 0x6F])
    if info["mod"] == 0 and info["rm"] == 5:
        orig_disp = struct.unpack_from("<i", tail, 1)[0]
        target_rva = site_rva + info["len"] + orig_disp
        new_insn_len = len(b) + len(tail)
        new_disp = target_rva - (cur_rva + new_insn_len)
        struct.pack_into("<i", tail, 1, new_disp)
    elif (
        info["rm"] == 4
        and info["sib_off"] != -1
        and (tail[1] & 7) == 4
        and not (rex_in & 1)
    ):
        if info["mod"] == 0:
            tail[0] = (tail[0] & 0x3F) | 0x40
            tail.append(stack_adj & 0xFF)
        elif info["mod"] == 1:
            d = struct.unpack_from("<b", tail, 2)[0] + stack_adj
            if -128 <= d <= 127:
                struct.pack_into("<b", tail, 2, d)
            else:
                tail[0] = (tail[0] & 0x3F) | 0x80
                tail[2:3] = struct.pack("<i", d)
        elif info["mod"] == 2:
            d = struct.unpack_from("<i", tail, 2)[0] + stack_adj
            struct.pack_into("<i", tail, 2, d)
    b.extend(tail)
    return bytes(b)


def _emit_sse2(op: int, reg: int, rm: int, imm: int | None = None, pfx: int = 0x66) -> bytes:
    """Encode `pfx [REX] 0F op ModRM(11 reg rm) [imm8]` (reg may be an opcode extension)."""
    b = bytearray([pfx])
    rex = (4 if reg >= 8 else 0) | (1 if rm >= 8 else 0)
    if rex:
        b.append(0x40 | rex)
    b.extend([0x0F, op, 0xC0 | ((reg & 7) << 3) | (rm & 7)])
    if imm is not None:
        b.append(imm)
    return bytes(b)


def _pick_xmm(*used: int) -> int:
    """Lowest XMM register not in `used` (callers must save and restore it)."""
    return next(x for x in range(16) if x not in used)


def _with_saved_xmm(tmp: int, body: bytes) -> bytes:
    """Run `body` with `tmp` spilled to the stack. LEA keeps RFLAGS intact."""
    return (
        b"\x48\x8d\x64\x24\xf0"  # lea rsp, [rsp-0x10]
        + _emit_movdqu_store_rsp(tmp, 0)
        + body
        + _emit_movdqu_load_rsp(tmp, 0)
        + b"\x48\x8d\x64\x24\x10"  # lea rsp, [rsp+0x10]
    )


# PSHUFB selectors that have a short SSE2 equivalent
PSHUFB_EXPAND_BITS = bytes([0] * 8 + [1] * 8)
PSHUFB_BSWAP32 = bytes.fromhex("03020100070605040b0a09080f0e0d0c")
PSHUFB_PACK_LO = bytes.fromhex("0001020308090a0b8080808080808080")
PSHUFB_PACK_HI = bytes.fromhex("80808080808080800001020308090a0b")
FIXED_PSHUFB = (PSHUFB_EXPAND_BITS, PSHUFB_BSWAP32, PSHUFB_PACK_LO, PSHUFB_PACK_HI)


def _emit_fixed_pshufb(selector: bytes, x: int) -> bytes:
    """SSE2 equivalent of `pshufb x, selector` for a selector in FIXED_PSHUFB."""
    if selector == PSHUFB_EXPAND_BITS:
        return (
            _emit_sse2(0x60, x, x)  # punpcklbw x, x
            + _emit_sse2(0x70, x, x, 0x50, pfx=0xF2)  # pshuflw x, x, 0x50
            + _emit_sse2(0x70, x, x, 0x50)  # pshufd x, x, 0x50
        )
    if selector == PSHUFB_BSWAP32:
        t = _pick_xmm(x)
        return _with_saved_xmm(
            t,
            _emit_sse2(0x6F, t, x)  # movdqa t, x
            + _emit_sse2(0x71, 6, x, 8)  # psllw x, 8
            + _emit_sse2(0x71, 2, t, 8)  # psrlw t, 8
            + _emit_sse2(0xEB, x, t)  # por x, t
            + _emit_sse2(0x70, x, x, 0xB1, pfx=0xF2)  # pshuflw x, x, 0xB1
            + _emit_sse2(0x70, x, x, 0xB1, pfx=0xF3),  # pshufhw x, x, 0xB1
        )
    packed = _emit_sse2(0x70, x, x, 0x08)  # pshufd x, x, 0x08
    if selector == PSHUFB_PACK_LO:
        return packed + _emit_sse2(0x7E, x, x, pfx=0xF3)  # movq x, x
    if selector == PSHUFB_PACK_HI:
        return packed + _emit_sse2(0x73, 7, x, 8)  # pslldq x, 8
    raise ValueError(f"no SSE2 equivalent for PSHUFB selector {selector.hex()}")


def _read_fixed_pshufb_selector(pe: PEImage, rva: int) -> bytes | None:
    """Return the FIXED_PSHUFB selector at `rva` if it is aligned, read-only and non-paged."""
    if rva & 15:
        return None
    for s in pe.sections:
        if s["rva"] <= rva and rva + 16 <= s["rva"] + min(s["vsz"], s["rsz"]):
            if s["ch"] & IMAGE_SCN_MEM_WRITE or not s["ch"] & IMAGE_SCN_MEM_NOT_PAGED:
                return None
            off = s["roff"] + (rva - s["rva"])
            val = bytes(pe.data[off : off + 16])
            return val if val in FIXED_PSHUFB else None
    return None


def _guess_pshufb_selector(
    pe: PEImage, text: dict[str, Any], site_off: int, xmm: int
) -> tuple[int, bytes] | None:
    """Find the closest preceding `movdqa xmm, [rip+selector]` for a FIXED_PSHUFB selector.

    This is only a guess (control flow is ignored), so the thunk must compare the
    register with the selector before relying on it.
    """
    pat = (b"\x66\x44" if xmm >= 8 else b"\x66") + bytes(
        [0x0F, 0x6F, 0x05 | ((xmm & 7) << 3)]
    )
    lo = max(text["roff"], site_off - 0x4000)
    k = pe.data.rfind(pat, lo, site_off)
    while k != -1:
        end = k + len(pat) + 4
        disp = struct.unpack_from("<i", pe.data, end - 4)[0]
        rva = text["rva"] + (end - text["roff"]) + disp
        selector = _read_fixed_pshufb_selector(pe, rva)
        if selector is not None:
            return rva, selector
        k = pe.data.rfind(pat, lo, k)
    return None


def _emit_selector_check(
    xmm: int, selector_rva: int, cur_rva: int, on_match: bytes
) -> bytes:
    """If xmm == [selector_rva], run `on_match` and return from the thunk; else fall through.

    Uses LEA + JRCXZ so RFLAGS are never modified.
    """
    t = _pick_xmm(xmm)
    b = bytearray(b"\x51\x48\x8d\x64\x24\xf0")  # push rcx; lea rsp, [rsp-0x10]
    b.extend(_emit_movdqu_store_rsp(t, 0))
    b.extend(_emit_sse2(0x6F, t, xmm))  # movdqa t, xmm
    b.extend([0x66, 0x0F, 0x74, 0x05 | (t << 3)])  # pcmpeqb t, [rip+selector]
    b.extend(struct.pack("<i", selector_rva - (cur_rva + len(b) + 4)))
    b.extend(_emit_sse2(0xD7, 1, t))  # pmovmskb ecx, t
    b.extend(_emit_movdqu_load_rsp(t, 0))
    b.extend(b"\x48\x8d\x64\x24\x10")  # lea rsp, [rsp+0x10]
    b.extend(b"\x8d\x89\x01\x00\xff\xff")  # lea ecx, [rcx-0xFFFF]
    b.extend(b"\xe3\x03")  # jrcxz match
    b.extend(b"\x59\xeb")  # pop rcx; jmp short fallback
    match = b"\x59" + on_match + b"\xc3"  # match: pop rcx; <on_match>; ret
    assert len(match) < 128
    b.append(len(match))
    return bytes(b) + match


# LZ4 expands short match offsets with `pshufb x, [table + 16*n]`, where row n selects
# byte `i % n` (row 0 selects byte 0). That is "repeat the first n bytes", which needs
# only a mask and a few 64-bit shifts.
REPEAT_TABLE = b"".join(bytes(i % max(n, 1) for i in range(16)) for n in range(16))


def _find_repeat_table(pe: PEImage, info: dict[str, Any]) -> int | None:
    """RVA of the REPEAT_TABLE used by `pshufb x, [base+index*s+disp32]`, or None.

    Assumes base is the image base, so the thunk must range-check the real address.
    """
    if info["mod"] != 2 or (info["rm"] == 4 and info["sib_off"] == -1):
        return None
    if info["rm"] == 4 and (info["mem_tail"][1] & 7) == 4 and not info["rex"] & 1:
        return None  # RSP-based: the address would change inside the thunk
    rva = struct.unpack_from("<i", info["mem_tail"], len(info["mem_tail"]) - 4)[0]
    if rva <= 0 or rva & 15:
        return None
    for s in pe.sections:
        if s["rva"] <= rva and rva + 256 <= s["rva"] + min(s["vsz"], s["rsz"]):
            if s["ch"] & IMAGE_SCN_MEM_WRITE or not s["ch"] & IMAGE_SCN_MEM_NOT_PAGED:
                return None
            off = s["roff"] + (rva - s["rva"])
            return rva if pe.data[off : off + 256] == REPEAT_TABLE else None
    return None


def _repeat_rows() -> bytes:
    """32-byte row per n: byte mask, then the three shift counts used by the thunk."""
    rows = bytearray()
    for row in range(16):
        n = max(row, 1)
        rows.extend(b"\xff" * n + b"\x00" * (16 - n))
        if n <= 8:
            phase = 8 % n
            shr, shl = 8 * phase, 8 * (n - phase)
        else:
            shr, shl = 64, 8 * (n - 8)  # 64 clears the lane
        rows.extend(struct.pack("<4I", 8 * n, shr, shl, 0))
    return bytes(rows)


def _emit_movdq_gpr_xmm(dst_gpr: int, src_xmm: int, is_q: bool) -> bytes:
    """Encode SSE2 `movd dst_gpr32, src_xmm` or `movq dst_gpr64, src_xmm`."""
    b = bytearray([0x66])
    rex = (8 if is_q else 0) | (4 if src_xmm >= 8 else 0) | (1 if dst_gpr >= 8 else 0)
    if rex:
        b.append(0x40 | rex)
    b.extend([0x0F, 0x7E, 0xC0 | ((src_xmm & 7) << 3) | (dst_gpr & 7)])
    return bytes(b)


def _emit_repeat_pshufb(
    info: dict[str, Any], x: int, table_rva: int, rows_rva: int, cur_rva: int
) -> bytes:
    """If the selector address is a 16-byte-aligned row inside the table, repeat bytes and
    return; else fall through.

    Uses NOT/LEA/MOVZX/JRCXZ instead of arithmetic so RFLAGS are never modified.
    """
    t, c = _pick_xmm(x), _pick_xmm(x, _pick_xmm(x))
    b = bytearray(b"\x51\x52")  # push rcx; push rdx
    tail = bytearray(info["mem_tail"])
    tail[0] = (tail[0] & 0xC7) | (1 << 3)
    b.extend(bytes([0x48 | (info["rex"] & 3), 0x8D]) + tail)  # lea rcx, [selector]
    b.extend(b"\x48\x8d\x15")  # lea rdx, [rip+table]
    b.extend(struct.pack("<i", table_rva - (cur_rva + len(b) + 4)))
    b.extend(b"\x48\xf7\xd2\x48\x8d\x54\x11\x01")  # rdx = rcx - rdx (byte offset)
    b.extend(b"\x0f\xb6\xca")  # movzx ecx, dl
    b.extend(b"\x48\xf7\xd1\x48\x8d\x4c\x0a\x01")  # rcx = rdx - (rdx & 0xFF)
    b.extend(b"\xe3\x07")  # jrcxz chk_align (0 <= rdx <= 255)
    fail_pos = len(b)
    b.extend(b"\x5a\x59\xe9")  # fail: pop rdx; pop rcx; jmp fallback
    jmp_end = len(b) + 4
    b.extend(b"\x00" * 4)
    # chk_align: verify (rdx & 0x0F) == 0 so misaligned offsets fall back safely
    b.extend(b"\x8d\x0c\x12")  # lea ecx, [rdx + rdx]  (2*rdx)
    b.extend(b"\x8d\x0c\xcd\x00\x00\x00\x00")  # lea ecx, [rcx*8 + 0]  (16*rdx)
    b.extend(b"\x0f\xb6\xc9")  # movzx ecx, cl  (0 iff (rdx & 0x0F) == 0)
    b.extend(b"\xe3\x02")  # jrcxz match
    back_rel = fail_pos - (len(b) + 2)
    assert -128 <= back_rel < 0
    b.extend(bytes([0xEB, back_rel & 0xFF]))  # jmp short fail

    def load(op: bytes, reg: int, disp: int) -> bytes:
        return op + bytes([0x44 | (reg << 3), 0x51, disp])  # reg, [rcx+rdx*2+disp]

    def movd(disp: int) -> bytes:
        return load(b"\x66\x0f\x6e", c, disp)

    b.extend(b"\x48\x8d\x0d")  # match: lea rcx, [rip+rows]
    b.extend(struct.pack("<i", rows_rva - (cur_rva + len(b) + 4)))
    b.extend(b"\x48\x8d\x64\x24\xe0")  # lea rsp, [rsp-0x20]
    b.extend(_emit_movdqu_store_rsp(t, 0) + _emit_movdqu_store_rsp(c, 16))
    b.extend(load(b"\xf3\x0f\x6f", t, 0) + _emit_sse2(0xDB, x, t))  # x &= mask
    b.extend(movd(16))
    for step in range(3):  # double the pattern until it fills the low qword
        if step:
            b.extend(_emit_sse2(0xFE, c, c))  # paddd c, c
        b.extend(_emit_sse2(0x6F, t, x) + _emit_sse2(0xF3, t, c))  # t = x << c
        b.extend(_emit_sse2(0xEB, x, t))  # por x, t
    for disp, shift in ((20, 0xD3), (24, 0xF3)):  # high qword = low >> shr | low << shl
        b.extend(_emit_sse2(0x6F, t, x) + _emit_sse2(0x73, 7, t, 8))  # pslldq t, 8
        b.extend(movd(disp) + _emit_sse2(shift, t, c) + _emit_sse2(0xEB, x, t))
    b.extend(_emit_movdqu_load_rsp(t, 0) + _emit_movdqu_load_rsp(c, 16))
    b.extend(b"\x48\x8d\x64\x24\x20\x5a\x59\xc3")  # lea rsp, [rsp+0x20]; pops; ret
    struct.pack_into("<i", b, jmp_end - 4, len(b) - jmp_end)
    return bytes(b)


def patch_ssse3_sse41(
    pe: PEImage,
    need_ssse3: bool,
    need_sse41: bool,
    runtime_table: RuntimePatchTable | None = None,
    guard_leaf_0a: bool = True,
) -> list[str]:
    """Dynamically patch Ring 0 SSSE3 & SSE4.1 sites (24H2+) + CPUID 0x0A leaf guard (27H2+).

    The replaced instructions (except PTEST) leave RFLAGS untouched, so thunks must
    adjust RSP with LEA, never SUB/ADD.
    """
    notes: list[str] = []
    text = pe.get_section(".text")
    if text is None:
        return notes
    tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])

    def off_to_rva(o: int) -> int:
        return text["rva"] + (o - tx_off)

    # 1. SSE4.1 MOVNTDQA -> SSE2 MOVDQA (gated by MISSING_SSE41 when runtime_table is used)
    if need_sse41:
        mnt_cnt = 0
        p_m = tx_off
        while True:
            k = pe.data.find(bytes.fromhex("660f382a"), p_m, tx_end)
            if k == -1:
                break
            mod = pe.data[k + 4]
            if (mod & 0xC0) == 0x00 and (mod & 0x07) == 0x04:
                patch_b = b"\x66\x0f\x6f" + bytes(pe.data[k + 4 : k + 6]) + b"\x90"
                _emit_or_defer(
                    pe, runtime_table, MISSING_SSE41, k, off_to_rva(k), patch_b
                )
                mnt_cnt += 1
            elif (mod & 0xC0) == 0x40 and (mod & 0x07) == 0x04:
                patch_b = b"\x66\x0f\x6f" + bytes(pe.data[k + 4 : k + 7]) + b"\x90"
                _emit_or_defer(
                    pe, runtime_table, MISSING_SSE41, k, off_to_rva(k), patch_b
                )
                mnt_cnt += 1
            p_m = k + 4
        if mnt_cnt:
            notes.append(f"SSE4.1 MOVNTDQA -> SSE2 MOVDQA ({mnt_cnt} sites)")

    # 2. Scan remaining SSSE3 / SSE4.1 sites in .text
    want_38: set[int] = set()
    want_3a: set[int] = set()
    if need_ssse3:
        want_38.update({0x00, 0x04})  # PSHUFB, PMADDUBSW
        want_3a.add(0x0F)  # PALIGNR
    if need_sse41:
        want_38.update({0x10, 0x17})  # PBLENDVB, PTEST
        want_3a.update({0x16, 0x20})  # PEXTRD/Q, PINSRB

    sites = []
    if want_38 or want_3a:
        p = tx_off
        while p < tx_end - 5:
            if pe.data[p] == 0x66:
                q = p + 1
                if 0x40 <= pe.data[q] <= 0x4F:
                    q += 1
                if q + 3 < tx_end and pe.data[q] == 0x0F:
                    t = pe.data[q + 1]
                    op = pe.data[q + 2]
                    if (t == 0x38 and op in want_38) or (t == 0x3A and op in want_3a):
                        info = _decode_sse_insn(pe.data, p)
                        if info and info["len"] >= 5:
                            sites.append(info)
                            p += info["len"]
                            continue
            p += 1

    # Resolve PSHUFB selectors once, before cave allocation can change section headers:
    # {site offset: (selector RVA, selector)}. Register selectors are only a guess.
    fixed_selectors: dict[int, tuple[int, bytes]] = {}
    repeat_tables: dict[int, int] = {}
    for info in sites:
        if info["is_3a"] or info["op"] != 0x00:
            continue
        site_off = info["start"]
        rm_reg = info["rm"] | (8 if (info["rex"] & 1) else 0)
        dst_xmm = info["reg"] | (8 if (info["rex"] & 4) else 0)
        found: tuple[int, bytes] | None = None
        if info["mod"] == 3 and rm_reg != dst_xmm:
            found = _guess_pshufb_selector(pe, text, site_off, rm_reg)
        elif info["mod"] == 0 and info["rm"] == 5:
            disp = struct.unpack_from("<i", info["mem_tail"], 1)[0]
            sel_rva = off_to_rva(site_off) + info["len"] + disp
            selector = _read_fixed_pshufb_selector(pe, sel_rva)
            if selector is not None:
                found = (sel_rva, selector)
        if found is not None:
            fixed_selectors[site_off] = found
        table_rva = _find_repeat_table(pe, info)
        if table_rva is not None:
            repeat_tables[site_off] = table_rva

    # 3. Two-pass exact sizing: build once at cave_rva=0 to measure exact byte size,
    #    allocate the non-paged cave, then rebuild with final cave_rva relocations.
    pagelk = pe.get_section("PAGELK")
    rva0a: int | None = None
    if pagelk and guard_leaf_0a:
        pk_s, pk_e = pagelk["roff"], pagelk["roff"] + min(
            pagelk["vsz"], pagelk["rsz"]
        )
        k0a = pe.data.find(bytes.fromhex("33c9b80a0000000fa2"), pk_s, pk_e)
        if k0a != -1:
            rva0a = pagelk["rva"] + (k0a - pk_s)

    def _build_sse_cave(
        cave_rva: int,
    ) -> tuple[
        bytearray,
        list[tuple[int, int, int, bytes]],
        dict[str, int],
        int | None,
    ]:
        buf = bytearray(SSE_CORES_BIN)
        while len(buf) % 16:
            buf.append(0xCC)
        core_base = cave_rva
        rows_rva = cave_rva + len(buf)
        if repeat_tables:
            buf.extend(_repeat_rows())
        site_patches: list[tuple[int, int, int, bytes]] = []
        counts = {
            "PSHUFB": 0,
            "fixed-pattern PSHUFB": 0,
            "LZ4 PSHUFB": 0,
            "PMADDUBSW": 0,
            "PALIGNR": 0,
            "PBLENDVB": 0,
            "PTEST": 0,
            "PEXTRD": 0,
            "PINSRB": 0,
        }

        def _commit(info: dict[str, Any], mask: int, th_rva: int, th: bytes) -> None:
            """Append a finished thunk and redirect its site to it."""
            site_rva = off_to_rva(info["start"])
            buf.extend(th)
            call_patch = (
                b"\xe8"
                + struct.pack("<i", th_rva - (site_rva + 5))
                + b"\x90" * (info["len"] - 5)
            )
            site_patches.append((mask, info["start"], site_rva, call_patch))

        for info in sites:
            site_off = info["start"]
            site_rva = off_to_rva(site_off)
            th_rva = cave_rva + len(buf)
            rex = info["rex"]
            dst_xmm = info["reg"] | (8 if (rex & 4) else 0)
            rm_reg = info["rm"] | (8 if (rex & 1) else 0)
            is_reg = info["mod"] == 3
            op = info["op"]
            th = bytearray()
            site_mask = MISSING_SSSE3

            if not info["is_3a"] and op in (0x00, 0x04):  # PSHUFB / PMADDUBSW
                site_mask = MISSING_SSSE3
                fixed = fixed_selectors.get(site_off)
                if fixed is not None:
                    sel_rva, selector = fixed
                    counts["fixed-pattern PSHUFB"] += 1
                    fast = _emit_fixed_pshufb(selector, dst_xmm)
                    if not is_reg:
                        counts["PSHUFB"] += 1
                        _commit(info, site_mask, th_rva, fast + b"\xc3")
                        continue
                    th.extend(_emit_selector_check(rm_reg, sel_rva, th_rva, fast))
                elif site_off in repeat_tables:
                    counts["LZ4 PSHUFB"] += 1
                    th.extend(
                        _emit_repeat_pshufb(
                            info, dst_xmm, repeat_tables[site_off], rows_rva, th_rva
                        )
                    )
                th.extend(b"\x48\x8d\x64\x24\xd0")  # lea rsp, [rsp-0x30]
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 16))
                else:
                    th.extend(
                        _emit_movdqu_load_from_mem(
                            dst_xmm, info, site_rva, th_rva + len(th), 56
                        )
                    )
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                core_t = (
                    core_base
                    + SSE_CORE_OFFS["core_pshufb" if op == 0x00 else "core_pmaddubsw"]
                )
                th.extend(b"\xe8" + struct.pack("<i", core_t - (th_rva + len(th) + 5)))
                th.extend(_emit_movdqu_load_rsp(dst_xmm, 32))
                th.extend(b"\x48\x8d\x64\x24\x30\xc3")  # lea rsp, [rsp+0x30]; ret
                counts["PSHUFB" if op == 0x00 else "PMADDUBSW"] += 1

            elif info["is_3a"] and op == 0x0F:  # PALIGNR dst, src, imm8 (register SSE2)
                site_mask = MISSING_SSSE3
                imm = info["imm8"]
                if imm == 0:
                    if is_reg:
                        if dst_xmm != rm_reg:
                            th.extend(_emit_sse2(0x6F, dst_xmm, rm_reg))  # movdqa dst, src
                    else:
                        th.extend(
                            _emit_movdqu_load_from_mem(
                                dst_xmm, info, site_rva, th_rva + len(th), 8
                            )
                        )
                elif imm < 16:
                    t = _pick_xmm(dst_xmm, rm_reg) if is_reg else _pick_xmm(dst_xmm)
                    th.extend(b"\x48\x8d\x64\x24\xf0")  # lea rsp, [rsp-0x10]
                    th.extend(_emit_movdqu_store_rsp(t, 0))
                    if is_reg:
                        th.extend(_emit_sse2(0x6F, t, rm_reg))  # movdqa t, src
                    else:
                        th.extend(
                            _emit_movdqu_load_from_mem(
                                t, info, site_rva, th_rva + len(th), 24
                            )
                        )
                    th.extend(_emit_sse2(0x73, 3, t, imm))  # psrldq t, imm
                    th.extend(_emit_sse2(0x73, 7, dst_xmm, 16 - imm))  # pslldq dst, 16-imm
                    th.extend(_emit_sse2(0xEB, dst_xmm, t))  # por dst, t
                    th.extend(_emit_movdqu_load_rsp(t, 0))
                    th.extend(b"\x48\x8d\x64\x24\x10")  # lea rsp, [rsp+0x10]
                elif imm == 16:
                    pass  # dst unchanged
                elif imm < 32:
                    th.extend(_emit_sse2(0x73, 3, dst_xmm, imm - 16))  # psrldq dst, imm-16
                else:
                    th.extend(_emit_sse2(0xEF, dst_xmm, dst_xmm))  # pxor dst, dst
                th.append(0xC3)
                counts["PALIGNR"] += 1

            elif not info["is_3a"] and op == 0x10:  # PBLENDVB dst, src, xmm0
                site_mask = MISSING_SSE41
                src = rm_reg if is_reg else _pick_xmm(0, dst_xmm)
                if not is_reg or src != dst_xmm:
                    t = _pick_xmm(0, dst_xmm, src)
                    frame_sz = 0x10 if is_reg else 0x20
                    th.extend(bytes([0x48, 0x8D, 0x64, 0x24, (-frame_sz) & 0xFF]))
                    th.extend(_emit_movdqu_store_rsp(t, 0))
                    if not is_reg:
                        th.extend(_emit_movdqu_store_rsp(src, 16))
                        th.extend(
                            _emit_movdqu_load_from_mem(
                                src, info, site_rva, th_rva + len(th), frame_sz + 8
                            )
                        )
                    # t = sign(mask); dst = src ^ (~t & (dst ^ src))
                    th.extend(_emit_sse2(0xEF, t, t))  # pxor t, t
                    th.extend(_emit_sse2(0x64, t, 0))  # pcmpgtb t, xmm0
                    th.extend(_emit_sse2(0xEF, dst_xmm, src))  # pxor dst, src
                    th.extend(_emit_sse2(0xDF, t, dst_xmm))  # pandn t, dst
                    th.extend(_emit_sse2(0x6F, dst_xmm, src))  # movdqa dst, src
                    th.extend(_emit_sse2(0xEF, dst_xmm, t))  # pxor dst, t
                    if not is_reg:
                        th.extend(_emit_movdqu_load_rsp(src, 16))
                    th.extend(_emit_movdqu_load_rsp(t, 0))
                    th.extend(bytes([0x48, 0x8D, 0x64, 0x24, frame_sz]))
                th.append(0xC3)
                counts["PBLENDVB"] += 1

            elif not info["is_3a"] and op == 0x17 and is_reg and rm_reg == dst_xmm:
                # PTEST x, x: ZF = (x == 0), CF = 1, OF = SF = 0.
                # `xor eax, 0xFFFF` leaves PF set on even-parity masks (zero and ~50% of
                # non-zero values) and AF architecturally undefined; real PTEST always
                # clears PF=AF=0 so compiler/kernel code only ever tests ZF and CF.
                site_mask = MISSING_SSE41
                t = _pick_xmm(dst_xmm)
                th.append(0x50)  # push rax
                th.extend(
                    _with_saved_xmm(
                        t,
                        _emit_sse2(0xEF, t, t)  # pxor t, t
                        + _emit_sse2(0x74, t, dst_xmm)  # pcmpeqb t, x
                        + _emit_sse2(0xD7, 0, t),  # pmovmskb eax, t
                    )
                )
                # xor eax, 0xFFFF; stc; pop rax; ret
                th.extend(b"\x35\xff\xff\x00\x00\xf9\x58\xc3")
                counts["PTEST"] += 1

            elif not info["is_3a"] and op == 0x17:  # PTEST dst, src
                site_mask = MISSING_SSE41
                th.extend(b"\x48\x83\xec\x20")
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 16))
                else:
                    th.extend(
                        _emit_movdqu_load_from_mem(
                            dst_xmm, info, site_rva, th_rva + len(th), 40
                        )
                    )
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                    th.extend(_emit_movdqu_load_rsp(dst_xmm, 0))
                core_t = core_base + SSE_CORE_OFFS["core_ptest"]
                th.extend(b"\xe8" + struct.pack("<i", core_t - (th_rva + len(th) + 5)))
                th.extend(b"\x48\x8d\x64\x24\x20\xc3")
                counts["PTEST"] += 1

            elif info["is_3a"] and op == 0x16 and is_reg:  # PEXTRD/Q r32/r64, xmm, imm8
                site_mask = MISSING_SSE41
                is_q = bool(rex & 8)
                src_xmm = dst_xmm
                dst_gpr = rm_reg
                lane = (info["imm8"] & 1) if is_q else (info["imm8"] & 3)
                if lane == 0:
                    th.extend(_emit_movdq_gpr_xmm(dst_gpr, src_xmm, is_q))
                else:
                    t = _pick_xmm(src_xmm)
                    shuf = 0xEE if is_q else lane
                    th.extend(
                        _with_saved_xmm(
                            t,
                            _emit_sse2(0x70, t, src_xmm, shuf)  # pshufd t, src, shuf
                            + _emit_movdq_gpr_xmm(dst_gpr, t, is_q),
                        )
                    )
                th.append(0xC3)
                counts["PEXTRD"] += 1

            elif info["is_3a"] and op == 0x20 and is_reg:  # PINSRB xmm, r32, imm8
                site_mask = MISSING_SSE41
                src_gpr = rm_reg
                off_b = info["imm8"] & 15
                th.extend(b"\x48\x8d\x64\x24\xf0")  # lea rsp, [rsp-0x10]
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                rex_mv = 0x40 | (4 if src_gpr >= 8 else 0)
                if src_gpr >= 4:
                    th.append(rex_mv)
                th.extend([0x88, 0x44 | ((src_gpr & 7) << 3), 0x24, off_b])
                th.extend(_emit_movdqu_load_rsp(dst_xmm, 0))
                th.extend(b"\x48\x8d\x64\x24\x10\xc3")  # lea rsp, [rsp+0x10]; ret
                counts["PINSRB"] += 1
            else:
                continue

            _commit(info, site_mask, th_rva, th)

        g_rva: int | None = None
        if rva0a is not None:
            g_rva = cave_rva + len(buf)
            g = bytearray.fromhex("31c00fa283f80a720e31c9b80a0000000fa2")
            g.extend(b"\xe9" + struct.pack("<i", (rva0a + 9) - (g_rva + len(g) + 5)))
            g.extend(bytes.fromhex("31c031db31c931d2"))
            g.extend(b"\xe9" + struct.pack("<i", (rva0a + 9) - (g_rva + len(g) + 5)))
            buf.extend(g)

        return buf, site_patches, counts, g_rva

    if sites or need_ssse3:
        probe_buf, _, _, _ = _build_sse_cave(0)
        cave_rva, cave_off, cave_sec = pe.find_or_alloc_exec_cave(
            len(probe_buf), ["DRVPRX", "fothk", "INITKDBG", "FREDCODE", "KVASCODE", ".text"]
        )
        buf, site_patches, counts, g_rva = _build_sse_cave(cave_rva)
        assert len(buf) == len(probe_buf), (
            f"SSE cave size mismatch: {len(buf)} != {len(probe_buf)}"
        )
        pe.data[cave_off : cave_off + len(buf)] = buf

        for site_mask, site_off, site_rva, call_patch in site_patches:
            _emit_or_defer(pe, runtime_table, site_mask, site_off, site_rva, call_patch)

        if rva0a is not None and g_rva is not None:
            k0a_off = pe.rva_to_off(rva0a)
            pe.data[k0a_off : k0a_off + 9] = (
                b"\xe9" + struct.pack("<i", g_rva - (rva0a + 5)) + b"\x90" * 4
            )
            notes.append(
                f"27H2 CPUID 0x0A leaf guard @ RVA 0x{rva0a:08X} -> 0x{g_rva:08X}"
            )

        summary = ", ".join(f"{k}={v}" for k, v in counts.items() if v)
        if summary:
            notes.append(
                f"Ring 0 SSSE3/SSE4.1 ({summary}) in {cave_sec} @ 0x{cave_rva:08X} ({len(buf)}B)"
            )

    return notes


def patch_24h2_26h2_kernel(
    pe: PEImage,
    pop_sites: list[tuple[int, int, int, tuple[bytes, bytes]]],
    timer_mode: str,
    ud_rva_override: int | None = None,
    cfg: dict[str, bool] | None = None,
    pdb_syms: dict[str, int] | None = None,
    runtime_table: RuntimePatchTable | None = None,
    is_27h2: bool = False,
) -> dict[str, Any]:
    """Patch Win11 24H2..27H2 kernel.

    When ``runtime_table`` is provided, all instruction-emulation redirects,
    ``#UD`` hook installation, KVA Shadow disablement, CET NOPs, Phase 0 0x3E
    bypass, and AMD non-SVM bypass are recorded into ``runtime_table`` with
    their exact CPUID missing-feature bitmasks so CPUs with native hardware
    support skip every workaround they do not need.
    """
    if cfg is None:
        cfg = {
            "cx16": True,
            "lahf": True,
            "prefetchw": True,
            "popcnt": True,
            "ssse3": False,
            "sse41": False,
        }

    need_cx16 = bool(cfg.get("cx16", True))
    need_lahf = bool(cfg.get("lahf", True))
    need_pw = bool(cfg.get("prefetchw", True))
    need_pop = bool(cfg.get("popcnt", True))
    need_ssse3 = bool(cfg.get("ssse3", False))
    need_sse41 = bool(cfg.get("sse41", False))

    ki_ud_rva = (
        ud_rva_override
        if ud_rva_override is not None
        else find_ki_invalid_opcode_fault(pe, pdb_syms)
    )
    ki_ud_off = pe.rva_to_off(ki_ud_rva)
    if bytes(pe.data[ki_ud_off : ki_ud_off + 5]) != bytes.fromhex("4883ec0855"):
        raise ValueError(
            f"#UD handler prologue at RVA 0x{ki_ud_rva:X} does not match expected 4883ec0855"
        )
    extra_notes: list[str] = []

    lock_rva = 0
    shim_rva = 0
    shim_off = -1
    shim_len = 0
    shim_sec = "-"
    cx_patched = 0
    cx_unmatched: list[tuple[str, str]] = []

    # Trigger mask for installing the #UD handler and companion legacy-CPU workarounds.
    # 24H2+ kernels execute SSSE3/SSE4.x without checking CPUID (e.g. PSHUFB in
    # RtlLz4Decompress -> 0x154 on Phenom II), so AMD K10 needs the hook on every build.
    ud_mask = 0
    if need_cx16:
        ud_mask |= MISSING_CX16
    if need_lahf:
        ud_mask |= MISSING_LAHF
    if need_pw:
        ud_mask |= MISSING_PREFETCHW
    if need_pop:
        ud_mask |= MISSING_POPCNT
    if need_ssse3 or need_sse41:
        ud_mask |= MISSING_SSSE3 | MISSING_SSE41 | MISSING_SSE42

    # 1 & 2. CMPXCHG16B shim + Ring 0 sites (gated by MISSING_CX16)
    if need_cx16:
        lock_rva = pe.alloc_data_bss_lock()
        shim_blob = bytearray(DEFAULT_SHIM)
        extra_offsets: dict[bytes, tuple[int, str]] = {}
        for cx_pat, lea_prefix, label in EXTRA_CX16:
            th_off = len(shim_blob)
            extra_offsets[cx_pat] = (th_off, label)
            shim_blob.extend(lea_prefix)
            rel = 0 - (len(shim_blob) + 5)
            shim_blob.extend(b"\xE9" + struct.pack("<i", rel))

        shim_len = len(shim_blob)
        p_lock = shim_blob.find(b"\x44\x33\x22\x11")
        shim_rva, shim_off, shim_sec = pe.find_or_alloc_exec_cave(
            len(shim_blob), [".text", "KVASCODE", "PAGELK", "fothk"]
        )
        struct.pack_into("<i", shim_blob, p_lock, lock_rva - (shim_rva + p_lock + 4))
        pe.data[shim_off : shim_off + len(shim_blob)] = shim_blob

        thunk_rvas: dict[bytes, tuple[int, str]] = {}
        for cx_pat, th_sig, label in CX16_PATTERNS:
            idx = shim_blob.find(th_sig)
            thunk_rvas[cx_pat] = (shim_rva + idx, label)
        for cx_pat, (th_off, label) in extra_offsets.items():
            thunk_rvas[cx_pat] = (shim_rva + th_off, label)

        for s in pe.sections:
            if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE) or (
                s["ch"] & IMAGE_SCN_MEM_DISCARD
            ):
                continue
            if s["name"] in (".udshim", ".wpop"):
                continue
            end = s["roff"] + min(s["vsz"], s["rsz"])
            pos = s["roff"]
            while pos < end - 4:
                if shim_off <= pos < shim_off + len(shim_blob):
                    pos = shim_off + len(shim_blob)
                    continue
                if (
                    pe.data[pos] == 0xF0
                    and pe.data[pos + 1] in (0x48, 0x49)
                    and pe.data[pos + 2] == 0x0F
                    and pe.data[pos + 3] == 0xC7
                ):
                    modrm = pe.data[pos + 4]
                    if (modrm & 0x38) == 0x08 and (modrm & 0xC0) != 0xC0:
                        site_rva = s["rva"] + (pos - s["roff"])
                        matched = False
                        for cx_pat, (th_rva, _label) in thunk_rvas.items():
                            n = len(cx_pat)
                            if pe.data[pos : pos + n] == cx_pat:
                                call_patch = (
                                    b"\xE8"
                                    + struct.pack("<i", th_rva - (site_rva + 5))
                                    + b"\x90" * (n - 5)
                                )
                                _emit_or_defer(
                                    pe,
                                    runtime_table,
                                    MISSING_CX16,
                                    pos,
                                    site_rva,
                                    call_patch,
                                )
                                cx_patched += 1
                                pos += n
                                matched = True
                                break
                        if not matched:
                            cx_unmatched.append(
                                (hex(site_rva), pe.data[pos : pos + 9].hex())
                            )
                            pos += 5
                        continue
                pos += 1

    # 3. POPCNT SWAR core + thunks (gated by MISSING_POPCNT)
    if need_pop:
        unique_thunks: dict[tuple[bytes, bytes], int] = {}
        for _, _, _, key in pop_sites:
            if key not in unique_thunks:
                unique_thunks[key] = 0
        pc_blob = bytearray(POPCNT_CORE_BIN)
        for key in list(unique_thunks.keys()):
            load_src, store_dst = key
            if not store_dst and not load_src:
                # `popcnt rax, rax`: call popcnt_core directly (zero thunk)
                unique_thunks[key] = 0
                continue
            th_off = len(pc_blob)
            unique_thunks[key] = th_off
            if not store_dst:
                # `popcnt rax, src`: load into rax and tail-jump to popcnt_core
                pc_blob.extend(load_src)
                jmp_rel = 0 - (len(pc_blob) + 5)
                pc_blob.extend(b"\xE9" + struct.pack("<i", jmp_rel))
            else:
                # `popcnt dst, src` (dst != rax): save rax, pass in rax, move result out
                pc_blob.append(0x50)  # push rax
                pc_blob.extend(load_src)
                call_rel = 0 - (len(pc_blob) + 5)
                pc_blob.extend(b"\xE8" + struct.pack("<i", call_rel))
                pc_blob.extend(store_dst)
                pc_blob.extend(b"\x58\xC3")  # pop rax; ret

        pc_rva, pc_off, pc_sec = pe.find_or_alloc_exec_cave(
            len(pc_blob), ["PAGELK", "KVASCODE", ".text", "fothk"]
        )
        pe.data[pc_off : pc_off + len(pc_blob)] = pc_blob
        for pos, site_rva, tlen, key in pop_sites:
            th_rva = pc_rva + unique_thunks[key]
            call_patch = (
                b"\xE8"
                + struct.pack("<i", th_rva - (site_rva + 5))
                + b"\x90" * (tlen - 5)
            )
            _emit_or_defer(
                pe, runtime_table, MISSING_POPCNT, pos, site_rva, call_patch
            )
        extra_notes.append(
            f"POPCNT: {len(pop_sites)} sites -> {len(unique_thunks)} thunks ({len(pc_blob)}B in {pc_sec})"
        )

    # 4. #UD handler (gated by ud_mask)
    ud_rva = 0
    ud_len = 0
    ud_sec = "-"
    if ud_mask:
        ud = bytearray(UD_24H2_BIN)
        ud_len = len(ud)
        p_cx = ud.find(b"\x44\x33\x22\x11")
        p_pte = ud.find(b"\x55\x44\x33\x22")
        p_fb = ud.find(b"\x88\x77\x66\x55")
        ud_rva, ud_off, ud_sec = pe.find_or_alloc_exec_cave(
            len(ud), ["KVASCODE", "PAGELK", ".text", "fothk"]
        )
        cx_target = shim_rva if need_cx16 else (ki_ud_rva + 5)
        struct.pack_into("<i", ud, p_cx, cx_target - (ud_rva + p_cx + 4))
        if p_pte != -1:
            mi_get_pte_rva = find_mi_get_pte_address(pe, pdb_syms)
            if mi_get_pte_rva is not None:
                struct.pack_into(
                    "<i", ud, p_pte, mi_get_pte_rva - (ud_rva + p_pte + 4)
                )
                extra_notes.append(
                    f"CX16 user PTE guard -> MiGetPteAddress @ RVA 0x{mi_get_pte_rva:08X}"
                )
            else:
                assert p_pte >= 1 and ud[p_pte - 1] == 0xE8
                ud[p_pte - 1 : p_pte + 4] = b"\x90" * 5
        if need_sse41 or need_ssse3:
            ext = bytearray(UD_SSE_EXT_BIN)
            p_ext_fb = ext.find(b"\x88\x77\x66\x55")
            ext_rva, ext_off, ext_sec = pe.find_or_alloc_exec_cave(
                len(ext),
                ["KVASCODE", "FREDCODE", "POOLCODE", "DRVPRX", "fothk", ".text"],
            )
            struct.pack_into(
                "<i", ext, p_ext_fb, (ki_ud_rva + 5) - (ext_rva + p_ext_fb + 4)
            )
            pe.data[ext_off : ext_off + len(ext)] = ext
            fb_site = p_fb - 6
            assert ud[fb_site : fb_site + 6] == bytes.fromhex("4883ec0855e9")
            ud[fb_site : fb_site + 10] = (
                b"\xe9"
                + struct.pack("<i", ext_rva - (ud_rva + fb_site + 5))
                + b"\x90" * 5
            )
            extra_notes.append(
                f"Ring 0/3 #UD ext (SSSE3/SSE4/SSE3) @ RVA 0x{ext_rva:08X} ({ext_sec}, {len(ext)}B)"
            )
        else:
            struct.pack_into("<i", ud, p_fb, (ki_ud_rva + 5) - (ud_rva + p_fb + 4))
        pe.data[ud_off : ud_off + len(ud)] = ud
        kva_fn = patch_disable_kva_shadow(pe, runtime_table=runtime_table, mask=ud_mask)
        if kva_fn is not None:
            extra_notes.append(
                f"KVA Shadow disable (KiInitializeKvaShadowing @ RVA 0x{kva_fn:08X})"
            )
        ki_ud_off = pe.rva_to_off(ki_ud_rva)
        ud_jmp = b"\xE9" + struct.pack("<i", ud_rva - (ki_ud_rva + 5))
        _emit_or_defer(pe, runtime_table, ud_mask, ki_ud_off, ki_ud_rva, ud_jmp)

    # 5. Clear .rdata KiCpuFeatureTable Required flags (safe statically on all CPUs)
    rdata = pe.get_section(".rdata")
    if rdata is not None:
        rd_off, rd_end = rdata["roff"], rdata["roff"] + min(
            rdata["vsz"], rdata["rsz"]
        )
        cleared = []
        feat_rules = []
        if need_cx16:
            feat_rules.append(
                (
                    bytes.fromhex(
                        "010000000000000000200000020000000100000000000000"
                    ),
                    16,
                    0x01,
                    0x00,
                    "CX16",
                )
            )
        if need_pop:
            feat_rules.append(
                (
                    bytes.fromhex(
                        "010000000000000000001000020000000d00000000000000"
                    ),
                    16,
                    0x0D,
                    0x0C,
                    "SSE4.2",
                )
            )
        if need_lahf:
            feat_rules.append(
                (
                    bytes.fromhex(
                        "010000800000000001000000020000000100000000000000"
                    ),
                    16,
                    0x01,
                    0x00,
                    "LAHF_LM",
                )
            )
        for pat, delta, old_b, new_b, name in feat_rules:
            fidx = pe.data.find(pat, rd_off, rd_end)
            if fidx != -1 and pe.data[fidx + delta] == old_b:
                pe.data[fidx + delta] = new_b
                cleared.append(name)
        if cleared:
            extra_notes.append(f"KiCpuFeatureTable cleared: {', '.join(cleared)}")

    # 6. PAGELK 0x5D (UNSUPPORTED_PROCESSOR) bypasses + AMD non-SVM + early CET + Phase 0 0x3E
    pagelk = pe.get_section("PAGELK")
    if pagelk is not None:
        pl_off, pl_end = pagelk["roff"], pagelk["roff"] + min(
            pagelk["vsz"], pagelk["rsz"]
        )
        sig_cx16 = bytes.fromhex("f7442438002000000f84")
        idx = pe.data.find(sig_cx16, pl_off, pl_end)
        if idx != -1:
            rel_list = [-0x1C, -0x11, -0x06]
            if need_cx16:
                rel_list.append(8)
            if need_lahf:
                rel_list.append(17)
            if need_pop or need_cx16 or need_lahf:
                rel_list.append(30)
            for rel_off in rel_list:
                joff = idx + rel_off
                if pe.data[joff] == 0x0F and pe.data[joff + 1] in (0x83, 0x84, 0x85):
                    pe.data[joff : joff + 6] = b"\x90" * 6
            extra_notes.append(
                f"0x5D CPUID checks bypassed @ RVA 0x{pagelk['rva'] + (idx - pl_off):08X}"
            )
        else:
            sig_26 = bytes.fromhex("410fbae60b0f83")
            idx26 = pe.data.find(sig_26, pl_off, pl_end)
            if idx26 != -1 and pe.data[idx26 + 11 : idx26 + 16] == bytes.fromhex(
                "410fbae614"
            ):
                rel_list = [-6, 5, 16]
                if need_cx16:
                    rel_list.append(27)
                if need_lahf:
                    rel_list.append(42)
                if need_pop or need_cx16 or need_lahf:
                    rel_list.append(55)
                for rel_off in rel_list:
                    joff = idx26 + rel_off
                    if pe.data[joff] == 0x0F and pe.data[joff + 1] in (
                        0x83,
                        0x84,
                        0x85,
                    ):
                        pe.data[joff : joff + 6] = b"\x90" * 6
                extra_notes.append(
                    f"0x5D CPUID checks bypassed (26H2) @ RVA 0x{pagelk['rva'] + (idx26 - pl_off):08X}"
                )
            elif pe.data.find(bytes.fromhex("0fbae60b0f83"), pl_off, pl_end) != -1:
                idx27 = pe.data.find(bytes.fromhex("0fbae60b0f83"), pl_off, pl_end)
                if pe.data[idx27 + 10 : idx27 + 14] == bytes.fromhex("0fbae614"):
                    rel_list = [-6, 4, 14]
                    if need_cx16:
                        rel_list.append(25)
                    if need_lahf:
                        rel_list.append(34)
                    if need_pop or need_cx16 or need_lahf:
                        rel_list.append(47)
                    for rel_off in rel_list:
                        joff = idx27 + rel_off
                        if pe.data[joff] == 0x0F and pe.data[joff + 1] in (
                            0x83,
                            0x84,
                            0x85,
                        ):
                            pe.data[joff : joff + 6] = b"\x90" * 6
                    extra_notes.append(
                        f"0x5D CPUID checks bypassed (27H2) @ RVA 0x{pagelk['rva'] + (idx27 - pl_off):08X}"
                    )
            elif pdb_syms and "KiSetFeatureBits" in pdb_syms:
                ks_off = pe.rva_to_off(pdb_syms["KiSetFeatureBits"])
                patched_5d = 0
                if ks_off is not None:
                    bug_5d = pe.data.find(
                        bytes.fromhex("b95d000000"), ks_off, min(pl_end, ks_off + 0xB00)
                    )
                    if bug_5d != -1:
                        bug_rva = pagelk["rva"] + (bug_5d - pl_off)
                        p_j = ks_off
                        while p_j + 6 <= bug_5d:
                            if (
                                pe.data[p_j] == 0x0F
                                and 0x80 <= pe.data[p_j + 1] <= 0x8F
                            ):
                                tgt = (
                                    (pagelk["rva"] + (p_j - pl_off))
                                    + 6
                                    + struct.unpack_from("<i", pe.data, p_j + 2)[0]
                                )
                                if bug_rva - 0x28 <= tgt <= bug_rva:
                                    pe.data[p_j : p_j + 6] = b"\x90" * 6
                                    patched_5d += 1
                            p_j += 1
                if patched_5d:
                    extra_notes.append(
                        f"0x5D CPUID checks bypassed (PDB KiSetFeatureBits, {patched_5d} jumps)"
                    )
                else:
                    extra_notes.append("[WARN] 0x5D CPUID checks signature not found")
            else:
                extra_notes.append("[WARN] 0x5D CPUID checks signature not found")

        # 26H2+ AMD non-SVM K8 fix (gated by MISSING_AMD_SVM; disabled on K10/Intel)
        svm_sig = bytes.fromhex("3d0a0000807228")
        svm_idx = pe.data.find(svm_sig, pl_off, pl_end)
        if svm_idx != -1 and pe.data[
            svm_idx + 7 + 0x28 : svm_idx + 7 + 0x28 + 7
        ] == bytes.fromhex("b9140101c00f32"):
            if (
                pe.data[svm_idx - 14 : svm_idx - 12] == b"\x45\x3a"
                and pe.data[svm_idx - 11] == 0x75
            ):
                svm_rva = pagelk["rva"] + (svm_idx - 11 - pl_off)
                _emit_or_defer(
                    pe, runtime_table, MISSING_AMD_SVM, svm_idx - 11, svm_rva, b"\xeb"
                )
                extra_notes.append(
                    f"AMD non-SVM rdmsr(0xC0010114) bypass @ RVA 0x{svm_rva:08X}"
                )
            else:
                svm_rva = pagelk["rva"] + (svm_idx + 6 - pl_off)
                _emit_or_defer(
                    pe, runtime_table, MISSING_AMD_SVM, svm_idx + 6, svm_rva, b"\x44"
                )
                extra_notes.append(
                    f"AMD non-SVM rdmsr(0xC0010114) bypass (jb) @ RVA 0x{svm_rva:08X}"
                )

        # Early CET wrmsr 0x6A2 bypass (properly unindented; gated by ud_mask)
        cet_sig = bytes.fromhex("b9a20600000f30f30f01e8f3410f0128f30f01ea")
        cet_idx = pe.data.find(cet_sig, pl_off, pl_end)
        if cet_idx != -1 and ud_mask:
            cet_rva = pagelk["rva"] + (cet_idx - pl_off)
            _emit_or_defer(
                pe,
                runtime_table,
                ud_mask,
                cet_idx,
                cet_rva,
                b"\x90" * len(cet_sig),
            )
            extra_notes.append("Early CET wrmsr 0x6A2 bypass")

    # Phase 0 0x3E check (gated by ud_mask)
    ep_rva = struct.unpack_from("<I", pe.data, pe.opt_off + 16)[0]
    ep_off = pe.rva_to_off(ep_rva)
    for ep_delta in (0x165, 0x1A6):
        if ep_off + ep_delta + 5 <= len(pe.data) and pe.data[ep_off + ep_delta] == 0xE8:
            t_rva = (ep_rva + ep_delta + 5) + struct.unpack_from(
                "<i", pe.data, ep_off + ep_delta + 1
            )[0]
            try:
                t_off = pe.rva_to_off(t_rva)
            except ValueError:
                continue
            if pe.data[t_off : t_off + 3] in (
                bytes.fromhex("65488b"),
                bytes.fromhex("654c8b"),
            ):
                if ud_mask:
                    _emit_or_defer(
                        pe, runtime_table, ud_mask, t_off, t_rva, bytes.fromhex("33c0c3")
                    )
                    extra_notes.append(f"Phase 0 0x3E check bypass @ RVA 0x{t_rva:08X}")
                break

    # 7. NOP CET / STAC inside KiInvalidOpcodeFault trap window (gated by ud_mask)
    text = pe.get_section(".text")
    if text is not None and ud_mask:
        tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])
        ki_ud_off = pe.rva_to_off(ki_ud_rva)
        for cet_op in (
            bytes.fromhex("f3480f1eca"),
            bytes.fromhex("f3480f1ec9"),
            bytes.fromhex("f30f0129f30f01ea"),
            bytes.fromhex("f3480faee8"),
            bytes.fromhex("0f01cb"),
        ):
            p = ki_ud_off
            while True:
                k = pe.data.find(cet_op, p, min(tx_end, ki_ud_off + 0x700))
                if k == -1:
                    break
                k_rva = text["rva"] + (k - tx_off)
                _emit_or_defer(
                    pe, runtime_table, ud_mask, k, k_rva, b"\x90" * len(cet_op)
                )
                p = k + len(cet_op)

    # 8. Dynamic Ring 0 SSSE3 / SSE4.1 patches (24H2+) + CPUID 0x0A guard (27H2+, 29529+)
    if need_ssse3 or need_sse41:
        extra_notes.extend(
            patch_ssse3_sse41(
                pe,
                need_ssse3,
                need_sse41,
                runtime_table=runtime_table,
                guard_leaf_0a=is_27h2,
            )
        )

    # 9. Timer / chipset patches
    extra_notes.extend(apply_timer_patches(pe, timer_mode, pdb_syms))

    enabled = [
        k.upper()
        for k in ("cx16", "lahf", "prefetchw", "popcnt", "ssse3", "sse41")
        if cfg.get(k)
    ]
    return {
        "mode": f"Win11 24H2..27H2 ({'+'.join(enabled) if enabled else 'Timer-Only'})",
        "lock_rva": lock_rva,
        "shim_rva": shim_rva,
        "shim_len": shim_len,
        "shim_sec": shim_sec,
        "cx_patched": cx_patched,
        "cx_unmatched": cx_unmatched,
        "ki_ud_rva": ki_ud_rva,
        "ud_rva": ud_rva,
        "ud_len": ud_len,
        "ud_sec": ud_sec,
        "extra": extra_notes,
    }
