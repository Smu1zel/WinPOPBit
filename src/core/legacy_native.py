"""Recovered core of the Win11 24H2..26H2/27H2 legacy ntoskrnl patcher.

This module is a direct port of the user's previously tested
``new_patch_ntoskrnl_legacy.py``.  It keeps the working algorithms which a
byte-pattern ``.popf`` rule cannot express: PDB-assisted symbol lookup,
dynamic POPCNT thunks, the 24H2 #UD handler, CPU gates, 8254/timer fixes and
the dynamic 27H2 SSSE3/SSE4.1 builder.

All machine-code bytes are supplied by the ``legacy_24h2.popf`` payload
params (assembled under ``patches/asm/``); this module only wires them.
"""

from __future__ import annotations

import os
import struct
import sys
import urllib.request

DEFAULT_SHIM = b""
UD_24H2_BIN = b""
POPCNT_CORE_BIN = b""
SSE_CORES_27H2 = b""
UD_27H2_EXT = b""
TIMER_8254_MAGIC = b"WINPOPBIT_8254!"


def set_runtime_blobs(shim: bytes, ud24: bytes, popcnt_core: bytes,
                      sse_cores: bytes = b"", ud27_ext: bytes = b"") -> None:
    global DEFAULT_SHIM, UD_24H2_BIN, POPCNT_CORE_BIN, SSE_CORES_27H2, UD_27H2_EXT
    DEFAULT_SHIM = bytes(shim)
    UD_24H2_BIN = bytes(ud24)
    POPCNT_CORE_BIN = bytes(popcnt_core)
    SSE_CORES_27H2 = bytes(sse_cores)
    UD_27H2_EXT = bytes(ud27_ext)


CX16_PATTERNS = [
    (bytes.fromhex("f0480fc70f"),         bytes.fromhex("41514c8d0f"),         "[rdi]"),
    (bytes.fromhex("f0480fc70e"),         bytes.fromhex("41514c8d0e"),         "[rsi]"),
    (bytes.fromhex("f0490fc708"),         bytes.fromhex("41514d8d08"),         "[r8]"),
    (bytes.fromhex("f0490fc70a"),         bytes.fromhex("41514d8d0a"),         "[r10]"),
    (bytes.fromhex("f0490fc70b"),         bytes.fromhex("41514d8d0b"),         "[r11]"),
    (bytes.fromhex("f0490fc70e"),         bytes.fromhex("41514d8d0e"),         "[r14]"),
    (bytes.fromhex("f0490fc70f"),         bytes.fromhex("41514d8d0f"),         "[r15]"),
    (bytes.fromhex("f0480fc74f20"),       bytes.fromhex("41514c8d4f20"),       "[rdi+0x20]"),
    (bytes.fromhex("f0490fc74920"),       bytes.fromhex("41514d8d4920"),       "[r9+0x20]"),
    (bytes.fromhex("f0490fc74810"),       bytes.fromhex("41514d8d4810"),       "[r8+0x10]"),
    (bytes.fromhex("f0490fc74820"),       bytes.fromhex("41514d8d4820"),       "[r8+0x20]"),
    (bytes.fromhex("f0490fc78800010000"), bytes.fromhex("41514d8d8800010000"), "[r8+0x100]"),
    (bytes.fromhex("f0490fc78850010000"), bytes.fromhex("41514d8d8850010000"), "[r8+0x150]"),
    (bytes.fromhex("f0490fc78860010000"), bytes.fromhex("41514d8d8860010000"), "[r8+0x160]"),
    (bytes.fromhex("f0490fc74e20"),       bytes.fromhex("41514d8d4e20"),       "[r14+0x20]"),
]

# Extra 24H2..26H2+ Ring 0 LOCK CMPXCHG16B encodings appended dynamically to shim
EXTRA_CX16 = [
    (bytes.fromhex("f0490fc78840010000"), bytes.fromhex("41514d8d8840010000"), "[r8+0x140]"),
    (bytes.fromhex("f0490fc74910"),       bytes.fromhex("41514d8d4910"),       "[r9+0x10]"),
]

IMAGE_SCN_MEM_EXECUTE   = 0x20000000
IMAGE_SCN_MEM_READ      = 0x40000000
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_DISCARD   = 0x02000000
IMAGE_SCN_CNT_CODE      = 0x00000020


def align_up(v, a):
    return (v + a - 1) & ~(a - 1)


def pe_checksum(buf: bytearray, csum_off: int) -> int:
    struct.pack_into("<I", buf, csum_off, 0)
    s = 0
    n = len(buf)
    for i in range(0, n - (n & 1), 2):
        s += buf[i] | (buf[i + 1] << 8)
        s = (s & 0xFFFF) + (s >> 16)
    if n & 1:
        s += buf[-1]
        s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (s + n) & 0xFFFFFFFF


class PEImage:
    def __init__(self, data: bytearray):
        self.data = data
        self.pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.pe_off:self.pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Not a valid PE file")
        self.opt_off = self.pe_off + 24
        mach = struct.unpack_from("<H", data, self.pe_off + 4)[0]
        magic = struct.unpack_from("<H", data, self.opt_off)[0]
        if mach == 0x014C or magic == 0x010B:
            raise ValueError(
                "这个是 32 位 (x86) 的 ntoskrnl.exe，请上传 64 位 (x64) ntoskrnl.exe！\n"
                f"(32-bit x86 ntoskrnl detected: Machine=0x{mach:04X}, Magic=0x{magic:04X}; please select a 64-bit x64 ntoskrnl.exe)"
            )
        if mach != 0x8664 or magic != 0x020B:
            raise ValueError(
                f"不是有效的 64 位 (x64) ntoskrnl.exe (Machine=0x{mach:04X}, Magic=0x{magic:04X})，请上传 64 位 ntoskrnl.exe！"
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
        self.sections = []
        self._load_sections()

    def _load_sections(self):
        self.sections = []
        for i in range(self.num_sec):
            o = self.sec_off + i * 40
            name = self.data[o:o + 8].rstrip(b"\x00").decode("latin1")
            vsz, rva, rsz, roff = struct.unpack_from("<IIII", self.data, o + 8)
            ch = struct.unpack_from("<I", self.data, o + 36)[0]
            self.sections.append({
                "idx": i, "hdr_off": o, "name": name,
                "vsz": vsz, "rva": rva, "rsz": rsz, "roff": roff, "ch": ch
            })

    def get_section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def rva_to_off(self, rva):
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
            raise RuntimeError(".data BSS page is full; cannot reserve 16-byte lock without moving sections")
        struct.pack_into("<I", self.data, sec["hdr_off"] + 8, new_vsz)
        sec["vsz"] = new_vsz
        return lock_rva

    def _strip_certificate_if_tail(self):
        sec_dir_off = self.opt_off + 112 + 4 * 8
        cert_off, cert_sz = struct.unpack_from("<II", self.data, sec_dir_off)
        if cert_off and cert_sz and cert_off + cert_sz == len(self.data):
            del self.data[cert_off:]
        struct.pack_into("<II", self.data, sec_dir_off, 0, 0)

    def _expand_section_raw_in_page(self, s: dict, new_vsz: int):
        """Grow section SizeOfRawData within its existing virtual page (0 RVA changes, 0 new sections)."""
        new_rsz = align_up(new_vsz, self.file_align)
        delta = new_rsz - s["rsz"]
        if delta <= 0:
            return
        self._strip_certificate_if_tail()
        insert_pos = s["roff"] + s["rsz"]
        self.data[insert_pos:insert_pos] = b"\x00" * delta
        # Update this section's SizeOfRawData
        struct.pack_into("<I", self.data, s["hdr_off"] + 16, new_rsz)
        s["rsz"] = new_rsz
        # Shift PointerToRawData for all sections whose raw data starts at or after insert_pos
        for other in self.sections:
            if other["idx"] != s["idx"] and other["roff"] >= insert_pos and other["rsz"] > 0:
                new_roff = other["roff"] + delta
                struct.pack_into("<I", self.data, other["hdr_off"] + 20, new_roff)
                other["roff"] = new_roff
        # Shift Debug Directory PointerToRawData entries if present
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

    def find_or_alloc_exec_cave(self, size: int, preferred_names) -> tuple:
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
                sec_bytes = self.data[s["roff"]:s["roff"] + s["rsz"]]
                last_nz = len(sec_bytes) - 1
                while last_nz >= 0 and sec_bytes[last_nz] in (0x00, 0xCC):
                    last_nz -= 1
                start_rel = align_up(last_nz + 1, 16)
            if start_rel + size <= s["rsz"]:
                off = s["roff"] + start_rel
                region = self.data[off:off + size]
                if all(b in (0x00, 0xCC) for b in region):
                    new_vsz = max(s["vsz"], start_rel + size)
                    new_ch = s["ch"] | IMAGE_SCN_MEM_NOT_PAGED | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
                    struct.pack_into("<I", self.data, s["hdr_off"] + 8, new_vsz)
                    struct.pack_into("<I", self.data, s["hdr_off"] + 36, new_ch)
                    s["vsz"] = new_vsz
                    s["ch"] = new_ch
                    return (s["rva"] + start_rel, off, s["name"])

        # Pass 2: grow SizeOfRawData within the section's existing virtual page (FileAlign=0x200 kernels: Win8.1..Win10 22H2)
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
                new_ch = s["ch"] | IMAGE_SCN_MEM_NOT_PAGED | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
                struct.pack_into("<I", self.data, s["hdr_off"] + 8, new_vsz)
                struct.pack_into("<I", self.data, s["hdr_off"] + 36, new_ch)
                s["vsz"] = new_vsz
                s["ch"] = new_ch
                return (s["rva"] + start_rel, off, s["name"])

        # Fallback: append a clean 4KB non-paged executable `.udshim` section
        hdr_end = self.sec_off + self.num_sec * 40
        if hdr_end + 40 > self.size_of_headers:
            raise RuntimeError("No free space in PE section header table to append .udshim")
        last = max(self.sections, key=lambda x: x["rva"])
        new_rva = align_up(last["rva"] + max(last["vsz"], last["rsz"]), self.sec_align)
        self._strip_certificate_if_tail()
        new_roff = align_up(len(self.data), self.file_align)
        if len(self.data) < new_roff:
            self.data.extend(b"\x00" * (new_roff - len(self.data)))
        sec_raw_sz = align_up(max(size, 0x1000), self.file_align)
        self.data.extend(b"\x00" * sec_raw_sz)

        new_ch = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED
        hdr = struct.pack(
            "<8sIIIIIIHHI",
            b".udshim\x00",
            size,
            new_rva,
            sec_raw_sz,
            new_roff,
            0, 0, 0, 0,
            new_ch,
        )
        self.data[hdr_end:hdr_end + 40] = hdr
        self.num_sec += 1
        struct.pack_into("<H", self.data, self.pe_off + 6, self.num_sec)
        new_soi = align_up(new_rva + sec_raw_sz, self.sec_align)
        struct.pack_into("<I", self.data, self.size_of_image_off, new_soi)
        self._load_sections()
        return (new_rva, new_roff, ".udshim")

def find_ki_invalid_opcode_fault(pe: PEImage, pdb_syms=None) -> int:
    if pdb_syms and "KiInvalidOpcodeFault" in pdb_syms:
        return pdb_syms["KiInvalidOpcodeFault"]
    """Locate KiInvalidOpcodeFault via trap prologue pattern + INITDATA IDT table cross-check."""
    text = pe.get_section(".text")
    if text is None:
        raise RuntimeError(".text section not found")
    tb = pe.data[text["roff"]:text["roff"] + text["rsz"]]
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
        raise RuntimeError(f"Expected >= 7 trap prologues in .text, found {len(traps)}")

    candidate = traps[6]
    if pe.data[pe.rva_to_off(candidate):pe.rva_to_off(candidate) + 5] != b"\x48\x83\xec\x08\x55":
        # Build 29712+: locate IDT Vector 6 entry directly in INITDATA (`[qword 6, handler_va]`)
        initdata_s = pe.get_section("INITDATA")
        if initdata_s is not None:
            idb_s = pe.data[initdata_s["roff"]:initdata_s["roff"] + initdata_s["rsz"]]
            valid_set = {t for t in traps if pe.data[pe.rva_to_off(t):pe.rva_to_off(t) + 5] == b"\x48\x83\xec\x08\x55"}
            for p_i in range(0, len(idb_s) - 16, 8):
                if struct.unpack_from("<Q", idb_s, p_i)[0] == 6:
                    va = struct.unpack_from("<Q", idb_s, p_i + 8)[0]
                    rva_c = va - pe.image_base
                    if rva_c in valid_set:
                        candidate = rva_c
                        break
    off = pe.rva_to_off(candidate)
    if pe.data[off:off + 5] != b"\x48\x83\xec\x08\x55":
        raise RuntimeError(
            f"KiInvalidOpcodeFault candidate 0x{candidate:X} prologue is "
            f"{pe.data[off:off+5].hex()}, expected 4883ec0855 (already patched?)"
        )

    initdata = pe.get_section("INITDATA")
    if initdata is not None:
        va_bytes = struct.pack("<Q", pe.image_base + candidate)
        idb = pe.data[initdata["roff"]:initdata["roff"] + initdata["rsz"]]
        if idb.find(va_bytes) == -1:
            print(f"[WARN] 0x{candidate:X} not found in INITDATA table; proceeding with traps[6]")
    return candidate


def decode_popcnt64_insn(buf: bytes, pos: int):
    """
    Decode 64-bit `F3 4x 0F B8 ModRM [SIB] [disp]`.
    Returns (insn_len, push_src_bytes, pop_dst_bytes) or None.
    """
    rex = buf[pos + 1]
    if not (0x48 <= rex <= 0x4F):
        return None
    modrm = buf[pos + 4]
    mod = (modrm >> 6) & 3
    reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
    rm  = (modrm & 7) | ((rex & 1) << 3)
    idx_ext = (rex & 2) << 2

    if reg < 8:
        pop_dst = bytes([0x58 + reg])
    else:
        pop_dst = bytes([0x41, 0x58 + (reg - 8)])

    if mod == 3:
        if rm < 8:
            push_src = bytes([0x50 + rm])
        else:
            push_src = bytes([0x41, 0x50 + (rm - 8)])
        return (5, push_src, pop_dst)

    cur = 5
    has_sib = (rm & 7) == 4
    sib = 0
    if has_sib:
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

    disp_bytes = bytes(buf[pos + cur : pos + cur + disp_len])
    total_len = cur + disp_len

    new_rex = 0x40
    if rex & 1:
        new_rex |= 0x01
    if rex & 2:
        new_rex |= 0x02
    new_modrm = (mod << 6) | (6 << 3) | (modrm & 7)

    # Adjust [rsp + disp] / [rsp] by +8 because `call` pushed return address
    if has_sib and ((sib & 7) | ((rex & 1) << 3)) == 4:
        if mod == 0:
            new_modrm = (1 << 6) | (6 << 3) | 4
            disp_bytes = b"\x08"
        elif mod == 1:
            d = struct.unpack("b", disp_bytes)[0] + 8
            if -128 <= d <= 127:
                disp_bytes = struct.pack("b", d)
            else:
                new_modrm = (2 << 6) | (6 << 3) | 4
                disp_bytes = struct.pack("<i", d)
        elif mod == 2:
            d = struct.unpack("<i", disp_bytes)[0] + 8
            disp_bytes = struct.pack("<i", d)

    push_src = bytearray()
    if new_rex != 0x40:
        push_src.append(new_rex)
    push_src.append(0xFF)
    push_src.append(new_modrm)
    if has_sib:
        push_src.append(sib)
    push_src.extend(disp_bytes)
    return (total_len, bytes(push_src), pop_dst)


def scan_ring0_popcnt64(pe: PEImage):
    sites = []
    for s in pe.sections:
        if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE):
            continue
        if s["name"] in (".udshim",):
            continue
        end = s["roff"] + min(s["vsz"], s["rsz"])
        pos = s["roff"]
        while pos < end - 4:
            if pe.data[pos] == 0xF3 and 0x48 <= pe.data[pos + 1] <= 0x4F and pe.data[pos + 2] == 0x0F and pe.data[pos + 3] == 0xB8:
                dec = decode_popcnt64_insn(pe.data, pos)
                if dec is not None:
                    tlen, push_src, pop_dst = dec
                    sites.append((pos, s["rva"] + (pos - s["roff"]), tlen, (push_src, pop_dst)))
                    pos += tlen
                    continue
            pos += 1
    return sites


def get_pe_build_number(pe: PEImage) -> int:
    """Read Windows build number from .rsrc VS_FIXEDFILEINFO (e.g. 26100, 26200, 26300, 29712)."""
    rsrc = pe.get_section(".rsrc")
    search_buf = pe.data[rsrc["roff"]:rsrc["roff"] + rsrc["rsz"]] if rsrc else pe.data
    idx = search_buf.find(b"\xbd\x04\xef\xfe")
    if idx != -1 and idx + 16 <= len(search_buf):
        _, ls = struct.unpack_from("<II", search_buf, idx + 8)
        return (ls >> 16) & 0xFFFF
    return 0




# ---------------------------------------------------------------------------
# Microsoft PDB Symbol Resolver (RSDS -> local cache / msdl.microsoft.com)
# ---------------------------------------------------------------------------
PDB_TARGET_SYMBOLS = {
    "KiInvalidOpcodeFault",
    "KiCpuFeatureTable",
    "KiSetFeatureBits",
    "HalpHpetDiscover",
    "HalpApicTimerIsInvariant",
    "HalProcessorIdle",
    "HalpTimerRegister",
    "HalpHvWatchdogDiscover",
    "HalpHvWatchdogInit",
    "HalpHvWatchdogStop",
    "HalpHvWatchdogArm",
    "HalpHvTimerAcknowledgeInterrupt",
}


def extract_rsds(pe: PEImage):
    """Return (pdb_name, guid_age_hex) from PE Debug Directory RSDS, or (None, None)."""
    magic = struct.unpack_from("<H", pe.data, pe.opt_off)[0]
    dd_off = pe.opt_off + (112 if magic == 0x20B else 96)
    if dd_off + 7 * 8 > len(pe.data):
        return None, None
    dbg_rva, dbg_sz = struct.unpack_from("<II", pe.data, dd_off + 6 * 8)
    if not dbg_rva or not dbg_sz:
        return None, None
    doff = pe.rva_to_off(dbg_rva)
    if doff is None:
        return None, None
    for j in range(dbg_sz // 28):
        entry = pe.data[doff + j * 28:doff + (j + 1) * 28]
        if len(entry) < 28:
            break
        typ, sz_raw, _addr_rva, ptr_raw = struct.unpack_from("<IIII", entry, 12)
        if typ == 2 and ptr_raw and ptr_raw + sz_raw <= len(pe.data):
            cv = pe.data[ptr_raw:ptr_raw + sz_raw]
            if cv[:4] == b"RSDS" and len(cv) >= 25:
                g1, g2, g3 = struct.unpack_from("<IHH", cv, 4)
                g4 = cv[12:20].hex().upper()
                age = struct.unpack_from("<I", cv, 20)[0]
                pdb = cv[24:].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                pdb = os.path.basename(pdb)
                sig = f"{g1:08X}{g2:04X}{g3:04X}{g4}{age:x}"
                return pdb, sig
    return None, None


def parse_pdb_publics(pdb_bytes: bytes, pe: PEImage, wanted: set) -> dict:
    """Pure-Python MSF 7.00 PDB public symbol (S_PUB32) -> PE RVA parser."""
    msf_magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    if not pdb_bytes.startswith(msf_magic) or len(pdb_bytes) < 0x38:
        raise ValueError("Invalid PDB MSF 7.00 header")
    page_sz, _fbm, num_pages, dir_sz, _res, root_map_pg = struct.unpack_from("<IIIIII", pdb_bytes, 0x20)

    def read_stream_by_pages(pages, total_sz):
        out = bytearray()
        rem = total_sz
        for pg in pages:
            take = min(page_sz, rem)
            off = pg * page_sz
            out.extend(pdb_bytes[off:off + take])
            rem -= take
            if rem <= 0:
                break
        return bytes(out)

    n_dir_pages = (dir_sz + page_sz - 1) // page_sz
    n_map_entries = (n_dir_pages * 4 + page_sz - 1) // page_sz
    root_map_off = root_map_pg * page_sz
    dir_pages = struct.unpack_from(f"<{n_dir_pages}I", pdb_bytes, root_map_off)
    dir_bytes = read_stream_by_pages(dir_pages, dir_sz)

    num_streams = struct.unpack_from("<I", dir_bytes, 0)[0]
    sizes = struct.unpack_from(f"<{num_streams}I", dir_bytes, 4)
    pos = 4 + num_streams * 4
    streams = []
    for sz in sizes:
        if sz == 0xFFFFFFFF or sz == 0:
            streams.append((0, ()))
        else:
            np = (sz + page_sz - 1) // page_sz
            pgs = struct.unpack_from(f"<{np}I", dir_bytes, pos)
            pos += np * 4
            streams.append((sz, pgs))

    if len(streams) <= 3 or streams[3][0] < 24:
        raise ValueError("PDB missing DBI stream")
    dbi = read_stream_by_pages(streams[3][1], streams[3][0])
    sym_rec_stream = struct.unpack_from("<H", dbi, 20)[0]
    if sym_rec_stream == 0xFFFF or sym_rec_stream >= len(streams):
        raise ValueError("PDB missing SymRecordStream")
    sym_data = read_stream_by_pages(streams[sym_rec_stream][1], streams[sym_rec_stream][0])

    found = {}
    i = 0
    n = len(sym_data)
    while i + 4 <= n:
        rec_len, rec_typ = struct.unpack_from("<HH", sym_data, i)
        if rec_len < 2 or i + 2 + rec_len > n:
            break
        if rec_typ == 0x110E and rec_len >= 13:  # S_PUB32
            _flags, seg_off, seg_idx = struct.unpack_from("<IIH", sym_data, i + 4)
            raw_name = sym_data[i + 14:i + 2 + rec_len].split(b"\x00", 1)[0]
            name = raw_name.decode("utf-8", errors="ignore")
            if name in wanted and 1 <= seg_idx <= len(pe.sections):
                found[name] = pe.sections[seg_idx - 1]["rva"] + seg_off
                if len(found) == len(wanted):
                    break
        i += 2 + rec_len
    return found


def resolve_pdb_symbols(pe: PEImage, mode: str = "auto", cache_dir: str = None):
    """Resolve kernel symbols via local PDB cache or msdl.microsoft.com.
    mode: 'off' | 'auto' (local cache, download if online) | 'on' (force download if missing).
    Returns (dict_name_to_rva, status_note).
    """
    if mode == "off":
        return {}, "PDB lookup disabled"
    pdb_name, sig = extract_rsds(pe)
    if not pdb_name or not sig:
        return {}, "PDB RSDS debug directory not found"

    search_roots = []
    if cache_dir:
        search_roots.append(cache_dir)
    env_sym = os.environ.get("_NT_SYMBOL_PATH", "")
    for part in env_sym.split(";"):
        for sub in part.split("*"):
            if sub and not sub.lower().startswith(("srv", "http")):
                search_roots.append(sub)
    base_dir = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv else "."
    search_roots.extend([os.path.join(base_dir, "symbols"), r"C:\Symbols"])

    pdb_bytes = None
    src_desc = ""
    for root in search_roots:
        cand = os.path.join(root, pdb_name, sig, pdb_name)
        if os.path.isfile(cand):
            with open(cand, "rb") as f:
                pdb_bytes = f.read()
            src_desc = f"local cache ({cand})"
            break

    if pdb_bytes is None and mode in ("auto", "on"):
        url = f"https://msdl.microsoft.com/download/symbols/{pdb_name}/{sig}/{pdb_name}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                pdb_bytes = resp.read()
            save_root = cache_dir or os.path.join(base_dir, "symbols")
            save_dir = os.path.join(save_root, pdb_name, sig)
            os.makedirs(save_dir, exist_ok=True)
            save_path = os.path.join(save_dir, pdb_name)
            with open(save_path, "wb") as f:
                f.write(pdb_bytes)
            src_desc = f"msdl.microsoft.com -> {save_path}"
        except Exception as e:
            return {}, f"PDB offline/skip ({pdb_name}/{sig}: {e})"

    if pdb_bytes is None:
        return {}, f"PDB not cached ({pdb_name}/{sig})"

    try:
        syms = parse_pdb_publics(pdb_bytes, pe, PDB_TARGET_SYMBOLS)
        return syms, f"PDB loaded from {src_desc} ({len(syms)}/{len(PDB_TARGET_SYMBOLS)} symbols)"
    except Exception as e:
        return {}, f"PDB parse failed ({e})"


def apply_timer_patches(pe: PEImage, timer_mode: str, pdb_syms=None):
    """Apply HPET un-blacklist or APIC-invariant + No-HLT patches (24H2..26H2 / 27H2)."""
    notes = []
    if timer_mode == "none":
        return notes
    if timer_mode == "8254" and TIMER_8254_MAGIC in pe.data:
        return notes

    text = pe.get_section(".text")
    tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])

    pdb_syms = pdb_syms or {}
    if timer_mode == "hpet":
        # Un-blacklist NVIDIA 0x10DE HPET in HalpHpetDiscover: `81 fb de 10 00 00 75 0c` -> `eb 0c`
        sig = bytes.fromhex("81fbde100000750c")
        hpet_s, hpet_e = tx_off, tx_end
        if "HalpHpetDiscover" in pdb_syms:
            h_off = pe.rva_to_off(pdb_syms["HalpHpetDiscover"])
            if h_off is not None:
                hpet_s, hpet_e = h_off, min(tx_end, h_off + 0x500)
        idx = pe.data.find(sig, hpet_s, hpet_e)
        if idx != -1:
            pe.data[idx + 6] = 0xEB
            rva = text["rva"] + (idx - tx_off)
            notes.append(f"HalpHpetDiscover NVIDIA 0x10DE un-blacklisted @ RVA 0x{rva:08X}")
        else:
            notes.append("[WARN] HalpHpetDiscover 0x10DE signature not found")
        return notes

    if timer_mode in ("apic", "apic-nohlt"):
        # 1. Bypass HalpApicTimerIsInvariant (PDB RVA first, signature fallback)
        apic_done = False
        if "HalpApicTimerIsInvariant" in pdb_syms:
            rva = pdb_syms["HalpApicTimerIsInvariant"]
            fn_start = pe.rva_to_off(rva)
            if fn_start is not None:
                pe.data[fn_start:fn_start + 3] = bytes.fromhex("b001c3")
                notes.append(f"HalpApicTimerIsInvariant -> mov al,1;ret @ RVA 0x{rva:08X} (PDB)")
                apic_done = True
        if not apic_done:
            sig_fam = bytes.fromhex("80784015")
            idx = pe.data.find(sig_fam, tx_off, tx_end)
            if idx != -1:
                fn_start = pe.data.rfind(bytes.fromhex("4055488bec"), max(tx_off, idx - 0x180), idx)
                if fn_start != -1:
                    pe.data[fn_start:fn_start + 3] = bytes.fromhex("b001c3")
                    rva = text["rva"] + (fn_start - tx_off)
                    notes.append(f"HalpApicTimerIsInvariant -> mov al,1;ret @ RVA 0x{rva:08X}")
                else:
                    notes.append("[WARN] HalpApicTimerIsInvariant prologue not found")
            else:
                notes.append("[WARN] HalpApicTimerIsInvariant Family<0x15 signature not found")

        if timer_mode == "apic":
            return notes

        # 2. Replace `sti; hlt; ret` in HalProcessorIdle (.text)
        hlt1 = pe.data.find(bytes.fromhex("fbf4c3"), tx_off, tx_end)
        if hlt1 != -1 and pe.data[hlt1 - 1] in (0x28, 0x90, 0xCC):
            pe.data[hlt1 + 1] = 0x90
            rva = text["rva"] + (hlt1 - tx_off)
            notes.append(f"HalProcessorIdle HLT->NOP @ RVA 0x{rva:08X}")

        # 3. Replace `sti; hlt; cli; ret` in MINIEX
        miniex = pe.get_section("MINIEX")
        if miniex is not None:
            m_off, m_end = miniex["roff"], miniex["roff"] + min(miniex["vsz"], miniex["rsz"])
            p = m_off
            m_cnt = 0
            while True:
                k = pe.data.find(bytes.fromhex("fbf4fac3"), p, m_end)
                if k == -1:
                    break
                if k > m_off and pe.data[k - 1] == 0x90:
                    pe.data[k - 1:k + 4] = bytes.fromhex("fb9090fac3")
                else:
                    pe.data[k + 1] = 0x90
                m_cnt += 1
                p = k + 4
            if m_cnt:
                notes.append(f"MINIEX idle HLT->NOP ({m_cnt} sites)")
        return notes

    if timer_mode == "8254":
        # Restore PC/AT 8254 PIT (v38 verified on Win11 24H2 Athlon 64 + nForce4, keeps native HLT):
        #   - Hijacks HalpHvWatchdogDiscover -> dynamic ASLR-safe Discover stub -> HalpTimerRegister
        #   - CFG-valid hosts: Init, Stop, Ack, Arm -> jmp fothk ArmTimer (Mode 2, 0x4A9 floor, pushfq/cli)
        #   - Skips faulty BIOS MADT Type 2 override for ISA IRQ 0 so IRQ 0 routes to IOAPIC Inti00
        def _pdb_off(name):
            r = pdb_syms.get(name)
            return pe.rva_to_off(r) if r is not None else -1

        init_off = _pdb_off("HalpHvWatchdogInit")
        if init_off == -1:
            init_off = pe.data.find(bytes.fromhex("b80200000033d2b9100100400f30"), tx_off, tx_end)
        stop_off = _pdb_off("HalpHvWatchdogStop")
        if stop_off == -1:
            stop_off = pe.data.find(bytes.fromhex("33c0b91001004033d20f30c3"), tx_off, tx_end)
        arm_off = _pdb_off("HalpHvWatchdogArm")
        if arm_off == -1:
            arm_off = pe.data.find(bytes.fromhex("498bd0498bc048c1ea20b9110100400f30"), tx_off, tx_end)
        ack_off = _pdb_off("HalpHvTimerAcknowledgeInterrupt")
        if ack_off == -1:
            ack_off = pe.data.find(bytes.fromhex("658b0425a4010000488d0440488b44c1"), tx_off, tx_end)
        if min(init_off, stop_off, arm_off, ack_off) == -1:
            raise RuntimeError("8254 PIT: required HalpHvWatchdog*/Ack signatures not found in this kernel.")

        disc_off = _pdb_off("HalpHvWatchdogDiscover")
        if disc_off == -1:
            cpuid_off = pe.data.rfind(bytes.fromhex("b8030000400fa2"), max(tx_off, init_off - 0x200), init_off)
            disc_off  = pe.data.rfind(bytes.fromhex("48895c240855"), max(tx_off, cpuid_off - 0x80), cpuid_off) if cpuid_off != -1 else -1

        def off_to_rva(off):
            return text["rva"] + (off - tx_off)

        halp_timer_reg_rva = pdb_syms.get("HalpTimerRegister")
        if halp_timer_reg_rva is None and disc_off != -1:
            caps_off = pe.data.find(bytes.fromhex("20800200"), disc_off, min(tx_end, disc_off + 0x180))
            reg_call_off = pe.data.find(b"\xe8", caps_off, caps_off + 0x10) if caps_off != -1 else -1
            if reg_call_off != -1:
                reg_call_rva = off_to_rva(reg_call_off)
                halp_timer_reg_rva = reg_call_rva + 5 + struct.unpack_from("<i", pe.data, reg_call_off + 1)[0]
        if disc_off == -1 or halp_timer_reg_rva is None:
            raise RuntimeError("8254 PIT: HalpHvWatchdogDiscover / HalpTimerRegister not found.")

        init_rva = off_to_rva(init_off)
        stop_rva = off_to_rva(stop_off)
        arm_rva  = off_to_rva(arm_off)
        ack_rva  = off_to_rva(ack_off)
        disc_rva = off_to_rva(disc_off)

        # Find 0x90-byte zero cave in .data (16-byte aligned)
        data_sec = pe.get_section(".data")
        if data_sec is None:
            raise RuntimeError("8254 PIT: .data section not found.")
        d_start = data_sec["roff"]
        d_end = d_start + min(data_sec["vsz"], data_sec["rsz"])
        desc_off = -1
        scan = ((d_start + 0x2000 + 15) // 16) * 16
        while scan + 0x90 <= d_end:
            if pe.data[scan:scan + 0x90] == b"\x00" * 0x90:
                desc_off = scan
                break
            scan += 16
        if desc_off == -1:
            raise RuntimeError("8254 PIT: no 0x90-byte zero cave found in .data.")
        desc_rva = data_sec["rva"] + (desc_off - d_start)

        # Allocate 0x100-byte non-paged executable cave (fothk / .text / KVASCODE / PAGELK)
        cave_rva, cave_off, cave_sec = pe.find_or_alloc_exec_cave(0x100 + len(TIMER_8254_MAGIC), ["fothk", "KVASCODE", ".text", "PAGELK"])
        stub_disc_rva = cave_rva
        stub_arm_rva  = cave_rva + 0x90
        stub_madt_rva = cave_rva + 0xD0

        # 1. Patch CFG-valid hosts
        pe.data[init_off:init_off + 3] = bytes.fromhex("33c0c3")  # xor eax,eax; ret
        pe.data[stop_off:stop_off + 1] = b"\xc3"                  # ret
        pe.data[ack_off:ack_off + 1]   = b"\xc3"                  # ret
        pe.data[arm_off:arm_off + 5]   = b"\xe9" + struct.pack("<i", stub_arm_rva - (arm_rva + 5))
        pe.data[disc_off:disc_off + 5] = b"\xe9" + struct.pack("<i", stub_disc_rva - (disc_rva + 5))

        # 2. Populate .data TIMER_INITIALIZATION_BLOCK (Caps=0x160: OneShot|Periodic|ISA_IRQ, Freq=1193182, KnownType=4)
        struct.pack_into("<II", pe.data, desc_off + 0x00, 1, 0x90)
        struct.pack_into("<IQ", pe.data, desc_off + 0x64, 0x10, 0x1234DE)
        struct.pack_into("<IIIII", pe.data, desc_off + 0x74, 0x160, 0, 0, 0, 0)
        struct.pack_into("<I", pe.data, desc_off + 0x88, 4)

        # 3. Build dynamic ASLR-safe Discover stub
        def _lea_rip(reg_code, cur_rva, target_rva):
            return bytes([0x48, 0x8D, 0x05 | (reg_code << 3)]) + struct.pack("<i", target_rva - (cur_rva + 7))

        dc = bytearray()
        cur = stub_disc_rva
        def _emit(b):
            nonlocal cur
            dc.extend(b)
            cur += len(b)

        _emit(b"\x48\x83\xec\x28")
        _emit(_lea_rip(1, cur, desc_rva))
        _emit(_lea_rip(0, cur, init_rva)); _emit(b"\x48\x89\x41\x08")
        _emit(_lea_rip(0, cur, ack_rva));  _emit(b"\x48\x89\x41\x18")
        _emit(_lea_rip(0, cur, arm_rva));  _emit(b"\x48\x89\x41\x20")
        _emit(_lea_rip(0, cur, stop_rva)); _emit(b"\x48\x89\x41\x28")
        _emit(b"\x33\xd2")
        _emit(b"\xe8" + struct.pack("<i", halp_timer_reg_rva - (cur + 5)))
        _emit(b"\x48\x83\xc4\x28\xc3")
        assert len(dc) <= 0x90
        pe.data[cave_off:cave_off + 0x90] = dc.ljust(0x90, b"\xcc")

        # 4. Build ArmTimer stub (Mode 2 Periodic 0x34 for edx=2/3, 0x4A9 floor, pushfq/cli atomic I/O)
        arm_stub = bytes.fromhex(
            "83ea0283fa017606b8bb0000c0c3"
            "4181f8a9040000730641b8a9040000"
            "9cfab034ba43000000ee418ac041c1e808ba40000000ee418ac0ee9d33c0c3"
        )
        pe.data[cave_off + 0x90:cave_off + 0xD0] = arm_stub.ljust(0x40, b"\xcc")

        # 5. Skip faulty MADT Type 2 override for ISA IRQ 0 -> route IRQ 0 to IOAPIC Inti00
        madt_call_off = -1
        p_m = tx_off
        while True:
            k = pe.data.find(bytes.fromhex("8b4f04488d542470e8"), p_m, tx_end)
            if k == -1:
                break
            if pe.data[k - 9:k - 7] == bytes.fromhex("80f9") and pe.data[k - 18:k - 16] == bytes.fromhex("80fa"):
                madt_call_off = k + 8
                break
            p_m = k + 1
        if madt_call_off == -1:
            p_m = tx_off
            while True:
                k = pe.data.find(bytes.fromhex("8b4f04488d9424"), p_m, tx_end)
                if k == -1:
                    break
                if pe.data[k + 11] == 0xE8 and pe.data[k - 9:k - 7] == bytes.fromhex("80f9") and pe.data[k - 17:k - 15] == bytes.fromhex("3c02"):
                    madt_call_off = k + 11
                    break
                p_m = k + 1
        if madt_call_off != -1:
            madt_call_rva = off_to_rva(madt_call_off)
            gsi_to_line_rva = madt_call_rva + 5 + struct.unpack_from("<i", pe.data, madt_call_off + 1)[0]
            pe.data[madt_call_off:madt_call_off + 5] = b"\xe8" + struct.pack("<i", stub_madt_rva - (madt_call_rva + 5))
            madt_hook = bytearray.fromhex("807f0300751b52b80000008066baf80cefb2fced5a663dde107506b8010000c0c3")
            madt_hook += b"\xe9" + struct.pack("<i", gsi_to_line_rva - (stub_madt_rva + len(madt_hook) + 5))
            pe.data[cave_off + 0xD0:cave_off + 0x100] = madt_hook.ljust(0x30, b"\xcc")
            notes.append(f"MADT IRQ0->Inti00 skip hook (NVIDIA 0x10DE auto-detect) @ RVA 0x{madt_call_rva:08X} -> 0x{stub_madt_rva:08X}")
        else:
            notes.append("[WARN] MADT Type 2 override site not found")

        notes.append(
            f"8254 PIT restored (Caps=0x160, Mode2+CLI): Discover 0x{disc_rva:08X} -> 0x{stub_disc_rva:08X} ({cave_sec}), "
            f"Desc .data 0x{desc_rva:08X}, Arm 0x{arm_rva:08X} -> 0x{stub_arm_rva:08X}"
        )
        pe.data[(cave_off + 0x100):(cave_off + 0x100 + len(TIMER_8254_MAGIC))] = TIMER_8254_MAGIC
        return notes

    raise ValueError(f"Unknown timer mode: {timer_mode}")



def patch_disable_kva_shadow(pe: PEImage):
    """Disable Meltdown KVA Shadow in-kernel (KiInitializeKvaShadowing -> mov eax, 1; ret).
    Prevents Intel KVA Shadow double-SWAPGS / CR3-mismatch Triple Faults on Core 2 / Celeron / P4
    without requiring manual registry edits (FeatureSettingsOverride=3), and avoids TLB flush overhead
    on pre-PCID CPUs. Safe no-op on kernels without KVASCODE (Win8.1 / Win10 1507-1709).
    """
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
    pe.data[fn_off:fn_off + 6] = b"\xb8\x01\x00\x00\x00\xc3"  # mov eax, 1; ret
    return fn_start


def patch_legacy_kernel(pe: PEImage, shim_bytes: bytes, ud_bytes: bytes, ud_rva_override=None, cfg=None, pdb_syms=None):
    """Patch Win10 (1507..22H2) and Win11 (21H2..23H2) according to selected missing CPU features."""
    if cfg is None:
        cfg = {"cx16": True, "lahf": True, "prefetchw": True, "popcnt": False}

    need_cx16 = cfg.get("cx16", True)
    need_ud = need_cx16 or cfg.get("lahf", True) or cfg.get("prefetchw", True)
    if not need_ud:
        raise RuntimeError("在 Win8.1 / Win10 1507-22H2 / Win11 21H2-23H2 下未勾选任何缺失指令集（CMPXCHG16B / LAHF / PREFETCHW），无需修补。")

    ki_ud_rva = ud_rva_override if ud_rva_override is not None else find_ki_invalid_opcode_fault(pe, pdb_syms)
    ki_ud_off = pe.rva_to_off(ki_ud_rva)

    lock_rva = 0
    shim_rva = 0
    shim_len = 0
    shim_sec = "-"
    patched_sites = 0
    unmatched_sites = []

    if need_cx16:
        lock_rva = pe.alloc_data_bss_lock()
        shim = bytearray(shim_bytes)
        shim_len = len(shim)
        p_lock = shim.find(b"\x44\x33\x22\x11")
        if p_lock == -1 or shim.find(b"\x44\x33\x22\x11", p_lock + 1) != -1:
            raise ValueError("shim.bin must contain exactly one 44 33 22 11 placeholder")

        shim_rva, shim_off, shim_sec = pe.find_or_alloc_exec_cave(
            len(shim), ["KVASCODE", "POOLCODE", "NONPAGED", "RETPOL", ".text", "fothk"]
        )
        struct.pack_into("<i", shim, p_lock, lock_rva - (shim_rva + p_lock + 4))
        pe.data[shim_off:shim_off + len(shim)] = shim

        thunk_rvas = {}
        for cx_pat, th_sig, label in CX16_PATTERNS:
            idx = shim.find(th_sig)
            if idx == -1:
                raise ValueError(f"Missing thunk {label} ({th_sig.hex()}) in shim.bin")
            thunk_rvas[cx_pat] = (shim_rva + idx, label)

        for s in pe.sections:
            if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE) or (s["ch"] & IMAGE_SCN_MEM_DISCARD):
                continue
            if s["name"] == ".udshim":
                continue
            end_off = s["roff"] + min(s["vsz"], s["rsz"])
            pos = s["roff"]
            while pos < end_off - 4:
                if shim_off <= pos < shim_off + len(shim):
                    pos = shim_off + len(shim)
                    continue
                if pe.data[pos] == 0xF0 and pe.data[pos + 1] in (0x48, 0x49) and pe.data[pos + 2] == 0x0F and pe.data[pos + 3] == 0xC7:
                    modrm = pe.data[pos + 4]
                    if (modrm & 0x38) == 0x08 and (modrm & 0xC0) != 0xC0:
                        site_rva = s["rva"] + (pos - s["roff"])
                        matched = False
                        for cx_pat, (th_rva, label) in thunk_rvas.items():
                            n = len(cx_pat)
                            if pe.data[pos:pos + n] == cx_pat:
                                pe.data[pos:pos + n] = b"\xE8" + struct.pack("<i", th_rva - (site_rva + 5)) + b"\x90" * (n - 5)
                                patched_sites += 1
                                pos += n
                                matched = True
                                break
                        if not matched:
                            unmatched_sites.append((hex(site_rva), pe.data[pos:pos + 9].hex()))
                            pos += 5
                        continue
                pos += 1

    ud = bytearray(ud_bytes)
    p_cx = ud.find(b"\x44\x33\x22\x11")
    p_fb = ud.find(b"\x88\x77\x66\x55")
    if p_cx == -1 or p_fb == -1:
        raise ValueError("ud_handler binary must contain 44 33 22 11 and 88 77 66 55 placeholders")

    ud_rva, ud_off, ud_sec = pe.find_or_alloc_exec_cave(
        len(ud), ["KVASCODE", "POOLCODE", "NONPAGED", "RETPOL", ".text", "fothk"]
    )
    cx_target = shim_rva if need_cx16 else (ki_ud_rva + 5)
    struct.pack_into("<i", ud, p_cx, cx_target - (ud_rva + p_cx + 4))
    struct.pack_into("<i", ud, p_fb, (ki_ud_rva + 5) - (ud_rva + p_fb + 4))
    kva_fn = patch_disable_kva_shadow(pe)
    pe.data[ud_off:ud_off + len(ud)] = ud
    ki_ud_off = pe.rva_to_off(ki_ud_rva)
    if shim_rva:
        shim_off = pe.rva_to_off(shim_rva)
    pe.data[ki_ud_off:ki_ud_off + 5] = b"\xE9" + struct.pack("<i", ud_rva - (ki_ud_rva + 5))

    extra_notes = []
    # Optional Ring 0 PREFETCHW -> NOPL (strict 0F 0D /1 with E8/E9 guard) for Win8.1 / Win10 / Win11
    if cfg.get("prefetchw", True):
        pw_cnt = 0
        for s in pe.sections:
            if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE) or s["name"] == ".udshim":
                continue
            st, en = s["roff"], s["roff"] + min(s["vsz"], s["rsz"])
            p = st
            while p < en - 3:
                if (shim_rva and shim_off <= p < shim_off + len(shim)) or (ud_off <= p < ud_off + len(ud)):
                    p += 1
                    continue
                if pe.data[p] == 0x0F and pe.data[p + 1] == 0x0D:
                    m = pe.data[p + 2]
                    if (m & 0xC0) != 0xC0 and (m & 0x38) == 0x08:
                        prev1 = pe.data[p - 1] if p >= st + 1 else 0
                        prev2 = pe.data[p - 2] if p >= st + 2 else 0
                        if prev1 not in (0xE8, 0xE9) and prev2 not in (0xE8, 0xE9):
                            pe.data[p + 1] = 0x1F
                            pe.data[p + 2] = m & ~0x08
                            pw_cnt += 1
                            p += 3
                            continue
                p += 1
        if pw_cnt:
            extra_notes.append(f"Ring 0 PREFETCHW -> NOPL ({pw_cnt} sites)")

    # Win10 2004..22H2 / 21390 / Win11 21H2..23H2: clear .rdata KiCpuFeatureTable Required flags (CX16 / LAHF_LM)
    rdata = pe.get_section(".rdata")
    if rdata:
        rd_off, rd_end = rdata["roff"], rdata["roff"] + min(rdata["vsz"], rdata["rsz"])
        leg_cleared = []
        leg_rules = []
        if need_cx16:
            # 24B layout without subleaf (Win10 2004..21390..22H2 / Win11 21H2..23H2) & with subleaf
            leg_rules.append((bytes.fromhex("010000000020000002000000010000000000000000000000"), 12, 0x01, 0x00, "CX16"))
            leg_rules.append((bytes.fromhex("010000000000000000200000020000000100000000000000"), 16, 0x01, 0x00, "CX16"))
        if cfg.get("lahf", True):
            leg_rules.append((bytes.fromhex("010000800100000002000000010000000000000000000000"), 12, 0x01, 0x00, "LAHF_LM"))
            leg_rules.append((bytes.fromhex("010000800000000001000000020000000100000000000000"), 16, 0x01, 0x00, "LAHF_LM"))
        for pat, delta, old_b, new_b, name in leg_rules:
            if name in leg_cleared:
                continue
            fidx = pe.data.find(pat, rd_off, rd_end)
            if fidx != -1 and pe.data[fidx + delta] == old_b:
                pe.data[fidx + delta] = new_b
                leg_cleared.append(name)
        if leg_cleared:
            extra_notes.append(f"KiCpuFeatureTable cleared: {', '.join(leg_cleared)}")

    # Universal Win8.1 / Win10 (1507..22H2 / 21390) / Win11 (21H2..23H2) KiSetFeatureBits 0x5D bypass:
    # Locate `0x0789F3FD` (fd f3 89 07) in PAGELK and NOP all 6-byte jcc targeting the 0x5D BugCheck block.
    pagelk = pe.get_section("PAGELK")
    if pagelk:
        pl_s, pl_e = pagelk["roff"], pagelk["roff"] + min(pagelk["vsz"], pagelk["rsz"])
        k_feat = pe.data.find(bytes.fromhex("fdf38907"), pl_s, pl_e)
        if k_feat != -1:
            jcc_by_tgt = {}
            for o in range(k_feat, min(pl_e - 6, k_feat + 0x70)):
                if pe.data[o] == 0x0F and pe.data[o + 1] in (0x83, 0x84, 0x85):
                    jrva = pagelk["rva"] + (o - pl_s)
                    tgt = jrva + 6 + struct.unpack_from("<i", pe.data, o + 2)[0]
                    jcc_by_tgt.setdefault(tgt, []).append(o)
            if jcc_by_tgt:
                best_tgt, best_offs = max(jcc_by_tgt.items(), key=lambda kv: len(kv[1]))
                if len(best_offs) >= 4:
                    tgt_off = pe.rva_to_off(best_tgt)
                    if tgt_off is not None and pe.data.find(b"\xb9\x5d\x00\x00\x00", tgt_off, min(pl_e, tgt_off + 0x40)) != -1:
                        for o in best_offs:
                            pe.data[o:o + 6] = b"\x90" * 6
                        feat_rva = pagelk["rva"] + (k_feat - pl_s)
                        extra_notes.append(f"0x5D CPUID checks bypassed ({len(best_offs)} jumps @ RVA 0x{feat_rva:08X} -> 0x{best_tgt:08X})")

    # AMD non-SVM (K8 ClawHammer) rdmsr(0xC0010114) #GP bypass in PAGELK / INIT
    for sname in ("PAGELK", "INIT"):
        sec = pe.get_section(sname)
        if not sec:
            continue
        st, en = sec["roff"], sec["roff"] + min(sec["vsz"], sec["rsz"])
        vmcr_k = pe.data.find(bytes.fromhex("b9140101c00f32"), st, en)
        if vmcr_k == -1:
            continue
        patched_vmcr = False
        # Pattern A (Win10 21390 / Win11 21H2..23H2): `cmp eax, 0x8000000a; jb <rdmsr>` -> retarget `jb` to post-rdmsr exit
        cmp_k = pe.data.rfind(bytes.fromhex("3d0a00008072"), max(st, vmcr_k - 0x80), vmcr_k)
        if cmp_k != -1:
            jb_pos = cmp_k + 5
            jb_rel = pe.data[jb_pos + 1]
            if jb_pos + 2 + jb_rel == vmcr_k:
                # Find `test al, 0x10; jne <exit>` right after rdmsr
                ex_k = pe.data.find(bytes.fromhex("a81075"), vmcr_k, min(en, vmcr_k + 0x20))
                if ex_k != -1:
                    exit_pos = ex_k + 4 + pe.data[ex_k + 3]
                    new_rel = exit_pos - (jb_pos + 2)
                    if 0 < new_rel < 0x80:
                        pe.data[jb_pos + 1] = new_rel
                        jb_rva = sec["rva"] + (jb_pos - st)
                        extra_notes.append(f"AMD non-SVM rdmsr(0xC0010114) bypassed @ RVA 0x{jb_rva:08X} (jb -> skip rdmsr)")
                        patched_vmcr = True
        # Pattern B (newer builds): `cmp r8b/r9b/r13b, ...; jne <exit>` immediately before `cmp eax, 0x8000000a`
        if not patched_vmcr and cmp_k != -1 and cmp_k >= st + 14:
            vpos = cmp_k - 14
            if pe.data[vpos] == 0x45 and pe.data[vpos + 1] == 0x3A and pe.data[vpos + 3] == 0x75:
                pe.data[vpos + 3] = 0xEB
                vk_rva = sec["rva"] + (vpos + 3 - st)
                extra_notes.append(f"AMD non-SVM rdmsr(0xC0010114) bypassed @ RVA 0x{vk_rva:08X} (75->EB)")
                patched_vmcr = True
        if patched_vmcr:
            break

    enabled = [k.upper() for k in ("cx16", "lahf", "prefetchw") if cfg.get(k)]
    return {
        "mode": f"Win8.1 / Win10 1507..22H2 / Win11 21H2..23H2 ({'+'.join(enabled)})",
        "lock_rva": lock_rva,
        "shim_rva": shim_rva, "shim_len": shim_len, "shim_sec": shim_sec,
        "cx_patched": patched_sites, "cx_unmatched": unmatched_sites,
        "ki_ud_rva": ki_ud_rva, "ud_rva": ud_rva, "ud_len": len(ud), "ud_sec": ud_sec,
        "extra": extra_notes,
    }


SSE_CORE_OFFS = {'core_pblendvb': 130, 'core_pmaddubsw': 46, 'core_pshufb': 0, 'core_ptest': 161}




def _emit_movdqu_store_rsp(xmm: int, disp8: int) -> bytes:
    """movdqu [rsp + disp8], xmmN"""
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
    """movdqu xmmN, [rsp + disp8]"""
    b = bytearray([0xF3])
    if xmm >= 8:
        b.append(0x44)
    b.extend([0x0F, 0x6F])
    if disp8 == 0:
        b.extend([0x04 | ((xmm & 7) << 3), 0x24])
    else:
        b.extend([0x44 | ((xmm & 7) << 3), 0x24, disp8 & 0xFF])
    return bytes(b)


def _decode_sse_insn(buf: bytes, start: int):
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
    is_3a = (buf[p + 1] == 0x3A)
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
        "start": start, "len": end - start, "rex": rex, "is_3a": is_3a, "op": op,
        "modrm_off": modrm_off, "mod": mod, "reg": reg, "rm": rm,
        "sib_off": sib_off, "disp_off": disp_off, "disp_sz": disp_sz, "imm8": imm8,
        "mem_tail": bytes(buf[modrm_off:end - (1 if is_3a else 0)]),
    }


def _emit_movdqu_load_from_mem(xmm: int, info: dict, site_rva: int, cur_rva: int, stack_adj: int) -> bytes:
    """Emit `movdqu xmmN, <src_mem>` relocated from site_rva to cur_rva (with rsp stack_adj if base==rsp)."""
    rex_in = info["rex"]
    rex_out = 0x40 | ((1 << 2) if xmm >= 8 else 0) | (rex_in & 0x03)
    tail = bytearray(info["mem_tail"])
    # Set reg field in ModRM to xmm & 7
    tail[0] = (tail[0] & 0xC7) | ((xmm & 7) << 3)
    b = bytearray([0xF3])
    if rex_out != 0x40:
        b.append(rex_out)
    b.extend([0x0F, 0x6F])
    # If RIP-relative (mod==0, rm==5): relocate disp32!
    if info["mod"] == 0 and info["rm"] == 5:
        orig_disp = struct.unpack_from("<i", tail, 1)[0]
        target_rva = site_rva + info["len"] + orig_disp
        new_insn_len = len(b) + len(tail)
        new_disp = target_rva - (cur_rva + new_insn_len)
        struct.pack_into("<i", tail, 1, new_disp)
    elif info["rm"] == 4 and info["sib_off"] != -1 and (tail[1] & 7) == 4 and not (rex_in & 1):
        # Base is RSP -> adjust displacement by stack_adj (+8 for call retaddr + local frame)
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


def patch_27h2_ssse3_sse41(pe: PEImage, need_ssse3: bool, need_sse41: bool) -> list:
    """Dynamically patch Ring 0 SSSE3 (PSHUFB/PALIGNR/PMADDUBSW) & SSE4.1 (MOVNTDQA/PBLENDVB/PTEST/PEXTRD/PINSRB) + CPUID 0x0A."""
    notes = []
    text = pe.get_section(".text")
    tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])
    def off_to_rva(o):
        return text["rva"] + (o - tx_off)

    # 1. SSE4.1 MOVNTDQA -> SSE2 MOVDQA in-place
    if need_sse41:
        mnt_cnt = 0
        p_m = tx_off
        while True:
            k = pe.data.find(bytes.fromhex("660f382a"), p_m, tx_end)
            if k == -1:
                break
            mod = pe.data[k + 4]
            if (mod & 0xC0) == 0x00 and (mod & 0x07) == 0x04:
                pe.data[k:k + 6] = b"\x66\x0f\x6f" + bytes(pe.data[k + 4:k + 6]) + b"\x90"
                mnt_cnt += 1
            elif (mod & 0xC0) == 0x40 and (mod & 0x07) == 0x04:
                pe.data[k:k + 7] = b"\x66\x0f\x6f" + bytes(pe.data[k + 4:k + 7]) + b"\x90"
                mnt_cnt += 1
            p_m = k + 4
        if mnt_cnt:
            notes.append(f"SSE4.1 MOVNTDQA -> SSE2 MOVDQA ({mnt_cnt} sites)")

    # 2. Scan all remaining SSSE3 / SSE4.1 sites in .text
    want_38 = set()
    want_3a = set()
    if need_ssse3:
        want_38.update({0x00, 0x04})  # PSHUFB, PMADDUBSW
        want_3a.add(0x0F)              # PALIGNR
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

    # 3. Allocate one non-paged cave for cores + all thunks + optional CPUID 0x0A guard
    est_sz = len(SSE_CORES_27H2) + 0x40 + len(sites) * 32
    if sites or need_ssse3:
        cave_rva, cave_off, cave_sec = pe.find_or_alloc_exec_cave(
            est_sz, ["DRVPRX", "fothk", "INITKDBG", "FREDCODE", "KVASCODE", ".text"]
        )
        buf = bytearray(SSE_CORES_27H2)
        while len(buf) % 16:
            buf.append(0xCC)
        core_base = cave_rva

        counts = {"PSHUFB": 0, "PMADDUBSW": 0, "PALIGNR": 0, "PBLENDVB": 0, "PTEST": 0, "PEXTRD": 0, "PINSRB": 0}
        for info in sites:
            site_off = info["start"]
            site_rva = off_to_rva(site_off)
            th_rva = cave_rva + len(buf)
            rex = info["rex"]
            dst_xmm = info["reg"] | ((8 if (rex & 4) else 0))
            rm_reg  = info["rm"]  | ((8 if (rex & 1) else 0))
            is_reg  = (info["mod"] == 3)
            op = info["op"]
            th = bytearray()

            if not info["is_3a"] and op in (0x00, 0x04):  # PSHUFB / PMADDUBSW
                th.extend(b"\x48\x83\xec\x30")  # sub rsp, 48
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 16))
                else:
                    th.extend(_emit_movdqu_load_from_mem(dst_xmm, info, site_rva, th_rva + len(th), 56))
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                core_t = core_base + SSE_CORE_OFFS["core_pshufb" if op == 0x00 else "core_pmaddubsw"]
                th.extend(b"\xe8" + struct.pack("<i", core_t - (th_rva + len(th) + 5)))
                th.extend(_emit_movdqu_load_rsp(dst_xmm, 32))
                th.extend(b"\x48\x83\xc4\x30\xc3")
                counts["PSHUFB" if op == 0x00 else "PMADDUBSW"] += 1

            elif info["is_3a"] and op == 0x0F:  # PALIGNR dst, src, imm8
                imm = info["imm8"]
                th.extend(b"\x48\x83\xec\x30")  # sub rsp, 48 (0..15=src, 16..31=dst, 32..47=0)
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 0))
                else:
                    th.extend(_emit_movdqu_load_from_mem(dst_xmm, info, site_rva, th_rva + len(th), 56))
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if imm >= 32:
                    # zero dst
                    if dst_xmm >= 8:
                        th.extend([0x66, 0x45, 0x0F, 0xEF, 0xC0 | ((dst_xmm & 7) << 3) | (dst_xmm & 7)])
                    else:
                        th.extend([0x66, 0x0F, 0xEF, 0xC0 | (dst_xmm << 3) | dst_xmm])
                else:
                    if imm > 16:
                        # zero [rsp+32..47] via 2 qword stores using scratch? Use pxor dst, dst; store [rsp+32]
                        if dst_xmm >= 8:
                            th.extend([0x66, 0x45, 0x0F, 0xEF, 0xC0 | ((dst_xmm & 7) << 3) | (dst_xmm & 7)])
                        else:
                            th.extend([0x66, 0x0F, 0xEF, 0xC0 | (dst_xmm << 3) | dst_xmm])
                        th.extend(_emit_movdqu_store_rsp(dst_xmm, 32))
                    th.extend(_emit_movdqu_load_rsp(dst_xmm, imm))
                th.extend(b"\x48\x83\xc4\x30\xc3")
                counts["PALIGNR"] += 1

            elif not info["is_3a"] and op == 0x10:  # PBLENDVB dst, src, xmm0
                th.extend(b"\x48\x83\xec\x30")  # sub rsp, 48
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 16))
                else:
                    th.extend(_emit_movdqu_load_from_mem(dst_xmm, info, site_rva, th_rva + len(th), 56))
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                th.extend(_emit_movdqu_store_rsp(0, 32))
                core_t = core_base + SSE_CORE_OFFS["core_pblendvb"]
                th.extend(b"\xe8" + struct.pack("<i", core_t - (th_rva + len(th) + 5)))
                th.extend(_emit_movdqu_load_rsp(dst_xmm, 0))
                th.extend(b"\x48\x83\xc4\x30\xc3")
                counts["PBLENDVB"] += 1

            elif not info["is_3a"] and op == 0x17:  # PTEST dst, src
                th.extend(b"\x48\x83\xec\x20")  # sub rsp, 32
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                if is_reg:
                    th.extend(_emit_movdqu_store_rsp(rm_reg, 16))
                else:
                    th.extend(_emit_movdqu_load_from_mem(dst_xmm, info, site_rva, th_rva + len(th), 40))
                    th.extend(_emit_movdqu_store_rsp(dst_xmm, 16))
                    th.extend(_emit_movdqu_load_rsp(dst_xmm, 0))
                core_t = core_base + SSE_CORE_OFFS["core_ptest"]
                th.extend(b"\xe8" + struct.pack("<i", core_t - (th_rva + len(th) + 5)))
                th.extend(b"\x48\x8d\x64\x24\x20\xc3")  # lea rsp,[rsp+32] (preserves RFLAGS!); ret
                counts["PTEST"] += 1

            elif info["is_3a"] and op == 0x16 and is_reg:  # PEXTRD/Q r32/r64, xmm, imm8
                is_q = bool(rex & 8)
                src_xmm = dst_xmm
                dst_gpr = rm_reg
                off_b = ((info["imm8"] & 1) * 8) if is_q else ((info["imm8"] & 3) * 4)
                th.extend(b"\x48\x83\xec\x10")
                th.extend(_emit_movdqu_store_rsp(src_xmm, 0))
                rex_mv = (0x48 if is_q else 0x40) | (4 if dst_gpr >= 8 else 0)
                if rex_mv != 0x40:
                    th.append(rex_mv)
                th.extend([0x8B, 0x44 | ((dst_gpr & 7) << 3), 0x24, off_b])
                th.extend(b"\x48\x83\xc4\x10\xc3")
                counts["PEXTRD"] += 1

            elif info["is_3a"] and op == 0x20 and is_reg:  # PINSRB xmm, r32, imm8
                src_gpr = rm_reg
                off_b = info["imm8"] & 15
                th.extend(b"\x48\x83\xec\x10")
                th.extend(_emit_movdqu_store_rsp(dst_xmm, 0))
                rex_mv = 0x40 | (4 if src_gpr >= 8 else 0)
                if src_gpr >= 4:
                    th.append(rex_mv)
                th.extend([0x88, 0x44 | ((src_gpr & 7) << 3), 0x24, off_b])
                th.extend(_emit_movdqu_load_rsp(dst_xmm, 0))
                th.extend(b"\x48\x83\xc4\x10\xc3")
                counts["PINSRB"] += 1
            else:
                continue

            buf.extend(th)
            pe.data[site_off:site_off + info["len"]] = b"\xe8" + struct.pack("<i", th_rva - (site_rva + 5)) + b"\x90" * (info["len"] - 5)

        # 4. CPUID 0x0A guard in PAGELK (for older Intel CPUs lacking leaf 0x0A)
        pagelk = pe.get_section("PAGELK")
        if pagelk:
            pk_s, pk_e = pagelk["roff"], pagelk["roff"] + min(pagelk["vsz"], pagelk["rsz"])
            k0a = pe.data.find(bytes.fromhex("33c9b80a0000000fa2"), pk_s, pk_e)
            if k0a != -1:
                rva0a = pagelk["rva"] + (k0a - pk_s)
                g_rva = cave_rva + len(buf)
                # xor eax,eax; cpuid; cmp eax,0xa; jb zero; xor ecx,ecx; mov eax,0xa; cpuid; jmp back; zero: xor eax/ebx/ecx/edx; jmp back
                g = bytearray.fromhex("31c00fa283f80a720e31c9b80a0000000fa2")
                g.extend(b"\xe9" + struct.pack("<i", (rva0a + 9) - (g_rva + len(g) + 5)))
                g.extend(bytes.fromhex("31c031db31c931d2"))
                g.extend(b"\xe9" + struct.pack("<i", (rva0a + 9) - (g_rva + len(g) + 5)))
                buf.extend(g)
                pe.data[k0a:k0a + 9] = b"\xe9" + struct.pack("<i", g_rva - (rva0a + 5)) + b"\x90" * 4
                notes.append(f"27H2 CPUID 0x0A leaf guard @ RVA 0x{rva0a:08X} -> 0x{g_rva:08X}")

        assert len(buf) <= est_sz, f"27H2 SSE cave overflow: {len(buf)} > {est_sz}"
        pe.data[cave_off:cave_off + len(buf)] = buf
        summary = ", ".join(f"{k}={v}" for k, v in counts.items() if v)
        if summary:
            notes.append(f"27H2 Ring 0 SSSE3/SSE4.1 patched ({summary}) in {cave_sec} @ 0x{cave_rva:08X} ({len(buf)}B)")

    return notes


def patch_24h2_26h2_kernel(pe: PEImage, pop_sites, timer_mode: str, ud_rva_override=None, cfg=None, pdb_syms=None):
    """Patch Win11 24H2 / 25H2 / 26H2 (Germanium branch) according to selected missing CPU features."""
    if cfg is None:
        cfg = {"cx16": True, "lahf": True, "prefetchw": True, "popcnt": True}

    need_cx16 = cfg.get("cx16", True)
    need_lahf = cfg.get("lahf", True)
    need_pw   = cfg.get("prefetchw", True)
    need_pop  = cfg.get("popcnt", True)

    ki_ud_rva = ud_rva_override if ud_rva_override is not None else find_ki_invalid_opcode_fault(pe)
    ki_ud_off = pe.rva_to_off(ki_ud_rva)
    extra_notes = []

    lock_rva = 0
    shim_rva = 0
    shim_off = -1
    shim_len = 0
    shim_sec = "-"
    cx_patched = 0
    cx_unmatched = []

    # 1 & 2. CMPXCHG16B shim + static Ring 0 patching (only if missing CX16)
    if need_cx16:
        lock_rva = pe.alloc_data_bss_lock()
        shim_blob = bytearray(DEFAULT_SHIM)
        extra_offsets = {}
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
        pe.data[shim_off:shim_off + len(shim_blob)] = shim_blob

        thunk_rvas = {}
        for cx_pat, th_sig, label in CX16_PATTERNS:
            idx = shim_blob.find(th_sig)
            thunk_rvas[cx_pat] = (shim_rva + idx, label)
        for cx_pat, (th_off, label) in extra_offsets.items():
            thunk_rvas[cx_pat] = (shim_rva + th_off, label)

        for s in pe.sections:
            if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE) or (s["ch"] & IMAGE_SCN_MEM_DISCARD):
                continue
            if s["name"] == ".udshim":
                continue
            end = s["roff"] + min(s["vsz"], s["rsz"])
            pos = s["roff"]
            while pos < end - 4:
                if shim_off <= pos < shim_off + len(shim_blob):
                    pos = shim_off + len(shim_blob)
                    continue
                if pe.data[pos] == 0xF0 and pe.data[pos + 1] in (0x48, 0x49) and pe.data[pos + 2] == 0x0F and pe.data[pos + 3] == 0xC7:
                    modrm = pe.data[pos + 4]
                    if (modrm & 0x38) == 0x08 and (modrm & 0xC0) != 0xC0:
                        site_rva = s["rva"] + (pos - s["roff"])
                        matched = False
                        for cx_pat, (th_rva, label) in thunk_rvas.items():
                            n = len(cx_pat)
                            if pe.data[pos:pos + n] == cx_pat:
                                pe.data[pos:pos + n] = b"\xE8" + struct.pack("<i", th_rva - (site_rva + 5)) + b"\x90" * (n - 5)
                                cx_patched += 1
                                pos += n
                                matched = True
                                break
                        if not matched:
                            cx_unmatched.append((hex(site_rva), pe.data[pos:pos + 9].hex()))
                            pos += 5
                        continue
                pos += 1

    # 3. POPCNT SWAR core + thunks (only if missing POPCNT / SSE4.2)
    if need_pop:
        unique_thunks = {}
        for _, _, _, key in pop_sites:
            if key not in unique_thunks:
                unique_thunks[key] = None
        pc_blob = bytearray(POPCNT_CORE_BIN)
        for key in list(unique_thunks.keys()):
            push_src, pop_dst = key
            th_off = len(pc_blob)
            unique_thunks[key] = th_off
            pc_blob.extend(push_src)
            call_rel = 0 - (len(pc_blob) + 5)
            pc_blob.extend(b"\xE8" + struct.pack("<i", call_rel))
            pc_blob.extend(pop_dst)
            pc_blob.append(0xC3)

        pc_rva, pc_off, pc_sec = pe.find_or_alloc_exec_cave(
            len(pc_blob), ["PAGELK", "KVASCODE", ".text", "fothk"]
        )
        pe.data[pc_off:pc_off + len(pc_blob)] = pc_blob
        for pos, site_rva, tlen, key in pop_sites:
            th_rva = pc_rva + unique_thunks[key]
            pe.data[pos:pos + tlen] = b"\xE8" + struct.pack("<i", th_rva - (site_rva + 5)) + b"\x90" * (tlen - 5)
        extra_notes.append(f"POPCNT: {len(pop_sites)} sites -> {len(unique_thunks)} thunks ({len(pc_blob)}B in {pc_sec})")

    # 4. #UD handler (needed whenever any instruction emulation is active)
    ud_rva = 0
    ud_len = 0
    ud_sec = "-"
    if need_cx16 or need_lahf or need_pw or need_pop:
        ud = bytearray(UD_24H2_BIN)
        ud_len = len(ud)
        p_cx = ud.find(b"\x44\x33\x22\x11")
        p_fb = ud.find(b"\x88\x77\x66\x55")
        ud_rva, ud_off, ud_sec = pe.find_or_alloc_exec_cave(
            len(ud), ["KVASCODE", "PAGELK", ".text", "fothk"]
        )
        cx_target = shim_rva if need_cx16 else (ki_ud_rva + 5)
        struct.pack_into("<i", ud, p_cx, cx_target - (ud_rva + p_cx + 4))
        if cfg.get("sse41", False) or cfg.get("ssse3", False):
            # Chain UD_24H2_BIN fallback (at p_fb - 6, before `sub rsp,8; push rbp`) -> UD_27H2_EXT (Ring 3 PEXTRD/Q + CRC32 + SWAPGS+STI)
            ext = bytearray(UD_27H2_EXT)
            p_ext_fb = ext.find(b"\x88\x77\x66\x55")
            ext_rva, ext_off, ext_sec = pe.find_or_alloc_exec_cave(
                len(ext), ["KVASCODE", "FREDCODE", "POOLCODE", "DRVPRX", "fothk", ".text"]
            )
            struct.pack_into("<i", ext, p_ext_fb, (ki_ud_rva + 5) - (ext_rva + p_ext_fb + 4))
            pe.data[ext_off:ext_off + len(ext)] = ext
            # Replace `48 83 ec 08 55 e9 88 77 66 55` at p_fb - 6 with `e9 <ext_rva> 90..`
            fb_site = p_fb - 6
            assert ud[fb_site:fb_site + 6] == bytes.fromhex("4883ec0855e9")
            ud[fb_site:fb_site + 10] = b"\xe9" + struct.pack("<i", ext_rva - (ud_rva + fb_site + 5)) + b"\x90" * 5
            extra_notes.append(f"27H2 Ring 3 #UD ext (PEXTRD/Q + CRC32 + SWAPGS+STI) @ RVA 0x{ext_rva:08X} ({ext_sec}, {len(ext)}B)")
        else:
            struct.pack_into("<i", ud, p_fb, (ki_ud_rva + 5) - (ud_rva + p_fb + 4))
        pe.data[ud_off:ud_off + len(ud)] = ud
        kva_fn = patch_disable_kva_shadow(pe)
        if kva_fn is not None:
            extra_notes.append(f"Intel KVA Shadow disabled in-kernel (KiInitializeKvaShadowing @ RVA 0x{kva_fn:08X} -> mov eax, 1; ret)")
        ki_ud_off = pe.rva_to_off(ki_ud_rva)
        pe.data[ki_ud_off:ki_ud_off + 5] = b"\xE9" + struct.pack("<i", ud_rva - (ki_ud_rva + 5))

    # 5. Ring 0 PREFETCHW -> NOPL (only if missing PREFETCHW)
    if need_pw:
        pw_cnt = 0
        for s in pe.sections:
            if not (s["ch"] & IMAGE_SCN_MEM_EXECUTE) or s["name"] in (".udshim", "KVASCODE"):
                continue
            end = s["roff"] + min(s["vsz"], s["rsz"])
            pos = s["roff"]
            while pos < end - 2:
                if pe.data[pos] == 0x0F and pe.data[pos + 1] == 0x0D:
                    m = pe.data[pos + 2]
                    # Strictly match real PREFETCHW (`0F 0D /1`, ModRM.reg == 1, mod != 3).
                    # Never match /0 (`0F 0D 00`), which false-matches `E8 xx 0F 0D 00` call rel32!
                    if (m & 0x38) == 0x08 and (m & 0xC0) != 0xC0:
                        # Extra guard: skip if inside a `call/jmp rel32` displacement
                        if pos >= 2 and pe.data[pos - 2] in (0xE8, 0xE9):
                            pos += 1
                            continue
                        if pos >= 1 and pe.data[pos - 1] in (0xE8, 0xE9):
                            pos += 1
                            continue
                        pe.data[pos + 1] = 0x1F
                        pe.data[pos + 2] = m & ~0x08  # canonical NOPL (`0F 1F /0`)
                        pw_cnt += 1
                        pos += 3
                        continue
                pos += 1
        if pw_cnt:
            extra_notes.append(f"PREFETCHW->NOPL: {pw_cnt} sites")

    # 6. Clear .rdata KiCpuFeatureTable Required flags only for selected missing features
    rdata = pe.get_section(".rdata")
    rd_off, rd_end = rdata["roff"], rdata["roff"] + min(rdata["vsz"], rdata["rsz"])
    cleared = []
    feat_rules = []
    if need_cx16:
        feat_rules.append((bytes.fromhex("010000000000000000200000020000000100000000000000"), 16, 0x01, 0x00, "CX16"))
    if need_pop:
        feat_rules.append((bytes.fromhex("010000000000000000001000020000000d00000000000000"), 16, 0x0D, 0x0C, "SSE4.2"))
    if need_lahf:
        feat_rules.append((bytes.fromhex("010000800000000001000000020000000100000000000000"), 16, 0x01, 0x00, "LAHF_LM"))
    for pat, delta, old_b, new_b, name in feat_rules:
        fidx = pe.data.find(pat, rd_off, rd_end)
        if fidx != -1 and pe.data[fidx + delta] == old_b:
            pe.data[fidx + delta] = new_b
            cleared.append(name)
    if cleared:
        extra_notes.append(f"KiCpuFeatureTable cleared: {', '.join(cleared)}")

    # 7. PAGELK 0x5D (UNSUPPORTED_PROCESSOR) bypasses + CET wrmsr NOP + Phase 0 0x3E check
    pagelk = pe.get_section("PAGELK")
    pl_off, pl_end = pagelk["roff"], pagelk["roff"] + min(pagelk["vsz"], pagelk["rsz"])
    sig_cx16 = bytes.fromhex("f7442438002000000f84")
    idx = pe.data.find(sig_cx16, pl_off, pl_end)
    if idx != -1:
        # Selectively NOP only the jumps for features the user actually lacks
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
                pe.data[joff:joff + 6] = b"\x90" * 6
        extra_notes.append(f"0x5D CPUID checks bypassed @ RVA 0x{pagelk['rva'] + (idx - pl_off):08X}")
    else:
        # Win11 26H2+ KiSetFeatureBits uses register `bt r14d,0xb` / `bt r14d,0x14` / `bt r13d,0xd`
        sig_26 = bytes.fromhex("410fbae60b0f83")
        idx26 = pe.data.find(sig_26, pl_off, pl_end)
        if idx26 != -1 and pe.data[idx26 + 11:idx26 + 16] == bytes.fromhex("410fbae614"):
            rel_list = [-6, 5, 16]
            if need_cx16:
                rel_list.append(27)
            if need_lahf:
                rel_list.append(42)
            if need_pop or need_cx16 or need_lahf:
                rel_list.append(55)
            for rel_off in rel_list:
                joff = idx26 + rel_off
                if pe.data[joff] == 0x0F and pe.data[joff + 1] in (0x83, 0x84, 0x85):
                    pe.data[joff:joff + 6] = b"\x90" * 6
            extra_notes.append(f"0x5D CPUID checks bypassed (26H2) @ RVA 0x{pagelk['rva'] + (idx26 - pl_off):08X}")
        elif pe.data.find(bytes.fromhex("0fbae60b0f83"), pl_off, pl_end) != -1:
            idx27 = pe.data.find(bytes.fromhex("0fbae60b0f83"), pl_off, pl_end)
            if pe.data[idx27 + 10:idx27 + 14] == bytes.fromhex("0fbae614"):
                rel_list = [-6, 4, 14]
                if need_cx16:
                    rel_list.append(25)
                if need_lahf:
                    rel_list.append(34)
                if need_pop or need_cx16 or need_lahf:
                    rel_list.append(47)
                for rel_off in rel_list:
                    joff = idx27 + rel_off
                    if pe.data[joff] == 0x0F and pe.data[joff + 1] in (0x83, 0x84, 0x85):
                        pe.data[joff:joff + 6] = b"\x90" * 6
                extra_notes.append(f"0x5D CPUID checks bypassed (27H2) @ RVA 0x{pagelk['rva'] + (idx27 - pl_off):08X}")
        elif pdb_syms and "KiSetFeatureBits" in pdb_syms:
            ks_off = pe.rva_to_off(pdb_syms["KiSetFeatureBits"])
            patched_5d = 0
            if ks_off is not None:
                # Inside KiSetFeatureBits, locate `mov ecx, 0x5d; ... call KeBugCheckEx`
                bug_5d = pe.data.find(bytes.fromhex("b95d000000"), ks_off, min(pl_end, ks_off + 0xB00))
                if bug_5d != -1:
                    bug_rva = pagelk["rva"] + (bug_5d - pl_off)
                    # Scan function for 6-byte conditional jumps targeting [bug_rva-0x28 .. bug_rva]
                    p_j = ks_off
                    while p_j + 6 <= bug_5d:
                        if pe.data[p_j] == 0x0F and 0x80 <= pe.data[p_j + 1] <= 0x8F:
                            tgt = (pagelk["rva"] + (p_j - pl_off)) + 6 + struct.unpack_from("<i", pe.data, p_j + 2)[0]
                            if bug_rva - 0x28 <= tgt <= bug_rva:
                                pe.data[p_j:p_j + 6] = b"\x90" * 6
                                patched_5d += 1
                        p_j += 1
            if patched_5d:
                extra_notes.append(f"0x5D CPUID checks bypassed (PDB KiSetFeatureBits, {patched_5d} jumps)")
            else:
                extra_notes.append("[WARN] 0x5D CPUID checks signature not found")
        else:
            extra_notes.append("[WARN] 0x5D CPUID checks signature not found")

    # 26H2+ AMD non-SVM K8 fix: `cmp eax, 0x8000000a; jb +0x28` jumps straight into
    # `mov ecx, 0xc0010114; rdmsr` (MSR_VM_CR), causing #GP triple-fault on ClawHammer/K8 without SVM!
    # Redirect `jb` to skip past the `0xc0010114` rdmsr block (+0x44 -> 0x140b6884c).
    svm_sig = bytes.fromhex("3d0a0000807228")
    svm_idx = pe.data.find(svm_sig, pl_off, pl_end)
    if svm_idx != -1 and pe.data[svm_idx + 7 + 0x28:svm_idx + 7 + 0x28 + 7] == bytes.fromhex("b9140101c00f32"):
        # Patch `jne +0x54` (`45 3a cd 75 54` at svm_idx-14) -> `jmp +0x54` (`eb 54`)
        # so ALL non-SVM AMD K8 CPUs (including ClawHammer with max ext leaf 0x80000018 >= 0x8000000A)
        # completely skip `rdmsr 0xC0010114` (MSR_VM_CR)!
        if pe.data[svm_idx - 14:svm_idx - 12] == b"\x45\x3a" and pe.data[svm_idx - 11] == 0x75:
            pe.data[svm_idx - 11] = 0xEB
            extra_notes.append(f"AMD non-SVM rdmsr(0xC0010114) bypassed @ RVA 0x{pagelk['rva'] + (svm_idx - 11 - pl_off):08X}")
        else:
            pe.data[svm_idx + 6] = 0x44
            extra_notes.append(f"AMD non-SVM rdmsr(0xC0010114) bypassed (jb) @ RVA 0x{pagelk['rva'] + (svm_idx - pl_off):08X}")

        cet_sig = bytes.fromhex("b9a20600000f30f30f01e8f3410f0128f30f01ea")
    cet_idx = pe.data.find(cet_sig, pl_off, pl_end)
    if cet_idx != -1:
        pe.data[cet_idx:cet_idx + len(cet_sig)] = b"\x90" * len(cet_sig)
        extra_notes.append("Early CET wrmsr 0x6A2 bypassed")

    ep_rva = struct.unpack_from("<I", pe.data, pe.opt_off + 16)[0]
    ep_off = pe.rva_to_off(ep_rva)
    for ep_delta in (0x165, 0x1A6):
        if pe.data[ep_off + ep_delta] == 0xE8:
            t_rva = (ep_rva + ep_delta + 5) + struct.unpack_from("<i", pe.data, ep_off + ep_delta + 1)[0]
            t_off = pe.rva_to_off(t_rva)
            if pe.data[t_off:t_off + 3] in (bytes.fromhex("65488b"), bytes.fromhex("654c8b")):
                pe.data[t_off:t_off + 3] = bytes.fromhex("33c0c3")
                extra_notes.append(f"Phase 0 0x3E check bypassed @ RVA 0x{t_rva:08X}")
                break

    # 8. NOP CET / STAC inside KiInvalidOpcodeFault trap window
    text = pe.get_section(".text")
    tx_off, tx_end = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])
    for cet_op in [
        bytes.fromhex("f3480f1eca"),
        bytes.fromhex("f3480f1ec9"),
        bytes.fromhex("f30f0129f30f01ea"),
        bytes.fromhex("f3480faee8"),
        bytes.fromhex("0f01cb"),
    ]:
        p = ki_ud_off
        while True:
            k = pe.data.find(cet_op, p, min(tx_end, ki_ud_off + 0x700))
            if k == -1:
                break
            pe.data[k:k + len(cet_op)] = b"\x90" * len(cet_op)
            p = k + len(cet_op)

    # 8b. Win11 27H2+ (29529+) dynamic Ring 0 SSSE3 / SSE4.1 + CPUID 0x0A patches
    if cfg.get("ssse3", False) or cfg.get("sse41", False):
        extra_notes.extend(patch_27h2_ssse3_sse41(pe, cfg.get("ssse3", False), cfg.get("sse41", False)))

    # 9. Timer / chipset patches
    extra_notes.extend(apply_timer_patches(pe, timer_mode, pdb_syms))

    enabled = [k.upper() for k in ("cx16", "lahf", "prefetchw", "popcnt", "ssse3", "sse41") if cfg.get(k)]
    return {
        "mode": f"Win11 24H2..26H2 ({'+'.join(enabled) if enabled else 'Timer-Only'})",
        "lock_rva": lock_rva,
        "shim_rva": shim_rva, "shim_len": shim_len, "shim_sec": shim_sec,
        "cx_patched": cx_patched, "cx_unmatched": cx_unmatched,
        "ki_ud_rva": ki_ud_rva, "ud_rva": ud_rva, "ud_len": ud_len, "ud_sec": ud_sec,
        "extra": extra_notes,
    }


def _decode_prefetchw_len(buf: bytes, pos: int) -> int:
    """Return total byte length of `[REX] 0F 0D /1` (PREFETCHW) at pos, or 0 if not PREFETCHW."""
    n = len(buf)
    p = pos
    has_rex = False
    if p < n and buf[p] in (0x41, 0x42, 0x43):
        has_rex = True
        p += 1
    if p + 3 > n or buf[p] != 0x0F or buf[p + 1] != 0x0D:
        return 0
    modrm = buf[p + 2]
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm = modrm & 7
    if reg != 1 or mod == 3:
        return 0
    # Guard against E8/E9 rel32 false positives
    if not has_rex:
        if (pos >= 1 and buf[pos - 1] in (0xE8, 0xE9)) or (pos >= 2 and buf[pos - 2] in (0xE8, 0xE9)):
            return 0
    end = p + 3
    if rm == 4:  # SIB byte
        if end >= n:
            return 0
        sib = buf[end]
        end += 1
        base = sib & 7
        if mod == 0 and base == 5:
            end += 4
    if mod == 0 and rm == 5:
        end += 4
    elif mod == 1:
        end += 1
    elif mod == 2:
        end += 4
    return (end - pos) if end <= n else 0


def _x64_insn_len(buf: bytes, pos: int, end: int) -> int:
    """Compact x86-64 instruction-length decoder for walking .pdata functions at exact boundaries."""
    p = pos
    if p >= end:
        return 0
    has_66 = False
    while p < end and buf[p] in (0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67):
        if buf[p] == 0x66:
            has_66 = True
        p += 1
    if p >= end:
        return 0
    rex = 0
    if 0x40 <= buf[p] <= 0x4F:
        rex = buf[p]
        p += 1
    if p >= end:
        return 0
    op = buf[p]
    p += 1

    def modrm_len(q):
        if q >= end:
            return -1
        m = buf[q]
        q += 1
        mod, rm = (m >> 6) & 3, m & 7
        if mod != 3 and rm == 4:
            if q >= end:
                return -1
            sib = buf[q]
            q += 1
            if mod == 0 and (sib & 7) == 5:
                q += 4
        if mod == 0 and rm == 5:
            q += 4
        elif mod == 1:
            q += 1
        elif mod == 2:
            q += 4
        return q if q <= end else -1

    if op == 0xC5:
        if p + 2 > end:
            return 0
        np = modrm_len(p + 2)
        return (np - pos) if np > 0 else 0
    if op == 0xC4:
        if p + 3 > end:
            return 0
        m_map = buf[p] & 0x1F
        np = modrm_len(p + 3)
        if np < 0:
            return 0
        if m_map == 3:
            np += 1
        return (np - pos) if np <= end else 0

    imm_w = 2 if (has_66 and not (rex & 8)) else 4

    if op == 0x0F:
        if p >= end:
            return 0
        op2 = buf[p]
        p += 1
        if op2 in (0x38, 0x3A):
            if p >= end:
                return 0
            np = modrm_len(p + 1)
            if np < 0:
                return 0
            if op2 == 0x3A:
                np += 1
            return (np - pos) if np <= end else 0
        if 0x80 <= op2 <= 0x8F:
            return (p + 4 - pos) if p + 4 <= end else 0
        if op2 in (0x05, 0x07, 0x08, 0x09, 0x0B, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x77,
                   0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF):
            return p - pos
        if op2 in (0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
            np = modrm_len(p)
            return (np + 1 - pos) if (np > 0 and np + 1 <= end) else 0
        np = modrm_len(p)
        return (np - pos) if np > 0 else 0

    if (op in (0x90, 0x98, 0x99, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA4, 0xA5, 0xA6, 0xA7,
               0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xC3, 0xC9, 0xCB, 0xCC, 0xCF, 0xD7,
               0xEC, 0xED, 0xEE, 0xEF, 0xF4, 0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD)
            or (0x50 <= op <= 0x5F)):
        return p - pos
    if ((0x70 <= op <= 0x7F) or (0xB0 <= op <= 0xB7)
            or op in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x6A, 0xA8, 0xCD,
                      0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xEB)):
        return (p + 1 - pos) if p + 1 <= end else 0
    if op in (0xC2, 0xCA):
        return (p + 2 - pos) if p + 2 <= end else 0
    if op == 0xC8:
        return (p + 3 - pos) if p + 3 <= end else 0
    if op in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68, 0xA9):
        return (p + imm_w - pos) if p + imm_w <= end else 0
    if op in (0xE8, 0xE9):
        return (p + 4 - pos) if p + 4 <= end else 0
    if 0xB8 <= op <= 0xBF:
        sz = 8 if (rex & 8) else (2 if has_66 else 4)
        return (p + sz - pos) if p + sz <= end else 0
    if op in (0xA0, 0xA1, 0xA2, 0xA3):
        return (p + 8 - pos) if p + 8 <= end else 0
    if op in (0x80, 0x82, 0x83, 0x6B, 0xC0, 0xC1, 0xC6):
        np = modrm_len(p)
        return (np + 1 - pos) if (np > 0 and np + 1 <= end) else 0
    if op in (0x81, 0x69, 0xC7):
        np = modrm_len(p)
        return (np + imm_w - pos) if (np > 0 and np + imm_w <= end) else 0
    if op == 0xF6:
        if p >= end:
            return 0
        reg = (buf[p] >> 3) & 7
        np = modrm_len(p)
        if np < 0:
            return 0
        if reg in (0, 1):
            np += 1
        return (np - pos) if np <= end else 0
    if op == 0xF7:
        if p >= end:
            return 0
        reg = (buf[p] >> 3) & 7
        np = modrm_len(p)
        if np < 0:
            return 0
        if reg in (0, 1):
            np += imm_w
        return (np - pos) if np <= end else 0
    if op in (0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13,
              0x18, 0x19, 0x1A, 0x1B, 0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
              0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B, 0x63, 0x84, 0x85, 0x86,
              0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0xD0, 0xD1, 0xD2,
              0xD3, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xFE, 0xFF):
        np = modrm_len(p)
        return (np - pos) if np > 0 else 0
    return 0


def patch_winload_prefetchw(in_path: str, out_path: str):
    """Replace all real PREFETCHW (0F 0D /1) instructions in x64 winload.exe/.efi with exact-length 0x90 NOPs (for P4 Prescott).
    Uses .pdata RUNTIME_FUNCTION boundaries + x86-64 instruction-length decoding to prevent false positives inside disp32/imm32."""
    data = bytearray(open(in_path, "rb").read())
    pe = PEImage(data)
    text = pe.get_section(".text")
    if text is None:
        raise RuntimeError(".text section not found in winload")
    st, en = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])
    pdata = pe.get_section(".pdata")
    patched = []
    seen = set()

    if pdata is not None and pdata["vsz"] >= 12:
        for i in range(0, pdata["vsz"] - 11, 12):
            b_rva, e_rva, _ = struct.unpack_from("<III", pe.data, pdata["roff"] + i)
            if not (text["rva"] <= b_rva < text["rva"] + text["vsz"]) or e_rva <= b_rva:
                continue
            cur = pe.rva_to_off(b_rva)
            end = min(pe.rva_to_off(e_rva), en)
            while cur < end:
                ln = _decode_prefetchw_len(pe.data, cur)
                if ln > 0 and cur not in seen:
                    seen.add(cur)
                    rva = text["rva"] + (cur - st)
                    orig_hex = pe.data[cur:cur + ln].hex()
                    pe.data[cur:cur + ln] = b"\x90" * ln
                    patched.append((rva, cur, ln, orig_hex))
                    cur += ln
                    continue
                il = _x64_insn_len(pe.data, cur, end)
                cur += il if il > 0 else 1
    else:
        p = st
        while p < en - 3:
            ln = 0
            if pe.data[p] in (0x41, 0x42, 0x43) and p + 3 < en and pe.data[p + 1] == 0x0F and pe.data[p + 2] == 0x0D:
                ln = _decode_prefetchw_len(pe.data, p)
            elif pe.data[p] == 0x0F and pe.data[p + 1] == 0x0D:
                ln = _decode_prefetchw_len(pe.data, p)
            if ln > 0:
                rva = text["rva"] + (p - st)
                orig_hex = pe.data[p:p + ln].hex()
                pe.data[p:p + ln] = b"\x90" * ln
                patched.append((rva, p, ln, orig_hex))
                p += ln
                continue
            p += 1

    new_csum = pe_checksum(pe.data, pe.csum_off)
    struct.pack_into("<I", pe.data, pe.csum_off, new_csum)
    open(out_path, "wb").write(pe.data)
    print(f"[OK] [winload PREFETCHW -> NOP (Prescott, .pdata-verified)] {in_path} -> {out_path}")
    print(f"     Patched PREFETCHW sites: {len(patched)}")
    for rva, off, ln, ohex in patched:
        print(f"       RVA 0x{rva:08X} (off 0x{off:08X}): {ohex} -> {'90' * ln}")
    print(f"     New PE CheckSum        : 0x{new_csum:08X}")

def patch_winload_no_hash(in_path: str, out_path: str):
    """强制 nointegritychecks = 1，绕过 winload 的镜像哈希校验。

    A) 新结构（29716 等）：写回 44 88 06 -> C6 06 01
    B) 旧结构（1507~21390）：写回 88 0E，前面是 cmovs ecx,r14d -> B1 01 90 90
    """
    data = bytearray(open(in_path, "rb").read())
    pe = PEImage(data)
    text = pe.get_section(".text")
    if text is None:
        raise RuntimeError(".text section not found in winload")
    st, en = text["roff"], text["roff"] + min(text["vsz"], text["rsz"])
    needle = bytes.fromhex("BA48000016")

    def finish(rva, old_hex):
        new_csum = pe_checksum(pe.data, pe.csum_off)
        struct.pack_into("<I", pe.data, pe.csum_off, new_csum)
        open(out_path, "wb").write(pe.data)
        print(f"[OK] [winload: 去除镜像哈希校验] {in_path} -> {out_path}")
        print(f"     RVA 0x{rva:08X}: {old_hex} -> 恒为 1 (nointegritychecks)")
        print(f"     New PE CheckSum        : 0x{new_csum:08X}")

    p = st
    while p < en - 5:
        if pe.data[p:p + 5] == needle:
            for q in range(p, min(p + 0x60, en - 3)):
                if pe.data[q:q + 3] in (bytes.fromhex("448806"), bytes.fromhex("C60601")):
                    rva = text["rva"] + (q - st)
                    if pe.data[q:q + 3] == bytes.fromhex("C60601"):
                        finish(rva, "c60601 (已打过)")
                        return
                    old = pe.data[q:q + 3].hex()
                    pe.data[q:q + 3] = bytes.fromhex("C60601")
                    finish(rva, old)
                    return
        p += 1

    p = st
    while p < en - 5:
        if pe.data[p:p + 5] == needle:
            for q in range(p, min(p + 0x40, en - 2)):
                if pe.data[q:q + 2] == bytes.fromhex("880E"):
                    for k in range(max(q - 16, st), q):
                        if pe.data[k:k + 3] == bytes.fromhex("410F48"):
                            rva = text["rva"] + (k - st)
                            old = pe.data[k:k + 4].hex()
                            pe.data[k:k + 4] = bytes.fromhex("B1019090")
                            finish(rva, old)
                            return
        p += 1

    raise RuntimeError(
        "找不到 winload 的 nointegritychecks 写入点（BlImgQueryCodeIntegrityBootOptions），"
        "该版本可能结构不同，需要手动定位")


def patch_kernel(in_path: str, out_path: str, shim_bytes: bytes, ud_bytes: bytes,
                 ud_rva_override=None, timer_mode="hpet", enable_27h2=False, target_family="auto", cpu_cfg=None, pdb_mode="auto"):
    data = bytearray(open(in_path, "rb").read())
    pe = PEImage(data)

    pop_sites = scan_ring0_popcnt64(pe)
    build_num = get_pe_build_number(pe)
    pdb_syms, pdb_note = resolve_pdb_symbols(pe, pdb_mode)

    # Hidden 27H2+ path (preserved, enabled only with --enable-27h2 or hidden prompt keyword)
    if build_num >= 29529 or enable_27h2:
        if not enable_27h2:
            raise RuntimeError(
                f"检测到内核版本 Build {build_num} 属于 Win11 27H2+（29529+），"
                "当前默认支持范围为 Win10 1507 ~ Win11 26H2 / 26H1 (28000)（可在「关于」界面勾选「启用试验功能」解锁 27H2+）。"
            )
        if len(pop_sites) == 0:
            notes = []
            pagelk = pe.get_section("PAGELK")
            if pagelk:
                pk_s, pk_e = pagelk["roff"], pagelk["roff"] + min(pagelk["vsz"], pagelk["rsz"])
                vmcr_k = pe.data.find(bytes.fromhex("b9140101c00f32"), pk_s, pk_e)
                if vmcr_k != -1:
                    for vpat in (bytes.fromhex("453ac175"), bytes.fromhex("453acd75")):
                        vk = pe.data.rfind(vpat, max(pk_s, vmcr_k - 0x80), vmcr_k)
                        if vk != -1:
                            pe.data[vk + 3] = 0xEB
                            rva = pagelk["rva"] + (vk + 3 - pk_s)
                            notes.append(f"AMD non-SVM rdmsr 0xC0010114 bypassed @ RVA 0x{rva:08X} (75->EB)")
                            break
            # Fix non-reentrant HT spinlock deadlock in p630_ht fothk (#UD CMPXCHG16B holds lock across #PF -> deadlocks 1-core K8)
            fothk = pe.get_section("fothk")
            if fothk:
                fk_s, fk_e = fothk["roff"], fothk["roff"] + min(fothk["vsz"], fothk["rsz"])
                spin_fixed = 0
                p_sp = fk_s
                while True:
                    # Match `f0 0f ba 2d ?? ?? ?? ?? 00 73 0d f3 90` (lock bts [rip+...], 0; jae +0xd; pause ...)
                    k = pe.data.find(bytes.fromhex("f00fba2d"), p_sp, fk_e)
                    if k == -1:
                        break
                    if pe.data[k + 8:k + 13] == bytes.fromhex("00730df390") and pe.data[k + 22:k + 24] == bytes.fromhex("ebe8"):
                        # If followed by `48 89 c7` (mov rdi, rax — #UD Ring3 CMPXCHG16B), pre-touch [rax]/[rax+8] while IF=1 then cli!
                        if pe.data[k + 24:k + 27] == bytes.fromhex("4889c7"):
                            pt = bytes.fromhex("f048830000f04883400800faeb0a")
                            pe.data[k:k + 24] = pt + b"\x90" * (24 - len(pt))
                        else:
                            pe.data[k:k + 24] = b"\xeb\x16" + b"\x90" * 22
                        spin_fixed += 1
                    p_sp = k + 4
                p_sp = fk_s
                while True:
                    # Match `f0 0f ba 35 ?? ?? ?? ?? 00` (lock btr [rip+...], 0)
                    k = pe.data.find(bytes.fromhex("f00fba35"), p_sp, fk_e)
                    if k == -1:
                        break
                    if pe.data[k + 8] == 0x00:
                        pe.data[k:k + 9] = b"\x90" * 9
                    p_sp = k + 4
                if spin_fixed:
                    notes.append(f"fothk non-reentrant HT spinlock bypassed ({spin_fixed} sites, prevents #PF deadlock on 1-core)")
            # Fix missing SWAPGS + IF=0 page-fault bug in p630_ht KVASCODE #UD handler (0xC474E0):
            # On AMD (no KVA shadow) + 1GB RAM, Ring 3 #UD must SWAPGS, reserve 0x140 stack guard,
            # and STI so KiPageFault can safely page in user memory (avoids both #DF hang and 0xA BSOD).
            kvas = pe.get_section("KVASCODE")
            text_s = pe.get_section(".text")
            if fothk and kvas and text_s:
                kv_s, kv_e = kvas["roff"], kvas["roff"] + min(kvas["vsz"], kvas["rsz"])
                ud_entry_rva = 0x00C474E0
                ud_entry_off = pe.rva_to_off(ud_entry_rva)
                ki_ud_rva_27 = None
                tx_s, tx_e = text_s["roff"], text_s["roff"] + min(text_s["vsz"], text_s["rsz"])
                for o in range(tx_s, tx_e - 5):
                    if pe.data[o] == 0xE9:
                        r = text_s["rva"] + (o - tx_s)
                        if r + 5 + struct.unpack_from("<i", pe.data, o + 1)[0] == ud_entry_rva:
                            ki_ud_rva_27 = r
                            break
                if ki_ud_rva_27 is not None and ud_entry_off is not None and pe.data[ud_entry_off:ud_entry_off + 2] == b"\x41\x57":
                    fk_s = fothk["roff"]
                    sw_rva = fothk["rva"] + 0x540
                    sw_off = fk_s + 0x540
                    if all(b in (0x00, 0xCC) for b in pe.data[sw_off:sw_off + 0xA0]):
                        pops15 = bytes.fromhex("58595a5b5d5e5f41584159415a415b415c415d415e415f")
                        # +0x00: entry_wrap: test byte [rsp+8], 3; jz +3; swapgs; jmp 0xC474E0
                        e_rva = sw_rva
                        e_code = bytes.fromhex("f64424080374030f01f8") + b"\xe9" + struct.pack("<i", ud_entry_rva - (e_rva + 15))
                        # +0x10: after_push_wrap (from 0xC474F7): mov r10,rsp; mov rsi,[r10+78h]; if Ring3: sub rsp,140h; sti; jmp 0xC474FE
                        ap_rva = sw_rva + 0x10
                        ap_code = bytes.fromhex("4989e2498b727841f682800000000374084881ec40010000fb")
                        ap_code += b"\xe9" + struct.pack("<i", (ud_entry_rva + 0x1E) - (ap_rva + len(ap_code) + 5))
                        # +0x30: ring3_exit_shared: cli; mov rsp,r10; pop x15; swapgs; iretq
                        i_rva = sw_rva + 0x30
                        i_code = bytes.fromhex("fa4c89d4") + pops15 + bytes.fromhex("0f01f848cf")
                        # +0x60: fallback_shared: cli; if Ring3: mov rsp,r10; pop x15; if Ring3: swapgs; sub rsp,8; push rbp; jmp ki_ud+5
                        f_rva = sw_rva + 0x60
                        f_code = bytes.fromhex("fa41f682800000000374034c89d4") + pops15 + bytes.fromhex("f64424080374030f01f84883ec0855")
                        f_code += b"\xe9" + struct.pack("<i", (ki_ud_rva_27 + 5) - (f_rva + len(f_code) + 5))
                        pe.data[sw_off:sw_off + len(e_code)] = e_code
                        pe.data[sw_off + 0x10:sw_off + 0x10 + len(ap_code)] = ap_code
                        pe.data[sw_off + 0x30:sw_off + 0x30 + len(i_code)] = i_code
                        pe.data[sw_off + 0x60:sw_off + 0x60 + len(f_code)] = f_code
                        # 1. Redirect KiInvalidOpcodeFault -> entry_wrap
                        ki_off_27 = pe.rva_to_off(ki_ud_rva_27)
                        pe.data[ki_off_27:ki_off_27 + 5] = b"\xe9" + struct.pack("<i", e_rva - (ki_ud_rva_27 + 5))
                        # 2. Redirect 0xC474F7 (mov r10,rsp; mov rsi,[r10+78h]) -> after_push_wrap
                        ap_src_off = ud_entry_off + 0x17
                        ap_src_rva = ud_entry_rva + 0x17
                        assert pe.data[ap_src_off:ap_src_off + 7] == bytes.fromhex("4989e2498b7278")
                        pe.data[ap_src_off:ap_src_off + 7] = b"\xe9" + struct.pack("<i", ap_rva - (ap_src_rva + 5)) + b"\x90\x90"
                        # 3. Redirect all 6 Ring 3 exit starts (`49 8b 4a 78 49 89 4a d8`) -> ring3_exit_shared
                        r3_pat = bytes.fromhex("498b4a7849894ad8")
                        r3_cnt = 0
                        p_r3 = ud_entry_off
                        while True:
                            k = pe.data.find(r3_pat, p_r3, kv_e)
                            if k == -1:
                                break
                            krva = kvas["rva"] + (k - kv_s)
                            pe.data[k:k + 5] = b"\xe9" + struct.pack("<i", i_rva - (krva + 5))
                            r3_cnt += 1
                            p_r3 = k + 8
                        # 4. Redirect fallback start (0xC47E35: pop rax..pop r15; sub rsp,8; push rbp; jmp) -> fallback_shared
                        fb_k = pe.data.find(pops15 + bytes.fromhex("4883ec0855e9"), ud_entry_off, kv_e)
                        assert fb_k != -1
                        fb_rva = kvas["rva"] + (fb_k - kv_s)
                        pe.data[fb_k:fb_k + 5] = b"\xe9" + struct.pack("<i", f_rva - (fb_rva + 5))
                        notes.append(f"KVASCODE #UD SWAPGS+STI wrapper installed @ RVA 0x{sw_rva:08X} ({r3_cnt} Ring3 exits + fallback)")
            notes.extend(apply_timer_patches(pe, timer_mode if timer_mode != "hpet" else "8254", pdb_syms))
            new_csum = pe_checksum(pe.data, pe.csum_off)
            struct.pack_into("<I", pe.data, pe.csum_off, new_csum)
            open(out_path, "wb").write(pe.data)
            print(f"[OK] Patched 27H2 (Athlon64/nForce4 layer) {in_path} -> {out_path}")
            for n in notes:
                print(f"     {n}")
            print(f"     New PE CheckSum        : 0x{new_csum:08X}")
            return

    if target_family == "legacy":
        if len(pop_sites) > 0:
            raise RuntimeError(
                f"你选择了 [1] Win10 1507-22H2 / Win11 21H2-23H2，但该内核 (Build {build_num}) "
                f"包含 {len(pop_sites)} 处 Ring 0 POPCNT，属于 Win11 24H2-26H2，请重选 [2]。"
            )
        res = patch_legacy_kernel(pe, shim_bytes, ud_bytes, ud_rva_override, cpu_cfg, pdb_syms)
    elif target_family == "24h2":
        if len(pop_sites) == 0:
            raise RuntimeError(
                f"你选择了 [2] Win11 24H2-26H2，但该内核 (Build {build_num}) "
                "不含 Ring 0 POPCNT，属于 Win10 / Win11 21H2-23H2，请重选 [1]。"
            )
        res = patch_24h2_26h2_kernel(pe, pop_sites, timer_mode, ud_rva_override, cpu_cfg, pdb_syms)
    else:
        if len(pop_sites) == 0:
            res = patch_legacy_kernel(pe, shim_bytes, ud_bytes, ud_rva_override, cpu_cfg, pdb_syms)
        else:
            res = patch_24h2_26h2_kernel(pe, pop_sites, timer_mode, ud_rva_override, cpu_cfg, pdb_syms)

    new_csum = pe_checksum(pe.data, pe.csum_off)
    struct.pack_into("<I", pe.data, pe.csum_off, new_csum)
    open(out_path, "wb").write(pe.data)

    print(f"[OK] [{res['mode']}] {in_path} -> {out_path}")
    if res["lock_rva"]:
        print(f"     .data BSS 16B lock     : RVA 0x{res['lock_rva']:08X}")
    if res["shim_rva"]:
        print(f"     shim ({res['shim_len']}B)           : RVA 0x{res['shim_rva']:08X} (section {res['shim_sec']})")
        print(f"     Ring 0 CMPXCHG16B sites: {res['cx_patched']} patched" +
              (f", {len(res['cx_unmatched'])} left to #UD: {res['cx_unmatched']}" if res['cx_unmatched'] else " (0 remaining)"))
    if res["ud_rva"]:
        print(f"     KiInvalidOpcodeFault   : RVA 0x{res['ki_ud_rva']:08X} -> jmp 0x{res['ud_rva']:08X}")
        print(f"     ud_handler ({res['ud_len']}B)     : RVA 0x{res['ud_rva']:08X} (section {res['ud_sec']})")
    for item in res["extra"]:
        print(f"     {item}")
    print(f"     New PE CheckSum        : 0x{new_csum:08X}")


