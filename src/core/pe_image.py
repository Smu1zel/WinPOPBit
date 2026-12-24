"""
Unified PE manipulation, symbol/xref resolution, code-cave allocation,
relocation stripping, and checksum recalculation for WinPOPBit.

Consolidates low-level PE primitives shared across all patchers and the
upcoming `.popf` patching engine.
"""

from __future__ import annotations

import bisect
import ctypes
import os
import re
import struct
from collections.abc import Callable, Iterable
from typing import Any

import pefile

from .atomic_output import write_staged_output
from .pe_input import validate_pe_input

_X64_RIP_LEA_RE = re.compile(rb"[\x48\x4C]\x8D[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]")

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000


def align_up(val: int, align: int) -> int:
    """Rounds `val` up to the nearest multiple of power-of-two `align`."""
    return (val + align - 1) & ~(align - 1)


def fix_pe_checksum(file_path: str) -> bool:
    """
    Calculates and updates OptionalHeader.CheckSum using Microsoft imagehlp.dll
    (MapFileAndCheckSumW), with a pefile fallback. Kernel-mode Windows binaries
    (ntoskrnl.exe, drivers, hal.dll) require a valid CheckSum or winload raises
    0xC0000221 (STATUS_IMAGE_CHECKSUM_MISMATCH).
    """
    try:
        imagehlp = ctypes.windll.imagehlp
        imagehlp.MapFileAndCheckSumW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong),
        ]
        imagehlp.MapFileAndCheckSumW.restype = ctypes.c_ulong

        orig_sum = ctypes.c_ulong(0)
        new_sum = ctypes.c_ulong(0)
        status = imagehlp.MapFileAndCheckSumW(
            file_path, ctypes.byref(orig_sum), ctypes.byref(new_sum)
        )

        if status == 0:
            with open(file_path, "r+b") as f:
                f.seek(0x3C)
                pe_offset = int.from_bytes(f.read(4), "little")
                f.seek(pe_offset)
                if f.read(4) == b"PE\x00\x00":
                    checksum_offset = pe_offset + 24 + 64
                    f.seek(checksum_offset)
                    f.write(new_sum.value.to_bytes(4, "little"))
                    return True
    except Exception as e:
        print(
            f"[-] imagehlp.dll checksum calculation failed ({e}). Attempting pefile fallback..."
        )

    try:
        with pefile.PE(file_path) as pe:
            pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
            pe.write(file_path)
        return True
    except Exception as e:
        print(f"[-] Failed to update PE CheckSum: {e}")
        return False


class PEImage:
    """
    Context-managed wrapper pairing a mutable `bytearray` buffer with a parsed
    `pefile.PE` view for symbol lookup, xref scanning, relocation stripping,
    and executable code-cave allocation.
    """

    def __init__(
        self, data: bytearray, *, fast_load: bool = True, path: str | None = None
    ):
        if not validate_pe_input(data, "<memory>"):
            raise ValueError("Invalid PE input structure")
        self.data = data
        self.path = path
        self.pe = pefile.PE(data=bytes(data), fast_load=fast_load)
        self._exports: dict[str, int] | None = None
        self._imports_parsed = not fast_load
        self._exports_parsed = not fast_load
        self._pdata_ranges: list[tuple[int, int]] | None = None
        self._pdata_starts: list[int] | None = None
        self._x64_lea_index: dict[int, list[int]] | None = None

    @classmethod
    def from_file(cls, path: str, *, fast_load: bool = True) -> PEImage:
        with open(path, "rb") as f:
            return cls(bytearray(f.read()), fast_load=fast_load, path=path)

    def close(self) -> None:
        if self.pe is not None:
            self.pe.close()
            self.pe = None

    def __enter__(self) -> PEImage:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Basic header & address helpers
    # ------------------------------------------------------------------

    @property
    def machine(self) -> int:
        return self.pe.FILE_HEADER.Machine

    @property
    def is_x86(self) -> bool:
        return self.machine == MACHINE_I386 and self.pe.OPTIONAL_HEADER.Magic == 0x10B

    @property
    def is_x64(self) -> bool:
        return self.machine == MACHINE_AMD64 and self.pe.OPTIONAL_HEADER.Magic == 0x20B

    @property
    def image_base(self) -> int:
        return self.pe.OPTIONAL_HEADER.ImageBase

    @property
    def sections(self):
        return self.pe.sections

    def rva_to_offset(self, rva: int) -> int:
        return self.pe.get_offset_from_rva(rva)

    def offset_to_rva(self, offset: int) -> int:
        return self.pe.get_rva_from_offset(offset)

    def reload(self) -> None:
        """Re-parses `self.pe` from `self.data` after structural header/section edits."""
        if self.pe is not None:
            self.pe.close()
        self.pe = pefile.PE(data=bytes(self.data), fast_load=True)
        self._exports = None
        self._imports_parsed = False
        self._exports_parsed = False
        self._pdata_ranges = None
        self._pdata_starts = None
        self._x64_lea_index = None

    def set_entrypoint_rva(self, new_rva: int) -> int:
        """Updates `OptionalHeader.AddressOfEntryPoint` and returns the previous RVA."""
        old_rva = int(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        opt_off = self.pe.OPTIONAL_HEADER.get_file_offset()
        struct.pack_into("<I", self.data, opt_off + 16, int(new_rva) & 0xFFFFFFFF)
        self.pe.OPTIONAL_HEADER.AddressOfEntryPoint = int(new_rva) & 0xFFFFFFFF
        return old_rva

    def entrypoint_rva(self) -> int:
        return self.pe.OPTIONAL_HEADER.AddressOfEntryPoint

    def entrypoint_offset(self) -> int:
        return self.rva_to_offset(self.entrypoint_rva())

    def follow_rel32(self, disp_offset: int) -> tuple[int, int]:
        """
        Resolves a 4-byte signed relative displacement at `disp_offset`
        (e.g. operand of E8/E9/0F 8x) into `(target_rva, target_file_offset)`.
        """
        next_rva = self.offset_to_rva(disp_offset + 4)
        rel = struct.unpack_from("<i", self.data, disp_offset)[0]
        target_rva = (next_rva + rel) & 0xFFFFFFFF
        return target_rva, self.rva_to_offset(target_rva)

    # ------------------------------------------------------------------
    # Exports & Imports
    # ------------------------------------------------------------------

    def exports(self) -> dict[str, int]:
        """Returns cached mapping of exported symbol name -> RVA."""
        if self._exports is None:
            if not self._exports_parsed:
                self.pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
                )
                self._exports_parsed = True
            self._exports = {}
            if hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym.name:
                        self._exports[sym.name.decode("latin1", errors="ignore")] = (
                            sym.address
                        )
        return self._exports

    def get_export_rva(self, name: str) -> int | None:
        return self.exports().get(name)

    def get_export_offset(self, name: str) -> int | None:
        rva = self.get_export_rva(name)
        return self.rva_to_offset(rva) if rva is not None else None

    def find_import_iat_va(
        self,
        func_name: str | bytes,
        *,
        dll_substr: str | bytes | None = None,
        delay_first: bool = False,
        include_delay: bool = True,
    ) -> int | None:
        """
        Returns the IAT virtual address of an imported (or delay-imported)
        function, or None if not present.
        """
        if not self._imports_parsed:
            self.pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                ]
            )
            self._imports_parsed = True

        target = func_name.encode("latin1") if isinstance(func_name, str) else func_name
        dll_filter = (
            dll_substr.encode("latin1").lower()
            if isinstance(dll_substr, str)
            else (dll_substr.lower() if dll_substr is not None else None)
        )

        if include_delay:
            attrs = (
                ("DIRECTORY_ENTRY_DELAY_IMPORT", "DIRECTORY_ENTRY_IMPORT")
                if delay_first
                else ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT")
            )
        else:
            attrs = ("DIRECTORY_ENTRY_IMPORT",)

        for attr in attrs:
            if not hasattr(self.pe, attr):
                continue
            for entry in getattr(self.pe, attr):
                if dll_filter is not None and not (
                    entry.dll and dll_filter in entry.dll.lower()
                ):
                    continue
                for imp in entry.imports:
                    if imp.name == target:
                        return imp.address
        return None

    # ------------------------------------------------------------------
    # .pdata, function bounds, string xrefs & direct call sites
    # ------------------------------------------------------------------

    def pdata_ranges(self) -> list[tuple[int, int]]:
        """Returns cached sorted list of `(begin_rva, end_rva)` from x64 `.pdata`."""
        if self._pdata_ranges is None:
            raw = bytes(self.data)
            ranges: list[tuple[int, int]] = []
            location = None
            directories = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
            if len(directories) > 3 and directories[3].VirtualAddress:
                directory = directories[3]
                for sec in self.pe.sections:
                    delta = directory.VirtualAddress - sec.VirtualAddress
                    if 0 <= delta and delta + directory.Size <= sec.SizeOfRawData:
                        location = (sec.PointerToRawData + delta, directory.Size)
                        break
                if location is None:
                    raise ValueError("Exception directory is not file-backed")
            else:
                for sec in self.pe.sections:
                    if sec.Name.rstrip(b"\x00") == b".pdata":
                        location = (
                            sec.PointerToRawData,
                            min(sec.SizeOfRawData, sec.Misc_VirtualSize),
                        )
                        break
            if location is not None:
                off, sz = location
                if off + sz > len(raw) or sz % 12:
                    raise ValueError("Invalid exception-directory bounds")
                for i in range(0, sz, 12):
                    b, e, _ = struct.unpack_from("<III", raw, off + i)
                    if b and e > b:
                        ranges.append((b, e))
            ranges.sort()
            self._pdata_ranges = ranges
            self._pdata_starts = [r[0] for r in ranges]
        return self._pdata_ranges

    def find_pdata_func(self, rva: int) -> tuple[int, int] | None:
        """Returns `(begin_rva, end_rva)` of the `.pdata` function containing `rva`."""
        ranges = self.pdata_ranges()
        starts = self._pdata_starts
        idx = bisect.bisect_right(starts, rva) - 1
        if idx >= 0 and ranges[idx][0] <= rva < ranges[idx][1]:
            return ranges[idx]
        return None

    def _get_x64_lea_index(self) -> dict[int, list[int]]:
        """Builds a cached map of `target_rva -> [instruction_rva, ...]` for RIP-relative LEAs."""
        if self._x64_lea_index is None:
            raw = bytes(self.data)
            index: dict[int, list[int]] = {}
            for sec in self.pe.sections:
                if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE):
                    continue
                sec_rva = sec.VirtualAddress
                sec_off = sec.PointerToRawData
                sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
                buf = raw[sec_off : sec_off + sec_sz]
                limit = len(buf) - 7
                for m in _X64_RIP_LEA_RE.finditer(buf):
                    i = m.start()
                    if i > limit:
                        break
                    tgt = sec_rva + i + 7 + struct.unpack_from("<i", buf, i + 3)[0]
                    index.setdefault(tgt, []).append(sec_rva + i)
            self._x64_lea_index = index
        return self._x64_lea_index

    def find_x64_string_xref_funcs(
        self, text: str, *, exact: bool = True, utf16: bool = True
    ) -> list[tuple[int, int]]:
        """
        Finds all `.pdata` functions containing a RIP-relative `LEA` referencing
        `text` (UTF-16LE by default, or ASCII).
        """
        raw = bytes(self.data)
        if utf16:
            pat = text.encode("utf-16le") + (b"\x00\x00" if exact else b"")
            step = 2
        else:
            pat = text.encode("ascii") + (b"\x00" if exact else b"")
            step = 1

        str_rvas: list[int] = []
        pos = 0
        while True:
            idx = raw.find(pat, pos)
            if idx < 0:
                break
            try:
                str_rvas.append(self.offset_to_rva(idx))
            except Exception:
                pass
            pos = idx + step

        if not str_rvas:
            return []

        lea_index = self._get_x64_lea_index()
        funcs: list[tuple[int, int]] = []
        seen: set[int] = set()
        for rva in str_rvas:
            for insn_rva in lea_index.get(rva, ()):
                fr = self.find_pdata_func(insn_rva)
                if fr and fr[0] not in seen:
                    seen.add(fr[0])
                    funcs.append(fr)
        return funcs

    def find_x86_string_xrefs(self, text: str, *, utf16: bool = True) -> list[int]:
        """Returns sorted file offsets in executable sections referencing `text` VA."""
        raw = bytes(self.data)
        pat = (
            (text.encode("utf-16le") + b"\x00\x00")
            if utf16
            else (text.encode("ascii") + b"\x00")
        )
        base = self.image_base
        target_vas: list[int] = []
        pos = 0
        while True:
            idx = raw.find(pat, pos)
            if idx < 0:
                break
            try:
                target_vas.append(base + self.offset_to_rva(idx))
            except Exception:
                pass
            pos = idx + 1

        if not target_vas:
            return []

        hits: list[int] = []
        for sec in self.pe.sections:
            if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE):
                continue
            sec_off = sec.PointerToRawData
            sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
            buf = raw[sec_off : sec_off + sec_sz]
            for va in target_vas:
                va_bytes = struct.pack("<I", va)
                p = 0
                while True:
                    j = buf.find(va_bytes, p)
                    if j < 0:
                        break
                    hits.append(sec_off + j)
                    p = j + 4
        return sorted(set(hits))

    def find_x86_func_bounds(
        self, inside_off: int, *, max_back: int = 0x500, max_fwd: int = 0x600
    ) -> tuple[int, int]:
        """Finds `(start_off, end_off)` of an MSVC x86 function containing `inside_off`."""
        raw = self.data
        start = inside_off
        floor = max(2, inside_off - max_back)
        found_start = False
        while start > floor:
            if (
                raw[start - 2 : start] in (b"\xcc\xcc", b"\x90\x90")
                and raw[start : start + 2] == b"\x8b\xff"
            ):
                found_start = True
                break
            start -= 1
        if not found_start:
            start = max(0, inside_off - 0x40)

        end = max(inside_off + 8, start + 0x20)
        ceil = min(len(raw) - 2, start + max_fwd)
        while end < ceil:
            if raw[end : end + 2] == b"\xcc\xcc" and raw[end - 1] in (0xC3, 0x00, 0xCC):
                break
            end += 1
        return start, end

    def find_direct_call_sites(self, target_rva: int) -> list[tuple[int, int]]:
        """Returns `(call_rva, call_file_off)` for every direct `E8` call to `target_rva`."""
        raw = bytes(self.data)
        sites: list[tuple[int, int]] = []
        for sec in self.pe.sections:
            if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE):
                continue
            sec_rva = sec.VirtualAddress
            sec_off = sec.PointerToRawData
            sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
            buf = raw[sec_off : sec_off + sec_sz]
            limit = len(buf) - 5
            pos = 0
            while pos <= limit:
                i = buf.find(b"\xe8", pos, limit + 1)
                if i < 0:
                    break
                if (
                    sec_rva + i + 5 + struct.unpack_from("<i", buf, i + 1)[0]
                    == target_rva
                ):
                    sites.append((sec_rva + i, sec_off + i))
                pos = i + 1
        return sites

    # ------------------------------------------------------------------
    # Relocations & executable code caves
    # ------------------------------------------------------------------

    def strip_reloc_rvas(self, target_rvas: int | Iterable[int]) -> int:
        """
        Zeroes (`IMAGE_REL_BASED_ABSOLUTE`) PE base-relocation entries matching
        `target_rvas`. Returns the number of entries cleared.
        """
        targets = {target_rvas} if isinstance(target_rvas, int) else set(target_rvas)
        if not targets:
            return 0
        reloc_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
        if len(self.pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= reloc_idx:
            return 0
        reloc_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[reloc_idx]
        if not reloc_dir.VirtualAddress or not reloc_dir.Size:
            return 0
        try:
            pos = self.rva_to_offset(reloc_dir.VirtualAddress)
        except Exception:
            return 0

        end = min(pos + reloc_dir.Size, len(self.data))
        cleared = 0
        while pos + 8 <= end:
            page_rva, block_sz = struct.unpack_from("<II", self.data, pos)
            if block_sz < 8 or pos + block_sz > end:
                break
            cnt = (block_sz - 8) // 2
            for i in range(cnt):
                e_off = pos + 8 + i * 2
                entry = struct.unpack_from("<H", self.data, e_off)[0]
                rtype = entry >> 12
                roff = entry & 0x0FFF
                if rtype != 0 and (page_rva + roff) in targets:
                    struct.pack_into("<H", self.data, e_off, 0)
                    cleared += 1
            pos += block_sz
        return cleared

    def bump_section_vsize(self, sec, new_vsize: int) -> None:
        """Updates a PE section's `Misc_VirtualSize` directly in `self.data`."""
        if new_vsize > sec.Misc_VirtualSize:
            struct.pack_into("<I", self.data, sec.get_file_offset() + 8, new_vsize)

    def find_exec_cave(
        self,
        needed: int,
        *,
        padding_bytes: tuple[int, ...] = (0x00,),
        section_priority: Callable[[str], int] | None = None,
    ) -> tuple[Any, int, int, str] | None:
        """
        Finds a 16-byte-aligned code cave of at least `needed` bytes at the tail
        of an existing non-discardable executable section.

        Returns `(sec, cave_file_off, cave_rva, sec_name)` or None.
        """
        if section_priority is None:

            def section_priority(name: str) -> int:
                if name == ".text":
                    return 0
                if name.upper().startswith("PAGE"):
                    return 1
                return 2

        candidates = []
        for sec in self.pe.sections:
            chars = sec.Characteristics
            if not (chars & IMAGE_SCN_MEM_EXECUTE) or (
                chars & IMAGE_SCN_MEM_DISCARDABLE
            ):
                continue
            name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
            candidates.append((section_priority(name), name, sec))

        candidates.sort(key=lambda item: item[0])

        for _prio, name, sec in candidates:
            raw_start = sec.PointerToRawData
            raw_end = raw_start + sec.SizeOfRawData
            v_end = raw_start + sec.Misc_VirtualSize
            if raw_end > len(self.data) or v_end > raw_end:
                continue
            cave_off = align_up(v_end, 16)
            if cave_off + needed <= raw_end:
                pad = self.data[cave_off : cave_off + needed]
                if all(b in padding_bytes for b in pad):
                    cave_rva = sec.VirtualAddress + (cave_off - raw_start)
                    return (sec, cave_off, cave_rva, name)

        return None

    def alloc_exec_cave(
        self,
        needed: int,
        *,
        allow_append_section: bool = True,
        section_name: bytes = b".wpop",
        padding_bytes: tuple[int, ...] = (0x00, 0xCC, 0x90),
        section_priority: Callable[[str], int] | None = None,
    ) -> tuple[Any, int, int, str] | None:
        """
        Finds trailing executable slack in an existing section, or (when
        `allow_append_section=True`) cleanly appends a new executable PE section
        (stripping any trailing Authenticode certificate table first).

        Returns `(sec_or_none, cave_file_off, cave_rva, sec_name)` or None.
        """
        found = self.find_exec_cave(
            needed,
            padding_bytes=padding_bytes,
            section_priority=section_priority,
        )
        if found is not None or not allow_append_section:
            return found

        return self.append_exec_section(needed, section_name=section_name)

    def append_exec_section(
        self,
        needed: int,
        *,
        section_name: bytes = b".wpop",
        characteristics: int | None = None,
    ) -> tuple[Any, int, int, str] | None:
        """
        Appends a fresh, non-pageable executable PE section holding at least
        `needed` bytes and returns `(None, raw_offset, rva, section_name)`.

        Explicit characteristics also allow owned RW lock/R metadata storage.
        The same 2 MiB kernel-layout rules apply to those permission changes.
        """
        if not self.ensure_section_header_room():
            return None
        last_sec = self.pe.sections[-1]
        new_sec_hdr_off = last_sec.get_file_offset() + 40
        if new_sec_hdr_off + 40 > self.pe.OPTIONAL_HEADER.SizeOfHeaders:
            return None

        file_align = self.pe.OPTIONAL_HEADER.FileAlignment or 0x200
        sec_align = self.pe.OPTIONAL_HEADER.SectionAlignment or 0x1000
        raw_data_end = max(
            s.PointerToRawData + s.SizeOfRawData for s in self.pe.sections
        )

        # Strip trailing Authenticode certificate table if present so the appended
        # section starts cleanly at raw_data_end without overlapping.
        if len(self.pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4:
            sec_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if sec_dir.VirtualAddress and sec_dir.Size:
                struct.pack_into("<II", self.data, sec_dir.get_file_offset(), 0, 0)
                if (
                    sec_dir.VirtualAddress >= raw_data_end
                    and len(self.data) > raw_data_end
                ):
                    del self.data[raw_data_end:]

        new_raw_ptr = align_up(len(self.data), file_align)
        if new_raw_ptr > len(self.data):
            self.data.extend(b"\x00" * (new_raw_ptr - len(self.data)))

        new_raw_size = align_up(max(needed, 0x200), file_align)
        new_vsize = align_up(needed, 16)
        characteristics = (
            characteristics
            if characteristics is not None
            else (
                IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_NOT_PAGED
            )
        )

        # Windows 11 24H2+ MiVerifyKernelSectionLayout enforces that any RWX
        # permission change or non-discardable section following a discardable
        # section (such as .reloc) begins on a 2 MB (0x200000) boundary while
        # remaining virtually contiguous with the previous section.
        has_2mb_layout = self.is_x64 and any(
            s.VirtualAddress == 0x200000 or s.Name.rstrip(b"\x00").startswith(b"Pad")
            for s in self.pe.sections
        )
        new_va = align_up(
            max(
                s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
                for s in self.pe.sections
            ),
            sec_align,
        )
        if has_2mb_layout:
            last_ch = last_sec.Characteristics
            rwx_changed = (last_ch & 0xE0000000) != (characteristics & 0xE0000000)
            disc_to_nondisc = bool(last_ch & IMAGE_SCN_MEM_DISCARDABLE)
            if (rwx_changed or disc_to_nondisc) and (new_va & 0x1FFFFF) != 0:
                new_va = align_up(new_va, 0x200000)
                padded_last_vsize = new_va - last_sec.VirtualAddress
                struct.pack_into(
                    "<I", self.data, last_sec.get_file_offset() + 8, padded_last_vsize
                )

        new_size_of_image = align_up(new_va + new_vsize, sec_align)

        self.data.extend(b"\x00" * new_raw_size)

        sec_name_8 = section_name[:8].ljust(8, b"\x00")
        hdr = struct.pack(
            "<8sIIIIIIHHI",
            sec_name_8,
            new_vsize,
            new_va,
            new_raw_size,
            new_raw_ptr,
            0,
            0,
            0,
            0,
            characteristics,
        )
        self.data[new_sec_hdr_off : new_sec_hdr_off + 40] = hdr

        num_sec_off = self.pe.FILE_HEADER.get_file_offset() + 2
        struct.pack_into(
            "<H", self.data, num_sec_off, self.pe.FILE_HEADER.NumberOfSections + 1
        )
        opt_off = self.pe.OPTIONAL_HEADER.get_file_offset()
        struct.pack_into("<I", self.data, opt_off + 56, new_size_of_image)
        self.reload()

        return (None, new_raw_ptr, new_va, section_name.decode("latin1"))

    def ensure_section_header_room(self, additional: int = 1) -> bool:
        from .pe_headers import ensure_section_header_room

        return ensure_section_header_room(self, additional)

    def write_cave(self, sec, cave_off: int, cave_bytes: bytes) -> None:
        """Writes `cave_bytes` into a previously allocated cave and bumps VirtualSize."""
        self.data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
        if sec is not None:
            new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
            self.bump_section_vsize(sec, new_vsize)


# ----------------------------------------------------------------------
# Shared file-level patcher runner
# ----------------------------------------------------------------------


def run_pe_patcher(
    input_path: str,
    output_path: str | None,
    patch_fn: Callable[..., tuple[bytearray, Any]],
    label: str,
    *,
    require_match: bool = False,
    allow_skip: bool = False,
    strict_checksum: bool = True,
    skip_write_if_already_patched: bool = False,
    **kwargs,
) -> bool:
    """
    Standard file-level PE patcher runner: reads `input_path`, invokes `patch_fn`,
    writes `output_path`, and recalculates the PE CheckSum.
    """
    output_path = output_path or input_path
    try:
        with PEImage.from_file(input_path) as image:
            if not (image.is_x86 or image.is_x64):
                print(f"[-] Unsupported PE architecture for {label}.")
                return False
            data = image.data
    except (OSError, ValueError) as error:
        print(f"[-] Failed to read PE input '{input_path}': {error}")
        return False

    try:
        modified_data, report = patch_fn(data, **kwargs)
    except Exception as error:
        print(f"[-] Error patching {label}: {error}")
        return False

    if require_match and isinstance(report, dict):
        patched = report.get("patched_count", 0)
        already = report.get("already_patched_count", 0)
        if not patched and not already:
            if allow_skip:
                return True
            print(f"[-] Error: No target sites patched in {label} ({input_path}).")
            return False
        if skip_write_if_already_patched and not patched:
            if os.path.abspath(input_path) == os.path.abspath(output_path):
                return True
            return write_staged_output(modified_data, output_path, lambda _: True)

    def checksum(path):
        if fix_pe_checksum(path):
            return True
        if strict_checksum:
            return False
        print("[-] Warning: Failed to recalculate PE checksum (non-strict mode).")
        return True

    return write_staged_output(modified_data, output_path, checksum)
