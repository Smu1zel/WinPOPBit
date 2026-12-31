import struct
import tempfile
import unittest
from pathlib import Path

from src.core.legacy_native import PEImage as NativePEImage
from src.core.pe_image import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_NOT_PAGED,
    IMAGE_SCN_MEM_READ,
    MACHINE_AMD64,
    PEImage,
    align_up,
    fix_pe_checksum,
)

SHIM_DLL = (
    Path(__file__).resolve().parent.parent
    / "win7_shim"
    / "api-ms-win-core-path-l1-1-0.dll"
)


def _make_minimal_x64_pe(
    text_vsize: int = 0x40, text_raw_size: int = 0x200
) -> bytearray:
    """Constructs a minimal valid PE32+ (AMD64) image in memory for unit testing."""
    buf = bytearray(0x200 + text_raw_size)
    # DOS header
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)

    # PE signature + COFF FileHeader (20 bytes)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    opt_size = 0xF0  # Standard PE32+ OptionalHeader with 16 data directories
    struct.pack_into(
        "<HHIIIHH", buf, pe_off + 4, MACHINE_AMD64, 1, 0, 0, 0, opt_size, 0x0022
    )

    # PE32+ OptionalHeader
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off + 0, 0x20B)  # PE32+ magic
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", buf, opt_off + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt_off + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", buf, opt_off + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt_off + 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt_off + 108, 16)  # NumberOfRvaAndSizes

    # Single .text section header
    sec_off = opt_off + opt_size
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_off,
        b".text\x00\x00\x00",
        text_vsize,
        0x1000,
        text_raw_size,
        0x200,
        0,
        0,
        0,
        0,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    )
    # Put an E8 rel32 call at RVA 0x1000 -> RVA 0x1020
    buf[0x200] = 0xE8
    struct.pack_into("<i", buf, 0x201, 0x1020 - 0x1005)
    return buf


class TestPEImage(unittest.TestCase):
    def test_align_up(self):
        self.assertEqual(align_up(0, 16), 0)
        self.assertEqual(align_up(1, 16), 16)
        self.assertEqual(align_up(16, 16), 16)
        self.assertEqual(align_up(0x201, 0x200), 0x400)

    def test_minimal_pe_headers_and_rel32(self):
        raw = _make_minimal_x64_pe()
        with PEImage(raw, fast_load=True) as img:
            self.assertTrue(img.is_x64)
            self.assertFalse(img.is_x86)
            self.assertEqual(img.entrypoint_rva(), 0x1000)
            self.assertEqual(img.entrypoint_offset(), 0x200)
            tgt_rva, tgt_off = img.follow_rel32(0x201)
            self.assertEqual(tgt_rva, 0x1020)
            self.assertEqual(tgt_off, 0x220)
            sites = img.find_direct_call_sites(0x1020)
            self.assertEqual(sites, [(0x1000, 0x200)])

    def test_find_and_write_exec_cave_in_slack(self):
        raw = _make_minimal_x64_pe(text_vsize=0x40, text_raw_size=0x200)
        with PEImage(raw, fast_load=True) as img:
            cave = img.find_exec_cave(0x40)
            self.assertIsNotNone(cave)
            sec, off, rva, name = cave
            self.assertEqual(name, ".text")
            self.assertEqual(off, 0x240)
            self.assertEqual(rva, 0x1040)
            img.write_cave(sec, off, b"\x90" * 0x40)

        with PEImage(raw, fast_load=True) as img2:
            self.assertEqual(img2.sections[0].Misc_VirtualSize, 0x80)
            self.assertEqual(bytes(raw[0x240:0x280]), b"\x90" * 0x40)

    def test_alloc_exec_cave_appends_wpop_section(self):
        # Zero trailing slack in .text -> must append a new .wpop section
        raw = _make_minimal_x64_pe(text_vsize=0x200, text_raw_size=0x200)
        with PEImage(raw, fast_load=True) as img:
            self.assertIsNone(img.find_exec_cave(0x40))
            cave = img.alloc_exec_cave(0x40, allow_append_section=True)
            self.assertIsNotNone(cave)
            sec, off, rva, name = cave
            self.assertIsNone(sec)
            self.assertEqual(name, ".wpop")
            self.assertEqual(off, 0x400)
            self.assertEqual(rva, 0x2000)
            img.write_cave(sec, off, b"\xcc" * 0x40)

        with PEImage(raw, fast_load=True) as img2:
            self.assertEqual(len(img2.sections), 2)
            self.assertEqual(img2.sections[1].Name.rstrip(b"\x00"), b".wpop")
            self.assertEqual(img2.pe.OPTIONAL_HEADER.SizeOfImage, 0x3000)
            self.assertEqual(img2.rva_to_offset(0x2000), 0x400)

    @unittest.skipUnless(SHIM_DLL.is_file(), "Shim DLL not built")
    def test_exports_and_imports_on_real_dll(self):
        with PEImage.from_file(str(SHIM_DLL)) as img:
            self.assertTrue(img.is_x64)
            self.assertIn("PathCchCombineEx", img.exports())
            self.assertIn("PathCchSkipRoot", img.exports())
            self.assertIsNotNone(img.get_export_offset("PathCchFindExtension"))
            self.assertIsNotNone(
                img.find_import_iat_va("HeapAlloc", dll_substr="kernel32")
            )

    def test_fix_pe_checksum(self):
        raw = _make_minimal_x64_pe()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mini.exe"
            p.write_bytes(raw)
            self.assertTrue(fix_pe_checksum(str(p)))
            with PEImage.from_file(str(p), fast_load=True) as img:
                self.assertNotEqual(img.pe.OPTIONAL_HEADER.CheckSum, 0)

    def test_2mb_kernel_layout_mi_verify_invariants(self):
        """Windows 11 24H2+ MiVerifyKernelSectionLayout requires 2 MB alignment on RWX
        or discardable->non-discardable transitions and contiguous VirtualSize."""

        def _make_2mb_kernel_pe() -> bytearray:
            buf = bytearray(0x400 + 0x200 + 0x200)
            buf[0:2] = b"MZ"
            pe_off = 0x80
            struct.pack_into("<I", buf, 0x3C, pe_off)
            buf[pe_off : pe_off + 4] = b"PE\x00\x00"
            opt_size = 0xF0
            struct.pack_into(
                "<HHIIIHH", buf, pe_off + 4, MACHINE_AMD64, 2, 0, 0, 0, opt_size, 0x0022
            )
            opt_off = pe_off + 24
            struct.pack_into("<H", buf, opt_off + 0, 0x20B)
            struct.pack_into("<I", buf, opt_off + 16, 0x200000)
            struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
            struct.pack_into("<I", buf, opt_off + 32, 0x1000)
            struct.pack_into("<I", buf, opt_off + 36, 0x200)
            struct.pack_into("<I", buf, opt_off + 56, 0x410000)
            struct.pack_into("<I", buf, opt_off + 60, 0x400)
            struct.pack_into("<I", buf, opt_off + 108, 16)

            sec_off = opt_off + opt_size
            # .text at 0x200000 (RX, non-discardable, VSize fills up to 0x400000)
            struct.pack_into(
                "<8sIIIIIIHHI",
                buf,
                sec_off,
                b".text\x00\x00\x00",
                0x200000,
                0x200000,
                0x200,
                0x400,
                0,
                0,
                0,
                0,
                IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            )
            # .reloc at 0x400000 (RO, discardable, VSize=0x10000)
            struct.pack_into(
                "<8sIIIIIIHHI",
                buf,
                sec_off + 40,
                b".reloc\x00\x00",
                0x10000,
                0x400000,
                0x200,
                0x600,
                0,
                0,
                0,
                0,
                0x00000040 | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
            )
            return buf

        def _assert_mi_verify(raw_bytes: bytearray) -> None:
            with PEImage(raw_bytes, fast_load=True) as img:
                secs = img.sections
                for i, s in enumerate(secs):
                    self.assertFalse(s.Misc_VirtualSize == 0 and s.SizeOfRawData == 0)
                    if i > 0:
                        prev = secs[i - 1]
                        exp_va = align_up(
                            prev.VirtualAddress + prev.Misc_VirtualSize, 0x1000
                        )
                        self.assertEqual(s.VirtualAddress, exp_va)
                        rwx_changed = (prev.Characteristics & 0xE0000000) != (
                            s.Characteristics & 0xE0000000
                        )
                        disc_to_nondisc = bool(
                            prev.Characteristics & IMAGE_SCN_MEM_DISCARDABLE
                        ) and not bool(s.Characteristics & IMAGE_SCN_MEM_DISCARDABLE)
                        if rwx_changed or disc_to_nondisc:
                            self.assertEqual(s.VirtualAddress & 0x1FFFFF, 0)

        # 1. PEImage.append_exec_section after discardable .reloc
        raw1 = _make_2mb_kernel_pe()
        with PEImage(raw1, fast_load=True) as img:
            _, _, va1, name1 = img.append_exec_section(0x1000, section_name=b".wpop")
            self.assertEqual(name1, ".wpop")
            self.assertEqual(va1, 0x600000)
        _assert_mi_verify(raw1)

        # 2. legacy_native.PEImage.find_or_alloc_exec_cave (.udshim + in-place grow) + .wpop
        raw2 = _make_2mb_kernel_pe()
        npe = NativePEImage(raw2)
        rva_a, _, sec_a = npe.find_or_alloc_exec_cave(0x1200, [])
        self.assertEqual(sec_a, ".udshim")
        self.assertEqual(rva_a, 0x600000)
        rva_b, _, sec_b = npe.find_or_alloc_exec_cave(0x1000, [])
        self.assertEqual(sec_b, ".udshim")
        self.assertEqual(rva_b, 0x601200)
        with PEImage(raw2, fast_load=True) as img2:
            _, _, va_wpop, _ = img2.append_exec_section(0x800, section_name=b".wpop")
            # Same RWX & non-discardable as .udshim -> contiguous at 0x603000
            self.assertEqual(va_wpop, 0x603000)
        _assert_mi_verify(raw2)

    def test_consecutive_find_exec_caves_do_not_overlap(self):
        """Regression test: bump_section_vsize must update in-memory Misc_VirtualSize."""
        raw = _make_minimal_x64_pe(text_vsize=0x20, text_raw_size=0x400)
        with PEImage(raw, fast_load=True) as img:
            c1 = img.find_exec_cave(32)
            self.assertIsNotNone(c1)
            sec1, off1, rva1, _ = c1
            img.write_cave(sec1, off1, b"\xCC" * 32)

            c2 = img.find_exec_cave(32)
            self.assertIsNotNone(c2)
            sec2, off2, rva2, _ = c2
            self.assertGreaterEqual(rva2, rva1 + 32)
            img.write_cave(sec2, off2, b"\x90" * 32)
            self.assertEqual(bytes(img.data[off1 : off1 + 32]), b"\xCC" * 32)
            self.assertEqual(bytes(img.data[off2 : off2 + 32]), b"\x90" * 32)

    def test_reload_clears_cached_metadata(self):
        raw = _make_minimal_x64_pe()
        with PEImage(raw, fast_load=True) as img:
            _ = img.pdata_ranges()
            _ = img.exports()
            self.assertIsNotNone(img._pdata_ranges)
            self.assertTrue(img._exports_parsed)
            img.reload()
            self.assertIsNone(img._pdata_ranges)
            self.assertIsNone(img._pdata_starts)
            self.assertIsNone(img._x64_lea_index)
            self.assertFalse(img._exports_parsed)


if __name__ == "__main__":
    unittest.main()
