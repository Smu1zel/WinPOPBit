import struct
import tempfile
import unittest
from pathlib import Path

from src.core.pe_image import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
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


if __name__ == "__main__":
    unittest.main()
