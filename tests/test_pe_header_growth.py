"""Section-table expansion must preserve RVAs, data and PE file pointers."""

import struct
import unittest

from src.core.pe_image import PEImage
from tests.test_pe_image import _make_minimal_x64_pe


class HeaderGrowthTests(unittest.TestCase):
    def image(self):
        raw = _make_minimal_x64_pe(text_vsize=0x200)
        raw[0x200:0x206] = b"ORIGIN"
        return raw

    def test_more_sections_fit_without_overwriting_original_raw_data(self):
        raw = self.image()
        with PEImage(raw) as img:
            for index in range(6):
                cave = img.append_exec_section(32, section_name=f".n{index}".encode())
                self.assertIsNotNone(cave)
                _, offset, _, _ = cave
                img.data[offset : offset + 4] = bytes([index]) * 4
            self.assertEqual(
                bytes(
                    img.data[img.rva_to_offset(0x1000) : img.rva_to_offset(0x1000) + 6]
                ),
                b"ORIGIN",
            )
            self.assertEqual(len(img.sections), 7)
            self.assertGreater(img.pe.OPTIONAL_HEADER.SizeOfHeaders, 0x200)
            for index, section in enumerate(img.sections[1:]):
                self.assertEqual(
                    bytes(
                        img.data[
                            section.PointerToRawData : section.PointerToRawData + 4
                        ]
                    ),
                    bytes([index]) * 4,
                )
        with PEImage(bytearray(raw)) as reopened:
            self.assertEqual(len(reopened.sections), 7)

    def test_debug_coff_section_and_security_file_pointers_follow_data(self):
        raw = self.image()
        # Debug directory/RSDS, COFF symbols and optional section file tables.
        struct.pack_into("<II", raw, 0x98 + 112 + 6 * 8, 0x1100, 28)
        struct.pack_into("<IIHHIIII", raw, 0x300, 0, 0, 0, 0, 2, 16, 0x1140, 0x340)
        raw[0x340:0x350] = b"RSDS_TEST_RECORD"
        struct.pack_into("<I", raw, 0x84 + 8, 0x380)
        section = 0x98 + 0xF0
        struct.pack_into("<II", raw, section + 24, 0x3A0, 0x3C0)
        raw[0x380:0x388] = b"COFFTEST"
        raw[0x3A0:0x3A8] = b"RELOTEST"
        raw[0x3C0:0x3C8] = b"LINETEST"
        raw.extend(b"OVERLAY_CERT_TEST")
        struct.pack_into("<II", raw, 0x98 + 112 + 4 * 8, 0x400, 17)
        with PEImage(raw) as img:
            self.assertTrue(img.ensure_section_header_room(4))
            self.assertEqual(img.sections[0].VirtualAddress, 0x1000)
            self.assertEqual(img.sections[0].PointerToRawData, 0x400)
            self.assertEqual(img.pe.FILE_HEADER.PointerToSymbolTable, 0x580)
            self.assertEqual(img.sections[0].PointerToRelocations, 0x5A0)
            self.assertEqual(img.sections[0].PointerToLinenumbers, 0x5C0)
            self.assertEqual(struct.unpack_from("<I", img.data, 0x500 + 24)[0], 0x540)
            self.assertEqual(struct.unpack_from("<I", img.data, 0x500 + 20)[0], 0x1140)
            self.assertEqual(bytes(img.data[0x540:0x550]), b"RSDS_TEST_RECORD")
            self.assertEqual(bytes(img.data[0x580:0x588]), b"COFFTEST")
            self.assertEqual(
                img.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress, 0x600
            )
            self.assertEqual(bytes(img.data[0x600:]), b"OVERLAY_CERT_TEST")

    def test_no_virtual_header_space_fails_without_changes(self):
        raw = self.image()
        struct.pack_into("<I", raw, 0x98 + 0xF0 + 12, 0x200)
        with PEImage(raw) as img:
            before = bytes(img.data)
            self.assertFalse(img.ensure_section_header_room(4))
            self.assertEqual(bytes(img.data), before)

    def test_invalid_debug_directory_fails_without_partial_shift(self):
        raw = self.image()
        struct.pack_into("<II", raw, 0x98 + 112 + 6 * 8, 0x11F0, 28)
        with PEImage(raw) as img:
            before = bytes(img.data)
            self.assertFalse(img.ensure_section_header_room(4))
            self.assertEqual(bytes(img.data), before)
