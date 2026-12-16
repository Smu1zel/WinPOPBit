import struct
import unittest

from src.core.pattern import BytePattern, PatternSyntaxError, parse_byte_block


class _DummyResolver:
    def find_import_iat_va(self, func_name, dll_substr=None):
        if func_name == "IsProcessorFeaturePresent":
            return 0x10012340
        return None


class TestBytePattern(unittest.TestCase):
    def test_exact_wildcards_masks_and_ranges(self):
        pat = BytePattern.compile(
            """
            # Match: or reg, 0x80000000
            81 @op[ C8/F8 ] 00 00 00 [80..80]
            """
        )
        buf = b"\x00\x81\xCA\x00\x00\x00\x80\xFF"
        m = pat.search(buf)
        self.assertIsNotNone(m)
        self.assertEqual((m.start, m.end), (1, 7))
        self.assertEqual(m.marks["op"], (2, 3))

        # C7 does not match C8/F8
        self.assertIsNone(pat.search(b"\x81\xC7\x00\x00\x00\x80"))

    def test_gaps_alternation_and_optional_branch(self):
        pat = BytePattern.compile(
            """
            6A 01
            ..[0..6]
            @jcc[ ( 0F 84 ??*4 | 74 ?? ) ]
            """
        )
        m1 = pat.search(b"\x6A\x01\xAA\xBB\x74\x05\x90")
        self.assertIsNotNone(m1)
        self.assertEqual(m1.marks["jcc"], (4, 6))

        m2 = pat.search(b"\x6A\x01\x0F\x84\x11\x22\x33\x44")
        self.assertIsNotNone(m2)
        self.assertEqual(m2.marks["jcc"], (2, 8))

        # Auto-derive patched NOP pattern for both branch lengths (6 and 2)
        derived = pat.derive_patched(nops={"jcc"})
        self.assertIsNotNone(derived)
        self.assertIsNotNone(derived.search(b"\x6A\x01\xAA\xBB\x90\x90"))
        self.assertIsNotNone(derived.search(b"\x6A\x01\x90\x90\x90\x90\x90\x90"))

    def test_ascii_utf16_and_iat_macros(self):
        pat = BytePattern.compile(
            """
            6A 0C
            FF 15 $IAT(IsProcessorFeaturePresent)
            85 C0
            @jcc[ 74 08 ]
            """,
            resolver=_DummyResolver(),
        )
        buf = b"\x6A\x0C\xFF\x15" + struct.pack("<I", 0x10012340) + b"\x85\xC0\x74\x08"
        m = pat.search(buf)
        self.assertIsNotNone(m)
        self.assertEqual(m.marks["jcc"], (10, 12))

        txt_pat = BytePattern.compile('$ASCII("KEY=") @v[ $ASCII("TRUE") ]')
        tm = txt_pat.search(b"---KEY=TRUE---")
        self.assertIsNotNone(tm)
        self.assertEqual(tm.marks["v"], (7, 11))

    def test_parse_byte_block_comments_and_repeats(self):
        data = parse_byte_block(
            """
            31 C0    # xor eax, eax
            C3       # ret
            90*3     # padding
            $ASCII("OK")
            """
        )
        self.assertEqual(data, b"\x31\xC0\xC3\x90\x90\x90OK")

    def test_invalid_syntax_raises(self):
        with self.assertRaises(PatternSyntaxError):
            BytePattern.compile("ZZ")
        with self.assertRaises(PatternSyntaxError):
            BytePattern.compile("@bad 01 02")
        with self.assertRaises(PatternSyntaxError):
            parse_byte_block("??")


if __name__ == "__main__":
    unittest.main()
