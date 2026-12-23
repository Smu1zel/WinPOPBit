import struct
import tempfile
import unittest
from pathlib import Path

from src.core.engine import PatchStatus, apply_popf_to_image
from src.core.pe_image import PEImage
from src.core.popf_loader import PopfValidationError, load_popf
from tests.test_pe_image import _make_minimal_x64_pe

ROOT = Path(__file__).resolve().parent.parent


class TestPopfEngine(unittest.TestCase):
    def test_provtool_entrypoint_patch_and_idempotency(self):
        spec = load_popf(ROOT / "patches" / "system" / "provtool.popf")
        raw = _make_minimal_x64_pe()
        with PEImage(raw, fast_load=True) as img:
            r1 = apply_popf_to_image(img, spec, verbose=False)
            self.assertEqual(r1.patched_count, 1)
            self.assertEqual(bytes(raw[0x200:0x203]), b"\x31\xc0\xc3")

            r2 = apply_popf_to_image(img, spec, verbose=False)
            self.assertEqual(r2.patched_count, 0)
            self.assertEqual(r2.already_patched_count, 1)

    def test_sse42_cpuid_and_hpet_and_idempotency(self):
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "sse42.popf")
        raw = _make_minimal_x64_pe(text_vsize=0x100, text_raw_size=0x200)
        # Embed SSE4.2 CPUID entry (Flags=0x0D) and NVIDIA HPET check (0x10DE)
        raw[0x210:0x224] = bytes.fromhex("010000000000000000001000020000000D000000")
        raw[0x240:0x246] = bytes.fromhex("81FBDE100000")

        with PEImage(raw, fast_load=True) as img:
            r1 = apply_popf_to_image(img, spec, verbose=False)
            self.assertEqual(r1.patched_count, 2)
            self.assertEqual(raw[0x220], 0x0C)
            self.assertEqual(bytes(raw[0x240:0x246]), bytes.fromhex("81FB00000000"))

            # Second pass must be idempotent
            r2 = apply_popf_to_image(img, spec, verbose=False)
            self.assertEqual(r2.patched_count, 0)
            self.assertEqual(r2.already_patched_count, 2)

    def test_unique_match_rejects_ambiguous_candidates(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ambig.popf"
            p.write_text(
                """
popf_version = 1
id = "test.ambig"
title = "Test Ambiguous"
summary = "Ensure unique match fails on duplicates."
targets = ["test.exe"]

[patch.dup]
title = "Patch unique pattern"
why = "Testing ambiguity safety."
match = "unique"
find = "AA BB @x[ CC ] DD"
write.x = "00"
""",
                encoding="utf-8",
            )
            spec = load_popf(p)
            raw = _make_minimal_x64_pe(text_vsize=0x100, text_raw_size=0x200)
            raw[0x210:0x214] = b"\xaa\xbb\xcc\xdd"
            raw[0x220:0x224] = b"\xaa\xbb\xcc\xdd"

            with PEImage(raw, fast_load=True) as img:
                res = apply_popf_to_image(img, spec, verbose=False)
                self.assertTrue(res.failed)
                self.assertEqual(
                    res.rule_results[0].status, PatchStatus.FAILED_AMBIGUOUS
                )
                # Must not have modified either occurrence
                self.assertEqual(raw[0x212], 0xCC)
                self.assertEqual(raw[0x222], 0xCC)

    def test_c99_subset_rejects_floats_and_missing_docs(self):
        with tempfile.TemporaryDirectory() as td:
            bad_float = Path(td) / "float.popf"
            bad_float.write_text(
                """
popf_version = 1
id = "test.bad"
title = "Bad"
summary = "Has float"
targets = ["a.exe"]

[patch.p1]
title = "t"
why = "w"
find = "01"
params = { x = 1.5 }
""",
                encoding="utf-8",
            )
            with self.assertRaises(PopfValidationError):
                load_popf(bad_float)

            no_why = Path(td) / "nodoc.popf"
            no_why.write_text(
                """
popf_version = 1
id = "test.nodoc"
title = "No Why"
summary = "Missing why field"
targets = ["a.exe"]

[patch.p1]
title = "t"
find = "01"
""",
                encoding="utf-8",
            )
            with self.assertRaises(PopfValidationError):
                load_popf(no_why)

    def test_follow_rel32_and_require_after(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cold.popf"
            p.write_text(
                """
popf_version = 1
id = "test.cold"
title = "Test Cold Block Follow"
summary = "Tests follow_rel32 and require_after."
targets = ["test.exe"]

[patch.cold_nop]
title = "NOP cold block target"
why = "Testing follow_rel32."
match = "all"
find = "3D 18 30 60 C0 0F 84 @rel[ ??*4 ]"
follow_rel32 = { mark = "rel", window = 10, at_start = true, find = "@xd[ 81 C9 00 00 00 80 ]" }
nop = ["xd"]

[patch.req_after]
title = "Guard with require_after"
why = "Testing zero-width require_after."
match = "all"
find = "AA @x[ BB ]"
require_after = "( CC | DD )"
write.x = "00"
""",
                encoding="utf-8",
            )
            spec = load_popf(p)
            raw = _make_minimal_x64_pe(text_vsize=0x180, text_raw_size=0x200)
            # At 0x210: 3D 18 30 60 C0 0F 84 <rel32 -> 0x240>
            # disp ends at 0x21B -> rel = 0x240 - 0x21B = 0x25
            raw[0x210:0x21B] = b"\x3d\x18\x30\x60\xc0\x0f\x84" + struct.pack("<i", 0x25)
            raw[0x240:0x246] = b"\x81\xc9\x00\x00\x00\x80"
            # require_after: match AA BB CC, skip AA BB EE
            raw[0x260:0x263] = b"\xaa\xbb\xcc"
            raw[0x270:0x273] = b"\xaa\xbb\xee"

            with PEImage(raw, fast_load=True) as img:
                r1 = apply_popf_to_image(img, spec, verbose=False)
                self.assertEqual(r1.patched_count, 2)
                self.assertEqual(bytes(raw[0x240:0x246]), b"\x90" * 6)
                self.assertEqual(raw[0x261], 0x00)
                self.assertEqual(raw[0x271], 0xBB)

                r2 = apply_popf_to_image(img, spec, verbose=False)
                self.assertEqual(r2.patched_count, 0)
                self.assertEqual(r2.already_patched_count, 2)

    def test_early_bugcheck_x64_display_remap_both_encodings(self):
        """shared.early_bugcheck matches both Win10/24H2 (sil) and 27H2 Build 29728 (imm8 0)."""
        spec = load_popf(ROOT / "patches" / "shared" / "early_bugcheck.popf")
        for label, cmp0, cmp1 in [
            ("sil_24h2", b"\x40\x38\x37", b"\x40\x38\x77\x01"),
            ("imm0_27h2", b"\x80\x3f\x00", b"\x80\x7f\x01\x00"),
        ]:
            with self.subTest(encoding=label):
                raw = _make_minimal_x64_pe(text_vsize=0x100, text_raw_size=0x200)
                # Build synthetic BgpFwLibraryEnable hook site at offset 0x220
                site = (
                    cmp0
                    + b"\x0f\x84"
                    + struct.pack("<i", 0x40)
                    + cmp1
                    + b"\x0f\x85"
                    + struct.pack("<i", 0x36)
                    + b"\x3b\xca\x0f\x84"
                    + struct.pack("<i", 0x20)
                )
                raw[0x220 : 0x220 + len(site)] = site
                with PEImage(raw, fast_load=True) as img:
                    r1 = apply_popf_to_image(img, spec, verbose=False)
                    self.assertEqual(r1.patched_count, 1)
                    self.assertEqual(raw[0x220 + len(cmp0) + 6], 0xE9)
                    # Second pass must be cleanly idempotent
                    r2 = apply_popf_to_image(img, spec, verbose=False)
                    self.assertEqual(r2.patched_count, 0)
                    self.assertEqual(r2.already_patched_count, 1)


if __name__ == "__main__":
    unittest.main()
