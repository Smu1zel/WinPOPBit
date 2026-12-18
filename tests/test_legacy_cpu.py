"""Tests for the legacy-CPU PREFETCHW and CMPXCHG16B helpers."""

from __future__ import annotations

import struct
import unittest

from src.core import legacy_cpu
from src.core.pe_image import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    MACHINE_AMD64,
    PEImage,
)


def _make_x64_pe_with_text(text: bytes) -> bytearray:
    """Minimal PE32+ image with one executable .text section."""
    raw_size = 0x200
    buf = bytearray(0x200 + raw_size)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    opt_size = 0xF0
    struct.pack_into(
        "<HHIIIHH", buf, pe_off + 4, MACHINE_AMD64, 1, 0, 0, 0, opt_size, 0x0022
    )
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    struct.pack_into("<I", buf, opt_off + 32, 0x1000)
    struct.pack_into("<I", buf, opt_off + 36, 0x200)
    struct.pack_into("<I", buf, opt_off + 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", buf, opt_off + 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt_off + 108, 16)
    sec_off = opt_off + opt_size
    struct.pack_into(
        "<8sIIIIIIHHI",
        buf,
        sec_off,
        b".text\x00\x00\x00",
        0x200,
        0x1000,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    )
    buf[0x200 : 0x200 + len(text)] = text
    return buf


class TestPrefetchw(unittest.TestCase):
    def _image(self) -> PEImage:
        # A real PREFETCHW at 0x1000 and a byte-identical sequence inside the
        # rel32 displacement of a CALL at 0x1003 (candidate RVA 0x1004).
        text = bytes.fromhex("0f0d08e80f0d0800") + b"\x90" * 0x1F8
        return PEImage(_make_x64_pe_with_text(text), fast_load=True)

    def test_heuristic_skips_call_displacement(self):
        with self._image() as img:
            status, _ = legacy_cpu.neutralize_prefetchw(img, verify=False)
            self.assertEqual(status, "patched")
            self.assertEqual(bytes(img.data[0x200:0x203]), b"\x0f\x1f\x00")
            # The candidate inside the CALL displacement is left untouched.
            self.assertEqual(bytes(img.data[0x204:0x206]), b"\x0f\x0d")

    def test_verified_mode_only_patches_instruction_start(self):
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone is not installed")
        with self._image() as img:
            status, _ = legacy_cpu.neutralize_prefetchw(img, verify=True)
            self.assertEqual(status, "patched")
            self.assertEqual(bytes(img.data[0x200:0x203]), b"\x0f\x1f\x00")
            self.assertEqual(bytes(img.data[0x204:0x206]), b"\x0f\x0d")

    def test_cx16_magic_is_idempotent(self):
        text = legacy_cpu.CX16_MAGIC + b"\x90" * 0x1E0
        with PEImage(_make_x64_pe_with_text(text), fast_load=True) as img:
            status, _ = legacy_cpu.patch_cx16_emulation(img, {}, {}, {})
            self.assertEqual(status, "already_patched")


if __name__ == "__main__":
    unittest.main()
