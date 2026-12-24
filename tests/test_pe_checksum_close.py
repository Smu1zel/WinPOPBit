"""Verify checksum fallback cleanup using real pefile objects and synthetic PE data.

Run: python -m unittest -v test_pe_checksum_close
The native checksum function is controlled to select its success/fallback paths.
No generated image is executed and no Windows image is required.
"""

import contextlib
import io
import pathlib
import struct
import tempfile
import types
import unittest
from unittest import mock

import pefile

from src.core import pe_image as pe

REAL_PE = pefile.PE


def synthetic_pe():
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<II", data, opt + 16, 0x1000, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + 108, 16)
    section = opt + 0xF0
    data[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = b"\x90" * 0x200
    return bytes(data)


class PEChecksumCloseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = pathlib.Path(directory.name) / "synthetic.exe"
        self.original = synthetic_pe()
        self.path.write_bytes(self.original)
        self.image = REAL_PE(str(self.path))
        # Always release fixture resources, including when testing the old bug.
        self.real_close = self.image.close
        self.addCleanup(self.real_close)
        self.close = mock.Mock(wraps=self.real_close)
        self.generate = mock.Mock(wraps=self.image.generate_checksum)
        self.real_write = self.image.write
        self.write = mock.Mock(wraps=self.real_write)
        self.image.close = self.close
        self.image.generate_checksum = self.generate
        self.image.write = self.write
        self.constructor = mock.Mock(return_value=self.image)
        library = mock.patch.object(
            pe, "pefile", types.SimpleNamespace(PE=self.constructor)
        )
        library.start()
        self.addCleanup(library.stop)
        self.native = mock.Mock(return_value=1)
        fake_loader = types.SimpleNamespace(
            imagehlp=types.SimpleNamespace(MapFileAndCheckSumW=self.native)
        )
        native_loader = mock.patch.object(pe.ctypes, "windll", fake_loader, create=True)
        native_loader.start()
        self.addCleanup(native_loader.stop)
        self.stdout = io.StringIO()

    def call_helper(self):
        with contextlib.redirect_stdout(self.stdout):
            return pe.fix_pe_checksum(str(self.path))

    def assert_closed_once(self):
        self.constructor.assert_called_once_with(str(self.path))
        self.close.assert_called_once_with()

    def assert_valid_output(self):
        output = self.path.read_bytes()
        with REAL_PE(data=output) as image:
            self.assertTrue(image.verify_checksum())
        self.assertEqual(len(output), len(self.original))
        changed = {i for i, (a, b) in enumerate(zip(self.original, output)) if a != b}
        self.assertTrue(changed)
        self.assertLessEqual(changed, set(range(0xD8, 0xDC)))

    def test_fallback_success_closes_real_pe(self):
        self.assertTrue(self.call_helper())
        self.assert_closed_once()
        self.generate.assert_called_once_with()
        self.assertEqual(self.write.call_args_list.count(mock.call(str(self.path))), 1)
        self.assert_valid_output()

    def test_checksum_calculation_error_closes_real_pe(self):
        self.generate.side_effect = ValueError("checksum calculation failed")
        self.assertFalse(self.call_helper())
        self.assert_closed_once()
        self.write.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertIn("checksum calculation failed", self.stdout.getvalue())

    def test_output_write_error_closes_real_pe(self):
        def failing_output_write(filename=None):
            if filename is not None:
                raise OSError("output write failed")
            return self.real_write()

        self.write.side_effect = failing_output_write
        self.assertFalse(self.call_helper())
        self.assert_closed_once()
        self.generate.assert_called_once_with()
        self.assertEqual(self.write.call_args_list.count(mock.call(str(self.path))), 1)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertIn("output write failed", self.stdout.getvalue())

    def test_constructor_error_returns_false_without_closing_unacquired_object(self):
        self.constructor.side_effect = pefile.PEFormatError("invalid synthetic image")
        self.assertFalse(self.call_helper())
        self.constructor.assert_called_once_with(str(self.path))
        self.close.assert_not_called()
        self.generate.assert_not_called()
        self.write.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_missing_native_function_still_uses_and_closes_fallback(self):
        self.native.side_effect = OSError("native checksum unavailable")
        self.assertTrue(self.call_helper())
        self.assert_closed_once()
        self.assert_valid_output()
        self.assertIn("Attempting pefile fallback", self.stdout.getvalue())

    def test_native_success_does_not_construct_fallback_object(self):
        checksum = self.image.generate_checksum()
        self.generate.reset_mock()
        self.write.reset_mock()

        def native_success(path, old_sum, new_sum):
            new_sum._obj.value = checksum
            return 0

        self.native.side_effect = native_success
        self.assertTrue(self.call_helper())
        self.constructor.assert_not_called()
        self.close.assert_not_called()
        self.generate.assert_not_called()
        self.write.assert_not_called()
        self.assert_valid_output()

    def test_close_error_preserves_false_result(self):
        def failing_close():
            self.real_close()
            raise OSError("closing failed")

        self.close.side_effect = failing_close
        self.assertFalse(self.call_helper())
        self.assert_closed_once()
        self.assertIn("closing failed", self.stdout.getvalue())

    def test_interruption_closes_real_pe_and_propagates(self):
        self.generate.side_effect = KeyboardInterrupt("simulated interruption")
        with self.assertRaises(KeyboardInterrupt):
            self.call_helper()
        self.assert_closed_once()
        self.write.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)


if __name__ == "__main__":
    unittest.main()
