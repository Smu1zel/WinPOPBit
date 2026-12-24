"""Earlier PE validation obligations applied to the shared .popf runner."""

import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.core import engine, pe_input
from src.patchers import PATCHER_REGISTRY
from tests.pr30_pe_vectors import (
    BAD_RANGES,
    INVALID,
    VARIANTS,
    section_image,
    valid_images,
    valid_variants,
)

ALIASES = (
    "kernel_cx16",
    "kernel_sse42",
    "kernel_nx",
    "hal_nx",
    "winload",
    "winload_nx",
    "provtool_exit",
)


class SharedInputSafetyTests(unittest.TestCase):
    def test_previous_invalid_input_vectors(self):
        for name, data in INVALID.items():
            with self.subTest(name=name), contextlib.redirect_stdout(io.StringIO()):
                original = bytes(data)
                self.assertFalse(pe_input.validate_pe_input(data, "fixture.exe"))
                self.assertEqual(data, original)

    def test_previous_valid_input_vectors(self):
        for name, data in valid_variants().items():
            with self.subTest(name=name), contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(pe_input.validate_pe_input(data, "fixture.exe"))

    def test_raw_section_intersections_rejected_but_adjacent_and_bss_preserved(self):
        for is64 in (False, True):
            for name, ranges in BAD_RANGES.items():
                with (
                    self.subTest(is64=is64, name=name),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertFalse(
                        pe_input.validate_pe_input(
                            section_image(ranges, is64), "fixture.exe"
                        )
                    )
            for name, data in valid_images(is64).items():
                with (
                    self.subTest(is64=is64, name=name),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertTrue(pe_input.validate_pe_input(data, "fixture.exe"))

    def test_all_registered_wrappers_reject_before_engine_or_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, dst = root / "input.exe", root / "output.exe"
            for alias in ALIASES:
                for name, data in INVALID.items():
                    for mode in ("new", "existing", "in_place"):
                        with self.subTest(alias=alias, name=name, mode=mode):
                            src.write_bytes(data)
                            dst.unlink(missing_ok=True)
                            if mode == "existing":
                                dst.write_bytes(b"previous")
                            output = src if mode == "in_place" else dst
                            with (
                                mock.patch.object(
                                    engine, "apply_popf_to_image"
                                ) as apply,
                                mock.patch.object(
                                    engine, "write_staged_output"
                                ) as publish,
                                contextlib.redirect_stdout(io.StringIO()),
                            ):
                                self.assertFalse(
                                    PATCHER_REGISTRY[alias](str(src), str(output))
                                )
                            apply.assert_not_called()
                            publish.assert_not_called()
                            self.assertEqual(src.read_bytes(), data)
                            if mode == "existing":
                                self.assertEqual(dst.read_bytes(), b"previous")
                            elif mode == "new":
                                self.assertFalse(dst.exists())

    def test_architecture_rejection_cannot_be_overridden_by_options(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, dst = root / "input.exe", root / "output.exe"
            for alias in ALIASES:
                for name, data in VARIANTS.items():
                    # Accepted architecture cases belong to the individual
                    # patcher semantics, not this preflight-rejection matrix.
                    machine = struct.unpack_from("<H", data, 0x84)[0]
                    magic = struct.unpack_from("<H", data, 0x98)[0]
                    allowed = {
                        "kernel_cx16": {(0x8664, 0x20B)},
                        "kernel_sse42": {(0x8664, 0x20B)},
                        "winload": {(0x8664, 0x20B)},
                        "provtool_exit": {(0x8664, 0x20B), (0x14C, 0x10B)},
                    }.get(alias, {(0x14C, 0x10B)})
                    if (machine, magic) in allowed:
                        continue
                    with self.subTest(alias=alias, name=name):
                        src.write_bytes(data)
                        dst.write_bytes(b"previous")
                        with (
                            mock.patch.object(engine, "apply_popf_to_image") as apply,
                            contextlib.redirect_stdout(io.StringIO()),
                        ):
                            self.assertFalse(
                                PATCHER_REGISTRY[alias](
                                    str(src),
                                    str(dst),
                                    arch="any",
                                    patcher="provtool_exit",
                                )
                            )
                        apply.assert_not_called()
                        self.assertEqual(src.read_bytes(), data)
                        self.assertEqual(dst.read_bytes(), b"previous")
