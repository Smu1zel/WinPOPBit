"""Both exported file runners must preserve previous files on strict failure."""

import contextlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from src.core import engine, pe_image
from src.core.pe_image import PEImage, run_pe_patcher
from src.core.popf_loader import load_popf
from tests.post50_helpers import image, ROOT, spec


class SharedRunnerSafetyTests(unittest.TestCase):
    def test_legacy_runner_checksum_failures_preserve_new_existing_and_in_place(self):
        for mode in ("new", "existing", "in_place"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, destination = root / "input.exe", root / "output.exe"
                original = bytes(image())
                source.write_bytes(original)
                if mode == "existing":
                    destination.write_bytes(b"previous output")
                elif mode == "in_place":
                    destination = source
                with (
                    mock.patch.object(pe_image, "fix_pe_checksum", return_value=False),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    result = run_pe_patcher(
                        str(source), str(destination), lambda raw: (raw, {}), "fixture"
                    )
                self.assertFalse(result)
                self.assertEqual(source.read_bytes(), original)
                if mode == "existing":
                    self.assertEqual(destination.read_bytes(), b"previous output")
                elif mode == "new":
                    self.assertFalse(destination.exists())
                self.assertFalse(list(root.glob(".winpopbit-*")))

    def test_input_read_error_returns_false_and_never_runs_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output.exe"
            output.write_bytes(b"previous")
            operation = mock.Mock()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(
                    run_pe_patcher(directory, str(output), operation, "fixture")
                )
                self.assertFalse(
                    engine.apply_popf_batch_to_file(
                        directory, str(output), [(spec(), {})], verbose=False
                    )
                )
            operation.assert_not_called()
            self.assertEqual(output.read_bytes(), b"previous")

    def test_include_keeps_explicit_parent_opt_outs(self):
        parent = load_popf(ROOT / "patches/ntoskrnl/cx16.popf")
        child = next(
            rule
            for rule in parent.rules
            if rule.include_popf and rule.name == "prefetchw"
        )
        with (
            PEImage(image()) as img,
            mock.patch.object(
                engine, "apply_popf_to_image", return_value=engine.PopfResult("child")
            ) as apply,
        ):
            result = engine._execute_rule(
                img, parent, child, {"patch_prefetchw": False}
            )
            self.assertEqual(result.status, engine.PatchStatus.SKIPPED_DISABLED)
            apply.assert_not_called()

    def test_exception_directory_is_authoritative_and_reload_invalidates_cache(self):
        raw = image()
        # Existing .text bytes can hold a synthetic runtime-function directory;
        # exception directory, not a section name, identifies the table.
        struct.pack_into("<II", raw, 0x98 + 112 + 3 * 8, 0x1100, 12)
        struct.pack_into("<III", raw, 0x300, 0x1000, 0x1020, 0)
        with PEImage(raw) as img:
            self.assertEqual(img.pdata_ranges(), [(0x1000, 0x1020)])
            struct.pack_into("<III", raw, 0x300, 0x1000, 0x1030, 0)
            img.reload()
            self.assertEqual(img.pdata_ranges(), [(0x1000, 0x1030)])

    def test_bad_exception_directory_bounds_fail_before_scanning(self):
        raw = image()
        struct.pack_into("<II", raw, 0x98 + 112 + 3 * 8, 0x11FC, 12)
        with PEImage(raw) as img:
            with self.assertRaises(ValueError):
                img.pdata_ranges()
