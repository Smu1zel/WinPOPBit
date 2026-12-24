"""Exercise Windows publication and recovery on test-owned temporary files."""

import contextlib
import io
import os
import pathlib
import stat
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from src.core import atomic_output, engine
from src.core import atomic_output as atomic
from src.core.pe_image import PEImage
from tests.post50_helpers import image, spec

REAL_UNLINK = os.unlink


@unittest.skipUnless(os.name == "nt", "Windows metadata/recovery API")
class AtomicOutputTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.destination, self.staged = (
            self.root / "destination.bin",
            self.root / "candidate.tmp",
        )
        self.destination.write_bytes(b"original destination")
        self.staged.write_bytes(b"completed candidate")
        self.backup = pathlib.Path(str(self.staged) + ".original")
        self.stdout = io.StringIO()

    def commit(self):
        with contextlib.redirect_stdout(self.stdout):
            atomic.commit_staged_output(str(self.staged), str(self.destination))

    def test_new_destination_is_published(self):
        self.destination.unlink()
        self.commit()
        self.assertEqual(self.destination.read_bytes(), b"completed candidate")
        self.assertFalse(self.staged.exists())

    def test_existing_destination_replaced_and_backup_removed(self):
        self.commit()
        self.assertEqual(self.destination.read_bytes(), b"completed candidate")
        self.assertFalse(self.staged.exists())
        self.assertFalse(self.backup.exists())

    def test_dacl_owner_group_and_alternate_stream_are_preserved(self):
        result = subprocess.run(
            ["icacls", str(self.destination), "/inheritancelevel:d"],
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        dacl = atomic._security_descriptor(str(self.destination), 0x4).raw
        owner_group = atomic._owner_group(str(self.destination))
        stream = str(self.destination) + ":test-stream"
        with open(stream, "wb") as file:
            file.write(b"original alternate stream")
        self.commit()
        self.assertEqual(
            atomic._security_descriptor(str(self.destination), 0x4).raw, dacl
        )
        self.assertEqual(atomic._owner_group(str(self.destination)), owner_group)
        with open(stream, "rb") as file:
            self.assertEqual(file.read(), b"original alternate stream")

    def test_hardlinked_destination_is_rejected_without_changing_alias(self):
        alias = self.root / "alias.bin"
        os.link(self.destination, alias)
        with self.assertRaises(OSError):
            self.commit()
        self.assertEqual(alias.read_bytes(), b"original destination")
        self.assertEqual(self.destination.read_bytes(), b"original destination")

    def test_reparse_point_is_rejected(self):
        metadata = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_file_attributes=0x400
        )
        with mock.patch.object(atomic.os, "lstat", return_value=metadata):
            with self.assertRaises(OSError):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"original destination")

    def test_different_owner_or_group_is_rejected(self):
        with (
            mock.patch.object(
                atomic, "_owner_group", side_effect=[(b"a", b"g"), (b"b", b"g")]
            ),
            mock.patch.object(atomic, "_replace_existing") as replace,
        ):
            with self.assertRaises(PermissionError):
                self.commit()
        replace.assert_not_called()
        self.assertEqual(self.destination.read_bytes(), b"original destination")

    def test_normal_replace_error_preserves_original(self):
        with mock.patch.object(
            atomic, "_replace_existing", side_effect=PermissionError("replace denied")
        ):
            with self.assertRaises(PermissionError):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"original destination")
        self.assertFalse(self.backup.exists())

    def test_partial_native_failure_restores_missing_destination(self):
        def partial_failure(destination, staged, backup):
            os.rename(destination, backup)
            raise OSError("simulated partial native failure")

        with mock.patch.object(
            atomic, "_replace_existing", side_effect=partial_failure
        ):
            with self.assertRaises(OSError):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"original destination")
        self.assertFalse(self.backup.exists())

    def test_partial_native_failure_retains_backup_if_path_is_occupied(self):
        def partial_failure(destination, staged, backup):
            os.rename(destination, backup)
            pathlib.Path(destination).write_bytes(b"concurrent file")
            raise OSError("simulated partial native failure")

        with mock.patch.object(
            atomic, "_replace_existing", side_effect=partial_failure
        ):
            with self.assertRaises(OSError):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"concurrent file")
        self.assertEqual(self.backup.read_bytes(), b"original destination")
        self.assertIn(str(self.backup), self.stdout.getvalue())

    def test_interruption_during_native_replace_restores_original_and_propagates(self):
        def interrupted(destination, staged, backup):
            os.rename(destination, backup)
            raise KeyboardInterrupt("simulated publication interruption")

        with mock.patch.object(atomic, "_replace_existing", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"original destination")
        self.assertFalse(self.backup.exists())

    def test_failed_backup_cleanup_retains_recovery_copy_and_reports_path(self):
        def unlink(path, *args, **kwargs):
            if pathlib.Path(path) == self.backup:
                raise PermissionError("backup cleanup denied")
            return REAL_UNLINK(path, *args, **kwargs)

        with mock.patch.object(atomic.os, "unlink", side_effect=unlink):
            self.commit()
        self.assertEqual(self.destination.read_bytes(), b"completed candidate")
        self.assertEqual(self.backup.read_bytes(), b"original destination")
        self.assertIn(str(self.backup), self.stdout.getvalue())

    def test_new_destination_race_does_not_overwrite_concurrent_file(self):
        self.destination.unlink()

        def race(source, destination):
            pathlib.Path(destination).write_bytes(b"concurrent file")
            raise FileExistsError("destination appeared")

        with mock.patch.object(atomic.os, "rename", side_effect=race):
            with self.assertRaises(FileExistsError):
                self.commit()
        self.assertEqual(self.destination.read_bytes(), b"concurrent file")
        self.assertEqual(self.staged.read_bytes(), b"completed candidate")

    def test_existing_backup_name_is_not_overwritten(self):
        self.backup.write_bytes(b"preexisting unrelated backup")
        with self.assertRaises(FileExistsError):
            self.commit()
        self.assertEqual(self.backup.read_bytes(), b"preexisting unrelated backup")
        self.assertEqual(self.destination.read_bytes(), b"original destination")

    def test_readonly_destination_is_not_modified(self):
        self.destination.chmod(stat.S_IREAD)
        self.addCleanup(self.destination.chmod, stat.S_IWRITE)
        with self.assertRaises(OSError):
            self.commit()
        self.assertEqual(self.destination.read_bytes(), b"original destination")


REAL_TEMPORARY = tempfile.NamedTemporaryFile


class FaultyTemporary:
    def __init__(self, file, fault):
        self.file, self.fault = file, fault

    def __getattr__(self, name):
        return getattr(self.file, name)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.file.close()
        if self.fault == "close":
            raise OSError("simulated close failure")

    def write(self, data):
        if self.fault in {"write", "short", "interrupt", "unexpected"}:
            self.file.write(data[:5])
            if self.fault == "write":
                raise OSError("simulated disk full")
            if self.fault == "interrupt":
                raise KeyboardInterrupt("simulated interruption")
            if self.fault == "unexpected":
                raise RuntimeError("simulated programming error")
            return 5
        return self.file.write(data)


class StagedRunnerTests(unittest.TestCase):
    def exercise(self, fault, mode):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, dest = root / "input.exe", root / "output.exe"
            original = bytes(image())
            source.write_bytes(original)
            if mode == "existing":
                dest.write_bytes(b"original output")
            elif mode == "in_place":
                dest = source
            wrappers = []

            def factory(*args, **kwargs):
                self.assertEqual(Path(kwargs["dir"]), root)
                file = FaultyTemporary(REAL_TEMPORARY(*args, **kwargs), fault)
                wrappers.append(file)
                return file

            patches = []
            if fault in {"write", "short", "close", "interrupt", "unexpected"}:
                patches.append(
                    mock.patch.object(
                        atomic_output.tempfile,
                        "NamedTemporaryFile",
                        side_effect=factory,
                    )
                )
            elif fault == "create":
                patches.append(
                    mock.patch.object(
                        atomic_output.tempfile,
                        "NamedTemporaryFile",
                        side_effect=PermissionError("denied"),
                    )
                )
            elif fault == "sync":
                patches.append(
                    mock.patch.object(
                        atomic_output.os, "fsync", side_effect=OSError("sync failed")
                    )
                )
            elif fault == "checksum_sync":
                patches.append(
                    mock.patch.object(
                        atomic_output.os,
                        "fsync",
                        side_effect=[None, OSError("checksum sync failed")],
                    )
                )
            elif fault == "checksum":
                patches.append(
                    mock.patch.object(engine, "fix_pe_checksum", return_value=False)
                )
            elif fault == "publish":
                patches.append(
                    mock.patch.object(
                        atomic_output,
                        "commit_staged_output",
                        side_effect=PermissionError("replace denied"),
                    )
                )
            with contextlib.ExitStack() as stack:
                for patch in patches:
                    stack.enter_context(patch)
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                expected = {
                    "interrupt": KeyboardInterrupt,
                    "unexpected": RuntimeError,
                }.get(fault)

                def run():
                    return engine.apply_popf_batch_to_file(
                        str(source),
                        str(dest),
                        [(spec("system/provtool"), {})],
                        verbose=False,
                    )

                if expected:
                    with self.assertRaises(expected):
                        run()
                else:
                    self.assertFalse(run())
            self.assertEqual(source.read_bytes(), original)
            if mode == "existing":
                self.assertEqual(dest.read_bytes(), b"original output")
            elif mode == "new":
                self.assertFalse(dest.exists())
            self.assertFalse(list(root.glob(".winpopbit-*")))
            self.assertTrue(all(wrapper.file.closed for wrapper in wrappers))

    def test_staging_failures_preserve_existing_new_and_in_place_files(self):
        for fault in (
            "create",
            "write",
            "short",
            "close",
            "sync",
            "checksum_sync",
            "checksum",
            "publish",
            "interrupt",
            "unexpected",
        ):
            for mode in ("new", "existing", "in_place"):
                with self.subTest(fault=fault, mode=mode):
                    self.exercise(fault, mode)

    def test_exception_during_operation_rolls_back_and_propagates(self):
        raw = image()
        original = bytes(raw)

        def broken(img, *args):
            img.data[0x200] ^= 1
            raise KeyboardInterrupt("test interruption")

        with (
            PEImage(raw) as img,
            mock.patch.object(engine, "_execute_rule", side_effect=broken),
            self.assertRaises(KeyboardInterrupt),
        ):
            engine.apply_popf_to_image(img, spec("system/provtool"), verbose=False)
        self.assertEqual(raw, original)
