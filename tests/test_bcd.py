"""BCD regressions; all subprocesses are mocked and files are disposable."""

import contextlib
import io
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from src.database import BlobDatabase, DEFAULT_BCD_COMMANDS
from src.iso import build_iso, modify_bcd_stores
from src.wim import WimMountSession


ROOT = Path(__file__).resolve().parents[1]
LOADER = "{12345678-1234-1234-1234-123456789abc}"
ENUM_OUTPUT = (
    "Cargador de arranque de Windows\n"
    "------------------------------\n"
    f"Identificador           {LOADER}\n"
    "inherit                 {6efb52bf-1766-41db-a6b3-0ee5eff72bd7}\n"
    "nx                      OptIn\n"
)


class BcdTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = io.StringIO()
        self.redirect = contextlib.redirect_stdout(self.output)
        self.redirect.__enter__()
        self.addCleanup(self.redirect.__exit__, None, None, None)

    def touch(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return path

    def template_session(self):
        store = self.touch("mount/Windows/System32/config/BCD-Template")
        return WimMountSession("unused.wim", 1, str(self.root / "mount")), store

    def result(self, args, **kwargs):
        return subprocess.CompletedProcess(args, 0, ENUM_OUTPUT, "")

    def test_xml_profiles_load_their_own_commands(self):
        db = BlobDatabase(str(ROOT / "badblobs_win10_nx.xml"), str(ROOT / "blobs"))
        self.assertIn("/set {default} nx AlwaysOff", db.bcd_commands)
        self.assertEqual(len(db.bcd_commands), 3)

    def test_missing_bcd_section_uses_default_commands(self):
        path = self.touch("profile.xml")
        path.write_text("<BadBlobs/>", encoding="utf-8")
        db = BlobDatabase(str(path), str(self.root))
        self.assertEqual(db.bcd_commands, DEFAULT_BCD_COMMANDS)

    def test_nx_profile_overrides_optin_on_each_template_loader(self):
        session, store = self.template_session()
        db = BlobDatabase(str(ROOT / "badblobs_win10_nx.xml"), str(ROOT / "blobs"))
        second = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
        output = ENUM_OUTPUT + "\n" + ENUM_OUTPUT.replace(LOADER, second)
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, output, ""),
        ) as run:
            session.modify_offline_bcdtemplate(db.bcd_commands)
        writes = [call.args[0][3:] for call in run.call_args_list]
        for loader in (LOADER, second):
            self.assertIn(["/set", loader, "nx", "AlwaysOff"], writes)

    def test_template_resolves_default_to_its_os_loader(self):
        session, store = self.template_session()
        with patch("subprocess.run", side_effect=self.result) as run:
            session.modify_offline_bcdtemplate(["/set {default} nx AlwaysOff"])
        self.assertEqual(
            run.call_args_list[0].args[0],
            ["bcdedit.exe", "/store", str(store), "/enum", "osloader", "/v"],
        )
        self.assertEqual(
            run.call_args_list[-1].args[0],
            ["bcdedit.exe", "/store", str(store), "/set", LOADER, "nx", "AlwaysOff"],
        )

    def test_template_command_values_are_not_rewritten(self):
        session, _ = self.template_session()
        command = ["/set", "{default}", "description", "{default}"]
        with patch("subprocess.run", side_effect=self.result) as run:
            session.modify_offline_bcdtemplate([command])
        self.assertEqual(
            run.call_args.args[0][3:], ["/set", LOADER, "description", "{default}"]
        )
        self.assertEqual(command, ["/set", "{default}", "description", "{default}"])

    def test_bcd_failure_discards_the_mounted_wim(self):
        session, _ = self.template_session()

        def run(args, **kwargs):
            if args[0] == "bcdedit.exe":
                return subprocess.CompletedProcess(args, 1, "BCD write failed", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with patch("subprocess.run", side_effect=run) as process:
            with self.assertRaisesRegex(RuntimeError, "BCD write failed"):
                with session:
                    session.modify_offline_bcdtemplate(
                        ["/set {bootmgr} description test"]
                    )
                    session.commit()
        self.assertFalse(session.committed)
        self.assertTrue(any("/Discard" in c.args[0] for c in process.call_args_list))

    def test_template_preserves_explicit_targets_and_debug_settings(self):
        session, store = self.template_session()
        commands = [
            "/set {bootmgr} bootdebug on",
            "/dbgsettings serial debugport:1 baudrate:115200",
        ]
        with patch("subprocess.run", side_effect=self.result) as run:
            session.modify_offline_bcdtemplate(commands)
        self.assertEqual(
            [c.args[0][3:] for c in run.call_args_list],
            [shlex.split(c) for c in commands],
        )

    def test_template_rejects_missing_loader(self):
        session, store = self.template_session()
        for output in ("", "No entries found.\n"):
            with (
                self.subTest(output=output),
                patch(
                    "subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, output, ""),
                ) as run,
            ):
                with self.assertRaisesRegex(RuntimeError, "OS loader"):
                    session.modify_offline_bcdtemplate(["/set {default} nx AlwaysOff"])
                self.assertEqual(run.call_count, 1)

    def test_template_updates_setup_and_os_target_entries_for_bios_and_efi(self):
        session, store = self.template_session()
        identifiers = [
            "{7254a080-1510-4e85-ac0f-e7fb3d444736}",
            "{a1943bbc-ea85-487c-97c7-c9ede908a38a}",
            "{b012b84d-c47c-4ed5-b722-c0c42163e569}",
            "{cbd971bf-b7b8-4885-951a-fa03044f5d71}",
        ]
        output = "\n".join(
            ENUM_OUTPUT.replace(LOADER, identifier) for identifier in identifiers
        )
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, output, ""),
        ) as run:
            session.modify_offline_bcdtemplate(
                [
                    "/set {default} bootlog Yes",
                    "/set {bootmgr} timeout 15",
                ]
            )
        writes = [c.args[0][3:] for c in run.call_args_list[1:]]
        self.assertEqual(
            writes,
            [["/set", identifier, "bootlog", "Yes"] for identifier in identifiers]
            + [["/set", "{bootmgr}", "timeout", "15"]],
        )

    def test_empty_command_list_disables_template_changes(self):
        session, _ = self.template_session()
        with patch("subprocess.run") as run:
            session.modify_offline_bcdtemplate([])
        run.assert_not_called()

    def test_missing_template_is_skipped(self):
        session = WimMountSession("unused.wim", 1, str(self.root))
        with patch("subprocess.run") as run:
            session.modify_offline_bcdtemplate(["/set {default} nx AlwaysOff"])
        run.assert_not_called()

    def test_media_uses_xml_commands_and_keeps_default_alias(self):
        stores = [self.touch("boot/bcd"), self.touch("efi/microsoft/boot/bcd")]
        db = BlobDatabase(str(ROOT / "badblobs_win10_nx.xml"), str(ROOT / "blobs"))
        with patch("subprocess.run", side_effect=self.result) as run:
            modify_bcd_stores(str(self.root), db.bcd_commands)
        self.assertEqual(
            [c.args[0] for c in run.call_args_list],
            [
                ["bcdedit.exe", "/store", str(store)] + shlex.split(command)
                for store in stores
                for command in db.bcd_commands
            ],
        )

    def test_command_prefix_and_quoted_paths_use_requested_store(self):
        store = self.touch("boot/bcd")
        commands = [
            'bcdedit.exe /store "C:\\old store\\BCD" /set {default} description "A B"',
            ["BCDEDIT", "/store", "old", "/set", "{default}", "nx", "AlwaysOff"],
        ]
        with patch("subprocess.run", side_effect=self.result) as run:
            modify_bcd_stores(str(self.root), commands)
        self.assertEqual(
            [c.args[0] for c in run.call_args_list],
            [
                [
                    "bcdedit.exe",
                    "/store",
                    str(store),
                    "/set",
                    "{default}",
                    "description",
                    "A B",
                ],
                [
                    "bcdedit.exe",
                    "/store",
                    str(store),
                    "/set",
                    "{default}",
                    "nx",
                    "AlwaysOff",
                ],
            ],
        )

    def test_failed_bcdedit_is_reported_for_media_and_template(self):
        self.touch("boot/bcd")
        session, _ = self.template_session()
        for operation in (
            lambda: modify_bcd_stores(
                str(self.root), ["/set {bootmgr} description test"]
            ),
            lambda: session.modify_offline_bcdtemplate(
                ["/set {bootmgr} description test"]
            ),
        ):
            with (
                self.subTest(operation=operation),
                patch(
                    "subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, "element not found", "access denied"
                    ),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "element not found"):
                    operation()

    def test_failed_template_enumeration_is_reported(self):
        session, _ = self.template_session()
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, "Access denied", ""),
        ):
            with self.assertRaisesRegex(RuntimeError, "Access denied"):
                session.modify_offline_bcdtemplate(["/set {default} nx AlwaysOff"])

    def test_build_passes_xml_commands_to_every_template(self):
        self.run_build(boot_only=False)

    def test_boot_only_build_passes_xml_commands(self):
        self.run_build(boot_only=True)

    def run_build(self, boot_only):
        self.touch("work/iso_files/sources/boot.wim")
        self.touch("work/iso_files/sources/install.wim")
        db = BlobDatabase(str(ROOT / "badblobs_win10_nx.xml"), str(ROOT / "blobs"))
        sessions = []

        def mount(wim_path, index, mount_dir):
            session = Mock()
            session.__enter__ = Mock(return_value=session)
            session.__exit__ = Mock(return_value=False)
            sessions.append(session)
            return session

        def run(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, "Index : 1\nIndex : 2\n", "")

        with (
            patch("src.iso.require_admin"),
            patch("src.iso.find_oscdimg", return_value="oscdimg.exe"),
            patch("src.iso.clear_readonly"),
            patch("src.iso.WimMountSession", side_effect=mount),
            patch("subprocess.run", side_effect=run),
            patch("builtins.input", return_value=""),
        ):
            build_iso(
                "unused.iso",
                str(self.root / "output.iso"),
                str(self.root / "work"),
                db,
                str(ROOT / "blobs"),
                boot_only=boot_only,
            )
        self.assertEqual(len(sessions), 2 if boot_only else 4)
        for session in sessions:
            session.modify_offline_bcdtemplate.assert_called_once_with(db.bcd_commands)


if __name__ == "__main__":
    unittest.main()
