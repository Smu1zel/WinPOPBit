"""Opt-in Windows test using only a newly created disposable BCD store.

Run elevated with WINPOPBIT_TEST_BCDEDIT=1. Never targets the system store,
firmware, or the real Windows BCD-Template.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from src.wim import WimMountSession
from src.database import BlobDatabase


@unittest.skipUnless(
    os.environ.get("WINPOPBIT_TEST_BCDEDIT") == "1",
    "Set WINPOPBIT_TEST_BCDEDIT=1 in an elevated Windows terminal",
)
class OfflineBcdIntegrationTests(unittest.TestCase):
    def test_template_commands_update_the_actual_loader(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "Windows/System32/config/BCD-Template"
            store.parent.mkdir(parents=True)
            loader = "{12345678-1234-1234-1234-123456789abc}"
            efi_loader = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"

            def run(*arguments):
                result = subprocess.run(
                    ["bcdedit.exe", *arguments],
                    capture_output=True,
                    text=True,
                    errors="replace",
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout

            run("/createstore", str(store))
            run("/store", str(store), "/create", "{bootloadersettings}")
            run("/store", str(store), "/set", "{bootloadersettings}", "nx", "AlwaysOff")
            run(
                "/store",
                str(store),
                "/create",
                loader,
                "/d",
                "Test loader",
                "/application",
                "osloader",
            )
            run("/store", str(store), "/set", loader, "nx", "OptIn")
            run(
                "/store",
                str(store),
                "/create",
                efi_loader,
                "/d",
                "Second template",
                "/application",
                "osloader",
            )
            run("/store", str(store), "/set", efi_loader, "nx", "OptIn")
            for target in (loader, efi_loader):
                run(
                    "/store",
                    str(store),
                    "/set",
                    target,
                    "inherit",
                    "{bootloadersettings}",
                )
                before = run("/store", str(store), "/enum", target, "/v")
                self.assertRegex(before, r"(?im)^nx\s+OptIn\s*$")
            profile = Path(__file__).resolve().parents[1] / "badblobs_win10_nx.xml"
            database = BlobDatabase(str(profile), str(profile.parent / "blobs"))
            session = WimMountSession("unused.wim", 1, directory)
            session.modify_offline_bcdtemplate(database.bcd_commands)
            for target in (loader, efi_loader):
                output = run("/store", str(store), "/enum", target, "/v")
                # These enum names are not localized by BCDEdit.
                self.assertRegex(output, r"(?im)^nx\s+AlwaysOff\s*$")
                self.assertRegex(output, r"(?im)^bootmenupolicy\s+Legacy\s*$")


if __name__ == "__main__":
    unittest.main()
