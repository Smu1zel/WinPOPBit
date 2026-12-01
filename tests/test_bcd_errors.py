import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from src.iso import modify_bcd_stores


@unittest.skipUnless(shutil.which("bcdedit.exe"), "Requires Windows BCDEdit")
class BcdErrorTests(unittest.TestCase):
    def test_invalid_store_stops_bcd_configuration(self):
        for relative_path in ("boot/bcd", "efi/microsoft/boot/bcd"):
            with (
                self.subTest(store=relative_path),
                tempfile.TemporaryDirectory() as root,
            ):
                store = Path(root, relative_path)
                store.parent.mkdir(parents=True)
                store.write_bytes(b"Not a BCD store")

                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    modify_bcd_stores(root, ["/set {default} nx AlwaysOff"])

                self.assertNotEqual(caught.exception.returncode, 0)
                self.assertEqual(caught.exception.cmd[1:3], ["/store", str(store)])


if __name__ == "__main__":
    unittest.main()
