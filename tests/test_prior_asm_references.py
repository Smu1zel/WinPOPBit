"""Rebuild frozen PR30 assets without installing their build-specific code."""

import hashlib
import json
from pathlib import Path
import unittest

from scripts.popf_asm import find_binutils, process_popf_file
from src.core.pattern import parse_byte_block
from src.core.popf_loader import load_popf

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures/pr30"


class PriorAssemblyReferences(unittest.TestCase):
    def test_original_fixed_address_assets_remain_disabled_and_byte_exact(self):
        references = json.loads((FIX / "references.json").read_text())["fixed_assets"]
        for rule in load_popf(FIX / "fixed_assets.popf").rules:
            with self.subTest(asset=rule.name):
                self.assertFalse(rule.enabled)
                payload = parse_byte_block(rule.params["payload"])
                self.assertEqual(len(payload), references[rule.name]["bytes"])
                self.assertEqual(
                    hashlib.sha256(payload).hexdigest(), references[rule.name]["sha256"]
                )

    def test_reference_sources_rebuild_the_preserved_payloads(self):
        assembler, objcopy = find_binutils()
        count, errors = process_popf_file(
            FIX / "fixed_assets.popf",
            update=False,
            as_exe=assembler,
            objcopy_exe=objcopy,
        )
        self.assertEqual(count, 3)
        self.assertEqual(errors, [])
