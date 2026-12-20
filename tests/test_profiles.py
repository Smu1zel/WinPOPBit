"""Tests for device-tree `.profile` loading, inheritance, validation, and doc generation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import gen_docs, popf_lint
from src.core.profile import (
    ProfileValidationError,
    discover_profiles,
    load_profile,
    resolve_profile_path,
)

ROOT = Path(__file__).resolve().parents[1]


class TestProfilesAndDocs(unittest.TestCase):
    def test_builtin_profiles_discover_and_inherit(self):
        profs = discover_profiles(ROOT / "profiles")
        ids = [p.id for p in profs]
        self.assertEqual(
            ids,
            [
                "win11_sse42",
                "win11_legacy_24h2",
                "win11_legacy_24h2_athlon64",
                "win11_legacy_24h2_pentium4",
                "win11_legacy_27h2",
                "win11_legacy_27h2_athlon64",
                "win11_legacy_27h2_pentium4",
                "win11_via_u3xxx",
                "win10_nx",
                "win10_x64_legacy",
            ],
        )

        w11 = load_profile(ROOT / "profiles" / "win11_sse42.profile")
        via = load_profile(ROOT / "profiles" / "win11_via_u3xxx.profile")
        w10 = load_profile(ROOT / "profiles" / "win10_nx.profile")

        # win11_sse42 inherits _base_win11 and adds 3 DLL replacements
        self.assertEqual(
            [r.id for r in w11.replaces], ["wincodecs", "msxml6", "msxml6_wow64"]
        )
        self.assertEqual(len(via.replaces), 0)
        self.assertEqual([a.id for a in w11.applies], [a.id for a in via.applies])
        self.assertTrue(any(r.id == "disable_refs" for r in w11.registry))
        self.assertTrue(any("nx AlwaysOff" in c for c in w10.bcd_commands))

        # Validation passes with allow_missing=True (no real 23H2 DLLs in repo)
        self.assertTrue(via.validate(ROOT / "blobs", allow_missing=False))
        self.assertTrue(w10.validate(ROOT / "blobs", allow_missing=False))
        self.assertTrue(w11.validate(ROOT / "blobs", allow_missing=True))

    def test_legacy_win11_profiles_wire_bundle_timer_and_missing_features(self):
        expected_legacy = {
            "win11_legacy_24h2": ("hpet", "cx16,lahf,popcnt", False),
            "win11_legacy_24h2_athlon64": ("8254", "cx16,lahf,popcnt", False),
            "win11_legacy_24h2_pentium4": ("apic", "cx16,lahf,popcnt", False),
            "win11_legacy_27h2": (
                "hpet",
                "cx16,lahf,popcnt,ssse3,sse4.1",
                True,
            ),
            "win11_legacy_27h2_athlon64": (
                "8254",
                "cx16,lahf,popcnt,ssse3,sse4.1",
                True,
            ),
            "win11_legacy_27h2_pentium4": (
                "apic",
                "cx16,lahf,popcnt,ssse3,sse4.1",
                True,
            ),
        }
        for profile_id, (timer, missing, enable_27h2) in expected_legacy.items():
            with self.subTest(profile_id=profile_id):
                prof = load_profile(ROOT / "profiles" / f"{profile_id}.profile")
                nt_entries = [
                    a
                    for a in prof.applies
                    if a.patch
                    in ("ntoskrnl.cx16", "ntoskrnl.legacy_24h2", "ntoskrnl.sse42")
                ]
                # Exactly one kernel strategy: the bundle replaces ntoskrnl.sse42
                # and must never be mixed with the standalone ntoskrnl.cx16 shim.
                self.assertEqual(
                    [a.patch for a in nt_entries], ["ntoskrnl.legacy_24h2"]
                )
                options = nt_entries[0].options
                self.assertEqual(options.get("timer"), timer)
                self.assertEqual(options.get("missing"), missing)
                self.assertIs(options.get("enable_27h2"), enable_27h2)

                # Inherited from win11_sse42: Setup bypasses, CI/boot-option
                # patching (with PREFETCHW), 23H2 DLL replacements and offline tweaks.
                self.assertEqual(
                    [r.id for r in prof.replaces],
                    ["wincodecs", "msxml6", "msxml6_wow64"],
                )
                self.assertTrue(
                    any(a.patch == "winload.ci_bypass" for a in prof.applies)
                )
                self.assertTrue(any(r.id == "disable_refs" for r in prof.registry))
                self.assertTrue(
                    any("nointegritychecks" in c for c in prof.bcd_commands)
                )
                self.assertTrue(prof.validate(ROOT / "blobs", allow_missing=True))

    def test_win10_x64_legacy_profile(self):
        prof = load_profile(ROOT / "profiles" / "win10_x64_legacy.profile")
        by_id = {a.id: a for a in prof.applies}
        self.assertEqual(
            sorted(a.patch for a in prof.applies),
            ["ntoskrnl.cx16", "winload.ci_bypass"],
        )
        self.assertEqual(by_id["ntoskrnl"].targets, ("Windows/System32/ntoskrnl.exe",))
        winload = by_id["winload"]
        self.assertEqual(
            winload.targets,
            (
                "Windows/System32/boot/winload.efi",
                "Windows/System32/winload.efi",
                "Windows/System32/boot/winload.exe",
                "Windows/System32/winload.exe",
            ),
        )
        self.assertTrue(winload.options.get("patch_ci_filter"))
        self.assertTrue(winload.options.get("patch_boot_options"))
        self.assertTrue(winload.options.get("patch_prefetchw"))
        # No Windows 11-only Setup bypasses or replacement DLLs on Windows 10.
        self.assertEqual(prof.replaces, [])
        self.assertTrue(any(r.id == "disable_refs" for r in prof.registry))
        self.assertTrue(any("nointegritychecks" in c for c in prof.bcd_commands))
        self.assertTrue(prof.validate(ROOT / "blobs", allow_missing=False))

    def test_device_tree_override_and_cycle_detection(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "base.profile").write_text(
                """
profile_version = 1
id = "base"
abstract = true

[[apply]]
id = "k"
patch = "ntoskrnl.sse42"
target = "Windows/System32/ntoskrnl.exe"
[apply.options]
patch_cpuid = true
debug_loop = false

[bcd]
commands = ["/set {default} bootmenupolicy legacy"]
""",
                encoding="utf-8",
            )
            (d / "child.profile").write_text(
                """
profile_version = 1
id = "child"
extends = "base.profile"

[[apply]]
id = "k"
[apply.options]
debug_loop = true

[bcd]
extra_commands = ["/set {default} debug on"]
""",
                encoding="utf-8",
            )
            child = load_profile(d / "child.profile")
            self.assertEqual(len(child.applies), 1)
            self.assertEqual(child.applies[0].patch, "ntoskrnl.sse42")
            self.assertEqual(
                child.applies[0].options, {"patch_cpuid": True, "debug_loop": True}
            )
            self.assertEqual(
                child.bcd_commands,
                ["/set {default} bootmenupolicy legacy", "/set {default} debug on"],
            )

            # Circular extends must fail
            (d / "a.profile").write_text(
                'profile_version = 1\nextends = "b.profile"\n', encoding="utf-8"
            )
            (d / "b.profile").write_text(
                'profile_version = 1\nextends = "a.profile"\n', encoding="utf-8"
            )
            with self.assertRaises(ProfileValidationError):
                load_profile(d / "a.profile")

    def test_resolve_profile_path(self):
        p = resolve_profile_path("win10_nx", ROOT / "profiles")
        self.assertEqual(p.name, "win10_nx.profile")

    def test_popf_lint_validates_patches_and_profiles(self):
        self.assertEqual(popf_lint.main([]), 0)

    def test_gen_docs_in_sync(self):
        self.assertEqual(gen_docs.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
