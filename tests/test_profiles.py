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
from winpopbit import apply_profile_build_overrides

ROOT = Path(__file__).resolve().parents[1]


class TestProfilesAndDocs(unittest.TestCase):
    def test_builtin_profiles_discover_and_inherit(self):
        profs = discover_profiles(ROOT / "profiles")
        ids = [p.id for p in profs]
        self.assertEqual(
            ids,
            [
                "win11_sse42",
                "win11_via_u3xxx",
                "win10_x64_legacy",
                "win10_nx",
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

    def test_unified_win11_profile_wires_runtime_cpuid_and_untied_prefetchw(self):
        for profile_id in ("win11_sse42", "win11_via_u3xxx"):
            with self.subTest(profile_id=profile_id):
                prof = load_profile(ROOT / "profiles" / f"{profile_id}.profile")
                by_id = {a.id: a for a in prof.applies}

                nt = by_id["ntoskrnl"]
                self.assertEqual(nt.patch, "ntoskrnl.legacy_24h2")
                self.assertTrue(nt.options.get("runtime_cpuid"))
                self.assertTrue(nt.options.get("enable_27h2"))
                self.assertEqual(nt.options.get("timer"), "hpet")
                self.assertEqual(nt.options.get("prefetchw"), "auto")

                # winload CI bypass and winload PREFETCHW are cleanly untied
                wl = by_id["winload"]
                self.assertEqual(wl.patch, "winload.ci_bypass")
                self.assertNotIn("patch_prefetchw", wl.options)
                wl_pw = by_id["winload_prefetchw"]
                self.assertEqual(wl_pw.patch, "winload.prefetchw")
                self.assertEqual(wl_pw.options.get("prefetchw"), "auto")

                # Phase -1 early boot bugcheck restoration is enabled by default on Win11 profiles
                eb = by_id["early_bugcheck"]
                self.assertEqual(eb.patch, "shared.early_bugcheck")
                self.assertTrue(eb.enabled)

                # CLI/wizard overrides decouple timer, PREFETCHW, and early_bugcheck cleanly
                apply_profile_build_overrides(
                    prof, timer="8254", prefetchw="none", early_bugcheck=False
                )
                self.assertEqual(by_id["ntoskrnl"].options["timer"], "8254")
                self.assertEqual(by_id["ntoskrnl"].options["prefetchw"], "none")
                self.assertFalse(by_id["winload_prefetchw"].enabled)
                self.assertFalse(by_id["early_bugcheck"].enabled)

    def test_win10_x64_legacy_profile(self):
        prof = load_profile(ROOT / "profiles" / "win10_x64_legacy.profile")
        by_id = {a.id: a for a in prof.applies}
        self.assertEqual(
            sorted(a.patch for a in prof.applies if a.enabled),
            [
                "ntoskrnl.cx16",
                "shared.setupplatform_bcd",
                "winload.ci_bypass",
                "winload.prefetchw",
            ],
        )
        self.assertEqual(by_id["ntoskrnl"].targets, ("Windows/System32/ntoskrnl.exe",))
        self.assertTrue(by_id["ntoskrnl"].options.get("runtime_cpuid"))
        self.assertEqual(by_id["ntoskrnl"].options.get("prefetchw"), "auto")
        self.assertEqual(by_id["winload_prefetchw"].options.get("prefetchw"), "auto")
        self.assertEqual(prof.replaces, [])
        self.assertTrue(any(r.id == "disable_refs" for r in prof.registry))
        self.assertTrue(any("nointegritychecks" in c for c in prof.bcd_commands))
        self.assertTrue(prof.validate(ROOT / "blobs", allow_missing=False))

        apply_profile_build_overrides(prof, prefetchw="none")
        self.assertFalse(by_id["winload_prefetchw"].enabled)
        self.assertEqual(by_id["ntoskrnl"].options["prefetchw"], "none")
        self.assertIs(by_id["ntoskrnl"].options["patch_prefetchw"], False)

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
