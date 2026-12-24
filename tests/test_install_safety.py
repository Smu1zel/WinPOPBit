"""Current #50 API regressions for installation, rollback and strict scanning."""

import contextlib
import copy
import io
import struct
import unittest
from unittest import mock

from src.core import engine, legacy_cpu
from src.core.install_guard import RECORD_MAGIC, backed_range, dispatcher_entrypoints
from src.core.pe_image import PEImage
from src.core.popf_loader import load_popf
from tests.test_legacy_cpu import ROOT, _make_x64_pe


def spec():
    return load_popf(ROOT / "patches/ntoskrnl/cx16.popf")


def parameters():
    return copy.deepcopy(
        next(rule.params for rule in spec().rules if rule.op == "kernel_cx16_emulation")
    )


def fixture(text=None):
    text = text or bytes.fromhex(
        "f0490fc74810f0490fc74920c3"
    ) + b"\xcc" * 3 + bytes.fromhex("4883ec0855c3")
    return _make_x64_pe(text, text_vsize=len(text))


class InstallationSafetyTests(unittest.TestCase):
    def test_large_finite_instruction_graph_is_not_rejected_by_an_arbitrary_count(self):
        # 129 independent functions exceed one million distinct instructions,
        # like real Win10 kernels. Each is file-backed and ends in RET. Duplicate
        # anchors must not cause repeated walks.
        block = b"\x90" * 8191 + b"\xc3"
        raw = _make_x64_pe(
            block * 129, text_vsize=len(block) * 129, text_raw_size=len(block) * 129
        )
        anchors = [0x1000 + index * len(block) for index in range(129)]
        with PEImage(raw) as img:
            self.assertEqual(
                legacy_cpu._scan_cx16_sites(
                    img, legacy_cpu._sections(img), anchors + anchors
                ),
                [],
            )

    def test_normal_short_entrypoint_is_not_rejected_as_truncated_dispatcher(self):
        with PEImage(fixture()) as img:
            img.set_entrypoint_rva(0x13FF)
            self.assertEqual(list(dispatcher_entrypoints(img, parameters())), [0x13FF])

    def install(self, img, *, params=None, runtime=True, **options):
        return legacy_cpu.patch_cx16_emulation(
            img,
            {"KiInvalidOpcodeFault": 0x1010},
            params if params is not None else parameters(),
            dict(runtime_cpuid=runtime, **options),
        )

    def test_both_modes_are_idempotent_and_lock_is_owned_rw_nonpaged(self):
        for runtime in (True, False):
            with self.subTest(runtime=runtime), PEImage(fixture()) as img:
                status, message = self.install(img, runtime=runtime)
                self.assertEqual(status, "patched", message)
                self.assertIn("redirected 2", message)
                lock = next(
                    section
                    for section in img.sections
                    if section.Name.rstrip(b"\0") == b".p4lock"
                )
                self.assertEqual(lock.Characteristics, 0xC8000040)
                self.assertEqual(lock.VirtualAddress % 16, 0)
                before = bytes(img.data)
                self.assertEqual(
                    self.install(img, runtime=runtime)[0], "already_patched"
                )
                self.assertEqual(bytes(img.data), before)
                with PEImage(bytearray(before)) as reopened:
                    self.assertEqual(
                        self.install(reopened, runtime=runtime)[0], "already_patched"
                    )

    def test_record_remains_valid_when_its_header_expands_the_file(self):
        raw = fixture()
        # Constrain the original table to three entries, matching kernels
        # where the owned lock/dispatcher/record exhaust existing padding.
        raw = raw[:0x200] + raw[0x400:]
        struct.pack_into("<I", raw, 0x98 + 60, 0x200)
        struct.pack_into("<I", raw, 0x98 + 0xF0 + 20, 0x200)
        with PEImage(raw) as img:
            status, message = self.install(img)
            self.assertEqual(status, "patched", message)
            self.assertGreater(img.pe.OPTIONAL_HEADER.SizeOfHeaders, 0x200)
            installed = bytes(img.data)
            self.assertEqual(self.install(img)[0], "already_patched")
            self.assertEqual(bytes(img.data), installed)
        with PEImage(bytearray(installed)) as reopened:
            self.assertEqual(self.install(reopened)[0], "already_patched")

    def test_tampered_hook_code_record_or_permissions_is_rejected(self):
        for runtime in (True, False):
            for target in ("hook", "code", "metadata", "permissions", "entrypoint"):
                if not runtime and target == "entrypoint":
                    continue
                with (
                    self.subTest(runtime=runtime, target=target),
                    PEImage(fixture()) as img,
                ):
                    self.assertEqual(self.install(img, runtime=runtime)[0], "patched")
                    if target == "hook":
                        img.data[backed_range(img, 0x1010, 5)] ^= 1
                    elif target == "code":
                        marker = img.data.index(legacy_cpu.CX16_MAGIC)
                        img.data[marker - 8] ^= 1
                    elif target == "metadata":
                        marker = img.data.index(RECORD_MAGIC)
                        struct.pack_into(
                            "<I", img.data, marker + len(RECORD_MAGIC), 0xFFFFFFFF
                        )
                    elif target == "entrypoint":
                        img.set_entrypoint_rva(0x1000)
                    else:
                        lock = next(
                            section
                            for section in img.sections
                            if section.Name.rstrip(b"\0") == b".p4lock"
                        )
                        struct.pack_into(
                            "<I", img.data, lock.get_file_offset() + 36, 0xE8000040
                        )
                        img.reload()
                    before = bytes(img.data)
                    self.assertEqual(self.install(img, runtime=runtime)[0], "error")
                    self.assertEqual(bytes(img.data), before)

    def test_incomplete_links_wrong_prologue_or_options_leave_image_unchanged(self):
        variants = (
            "lahf_link",
            "worker_link",
            "bad_export",
            "bad_fixup",
            "empty_lahf",
            "prologue",
            "handler_back",
            "hook_disabled",
            "external_blob",
            "unverified_sites",
            "runtime_failure",
        )
        for variant in variants:
            data, params, options = fixture(), parameters(), {}
            if variant == "lahf_link":
                params["tramp_fixups"] = [
                    fx for fx in params["tramp_fixups"] if fx["target"] != "@lahf"
                ]
            elif variant == "worker_link":
                params["tramp_fixups"] = [
                    fx for fx in params["tramp_fixups"] if fx["target"] != "@r10"
                ]
            elif variant == "bad_export":
                params["shim_exports"]["r10"] = 0xFFFF
            elif variant == "bad_fixup":
                params["tramp_fixups"][0]["offset"] = -1
            elif variant == "empty_lahf":
                params["lahf_payload"] = ""
            elif variant == "prologue":
                data[0x410] = 0x90
            elif variant == "handler_back":
                options["handler_back"] = 0x1001
            elif variant == "hook_disabled":
                options["hook_ud"] = False
            elif variant == "external_blob":
                options["tramp_blob"] = "old.bin"
            elif variant == "unverified_sites":
                options["sites"] = "0x1001:r8d10"
            elif variant == "runtime_failure":
                params.pop("dispatcher_payload")
            with self.subTest(variant=variant), PEImage(data) as img:
                before = bytes(img.data)
                self.assertEqual(
                    self.install(img, params=params, **options)[0], "error"
                )
                self.assertEqual(bytes(img.data), before)
                self.assertEqual(len(img.sections), 1)

    def test_marker_in_data_does_not_bypass_installation_checks(self):
        with PEImage(fixture(legacy_cpu.CX16_MAGIC + b"\xcc" * 20)) as img:
            before = bytes(img.data)
            self.assertEqual(self.install(img)[0], "error")
            self.assertEqual(bytes(img.data), before)

    def test_changed_spec_or_runtime_mode_is_not_already_patched(self):
        with PEImage(fixture()) as img:
            self.assertEqual(self.install(img)[0], "patched")
            changed = parameters()
            changed["lahf_payload"] += " 90"
            self.assertEqual(self.install(img, params=changed)[0], "error")
            self.assertEqual(self.install(img, runtime=False)[0], "error")

    def test_new_prefetch_dispatcher_can_chain_to_verified_cx16_dispatcher(self):
        data = fixture(
            bytes.fromhex("0f0d08f0490fc74810c3")
            + b"\xcc" * 6
            + bytes.fromhex("4883ec0855c3")
        )
        with PEImage(data) as img:
            self.assertEqual(self.install(img)[0], "patched")
            prefetch = load_popf(ROOT / "patches/ntoskrnl/prefetchw.popf")
            with contextlib.redirect_stdout(io.StringIO()):
                result = engine.apply_popf_to_image(img, prefetch, verbose=False)
            self.assertFalse(result.failed)
            self.assertEqual(self.install(img)[0], "already_patched")

    def test_mid_instruction_cx16_bytes_are_never_redirected(self):
        # MOVABS immediate contains a byte-for-byte CX16 candidate.
        data = fixture(
            bytes.fromhex("48b8f0490fc748100000c3")
            + b"\xcc" * 5
            + bytes.fromhex("4883ec0855c3")
        )
        with PEImage(data) as img:
            original = bytes(img.data[0x400:0x40B])
            status, message = self.install(img, runtime=False)
            self.assertEqual(status, "patched", message)
            self.assertIn("redirected 0", message)
            self.assertEqual(bytes(img.data[0x400:0x40B]), original)

    def test_direct_operation_interrupt_rolls_back_structure_and_bytes(self):
        with PEImage(fixture()) as img:
            before = bytes(img.data)
            with mock.patch.object(
                legacy_cpu, "apply_cave_fixups", side_effect=KeyboardInterrupt
            ):
                with self.assertRaises(KeyboardInterrupt):
                    self.install(img)
            self.assertEqual(bytes(img.data), before)
            self.assertEqual(len(img.sections), 1)

    def test_missing_record_section_capacity_rolls_back_the_whole_installation(self):
        with PEImage(fixture()) as img:
            before = bytes(img.data)
            allocate = img.append_exec_section

            def limited(*args, **kwargs):
                if kwargs.get("section_name") == b".wprec":
                    return None
                return allocate(*args, **kwargs)

            with mock.patch.object(img, "append_exec_section", side_effect=limited):
                status, _ = self.install(img)
            self.assertEqual(status, "error")
            self.assertEqual(bytes(img.data), before)
            self.assertEqual(len(img.sections), 1)

    def test_reported_failure_rolls_back_earlier_requirement_rule(self):
        data = fixture()
        data[0x500:0x514] = bytes.fromhex("0100000000200000020000000100000000000000")
        with (
            PEImage(data) as img,
            mock.patch.object(
                legacy_cpu.legacy_native,
                "find_ki_invalid_opcode_fault",
                side_effect=ValueError("absent"),
            ),
        ):
            before = bytes(img.data)
            options = {
                "handler_rva": 0x1010,
                "hook_ud": False,
                "patch_prefetchw": False,
                "patch_cpu_features": False,
                "patch_feature_gates": False,
            }
            result = engine.apply_popf_to_image(img, spec(), options, verbose=False)
            self.assertTrue(result.failed)
            self.assertEqual(bytes(img.data), before)

    def test_unverified_prefetch_candidates_fail_with_no_mutation(self):
        data = fixture(b"\xc3" + b"\xcc" * 31 + bytes.fromhex("0f0d08"))
        prefetch = load_popf(ROOT / "patches/ntoskrnl/prefetchw.popf")
        for mode in ("auto", "force"):
            with self.subTest(mode=mode), PEImage(bytearray(data)) as img:
                before = bytes(img.data)
                result = engine.apply_popf_to_image(
                    img, prefetch, {"prefetchw": mode}, verbose=False
                )
                self.assertTrue(result.failed)
                self.assertEqual(bytes(img.data), before)

    def test_missing_capstone_fails_without_falling_back_to_byte_scan(self):
        data = fixture(bytes.fromhex("0f0d08c3"))
        with (
            PEImage(data) as img,
            mock.patch.object(
                legacy_cpu, "find_verified_prefetchw_rvas", side_effect=ImportError
            ),
        ):
            before = bytes(img.data)
            self.assertEqual(
                legacy_cpu.neutralize_prefetchw(img, options={"prefetchw": "force"})[0],
                "error",
            )
            self.assertEqual(bytes(img.data), before)
