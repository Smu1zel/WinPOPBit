"""Contract tests for leaf CALL detours and successive tail-cave allocations."""
import struct
import unittest
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

from src.core.engine import PatchStatus, apply_popf_to_image
from src.core.pe_image import PEImage
from src.core.popf_loader import PatchRule, PopfSpec, PopfValidationError, load_popf


class Image(PEImage):
    def __init__(self):
        self.data = bytearray(b"\xcc" * 0x300)
        self.pe = SimpleNamespace(sections=[SimpleNamespace(
            Name=b".text", Characteristics=0x60000020,
            PointerToRawData=0, SizeOfRawData=0x300, VirtualAddress=0x1000,
            Misc_VirtualSize=0x100, get_file_offset=lambda: 0,
        )])
        struct.pack_into("<I", self.data, 8, 0x100)
        self.reload_count = 0
        self.data[0x20:0x29] = b"\xaa\xe8\x01\x02\x03\x04\xbb\x75\xcc"

    def reload(self):
        # This test double models one section header, not a complete PE file.
        self.pe.sections[0].Misc_VirtualSize = struct.unpack_from("<I", self.data, 8)[0]
        self.reload_count += 1

    def offset_to_rva(self, offset):
        return offset + 0x1000

    def rva_to_offset(self, rva):
        return rva - 0x1000


def rule(**changes):
    kwargs = dict(
        name="call", title="Leaf call", why="Preserve the original caller frame.",
        find="AA @hook[ E8 @original[ 01 02 03 04 ] ] BB @guard[ 75 ] CC",
        verify_patched="AA @hook[ E8 ??*4 ] BB @guard[ 74 ] CC",
        write={"guard": "74"},
        cave={"payload": "31 C0 C3", "magic": "CALL-UNIT", "alloc": "find_exec_cave"},
        detour={"kind": "call", "from": "hook", "len": 5}, required=True,
    )
    kwargs.update(changes)
    return PatchRule(**kwargs)


def apply(image, patch):
    spec = PopfSpec(path=Path("unit.popf"), popf_version=1, id="unit",
                    title="unit", summary="unit", targets=(), rules=[patch])
    return apply_popf_to_image(image, spec, verbose=False)


class CallCaveTests(unittest.TestCase):
    def test_failed_later_rule_restores_call_cave_and_section_size(self):
        image = Image()
        before = bytes(image.data)
        spec = PopfSpec(path=Path("unit.popf"), popf_version=1, id="unit",
                        title="unit", summary="unit", targets=(),
                        rules=[rule(), PatchRule(name="missing", title="Missing site",
                            why="Exercise rollback after a successful cave allocation.",
                            find="DE AD BE EF", write="00 00 00 00", required=True)])
        result = apply_popf_to_image(image, spec, verbose=False)
        self.assertTrue(result.failed)
        self.assertEqual(bytes(image.data), before)
        self.assertEqual(image.pe.sections[0].Misc_VirtualSize, 0x100)
        self.assertEqual(image.reload_count, 1)
        self.assertFalse(apply(image, rule()).failed)
        destination = 0x26 + struct.unpack_from("<i", image.data, 0x22)[0]
        self.assertEqual(destination, 0x100)

    def test_call_and_companion_are_installed_and_idempotent(self):
        image = Image()
        result = apply(image, rule())
        self.assertFalse(result.failed)
        self.assertEqual(result.patched_count, 1)
        self.assertEqual(image.data[0x21], 0xE8)
        destination = 0x26 + struct.unpack_from("<i", image.data, 0x22)[0]
        self.assertEqual(destination, 0x100)
        self.assertEqual(image.data[0x27], 0x74)
        self.assertEqual(image.data[destination:destination+3], b"\x31\xc0\xc3")
        before = bytes(image.data)
        self.assertEqual(apply(image, rule()).already_patched_count, 1)
        self.assertEqual(bytes(image.data), before)

    def test_marker_without_a_valid_call_is_rejected(self):
        image = Image()
        image.data[0x180:0x189] = b"CALL-UNIT"
        before = bytes(image.data)
        self.assertTrue(apply(image, rule()).failed)
        self.assertEqual(bytes(image.data), before)

    def test_payload_corruption_is_rejected(self):
        image = Image()
        apply(image, rule())
        image.data[0x100] ^= 1
        before = bytes(image.data)
        self.assertTrue(apply(image, rule()).failed)
        self.assertEqual(bytes(image.data), before)

    def test_companion_corruption_is_rejected(self):
        image = Image()
        apply(image, rule())
        image.data[0x27] = 0x75
        self.assertTrue(apply(image, rule()).failed)

    def test_missing_marker_is_not_mistaken_for_idempotency(self):
        image = Image()
        apply(image, rule())
        position = image.data.find(b"CALL-UNIT")
        image.data[position] = ord("X")
        self.assertTrue(apply(image, rule()).failed)

    def test_out_of_image_call_is_rejected(self):
        image = Image()
        apply(image, rule())
        struct.pack_into("<i", image.data, 0x22, 0x7fffffff)
        self.assertTrue(apply(image, rule()).failed)

    def test_external_payload_target_is_verified_on_reapplication(self):
        image = Image()
        cave = {"payload": "E9 00*4", "magic": "CALL-UNIT", "alloc": "find_exec_cave",
                "fixups": [{"offset": 1, "kind": "rel32", "target": "$FOLLOW_REL32(@original)"}],
                "expected_targets": [{"target": "$FOLLOW_REL32(@original)", "rva": 0x04031227}]}
        patch = rule(cave=cave)
        self.assertFalse(apply(image, patch).failed)
        self.assertEqual(apply(image, patch).already_patched_count, 1)
        image.data[0x101] ^= 1
        self.assertTrue(apply(image, patch).failed)

    def test_unpinned_external_payload_target_is_rejected(self):
        image = Image(); before = bytes(image.data)
        cave = {"payload": "E9 00*4", "magic": "CALL-UNIT", "alloc": "find_exec_cave",
                "fixups": [{"offset": 1, "kind": "rel32", "target": "$FOLLOW_REL32(@original)"}]}
        self.assertTrue(apply(image, rule(cave=cave)).failed)
        self.assertEqual(bytes(image.data), before)

    def test_invalid_kind_and_call_lengths_do_not_mutate(self):
        for detour in [{"kind": "bogus", "from": "hook", "len": 5},
                       {"kind": "call", "from": "hook", "len": 6}]:
            with self.subTest(detour=detour):
                image = Image(); before = bytes(image.data)
                self.assertTrue(apply(image, rule(detour=detour)).failed)
                self.assertEqual(bytes(image.data), before)

    def test_overlapping_missing_and_wrong_length_writes_are_rejected(self):
        for write in [{"hook": "00*5"}, {"absent": "00"}, {"guard": "00 00"}]:
            with self.subTest(write=write):
                image = Image(); before = bytes(image.data)
                self.assertTrue(apply(image, rule(write=write)).failed)
                self.assertEqual(bytes(image.data), before)

    def test_ambiguous_hooks_are_rejected(self):
        image = Image(); image.data[0x40:0x49] = image.data[0x20:0x29]
        before = bytes(image.data)
        result = apply(image, rule())
        self.assertEqual(result.rule_results[0].status, PatchStatus.FAILED_AMBIGUOUS)
        self.assertEqual(bytes(image.data), before)

    def test_default_jump_keeps_the_existing_encoding(self):
        image = Image()
        patch = rule(detour={"from": "hook", "len": 5}, write=None)
        self.assertFalse(apply(image, patch).failed)
        self.assertEqual(image.data[0x21], 0xE9)
        self.assertEqual(image.data[0x27], 0x75)

    def test_successive_caves_use_the_updated_virtual_size(self):
        image = Image()
        first = image.find_exec_cave(15, padding_bytes=(0xCC,))
        image.write_cave(first[0], first[1], b"\x90" * 15)
        second = image.find_exec_cave(15, padding_bytes=(0xCC,))
        self.assertEqual(first[1], 0x100)
        self.assertEqual(second[1], 0x110)
        self.assertEqual(image.pe.sections[0].Misc_VirtualSize, 0x10F)
        self.assertEqual(struct.unpack_from("<I", image.data, 8)[0], 0x10F)

    def test_cave_characteristics_and_section_exclusions_are_enforced(self):
        image = Image()
        self.assertIsNone(image.find_exec_cave(15, padding_bytes=(0xCC,), required_characteristics=0x08000000))
        self.assertIsNone(image.find_exec_cave(15, padding_bytes=(0xCC,), forbidden_characteristics=0x40000000))
        self.assertIsNone(image.find_exec_cave(15, padding_bytes=(0xCC,), excluded_sections=(".text",)))
        image.pe.sections[0].Characteristics |= 0x08000000
        self.assertIsNotNone(image.find_exec_cave(15, padding_bytes=(0xCC,), required_characteristics=0x68000020, forbidden_characteristics=0x80000000))

    def test_cpu_backport_is_opt_in_and_identity_pinned(self):
        path = Path(__file__).resolve().parents[1]/"patches/ntoskrnl/known_cpu_vendors.popf"
        spec = load_popf(path)
        self.assertTrue(spec.require_any_match)
        self.assertEqual(len(spec.rules), 45)
        for patch in spec.rules:
            self.assertFalse(patch.enabled)
            self.assertEqual(patch.option, "patch_known_cpu_vendors")
            self.assertTrue(patch.required)
            self.assertTrue(patch.require_bytes[0].startswith("52 53 44 53 "))
            self.assertEqual(patch.detour["kind"], "call")

    def test_incompatible_engine_is_rejected_before_patching(self):
        path = Path(__file__).resolve().parents[1]/"patches/ntoskrnl/known_cpu_vendors.popf"
        with mock.patch("src.core.engine.ENGINE_FEATURES", frozenset()):
            with self.assertRaises(PopfValidationError):
                load_popf(path)


if __name__ == "__main__":
    unittest.main()
