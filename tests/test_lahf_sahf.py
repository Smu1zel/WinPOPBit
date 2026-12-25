"""Execute only isolated assembled handlers in Unicorn, with synthetic frames.

IRETQ and the original Windows handler are observation boundaries. No PE or
Windows code runs. This does not qualify paging, SMP, NMI or real boot behavior.
"""

import itertools
import struct
import unittest
from pathlib import Path

from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as reg

from src.core.fixups import apply_cave_fixups
from src.core.pattern import parse_byte_block
from src.core.popf_loader import load_popf

ROOT = Path(__file__).resolve().parents[1]
CODE, STUB, BACK, FAULT, STACK = 0x100000, 0x102000, 0x105000, 0x300000, 0x208000
MASK = 0xD5
GPRS = [
    getattr(reg, "UC_X86_REG_" + name.upper())
    for name in (
        "rax",
        "rcx",
        "rdx",
        "rbx",
        "rbp",
        "rsi",
        "rdi",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
    )
]


def params(name, operation):
    spec = load_popf(ROOT / "patches/ntoskrnl" / (name + ".popf"))
    return next(rule.params for rule in spec.rules if rule.op == operation)


class LahfSahfAssemblyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cx = params("cx16", "kernel_cx16_emulation")
        cls.generic = params("legacy_24h2", "kernel_legacy_24h2")["ud24_payload"]

    def run_handler(
        self, variant, instruction, *, cs=0x10, rax=0xFEDCBA987654A510, flags=0xA47,
        debug_exit=None,
    ):
        emulator = Uc(UC_ARCH_X86, UC_MODE_64)
        emulator.mem_map(CODE, 0x10000)
        emulator.mem_map(0x200000, 0x10000)
        emulator.mem_map(FAULT, 0x1000)
        if variant == "default":
            payload = bytearray(parse_byte_block(self.cx["tramp_payload"]))
            targets = {"@r10": BACK, "@r11": BACK, "@lahf": STUB, "@back": BACK}
            self.assertIsNone(
                apply_cave_fixups(payload, CODE, self.cx["tramp_fixups"], targets, None)
            )
            emulator.mem_write(STUB, parse_byte_block(self.cx["lahf_payload"]))
        else:
            payload = bytearray(parse_byte_block(self.generic))
            sentinel = payload.index(bytes.fromhex("4883ec0855e988776655")) + 6
            struct.pack_into("<i", payload, sentinel, BACK - (CODE + sentinel + 4))
        emulator.mem_write(CODE, bytes(payload))
        emulator.mem_write(FAULT, instruction.ljust(32, b"\xcc"))
        emulator.mem_write(
            STACK, struct.pack("<QQQQQ", FAULT, cs, flags, STACK + 0x100, 0x2B)
        )
        initial = {}
        for index, register in enumerate(GPRS):
            value = rax if register == reg.UC_X86_REG_RAX else 0xABC000 + index * 0x100
            initial[register] = value
            emulator.reg_write(register, value)
        emulator.reg_write(reg.UC_X86_REG_RSP, STACK)
        emulator.reg_write(reg.UC_X86_REG_EFLAGS, 0x202)
        exit_state = []

        def observe(machine, address, size, _):
            opcode = bytes(machine.mem_read(address, size))
            if address == BACK or opcode == b"\x48\xcf":
                if debug_exit is not None:
                    debug_exit['live_flags'] = machine.reg_read(reg.UC_X86_REG_EFLAGS)
                exit_state.append("fallback" if address == BACK else "iret")
                machine.emu_stop()
            elif opcode == b"\x0f\x01\xf8":
                # Observe privilege transition count separately from host GS.
                machine.reg_write(reg.UC_X86_REG_RIP, address + size)

        emulator.hook_add(UC_HOOK_CODE, observe)
        emulator.emu_start(CODE, CODE + 0x10000, count=2000)
        self.assertEqual(
            len(exit_state), 1, "Handler must terminate at an observation boundary"
        )
        rip, saved_cs, saved_flags = struct.unpack(
            "<QQQ", bytes(emulator.mem_read(STACK, 24))
        )
        after_rax = emulator.reg_read(reg.UC_X86_REG_RAX)
        for register, value in initial.items():
            if register != reg.UC_X86_REG_RAX:
                self.assertEqual(emulator.reg_read(register), value)
        self.assertEqual(saved_cs, cs)
        if exit_state[0] == "iret":
            self.assertEqual(emulator.reg_read(reg.UC_X86_REG_RSP), STACK)
        return exit_state[0], rip, after_rax, saved_flags

    def test_completed_instruction_consumes_rf_and_arms_tf_only_for_return(self):
        for variant, cs, opcode, tf, rf in itertools.product(
            ('default', 'generic24'), (0x10, 0x23, 0x33), (0x9E, 0x9F),
            (0, 0x100), (0, 0x10000),
        ):
            flags = 0x240A47 | tf | rf
            observed = {}
            with self.subTest(variant=variant, cs=cs, opcode=opcode, tf=tf, rf=rf):
                outcome, rip, _, after = self.run_handler(
                    variant, b'\x66\x67' + bytes([opcode]), cs=cs,
                    flags=flags, debug_exit=observed,
                )
                self.assertEqual((outcome, rip), ('iret', FAULT + 3))
                expected = flags if opcode == 0x9F else (flags & ~MASK) | (0xA5 & MASK)
                self.assertEqual(after, expected & ~0x10000)
                self.assertEqual(observed['live_flags'] & 0x100, tf)
                self.assertEqual(observed['live_flags'] & 0x200, 0)

    def test_fallback_preserves_tf_rf_and_does_not_arm_live_single_step(self):
        for variant, cs in itertools.product(('default', 'generic24'), (0x10, 0x33)):
            observed = {}
            flags = 0x10B47
            state = self.run_handler(
                variant, b'\x66\xf0\x9f', cs=cs, flags=flags, debug_exit=observed,
            )
            self.assertEqual(state, ('fallback', FAULT, 0xFEDCBA987654A510, flags))
            self.assertEqual(observed['live_flags'] & 0x100, 0)

    def test_every_valid_prefix_length_advances_complete_rip_and_preserves_registers(
        self,
    ):
        for variant, cs, opcode, count in itertools.product(
            ("default", "generic24"), (0x10, 0x33), (0x9E, 0x9F), range(15)
        ):
            for prefix in (b"\x66" * count, b"\x67" * count, (b"\x66\x67" * 7)[:count]):
                if len(prefix) != count:
                    continue
                with self.subTest(
                    variant=variant, cs=cs, opcode=opcode, prefix=prefix.hex()
                ):
                    outcome, rip, rax, flags = self.run_handler(
                        variant, prefix + bytes([opcode])
                    )
                    self.assertEqual(outcome, "iret")
                    self.assertEqual(rip, FAULT + count + 1)
                    if opcode == 0x9F:
                        self.assertEqual(
                            rax,
                            (0xFEDCBA987654A510 & ~0xFF00)
                            | (((0xA47 & MASK) | 2) << 8),
                        )
                        self.assertEqual(flags, 0xA47)
                    else:
                        self.assertEqual(rax, 0xFEDCBA987654A510)
                        self.assertEqual(flags, (0xA47 & ~MASK) | (0xA5 & MASK))

    def test_all_ah_values_and_flag_bit_combinations(self):
        for variant in ("default", "generic24"):
            for ah in range(256):
                with self.subTest(variant=variant, ah=ah):
                    initial = 0x123456789ABC00EF | ah << 8
                    outcome, rip, rax, flags = self.run_handler(
                        variant, b"\x9e", rax=initial, flags=0x240A47
                    )
                    self.assertEqual(
                        (outcome, rip, rax, flags),
                        ("iret", FAULT + 1, initial, (0x240A47 & ~MASK) | (ah & MASK)),
                    )
            for bits in range(32):
                flags = 0x240A02 | sum(
                    1 << bit
                    for index, bit in enumerate((0, 2, 4, 6, 7))
                    if bits & (1 << index)
                )
                outcome, _, rax, after = self.run_handler(variant, b"\x9f", flags=flags)
                self.assertEqual(outcome, "iret")
                self.assertEqual((rax >> 8) & 0xFF, (flags & MASK) | 2)
                self.assertEqual(after, flags)

    def test_rejected_encodings_preserve_original_frame(self):
        rejected = [
            b"\x66" * 15 + b"\x9f",
            b"\x67" * 15 + b"\x9e",
            b"\x66\x67\x90",
            b"\xf0\x9f",
            b"\xf2\x9e",
            b"\xf3\x9f",
            b"\x66\x40\x9f",
        ]
        for variant, instruction, cs in itertools.product(
            ("default", "generic24"), rejected, (0x10, 0x33)
        ):
            with self.subTest(variant=variant, instruction=instruction.hex(), cs=cs):
                state = self.run_handler(variant, instruction, cs=cs)
                self.assertEqual(state, ("fallback", FAULT, 0xFEDCBA987654A510, 0xA47))

    def test_generic_wow64_frame_preserves_compatibility_cs(self):
        for opcode in (b"\x9e", b"\x9f"):
            state = self.run_handler("generic24", b"\x66\x67" + opcode, cs=0x23)
            self.assertEqual(state[:2], ("iret", FAULT + 3))
