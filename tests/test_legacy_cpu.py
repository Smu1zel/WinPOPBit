"""Tests for runtime CPUID-gated PREFETCHW, CMPXCHG16B, and legacy 24H2 helpers."""

from __future__ import annotations

import ctypes
import platform
import random
import struct
import sys
import unittest
from pathlib import Path

from src.core import legacy_cpu, legacy_native
from src.core.engine import apply_popf_to_image
from src.core.pe_image import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    MACHINE_AMD64,
    PEImage,
)
from src.core.popf_loader import load_popf

ROOT = Path(__file__).resolve().parents[1]


def _make_x64_pe(
    text: bytes,
    *,
    text_vsize: int | None = None,
    text_raw_size: int = 0x400,
    extra_sections: list[tuple[bytes, bytes, int]] | None = None,
) -> bytearray:
    """Minimal PE32+ image with `.text` and optional extra sections."""
    extra_sections = extra_sections or []
    num_sec = 1 + len(extra_sections)
    hdr_size = 0x400
    text_padded = text.ljust(text_raw_size, b"\x00")
    tvsize = text_vsize if text_vsize is not None else len(text)

    buf = bytearray(hdr_size)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    opt_size = 0xF0
    struct.pack_into(
        "<HHIIIHH", buf, pe_off + 4, MACHINE_AMD64, num_sec, 0, 0, 0, opt_size, 0x0022
    )
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    struct.pack_into("<I", buf, opt_off + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt_off + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", buf, opt_off + 60, hdr_size)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt_off + 108, 16)

    sec_off = opt_off + opt_size
    cur_rva = 0x1000
    cur_raw = hdr_size

    sec_defs = [
        (
            b".text\x00\x00\x00",
            tvsize,
            text_padded,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        )
    ]
    for name, payload, chars in extra_sections:
        raw_sz = ((max(len(payload), 1) + 0x1FF) // 0x200) * 0x200
        sec_defs.append(
            (name[:8].ljust(8, b"\x00"), len(payload), payload.ljust(raw_sz, b"\x00"), chars)
        )

    for idx, (name8, vsz, raw_blob, chars) in enumerate(sec_defs):
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            sec_off + idx * 40,
            name8,
            vsz,
            cur_rva,
            len(raw_blob),
            cur_raw,
            0,
            0,
            0,
            0,
            chars,
        )
        buf.extend(raw_blob)
        cur_raw += len(raw_blob)
        cur_rva += ((max(vsz, len(raw_blob)) + 0xFFF) // 0x1000) * 0x1000

    struct.pack_into("<I", buf, opt_off + 56, cur_rva)  # SizeOfImage
    return buf


class TestPrefetchw(unittest.TestCase):
    def _image(self) -> PEImage:
        # 0x1000: prefetchw [rax]         (0F 0D 08)
        # 0x1003: prefetchw [r8]          (41 0F 0D 08) - REX-prefixed!
        # 0x1007: call +0x00080D0F        (E8 0F 0D 08 00) - fake 0F 0D inside disp32
        # 0x100C: ret                     (C3)
        text = bytes.fromhex("0f0d08410f0d08e80f0d0800c3")
        return PEImage(_make_x64_pe(text, text_vsize=len(text)), fast_load=True)

    def test_verified_discovery_finds_bare_and_rex_skips_call_disp(self):
        with self._image() as img:
            rvas, raw_count = legacy_cpu.find_verified_prefetchw_rvas(img)
            self.assertEqual(raw_count, 3)
            # 0x1000 (bare) and 0x1004 (0F 0D inside 41 0F 0D 08), skipping 0x1008 inside CALL
            self.assertEqual(rvas, [0x1000, 0x1004])

    def test_auto_mode_installs_runtime_cpuid_dispatcher_without_mutating_text(self):
        spec = load_popf(ROOT / "patches" / "winload" / "prefetchw.popf")
        with self._image() as img:
            orig_ep = img.entrypoint_rva()
            res = apply_popf_to_image(img, spec, options={"prefetchw": "auto"})
            self.assertFalse(res.failed)
            self.assertEqual(res.patched_count, 1)
            # Original PREFETCHW instructions stay intact on disk for CPUs with PREFETCHW (e.g. AMD K10)
            self.assertEqual(bytes(img.data[0x400:0x407]), bytes.fromhex("0f0d08410f0d08"))
            # Entry point now routes through the runtime CPUID dispatcher
            self.assertNotEqual(img.entrypoint_rva(), orig_ep)
            self.assertIn(legacy_cpu.PREFETCHW_RT_MAGIC, img.data)
            # Re-running is idempotent
            res2 = apply_popf_to_image(img, spec, options={"prefetchw": "auto"})
            self.assertEqual(res2.already_patched_count, 1)

    def test_force_mode_rewrites_bare_and_rex_prefetchw_statically(self):
        spec = load_popf(ROOT / "patches" / "winload" / "prefetchw.popf")
        with self._image() as img:
            res = apply_popf_to_image(img, spec, options={"prefetchw": "force"})
            self.assertFalse(res.failed)
            self.assertEqual(res.patched_count, 1)
            self.assertEqual(bytes(img.data[0x400:0x403]), b"\x0f\x1f\x00")
            self.assertEqual(bytes(img.data[0x403:0x407]), b"\x41\x0f\x1f\x00")
            # Candidate inside CALL rel32 displacement is untouched
            self.assertEqual(bytes(img.data[0x408:0x40A]), b"\x0f\x0d")

    def test_none_mode_skips_completely(self):
        spec = load_popf(ROOT / "patches" / "winload" / "prefetchw.popf")
        with self._image() as img:
            before = bytes(img.data)
            res = apply_popf_to_image(img, spec, options={"prefetchw": "none"})
            self.assertFalse(res.failed)
            self.assertEqual(res.patched_count, 0)
            self.assertEqual(bytes(img.data), before)


class TestCx16AndRuntimeTable(unittest.TestCase):
    def test_runtime_patch_table_binary_layout(self):
        tbl = legacy_native.RuntimePatchTable()
        tbl.add_write(legacy_native.MISSING_CX16, 0x1234, b"\x90\x90\x90")
        tbl.add_prefetchw_rvas(legacy_native.MISSING_PREFETCHW, [0x2000, 0x1000])
        raw = tbl.serialize(0x5000)

        active_mask, self_rva = struct.unpack_from("<II", raw, 0)
        self.assertEqual(
            active_mask, legacy_native.MISSING_CX16 | legacy_native.MISSING_PREFETCHW
        )
        self.assertEqual(self_rva, 0x5000)

        # Record 1: RAW_WRITE
        mask1, op1, ln1, rva1 = struct.unpack_from("<HBBI", raw, 8)
        self.assertEqual((mask1, op1, ln1, rva1), (legacy_native.MISSING_CX16, 0, 3, 0x1234))
        self.assertEqual(raw[16:19], b"\x90\x90\x90")

        # Record 2: PREFETCHW_LIST (sorted RVAs)
        mask2, op2, _pad, cnt2, _pad2 = struct.unpack_from("<HBBHH", raw, 19)
        self.assertEqual((mask2, op2, cnt2), (legacy_native.MISSING_PREFETCHW, 2, 2))
        rvas = struct.unpack_from("<II", raw, 27)
        self.assertEqual(rvas, (0x1000, 0x2000))
        # Terminator
        self.assertEqual(struct.unpack_from("<H", raw, 35)[0], 0)

    def test_cx16_form_to_export_handles_displacement_sites_runtime_and_static(self):
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "cx16.popf")
        cx16_rule = next(r for r in spec.rules if r.name == "cx16_emulation")

        # 0x1000: lock cmpxchg16b [r8+0x10]  (F0 49 0F C7 48 10) -> form "r8d10" -> export "r8_10"
        # 0x1006: lock cmpxchg16b [rdi+0x20] (F0 48 0F C7 4F 20) -> form "rdi20" -> export "rdi_20"
        # 0x1010: KiInvalidOpcodeFault prologue (48 83 EC 08 55 C3)
        text = (
            bytes.fromhex("f0490fc74810")
            + bytes.fromhex("f0480fc74f20")
            + b"\x90\x90\x90\x90"
            + bytes.fromhex("4883ec0855c3")
        )
        data_sec = (b".data", b"\x00" * 0x100, 0xC0000040)

        # Runtime CPUID-gated mode (default): sites stay intact on disk, dispatcher handles them
        with PEImage(
            _make_x64_pe(text, text_vsize=len(text), extra_sections=[data_sec]),
            fast_load=True,
        ) as img:
            orig_ep = img.entrypoint_rva()
            status, msg = legacy_cpu.patch_cx16_emulation(
                img,
                {"KiInvalidOpcodeFault": 0x1010},
                cx16_rule.params,
                {"runtime_cpuid": True},
            )
            self.assertEqual(status, "patched")
            self.assertIn("redirected 2 lock cmpxchg16b site(s), skipped 0", msg)
            self.assertIn("runtime CPUID dispatcher", msg)
            self.assertNotEqual(img.entrypoint_rva(), orig_ep)
            # Original lock cmpxchg16b stays untouched on disk for supported CPUs
            self.assertEqual(bytes(img.data[0x400:0x406]), bytes.fromhex("f0490fc74810"))

        # Static mode: both displacement forms rewritten to E8 rel32 + 90
        with PEImage(
            _make_x64_pe(text, text_vsize=len(text), extra_sections=[data_sec]),
            fast_load=True,
        ) as img:
            status, msg = legacy_cpu.patch_cx16_emulation(
                img,
                {"KiInvalidOpcodeFault": 0x1010},
                cx16_rule.params,
                {"runtime_cpuid": False},
            )
            self.assertEqual(status, "patched")
            self.assertIn("redirected 2 lock cmpxchg16b site(s), skipped 0", msg)
            self.assertEqual(img.data[0x400], 0xE8)
            self.assertEqual(img.data[0x405], 0x90)
            self.assertEqual(img.data[0x406], 0xE8)
            self.assertEqual(img.data[0x40B], 0x90)
            self.assertEqual(img.data[0x410], 0xE9)

    def test_cx16_magic_is_idempotent(self):
        text = legacy_cpu.CX16_MAGIC + b"\x90" * 0x100
        with PEImage(_make_x64_pe(text), fast_load=True) as img:
            status, _ = legacy_cpu.patch_cx16_emulation(img, {}, {}, {})
            self.assertEqual(status, "already_patched")

    def test_legacy_24h2_without_svm_sig_defers_workarounds_to_runtime_table(self):
        """Regression test for cet_sig UnboundLocalError + runtime CPUID gating."""
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")

        # 0x1000: popcnt rax, rcx (F3 48 0F B8 C1) + lock cmpxchg16b [r8+0x10] (F0 49 0F C7 48 10)
        # 0x1010: KiInvalidOpcodeFault prologue (48 83 EC 08 55 C3)
        # 0x1020: HalpHpetDiscover NVIDIA 0x10DE compare (81 FB DE 10 00 00)
        text = (
            bytes.fromhex("f3480fb8c1")
            + bytes.fromhex("f0490fc74810")
            + b"\x90\x90\x90\x90\x90"
            + bytes.fromhex("4883ec0855c3")
            + b"\x90" * 10
            + bytes.fromhex("81fbde100000")
        )
        # PAGELK with NO AMD SVM signature, only early CET wrmsr sequence
        pagelk_bytes = bytes.fromhex("b9a20600000f30f30f01e8f3410f0128f30f01ea")
        # .rdata with SSE4.2 mandatory (0x0D) entry
        rdata_bytes = bytes.fromhex("010000000000000000001000020000000d00000000000000")
        data_bytes = b"\x00" * 0x100

        pe_bytes = _make_x64_pe(
            text,
            text_vsize=len(text),
            text_raw_size=0x400,
            extra_sections=[
                (b"PAGELK", pagelk_bytes, 0x60000020),
                (b".rdata", rdata_bytes, 0x40000040),
                (b".data", data_bytes, 0xC0000040),
            ],
        )
        with PEImage(pe_bytes, fast_load=True) as img:
            orig_ep = img.entrypoint_rva()
            status, msg = legacy_cpu.apply_legacy_24h2_op(
                img,
                rule.params,
                {
                    "handler_rva": 0x1010,
                    "timer": "hpet",
                    "prefetchw": "none",
                    "use_symbols": False,
                    "runtime_cpuid": True,
                },
            )
            self.assertEqual(status, "patched", msg)
            self.assertIn("Runtime CPUID dispatcher", msg)
            self.assertIn("Early CET wrmsr 0x6A2 bypass", msg)
            self.assertNotEqual(img.entrypoint_rva(), orig_ep)
            # POPCNT and CX16 remain native on disk (deferred to runtime CPUID dispatcher)
            self.assertEqual(bytes(img.data[0x400:0x405]), bytes.fromhex("f3480fb8c1"))
            self.assertEqual(bytes(img.data[0x405:0x40B]), bytes.fromhex("f0490fc74810"))
            # HPET 0x10DE un-blacklisted statically (safe on all CPUs)
            self.assertEqual(bytes(img.data[0x420:0x426]), bytes.fromhex("81fb00000000"))
            # .rdata SSE4.2 entry flipped 0x0D -> 0x0C statically
            self.assertIn(
                bytes.fromhex("010000000000000000001000020000000c00000000000000"),
                img.data,
            )

    def test_27h2_sse_cave_two_pass_sizing_never_overflows(self):
        """Regression test for Build 29728 27H2 SSE cave overflow when thunks exceed 32B."""
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        from src.core.pattern import parse_byte_block

        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        # 20 PBLENDVB xmm15, [rsp+0x100], xmm0 (each thunk is ~49 bytes, > old 32B estimate)
        pblendvb_mem = bytes.fromhex("66440f3810bc2400010000")
        text = pblendvb_mem * 20 + b"\xc3"
        pe_bytes = _make_x64_pe(text, text_vsize=len(text), text_raw_size=0x400)
        pe = legacy_native.PEImage(pe_bytes)
        rt = legacy_native.RuntimePatchTable()
        notes = legacy_native.patch_ssse3_sse41(
            pe, need_ssse3=True, need_sse41=True, runtime_table=rt
        )
        self.assertTrue(any("PBLENDVB=20" in n for n in notes), notes)
        self.assertEqual(rt.write_count, 20)
        self.assertEqual(rt.active_mask, legacy_native.MISSING_SSE41)

    def test_24h2_gates_ssse3_sites_and_ud_hook_for_k10(self):
        """Regression test for 0x154 on Phenom II: PSHUFB in 24H2 RtlLz4Decompress."""
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")

        # 0x1000: popcnt rax, rcx (marks image as 24H2+)
        # 0x1010: KiInvalidOpcodeFault prologue
        # 0x1020: pshufb xmm0, [r9+rax*8+0x367F0] (exact faulting instruction)
        pshufb = bytes.fromhex("66410f380084c1f0670300")
        text = (
            bytes.fromhex("f3480fb8c1").ljust(0x10, b"\x90")
            + bytes.fromhex("4883ec0855c3").ljust(0x10, b"\x90")
            + pshufb
            + b"\xc3"
        )
        pe_bytes = _make_x64_pe(
            text,
            text_vsize=len(text),
            extra_sections=[(b".data", b"\x00" * 0x100, 0xC0000040)],
        )
        with PEImage(pe_bytes, fast_load=True) as img:
            status, msg = legacy_cpu.apply_legacy_24h2_op(
                img,
                rule.params,
                {
                    "handler_rva": 0x1010,
                    "timer": "none",
                    "prefetchw": "none",
                    "use_symbols": False,
                    "runtime_cpuid": True,
                },
            )
            self.assertEqual(status, "patched", msg)
            self.assertIn("PSHUFB=1", msg)
            self.assertIn("#UD ext", msg)
            # Native on disk; redirected at boot only when SSSE3 is missing
            self.assertEqual(bytes(img.data[0x420 : 0x420 + len(pshufb)]), pshufb)

            def record_mask(rva: int, length: int, opcode: int) -> int:
                tail = struct.pack("<BBI", 0, length, rva) + bytes([opcode])
                pos = bytes(img.data).find(tail)
                self.assertGreater(pos, 0, f"no runtime record for 0x{rva:X}")
                return struct.unpack_from("<H", img.data, pos - 2)[0]

            self.assertEqual(
                record_mask(0x1020, len(pshufb), 0xE8), legacy_native.MISSING_SSSE3
            )
            hook_mask = record_mask(0x1010, 5, 0xE9)
            for bit in (
                legacy_native.MISSING_SSSE3,
                legacy_native.MISSING_SSE41,
                legacy_native.MISSING_SSE42,
            ):
                self.assertTrue(hook_mask & bit)

    def test_sse_thunks_never_modify_rflags(self):
        """PSHUFB/PALIGNR/PMADDUBSW/PBLENDVB/PEXTRD/PINSRB must leave RFLAGS intact."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        sites = [
            bytes.fromhex(h)
            for h in (
                "660f3800c1",  # pshufb xmm0, xmm1
                "660f3804c1",  # pmaddubsw xmm0, xmm1
                "660f3a0fc104",  # palignr xmm0, xmm1, 4
                "660f3810ca",  # pblendvb xmm1, xmm2, xmm0
                "660f3a16c001",  # pextrd eax, xmm0, 1
                "660f3a20c003",  # pinsrb xmm0, eax, 3
            )
        ]
        text = b"".join(sites) + b"\xc3"
        pe = legacy_native.PEImage(_make_x64_pe(text, text_vsize=len(text)))
        rt = legacy_native.RuntimePatchTable()
        legacy_native.patch_ssse3_sse41(pe, True, True, runtime_table=rt)
        self.assertEqual(rt.write_count, len(sites))

        md = Cs(CS_ARCH_X86, CS_MODE_64)
        for _mask, rva, patch in rt._raw_writes:
            thunk = rva + 5 + struct.unpack_from("<i", patch, 1)[0]
            off = pe.rva_to_off(thunk)
            mnems = []
            for insn in md.disasm(bytes(pe.data[off : off + 0x80]), thunk):
                mnems.append(insn.mnemonic)
                if insn.mnemonic == "ret":
                    break
            self.assertEqual(mnems[-1], "ret")
            # Cores called from thunks save/restore RFLAGS themselves (PUSHFQ/POPFQ)
            self.assertLessEqual(
                set(mnems),
                {"lea", "movdqu", "mov", "call", "ret"}
                | {"pxor", "pcmpgtb", "pandn", "movdqa"},  # inline SSE2 PBLENDVB
                f"site 0x{rva:X}",
            )

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_sse_thunks_execute_correctly(self):
        """Run the inline thunks and compare them with a Python model of each instruction.

        Regression test for the PBLENDVB core overwriting its own return address.
        """
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        def pmaddubsw(_mask: bytes, dst: bytes, src: bytes) -> bytes:
            signed = struct.unpack("16b", src)
            sums = (
                dst[i] * signed[i] + dst[i + 1] * signed[i + 1] for i in range(0, 16, 2)
            )
            return struct.pack("<8h", *(max(-32768, min(32767, s)) for s in sums))

        # Sites are `op xmm1, xmm2` unless noted (implicit PBLENDVB mask in xmm0)
        cases = {
            "pshufb": (
                "660f3800ca",
                lambda _m, d, s: bytes(0 if x & 0x80 else d[x & 15] for x in s),
            ),
            "pmaddubsw": ("660f3804ca", pmaddubsw),
            "palignr": ("660f3a0fca05", lambda _m, d, s: (s + d)[5:21]),
            "pblendvb": (
                "660f3810ca",
                lambda m, d, s: bytes(b if k & 0x80 else a for k, a, b in zip(m, d, s)),
            ),
            # pblendvb xmm0, [rcx+0x20]; movdqa xmm1, xmm0 (mask register is also dst)
            "pblendvb xmm0, m128": (
                "660f38104120660f6fc8",
                lambda m, _d, s: bytes(b if k & 0x80 else k for k, b in zip(m, s)),
            ),
            "pblendvb xmm1, xmm0": (
                "660f3810c8",
                lambda m, d, _s: bytes(k if k & 0x80 else a for k, a in zip(m, d)),
            ),
            "pblendvb xmm0, xmm2": (
                "660f3810c2660f6fc8",
                lambda m, _d, s: bytes(b if k & 0x80 else k for k, b in zip(m, s)),
            ),
            "pblendvb xmm1, xmm1": ("660f3810c9", lambda _m, d, _s: d),
            "ptest": ("660f3817ca", lambda _m, d, _s: d),
            "ptest xmm1, xmm1": ("660f3817c9", lambda _m, d, _s: d),
        }
        # rcx -> [xmm0, xmm1, xmm2, out xmm1, rflags before, rflags after]
        head = bytes.fromhex(
            "f30f6f01f30f6f4910f30f6f5120"  # movdqu xmm0..xmm2, [rcx + 0/0x10/0x20]
            "33c083f801"  # xor eax, eax; cmp eax, 1 (sets CF and SF)
            "9c5848894140"  # pushfq; pop rax; mov [rcx+0x40], rax
        )
        tail = bytes.fromhex(
            "9c5848894148"  # pushfq; pop rax; mov [rcx+0x48], rax
            "f30f7f4930c3"  # movdqu [rcx+0x30], xmm1; ret
        )

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        rng = random.Random(1)
        flag_mask = 0x8D5

        for name, (site, model) in cases.items():
            with self.subTest(name):
                text = head + bytes.fromhex(site) + tail
                pe = legacy_native.PEImage(_make_x64_pe(text, text_vsize=len(text)))
                legacy_native.patch_ssse3_sse41(pe, True, True)
                site_off = pe.rva_to_off(0x1000 + len(head))
                self.assertEqual(pe.data[site_off], 0xE8)  # never runs the real opcode

                mem = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
                self.assertTrue(mem)
                self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)
                for s in pe.sections:
                    raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
                    ctypes.memmove(mem + s["rva"], raw, len(raw))
                run = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + 0x1000)

                buf = ctypes.create_string_buffer(0x50)
                for n in range(200):
                    mask, dst, src = (rng.randbytes(16) for _ in range(3))
                    if n % 16 == 3:
                        dst = bytes(16)
                    if n % 4 == 0:
                        src = bytes(16)
                    elif n % 4 == 1:
                        src = dst
                    ctypes.memmove(buf, mask + dst + src, 48)
                    run(ctypes.addressof(buf))
                    self.assertEqual(buf.raw[0x30:0x40], model(mask, dst, src))
                    before, after = struct.unpack_from("<QQ", buf.raw, 0x40)
                    if name == "ptest":
                        zf = not any(a & b for a, b in zip(dst, src))
                        cf = not any(~a & b for a, b in zip(dst, src))
                        self.assertEqual(after & flag_mask, zf << 6 | cf)
                    elif name == "ptest xmm1, xmm1":
                        # PF (0x04) is documented as unreliable for this form
                        self.assertEqual(after & 0x8C1, (not any(dst)) << 6 | 1)
                    else:
                        self.assertEqual(after & flag_mask, before & flag_mask)

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_fixed_selector_pshufb_thunks(self):
        """SSE2 PSHUFB thunks must match PSHUFB, even if the selector guess is wrong."""
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        rng = random.Random(2)

        def rip(op: str, at: int) -> bytes:
            """`op [rip+disp32]` located at text offset `at`, pointing at .rdata."""
            b = bytes.fromhex(op)
            return b + struct.pack("<i", 0x1000 - (at + len(b) + 4))

        flags_in = bytes.fromhex("33c083f801")  # xor eax, eax; cmp eax, 1
        # pushfq; pop rax; mov [rcx+0x20], rax; movdqu [rcx+0x10], xmm1; ret
        tail = bytes.fromhex("9c5848894120f30f7f4910c3")

        for selector in legacy_native.FIXED_PSHUFB:
            for form in ("rip constant", "register", "register, wrong guess"):
                with self.subTest(selector=selector.hex(), form=form):
                    text = bytearray(bytes.fromhex("f30f6f09") + flags_in)
                    if form == "rip constant":
                        site = len(text)
                        text += rip("660f38000d", site)  # pshufb xmm1, [rip+sel]
                    else:
                        text += rip("660f6f15", len(text))  # movdqa xmm2, [rip+sel]
                        if form != "register":
                            text += bytes.fromhex("f30f6f5130")  # movdqu xmm2, [rcx+0x30]
                        site = len(text)
                        text += bytes.fromhex("660f3800ca")  # pshufb xmm1, xmm2
                    text += tail
                    pe = legacy_native.PEImage(
                        _make_x64_pe(
                            bytes(text),
                            text_vsize=len(text),
                            # RVA 0x2000: initialized data, read-only, non-paged
                            extra_sections=[(b".rdata", selector, 0x48000040)],
                        )
                    )
                    notes = legacy_native.patch_ssse3_sse41(pe, True, True)
                    self.assertTrue(any("fixed-pattern PSHUFB=1" in n for n in notes))
                    self.assertEqual(pe.data[pe.rva_to_off(0x1000 + site)], 0xE8)

                    mem = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
                    self.assertTrue(mem)
                    self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)
                    for s in pe.sections:
                        raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
                        ctypes.memmove(mem + s["rva"], raw, len(raw))
                    run = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + 0x1000)

                    buf = ctypes.create_string_buffer(0x40)
                    for _ in range(50):
                        dst, other = rng.randbytes(16), rng.randbytes(16)
                        ctypes.memmove(buf, dst + bytes(32) + other, 0x40)
                        run(ctypes.addressof(buf))
                        sel = other if form == "register, wrong guess" else selector
                        want = bytes(0 if x & 0x80 else dst[x & 15] for x in sel)
                        self.assertEqual(buf.raw[0x10:0x20], want)
                        after = struct.unpack_from("<Q", buf.raw, 0x20)[0]
                        self.assertEqual(after & 0x8D5, 0x95)  # CF, PF, AF, SF

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_lz4_repeat_pshufb_thunk(self):
        """The LZ4 thunk must match PSHUFB for every row and for addresses outside the table."""
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        # movdqu xmm1, [rcx]; mov rdx, [rcx+0x20]; mov rax, [rcx+0x28]
        # xor r8d, r8d; cmp r8d, 1; pshufb xmm1, [rdx+rax*8+0x2000]
        # pushfq; pop r8; mov [rcx+0x30], r8; movdqu [rcx+0x10], xmm1; ret
        text = bytes.fromhex(
            "f30f6f09488b5120488b41284533c04183f801"
            "660f38008cc200200000"
            "9c41584c894130f30f7f4910c3"
        )
        rdata = legacy_native.REPEAT_TABLE + bytes(range(15, -1, -1)) * 2
        pe = legacy_native.PEImage(
            _make_x64_pe(
                text,
                text_vsize=len(text),
                extra_sections=[(b".rdata", rdata, 0x48000040)],
            )
        )
        notes = legacy_native.patch_ssse3_sse41(pe, True, True)
        self.assertTrue(any("LZ4 PSHUFB=1" in n for n in notes))
        self.assertEqual(pe.data[pe.rva_to_off(0x1000 + 19)], 0xE8)

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        mem = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
        self.assertTrue(mem)
        self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)
        for s in pe.sections:
            raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
            ctypes.memmove(mem + s["rva"], raw, len(raw))
        run = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + 0x1000)

        rng = random.Random(3)
        buf = ctypes.create_string_buffer(0x40)
        for row in range(18):  # rows 16-17 lie past the table: generic fallback
            sel = rdata[row * 16 : row * 16 + 16]
            for _ in range(20):
                dst = rng.randbytes(16)
                ctypes.memmove(buf, dst + bytes(16) + struct.pack("<QQ", mem, row * 2), 48)
                run(ctypes.addressof(buf))
                want = bytes(0 if x & 0x80 else dst[x & 15] for x in sel)
                self.assertEqual(buf.raw[0x10:0x20], want, f"row {row}")
                after = struct.unpack_from("<Q", buf.raw, 0x30)[0]
                self.assertEqual(after & 0x8D5, 0x95)  # CF, PF, AF, SF

    def test_cx16_user_pte_guard_wires_mi_get_pte_address(self):
        """Regression test for 0x0A (IRQL=0xFF) user-mode CX16 transition PTE guard."""
        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        from src.core.pattern import parse_byte_block

        shim = parse_byte_block(rule.params["shim_payload"])
        ud24 = parse_byte_block(rule.params["ud24_payload"])
        self.assertEqual(len(shim), 288)
        self.assertIn(b"\x55\x44\x33\x22", ud24)

        # 0x1000: popcnt rax, rcx (marks image as 24H2+)
        # 0x1010: KiInvalidOpcodeFault prologue (48 83 EC 08 55 C3)
        # 0x1020: standalone MiGetPteAddress
        mi_get_pte = bytes.fromhex(
            "48c1e90948b8f8ffffff7f0000004823c848b80000000080f6ffff4803c1c3"
        )
        text = (
            bytes.fromhex("f3480fb8c1").ljust(0x10, b"\x90")
            + bytes.fromhex("4883ec0855c3").ljust(0x10, b"\x90")
            + mi_get_pte
        )
        pe_bytes = _make_x64_pe(
            text,
            text_vsize=len(text),
            text_raw_size=0x400,
            extra_sections=[(b".data", b"\x00" * 0x100, 0xC0000040)],
        )
        with PEImage(pe_bytes, fast_load=True) as img:
            status, msg = legacy_cpu.apply_legacy_24h2_op(
                img,
                rule.params,
                {
                    "handler_rva": 0x1010,
                    "timer": "none",
                    "prefetchw": "none",
                    "use_symbols": False,
                    "runtime_cpuid": False,
                },
            )
            self.assertEqual(status, "patched", msg)
            self.assertIn("CX16 user PTE guard -> MiGetPteAddress @ RVA 0x00001020", msg)
            self.assertNotIn(b"\x55\x44\x33\x22", img.data)
            self.assertNotIn(b"\x44\x33\x22\x11", img.data)
            self.assertNotIn(b"\x88\x77\x66\x55", img.data)

    def test_ud_handlers_clear_rf_arm_tf_and_handle_lahf_prefixes(self):
        """Verify all four #UD handlers consume RF, arm TF before IRETQ, and bound 66/67 LAHF prefixes."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from src.core.pattern import parse_byte_block

        spec_cx16 = load_popf(ROOT / "patches" / "ntoskrnl" / "cx16.popf")
        rule_cx16 = next(r for r in spec_cx16.rules if r.name == "cx16_emulation")
        spec_24 = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule_24 = next(r for r in spec_24.rules if r.name == "legacy_24h2")

        blobs = {
            "cx16_tramp": parse_byte_block(rule_cx16.params["tramp_payload"]),
            "lahf_stub": parse_byte_block(rule_cx16.params["lahf_payload"]),
            "ud24": parse_byte_block(rule_24.params["ud24_payload"]),
            "ud_sse_ext": parse_byte_block(rule_24.params["ud_sse_ext_payload"]),
        }
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        for name, blob in blobs.items():
            insns = list(md.disasm(blob, 0))
            mnems = [i.mnemonic for i in insns]
            text = "\n".join(f"{i.mnemonic} {i.op_str}" for i in insns)
            self.assertIn(
                "0xfffeffff",
                text,
                f"{name} missing RF (~0x10000) clear on success exit",
            )
            # pushfq; or qword ptr [rsp], 0x100; popfq; iretq
            found_tf_iret = any(
                mnems[i : i + 4] == ["pushfq", "or", "popfq", "iretq"]
                and "0x100" in insns[i + 1].op_str
                for i in range(len(mnems) - 3)
            )
            self.assertTrue(
                found_tf_iret, f"{name} missing live TF arm immediately before iretq"
            )
            if name in ("cx16_tramp", "ud24"):
                self.assertIn("0x66", text, f"{name} missing 0x66 LAHF prefix check")
                self.assertIn("0x67", text, f"{name} missing 0x67 LAHF prefix check")


if __name__ == "__main__":
    unittest.main()
