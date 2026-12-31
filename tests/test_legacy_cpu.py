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
                | {"pxor", "pcmpgtb", "pandn", "movdqa"}  # inline SSE2 PBLENDVB
                | {"psrldq", "pslldq", "por"}  # inline SSE2 PALIGNR
                | {"pshufd", "movd", "movq"},  # inline SSE2 PEXTRD/Q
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
            "palignr imm=0": ("660f3a0fca00", lambda _m, d, s: (s + d)[0:16]),
            "palignr imm=0 m128": ("660f3a0f492000", lambda _m, d, s: (s + d)[0:16]),
            "palignr imm=5": ("660f3a0fca05", lambda _m, d, s: (s + d)[5:21]),
            "palignr imm=5 alias": ("660f3a0fc905", lambda _m, d, _s: (d + d)[5:21]),
            "palignr imm=5 m128": ("660f3a0f492005", lambda _m, d, s: (s + d)[5:21]),
            "palignr imm=16": ("660f3a0fca10", lambda _m, d, _s: d),
            "palignr imm=20": (
                "660f3a0fca14",
                lambda _m, d, s: (s + d + bytes(16))[20:36],
            ),
            "palignr imm=32": ("660f3a0fca20", lambda _m, _d, _s: bytes(16)),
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
                        # PF (0x04) is set on even-parity masks (~50% of inputs) and AF (0x10)
                        # is architecturally undefined by xor; ZF, CF, OF, SF are exact.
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

        # Misaligned offsets inside [table, table+255] must reject the fast path and fall back
        for byte_off in (1, 8, 17, 24, 248):
            sel = rdata[byte_off : byte_off + 16]
            for _ in range(10):
                dst = rng.randbytes(16)
                # addr = (mem + byte_off) + 0*8 + 0x2000 = mem + 0x2000 + byte_off
                ctypes.memmove(
                    buf, dst + bytes(16) + struct.pack("<QQ", mem + byte_off, 0), 48
                )
                run(ctypes.addressof(buf))
                want = bytes(0 if x & 0x80 else dst[x & 15] for x in sel)
                self.assertEqual(
                    buf.raw[0x10:0x20], want, f"misaligned offset {byte_off}"
                )
                after = struct.unpack_from("<Q", buf.raw, 0x30)[0]
                self.assertEqual(after & 0x8D5, 0x95)

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_pextrd_pextrq_thunks_execute_correctly(self):
        """Register-only SSE2 PEXTRD/PEXTRQ thunks must match hardware and preserve RFLAGS."""
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        legacy_native.set_runtime_blobs(b"\x90", b"\x90", b"\x90", sse_cores, b"\x90")

        # rcx -> [xmm_in (16B), out_gpr (8B), rflags_after (8B)]
        # Pre-fill rdx/r8 with 0xAAAAAAAAAAAAAAAA to verify 32-bit zero-extension on PEXTRD
        cases = [
            # pextrd edx, xmm1, lane (66 0F 3A 16 CA <lane>)
            ("pextrd lane 0", "660f3a16ca00", False, 0, False),
            ("pextrd lane 1", "660f3a16ca01", False, 1, False),
            ("pextrd lane 2", "660f3a16ca02", False, 2, False),
            ("pextrd lane 3", "660f3a16ca03", False, 3, False),
            # pextrd r8d, xmm9, 3 (66 45 0F 3A 16 C8 03)
            ("pextrd high regs", "66450f3a16c803", False, 3, True),
            # pextrq rdx, xmm1, lane (66 48 0F 3A 16 CA <lane>)
            ("pextrq lane 0", "66480f3a16ca00", True, 0, False),
            ("pextrq lane 1", "66480f3a16ca01", True, 1, False),
            # pextrq r8, xmm9, 1 (66 4D 0F 3A 16 C8 01)
            ("pextrq high regs", "664d0f3a16c801", True, 1, True),
        ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        rng = random.Random(4)

        for name, insn_hex, is_q, lane, high_regs in cases:
            with self.subTest(name):
                if high_regs:
                    # movdqu xmm9, [rcx]; mov r8, -1; xor eax, eax; cmp eax, 1; <insn>;
                    # pushfq; pop rax; mov [rcx+0x18], rax; mov [rcx+0x10], r8; ret
                    head = bytes.fromhex(
                        "f3440f6f0949c7c0ffffffff33c083f801"
                    )
                    tail = bytes.fromhex("9c58488941184c894110c3")
                else:
                    head = bytes.fromhex(
                        "f30f6f0948c7c2ffffffff33c083f801"
                    )
                    tail = bytes.fromhex("9c584889411848895110c3")
                text = head + bytes.fromhex(insn_hex) + tail
                pe = legacy_native.PEImage(_make_x64_pe(text, text_vsize=len(text)))
                legacy_native.patch_ssse3_sse41(pe, False, True)
                self.assertEqual(pe.data[pe.rva_to_off(0x1000 + len(head))], 0xE8)

                mem = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
                self.assertTrue(mem)
                self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)
                for s in pe.sections:
                    raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
                    ctypes.memmove(mem + s["rva"], raw, len(raw))
                run = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + 0x1000)

                buf = ctypes.create_string_buffer(0x20)
                for _ in range(40):
                    vec = rng.randbytes(16)
                    ctypes.memmove(buf, vec, 16)
                    run(ctypes.addressof(buf))
                    got, rflags = struct.unpack_from("<QQ", buf.raw, 0x10)
                    want = (
                        struct.unpack_from("<Q", vec, lane * 8)[0]
                        if is_q
                        else struct.unpack_from("<I", vec, lane * 4)[0]
                    )
                    self.assertEqual(got, want)
                    self.assertEqual(rflags & 0x8D5, 0x95)  # CF, PF, AF, SF

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_popcnt_reg_thunks_execute_correctly(self):
        """Register-passed POPCNT thunks must match bit_count, flags, and preserve other GPRs."""
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        shim = parse_byte_block(rule.params["shim_payload"])
        ud24 = parse_byte_block(rule.params["ud24_payload"])
        popcnt_core = parse_byte_block(rule.params["popcnt_core_payload"])
        sse_cores = parse_byte_block(rule.params["sse_cores_payload"])
        ud_sse_ext = parse_byte_block(rule.params["ud_sse_ext_payload"])
        legacy_native.set_runtime_blobs(shim, ud24, popcnt_core, sse_cores, ud_sse_ext)

        # Wrapper ABI: void run(uint64_t *io)
        # io[0] = input x; io[1] = output count; io[2] = output RFLAGS; io[3] = preserved canary
        cases = [
            # popcnt rax, rax (direct call to popcnt_core)
            (
                "popcnt rax, rax",
                "488b01",  # mov rax, [rcx]
                "f3480fb8c0",  # popcnt rax, rax
                "9c5a488941084889511048c7411877777777c3",
            ),
            # popcnt rax, rdx (tail-jump thunk)
            (
                "popcnt rax, rdx",
                "488b1148b84433221100000000",  # mov rdx, [rcx]; mov rax, canary
                "f3480fb8c2",  # popcnt rax, rdx
                "9c4158488941084c89411048895118c3",  # check rdx unchanged -> io[3] == x
            ),
            # popcnt rdx, r8 (dst!=rax, src!=rax; verify rax canary preserved)
            (
                "popcnt rdx, r8",
                "4c8b0148b8efcdab8967452301",  # mov r8, [rcx]; mov rax, canary
                "f3490fb8d0",  # popcnt rdx, r8
                "9c4159488951084c89491048894118c3",
            ),
            # popcnt r11, rax (src==rax, dst!=rax; verify rax preserved!)
            (
                "popcnt r11, rax",
                "488b01",  # mov rax, [rcx]
                "f34c0fb8d8",  # popcnt r11, rax
                "9c5a4c8959084889511048894118c3",
            ),
            # popcnt r9, r9 (dst==src, high reg; verify rax preserved)
            (
                "popcnt r9, r9",
                "4c8b0948b8efcdab8967452301",  # mov r9, [rcx]; mov rax, canary
                "f34d0fb8c9",  # popcnt r9, r9
                "9c5a4c8949084889511048894118c3",
            ),
            # popcnt rax, [rsp+0x10] (dst==rax, RSP-relative mem operand)
            (
                "popcnt rax, [rsp+0x10]",
                "4883ec20488b014889442410",  # sub rsp,0x20; mov rax,[rcx]; mov [rsp+0x10],rax
                "f3480fb8442410",  # popcnt rax, [rsp+0x10]
                "9c5a4883c420488941084889511048c7411877777777c3",
            ),
            # popcnt rdx, [rsp+0x10] (dst!=rax, RSP-relative mem operand; rax canary preserved)
            (
                "popcnt rdx, [rsp+0x10]",
                "4883ec20488b01488944241048b8efcdab8967452301",
                "f3480fb8542410",  # popcnt rdx, [rsp+0x10]
                "9c41584883c420488951084c89411048894118c3",
            ),
            # popcnt rdx, [rcx] (general mem operand; rax canary preserved)
            (
                "popcnt rdx, [rcx]",
                "48b8efcdab8967452301",  # mov rax, canary
                "f3480fb811",  # popcnt rdx, [rcx]
                "9c4158488951084c89411048894118c3",
            ),
        ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        rng = random.Random(5)
        vals = [0, 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x5555555555555555]
        vals += [rng.getrandbits(64) for _ in range(50)]

        for name, head_hex, insn_hex, tail_hex in cases:
            with self.subTest(name):
                head = bytes.fromhex(head_hex)
                site = bytes.fromhex(insn_hex)
                tail = bytes.fromhex(tail_hex)
                # Append a dummy KiInvalidOpcodeFault prologue at 0x1080
                code = (head + site + tail).ljust(0x80, b"\x90") + bytes.fromhex(
                    "4883ec0855c3"
                )
                pe = legacy_native.PEImage(
                    _make_x64_pe(
                        code,
                        text_vsize=len(code),
                        extra_sections=[(b".data", b"\x00" * 0x100, 0xC0000040)],
                    )
                )
                pop_sites = legacy_native.scan_ring0_popcnt64(pe)
                self.assertEqual(len(pop_sites), 1)
                legacy_native.patch_24h2_26h2_kernel(
                    pe,
                    pop_sites,
                    timer_mode="none",
                    ud_rva_override=0x1080,
                    cfg={
                        "cx16": False,
                        "lahf": False,
                        "prefetchw": False,
                        "popcnt": True,
                        "ssse3": False,
                        "sse41": False,
                    },
                )
                self.assertEqual(pe.data[pe.rva_to_off(0x1000 + len(head))], 0xE8)

                mem = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
                self.assertTrue(mem)
                self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)
                for s in pe.sections:
                    raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
                    ctypes.memmove(mem + s["rva"], raw, len(raw))
                run = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + 0x1000)

                buf = (ctypes.c_uint64 * 4)()
                for x in vals:
                    buf[0], buf[1], buf[2], buf[3] = x, 0, 0, 0
                    run(ctypes.addressof(buf))
                    self.assertEqual(buf[1], x.bit_count())
                    # Check ZF=(x==0), CF=0, OF=0, SF=0 (mask 0x8C1)
                    self.assertEqual(buf[2] & 0x8C1, (1 if x == 0 else 0) << 6)
                    if name in ("popcnt rax, rdx", "popcnt r11, rax"):
                        self.assertEqual(buf[3], x)
                    elif name in ("popcnt rax, rax", "popcnt rax, [rsp+0x10]"):
                        self.assertEqual(buf[3], 0x77777777)
                    else:
                        self.assertEqual(buf[3], 0x0123456789ABCDEF)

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

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_ud_sse_ext_crc32_lut_and_xmm_dispatch(self):
        """Execute real ud_sse_ext_payload for all CRC32 widths (no-XMM fast path) and PSHUFB."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_24h2.popf")
        rule = next(r for r in spec.rules if r.name == "legacy_24h2")
        raw_ext = bytearray(parse_byte_block(rule.params["ud_sse_ext_payload"]))
        self.assertEqual(raw_ext.count(b"\x88\x77\x66\x55"), 1)

        # Make a Ring 3 testable copy: replace `cli` (FA) -> `nop` and `iretq` (48 CF) -> `ret; nop`.
        # Stop disassembling at the fallback sentinel so the trailing CRC32C table is untouched.
        fb_off = raw_ext.find(b"\x88\x77\x66\x55") + 4
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        iret_count = 0
        for insn in md.disasm(bytes(raw_ext[:fb_off]), 0):
            if insn.mnemonic == "cli":
                raw_ext[insn.address] = 0x90
            elif insn.mnemonic == "iretq":
                self.assertEqual(insn.size, 2)
                raw_ext[insn.address : insn.address + 2] = b"\xc3\x90"
                iret_count += 1
        self.assertEqual(iret_count, 1)

        def crc32c_ref(crc: int, data: bytes) -> int:
            crc &= 0xFFFFFFFF
            for b in data:
                crc ^= b
                for _ in range(8):
                    crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
            return crc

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

        # Layout in mem:
        #   +0x0000: ud_ext_entry (raw_ext)
        #   +0x4000: driver wrapper: void run(void *io, void *insn_buf)
        #   +0x5000: test instruction bytes + landing_pad
        ext_addr = mem
        drv_addr = mem + 0x4000
        insn_addr = mem + 0x5000
        ctypes.memmove(ext_addr, bytes(raw_ext), len(raw_ext))

        # Driver wrapper (Win64 ABI: rcx=io, rdx=insn_buf):
        # Saves callee-saved GPRs, builds synthetic Ring 0 IRET frame (CS=0x10, RF=1, IF=0),
        # loads rax/rdx/rsi/r8/r9/xmm1/xmm2 from io, and jumps to ud_ext_entry.
        drv = bytearray.fromhex(
            "535557564154415541564157"  # push rbx,rbp,rdi,rsi,r12..r15
            "4989cf"  # mov r15, rcx
            "4883ec28"  # sub rsp, 0x28
            "48891424"  # mov [rsp+0x00], rdx (FRAME_RIP)
            "48c744240810000000"  # mov qword ptr [rsp+0x08], 0x10 (Ring 0 CS)
            "48c744241002000100"  # mov qword ptr [rsp+0x10], 0x10002 (RF=1, IF=0)
            "4889642418"  # mov [rsp+0x18], rsp (FRAME_RSP)
            "48c744242018000000"  # mov qword ptr [rsp+0x20], 0x18 (SS)
            "f3410f6f4f30"  # movdqu xmm1, [r15+0x30]
            "f3410f6f5740"  # movdqu xmm2, [r15+0x40]
            "498b07"  # mov rax, [r15+0x00]
            "498b5708"  # mov rdx, [r15+0x08]
            "498b7710"  # mov rsi, [r15+0x10]
            "4d8b4718"  # mov r8,  [r15+0x18]
            "4d8b4f20"  # mov r9,  [r15+0x20]
        )
        drv.extend(b"\xe9" + struct.pack("<i", ext_addr - (drv_addr + len(drv) + 5)))
        ctypes.memmove(drv_addr, bytes(drv), len(drv))

        # Landing pad placed right after each test instruction (where `ret` lands):
        landing = bytes.fromhex(
            "498907"  # mov [r15+0x00], rax
            "4d894718"  # mov [r15+0x18], r8
            "488b4c2408"  # mov rcx, [rsp+0x08] (FRAME_RFLAGS)
            "49894f28"  # mov [r15+0x28], rcx
            "f3410f7f4f30"  # movdqu [r15+0x30], xmm1
            "4883c420"  # add rsp, 0x20
            "415f415e415d415c5e5f5d5bc3"  # pop r15..r12,rsi,rdi,rbp,rbx; ret
        )

        run = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(drv_addr)
        io = ctypes.create_string_buffer(0x50)
        mem_src = ctypes.create_string_buffer(16)
        rng = random.Random(6)

        crc_cases = [
            ("crc32 eax, dl (r8)", "f20f38f0c2", 1, "dl", False),
            ("crc32 eax, dh (high-byte)", "f20f38f0c6", 1, "dh", False),
            ("crc32 eax, sil (REX r8)", "f2400f38f0c6", 1, "sil", False),
            ("crc32 eax, dx (r16)", "66f20f38f1c2", 2, "rdx", False),
            ("crc32 eax, edx (r32)", "f20f38f1c2", 4, "rdx", False),
            ("crc32 rax, rdx (r64)", "f2480f38f1c2", 8, "rdx", False),
            ("crc32 r8, [r9] (m64 high)", "f24d0f38f101", 8, "mem", True),
            ("crc32 eax, [r9] (m8)", "f2410f38f001", 1, "mem", False),
            ("crc32 eax, [r9] (m16)", "66f2410f38f101", 2, "mem", False),
            ("crc32 eax, [r9] (m32)", "f2410f38f101", 4, "mem", False),
        ]

        for name, insn_hex, width, src_kind, dst_r8 in crc_cases:
            with self.subTest(name):
                code = bytes.fromhex(insn_hex) + landing
                ctypes.memmove(insn_addr, code, len(code))
                for _ in range(30):
                    seed = rng.getrandbits(64)  # upper 32 bits nonzero to test zero-ext
                    val = rng.getrandbits(64)
                    sil_val = rng.getrandbits(64)
                    xmm1_in = rng.randbytes(16)
                    xmm2_in = rng.randbytes(16)
                    struct.pack_into("<Q", mem_src, 0, val)
                    struct.pack_into(
                        "<QQQQQQ",
                        io,
                        0,
                        seed,
                        val,
                        sil_val,
                        seed,
                        ctypes.addressof(mem_src),
                        0,
                    )
                    ctypes.memmove(ctypes.addressof(io) + 0x30, xmm1_in + xmm2_in, 32)
                    run(ctypes.addressof(io), insn_addr)

                    if src_kind == "dh":
                        data_bytes = bytes([(val >> 8) & 0xFF])
                    elif src_kind == "sil":
                        data_bytes = bytes([sil_val & 0xFF])
                    else:
                        data_bytes = struct.pack("<Q", val)[:width]
                    want = crc32c_ref(seed, data_bytes)
                    got = struct.unpack_from("<Q", io.raw, 0x18 if dst_r8 else 0x00)[0]
                    rflags_out = struct.unpack_from("<Q", io.raw, 0x28)[0]
                    self.assertEqual(got, want)
                    self.assertEqual(rflags_out, 0x0002)  # RF cleared, other flags untouched
                    self.assertEqual(io.raw[0x30:0x40], xmm1_in)  # XMM preserved untouched

        # Verify XMM path (.L_save_xmm -> .L_map_0f38 -> .L_done) still works for PSHUFB
        with self.subTest("ud_ext pshufb xmm1, xmm2"):
            code = bytes.fromhex("660f3800ca") + landing
            ctypes.memmove(insn_addr, code, len(code))
            for _ in range(30):
                d = rng.randbytes(16)
                s = rng.randbytes(16)
                ctypes.memmove(ctypes.addressof(io) + 0x30, d + s, 32)
                run(ctypes.addressof(io), insn_addr)
                want = bytes(0 if x & 0x80 else d[x & 15] for x in s)
                self.assertEqual(io.raw[0x30:0x40], want)
                self.assertEqual(struct.unpack_from("<Q", io.raw, 0x28)[0], 0x0002)

    @unittest.skipUnless(
        sys.platform == "win32"
        and platform.machine() == "AMD64"
        and sys.maxsize > 2**32,
        "executes x86-64 machine code",
    )
    def test_8254_pit_preserves_live_data_and_executes_discover_and_arm(self):
        """8254 PIT restoration must never clobber live .data globals, must build the
        TIMER_INITIALIZATION_BLOCK on the stack, and must clamp/serialize Arm & Stop."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from src.core.pattern import parse_byte_block

        spec = load_popf(ROOT / "patches" / "ntoskrnl" / "legacy_timer.popf")
        rule = next(r for r in spec.rules if r.name == "timer_patches")
        pit_payload = parse_byte_block(rule.params["pit8254_payload"])
        pit_fixups = list(rule.params["pit8254_fixups"])
        pit_exports = dict(rule.params["pit8254_exports"])
        legacy_native.set_pit8254_blob(pit_payload, pit_fixups, pit_exports)

        # Synthetic .text with HalpHvWatchdog* signatures + a mock HalpTimerRegister
        # Mock HalpTimerRegister(rcx=&block, edx=flags): copies 0x90 bytes to [r15] and edx to [r15+0x90]
        mock_reg = bytes.fromhex(
            "56574889ce4c89ff"  # push rsi; push rdi; mov rsi, rcx; mov rdi, r15
            "b990000000f3a4"  # mov ecx, 0x90; rep movsb
            "41899790000000"  # mov [r15+0x90], edx
            "33c05f5ec3"  # xor eax, eax; pop rdi; pop rsi; ret
        )
        # HalpHvWatchdogDiscover: prologue + cpuid 0x40000003 + caps 0x28020 + call mock_reg
        disc_rva = 0x1000
        reg_rva = 0x1040
        disc_code = bytearray(bytes.fromhex("48895c240855b8030000400fa220800200"))
        disc_code.extend(b"\xe8" + struct.pack("<i", reg_rva - (disc_rva + len(disc_code) + 5)))
        disc_code.append(0xC3)

        init_rva = 0x1080
        stop_rva = 0x10A0
        arm_rva = 0x10C0
        ack_rva = 0x10E0
        text = bytearray(0x140)
        text[0x00 : len(disc_code)] = disc_code
        text[0x40 : 0x40 + len(mock_reg)] = mock_reg
        text[0x80 : 0x80 + 14] = bytes.fromhex("b80200000033d2b9100100400f30")
        text[0xA0 : 0xA0 + 12] = bytes.fromhex("33c0b91001004033d20f30c3")
        text[0xC0 : 0xC0 + 17] = bytes.fromhex("498bd0498bc048c1ea20b9110100400f30")
        text[0xE0 : 0xE0 + 16] = bytes.fromhex("658b0425a4010000488d0440488b44c1")

        # .data with a 0x2200-byte zero region (live zero-initialized globals!)
        orig_data = b"\x00" * 0x2200
        pe_bytes = _make_x64_pe(
            bytes(text),
            text_vsize=len(text),
            extra_sections=[(b".data", orig_data, 0xC0000040)],
        )
        pe = legacy_native.PEImage(pe_bytes)
        notes = legacy_native.apply_timer_patches(pe, "8254")
        self.assertTrue(any("8254 PIT restored" in n for n in notes), notes)
        self.assertIn(legacy_native.TIMER_8254_MAGIC, pe.data)

        # Make sure NONE of the existing 0x2200 bytes in .data were overwritten.
        data_sec = pe.get_section(".data")
        self.assertEqual(
            bytes(pe.data[data_sec["roff"] : data_sec["roff"] + len(orig_data)]),
            orig_data,
        )
        # Spinlock allocated in BSS tail (vsz grew past 0x2200)
        self.assertGreaterEqual(data_sec["vsz"], 0x2210)

        # Check Stop was redirected with JMP (not bare RET)
        self.assertEqual(pe.data[pe.rva_to_off(stop_rva)], 0xE9)
        self.assertEqual(pe.data[pe.rva_to_off(arm_rva)], 0xE9)
        self.assertEqual(pe.data[pe.rva_to_off(disc_rva)], 0xE9)

        # Verify Arm and Stop contain SMP spinlock `xchg` and 64-bit 0xFFFF clamp
        cave_rva = (
            disc_rva
            + 5
            + struct.unpack_from("<i", pe.data, pe.rva_to_off(disc_rva) + 1)[0]
        )
        cave_off = pe.rva_to_off(cave_rva)
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        cave_bytes = bytes(pe.data[cave_off : cave_off + len(pit_payload)])
        arm_insns = list(md.disasm(cave_bytes[pit_exports["arm"] : pit_exports["stop"]], 0))
        arm_text = "\n".join(f"{i.mnemonic} {i.op_str}" for i in arm_insns)
        self.assertIn("xchg", arm_text)
        self.assertIn("0xffff", arm_text)
        self.assertIn("0x34", arm_text)
        self.assertIn("0x30", arm_text)

        stop_insns = list(
            md.disasm(cave_bytes[pit_exports["stop"] : pit_exports["madt_hook"]], 0)
        )
        stop_text = "\n".join(f"{i.mnemonic} {i.op_str}" for i in stop_insns)
        self.assertIn("xchg", stop_text)
        self.assertIn("0x30", stop_text)

        # Execute Discover in Ring 3 to verify exact stack-built TIMER_INITIALIZATION_BLOCK
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        mem = k32.VirtualAlloc(None, 0x20000, 0x3000, 0x40)
        self.assertTrue(mem)
        self.addCleanup(k32.VirtualFree, mem, 0, 0x8000)

        for s in pe.sections:
            raw = bytes(pe.data[s["roff"] : s["roff"] + s["rsz"]])
            ctypes.memmove(mem + s["rva"], raw, len(raw))

        # Wrapper: uint64_t call_disc(void *capture_buf) -> sets r15=rcx and calls disc_rva
        wrap_rva = 0x18000
        wrap = bytearray.fromhex("41574989cf")  # push r15; mov r15, rcx
        wrap.extend(b"\xe8" + struct.pack("<i", disc_rva - (wrap_rva + len(wrap) + 5)))
        wrap.extend(bytes.fromhex("415fc3"))  # pop r15; ret
        ctypes.memmove(mem + wrap_rva, bytes(wrap), len(wrap))

        cap = ctypes.create_string_buffer(0xA0)
        run_disc = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)(mem + wrap_rva)
        status = run_disc(ctypes.addressof(cap))
        self.assertEqual(status, 0)
        ver, sz = struct.unpack_from("<II", cap.raw, 0x00)
        self.assertEqual((ver, sz), (1, 0x90))
        self.assertEqual(struct.unpack_from("<Q", cap.raw, 0x08)[0], mem + init_rva)
        self.assertEqual(struct.unpack_from("<Q", cap.raw, 0x18)[0], mem + ack_rva)
        self.assertEqual(struct.unpack_from("<Q", cap.raw, 0x20)[0], mem + arm_rva)
        self.assertEqual(struct.unpack_from("<Q", cap.raw, 0x28)[0], mem + stop_rva)
        self.assertEqual(struct.unpack_from("<IQ", cap.raw, 0x64), (0x10, 0x1234DE))
        self.assertEqual(struct.unpack_from("<I", cap.raw, 0x74)[0], 0x160)
        self.assertEqual(struct.unpack_from("<I", cap.raw, 0x88)[0], 4)
        self.assertEqual(struct.unpack_from("<I", cap.raw, 0x90)[0], 0)  # Flags == 0

        # Execute Arm for invalid modes (0, 1, 4 -> STATUS_NOT_SUPPORTED) without Ring 0 I/O
        run_arm = ctypes.CFUNCTYPE(
            ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64
        )(mem + arm_rva)
        for bad_mode in (0, 1, 4, 99):
            self.assertEqual(run_arm(0, bad_mode, 0x2000), 0xC00000BB)

        # In the RWX test copy, NOP out `cli` (FA) and `out dx, al` (EE) inside Arm & Stop
        # so we can execute valid modes + 64-bit clamping + spinlock release live
        arm_start = cave_rva + pit_exports["arm"]
        madt_start = cave_rva + pit_exports["madt_hook"]
        patch_copy = bytearray(ctypes.string_at(mem + arm_start, madt_start - arm_start))
        for insn in md.disasm(bytes(patch_copy), 0):
            if insn.mnemonic in ("cli", "out"):
                patch_copy[insn.address : insn.address + insn.size] = b"\x90" * insn.size
        ctypes.memmove(mem + arm_start, bytes(patch_copy), len(patch_copy))

        # Check spinlock at .data BSS tail starts 0 and returns to 0 after Arm & Stop
        lock_rva = legacy_native.align_up(data_sec["rva"] + len(orig_data), 16)
        lock_ptr = ctypes.cast(mem + lock_rva, ctypes.POINTER(ctypes.c_uint32))
        self.assertEqual(lock_ptr[0], 0)
        for mode in (2, 3):
            for ticks in (0, 1, 0x4A9, 0x4890, 0xFFFF, 0x10000, 0x10001, 0x100000005):
                self.assertEqual(run_arm(0, mode, ticks), 0)
                self.assertEqual(lock_ptr[0], 0)
        run_stop = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(mem + stop_rva)
        run_stop(0)
        self.assertEqual(lock_ptr[0], 0)


if __name__ == "__main__":
    unittest.main()
