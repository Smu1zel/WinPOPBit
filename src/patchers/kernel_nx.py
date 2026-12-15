import os
import re
import pefile
from . import register_patcher
from .pe import fix_pe_checksum
from .early_bugcheck import patch_kernel_early_bugcheck_bytes


def patch_kernel_nx_bytes(
    data: bytearray,
    patch_nx: bool = True,
    enable_debug: bool = False,
    restore_early_bugcheck: bool = False,
) -> tuple:
    """
    Applies the NX (No-Execute) requirement bypass patch to a raw 32-bit x86 Windows NT kernel bytearray:

    In KiInitializeProcessor, the kernel verifies that mandatory CPU features are present:
      mov ecx, 0x20013cb6
      and eax, ecx
      cmp eax, ecx
      jne BugCheck  ; 0x5D on BSP, 0x3E on APs

    Bit 29 (0x20000000) corresponds to KF_NX. If the CPU lacks NX/XD support, this check fails.
    Changing the mask from 0x20013CB6 to 0x00013CB6 (B9 B6 3C 01 20 -> B9 B6 3C 01 00) converts
    KF_NX into an optional feature, allowing the system to boot without NX.
    """
    report = {
        "nx_patched": False,
        "debug_loop_patched": False,
        "early_bugcheck_patched": False,
    }

    if patch_nx:
        # Signature:
        #   - Windows 10 1511-22H2: mov ecx, 0x20013cb6; and eax, ecx; cmp eax, ecx
        #   - Windows 10 1507:      mov ecx, 0x200138b6; and eax/esi, ecx; cmp eax/esi, ecx
        #   - Windows 8.0 / 8.1:    mov edx, 0x200138b6; and eax/ecx, edx; cmp eax/ecx, edx
        pattern_0x20 = re.compile(
            rb"(?:\xb9\xb6[\x3c\x38]\x01\x20\x23[\xc1\xf1]\x3b[\xc1\xf1]"
            rb"|\xba\xb6\x38\x01\x20\x23[\xc2\xca]\x3b[\xc2\xca])"
        )
        pattern_0x00 = re.compile(
            rb"(?:\xb9\xb6[\x3c\x38]\x01\x00\x23[\xc1\xf1]\x3b[\xc1\xf1]"
            rb"|\xba\xb6\x38\x01\x00\x23[\xc2\xca]\x3b[\xc2\xca])"
        )

        matches = list(pattern_0x20.finditer(data))
        if matches:
            for m in matches:
                start = m.start()
                orig_val = int.from_bytes(data[start + 1 : start + 5], "little")
                new_val = orig_val & ~0x20000000
                data[start + 4] = 0x00
                print(
                    f"[+] Patched KiInitializeProcessor mandatory feature mask at offset 0x{start:X} "
                    f"(0x{orig_val:08X} -> 0x{new_val:08X})."
                )
            report["nx_patched"] = True
        else:
            already_patched = list(pattern_0x00.finditer(data))
            if already_patched:
                report["nx_patched"] = True
                print(
                    "[*] Notice: KiInitializeProcessor mandatory feature mask is already patched."
                )
            else:
                print(
                    "[-] Warning: Mandatory NX feature check signature (0x20013CB6 / 0x200138B6) not found in binary."
                )

        # 2. MmProtectToPteMask XD Bit 63 Suppression:
        # Windows 10 1703+ hardcodes 0x8000000000000000 into the static table MmProtectToPteMask
        # for all 16 non-executable page protections. On CPUs without NX, bit 63 is an illegal
        # reserved bit in PAE mode. The instant the kernel touches any non-executable page (pools,
        # stacks, shared user data), a #PF (RSVD) fault is triggered.
        # Clearing bit 63 on all 32 entries (256 bytes) stops the kernel from ever setting bit 63.
        # (Windows 10 1507-1607 stores MmProtectToPteMask in ALMOSTRO with bit 63 initially clear.)
        sig_table = bytes.fromhex(
            "0000000000000080000000000000008000000000000000000000000000000000"
        )
        sig_table_clear = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0008000000000000000200000000000000080000000000000002000000000000"
        )
        p_table = data.find(sig_table)
        if p_table != -1:
            cleared_entries = 0
            for i in range(32):
                high_off = p_table + i * 8 + 4
                if data[high_off + 3] & 0x80:
                    data[high_off + 3] &= 0x7F
                    cleared_entries += 1
            report["pte_mask_cleared"] = True
            print(
                f"[+] Cleared bit 63 from {cleared_entries} entries in MmProtectToPteMask at offset 0x{p_table:X}."
            )
        elif data.find(sig_table_clear) != -1:
            report["pte_mask_cleared"] = True
            print(
                "[*] Notice: MmProtectToPteMask already has bit 63 clear on disk (Windows 8.0 - 10 1607 or already patched)."
            )
            # Windows 10 1507-1607 initializes MmProtectToPteMask bit 63 dynamically in INIT via:
            #   mov eax, [ecx*8 + table_va]
            #   or  dword ptr [ecx*8 + table_va+4], 0x80000000
            #   mov [ecx*8 + table_va], eax
            # Zero the 0x80000000 immediate and suppress hardcoded 'or reg, 0x80000000' PTE
            # builders that reference MmProtectToPteMask[2].HighPart (table_va + 0x14).
            prot_loop_pat = re.compile(
                rb"\x8B\x04\xCD(.{4})\x81\x0C\xCD(.{4})\x00\x00\x00([\x80\x00])\x89\x04\xCD(.{4})",
                re.DOTALL,
            )
            pm = prot_loop_pat.search(data)
            if pm and pm.group(1) == pm.group(4):
                tva = int.from_bytes(pm.group(1), "little")
                tva4 = int.from_bytes(pm.group(2), "little")
                if tva4 == tva + 4:
                    imm_byte_off = pm.start(3)
                    if data[imm_byte_off] == 0x80:
                        data[imm_byte_off] = 0x00
                        print(
                            f"[+] Disabled runtime MmProtectToPteMask bit-63 populator at offset 0x{pm.start():X} "
                            f"(table VA 0x{tva:08X})."
                        )
                    else:
                        print(
                            f"[*] Notice: Runtime MmProtectToPteMask bit-63 populator at offset 0x{pm.start():X} is already patched."
                        )
                    va14_bytes = (tva + 0x14).to_bytes(4, "little")
                    va14_or_pat = re.compile(
                        rb"\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80|\x81\x4D.\x00\x00\x00\x80",
                        re.DOTALL,
                    )
                    not_guard_pat = re.compile(rb"\xF7[\xD0-\xD7\x55\x54]")
                    legacy_xd_sites = set()
                    pos = 0
                    while True:
                        idx = data.find(va14_bytes, pos)
                        if idx == -1:
                            break
                        pos = idx + 1
                        ws = max(0, idx - 48)
                        we = min(len(data), idx + 128)
                        for mo in va14_or_pat.finditer(data, ws, we):
                            s_off, e_off = mo.span()
                            if not_guard_pat.search(
                                data, max(0, s_off - 24), min(len(data), e_off + 24)
                            ):
                                legacy_xd_sites.add((s_off, e_off))
                    # Also suppress two legacy 1507-1607 XD sites outside the va14 window:
                    #   - MmCreateProcessAddressSpace self-map PDE (0xC0603018) in PAGE (1507-1607)
                    #   - Prototype/PFN PTE NOT-masked XD write (1507-1607)
                    for extra_pat in (
                        re.compile(
                            rb"\x6A\x1C\x5B\xE9.{4}\x8B[\x44\x4C]\x24.\x23[\xC2\xD1](\x81\xCE\x00\x00\x00\x80)\x89[\x44\x54]\x24.\x23\x74\x24.",
                            re.DOTALL,
                        ),
                        re.compile(
                            rb"\x8B\x46\x08\x25\x00\x04\x00\x00\x83\xC8\x00\x75\x0E\xF7\xD1(\x81\xCA\x00\x00\x00\x80)\xF7\xD7"
                        ),
                    ):
                        me = extra_pat.search(data)
                        if me:
                            legacy_xd_sites.add(me.span(1))
                    if legacy_xd_sites:
                        for s_off, e_off in sorted(legacy_xd_sites):
                            data[s_off:e_off] = b"\x90" * (e_off - s_off)
                        print(
                            f"[+] NOPed out {len(legacy_xd_sites)} legacy MmProtectToPteMask-paired XD bit 63 write(s)."
                        )
        else:
            print(
                "[-] Warning: Unpatched MmProtectToPteMask signature not found in kernel binary (already patched or unsupported build)."
            )

        # 3. Suppress forced XD bit writes in shadow PTE routines (MiWritePteShadow, MiInitializeSharedUserData):
        #    - Inline short-jump form (1703-22H2): 83 C8 00 74 28 81 CA 00 00 00 80
        #    - PGO cold-block / near-jump form (1809-1903, ~90 inlined KVA-shadow PTE sites):
        #        (83 E0 01 | 23 C1 | 23 C7) 83 C8 00 [0..4B] (74 . | 0F 84 .{4}) [0..8B]
        #        (81 [C9/CA] 00 00 00 80 | 0D 00 00 00 80)
        #      Exclude '8B [48-4F] 04' immediately preceding '81 C9'/'0D' so MMPFN.PteAddress
        #      pointer reconstruction is never touched.
        pat_shadow_short = re.compile(rb"\x83\xC8\x00\x74\x28(\x81\xCA\x00\x00\x00\x80)")
        pat_shadow_pgo = re.compile(
            rb"(?:\x83\xE0\x01|\x23[\xC1\xC3\xC7]).{0,4}?\x83\xC8\x00.{0,10}?"
            rb"(?:\x74.|\x75\x05\xEB.|\x0F\x84.{4})"
            rb"(.{0,14}?)(\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80)"
            rb"(?=\xE9|\xEB|\x33\xC0\x8B|\x8B\x44\x24|\x8B\x5D|\x89[\x40-\x7F]\x04\x90|\x8A\x45)",
            re.DOTALL,
        )
        # Also catch INIT shadow PTE write using '0B C7 74 38 ... 0D 00 00 00 80 EB 29' (1809)
        pat_shadow_init_or = re.compile(
            rb"\x0B\xC7\x74\x38.{4,16}(\x0D\x00\x00\x00\x80)\xEB\x29",
            re.DOTALL,
        )
        # Also catch KVA-shadow PTE writes adjacent to fs:[0x124] -> Process+0x80 -> KvaShadow test (1809-22000)
        pat_shadow_kva_pre = re.compile(
            rb"(\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80).{0,2}(?:\xEB.|\xE9.{4})\x64\xA1\x24\x01\x00\x00\x8B\x80\x80\x00\x00\x00\xF7\x80",
            re.DOTALL,
        )
        pat_shadow_kva_post = re.compile(
            rb"\x64\xA1\x24\x01\x00\x00\x8B\x80\x80\x00\x00\x00\xF7\x80.{8}(?:\x74.|\x0F\x84.{4}).{0,16}(\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80)",
            re.DOTALL,
        )
        shadow_patched = 0
        seen_shadow = set()
        for pat_s, grp in (
            (pat_shadow_short, 1),
            (pat_shadow_init_or, 1),
            (pat_shadow_kva_pre, 1),
            (pat_shadow_kva_post, 1),
        ):
            for m in pat_s.finditer(data):
                s_off, e_off = m.span(grp)
                if s_off not in seen_shadow:
                    seen_shadow.add(s_off)
                    data[s_off:e_off] = b"\x90" * (e_off - s_off)
                    shadow_patched += 1
        for m in pat_shadow_pgo.finditer(data):
            mid = m.group(1)
            # Never touch MMPFN.PteAddress loads (mov reg, [reg+4])
            if len(mid) >= 3 and mid[-3] == 0x8B and 0x48 <= mid[-2] <= 0x4F and mid[-1] == 0x04:
                continue
            s_off, e_off = m.span(2)
            if s_off not in seen_shadow:
                seen_shadow.add(s_off)
                data[s_off:e_off] = b"\x90" * (e_off - s_off)
                shadow_patched += 1
        if shadow_patched > 0:
            print(
                f"[+] NOPed out forced XD bit writes in {shadow_patched} shadow PTE routine site(s)."
            )
            report["shadow_xd_patched"] = True

        # 4. Suppress shifted XD bit writes (or edx, 0xFF800000; ...; shld edx, eax, 8):
        # In MiProtectSharedUserPage and other PTE constructors, the compiler sets
        # 0xFF800000 in edx and shifts it left by 8 via 'shld edx, eax, 8' (0xFF800000 << 8 = 0x80000000).
        # Changing 0xFF800000 to 0xFF000000 causes all 8 bits to shift out, leaving bit 31 = 0
        pat_shld_nx = re.compile(
            rb"(\x81\xCA\x00\x00)\x80(\xFF.{0,12}\x0F\xA4\xC2\x08)", re.DOTALL
        )
        shld_matches = list(pat_shld_nx.finditer(data))
        if shld_matches:
            for m in shld_matches:
                # Offset +4 is the 0x80 byte in '81 CA 00 00 80 FF'
                byte_off = m.start() + 4
                data[byte_off] = 0x00
                print(
                    f"[+] Cleared shifted NX bit (0xFF800000 -> 0xFF000000) at offset 0x{byte_off:X}."
                )
            report["shld_nx_patched"] = True

        # 4b. Suppress KUSER_SHARED_DATA (0xFFDF0000 -> PTE 0xC07FEF84) XD bit writes (1507 - 1709):
        #   - 1709:      or edx, 0x80000000 ... mov [0xC07FEF84], edx
        #   - 1703:      mov edi, 0x80000000 ... or edx, edi (0B D7) ... mov [0xC07FEF84], edx
        #   - 1507-1607: mov eax, [..]; or edx, 0x80000000; mov ecx, [..]; not eax; not ecx; ... mov [0xC07FEF84], eax
        kuser_patterns = [
            (
                re.compile(
                    rb"(\x81\xCA\x00\x00\x00\x80)\x66\x89\x9D.{4}.{0,48}\x89\x15\x84\xEF\x7F\xC0",
                    re.DOTALL,
                ),
                "MiProtectSharedUserPage[1709]",
            ),
            (
                re.compile(
                    rb"\x81\xC9\x00\x01\x00\x00\x89\x9D.{4}(\x0B\xD7)\x66\x89\x9D.{4}.{0,48}\x89\x15\x84\xEF\x7F\xC0",
                    re.DOTALL,
                ),
                "MiProtectSharedUserPage[1703]",
            ),
            (
                re.compile(
                    rb"\xA1.{4}(\x81\xCA\x00\x00\x00\x80)\x8B\x0D.{4}\xF7\xD0\xF7\xD1\x23\xC2\x23\xCE.{0,32}\xA3\x84\xEF\x7F\xC0",
                    re.DOTALL,
                ),
                "MiProtectSharedUserPage[1507-1607]",
            ),
        ]
        for pat, desc in kuser_patterns:
            mk = pat.search(data)
            if mk:
                ks, ke = mk.span(1)
                data[ks:ke] = b"\x90" * (ke - ks)
                report["shld_nx_patched"] = True
                print(
                    f"[+] NOPed out KUSER_SHARED_DATA PTE XD bit 63 write ({desc}) at offset 0x{ks:X} ({ke - ks} bytes)."
                )
                break

        # 5. Suppress forced XD bit writes on the PAE recursive self-map PDE (0xC0603018):
        # Windows 10 1507-1903 explicitly sets bit 63 (0x80000000) when writing the recursive
        # self-map PDE at 0xC0603018 (PDE[0x303], which maps 0xC0600000..0xC07FFFFF).
        # On CPUs without NX, setting bit 63 on 0xC0603018 turns every PDE access into an
        # immediate recursive #PF (RSVD) -> #DF double fault.
        selfmap_patterns = [
            # 1709-1903: cmp reg/eax, 0xC0603018; jne +disp8; [optional 0-10B]; or reg/mem, 0x80000000; jmp +disp8
            (
                re.compile(
                    rb"(?:\x81[\xF8-\xFF]|\x3D)\x18\x30\x60\xC0\x75..{0,10}?"
                    rb"(\x81[\xC8-\xCF]\x00\x00\x00\x80|\x81[\x48-\x4F].\x00\x00\x00\x80|\x81\x4C\x24.\x00\x00\x00\x80)\xEB.",
                    re.DOTALL,
                ),
                "SelfMapPdeCmp",
            ),
            # 1507, 1511, 1703, 1709: mov reg, 0xC0603018 ... [0xC060301C] ... or reg2, 0x80000000
            (
                re.compile(
                    rb"[\xB8-\xBF]\x18\x30\x60\xC0.{0,20}\x1C\x30\x60\xC0.{0,8}"
                    rb"(\x81[\xC8-\xCF]\x00\x00\x00\x80)",
                    re.DOTALL,
                ),
                "SelfMapPdeInit",
            ),
            # 1507-1607: cmp [ebp-disp32], 0xC0603018; jne +0x0e; not eax; or edi, 0x80000000; not edx
            (
                re.compile(
                    rb"\x81\xBD.{4}\x18\x30\x60\xC0\x75\x0E\xF7\xD0"
                    rb"(\x81[\xC8-\xCF]\x00\x00\x00\x80)\xF7\xD2",
                    re.DOTALL,
                ),
                "SelfMapPdeLegacy",
            ),
        ]
        selfmap_patched = 0
        seen_selfmap = set()
        for pat, desc in selfmap_patterns:
            for m in pat.finditer(data):
                s_off, e_off = m.span(1)
                if s_off not in seen_selfmap:
                    seen_selfmap.add(s_off)
                    data[s_off:e_off] = b"\x90" * (e_off - s_off)
                    selfmap_patched += 1
                    print(
                        f"[+] NOPed out recursive self-map PDE (0xC0603018) XD bit write ({desc}) at offset 0x{s_off:X} ({e_off - s_off} bytes)."
                    )

        # PGO cold-block variant (1709, 1809, 1903):
        #   cmp reg/eax, 0xC0603018; je rel32 -> cold block starting with 'or reg/mem, 0x80000000'
        cold_cmp_pat = re.compile(
            rb"(?:\x81[\xF8-\xFF]|\x3D)\x18\x30\x60\xC0\x0F\x84(.{4})",
            re.DOTALL,
        )
        cold_or_pat = re.compile(
            rb"\x81[\xC8-\xCF]\x00\x00\x00\x80|\x81[\x48-\x4F].\x00\x00\x00\x80|\x81\x4C\x24.\x00\x00\x00\x80",
            re.DOTALL,
        )
        for m in cold_cmp_pat.finditer(data):
            rel = int.from_bytes(m.group(1), "little", signed=True)
            target = m.end() + rel
            if 0 <= target < len(data) - 10:
                mo = cold_or_pat.match(data, target)
                if mo and target not in seen_selfmap:
                    seen_selfmap.add(target)
                    s_off, e_off = mo.span()
                    data[s_off:e_off] = b"\x90" * (e_off - s_off)
                    selfmap_patched += 1
                    print(
                        f"[+] NOPed out cold-block recursive self-map PDE (0xC0603018) XD bit write at offset 0x{s_off:X} ({e_off - s_off} bytes)."
                    )

        if selfmap_patched > 0:
            report["selfmap_xd_patched"] = True

        # 6. Suppress forced XD bit writes in Memory Manager PTE/PDE routines (Mi*):
        # NOTE: Do NOT match generic 'mov ecx, [reg+4]; or ecx, 0x80000000' — in x86 PAE
        # Windows, MMPFN.PteAddress is at offset +0x04 and bit 31 is restored via
        # 'or reg, 0x80000000'. NOPing MMPFN.PteAddress reconstruction corrupts PFN/pool
        # structures and causes IRQL_NOT_LESS_OR_EQUAL BSODs. Only match verified PTE/PDE writes:
        mm_pte_patterns = [
            # MiMarkBootKernelStack:
            #   1803-22H2: or eax, 0x62; or ecx, 0x80000000
            #   1703-1709: or ebx, 0x62; or ecx, 0x80000000; lock cmpxchg8b [edi]
            (
                re.compile(rb"(\x83[\xC8\xCB]\x62)\x81\xC9\x00\x00\x00\x80"),
                3,
                "MiMarkBootKernelStack",
            ),
            # MiPerformSafePdeWrite: atomic 64-bit cmpxchg8b PDE writer (1809-22H2: ret 0xC; or ecx, 0x80000000; jmp back; or ebx, 4; jmp back)
            (
                re.compile(
                    rb"\xC2\x0C\x00\x81\xC9\x00\x00\x00\x80\xEB.\x83\xCB\x04\xEB.",
                    re.DOTALL,
                ),
                3,
                "MiPerformSafePdeWrite",
            ),
            # Shadow PTE with ecx (MiAllocateWsle, MiMakePageAvoidRead)
            (
                re.compile(
                    rb"(\x83\xC8\x00\x74[\x20-\x30].{1,6})\x81\xC9\x00\x00\x00\x80",
                    re.DOTALL,
                ),
                -6,
                "ShadowPteEcx",
            ),
            # MiAllocateWsle: mov edi, [ebp+0x1c]; or edi, 0x80000000 (1803/1903/22H2)
            (
                re.compile(rb"(\x8B\x7D\x1C)\x81\xCF\x00\x00\x00\x80"),
                3,
                "MiAllocateWsle[edi]",
            ),
            # 1809 PTE write: mov ecx, [ebp-4]; mov eax, [ebp-8]; or ecx, 0x80000000; mov [ebp-0x10], eax; mov [ebp-0xC], ecx; nop; mov [edi], eax
            (
                re.compile(
                    rb"(\x8B\x4D\xFC\x8B\x45\xF8)\x81\xC9\x00\x00\x00\x80\x89\x45\xF0\x89\x4D\xF4\x90\x89\x07"
                ),
                6,
                "MiWritePte64[1809]",
            ),
            # 1709 PTE write: mov ecx, [ebp-4]; or ecx, 0x80000000; mov eax, [ebp-8]; mov edx, esi; mov [edi], eax; ... mov [edi+4], ecx
            (
                re.compile(
                    rb"(\x8B\x4D\xFC)\x81\xC9\x00\x00\x00\x80\x8B\x45\xF8\x8B\xD6\x89\x07.{0,12}\x89\x4F\x04",
                    re.DOTALL,
                ),
                3,
                "MiWritePte64[1709]",
            ),
            # 1809 KvaShadow inline PTE write: test [eax+0x2F8], 0x1000; je +6; or edx, 0x80000000; mov [ecx+4], edx; nop; mov [ecx], ebx
            (
                re.compile(
                    rb"\xF7\x80.{2}\x00\x00\x00\x10\x00\x00\x74\x06\x81[\xC8-\xCF]\x00\x00\x00\x80\x89[\x40-\x7F]\x04\x90\x89",
                    re.DOTALL,
                ),
                12,
                "MiWritePteKvaShadow",
            ),
            # 1809-22000 driver/section PTE builder: test dl/bl, 2; je +6; or ecx, 0x80000000; test dl/bl, 4; je +3; or eax, 4; nop; mov [esi/edi], eax; mov [esi/edi+4], ecx
            (
                re.compile(
                    rb"\xF6[\xC2\xC3]\x02\x74\x06\x81\xC9\x00\x00\x00\x80\xF6[\xC2\xC3]\x04\x74\x03\x83\xC8\x04\x90\x89[\x06\x07]\x89[\x4E\x4F]\x04"
                ),
                5,
                "MiBuildSectionPte",
            ),
            # 21390-22000 section/system PTE builder: je +3; or esi, 0x20; test eax, eax; je +6; or ecx, 0x80000000; test ebx, ebx; je +3; or esi, 4
            (
                re.compile(
                    rb"\x74\x03\x83\xCE\x20\x85\xC0\x74\x06\x81\xC9\x00\x00\x00\x80\x85\xDB\x74\x03\x83\xCE\x04"
                ),
                9,
                "MiBuildSectionPte[21390+]",
            ),
        ]

        patched_pte_sites = 0
        already_patched_pte = 0
        seen_offsets = set()

        for pat, offset_adj, desc in mm_pte_patterns:
            for m in pat.finditer(data):
                k_off = (
                    m.end() + offset_adj if offset_adj < 0 else m.start() + offset_adj
                )
                if k_off not in seen_offsets:
                    seen_offsets.add(k_off)
                    if (
                        data[k_off] == 0x81
                        and 0xC8 <= data[k_off + 1] <= 0xCF
                        and data[k_off + 2 : k_off + 6] == b"\x00\x00\x00\x80"
                    ):
                        data[k_off : k_off + 6] = b"\x90" * 6
                        patched_pte_sites += 1
                        print(
                            f"[+] NOPed out forced XD bit write in {desc} at offset 0x{k_off:X}."
                        )
                    elif data[k_off : k_off + 6] == b"\x90" * 6:
                        already_patched_pte += 1

        # 6b. MiAllocateWsle cold-block & inline System-Cache/WSLE XD bit 63 write (1607-1903):
        # When MiAllocateWsle resolves a Prototype/System-Cache PTE (WsleFlags == 2), it branches
        # to a cold block (1607/1703/1709/1803/1809) or inline block (1903) that sets bit 63 on the
        # PTE high DWORD argument ([ebp+0x18] or [ebp+0x1C]) before writing [pte+4].
        wsle_branch_pat = re.compile(
            rb"\x83[\xE0-\xE7]\x01(?:\x83[\xC8-\xCF]\x00|\x0B[\xC0-\xFF]).{0,24}(?:\x80[\xF8-\xFF]\x02|\x3C\x02)\x0F\x84(.{4})",
            re.DOTALL,
        )
        wsle_or_pat = re.compile(
            rb"\x81[\xC8-\xCF]\x00\x00\x00\x80|\x0D\x00\x00\x00\x80"
        )
        for m in wsle_branch_pat.finditer(data):
            rel = int.from_bytes(m.group(1), "little", signed=True)
            tgt = m.end() + rel
            if 0 <= tgt < len(data) - 24:
                mo = wsle_or_pat.search(data, tgt, tgt + 24)
                if mo:
                    s_off, e_off = mo.span()
                    if s_off not in seen_offsets:
                        seen_offsets.add(s_off)
                        data[s_off:e_off] = b"\x90" * (e_off - s_off)
                        patched_pte_sites += 1
                        print(
                            f"[+] NOPed out forced XD bit write in MiAllocateWsle[cold] at offset 0x{s_off:X} ({e_off - s_off} bytes)."
                        )

        if patched_pte_sites > 0 or already_patched_pte > 0:
            report["mm_pte_xd_patched"] = True
            print(
                f"[+] Memory Manager PTE XD bit suppression applied to {patched_pte_sites} sites ({already_patched_pte} already patched)."
            )

    # Optional KeBugCheckEx infinite loop patch (EB FE) for QEMU GDB debugging
    if enable_debug:
        try:
            pe = pefile.PE(data=bytes(data))
            kbc_rva = None
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if (
                        exp.name
                        and exp.name.decode("latin1", errors="ignore") == "KeBugCheckEx"
                    ):
                        kbc_rva = exp.address
                        break
            if kbc_rva:
                kbc_offset = pe.get_offset_from_rva(kbc_rva)
                data[kbc_offset : kbc_offset + 2] = b"\xeb\xfe"
                report["debug_loop_patched"] = True
                print(
                    f"[+] Patched KeBugCheckEx at offset 0x{kbc_offset:X} (RVA 0x{kbc_rva:X}) to EB FE infinite loop."
                )
            pe.close()
        except Exception as e:
            print(f"[-] Warning: Failed to patch KeBugCheckEx debug loop: {e}")

    # Optional Windows 8.1 Early Boot BugCheck Screen restoration (Disabled by default)
    if restore_early_bugcheck:
        data, eb_report = patch_kernel_early_bugcheck_bytes(data)
        report["early_bugcheck_patched"] = bool(
            eb_report.get("kernel_heap_expanded")
            or eb_report.get("static_console_kernel")
            or eb_report.get("kernel_clts_patched")
        )

    return data, report


@register_patcher("kernel_nx")
def patch_kernel_nx_file(
    input_path: str,
    output_path: str = None,
    patch_nx: bool = True,
    debug_loop: bool = False,
    enable_debug: bool = False,
    restore_early_bugcheck: bool = False,
    **kwargs,
) -> bool:
    """
    Registered patch routine for Windows Kernel ('kernel_nx').
    Patches KiInitializeProcessor to allow booting Windows 10 x86 without the NX (No-Execute) bit.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Kernel file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    is_debug = debug_loop or enable_debug
    print(f"[*] Reading kernel binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, report = patch_kernel_nx_bytes(
        data,
        patch_nx=patch_nx,
        enable_debug=is_debug,
        restore_early_bugcheck=restore_early_bugcheck,
    )

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
