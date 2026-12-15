import os
import re
from . import register_patcher
from .pe import fix_pe_checksum


def patch_winload_nx_bytes(
    data: bytearray,
    patch_nx: bool = True,
    patch_msr_fallback: bool = True,
    patch_ci_filter: bool = False,
) -> tuple:
    """
    Applies the NX (No-Execute) compatibility patches to a raw 32-bit x86 winload.exe bytearray:

    1. BlpLibraryParameters NX Flag Bypass (Primary / Option A):
       In OslMain, winload sets library initialization flags:
         mov dword ptr [esp + 0x48], 0x1A014  ; C7 44 24 48 14 A0 01 00
       Bit 16 (0x10000) corresponds to LF_ENABLE_NX.
       Patching 0x1A014 to 0x0A014 (14 A0 01 00 -> 14 A0 00 00) signals winload to skip
       all NX configuration:
       - ArchInitializeProcessorFeatures skips reading MSR 0x1A0 and writing MSR 0xC0000080 (EFER.NXE).
       - ArchRestoreProcessorFeatures skips restoring EFER.
       - BlpArchQueryCurrentAddressSpace / ArchFilterPage does not set bit 63 (XD) on page table entries.

    2. EFER WRMSR Safety Fallback (Defensive / Option B):
       NOPs out WRMSR (0F 30 -> 90 90) at:
       - ArchInitializeProcessorFeatures: or eax, 0x800; ...; wrmsr
       - ArchRestoreProcessorFeatures: and eax, ~0x800; wrmsr
       Prevents fatal #GP / triple-fault if MSR operations are ever reached.

    3. Code Integrity Validation Filter Bypass (Optional):
       In ImgpFilterValidationFailure, replaces prologue with:
         xor eax, eax  ; 31 C0
         ret 4         ; C2 04 00 (clean up 1 stack argument in 32-bit __fastcall)
       Forces STATUS_SUCCESS (0), allowing patched ntoskrnl.exe to boot without
       requiring manual 'Disable driver signature enforcement' from the F8 menu.
    """
    report = {
        "nx_flag_patched": False,
        "nx_flag_already_patched": False,
        "msr_init_patched": False,
        "msr_restore_patched": False,
        "ci_filter_patched": False,
        "ci_filter_already_patched": False,
    }

    is_w8_winresume = False
    if patch_nx:
        # 1. Disable NX initialization across Windows 10 versions (1507 - 22H2):
        #    - 1904x (2004-22H2): mov dword ptr [esp+disp8], 0x1A014 (C7 44/45 .. 14 A0 01 00)
        #    - 1803-1903:         or dword ptr [esp+disp8], 0x1A000  (81 4C 24 .. 00 A0 01 00)
        #    - 1709 winload:      or ecx, 0x1A000                    (81 C9 00 A0 01 00 after F3 A5)
        #    - 1703 / 1709 resume:or eax, 0x1A000                    (8B 44 24 .. 0D 00 A0 01 00)
        #    - 1507-1607:         OslpMain / RmMain has no LF_ENABLE_NX flag and instead directly
        #                         calls Archx86ReadMsr/WriteMsr on IA32_MISC_ENABLE (0x1A0) and
        #                         IA32_EFER (0xC0000080). Patch 'jne +disp' to 'jmp +(disp+0x16)'
        #                         to skip both MSR sequences cleanly, and NOP the error-path EFER restore.
        flag_variants = [
            (
                "mov [esp+..], 0x1A014",
                re.compile(rb"(\xC7[\x44\x45].{1,2}\x14\xA0)\x01\x00", re.DOTALL),
                re.compile(rb"(\xC7[\x44\x45].{1,2}\x14\xA0)\x00\x00", re.DOTALL),
                -2,
            ),
            (
                "or [esp+..], 0x1A000",
                re.compile(rb"(\x81\x4C\x24.\x00\xA0)\x01\x00", re.DOTALL),
                re.compile(rb"(\x81\x4C\x24.\x00\xA0)\x00\x00", re.DOTALL),
                -2,
            ),
            (
                "or ecx, 0x1A000",
                re.compile(rb"(\xF3\xA5.{0,12}\x81\xC9\x00\xA0)\x01\x00", re.DOTALL),
                re.compile(rb"(\xF3\xA5.{0,12}\x81\xC9\x00\xA0)\x00\x00", re.DOTALL),
                -2,
            ),
            (
                "or eax, 0x1A000",
                re.compile(rb"(\xF3\xA5\x8B\x44\x24.\x0D\x00\xA0)\x01\x00", re.DOTALL),
                re.compile(rb"(\xF3\xA5\x8B\x44\x24.\x0D\x00\xA0)\x00\x00", re.DOTALL),
                -2,
            ),
        ]

        matched_flag = False
        for desc, pat_orig, pat_done, rel_idx in flag_variants:
            m = pat_orig.search(data)
            if m:
                idx = m.end() + rel_idx
                data[idx] = 0x00
                report["nx_flag_patched"] = True
                matched_flag = True
                print(
                    f"[+] Patched OslMain BlpLibraryParameters NX flag ({desc}) at offset 0x{idx:X}."
                )
                break
            if pat_done.search(data):
                report["nx_flag_already_patched"] = True
                matched_flag = True
                print(
                    f"[*] Notice: OslMain BlpLibraryParameters NX flag ({desc}) is already patched."
                )
                break

        if not matched_flag:
            # Windows 10 1507 / 1511 / 1607 direct OslpMain / RmMain EFER.NXE enablement:
            #   test dword ptr [ebp+..]/[esp+..], 0x100000  ; CPUID NX bit 20
            #   mov edi/esi, 0x1A0                          ; IA32_MISC_ENABLE
            #   jne +disp8                                  ; jumps over 0x1A0 block to EFER block
            #   ... (disp8 bytes) ...
            #   mov edi/esi, 0xC0000080                     ; IA32_EFER
            #   mov ecx, edi/esi
            #   call Archx86ReadMsr
            #   push edx; or eax, 0x800; push eax; push edi/esi; call Archx86WriteMsr (22 bytes = 0x16)
            direct_efer_pat = re.compile(
                rb"(\xF7(?:\x45.|\x84\x24.{4})\x00\x00\x10\x00[\xBE\xBF]\xA0\x01\x00\x00)"
                rb"(\x75|\xEB)(.)"
                rb"(.{16,48})"
                rb"([\xBE\xBF]\x80\x00\x00\xC0\x8B[\xCE\xCF]\xE8.{4}"
                rb"(?:\x52\x0D\x00\x08\x00\x00\x50[\x56\x57]\xE8.{4}|\x90{13}))",
                re.DOTALL,
            )
            m_dir = direct_efer_pat.search(data)
            if m_dir:
                jmp_off = m_dir.start(2)
                opcode = data[jmp_off]
                disp = data[jmp_off + 1]
                efer_start = m_dir.start(5)
                efer_end = m_dir.end(5)
                expected_orig_disp = efer_start - (jmp_off + 2)
                expected_patched_disp = efer_end - (jmp_off + 2)
                if opcode == 0x75 and disp == expected_orig_disp and expected_patched_disp <= 0x7F:
                    data[jmp_off] = 0xEB
                    data[jmp_off + 1] = expected_patched_disp
                    report["nx_flag_patched"] = True
                    matched_flag = True
                    print(
                        f"[+] Patched legacy OslpMain/RmMain direct EFER.NXE setup at offset 0x{jmp_off:X} "
                        f"(75 {disp:02X} -> EB {expected_patched_disp:02X})."
                    )
                elif opcode == 0xEB and disp == expected_patched_disp:
                    report["nx_flag_already_patched"] = True
                    matched_flag = True
                    print(
                        "[*] Notice: Legacy OslpMain/RmMain direct EFER.NXE setup is already bypassed."
                    )

            # Also NOP the matching 1507-1607 error-return EFER restore call sequence:
            #   mov esi/edi, 0xC0000080; mov ecx, esi/edi; [optional 0-24B global clears]
            #   call Archx86ReadMsr; (xor edx, 0 | xor edx, ebx); xor eax, 0x800; push edx; push eax; push esi/edi; call Archx86WriteMsr
            legacy_restore_pat = re.compile(
                rb"[\xBE\xBF]\x80\x00\x00\xC0\x8B[\xCE\xCF].{0,24}"
                rb"(\xE8.{4}(?:\x83\xF2\x00|\x33\xD3)\x35\x00\x08\x00\x00\x52\x50[\x56\x57]\xE8.{4})",
                re.DOTALL,
            )
            m_lres = legacy_restore_pat.search(data)
            if m_lres:
                rs, re_ = m_lres.span(1)
                data[rs:re_] = b"\x90" * (re_ - rs)
                report["msr_restore_patched"] = True
                print(
                    f"[+] NOPed out legacy OslpMain/RmMain EFER.NXE restore at offset 0x{rs:X} ({re_ - rs} bytes)."
                )

            if not matched_flag:
                if b"\x80\x00\x00\xC0" not in data:
                    print(
                        "[*] Notice: No EFER.NXE setup present in this winload build (Windows 8.0 / 8.1)."
                    )
                elif re.search(
                    rb"\xB9\x80\x00\x00\xC0\x0F\x32\x0D\x00\x08\x00\x00(?:\x0F\x30|\x90\x90)",
                    data,
                ):
                    is_w8_winresume = True
                    print(
                        "[*] Notice: Legacy winresume build (Windows 8.0 / 8.1) uses inline HiberResume EFER.NXE stub."
                    )
                else:
                    print(
                        "[-] Warning: OslMain BlpLibraryParameters NX flag / legacy EFER pattern not found in winload."
                    )

    if patch_msr_fallback:
        has_efer_ref = b"\x80\x00\x00\xC0" in data
        # ArchInitializeProcessorFeatures / HiberResume WRMSR:
        # Check BOTH inline (1809-22H2 + winresume HiberResume) and helper call (1703-1803)
        # independently so binaries containing both are patched completely on the first pass.
        init_matches = list(
            re.finditer(rb"\x0D\x00\x08\x00\x00.{0,15}\x0F\x30", data, re.DOTALL)
        )
        for m1 in init_matches:
            wrmsr_idx = m1.end() - 2
            data[wrmsr_idx : wrmsr_idx + 2] = b"\x90\x90"
            report["msr_init_patched"] = True
            print(
                f"[+] NOPed out inline EFER.NXE WRMSR at offset 0x{wrmsr_idx:X}."
            )

        helper_init_pat = re.compile(
            rb"\xBE\x80\x00\x00\xC0.{0,40}(\x52\x0D\x00\x08\x00\x00\x50[\x56\x57]\xE8.{4})",
            re.DOTALL,
        )
        for m1h in helper_init_pat.finditer(data):
            s1, e1 = m1h.span(1)
            data[s1:e1] = b"\x90" * (e1 - s1)
            report["msr_init_patched"] = True
            print(
                f"[+] NOPed out ArchInitializeProcessorFeatures Archx86WriteMsr(EFER) at offset 0x{s1:X}."
            )

        if not report["msr_init_patched"]:
            if not has_efer_ref:
                print(
                    "[*] Notice: No EFER WRMSR instructions present in this winload build (Windows 8.0 / 8.1)."
                )
            elif (
                re.search(rb"\x0D\x00\x08\x00\x00.{0,15}\x90\x90", data, re.DOTALL)
                or re.search(rb"\xBE\x80\x00\x00\xC0.{0,40}\x90{13}", data, re.DOTALL)
                or report["nx_flag_already_patched"]
            ):
                print(
                    "[*] Notice: ArchInitializeProcessorFeatures EFER WRMSR is already NOPed."
                )
            else:
                print(
                    "[-] Notice: ArchInitializeProcessorFeatures EFER WRMSR pattern not found."
                )

        # ArchRestoreProcessorFeatures WRMSR:
        # Check BOTH inline (1809-22H2) and helper call (1703-1803) independently.
        restore_matches = list(re.finditer(rb"\x25\xFF\xF7\xFF\xFF\x0F\x30", data))
        for m2 in restore_matches:
            wrmsr_idx2 = m2.end() - 2
            data[wrmsr_idx2 : wrmsr_idx2 + 2] = b"\x90\x90"
            report["msr_restore_patched"] = True
            print(
                f"[+] NOPed out ArchRestoreProcessorFeatures EFER WRMSR at offset 0x{wrmsr_idx2:X}."
            )

        helper_res_pat = re.compile(
            rb"\xBE\x80\x00\x00\xC0.{0,24}(\x52\x25\xFF\xF7\xFF\xFF\x50[\x56\x57]\xE8.{4})",
            re.DOTALL,
        )
        for m2h in helper_res_pat.finditer(data):
            s2, e2 = m2h.span(1)
            data[s2:e2] = b"\x90" * (e2 - s2)
            report["msr_restore_patched"] = True
            print(
                f"[+] NOPed out ArchRestoreProcessorFeatures Archx86WriteMsr(EFER) at offset 0x{s2:X}."
            )

        if not report["msr_restore_patched"]:
            if not has_efer_ref or is_w8_winresume:
                pass
            elif (
                re.search(rb"\x25\xFF\xF7\xFF\xFF\x90\x90", data)
                or re.search(rb"\xBE\x80\x00\x00\xC0.{0,24}\x90{13}", data, re.DOTALL)
                or report["nx_flag_already_patched"]
            ):
                print(
                    "[*] Notice: ArchRestoreProcessorFeatures EFER WRMSR is already NOPed."
                )
            else:
                print(
                    "[-] Notice: ArchRestoreProcessorFeatures EFER WRMSR pattern not found."
                )

    if patch_ci_filter:
        # 32-bit x86 ImgpFilterValidationFailure variants across Windows 8.0 - 11 x86:
        #   - Windows 8.1 - 11 x86: __fastcall with 1 stack arg -> xor eax, eax; ret 4 (31 C0 C2 04 00)
        #   - Windows 8.0 x86:      __stdcall with 2 stack args -> xor eax, eax; ret 8 (31 C0 C2 08 00)
        prologue_orig = bytes.fromhex("8BFF558BEC")
        ret4_patch = bytes.fromhex("31C0C20400")
        ret8_patch = bytes.fromhex("31C0C20800")

        ci_variants = [
            # Windows 10 1803 - 22H2 / 21390 / 22000
            (
                bytes.fromhex("515153568BF2894DFC5733FF8BDE81FE280400C0"),
                ret4_patch,
                "ImgpFilterValidationFailure (Win10 1803+)",
            ),
            # Windows 10 1709
            (
                bytes.fromhex("515153568BF233DBBA280400C08975FC578BF93BF2740881FE050600C0"),
                ret4_patch,
                "ImgpFilterValidationFailure (Win10 1709)",
            ),
            # Windows 10 1507 - 1703
            (
                bytes.fromhex("83EC5053568BF233DBBA280400C08975F8895DF4578BF93BF2740881FE050600C0"),
                ret4_patch,
                "ImgpFilterValidationFailure (Win10 1507-1703)",
            ),
            # Windows 8.1
            (
                bytes.fromhex("83EC5053568BF233DB8975F4895DF8578BF981FE280400C07525F6450820741F"),
                ret4_patch,
                "ImgpFilterValidationFailure (Win8.1)",
            ),
            # Windows 8.0
            (
                bytes.fromhex("83EC4853568B750833DB895DFC81FE280400C07525F6450C20741F"),
                ret8_patch,
                "ImgpFilterValidationFailure (Win8.0)",
            ),
        ]

        ci_found = False
        for tail, prologue_patched, desc in ci_variants:
            filter_idx = data.find(prologue_orig + tail)
            if filter_idx != -1:
                data[filter_idx : filter_idx + 5] = prologue_patched
                report["ci_filter_patched"] = True
                ci_found = True
                print(
                    f"[+] Patched {desc} at offset 0x{filter_idx:X} ({prologue_patched.hex(' ').upper()} -> force STATUS_SUCCESS)."
                )
                break
            if data.find(prologue_patched + tail) != -1:
                report["ci_filter_already_patched"] = True
                ci_found = True
                print(f"[*] Notice: {desc} is already patched.")
                break

        if not ci_found:
            # Fallback for Windows 8.0 / 8.1 servicing variants: ImgpValidateImageHash
            # (from W8CPUFeaturePatch: 5 stack args -> ret 0x14 on Win8.0, 6 stack args -> ret 0x18 on Win8.1)
            w8_hash_fallbacks = [
                (
                    re.compile(
                        rb"(\x8B\xFF\x55\x8B\xEC)\x81\xEC\xD8\x00\x00\x00\x53\x56\x57\x8B\xF0\xE8.{4}",
                        re.DOTALL,
                    ),
                    re.compile(
                        rb"\x33\xC0\xC2\x14\x00\x81\xEC\xD8\x00\x00\x00\x53\x56\x57\x8B\xF0\xE8.{4}",
                        re.DOTALL,
                    ),
                    bytes.fromhex("33C0C21400"),
                    "ImgpValidateImageHash (Win8.0 fallback)",
                ),
                (
                    re.compile(
                        rb"(\x8B\xFF\x55\x8B\xEC)\x81\xEC\xDC\x00\x00\x00\x53\x33\xC0\x89\x55\xF0\x56"
                        rb"\x8A\xF8\x89\x4D\xF8\x8A\xD8\x89\x45\xF4\x57\x88\x7D\xFF\x88\x5D\xFE\xE8.{4}",
                        re.DOTALL,
                    ),
                    re.compile(
                        rb"\x33\xC0\xC2\x18\x00\x81\xEC\xDC\x00\x00\x00\x53\x33\xC0\x89\x55\xF0\x56"
                        rb"\x8A\xF8\x89\x4D\xF8\x8A\xD8\x89\x45\xF4\x57\x88\x7D\xFF\x88\x5D\xFE\xE8.{4}",
                        re.DOTALL,
                    ),
                    bytes.fromhex("33C0C21800"),
                    "ImgpValidateImageHash (Win8.1 fallback)",
                ),
            ]
            for pat_orig, pat_done, patch_bytes, desc in w8_hash_fallbacks:
                ms = list(pat_orig.finditer(data))
                if len(ms) == 1:
                    s, e = ms[0].span(1)
                    data[s:e] = patch_bytes
                    report["ci_filter_patched"] = True
                    ci_found = True
                    print(
                        f"[+] Patched {desc} at offset 0x{s:X} ({patch_bytes.hex(' ').upper()} -> force STATUS_SUCCESS)."
                    )
                    break
                elif pat_done.search(data):
                    report["ci_filter_already_patched"] = True
                    ci_found = True
                    print(f"[*] Notice: {desc} is already patched.")
                    break

        if not ci_found:
            print(
                "[-] Warning: ImgpFilterValidationFailure signature not found in winload."
            )

    # 4. PTE / PDE XD Bit (Bit 63) Suppression:
    # Winload unconditionally sets bit 63 (0x80000000 in high DWORD) on read-only and data PTEs:
    # - MmPaepMapPhysicalAddress:
    #     1803-22H2: F7 C1 00 04 00 00 74 (06|0B) 81 CA 00 00 00 80        (6B: or edx, 0x80000000)
    #     1703-1709: F7 C1 00 04 00 00 74 0B 8B 07 81 4F 04 00 00 00 80    (7B: or dword ptr [edi+4], 0x80000000)
    #     1507-1607: F7 C1 00 04 00 00 74 07 81 4F 04 00 00 00 80          (7B: or dword ptr [edi+4], 0x80000000)
    # - MmPaeSetVirtualAddressRangeAttributes:
    #     1809-22H2: 83 22 FD 81 4A 04 00 00 00 80                         (7B: or dword ptr [edx+4], 0x80000000)
    #     1507-1511: 83 21 FD 89 41 04 81 49 04 00 00 00 80                (7B: or dword ptr [ecx+4], 0x80000000)
    # On CPUs without NX, bit 63 is a reserved bit in PAE mode. Setting it causes an immediate
    # Page Fault #PF with error code 0x000A (RSVD bit violation) as soon as the kernel touches
    # the page (e.g. KUSER_SHARED_DATA at 0xFFD00000). NOPing these ensures all PTEs remain valid.
    if patch_nx:
        pte1_variants = [
            (bytes.fromhex("F7C1000400007406"), bytes.fromhex("81CA00000080")),
            (bytes.fromhex("F7C100040000740B"), bytes.fromhex("81CA00000080")),
            (bytes.fromhex("F7C100040000740B8B07"), bytes.fromhex("814F0400000080")),
            (bytes.fromhex("F7C1000400007407"), bytes.fromhex("814F0400000080")),
        ]
        for prefix, instr in pte1_variants:
            pte1_idx = data.find(prefix + instr)
            if pte1_idx != -1:
                off = pte1_idx + len(prefix)
                data[off : off + len(instr)] = b"\x90" * len(instr)
                report["pte1_xd_patched"] = True
                print(
                    f"[+] NOPed out MmPaepMapPhysicalAddress PTE XD bit 63 write at offset 0x{off:X} ({len(instr)} bytes)."
                )
                break
            if data.find(prefix + b"\x90" * len(instr)) != -1:
                print(
                    "[*] Notice: MmPaepMapPhysicalAddress PTE XD bit 63 write is already NOPed."
                )
                break

        pte2_variants = [
            (bytes.fromhex("8322FD"), bytes.fromhex("814A0400000080")),
            (bytes.fromhex("8321FD894104"), bytes.fromhex("81490400000080")),
        ]
        for prefix, instr in pte2_variants:
            pte2_idx = data.find(prefix + instr)
            if pte2_idx != -1:
                off = pte2_idx + len(prefix)
                data[off : off + len(instr)] = b"\x90" * len(instr)
                report["pte2_xd_patched"] = True
                print(
                    f"[+] NOPed out MmPaeSetVirtualAddressRangeAttributes PTE XD bit 63 write at offset 0x{off:X} ({len(instr)} bytes)."
                )
                break
            if data.find(prefix + b"\x90" * len(instr)) != -1:
                print(
                    "[*] Notice: MmPaeSetVirtualAddressRangeAttributes PTE XD bit 63 write is already NOPed."
                )
                break

        # Patch 3: 1809/1903 initial PAE page-table builder (OslpBuildPageTables):
        #   test byte ptr [reg+4], 1; mov [ebp-..], reg; mov [ebp-..], ecx; je +0x0C; or ecx, 0x80000000
        pte3_pat = re.compile(
            rb"(\xF6[\x40-\x47]\x04\x01\x89[\x45\x7D].\x89\x4D.\x74\x0C)(\x81\xC9\x00\x00\x00\x80|\x90{6})",
            re.DOTALL,
        )
        m3 = pte3_pat.search(data)
        if m3:
            if m3.group(2) == b"\x90" * 6:
                print(
                    "[*] Notice: OslpBuildPageTables PTE XD bit 63 write is already NOPed."
                )
            else:
                s3, e3 = m3.span(2)
                data[s3:e3] = b"\x90" * 6
                report["pte3_xd_patched"] = True
                print(
                    f"[+] NOPed out OslpBuildPageTables PTE XD bit 63 write at offset 0x{s3:X} (6 bytes)."
                )

    return data, report


@register_patcher("winload_nx")
def patch_winload_nx_file(
    input_path: str,
    output_path: str = None,
    patch_nx: bool = True,
    patch_msr_fallback: bool = True,
    patch_ci_filter: bool = False,
    **kwargs,
) -> bool:
    """
    Registered patch routine for Windows Boot Loader ('winload_nx').
    Disables NX initialization in winload to allow booting Windows 10 x86 on CPUs without NX.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Winload file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    print(f"[*] Reading winload binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, report = patch_winload_nx_bytes(
        data,
        patch_nx=patch_nx,
        patch_msr_fallback=patch_msr_fallback,
        patch_ci_filter=patch_ci_filter,
    )

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
