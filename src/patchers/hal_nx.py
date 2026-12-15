import os
import re
from . import register_patcher
from .pe import fix_pe_checksum


def patch_hal_nx_bytes(
    data: bytearray, patch_pte: bool = True, patch_ap_trampoline: bool = True
) -> tuple:
    """
    Applies the NX (No-Execute) compatibility patches to a raw 32-bit x86 hal.dll bytearray:

    1. HalpRemapVirtualAddress64 PTE XD Bit 63 Suppression:
       Offset 0x5892 (VA 0x80016292):
         8D 04 C5 00 00 00 C0  ; lea eax, [eax*8 - 0x40000000]
         81 CE 00 00 00 80     ; or esi, 0x80000000 (Sets XD bit 63 on high DWORD)
       NOPs out 'or esi, 0x80000000' (6 bytes -> 90 * 6).

    2. HalpMap PTE XD Bit 63 Suppression:
       Offset 0x161B0 (VA 0x80026BB0):
         83 7D 0C 20           ; cmp dword ptr [ebp + 0xc], 0x20
         74 06                 ; je skip
         81 CE 00 00 00 80     ; or esi, 0x80000000 (Sets XD bit 63 on high DWORD)
       NOPs out 'or esi, 0x80000000' (6 bytes -> 90 * 6).

    3. Application Processor (AP) Real-Mode Trampoline Dynamic NX Detection:
       Replaces the static 39-byte MSR sequence at offset 0x45D70 with:
         mov eax, 0x80000001
         cpuid
         test edx, 0x00100000  ; NX / XD bit 20
         je skip_efer          ; Jumps over WRMSR if NX is not supported
         mov ecx, 0xC0000080
         rdmsr
         or eax, 0x800         ; EFER.NXE
         wrmsr
         skip_efer:
         nop * 6
       Ensures EFER.NXE is set when running on NX hardware (preventing SMP triple fault)
       while completely skipping the WRMSR on non-NX hardware (preventing #GP).
    """
    report = {
        "remap_xd_patched": False,
        "map_xd_patched": False,
        "ap_trampoline_patched": False,
    }

    if patch_pte:
        # Patch 1: HalpRemapVirtualAddress64 (1809+: lea eax, [eax*8 - 0x40000000]; or esi, 0x80000000)
        sig1 = bytes.fromhex("8D04C5000000C081CE00000080")
        p1 = data.find(sig1)
        if p1 != -1:
            data[p1 + 7 : p1 + 13] = b"\x90" * 6
            report["remap_xd_patched"] = True
            print(
                f"[+] NOPed out HalpRemapVirtualAddress64 PTE XD bit 63 write at offset 0x{p1 + 7:X}."
            )
        elif data.find(bytes.fromhex("8D04C5000000C0909090909090")) != -1:
            print(
                "[*] Notice: HalpRemapVirtualAddress64 PTE XD bit 63 write is already NOPed."
            )
        else:
            print(
                "[*] Notice: HalpRemapVirtualAddress64 unconditional XD signature not present in this HAL build."
            )

        # Patch 1b: 1809 / 21390+ HalpRemapVirtualAddress64 secondary sites:
        #   - 1809:      and edx, 0x3f; or ecx, 0x1b; or edx, 0x80000000; lea eax, [eax*8 - 0x40000000]
        #   - 21390+:    and ecx, 0x3f; or edx, 0x1b; or ecx, 0x80000000; lea eax, [eax*8 - 0x40000000]
        #   - 21390+ #2: lea eax, [eax*8 - 0x40000000]; or esi, 0x1b; mov [ebp+0x10], eax; or edx, 0x80000000; mov eax, [ebp+0x10]; mov [eax], esi; mov [eax+4], edx
        secondary_remap_variants = [
            (
                bytes.fromhex("83E23F83C91B81CA000000808D04C5000000C0"),
                bytes.fromhex("83E23F83C91B9090909090908D04C5000000C0"),
                6,
                "Secondary HalpRemapVirtualAddress64[1809]",
            ),
            (
                bytes.fromhex("83E13F83CA1B81C9000000808D04C5000000C0"),
                bytes.fromhex("83E13F83CA1B9090909090908D04C5000000C0"),
                6,
                "HalpRemapVirtualAddress64[21390+]",
            ),
            (
                bytes.fromhex("8D04C5000000C083CE1B89451081CA000000808B45108930895004"),
                bytes.fromhex("8D04C5000000C083CE1B8945109090909090908B45108930895004"),
                13,
                "Secondary HalpRemapVirtualAddress64[21390+]",
            ),
        ]
        for orig_s, done_s, nop_rel, desc in secondary_remap_variants:
            p1b = data.find(orig_s)
            if p1b != -1:
                data[p1b + nop_rel : p1b + nop_rel + 6] = b"\x90" * 6
                report["remap_xd_patched"] = True
                print(
                    f"[+] NOPed out {desc} PTE XD bit 63 write at offset 0x{p1b + nop_rel:X}."
                )
            elif data.find(done_s) != -1:
                report["remap_xd_patched"] = True
                print(
                    f"[*] Notice: {desc} PTE XD bit 63 write is already NOPed."
                )

        # Patch 1c: 1507-1803 HalpRemapVirtualAddress64 (mov reg, 0x80000000 -> mov reg, 0):
        #   - 1709-1803: 33 C9 0F AC C7 0C C1 EB 09 BA 00 00 00 80
        #   - 1703:      8B EC 51 51 53 56 57 8B D9 BE 00 00 00 80 6A 03 5A 83 CA 18
        #   - 1507-1607: 51 8B 45 0C 53 56 57 8B F9 BB 00 00 00 80 8B 4D 10 8B F7 0F AC C8 0C 6A 03
        legacy_remap_variants = [
            (
                bytes.fromhex("33C90FACC70CC1EB09BA00000080"),
                bytes.fromhex("33C90FACC70CC1EB09BA00000000"),
                13,
            ),
            (
                bytes.fromhex("8BEC51515356578BD9BE000000806A035A83CA18"),
                bytes.fromhex("8BEC51515356578BD9BE000000006A035A83CA18"),
                13,
            ),
            (
                bytes.fromhex("518B450C5356578BF9BB000000808B4D108BF70FACC80C6A03"),
                bytes.fromhex("518B450C5356578BF9BB000000008B4D108BF70FACC80C6A03"),
                13,
            ),
        ]
        if not report["remap_xd_patched"]:
            for orig_s, done_s, byte_rel in legacy_remap_variants:
                idx = data.find(orig_s)
                if idx != -1:
                    data[idx + byte_rel] = 0x00
                    report["remap_xd_patched"] = True
                    print(
                        f"[+] Cleared legacy HalpRemapVirtualAddress64 PTE XD bit 63 immediate at offset 0x{idx + byte_rel:X} (0x80000000 -> 0)."
                    )
                    break
                if data.find(done_s) != -1:
                    report["remap_xd_patched"] = True
                    print(
                        "[*] Notice: Legacy HalpRemapVirtualAddress64 PTE XD bit 63 immediate is already cleared."
                    )
                    break

        # Patch 2: HalpMap
        #   - 1809-22H2: cmp dword ptr [ebp+0xC], 0x20; je +6; or esi, 0x80000000
        #   - 21390+:    cmp dword ptr [ebp+0xC], 4; jne rel32; push 3; pop edx; or esi, 0x80000000; cmp [ebp-8], 1
        sig2 = bytes.fromhex("837D0C20740681CE00000080")
        p2 = data.find(sig2)
        if p2 != -1:
            data[p2 + 6 : p2 + 12] = b"\x90" * 6
            report["map_xd_patched"] = True
            print(f"[+] NOPed out HalpMap PTE XD bit 63 write at offset 0x{p2 + 6:X}.")
        elif data.find(bytes.fromhex("837D0C207406909090909090")) != -1:
            report["map_xd_patched"] = True
            print("[*] Notice: HalpMap PTE XD bit 63 write is already NOPed.")
        else:
            pat_map_co = re.compile(
                rb"\x83\x7D\x0C\x04\x0F\x85.{4}\x6A\x03\x5A(\x81\xCE\x00\x00\x00\x80)\x83\x7D\xF8\x01",
                re.DOTALL,
            )
            pat_map_co_done = re.compile(
                rb"\x83\x7D\x0C\x04\x0F\x85.{4}\x6A\x03\x5A\x90{6}\x83\x7D\xF8\x01",
                re.DOTALL,
            )
            m2co = pat_map_co.search(data)
            if m2co:
                s2, e2 = m2co.span(1)
                data[s2:e2] = b"\x90" * 6
                report["map_xd_patched"] = True
                print(
                    f"[+] NOPed out HalpMap[21390+] PTE XD bit 63 write at offset 0x{s2:X}."
                )
            elif pat_map_co_done.search(data):
                report["map_xd_patched"] = True
                print(
                    "[*] Notice: HalpMap[21390+] PTE XD bit 63 write is already NOPed."
                )

        # Patch 2b: 1507-1803 HalpMap (mov eax, 0x80000000 -> mov eax, 0):
        #   - 1803:      83 FB 20 74 08 B8 00 00 00 80 89 45 14
        #   - 1703-1709: 83 7D 0C 04 75 0E 21 45 14 B8 00 00 00 80 6A 03 5E 89 45 14
        #   - 1507-1607: 83 7D 0C 04 75 0E 21 45 F4 B8 00 00 00 80 6A 03 5E 89 45 FC
        legacy_map_variants = [
            (
                bytes.fromhex("83FB207408B800000080894514"),
                bytes.fromhex("83FB207408B800000000894514"),
                9,
            ),
            (
                bytes.fromhex("837D0C04750E214514B8000000806A035E894514"),
                bytes.fromhex("837D0C04750E214514B8000000006A035E894514"),
                13,
            ),
            (
                bytes.fromhex("837D0C04750E2145F4B8000000806A035E8945FC"),
                bytes.fromhex("837D0C04750E2145F4B8000000006A035E8945FC"),
                13,
            ),
        ]
        if not report["map_xd_patched"]:
            for orig_s, done_s, byte_rel in legacy_map_variants:
                idx = data.find(orig_s)
                if idx != -1:
                    data[idx + byte_rel] = 0x00
                    report["map_xd_patched"] = True
                    print(
                        f"[+] Cleared legacy HalpMap PTE XD bit 63 immediate at offset 0x{idx + byte_rel:X} (0x80000000 -> 0)."
                    )
                    break
                if data.find(done_s) != -1:
                    report["map_xd_patched"] = True
                    print(
                        "[*] Notice: Legacy HalpMap PTE XD bit 63 immediate is already cleared."
                    )
                    break
            else:
                print(
                    "[*] Notice: HalpMap unconditional XD signature not present in this HAL build."
                )

    if patch_ap_trampoline:
        # Patch 3: AP Real-Mode Trampoline Dynamic NX Detection
        # Instead of unconditionally NOPing out EFER.NXE wrmsr (which causes triple-fault on SMP
        # when NX is enabled because page tables have bit 63 set but Core 1 EFER.NXE remains 0),
        # replace the sequence with a hardware CPUID check:
        #   mov eax, 0x80000001
        #   cpuid
        #   test edx, 0x00100000  ; Bit 20 = NX / XD feature bit
        #   je skip_efer          ; If NX not supported, jump straight past WRMSR!
        #   mov ecx, 0xC0000080   ; EFER MSR
        #   rdmsr
        #   or eax, 0x800         ; EFER.NXE
        #   wrmsr
        #   skip_efer:
        #   nop * 6
        orig_trampoline = bytes.fromhex(
            "2EF70608000100740E66B9A00100000F326683E2FB0F3066B9800000C00F32660D000800000F30"
        )
        old_noped_trampoline = (
            bytes.fromhex("2EF70608000100740E66B9A00100000F326683E2FB0F30")
            + b"\x90" * 16
        )
        dynamic_nx_trampoline = bytes.fromhex(
            "66B8010000800FA266F7C200001000741666B9800000C00F32660D000800000F30909090909090"
        )

        p3 = data.find(orig_trampoline)
        if p3 != -1:
            data[p3 : p3 + 39] = dynamic_nx_trampoline
            report["ap_trampoline_patched"] = True
            print(
                f"[+] Replaced AP trampoline at offset 0x{p3:X} with dynamic CPUID NX detection."
            )
        else:
            p3_old = data.find(old_noped_trampoline)
            if p3_old != -1:
                data[p3_old : p3_old + 39] = dynamic_nx_trampoline
                report["ap_trampoline_patched"] = True
                print(
                    f"[+] Upgraded NOPed AP trampoline at offset 0x{p3_old:X} with dynamic CPUID NX detection."
                )
            elif data.find(dynamic_nx_trampoline) != -1:
                print(
                    "[*] Notice: AP trampoline dynamic CPUID NX detection is already installed."
                )
            else:
                print("[-] Warning: AP trampoline signature not found in hal.dll.")

    return data, report


@register_patcher("hal_nx")
def patch_hal_nx_file(
    input_path: str,
    output_path: str = None,
    patch_pte: bool = True,
    patch_ap_trampoline: bool = True,
    **kwargs,
) -> bool:
    """
    Registered patch routine for Windows Hardware Abstraction Layer ('hal_nx').
    Disables PTE bit 63 setting and AP real-mode NXE initialization in hal.dll / halmacpi.dll.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: HAL file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    print(f"[*] Reading HAL binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, report = patch_hal_nx_bytes(
        data, patch_pte=patch_pte, patch_ap_trampoline=patch_ap_trampoline
    )

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
