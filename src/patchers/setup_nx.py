import os
import re
import struct
import pefile
from . import register_patcher
from .pe import fix_pe_checksum


def _find_import_iat_va(pe: pefile.PE, func_name: bytes):
    """Returns the IAT virtual address of an imported function, or None."""
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return None
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name == func_name:
                return imp.address
    return None


def patch_setup_nx_bytes(
    data: bytearray,
    bypass_nx: bool = True,
) -> tuple:
    """
    Bypasses the CPU NX (No-Execute) requirement check in Windows 10 Setup
    compatibility DLLs (`sources\\appraiser.dll` and `sources\\appraiserwc.dll`)
    so in-place upgrades (e.g., Windows 7 -> Windows 10) can proceed on CPUs
    without NX/XD support.

    In `GetNxSupport` (32-bit x86):
      push 0x0C                         ; PF_NX_ENABLED
      call dword ptr [IsProcessorFeaturePresent]
      test eax, eax
      - Windows 10 1507 - 22H2:
          jz +8                         ; 74 08 -> patched to 90 90 (NOP NOP)
          mov dword ptr [ebx], L"TRUE"  ; C7 03 <VA>
          jmp .set_not_applicable_ret   ; EB E2 / EB DF
      - Windows 10 build 21390+:
          jnz +0x76                     ; 75 76 -> patched to EB 76 (JMP)
          call GetCpuNxViaCpuid ...
          ...
          mov dword ptr [ebx], L"TRUE"
          mov dword ptr [edi], L"NotApplicable"

    Patching the conditional branch forces `GetNxSupport` to unconditionally
    report `NXSupport = L"TRUE"` and `NXDriverResult = L"NotApplicable"`,
    skipping both the CPUID 0x80000001 NX bit check and `NxDriver`.
    """
    report = {
        "nx_bypass_patched": False,
        "nx_bypass_already_patched": False,
    }

    if not bypass_nx:
        return data, report

    pe = pefile.PE(data=bytes(data), fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != 0x014C:
            print(
                f"[*] Notice: setup_nx targets 32-bit x86 Windows 10 appraiser DLLs "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        ipfp_va = _find_import_iat_va(pe, b"IsProcessorFeaturePresent")
        if not ipfp_va:
            print(
                "[-] Warning: IsProcessorFeaturePresent import not found; skipping setup_nx patch."
            )
            return data, report
    finally:
        pe.close()

    call_seq = b"\x6A\x0C\xFF\x15" + struct.pack("<I", ipfp_va) + b"\x85\xC0"
    idx = data.find(call_seq)
    if idx == -1:
        print(
            "[-] Warning: IsProcessorFeaturePresent(PF_NX_ENABLED) call site not found."
        )
        return data, report

    jcc_off = idx + len(call_seq)
    tail = bytes(data[jcc_off : jcc_off + 16])

    # Variant A (Windows 10 1507 - 22H2):
    #   74 08 C7 03 <imm32> EB <disp8>  ->  90 90 C7 03 <imm32> EB <disp8>
    if (
        len(tail) >= 10
        and tail[0:2] == b"\x74\x08"
        and tail[2:4] == b"\xC7\x03"
        and tail[8] == 0xEB
    ):
        data[jcc_off : jcc_off + 2] = b"\x90\x90"
        report["nx_bypass_patched"] = True
        print(
            f"[+] Patched GetNxSupport IsProcessorFeaturePresent(PF_NX_ENABLED) check "
            f"at offset 0x{jcc_off:X} (74 08 -> 90 90)."
        )
        return data, report

    if (
        len(tail) >= 10
        and tail[0:2] == b"\x90\x90"
        and tail[2:4] == b"\xC7\x03"
        and tail[8] == 0xEB
    ):
        report["nx_bypass_already_patched"] = True
        print(
            f"[*] Notice: GetNxSupport NX check at offset 0x{jcc_off:X} is already patched (90 90)."
        )
        return data, report

    # Variant B (Windows 10 build 21390+):
    #   75 <disp8> E8 <rel32> 83 E8 00  ->  EB <disp8> E8 <rel32> 83 E8 00
    if (
        len(tail) >= 10
        and tail[0] == 0x75
        and tail[2] == 0xE8
        and tail[7:10] == b"\x83\xE8\x00"
    ):
        disp = tail[1]
        data[jcc_off] = 0xEB
        report["nx_bypass_patched"] = True
        print(
            f"[+] Patched GetNxSupport IsProcessorFeaturePresent(PF_NX_ENABLED) branch "
            f"at offset 0x{jcc_off:X} (75 {disp:02X} -> EB {disp:02X})."
        )
        return data, report

    if (
        len(tail) >= 10
        and tail[0] == 0xEB
        and tail[2] == 0xE8
        and tail[7:10] == b"\x83\xE8\x00"
    ):
        report["nx_bypass_already_patched"] = True
        print(
            f"[*] Notice: GetNxSupport NX branch at offset 0x{jcc_off:X} is already patched (EB {tail[1]:02X})."
        )
        return data, report

    print(
        f"[-] Warning: Unrecognized instruction sequence after IsProcessorFeaturePresent(0x0C) "
        f"at offset 0x{jcc_off:X}: {tail[:12].hex()}."
    )
    return data, report


@register_patcher("setup_nx")
def patch_setup_nx_file(
    input_path: str,
    output_path: str = None,
    bypass_nx: bool = True,
) -> bool:
    """
    Patches a Windows 10 Setup compatibility DLL (`appraiser.dll` or `appraiserwc.dll`)
    to bypass CPU NX checks during in-place upgrades.
    """
    if not output_path:
        output_path = input_path

    if not os.path.exists(input_path):
        print(f"[-] Error: Input setup DLL not found: {input_path}")
        return False

    print(f"[*] Reading setup compatibility DLL: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    patched_data, report = patch_setup_nx_bytes(data, bypass_nx=bypass_nx)

    if not (report["nx_bypass_patched"] or report["nx_bypass_already_patched"]):
        print(
            "[-] Error: Could not apply setup_nx bypass patch to this binary."
        )
        return False

    if report["nx_bypass_patched"] or os.path.abspath(output_path) != os.path.abspath(input_path):
        with open(output_path, "wb") as f:
            f.write(patched_data)
        print(f"[+] Written patched binary to: {output_path}")
        if not fix_pe_checksum(output_path):
            print("[-] Warning: Failed to recalculate PE checksum.")

    return True
