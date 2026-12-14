import os
import re
from . import register_patcher
from .pe import fix_pe_checksum


def patch_winload_bytes(
    data: bytearray, patch_ci_filter: bool = True, patch_boot_options: bool = True
) -> tuple:
    """
    Applies the winload Code Integrity (CI) and boot options bypass modifications:

    1. ImgpFilterValidationFailure -> xor eax, eax; ret (31 C0 C3):
       Forces the Code Integrity validation filter to return STATUS_SUCCESS (0),
       preventing winload from rejecting the patched ntoskrnl.exe binary.

    2. BlRemoveBootOption Stripping NOPs:
       NOPs out calls to BlRemoveBootOption that strip critical boot options:
       - 0x16000048: nointegritychecks
       - 0x260000E1: testsigning
       Preserving these options avoids having to enter the legacy F8 menu on every boot.
    """
    report = {
        "ci_filter_patched": False,
        "ci_filter_already_patched": False,
        "nointegritychecks_patched": False,
        "testsigning_patched": False,
    }

    # 1. Patch ImgpFilterValidationFailure
    if patch_ci_filter:
        # Match ImgpFilterValidationFailure specifically:
        # x64 prologue (mov rax, rsp; mov [rax+...], reg ...) followed by
        # cmp edx, 0xC0000428 (STATUS_INVALID_IMAGE_HASH) and
        # cmp edx, 0xC0000605 (STATUS_IMAGE_CERT_EXPIRED).
        # Note: matching only the generic MSVC prologue hits 10-20 unrelated
        # functions in winload.exe / winload.efi.
        filter_pattern = re.compile(
            rb"\x48\x8B\xC4(?:\x48\x89[\x40-\x78].){2,5}.{4,28}?\x81\xFA\x28\x04\x00\xC0.{2,10}?\x81\xFA\x05\x06\x00\xC0",
            re.DOTALL,
        )
        already_patched_pattern = re.compile(
            rb"\x31\xC0\xC3(?:\x48\x89[\x40-\x78].){2,5}.{4,28}?\x81\xFA\x28\x04\x00\xC0.{2,10}?\x81\xFA\x05\x06\x00\xC0",
            re.DOTALL,
        )

        matches = list(filter_pattern.finditer(data))
        if len(matches) == 1:
            filter_idx = matches[0].start()
            data[filter_idx : filter_idx + 3] = bytes.fromhex("31C0C3")
            report["ci_filter_patched"] = True
            print(
                f"[+] Patched ImgpFilterValidationFailure at offset 0x{filter_idx:X} (31 C0 C3 -> force STATUS_SUCCESS)."
            )
        elif len(matches) > 1:
            offsets = ", ".join(f"0x{m.start():X}" for m in matches)
            print(
                f"[-] Warning: Multiple ImgpFilterValidationFailure candidates found ({offsets}); skipping to avoid corrupting binary."
            )
        elif already_patched_pattern.search(data):
            report["ci_filter_already_patched"] = True
            print(
                "[*] Notice: ImgpFilterValidationFailure is already patched (31 C0 C3)."
            )
        else:
            print(
                "[-] Warning: ImgpFilterValidationFailure signature not found in winload binary."
            )

    # 2. Patch BlRemoveBootOption calls
    if patch_boot_options:
        # Locate the back-to-back OslMain stripping calls for:
        # - 0x16000048 (nointegritychecks): mov edx, 0x16000048 (BA 48 00 00 16)
        # - 0x260000E1 (testsigning):       mov edx, 0x260000E1 (BA E1 00 00 26)
        sig_opt1 = bytes.fromhex("BA48000016")
        sig_opt2 = bytes.fromhex("BAE1000026")

        idx1 = -1
        idx2 = -1
        search_pos = 0
        while True:
            cand1 = data.find(sig_opt1, search_pos)
            if cand1 == -1:
                break
            cand2 = data.find(sig_opt2, cand1, min(cand1 + 64, len(data)))
            if cand2 != -1:
                idx1, idx2 = cand1, cand2
                break
            search_pos = cand1 + 1

        if idx1 == -1:
            idx1 = data.find(sig_opt1)
        if idx2 == -1:
            idx2 = data.find(sig_opt2)

        # 2a. Option 0x16000048 (nointegritychecks)
        if idx1 != -1:
            end1 = min(idx1 + 20, idx2 if idx2 > idx1 else len(data), len(data))
            if b"\x90" * 5 in data[idx1 + 5 : end1]:
                report["nointegritychecks_patched"] = True
                print(
                    "[*] Notice: BlRemoveBootOption(nointegritychecks) call is already NOPed."
                )
            else:
                for i in range(idx1 + 5, end1):
                    if data[i] == 0xE8:
                        data[i : i + 5] = b"\x90" * 5
                        report["nointegritychecks_patched"] = True
                        print(
                            f"[+] NOPed out BlRemoveBootOption(nointegritychecks) call at offset 0x{i:X}."
                        )
                        break
        else:
            print(
                "[-] Notice: nointegritychecks (0x16000048) removal signature not found."
            )

        # 2b. Option 0x260000E1 (testsigning)
        if idx2 != -1:
            end2 = min(idx2 + 20, len(data))
            if b"\x90" * 5 in data[idx2 + 5 : end2]:
                report["testsigning_patched"] = True
                print(
                    "[*] Notice: BlRemoveBootOption(testsigning) call is already NOPed."
                )
            else:
                for i in range(idx2 + 5, end2):
                    if data[i] == 0xE8:
                        data[i : i + 5] = b"\x90" * 5
                        report["testsigning_patched"] = True
                        print(
                            f"[+] NOPed out BlRemoveBootOption(testsigning) call at offset 0x{i:X}."
                        )
                        break
        else:
            print("[-] Notice: testsigning (0x260000E1) removal signature not found.")

    return data, report


@register_patcher("winload")
def patch_winload_file(
    input_path: str,
    output_path: str = None,
    patch_ci_filter: bool = True,
    patch_boot_options: bool = True,
    **kwargs,
) -> bool:
    """
    Registered patch routine for Windows Boot Loader ('winload').
    Reads winload.exe or winload.efi, applies CI filter and boot option patches,
    writes output, and recalculates PE checksum.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Winload file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    print(f"[*] Reading winload binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, report = patch_winload_bytes(
        data, patch_ci_filter, patch_boot_options
    )

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
