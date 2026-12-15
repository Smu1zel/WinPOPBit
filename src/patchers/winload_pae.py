import os
import re
from . import register_patcher
from .pe import fix_pe_checksum


def patch_winload_pae_bytes(data: bytearray, force_pae: bool = True) -> tuple:
    """
    Applies the Force PAE patch to a 32-bit x86 winload.exe or winload.efi bytearray
    for CPUs that physically support PAE but do not advertise the PAE flag in
    CPUID.01h:EDX[6] (such as Intel Pentium M Banias, Family 6 Model 9), analogous
    to Linux's `forcepae` boot parameter:

    In OslMain, winload queries CPUID leaf 1 via Archx86Cpuid and tests bit 6 (0x40)
    of EDX:
      - Windows 10 1803 / 22H2:
          push 1                         ; 6A 01
          call Archx86Cpuid              ; E8 xx xx xx xx
          test byte ptr [esp+disp8], 40h ; F6 44 24 xx 40
          je fail_not_pae_capable        ; 0F 84 xx xx xx xx
      - Windows 10 1809 / 1903:
          push 1                         ; 6A 01
          call Archx86Cpuid              ; E8 xx xx xx xx
          test byte ptr [esp+disp32], 40h; F6 84 24 xx xx xx xx 40
          je fail_not_pae_capable        ; 0F 84 xx xx xx xx
      - Windows 10 1507 - 1709:
          push eax; push edi; push esi   ; 50 57 56 (esi = 1)
          call Archx86Cpuid              ; E8 xx xx xx xx
          test byte ptr [esp+disp8], 40h ; F6 44 24 xx 40
          je fail_not_pae_capable        ; 0F 84 xx xx xx xx

    NOPing the conditional jump allows winload to proceed with enabling CR4.PAE and
    booting the Windows 10 x86 PAE kernel.
    """
    report = {
        "pae_patched": False,
        "pae_already_patched": False,
    }

    if force_pae:
        pae_prefix = (
            rb"(?:\x6A\x01|[\x50-\x57]{2,3})\xE8.{4}"
            rb"(?:\xF6\x44\x24.|\xF6\x84\x24.{4}|\xF6\x45.)\x40"
        )
        pae_pattern = re.compile(
            pae_prefix + rb"(\x0F\x84.{4}|\x74.)",
            re.DOTALL,
        )
        already_patched_pattern = re.compile(
            pae_prefix + rb"(?:\x90{6}|\x90{2})",
            re.DOTALL,
        )

        matches = list(pae_pattern.finditer(data))
        if len(matches) == 1:
            jmp_start, jmp_end = matches[0].span(1)
            jmp_len = jmp_end - jmp_start
            data[jmp_start:jmp_end] = b"\x90" * jmp_len
            report["pae_patched"] = True
            print(
                f"[+] Patched OslMain PAE CPUID check at offset 0x{jmp_start:X} (NOPed {jmp_len}-byte je -> force PAE)."
            )
        elif len(matches) > 1:
            offsets = ", ".join(f"0x{m.start(1):X}" for m in matches)
            print(
                f"[-] Warning: Multiple OslMain PAE CPUID check candidates found ({offsets}); skipping to avoid corrupting binary."
            )
        elif already_patched_pattern.search(data):
            report["pae_already_patched"] = True
            print(
                "[*] Notice: OslMain PAE CPUID check is already bypassed (force PAE)."
            )
        else:
            print(
                "[-] Warning: OslMain PAE CPUID check signature not found in winload binary."
            )

    return data, report


@register_patcher("winload_pae")
def patch_winload_pae_file(
    input_path: str,
    output_path: str = None,
    force_pae: bool = True,
    **kwargs,
) -> bool:
    """
    Registered patch routine for Windows Boot Loader Force PAE ('winload_pae').
    Bypasses the CPUID.01h:EDX[6] PAE feature check in 32-bit x86 winload.exe / winload.efi
    so CPUs like Pentium M Banias can boot Windows 10 x86 with PAE forced on.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Winload file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    print(f"[*] Reading winload binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, report = patch_winload_pae_bytes(data, force_pae=force_pae)

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
