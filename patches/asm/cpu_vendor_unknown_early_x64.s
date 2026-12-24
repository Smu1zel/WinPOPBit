.intel_syntax noprefix
.text
# XP/Vista RTM/SP1: AMD and backported Hygon have already been recognized.
# Return Intel=2 for GenuineIntel; use the VIA=3 compatibility dispatch for
# every other 12-byte vendor. The paired POPF rule stores AL and checks zero.
# An unexpected comparison length remains rejected, without reading its data.
# Ordinary CALL/RET; no stack or nonvolatile-register changes.
    cmp r8, 12
    jne invalid
    cmp DWORD PTR [rcx], 0x756e6547     # "Genu"
    jne via
    cmp DWORD PTR [rcx+4], 0x49656e69   # "ineI"
    jne via
    cmp DWORD PTR [rcx+8], 0x6c65746e   # "ntel"
    jne via
    mov eax, 2
    ret
via:
    mov eax, 3
    ret
invalid:
    xor eax, eax
    ret
__popf_end:
