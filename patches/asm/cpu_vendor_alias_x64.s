.intel_syntax noprefix
.text
# A leaf replacement for one specific vendor strncmp call. Windows x64 ABI:
# RCX points at the original twelve-byte vendor, RDX at its expected literal,
# R8 is its length. Preserve every register except the volatile return EAX.
# MODE=1 adds Hygon to AuthenticAMD; MODE=2 adds Shanghai to CentaurHauls.
# Existing vendors and non-twelve-byte calls tail-jump to the original strncmp.
.if MODE == 1
    .equ FIRST,  0x6f677948             # "Hygo"
    .equ SECOND, 0x6e65476e             # "nGen"
    .equ THIRD,  0x656e6975             # "uine"
.elseif MODE == 2
    .equ FIRST,  0x68532020             # "  Sh"
    .equ SECOND, 0x68676e61             # "angh"
    .equ THIRD,  0x20206961             # "ai  "
.else
    .error "MODE must be 1 (Hygon) or 2 (Shanghai)"
.endif
    cmp r8, 12
    jne fallback
    cmp DWORD PTR [rcx], FIRST
    jne fallback
    cmp DWORD PTR [rcx+4], SECOND
    jne fallback
    cmp DWORD PTR [rcx+8], THIRD
    jne fallback
    xor eax, eax
    ret
fallback:
    jmp __popf_sym_strncmp
__popf_end:
