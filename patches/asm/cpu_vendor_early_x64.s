.intel_syntax noprefix
.text
# XP/Vista RTM/SP1: the existing AMD case has already failed. Return a vendor
# classification rather than strncmp's ordering: Intel=2, VIA=3, unknown=0.
# The declarative rule adjusts the subsequent zero test and byte assignment.
# Leaf routine: no stack adjustment, nonvolatile writes, or return-address edits.
    cmp r8, 12
    jne unknown
    cmp DWORD PTR [rcx], 0x756e6547     # "Genu"
    jne centaur
    cmp DWORD PTR [rcx+4], 0x49656e69   # "ineI"
    jne centaur
    cmp DWORD PTR [rcx+8], 0x6c65746e   # "ntel"
    jne centaur
    mov eax, 2
    ret
centaur:
    cmp DWORD PTR [rcx], 0x746e6543     # "Cent"
    jne shanghai
    cmp DWORD PTR [rcx+4], 0x48727561   # "aurH"
    jne shanghai
    cmp DWORD PTR [rcx+8], 0x736c7561   # "auls"
    je via
shanghai:
    cmp DWORD PTR [rcx], 0x68532020     # "  Sh"
    jne unknown
    cmp DWORD PTR [rcx+4], 0x68676e61   # "angh"
    jne unknown
    cmp DWORD PTR [rcx+8], 0x20206961   # "ai  "
    jne unknown
via:
    mov eax, 3
    ret
unknown:
    xor eax, eax
    ret
__popf_end:
