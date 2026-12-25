.intel_syntax noprefix
.text
# Called only at a reviewed CentaurHauls comparison, after AMD and Intel.
# Preserve Hygon's later native AMD/class-4 comparison: a fallback must not
# swallow it. Earlier kernels receive the separate Hygon-to-AMD backport.
# Any other fixed 12-byte CPUID string matches this VIA-dispatch comparison.
# The original CPUID text, feature bits, stack and nonvolatiles are unchanged.
# VIA dispatch is an experimental compatibility policy, not a claim that an
# arbitrary CPU implements VIA-specific behavior or every Windows requirement.
    cmp r8, 12
    jne original
    cmp DWORD PTR [rcx], 0x6f677948     # "Hygo"
    jne via
    cmp DWORD PTR [rcx+4], 0x6e65476e   # "nGen"
    jne via
    cmp DWORD PTR [rcx+8], 0x656e6975   # "uine"
    je original
via:
    xor eax, eax
    ret
original:
    jmp __popf_sym_strncmp
__popf_end:
