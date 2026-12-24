.intel_syntax noprefix
.text
# The old dispatcher has already handled AMD=1 and Intel=2. XP decrements ECX
# twice, while Vista decrements once and compares. Each pinned rule supplies
# the exact remaining value for VIA=3; accepting both would also admit a wrong
# vendor value on XP. This difference is covered by the TCG dispatcher tests.
# Admit exactly VIA=3, returning to a declarative JMP to its AMD-format cache
# initializer, as Vista SP2 does. All other values still report 0x5D.
# A real CALL/RET keeps the architectural and shadow return stacks balanced.
.ifndef VIA_REMAINDER
    .error "VIA_REMAINDER must come from the reviewed native dispatcher"
.endif
.if VIA_REMAINDER != 1
    .if VIA_REMAINDER != 2
        .error "VIA_REMAINDER must be 1 (XP) or 2 (Vista)"
    .endif
.endif
    cmp ecx, VIA_REMAINDER
    je via
    mov ecx, 0x5d
    jmp __popf_sym_bugcheck
via:
    ret
__popf_end:
