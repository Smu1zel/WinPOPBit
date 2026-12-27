/*
 * 64-bit software POPCNT core used by the dynamic 24H2+ POPCNT thunks.
 *
 * Thunks pass the 64-bit source directly in RAX (avoiding stack store-to-load
 * forwarding stalls on the critical path):
 *   - dst == rax: `mov rax, <src>; jmp popcnt_core` (or `call popcnt_core` if src == rax)
 *   - dst != rax: `push rax; [mov rax, <src>]; call popcnt_core; mov <dst>, rax; pop rax; ret`
 *
 * Uses only baseline x86-64 integer instructions (works on Athlon 64, P4, Core 2, VIA).
 *
 *   In:  RAX = 64-bit source value
 *   Out: RAX = number of set bits (0..64); ZF = (result == 0), CF = OF = SF = 0
 *        (PF/AF follow `test rax, rax`; no kernel code checks PF/AF after POPCNT)
 *   All other GPRs are preserved.
 */
.intel_syntax noprefix
.code64
.text

popcnt_core:
    push rdx
    push r8

    /* x -= (x >> 1) & 0x5555... : 2-bit counts */
    mov rdx, rax
    shr rdx, 1
    movabs r8, 0x5555555555555555
    and rdx, r8
    sub rax, rdx

    /* x = (x & 0x3333...) + ((x >> 2) & 0x3333...) : 4-bit counts */
    movabs r8, 0x3333333333333333
    mov rdx, rax
    and rax, r8
    shr rdx, 2
    and rdx, r8
    add rax, rdx

    /* x = (x + (x >> 4)) & 0x0F0F... : 8-bit counts */
    mov rdx, rax
    shr rdx, 4
    add rax, rdx
    movabs r8, 0x0F0F0F0F0F0F0F0F
    and rax, r8

    /* Sum all bytes into the top byte */
    movabs r8, 0x0101010101010101
    imul rax, r8
    shr rax, 56

    test rax, rax                 /* POP/RET/MOV in core & thunk leave RFLAGS intact */
    pop r8
    pop rdx
    ret
__popf_end:
