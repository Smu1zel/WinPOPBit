/*
 * 64-bit software POPCNT core used by the dynamic 24H2+ POPCNT thunks.
 *
 * Each thunk is `push <src>; call popcnt_core; pop <dst>; ret`, so the core
 * replaces the pushed source with its bit count in place. Uses only baseline
 * x86-64 integer instructions.
 *
 *   In:  [rsp + 0x08] = source value
 *   Out: [rsp + 0x08] = number of set bits (0..64); ZF = (result == 0), CF = OF = SF = 0
 *   All GPRs are preserved.
 */
.intel_syntax noprefix
.code64
.text

popcnt_core:
    push rax
    push rdx
    push r8
    mov rax, [rsp + 0x20]         /* source (3 pushes + return address) */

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

    mov [rsp + 0x20], rax
    test rax, rax                 /* POP/RET below leave RFLAGS intact */
    pop r8
    pop rdx
    pop rax
    ret
__popf_end:
