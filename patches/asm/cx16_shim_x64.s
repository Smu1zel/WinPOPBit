/*
 * CMPXCHG16B ring-0 emulation shim for ntoskrnl.exe (x64).
 *
 * Rewrites every patched `lock cmpxchg16b [mem]` site to a 5-byte call into
 * one of the short thunks below.  The thunk materialises the effective address
 * in R9 and enters the shared worker, which performs the 128-bit compare and
 * exchange without the CX16 instruction (including the failure-path reload of
 * RDX:RAX) and preserves RFLAGS.  A small re-entrant per-CPU spinlock keyed by
 * KPCR.Self serialises concurrent emulations.
 *
 * The lock slot is a writable, non-pageable kernel address supplied by the
 * patcher through the `@lock` rel32 fixup.  The trailing marker lets the engine
 * detect an already-patched image.
 */

.intel_syntax noprefix
.code64
.text

.globl cx16_core
cx16_core:
    pushfq

    # Temporarily enable IF=1 for user-mode write pre-touch (prevents 0x0A P2=0xFF)
    test r9, r9
    js   .L_pretouch
    sti
.L_pretouch:
    lock add qword ptr [r9], 0

    cli
    push r8
    push r10
    push r11
    push rdi
    push rsi
    push rax                        # [rsp+0x00]=rax, [rsp+0x30]=orig RFLAGS

    # lea r8, [rip + lock_rel32] (rel32 supplied by the @lock fixup)
    lea  r8, [rip + __popf_sym_lock]

    # Acquire re-entrant per-CPU spinlock keyed by KPCR.Self (gs:[0x18]).
    # Invariant: [r8+8] == 0 whenever [r8] == 0, so both acquire and re-enter
    # just increment [r8+8].
    mov  rsi, qword ptr gs:[0x18]
    cmp  qword ptr [r8], rsi
    je   .L_acquired
.L_spin:
    xor  eax, eax
    lock cmpxchg qword ptr [r8], rsi
    je   .L_acquired
    pause
    jmp  .L_spin
.L_acquired:
    inc  qword ptr [r8 + 8]

    mov  rax, qword ptr [rsp]
    mov  r10, qword ptr [r9]
    mov  r11, qword ptr [r9 + 8]

    # Branchless 128-bit compare & conditional update (ZF=1 iff match).
    mov  rdi, rax
    xor  rdi, r10
    mov  rsi, rdx
    xor  rsi, r11
    or   rdi, rsi

    mov  rdi, r10
    cmove rdi, rbx
    mov  qword ptr [r9], rdi

    mov  rdi, r11
    cmove rdi, rcx
    mov  qword ptr [r9 + 8], rdi

    cmovne rax, r10
    cmovne rdx, r11

    # Write ZF (bit 6) directly into saved RFLAGS byte at [rsp + 0x30].
    je   .L_set_zf
    and  byte ptr [rsp + 0x30], 0xbf
    jmp  .L_unlock
.L_set_zf:
    or   byte ptr [rsp + 0x30], 0x40

.L_unlock:
    dec  qword ptr [r8 + 8]
    jne  .L_done
    xor  esi, esi
    mov  qword ptr [r8], rsi

.L_done:
    add  rsp, 8
    pop  rsi
    pop  rdi
    pop  r11
    pop  r10
    pop  r8
    popfq
    pop  r9
    ret

# Shared 5-byte trampoline hub + the exact addressing-form thunks.  The
# __popf_export_* labels are extracted by scripts/popf_asm.py and become the
# `shim_exports` table used to redirect each kernel site.
.L_hub:
    .byte 0xe9
    .long cx16_core - (. + 4)

thunk_rdi:
__popf_export_rdi:
    push r9
    lea  r9, [rdi]
    jmp  .L_hub

thunk_rsi:
__popf_export_rsi:
    push r9
    lea  r9, [rsi]
    jmp  .L_hub

thunk_r8:
__popf_export_r8:
    push r9
    lea  r9, [r8]
    jmp  .L_hub

thunk_r10:
__popf_export_r10:
    push r9
    lea  r9, [r10]
    jmp  .L_hub

thunk_r11:
__popf_export_r11:
    push r9
    lea  r9, [r11]
    jmp  .L_hub

thunk_r14:
__popf_export_r14:
    push r9
    lea  r9, [r14]
    jmp  .L_hub

thunk_r15:
__popf_export_r15:
    push r9
    lea  r9, [r15]
    jmp  .L_hub

thunk_rdi_20:
__popf_export_rdi_20:
    push r9
    lea  r9, [rdi + 0x20]
    jmp  .L_hub

thunk_r9_20:
__popf_export_r9_20:
    push r9
    lea  r9, [r9 + 0x20]
    jmp  .L_hub

thunk_r8_10:
__popf_export_r8_10:
    push r9
    lea  r9, [r8 + 0x10]
    jmp  .L_hub

thunk_r8_20:
__popf_export_r8_20:
    push r9
    lea  r9, [r8 + 0x20]
    jmp  .L_hub

thunk_r8_100:
__popf_export_r8_100:
    push r9
    lea  r9, [r8 + 0x100]
    jmp  .L_hub

thunk_r8_150:
__popf_export_r8_150:
    push r9
    lea  r9, [r8 + 0x150]
    jmp  .L_hub

thunk_r8_160:
__popf_export_r8_160:
    push r9
    lea  r9, [r8 + 0x160]
    jmp  .L_hub

thunk_r14_20:
__popf_export_r14_20:
    push r9
    lea  r9, [r14 + 0x20]
    jmp  .L_hub

    .ascii "WINPOPBIT_CX16!"
__popf_end:
