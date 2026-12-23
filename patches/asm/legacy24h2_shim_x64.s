/*
 * Legacy 24H2/25H2/26H2 CX16 shim base (288 bytes) recovered from the old
 * src/asm/shim.s.  Unlike cx16_shim_x64.s this variant keeps the
 * 44 33 22 11 lock placeholder that the legacy 24H2 op patches in place,
 * and is extended at runtime by the two 24H2 EXTRA_CX16 thunks.
 */
# shim.s â Compact Ring 0 Re-entrant CMPXCHG16B Shim v3.1 (288 bytes / 0x120)
#
# Fits all Windows 10/11 code caves (including Win10 2004 304B, 1909 400B, 22H2 416B,
# Win10 1511, Win11 23H2, and Win11 27H2) while keeping every v3 safety guarantee:
#   - User-mode `sti` + `lock add qword ptr [r9], 0` write pre-touch (no 0x0A P2=0xFF)
#   - `cli` critical section + re-entrant KPCR.Self (`[r8+0]`) + depth (`[r8+8]`) spinlock
#   - Branchless 128-bit CAS + full `pushfq`/`popfq` flag preservation
#   - Single `44 33 22 11` placeholder + all 15 exact `_place()` thunks
#
# Build (produces exact 288-byte shim.bin):
#   as --64 shim.s -o shim.o
#   objcopy -O binary -j .text shim.o shim.bin

.intel_syntax noprefix
.code64
.text

.globl cx16_core
cx16_core:
    pushfq

    # If called with IF=1 (e.g. Ring 0 PASSIVE_LEVEL paged pool), pre-touch
    # before disabling interrupts.  When called with IF=0 (Ring 0 DIRQL/CLI, or
    # from ud_handler_24h2 after its cli + PTE residency verification loop),
    # NEVER re-enable interrupts so the preemption/trimming window stays closed.
    test byte ptr [rsp + 1], 2
    jz   .L_already_cli
    lock add qword ptr [r9], 0
    cli
.L_already_cli:
    push r8
    push r10
    push r11
    push rdi
    push rsi
    push rax                        # [rsp+0x00]=rax, [rsp+0x30]=orig RFLAGS

    # Placeholder: lea r8, [rip + lock_rel32] (patched by _place)
    .byte 0x4c, 0x8d, 0x05
    .long 0x11223344

    # Acquire re-entrant per-CPU spinlock keyed by KPCR.Self (gs:[0x18])
    # Invariant: [r8+8] == 0 whenever [r8] == 0, so both acquire and re-enter just `inc [r8+8]`.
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

    # Branchless 128-bit compare & conditional update (ZF=1 iff match)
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

    # Write ZF (bit 6) directly into saved RFLAGS byte at [rsp + 0x30]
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

# ============================================================================
# Shared 5-byte trampoline hub + 15 exact _place() thunks using 2-byte jmp rel8
# ============================================================================

.L_hub:
    .byte 0xe9
    .long cx16_core - (. + 4)

.globl thunk_rdi
thunk_rdi:
    push r9
    lea  r9, [rdi]
    jmp  .L_hub

.globl thunk_rsi
thunk_rsi:
    push r9
    lea  r9, [rsi]
    jmp  .L_hub

.globl thunk_r8
thunk_r8:
    push r9
    lea  r9, [r8]
    jmp  .L_hub

.globl thunk_r10
thunk_r10:
    push r9
    lea  r9, [r10]
    jmp  .L_hub

.globl thunk_r11
thunk_r11:
    push r9
    lea  r9, [r11]
    jmp  .L_hub

.globl thunk_r14
thunk_r14:
    push r9
    lea  r9, [r14]
    jmp  .L_hub

.globl thunk_r15
thunk_r15:
    push r9
    lea  r9, [r15]
    jmp  .L_hub

.globl thunk_rdi_20
thunk_rdi_20:
    push r9
    lea  r9, [rdi + 0x20]
    jmp  .L_hub

.globl thunk_r9_20
thunk_r9_20:
    push r9
    lea  r9, [r9 + 0x20]
    jmp  .L_hub

.globl thunk_r8_10
thunk_r8_10:
    push r9
    lea  r9, [r8 + 0x10]
    jmp  .L_hub

.globl thunk_r8_20
thunk_r8_20:
    push r9
    lea  r9, [r8 + 0x20]
    jmp  .L_hub

.globl thunk_r8_100
thunk_r8_100:
    push r9
    lea  r9, [r8 + 0x100]
    jmp  .L_hub

.globl thunk_r8_150
thunk_r8_150:
    push r9
    lea  r9, [r8 + 0x150]
    jmp  .L_hub

.globl thunk_r8_160
thunk_r8_160:
    push r9
    lea  r9, [r8 + 0x160]
    jmp  .L_hub

.globl thunk_r14_20
thunk_r14_20:
    push r9
    lea  r9, [r14 + 0x20]
    jmp  .L_hub

    # Pad to 288 bytes (0x120)
    .rept 4
    nop
    .endr
__popf_end:
