# ud_handler.s — Standalone Generic x86-64 #UD Handler for Win11 23H2 (710 bytes)
#
# Handles Ring 3 / Ring 0 #UD faults on CPUs lacking CX16 / PREFETCHW / LAHF_LM
# (verified on real AMD Athlon 64 2800+ ClawHammer SH7-CG running Win11 23H2):
#   1. Generic CMPXCHG16B: [F0] (48..4F) 0F C7 /1 (any ModRM/SIB/disp/RIP-rel)
#      delegating to shim.bin's cx16_core
#   2. Generic PREFETCHW:  [40..4F] 0F 0D (any ModRM/SIB/disp)
#   3. LAHF (0x9F) / SAHF (0x9E)
#   4. Clean fallback to KiInvalidOpcodeFault + 5 (`sub rsp, 8; push rbp; jmp`)
#
# Build (produces exact 710-byte ud_handler.bin):
#   as --64 ud_handler.s -o ud_handler.o
#   objcopy -O binary -j .text ud_handler.o ud_handler.bin
#
# Placeholders (each appears EXACTLY ONCE):
#   1. `44 33 22 11` (0x11223344) at offset 0x18E -> rel32 to shim.bin (cx16_core)
#   2. `88 77 66 55` (0x55667788) at offset 0x2C2 -> rel32 to KiInvalidOpcodeFault + 5
#
# Must reside in a non-paged executable section (e.g. KVASCODE, Ch=0x68000020).
# Hook KiInvalidOpcodeFault+0 (original 5 bytes: `48 83 ec 08 55`) with `jmp ud_handler`.

.intel_syntax noprefix
.code64
.text

.globl ud_handler
ud_handler:
    cli
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push qword ptr [rsp + 0x70]     # orig RSP (11 pushes = 0x58, +0x18 = 0x70)
    push rbx
    push rdx
    push rcx
    push rax

    # Stack layout:
    #   [rsp + 0x00 .. 0x78] = regs[0..15] (RAX,RCX,RDX,RBX,origRSP,RBP,RSI,RDI,R8..R15)
    #   [rsp + 0x80] = RIP, [rsp + 0x88] = CS, [rsp + 0x90] = RFLAGS, [rsp + 0x98] = RSP, [rsp + 0xA0] = SS
    test byte ptr [rsp + 0x88], 3
    jz   .L_no_swapgs_in
    swapgs
.L_no_swapgs_in:

    # --- 1. Generic CMPXCHG16B ---
    mov  rsi, [rsp + 0x80]
    cmp  byte ptr [rsi], 0xF0
    jne  .L_cx16_no_lock
    inc  rsi
.L_cx16_no_lock:
    movzx r12d, byte ptr [rsi]      # r12d = REX
    mov  eax, r12d
    and  eax, 0xF8
    cmp  eax, 0x48                  # REX.W = 1 (0x48..0x4F)
    jne  .L_check_prefetchw
    cmp  word ptr [rsi + 1], 0xC70F
    jne  .L_check_prefetchw
    movzx ecx, byte ptr [rsi + 3]   # ecx = ModRM
    mov  eax, ecx
    and  eax, 0x38
    cmp  eax, 0x08                  # reg == 1 (/1)
    jne  .L_check_prefetchw
    mov  r13d, ecx
    shr  r13d, 6                    # r13d = mod (0..3)
    cmp  r13d, 3
    je   .L_check_prefetchw

    add  rsi, 4
    mov  r14d, ecx
    and  r14d, 7                    # r14d = rm (0..7)
    xor  r9, r9

    cmp  r14d, 4
    je   .L_cx16_sib

    # No SIB
    test r13d, r13d
    jnz  .L_cx16_nosib_base
    cmp  r14d, 5                    # mod==0 && rm==5 -> RIP-relative
    jne  .L_cx16_nosib_base
    movsxd rax, dword ptr [rsi]
    add  rsi, 4
    lea  r9, [rsi + rax]
    jmp  .L_cx16_ea_ready

.L_cx16_nosib_base:
    mov  eax, r12d
    and  eax, 1
    shl  eax, 3
    or   eax, r14d
    mov  r9, [rsp + rax*8]
    jmp  .L_cx16_disp

.L_cx16_sib:
    movzx edi, byte ptr [rsi]       # edi = SIB
    inc  rsi
    mov  eax, edi
    shr  eax, 3
    and  eax, 7
    mov  edx, r12d
    and  edx, 2
    shl  edx, 2
    or   eax, edx                   # index reg (0..15)
    cmp  eax, 4                     # RSP (4) = no index; R12 (12) = valid
    je   .L_cx16_sib_base
    mov  r9, [rsp + rax*8]
    mov  ecx, edi
    shr  ecx, 6
    shl  r9, cl

.L_cx16_sib_base:
    mov  eax, edi
    and  eax, 7
    test r13d, r13d
    jnz  .L_cx16_sib_has_base
    cmp  eax, 5                     # mod==0 && sib.base==5 -> disp32 only
    jne  .L_cx16_sib_has_base
    movsxd rax, dword ptr [rsi]
    add  rsi, 4
    add  r9, rax
    jmp  .L_cx16_ea_ready

.L_cx16_sib_has_base:
    mov  edx, r12d
    and  edx, 1
    shl  edx, 3
    or   eax, edx
    add  r9, [rsp + rax*8]

.L_cx16_disp:
    cmp  r13d, 1
    je   .L_cx16_disp8
    cmp  r13d, 2
    je   .L_cx16_disp32
    jmp  .L_cx16_ea_ready
.L_cx16_disp8:
    movsx rax, byte ptr [rsi]
    inc  rsi
    add  r9, rax
    jmp  .L_cx16_ea_ready
.L_cx16_disp32:
    movsxd rax, dword ptr [rsi]
    add  rsi, 4
    add  r9, rax

.L_cx16_ea_ready:
    # Reject user-mode access to kernel-space EA (bit 63 == 1)
    test byte ptr [rsp + 0x88], 3
    jz   .L_cx16_do_cas
    test r9, r9
    js   .L_fallback

.L_cx16_do_cas:
    mov  rax, [rsp + 0x00]
    mov  rcx, [rsp + 0x08]
    mov  rdx, [rsp + 0x10]
    mov  rbx, [rsp + 0x18]

    call .L_shim_trampoline

    mov  [rsp + 0x00], rax
    mov  [rsp + 0x10], rdx
    je   .L_cx16_set_zf
    and  dword ptr [rsp + 0x90], ~0x40
    jmp  .L_cx16_done
.L_cx16_set_zf:
    or   dword ptr [rsp + 0x90], 0x40
.L_cx16_done:
    mov  [rsp + 0x80], rsi
    jmp  .L_ud_exit

.L_shim_trampoline:
    push r9
    # Placeholder #1: jmp cx16_core (shim.bin + 0)
    .byte 0xe9
    .long 0x11223344

    # --- 2. Generic PREFETCHW (with optional REX 40..4F) ---
.L_check_prefetchw:
    mov  rsi, [rsp + 0x80]
    movzx eax, byte ptr [rsi]
    and  eax, 0xF0
    cmp  eax, 0x40
    jne  .L_pfw_no_rex
    inc  rsi
.L_pfw_no_rex:
    cmp  word ptr [rsi], 0x0D0F
    jne  .L_check_lahf_sahf
    add  rsi, 2
    movzx ecx, byte ptr [rsi]
    inc  rsi
    mov  eax, ecx
    shr  eax, 6
    cmp  eax, 3
    je   .L_fallback
    and  ecx, 7
    cmp  ecx, 4
    jne  .L_pfw_nosib
    movzx edx, byte ptr [rsi]
    inc  rsi
    and  edx, 7
    test eax, eax
    jnz  .L_pfw_disp
    cmp  edx, 5
    jne  .L_pfw_done
    add  rsi, 4
    jmp  .L_pfw_done
.L_pfw_nosib:
    test eax, eax
    jnz  .L_pfw_disp
    cmp  ecx, 5
    jne  .L_pfw_done
    add  rsi, 4
    jmp  .L_pfw_done
.L_pfw_disp:
    cmp  eax, 1
    jne  .L_pfw_disp32
    inc  rsi
    jmp  .L_pfw_done
.L_pfw_disp32:
    add  rsi, 4
.L_pfw_done:
    mov  [rsp + 0x80], rsi
    jmp  .L_ud_exit

    # --- 3. LAHF (0x9F) / SAHF (0x9E) ---
.L_check_lahf_sahf:
    mov  rsi, [rsp + 0x80]
    movzx eax, byte ptr [rsi]
    cmp  al, 0x9F
    jne  .L_check_sahf
    mov  edx, dword ptr [rsp + 0x90]
    and  edx, 0xD5
    or   edx, 0x02
    mov  byte ptr [rsp + 0x01], dl
    inc  qword ptr [rsp + 0x80]
    jmp  .L_ud_exit

.L_check_sahf:
    cmp  al, 0x9E
    jne  .L_fallback
    movzx edx, byte ptr [rsp + 0x01]
    and  edx, 0xD5
    and  dword ptr [rsp + 0x90], ~0xD5
    or   dword ptr [rsp + 0x90], edx
    inc  qword ptr [rsp + 0x80]
    jmp  .L_ud_exit

    # --- 4. Emulated exit ---
.L_ud_exit:
    cli
    test byte ptr [rsp + 0x88], 3
    jz   .L_no_swapgs_out
    swapgs
.L_no_swapgs_out:
    pop  rax
    pop  rcx
    pop  rdx
    pop  rbx
    add  rsp, 8
    pop  rbp
    pop  rsi
    pop  rdi
    pop  r8
    pop  r9
    pop  r10
    pop  r11
    pop  r12
    pop  r13
    pop  r14
    pop  r15
    iretq

    # --- 5. Fallback to original KiInvalidOpcodeFault + 5 ---
.L_fallback:
    cli
    test byte ptr [rsp + 0x88], 3
    jz   .L_no_swapgs_fb
    swapgs
.L_no_swapgs_fb:
    pop  rax
    pop  rcx
    pop  rdx
    pop  rbx
    add  rsp, 8
    pop  rbp
    pop  rsi
    pop  rdi
    pop  r8
    pop  r9
    pop  r10
    pop  r11
    pop  r12
    pop  r13
    pop  r14
    pop  r15
    sub  rsp, 8
    push rbp
    # Placeholder #2: jmp KiInvalidOpcodeFault + 5
    .byte 0xe9
    .long 0x55667788
