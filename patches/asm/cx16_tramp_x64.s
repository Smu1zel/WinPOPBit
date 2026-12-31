/*
 * KiInvalidOpcodeFault #UD trampoline for CMPXCHG16B / LAHF / SAHF.
 *
 * Installed over KiInvalidOpcodeFault's 5-byte prologue.  It decodes the
 * faulting instruction, emulates LOCK CMPXCHG16B through the shim's R10/R11
 * thunks, dispatches LAHF/SAHF to the dedicated stub, and otherwise restores
 * the original prologue and tail-jumps back to the intercepted function.
 *
 * External rel32 targets are supplied by the patcher:
 *   worker -> CMPXCHG16B shim worker entry
 *   r11    -> PREFETCHW-style user/shadow path thunk for R11
 *   r10    -> thunk for R10
 *   lahf   -> LAHF/SAHF stub
 *   back   -> KiInvalidOpcodeFault + 5 (the conventional resume address)
 */

.intel_syntax noprefix
.code64
.text

.globl cx16_tramp
cx16_tramp:
    push r8
    push r9
    push r10
    push r11
    mov  r9, qword ptr [rsp+0x28]
    test r9b, 3
    jz   1f
    swapgs
1:  mov  r8, qword ptr [rsp+0x20]
    cmp  dword ptr [r8], 0xC70F49F0
    jne  8f
    movzx r9d, byte ptr [r8+4]
    cmp  r9b, 0x0A
    je   2f
    cmp  r9b, 0x0B
    jne  9f
    sti
    mov  r8, qword ptr [r11]
    call __popf_sym_r11
    jmp  3f
2:  sti
    mov  r8, qword ptr [r10]
    call __popf_sym_r10
3:  jz   4f
    and  dword ptr [rsp+0x30], 0xFFFFFFBF
    jmp  5f
4:  or   dword ptr [rsp+0x30], 0x40
5:  add  qword ptr [rsp+0x20], 5
    jmp  6f
8:  cmp  word ptr [r8], 0x0D0F
    jne  87f
    movzx r9d, byte ptr [r8+2]
    mov  r10d, r9d
    shr  r10d, 6
    and  r9d, 7
    mov  r11d, 3
    cmp  r9d, 4
    jne  81f
    inc  r11d
81: cmp  r10d, 0
    jne  82f
    cmp  r9d, 5
    jne  84f
    add  r11d, 4
    jmp  84f
82: cmp  r10d, 1
    jne  83f
    inc  r11d
    jmp  84f
83: add  r11d, 4
84: add  qword ptr [rsp+0x20], r11
    jmp  6f
87: mov  r9d, 15
89: dec  r9d
    # LAHF/SAHF ignore operand/address-size overrides (66/67) within the
    # 15-byte x86 instruction limit; keep saved RIP intact on fallback.
    cmp  byte ptr [r8], 0x66
    je   90f
    cmp  byte ptr [r8], 0x67
    je   90f
    cmp  byte ptr [r8], 0x9F
    je   88f
    cmp  byte ptr [r8], 0x9E
    jne  9f
88: jmp  __popf_sym_lahf
90: inc  r8
    test r9d, r9d
    jnz  89b
    jmp  9f
6:  cli
    # Consume the fault's automatic RF so the next instruction's breakpoint fires.
    and  dword ptr [rsp+0x30], ~0x10000
    mov  r9, qword ptr [rsp+0x28]
    test r9b, 3
    jz   85f
    swapgs
85: pop  r11
    pop  r10
    pop  r9
    pop  r8
    # If saved TF was set, arm live TF for IRET itself so hardware delivers
    # #DB immediately at the completed instruction's next RIP with DR6.BS.
    test dword ptr [rsp+0x10], 0x100
    jz   86f
    pushfq
    or   qword ptr [rsp], 0x100
    popfq
86: iretq
9:  mov  r10, qword ptr [rsp+0x28]
    test r10b, 3
    jz   7f
    swapgs
7:  pop  r11
    pop  r10
    pop  r9
    pop  r8
    sub  rsp, 8
    push rbp
    jmp  __popf_sym_back
__popf_end:
