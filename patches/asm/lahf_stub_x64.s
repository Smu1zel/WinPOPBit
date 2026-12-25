/*
 * LAHF/SAHF emulation stub entered from the KiInvalidOpcodeFault trampoline
 * on CPUs without the LAHF_LM feature.  The stub inspects the opcode at the
 * saved RIP, updates AH or RFLAGS accordingly, advances the saved RIP, and
 * returns with iretq.  It expects the trampoline's register frame:
 *   [rsp+0x20] = saved RIP, [rsp+0x28] = saved CS, [rsp+0x30] = saved RFLAGS.
 */

.intel_syntax noprefix
.code64
.text

.globl lahfstub
lahfstub:
    cmp  byte ptr [r8], 0x9F
    jne  1f
    mov  r10d, dword ptr [rsp+0x30]
    and  r10d, 0xD5
    or   r10d, 0x02
    mov  r11, rax
    mov  r9, 0xFFFFFFFFFFFF00FF
    and  r11, r9
    shl  r10, 8
    or   r11, r10
    mov  rax, r11
    jmp  2f
1:  mov  r9, rax
    shr  r9, 8
    and  r9d, 0xFF
    and  r9d, 0xD5
    and  dword ptr [rsp+0x30], 0xFFFFFF2A
    or   dword ptr [rsp+0x30], r9d
2:  inc  r8
    mov  qword ptr [rsp+0x20], r8
    cli
    # Consume the fault's automatic RF so the next instruction's breakpoint fires.
    and  dword ptr [rsp+0x30], ~0x10000
    mov  r9, qword ptr [rsp+0x28]
    test r9b, 3
    jz   3f
    swapgs
3:  pop  r11
    pop  r10
    pop  r9
    pop  r8
    # If saved TF was set, arm live TF for IRET itself so hardware delivers
    # #DB immediately at the completed instruction's next RIP with DR6.BS.
    test dword ptr [rsp+0x10], 0x100
    jz   4f
    pushfq
    or   qword ptr [rsp], 0x100
    popfq
4:  iretq
__popf_end:
