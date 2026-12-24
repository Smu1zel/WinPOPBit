/*
 * Windows 11 24H2..27H2 generic #UD handler (CMPXCHG16B, POPCNT, PREFETCHW, LAHF, SAHF).
 *
 * Handles both 64-bit (Ring 0 CS=0x10, Ring 3 CS=0x33) and 32-bit WOW64
 * compatibility mode (Ring 3 CS=0x23) instructions cleanly:
 *   - No REX prefix decoding in 32-bit WOW64 mode (CS == 0x23)
 *   - mod=0, rm=5 decoded as absolute 32-bit [disp32] in WOW64 and [RIP+disp32] in 64-bit
 *   - 32-bit EA wrap-around and Ring 3 canonical/NULL-page pointer validation
 *
 * Patch sentinels expected by src/core/legacy_native.py:
 *   - 0x11223344: rel32 target of CX16 atomic shim (`push r9; jmp rel32`)
 *   - 0x22334455: rel32 target of `call MiGetPteAddress` (or 5x NOP if unavailable)
 *   - `48 83 ec 08 55 e9 88 77 66 55`: fallback trampoline (`sub rsp, 8; push rbp; jmp KiInvalidOpcodeFault+5`)
 *     (overwritten by legacy_native.py with `jmp ud_handler_27h2_ext` on 27H2+)
 */
.intel_syntax noprefix
.code64
.text

/* Stack layout after pushing all 16 GPRs (128 bytes = 0x80):
 *   [rsp + 0x00..0x78] : GPR 0..15 (rax,rcx,rdx,rbx,orig_rsp,rbp,rsi,rdi,r8..r15)
 *   [rsp + 0x80]       : IRET RIP
 *   [rsp + 0x88]       : IRET CS
 *   [rsp + 0x90]       : IRET RFLAGS
 *   [rsp + 0x98]       : IRET orig RSP
 */
ud24_entry:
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
    push qword ptr [rsp + 0x70]   /* orig RSP from IRET frame (11*8 + 0x18) */
    push rbx
    push rdx
    push rcx
    push rax

    test byte ptr [rsp + 0x88], 3
    jz .L_no_swapgs_in
    swapgs
.L_no_swapgs_in:
    /* Restore IF=1 when the faulting context had interrupts enabled so reading
     * Ring 3 instruction bytes [rsi] or data operands [r9] can page-fault safely
     * at PASSIVE_LEVEL instead of bugchecking IRQL_NOT_LESS_OR_EQUAL (0x0A, 0xFF). */
    test dword ptr [rsp + 0x90], 0x200
    jz .L_no_sti_in
    sti
.L_no_sti_in:

    /* =====================================================================
     * 1. [LOCK] REX.W 0F C7 /1 m128 — CMPXCHG16B (64-bit mode only)
     * ===================================================================== */
    cmp word ptr [rsp + 0x88], 0x23
    je .L_try_popcnt              /* CMPXCHG16B does not exist in 32-bit WOW64 */

    mov rsi, [rsp + 0x80]
    cmp byte ptr [rsi], 0xF0
    jne .L_cx_nolock
    inc rsi
.L_cx_nolock:
    movzx r12d, byte ptr [rsi]
    mov eax, r12d
    and eax, 0xF8
    cmp eax, 0x48                 /* REX.W required */
    jne .L_try_popcnt
    cmp word ptr [rsi + 1], 0xC70F
    jne .L_try_popcnt
    movzx ecx, byte ptr [rsi + 3]
    mov eax, ecx
    and eax, 0x38
    cmp eax, 0x08                 /* /1 */
    jne .L_try_popcnt
    mov r13d, ecx
    shr r13d, 6
    cmp r13d, 3                   /* memory operand required */
    je .L_try_popcnt
    add rsi, 4
    call .L_decode_ea             /* r9 = EA, rsi advanced */
    test byte ptr [rsp + 0x88], 3
    jz .L_cx_go_kern
    cmp r9, 0x10000
    jb .L_fallback
    mov rax, 0x00007FFFFFFF0000
    cmp r9, rax
    jae .L_fallback
    /* Reject cross-page operands (CMPXCHG16B requires 16-byte alignment, so
     * valid offsets within a 4 KB page are <= 0xFF0). */
    mov eax, r9d
    and eax, 0xFFF
    cmp eax, 0xFF0
    ja .L_fallback

.L_cx_user_retry:
    /* Pre-touch for write at PASSIVE_LEVEL (IF=1) to resolve demand-zero,
     * transition, paged-out, and Copy-on-Write pages, then disable interrupts
     * and verify PXE->PPE->PDE->PTE are ALL Present+Writable (bits 0..1 == 3).
     * If the thread was preempted between `lock add` and `cli` and the working
     * set manager trimmed the page to a Transition PTE, loop back with IF=1
     * instead of faulting inside cx16_core with IF=0 (0x0A Arg2=0xFF). */
    sti
    lock add qword ptr [r9], 0
    cli

    xor eax, eax
    xor ecx, ecx
    push r9
.L_pte_call:
    .byte 0xE8, 0x55, 0x44, 0x33, 0x22
    pop r9
    test rax, rax
    jz .L_cx_go_cli
    mov r10, rax                  /* r10 = dynamic MmPteBase */
    movabs r11, 0x7FFFFFFFF8

    mov r12, r9                   /* r12 = PTE address */
    shr r12, 9
    and r12, r11
    add r12, r10

    mov r13, r12                  /* r13 = PDE address */
    shr r13, 9
    and r13, r11
    add r13, r10

    mov r14, r13                  /* r14 = PPE address */
    shr r14, 9
    and r14, r11
    add r14, r10

    mov r15, r14                  /* r15 = PXE address (always resident) */
    shr r15, 9
    and r15, r11
    add r15, r10

    mov rax, [r15]                /* PXE */
    and eax, 3
    cmp eax, 3
    jne .L_cx_user_retry

    mov rax, [r14]                /* PPE */
    mov edx, eax
    and edx, 3
    cmp edx, 3
    jne .L_cx_user_retry
    test al, 0x80                 /* 1 GB large page? */
    jnz .L_cx_go_cli

    mov rax, [r13]                /* PDE */
    mov edx, eax
    and edx, 3
    cmp edx, 3
    jne .L_cx_user_retry
    test al, 0x80                 /* 2 MB large page? */
    jnz .L_cx_go_cli

    mov rax, [r12]                /* PTE */
    and eax, 3
    cmp eax, 3
    jne .L_cx_user_retry
    jmp .L_cx_go_cli

.L_cx_go_kern:
.L_cx_go_cli:
    mov rax, [rsp + 0x00]
    mov rcx, [rsp + 0x08]
    mov rdx, [rsp + 0x10]
    mov rbx, [rsp + 0x18]
    call .L_cx_tramp
    mov [rsp + 0x00], rax
    mov [rsp + 0x10], rdx
    jz .L_cx_setzf
    and dword ptr [rsp + 0x90], ~0x40
    jmp .L_cx_done
.L_cx_setzf:
    or dword ptr [rsp + 0x90], 0x40
.L_cx_done:
    mov [rsp + 0x80], rsi
    jmp .L_done

.L_cx_tramp:
    push r9
    .byte 0xE9, 0x44, 0x33, 0x22, 0x11

    /* =====================================================================
     * 2. [66] F3 [66] [REX] 0F B8 /r — POPCNT (64-bit & 32-bit WOW64)
     * ===================================================================== */
.L_try_popcnt:
    mov rsi, [rsp + 0x80]
    xor r15d, r15d                /* r15d = 1 if 0x66 seen */
    xor r12d, r12d                /* r12d = REX (always 0 in WOW64) */
    cmp byte ptr [rsi], 0x66
    jne .L_pop_f3
    mov r15d, 1
    inc rsi
.L_pop_f3:
    cmp byte ptr [rsi], 0xF3
    jne .L_try_prefetchw
    inc rsi
    cmp byte ptr [rsi], 0x66
    jne .L_pop_rex
    mov r15d, 1
    inc rsi
.L_pop_rex:
    cmp word ptr [rsp + 0x88], 0x23
    je .L_pop_op
    movzx eax, byte ptr [rsi]
    mov edx, eax
    and edx, 0xF0
    cmp edx, 0x40
    jne .L_pop_op
    mov r12d, eax
    inc rsi
.L_pop_op:
    cmp word ptr [rsi], 0xB80F
    jne .L_try_prefetchw
    add rsi, 2
    movzx ecx, byte ptr [rsi]
    inc rsi
    mov r13d, ecx
    shr r13d, 6                   /* mod */
    mov r14d, ecx
    shr r14d, 3
    and r14d, 7
    mov eax, r12d
    and eax, 4                    /* REX.R */
    shl eax, 1
    or r14d, eax                  /* r14d = dst reg (0..15) */
    cmp r13d, 3
    jne .L_pop_mem
    mov eax, ecx
    and eax, 7
    mov edx, r12d
    and edx, 1                    /* REX.B */
    shl edx, 3
    or eax, edx
    mov rax, [rsp + rax*8]
    test r12d, 8                  /* REX.W -> 64-bit */
    jnz .L_pop_swar
    test r15d, 1                  /* 0x66 -> 16-bit */
    jnz .L_pop_reg16
    mov eax, eax                  /* 32-bit zero-extend */
    jmp .L_pop_swar
.L_pop_reg16:
    movzx eax, ax
    jmp .L_pop_swar

.L_pop_mem:
    call .L_decode_ea             /* r9 = EA, rsi advanced */
    test byte ptr [rsp + 0x88], 3
    jz .L_pop_read_mem
    cmp r9, 0x10000
    jb .L_fallback
    cmp word ptr [rsp + 0x88], 0x23
    je .L_pop_chk_w64
    mov rax, 0x00007FFFFFFF0000
    cmp r9, rax
    jae .L_fallback
    jmp .L_pop_read_mem
.L_pop_chk_w64:
    mov eax, 0xFFFF0000
    cmp r9, rax
    jae .L_fallback
.L_pop_read_mem:
    test r12d, 8
    jnz .L_pop_m64
    test r15d, 1
    jnz .L_pop_m16
    mov eax, dword ptr [r9]
    jmp .L_pop_swar
.L_pop_m16:
    movzx eax, word ptr [r9]
    jmp .L_pop_swar
.L_pop_m64:
    mov rax, qword ptr [r9]

.L_pop_swar:
    /* 64-bit SWAR popcount(rax) -> rax */
    mov rdx, rax
    shr rdx, 1
    movabs r8, 0x5555555555555555
    and rdx, r8
    sub rax, rdx
    movabs r8, 0x3333333333333333
    mov rdx, rax
    and rax, r8
    shr rdx, 2
    and rdx, r8
    add rax, rdx
    mov rdx, rax
    shr rdx, 4
    add rax, rdx
    movabs r8, 0x0F0F0F0F0F0F0F0F
    and rax, r8
    movabs r8, 0x0101010101010101
    imul rax, r8
    shr rax, 56

    test r12d, 8
    jnz .L_pop_st64
    test r15d, 1
    jnz .L_pop_st16
.L_pop_st64:
    mov [rsp + r14*8], rax
    jmp .L_pop_flags
.L_pop_st16:
    mov word ptr [rsp + r14*8], ax
.L_pop_flags:
    and dword ptr [rsp + 0x90], ~0x8D5
    test rax, rax
    jnz .L_pop_done
    or dword ptr [rsp + 0x90], 0x40
.L_pop_done:
    mov [rsp + 0x80], rsi
    jmp .L_done

    /* =====================================================================
     * Helper: .L_decode_ea
     *   In:  rsi = after ModRM, ecx = ModRM, r12d = REX, r13d = mod (0..2)
     *        NOTE: called with 1 return address pushed on stack ->
     *              GPR[k] is at [rsp + k*8 + 8], FRAME_CS is at [rsp + 0x90]
     *   Out: r9 = EA, rsi advanced past SIB/disp
     * ===================================================================== */
.L_decode_ea:
    mov r8d, ecx
    and r8d, 7                    /* rm_low3 */
    xor r9, r9
    cmp r8d, 4
    je .L_ea_sib
    test r13d, r13d
    jnz .L_ea_base
    cmp r8d, 5
    jne .L_ea_base
    /* mod == 0 && rm_low3 == 5: [disp32] in WOW64 (CS==0x23), [RIP+disp32] in 64-bit */
    cmp word ptr [rsp + 0x90], 0x23
    je .L_ea_abs32
    movsxd rax, dword ptr [rsi]
    add rsi, 4
    lea r9, [rsi + rax]
    ret
.L_ea_abs32:
    mov r9d, dword ptr [rsi]      /* zero-extended 32-bit absolute address */
    add rsi, 4
    ret
.L_ea_base:
    mov eax, r12d
    and eax, 1
    shl eax, 3
    or eax, r8d
    mov r9, [rsp + rax*8 + 8]
    jmp .L_ea_disp

.L_ea_sib:
    movzx edi, byte ptr [rsi]
    inc rsi
    mov eax, edi
    shr eax, 3
    and eax, 7
    mov edx, r12d
    and edx, 2
    shl edx, 2
    or eax, edx                   /* index */
    cmp eax, 4
    je .L_ea_sib_base
    mov r9, [rsp + rax*8 + 8]
    mov ecx, edi
    shr ecx, 6
    shl r9, cl
.L_ea_sib_base:
    mov eax, edi
    and eax, 7                    /* base_low3 */
    test r13d, r13d
    jnz .L_ea_sib_breg
    cmp eax, 5
    jne .L_ea_sib_breg
    cmp word ptr [rsp + 0x90], 0x23
    je .L_ea_sib_d32_w64
    movsxd rax, dword ptr [rsi]
    add rsi, 4
    add r9, rax
    ret
.L_ea_sib_d32_w64:
    mov eax, dword ptr [rsi]
    add rsi, 4
    add r9, rax
    mov r9d, r9d
    ret
.L_ea_sib_breg:
    mov edx, r12d
    and edx, 1
    shl edx, 3
    or eax, edx
    add r9, [rsp + rax*8 + 8]

.L_ea_disp:
    cmp r13d, 1
    je .L_ea_d8
    cmp r13d, 2
    je .L_ea_d32
    jmp .L_ea_trunc
.L_ea_d8:
    movsx rax, byte ptr [rsi]
    inc rsi
    add r9, rax
    jmp .L_ea_trunc
.L_ea_d32:
    movsxd rax, dword ptr [rsi]
    add rsi, 4
    add r9, rax
.L_ea_trunc:
    cmp word ptr [rsp + 0x90], 0x23
    jne .L_ea_ret
    mov r9d, r9d                  /* 32-bit EA wrap-around in WOW64 */
.L_ea_ret:
    ret

    /* =====================================================================
     * 3. [REX] 0F 0D /r — PREFETCHW (skip as architectural NOP)
     * ===================================================================== */
.L_try_prefetchw:
    mov rsi, [rsp + 0x80]
    cmp word ptr [rsp + 0x88], 0x23
    je .L_pw_op
    movzx eax, byte ptr [rsi]
    and eax, 0xF0
    cmp eax, 0x40
    jne .L_pw_op
    inc rsi
.L_pw_op:
    cmp word ptr [rsi], 0x0D0F
    jne .L_try_lahf_sahf
    add rsi, 2
    movzx ecx, byte ptr [rsi]
    inc rsi
    mov eax, ecx
    shr eax, 6
    cmp eax, 3
    je .L_fallback
    and ecx, 7
    cmp ecx, 4
    jne .L_pw_nosib
    movzx edx, byte ptr [rsi]
    inc rsi
    and edx, 7
    test eax, eax
    jnz .L_pw_disp
    cmp edx, 5
    jne .L_pw_done
    add rsi, 4
    jmp .L_pw_done
.L_pw_nosib:
    test eax, eax
    jnz .L_pw_disp
    cmp ecx, 5
    jne .L_pw_done
    add rsi, 4
    jmp .L_pw_done
.L_pw_disp:
    cmp eax, 1
    jne .L_pw_d32
    inc rsi
    jmp .L_pw_done
.L_pw_d32:
    add rsi, 4
.L_pw_done:
    mov [rsp + 0x80], rsi
    jmp .L_done

    /* =====================================================================
     * 4. 9F (LAHF) / 9E (SAHF)
     * ===================================================================== */
.L_try_lahf_sahf:
    mov rsi, [rsp + 0x80]
    /* Ignore only 66/67, bounded to 15 total bytes. Preserve saved RIP on
     * rejected encodings and publish the complete next RIP only on success. */
    mov ecx, 15
.L_lahf_prefix:
    dec ecx
    cmp byte ptr [rsi], 0x66
    je .L_lahf_override
    cmp byte ptr [rsi], 0x67
    jne .L_lahf_opcode
.L_lahf_override:
    inc rsi
    test ecx, ecx
    jnz .L_lahf_prefix
    jmp .L_fallback
.L_lahf_opcode:
    movzx eax, byte ptr [rsi]
    cmp al, 0x9F
    jne .L_try_sahf
    mov edx, [rsp + 0x90]
    and edx, 0xD5
    or edx, 0x02
    mov byte ptr [rsp + 1], dl    /* AH = low flags */
    inc rsi
    mov [rsp + 0x80], rsi
    jmp .L_done
.L_try_sahf:
    cmp al, 0x9E
    jne .L_fallback
    movzx edx, byte ptr [rsp + 1]
    and edx, 0xD5
    and dword ptr [rsp + 0x90], ~0xD5
    or dword ptr [rsp + 0x90], edx
    inc rsi
    mov [rsp + 0x80], rsi

    /* =====================================================================
     * Success exit
     * ===================================================================== */
.L_done:
    cli
    /* A completed emulated instruction consumes the fault's automatic RF. */
    and dword ptr [rsp + 0x90], ~0x10000
    test byte ptr [rsp + 0x88], 3
    jz .L_no_swapgs_done
    swapgs
.L_no_swapgs_done:
    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    /* Arm TF only for IRET itself, after the GPR/GS restoration. The CPU
     * supplies the real #DB frame/IST/DR6.BS at the original next RIP. */
    test dword ptr [rsp + 0x10], 0x100
    jz .L_iret_done
    pushfq
    or qword ptr [rsp], 0x100
    popfq
.L_iret_done:
    iretq

    /* =====================================================================
     * Fallback: exact 10-byte sentinel `48 83 ec 08 55 e9 88 77 66 55`
     * ===================================================================== */
.L_fallback:
    cli
    test byte ptr [rsp + 0x88], 3
    jz .L_no_swapgs_fb
    swapgs
.L_no_swapgs_fb:
    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    .byte 0x48, 0x83, 0xEC, 0x08, 0x55, 0xE9, 0x88, 0x77, 0x66, 0x55
__popf_end:
