/*
 * Windows 11 27H2+ Ring 0 & Ring 3 #UD Extension Handler (x86-64).
 *
 * Chained from ud_handler_24h2_x64.s when an invalid opcode is not handled by
 * the base CX16 / POPCNT / PREFETCHW / LAHF / SAHF emulator.
 *
 * Emulates the SSSE3, SSE4.1, SSE4.2, and SSE3 instructions emitted by the
 * Windows 11 27H2 kernel, boot drivers (e.g. partmgr.sys, mountmgr.sys,
 * dxgmms2.sys, KernelFSFormatter.sys, refs.sys), and user-mode system binaries
 * (e.g. smss.exe, wininit.exe, services.exe, win32kbase.sys):
 *
 *   - SSE4.2: CRC32 (r/m8,16,32,64), PCMPGTQ,
 *             PCMPISTRI / PCMPISTRM / PCMPESTRI / PCMPESTRM
 *   - SSE4.1: PTEST, PINSRB/D/Q, PEXTRB/W/D/Q, EXTRACTPS, MOVNTDQA,
 *             PCMPEQQ, PMOVSX{BW,BD,BQ,WD,WQ,DQ}, PMOVZX{BW,BD,BQ,WD,WQ,DQ},
 *             PBLENDVB, BLENDVPS, BLENDVPD, BLENDPS, BLENDPD, PBLENDW,
 *             PMINSB/SD/UW/UD, PMAXSB/SD/UW/UD, PMULLD, PMULDQ, PACKUSDW,
 *             ROUNDPS/PD/SS/SD
 *   - SSSE3:  PSHUFB, PALIGNR, PMADDUBSW, PABSB/W/D
 *   - SSE3:   LDDQU, MOVDDUP, MOVSLDUP, MOVSHDUP
 *
 * Entry contract (from ud_handler_24h2_x64.s fallback jump):
 *   - All 16 GPRs, XMM0..XMM15, and user/kernel GS are in exact #UD entry state.
 *   - IF = 0 (CLI).
 *   - [rsp + 0x00] = RIP, [rsp + 0x08] = CS, [rsp + 0x10] = RFLAGS,
 *     [rsp + 0x18] = orig RSP, [rsp + 0x20] = SS.
 *
 * Fallback sentinel:
 *   - Legacy patcher locates 0x55667788 (`jmp rel32`) at the end of `.L_fallback`
 *     and patches it to `KiInvalidOpcodeFault + 5`.
 */
.intel_syntax noprefix
.code64
.text

/* Stack frame offsets relative to RBP (GPR array base):
 *   [rbp + 0x00 .. 0x78] : GPR 0..15 (rax,rcx,rdx,rbx,orig_rsp,rbp,rsi,rdi,r8..r15)
 *   [rbp + 0x80]         : IRET RIP
 *   [rbp + 0x88]         : IRET CS
 *   [rbp + 0x90]         : IRET RFLAGS
 *   [rbp + 0x98]         : IRET orig RSP
 *   [rbp + 0xA0]         : IRET SS
 *   [rbp - 0x100..-0x01] : XMM0..XMM15 (16 * 16 = 256 bytes)
 *   [rbp - 0x110]        : tmp16 (16-byte scratch)
 *   [rbp - 0x120]        : src16 (16-byte source operand buffer)
 *   [rbp - 0x124]        : saved MXCSR (dword)
 *   [rbp - 0x128]        : scratch MXCSR (dword)
 *   [rbp - 0x130]        : EA address (qword)
 *   [rbp - 0x138]        : saved opcode / temp (qword)
 *   [rbp - 0x140]        : temp2 (qword)
 */
.equ FRAME_RIP,    0x80
.equ FRAME_CS,     0x88
.equ FRAME_RFLAGS, 0x90
.equ FRAME_RSP,    0x98
.equ LOCAL_XMM,   -0x100
.equ LOCAL_TMP16, -0x110
.equ LOCAL_SRC16, -0x120
.equ LOCAL_MXCSR, -0x124
.equ LOCAL_MXNEW, -0x128
.equ LOCAL_EA,    -0x130
.equ LOCAL_TMP1,  -0x138
.equ LOCAL_TMP2,  -0x140

ud_ext_entry:
    test byte ptr [rsp + 8], 3
    jz .L_no_swapgs_in
    swapgs
.L_no_swapgs_in:
    /* Save all 16 GPRs in exact x86-64 register index order (0..15) */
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
    mov rbp, rsp
    sub rsp, 0x160

    /* Snapshot XMM0..XMM15 while IF=0 */
    movdqu [rbp + LOCAL_XMM + 0x00], xmm0
    movdqu [rbp + LOCAL_XMM + 0x10], xmm1
    movdqu [rbp + LOCAL_XMM + 0x20], xmm2
    movdqu [rbp + LOCAL_XMM + 0x30], xmm3
    movdqu [rbp + LOCAL_XMM + 0x40], xmm4
    movdqu [rbp + LOCAL_XMM + 0x50], xmm5
    movdqu [rbp + LOCAL_XMM + 0x60], xmm6
    movdqu [rbp + LOCAL_XMM + 0x70], xmm7
    movdqu [rbp + LOCAL_XMM + 0x80], xmm8
    movdqu [rbp + LOCAL_XMM + 0x90], xmm9
    movdqu [rbp + LOCAL_XMM + 0xA0], xmm10
    movdqu [rbp + LOCAL_XMM + 0xB0], xmm11
    movdqu [rbp + LOCAL_XMM + 0xC0], xmm12
    movdqu [rbp + LOCAL_XMM + 0xD0], xmm13
    movdqu [rbp + LOCAL_XMM + 0xE0], xmm14
    movdqu [rbp + LOCAL_XMM + 0xF0], xmm15

    /* Re-enable interrupts only if faulting code had IF=1 (safe for both R0 & R3) */
    test dword ptr [rbp + FRAME_RFLAGS], 0x200
    jz .L_no_sti
    sti
.L_no_sti:

    mov rsi, [rbp + FRAME_RIP]
    /* Guard Ring 3 RIP canonical user range */
    test byte ptr [rbp + FRAME_CS], 3
    jz .L_rip_ok
    mov rax, 0x00007FFFFFFF0000
    cmp rsi, rax
    jae .L_fallback
.L_rip_ok:

    /* Parse legacy prefixes (0x66, 0xF2, 0xF3, flat segs) and optional REX (64-bit only) */
    xor r12d, r12d                /* r12d = REX byte (0 if none or 32-bit WOW64) */
    xor r13d, r13d                /* r13d = prefix flags: 1=66, 2=F2, 4=F3 */
.L_pfx_loop:
    movzx eax, byte ptr [rsi]
    cmp al, 0x66
    jne .L_chk_f2
    or r13d, 1
    inc rsi
    jmp .L_pfx_loop
.L_chk_f2:
    cmp al, 0xF2
    jne .L_chk_f3
    or r13d, 2
    inc rsi
    jmp .L_pfx_loop
.L_chk_f3:
    cmp al, 0xF3
    jne .L_chk_flat_seg
    or r13d, 4
    inc rsi
    jmp .L_pfx_loop
.L_chk_flat_seg:
    /* Ignore flat-model segment overrides (ES=26, CS=2E, SS=36, DS=3E) */
    cmp al, 0x26
    je .L_skip_seg
    cmp al, 0x2E
    je .L_skip_seg
    cmp al, 0x36
    je .L_skip_seg
    cmp al, 0x3E
    jne .L_chk_rex
.L_skip_seg:
    inc rsi
    jmp .L_pfx_loop
.L_chk_rex:
    /* REX (0x40..0x4F) exists ONLY in 64-bit mode, never in 32-bit WOW64 (CS == 0x23) */
    cmp word ptr [rbp + FRAME_CS], 0x23
    je .L_chk_0f
    mov edx, eax
    and edx, 0xF0
    cmp edx, 0x40
    jne .L_chk_0f
    mov r12d, eax
    inc rsi
    movzx eax, byte ptr [rsi]
.L_chk_0f:
    cmp al, 0x0F
    jne .L_fallback
    inc rsi

    movzx eax, byte ptr [rsi]
    inc rsi

    /* Dispatch on opcode byte after 0x0F */
    cmp al, 0x38
    je .L_map_0f38
    cmp al, 0x3A
    je .L_map_0f3a

    /* =====================================================================
     * SSE3 2-byte 0F opcodes: LDDQU, MOVDDUP, MOVSLDUP, MOVSHDUP
     * ===================================================================== */
    cmp r13d, 2
    jne .L_chk_sse3_f3
    cmp al, 0xF0
    je .L_op_lddqu
    cmp al, 0x12
    je .L_op_movddup
    jmp .L_fallback

.L_chk_sse3_f3:
    cmp r13d, 4
    jne .L_fallback
    cmp al, 0x12
    je .L_op_movsldup
    cmp al, 0x16
    je .L_op_movshdup
    jmp .L_fallback

.L_op_lddqu:
    xor r8d, r8d
    call .L_decode_modrm
    cmp ebx, 3
    je .L_fallback                /* LDDQU requires memory operand */
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov rdx, [rax]
    mov [rcx], rdx
    mov rdx, [rax + 8]
    mov [rcx + 8], rdx
    jmp .L_done

.L_op_movddup:
    xor r8d, r8d
    call .L_decode_modrm
    cmp ebx, 3
    jne .L_movddup_mem
    mov rdx, r15
    shl rdx, 4
    mov rax, [rbp + rdx + LOCAL_XMM]
    jmp .L_movddup_store
.L_movddup_mem:
    mov rax, [rax]
.L_movddup_store:
    mov rcx, r14
    shl rcx, 4
    mov [rbp + rcx + LOCAL_XMM], rax
    mov [rbp + rcx + LOCAL_XMM + 8], rax
    jmp .L_done

.L_op_movsldup:
    xor r8d, r8d
    call .L_decode_modrm
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov eax, [rdi + 0]
    mov [rcx + 0], eax
    mov [rcx + 4], eax
    mov eax, [rdi + 8]
    mov [rcx + 8], eax
    mov [rcx + 12], eax
    jmp .L_done

.L_op_movshdup:
    xor r8d, r8d
    call .L_decode_modrm
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov eax, [rdi + 4]
    mov [rcx + 0], eax
    mov [rcx + 4], eax
    mov eax, [rdi + 12]
    mov [rcx + 8], eax
    mov [rcx + 12], eax
    jmp .L_done

/* =========================================================================
 * 0F 38 Map: CRC32 (F2), SSSE3 & SSE4.1/4.2 (66)
 * ========================================================================= */
.L_map_0f38:
    movzx eax, byte ptr [rsi]
    inc rsi

    /* Check F2 prefix -> CRC32 (0xF0 / 0xF1) */
    test r13d, 2
    jz .L_map_0f38_66
    cmp al, 0xF0
    je .L_op_crc32
    cmp al, 0xF1
    je .L_op_crc32
    jmp .L_fallback

.L_op_crc32:
    mov [rbp + LOCAL_TMP1], rax   /* save 0xF0 or 0xF1 */
    xor r8d, r8d
    call .L_decode_modrm
    mov rdx, [rbp + LOCAL_TMP1]
    /* Determine operand byte width in ecx: 1, 2, 4, or 8 */
    mov ecx, 1
    cmp dl, 0xF0
    je .L_crc_width_ok
    mov ecx, 8
    test r12d, 8                  /* REX.W */
    jnz .L_crc_width_ok
    mov ecx, 2
    test r13d, 1                  /* 0x66 */
    jnz .L_crc_width_ok
    mov ecx, 4
.L_crc_width_ok:
    cmp ebx, 3
    jne .L_crc_mem
    /* Register source */
    cmp ecx, 1
    jne .L_crc_reg_wide
    /* Byte register: handle AH/CH/DH/BH if no REX and rm in 4..7 */
    test r12d, r12d
    jnz .L_crc_reg_low8
    cmp r15d, 4
    jb .L_crc_reg_low8
    lea rdx, [r15 - 4]
    movzx r9d, byte ptr [rbp + rdx*8 + 1]
    jmp .L_crc_compute
.L_crc_reg_low8:
    movzx r9d, byte ptr [rbp + r15*8]
    jmp .L_crc_compute
.L_crc_reg_wide:
    mov r9, [rbp + r15*8]
    jmp .L_crc_compute
.L_crc_mem:
    cmp ecx, 1
    jne .L_crc_mem2
    movzx r9d, byte ptr [rax]
    jmp .L_crc_compute
.L_crc_mem2:
    cmp ecx, 2
    jne .L_crc_mem4
    movzx r9d, word ptr [rax]
    jmp .L_crc_compute
.L_crc_mem4:
    cmp ecx, 4
    jne .L_crc_mem8
    mov r9d, dword ptr [rax]
    jmp .L_crc_compute
.L_crc_mem8:
    mov r9, [rax]
.L_crc_compute:
    mov edi, dword ptr [rbp + r14*8]
.L_crc_byte_loop:
    movzx eax, r9b
    xor edi, eax
    mov edx, 8
.L_crc_bit_loop:
    mov eax, edi
    and eax, 1
    shr edi, 1
    neg eax
    and eax, 0x82F63B78
    xor edi, eax
    dec edx
    jnz .L_crc_bit_loop
    shr r9, 8
    dec ecx
    jnz .L_crc_byte_loop
    /* Zero-extend 32-bit CRC into 64-bit destination register */
    mov [rbp + r14*8], rdi
    jmp .L_done

/* 66 0F 38 <op> */
.L_map_0f38_66:
    cmp r13d, 1
    jne .L_fallback
    mov [rbp + LOCAL_TMP1], rax   /* save opcode */
    xor r8d, r8d
    call .L_decode_modrm
    mov rax, [rbp + LOCAL_TMP1]

    /* PMOVSX (0x20..0x25) and PMOVZX (0x30..0x35) need narrow memory loads */
    cmp al, 0x20
    jb .L_0f38_full16
    cmp al, 0x25
    jbe .L_op_pmovsx_zx
    cmp al, 0x30
    jb .L_0f38_full16
    cmp al, 0x35
    jbe .L_op_pmovsx_zx

.L_0f38_full16:
    cmp al, 0x2A
    jne .L_0f38_load16
    cmp ebx, 3
    je .L_fallback                /* MOVNTDQA requires memory operand */
.L_0f38_load16:
    /* Only load 16B for opcodes we actually recognize so unknown opcodes never read mem */
    cmp al, 0x00
    je .L_op_pshufb
    cmp al, 0x04
    je .L_op_pmaddubsw
    cmp al, 0x10
    je .L_op_pblendvb
    cmp al, 0x14
    je .L_op_blendvps
    cmp al, 0x15
    je .L_op_blendvpd
    cmp al, 0x17
    je .L_op_ptest
    cmp al, 0x1C
    je .L_op_pabsb
    cmp al, 0x1D
    je .L_op_pabsw
    cmp al, 0x1E
    je .L_op_pabsd
    cmp al, 0x28
    je .L_op_pmuldq
    cmp al, 0x29
    je .L_op_pcmpeqq
    cmp al, 0x2A
    je .L_op_movntdqa
    cmp al, 0x2B
    je .L_op_packusdw
    cmp al, 0x37
    je .L_op_pcmpgtq
    cmp al, 0x38
    jb .L_fallback
    cmp al, 0x3F
    jbe .L_op_pminmax
    cmp al, 0x40
    je .L_op_pmulld
    jmp .L_fallback

/* --- PTEST xmm1, xmm2/m128 (66 0F 38 17) --- */
.L_op_ptest:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov r8, [rcx]                 /* dst_lo */
    mov r9, [rcx + 8]             /* dst_hi */
    mov rax, [rdi]                /* src_lo */
    mov rdx, [rdi + 8]            /* src_hi */
    /* ZF = ((dst & src) == 0) */
    mov r10, r8
    and r10, rax
    mov r11, r9
    and r11, rdx
    or r10, r11
    sete r10b
    movzx r10d, r10b
    shl r10d, 6                   /* ZF = bit 6 (0x40) */
    /* CF = ((~dst & src) == 0) */
    not r8
    not r9
    and r8, rax
    and r9, rdx
    or r8, r9
    sete r8b
    movzx r8d, r8b                /* CF = bit 0 (0x01) */
    or r10d, r8d
    and dword ptr [rbp + FRAME_RFLAGS], ~0x8D5
    or dword ptr [rbp + FRAME_RFLAGS], r10d
    jmp .L_done

/* --- PSHUFB xmm1, xmm2/m128 (66 0F 38 00) --- */
.L_op_pshufb:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    /* Copy dst -> tmp16 to handle aliasing */
    mov rax, [rcx]
    mov [rbp + LOCAL_TMP16], rax
    mov rax, [rcx + 8]
    mov [rbp + LOCAL_TMP16 + 8], rax
    xor edx, edx
.L_pshufb_loop:
    movzx eax, byte ptr [rdi + rdx]
    test al, 0x80
    jnz .L_pshufb_zero
    and eax, 0x0F
    mov al, byte ptr [rbp + rax + LOCAL_TMP16]
    jmp .L_pshufb_st
.L_pshufb_zero:
    xor eax, eax
.L_pshufb_st:
    mov byte ptr [rcx + rdx], al
    inc edx
    cmp edx, 16
    jb .L_pshufb_loop
    jmp .L_done

/* --- PMADDUBSW xmm1, xmm2/m128 (66 0F 38 04) --- */
.L_op_pmaddubsw:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov rax, [rcx]
    mov [rbp + LOCAL_TMP16], rax
    mov rax, [rcx + 8]
    mov [rbp + LOCAL_TMP16 + 8], rax
    xor r8d, r8d
.L_pmadd_loop:
    movzx eax, byte ptr [rbp + r8*2 + LOCAL_TMP16]
    movsx edx, byte ptr [rdi + r8*2]
    imul eax, edx
    movzx r9d, byte ptr [rbp + r8*2 + LOCAL_TMP16 + 1]
    movsx edx, byte ptr [rdi + r8*2 + 1]
    imul r9d, edx
    add eax, r9d
    cmp eax, 32767
    jle .L_pmadd_lo
    mov eax, 32767
    jmp .L_pmadd_st
.L_pmadd_lo:
    cmp eax, -32768
    jge .L_pmadd_st
    mov eax, -32768
.L_pmadd_st:
    mov word ptr [rcx + r8*2], ax
    inc r8d
    cmp r8d, 8
    jb .L_pmadd_loop
    jmp .L_done

/* --- PBLENDVB xmm1, xmm2/m128, <xmm0> (66 0F 38 10) --- */
.L_op_pblendvb:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pblendvb_loop:
    test byte ptr [rbp + rdx + LOCAL_XMM], 0x80
    jz .L_pblendvb_next
    mov al, byte ptr [rdi + rdx]
    mov byte ptr [rcx + rdx], al
.L_pblendvb_next:
    inc edx
    cmp edx, 16
    jb .L_pblendvb_loop
    jmp .L_done

/* --- BLENDVPS xmm1, xmm2/m128, <xmm0> (66 0F 38 14) --- */
.L_op_blendvps:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_blendvps_loop:
    test dword ptr [rbp + rdx*4 + LOCAL_XMM], 0x80000000
    jz .L_blendvps_next
    mov eax, dword ptr [rdi + rdx*4]
    mov dword ptr [rcx + rdx*4], eax
.L_blendvps_next:
    inc edx
    cmp edx, 4
    jb .L_blendvps_loop
    jmp .L_done

/* --- BLENDVPD xmm1, xmm2/m128, <xmm0> (66 0F 38 15) --- */
.L_op_blendvpd:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_blendvpd_loop:
    cmp qword ptr [rbp + rdx*8 + LOCAL_XMM], 0
    jge .L_blendvpd_next
    mov rax, qword ptr [rdi + rdx*8]
    mov qword ptr [rcx + rdx*8], rax
.L_blendvpd_next:
    inc edx
    cmp edx, 2
    jb .L_blendvpd_loop
    jmp .L_done

/* --- PABSB / PABSW / PABSD (66 0F 38 1C/1D/1E) --- */
.L_op_pabsb:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pabsb_loop:
    movsx eax, byte ptr [rdi + rdx]
    test eax, eax
    jns .L_pabsb_st
    neg eax
.L_pabsb_st:
    mov byte ptr [rcx + rdx], al
    inc edx
    cmp edx, 16
    jb .L_pabsb_loop
    jmp .L_done

.L_op_pabsw:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pabsw_loop:
    movsx eax, word ptr [rdi + rdx*2]
    test eax, eax
    jns .L_pabsw_st
    neg eax
.L_pabsw_st:
    mov word ptr [rcx + rdx*2], ax
    inc edx
    cmp edx, 8
    jb .L_pabsw_loop
    jmp .L_done

.L_op_pabsd:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pabsd_loop:
    mov eax, dword ptr [rdi + rdx*4]
    test eax, eax
    jns .L_pabsd_st
    neg eax
.L_pabsd_st:
    mov dword ptr [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pabsd_loop
    jmp .L_done

/* --- MOVNTDQA xmm1, m128 (66 0F 38 2A) --- */
.L_op_movntdqa:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov rax, [rdi]
    mov [rcx], rax
    mov rax, [rdi + 8]
    mov [rcx + 8], rax
    jmp .L_done

/* --- PCMPEQQ / PCMPGTQ (66 0F 38 29 / 37) --- */
.L_op_pcmpeqq:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pcmpeqq_loop:
    mov rax, [rcx + rdx*8]
    cmp rax, [rdi + rdx*8]
    sete al
    movzx rax, al
    neg rax
    mov [rcx + rdx*8], rax
    inc edx
    cmp edx, 2
    jb .L_pcmpeqq_loop
    jmp .L_done

.L_op_pcmpgtq:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pcmpgtq_loop:
    mov rax, [rcx + rdx*8]
    cmp rax, [rdi + rdx*8]
    setg al
    movzx rax, al
    neg rax
    mov [rcx + rdx*8], rax
    inc edx
    cmp edx, 2
    jb .L_pcmpgtq_loop
    jmp .L_done

/* --- PMULDQ (66 0F 38 28) --- */
.L_op_pmuldq:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    movsxd rax, dword ptr [rcx + 0]
    movsxd rdx, dword ptr [rdi + 0]
    imul rax, rdx
    mov [rcx + 0], rax
    movsxd rax, dword ptr [rcx + 8]
    movsxd rdx, dword ptr [rdi + 8]
    imul rax, rdx
    mov [rcx + 8], rax
    jmp .L_done

/* --- PACKUSDW (66 0F 38 2B) --- */
.L_op_packusdw:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    /* Copy dst -> tmp16; then src16 is at [rbp - 0x120], tmp16 is at [rbp - 0x110] */
    mov rax, [rcx]
    mov [rbp + LOCAL_TMP16], rax
    mov rax, [rcx + 8]
    mov [rbp + LOCAL_TMP16 + 8], rax
    xor edx, edx
.L_packusdw_l1:
    mov eax, dword ptr [rbp + rdx*4 + LOCAL_TMP16]
    test eax, eax
    jns .L_pu1_pos
    xor eax, eax
    jmp .L_pu1_st
.L_pu1_pos:
    cmp eax, 65535
    jle .L_pu1_st
    mov eax, 65535
.L_pu1_st:
    mov word ptr [rcx + rdx*2], ax
    inc edx
    cmp edx, 4
    jb .L_packusdw_l1
    xor edx, edx
.L_packusdw_l2:
    mov eax, dword ptr [rdi + rdx*4]
    test eax, eax
    jns .L_pu2_pos
    xor eax, eax
    jmp .L_pu2_st
.L_pu2_pos:
    cmp eax, 65535
    jle .L_pu2_st
    mov eax, 65535
.L_pu2_st:
    mov word ptr [rcx + rdx*2 + 8], ax
    inc edx
    cmp edx, 4
    jb .L_packusdw_l2
    jmp .L_done

/* --- PMULLD (66 0F 38 40) --- */
.L_op_pmulld:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pmulld_loop:
    mov eax, dword ptr [rcx + rdx*4]
    imul eax, dword ptr [rdi + rdx*4]
    mov dword ptr [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pmulld_loop
    jmp .L_done

/* --- PMINSB/SD/UW/UD & PMAXSB/SD/UW/UD (66 0F 38 38..3F) --- */
.L_op_pminmax:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov r8, [rbp + LOCAL_TMP1]    /* 0x38..0x3F */
    mov r9d, r8d
    and r9d, 3                    /* 0=SB, 1=SD, 2=UW, 3=UD */
    test r8d, 4                   /* 0=MIN, 4=MAX */
    setnz r10b                    /* r10b = is_max */
    xor edx, edx
    cmp r9d, 0
    je .L_pmm_sb
    cmp r9d, 1
    je .L_pmm_sd
    cmp r9d, 2
    je .L_pmm_uw
    /* UD (4x u32) */
.L_pmm_ud:
    mov eax, [rcx + rdx*4]
    mov r11d, [rdi + rdx*4]
    test r10b, r10b
    jnz .L_pmm_ud_max
    cmp eax, r11d
    cmova eax, r11d
    jmp .L_pmm_ud_st
.L_pmm_ud_max:
    cmp eax, r11d
    cmovb eax, r11d
.L_pmm_ud_st:
    mov [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pmm_ud
    jmp .L_done

.L_pmm_sd:
    mov eax, [rcx + rdx*4]
    mov r11d, [rdi + rdx*4]
    test r10b, r10b
    jnz .L_pmm_sd_max
    cmp eax, r11d
    cmovg eax, r11d
    jmp .L_pmm_sd_st
.L_pmm_sd_max:
    cmp eax, r11d
    cmovl eax, r11d
.L_pmm_sd_st:
    mov [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pmm_sd
    jmp .L_done

.L_pmm_uw:
    movzx eax, word ptr [rcx + rdx*2]
    movzx r11d, word ptr [rdi + rdx*2]
    test r10b, r10b
    jnz .L_pmm_uw_max
    cmp eax, r11d
    cmova eax, r11d
    jmp .L_pmm_uw_st
.L_pmm_uw_max:
    cmp eax, r11d
    cmovb eax, r11d
.L_pmm_uw_st:
    mov [rcx + rdx*2], ax
    inc edx
    cmp edx, 8
    jb .L_pmm_uw
    jmp .L_done

.L_pmm_sb:
    movsx eax, byte ptr [rcx + rdx]
    movsx r11d, byte ptr [rdi + rdx]
    test r10b, r10b
    jnz .L_pmm_sb_max
    cmp eax, r11d
    cmovg eax, r11d
    jmp .L_pmm_sb_st
.L_pmm_sb_max:
    cmp eax, r11d
    cmovl eax, r11d
.L_pmm_sb_st:
    mov [rcx + rdx], al
    inc edx
    cmp edx, 16
    jb .L_pmm_sb
    jmp .L_done

/* --- PMOVSX (0x20..0x25) & PMOVZX (0x30..0x35) ---
 * Sub-opcode (al & 7):
 *   0=BW (8B->8x16), 1=BD (4B->4x32), 2=BQ (2B->2x64),
 *   3=WD (8B->4x32), 4=WQ (4B->2x64), 5=DQ (8B->2x64)
 * Sign-extend if (al & 0x10) == 0, zero-extend if (al & 0x10) != 0.
 */
.L_op_pmovsx_zx:
    mov r8d, eax
    and r8d, 7                    /* sub-op 0..5 */
    mov r9d, eax
    and r9d, 0x10                 /* 0=SX, 0x10=ZX */
    /* Determine exact narrow memory read size (2, 4, or 8 bytes) */
    cmp ebx, 3
    jne .L_pmov_mem
    mov rdx, r15
    shl rdx, 4
    mov rax, [rbp + rdx + LOCAL_XMM]
    mov [rbp + LOCAL_SRC16], rax
    jmp .L_pmov_loaded
.L_pmov_mem:
    mov rdx, [rbp + LOCAL_EA]
    cmp r8d, 2                    /* BQ = 2 bytes */
    jne .L_pmov_m4
    movzx eax, word ptr [rdx]
    mov [rbp + LOCAL_SRC16], rax
    jmp .L_pmov_loaded
.L_pmov_m4:
    cmp r8d, 1                    /* BD = 4 bytes */
    je .L_pmov_m4_do
    cmp r8d, 4                    /* WQ = 4 bytes */
    jne .L_pmov_m8_do
.L_pmov_m4_do:
    mov eax, dword ptr [rdx]
    mov [rbp + LOCAL_SRC16], rax
    jmp .L_pmov_loaded
.L_pmov_m8_do:
    mov rax, qword ptr [rdx]
    mov [rbp + LOCAL_SRC16], rax
.L_pmov_loaded:
    lea rdi, [rbp + LOCAL_SRC16]
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
    cmp r8d, 0
    je .L_pmov_bw
    cmp r8d, 1
    je .L_pmov_bd
    cmp r8d, 2
    je .L_pmov_bq
    cmp r8d, 3
    je .L_pmov_wd
    cmp r8d, 4
    je .L_pmov_wq
    /* 5 = DQ */
.L_pmov_dq:
    test r9d, r9d
    jnz .L_pmov_dq_z
    movsxd rax, dword ptr [rdi + rdx*4]
    jmp .L_pmov_dq_st
.L_pmov_dq_z:
    mov eax, dword ptr [rdi + rdx*4]
.L_pmov_dq_st:
    mov [rcx + rdx*8], rax
    inc edx
    cmp edx, 2
    jb .L_pmov_dq
    jmp .L_done

.L_pmov_bw:
    test r9d, r9d
    jnz .L_pmov_bw_z
    movsx eax, byte ptr [rdi + rdx]
    jmp .L_pmov_bw_st
.L_pmov_bw_z:
    movzx eax, byte ptr [rdi + rdx]
.L_pmov_bw_st:
    mov [rcx + rdx*2], ax
    inc edx
    cmp edx, 8
    jb .L_pmov_bw
    jmp .L_done

.L_pmov_bd:
    test r9d, r9d
    jnz .L_pmov_bd_z
    movsx eax, byte ptr [rdi + rdx]
    jmp .L_pmov_bd_st
.L_pmov_bd_z:
    movzx eax, byte ptr [rdi + rdx]
.L_pmov_bd_st:
    mov [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pmov_bd
    jmp .L_done

.L_pmov_bq:
    test r9d, r9d
    jnz .L_pmov_bq_z
    movsx rax, byte ptr [rdi + rdx]
    jmp .L_pmov_bq_st
.L_pmov_bq_z:
    movzx eax, byte ptr [rdi + rdx]
.L_pmov_bq_st:
    mov [rcx + rdx*8], rax
    inc edx
    cmp edx, 2
    jb .L_pmov_bq
    jmp .L_done

.L_pmov_wd:
    test r9d, r9d
    jnz .L_pmov_wd_z
    movsx eax, word ptr [rdi + rdx*2]
    jmp .L_pmov_wd_st
.L_pmov_wd_z:
    movzx eax, word ptr [rdi + rdx*2]
.L_pmov_wd_st:
    mov [rcx + rdx*4], eax
    inc edx
    cmp edx, 4
    jb .L_pmov_wd
    jmp .L_done

.L_pmov_wq:
    test r9d, r9d
    jnz .L_pmov_wq_z
    movsx rax, word ptr [rdi + rdx*2]
    jmp .L_pmov_wq_st
.L_pmov_wq_z:
    movzx eax, word ptr [rdi + rdx*2]
.L_pmov_wq_st:
    mov [rcx + rdx*8], rax
    inc edx
    cmp edx, 2
    jb .L_pmov_wq
    jmp .L_done

/* =========================================================================
 * 66 0F 3A <op> ModRM ... imm8
 * ========================================================================= */
.L_map_0f3a:
    cmp r13d, 1
    jne .L_fallback
    movzx eax, byte ptr [rsi]
    inc rsi
    mov [rbp + LOCAL_TMP1], rax   /* save opcode */
    mov r8d, 1                    /* 1 trailing imm8 byte for RIP-rel EA */
    call .L_decode_modrm
    movzx r8d, byte ptr [rsi]     /* r8d = imm8 */
    inc rsi
    mov [rbp + LOCAL_TMP2], r8    /* save imm8 */
    mov rax, [rbp + LOCAL_TMP1]

    cmp al, 0x08
    jb .L_fallback
    cmp al, 0x0B
    jbe .L_op_round
    cmp al, 0x0C
    je .L_op_blendps
    cmp al, 0x0D
    je .L_op_blendpd
    cmp al, 0x0E
    je .L_op_pblendw
    cmp al, 0x0F
    je .L_op_palignr
    cmp al, 0x14
    je .L_op_pextrb
    cmp al, 0x15
    je .L_op_pextrw
    cmp al, 0x16
    je .L_op_pextrdq
    cmp al, 0x17
    je .L_op_extractps
    cmp al, 0x20
    je .L_op_pinsrb
    cmp al, 0x22
    je .L_op_pinsrdq
    cmp al, 0x60
    jb .L_fallback
    cmp al, 0x63
    jbe .L_op_pcmpstr
    jmp .L_fallback

/* --- ROUNDPS (0x08) / ROUNDPD (0x09) / ROUNDSS (0x0A) / ROUNDSD (0x0B) --- */
.L_op_round:
    /* Load exact source operand width (16B for PS/PD, 4B for SS, 8B for SD) */
    mov r9d, eax                  /* r9d = 0x08..0x0B */
    cmp ebx, 3
    jne .L_rnd_mem
    mov rdx, r15
    shl rdx, 4
    mov rax, [rbp + rdx + LOCAL_XMM]
    mov [rbp + LOCAL_SRC16], rax
    mov rax, [rbp + rdx + LOCAL_XMM + 8]
    mov [rbp + LOCAL_SRC16 + 8], rax
    jmp .L_rnd_loaded
.L_rnd_mem:
    mov rdx, [rbp + LOCAL_EA]
    cmp r9d, 0x0A                 /* ROUNDSS = 4 bytes */
    jne .L_rnd_m8
    mov eax, dword ptr [rdx]
    mov [rbp + LOCAL_SRC16], eax
    jmp .L_rnd_loaded
.L_rnd_m8:
    cmp r9d, 0x0B                 /* ROUNDSD = 8 bytes */
    jne .L_rnd_m16
    mov rax, qword ptr [rdx]
    mov [rbp + LOCAL_SRC16], rax
    jmp .L_rnd_loaded
.L_rnd_m16:
    mov rax, qword ptr [rdx]
    mov [rbp + LOCAL_SRC16], rax
    mov rax, qword ptr [rdx + 8]
    mov [rbp + LOCAL_SRC16 + 8], rax
.L_rnd_loaded:
    /* Configure MXCSR rounding mode if (imm8 & 4) == 0, masking FP exceptions */
    stmxcsr [rbp + LOCAL_MXCSR]
    mov eax, [rbp + LOCAL_MXCSR]
    or eax, 0x1F80
    test r8d, 4
    jnz .L_rnd_mx_set
    and eax, ~0x6000
    mov edx, r8d
    and edx, 3
    shl edx, 13
    or eax, edx
.L_rnd_mx_set:
    mov [rbp + LOCAL_MXNEW], eax
    ldmxcsr [rbp + LOCAL_MXNEW]
.L_rnd_mx_done:
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    lea rdi, [rbp + LOCAL_SRC16]
    test r9d, 1                   /* odd = double (0x09 PD, 0x0B SD) */
    jnz .L_rnd_double

    /* Single-precision (0x08 PS = 4 lanes, 0x0A SS = 1 lane) */
    mov r10d, 4
    cmp r9d, 0x0A
    jne .L_rnd_sp_go
    mov r10d, 1
.L_rnd_sp_go:
    xor edx, edx
.L_rnd_sp_loop:
    mov eax, dword ptr [rdi + rdx*4]
    mov r11d, eax
    and r11d, 0x7FFFFFFF          /* |x| bits */
    cmp r11d, 0x4B000000          /* >= 2^23 (already integer or Inf/NaN) */
    jae .L_rnd_sp_store
    movd xmm0, eax
    cvtss2si r11d, xmm0
    cvtsi2ss xmm0, r11d
    movd r11d, xmm0
    /* Preserve sign bit of -0.0 when rounded value is 0 */
    and eax, 0x80000000
    or eax, r11d
.L_rnd_sp_store:
    mov dword ptr [rcx + rdx*4], eax
    inc edx
    cmp edx, r10d
    jb .L_rnd_sp_loop
    ldmxcsr [rbp + LOCAL_MXCSR]
    jmp .L_done

.L_rnd_double:
    /* Double-precision (0x09 PD = 2 lanes, 0x0B SD = 1 lane) */
    mov r10d, 2
    cmp r9d, 0x0B
    jne .L_rnd_dp_go
    mov r10d, 1
.L_rnd_dp_go:
    xor edx, edx
    mov r8, 0x7FFFFFFFFFFFFFFF
    mov r9, 0x4330000000000000    /* 2^52 */
.L_rnd_dp_loop:
    mov rax, qword ptr [rdi + rdx*8]
    mov r11, rax
    and r11, r8                   /* |x| bits */
    cmp r11, r9                   /* >= 2^52 (already integer or Inf/NaN) */
    jae .L_rnd_dp_store
    movq xmm0, rax
    cvtsd2si r11, xmm0
    cvtsi2sd xmm0, r11
    movq r11, xmm0
    /* Preserve sign bit of -0.0 */
    shr rax, 63
    shl rax, 63
    or rax, r11
.L_rnd_dp_store:
    mov qword ptr [rcx + rdx*8], rax
    inc edx
    cmp edx, r10d
    jb .L_rnd_dp_loop
    ldmxcsr [rbp + LOCAL_MXCSR]
    jmp .L_done

/* --- BLENDPS / BLENDPD / PBLENDW (66 0F 3A 0C/0D/0E) --- */
.L_op_blendps:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_blendps_loop:
    bt r8d, edx
    jnc .L_blendps_next
    mov eax, dword ptr [rdi + rdx*4]
    mov dword ptr [rcx + rdx*4], eax
.L_blendps_next:
    inc edx
    cmp edx, 4
    jb .L_blendps_loop
    jmp .L_done

.L_op_blendpd:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_blendpd_loop:
    bt r8d, edx
    jnc .L_blendpd_next
    mov rax, qword ptr [rdi + rdx*8]
    mov qword ptr [rcx + rdx*8], rax
.L_blendpd_next:
    inc edx
    cmp edx, 2
    jb .L_blendpd_loop
    jmp .L_done

.L_op_pblendw:
    call .L_load_src16
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    xor edx, edx
.L_pblendw_loop:
    bt r8d, edx
    jnc .L_pblendw_next
    mov ax, word ptr [rdi + rdx*2]
    mov word ptr [rcx + rdx*2], ax
.L_pblendw_next:
    inc edx
    cmp edx, 8
    jb .L_pblendw_loop
    jmp .L_done

/* --- PALIGNR xmm1, xmm2/m128, imm8 (66 0F 3A 0F) --- */
.L_op_palignr:
    call .L_load_src16            /* [rbp - 0x120 .. -0x111] = src (bytes 0..15) */
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    /* Place dst at [rbp - 0x110 .. -0x101] = bytes 16..31 (contiguous with src16!) */
    mov rax, [rcx]
    mov [rbp + LOCAL_TMP16], rax
    mov rax, [rcx + 8]
    mov [rbp + LOCAL_TMP16 + 8], rax
    xor edx, edx
.L_palignr_loop:
    lea eax, [edx + r8d]
    cmp eax, 32
    jae .L_palignr_zero
    mov al, byte ptr [rdi + rax]
    jmp .L_palignr_st
.L_palignr_zero:
    xor eax, eax
.L_palignr_st:
    mov byte ptr [rcx + rdx], al
    inc edx
    cmp edx, 16
    jb .L_palignr_loop
    jmp .L_done

/* --- PEXTRB (0x14) / PEXTRW (0x15) / PEXTRD/Q (0x16) / EXTRACTPS (0x17) --- */
.L_op_pextrb:
    and r8d, 15
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    movzx eax, byte ptr [rcx + r8]
    cmp ebx, 3
    jne .L_pextrb_mem
    mov [rbp + r15*8], rax
    jmp .L_done
.L_pextrb_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov byte ptr [rdx], al
    jmp .L_done

.L_op_pextrw:
    and r8d, 7
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    movzx eax, word ptr [rcx + r8*2]
    cmp ebx, 3
    jne .L_pextrw_mem
    mov [rbp + r15*8], rax
    jmp .L_done
.L_pextrw_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov word ptr [rdx], ax
    jmp .L_done

.L_op_pextrdq:
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    test r12d, 8                  /* REX.W -> PEXTRQ */
    jnz .L_op_pextrq
.L_op_extractps:
    and r8d, 3
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov eax, dword ptr [rcx + r8*4]
    cmp ebx, 3
    jne .L_pextrd_mem
    mov [rbp + r15*8], rax        /* zero-extended 32->64 */
    jmp .L_done
.L_pextrd_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov dword ptr [rdx], eax
    jmp .L_done

.L_op_pextrq:
    and r8d, 1
    mov rax, qword ptr [rcx + r8*8]
    cmp ebx, 3
    jne .L_pextrq_mem
    mov [rbp + r15*8], rax
    jmp .L_done
.L_pextrq_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov qword ptr [rdx], rax
    jmp .L_done

/* --- PINSRB (0x20) / PINSRD/Q (0x22) --- */
.L_op_pinsrb:
    and r8d, 15
    cmp ebx, 3
    jne .L_pinsrb_mem
    mov al, byte ptr [rbp + r15*8]
    jmp .L_pinsrb_st
.L_pinsrb_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov al, byte ptr [rdx]
.L_pinsrb_st:
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    mov byte ptr [rcx + r8], al
    jmp .L_done

.L_op_pinsrdq:
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM]
    test r12d, 8                  /* REX.W -> PINSRQ */
    jnz .L_op_pinsrq
    and r8d, 3
    cmp ebx, 3
    jne .L_pinsrd_mem
    mov eax, dword ptr [rbp + r15*8]
    jmp .L_pinsrd_st
.L_pinsrd_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov eax, dword ptr [rdx]
.L_pinsrd_st:
    mov dword ptr [rcx + r8*4], eax
    jmp .L_done

.L_op_pinsrq:
    and r8d, 1
    cmp ebx, 3
    jne .L_pinsrq_mem
    mov rax, qword ptr [rbp + r15*8]
    jmp .L_pinsrq_st
.L_pinsrq_mem:
    mov rdx, [rbp + LOCAL_EA]
    mov rax, qword ptr [rdx]
.L_pinsrq_st:
    mov qword ptr [rcx + r8*8], rax
    jmp .L_done

/* =========================================================================
 * SSE4.2 PCMPESTRM (0x60) / PCMPESTRI (0x61) / PCMPISTRM (0x62) / PCMPISTRI (0x63)
 * ========================================================================= */
.L_op_pcmpstr:
    call .L_load_src16            /* rdi = src16 (operand 2) */
    mov rcx, r14
    shl rcx, 4
    lea rcx, [rbp + rcx + LOCAL_XMM] /* rcx = dst (operand 1) */
    mov r15d, dword ptr [rbp + LOCAL_TMP1] /* r15d = opcode 0x60..0x63 */
    mov r14d, dword ptr [rbp + LOCAL_TMP2] /* r14d = imm8 */

    /* n_elems in r11d: 8 if (imm8 & 1), else 16 */
    mov r11d, 16
    test r14d, 1
    jz .L_ps_nel_ok
    mov r11d, 8
.L_ps_nel_ok:

    /* Compute len1 (r9d) and len2 (r10d) */
    test r15d, 2                  /* bit 1: 0=Explicit (60/61), 1=Implicit (62/63) */
    jnz .L_ps_implicit_len

    /* Explicit length: EAX/RAX -> len1, EDX/RDX -> len2 (absolute value, clamped to n_elems) */
    test r12d, 8
    jnz .L_ps_exp64
    movsxd r9, dword ptr [rbp + 0x00]
    movsxd r10, dword ptr [rbp + 0x10]
    jmp .L_ps_exp_abs
.L_ps_exp64:
    mov r9, [rbp + 0x00]
    mov r10, [rbp + 0x10]
.L_ps_exp_abs:
    test r9, r9
    jns .L_ps_abs1
    neg r9
.L_ps_abs1:
    cmp r9, r11
    jbe .L_ps_clamp1
    mov r9, r11
.L_ps_clamp1:
    test r10, r10
    jns .L_ps_abs2
    neg r10
.L_ps_abs2:
    cmp r10, r11
    jbe .L_ps_lens_ready
    mov r10, r11
    jmp .L_ps_lens_ready

.L_ps_implicit_len:
    xor r9d, r9d
.L_ps_ilen1:
    cmp r9d, r11d
    jae .L_ps_ilen1_done
    test r14d, 1
    jnz .L_ps_ilen1_w
    cmp byte ptr [rcx + r9], 0
    je .L_ps_ilen1_done
    inc r9d
    jmp .L_ps_ilen1
.L_ps_ilen1_w:
    cmp word ptr [rcx + r9*2], 0
    je .L_ps_ilen1_done
    inc r9d
    jmp .L_ps_ilen1
.L_ps_ilen1_done:
    xor r10d, r10d
.L_ps_ilen2:
    cmp r10d, r11d
    jae .L_ps_lens_ready
    test r14d, 1
    jnz .L_ps_ilen2_w
    cmp byte ptr [rdi + r10], 0
    je .L_ps_lens_ready
    inc r10d
    jmp .L_ps_ilen2
.L_ps_ilen2_w:
    cmp word ptr [rdi + r10*2], 0
    je .L_ps_lens_ready
    inc r10d
    jmp .L_ps_ilen2

.L_ps_lens_ready:
    /* Build intRes1 in r8d (bits 0..n_elems-1) */
    xor r8d, r8d
    mov eax, r14d
    shr eax, 2
    and eax, 3                    /* aggregation mode 0..3 */
    cmp eax, 0
    je .L_ps_mode_any
    cmp eax, 1
    je .L_ps_mode_ranges
    cmp eax, 2
    je .L_ps_mode_each

    /* Mode 3: Equal Ordered (substring match starting at j) */
    xor edx, edx                  /* j = 0..n_elems-1 */
.L_ps_ord_j:
    cmp edx, r11d
    jae .L_ps_polarity
    xor ebx, ebx                  /* k = 0..n_elems-1-j */
.L_ps_ord_k:
    lea eax, [edx + ebx]
    cmp eax, r11d
    jae .L_ps_ord_hit
    cmp ebx, r9d                  /* k >= len1 => remaining positions match */
    jae .L_ps_ord_hit
    cmp eax, r10d                 /* k < len1 && j+k >= len2 => mismatch */
    jae .L_ps_ord_next_j
    test r14d, 1
    jnz .L_ps_ord_w
    mov r12b, byte ptr [rcx + rbx]
    cmp r12b, byte ptr [rdi + rax]
    jne .L_ps_ord_next_j
    jmp .L_ps_ord_next_k
.L_ps_ord_w:
    mov r12w, word ptr [rcx + rbx*2]
    cmp r12w, word ptr [rdi + rax*2]
    jne .L_ps_ord_next_j
.L_ps_ord_next_k:
    inc ebx
    jmp .L_ps_ord_k
.L_ps_ord_hit:
    bts r8d, edx
.L_ps_ord_next_j:
    inc edx
    jmp .L_ps_ord_j

    /* Mode 0: Equal Any */
.L_ps_mode_any:
    xor edx, edx                  /* j = 0..len2-1 */
.L_ps_any_j:
    cmp edx, r10d
    jae .L_ps_polarity
    xor ebx, ebx                  /* i = 0..len1-1 */
.L_ps_any_i:
    cmp ebx, r9d
    jae .L_ps_any_next_j
    test r14d, 1
    jnz .L_ps_any_w
    mov al, byte ptr [rdi + rdx]
    cmp al, byte ptr [rcx + rbx]
    je .L_ps_any_hit
    jmp .L_ps_any_next_i
.L_ps_any_w:
    mov ax, word ptr [rdi + rdx*2]
    cmp ax, word ptr [rcx + rbx*2]
    je .L_ps_any_hit
.L_ps_any_next_i:
    inc ebx
    jmp .L_ps_any_i
.L_ps_any_hit:
    bts r8d, edx
.L_ps_any_next_j:
    inc edx
    jmp .L_ps_any_j

    /* Mode 1: Ranges */
.L_ps_mode_ranges:
    xor edx, edx                  /* j = 0..len2-1 */
.L_ps_rng_j:
    cmp edx, r10d
    jae .L_ps_polarity
    xor ebx, ebx                  /* i = 0, 2, 4, ... (i+1 < len1) */
.L_ps_rng_i:
    lea eax, [ebx + 1]
    cmp eax, r9d
    jae .L_ps_rng_next_j
    /* Load lo=eax, hi=r13d, val=r12d (sign- or zero-extended per imm8[1:0]) */
    test r14d, 1
    jnz .L_ps_rng_w
    test r14d, 2
    jnz .L_ps_rng_sb
    movzx eax, byte ptr [rcx + rbx]
    movzx r13d, byte ptr [rcx + rbx + 1]
    movzx r12d, byte ptr [rdi + rdx]
    jmp .L_ps_rng_cmp
.L_ps_rng_sb:
    movsx eax, byte ptr [rcx + rbx]
    movsx r13d, byte ptr [rcx + rbx + 1]
    movsx r12d, byte ptr [rdi + rdx]
    jmp .L_ps_rng_cmp
.L_ps_rng_w:
    test r14d, 2
    jnz .L_ps_rng_sw
    movzx eax, word ptr [rcx + rbx*2]
    movzx r13d, word ptr [rcx + rbx*2 + 2]
    movzx r12d, word ptr [rdi + rdx*2]
    jmp .L_ps_rng_cmp
.L_ps_rng_sw:
    movsx eax, word ptr [rcx + rbx*2]
    movsx r13d, word ptr [rcx + rbx*2 + 2]
    movsx r12d, word ptr [rdi + rdx*2]
.L_ps_rng_cmp:
    cmp r12d, eax
    jl .L_ps_rng_next_i
    cmp r12d, r13d
    jle .L_ps_rng_hit
.L_ps_rng_next_i:
    add ebx, 2
    jmp .L_ps_rng_i
.L_ps_rng_hit:
    bts r8d, edx
.L_ps_rng_next_j:
    inc edx
    jmp .L_ps_rng_j

    /* Mode 2: Equal Each */
.L_ps_mode_each:
    xor edx, edx
.L_ps_each_j:
    cmp edx, r11d
    jae .L_ps_polarity
    cmp edx, r9d
    jae .L_ps_each_inv1
    cmp edx, r10d
    jae .L_ps_each_next
    test r14d, 1
    jnz .L_ps_each_w
    mov al, byte ptr [rcx + rdx]
    cmp al, byte ptr [rdi + rdx]
    jne .L_ps_each_next
    bts r8d, edx
    jmp .L_ps_each_next
.L_ps_each_w:
    mov ax, word ptr [rcx + rdx*2]
    cmp ax, word ptr [rdi + rdx*2]
    jne .L_ps_each_next
    bts r8d, edx
    jmp .L_ps_each_next
.L_ps_each_inv1:
    cmp edx, r10d
    jb .L_ps_each_next
    bts r8d, edx
.L_ps_each_next:
    inc edx
    jmp .L_ps_each_j

    /* Polarity transformation: intRes1 (r8d) -> intRes2 (r8d) */
.L_ps_polarity:
    mov eax, r14d
    shr eax, 4
    and eax, 3
    cmp eax, 1
    je .L_ps_pol_neg
    cmp eax, 3
    je .L_ps_pol_mneg
    jmp .L_ps_output
.L_ps_pol_neg:
    mov eax, 1
    mov ecx, r11d
    shl eax, cl
    dec eax
    xor r8d, eax
    jmp .L_ps_output
.L_ps_pol_mneg:
    mov eax, 1
    mov ecx, r10d
    shl eax, cl
    dec eax
    xor r8d, eax

.L_ps_output:
    /* Set RFLAGS: CF=(intRes2!=0), ZF=(len2<n_elems), SF=(len1<n_elems), OF=(intRes2&1) */
    xor edx, edx
    test r8d, r8d
    jz .L_ps_fl_zf
    or edx, 0x001                 /* CF */
.L_ps_fl_zf:
    cmp r10d, r11d
    jae .L_ps_fl_sf
    or edx, 0x040                 /* ZF */
.L_ps_fl_sf:
    cmp r9d, r11d
    jae .L_ps_fl_of
    or edx, 0x080                 /* SF */
.L_ps_fl_of:
    test r8d, 1
    jz .L_ps_fl_wr
    or edx, 0x800                 /* OF */
.L_ps_fl_wr:
    and dword ptr [rbp + FRAME_RFLAGS], ~0x8D5
    or dword ptr [rbp + FRAME_RFLAGS], edx

    /* Index (61/63 -> RCX) vs Mask (60/62 -> XMM0) */
    test r15d, 1
    jz .L_ps_out_mask
    mov eax, r11d                 /* default = n_elems when intRes2 == 0 */
    test r8d, r8d
    jz .L_ps_out_rcx
    test r14d, 0x40
    jnz .L_ps_bsr
    bsf eax, r8d
    jmp .L_ps_out_rcx
.L_ps_bsr:
    bsr eax, r8d
.L_ps_out_rcx:
    mov [rbp + 0x08], rax         /* write RCX (reg 1) */
    jmp .L_done

.L_ps_out_mask:
    /* Write XMM0 ([rbp + LOCAL_XMM]) */
    mov qword ptr [rbp + LOCAL_XMM], 0
    mov qword ptr [rbp + LOCAL_XMM + 8], 0
    test r14d, 0x40
    jnz .L_ps_unit_mask
    mov dword ptr [rbp + LOCAL_XMM], r8d
    jmp .L_done
.L_ps_unit_mask:
    xor edx, edx
.L_ps_um_loop:
    cmp edx, r11d
    jae .L_done
    bt r8d, edx
    sbb eax, eax                  /* 0 or -1 */
    test r14d, 1
    jnz .L_ps_um_w
    mov byte ptr [rbp + rdx + LOCAL_XMM], al
    jmp .L_ps_um_next
.L_ps_um_w:
    mov word ptr [rbp + rdx*2 + LOCAL_XMM], ax
.L_ps_um_next:
    inc edx
    jmp .L_ps_um_loop

/* =========================================================================
 * Helper: .L_decode_modrm
 *   In:  rsi = &ModRM, r12d = REX, r8d = trailing imm_len (0 or 1 for RIP-rel)
 *   Out: rsi advanced past ModRM/SIB/disp
 *        ebx = mod (0..3), r14d = reg (0..15), r15d = rm (0..15)
 *        if mod != 3: rax = EA (validated for R3), also saved at [rbp + LOCAL_EA]
 * ========================================================================= */
.L_decode_modrm:
    movzx eax, byte ptr [rsi]
    inc rsi
    mov ebx, eax
    shr ebx, 6                    /* ebx = mod (0..3) */

    mov r14d, eax
    shr r14d, 3
    and r14d, 7
    mov edx, r12d
    and edx, 4                    /* REX.R */
    shl edx, 1
    or r14d, edx                  /* r14d = reg (0..15) */

    mov ecx, eax
    and ecx, 7                    /* ecx = rm_low3 (0..7) */
    mov r15d, ecx
    mov edx, r12d
    and edx, 1                    /* REX.B */
    shl edx, 3
    or r15d, edx                  /* r15d = rm (0..15) */

    cmp ebx, 3
    je .L_dm_ret

    /* Check mod == 0 && rm_low3 == 5:
     *   - 64-bit mode (CS != 0x23): RIP-relative [RIP + disp32]
     *   - 32-bit WOW64 (CS == 0x23): absolute 32-bit [disp32]
     */
    test ebx, ebx
    jnz .L_dm_not_rip
    cmp ecx, 5
    jne .L_dm_not_rip
    cmp word ptr [rbp + FRAME_CS], 0x23
    je .L_dm_abs32
    movsxd rax, dword ptr [rsi]
    add rsi, 4
    add rax, rsi
    add rax, r8                   /* include trailing imm8 length */
    jmp .L_dm_check_ea
.L_dm_abs32:
    mov eax, dword ptr [rsi]      /* zero-extended 32-bit absolute address */
    add rsi, 4
    jmp .L_dm_check_ea

.L_dm_not_rip:
    cmp ecx, 4
    je .L_dm_sib

    /* Direct base register [r15 + disp] */
    mov rax, [rbp + r15*8]
    jmp .L_dm_disp

.L_dm_sib:
    movzx edi, byte ptr [rsi]     /* edi = SIB */
    inc rsi
    mov ecx, edi
    and ecx, 7                    /* base_low3 */
    mov edx, r12d
    and edx, 1                    /* REX.B */
    shl edx, 3
    or edx, ecx                   /* edx = base (0..15) */

    xor eax, eax
    test ebx, ebx
    jnz .L_dm_sib_base
    cmp ecx, 5
    jne .L_dm_sib_base
    /* mod==0 && base_low3==5 -> disp32 only, no base register */
    cmp word ptr [rbp + FRAME_CS], 0x23
    je .L_dm_sib_d32_wow64
    movsxd rax, dword ptr [rsi]
    add rsi, 4
    jmp .L_dm_sib_idx
.L_dm_sib_d32_wow64:
    mov eax, dword ptr [rsi]
    add rsi, 4
    jmp .L_dm_sib_idx
.L_dm_sib_base:
    mov rax, [rbp + rdx*8]

.L_dm_sib_idx:
    mov edx, edi
    shr edx, 3
    and edx, 7
    mov ecx, r12d
    and ecx, 2                    /* REX.X */
    shl ecx, 2
    or edx, ecx                   /* edx = index (0..15) */
    cmp edx, 4                    /* index == 4 (RSP) means no index */
    je .L_dm_disp
    mov rdx, [rbp + rdx*8]
    mov ecx, edi
    shr ecx, 6                    /* scale (0..3) */
    shl rdx, cl
    add rax, rdx

.L_dm_disp:
    cmp ebx, 1
    jne .L_dm_disp32
    movsx rdx, byte ptr [rsi]
    inc rsi
    add rax, rdx
    jmp .L_dm_trunc32
.L_dm_disp32:
    cmp ebx, 2
    jne .L_dm_trunc32
    movsxd rdx, dword ptr [rsi]
    add rsi, 4
    add rax, rdx

.L_dm_trunc32:
    /* In 32-bit compatibility mode (WOW64, CS == 0x23), EA wraps modulo 2^32 */
    cmp word ptr [rbp + FRAME_CS], 0x23
    jne .L_dm_check_ea
    mov eax, eax

.L_dm_check_ea:
    test byte ptr [rbp + FRAME_CS], 3
    jz .L_dm_ea_ok
    cmp rax, 0x10000              /* reject NULL-page Ring 3 dereferences */
    jb .L_dm_bad_ea
    cmp word ptr [rbp + FRAME_CS], 0x23
    je .L_dm_chk_wow64
    mov rdx, 0x00007FFFFFFF0000
    cmp rax, rdx
    jb .L_dm_ea_ok
    jmp .L_dm_bad_ea
.L_dm_chk_wow64:
    mov edx, 0xFFFF0000
    cmp rax, rdx
    jb .L_dm_ea_ok
.L_dm_bad_ea:
    /* Invalid Ring 3 pointer -> unwind call return address and fallback */
    add rsp, 8
    jmp .L_fallback
.L_dm_ea_ok:
    mov [rbp + LOCAL_EA], rax
.L_dm_ret:
    ret

/* =========================================================================
 * Helper: .L_load_src16
 *   Loads 16-byte source operand (xmm[r15] if ebx==3, else [LOCAL_EA]) into
 *   [rbp + LOCAL_SRC16] and returns rdi = &src16. Preserves rcx, r8, r14, r15.
 * ========================================================================= */
.L_load_src16:
    lea rdi, [rbp + LOCAL_SRC16]
    cmp ebx, 3
    jne .L_ls16_mem
    mov rax, r15
    shl rax, 4
    mov rdx, [rbp + rax + LOCAL_XMM]
    mov [rdi], rdx
    mov rdx, [rbp + rax + LOCAL_XMM + 8]
    mov [rdi + 8], rdx
    ret
.L_ls16_mem:
    mov rax, [rbp + LOCAL_EA]
    mov rdx, [rax]
    mov [rdi], rdx
    mov rdx, [rax + 8]
    mov [rdi + 8], rdx
    ret

/* =========================================================================
 * Success exit: advance IRET RIP, restore XMM0..15 + GPRs + GS, IRETQ
 * ========================================================================= */
.L_done:
    mov [rbp + FRAME_RIP], rsi
    cli
    /* Consume the completed fault's RF; preserve every other saved flag. */
    and dword ptr [rbp + FRAME_RFLAGS], ~0x10000
    movdqu xmm0,  [rbp + LOCAL_XMM + 0x00]
    movdqu xmm1,  [rbp + LOCAL_XMM + 0x10]
    movdqu xmm2,  [rbp + LOCAL_XMM + 0x20]
    movdqu xmm3,  [rbp + LOCAL_XMM + 0x30]
    movdqu xmm4,  [rbp + LOCAL_XMM + 0x40]
    movdqu xmm5,  [rbp + LOCAL_XMM + 0x50]
    movdqu xmm6,  [rbp + LOCAL_XMM + 0x60]
    movdqu xmm7,  [rbp + LOCAL_XMM + 0x70]
    movdqu xmm8,  [rbp + LOCAL_XMM + 0x80]
    movdqu xmm9,  [rbp + LOCAL_XMM + 0x90]
    movdqu xmm10, [rbp + LOCAL_XMM + 0xA0]
    movdqu xmm11, [rbp + LOCAL_XMM + 0xB0]
    movdqu xmm12, [rbp + LOCAL_XMM + 0xC0]
    movdqu xmm13, [rbp + LOCAL_XMM + 0xD0]
    movdqu xmm14, [rbp + LOCAL_XMM + 0xE0]
    movdqu xmm15, [rbp + LOCAL_XMM + 0xF0]

    mov rax, [rbp + 0x20]         /* propagate any write to GPR4 (RSP) */
    mov [rbp + FRAME_RSP], rax

    mov rsp, rbp
    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8                    /* skip saved orig_rsp slot */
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
    test byte ptr [rsp + 8], 3
    jz .L_no_swapgs_done
    swapgs
.L_no_swapgs_done:
    /* Hardware steps IRET itself so #DB observes the original next RIP and
     * original privilege/GS, with the real IDT/IST frame and DR6.BS. */
    test dword ptr [rsp + 0x10], 0x100
    jz .L_iret_done
    pushfq
    or qword ptr [rsp], 0x100
    popfq
.L_iret_done:
    iretq

/* =========================================================================
 * Fallback: restore exact entry state and chain to KiInvalidOpcodeFault + 5
 * ========================================================================= */
.L_fallback:
    cli
    movdqu xmm0,  [rbp + LOCAL_XMM + 0x00]
    movdqu xmm1,  [rbp + LOCAL_XMM + 0x10]
    movdqu xmm2,  [rbp + LOCAL_XMM + 0x20]
    movdqu xmm3,  [rbp + LOCAL_XMM + 0x30]
    movdqu xmm4,  [rbp + LOCAL_XMM + 0x40]
    movdqu xmm5,  [rbp + LOCAL_XMM + 0x50]
    movdqu xmm6,  [rbp + LOCAL_XMM + 0x60]
    movdqu xmm7,  [rbp + LOCAL_XMM + 0x70]
    movdqu xmm8,  [rbp + LOCAL_XMM + 0x80]
    movdqu xmm9,  [rbp + LOCAL_XMM + 0x90]
    movdqu xmm10, [rbp + LOCAL_XMM + 0xA0]
    movdqu xmm11, [rbp + LOCAL_XMM + 0xB0]
    movdqu xmm12, [rbp + LOCAL_XMM + 0xC0]
    movdqu xmm13, [rbp + LOCAL_XMM + 0xD0]
    movdqu xmm14, [rbp + LOCAL_XMM + 0xE0]
    movdqu xmm15, [rbp + LOCAL_XMM + 0xF0]

    mov rsp, rbp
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
    test byte ptr [rsp + 8], 3
    jz .L_no_swapgs_fb
    swapgs
.L_no_swapgs_fb:
    sub rsp, 8
    push rbp
    .byte 0xE9, 0x88, 0x77, 0x66, 0x55
__popf_end:
