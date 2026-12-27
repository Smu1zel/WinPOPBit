/*
 * SSSE3/SSE4.1 software cores (PSHUFB, PMADDUBSW, PBLENDVB, PTEST) for the
 * dynamic 24H2+ Ring 0 thunks. PALIGNR, PEXTRD/Q and PINSRB need no core: their
 * thunks are emitted entirely by src/core/legacy_native.py.
 *
 * The calling thunk builds this frame, then does `call core_*`:
 *   [thunk rsp + 0x00] : dst operand (16 bytes)
 *   [thunk rsp + 0x10] : src operand (16 bytes)
 *   [thunk rsp + 0x20] : result (PSHUFB / PMADDUBSW) or XMM0 mask (PBLENDVB)
 * Inside a core those offsets grow by 8 (return address) + 8 per push.
 *
 * All GPRs are preserved. RFLAGS is preserved too, except by PTEST, which
 * returns its architectural flags.
 *
 * Entry offsets are exported and must match SSE_CORE_OFFS in legacy_native.py
 * (checked by tests/test_popf_asm.py).
 */
.intel_syntax noprefix
.code64
.text

/* --- PSHUFB: out[i] = (src[i] & 0x80) ? 0 : dst[src[i] & 15] --- */
__popf_export_core_pshufb:
    pushfq
    push rax
    push rcx
    push rdx
    push r8
    xor ecx, ecx
.L_pshufb_loop:
    movzx eax, byte ptr [rsp + rcx + 0x40]      /* src[i] (selector) */
    test al, 0x80
    jnz .L_pshufb_zero
    and eax, 0x0F
    mov dl, byte ptr [rsp + rax + 0x30]         /* dst[selector] */
    jmp .L_pshufb_store
.L_pshufb_zero:
    xor edx, edx
.L_pshufb_store:
    mov byte ptr [rsp + rcx + 0x50], dl         /* out[i] */
    inc ecx
    cmp ecx, 16
    jb .L_pshufb_loop
    pop r8
    pop rdx
    pop rcx
    pop rax
    popfq
    ret

/* --- PMADDUBSW: out.w[i] = sat16(u8 dst[2i] * s8 src[2i] + u8 dst[2i+1] * s8 src[2i+1]) --- */
__popf_export_core_pmaddubsw:
    pushfq
    push rax
    push rcx
    push rdx
    push r8
    xor ecx, ecx
.L_pmadd_loop:
    movzx eax, byte ptr [rsp + rcx*2 + 0x30]
    movsx edx, byte ptr [rsp + rcx*2 + 0x40]
    imul eax, edx
    movzx r8d, byte ptr [rsp + rcx*2 + 0x31]
    movsx edx, byte ptr [rsp + rcx*2 + 0x41]
    imul r8d, edx
    add eax, r8d
    cmp eax, 32767
    jle .L_pmadd_chk_min
    mov eax, 32767
    jmp .L_pmadd_store
.L_pmadd_chk_min:
    cmp eax, -32768
    jge .L_pmadd_store
    mov eax, -32768
.L_pmadd_store:
    mov word ptr [rsp + rcx*2 + 0x50], ax
    inc ecx
    cmp ecx, 8
    jb .L_pmadd_loop
    pop r8
    pop rdx
    pop rcx
    pop rax
    popfq
    ret

/* --- PBLENDVB: if (mask[i] & 0x80) dst[i] = src[i] (3 pushes, so dst is at 0x20) --- */
__popf_export_core_pblendvb:
    pushfq
    push rax
    push rcx
    xor ecx, ecx
.L_pblendvb_loop:
    test byte ptr [rsp + rcx + 0x40], 0x80      /* mask[i] */
    jz .L_pblendvb_next
    mov al, byte ptr [rsp + rcx + 0x30]         /* src[i] */
    mov byte ptr [rsp + rcx + 0x20], al         /* dst[i] */
.L_pblendvb_next:
    inc ecx
    cmp ecx, 16
    jb .L_pblendvb_loop
    pop rcx
    pop rax
    popfq
    ret

/* --- PTEST: ZF = ((dst & src) == 0), CF = ((~dst & src) == 0), OF/SF/AF/PF = 0 --- */
__popf_export_core_ptest:
    push rax
    push rcx
    push rdx
    push r8
    mov rax, [rsp + 0x28]         /* dst low */
    mov rcx, [rsp + 0x30]         /* dst high */
    mov rdx, [rsp + 0x38]         /* src low */
    mov r8, [rsp + 0x40]          /* src high */
    push rdx
    push r8

    and rdx, rax
    and r8, rcx
    or rdx, r8
    sete dl
    movzx edx, dl
    shl edx, 6                    /* ZF = bit 6 */

    not rax
    not rcx
    pop r8                        /* src high */
    and r8, rcx
    pop rcx                       /* src low */
    and rcx, rax
    or rcx, r8
    sete al
    movzx eax, al                 /* CF = bit 0 */
    or eax, edx

    pushfq
    and qword ptr [rsp], ~0x8D5
    or qword ptr [rsp], rax
    popfq
    pop r8
    pop rdx
    pop rcx
    pop rax
    ret
__popf_end:
