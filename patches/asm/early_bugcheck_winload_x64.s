/*
 * Early BugCheck Restoration — 64-bit x64 winload BgGetContext Framebuffer Cave
 *
 * Pre-maps the boot framebuffer via BlMmMapPhysicalAddressEx(&[rbx+0x40], PA, Size, Attr, 0):
 *   - Pass 1: KSEG kernel VA (0x20002 -> 0x20001 -> 0x20000)
 *   - Pass 2: Low boot VA   (0x00002 -> 0x00001 -> 0x00000)
 * If mapped to a non-kernel low VA (bit 63 == 0), stashes the raw 64-bit PA in
 * unused padding slot [rbx+0x38] so ntoskrnl!BgpFwInitializeDisplay remaps it
 * permanently via MmMapIoSpaceEx during Phase 0.
 *
 * Entry state: rax = 64-bit FrameBuffer PA, rbx = BgContext*
 */
.intel_syntax noprefix
.code64
.text

    push rsi
    push rdi
    push r12
    sub rsp, 0x38                   /* 3*8 + 0x38 = 0x50 -> 16-byte RSP aligned */

    mov rsi, rax                    /* rsi = FrameBuffer PA */
    test rsi, rsi
    jz .Lfail

    cmp byte ptr [rbx + 0x20], 0    /* BgContext->Display.Valid */
    jz .Lfail

    /* Compute 64-bit framebuffer byte size into rdi */
    mov al, byte ptr [rbx + 0x22]
    dec al
    test al, 0xFD
    mov eax, dword ptr [rbx + 0x2C]
    jz .Lrotated
    imul eax, dword ptr [rbx + 0x24]
    jmp .Lgot_px
.Lrotated:
    imul eax, dword ptr [rbx + 0x28]
.Lgot_px:
    mov ecx, 4
    cmp dword ptr [rbx + 0x30], 4
    jne .Lgot_bpp
    mov cl, 3
.Lgot_bpp:
    imul rax, rcx
    mov rdi, rax
    test rdi, rdi
    jz .Lfail

    /* Two-phase attribute loop in r12d */
    mov r12d, 0x00020002
.Ltry_map:
    and qword ptr [rbx + 0x40], 0   /* zero *(&VA) so BlMm allocates a fresh VA */
    lea rcx, [rbx + 0x40]
    mov rdx, rsi
    mov r8, rdi
    mov r9d, r12d
    xor eax, eax
    mov qword ptr [rsp + 0x20], rax /* Flags = 0 */
    call __popf_sym_map_fn
    test eax, eax
    jns .Lok

    dec r12d
    cmp r12d, 0x0001FFFF
    jne .Lchk_pass2
    mov r12d, 2                     /* transition from KSEG pass -> low-VA pass */
    jmp .Ltry_map
.Lchk_pass2:
    test r12d, r12d
    jns .Ltry_map

.Lfail:
    mov qword ptr [rbx + 0x40], rsi
    and qword ptr [rbx + 0x38], 0
    mov byte ptr [rbx + 0x21], 0
    jmp .Ldone

.Lok:
    mov byte ptr [rbx + 0x21], 1
    /* If mapped VA [rbx+0x40] is a low VA (sign bit 63 == 0), stash raw PA in [rbx+0x38] */
    cmp qword ptr [rbx + 0x40], 0
    js .Ldone
    mov qword ptr [rbx + 0x38], rsi

.Ldone:
    add rsp, 0x38
    pop r12
    pop rdi
    pop rsi
    jmp __popf_sym_return
__popf_end:
