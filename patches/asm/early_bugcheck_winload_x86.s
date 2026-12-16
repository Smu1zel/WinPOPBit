/*
 * Early BugCheck Restoration — 32-bit x86 winload BgGetContext Framebuffer Cave
 *
 * Pre-maps the boot framebuffer into kernel VA space via BlMmMapPhysicalAddressEx
 * before handing BgContext to ntoskrnl.exe, restoring Windows 8.1-style Phase -1
 * early bugcheck screens on Windows 10 x86 (1507 - 22H2 / 21390+).
 *
 * Parameterized via `--defsym CONV=18|14|10` matching BlMmMapPhysicalAddressEx's
 * detected `ret imm16` calling convention:
 *   CONV=18: __stdcall  (6 dwords on stack)
 *   CONV=14: __fastcall (ecx=&VA, edx=Attr, 5 dwords on stack)
 *   CONV=10: __fastcall (ecx=&VA, edx=Attr, 4 dwords on stack)
 *
 * Entry state: eax = g_FrameBufferPA, ebx = BgContext*
 */
.intel_syntax noprefix
.code32
.text

    push esi
    push edi
    mov esi, eax                    /* esi = FrameBuffer PA */
    test esi, esi
    jz .Lfail_early

    cmp byte ptr [ebx + 0x10], 0    /* BgContext->Display.Valid */
    jz .Lfail_early

    /* Compute framebuffer byte size into edi:
       Stride([ebx+0x1C]) * (rotated ? Width([ebx+0x18]) : Height([ebx+0x14]))
       * (PixelFormat([ebx+0x20]) == 4 ? 3 : 4) */
    mov al, byte ptr [ebx + 0x12]
    dec al
    test al, 0xFD
    mov eax, dword ptr [ebx + 0x1C]
    jz .Lrotated
    imul eax, dword ptr [ebx + 0x14]
    jmp .Lgot_px
.Lrotated:
    imul eax, dword ptr [ebx + 0x18]
.Lgot_px:
    mov ecx, 4
    cmp dword ptr [ebx + 0x20], 4
    jne .Lgot_bpp
    mov cl, 3
.Lgot_bpp:
    imul eax, ecx
    mov edi, eax
    test edi, edi
    jz .Lfail_early

    /* Attribute retry loop: 0x00020002 (WC) -> 0x00020001 (UC) -> 0x00020000 */
    push 0x00020002
.Ltry_map:
    /* Zero [ebx+0x28] so BlMmMapPhysicalAddressEx allocates a fresh kernel VA */
    and dword ptr [ebx + 0x28], 0

.if CONV == 18
    /* __stdcall(&VA, PA_Lo, PA_Hi, SizeLo, SizeHi, Attributes) */
    push dword ptr [esp]            /* Attributes */
    push 0                          /* SizeHi */
    push edi                        /* SizeLo */
    push 0                          /* PA_Hi */
    push esi                        /* PA_Lo */
    lea eax, [ebx + 0x28]
    push eax                        /* &VA */
.elseif CONV == 14
    /* __fastcall ecx=&VA, edx=Attr; stack: SizeLo, SizeHi, Flags(0), PA_Lo, PA_Hi */
    mov edx, dword ptr [esp]
    lea ecx, [ebx + 0x28]
    push 0
    push esi
    push 0
    push 0
    push edi
.elseif CONV == 10
    /* __fastcall ecx=&VA, edx=Attr; stack: SizeLo, SizeHi, PA_Lo, PA_Hi */
    mov edx, dword ptr [esp]
    lea ecx, [ebx + 0x28]
    push 0
    push esi
    push 0
    push edi
.else
    .error "CONV must be 18, 14, or 10"
.endif

    call __popf_sym_map_fn
    test eax, eax
    jns .Lok

    dec dword ptr [esp]
    cmp dword ptr [esp], 0x00020000
    jae .Ltry_map
    pop eax                         /* discard Attributes */

.Lfail_early:
    mov dword ptr [ebx + 0x28], esi /* restore raw PA */
    mov byte ptr [ebx + 0x11], 0    /* IsMapped = 0 */
    jmp .Ldone

.Lok:
    pop eax                         /* discard Attributes */
    mov byte ptr [ebx + 0x11], 1    /* IsMapped = 1 */

.Ldone:
    xor ecx, ecx                    /* matches overwritten `xor ecx, ecx` on 1803+ */
    pop edi
    pop esi
    jmp __popf_sym_return
__popf_end:
