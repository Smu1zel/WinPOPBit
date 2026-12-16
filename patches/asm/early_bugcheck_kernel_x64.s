/*
 * Early BugCheck Restoration — 64-bit x64 ntoskrnl BgpFwInitializeDisplay Cave
 *
 * In Phase -1 (ecx == edx): accepts winload's pre-mapped framebuffer VA (even a low VA).
 * In Phase 0  (ecx != edx): if winload mapped the framebuffer into a temporary low VA
 * (sign bit 63 == 0) and stashed the raw 64-bit PA in [rdi+0x18], restores
 * [rdi+0x20] = raw PA and falls through to MmMapIoSpaceEx before MmInitSystem discards
 * winload's low PTEs.
 */
.intel_syntax noprefix
.code64
.text

    cmp ecx, edx
    jne .Lphase0

    /* Phase -1 */
    cmp byte ptr [rdi + 1], 0
    jnz __popf_sym_mapped
    jmp __popf_sym_notsup

.Lphase0:
    cmp byte ptr [rdi + 1], 0
    jz __popf_sym_fallthrough
    cmp qword ptr [rdi + 0x20], 0   /* canonical kernel VA (0xFFFF...) -> keep */
    js __popf_sym_mapped
    mov rax, qword ptr [rdi + 0x18] /* stashed raw PA */
    test rax, rax
    jz __popf_sym_mapped
    mov qword ptr [rdi + 0x20], rax
    and qword ptr [rdi + 0x18], 0
    mov byte ptr [rdi + 1], 0
    jmp __popf_sym_fallthrough
__popf_end:
