/*
 * HAL Application Processor (AP) 16-bit Real-Mode Trampoline — Dynamic NX Check
 *
 * Replaces the static 39-byte IA32_MISC_ENABLE + IA32_EFER.NXE WRMSR sequence
 * inside hal.dll / halmacpi.dll's SMP AP startup trampoline.
 *
 * Queries CPUID leaf 0x80000001 and checks EDX bit 20 (NX/XD):
 *   - If NX is supported: sets IA32_EFER.NXE (bit 11 = 0x800) so SMP does not
 *     triple-fault when page tables carry bit 63.
 *   - If NX is NOT supported: skips the EFER WRMSR cleanly, preventing #GP.
 *
 * Assembled with: as --32 (using .code16) -> 39 bytes exact.
 */
.intel_syntax noprefix
.code16
.text

    mov eax, 0x80000001
    cpuid
    test edx, 0x00100000            /* Bit 20: NX / XD feature bit */
    je .Lskip_efer                  /* Skip EFER WRMSR on non-NX CPUs */
    mov ecx, 0xC0000080             /* IA32_EFER MSR */
    rdmsr
    or eax, 0x00000800              /* EFER.NXE */
    wrmsr
    .rept 6
    nop
    .endr
.Lskip_efer:
__popf_end:
