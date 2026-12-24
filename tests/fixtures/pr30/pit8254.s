# pit8254.s — PC/AT 8254 PIT Restoration Stubs for Windows 11 24H2..26H2 (0x100 bytes)
#
# Verified on AMD Athlon 64 2800+ (ClawHammer) + NVIDIA nForce4 (no ACPI HPET)
# running Windows 11 24H2 (26100.4946) and 26H2 with native HLT preserved.
#
# Layout (256 bytes / 0x100, dynamically relocated by patch_ntoskrnl_legacy.py):
#   +0x00 .. +0x8F : pit8254_discover (ASLR-safe .data descriptor setup -> HalpTimerRegister)
#   +0x90 .. +0xCF : pit8254_arm      (Mode 2 periodic rate generator, 0x4A9 floor, CLI-atomic I/O)
#   +0xD0 .. +0xFF : madt_irq0_skip   (Skips faulty BIOS MADT Type 2 IRQ0->GSI2 override on
#                                      NVIDIA nForce 0x10DE only; preserves GSI2 on VIA/SiS/ATI/Intel)
#
# Build reference:
#   as --64 pit8254.s -o pit8254.o
#   objcopy -O binary -j .text pit8254.o pit8254.bin

.intel_syntax noprefix
.code64
.text

# ----------------------------------------------------------------------------
# +0x00: pit8254_discover
#   Hooked from HalpHvWatchdogDiscover. Populates the static .data
#   TIMER_INITIALIZATION_BLOCK (0x90 bytes, Caps=0x160, KnownType=4, 1,193,182 Hz)
#   with ASLR-relocated CFG-valid callback pointers, then calls HalpTimerRegister.
#   (RIP-relative displacements below are patched dynamically per target binary.)
# ----------------------------------------------------------------------------
.globl pit8254_discover
pit8254_discover:
    sub  rsp, 0x28
    lea  rcx, [rip + 0x11111111]        # .data TIMER_INITIALIZATION_BLOCK
    lea  rax, [rip + 0x22222222]        # CFG-valid Init (xor eax,eax; ret)
    mov  qword ptr [rcx + 0x08], rax
    lea  rax, [rip + 0x33333333]        # CFG-valid Ack (ret)
    mov  qword ptr [rcx + 0x18], rax
    lea  rax, [rip + 0x44444444]        # CFG-valid Arm host (jmp pit8254_arm)
    mov  qword ptr [rcx + 0x20], rax
    lea  rax, [rip + 0x55555555]        # CFG-valid Stop (ret)
    mov  qword ptr [rcx + 0x28], rax
    xor  edx, edx
    .byte 0xe8
    .long 0x66666666                    # call HalpTimerRegister
    add  rsp, 0x28
    ret

    .org 0x90, 0xCC

# ----------------------------------------------------------------------------
# +0x90: pit8254_arm
#   NTSTATUS ArmTimer(PVOID Context, ULONG Mode, ULONGLONG TickCount)
#   rcx = per-timer context, edx = Mode (2=Periodic, 3=OneShot), r8 = ticks
#   Programs PIT Channel 0 in Mode 2 (0x34) with 0x4A9 (~1 ms) minimum clamp
#   inside a pushfq/cli critical section so ports 0x43/0x40 are never torn.
# ----------------------------------------------------------------------------
.globl pit8254_arm
pit8254_arm:
    sub  edx, 2
    cmp  edx, 1                         # accept Mode 2 (Periodic) & Mode 3 (OneShot)
    jbe  1f
    mov  eax, 0xC00000BB                # STATUS_NOT_SUPPORTED
    ret
1:
    cmp  r8d, 0x4A9                     # clamp minimum ~1 ms (prevents interrupt storm)
    jae  2f
    mov  r8d, 0x4A9
2:
    pushfq
    cli
    mov  al, 0x34                       # Channel 0, lobyte/hibyte, Mode 2 (rate generator)
    mov  edx, 0x43
    out  dx, al
    mov  al, r8b                        # low byte
    shr  r8d, 8
    mov  edx, 0x40
    out  dx, al
    mov  al, r8b                        # high byte
    out  dx, al
    popfq
    xor  eax, eax
    ret

    .org 0xD0, 0xCC

# ----------------------------------------------------------------------------
# +0xD0: madt_irq0_skip
#   Hooked on the HalpInterruptGsiToLine(ecx=Gsi, rdx=&Line) call inside MADT
#   Type 2 parsing. rdi = ACPI_MADT_INTERRUPT_OVERRIDE* ([rdi+3] = Source IRQ).
#   Checks PCI 00:00.0 Vendor ID: skips ISA IRQ 0 override ONLY on NVIDIA
#   nForce chipsets (0x10DE) so IRQ 0 routes to IOAPIC Inti00; preserves
#   standard BIOS IRQ0->GSI2 routing on VIA (K8M800), SiS, ATI, and Intel.
# ----------------------------------------------------------------------------
.globl madt_irq0_skip
madt_irq0_skip:
    cmp  byte ptr [rdi + 3], 0          # Source ISA IRQ == 0?
    jne  1f
    push rdx                            # preserve rdx (&Line)
    mov  eax, 0x80000000                # PCI 00:00.0 Vendor/Device ID
    mov  dx, 0x0CF8
    out  dx, eax
    mov  dl, 0xFC                       # 0x0CFC CONFIG_DATA
    in   eax, dx
    pop  rdx
    cmp  ax, 0x10DE                     # NVIDIA nForce?
    jne  1f
    mov  eax, 0xC0000001                # STATUS_UNSUCCESSFUL -> skip override
    ret
1:
    .byte 0xe9
    .long 0x77777777                    # jmp HalpInterruptGsiToLine

    .org 0x100, 0xCC

__popf_end:
