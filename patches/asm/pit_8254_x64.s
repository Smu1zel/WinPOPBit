/*
 * PC/AT 8254 PIT Timer Restoration Shims for Windows 11 24H2..27H2 (x64).
 *
 * Restores the legacy 8254 Programmable Interval Timer (Channel 0, IRQ 0,
 * 1.193182 MHz) on chipsets lacking ACPI HPET / invariant Local APIC timers
 * (e.g. nForce 3/4, VIA VT8237A / K8M800) while preserving native CPU HLT.
 *
 * Architecture & SMP safety:
 *   - `pit8254_discover` replaces HalpHvWatchdogDiscover, builds the 0x90-byte
 *     TIMER_INITIALIZATION_BLOCK on the stack (never overwriting live `.data`
 *     globals), and calls HalpTimerRegister(&block, 0).
 *   - Function pointers in the descriptor point to the original CFG-valid
 *     HalpHvWatchdog* / HalpHvTimerAcknowledgeInterrupt entry points, which
 *     redirect into `pit8254_arm` and `pit8254_stop` below.
 *   - `pit8254_arm` and `pit8254_stop` serialize all 8254 I/O port writes
 *     (0x43 / 0x40) with `cli` + a cross-CPU spinlock in the `.data` BSS tail
 *     (`__popf_sym_lock`) so concurrent SMP cores (e.g. Core 2 Duo) cannot
 *     desynchronize the 8254 lobyte/hibyte flip-flop.
 *   - `pit8254_arm` clamps 64-bit TickCount (R8) to [0x4A9 (~1 ms), 0xFFFF
 *     (~54.9 ms)] so >16-bit dynamic-tick intervals never wrap into an IRQ 0
 *     storm, and uses Mode 2 (0x34) for TimerModePeriodic (2) vs Mode 0 (0x30)
 *     for TimerModeOneShot (3).
 *   - `pit8254_madt_hook` skips broken BIOS MADT Type 2 IRQ0->GSI2 overrides
 *     only on NVIDIA (PCI Vendor 0x10DE) host bridges.
 *
 * External rel32 fixups (resolved by src/core/legacy_native.py):
 *   __popf_sym_init        -> HalpHvWatchdogInit (patched to `xor eax,eax; ret`)
 *   __popf_sym_ack         -> HalpHvTimerAcknowledgeInterrupt (patched to `ret`)
 *   __popf_sym_arm         -> HalpHvWatchdogArm (patched to `jmp pit8254_arm`)
 *   __popf_sym_stop        -> HalpHvWatchdogStop (patched to `jmp pit8254_stop`)
 *   __popf_sym_register    -> HalpTimerRegister
 *   __popf_sym_lock        -> 4-byte spinlock in `.data` BSS tail (zero-init)
 *   __popf_sym_gsi_to_line -> original MADT GSI-to-line callee (or self if unused)
 */
.intel_syntax noprefix
.code64
.text

/* =========================================================================
 * NTSTATUS HalpHvWatchdogDiscover(VOID) -> registers 8254 PIT via HalpTimerRegister
 * ========================================================================= */
.globl pit8254_discover
__popf_export_discover:
    push rdi
    sub  rsp, 0xB0                      /* 0x20 shadow + 0x90 descriptor (16B aligned) */

    /* Zero the 0x90-byte TIMER_INITIALIZATION_BLOCK on the stack */
    lea  rdi, [rsp + 0x20]
    xor  eax, eax
    mov  ecx, 0x90 / 8
    cld
    rep  stosq

    lea  rcx, [rsp + 0x20]              /* rcx = &TIMER_INITIALIZATION_BLOCK */
    mov  dword ptr [rcx + 0x00], 1      /* Header.Version = 1 */
    mov  dword ptr [rcx + 0x04], 0x90   /* Header.Size = 0x90 */

    /* CFG-valid callback targets (original HalpHvWatchdog* / Ack entry points) */
    lea  rax, [rip + __popf_sym_init]
    mov  qword ptr [rcx + 0x08], rax    /* FunctionTable.Initialize */
    lea  rax, [rip + __popf_sym_ack]
    mov  qword ptr [rcx + 0x18], rax    /* FunctionTable.AcknowledgeInterrupt */
    lea  rax, [rip + __popf_sym_arm]
    mov  qword ptr [rcx + 0x20], rax    /* FunctionTable.ArmTimer */
    lea  rax, [rip + __popf_sym_stop]
    mov  qword ptr [rcx + 0x28], rax    /* FunctionTable.Stop */

    mov  dword ptr [rcx + 0x64], 0x10       /* CounterBitWidth = 16 bits */
    mov  qword ptr [rcx + 0x68], 0x1234DE   /* CounterFrequency = 1,193,182 Hz */
    mov  dword ptr [rcx + 0x74], 0x160      /* Caps: OneShot(0x20)|Periodic(0x40)|8259(0x100) */
    mov  dword ptr [rcx + 0x88], 4          /* KnownType = Timer8254 (4) */

    xor  edx, edx                       /* Flags = 0 */
    call __popf_sym_register            /* HalpTimerRegister(&block, 0) */

    xor  eax, eax                       /* STATUS_SUCCESS */
    add  rsp, 0xB0
    pop  rdi
    ret

/* =========================================================================
 * NTSTATUS ArmTimer(PVOID TimerData [rcx], TIMER_MODE Mode [edx], ULONGLONG Ticks [r8])
 * ========================================================================= */
.p2align 4
.globl pit8254_arm
__popf_export_arm:
    cmp  edx, 2                         /* TimerModePeriodic (2)? */
    je   .L_arm_periodic
    cmp  edx, 3                         /* TimerModeOneShot (3)? */
    je   .L_arm_oneshot
    mov  eax, 0xC00000BB                /* STATUS_NOT_SUPPORTED */
    ret

.L_arm_periodic:
    mov  r9b, 0x34                      /* Ch0, lobyte/hibyte, Mode 2 (Rate Generator) */
    jmp  .L_arm_clamp
.L_arm_oneshot:
    mov  r9b, 0x30                      /* Ch0, lobyte/hibyte, Mode 0 (Terminal Count) */

.L_arm_clamp:
    /* Clamp full 64-bit TickCount to [0x4A9 (~1 ms), 0xFFFF (~54.9 ms)] */
    cmp  r8, 0x4A9
    jae  .L_arm_chk_max
    mov  r8d, 0x4A9
    jmp  .L_arm_io
.L_arm_chk_max:
    cmp  r8, 0xFFFF
    jbe  .L_arm_io
    mov  r8d, 0xFFFF

.L_arm_io:
    pushfq
    cli
    lea  r10, [rip + __popf_sym_lock]
.L_arm_spin:
    mov  eax, 1
    xchg dword ptr [r10], eax
    test eax, eax
    jz   .L_arm_locked
.L_arm_wait:
    pause
    cmp  dword ptr [r10], 0
    jne  .L_arm_wait
    jmp  .L_arm_spin

.L_arm_locked:
    mov  al, r9b                        /* 0x34 (Mode 2) or 0x30 (Mode 0) */
    mov  edx, 0x43
    out  dx, al                         /* PIT Mode/Command register */

    mov  al, r8b                        /* Low byte of reload count */
    shr  r8d, 8
    mov  edx, 0x40
    out  dx, al                         /* PIT Channel 0 data (lobyte) */

    mov  al, r8b                        /* High byte of reload count */
    out  dx, al                         /* PIT Channel 0 data (hibyte) */

    mov  dword ptr [r10], 0             /* Release SMP spinlock */
    popfq
    xor  eax, eax                       /* STATUS_SUCCESS */
    ret

/* =========================================================================
 * VOID StopTimer(PVOID TimerData [rcx]) -> halts Channel 0 under SMP spinlock
 * ========================================================================= */
.p2align 4
.globl pit8254_stop
__popf_export_stop:
    pushfq
    cli
    lea  r10, [rip + __popf_sym_lock]
.L_stop_spin:
    mov  eax, 1
    xchg dword ptr [r10], eax
    test eax, eax
    jz   .L_stop_locked
.L_stop_wait:
    pause
    cmp  dword ptr [r10], 0
    jne  .L_stop_wait
    jmp  .L_stop_spin

.L_stop_locked:
    /* Writing Mode 0 (0x30) without reloading drives OUT0 low and halts Channel 0 */
    mov  al, 0x30
    mov  edx, 0x43
    out  dx, al

    mov  dword ptr [r10], 0             /* Release SMP spinlock */
    popfq
    ret

/* =========================================================================
 * MADT Type 2 Interrupt Source Override hook:
 *   Skip broken ISA IRQ 0 -> GSI 2 override on NVIDIA (0x10DE) chipsets only;
 *   forward all other overrides and chipsets (VIA, Intel, AMD) to original callee.
 * ========================================================================= */
.p2align 4
.globl pit8254_madt_hook
__popf_export_madt_hook:
    cmp  byte ptr [rdi + 3], 0          /* MADT Type 2 Source == 0 (ISA IRQ 0)? */
    jne  .L_madt_orig
    push rdx
    pushfq
    cli
    mov  eax, 0x80000000                /* PCI Bus 0, Dev 0, Func 0, Reg 0 (Vendor/Device) */
    mov  dx, 0xCF8
    out  dx, eax
    mov  dl, 0xFC                       /* dx = 0xCFC */
    in   eax, dx
    popfq
    pop  rdx
    cmp  ax, 0x10DE                     /* NVIDIA host bridge? */
    jne  .L_madt_orig
    mov  eax, 0xC0000001                /* STATUS_UNSUCCESSFUL -> ignore override */
    ret
.L_madt_orig:
    jmp  __popf_sym_gsi_to_line

    .ascii "WINPOPBIT_8254!"
__popf_end:
