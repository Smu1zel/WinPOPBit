/*
 * hwreqchk.dll — GetHardwareRequirementSystemInfo (V1) Sanitizer Wrapper (x64)
 *
 * Replaces the call to CopyToUserStructV1(rcx=localSysInfo, rdx=userBuf).
 * Calls the original CopyToUserStructV1, then sanitizes all V1 hardware fields
 * in `userBuf` (rbx) to Windows 11 compliant minimums without touching OS,
 * Product, ProcessorName, Architecture, IsServer, or SMode metadata.
 *
 * Exports `__popf_export_sanitize_body` so the V3 wrapper can tail-jump into
 * the shared V1 sanitizer body.
 */
.intel_syntax noprefix
.code64
.text

    push rbx
    sub rsp, 0x20
    mov rbx, rdx                    /* rbx = HWREQCHK_DEVICE_HARDWARE_SYSINFO* */
    call __popf_sym_orig_copy_v1

__popf_export_sanitize_body:
    mov eax, 1
    /* Boolean support flags = TRUE (1) */
    mov dword ptr [rbx + 0x00], eax /* Sse2ProcessorSupport */
    mov dword ptr [rbx + 0x04], eax /* NxProcessorSupport */
    mov dword ptr [rbx + 0x08], eax /* CompareExchange128Support */
    mov dword ptr [rbx + 0x0C], eax /* LahfSahfSupport */
    mov dword ptr [rbx + 0x10], eax /* PrefetchWSupport */
    mov dword ptr [rbx + 0x18], eax /* SecureBootCapable */

    /* TpmVersion >= 2 (+0x1C) */
    cmp dword ptr [rbx + 0x1C], 2
    jae .Lram
    mov dword ptr [rbx + 0x1C], 2

.Lram:
    /* RamMB >= 8192 (+0x20) */
    cmp dword ptr [rbx + 0x20], 8192
    jae .Ldisk
    mov dword ptr [rbx + 0x20], 8192

.Ldisk:
    /* SystemDiskSizeMB >= 131072 (+0x24) */
    cmp dword ptr [rbx + 0x24], 131072
    jae .Lmhz
    mov dword ptr [rbx + 0x24], 131072

.Lmhz:
    /* CpuMhz >= 2400 (+0x28) */
    cmp dword ptr [rbx + 0x28], 2400
    jae .Lcores
    mov dword ptr [rbx + 0x28], 2400

.Lcores:
    /* CpuCoreCount >= 4 (+0x2C) */
    cmp dword ptr [rbx + 0x2C], 4
    jae .Lfms
    mov dword ptr [rbx + 0x2C], 4

.Lfms:
    /* Compliant Intel Coffee Lake FMS (Family 6, Model 158, Stepping 10, GenuineIntel=2) */
    mov dword ptr [rbx + 0x30], 6
    mov dword ptr [rbx + 0x34], 158
    mov dword ptr [rbx + 0x38], 10
    mov dword ptr [rbx + 0x40], 2

    xor eax, eax                    /* return S_OK (0) */
    add rsp, 0x20
    pop rbx
    ret
__popf_end:
