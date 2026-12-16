/*
 * hwreqchk.dll — GetHardwareRequirementSystemInfoV3 Sanitizer Wrapper (x64)
 *
 * Replaces the call to CopyToUserStructV3(rcx=localSysInfo, rdx=userBuf).
 * Calls the original CopyToUserStructV3, sets all 7 V3 CPU/SecureBoot boolean
 * flags (+0x454..+0x46C: PopCnt, SSE4.2, NX, CX16, LAHF, PrefetchW,
 * SecureBootEnabled) to 1, then tail-jumps into V1's shared sanitizer body.
 */
.intel_syntax noprefix
.code64
.text

    push rbx
    sub rsp, 0x20
    mov rbx, rdx
    call __popf_sym_orig_copy_v3

    mov eax, 1
    mov dword ptr [rbx + 0x454], eax    /* PopCnt */
    mov dword ptr [rbx + 0x458], eax    /* SSE4.2 */
    mov dword ptr [rbx + 0x45C], eax    /* NX */
    mov dword ptr [rbx + 0x460], eax    /* CMPXCHG16B */
    mov dword ptr [rbx + 0x464], eax    /* LAHF/SAHF */
    mov dword ptr [rbx + 0x468], eax    /* PrefetchW */
    mov dword ptr [rbx + 0x46C], eax    /* SecureBootEnabled */

    jmp __popf_sym_v1_sanitize_body
__popf_end:
