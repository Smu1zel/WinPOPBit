/*
 * SetupPlatform BCD Hook — 64-bit x64 IAT Wrapper (bcd.dll!BcdSetElementData)
 *
 * Applies to Windows 10/11 x64 setupplatform.dll where BcdSetElementData is
 * delay-imported from bcd.dll:
 *   (rcx=obj, edx=elem, r8=buf, r9d=size)
 *
 * Parameterized via `--defsym PATCH_NOINTEGRITY=0|1 --defsym PATCH_NX=0|1`.
 */
.intel_syntax noprefix
.code64
.text

.equ BCD_LIB_DISABLE_INTEGRITY_CHECKS, 0x16000048
.equ BCD_LIB_APPLICATION_PATH,         0x12000002
.equ BCD_OSLOADER_SYSTEM_ROOT,         0x22000002
.equ BCD_OSLOADER_NX_POLICY,           0x25000020

.if PATCH_NX
    cmp edx, BCD_OSLOADER_NX_POLICY
    jne .Lchk_os
    sub rsp, 0x38
    mov qword ptr [rsp + 0x20], 2   /* AlwaysOff (2) */
    lea r8, [rsp + 0x20]
    mov r9d, 8
    call qword ptr [rip + __popf_sym_iat_bcd]
    add rsp, 0x38
    ret
.endif

.Lchk_os:
.if PATCH_NOINTEGRITY
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    je .Ldo_hook
    cmp edx, BCD_LIB_APPLICATION_PATH
    jne .Ltail_iat
.else
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    jne .Ltail_iat
.endif

.Ldo_hook:
    push rbx
    push rsi
    push rdi
    sub rsp, 0x30                   /* 3*8 + 0x30 = 0x48 -> 16-byte aligned */
    mov rbx, rcx                    /* save obj */
    mov esi, edx                    /* save elem */
    call qword ptr [rip + __popf_sym_iat_bcd]
    mov edi, eax
    test edi, edi
    js .Ldone

.if PATCH_NOINTEGRITY
    mov dword ptr [rsp + 0x20], 1
    mov rcx, rbx
    mov edx, BCD_LIB_DISABLE_INTEGRITY_CHECKS
    lea r8, [rsp + 0x20]
    mov r9d, 1
    call qword ptr [rip + __popf_sym_iat_bcd]
.endif

.if PATCH_NX
.if PATCH_NOINTEGRITY
    cmp esi, BCD_OSLOADER_SYSTEM_ROOT
    jne .Ldone
.endif
    mov qword ptr [rsp + 0x20], 2
    mov rcx, rbx
    mov edx, BCD_OSLOADER_NX_POLICY
    lea r8, [rsp + 0x20]
    mov r9d, 8
    call qword ptr [rip + __popf_sym_iat_bcd]
.endif

.Ldone:
    mov eax, edi
    add rsp, 0x30
    pop rdi
    pop rsi
    pop rbx
    ret

.Ltail_iat:
    jmp qword ptr [rip + __popf_sym_iat_bcd]

    .ascii "WPBD"
__popf_end:
