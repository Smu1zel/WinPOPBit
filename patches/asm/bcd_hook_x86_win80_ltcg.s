/*
 * SetupPlatform BCD Hook — 32-bit Windows 8.0 LTCG BcdSetElementDataWithFlags
 *
 * Applies to Windows 8.0 x86 winsetup.dll, install.exe, and upglayer.exe where
 * LTCG compiled BcdSetElementDataWithFlags with custom register convention:
 *   (ecx=buf, edx=size, [esp+4]=obj, [esp+8]=elem, [esp+12]=flags), `ret 0x0C`.
 *
 * Parameterized via `--defsym PATCH_NOINTEGRITY=0|1 --defsym PATCH_NX=0|1`.
 */
.intel_syntax noprefix
.code32
.text

.equ BCD_LIB_DISABLE_INTEGRITY_CHECKS, 0x16000048
.equ BCD_LIB_APPLICATION_PATH,         0x12000002
.equ BCD_OSLOADER_SYSTEM_ROOT,         0x22000002
.equ BCD_OSLOADER_NX_POLICY,           0x25000020

.if PATCH_NX
    cmp dword ptr [esp + 8], BCD_OSLOADER_NX_POLICY
    jne .Lchk_os
    push 0
    push 2                          /* uint64_t val = 2 (AlwaysOff) */
    mov ecx, esp                    /* ecx = buf */
    push 8
    pop edx                         /* edx = size (8) */
    push dword ptr [esp + 0x14]     /* flags */
    push dword ptr [esp + 0x14]     /* elem */
    push dword ptr [esp + 0x14]     /* obj */
    call .Lcall_orig
    add esp, 8
    ret 0x0C
.endif

.Lchk_os:
.if PATCH_NOINTEGRITY
    cmp dword ptr [esp + 8], BCD_OSLOADER_SYSTEM_ROOT
    je .Ldo_hook
    cmp dword ptr [esp + 8], BCD_LIB_APPLICATION_PATH
    jne .Lcall_orig
.else
    cmp dword ptr [esp + 8], BCD_OSLOADER_SYSTEM_ROOT
    jne .Lcall_orig
.endif

.Ldo_hook:
    push ebx
    push esi
    push edi
    mov ebx, dword ptr [esp + 0x10] /* obj */
    mov esi, dword ptr [esp + 0x14] /* elem */
    push dword ptr [esp + 0x18]     /* flags */
    push esi                        /* elem */
    push ebx                        /* obj (ecx=buf, edx=size preserved) */
    call .Lcall_orig
    mov edi, eax
    test edi, edi
    js .Ldone

.if PATCH_NOINTEGRITY
    push 1
    mov ecx, esp                    /* ecx = &true */
    push 1
    pop edx                         /* edx = 1 */
    push 0                          /* flags = 0 */
    push BCD_LIB_DISABLE_INTEGRITY_CHECKS
    push ebx                        /* obj */
    call .Lcall_orig
    pop eax
.endif

.if PATCH_NX
.if PATCH_NOINTEGRITY
    cmp esi, BCD_OSLOADER_SYSTEM_ROOT
    jne .Ldone
.endif
    push 0
    push 2
    mov ecx, esp                    /* ecx = &val */
    push 8
    pop edx                         /* edx = 8 */
    push 0                          /* flags = 0 */
    push BCD_OSLOADER_NX_POLICY
    push ebx                        /* obj */
    call .Lcall_orig
    add esp, 8
.endif

.Ldone:
    mov eax, edi
    pop edi
    pop esi
    pop ebx
    ret 0x0C

.Lcall_orig:
    push ebp
    mov ebp, esp
    jmp __popf_sym_orig_body

    .ascii "WPBD"
__popf_end:
