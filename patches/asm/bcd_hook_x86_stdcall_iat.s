/*
 * SetupPlatform BCD Hook — 32-bit x86 __stdcall IAT Wrapper (bcd.dll!BcdSetElementData)
 *
 * Applies to Windows 10 build 21390+ x86 setupplatform.dll where BcdSetElementData
 * is delay-imported from bcd.dll:
 *   __stdcall([esp+4]=obj, [esp+8]=elem, [esp+0x0C]=buf, [esp+0x10]=size)
 *
 * Zero PE relocations required: `.Lcall_iat` computes its own EIP via
 * `call $+5; pop eax` and jumps through `[eax + (iat_rva - pop_rva)]`.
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

    mov edx, dword ptr [esp + 8]    /* elem */

.if PATCH_NX
    cmp edx, BCD_OSLOADER_NX_POLICY
    jne .Lchk_os
    push 0
    push 2                          /* uint64_t val = 2 (AlwaysOff) */
    mov eax, esp
    push 8                          /* size = 8 */
    push eax                        /* buf  = &val */
    push edx                        /* elem */
    push dword ptr [esp + 0x18]     /* obj (was [esp+4], +8 +12 = +0x18) */
    call .Lcall_iat
    add esp, 8
    ret 0x10
.endif

.Lchk_os:
.if PATCH_NOINTEGRITY
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    je .Ldo_hook
    cmp edx, BCD_LIB_APPLICATION_PATH
    jne .Lcall_iat
.else
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    jne .Lcall_iat
.endif

.Ldo_hook:
    push ebx
    push esi
    push edi
    /* Stack: +0=edi, +4=esi, +8=ebx, +0x0C=retaddr, +0x10=obj, +0x14=elem, +0x18=buf, +0x1C=size */
    mov ebx, dword ptr [esp + 0x10] /* obj */
    mov esi, edx                    /* elem */
    push dword ptr [esp + 0x1C]     /* size */
    push dword ptr [esp + 0x1C]     /* buf */
    push esi                        /* elem */
    push ebx                        /* obj */
    call .Lcall_iat
    mov edi, eax
    test edi, edi
    js .Ldone

.if PATCH_NOINTEGRITY
    push 1
    mov eax, esp
    push 1
    push eax
    push BCD_LIB_DISABLE_INTEGRITY_CHECKS
    push ebx
    call .Lcall_iat
    pop eax
.endif

.if PATCH_NX
.if PATCH_NOINTEGRITY
    cmp esi, BCD_OSLOADER_SYSTEM_ROOT
    jne .Ldone
.endif
    push 0
    push 2
    mov eax, esp
    push 8
    push eax
    push BCD_OSLOADER_NX_POLICY
    push ebx
    call .Lcall_iat
    add esp, 8
.endif

.Ldone:
    mov eax, edi
    pop edi
    pop esi
    pop ebx
    ret 0x10

.Lcall_iat:
    call __popf_base_pop
__popf_base_pop:
    pop eax
    jmp dword ptr [eax + __popf_delta_pop_iat_bcd]

    .ascii "WPBD"
__popf_end:
