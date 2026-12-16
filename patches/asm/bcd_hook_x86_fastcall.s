/*
 * SetupPlatform BCD Hook — 32-bit x86 __fastcall BcdSetElementDataWithFlags
 *
 * Applies to Windows 8.1 and Windows 10 (1507 - 22H2) setupplatform.dll,
 * setupplatform.exe, and winsetup.dll where BcdSetElementDataWithFlags is
 * statically linked as:
 *   __fastcall(ecx=obj, edx=elem, [esp+4]=flags, [esp+8]=buf, [esp+12]=size)
 *
 * Parameterized via `--defsym PATCH_NOINTEGRITY=0|1 --defsym PATCH_NX=0|1`:
 *   - PATCH_NX=1: intercepts NxPolicy (0x25000020) and forces AlwaysOff (2);
 *     also injects NxPolicy=AlwaysOff whenever SystemRoot (0x22000002) is set.
 *   - PATCH_NOINTEGRITY=1: injects DisableIntegrityChecks (0x16000048) = TRUE
 *     whenever SystemRoot (0x22000002) or ApplicationPath (0x12000002) is set.
 */
.intel_syntax noprefix
.code32
.text

.equ BCD_LIB_DISABLE_INTEGRITY_CHECKS, 0x16000048
.equ BCD_LIB_APPLICATION_PATH,         0x12000002
.equ BCD_OSLOADER_SYSTEM_ROOT,         0x22000002
.equ BCD_OSLOADER_NX_POLICY,           0x25000020

.if PATCH_NX
    /* Intercept NxPolicy -> force AlwaysOff (2) */
    cmp edx, BCD_OSLOADER_NX_POLICY
    jne .Lchk_os
    push 0
    push 2                          /* uint64_t val = 2 (AlwaysOff) */
    mov eax, esp
    push 8                          /* size = 8 */
    push eax                        /* buf  = &val */
    push dword ptr [esp + 0x14]     /* original flags */
    call .Lcall_orig
    add esp, 8
    ret 0x0C
.endif

.Lchk_os:
.if PATCH_NOINTEGRITY
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    je .Ldo_hook
    cmp edx, BCD_LIB_APPLICATION_PATH
    jne .Lcall_orig
.else
    cmp edx, BCD_OSLOADER_SYSTEM_ROOT
    jne .Lcall_orig
.endif

.Ldo_hook:
    push ebx
    push esi
    push edi
    mov ebx, ecx                    /* save obj */
    mov esi, edx                    /* save elem */
    push dword ptr [esp + 0x18]     /* size */
    push dword ptr [esp + 0x18]     /* buf */
    push dword ptr [esp + 0x18]     /* flags */
    call .Lcall_orig
    mov edi, eax
    test edi, edi
    js .Ldone

.if PATCH_NOINTEGRITY
    /* Set BcdLibraryBoolean_DisableIntegrityChecks (0x16000048) = 1 */
    push 1
    mov eax, esp
    push 1                          /* size = 1 */
    push eax                        /* buf  = &true */
    push 0                          /* flags = 0 */
    mov ecx, ebx
    mov edx, BCD_LIB_DISABLE_INTEGRITY_CHECKS
    call .Lcall_orig
    pop eax
.endif

.if PATCH_NX
.if PATCH_NOINTEGRITY
    cmp esi, BCD_OSLOADER_SYSTEM_ROOT
    jne .Ldone
.endif
    /* Set BcdOSLoaderInteger_NxPolicy (0x25000020) = 2 (AlwaysOff) */
    push 0
    push 2
    mov eax, esp
    push 8                          /* size = 8 */
    push eax                        /* buf  = &val */
    push 0                          /* flags = 0 */
    mov ecx, ebx
    mov edx, BCD_OSLOADER_NX_POLICY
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
    /* Replays overwritten hotpatch prologue `mov edi, edi; push ebp; mov ebp, esp` */
    push ebp
    mov ebp, esp
    jmp __popf_sym_orig_body

    .ascii "WPBD"
__popf_end:
