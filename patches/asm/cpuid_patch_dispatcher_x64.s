/*
 * Boot-Time Runtime CPUID Feature Patch Dispatcher (x86-64).
 *
 * Installed at OptionalHeader.AddressOfEntryPoint in winload.exe/.efi and
 * ntoskrnl.exe. Queries CPUID once on the bootstrap processor (BSP) before any
 * patched code executes and computes a bitmask of features MISSING on this CPU:
 *
 *   bit  0 (0x0001): PREFETCHW   (CPUID.80000001h:ECX[8] == 0 && EDX[31] == 0)
 *   bit  1 (0x0002): CMPXCHG16B  (CPUID.01h:ECX[13]       == 0)
 *   bit  2 (0x0004): LAHF_LM     (CPUID.80000001h:ECX[0]  == 0)
 *   bit  3 (0x0008): POPCNT      (CPUID.01h:ECX[23]       == 0)
 *   bit  4 (0x0010): SSSE3       (CPUID.01h:ECX[9]        == 0)
 *   bit  5 (0x0020): SSE4.1      (CPUID.01h:ECX[19]       == 0)
 *   bit  6 (0x0040): SSE4.2      (CPUID.01h:ECX[20]       == 0)
 *   bit  7 (0x0080): XSAVE       (CPUID.01h:ECX[26]       == 0)
 *   bit  8 (0x0100): RDRAND      (CPUID.01h:ECX[30]       == 0)
 *   bit  9 (0x0200): CET_SS      (CPUID.07h.0:ECX[7]      == 0)
 *   bit 10 (0x0400): AMD non-SVM (AuthenticAMD && CPUID.80000001h:ECX[2] == 0)
 *
 * Patch table layout at __popf_sym_table (4-byte aligned):
 *   Header (8 bytes):
 *     uint32_t active_mask;  // OR of all record masks in this table
 *     uint32_t self_rva;     // RVA of cpuid_patch_dispatcher (for KASLR/ASLR)
 *
 *   Records (terminated by uint16_t mask == 0):
 *     op == 0 (RAW_WRITE):
 *       uint16_t mask;       // apply iff (missing_mask & mask) != 0
 *       uint8_t  op;         // 0
 *       uint8_t  len;        // byte length (1..255)
 *       uint32_t target_rva; // destination RVA inside this PE image
 *       uint8_t  data[len];  // bytes copied to [image_base + target_rva]
 *
 *     op == 2 (PREFETCHW_LIST):
 *       uint16_t mask;       // apply iff (missing_mask & mask) != 0
 *       uint8_t  op;         // 2
 *       uint8_t  pad;        // 0
 *       uint16_t count;      // number of PREFETCHW 0F 0D RVAs
 *       uint16_t pad2;       // 0
 *       uint32_t rvas[count];// each rewritten: [rva+1]=0x1F, [rva+2]&=0xC7
 *
 * Fast path: when (missing_mask & active_mask) == 0, CR0 is never touched and
 * zero bytes are written, so CPUs that have every feature in the table execute
 * 100% native instructions with zero emulation overhead.
 *
 * External fixups:
 *   __popf_sym_table   -> patch table header (rel32 RIP-relative lea)
 *   __popf_sym_orig_ep -> original AddressOfEntryPoint (rel32 tail jump)
 */

.intel_syntax noprefix
.code64
.text

.globl cpuid_patch_dispatcher
cpuid_patch_dispatcher:
    pushfq
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12

    xor  r12d, r12d                 /* r12d = missing feature bitmask */
    xor  r9d, r9d                   /* r9d  = 1 iff AuthenticAMD */

    /* Leaf 0: max standard leaf + vendor string ("AuthenticAMD") */
    xor  eax, eax
    cpuid
    mov  r8d, eax
    cmp  ebx, 0x68747541            /* "Auth" */
    jne  .L_not_amd
    cmp  edx, 0x69746E65            /* "enti" */
    jne  .L_not_amd
    cmp  ecx, 0x444D4163            /* "cAMD" */
    jne  .L_not_amd
    mov  r9d, 1
.L_not_amd:

    /* Leaf 1: standard feature bits in ECX */
    cmp  r8d, 1
    jb   .L_no_leaf1
    mov  eax, 1
    cpuid
    bt   ecx, 13                    /* CMPXCHG16B */
    jc   1f
    or   r12d, 0x0002
1:  bt   ecx, 23                    /* POPCNT */
    jc   1f
    or   r12d, 0x0008
1:  bt   ecx, 9                     /* SSSE3 */
    jc   1f
    or   r12d, 0x0010
1:  bt   ecx, 19                    /* SSE4.1 */
    jc   1f
    or   r12d, 0x0020
1:  bt   ecx, 20                    /* SSE4.2 */
    jc   1f
    or   r12d, 0x0040
1:  bt   ecx, 26                    /* XSAVE */
    jc   1f
    or   r12d, 0x0080
1:  bt   ecx, 30                    /* RDRAND */
    jc   .L_leaf7
    or   r12d, 0x0100
    jmp  .L_leaf7
.L_no_leaf1:
    or   r12d, 0x01FA               /* CX16|POPCNT|SSSE3|SSE41|SSE42|XSAVE|RDRAND */

    /* Leaf 7, Subleaf 0: CET_SS (ECX bit 7) */
.L_leaf7:
    cmp  r8d, 7
    jb   .L_no_cet
    mov  eax, 7
    xor  ecx, ecx
    cpuid
    bt   ecx, 7                     /* CET_SS */
    jc   .L_ext_leaf
.L_no_cet:
    or   r12d, 0x0200

    /* Extended Leaf 0x80000001: PREFETCHW (ECX[8] or 3DNow! EDX[31]), LAHF_LM (ECX[0]), AMD SVM (ECX[2]) */
.L_ext_leaf:
    mov  eax, 0x80000000
    cpuid
    cmp  eax, 0x80000001
    jb   .L_no_ext1
    mov  eax, 0x80000001
    cpuid
    bt   ecx, 8                     /* 3DNowPrefetch / PREFETCHW */
    jc   1f
    bt   edx, 31                    /* 3DNow! (early AMD K8 has native PREFETCHW without ECX[8]) */
    jc   1f
    or   r12d, 0x0001
1:  bt   ecx, 0                     /* LAHF_LM */
    jc   1f
    or   r12d, 0x0004
1:  test r9d, r9d                   /* AuthenticAMD? */
    jz   .L_apply_check
    bt   ecx, 2                     /* AMD SVM */
    jc   .L_apply_check
    or   r12d, 0x0400
    jmp  .L_apply_check
.L_no_ext1:
    or   r12d, 0x0005               /* PREFETCHW | LAHF_LM */
    test r9d, r9d
    jz   .L_apply_check
    or   r12d, 0x0400               /* AMD non-SVM */

    /* Check if any patch record applies to this CPU */
.L_apply_check:
    lea  rsi, [rip + __popf_sym_table]
    test r12d, dword ptr [rsi]      /* active_mask */
    jz   .L_done

    /* Runtime ImageBase = &cpuid_patch_dispatcher - self_rva */
    lea  rbx, [rip + cpuid_patch_dispatcher]
    mov  eax, dword ptr [rsi + 4]   /* self_rva (zero-extended) */
    sub  rbx, rax
    add  rsi, 8                     /* rsi -> first record */

    /* Clear CR0.WP (bit 16) with interrupts disabled while patching code */
    cli
    mov  r10, cr0
    mov  rax, r10
    btr  rax, 16
    mov  cr0, rax
    cld

.L_loop:
    movzx eax, word ptr [rsi]       /* record mask (0 = end) */
    test eax, eax
    jz   .L_restore_cr0
    movzx ecx, byte ptr [rsi + 2]   /* record op */
    cmp  cl, 0
    je   .L_op_raw
    cmp  cl, 2
    je   .L_op_pwlist
    jmp  .L_restore_cr0

.L_op_raw:
    movzx edx, byte ptr [rsi + 3]   /* byte count */
    mov  edi, dword ptr [rsi + 4]   /* target_rva (zero-extended) */
    add  rsi, 8
    test r12d, eax
    jz   .L_skip_raw
    add  rdi, rbx                   /* image_base + target_rva */
    mov  rcx, rdx
    rep  movsb
    jmp  .L_loop
.L_skip_raw:
    add  rsi, rdx
    jmp  .L_loop

.L_op_pwlist:
    movzx edx, word ptr [rsi + 4]   /* count */
    add  rsi, 8
    test r12d, eax
    jz   .L_skip_pwlist
.L_pw_item:
    test edx, edx
    jz   .L_loop
    mov  edi, dword ptr [rsi]       /* target_rva (zero-extended) */
    add  rsi, 4
    mov  byte ptr [rbx + rdi + 1], 0x1F
    and  byte ptr [rbx + rdi + 2], 0xC7
    dec  edx
    jmp  .L_pw_item
.L_skip_pwlist:
    shl  rdx, 2
    add  rsi, rdx
    jmp  .L_loop

.L_restore_cr0:
    mov  cr0, r10
    xor  eax, eax
    cpuid                           /* serialize modified instruction fetch */

.L_done:
    pop  r12
    pop  r11
    pop  r10
    pop  r9
    pop  r8
    pop  rdi
    pop  rsi
    pop  rdx
    pop  rcx
    pop  rbx
    pop  rax
    popfq
    jmp  __popf_sym_orig_ep
__popf_end:
