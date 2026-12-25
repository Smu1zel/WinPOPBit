# WinPOPBit Patch & Profile Reference

> **Auto-generated** from `profiles/*.profile` and `patches/**/*.popf` by `python scripts/gen_docs.py`. Do not edit by hand.

## Build Profiles (`profiles/*.profile`)

| Profile ID | File | Summary | Notes |
| --- | --- | --- | --- |
| `win11_sse42` | [`profiles/win11_sse42.profile`](../profiles/win11_sse42.profile) | Unified Windows 11 24H2..27H2 bypass with runtime CPUID-gated emulation and 23H2 SSE4.1-free DLLs. | Needs 23H2 WindowsCodecs.dll + msxml6.dll (64-bit and msxml6_wow64.dll) in blobs\. |
| `win11_via_u3xxx` | [`profiles/win11_via_u3xxx.profile`](../profiles/win11_via_u3xxx.profile) | Windows 11 24H2..27H2 runtime CPUID-gated bypass with zero replacement DLLs. | SSE4.1 is present, so no replacement DLLs are needed. |
| `win10_x64_legacy` | [`profiles/win10_x64_legacy.profile`](../profiles/win10_x64_legacy.profile) | Runtime CPUID-gated CMPXCHG16B/LAHF/PREFETCHW emulation and boot-integrity bypass for Windows 10 x64 & Win11 21H2-23H2. | For Windows 10 x64 (1507-22H2) and Windows 11 21H2-23H2 on CPUs lacking CMPXCHG16B/LAHF/PREFETCHW. |
| `win10_nx` | [`profiles/win10_nx.profile`](../profiles/win10_nx.profile) | Full x86 NX / PAE bit-63 bypass for Windows 8, 8.1, and 10 (1507 - 22H2 / 21390+). | After install you may need 'nx AlwaysOff' and 'nointegritychecks Yes' in the BCD. |

## Patch Catalog (`patches/**/*.popf`)

### Windows 11 (SSE4.2)

#### `ntoskrnl.legacy_24h2` (legacy alias: `kernel_legacy_24h2`) — Windows 11 24H2..27H2 — Unified Runtime CPUID-Gated CPU & Timer Bundle

- **File:** [`patches/ntoskrnl/legacy_24h2.popf`](../patches/ntoskrnl/legacy_24h2.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Runtime CPUID-gated PREFETCHW/CX16/LAHF/POPCNT/SSSE3/SSE4.1 emulation, 0x5D bypasses, and HPET/8254/APIC timer fixes.

##### `legacy_24h2` — Install the unified Win11 24H2..27H2 CPUID-gated CPU & timer bundle (`option: patch_legacy_24h2`, default `true`)

- **Applies:** Windows 11 24H2 / 25H2 / 26H2 / 27H2 x64 (AMD K10, Core 2, VIA U3xxx, early Athlon 64, Pentium 4 Prescott)
- **Assembly source:** [`patches/asm/cpuid_patch_dispatcher_x64.s`](../patches/asm/cpuid_patch_dispatcher_x64.s), [`patches/asm/legacy24h2_shim_x64.s`](../patches/asm/legacy24h2_shim_x64.s), [`patches/asm/ud_handler_24h2_x64.s`](../patches/asm/ud_handler_24h2_x64.s), [`patches/asm/popcnt_core_x64.s`](../patches/asm/popcnt_core_x64.s), [`patches/asm/sse_cores_27h2_x64.s`](../patches/asm/sse_cores_27h2_x64.s), [`patches/asm/ud_handler_27h2_ext_x64.s`](../patches/asm/ud_handler_27h2_ext_x64.s)

Unified Windows 11 24H2+ kernel patcher covering AMD K10, Core 2, VIA U3xxx,
early Athlon 64, and Pentium 4 Prescott in one build:

  * Runtime CPUID dispatcher at AddressOfEntryPoint (`runtime_cpuid=true` by
    default) checks CPUID once on the BSP before any kernel code executes and
    enables ONLY the workarounds for features the running CPU actually lacks:
      - PREFETCHW (`CPUID.80000001h:ECX[8]`) — disabled on AMD K10 / modern CPUs
      - CMPXCHG16B (`CPUID.01h:ECX[13]`)     — disabled on K10 / Core 2 / VIA
      - LAHF_LM (`CPUID.80000001h:ECX[0]`)   — disabled on K10 / Core 2 / VIA
      - POPCNT (`CPUID.01h:ECX[23]`)         — disabled on K10 / VIA
      - SSSE3 / SSE4.1 (27H2+ auto-detected) — disabled on CPUs advertising them
      - AMD non-SVM `rdmsr(0xC0010114)`      — disabled on K10 (has SVM) & Intel
      - #UD hook + KVA Shadow disable + CET  — disabled when no emulated feature
        is missing (zero overhead on AMD K10 / VIA U3xxx running 24H2..26H2!)
  * Clears mandatory flags for SSE4.2, CX16, and LAHF_LM in KiCpuFeatureTable
    and NOPs the matching 0x5D CPUID BugCheck branches in KiSetFeatureBits.
  * Independent PREFETCHW mode via `-O prefetchw=auto|force|none` (default `auto`).
  * Independent timer mode via `-O timer=hpet|8254|apic|apic-nohlt|none`
    (default `hpet`, which un-blacklists NVIDIA nForce HPET comparators).

Do NOT combine this spec with `ntoskrnl.cx16`: use `ntoskrnl.legacy_24h2` for
Windows 11 24H2+ and `ntoskrnl.cx16` for Windows 10 / 11 21H2..23H2.

#### `ntoskrnl.sse42` (legacy alias: `kernel_sse42`) — Windows 11 NT Kernel — SSE4.2 & Legacy Timer Fixes

- **File:** [`patches/ntoskrnl/sse42.popf`](../patches/ntoskrnl/sse42.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Converts mandatory SSE4.2 CPUID requirement to optional and fixes nForce/K10 0x5C timer BSODs.

##### `cpuid_sse42` — Convert SSE4.2 CPUID Requirements Table entry from mandatory (0x0D) to optional (0x0C) (`option: patch_cpuid`, default `true`)

- **Applies:** Windows 11 24H2+ (x64)

In Windows 11 24H2+, RtlDetectProcessorFeatures walks a 59-entry CPUID Requirements
Table in .rdata. Entry #6 checks CPUID Leaf 1, Subleaf 0, ECX bit 20 (0x00100000,
SSE4.2) with Flags = 0x0000000D (Mandatory).

Flipping Flags from 0x0D to 0x0C marks SSE4.2 optional so CPUs with POPCNT but
without SSE4.2 (AMD Phenom II, Athlon II, K10) boot cleanly without BugCheck 0x5D,
since the kernel itself does not execute SSE4.2 instructions.

##### `kiset_feature_bits` — NOP KiSetFeatureBits conditional CPU feature jumps (`option: patch_kiset`, default `false`)

- **Applies:** Windows 11 24H2 (early builds; normally unnecessary)

Optional legacy fallback that NOPs out hardcoded conditional branches in
KiSetFeatureBits guarding processor feature bits. Disabled by default because
the .rdata CPUID Requirements Table patch is sufficient on modern 24H2+ builds.

##### `nforce_hpet_blacklist` — Un-blacklist NVIDIA nForce HPET comparators in HalpHpetDiscover (`option: patch_nforce_hpet_blacklist`, default `true`)

- **Applies:** Windows 11 24H2+ (x64)

In HalpHpetDiscover, Microsoft hardcoded a check for NVIDIA's PCI Vendor ID (0x10DE)
in the HPET General Capabilities & ID register: `cmp ebx, 0x10DE`. When matched,
Windows skips comparator enumeration and registers the HPET only as a passive counter
(Capabilities = 2) rather than an interrupt timer (Capabilities = 0x30).

Because 24H2 removed legacy RTC and 8254 PIT clock support, this leaves nForce boards
without any platform clock source and causes BugCheck 0x5C. Patching 0x10DE -> 0x0000
allows Windows to use all NVIDIA HPET timer channels natively.

##### `pcat_clk_removal_workaround` — Force HalpApicTimerIsInvariant to return TRUE on AMD Family < 15h (`option: pcat_clk_removal_workaround`, default `false`)

- **Applies:** Windows 11 24H2+ on HPET-less boards (e.g. nForce 3/4/500 + AMD K8/K10)

On systems completely lacking physical HPET hardware, Windows 11 24H2 requires an
Invariant Local APIC timer as its clock source. HalpApicTimerIsInvariant checks if
AMD CPU Family >= 0x15 (Bulldozer); older AMD K8/K10 CPUs (Family 0x0F/0x10) fail,
causing HalpTimerFindIdealClockSource to return NULL and BugCheck 0x5C.

Replacing the family check with `mov al, 1; add rsp, 0x30; pop rbp; ret` registers
the Local APIC timer as invariant regardless of CPUID family.

##### `debug_loop` — Stall KeBugCheckEx with EB FE for QEMU GDB debugging (`option: debug_loop`, default `false`)


Delegates to shared ntoskrnl/debug_loop.popf when debug_loop=true.

##### `restore_early_bugcheck` — Restore Phase -1 early boot bugcheck display in ntoskrnl.exe (`option: restore_early_bugcheck`, default `false`)


Delegates to shared/early_bugcheck.popf when restore_early_bugcheck=true.

#### `setup.win11_appraiserres` (legacy alias: `win11_appraiserres`) — Windows 11 Setup Appraiser Rules — Hardware Requirement Bypass

- **File:** [`patches/setup/win11_appraiserres.popf`](../patches/setup/win11_appraiserres.popf)
- **Architecture:** `any`
- **Targets:** `sources/appraiserres.dll`
- **Summary:** Flips Windows 11 hardware blocking rules in appraiserres.dll from =TRUE to =NOPE.

##### `hw_rules` — Disable hardware requirement blocking rules (=TRUE -> =NOPE)

- **Applies:** Windows 11 21H2 - 26300+

appraiserres.dll embeds plain-text decision rules under [DT_ANY_SVH_BlockingSV]
and [DT_ANY_MEM_MemoryRequirementViolatedForArchitecture]. Flipping the hardware
requirement rules (DualCore, Memory, SystemDiskSize, UefiSecureBoot, TpmVersion,
CpuFms, PopCnt, SSE4.2, MemoryRequirementViolated64) from `=TRUE` to `=NOPE`
preserves exact byte length, PE layout, S-Mode, and driver/app compatibility rules.

#### `setup.win11_hwreqchk` (legacy alias: `win11_hwreqchk`) — Windows 11 Hardware Requirement Check (x64) — Full Bypass & SysInfo Sanitizer

- **File:** [`patches/setup/win11_hwreqchk.popf`](../patches/setup/win11_hwreqchk.popf)
- **Architecture:** `x64`
- **Targets:** `sources/hwreqchk.dll`
- **Summary:** Stubs EvaluateHardwareRequirement*/CheckHardwareRequirement and hooks GetHardwareRequirementSystemInfo/V3 to report compliant hardware.

##### `eval_hwreq_v1` — Stub EvaluateHardwareRequirement -> *rdx = 1, S_OK

- **Applies:** Windows 11 24H2 - 26300+

EvaluateHardwareRequirement(rcx=req, rdx=BOOL* isMet, r8=outResultsPtr*, r9=outCountU32*, [rsp+0x28]=flags).
Zeroes *r8 and *r9 if non-NULL, sets *rdx = 1 (TRUE), and returns S_OK (0).

##### `eval_hwreq_v2` — Stub EvaluateHardwareRequirementV2 -> *rdx = 1, S_OK

- **Applies:** Windows 11 24H2 - 26300+

Same ABI as EvaluateHardwareRequirement; sets *rdx = 1 (TRUE) and returns S_OK.

##### `check_hwreq_v2` — Stub CheckHardwareRequirement (24H2+ ABI: rdx=BOOL* isMet, r8=PWSTR*)

- **Applies:** Windows 11 24H2 - 26300+ (when EvaluateHardwareRequirement export exists)

In 24H2+, CheckHardwareRequirement takes (rcx=productName, rdx=BOOL* isMet, r8=PWSTR* outReason).

##### `check_hwreq_v1` — Stub CheckHardwareRequirement (22H2-23H2 ABI: r8=PWSTR* outResult, S_OK)

- **Applies:** Windows 11 22H2 - 23H2 (when EvaluateHardwareRequirement export is absent)

In 22H2-23H2, CheckHardwareRequirement takes (rcx=reqName, rdx=const OPT*, r8=PWSTR* outResult) and returns S_OK for met.

##### `sanitize_sysinfo` — Hook GetHardwareRequirementSystemInfo / V3 CopyToUserStruct calls (`option: sanitize_sysinfo`, default `true`)

- **Applies:** Windows 11 24H2 - 26300+
- **Assembly source:** [`patches/asm/hwreqchk_v1_wrapper.s`](../patches/asm/hwreqchk_v1_wrapper.s), [`patches/asm/hwreqchk_v3_wrapper.s`](../patches/asm/hwreqchk_v3_wrapper.s)

appraiser.dll and setupcompat.dll also call GetHardwareRequirementSystemInfo / V3
to inspect raw CPU/TPM/RAM/disk/FMS fields directly. This rule places assembled
V1 and V3 sanitizer wrappers inside the dead executable tails of the stubbed
EvaluateHardwareRequirement (+0x30) and EvaluateHardwareRequirementV2 (+0x30)
functions (requiring zero section slack) and redirects CopyToUserStructV1/V3 calls.

#### `setup.win11_setupcompat` (legacy alias: `win11_setupcompat`) — Windows 11 Setup Compatibility Engine (x64) — Hardware Requirement Bypasses

- **File:** [`patches/setup/win11_setupcompat.popf`](../patches/setup/win11_setupcompat.popf)
- **Architecture:** `x64`
- **Targets:** `sources/setupcompat.dll`
- **Summary:** Stubs UEFI, Secure Boot, TPM, CPU FMS, and LabConfig checks in setupcompat.dll for New Setup UI & upgrades.

##### `host_is_uefi_firmware` — Stub HostIsUEFIFirmware -> *rdx = 1, S_OK

- **Applies:** Windows 11 21H2 - 26300+

Only called by HostIsUEFICompliantCheckerImpl — safe for Legacy BIOS MBR installs while bypassing the UEFI check.

##### `host_is_uefi_disk_layout` — Stub HostIsUEFIDiskLayout -> *rdx = 1, S_OK

- **Applies:** Windows 11 21H2 - 26300+

Allows Legacy BIOS / MBR disk layouts to pass the Setup compatibility check.

##### `secure_boot_check` — Stub SecureBootCheck -> *r8 = 0, *r9 = 0, S_OK

- **Applies:** Windows 11 21H2 - 26300+

Sets *r8 (isBlocking) = 0 and *r9 = 0, returning S_OK so Secure Boot never blocks Setup.

##### `tpm_version_compliant` — Stub IsTPMVersionCompliant -> *rdx = 1, S_OK

- **Applies:** Windows 11 21H2 - 26300+

Reports TPM 2.0 compliance to Setup compatibility engine.

##### `is_bypass_reg_key_set` — Stub IsBypassRegKeySet -> return TRUE

- **Applies:** Windows 11 24H2 - 26300+

Reports that hardware requirement bypass registry keys are set.

##### `is_labconfig_bypass_set` — Stub IsLabConfigBypassSet -> *rdx = 1, S_OK

- **Applies:** Windows 11 24H2 - 26300+

Located via UTF-16LE string 'SYSTEM\Setup\LabConfig'; reports LabConfig bypass active.

##### `cpu_fms_compliant_21h2` — Stub IsCpuFmsCompliant (21H2 ABI: BOOL* out in r8)

- **Applies:** Windows 11 21H2

On Windows 11 21H2, CSystemAbstraction::IsCpuFmsCompliant(this, ctx, BOOL* out)
receives its output pointer in r8 (`lea r8, [rsp+...]` = 4C 8D 44/84 24 at caller).

##### `cpu_fms_compliant_22h2_plus` — Stub IsCpuFmsCompliant (22H2+ ABI: BOOL* out in rdx)

- **Applies:** Windows 11 22H2 - 26300+

On Windows 11 22H2+, CSystemAbstraction::IsCpuFmsCompliant(this, BOOL* out)
receives its output pointer in rdx (`lea rdx, [rsp+...]` = 48 8D 54/94 24 at caller).

#### `setup.win11_winsetup` (legacy alias: `win11_winsetup`) — Windows 11 Legacy Setup UI (x64) — Hardware Requirement Bypasses

- **File:** [`patches/setup/win11_winsetup.popf`](../patches/setup/win11_winsetup.popf)
- **Architecture:** `x64`
- **Targets:** `sources/winsetup.dll`
- **Summary:** Stubs RAM, Processor, Secure Boot, and TPM checks in winsetup.dll to return TRUE.

##### `verify_ram` — Stub VerifyRAMRequirements -> return TRUE

- **Applies:** Windows 11 21H2 - 26300+ (Legacy Setup UI in boot.wim Index 2)

Located via UTF-16LE trace string in mdl_hwrequirementscheck.cpp; returning 1 passes minimum RAM verification.

##### `verify_processor` — Stub VerifyProcessorSupported -> return TRUE

- **Applies:** Windows 11 21H2 - 26300+

Returning 1 bypasses CPU model / POPCNT / SSE4.2 / core-count verification in Legacy Setup UI.

##### `verify_secure_boot` — Stub VerifySecureBoot -> return TRUE

- **Applies:** Windows 11 21H2 - 26300+

Returning 1 bypasses UEFI Secure Boot requirement in Legacy Setup UI.

##### `verify_tpm` — Stub VerifyTPMSupported -> return TRUE

- **Applies:** Windows 11 21H2 - 26300+

Returning 1 bypasses TPM 2.0 requirement in Legacy Setup UI.

#### `system.provtool_exit` (legacy alias: `provtool_exit`) — Windows Provisioning Tool — Immediate Exit 0

- **File:** [`patches/system/provtool.popf`](../patches/system/provtool.popf)
- **Architecture:** `any`
- **Targets:** `Windows/System32/provtool.exe`
- **Summary:** Patches provtool.exe entry point to return 0, avoiding ntdll's SSE4.2 CRC32 crash during Setup.

##### `entry_exit_zero` — Overwrite PE entry point with 'xor eax, eax; ret'

- **Applies:** Windows 11 24H2+ (x64)

During the post-install specialize / OOBE pass, Windows Setup invokes provtool.exe,
which triggers an unhandled SSE4.2 CRC32 illegal instruction (#UD) inside ntdll.dll
on CPUs without SSE4.2 (AMD Phenom II / Athlon II / K10).

Overwriting provtool.exe's PE entry point with `xor eax, eax; ret` causes it to exit
immediately with STATUS_SUCCESS (0), allowing Windows Setup to finish cleanly.

#### `winload.ci_bypass` (legacy alias: `winload`) — Windows Boot Loader (x64) — Code Integrity & Boot Options Bypass

- **File:** [`patches/winload/ci_bypass.popf`](../patches/winload/ci_bypass.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/boot/winload.efi`, `Windows/System32/winload.efi`, `Windows/System32/boot/winload.exe`, `Windows/System32/winload.exe`
- **Summary:** Forces ImgpFilterValidationFailure to return STATUS_SUCCESS and preserves nointegritychecks/testsigning.

##### `ci_filter` — Bypass ImgpFilterValidationFailure (return STATUS_SUCCESS) (`option: patch_ci_filter`, default `true`)

- **Applies:** Windows 11 24H2+ (x64)

ImgpFilterValidationFailure decides whether a signature / hash mismatch
(0xC0000428 STATUS_INVALID_IMAGE_HASH or 0xC0000605 STATUS_IMAGE_CERT_EXPIRED)
aborts booting ntoskrnl.exe. Overwriting its prologue (`mov rax, rsp`) with
`xor eax, eax; ret` (31 C0 C3) forces STATUS_SUCCESS (0), allowing the patched
kernel to boot normally without entering the F8 menu on every startup.

##### `boot_options` — NOP BlRemoveBootOption calls stripping nointegritychecks & testsigning (`option: patch_boot_options`, default `true`)

- **Applies:** Windows 11 24H2+ (x64)

OslMain invokes BlRemoveBootOption back-to-back to strip two critical boot options
before handing control to the kernel:
  - 0x16000048: nointegritychecks (BcdLibraryBoolean_DisableIntegrityChecks)
  - 0x260000E1: testsigning
NOPing both 5-byte `call BlRemoveBootOption` instructions preserves these flags
across normal reboots without requiring F8.

### Windows 10 (NX)

#### `drivers.refs_cache` (legacy alias: `refs_cache`) — ReFS Driver — 64-Byte Cache-Line Fallback

- **File:** [`patches/drivers/refs_cache.popf`](../patches/drivers/refs_cache.popf)
- **Architecture:** `x86`
- **Targets:** `Windows/System32/drivers/refs.sys`
- **Summary:** Forces refs.sys's built-in 64-byte cache-line fallback for CPUs with CPUID max leaf < 4.

##### `force_default_cache_line` — Force built-in 64-byte cache-line fallback (`option: force_default_cache_line`, default `true`)

- **Applies:** Windows 10 1803 - 22H2 / Cobalt 21390-22000 (x86)

In ntoskrnl.exe, KiSetCacheInformationIntel only populates Prcb->Cache descriptors
when CPUID.00h:EAX >= 4 (Deterministic Cache Parameters). On older Intel CPUs such
as Pentium M Banias or Pentium 4 Willamette/Northwood (CPUID.00h:EAX == 2),
Prcb->CacheCount remains 0.

When refs.sys loads during boot, its initialization queries
KeQueryLogicalProcessorRelationship(RelationCache). Receiving 0 cache entries causes
initialization to fail with STATUS_UNSUCCESSFUL (0xC0000001) and jump to RefsUnload,
which calls ExDeleteResourceLite on an uninitialized ERESOURCE -> BSOD
IRQL_NOT_LESS_OR_EQUAL (CR2=0x00000004).

Immediately after that call site, refs.sys already has a built-in fallback setting
cacheLineShift = 6 and cacheLineSize = 64 (0x40), matching physical 64-byte cache
lines. Turning `je default_64` (74) into `jmp default_64` (EB) always takes that path.

#### `hal.nx` (legacy alias: `hal_nx`) — Windows HAL (x86) — NX / PAE Bit 63 & AP Trampoline Bypass

- **File:** [`patches/hal/nx.popf`](../patches/hal/nx.popf)
- **Architecture:** `x86`
- **Targets:** `Windows/System32/hal.dll`, `Windows/System32/halmacpi.dll`
- **Summary:** Strips hardcoded PTE bit 63 writes and makes the AP real-mode trampoline check CPUID before setting EFER.NXE.

##### `remap_xd_primary` — NOP primary HalpRemapVirtualAddress64 PTE XD bit 63 write (`option: patch_pte`, default `true`)

- **Applies:** Windows 10 1809 - 22H2 (x86)

HalpRemapVirtualAddress64 unconditionally ORs bit 63 (0x80000000 in high DWORD)
into PAE page-table entries (`or esi, 0x80000000`). On CPUs without NX/XD, bit 63
is a reserved PAE bit and triggers an immediate #PF (RSVD violation).

##### `remap_xd_secondary` — NOP secondary HalpRemapVirtualAddress64 PTE XD bit 63 writes (`option: patch_pte`, default `true`)

- **Applies:** Windows 10 1809 / Cobalt 21390+ (x86)

Suppresses additional HalpRemapVirtualAddress64 high-DWORD bit-63 OR sites introduced in 1809 and Cobalt 21390+.

##### `remap_xd_legacy` — Clear legacy HalpRemapVirtualAddress64 0x80000000 immediate (`option: patch_pte`, default `true`)

- **Applies:** Windows 10 1507 - 1803 (x86)

On 1507-1803, HalpRemapVirtualAddress64 loads 0x80000000 directly via `mov reg, 0x80000000`. Clearing the MSB turns it into 0.

##### `map_xd` — Suppress HalpMap PTE XD bit 63 writes (`option: patch_pte`, default `true`)

- **Applies:** Windows 10 1507 - 22H2 / Cobalt 21390+ (x86)

Prevents HalpMap from setting reserved bit 63 on PAE PTEs when mapping device/kernel pages.

##### `ap_trampoline` — Replace static AP real-mode EFER.NXE WRMSR with dynamic CPUID NX detection (`option: patch_ap_trampoline`, default `true`)

- **Applies:** Windows 8 / 8.1 / 10 x86 SMP systems

During SMP secondary-core bringup, the HAL's 16-bit real-mode AP trampoline writes
MSR 0x1A0 (IA32_MISC_ENABLE) and MSR 0xC0000080 (IA32_EFER.NXE). On non-NX CPUs
that triggers #GP / triple-fault; unconditionally NOPing it breaks SMP on NX-capable
CPUs whose page tables have bit 63 set.

Replacing the 39-byte sequence with a dynamic `CPUID(0x80000001)` EDX[20] check
enables EFER.NXE on NX-capable CPUs while skipping the WRMSR on non-NX CPUs.

#### `ntoskrnl.nx` (legacy alias: `kernel_nx`) — Windows 8 / 8.1 / 10 NT Kernel (x86) — NX / PAE Bit 63 Bypass

- **File:** [`patches/ntoskrnl/nx.popf`](../patches/ntoskrnl/nx.popf)
- **Architecture:** `x86`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Converts KF_NX to optional in KiInitializeProcessor and strips hardcoded PAE PTE/PDE bit-63 writes across the Memory Manager.

##### `mandatory_feature_mask` — Clear KF_NX (0x20000000) from KiInitializeProcessor mandatory feature mask (`option: patch_nx`, default `true`)

- **Applies:** Windows 8.0 / 8.1 / 10 x86 (1507 - 22H2)

In KiInitializeProcessor, the x86 kernel checks mandatory CPU features via:
  mov ecx, 0x20013cb6  (or 0x200138b6 on Win8/8.1/10 1507)
  and eax, ecx
  cmp eax, ecx
  jne BugCheck         ; 0x5D on BSP, 0x3E on APs

Bit 29 (0x20000000) is KF_NX. Clearing that high byte from 0x20 to 0x00 makes
NX optional so CPUs without NX/XD (Pentium 4 Willamette/Northwood, Pentium M)
can boot without BugCheck 0x5D / 0x3E.

##### `mm_protect_to_pte_mask` — Clear bit 63 across all 32 entries of MmProtectToPteMask (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1703 - 22H2 (x86)

Windows 10 1703+ hardcodes 0x8000000000000000 into the static 32-entry
MmProtectToPteMask table for all 16 non-executable page protections. On CPUs
without NX, bit 63 is an illegal reserved bit in PAE mode; touching any
non-executable page (pools, stacks, shared user data) triggers #PF (RSVD).

##### `legacy_pte_mask_populator` — Disable 1507-1607 INIT MmProtectToPteMask dynamic bit-63 populator (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 1607 (x86)

Windows 10 1507-1607 stores MmProtectToPteMask in ALMOSTRO with bit 63 initially
clear, then populates bit 63 dynamically in INIT via an indexed OR loop and pairs
references to MmProtectToPteMask[2].HighPart with NOT-guarded `or reg, 0x80000000`.

##### `legacy_extra_xd` — NOP legacy 1507-1607 self-map PDE and prototype/PFN XD writes (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 1607 (x86)

Suppresses two 1507-1607 XD bit-63 writes outside the MmProtectToPteMask[2].HighPart window.

##### `shadow_pte_xd` — NOP forced XD bit writes in shadow PTE & KVA-shadow routines (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1703 - 22H2 / Cobalt 21390-22000 (x86)

MiWritePteShadow, MiInitializeSharedUserData, and inlined KVA-shadow PTE paths
set bit 63 via `or reg, 0x80000000` / `or eax, 0x80000000` directly on PTE high DWORDs.

##### `shadow_pte_pgo_xd` — NOP PGO-inlined KVA-shadow PTE XD writes (protecting MMPFN.PteAddress) (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1809 - 22H2 (x86)
- **Caveats:** Must NEVER match `mov reg, [reg+4]; or reg, 0x80000000` (8B [48..4F] 04), because
x86 PAE Windows reconstructs MMPFN.PteAddress bit 31 that way; NOPing it corrupts
PFN/pool structures and causes IRQL_NOT_LESS_OR_EQUAL BSODs.

Matches ~90 PGO-inlined KVA-shadow PTE builder sites while excluding any site
immediately preceded by `8B [48..4F] 04` (`mov reg, [reg+4]`).

##### `shld_nx` — Clear shifted NX bit (0xFF800000 -> 0xFF000000 before shld edx, eax, 8) (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1803 - 22H2 (x86)

In MiProtectSharedUserPage and other PTE constructors, the compiler loads
0xFF800000 into edx and shifts left by 8 via `shld edx, eax, 8` (leaving bit 31 = 1).
Changing 0xFF800000 to 0xFF000000 shifts all 8 high bits out, leaving bit 31 = 0.

##### `kuser_shared_data_xd` — NOP KUSER_SHARED_DATA (0xC07FEF84) PTE XD bit 63 write (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 1709 (x86)

Prevents MiProtectSharedUserPage from setting bit 63 on KUSER_SHARED_DATA's PTE (0xC07FEF84).

##### `selfmap_pde_xd` — NOP inline recursive self-map PDE (0xC0603018) XD bit writes (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 22H2 (x86)

Windows 10 explicitly sets bit 63 (0x80000000) when writing the PAE recursive
self-map PDE at 0xC0603018 (PDE[0x303], mapping 0xC0600000..0xC07FFFFF). On CPUs
without NX, setting bit 63 on 0xC0603018 turns every PDE access into an immediate
recursive #PF (RSVD) -> #DF double fault.

##### `selfmap_pde_cold_xd` — NOP PGO cold-block recursive self-map PDE (0xC0603018) XD bit writes (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1709 - 22H2 (x86)

Follows `cmp reg, 0xC0603018; je rel32` into PGO cold blocks that start with `or reg/mem, 0x80000000`.

##### `mm_pte_xd` — NOP verified Memory Manager (Mi*) PTE/PDE XD bit 63 writes (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1703 - 22H2 / Cobalt 21390-22000 (x86)
- **Caveats:** Only matches verified PTE/PDE builders; never matches generic MMPFN.PteAddress reconstruction.

Suppresses hardcoded `or reg, 0x80000000` PTE/PDE writers in MiMarkBootKernelStack, MiPerformSafePdeWrite, MiAllocateWsle, MiWritePte*, and MiBuildSectionPte.

##### `wsle_cold_xd` — NOP MiAllocateWsle cold-block Prototype/System-Cache XD bit 63 writes (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1607 - 1903 (x86)

Follows WsleFlags == 2 branches in MiAllocateWsle into cold blocks that set bit 63 on the PTE high DWORD.

##### `debug_loop` — Stall KeBugCheckEx with EB FE for QEMU GDB debugging (`option: debug_loop`, default `false`)


Delegates to shared ntoskrnl/debug_loop.popf when debug_loop=true.

##### `restore_early_bugcheck` — Restore Phase -1 early boot bugcheck display in ntoskrnl.exe (`option: restore_early_bugcheck`, default `false`)


Delegates to shared/early_bugcheck.popf when restore_early_bugcheck=true.

#### `setup.win10_nx` (legacy alias: `setup_nx`) — Windows 10 Setup Appraiser (x86) — NX Check Bypass

- **File:** [`patches/setup/win10_nx.popf`](../patches/setup/win10_nx.popf)
- **Architecture:** `x86`
- **Targets:** `sources/appraiser.dll`, `sources/appraiserwc.dll`
- **Summary:** Bypasses IsProcessorFeaturePresent(PF_NX_ENABLED) in appraiser.dll / appraiserwc.dll for in-place upgrades.

##### `bypass_nx` — Force GetNxSupport to report NXSupport = TRUE (`option: bypass_nx`, default `true`)

- **Applies:** Windows 10 x86 (1507 - 22H2 and Cobalt 21390+)

During in-place upgrades (e.g. Windows 7 -> Windows 10 x86), Setup runs GetNxSupport
inside appraiser.dll / appraiserwc.dll, calling IsProcessorFeaturePresent(0x0C)
(PF_NX_ENABLED). If FALSE, Setup falls back to CPUID/NxDriver and blocks the upgrade.

Patching the conditional jump immediately after `test eax, eax` forces GetNxSupport
to unconditionally report `NXSupport = L"TRUE"` and `NXDriverResult = L"NotApplicable"`.

#### `winload.nx` (legacy alias: `winload_nx`) — Windows Boot Loader (x86) — NX / EFER.NXE / PTE XD & CI Bypass

- **File:** [`patches/winload/nx.popf`](../patches/winload/nx.popf)
- **Architecture:** `x86`
- **Targets:** `Windows/System32/boot/winload.exe`, `Windows/System32/winload.exe`, `Windows/System32/boot/winresume.exe`, `Windows/System32/winresume.exe`
- **Summary:** Disables NX initialization, EFER.NXE WRMSRs, PTE bit-63 writes, and optional CI validation in 32-bit winload/winresume.

##### `nx_library_flag` — Clear LF_ENABLE_NX (0x10000) in OslMain BlpLibraryParameters (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1703 - 22H2 (x86)

In OslMain, winload sets library initialization flags including bit 16 (0x10000 =
LF_ENABLE_NX). Clearing that bit causes ArchInitializeProcessorFeatures to skip
MSR 0x1A0 / IA32_EFER.NXE configuration, ArchRestoreProcessorFeatures to skip
restoring EFER, and BlpArchQueryCurrentAddressSpace / ArchFilterPage to stop
setting bit 63 (XD) on page-table entries.

##### `legacy_direct_efer` — Bypass legacy 1507-1607 direct OslpMain/RmMain EFER.NXE MSR setup (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 1607 (x86)

Windows 10 1507-1607 has no LF_ENABLE_NX flag and directly calls Archx86ReadMsr /
Archx86WriteMsr on IA32_MISC_ENABLE (0x1A0) and IA32_EFER (0xC0000080). Extending
the short `jne` jump into an unconditional `jmp` past the EFER block skips both.

##### `legacy_efer_restore` — NOP legacy 1507-1607 error-path EFER.NXE restore sequence (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 1607 (x86)

Prevents the 1507-1607 error-return path from reading/writing IA32_EFER (0xC0000080).

##### `msr_init_inline` — NOP inline EFER.NXE WRMSR (ArchInitializeProcessorFeatures / HiberResume) (`option: patch_msr_fallback`, default `true`)

- **Applies:** Windows 8 / 8.1 winresume & Windows 10 1809 - 22H2 (x86)

Defensive fallback NOPing `wrmsr` (0F 30) after `or eax, 0x800` to prevent #GP / triple-fault on non-NX CPUs.

##### `msr_init_helper` — NOP helper Archx86WriteMsr(EFER) init sequence (`option: patch_msr_fallback`, default `true`)

- **Applies:** Windows 10 1703 - 1803 (x86)

Defensive fallback NOPing the Archx86WriteMsr(0xC0000080, EFER|0x800) call sequence.

##### `msr_restore_inline` — NOP inline ArchRestoreProcessorFeatures EFER WRMSR (`option: patch_msr_fallback`, default `true`)

- **Applies:** Windows 10 1809 - 22H2 (x86)

Defensive fallback NOPing `wrmsr` after `and eax, ~0x800` in ArchRestoreProcessorFeatures.

##### `msr_restore_helper` — NOP helper Archx86WriteMsr(EFER) restore sequence (`option: patch_msr_fallback`, default `true`)

- **Applies:** Windows 10 1703 - 1803 (x86)

Defensive fallback NOPing the Archx86WriteMsr(0xC0000080, EFER&~0x800) restore call.

##### `ci_filter` — Bypass ImgpFilterValidationFailure / ImgpValidateImageHash (STATUS_SUCCESS) (`option: patch_ci_filter`, default `false`)

- **Applies:** Windows 8.0 - 11 x86 (winload only; disable for winresume)

Replaces ImgpFilterValidationFailure's prologue with `xor eax, eax; ret 4` (Win8.1+
__fastcall with 1 stack arg) or `ret 8` (Win8.0 __stdcall with 2 stack args),
forcing STATUS_SUCCESS so patched ntoskrnl.exe boots without pressing F8.
Includes Win8.0/8.1 ImgpValidateImageHash fallbacks for servicing variants.

##### `pte_map_physical_xd` — NOP MmPaepMapPhysicalAddress PTE XD bit 63 write (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 22H2 (x86)

Winload unconditionally sets bit 63 (0x80000000 in high DWORD) on read-only and
data PTEs. On CPUs without NX, bit 63 is reserved in PAE mode and triggers #PF
(error 0x000A, RSVD violation) as soon as the kernel touches KUSER_SHARED_DATA.

##### `pte_set_attr_xd` — NOP MmPaeSetVirtualAddressRangeAttributes PTE XD bit 63 write (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1507 - 22H2 (x86)

Prevents MmPaeSetVirtualAddressRangeAttributes from setting reserved PAE bit 63 on mapped ranges.

##### `pte_build_tables_xd` — NOP OslpBuildPageTables initial PAE PTE XD bit 63 write (`option: patch_nx`, default `true`)

- **Applies:** Windows 10 1809 - 22H2 (x86)

Prevents OslpBuildPageTables from setting reserved PAE bit 63 while constructing initial kernel page tables.

#### `winload.pae` (legacy alias: `winload_pae`) — Windows Boot Loader (x86) — Force PAE Bypass

- **File:** [`patches/winload/pae.popf`](../patches/winload/pae.popf)
- **Architecture:** `x86`
- **Targets:** `Windows/System32/boot/winload.exe`, `Windows/System32/winload.exe`, `Windows/System32/boot/winload.efi`, `Windows/System32/winload.efi`
- **Summary:** Bypasses the CPUID.01h:EDX[6] PAE flag check in 32-bit winload (for Pentium M Banias).

##### `force_pae` — NOP OslMain CPUID.01h:EDX[6] PAE check (`option: force_pae`, default `true`)

- **Applies:** Windows 8 / 8.1 / 10 x86 (1507 - 22H2)

Some CPUs — notably Intel Pentium M Banias (Family 6 Model 9) — physically support
PAE in hardware but omit the PAE bit from CPUID.01h:EDX[6]. Analogous to Linux's
`forcepae` boot parameter, this patch NOPs the conditional jump in OslMain right
after `Archx86Cpuid(1)` tests bit 6 (0x40) of EDX, allowing winload to enable
CR4.PAE and boot the x86 PAE kernel. No-op on CPUs that already advertise PAE.

### Windows 8 / 8.1

#### `setup.win8_wica` (legacy alias: `win8_wica`) — Windows 8 / 8.1 Compatibility Advisor (x86) — Hardware Block Bypasses

- **File:** [`patches/setup/win8_wica.popf`](../patches/setup/win8_wica.popf)
- **Architecture:** `x86`
- **Targets:** `sources/wica.dll`
- **Summary:** Converts HardBlock (3) to NoBlock (0) across NX, SSE2, CX16, LAHF/SAHF, PrefetchW, RAM, CPU, and Display checks in wica.dll.

##### `sse2_check` — Bypass SSESupportItem (SSE2) HardBlock

- **Applies:** Windows 8.0 & Windows 8.1 x86

Disables SSE2 HardBlock after IsProcessorFeaturePresent(0x0A) in SSESupportItem::DetermineCompatibilityStatus.

##### `cx16_check` — Bypass CompareExchange128Item (CMPXCHG16B) HardBlock

- **Applies:** Windows 8.1 x86

Disables CMPXCHG16B HardBlock after IsProcessorFeaturePresent(0x0E).

##### `nx_support` — Bypass NXSupportItem HardBlock & skip NxDriver fallback

- **Applies:** Windows 8.1 x86

Changes NXSupportItem HardBlock (3 -> 0) and turns `test eax, eax` into `xor eax, eax` so NxDriver is never loaded.

##### `lahf_sahf` — Bypass LahfSahfItem HardBlock

- **Applies:** Windows 8.1 x86

Converts HardBlock (3) to NoBlock (0) inside WICA::LahfSahfItem::DetermineCompatibilityStatus.

##### `prefetchw` — Bypass PrefetchWItem HardBlock

- **Applies:** Windows 8.1 x86

Converts HardBlock (3) to NoBlock (0) inside WICA::PrefetchWItem::DetermineCompatibilityStatus.

##### `processor` — Bypass ProcessorItem (CPU speed / PAE) HardBlock

- **Applies:** Windows 8.1 x86

Converts HardBlock (3) to NoBlock (0) inside WICA::ProcessorItem::DetermineCompatibilityStatus.

##### `hardware` — Bypass HardwareItem (RAM & CPU speed) HardBlocks

- **Applies:** Windows 8.0 & Windows 8.1 x86

Converts HardBlock (3) to NoBlock (0) inside WICA::HardwareItem::DetermineCompatibilityStatus.

##### `display` — Bypass DisplayItem (1024x768 resolution) HardBlock (`option: bypass_display`, default `true`)

- **Applies:** Windows 8.1 x86

Converts DisplayItem HardBlock (3) to NoBlock (0) so upgrades can run on lower-resolution displays.

#### `setup.win8_winsetup` (legacy alias: `win8_winsetup`) — Windows 8 / 8.1 Setup Engine (x86) — Minimum RAM Bypass

- **File:** [`patches/setup/win8_winsetup.popf`](../patches/setup/win8_winsetup.popf)
- **Architecture:** `x86`
- **Targets:** `sources/winsetup.dll`
- **Summary:** Bypasses CheckStagingMemoryRequirements in 32-bit Windows 8 / 8.1 winsetup.dll.

##### `bypass_ram` — NOP CheckStagingMemoryRequirements RAM floor comparisons (`option: bypass_ram`, default `true`)

- **Applies:** Windows 8.0 / 8.1 x86 (auto-skips on Windows 10 x86 winsetup.dll)

In CheckStagingMemoryRequirements, winsetup.dll compares the 64-bit available RAM
(high dword in ebx, low dword in esi) against the minimum requirement and jumps to
the insufficient-memory return path (`xor eax, eax`). NOPing both `jb` jumps forces
the function to always return TRUE (1).

### Shared / Setup

#### `shared.setupplatform_bcd` (legacy alias: `setupplatform_bcd`) — Windows Setup BCD Injector (setupplatform.dll / Win8.x winsetup.dll)

- **File:** [`patches/shared/setupplatform_bcd.popf`](../patches/shared/setupplatform_bcd.popf)
- **Architecture:** `any`
- **Targets:** `sources/setupplatform.dll`, `sources/setupplatform.exe`, `sources/winsetup.dll`, `sources/install.exe`, `sources/upglayer.exe`
- **Summary:** Hooks BcdSetElementData(WithFlags) so SafeOS, New OS, and Resume BCD entries created during setup/upgrades automatically receive nointegritychecks and/or nx AlwaysOff.

##### `bcd_hook` — Hook BcdSetElementData(WithFlags) to inject nointegritychecks / nx AlwaysOff

- **Applies:** Windows 8.0 / 8.1 / 10 / 11 Setup (x86 & x64)
- **Assembly source:** [`patches/asm/bcd_hook_x86_fastcall.s`](../patches/asm/bcd_hook_x86_fastcall.s), [`patches/asm/bcd_hook_x86_win80_ltcg.s`](../patches/asm/bcd_hook_x86_win80_ltcg.s), [`patches/asm/bcd_hook_x86_stdcall_iat.s`](../patches/asm/bcd_hook_x86_stdcall_iat.s), [`patches/asm/bcd_hook_x64_iat.s`](../patches/asm/bcd_hook_x64_iat.s)

During in-place upgrades and clean installs, Windows Setup creates SafeOS
(winre.wim), New OS, and Resume BCD boot entries in the host system's BCD store
and hardcodes SafeOS's NX policy to OptIn (0).

Hooking BcdSetElementData / BcdSetElementDataWithFlags intercepts:
  - BcdOSLoaderInteger_NxPolicy (0x25000020) -> forces AlwaysOff (2)
  - BcdOSLoaderString_SystemRoot (0x22000002) -> injects DisableIntegrityChecks (0x16000048) = 1
    and/or NxPolicy = AlwaysOff (2)
  - BcdLibraryString_ApplicationPath (0x12000002) -> injects DisableIntegrityChecks = 1

Supports all 4 ABI layouts across Windows 8.0 - Windows 11 26300+:
  1. x86 __fastcall BcdSetElementDataWithFlags (Win8.1 / Win10 1507 - 22H2)
  2. x86 LTCG BcdSetElementDataWithFlags (Win8.0 winsetup.dll/install.exe/upglayer.exe)
  3. x86 __stdcall delay-imported bcd.dll!BcdSetElementData (Win10 21390+, PIC zero-reloc)
  4. x64 delay-imported bcd.dll!BcdSetElementData (Win10/11 x64)

### Shared / Diagnostics

#### `shared.early_bugcheck` (legacy alias: `early_bugcheck`) — Early BugCheck Restoration (Winload + NT Kernel, x86 & x64)

- **File:** [`patches/shared/early_bugcheck.popf`](../patches/shared/early_bugcheck.popf)
- **Architecture:** `any`
- **Targets:** `Windows/System32/ntoskrnl.exe`, `Windows/System32/winload.exe`, `Windows/System32/winload.efi`, `Windows/System32/boot/winload.exe`, `Windows/System32/boot/winload.efi`
- **Summary:** Restores Windows 8.1-style Phase -1 early boot bugcheck screens on Windows 10/11 by pre-mapping the framebuffer in winload, expanding the Phase -1 scratch heap to 128 KB, adding CLTS on x86, and remapping temporary low VAs in Phase 0 on x64.

##### `winload_fb_and_scratch` — Expand winload Phase -1 scratch buffer (16 KB -> 128 KB) and pre-map framebuffer

- **Applies:** Windows 10 / 11 winload.exe & winload.efi (x86 & x64)
- **Assembly source:** [`patches/asm/early_bugcheck_winload_x86.s`](../patches/asm/early_bugcheck_winload_x86.s), [`patches/asm/early_bugcheck_winload_x64.s`](../patches/asm/early_bugcheck_winload_x64.s)

Windows 10 1607+ / Windows 11 BgpConsoleOpen dynamically allocates 0x5E08 (x86)
or 0x5E10 (x64) bytes (~24 KB) from the Phase -1 scratch heap, which defaults to
only 16 KB (4 pages), and Windows 10+ winload stopped pre-mapping the boot
framebuffer before handing BgContext to ntoskrnl.exe.

This rule expands winload's scratch allocation to 32 pages (0x20000 = 128 KB)
and hooks BgGetContext to pre-map the framebuffer via BlMmMapPhysicalAddressEx.

##### `kernel_x86_heap_init` — Expand 32-bit ntoskrnl BgpHeapInit to 112 KB heap + 16 KB in-buffer bitmap

- **Applies:** Windows 10 1607 - 22H2 / 21390+ x86 ntoskrnl.exe (dynamic console 0x5E08)

When BgpConsoleOpen dynamically allocates 0x5E08 bytes, the default 16 KB
Phase -1 heap and static .data bitmap are too small. Replacing:
  68 <BgpStaticBitmap>   ; push offset BgpStaticBitmap (relocated)
  BA 00 40 00 00         ; mov edx, 0x4000
with:
  BA 00 C0 01 00         ; mov edx, 0x1C000 (112 KB heap)
  8D 04 11               ; lea eax, [ecx+edx] (in-buffer bitmap at +0x1C000)
  50 90                  ; push eax; nop
places both the 112 KB heap and its 14 KB RTL_BITMAP cleanly inside winload's
128 KB scratch buffer, and strips the overwritten PE base relocation.

##### `kernel_x86_clts` — Replace BgpDisplayEarlyBugCheck 2-byte hotpatch NOP with CLTS (0F 06)

- **Applies:** Windows 10 x86 ntoskrnl.exe

During Phase -1 early bugchecks, CR0.TS may still be set. Replacing the 2-byte
`8B FF` (`mov edi, edi`) hotpatch prologue of BgpDisplayEarlyBugCheck with
`0F 06` (`clts`) prevents a double-faulting #NM inside SSE/x87 memset when
rendering the early bugcheck screen. Anchored on the unique
BgpConsoleOpen(0xFF000000, 0xFFFFFFFF, 2) call arguments and searching backwards
for the nearest prologue so an adjacent small function can never be matched.

##### `kernel_x64_heap_init` — Expand 64-bit ntoskrnl BgpHeapInit to 112 KB heap + 16 KB in-buffer bitmap

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe (dynamic console 0x5E10)

Replaces `lea r8, [rip+BgpStaticBitmap]; mov edx, 0x4000` (12 bytes) with
`mov edx, 0x1C000; lea r8, [rcx+rdx]; nop; nop; nop` so Phase -1 BgpHeapInit
uses winload's expanded 128 KB scratch buffer without touching any PE relocations.

##### `kernel_x64_display_remap` — Hook 64-bit ntoskrnl BgpFwInitializeDisplay to remap winload low-VA framebuffer in Phase 0

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe
- **Assembly source:** [`patches/asm/early_bugcheck_kernel_x64.s`](../patches/asm/early_bugcheck_kernel_x64.s)

When winload falls back to mapping the framebuffer at a temporary low boot VA
(bit 63 == 0), it stashes the raw 64-bit PA in unused padding slot [rbx+0x38]
([rdi+0x18] inside BgpFwInitializeDisplay). This cave accepts the temporary VA
during Phase -1 (ecx == edx), then in Phase 0 (ecx != edx) restores [rdi+0x20]
to the raw PA and falls through to MmMapIoSpaceEx before MmInitSystem discards
winload's low PTEs.

### Debug

#### `ntoskrnl.debug_loop` — NT Kernel — KeBugCheckEx QEMU GDB Stall Loop

- **File:** [`patches/ntoskrnl/debug_loop.popf`](../patches/ntoskrnl/debug_loop.popf)
- **Architecture:** `any`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Stalls KeBugCheckEx with 'jmp $' (EB FE) so QEMU GDB can attach on early bugchecks.

##### `kebugcheck_loop` — Stall KeBugCheckEx with infinite loop (EB FE) (`option: debug_loop`, default `true`)

- **Caveats:** Indirectly disables bugchecks / BSODs by spinning forever in KeBugCheckEx.
Do NOT enable on real machines — only use when attaching QEMU GDB (see
debug/qemu_gdb_debugger.py) to inspect live registers and call stacks.

Overwrites the first 2 bytes of the exported KeBugCheckEx routine with `EB FE`
(`jmp $`, infinite loop). When an early BugCheck (such as 0x5D UNSUPPORTED_PROCESSOR)
fires before KD/windbg can attach, the CPU spins cleanly at KeBugCheckEx entry so
QEMU GDB can inspect guest registers, walk the stack, and read the failing entry.

### Experimental CPU compatibility

#### `ntoskrnl.known_cpu_vendors` (legacy alias: `kernel_known_cpu_vendors`) — Experimental x64 CPU vendor backports

- **File:** [`patches/ntoskrnl/known_cpu_vendors.popf`](../patches/ntoskrnl/known_cpu_vendors.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Add missing Hygon, Centaur and Shanghai recognition while retaining existing vendors and instruction checks.

##### `b_2676bd81b52e_H` — H: win81 6.3.9600.17415 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.3.9600.17415; SHA256 2676bd81b52e8e35d149d8753eb0c438f04c3bbbc11348f9f34758dbee26c843

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_2676bd81b52e_S` — S: win81 6.3.9600.17415 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.3.9600.17415; SHA256 2676bd81b52e8e35d149d8753eb0c438f04c3bbbc11348f9f34758dbee26c843

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_5788ef18e2cd_S` — S: win10 10.0.19041.3803 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.3803; SHA256 5788ef18e2cdbc8bdddf1ddfaf2975652df18c469e11db0d51c98970e6c4636e

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_a018b484837d_H` — H: win7rtm 6.1.7600.16385 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7600.16385; SHA256 a018b484837d46bf6900044ba9f33f854b38a833d6ee4d68786576923f367e2e

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_a018b484837d_S` — S: win7rtm 6.1.7600.16385 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7600.16385; SHA256 a018b484837d46bf6900044ba9f33f854b38a833d6ee4d68786576923f367e2e

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_eac3a1bedadc_H` — H: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_eac3a1bedadc_E` — E: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_eac3a1bedadc_C` — C: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_0415fa7f9319_H` — H: xpx64-sp2-up 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_0415fa7f9319_E` — E: xpx64-sp2-up 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_0415fa7f9319_C` — C: xpx64-sp2-up 5.2.3790.3959 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_57a0ff848e21_H` — H: w10-1507 10.0.10240.16384 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10240.16384; SHA256 57a0ff848e21e3c79525cfed69141455680f5fe06b46c086775b50da0ca582a5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_57a0ff848e21_S` — S: w10-1507 10.0.10240.16384 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10240.16384; SHA256 57a0ff848e21e3c79525cfed69141455680f5fe06b46c086775b50da0ca582a5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_bbbb647ad2f7_H` — H: w10-1511 10.0.10586.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10586.0; SHA256 bbbb647ad2f73cb0e968597e527e6334a8ee4c53e9845ca941bbbccc7d113699

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_bbbb647ad2f7_S` — S: w10-1511 10.0.10586.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10586.0; SHA256 bbbb647ad2f73cb0e968597e527e6334a8ee4c53e9845ca941bbbccc7d113699

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_dc7c834054d8_H` — H: w10-1607 10.0.14393.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.14393.0; SHA256 dc7c834054d80629c1f643599914c3824b05d933b50087cd82d26b5f844158c5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_dc7c834054d8_S` — S: w10-1607 10.0.14393.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.14393.0; SHA256 dc7c834054d80629c1f643599914c3824b05d933b50087cd82d26b5f844158c5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_8373267ef4dc_H` — H: w10-1703 10.0.15063.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.15063.0; SHA256 8373267ef4dceb7999ccfa9c3c47e75c2623f5aa16a5e46baf2a394faaf5d77f

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_8373267ef4dc_S` — S: w10-1703 10.0.15063.0 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.15063.0; SHA256 8373267ef4dceb7999ccfa9c3c47e75c2623f5aa16a5e46baf2a394faaf5d77f

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_fdf3472d58dd_H` — H: w10-1709 10.0.16299.15 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.16299.15; SHA256 fdf3472d58ddb404e91ced547ca96f872a8cd719db6ab5e00ef7715dff113cf6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_fdf3472d58dd_S` — S: w10-1709 10.0.16299.15 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.16299.15; SHA256 fdf3472d58ddb404e91ced547ca96f872a8cd719db6ab5e00ef7715dff113cf6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_804e60c6dfa0_H` — H: w10-1803 10.0.17134.1 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.1; SHA256 804e60c6dfa0591037b73cfacf7e2cd8eedfffa047ceffc050181289195fd352

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_804e60c6dfa0_S` — S: w10-1803 10.0.17134.1 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.1; SHA256 804e60c6dfa0591037b73cfacf7e2cd8eedfffa047ceffc050181289195fd352

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_1bb29ea42923_S` — S: w10-1809 10.0.17763.1 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17763.1; SHA256 1bb29ea42923e145d74a74c802a46f5debcfcba218166e75503cf0f041760acb

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_3033be1f35f4_S` — S: w10-1903 10.0.18362.30 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.18362.30; SHA256 3033be1f35f4bb17ea3049fc4132d30a3fbaa1bfd26b5444313641f1530b2326

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_bf8b1023243d_S` — S: w10-1909 10.0.18362.418 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.18362.418; SHA256 bf8b1023243dd8764d2b71a9156b782b4b84c61509c8d7edceb062ff798715b5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_c95935ab9079_S` — S: w10-2004 10.0.19041.264 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.264; SHA256 c95935ab90796a0707027d87ab3beb018a366df653d340f29283cb7066d9124e

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_a577850d67d1_S` — S: w10-20H2 10.0.19041.508 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.508; SHA256 a577850d67d1b4df94e64b3309169e20f3850d4bfa54c40dc9f4f09722e2f5ea

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_fd167e59573a_S` — S: w10-21H1 10.0.19041.928 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.928; SHA256 fd167e59573a944b4170e9e167861484a74d79d84c39202bc7d87890a85f175b

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_11dce42a13a4_S` — S: w10-21H2 10.0.19041.1288 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.1288; SHA256 11dce42a13a49f025856414748b03e62db7c955d6894a3c36cb3776aa45be857

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_cc9b3a6c057c_S` — S: w10-22H2 10.0.19041.2006 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.2006; SHA256 cc9b3a6c057ca31d0886c8efb7965a4c47e2d80fd0185d9b9fa55c5dc1d0dc55

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_44b4ed382585_H` — H: w10-1803-late 10.0.17134.2208 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.2208; SHA256 44b4ed38258580f0b5db439efb4f4dda362965c4049ec83be855a174a087cf11

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_44b4ed382585_S` — S: w10-1803-late 10.0.17134.2208 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.2208; SHA256 44b4ed38258580f0b5db439efb4f4dda362965c4049ec83be855a174a087cf11

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_e836e78030de_H` — H: vista-rtm-x64 6.0.6000.16386 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_e836e78030de_E` — E: vista-rtm-x64 6.0.6000.16386 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_e836e78030de_C` — C: vista-rtm-x64 6.0.6000.16386 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_ded8aec14cd2_H` — H: vista-sp1-x64 6.0.6001.18000 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_ded8aec14cd2_E` — E: vista-sp1-x64 6.0.6001.18000 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_ded8aec14cd2_C` — C: vista-sp1-x64 6.0.6001.18000 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_dd8c36ac87b2_H` — H: vista-sp2 6.0.6002.18005 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6002.18005; SHA256 dd8c36ac87b2db30d70b0ae9879608c52f4fc195f69abaac8032376b4786685b

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_dd8c36ac87b2_S` — S: vista-sp2 6.0.6002.18005 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6002.18005; SHA256 dd8c36ac87b2db30d70b0ae9879608c52f4fc195f69abaac8032376b4786685b

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_7fba129db114_H` — H: windows7-sp1 6.1.7601.17514 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7601.17514; SHA256 7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_7fba129db114_S` — S: windows7-sp1 6.1.7601.17514 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7601.17514; SHA256 7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_309d04e86480_H` — H: windows8-rtm 6.2.9200.16384 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.2.9200.16384; SHA256 309d04e864809f20f23c1fbc77cd10de0d581b078b132281cdb6a1b7bdeb475a

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `b_309d04e86480_S` — S: windows8-rtm 6.2.9200.16384 (`option: patch_known_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.2.9200.16384; SHA256 309d04e864809f20f23c1fbc77cd10de0d581b078b132281cdb6a1b7bdeb475a

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

#### `ntoskrnl.unknown_cpu_vendors` (legacy alias: `kernel_unknown_cpu_vendors`) — Experimental x64 unknown CPU vendor fallback

- **File:** [`patches/ntoskrnl/unknown_cpu_vendors.popf`](../patches/ntoskrnl/unknown_cpu_vendors.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Admit arbitrary CPUID vendor text through VIA dispatch, preserving known AMD/Intel/Hygon classifications and feature checks.

##### `u_2676bd81b52e_H` — H: win81 6.3.9600.17415 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.3.9600.17415; SHA256 2676bd81b52e8e35d149d8753eb0c438f04c3bbbc11348f9f34758dbee26c843

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_2676bd81b52e_G` — G: win81 6.3.9600.17415 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.3.9600.17415; SHA256 2676bd81b52e8e35d149d8753eb0c438f04c3bbbc11348f9f34758dbee26c843

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_5788ef18e2cd_G` — G: win10 10.0.19041.3803 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.3803; SHA256 5788ef18e2cdbc8bdddf1ddfaf2975652df18c469e11db0d51c98970e6c4636e

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_179155e59720_G` — G: host 10.0.26100.10248 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.10248; SHA256 179155e59720732fe7f6fe7ca7e2d2d96c5c0eee57dc545218b6de2401e65f25

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_179155e59720_R` — R: host 10.0.26100.10248 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.10248; SHA256 179155e59720732fe7f6fe7ca7e2d2d96c5c0eee57dc545218b6de2401e65f25

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_a018b484837d_H` — H: win7rtm 6.1.7600.16385 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7600.16385; SHA256 a018b484837d46bf6900044ba9f33f854b38a833d6ee4d68786576923f367e2e

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_a018b484837d_G` — G: win7rtm 6.1.7600.16385 KiSetFeatureBits (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7600.16385; SHA256 a018b484837d46bf6900044ba9f33f854b38a833d6ee4d68786576923f367e2e

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_eac3a1bedadc_H` — H: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_eac3a1bedadc_E` — E: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_eac3a1bedadc_C` — C: xpx64-sp2-mp 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 eac3a1bedadc4c7bef6cb364f88afa0018e5efe04996b5800fa11b7851ecb2de

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_0415fa7f9319_H` — H: xpx64-sp2-up 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_0415fa7f9319_E` — E: xpx64-sp2-up 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_0415fa7f9319_C` — C: xpx64-sp2-up 5.2.3790.3959 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 5.2.3790.3959; SHA256 0415fa7f9319bb0c57bea7d439a5b73244bb5838510631c18222fbd081c878c0

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_57a0ff848e21_H` — H: w10-1507 10.0.10240.16384 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10240.16384; SHA256 57a0ff848e21e3c79525cfed69141455680f5fe06b46c086775b50da0ca582a5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_57a0ff848e21_G` — G: w10-1507 10.0.10240.16384 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10240.16384; SHA256 57a0ff848e21e3c79525cfed69141455680f5fe06b46c086775b50da0ca582a5

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_bbbb647ad2f7_H` — H: w10-1511 10.0.10586.0 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10586.0; SHA256 bbbb647ad2f73cb0e968597e527e6334a8ee4c53e9845ca941bbbccc7d113699

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_bbbb647ad2f7_G` — G: w10-1511 10.0.10586.0 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.10586.0; SHA256 bbbb647ad2f73cb0e968597e527e6334a8ee4c53e9845ca941bbbccc7d113699

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_dc7c834054d8_H` — H: w10-1607 10.0.14393.0 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.14393.0; SHA256 dc7c834054d80629c1f643599914c3824b05d933b50087cd82d26b5f844158c5

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_dc7c834054d8_G` — G: w10-1607 10.0.14393.0 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.14393.0; SHA256 dc7c834054d80629c1f643599914c3824b05d933b50087cd82d26b5f844158c5

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_8373267ef4dc_H` — H: w10-1703 10.0.15063.0 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.15063.0; SHA256 8373267ef4dceb7999ccfa9c3c47e75c2623f5aa16a5e46baf2a394faaf5d77f

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_8373267ef4dc_G` — G: w10-1703 10.0.15063.0 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.15063.0; SHA256 8373267ef4dceb7999ccfa9c3c47e75c2623f5aa16a5e46baf2a394faaf5d77f

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_fdf3472d58dd_H` — H: w10-1709 10.0.16299.15 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.16299.15; SHA256 fdf3472d58ddb404e91ced547ca96f872a8cd719db6ab5e00ef7715dff113cf6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_fdf3472d58dd_G` — G: w10-1709 10.0.16299.15 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.16299.15; SHA256 fdf3472d58ddb404e91ced547ca96f872a8cd719db6ab5e00ef7715dff113cf6

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_804e60c6dfa0_H` — H: w10-1803 10.0.17134.1 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.1; SHA256 804e60c6dfa0591037b73cfacf7e2cd8eedfffa047ceffc050181289195fd352

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_804e60c6dfa0_G` — G: w10-1803 10.0.17134.1 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.1; SHA256 804e60c6dfa0591037b73cfacf7e2cd8eedfffa047ceffc050181289195fd352

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_1bb29ea42923_G` — G: w10-1809 10.0.17763.1 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17763.1; SHA256 1bb29ea42923e145d74a74c802a46f5debcfcba218166e75503cf0f041760acb

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_3033be1f35f4_G` — G: w10-1903 10.0.18362.30 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.18362.30; SHA256 3033be1f35f4bb17ea3049fc4132d30a3fbaa1bfd26b5444313641f1530b2326

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_bf8b1023243d_G` — G: w10-1909 10.0.18362.418 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.18362.418; SHA256 bf8b1023243dd8764d2b71a9156b782b4b84c61509c8d7edceb062ff798715b5

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_c95935ab9079_G` — G: w10-2004 10.0.19041.264 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.264; SHA256 c95935ab90796a0707027d87ab3beb018a366df653d340f29283cb7066d9124e

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_a577850d67d1_G` — G: w10-20H2 10.0.19041.508 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.508; SHA256 a577850d67d1b4df94e64b3309169e20f3850d4bfa54c40dc9f4f09722e2f5ea

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_fd167e59573a_G` — G: w10-21H1 10.0.19041.928 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.928; SHA256 fd167e59573a944b4170e9e167861484a74d79d84c39202bc7d87890a85f175b

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_11dce42a13a4_G` — G: w10-21H2 10.0.19041.1288 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.1288; SHA256 11dce42a13a49f025856414748b03e62db7c955d6894a3c36cb3776aa45be857

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_cc9b3a6c057c_G` — G: w10-22H2 10.0.19041.2006 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.19041.2006; SHA256 cc9b3a6c057ca31d0886c8efb7965a4c47e2d80fd0185d9b9fa55c5dc1d0dc55

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_44b4ed382585_H` — H: w10-1803-late 10.0.17134.2208 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.2208; SHA256 44b4ed38258580f0b5db439efb4f4dda362965c4049ec83be855a174a087cf11

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_44b4ed382585_G` — G: w10-1803-late 10.0.17134.2208 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.17134.2208; SHA256 44b4ed38258580f0b5db439efb4f4dda362965c4049ec83be855a174a087cf11

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_945b23dbe1c6_G` — G: w11-22H2 10.0.22621.382 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22621.382; SHA256 945b23dbe1c67bb89dd9ed1428d1779d31857c92803696642de5bb921c0cc9f8

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_945b23dbe1c6_R` — R: w11-22H2 10.0.22621.382 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22621.382; SHA256 945b23dbe1c67bb89dd9ed1428d1779d31857c92803696642de5bb921c0cc9f8

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_66b99e612787_G` — G: w11-21H2 10.0.22000.194 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22000.194; SHA256 66b99e6127876245e25e004ab66928934f0f18d3a2011f5f359686a60d1ca924

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_bf8489d981ea_G` — G: w11-23H2 10.0.22621.2428 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22621.2428; SHA256 bf8489d981ea5d73dfb29b883405d68590f2b0b74dc2e9796e35cc1849c56826

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_bf8489d981ea_R` — R: w11-23H2 10.0.22621.2428 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22621.2428; SHA256 bf8489d981ea5d73dfb29b883405d68590f2b0b74dc2e9796e35cc1849c56826

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_1cc3b103b253_G` — G: w11-24H2 10.0.26100.1 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.1; SHA256 1cc3b103b25333ee2b79363bb898832a93576befd2e3a29817bd34cf7a3a102b

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_1cc3b103b253_R` — R: w11-24H2 10.0.26100.1 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.1; SHA256 1cc3b103b25333ee2b79363bb898832a93576befd2e3a29817bd34cf7a3a102b

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_e64c39474974_G` — G: w11-25H2 10.0.26100.6584 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.6584; SHA256 e64c39474974c5f7b07eeb6845994e949e76d7dd5970991e25025e5d55d61873

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_e64c39474974_R` — R: w11-25H2 10.0.26100.6584 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.26100.6584; SHA256 e64c39474974c5f7b07eeb6845994e949e76d7dd5970991e25025e5d55d61873

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_9b2063bdf3b5_G` — G: w11-26H1 10.0.28000.1575 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.28000.1575; SHA256 9b2063bdf3b5a20190a469e27a242f5ba10cfcff560bc3c08ed3283e35acf312

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_9b2063bdf3b5_R` — R: w11-26H1 10.0.28000.1575 RtlGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.28000.1575; SHA256 9b2063bdf3b5a20190a469e27a242f5ba10cfcff560bc3c08ed3283e35acf312

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_e836e78030de_H` — H: vista-rtm-x64 6.0.6000.16386 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_e836e78030de_E` — E: vista-rtm-x64 6.0.6000.16386 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_e836e78030de_C` — C: vista-rtm-x64 6.0.6000.16386 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6000.16386; SHA256 e836e78030def86d1a5abfe84c6750931a79498e9407b1c701984ddc17109467

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_ded8aec14cd2_H` — H: vista-sp1-x64 6.0.6001.18000 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_ded8aec14cd2_E` — E: vista-sp1-x64 6.0.6001.18000 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_ded8aec14cd2_C` — C: vista-sp1-x64 6.0.6001.18000 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6001.18000; SHA256 ded8aec14cd227e577d119ca965a7038992022636d93eb00b55ebdd61729cf74

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_dd8c36ac87b2_H` — H: vista-sp2 6.0.6002.18005 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6002.18005; SHA256 dd8c36ac87b2db30d70b0ae9879608c52f4fc195f69abaac8032376b4786685b

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_dd8c36ac87b2_G` — G: vista-sp2 6.0.6002.18005 KiSetFeatureBits (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.0.6002.18005; SHA256 dd8c36ac87b2db30d70b0ae9879608c52f4fc195f69abaac8032376b4786685b

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_7fba129db114_H` — H: windows7-sp1 6.1.7601.17514 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7601.17514; SHA256 7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_7fba129db114_G` — G: windows7-sp1 6.1.7601.17514 KiSetFeatureBits (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.1.7601.17514; SHA256 7fba129db114e8808a2ee5ae597f66176b7eb3c4077e0b5e9a3be3f74aa2e6a6

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_309d04e86480_H` — H: windows8-rtm 6.2.9200.16384 (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.2.9200.16384; SHA256 309d04e864809f20f23c1fbc77cd10de0d581b078b132281cdb6a1b7bdeb475a

Backport a reviewed vendor classification/dispatch without replacing existing vendor strings or changing mandatory feature tests.

##### `u_309d04e86480_G` — G: windows8-rtm 6.2.9200.16384 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 6.2.9200.16384; SHA256 309d04e864809f20f23c1fbc77cd10de0d581b078b132281cdb6a1b7bdeb475a

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_a9b5c0a47f1c_G` — G: w11-22000.1 10.0.22000.1 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22000.1; SHA256 a9b5c0a47f1c4606a94adb3674017cbd35448c3792c4d26f51847a3ffa8c7b7c

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

##### `u_abb89f1b41fb_G` — G: w11-22000.9 10.0.22000.9 KiGetCpuVendor (`option: patch_unknown_cpu_vendors`, default `false`)

- **Applies:** AMD64 kernel 10.0.22000.9; SHA256 abb89f1b41fb48c0ea5088e3882069e14ce20328e68b8bfd6c2f4433be9ebaeb

Admit fixed 12-byte vendor text through the existing VIA classification while retaining the later native Hygon path.

### Legacy CPU (CMPXCHG16B / PREFETCHW)

#### `ntoskrnl.cx16` (legacy alias: `kernel_cx16`) — Windows NT Kernel — CMPXCHG16B / LAHF / PREFETCHW Emulation

- **File:** [`patches/ntoskrnl/cx16.popf`](../patches/ntoskrnl/cx16.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Enables Windows 10/11 x64 to boot on CPUs without CMPXCHG16B, LAHF/SAHF, PREFETCHW, CET, XSAVE, or RDRAND.

##### `cpuid_required` — Clear the mandatory flag for CMPXCHG16B in the CPUID requirement table (`option: patch_cx16_requirements`, default `true`)

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe

Windows' CPU feature requirements table marks CMPXCHG16B as mandatory.  The
record exists in two layouts (0x20-byte and 0x18-byte records); clear the
mandatory byte in whichever layout is present first.  The signature is matched
by content rather than by a hardcoded RVA so it tracks Windows updates.

##### `lax_required` — Clear the mandatory flag for LAHF/SAHF in the CPUID requirement table (`option: patch_cx16_requirements`, default `true`)

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe

The same requirement table marks LAHF/SAHF as mandatory.  Clear that flag as
well so the processor-feature gate does not bugcheck 0x5D before the #UD
handler is installed.  Both record layouts are handled by content signature.

##### `sddl_quirk` — Optional 10586 SDDL ControlLookup compatibility quirk (`option: sddl_quirk`, default `false`)

- **Applies:** Windows 10 1511 (10586) only; not a CPU feature flag

The verified 10586 image has one byte of the SDDL ControlLookup "P" entry
cleared (RVA 0x255E95, 0x20 -> 0).  This is not a CPU feature flag; clearing it
changes SDDL parsing.  It is therefore opt-in and only useful when reproducing
that exact image.

##### `prefetchw` — Neutralise PREFETCHW in ntoskrnl (`option: patch_prefetchw`, default `true`)


Delegates to ntoskrnl/prefetchw.popf (CMPXCHG16B patcher also neutralises PREFETCHW).

##### `legacy_cpu_features` — Apply non-CX16 legacy CPU feature bypasses (`option: patch_cpu_features`, default `true`)


Delegates to ntoskrnl/legacy_cpu.popf (XSAVE/CET/KVA-shadow/RDRAND).

##### `feature_gates` — NOP KiSetFeatureBits CPU feature branches that lead to bugcheck 0x5D (`option: patch_feature_gates`, default `true`)

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe

The branches discovered from KiSetFeatureBits (or supplied with -O gates=...)
guard feature exits that bugcheck 0x5D on unsupported CPUs.  NOPing them lets
the kernel continue with the emulated-feature availability flags instead of
stopping at the CPU requirement check.  Build-specific RVAs are derived from
public PDB symbols and validated against the 0x5D cold blocks; use
-O signature_gates=true to keep KiSetProcessorSignature branches as well.

##### `cx16_emulation` — Install CMPXCHG16B and LAHF/SAHF emulation shim + #UD hook (`option: emulate_cx16`, default `true`)

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe
- **Assembly source:** [`patches/asm/cx16_shim_x64.s`](../patches/asm/cx16_shim_x64.s), [`patches/asm/cx16_tramp_x64.s`](../patches/asm/cx16_tramp_x64.s), [`patches/asm/lahf_stub_x64.s`](../patches/asm/lahf_stub_x64.s), [`patches/asm/cpuid_patch_dispatcher_x64.s`](../patches/asm/cpuid_patch_dispatcher_x64.s)

All `lock cmpxchg16b` instructions in executable sections are wired to a
per-addressing-form thunk calling the shared 128-bit CAS worker, and
KiInvalidOpcodeFault is wired to a trampoline so user-mode #UDs for CMPXCHG16B,
LAHF, SAHF, and PREFETCHW are emulated.

By default (`runtime_cpuid=true`), the redirects and #UD hook are installed via
the boot-time CPUID dispatcher at AddressOfEntryPoint: CPUs advertising native
CMPXCHG16B (`CPUID.01h:ECX[13]`), LAHF_LM (`CPUID.80000001h:ECX[0]`), and
PREFETCHW (`CPUID.80000001h:ECX[8]`) disable the corresponding workarounds and
execute native hardware instructions with zero overhead.

#### `ntoskrnl.legacy_cpu` (legacy alias: `kernel_legacy_cpu`) — Windows NT Kernel — Runtime CPUID-Gated Legacy CPU Feature Bypasses

- **File:** [`patches/ntoskrnl/legacy_cpu.popf`](../patches/ntoskrnl/legacy_cpu.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Guards XSAVE, CET, shadow-stack, KVA-shadow, and RDRAND paths behind runtime CPUID checks.

##### `legacy_features` — Disable XSAVE / CET / shadow-stack / KVA-shadow / RDRAND when absent in CPUID (`option: patch_cpu_features`, default `true`)

- **Applies:** Windows 10 / 11 x64 on pre-2006 CPUs (Pentium 4 Prescott, early Athlon 64)
- **Assembly source:** [`patches/asm/cpuid_patch_dispatcher_x64.s`](../patches/asm/cpuid_patch_dispatcher_x64.s)

Pentium 4 (Prescott) and first-generation Socket 754 Athlon 64 lack CET,
XSAVE, RDRAND, CMPXCHG16B, and PREFETCHW. By default (`runtime_cpuid=true`),
each workaround is applied at boot only when the running CPU actually lacks
that feature in CPUID:
  - KiInitializeXSave                 (gated by CPUID.01h:ECX[26] == 0)
  - KiInitializeKernelShadowStacks    (gated by CPUID.07h.0:ECX[7] == 0)
  - CET wrmsr 0x6A2 & #UD CET ops     (gated by CPUID.07h.0:ECX[7] == 0)
  - KiIsKvaShadowDisabled             (gated by missing CX16/LAHF/PREFETCHW)
  - RDRAND fallback guard             (gated by CPUID.01h:ECX[30] == 0)

Individual groups can be disabled with -O patch_xsave=false,
-O patch_shadow_stacks=false, -O patch_kva_shadow=false, -O patch_cet=false,
and -O patch_rdrand=false. Pass -O runtime_cpuid=false for static patching.

#### `ntoskrnl.legacy_timer` (legacy alias: `kernel_timer`) — Windows 11 24H2..26H2 — Legacy Timer & 8254 PIT Restoration

- **File:** [`patches/ntoskrnl/legacy_timer.popf`](../patches/ntoskrnl/legacy_timer.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Restores the PC/AT 8254 PIT timer or applies HPET/APIC/no-HLT timer workarounds for old chipsets.

##### `timer_patches` — Apply the selected legacy timer / chipset workaround (`option: patch_timer`, default `true`)

- **Applies:** Windows 11 24H2..26H2 x64 (27H2 timer layer also covered)

This is the timer companion of the legacy CPU patcher.  Select the mode with
`-O timer=...`:

  * 8254        (default for this spec) restore the PC/AT 8254 PIT as the
                timer source: hook HalpHvWatchdogDiscover, replace the
                timer callbacks with a Mode-2 rate-generator arm stub, and
                skip the faulty nForce MADT IRQ0->GSI2 override.
  * hpet        un-blacklist NVIDIA nForce HPET in HalpHpetDiscover.
  * apic        force HalpApicTimerIsInvariant to return TRUE.
  * apic-nohlt  same as apic, and also turn the idle HLT paths into NOPs.
  * none        skip all timer patches.

The 8254 path writes descriptor bytes to .data and a non-paged executable
trampoline into an existing cave (or adds a fresh non-paged section).  Only
use 8254 on machines that actually lack a usable HPET / invariant APIC timer.

#### `ntoskrnl.prefetchw` (legacy alias: `kernel_prefetchw`) — Windows NT Kernel — Runtime CPUID-Gated PREFETCHW Neutralisation

- **File:** [`patches/ntoskrnl/prefetchw.popf`](../patches/ntoskrnl/prefetchw.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/ntoskrnl.exe`
- **Summary:** Neutralises verified PREFETCHW (0F 0D /1) instructions in ntoskrnl.exe only when CPUID lacks PREFETCHW.

##### `prefetchw` — Guard or rewrite verified PREFETCHW (0F 0D /1) instructions (`option: patch_prefetchw`, default `true`)

- **Applies:** Windows 10 / 11 x64 ntoskrnl.exe on CPUs without PREFETCHW
- **Assembly source:** [`patches/asm/cpuid_patch_dispatcher_x64.s`](../patches/asm/cpuid_patch_dispatcher_x64.s)

Pentium 4 (Prescott) and early Socket 754 Athlon 64 CPUs raise #UD on
PREFETCHW before the kernel installs its exception handler.

Capstone recursive disassembly verifies every real PREFETCHW instruction
(including REX-prefixed forms) from PE entry, exports, `.pdata` functions, and
direct control-flow targets so data bytes and mid-instruction displacements are
never modified.

Modes via `-O prefetchw=auto|force|none`:
  - `auto`  (default): installs the boot-time CPUID dispatcher at entry point
    so CPUs advertising `CPUID.80000001h:ECX[8]` (e.g. AMD K10, Broadwell+,
    Zen) skip the workaround completely and execute native PREFETCHW.
  - `force`: statically rewrites all verified PREFETCHW sites to `0F 1F /0`.
  - `none`:  disables the pass completely.

#### `winload.prefetchw` (legacy alias: `winload_prefetchw`) — Windows Boot Loader (x64) — Runtime CPUID-Gated PREFETCHW Neutralisation

- **File:** [`patches/winload/prefetchw.popf`](../patches/winload/prefetchw.popf)
- **Architecture:** `x64`
- **Targets:** `Windows/System32/boot/winload.efi`, `Windows/System32/winload.efi`, `Windows/System32/boot/winload.exe`, `Windows/System32/winload.exe`
- **Summary:** Neutralises verified PREFETCHW (0F 0D /1) instructions in winload.exe/.efi only when CPUID lacks PREFETCHW.

##### `prefetchw` — Guard or rewrite verified PREFETCHW (0F 0D /1) instructions (`option: patch_prefetchw`, default `true`)

- **Applies:** Windows 10 / 11 x64 winload.exe and winload.efi on CPUs without PREFETCHW
- **Assembly source:** [`patches/asm/cpuid_patch_dispatcher_x64.s`](../patches/asm/cpuid_patch_dispatcher_x64.s)

winload.exe and winload.efi execute PREFETCHW before the kernel installs its
#UD handler. On CPUs that lack PREFETCHW (Pentium 4 Prescott, early Socket 754
Athlon 64), this causes a silent reset with no bugcheck or bootlog entry.

Capstone recursive disassembly verifies every real PREFETCHW instruction
(including REX-prefixed forms like `prefetchw [r8]`) from PE entry, exports,
`.pdata` functions, and direct control-flow targets.

Modes via `-O prefetchw=auto|force|none`:
  - `auto`  (default): installs the boot-time CPUID dispatcher at entry point
    so CPUs advertising `CPUID.80000001h:ECX[8]` (e.g. AMD K10, Broadwell+,
    Zen) skip the workaround completely and execute native PREFETCHW.
  - `force`: statically rewrites all verified PREFETCHW sites to `0F 1F /0`.
  - `none`:  disables the pass completely.
