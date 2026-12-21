# Abstract base profile shared by Windows 11 24H2+ profiles.
# Child profiles inherit everything here via `extends = "_base_win11.profile"`
# and only add/override what differs for their CPU family (device-tree style).

profile_version = 1
id              = "_base_win11"
title           = "Windows 11 24H2+ Unified Unsupported CPU Base Profile"
abstract        = true

# ---------------------------------------------------------------------------
# Kernel, Boot Loader, and Provisioning Tool
# ---------------------------------------------------------------------------

[[apply]]
id          = "ntoskrnl"
patch       = "ntoskrnl.legacy_24h2"
target      = "Windows/System32/ntoskrnl.exe"
description = "Windows 11 24H2..27H2 NT Kernel (Runtime CPUID-gated PREFETCHW/CX16/LAHF/POPCNT/SSSE3/SSE4.1, 0x5D bypasses & timer fixes)"
[apply.options]
runtime_cpuid = true
enable_27h2   = true
missing       = "cx16,lahf,popcnt,ssse3,sse4.1"
prefetchw     = "auto"
timer         = "hpet"

[[apply]]
id          = "provtool"
patch       = "system.provtool_exit"
target      = "Windows/System32/provtool.exe"
description = "Windows Provisioning Tool (Exits 0 to bypass SSE4.2 CRC32 crash during Setup)"

[[apply]]
id          = "winload"
patch       = "winload.ci_bypass"
targets     = [
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Windows Boot Loader (Bypasses CI filter and preserves nointegritychecks/testsigning without F8)"
[apply.options]
patch_ci_filter    = true
patch_boot_options = true

# Decoupled PREFETCHW pass for winload: controlled independently via `--prefetchw auto|force|none`.
# In `auto` mode, the boot-time CPUID dispatcher skips patching on CPUs with native PREFETCHW (e.g. AMD K10).
[[apply]]
id          = "winload_prefetchw"
patch       = "winload.prefetchw"
targets     = [
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Windows Boot Loader PREFETCHW (Runtime CPUID-gated; disabled automatically on CPUs with PREFETCHW)"
[apply.options]
prefetchw = "auto"

# Restore the Windows 8.1-style Phase -1 early boot bugcheck screen (automatically
# patches both ntoskrnl.exe and all winload binaries; toggle via --no-early-bugcheck).
[[apply]]
id          = "early_bugcheck"
patch       = "shared.early_bugcheck"
enabled     = true
targets     = [
  "Windows/System32/ntoskrnl.exe",
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Restore Windows 8.1-style Phase -1 early boot bugcheck screen (ntoskrnl + winload)"

# ---------------------------------------------------------------------------
# Windows 11 Setup & In-Place Upgrade Compatibility (boot.wim + ISO sources/)
# ---------------------------------------------------------------------------

[[apply]]
id          = "setupplatform_bcd"
patch       = "shared.setupplatform_bcd"
scope       = "both"
target      = "sources/setupplatform.dll"
description = "Automatically sets nointegritychecks Yes on BCD entries created during upgrades"
[apply.options]
patch_nointegritychecks = true
patch_nx_policy         = false

[[apply]]
id          = "win11_hwreqchk"
patch       = "setup.win11_hwreqchk"
scope       = "both"
target      = "sources/hwreqchk.dll"
description = "Bypasses SSE4.2, POPCNT, TPM, Secure Boot, RAM, Disk, CPU model, and core count checks"
[apply.options]
sanitize_sysinfo = true

[[apply]]
id          = "win11_setupcompat"
patch       = "setup.win11_setupcompat"
scope       = "both"
target      = "sources/setupcompat.dll"
description = "Bypasses UEFI, Secure Boot, TPM, CPU model, and LabConfig/HWReq checks in New Setup UI and upgrades"

[[apply]]
id          = "win11_winsetup"
patch       = "setup.win11_winsetup"
scope       = "both"
target      = "sources/winsetup.dll"
description = "Bypasses RAM, CPU, Secure Boot, and TPM checks in Legacy Setup UI (boot.wim)"

[[apply]]
id          = "win11_appraiserres"
patch       = "setup.win11_appraiserres"
scope       = "both"
target      = "sources/appraiserres.dll"
description = "Disables SSE4.2, POPCNT, TPM, UEFI/Secure Boot, RAM, and CPU model upgrade block rules"

# ---------------------------------------------------------------------------
# Offline Registry & BCD Configuration
# ---------------------------------------------------------------------------

[[registry]]
id          = "disable_refs"
hive        = "SYSTEM"
description = "Disable ReFS & ReFSv1 auto-load in WinPE (prevents SSE4.2/CRC32 boot crash)"
controlsets = ["ControlSet001", "ControlSet002"]
keys        = ["Services\\ReFS", "Services\\ReFSv1"]
set_dword   = { Start = 4 }
delete      = ["BootFlags", "Group"]

[bcd]
commands = [
  "/set {bootloadersettings} nointegritychecks Yes",
  "/set {default} bootmenupolicy legacy",
]
