# Windows 10 / 8.1 / 8 x86 NX Bypass Profile (Pentium 4, Pentium M, etc.)
# Patches the 32-bit kernel, winload/winresume, HAL, ReFS, and Windows 8/8.1/10
# Setup binaries so systems without hardware NX (XD bit 63) or advertised PAE
# can install and boot cleanly.

profile_version = 1
id              = "win10_nx"
title           = "Windows 10 / 8.1 / 8 x86  -  NX bypass (Pentium 4, Pentium M...)"
summary         = "Full x86 NX / PAE bit-63 bypass for Windows 8, 8.1, and 10 (1507 - 22H2 / 21390+)."
notes           = "After install you may need 'nx AlwaysOff' and 'nointegritychecks Yes' in the BCD."
order           = 40

# ---------------------------------------------------------------------------
# Kernel, Boot Loaders, HAL, and Storage Drivers
# ---------------------------------------------------------------------------

[[apply]]
id          = "ntoskrnl_nx"
patch       = "ntoskrnl.nx"
target      = "Windows/System32/ntoskrnl.exe"
description = "Windows 8 / 8.1 / 10 x86 NT Kernel (Bypasses KF_NX and PAE bit 63 writes)"
[apply.options]
patch_nx   = true
debug_loop = false

[[apply]]
id          = "winload_nx"
patch       = "winload.nx"
targets     = [
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Windows Boot Loader (Bypasses NX initialization, EFER.NXE WRMSR, PTE bit 63, and CI filter)"
[apply.options]
patch_nx           = true
patch_msr_fallback = true
patch_ci_filter    = true

[[apply]]
id          = "winload_pae"
patch       = "winload.pae"
targets     = [
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
]
description = "Force PAE when CPUID.01h:EDX[6] is hidden (Pentium M Banias; no-op on CPUs advertising PAE)"
[apply.options]
force_pae = true

# winresume shares code with winload; leaving it unpatched breaks Fast Startup / hibernation.
[[apply]]
id          = "winresume_nx"
patch       = "winload.nx"
targets     = [
  "Windows/System32/boot/winresume.exe",
  "Windows/System32/winresume.exe",
]
description = "Windows Resume Loader (Bypasses NX initialization and EFER.NXE fault; CI filter not present)"
[apply.options]
patch_nx           = true
patch_msr_fallback = true
patch_ci_filter    = false

[[apply]]
id          = "hal_nx"
patch       = "hal.nx"
targets     = [
  "Windows/System32/hal.dll",
  "Windows/System32/halmacpi.dll",
]
description = "Windows HAL (Strips PTE bit 63 writes and makes AP trampoline dynamically check CPUID NX)"
[apply.options]
patch_pte           = true
patch_ap_trampoline = true

[[apply]]
id          = "refs_cache"
patch       = "drivers.refs_cache"
target      = "Windows/System32/drivers/refs.sys"
description = "Windows ReFS Driver (64-byte cache-line fallback for CPUs with CPUID max leaf < 4)"
[apply.options]
force_default_cache_line = true

# Optional: flip enabled = true to restore the Windows 8.1 Phase -1 early boot
# bugcheck screen (automatically patches both ntoskrnl.exe and all winload binaries).
[[apply]]
id          = "early_bugcheck"
patch       = "shared.early_bugcheck"
enabled     = false
targets     = [
  "Windows/System32/ntoskrnl.exe",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
]
description = "Restore Windows 8.1-style Phase -1 early boot bugcheck screen (ntoskrnl + winload)"

# ---------------------------------------------------------------------------
# Windows 8 / 8.1 / 10 Setup & In-Place Upgrade Compatibility
# ---------------------------------------------------------------------------

[[apply]]
id          = "setup_nx"
patch       = "setup.win10_nx"
scope       = "both"
targets     = [
  "sources/appraiser.dll",
  "sources/appraiserwc.dll",
]
description = "Windows 10 Setup Appraiser (Bypasses CPU NX check for in-place upgrades)"
[apply.options]
bypass_nx = true

[[apply]]
id          = "setupplatform_bcd"
patch       = "shared.setupplatform_bcd"
scope       = "both"
target      = "sources/setupplatform.dll"
description = "Hooks setupplatform.dll BCD writes to inject nointegritychecks Yes and nx AlwaysOff"
[apply.options]
patch_nointegritychecks = true
patch_nx_policy         = true

[[apply]]
id          = "win8_wica"
patch       = "setup.win8_wica"
scope       = "both"
target      = "sources/wica.dll"
description = "Windows 8.0 / 8.1 Setup Advisor (Bypasses NX, SSE2, PAE/CPU, RAM, CX16, LAHF, PrefetchW, Display)"
[apply.options]
bypass_display = true

[[apply]]
id          = "win8_winsetup"
patch       = "setup.win8_winsetup"
scope       = "both"
target      = "sources/winsetup.dll"
description = "Windows 8.0 / 8.1 Setup Engine (Bypasses minimum staging RAM check)"
[apply.options]
bypass_ram = true

[[apply]]
id          = "win8_bcd_hooks"
patch       = "shared.setupplatform_bcd"
scope       = "both"
targets     = [
  "sources/setupplatform.exe",
  "sources/winsetup.dll",
  "sources/install.exe",
  "sources/upglayer.exe",
]
description = "Windows 8.0 / 8.1 Setup BCD Hooks (Injects nointegritychecks Yes and nx AlwaysOff)"
[apply.options]
patch_nointegritychecks = true
patch_nx_policy         = true
optional                = true

# ---------------------------------------------------------------------------
# Offline Registry & BCD Configuration
# ---------------------------------------------------------------------------

[[registry]]
id          = "disable_refs"
hive        = "SYSTEM"
description = "Disable ReFS & ReFSv1 auto-load in WinPE"
controlsets = ["ControlSet001", "ControlSet002"]
keys        = ["Services\\ReFS", "Services\\ReFSv1"]
set_dword   = { Start = 4 }
delete      = ["BootFlags", "Group"]

[bcd]
commands = [
  "/set {bootloadersettings} nx AlwaysOff",
  "/set {bootloadersettings} nointegritychecks Yes",
  "/set {default} bootmenupolicy legacy",
]
