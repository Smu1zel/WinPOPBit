# Windows 10 x64 (1507-22H2) / Windows 11 (21H2-23H2) Legacy CPU Profile
# Targets pre-2006 x64 CPUs lacking CMPXCHG16B, LAHF/SAHF, or PREFETCHW
# (Pentium 4 Prescott / Pentium D Smithfield / early Socket 754 Athlon 64).
# Runtime CPUID gating disables each workaround automatically on supported CPUs.

profile_version = 1
id              = "win10_x64_legacy"
title           = "Windows 10 / 11 (21H2-23H2) x64  -  Legacy CPU (Pentium 4, early Athlon 64)"
summary         = "Runtime CPUID-gated CMPXCHG16B/LAHF/PREFETCHW emulation and boot-integrity bypass for Windows 10 x64 & Win11 21H2-23H2."
notes           = "For Windows 10 x64 (1507-22H2) and Win11 21H2-23H2. Uses runtime CPUID gating; use --prefetchw auto|force|none to control PREFETCHW handling."
order           = 30

# ---------------------------------------------------------------------------
# Kernel, Boot Loader, and Upgrade BCD Hook
# ---------------------------------------------------------------------------

[[apply]]
id          = "ntoskrnl"
patch       = "ntoskrnl.cx16"
target      = "Windows/System32/ntoskrnl.exe"
description = "Windows 10 / 11 (21H2-23H2) x64 NT Kernel (Runtime CPUID-gated CMPXCHG16B/LAHF/PREFETCHW emulation & feature bypasses)"
[apply.options]
runtime_cpuid = true
prefetchw     = "auto"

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

# Optional: flip enabled = true to restore the Windows 8.1 Phase -1 early boot bugcheck screen.
[[apply]]
id          = "early_bugcheck"
patch       = "shared.early_bugcheck"
enabled     = false
targets     = [
  "Windows/System32/ntoskrnl.exe",
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Restore Windows 8.1-style Phase -1 early boot bugcheck screen (ntoskrnl + winload)"

[[apply]]
id          = "setupplatform_bcd"
patch       = "shared.setupplatform_bcd"
scope       = "both"
target      = "sources/setupplatform.dll"
description = "Automatically sets nointegritychecks Yes on BCD entries created during upgrades"
[apply.options]
patch_nointegritychecks = true
patch_nx_policy         = false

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
  "/set {bootloadersettings} nointegritychecks Yes",
  "/set {default} bootmenupolicy legacy",
]
