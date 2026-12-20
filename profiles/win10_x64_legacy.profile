# Windows 10 x64 Legacy CPU Profile (Pentium 4 Prescott / early Socket 754 Athlon 64)
# Patches the x64 kernel's CMPXCHG16B/LAHF/SAHF/PREFETCHW handling, the boot
# loaders' integrity checks and PREFETCHW instructions, and disables ReFS
# auto-load in WinPE. Intended for Windows 10 x64 1507-22H2.

profile_version = 1
id              = "win10_x64_legacy"
title           = "Windows 10 x64  -  Legacy CPU (Pentium 4 Prescott / early Athlon 64)"
summary         = "Windows 10 x64 CMPXCHG16B/LAHF/PREFETCHW emulation and boot-integrity bypass for pre-2006 x64 CPUs."
notes           = "For Windows 10 x64 (1507-22H2). Uses ntoskrnl.cx16 and winload.ci_bypass (includes verified PREFETCHW rewrites). A matching public PDB is downloaded automatically; Capstone is required."
order           = 35

# ---------------------------------------------------------------------------
# Kernel, Boot Loader, and Offline Configuration
# ---------------------------------------------------------------------------

[[apply]]
id          = "ntoskrnl"
patch       = "ntoskrnl.cx16"
target      = "Windows/System32/ntoskrnl.exe"
description = "Windows 10 x64 NT Kernel (CMPXCHG16B/LAHF/PREFETCHW emulation and legacy CPU feature bypasses)"

# winload.ci_bypass includes winload.prefetchw by default, so winload.exe and
# winload.efi are both covered without a second [[apply]] entry.
[[apply]]
id          = "winload"
patch       = "winload.ci_bypass"
targets     = [
  "Windows/System32/boot/winload.efi",
  "Windows/System32/winload.efi",
  "Windows/System32/boot/winload.exe",
  "Windows/System32/winload.exe",
]
description = "Windows Boot Loader (restores CI/boot options and neutralises PREFETCHW in winload)"
[apply.options]
patch_ci_filter    = true
patch_boot_options = true
patch_prefetchw    = true

[[registry]]
id          = "disable_refs"
hive        = "SYSTEM"
description = "Disable ReFS & ReFSv1 auto-load (prevents SSE4.2/CRC32 boot problems in WinPE)"
controlsets = ["ControlSet001", "ControlSet002"]
keys        = ["Services\\ReFS", "Services\\ReFSv1"]
set_dword   = { Start = 4 }
delete      = ["BootFlags", "Group"]

[bcd]
commands = [
  "/set {bootloadersettings} nointegritychecks Yes",
  "/set {default} bootmenupolicy legacy",
]
