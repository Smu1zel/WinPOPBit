# Abstract base profile for Windows 11 24H2-26H2 on pre-2006 x64 CPUs
# (Pentium 4 Prescott / Pentium D Smithfield / early Socket 754/939 Athlon 64).
#
# Extends win11_sse42.profile to inherit the Windows 11 Setup bypasses, the
# winload CI/boot-option patches (including verified PREFETCHW rewrites), the
# three 23H2 SSE4.1-free replacement DLLs, the offline registry tweaks and BCD
# commands. Only the ntoskrnl patch differs: the all-in-one legacy bundle
# replaces ntoskrnl.sse42 and must NOT be combined with ntoskrnl.cx16.
#
# Child profiles select the timer workaround for the target motherboard.

profile_version = 1
id              = "_base_win11_legacy_24h2"
title           = "Windows 11 24H2-26H2 Legacy CPU Base Profile"
abstract        = true
extends         = "win11_sse42.profile"

[[apply]]
id          = "ntoskrnl"
patch       = "ntoskrnl.legacy_24h2"
description = "Windows 11 24H2-26H2 legacy CPU bundle (POPCNT/CX16/LAHF emulation, #UD handler, CPU gates, timer)"
[apply.options]
enable_27h2 = false
missing     = "cx16,lahf,popcnt"
timer       = "hpet"
