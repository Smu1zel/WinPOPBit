# Windows 11 24H2-26H2 on Intel Pentium 4 Prescott/Prescott 2M and Pentium D
# Smithfield. Forces the invariant APIC timer path for no-HPET Intel
# 865/910/915-class boards while keeping native HLT.

profile_version = 1
id              = "win11_legacy_24h2_pentium4"
title           = "Windows 11 24H2-26H2  -  Legacy CPU, Pentium 4 Prescott (APIC timer)"
summary         = "Windows 11 24H2-26H2 legacy CPU build for Pentium 4 Prescott / Pentium D Smithfield; uses the APIC timer workaround."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. Targets P4 Prescott / Pentium D Smithfield CPUs missing CX16/LAHF/POPCNT. Uses timer=apic; for no-HPET Intel 865/910/915 boards."
order           = 14
extends         = "_base_win11_legacy_24h2.profile"

[[apply]]
id = "ntoskrnl"
[apply.options]
timer = "apic"
