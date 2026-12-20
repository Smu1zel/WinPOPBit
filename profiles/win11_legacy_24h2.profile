# Windows 11 24H2-26H2 on pre-2006 x64 CPUs with a usable HPET.
# For boards without a usable HPET use win11_legacy_24h2_athlon64 (8254 PIT)
# or win11_legacy_24h2_pentium4 (APIC timer).

profile_version = 1
id              = "win11_legacy_24h2"
title           = "Windows 11 24H2-26H2  -  Legacy CPU (HPET boards)"
summary         = "Windows 11 24H2-26H2 legacy CPU build (POPCNT/CX16/LAHF emulation with verified PREFETCHW rewrites) for HPET-capable boards."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. For no-HPET nForce boards use win11_legacy_24h2_athlon64; for Intel 865/910/915 use win11_legacy_24h2_pentium4."
order           = 12
extends         = "_base_win11_legacy_24h2.profile"
