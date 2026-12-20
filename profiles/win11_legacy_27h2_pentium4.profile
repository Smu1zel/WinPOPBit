# Experimental Windows 11 27H2 on Intel Pentium 4 Prescott/Prescott 2M and
# Pentium D Smithfield. Forces the invariant APIC timer path for no-HPET Intel
# 865/910/915-class boards while keeping native HLT.

profile_version = 1
id              = "win11_legacy_27h2_pentium4"
title           = "Windows 11 27H2  -  Legacy CPU, Pentium 4 Prescott (APIC timer, experimental)"
summary         = "Experimental Windows 11 27H2 legacy CPU build for Pentium 4 Prescott / Pentium D Smithfield with SSSE3/SSE4.1 emulation and the APIC timer workaround."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. Experimental 27H2 layer (enable_27h2=true) with missing=cx16,lahf,popcnt,ssse3,sse4.1. Uses timer=apic; for no-HPET Intel 865/910/915 boards."
order           = 17
extends         = "_base_win11_legacy_27h2.profile"

[[apply]]
id = "ntoskrnl"
[apply.options]
timer = "apic"
