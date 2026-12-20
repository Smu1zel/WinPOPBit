# Experimental Windows 11 27H2 on early AMD Athlon 64 (ClawHammer / Newcastle /
# Winchester, Socket 754/939). Restores the PC/AT 8254 PIT for no-HPET
# nForce3/4 and VIA K8M800 boards while keeping native HLT.

profile_version = 1
id              = "win11_legacy_27h2_athlon64"
title           = "Windows 11 27H2  -  Legacy CPU, Athlon 64 (8254 PIT / no-HPET nForce, experimental)"
summary         = "Experimental Windows 11 27H2 legacy CPU build for early Athlon 64 CPUs with SSSE3/SSE4.1 emulation and native 8254 PIT timer restoration."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. Experimental 27H2 layer (enable_27h2=true) with missing=cx16,lahf,popcnt,ssse3,sse4.1. Uses timer=8254; only for boards without a usable HPET."
order           = 16
extends         = "_base_win11_legacy_27h2.profile"

[[apply]]
id = "ntoskrnl"
[apply.options]
timer = "8254"
