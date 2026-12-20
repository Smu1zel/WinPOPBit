# Windows 11 24H2-26H2 on early AMD Athlon 64 (ClawHammer / Newcastle /
# Winchester, Socket 754/939). Restores the PC/AT 8254 PIT for no-HPET
# nForce3/4 and VIA K8M800 boards while keeping native HLT.

profile_version = 1
id              = "win11_legacy_24h2_athlon64"
title           = "Windows 11 24H2-26H2  -  Legacy CPU, Athlon 64 (8254 PIT / no-HPET nForce)"
summary         = "Windows 11 24H2-26H2 legacy CPU build for early Athlon 64 CPUs; restores the native 8254 PIT timer."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. Targets early K8 CPUs missing CX16/LAHF/POPCNT. Uses timer=8254; only for boards without a usable HPET."
order           = 13
extends         = "_base_win11_legacy_24h2.profile"

[[apply]]
id = "ntoskrnl"
[apply.options]
timer = "8254"
