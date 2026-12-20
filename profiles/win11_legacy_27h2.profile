# Experimental Windows 11 27H2 (build 29529+) on pre-2006 x64 CPUs with a
# usable HPET. The profile explicitly enables the 27H2 legacy layer and the
# dynamic Ring 0 SSSE3/SSE4.1 emulation for P4/early Athlon 64.

profile_version = 1
id              = "win11_legacy_27h2"
title           = "Windows 11 27H2  -  Legacy CPU (HPET boards, experimental)"
summary         = "Experimental Windows 11 27H2 legacy CPU build with POPCNT/CX16/LAHF and dynamic Ring 0 SSSE3/SSE4.1 emulation, for HPET-capable boards."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll + msxml6_wow64.dll in blobs\\. Experimental 27H2 layer (enable_27h2=true) with missing=cx16,lahf,popcnt,ssse3,sse4.1 for P4 Prescott / early Athlon 64. For no-HPET boards use the _athlon64 or _pentium4 variant."
order           = 15
extends         = "_base_win11_legacy_27h2.profile"
