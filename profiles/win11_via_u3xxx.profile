# Windows 11 24H2+ VIA U3xxx Profile (CPUs with SSE4.1 + POPCNT, without SSE4.2)
# Inherits all binary patches, registry tweaks, and BCD commands from _base_win11.profile.
# Because VIA U3xxx supports SSE4.1, no 23H2 replacement DLLs are needed in blobs\.

profile_version = 1
id              = "win11_via_u3xxx"
title           = "Windows 11 24H2+  -  VIA U3xxx (CPUs that have SSE4.1)"
summary         = "Windows 11 24H2+ SSE4.2 & Setup bypass with zero replacement DLLs."
notes           = "SSE4.1 is present, so no replacement DLLs are needed."
order           = 20
extends         = "_base_win11.profile"
