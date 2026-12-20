# Windows 11 24H2+ SSE4.1-Capable Profile (VIA U3xxx, Core 2 Penryn, etc.)
# Inherits the unified runtime CPUID-gated binary patches, registry tweaks, and
# BCD commands from _base_win11.profile. Because SSE4.1 is present, no 23H2
# replacement DLLs are needed in blobs\.

profile_version = 1
id              = "win11_via_u3xxx"
title           = "Windows 11 24H2+  -  VIA U3xxx / SSE4.1 CPUs (no replacement DLLs)"
summary         = "Windows 11 24H2..27H2 runtime CPUID-gated bypass with zero replacement DLLs."
notes           = "SSE4.1 is present, so no replacement DLLs are needed. Use --timer or --prefetchw to override defaults if needed."
order           = 20
extends         = "_base_win11.profile"
