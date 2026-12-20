# Windows 11 24H2..27H2 Unified Unsupported CPU Profile
# Covers AMD Phenom II / Athlon II (K10), Core 2, early Athlon 64 (K8), and
# Pentium 4 Prescott / Pentium D Smithfield in one ISO.
#
# Extends _base_win11.profile (runtime CPUID-gated emulation so CPUs with native
# PREFETCHW / CMPXCHG16B / POPCNT / LAHF run at full native speed) and adds the
# 23H2 replacement DLLs required on CPUs lacking SSE4.1.

profile_version = 1
id              = "win11_sse42"
title           = "Windows 11 24H2+  -  Unsupported CPU bypass (K10, Core 2, Athlon 64, P4)"
summary         = "Unified Windows 11 24H2..27H2 bypass with runtime CPUID-gated emulation and 23H2 SSE4.1-free DLLs."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll (64-bit and msxml6_wow64.dll) in blobs\\. Use --timer 8254|apic for no-HPET boards and --prefetchw auto|force|none to control PREFETCHW handling."
order           = 10
extends         = "_base_win11.profile"

# Windows Codecs 64-bit library: replaces SSE4.1 PMOVSXBW build with 23H2 binary.
# Windows Setup will immediately close without this.
[[replace]]
id          = "wincodecs"
file        = "WindowsCodecs.dll"
target      = "Windows/System32/WindowsCodecs.dll"
description = "Windows Codecs 64-bit library (Replaces SSE4.1 instructions with 23H2 build)"

# MSXML6 64-bit library: replaces SSE4.1 PMOVZXBW build with 23H2 binary.
# Without this, newer 24H2 installs break with "Why did my PC restart?".
[[replace]]
id          = "msxml6"
file        = "msxml6.dll"
target      = "Windows/System32/msxml6.dll"
description = "MSXML6 64-bit library (Replaces SSE4.1 instructions with 23H2 build)"

# MSXML6 WOW64 library: replaces SSE4.1 PMOVZXBW build with 23H2 binary for 32-bit apps.
[[replace]]
id          = "msxml6_wow64"
file        = "msxml6_wow64.dll"
target      = "Windows/SysWOW64/msxml6.dll"
description = "MSXML6 WOW64 library (Replaces SSE4.1 instructions with 23H2 build)"
