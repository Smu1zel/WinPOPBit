# Windows 11 24H2+ SSE4.2 Bypass Profile (AMD Phenom II / Athlon II / K10)
# Extends _base_win11.profile and adds the 23H2 replacement DLLs required on
# CPUs that lack SSE4.1 (WindowsCodecs.dll and msxml6.dll).

profile_version = 1
id              = "win11_sse42"
title           = "Windows 11 24H2+  -  SSE4.2 bypass (AMD Phenom II / Athlon II / K10)"
summary         = "Full Windows 11 24H2+ SSE4.2 & Setup bypass with 23H2 SSE4.1-free DLL replacements."
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll (64-bit and msxml6_wow64.dll) in blobs\\."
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
