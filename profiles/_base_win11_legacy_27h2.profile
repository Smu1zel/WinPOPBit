# Abstract base profile for the experimental Windows 11 27H2 (build 29529+)
# legacy CPU path. Adds the dynamic Ring 0 SSSE3/SSE4.1 emulation and the
# 27H2 #UD extension to the 24H2-26H2 legacy CPU bundle.
#
# The "missing" list covers early Athlon 64 and Pentium 4 Prescott/Smithfield,
# which lack all five listed features. Adjust it in a custom child profile if
# the target CPU has some of them natively.

profile_version = 1
id              = "_base_win11_legacy_27h2"
title           = "Windows 11 27H2 Legacy CPU Base Profile"
abstract        = true
extends         = "_base_win11_legacy_24h2.profile"

[[apply]]
id = "ntoskrnl"
[apply.options]
enable_27h2 = true
missing     = "cx16,lahf,popcnt,ssse3,sse4.1"
