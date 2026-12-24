# Experimental x64 CPU vendor backports

This opt-in patch adds reviewed CPU-vendor classifications to specific older
AMD64 kernels. It is an experimental compatibility patch. Routine tests and
static PE checks have passed; Windows installation, full boot, WinRE, resume,
hibernation and Fast Startup have not been validated for this change.

## Behavior

CPUID leaf zero supplies the 12-byte vendor string in EBX, EDX, ECX order.
Windows keeps that string separately from its numeric CPU-vendor class:

| CPUID string | Resulting class |
| --- | --- |
| `AuthenticAMD` | AMD = 1 (retained) |
| `GenuineIntel` | Intel = 2 (retained) |
| `CentaurHauls` | VIA = 3 (backported where absent) |
| `HygonGenuine` | AMD = 1 |
| `"  Shanghai  "` | VIA = 3 (two spaces at each end) |
| Other strings | Unknown = 0 (still rejected by the existing gates) |

The Hygon alias extends the original AMD comparison. The Shanghai alias
extends the original Centaur comparison. All other comparisons tail-jump to
the original `strncmp`, and the original vendor string remains intact.
There is no new manufacturer-specific Python operation: the CPU logic lives
in GNU assembly and declarative `.popf` rules.

XP x64 / Server 2003 SP2 and Vista RTM/SP1 also need a final Intel/VIA
classifier and a VIA cache-dispatch case, using the AMD-format cache parser
as native Vista SP2 does. XP decrements the remaining class twice; Vista
decrements it once. Their ASM payloads therefore use distinct, pinned
`VIA_REMAINDER` values (1 and 2). Unknown and out-of-range classes still reach
the original `0x5D` bugcheck. These tests cover dispatch selection, not the
complete cache initializer or hardware behavior.

Windows 10 1803 uses a native Hygon class of 4 in the reviewed samples. This
prototype deliberately normalizes it to AMD = 1, following later kernels;
this is a behavioral change beyond adding a missing string. The downstream
registry-name dispatcher was among the reasons not to leave class 4 in place.

## Applying the experimental patch

Use the updated source tree and an offline input copy with a separate output:

```text
python winpopbit.py patch kernel_known_cpu_vendors -i original.exe -o patched.exe -O patch_known_cpu_vendors=true
```

All 45 rules are disabled by default. They cover only the exact reviewed
CodeView RSDS identities and unique instruction contexts listed below.
SHA-256 values in rule descriptions document the tested originals; the
runtime locator uses RSDS plus instruction context, not a whole-file hash gate.
An unmatched or ambiguous enabled target is refused. Native Windows 11
samples need no patch and deliberately produce no output with this option.

This spec requires `call_caves_v1` and `bounded_exec_caves_v1`. Include all
three updated core files when distributing it; an older loader must refuse
the capability header. The CALL targets are leaf routines, keep nonvolatile
registers and RSP intact, and use ordinary CALL/RET. Caves occupy verified
tail padding of existing nonpaged, read/execute, nonwritable sections.
No new section, file growth or permission changes are required.

Mandatory instruction checks and exception handling are retained. Modified
kernel bytes are not Microsoft-signed code; this patch does not change any
signature verification or boot policy. It does not modify the running host.

## Validation and limits

The isolated corpus contains 25 applicable originals and seven native Windows
11 controls. Static checks verify checksum, idempotency, declared mutation
ranges, unchanged entry point/section permissions and unmodified inputs.
GNU `as`/`objcopy` regenerate each embedded payload byte for byte.

QEMU tests use **TCG only**, without Windows disks or networking:

- 50 leaf payload cases verify classification/fallback, registers and stack.
- 108 cases execute the actual patched `KiGetCpuVendor` and its CRT callees
  across 18 standalone-getter kernels, retaining the original vendor string.
- 66 cases execute original legacy classification/cache-dispatch fragments
  with observer continuations across seven older kernels.
- Seven CPUID probes verify native and synthetic strings, including
  `UnknownCPU12` and `TestVendor01`.

QEMU's `vendor=` also affects other CPUID leaves, including cache and extended
feature reporting. It is not an isolated string-only change. Use explicit
`-accel tcg -cpu qemu64,vendor=UnknownCPU12` for the synthetic-vendor control;
do not infer hardware compatibility or feature completeness from that test.

Negative harness attempts and the corrected initial XP remainder assumption
are retained in the separate laboratory record. The counts above refer to
accepted final cases, not every historical attempt. A separate experimental
[unknown-vendor fallback](UNKNOWN_CPU_VENDORS.md) now assigns arbitrary
12-byte vendor text to the VIA dispatch. Use one variant on a clean original;
do not combine them. That variant changes the initialization policy for
unknown hardware and has its own validation and limitations.

## Exact reviewed samples

The table below is generated from the laboratory rule manifest for this
delivery. It does not claim support for every update within a release.

| Sample | Kernel version | Rules |
| --- | --- | --- |
| win81 | 6.3.9600.17415 | 2 |
| win10 | 10.0.19041.3803 | 1 |
| host | 10.0.26100.10248 | Native control; refused |
| win7rtm | 6.1.7600.16385 | 2 |
| xpx64-sp2-mp | 5.2.3790.3959 | 3 |
| xpx64-sp2-up | 5.2.3790.3959 | 3 |
| w10-1507 | 10.0.10240.16384 | 2 |
| w10-1511 | 10.0.10586.0 | 2 |
| w10-1607 | 10.0.14393.0 | 2 |
| w10-1703 | 10.0.15063.0 | 2 |
| w10-1709 | 10.0.16299.15 | 2 |
| w10-1803 | 10.0.17134.1 | 2 |
| w10-1809 | 10.0.17763.1 | 1 |
| w10-1903 | 10.0.18362.30 | 1 |
| w10-1909 | 10.0.18362.418 | 1 |
| w10-2004 | 10.0.19041.264 | 1 |
| w10-20H2 | 10.0.19041.508 | 1 |
| w10-21H1 | 10.0.19041.928 | 1 |
| w10-21H2 | 10.0.19041.1288 | 1 |
| w10-22H2 | 10.0.19041.2006 | 1 |
| w10-1803-late | 10.0.17134.2208 | 2 |
| w11-22H2 | 10.0.22621.382 | Native control; refused |
| w11-21H2 | 10.0.22000.194 | Native control; refused |
| w11-23H2 | 10.0.22621.2428 | Native control; refused |
| w11-24H2 | 10.0.26100.1 | Native control; refused |
| w11-25H2 | 10.0.26100.6584 | Native control; refused |
| w11-26H1 | 10.0.28000.1575 | Native control; refused |
| vista-rtm-x64 | 6.0.6000.16386 | 3 |
| vista-sp1-x64 | 6.0.6001.18000 | 3 |
| vista-sp2 | 6.0.6002.18005 | 2 |
| windows7-sp1 | 6.1.7601.17514 | 2 |
| windows8-rtm | 6.2.9200.16384 | 2 |
