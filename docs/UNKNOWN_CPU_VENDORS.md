# Experimental fallback for unknown x64 CPU vendors

`ntoskrnl.unknown_cpu_vendors` accepts arbitrary 12-byte CPUID vendor text on
the exact reviewed AMD64 kernels listed below. It is opt-in and assigns an
otherwise unknown vendor to the existing **VIA dispatch, class 3**. It also
includes the Hygon and early VIA backports needed for the older kernels.

This is an experimental initialization policy. Acceptance of a vendor string
does not establish compatibility with every CPU, instruction set, MSR, cache
layout, firmware or boot configuration. Full Windows boot and installation
remain unvalidated for this variant.

## Classification

| CPUID vendor | Result |
| --- | --- |
| `AuthenticAMD` | AMD = 1 |
| `GenuineIntel` | Intel = 2 |
| `HygonGenuine` | AMD = 1, including backports |
| `CentaurHauls` | VIA = 3 |
| `"  Shanghai  "` | VIA = 3 |
| Any other 12-byte value | VIA = 3 |

The original text obtained from CPUID leaf zero (EBX, EDX, ECX order) is
retained. A different numeric classification does not rewrite CPUID, change
the CPU's real capabilities or replace the stored manufacturer text.

Windows 10 1803 is an explicit exception to retaining native numeric codes:
its reviewed kernels use Hygon = 4, which the included known-vendor backport
normalizes to AMD = 1, following later Windows. This is the same deliberate
normalization documented for the known-vendor variant.

## Applying it

Use an offline original and a separate output:

```text
python winpopbit.py patch kernel_unknown_cpu_vendors -i original.exe -o patched.exe -O patch_unknown_cpu_vendors=true
```

All 60 rules are disabled by default. The input must match a reviewed
CodeView RSDS identity and a unique instruction context. An unmatched,
ambiguous, damaged or incompatible already-patched input is refused.
SHA-256 values document the tested originals; the runtime locator uses RSDS
and instruction context, not a whole-file SHA-256 gate.

Choose this variant or `kernel_known_cpu_vendors` on a clean original.
Applying both in a batch or layering this variant over the other one is
refused. An unchanged output of this same variant is accepted idempotently.
No existing ISO profile enables this option automatically.

The complete delivery includes the three core files required by the
`call_caves_v1` / `bounded_exec_caves_v1` capability guard, the shared Hygon
and early-cache ASM sources, and the new sources and spec. Install those
source changes together. Older loaders refuse the capability header.

## How it works

After the native AMD/Intel comparisons, a leaf ASM wrapper replaces the
reviewed `CentaurHauls` comparison. For a 12-byte input it reports equality
to that comparison, selecting VIA = 3. It excludes the exact `HygonGenuine`
string so the later native Hygon comparison can still select AMD. Earlier
kernels recognize Hygon through the preceding AMD alias instead. Other
comparison lengths tail-jump to the original `strncmp`.

XP x64/Server 2003 SP2 and Vista RTM/SP1 lack that native VIA comparison.
Their final classifier returns Intel = 2 for GenuineIntel and VIA = 3 for
other 12-byte strings, after AMD/Hygon have already been handled. An
unexpected length returns 0 without inspecting the input buffer.
The paired declarative rule stores the returned class and retains the
zero/fatal decision. Their VIA cache dispatch uses the established backport:
XP remainder 1, Vista remainder 2. Invalid class values still reach 0x5D.

Both `KiGetCpuVendor` and `RtlGetCpuVendor` are patched where the latter is
present in the reviewed public symbols, so they agree for unknown strings.
There is no manufacturer-specific Python runtime operation: the changes
are `.popf` rules and GNU assembly.

## Initialization effects and scope

Class 3 selects Windows' existing VIA behavior. That behavior varies by
kernel: early cache backports select the AMD-format initializer; Windows 7
has a VIA cache helper; later kernels group Intel/VIA for some standard
cache and topology CPUID enumeration. The processor registry description
may consequently say `VIA64`, while the stored CPUID vendor text remains
the supplied unknown string.

The fallback does not add CPUID feature bits or remove mandatory instruction
tests. Existing feature, MSR, model, topology, cache and errata decisions
remain those of the kernel under the chosen class. Therefore this is not a
new manufacturer-neutral hardware implementation. A real CPU with different
semantics can require further changes even when its vendor text is accepted.

Payloads preserve nonvolatile registers and RSP and use ordinary CALL/RET.
They occupy verified tail padding in existing nonpaged, nonwritable
read/execute sections. File size, entry point, section permissions and
exception tables are preserved. No signature-verification or boot-policy
change is included; modified kernel bytes are not Microsoft-signed code.

## Validation

Static validation covers all 34 originals and 60 hooks: checksum,
idempotency, exact declared mutation ranges, cave bounds, unchanged
entry point/permissions/section count and preserved original inputs.

TCG-only tests exercise:

- 100 compiled-payload cases, covering known strings, close misspellings,
  32 deterministic random byte strings, all-zero/all-FF values, embedded
  NUL, alternate lengths, stack and nonvolatile registers.
- The actual patched Ki/Rtl classifiers and native CRT callees, checking
  AMD/Intel/Hygon retention, arbitrary-text fallback and agreement between
  classifiers. Ki getter tests also check retained vendor text.
- Original legacy classification and cache-selector fragments with observer
  continuations, including invalid class codes that must remain fatal.
- File API refusals, including unknown RSDS, changed instructions, absent
  caves, ambiguous contexts, damaged payload/marker, incompatible variant
  layering and both orders of a mixed batch.

Exact accepted counts and historical failed attempts are in the external
delivery validation report. Observer traps exist only in lab memory images.
These tests do not start Windows, exercise its loader or prove full cache
initialization. Secure Boot, WinRE, hibernation and Fast Startup have not
been validated for this change.

QEMU tests use `-accel tcg`. For example,
`-cpu qemu64,vendor=UnknownCPU12` supplies a synthetic vendor. QEMU's
`vendor=` property also changes other CPUID leaves; it is not a perfectly
isolated text-only experiment. Binary byte-string coverage uses the leaf
harness rather than claiming QEMU accepts NUL bytes in a command-line option.

## Exact reviewed kernels

This table identifies individual originals, not every cumulative update
within each Windows release. XP entries are the shared x64/Server 2003 SP2
kernel family; no XP RTM/XP SP1 claim is made.

| Sample | Kernel FileVersion | Rules | Classifiers receiving fallback |
| --- | --- | ---: | --- |
| win81 | 6.3.9600.17415 | 2 | KiGetCpuVendor |
| win10 | 10.0.19041.3803 | 1 | KiGetCpuVendor |
| host | 10.0.26100.10248 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| win7rtm | 6.1.7600.16385 | 2 | KiSetFeatureBits |
| xpx64-sp2-mp | 5.2.3790.3959 | 3 | Early inline classifier |
| xpx64-sp2-up | 5.2.3790.3959 | 3 | Early inline classifier |
| w10-1507 | 10.0.10240.16384 | 2 | KiGetCpuVendor |
| w10-1511 | 10.0.10586.0 | 2 | KiGetCpuVendor |
| w10-1607 | 10.0.14393.0 | 2 | KiGetCpuVendor |
| w10-1703 | 10.0.15063.0 | 2 | KiGetCpuVendor |
| w10-1709 | 10.0.16299.15 | 2 | KiGetCpuVendor |
| w10-1803 | 10.0.17134.1 | 2 | KiGetCpuVendor |
| w10-1809 | 10.0.17763.1 | 1 | KiGetCpuVendor |
| w10-1903 | 10.0.18362.30 | 1 | KiGetCpuVendor |
| w10-1909 | 10.0.18362.418 | 1 | KiGetCpuVendor |
| w10-2004 | 10.0.19041.264 | 1 | KiGetCpuVendor |
| w10-20H2 | 10.0.19041.508 | 1 | KiGetCpuVendor |
| w10-21H1 | 10.0.19041.928 | 1 | KiGetCpuVendor |
| w10-21H2 | 10.0.19041.1288 | 1 | KiGetCpuVendor |
| w10-22H2 | 10.0.19041.2006 | 1 | KiGetCpuVendor |
| w10-1803-late | 10.0.17134.2208 | 2 | KiGetCpuVendor |
| w11-22H2 | 10.0.22621.382 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| w11-21H2 | 10.0.22000.194 | 1 | KiGetCpuVendor |
| w11-23H2 | 10.0.22621.2428 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| w11-24H2 | 10.0.26100.1 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| w11-25H2 | 10.0.26100.6584 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| w11-26H1 | 10.0.28000.1575 | 2 | KiGetCpuVendor, RtlGetCpuVendor |
| vista-rtm-x64 | 6.0.6000.16386 | 3 | Early inline classifier |
| vista-sp1-x64 | 6.0.6001.18000 | 3 | Early inline classifier |
| vista-sp2 | 6.0.6002.18005 | 2 | KiSetFeatureBits |
| windows7-sp1 | 6.1.7601.17514 | 2 | KiSetFeatureBits |
| windows8-rtm | 6.2.9200.16384 | 2 | KiGetCpuVendor |
| w11-22000.1 | 10.0.22000.1 | 1 | KiGetCpuVendor |
| w11-22000.9 | 10.0.22000.9 | 1 | KiGetCpuVendor |
