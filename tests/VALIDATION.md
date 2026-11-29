# BCD and Windows 10 NX validation

The correction was tested on top of TheBobPony/WinPOPBit `master` at
`b4fb1fe451d93265154b504017ea19f61216f82b`, the head of
[Smu1zel/WinPOPBit#36](https://github.com/Smu1zel/WinPOPBit/pull/36).

## Regression and native tests

- The ordinary suite discovers 18 tests: 17 unit tests pass and the optional
  native integration test is skipped unless explicitly enabled.
- All 18 tests passed in the elevated source snapshot used for the final ISO
  build, including real BCDEdit integration (2.920 seconds).
- The new NX profile regression fails with the previous inherited-only XML
  setting. The native test likewise leaves explicit `OptIn` values with the old
  profile and replaces them with `AlwaysOff` using the corrected profile.
- The native test creates a disposable store with multiple OS loaders and no
  boot-manager default. It never writes to the host boot store or firmware.
- The exported patch applies to the original PR head and its tests pass.
  Ruff format/F/E9 pass for the new helper and tests; `git diff --check` passes.
  existing ISO/WIM lint findings were also present in the base revision.

See [README.md](README.md) in this directory for the test commands.

## Rebuilt installation media

Input: Windows 10 22H2 x86, en-US, Windows 10 Pro at index 6 of `install.esd`.
The installed system reports version `10.0.19045.3803`.

| Artifact | SHA-256 |
| --- | --- |
| Original ISO | `fd24b1911fa92935be39b898258e268c459e2c6929735037ac7b1cef54252ca4` |
| Rebuilt lab ISO | `15ff4cbe6da3d8b506d21d9ad96139bf78b57ce099c18d83931e45d90bf56b13` |

The rebuilt ISO is 4,193,118,208 bytes. Native elevated DISM 10.0.26100.9549 and
OSCDIMG 2.56 completed the full build with exit code 0: both `boot.wim` indexes,
the selected OS image exported as `install.wim` index 1, and nested WinRE.

The lab profile uses the corrected Windows 10 NX XML plus
`/set {default} bootlog Yes` as a propagation marker. The lab media also include
an unattended installation and scripts that **only read** BCD/DEP/boot-time
evidence. The unattended setup formats disk 0; it was used only on a disposable
virtual disk. Installation media and virtual disks are not included in this PR.

After building, real BCDEdit read back the saved stores:

| Store | OS loaders | Explicit `nx AlwaysOff` | `bootlog Yes` |
| --- | ---: | ---: | ---: |
| BIOS media BCD | 1 | 1 | 1 |
| UEFI media BCD | 1 | 1 | 1 |
| boot.wim index 1 BCD-Template | 4 | 4 | 4 |
| boot.wim index 2 BCD-Template | 4 | 4 | 4 |
| install.wim index 1 BCD-Template | 4 | 4 | 4 |

## Fresh installation and disk-only boots

QEMU 10.2.1/KVM in Ubuntu WSL, BIOS/Q35, SATA, standard VGA, no NIC, two virtual
CPUs and 3 GiB RAM. Every launch used `-cpu host,nx=off`. QMP read back
`nx=false`, `pae=true`, and `sse2=true` on both CPUs in all three launches.

The 64 GiB QCOW2 was newly created, with no backing file. Before installation,
`qemu-img map` showed its entire virtual address space as zero and without data.
No previous installation was cloned.

| Run | ISO attached | Desktop reached | Main loader NX | Effective DEP policy |
| --- | --- | --- | --- | ---: |
| Fresh installation, including OOBE | Yes | Yes | AlwaysOff | 0 |
| First additional disk boot | No | Yes | AlwaysOff | 0 |
| Second additional disk boot | No | Yes | AlwaysOff | 0 |

No manual BCD writes were applied inside this guest. In each run, the automatic
SYSTEM capture confirmed `bootmenupolicy Legacy`, `bootlog Yes`, an existing
`C:\Windows\ntbtlog.txt`, and WMI hardware DEP unavailable with policy 0
(`AlwaysOff`). The guest was fully shut down with `shutdown /s /t 0` between
runs. The final WMI `LastBootUpTime` readings were distinct:

```text
Installation: 20261129132200.500000-240
Disk boot 1:  20261129132951.500000-240
Disk boot 2:  20261129133322.500000-240
```

All three QEMU processes exited with code 0. A check of the recorded evidence
asserted the initially empty standalone disk, matching ISO hashes, NX hidden
from the first launch, both subsequent boots without the ISO, the BCD/DEP
values, desktop captures, distinct kernel boot times and successful shutdowns.

An earlier controlled comparison of two overlays of the same patched disk
reproduced `MEMORY_MANAGEMENT` with explicit loader `nx OptIn` and inherited
`AlwaysOff`. With NX available, WMI still reported policy 2 (`OptIn`). Changing
only the main loader's NX value to `AlwaysOff` allowed two boots with NX hidden.
The subsequent fresh installation above validates that the corrected profile
also propagates automatically through the rebuilt media and Setup.

## Scope

This validates normal BIOS installation/boot of Windows 10 Pro x86 with NX
hidden in KVM. It does not validate physical legacy CPUs, UEFI boot, WinRE boot,
or Windows 8/8.1/11. Static inspection of EFI entries and servicing WinRE do not
constitute boot tests of those paths. The host BCD was not modified.
