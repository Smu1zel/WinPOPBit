# WinPOPBit (formerly POP4.2)
> [!IMPORTANT]
> This is the only official repository I distribute official WinPOPBit binaries on. If you see a link to a Dropbox or otherwise, these are unofficial, [likely malicious files](https://www.virustotal.com/gui/file/de16f806b34b5dc8725b208b1aa642458cda34b611f916554672671b8f6a6856/detection) made to impersonate me. Do **not** run these—I do not endorse them! 

This is an experimental patcher that patches various Windows versions to boot on unsupported hardware.

It started as a patcher that allowed CPUs *with* POPCNT, but *without* SSE4.2 (such as the AMD Phenom and K10 lines of CPUs) to boot Windows 11 24H2 and beyond. The project now also supports patching Windows 10's NX bit requirement as well, allowing users to install the latest version of Windows 10 on systems as old as the year 2000.

## What? Windows 11 needs that. This is impossible!
Yes and no. While Windows 11 checks for *both* POPCNT and SSE4.2, it does not actually need SSE4.2 for 99% of its files, with only a few exceptions that can be worked around (read on). To enforce this, Microsoft uses the undocumented `RtlDetectProcessorFeatures` function and checks for requirements by reading data from `.rdata`. In kernel 26100.7171, this is at offset `00000001400088C0` and has the bytes `01 00 00 00 00 00 00 00 00 00 10 00 02 00 00 00 0D 00 00 00` in IDA. To defeat this, we simply flip that `0D` to a `0C`, telling Windows to effectively skip the check and continue booting.

## I thought Windows 10 needed NX?
It *technically* does and hardcodes it plentifully, but due to how NX works, there is no reason Microsoft could not have made it optional. NX bit (bit 63) is essentially a "never execute this in memory" flag designed to avoid executing data as executable code in memory. It is not an instruction like POPCNT and others are.

While it is an instrumental part of modern system security (see TwilightHack for the Nintendo Wii for what happens *without* it), using it on systems without it is considered invalid, as the original PAE specification marked bit 63 as "reserved".
Due to this, getting Windows 10 to work required manually patching every call site that hardcoded it (winload, ntoskrnl, hal/halmacpi), since simply patching the requirement check and using `nx AlwaysOff` was far from enough.

While this sounds virtually impossible on the surface, the amount of WRMSRs and bit 63 writes become much more centralized once you realize that **only** ring 0 on x86 systems can utilize it, meaning the entirety of userspace (smss, ntdll, everything users run) will just work once all the low-level code is patched. Indeed, once Windows 10 booted—everything just worked.

## Prerequisites
- Windows 7 or newer
- If running from source, Python 3.11+ with `pefile` and `capstone`:
  ```bash
  pip install pefile capstone
  ```
- Windows ADK (Deployment Tools) for `oscdimg.exe`. It will be automatically downloaded if missing.
- [wimlib](https://wimlib.net) (`wimlib-imagex.exe`) for WIM image editing. It will be automatically downloaded to `tools\wimlib` if missing.
- [7-Zip](https://www.7-zip.org) (`7z.exe`) for extracting the source ISO. An installed copy is used if present; otherwise it will be automatically downloaded to `tools\7zip`.
- _(If patching Windows 11 and lack SSE4.1)_ A copy of `WindowsCodecs.dll` (64-bit) and `msxml6.dll` (both 64-bit and 32-bit) extracted from Windows 11 23H2 placed into the `blobs/` directory (see *"Why do I need DLLs?"* below). The 32-bit WOW64 variant of msxml6.dll must be renamed to "msxml6_wow64.dll".

## Usage

### 1. Build a Full Patched ISO (Recommended)
> [!IMPORTANT]
> Substitute `python winpopbit.py` with `winpopbit.exe` if running from a release build.

You can build a bootable dual-boot (UEFI + BIOS) patched ISO from your original Windows 11 ISO with a single command:
```bash
python winpopbit.py build -i Win11_24H2_English_x64.iso -o Win11_Patched.iso --clean --index <index_number>
```
For patching Windows 10 / 8.1 / 8 x86 (NX bypass), select the `win10_nx` profile:
```bash
python winpopbit.py build -p win10_nx -i Windows10.iso -o Win10_Patched.iso --clean --index <index_number>
```
For VIA U3xxx CPUs (which have SSE4.1 and require no replacement DLLs):
```bash
python winpopbit.py build -p win11_via_u3xxx -i Win11_24H2_English_x64.iso -o Win11_VIA.iso --clean --index <index_number>
```
> [!NOTE]
> This command will automatically request Administrator elevation to manage WIM mounts and offline registry hives.

### 2. Standalone Binary Patching
If you only need to patch individual binaries directly (e.g. for testing or Windows PE):
* **Patch the NT Kernel (`ntoskrnl.exe`):**
  ```bash
  python winpopbit.py patch kernel_sse42 -i path\to\ntoskrnl.exe -o path\to\ntoskrnl_patched.exe
  ```
* **Patch the Boot Loader (`winload.efi` / `winload.exe`):**
  ```bash
  python winpopbit.py patch winload -i path\to\winload.exe -o path\to\winload_patched.exe
  ```
* **Patch the Provisioning Tool (`provtool.exe`):**
  ```bash
  python winpopbit.py patch provtool_exit -i path\to\provtool.exe -o path\to\provtool_patched.exe
  ```
For the NX patches:
* **Patch the NT Kernel (`ntoskrnl.exe`):**
  ```bash
  python winpopbit.py patch kernel_nx -i path\to\ntoskrnl.exe -o path\to\ntoskrnl_patched.exe
  ```
* **Patch the Boot Loader (`winload.efi` / `winload.exe`):**
  ```bash
  python winpopbit.py patch winload_nx -i path\to\winload.exe -o path\to\winload_patched.exe
  ```
* **Patch the HAL (`hal.dll` / `halmacpi.dll`):**
  ```bash
  python winpopbit.py patch hal_nx -i path\to\hal.dll -o path\to\hal_patched.dll
  ```
* **Legacy CPUs without CMPXCHG16B / LAHF / PREFETCHW (e.g. Pentium 4 Prescott, early Socket 754 Athlon 64):**
  ```bash
  python winpopbit.py patch kernel_cx16 -i path\to\ntoskrnl.exe -o path\to\ntoskrnl_patched.exe
  python winpopbit.py patch winload -i path\to\winload.efi -o path\to\winload_patched.exe
  ```
  `kernel_cx16` clears the CMPXCHG16B/LAHF requirement records, NOPs the relevant
  KiSetFeatureBits gates, installs the emulation shim, and includes the
  PREFETCHW/legacy-feature patches.  The `winload` patch neutralises PREFETCHW
  by default.  A matching public PDB is downloaded automatically for the
  symbol-derived offsets, and Capstone is required for instruction-boundary
  verification and gate discovery.

  For **Windows 11 24H2..26H2** (and 27H2 with `-O enable_27h2=true`) on these
  older CPUs (where POPCNT emulation and
  the 24H2 stack are also needed), use the legacy compatibility bundle instead
  of `kernel_cx16`:
  ```bash
  python winpopbit.py patch kernel_legacy_24h2 -i path\to\ntoskrnl.exe -o path\to\ntoskrnl_patched.exe -O timer=8254
  ```
  It installs the dynamic POPCNT thunks, the 24H2 generic #UD handler, the CX16
  shim, clears the CX16/SSE4.2/LAHF requirement bits, and applies the optional
  timer mode (`hpet`, `apic`, `apic-nohlt`, `8254`, or `none`).  Do not combine
  `kernel_legacy_24h2` with `kernel_cx16`: they are alternative paths.
  On 27H2 also add `ssse3,sse4.1` to `-O missing=...` (for example
  `-O missing=cx16,lahf,popcnt,ssse3,sse4.1`) to build the dynamic Ring 0
  SSSE3/SSE4.1 stubs and #UD extension.
  The standalone 24H2 timer workarounds (including PC/AT 8254 PIT restoration)
  are also available as `kernel_timer` (defaults to `timer=8254`):
  ```bash
  python winpopbit.py patch kernel_timer -i path\to\ntoskrnl.exe -o path\to\ntoskrnl_patched.exe
  ```
  The old 27H2 build-29712 SSSE3/SSE4.1 static stubs are still available as
  the build-specific `kernel_ssse3_sse41_27h2` fallback patch; apply it only
  to that exact ntoskrnl build.  The dynamic path above is the tested one.
> [!NOTE]
> If `-o` is omitted, the input binary will be modified and overwritten in-place.

### 3. Legacy C Patcher
> [!IMPORTANT]
> This patcher is deprecated and completely lacks support for the new NX patches. You probably want to use the Python script instead for PE.

This can be found in the `patcher_legacy` folder of this repository. It's a standard Win32 app that should execute
on basically anything that can run a Win32 executable.

---

## Why do I need DLLs?
> [!IMPORTANT]
> The **one** exception to this requirement is some VIA U3xxx CPUs, since they have SSE4.1. For these, use the `win11_via_u3xxx` profile (`-p win11_via_u3xxx`).

For some reason, Microsoft compiled `WindowsCodecs.dll` and `msxml6.dll` with SSE4.1 instructions (`PMOVSXBW` and `PMOVZXBW`). If you do not replace `WindowsCodecs.dll`, Windows Setup will crash and restart when attempting to execute it.
Even if you deploy the WIM manually, Windows will later enter Automatic Recovery as it tries to execute setup.exe again to finish installing.
Likewise, skipping `msxml6.dll` will cause Windows to appear to install, but later fail to register *any* AppX package, resulting in "Why did my PC restart?" and a very broken install that can't even start explorer.
For these reasons, replacing these files with their 23H2 versions in `blobs/` is required.

## Declarative Patches (`.popf`) & Device-Tree Profiles (`.profile`)
WinPOPBit defines every binary patch in self-documenting, C99-portable `.popf` files under [`patches/`](patches/) (with code caves compiled from commented GNU assembly in [`patches/asm/`](patches/asm/) and verified via `python scripts/popf_asm.py --check`), and composes ISO builds using device-tree `.profile` files under [`profiles/`](profiles/):

- **Profile inheritance (`extends`):** `profiles/win11_sse42.profile` and `profiles/win11_via_u3xxx.profile` both extend `profiles/_base_win11.profile` and override only what differs.
- **Offline registry & BCD:** Offline registry tweaks (such as disabling ReFS auto-load in WinPE) and `bcdedit` commands live declaratively inside each `.profile` file.
- **Full Documentation:**
  - [`.popf` & `.profile` Format Specification](docs/POPF_SPEC.md)
  - [Auto-Generated Patch & Profile Reference](docs/PATCHES.md)

---

## Known issues
- AGP GPUs will not work by default. See [this post](https://github.com/Smu1zel/WinPOPBit/discussions/23#discussioncomment-19227008) on the drivers Discussion thread for a solution.
- For NX patching, you have to manually set `nx AlwaysOff` to avoid a MEMORY_MANAGEMENT bluescreen on Northwood and Willamette, and `nointegritychecks Yes` to fix booting after install.
- If HPET is unavailable (many nForce boards), Windows 11 will hang. If you absolutely cannot enable HPET in your BIOS, set `pcat_clk_removal_workaround = true` in your `.profile` (or extend `win11_sse42.profile`).
- Intel Core 2 CPUs are not currently supported on Windows 11. These lack POPCNT, which *is* used heavily.
- This whole thing is experimental. Please file any bugs or quirks you find in the Issues tab.

## Screenshots

![Screenshot_AMD](images/Screenshot_AMD.png)

Works on a AMD Athlon II!

![Screenshot_VIA](images/Screenshot_VIA.png)

Works on a VIA Nano CPU!

![Screenshot_NX](images/Screenshot_NX.png)

Works on an Intel Pentium 4 Northwood from 2002!

## Walkthrough
You can review [Patching and Installing Windows 11 26H2 Walkthrough](GUIDE_WIN11.md) for guidance on how to practically patch and install Windows 11 on an unsupported system.

## Credits
- [Smu1zel](https://github.com/Smu1zel), project founder and lead.
- [Bob Pony](https://www.youtube.com/channel/UCAZzz2Dd9Xh6vTjNcxhqPZw), for testing, collaboration, and additional patches.
- [Omores](https://www.youtube.com/watch?v=vs4bqCEnvUA), for his instrumental AGP driver base.
- [Inteneich](https://github.com/inteneich) & [Jasmin Sehic](https://github.com/jasminsehic), for exceptional documentation improvements.
- [RubberWarrior1999](https://github.com/RubberWarrior1999), for important fixes and code review.
- Bochs, for their accurate x86 MMU/CPUID emulation.
- QEMU, for making a great emulator and debugger.
- Google, for making Gemini, a great model that helped me figure this out.
- IDA, for their invaluable disassembler.
- Microsoft, for the Windows operating system.

## Third-Party Licenses & Notices
- **pefile**: Licensed under the MIT License (c) 2004-2024 Ero Carrera. See [LICENSE.PEFILE](LICENSE.PEFILE) for details.
- **Capstone**: Copyright (c) 2013, Nguyen Anh Quynh and contributors. Licensed under the BSD 3-Clause License; used for x86-64 instruction-boundary verification.
- **Windows Binaries**: Any Windows binary files placed in `blobs\`, or downloaded from the Windows ADK, remain the property and copyright of Microsoft Corporation.
- This project performs unofficial modifications not supported—nor endorsed—by Microsoft Corporation.

## License
This project is licensed under the MIT License—see the [LICENSE](LICENSE) file for details.
