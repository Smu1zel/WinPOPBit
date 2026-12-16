import os
import re
import struct
import pefile
from . import register_patcher
from .pe import fix_pe_checksum

_MACHINE_I386 = 0x014C


def _find_import_iat_va(pe: pefile.PE, func_name: bytes):
    """Returns the IAT virtual address of an imported function, or None."""
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        if not hasattr(pe, attr):
            continue
        for entry in getattr(pe, attr):
            for imp in entry.imports:
                if imp.name == func_name:
                    return imp.address
    return None


def _find_x86_string_xrefs(pe: pefile.PE, raw_bytes: bytes, text: str, utf16: bool = True):
    """Returns sorted list of file offsets in executable sections referencing `text`."""
    pat = (text.encode("utf-16le") + b"\x00\x00") if utf16 else (text.encode("ascii") + b"\x00")
    base = pe.OPTIONAL_HEADER.ImageBase
    target_vas = []
    pos = 0
    while True:
        idx = raw_bytes.find(pat, pos)
        if idx < 0:
            break
        try:
            target_vas.append(base + pe.get_rva_from_offset(idx))
        except Exception:
            pass
        pos = idx + 1

    if not target_vas:
        return []

    hits = []
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        sec_off = sec.PointerToRawData
        sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
        buf = raw_bytes[sec_off : sec_off + sec_sz]
        for va in target_vas:
            va_bytes = struct.pack("<I", va)
            p = 0
            while True:
                j = buf.find(va_bytes, p)
                if j < 0:
                    break
                hits.append(sec_off + j)
                p = j + 4
    return sorted(set(hits))


def _find_x86_func_bounds(raw_bytes: bytes, inside_off: int, max_back: int = 0x500, max_fwd: int = 0x600):
    """Finds (start_off, end_off) of an MSVC x86 function containing `inside_off`."""
    start = inside_off
    floor = max(2, inside_off - max_back)
    found_start = False
    while start > floor:
        if raw_bytes[start - 2 : start] in (b"\xCC\xCC", b"\x90\x90") and raw_bytes[start : start + 2] == b"\x8B\xFF":
            found_start = True
            break
        start -= 1
    if not found_start:
        start = max(0, inside_off - 0x40)

    end = max(inside_off + 8, start + 0x20)
    ceil = min(len(raw_bytes) - 2, start + max_fwd)
    while end < ceil:
        if raw_bytes[end : end + 2] == b"\xCC\xCC" and raw_bytes[end - 1] in (0xC3, 0x00, 0xCC):
            break
        end += 1
    return start, end


# =============================================================================
# 1. Windows 8.0 / 8.1 x86 sources/wica.dll hardware requirement bypass
# =============================================================================

def patch_win8_wica_bytes(
    data: bytearray,
    bypass_display: bool = True,
) -> tuple:
    """
    Bypasses all hardware compatibility blocks in Windows 8.0 and Windows 8.1
    32-bit x86 `sources\\wica.dll` (Windows Installation Compatibility Advisor,
    used during in-place upgrades from Windows XP / Vista / 7 / 8.0):

      - Windows 8.0 x86:
          * SSESupportItem::DetermineCompatibilityStatus (SSE2 via IsProcessorFeaturePresent(0x0A))
          * HardwareItem::DetermineCompatibilityStatus   (RAM & CPU speed HardBlocks)

      - Windows 8.1 x86:
          * NXSupportItem::DetermineCompatibilityStatus          (NX + skips NxDriver)
          * SSESupportItem::DetermineCompatibilityStatus         (SSE2)
          * CompareExchange128Item::DetermineCompatibilityStatus (CMPXCHG16B)
          * LahfSahfItem::DetermineCompatibilityStatus           (LAHF/SAHF)
          * PrefetchWItem::DetermineCompatibilityStatus          (PrefetchW)
          * HardwareItem::DetermineCompatibilityStatus           (RAM)
          * ProcessorItem::DetermineCompatibilityStatus          (CPU speed / PAE)
          * DisplayItem::DetermineCompatibilityStatus            (1024x768 screen resolution, optional)
    """
    report = {"results": [], "patched_count": 0, "already_patched_count": 0}
    raw_bytes = bytes(data)
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != _MACHINE_I386:
            print(
                f"  [*] Notice: win8_wica targets 32-bit x86 Windows 8/8.1 wica.dll "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        ipfp_va = _find_import_iat_va(pe, b"IsProcessorFeaturePresent")

        # Detect Windows 8.1 vs Windows 8.0 wica.dll
        is_win81 = b"WICA::NXSupportItem::DetermineCompatibilityStatus\x00" in raw_bytes

        if is_win81:
            # --- Windows 8.1 x86 wica.dll ---
            # 1) IsProcessorFeaturePresent-based checks: SSE2 (0x0A) & CompareExchange128 (0x0E)
            if ipfp_va:
                iat_bytes = struct.pack("<I", ipfp_va)
                for feat_id, label in ((0x0A, "SSESupportItem(SSE2)"), (0x0E, "CompareExchange128Item")):
                    pat_orig = (
                        bytes([0x6A, feat_id])
                        + rb".{0,4}\xFF\x15"
                        + re.escape(iat_bytes)
                        + rb"\x85\xC0\x75\x09\xC7\x46\x20(\x03)\x00\x00\x00"
                    )
                    pat_done = (
                        bytes([0x6A, feat_id])
                        + rb".{0,4}\xFF\x15"
                        + re.escape(iat_bytes)
                        + rb"\x85\xC0\x75\x09\xC7\x46\x20\x00\x00\x00\x00"
                    )
                    m = re.search(pat_orig, raw_bytes, re.DOTALL)
                    if m:
                        data[m.start(1)] = 0x00
                        report["results"].append((label, "patched"))
                        print(f"  [+] Patched wica.dll {label} HardBlock -> NoBlock at offset 0x{m.start(1):X}.")
                    elif re.search(pat_done, raw_bytes, re.DOTALL):
                        report["results"].append((label, "already_patched"))
                    else:
                        print(f"  [-] Warning: Could not locate wica.dll {label}.")

            # 2) String-anchored DetermineCompatibilityStatus classes (HardBlock = 3 -> NoBlock = 0)
            cls_list = [
                ("NXSupportItem", True),
                ("LahfSahfItem", True),
                ("PrefetchWItem", True),
                ("HardwareItem", True),
                ("ProcessorItem", True),
            ]
            if bypass_display:
                cls_list.append(("DisplayItem", False))

            hb_orig_re = re.compile(rb"\xC7([\x40-\x47])\x20\x03\x00\x00\x00")
            hb_done_re = re.compile(rb"\xC7[\x40-\x47]\x20\x00\x00\x00\x00")

            for cls_name, required in cls_list:
                sym = f"WICA::{cls_name}::DetermineCompatibilityStatus"
                xrefs = _find_x86_string_xrefs(pe, raw_bytes, sym, utf16=False)
                if not xrefs:
                    if required:
                        print(f"  [-] Warning: wica.dll target '{cls_name}' not found.")
                    continue
                fn_start, fn_end = _find_x86_func_bounds(raw_bytes, xrefs[0])
                fn_slice = raw_bytes[fn_start:fn_end]
                patched_here = 0

                # For NXSupportItem, also force skipping NxDriver fallback (`85 C0 0F 89` -> `33 C0 0F 89`)
                if cls_name == "NXSupportItem":
                    nx_pat = re.compile(
                        rb"(\xC7\x46\x20)(\x03)(\x00\x00\x00\xEB\x03\x89\x5E\x20)(\x85\xC0)(\x0F\x89)"
                    )
                    nx_done = re.compile(
                        rb"\xC7\x46\x20\x00\x00\x00\x00\xEB\x03\x89\x5E\x20\x33\xC0\x0F\x89"
                    )
                    mnx = nx_pat.search(fn_slice)
                    if mnx:
                        data[fn_start + mnx.start(2)] = 0x00
                        data[fn_start + mnx.start(4) : fn_start + mnx.end(4)] = b"\x33\xC0"
                        report["results"].append(("NXSupportItem", "patched"))
                        print(
                            f"  [+] Patched wica.dll NXSupportItem (HardBlock -> NoBlock & skip NxDriver) "
                            f"at offset 0x{fn_start + mnx.start(2):X}."
                        )
                        continue
                    elif nx_done.search(fn_slice):
                        report["results"].append(("NXSupportItem", "already_patched"))
                        continue

                for m in hb_orig_re.finditer(fn_slice):
                    imm_off = fn_start + m.start() + 3
                    data[imm_off] = 0x00
                    patched_here += 1

                if patched_here:
                    report["results"].append((cls_name, "patched"))
                    print(
                        f"  [+] Patched wica.dll {cls_name} ({patched_here} HardBlock -> NoBlock) "
                        f"in function 0x{fn_start:X}..0x{fn_end:X}."
                    )
                elif hb_done_re.search(fn_slice):
                    report["results"].append((cls_name, "already_patched"))
                elif required:
                    print(f"  [-] Warning: No HardBlock site found in wica.dll {cls_name}.")

        else:
            # --- Windows 8.0 x86 wica.dll ---
            # 1) SSESupportItem::DetermineCompatibilityStatus (IsProcessorFeaturePresent(0x0A))
            if ipfp_va:
                iat_bytes = struct.pack("<I", ipfp_va)
                pat_sse = (
                    rb"\x6A\x0A\x8B\xF1\xFF\x15"
                    + re.escape(iat_bytes)
                    + rb"\x85\xC0(\x75\x0B)\x6A\x03\x58\x89\x46\x14\x89\x46\x1C"
                )
                pat_sse_done = (
                    rb"\x6A\x0A\x8B\xF1\xFF\x15"
                    + re.escape(iat_bytes)
                    + rb"\x85\xC0\xEB\x0B\x6A\x03\x58\x89\x46\x14\x89\x46\x1C"
                )
                ms = re.search(pat_sse, raw_bytes, re.DOTALL)
                if ms:
                    data[ms.start(1)] = 0xEB
                    report["results"].append(("SSESupportItem(SSE2)", "patched"))
                    print(
                        f"  [+] Patched Win8.0 wica.dll SSESupportItem(SSE2) at offset 0x{ms.start(1):X} (75 0B -> EB 0B)."
                    )
                elif re.search(pat_sse_done, raw_bytes, re.DOTALL):
                    report["results"].append(("SSESupportItem(SSE2)", "already_patched"))
                else:
                    print("  [-] Warning: Could not locate Win8.0 wica.dll SSESupportItem.")

            # 2) HardwareItem::DetermineCompatibilityStatus (RAM & CPU speed HardBlocks)
            xrefs = _find_x86_string_xrefs(
                pe, raw_bytes, "WICA::HardwareItem::DetermineCompatibilityStatus", utf16=False
            )
            if xrefs:
                fn_start, fn_end = _find_x86_func_bounds(raw_bytes, xrefs[0])
                fn_slice = raw_bytes[fn_start:fn_end]
                patched_here = 0

                # Pattern A: 6A 03 58 89 46 14 89 46 1C (push 3; pop eax; mov [esi+14], eax; mov [esi+1c], eax)
                for m in re.finditer(rb"\x6A\x03\x58\x89\x46\x14\x89\x46\x1C", fn_slice):
                    data[fn_start + m.start() + 1] = 0x00
                    patched_here += 1

                # Pattern B: C7 46 1C 03 00 00 00 (mov dword ptr [esi+0x1C], 3)
                for m in re.finditer(rb"\xC7\x46\x1C\x03\x00\x00\x00", fn_slice):
                    data[fn_start + m.start() + 3] = 0x00
                    patched_here += 1

                if patched_here:
                    report["results"].append(("HardwareItem", "patched"))
                    print(
                        f"  [+] Patched Win8.0 wica.dll HardwareItem ({patched_here} HardBlock -> NoBlock) "
                        f"in function 0x{fn_start:X}..0x{fn_end:X}."
                    )
                elif (
                    b"\x6A\x00\x58\x89\x46\x14\x89\x46\x1C" in fn_slice
                    or b"\xC7\x46\x1C\x00\x00\x00\x00" in fn_slice
                ):
                    report["results"].append(("HardwareItem", "already_patched"))
                else:
                    print("  [-] Warning: No HardBlock sites found in Win8.0 wica.dll HardwareItem.")
            else:
                print("  [-] Warning: Win8.0 wica.dll HardwareItem::DetermineCompatibilityStatus not found.")
    finally:
        pe.close()

    for _, st in report["results"]:
        if st == "patched":
            report["patched_count"] += 1
        elif st == "already_patched":
            report["already_patched_count"] += 1
    return data, report


# =============================================================================
# 2. Windows 8.0 / 8.1 x86 sources/winsetup.dll RAM requirement bypass
# =============================================================================

# In CheckStagingMemoryRequirements (both Win8.0 x86 and Win8.1 x86):
#   3B 5D xx           cmp ebx, [ebp-xx]       ; high dword of required RAM
#   72 0B              jb  .insufficient       ; -> 90 90
#   77 04              ja  .sufficient
#   3B F1              cmp esi, ecx            ; low dword of required RAM
#   72 05              jb  .insufficient       ; -> 90 90
#   33 C0 40 EB 02     xor eax, eax; inc eax; jmp +2
#   33 C0              xor eax, eax
_WIN8_RAM_CHECK_ORIG = re.compile(
    rb"(\x3B\x5D.)(\x72\x0B)(\x77\x04\x3B\xF1)(\x72\x05)(\x33\xC0\x40\xEB\x02\x33\xC0)",
    re.DOTALL,
)
_WIN8_RAM_CHECK_DONE = re.compile(
    rb"\x3B\x5D.\x90\x90\x77\x04\x3B\xF1\x90\x90\x33\xC0\x40\xEB\x02\x33\xC0",
    re.DOTALL,
)


def patch_win8_winsetup_bytes(data: bytearray, bypass_ram: bool = True) -> tuple:
    """
    Bypasses the minimum staging RAM check (`CheckStagingMemoryRequirements`) in
    Windows 8.0 and Windows 8.1 32-bit x86 `sources\\winsetup.dll` (present in
    both ISO `sources\\` and `boot.wim` Index 2 `\\sources\\`).
    """
    report = {"results": [], "patched_count": 0, "already_patched_count": 0}
    if not bypass_ram:
        return data, report

    raw_bytes = bytes(data)
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != _MACHINE_I386:
            print(
                f"  [*] Notice: win8_winsetup targets 32-bit x86 Windows 8/8.1 winsetup.dll "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        xrefs = _find_x86_string_xrefs(pe, raw_bytes, "CheckStagingMemoryRequirements", utf16=True)
        if not xrefs:
            print("  [*] Notice: CheckStagingMemoryRequirements not found (likely Windows 10 winsetup.dll). Skipping.")
            return data, report

        fn_start, fn_end = _find_x86_func_bounds(raw_bytes, xrefs[0], max_back=0x200, max_fwd=0x500)
        fn_slice = raw_bytes[fn_start:fn_end]
        m = _WIN8_RAM_CHECK_ORIG.search(fn_slice)
        if m:
            off1 = fn_start + m.start(2)
            off2 = fn_start + m.start(4)
            data[off1 : off1 + 2] = b"\x90\x90"
            data[off2 : off2 + 2] = b"\x90\x90"
            report["results"].append(("CheckStagingMemoryRequirements", "patched"))
            print(
                f"  [+] Patched winsetup.dll CheckStagingMemoryRequirements RAM check "
                f"at offsets 0x{off1:X}, 0x{off2:X}."
            )
        elif _WIN8_RAM_CHECK_DONE.search(fn_slice):
            report["results"].append(("CheckStagingMemoryRequirements", "already_patched"))
        else:
            print("  [-] Warning: Could not match RAM comparison inside CheckStagingMemoryRequirements.")
    finally:
        pe.close()

    for _, st in report["results"]:
        if st == "patched":
            report["patched_count"] += 1
        elif st == "already_patched":
            report["already_patched_count"] += 1
    return data, report


# =============================================================================
# File-level registered patch handlers
# =============================================================================

def _run_file_patcher(input_path, output_path, patch_fn, label, allow_skip=False, **kwargs):
    if not os.path.exists(input_path):
        print(f"[-] Error: Input file '{input_path}' not found.")
        return False

    print(f"[*] Analyzing {label}: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    data, report = patch_fn(data, **kwargs)
    patched = report.get("patched_count", 0)
    already = report.get("already_patched_count", 0)

    if patched == 0 and already == 0:
        if allow_skip:
            print(f"[*] Skipping {label} (not applicable to this Windows version).")
            return True
        print(f"[-] Error: No target sites patched in {label} ({input_path}).")
        return False

    if patched > 0:
        with open(output_path, "wb") as f:
            f.write(data)
        fix_pe_checksum(output_path)
        print(f"[+] Successfully patched {label} ({patched} site(s)) -> {output_path}")
    else:
        print(f"[*] {label} is already patched ({already} site(s)); no changes needed.")
        if os.path.abspath(input_path) != os.path.abspath(output_path):
            with open(output_path, "wb") as f:
                f.write(data)

    return True


@register_patcher("win8_wica")
def patch_win8_wica_file(
    input_path: str,
    output_path: str,
    bypass_display: bool = True,
) -> bool:
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win8_wica_bytes,
        "wica.dll",
        bypass_display=bypass_display,
    )


@register_patcher("win8_winsetup")
def patch_win8_winsetup_file(
    input_path: str,
    output_path: str,
    bypass_ram: bool = True,
) -> bool:
    # allow_skip=True so badblobs_win10_nx.xml (shared across Win8, Win8.1, and Win10 x86!)
    # gracefully skips winsetup.dll on Windows 10 x86 builds without failing the build!
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win8_winsetup_bytes,
        "winsetup.dll",
        allow_skip=True,
        bypass_ram=bypass_ram,
    )
