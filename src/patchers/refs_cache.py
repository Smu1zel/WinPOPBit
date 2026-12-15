import os
import re
from . import register_patcher
from .pe import fix_pe_checksum


def patch_refs_cache_bytes(data: bytearray, force_default_cache_line: bool = True) -> tuple:
    """
    Applies the Banias / CPUID MaxBasicLeaf < 4 cache-line fallback patch to 32-bit x86
    refs.sys (Windows 10 1803 - 22H2):

    In ntoskrnl.exe, KiSetCacheInformationIntel only populates Prcb->Cache descriptors
    when CPUID.00h:EAX >= 4 (Deterministic Cache Parameters). On older Intel CPUs such
    as Pentium M Banias (CPUID.00h:EAX == 2), Prcb->CacheCount remains 0.

    When refs.sys loads during boot, its initialization invokes a helper that queries
    KeQueryLogicalProcessorRelationship(RelationCache). Receiving 0 cache entries causes
    refs.sys initialization to fail with STATUS_UNSUCCESSFUL (0xC0000001) and jump to
    RefsUnload, which calls ExDeleteResourceLite on an uninitialized ERESOURCE -> BSOD
    IRQL_NOT_LESS_OR_EQUAL (CR2=0x00000004).

    Right after that call site, refs.sys already contains a built-in default fallback
    that initializes cacheLineShift = 6 and cacheLineSize = 64 (0x40), which matches
    Pentium M Banias's physical 64-byte cache lines:
      mov eax, [g_QueryCacheLineFn]  ; A1 xx xx xx xx
      test eax, eax                  ; 85 C0
      je default_64                  ; 74 06  -> patch to EB 06 (jmp default_64)
      call eax                       ; FF D0
      mov ebx, eax                   ; 8B D8
      jmp after_default              ; EB 14
      default_64:
      mov [g_CacheLineShift], 6      ; C7 05 xx xx xx xx 06 00 00 00
      mov [g_CacheLineSize], 0x40    ; C7 05 xx xx xx xx 40 00 00 00
    """
    report = {
        "refs_cache_patched": False,
        "refs_cache_already_patched": False,
    }

    if force_default_cache_line:
        # Variant 1 (Windows 10 1803 - 22H2):
        #   mov eax, [g_QueryCacheLineFn]; test eax, eax; je +6; call eax; mov ebx, eax; jmp +0x14;
        #   mov [g_CacheLineShift], 6; mov [g_CacheLineSize], 0x40
        # Variant 2 (Windows 10/11 Cobalt 21390 / 22000):
        #   mov eax, [g_QueryCacheLineFn]; test eax, eax; je +0x13; call eax; mov esi, eax;
        #   test esi, esi; jns +0x1F; call RefsCleanup; mov eax, esi; pop edi; pop esi; pop ecx; ret;
        #   mov [g_CacheLineShift], 6; mov [g_CacheLineSize], 0x40
        variants = [
            (
                re.compile(
                    rb"\xA1.{4}\x85\xC0(\x74\x06)\xFF\xD0\x8B\xD8\xEB\x14"
                    rb"\xC7\x05.{4}\x06\x00\x00\x00\xC7\x05.{4}\x40\x00\x00\x00",
                    re.DOTALL,
                ),
                re.compile(
                    rb"\xA1.{4}\x85\xC0\xEB\x06\xFF\xD0\x8B\xD8\xEB\x14"
                    rb"\xC7\x05.{4}\x06\x00\x00\x00\xC7\x05.{4}\x40\x00\x00\x00",
                    re.DOTALL,
                ),
                "74 06 -> EB 06",
            ),
            (
                re.compile(
                    rb"\xA1.{4}\x85\xC0(\x74\x13)\xFF\xD0\x8B\xF0\x85\xF6\x79\x1F\xE8.{4}\x8B\xC6\x5F\x5E\x59\xC3"
                    rb"\xC7\x05.{4}\x06\x00\x00\x00\xC7\x05.{4}\x40\x00\x00\x00",
                    re.DOTALL,
                ),
                re.compile(
                    rb"\xA1.{4}\x85\xC0\xEB\x13\xFF\xD0\x8B\xF0\x85\xF6\x79\x1F\xE8.{4}\x8B\xC6\x5F\x5E\x59\xC3"
                    rb"\xC7\x05.{4}\x06\x00\x00\x00\xC7\x05.{4}\x40\x00\x00\x00",
                    re.DOTALL,
                ),
                "74 13 -> EB 13",
            ),
        ]

        matched = False
        for pat_orig, pat_done, desc in variants:
            matches = list(pat_orig.finditer(data))
            if len(matches) == 1:
                off = matches[0].start(1)
                data[off] = 0xEB
                report["refs_cache_patched"] = True
                matched = True
                print(
                    f"[+] Patched refs.sys cache-line query fallback at offset 0x{off:X} ({desc}, default 64-byte cache line)."
                )
                break
            elif len(matches) > 1:
                offsets = ", ".join(f"0x{m.start(1):X}" for m in matches)
                print(
                    f"[-] Warning: Multiple refs.sys cache-line fallback candidates found ({offsets}); skipping."
                )
                matched = True
                break
            elif pat_done.search(data):
                report["refs_cache_already_patched"] = True
                matched = True
                print(
                    f"[*] Notice: refs.sys cache-line query fallback is already patched ({desc})."
                )
                break

        if not matched:
            print(
                "[*] Notice: refs.sys RelationCache query pattern not present in this build (Windows 8.0 - 10 1709)."
            )

    return data, report


@register_patcher("refs_cache")
def patch_refs_cache_file(
    input_path: str,
    output_path: str = None,
    force_default_cache_line: bool = True,
    **kwargs,
) -> bool:
    """
    Registered patch routine for ReFS Driver ('refs_cache').
    Forces the built-in 64-byte cache-line fallback in refs.sys so CPUs with
    CPUID.00h:EAX < 4 (such as Pentium M Banias) do not BSOD in ExDeleteResourceLite.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: refs.sys file not found: {input_path}")
        return False

    if output_path is None:
        output_path = input_path

    print(f"[*] Reading refs.sys binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, _report = patch_refs_cache_bytes(
        data, force_default_cache_line=force_default_cache_line
    )

    with open(output_path, "wb") as f:
        f.write(modified_data)

    print(f"[+] Written patched binary to: {output_path}")
    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
