import os
import re
import struct
import pefile
from . import register_patcher
from .pe import fix_pe_checksum

# BCD element type constants
BCD_LIB_DISABLE_INTEGRITY_CHECKS = 0x16000048
BCD_LIB_APPLICATION_PATH = 0x12000002
BCD_OSLOADER_SYSTEM_ROOT = 0x22000002
BCD_OSLOADER_NX_POLICY = 0x25000020
NX_POLICY_ALWAYSOFF = 2

# 4-byte marker embedded at the start of our cave (never executed; jumped over or right before cave)
_CAVE_MAGIC = b"WPBD"


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _strip_reloc_rvas(pe: pefile.PE, data: bytearray, target_rvas: set) -> int:
    """Zeroes (IMAGE_REL_BASED_ABSOLUTE) base relocation entries matching target_rvas."""
    if not target_rvas:
        return 0
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= 5:
        return 0
    reloc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    if not reloc_dir.VirtualAddress or not reloc_dir.Size:
        return 0
    try:
        reloc_off = pe.get_offset_from_rva(reloc_dir.VirtualAddress)
    except Exception:
        return 0

    removed = 0
    pos = reloc_off
    end = reloc_off + reloc_dir.Size
    while pos + 8 <= end and pos + 8 <= len(data):
        page_rva, block_size = struct.unpack_from("<II", data, pos)
        if block_size < 8:
            break
        n_entries = (block_size - 8) // 2
        for i in range(n_entries):
            e_off = pos + 8 + i * 2
            entry = struct.unpack_from("<H", data, e_off)[0]
            r_type = entry >> 12
            r_off = entry & 0x0FFF
            if r_type != 0 and (page_rva + r_off) in target_rvas:
                struct.pack_into("<H", data, e_off, 0)
                removed += 1
        pos += block_size
    return removed


def _bump_section_vsize(sec, data: bytearray, new_vsize: int):
    sec_hdr_off = sec.get_file_offset()
    struct.pack_into("<I", data, sec_hdr_off + 8, new_vsize)


def _find_or_append_exec_cave(pe: pefile.PE, data: bytearray, needed: int) -> tuple:
    """
    Finds a zero/CC-padded executable code cave of at least `needed` bytes
    (16-byte aligned) at the tail of an existing non-discardable executable
    section. If no existing section has enough trailing slack (e.g. Win10
    1607/1809 setupplatform.dll), cleanly appends a 4 KB `.wpop` executable
    section (truncating any trailing Authenticode certificate table first).

    Returns `(sec_or_none, cave_file_off, cave_rva, section_name)`.
    """
    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    IMAGE_SCN_MEM_DISCARDABLE = 0x02000000

    candidates = []
    for sec in pe.sections:
        if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE):
            continue
        if sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE:
            continue
        name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
        prio = 0 if name == ".text" else (1 if name.upper().startswith("PAGE") else 2)
        candidates.append((prio, name, sec))
    candidates.sort(key=lambda x: x[0])

    for _prio, name, sec in candidates:
        raw_end = sec.PointerToRawData + sec.SizeOfRawData
        v_end = sec.PointerToRawData + sec.Misc_VirtualSize
        if raw_end > len(data) or v_end > raw_end:
            continue
        start = _align_up(v_end, 16)
        if start + needed <= raw_end:
            pad = data[start : start + needed]
            if all(b in (0x00, 0xCC, 0x90) for b in pad):
                cave_rva = sec.VirtualAddress + (start - sec.PointerToRawData)
                return (sec, start, cave_rva, name)

    # No existing section has enough slack: append a 4 KB executable `.wpop` section.
    last_sec = pe.sections[-1]
    new_sec_hdr_off = last_sec.get_file_offset() + 40
    if new_sec_hdr_off + 40 > pe.OPTIONAL_HEADER.SizeOfHeaders:
        return None

    file_align = pe.OPTIONAL_HEADER.FileAlignment or 0x200
    sec_align = pe.OPTIONAL_HEADER.SectionAlignment or 0x1000

    raw_data_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    # If a trailing Authenticode certificate table sits at the end of the file,
    # strip it cleanly so the appended section lies at raw_data_end without overlap.
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if sec_dir.VirtualAddress and sec_dir.Size:
            sec_dir_off = sec_dir.get_file_offset()
            struct.pack_into("<II", data, sec_dir_off, 0, 0)
            if sec_dir.VirtualAddress >= raw_data_end and len(data) > raw_data_end:
                del data[raw_data_end:]

    new_raw_ptr = _align_up(len(data), file_align)
    if new_raw_ptr > len(data):
        data.extend(b"\x00" * (new_raw_ptr - len(data)))

    new_raw_size = _align_up(max(needed, 0x200), file_align)
    new_vsize = _align_up(needed, 16)
    new_va = _align_up(
        max(s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections),
        sec_align,
    )
    new_size_of_image = _align_up(new_va + new_vsize, sec_align)

    # Append zero-filled raw section data
    data.extend(b"\x00" * new_raw_size)

    # Write 40-byte IMAGE_SECTION_HEADER
    sec_name = b".wpop\x00\x00\x00"
    characteristics = 0x60000020  # IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    hdr = struct.pack(
        "<8sIIIIIIHHI",
        sec_name,
        new_vsize,
        new_va,
        new_raw_size,
        new_raw_ptr,
        0,
        0,
        0,
        0,
        characteristics,
    )
    data[new_sec_hdr_off : new_sec_hdr_off + 40] = hdr

    # Increment FILE_HEADER.NumberOfSections and update OPTIONAL_HEADER.SizeOfImage
    num_sec_off = pe.FILE_HEADER.get_file_offset() + 2
    struct.pack_into("<H", data, num_sec_off, pe.FILE_HEADER.NumberOfSections + 1)

    opt_off = pe.OPTIONAL_HEADER.get_file_offset()
    # SizeOfImage is at offset 56 (0x38) in both PE32 and PE32+ Optional Header
    struct.pack_into("<I", data, opt_off + 56, new_size_of_image)

    return (None, new_raw_ptr, new_va, ".wpop")


def _assemble_x86_fastcall_cave(
    cave_rva: int,
    orig_body_rva: int,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> bytes:
    """
    Assembles a position-independent x86 __fastcall hook for setupplatform.dll's
    internal BcdSetElementDataWithFlags(ecx=obj, edx=elem, [esp+4]=flags, [esp+8]=buf, [esp+12]=size).
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    # Magic tag skipped on entry? Keep entry directly at cave_rva so E9 target == cave_rva;
    # store magic tag at the end of the cave (after .call_orig jmp).
    call_orig_fixups = []
    jne_call_orig_fixups = []

    # 1. Intercept NxPolicy (0x25000020) -> force AlwaysOff (2)
    j_chk_os = None
    if patch_nx_policy:
        # cmp edx, 0x25000020; jne .chk_os
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x75")
        j_chk_os = len(code)
        emit(b"\x00")
        # push 0; push 2; mov eax, esp; push 8; push eax; push dword ptr [esp+0x14]
        emit(b"\x6A\x00\x6A\x02\x89\xE0\x6A\x08\x50\xFF\x74\x24\x14")
        # call .call_orig
        emit(b"\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        # add esp, 8; ret 0x0C
        emit(b"\x83\xC4\x08\xC2\x0C\x00")

    # .chk_os:
    chk_os_off = len(code)
    j_do_hook = None
    if patch_nointegritychecks:
        # cmp edx, 0x22000002; je .do_hook
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x74")
        j_do_hook = len(code)
        emit(b"\x00")
        # cmp edx, 0x12000002; jne .call_orig
        emit(b"\x81\xFA" + struct.pack("<I", BCD_LIB_APPLICATION_PATH))
        emit(b"\x75")
        jne_call_orig_fixups.append(len(code))
        emit(b"\x00")
    else:
        # Only patch_nx_policy: trigger on SystemRoot (0x22000002)
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x75")
        jne_call_orig_fixups.append(len(code))
        emit(b"\x00")

    # .do_hook:
    do_hook_off = len(code)
    # push ebx; push esi; push edi; mov ebx, ecx; mov esi, edx
    emit(b"\x53\x56\x57\x89\xCB\x89\xD6")
    # push [esp+0x18] (size); push [esp+0x18] (buf); push [esp+0x18] (flags)
    emit(b"\xFF\x74\x24\x18\xFF\x74\x24\x18\xFF\x74\x24\x18")
    # call .call_orig
    emit(b"\xE8")
    call_orig_fixups.append(len(code))
    emit(b"\x00\x00\x00\x00")
    # mov edi, eax; test edi, edi; js .done
    emit(b"\x89\xC7\x85\xFF\x78")
    j_done1 = len(code)
    emit(b"\x00")

    if patch_nointegritychecks:
        # push 1; mov eax, esp; push 1; push eax; push 0; mov ecx, ebx; mov edx, 0x16000048; call .call_orig; pop eax
        emit(b"\x6A\x01\x89\xE0\x6A\x01\x50\x6A\x00\x89\xD9")
        emit(b"\xBA" + struct.pack("<I", BCD_LIB_DISABLE_INTEGRITY_CHECKS))
        emit(b"\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x58")

    j_done2 = None
    if patch_nx_policy:
        if patch_nointegritychecks:
            # cmp esi, 0x22000002; jne .done
            emit(b"\x81\xFE" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
            emit(b"\x75")
            j_done2 = len(code)
            emit(b"\x00")
        # push 0; push 2; mov eax, esp; push 8; push eax; push 0; mov ecx, ebx; mov edx, 0x25000020; call .call_orig; add esp, 8
        emit(b"\x6A\x00\x6A\x02\x89\xE0\x6A\x08\x50\x6A\x00\x89\xD9")
        emit(b"\xBA" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x83\xC4\x08")

    # .done:
    done_off = len(code)
    # mov eax, edi; pop edi; pop esi; pop ebx; ret 0x0C
    emit(b"\x89\xF8\x5F\x5E\x5B\xC2\x0C\x00")

    # .call_orig:
    call_orig_off = len(code)
    # push ebp; mov ebp, esp; jmp orig_body_rva
    emit(b"\x55\x89\xE5")
    jmp_next_rva = cave_rva + len(code) + 5
    emit(b"\xE9" + struct.pack("<i", orig_body_rva - jmp_next_rva))
    emit(_CAVE_MAGIC)

    # Patch relative branches
    if j_chk_os is not None:
        code[j_chk_os] = (chk_os_off - (j_chk_os + 1)) & 0xFF
    if j_do_hook is not None:
        code[j_do_hook] = (do_hook_off - (j_do_hook + 1)) & 0xFF
    for pos in jne_call_orig_fixups:
        code[pos] = (call_orig_off - (pos + 1)) & 0xFF
    code[j_done1] = (done_off - (j_done1 + 1)) & 0xFF
    if j_done2 is not None:
        code[j_done2] = (done_off - (j_done2 + 1)) & 0xFF
    for pos in call_orig_fixups:
        struct.pack_into("<i", code, pos, call_orig_off - (pos + 4))

    return bytes(code)


def _assemble_x86_win80_ltcg_cave(
    cave_rva: int,
    orig_body_rva: int,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> bytes:
    """
    Assembles a position-independent x86 hook for Windows 8.0's LTCG-compiled
    BcdSetElementDataWithFlags(ecx=buf, edx=size, [esp+4]=obj, [esp+8]=elem, [esp+12]=flags)
    returning with `ret 0x0C` (used in Win8.0 x86 winsetup.dll, install.exe, upglayer.exe).
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    call_orig_fixups = []
    jne_call_orig_fixups = []

    # 1. Intercept NxPolicy (0x25000020) -> force AlwaysOff (2)
    j_chk_os = None
    if patch_nx_policy:
        # cmp dword ptr [esp+8], 0x25000020; jne .chk_os
        emit(b"\x81\x7C\x24\x08" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x75")
        j_chk_os = len(code)
        emit(b"\x00")
        # push 0; push 2; mov ecx, esp; push 8; pop edx
        emit(b"\x6A\x00\x6A\x02\x89\xE1\x6A\x08\x5A")
        # push [esp+0x14] (flags); push [esp+0x14] (elem); push [esp+0x14] (obj)
        emit(b"\xFF\x74\x24\x14\xFF\x74\x24\x14\xFF\x74\x24\x14")
        # call .call_orig
        emit(b"\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        # add esp, 8; ret 0x0C
        emit(b"\x83\xC4\x08\xC2\x0C\x00")

    # .chk_os:
    chk_os_off = len(code)
    j_do_hook = None
    if patch_nointegritychecks:
        # cmp dword ptr [esp+8], 0x22000002; je .do_hook
        emit(b"\x81\x7C\x24\x08" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x74")
        j_do_hook = len(code)
        emit(b"\x00")
        # cmp dword ptr [esp+8], 0x12000002; jne .call_orig
        emit(b"\x81\x7C\x24\x08" + struct.pack("<I", BCD_LIB_APPLICATION_PATH))
        emit(b"\x75")
        jne_call_orig_fixups.append(len(code))
        emit(b"\x00")
    else:
        emit(b"\x81\x7C\x24\x08" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x75")
        jne_call_orig_fixups.append(len(code))
        emit(b"\x00")

    # .do_hook:
    do_hook_off = len(code)
    # push ebx; push esi; push edi
    emit(b"\x53\x56\x57")
    # mov ebx, [esp+0x10] (obj); mov esi, [esp+0x14] (elem)
    emit(b"\x8B\x5C\x24\x10\x8B\x74\x24\x14")
    # push [esp+0x18] (flags); push esi (elem); push ebx (obj)  [ecx=buf, edx=size preserved]
    emit(b"\xFF\x74\x24\x18\x56\x53")
    # call .call_orig
    emit(b"\xE8")
    call_orig_fixups.append(len(code))
    emit(b"\x00\x00\x00\x00")
    # mov edi, eax; test edi, edi; js .done
    emit(b"\x89\xC7\x85\xFF\x78")
    j_done1 = len(code)
    emit(b"\x00")

    if patch_nointegritychecks:
        # push 1; mov ecx, esp; push 1; pop edx; push 0; push 0x16000048; push ebx; call .call_orig; pop eax
        emit(b"\x6A\x01\x89\xE1\x6A\x01\x5A\x6A\x00")
        emit(b"\x68" + struct.pack("<I", BCD_LIB_DISABLE_INTEGRITY_CHECKS))
        emit(b"\x53\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x58")

    j_done2 = None
    if patch_nx_policy:
        if patch_nointegritychecks:
            # cmp esi, 0x22000002; jne .done
            emit(b"\x81\xFE" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
            emit(b"\x75")
            j_done2 = len(code)
            emit(b"\x00")
        # push 0; push 2; mov ecx, esp; push 8; pop edx; push 0; push 0x25000020; push ebx; call .call_orig; add esp, 8
        emit(b"\x6A\x00\x6A\x02\x89\xE1\x6A\x08\x5A\x6A\x00")
        emit(b"\x68" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x53\xE8")
        call_orig_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x83\xC4\x08")

    # .done:
    done_off = len(code)
    # mov eax, edi; pop edi; pop esi; pop ebx; ret 0x0C
    emit(b"\x89\xF8\x5F\x5E\x5B\xC2\x0C\x00")

    # .call_orig:
    call_orig_off = len(code)
    # push ebp; mov ebp, esp; jmp orig_body_rva
    emit(b"\x55\x89\xE5")
    jmp_next_rva = cave_rva + len(code) + 5
    emit(b"\xE9" + struct.pack("<i", orig_body_rva - jmp_next_rva))
    emit(_CAVE_MAGIC)

    if j_chk_os is not None:
        code[j_chk_os] = (chk_os_off - (j_chk_os + 1)) & 0xFF
    if j_do_hook is not None:
        code[j_do_hook] = (do_hook_off - (j_do_hook + 1)) & 0xFF
    for pos in jne_call_orig_fixups:
        code[pos] = (call_orig_off - (pos + 1)) & 0xFF
    code[j_done1] = (done_off - (j_done1 + 1)) & 0xFF
    if j_done2 is not None:
        code[j_done2] = (done_off - (j_done2 + 1)) & 0xFF
    for pos in call_orig_fixups:
        struct.pack_into("<i", code, pos, call_orig_off - (pos + 4))

    return bytes(code)


def _assemble_x86_stdcall_iat_cave(
    cave_rva: int,
    iat_rva: int,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> bytes:
    """
    Assembles a position-independent x86 __stdcall wrapper around delay-imported
    bcd.dll!BcdSetElementData(obj, elem, buf, size) (Windows 10 build 21390+).
    Zero relocations required (uses call $+5; pop eax; jmp [eax + delta]).
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    call_iat_fixups = []
    jne_iat_fixups = []

    # Stack at entry: [esp+0]=retaddr, [esp+4]=obj, [esp+8]=elem, [esp+0x0C]=buf, [esp+0x10]=size
    # mov edx, [esp+8]
    emit(b"\x8B\x54\x24\x08")

    j_chk_os = None
    if patch_nx_policy:
        # cmp edx, 0x25000020; jne .chk_os
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x75")
        j_chk_os = len(code)
        emit(b"\x00")
        # push 0; push 2; mov eax, esp; push 8; push eax; push edx; push [esp+0x18] (obj)
        # Verify obj offset: was [esp+4], +8 (qword) +12 (3 pushes) = [esp+0x18]!
        emit(b"\x6A\x00\x6A\x02\x89\xE0\x6A\x08\x50\x52\xFF\x74\x24\x18")
        emit(b"\xE8")
        call_iat_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        # add esp, 8; ret 0x10
        emit(b"\x83\xC4\x08\xC2\x10\x00")

    # .chk_os:
    chk_os_off = len(code)
    j_do_hook = None
    if patch_nointegritychecks:
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x74")
        j_do_hook = len(code)
        emit(b"\x00")
        emit(b"\x81\xFA" + struct.pack("<I", BCD_LIB_APPLICATION_PATH))
        emit(b"\x75")
        jne_iat_fixups.append(len(code))
        emit(b"\x00")
    else:
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x75")
        jne_iat_fixups.append(len(code))
        emit(b"\x00")

    # .do_hook:
    do_hook_off = len(code)
    # push ebx; push esi; push edi
    # Stack: +0=edi, +4=esi, +8=ebx, +0x0C=retaddr, +0x10=obj, +0x14=elem, +0x18=buf, +0x1C=size
    emit(b"\x53\x56\x57")
    # mov ebx, [esp+0x10]; mov esi, edx
    emit(b"\x8B\x5C\x24\x10\x89\xD6")
    # push [esp+0x1C] (size); push [esp+0x1C] (buf); push esi (elem); push ebx (obj)
    emit(b"\xFF\x74\x24\x1C\xFF\x74\x24\x1C\x56\x53")
    emit(b"\xE8")
    call_iat_fixups.append(len(code))
    emit(b"\x00\x00\x00\x00")
    # mov edi, eax; test edi, edi; js .done
    emit(b"\x89\xC7\x85\xFF\x78")
    j_done1 = len(code)
    emit(b"\x00")

    if patch_nointegritychecks:
        # push 1; mov eax, esp; push 1; push eax; push 0x16000048; push ebx; call .call_iat; pop eax
        emit(b"\x6A\x01\x89\xE0\x6A\x01\x50")
        emit(b"\x68" + struct.pack("<I", BCD_LIB_DISABLE_INTEGRITY_CHECKS))
        emit(b"\x53\xE8")
        call_iat_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x58")

    j_done2 = None
    if patch_nx_policy:
        if patch_nointegritychecks:
            emit(b"\x81\xFE" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
            emit(b"\x75")
            j_done2 = len(code)
            emit(b"\x00")
        # push 0; push 2; mov eax, esp; push 8; push eax; push 0x25000020; push ebx; call .call_iat; add esp, 8
        emit(b"\x6A\x00\x6A\x02\x89\xE0\x6A\x08\x50")
        emit(b"\x68" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x53\xE8")
        call_iat_fixups.append(len(code))
        emit(b"\x00\x00\x00\x00")
        emit(b"\x83\xC4\x08")

    # .done:
    done_off = len(code)
    emit(b"\x89\xF8\x5F\x5E\x5B\xC2\x10\x00")

    # .call_iat:
    call_iat_off = len(code)
    # call $+5; pop eax; jmp dword ptr [eax + (iat_rva - pop_rva)]
    emit(b"\xE8\x00\x00\x00\x00")
    pop_rva = cave_rva + len(code)
    emit(b"\x58\xFF\xA0" + struct.pack("<i", iat_rva - pop_rva))
    emit(_CAVE_MAGIC)

    if j_chk_os is not None:
        code[j_chk_os] = (chk_os_off - (j_chk_os + 1)) & 0xFF
    if j_do_hook is not None:
        code[j_do_hook] = (do_hook_off - (j_do_hook + 1)) & 0xFF
    for pos in jne_iat_fixups:
        code[pos] = (call_iat_off - (pos + 1)) & 0xFF
    code[j_done1] = (done_off - (j_done1 + 1)) & 0xFF
    if j_done2 is not None:
        code[j_done2] = (done_off - (j_done2 + 1)) & 0xFF
    for pos in call_iat_fixups:
        struct.pack_into("<i", code, pos, call_iat_off - (pos + 4))

    return bytes(code)


def _assemble_x64_iat_cave(
    cave_rva: int,
    iat_rva: int,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> bytes:
    """
    Assembles a position-independent x64 wrapper around delay-imported
    bcd.dll!BcdSetElementData(rcx=obj, edx=elem, r8=buf, r9d=size) (Windows 11 x64).
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    def emit_call_iat():
        next_rva = cave_rva + len(code) + 6
        emit(b"\xFF\x15" + struct.pack("<i", iat_rva - next_rva))

    jne_tail_fixups = []

    j_chk_os = None
    if patch_nx_policy:
        # cmp edx, 0x25000020; jne .chk_os
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x75")
        j_chk_os = len(code)
        emit(b"\x00")
        # sub rsp, 0x38; mov qword ptr [rsp+0x20], 2; lea r8, [rsp+0x20]; mov r9d, 8
        emit(b"\x48\x83\xEC\x38\x48\xC7\x44\x24\x20\x02\x00\x00\x00\x4C\x8D\x44\x24\x20\x41\xB9\x08\x00\x00\x00")
        emit_call_iat()
        emit(b"\x48\x83\xC4\x38\xC3")

    # .chk_os:
    chk_os_off = len(code)
    j_do_hook = None
    if patch_nointegritychecks:
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x74")
        j_do_hook = len(code)
        emit(b"\x00")
        emit(b"\x81\xFA" + struct.pack("<I", BCD_LIB_APPLICATION_PATH))
        emit(b"\x75")
        jne_tail_fixups.append(len(code))
        emit(b"\x00")
    else:
        emit(b"\x81\xFA" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
        emit(b"\x75")
        jne_tail_fixups.append(len(code))
        emit(b"\x00")

    # .do_hook:
    do_hook_off = len(code)
    # push rbx; push rsi; push rdi; sub rsp, 0x30 (3*8 + 0x30 = 0x48 -> 16-byte aligned!)
    emit(b"\x53\x56\x57\x48\x83\xEC\x30")
    # mov rbx, rcx; mov esi, edx
    emit(b"\x48\x89\xCB\x89\xD6")
    emit_call_iat()
    # mov edi, eax; test edi, edi; js .done
    emit(b"\x89\xC7\x85\xFF\x78")
    j_done1 = len(code)
    emit(b"\x00")

    if patch_nointegritychecks:
        # mov dword ptr [rsp+0x20], 1; mov rcx, rbx; mov edx, 0x16000048; lea r8, [rsp+0x20]; mov r9d, 1
        emit(b"\xC7\x44\x24\x20\x01\x00\x00\x00\x48\x89\xD9")
        emit(b"\xBA" + struct.pack("<I", BCD_LIB_DISABLE_INTEGRITY_CHECKS))
        emit(b"\x4C\x8D\x44\x24\x20\x41\xB9\x01\x00\x00\x00")
        emit_call_iat()

    j_done2 = None
    if patch_nx_policy:
        if patch_nointegritychecks:
            emit(b"\x81\xFE" + struct.pack("<I", BCD_OSLOADER_SYSTEM_ROOT))
            emit(b"\x75")
            j_done2 = len(code)
            emit(b"\x00")
        # mov qword ptr [rsp+0x20], 2; mov rcx, rbx; mov edx, 0x25000020; lea r8, [rsp+0x20]; mov r9d, 8
        emit(b"\x48\xC7\x44\x24\x20\x02\x00\x00\x00\x48\x89\xD9")
        emit(b"\xBA" + struct.pack("<I", BCD_OSLOADER_NX_POLICY))
        emit(b"\x4C\x8D\x44\x24\x20\x41\xB9\x08\x00\x00\x00")
        emit_call_iat()

    # .done:
    done_off = len(code)
    # mov eax, edi; add rsp, 0x30; pop rdi; pop rsi; pop rbx; ret
    emit(b"\x89\xF8\x48\x83\xC4\x30\x5F\x5E\x5B\xC3")

    # .tail_iat:
    tail_off = len(code)
    next_rva = cave_rva + len(code) + 6
    emit(b"\xFF\x25" + struct.pack("<i", iat_rva - next_rva))
    emit(_CAVE_MAGIC)

    if j_chk_os is not None:
        code[j_chk_os] = (chk_os_off - (j_chk_os + 1)) & 0xFF
    if j_do_hook is not None:
        code[j_do_hook] = (do_hook_off - (j_do_hook + 1)) & 0xFF
    for pos in jne_tail_fixups:
        code[pos] = (tail_off - (pos + 1)) & 0xFF
    code[j_done1] = (done_off - (j_done1 + 1)) & 0xFF
    if j_done2 is not None:
        code[j_done2] = (done_off - (j_done2 + 1)) & 0xFF

    return bytes(code)


def _find_delay_import_iat_va(pe: pefile.PE, dll_substr: bytes, func_name: bytes):
    """Returns the IAT VA of a delay-imported function (or normal import fallback), or None."""
    for attr in ("DIRECTORY_ENTRY_DELAY_IMPORT", "DIRECTORY_ENTRY_IMPORT"):
        if not hasattr(pe, attr):
            continue
        for entry in getattr(pe, attr):
            if entry.dll and dll_substr in entry.dll.lower():
                for imp in entry.imports:
                    if imp.name == func_name:
                        return imp.address
    return None


def _patch_setupplatform_x86(
    pe: pefile.PE,
    data: bytearray,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> tuple:
    report = {
        "bcd_hook_patched": False,
        "bcd_hook_already_patched": False,
        "mode": None,
    }

    # Mode 1 (Windows 8.1 / Windows 10 1507 - 22H2): statically linked __fastcall BcdSetElementDataWithFlags
    # Locate via CAddSafeOSBootEntry's `mov edx, 0x25000020 ... call BcdSetElementDataWithFlags`
    # or (Windows 8.1 winsetup.dll) via `mov edx, 0x22000002 ... call BcdSetElementDataWithFlags`.
    raw_bytes = bytes(data)
    fastcall_fn_rva = None
    for m_nx in re.finditer(rb"\x6A\x08.{0,16}?\xBA\x20\x00\x00\x25.{0,12}?\xE8(.{4})", raw_bytes, re.DOTALL):
        try:
            call_end_rva = pe.get_rva_from_offset(m_nx.end())
            cand_rva = (call_end_rva + struct.unpack("<i", m_nx.group(1))[0]) & 0xFFFFFFFF
            cand_off = pe.get_offset_from_rva(cand_rva)
        except Exception:
            continue
        # Skip matches originating from our own injected cave (.call_orig starts with 55 89 E5 E9)
        if bytes(data[cand_off : cand_off + 4]) == b"\x55\x89\xE5\xE9":
            continue
        fastcall_fn_rva = cand_rva
        break
    if fastcall_fn_rva is None:
        for m_sr in re.finditer(rb"\xBA\x02\x00\x00\x22.{0,24}?\xE8(.{4})", raw_bytes, re.DOTALL):
            try:
                call_end_rva = pe.get_rva_from_offset(m_sr.end())
                cand_rva = (call_end_rva + struct.unpack("<i", m_sr.group(1))[0]) & 0xFFFFFFFF
                cand_off = pe.get_offset_from_rva(cand_rva)
            except Exception:
                continue
            body_sig = bytes(data[cand_off : cand_off + 64])
            if (
                (body_sig[:5] == b"\x8B\xFF\x55\x8B\xEC" or body_sig[0] == 0xE9)
                and (body_sig[5:8] == b"\x83\xE4\xF8" or body_sig[5:7] == b"\x83\xEC")
                and b"\xB8\x0D\x00\x00\xC0" in body_sig
            ):
                fastcall_fn_rva = cand_rva
                break

    if fastcall_fn_rva is not None:
        fn_rva = fastcall_fn_rva
        fn_off = pe.get_offset_from_rva(fn_rva)
        pro = bytes(data[fn_off : fn_off + 16])

        # Idempotency check: already patched with E9 rel32 pointing to a cave ending in _CAVE_MAGIC
        if pro[0] == 0xE9 and (pro[5:8] == b"\x83\xE4\xF8" or pro[5:7] == b"\x83\xEC") and _CAVE_MAGIC in data:
            report["bcd_hook_already_patched"] = True
            report["mode"] = "x86_fastcall"
            print(
                f"[*] Notice: BcdSetElementDataWithFlags at RVA 0x{fn_rva:X} is already hooked."
            )
            return data, report

        if pro[:5] == b"\x8B\xFF\x55\x8B\xEC" and (pro[5:8] == b"\x83\xE4\xF8" or pro[5:7] == b"\x83\xEC"):
            orig_body_rva = fn_rva + 5
            probe = _assemble_x86_fastcall_cave(0, orig_body_rva, patch_nointegritychecks, patch_nx_policy)
            cave_info = _find_or_append_exec_cave(pe, data, len(probe))
            if cave_info is None:
                print("[-] Warning: Could not allocate executable code cave in 32-bit BCD binary.")
                return data, report

            sec, cave_off, cave_rva, sec_name = cave_info
            cave_bytes = _assemble_x86_fastcall_cave(
                cave_rva, orig_body_rva, patch_nointegritychecks, patch_nx_policy
            )
            data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
            if sec is not None:
                new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
                if new_vsize > sec.Misc_VirtualSize:
                    _bump_section_vsize(sec, data, new_vsize)

            jmp_rel = cave_rva - (fn_rva + 5)
            data[fn_off : fn_off + 5] = b"\xE9" + struct.pack("<i", jmp_rel)

            report["bcd_hook_patched"] = True
            report["mode"] = "x86_fastcall"
            print(
                f"[+] Hooked 32-bit BcdSetElementDataWithFlags (__fastcall) at RVA 0x{fn_rva:X} "
                f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes, "
                f"nointegritychecks={patch_nointegritychecks}, nx_alwaysoff={patch_nx_policy})."
            )
            return data, report

    # Mode 1B (Windows 8.0 x86 winsetup.dll, install.exe, upglayer.exe):
    # Statically linked LTCG BcdSetElementDataWithFlags(ecx=buf, edx=size, [esp+4]=obj, [esp+8]=elem, [esp+12]=flags)
    # Locate via `push 0x22000002 ... call BcdSetElementDataWithFlags`
    for m_w80 in re.finditer(rb"\x68\x02\x00\x00\x22.{0,28}?\xE8(.{4})", raw_bytes, re.DOTALL):
        try:
            call_end_rva = pe.get_rva_from_offset(m_w80.end())
            fn_rva = (call_end_rva + struct.unpack("<i", m_w80.group(1))[0]) & 0xFFFFFFFF
            fn_off = pe.get_offset_from_rva(fn_rva)
        except Exception:
            continue
        body_sig = bytes(data[fn_off : fn_off + 64])
        if b"\x85\xC9\x75\x0E\x85\xFF\x74\x0A\xB8\x0D\x00\x00\xC0" not in body_sig:
            continue
        if not (body_sig[5:8] == b"\x83\xE4\xF8" or body_sig[5:7] == b"\x83\xEC"):
            continue

        if body_sig[0] == 0xE9 and _CAVE_MAGIC in data:
            report["bcd_hook_already_patched"] = True
            report["mode"] = "x86_win80_ltcg"
            print(
                f"[*] Notice: Win8.0 BcdSetElementDataWithFlags at RVA 0x{fn_rva:X} is already hooked."
            )
            return data, report

        if body_sig[:5] == b"\x8B\xFF\x55\x8B\xEC":
            orig_body_rva = fn_rva + 5
            probe = _assemble_x86_win80_ltcg_cave(0, orig_body_rva, patch_nointegritychecks, patch_nx_policy)
            cave_info = _find_or_append_exec_cave(pe, data, len(probe))
            if cave_info is None:
                print("[-] Warning: Could not allocate executable code cave in Win8.0 BCD binary.")
                return data, report

            sec, cave_off, cave_rva, sec_name = cave_info
            cave_bytes = _assemble_x86_win80_ltcg_cave(
                cave_rva, orig_body_rva, patch_nointegritychecks, patch_nx_policy
            )
            data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
            if sec is not None:
                new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
                if new_vsize > sec.Misc_VirtualSize:
                    _bump_section_vsize(sec, data, new_vsize)

            jmp_rel = cave_rva - (fn_rva + 5)
            data[fn_off : fn_off + 5] = b"\xE9" + struct.pack("<i", jmp_rel)

            report["bcd_hook_patched"] = True
            report["mode"] = "x86_win80_ltcg"
            print(
                f"[+] Hooked 32-bit Win8.0 BcdSetElementDataWithFlags (LTCG) at RVA 0x{fn_rva:X} "
                f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes, "
                f"nointegritychecks={patch_nointegritychecks}, nx_alwaysoff={patch_nx_policy})."
            )
            return data, report

    # Mode 2 (Windows 10 build 21390+): delay-imported __stdcall bcd.dll!BcdSetElementData
    iat_va = _find_delay_import_iat_va(pe, b"bcd", b"BcdSetElementData")
    if iat_va:
        if _CAVE_MAGIC in data:
            report["bcd_hook_already_patched"] = True
            report["mode"] = "x86_stdcall_iat"
            print(
                "[*] Notice: 32-bit setupplatform.dll BcdSetElementData IAT calls are already hooked."
            )
            return data, report

        iat_rva = iat_va - pe.OPTIONAL_HEADER.ImageBase
        call_pat = b"\xFF\x15" + struct.pack("<I", iat_va)
        call_offs = [m.start() for m in re.finditer(re.escape(call_pat), data)]

        if not call_offs:
            print("[-] Warning: No FF 15 [BcdSetElementData] call sites found in 32-bit setupplatform.dll.")
            return data, report

        probe = _assemble_x86_stdcall_iat_cave(0, iat_rva, patch_nointegritychecks, patch_nx_policy)
        cave_info = _find_or_append_exec_cave(pe, data, len(probe))
        if cave_info is None:
            print("[-] Warning: Could not allocate executable code cave in 32-bit setupplatform.dll.")
            return data, report

        sec, cave_off, cave_rva, sec_name = cave_info
        cave_bytes = _assemble_x86_stdcall_iat_cave(
            cave_rva, iat_rva, patch_nointegritychecks, patch_nx_policy
        )
        data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
        if sec is not None:
            new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
            if new_vsize > sec.Misc_VirtualSize:
                _bump_section_vsize(sec, data, new_vsize)

        reloc_rvas = set()
        for off in call_offs:
            call_rva = pe.get_rva_from_offset(off)
            rel = cave_rva - (call_rva + 5)
            data[off : off + 6] = b"\xE8" + struct.pack("<i", rel) + b"\x90"
            reloc_rvas.add(call_rva + 2)

        stripped = _strip_reloc_rvas(pe, data, reloc_rvas)
        report["bcd_hook_patched"] = True
        report["mode"] = "x86_stdcall_iat"
        print(
            f"[+] Hooked {len(call_offs)} BcdSetElementData calls in 32-bit setupplatform.dll "
            f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes, stripped {stripped} relocs, "
            f"nointegritychecks={patch_nointegritychecks}, nx_alwaysoff={patch_nx_policy})."
        )
        return data, report

    print("[-] Warning: Could not locate BcdSetElementData(WithFlags) in 32-bit setupplatform.dll.")
    return data, report


def _patch_setupplatform_x64(
    pe: pefile.PE,
    data: bytearray,
    patch_nointegritychecks: bool,
    patch_nx_policy: bool,
) -> tuple:
    report = {
        "bcd_hook_patched": False,
        "bcd_hook_already_patched": False,
        "mode": None,
    }

    iat_va = _find_delay_import_iat_va(pe, b"bcd", b"BcdSetElementData")
    if not iat_va:
        print("[-] Warning: Delay-imported bcd.dll!BcdSetElementData not found in 64-bit setupplatform.dll.")
        return data, report

    if _CAVE_MAGIC in data:
        report["bcd_hook_already_patched"] = True
        report["mode"] = "x64_iat"
        print(
            "[*] Notice: 64-bit setupplatform.dll BcdSetElementData calls are already hooked."
        )
        return data, report

    iat_rva = iat_va - pe.OPTIONAL_HEADER.ImageBase
    call_sites = []
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        va = sec.VirtualAddress
        raw_ptr = sec.PointerToRawData
        dat = data[raw_ptr : raw_ptr + sec.SizeOfRawData]
        for i in range(len(dat) - 6):
            if dat[i] == 0xFF and dat[i + 1] == 0x15:
                disp = struct.unpack_from("<i", dat, i + 2)[0]
                if va + i + 6 + disp == iat_rva:
                    call_sites.append((raw_ptr + i, va + i))

    if not call_sites:
        print("[-] Warning: No RIP-relative FF 15 [BcdSetElementData] calls found in 64-bit setupplatform.dll.")
        return data, report

    probe = _assemble_x64_iat_cave(0, iat_rva, patch_nointegritychecks, patch_nx_policy)
    cave_info = _find_or_append_exec_cave(pe, data, len(probe))
    if cave_info is None:
        print("[-] Warning: Could not allocate executable code cave in 64-bit setupplatform.dll.")
        return data, report

    sec, cave_off, cave_rva, sec_name = cave_info
    cave_bytes = _assemble_x64_iat_cave(
        cave_rva, iat_rva, patch_nointegritychecks, patch_nx_policy
    )
    data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
    if sec is not None:
        new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
        if new_vsize > sec.Misc_VirtualSize:
            _bump_section_vsize(sec, data, new_vsize)

    for off, call_rva in call_sites:
        rel = cave_rva - (call_rva + 5)
        data[off : off + 6] = b"\xE8" + struct.pack("<i", rel) + b"\x90"

    report["bcd_hook_patched"] = True
    report["mode"] = "x64_iat"
    print(
        f"[+] Hooked {len(call_sites)} BcdSetElementData calls in 64-bit setupplatform.dll "
        f"-> {sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes, "
        f"nointegritychecks={patch_nointegritychecks}, nx_alwaysoff={patch_nx_policy})."
    )
    return data, report


def patch_setupplatform_bcd_bytes(
    data: bytearray,
    patch_nointegritychecks: bool = True,
    patch_nx_policy: bool = False,
) -> tuple:
    """
    Patches Windows Setup's `setupplatform.dll` so that during in-place upgrades
    (e.g. Windows 7 -> Windows 10), every SafeOS (`winre.wim`), New OS, and
    Resume BCD boot entry created in the host system's existing BCD store
    automatically receives:
      - `nointegritychecks Yes` (BcdLibraryBoolean_DisableIntegrityChecks 0x16000048 = 1)
      - Optionally `nx AlwaysOff` (BcdOSLoaderInteger_NxPolicy 0x25000020 = 2), also
        overriding SafeOS's hardcoded `nx OptIn (0)` policy.
    """
    if not patch_nointegritychecks and not patch_nx_policy:
        return data, {"bcd_hook_patched": False, "bcd_hook_already_patched": False, "mode": None}

    pe = pefile.PE(data=bytes(data), fast_load=False)
    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x014C:
            return _patch_setupplatform_x86(pe, data, patch_nointegritychecks, patch_nx_policy)
        elif machine == 0x8664:
            return _patch_setupplatform_x64(pe, data, patch_nointegritychecks, patch_nx_policy)
        else:
            print(f"[-] Warning: Unsupported PE machine 0x{machine:04X} for setupplatform_bcd.")
            return data, {"bcd_hook_patched": False, "bcd_hook_already_patched": False, "mode": None}
    finally:
        pe.close()


@register_patcher("setupplatform_bcd")
def patch_setupplatform_bcd_file(
    input_path: str,
    output_path: str = None,
    patch_nointegritychecks: bool = True,
    patch_nx_policy: bool = False,
    optional: bool = False,
) -> bool:
    """
    Patches Windows Setup BCD-writing binaries (`setupplatform.dll`, `setupplatform.exe`,
    and Windows 8.0/8.1 `winsetup.dll`, `install.exe`, `upglayer.exe`) to automatically
    inject `nointegritychecks` (and optionally `nx AlwaysOff`) into BCD entries created
    during in-place Windows upgrades and installations.
    """
    if not output_path:
        output_path = input_path

    if not os.path.exists(input_path):
        print(f"[-] Error: Input BCD binary not found: {input_path}")
        return False

    print(f"[*] Reading setup BCD binary: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    patched_data, report = patch_setupplatform_bcd_bytes(
        data,
        patch_nointegritychecks=patch_nointegritychecks,
        patch_nx_policy=patch_nx_policy,
    )

    if not (report["bcd_hook_patched"] or report["bcd_hook_already_patched"]):
        if optional:
            print(f"[*] Skipping optional setupplatform_bcd target: {input_path}")
            return True
        print("[-] Error: Could not apply setupplatform_bcd patch to this binary.")
        return False

    if report["bcd_hook_patched"] or os.path.abspath(output_path) != os.path.abspath(input_path):
        with open(output_path, "wb") as f:
            f.write(patched_data)
        print(f"[+] Written patched binary to: {output_path}")
        if not fix_pe_checksum(output_path):
            print("[-] Warning: Failed to recalculate PE checksum.")

    return True
