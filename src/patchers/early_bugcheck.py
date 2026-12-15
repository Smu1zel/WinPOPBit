import os
import re
import struct
import pefile
from . import register_patcher
from .pe import fix_pe_checksum

# Scratch buffer sizing for Phase -1 boot graphics heap:
# Windows 10 1607+ / Windows 11 BgpConsoleOpen dynamically allocates 0x5E08 (x86) / 0x5E10 (x64)
# bytes (~24 KB) from the Phase -1 scratch heap, which only defaults to 16 KB (4 pages).
# Expanding winload's allocation to 32 pages (0x20000 = 128 KB) provides:
#   - 0x1C000 (112 KB) Phase -1 heap at [ScratchBuffer + 0x00000 .. +0x1BFFF]
#   - 0x03800 (14 KB)  RTL_BITMAP (1 bit/byte for 112 KB) at [ScratchBuffer + 0x1C000 .. +0x1F7FF]
# fitting inside 128 KB with 2 KB margin and zero overlap.
SCRATCH_PAGES = 0x20
SCRATCH_TOTAL_BYTES = SCRATCH_PAGES * 0x1000  # 0x20000 (128 KB)
SCRATCH_HEAP_BYTES = 0x1C000  # 112 KB (bitmap starts at +0x1C000, uses 14 KB)


def _strip_reloc_at_rva(pe: pefile.PE, data: bytearray, target_rva: int) -> int:
    """Sets the PE base relocation entry covering target_rva to IMAGE_REL_BASED_ABSOLUTE (0)."""
    reloc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
    ]
    if reloc_dir.VirtualAddress == 0 or reloc_dir.Size == 0:
        return 0
    try:
        off = pe.get_offset_from_rva(reloc_dir.VirtualAddress)
    except Exception:
        return 0
    end = min(off + reloc_dir.Size, len(data))
    cleared = 0
    while off + 8 <= end:
        page_rva, block_sz = struct.unpack_from("<II", data, off)
        if block_sz < 8 or off + block_sz > end:
            break
        if page_rva <= target_rva < page_rva + 0x1000:
            cnt = (block_sz - 8) // 2
            for i in range(cnt):
                e_off = off + 8 + i * 2
                entry = struct.unpack_from("<H", data, e_off)[0]
                rtype = entry >> 12
                roff = entry & 0xFFF
                if rtype != 0 and page_rva + roff == target_rva:
                    struct.pack_into("<H", data, e_off, 0)
                    cleared += 1
        off += block_sz
    return cleared


def _find_exec_cave(pe: pefile.PE, data: bytearray, needed: int):
    """
    Finds a 16-byte-aligned zero-padded code cave in an existing non-discardable
    executable section (preferring .text, then other non-discardable code sections
    such as PAGER32C / PAGE / PAGECMRC / TRANSIT).

    Returns (section, cave_file_off, cave_rva) or None.
    Caller must bump section.Misc_VirtualSize to cover the cave so bootmgr/UEFI
    loaders do not zero-fill past VirtualSize.
    """
    candidates = []
    for sec in pe.sections:
        chars = sec.Characteristics
        # Must be executable (0x20000000) and NOT discardable (0x02000000)
        if not (chars & 0x20000000) or (chars & 0x02000000):
            continue
        name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
        if name == ".text":
            priority = 0
        elif name in ("PAGER32C", "PAGE", "PAGECMRC"):
            priority = 1
        elif name == "TRANSIT":
            priority = 2
        else:
            priority = 3
        candidates.append((priority, sec, name))

    candidates.sort(key=lambda item: item[0])

    for _prio, sec, _name in candidates:
        raw_start = sec.PointerToRawData
        raw_end = raw_start + sec.SizeOfRawData
        v_end_raw = raw_start + sec.Misc_VirtualSize
        if v_end_raw > raw_end:
            continue
        cave_off = (v_end_raw + 15) & ~15
        if cave_off + needed <= raw_end and cave_off + needed <= len(data):
            if all(b == 0 for b in data[cave_off : cave_off + needed]):
                cave_rva = sec.VirtualAddress + (cave_off - raw_start)
                return sec, cave_off, cave_rva

    return None


def _bump_section_vsize(sec, data: bytearray, new_vsize: int):
    """Updates a PE section's Misc_VirtualSize directly in the raw bytearray."""
    sec_hdr_off = sec.get_file_offset()
    struct.pack_into("<I", data, sec_hdr_off + 8, new_vsize)


def _assemble_winload_x86_cave(
    cave_rva: int, map_fn_rva: int, return_rva: int, conv: str
) -> bytes:
    """
    Assembles a position-independent x86 code cave for winload BgGetContext that:
      1. Validates FrameBuffer PA (eax) and BgContext->Display.Valid ([ebx+0x10]).
      2. Computes exact framebuffer byte size using BgpFwInitializeDisplay's formula:
         Stride([ebx+0x1C]) * (rotated ? Width([ebx+0x18]) : Height([ebx+0x14]))
         * (PixelFormat([ebx+0x20]) == 4 ? 3 : 4).
      3. Maps the framebuffer via BlMmMapPhysicalAddressEx trying attributes
         0x00020002 (WC) -> 0x00020001 (UC) -> 0x00020000 (default).
      4. On success: sets BgContext->Display.IsMapped ([ebx+0x11]) = 1 (VA is in [ebx+0x28]).
         On failure: stores raw PA into [ebx+0x28] and sets IsMapped = 0.
      5. Clears ecx (matches overwritten xor ecx, ecx on 1803+) and jumps back to return_rva.
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    # push esi; push edi; mov esi, eax; test esi, esi; jz .fail_early
    emit(b"\x56\x57\x89\xC6\x85\xF6\x74")
    jz_fail1 = len(code)
    emit(b"\x00")

    # cmp byte ptr [ebx+0x10], 0; jz .fail_early
    emit(b"\x80\x7B\x10\x00\x74")
    jz_fail2 = len(code)
    emit(b"\x00")

    # Compute framebuffer byte size into edi:
    # mov al, [ebx+0x12]; dec al; test al, 0xFD; mov eax, [ebx+0x1C]
    emit(b"\x8A\x43\x12\xFE\xC8\xA8\xFD\x8B\x43\x1C")
    # jz +6 (.rotated); imul eax, [ebx+0x14]; jmp +4 (.got_px); imul eax, [ebx+0x18]
    emit(b"\x74\x06\x0F\xAF\x43\x14\xEB\x04\x0F\xAF\x43\x18")
    # mov ecx, 4; cmp dword ptr [ebx+0x20], 4; jne +2; mov cl, 3
    emit(b"\xB9\x04\x00\x00\x00\x83\x7B\x20\x04\x75\x02\xB1\x03")
    # imul eax, ecx; mov edi, eax; test edi, edi; jz .fail_early
    emit(b"\x0F\xAF\xC1\x89\xC7\x85\xFF\x74")
    jz_fail3 = len(code)
    emit(b"\x00")

    # push 0x00020002 (current mapping attributes on top of stack)
    emit(b"\x68\x02\x00\x02\x00")
    try_map_off = len(code)

    # Zero [ebx+0x28] before each attempt so BlMmMapPhysicalAddressEx allocates a fresh kernel VA
    # (otherwise *(&VA) still holds the raw physical address copied from BgDisplay).
    emit(b"\x83\x63\x28\x00")

    if conv == "stdcall_18":
        # BlMmMapPhysicalAddressEx(&VA, PA_Lo, PA_Hi, SizeLo, SizeHi, Attributes)
        # push [esp] (Attr); push 0 (SizeHi); push edi (SizeLo); push 0 (PA_Hi); push esi (PA_Lo)
        # lea eax, [ebx+0x28]; push eax (&VA)
        emit(b"\xFF\x34\x24\x6A\x00\x57\x6A\x00\x56\x8D\x43\x28\x50")
    elif conv == "fastcall_14":
        # __fastcall ecx=&VA, edx=Attr; stack: SizeLo, SizeHi, Flags(0), PA_Lo, PA_Hi
        emit(b"\x8B\x14\x24\x8D\x4B\x28\x6A\x00\x56\x6A\x00\x6A\x00\x57")
    elif conv == "fastcall_10":
        # __fastcall ecx=&VA, edx=Attr; stack: SizeLo, SizeHi, PA_Lo, PA_Hi
        emit(b"\x8B\x14\x24\x8D\x4B\x28\x6A\x00\x56\x6A\x00\x57")
    else:
        raise ValueError(f"Unsupported x86 calling convention: {conv}")

    # call map_fn_rva
    call_next_rva = cave_rva + len(code) + 5
    emit(b"\xE8" + struct.pack("<i", map_fn_rva - call_next_rva))

    # test eax, eax; jns .ok
    emit(b"\x85\xC0\x79")
    jns_ok = len(code)
    emit(b"\x00")

    # dec dword ptr [esp]; cmp dword ptr [esp], 0x00020000; jae .try_map
    emit(b"\xFF\x0C\x24\x81\x3C\x24\x00\x00\x02\x00\x73")
    jae_rel = try_map_off - (len(code) + 1)
    emit(struct.pack("<b", jae_rel))

    # pop eax (discard Attr)
    emit(b"\x58")

    # .fail_early:
    fail_off = len(code)
    # mov [ebx+0x28], esi; mov byte ptr [ebx+0x11], 0; jmp .done
    emit(b"\x89\x73\x28\xC6\x43\x11\x00\xEB")
    jmp_done = len(code)
    emit(b"\x00")

    # .ok:
    ok_off = len(code)
    # pop eax (discard Attr); mov byte ptr [ebx+0x11], 1
    emit(b"\x58\xC6\x43\x11\x01")

    # .done:
    done_off = len(code)
    # xor ecx, ecx; pop edi; pop esi; jmp return_rva
    emit(b"\x33\xC9\x5F\x5E")
    jmp_next_rva = cave_rva + len(code) + 5
    emit(b"\xE9" + struct.pack("<i", return_rva - jmp_next_rva))

    # Patch short branch displacements
    code[jz_fail1] = (fail_off - (jz_fail1 + 1)) & 0xFF
    code[jz_fail2] = (fail_off - (jz_fail2 + 1)) & 0xFF
    code[jz_fail3] = (fail_off - (jz_fail3 + 1)) & 0xFF
    code[jns_ok] = (ok_off - (jns_ok + 1)) & 0xFF
    code[jmp_done] = (done_off - (jmp_done + 1)) & 0xFF
    return bytes(code)


def _assemble_winload_x64_cave(
    cave_rva: int, map_fn_rva: int, return_rva: int
) -> bytes:
    """
    Assembles a position-independent x64 code cave for winload BgGetContext that:
      1. Validates 64-bit FrameBuffer PA (rax) and BgContext->Display.Valid ([rbx+0x20]).
      2. Computes exact 64-bit framebuffer byte size using BgpFwInitializeDisplay's formula:
         Stride([rbx+0x2C]) * (rotated ? Width([rbx+0x28]) : Height([rbx+0x24]))
         * (PixelFormat([rbx+0x30]) == 4 ? 3 : 4).
      3. Maps the framebuffer via BlMmMapPhysicalAddressEx(&[rbx+0x40], PA, Size, Attr, 0),
         first attempting KSEG kernel VA (0x20002 -> 0x20001 -> 0x20000) and then falling
         back to low boot VA (0x00002 -> 0x00001 -> 0x00000).
      4. On success: sets BgContext->Display.IsMapped ([rbx+0x21]) = 1 (VA is in [rbx+0x40]).
         If the mapped VA is a non-kernel low VA (< 0x8000000000000000), stashes the raw
         64-bit PA in the unused padding slot [rbx+0x38] so ntoskrnl!BgpFwInitializeDisplay
         can cleanly remap it via MmMapIoSpaceEx during Phase 0.
         On failure: stores raw 64-bit PA into [rbx+0x40] and sets IsMapped = 0.
      5. Restores non-volatile registers and 16-byte stack alignment, and jumps to return_rva.
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    # push rsi; push rdi; push r12; sub rsp, 0x38  (3*8 + 0x38 = 0x50 -> preserves 16-byte RSP)
    emit(b"\x56\x57\x41\x54\x48\x83\xEC\x38")
    # mov rsi, rax; test rsi, rsi; jz .fail
    emit(b"\x48\x89\xC6\x48\x85\xF6\x74")
    jz_fail1 = len(code)
    emit(b"\x00")
    # cmp byte ptr [rbx+0x20], 0; jz .fail
    emit(b"\x80\x7B\x20\x00\x74")
    jz_fail2 = len(code)
    emit(b"\x00")

    # Compute 64-bit framebuffer byte size into rdi:
    # mov al, [rbx+0x22]; dec al; test al, 0xFD; mov eax, [rbx+0x2C]
    emit(b"\x8A\x43\x22\xFE\xC8\xA8\xFD\x8B\x43\x2C")
    # jz +6 (.rotated); imul eax, [rbx+0x24]; jmp +4 (.got_px); imul eax, [rbx+0x28]
    emit(b"\x74\x06\x0F\xAF\x43\x24\xEB\x04\x0F\xAF\x43\x28")
    # mov ecx, 4; cmp dword ptr [rbx+0x30], 4; jne +2; mov cl, 3
    emit(b"\xB9\x04\x00\x00\x00\x83\x7B\x30\x04\x75\x02\xB1\x03")
    # imul rax, rcx; mov rdi, rax; test rdi, rdi; jz .fail
    emit(b"\x48\x0F\xAF\xC1\x48\x89\xC7\x48\x85\xFF\x74")
    jz_fail3 = len(code)
    emit(b"\x00")

    # Two-phase attribute loop in r12d:
    #   Pass 1: 0x00020002 -> 0x00020001 -> 0x00020000 (KSEG kernel VA)
    #   Pass 2: 0x00000002 -> 0x00000001 -> 0x00000000 (low boot VA; remapped in Phase 0)
    # mov r12d, 0x00020002
    emit(b"\x41\xBC\x02\x00\x02\x00")
    try_map_off = len(code)

    # Zero [rbx+0x40] before each attempt so BlMmMapPhysicalAddressEx allocates a fresh VA
    emit(b"\x48\x83\x63\x40\x00")
    # lea rcx, [rbx+0x40]; mov rdx, rsi; mov r8, rdi; mov r9d, r12d
    emit(b"\x48\x8D\x4B\x40\x48\x89\xF2\x49\x89\xF8\x45\x89\xE1")
    # xor eax, eax; mov [rsp+0x20], rax
    emit(b"\x31\xC0\x48\x89\x44\x24\x20")
    # call map_fn_rva
    call_next_rva = cave_rva + len(code) + 5
    emit(b"\xE8" + struct.pack("<i", map_fn_rva - call_next_rva))
    # test eax, eax; jns .ok
    emit(b"\x85\xC0\x79")
    jns_ok = len(code)
    emit(b"\x00")
    # dec r12d; test r12b, 0x80 (low byte wrapped from 0 -> 0xFF)?
    # Actually simpler: if r12d == 0x0001FFFF -> mov r12d, 2; jmp .try_map; else if r12d >= 0 -> jmp .try_map
    # dec r12d; cmp r12d, 0x0001FFFF; jne +8; mov r12d, 2; jmp .try_map
    emit(b"\x41\xFF\xCC\x41\x81\xFC\xFF\xFF\x01\x00\x75\x08\x41\xBC\x02\x00\x00\x00\xEB")
    jmp_retry1 = len(code)
    emit(b"\x00")
    # test r12d, r12d; jns .try_map
    emit(b"\x45\x85\xE4\x79")
    jns_retry2 = len(code)
    emit(b"\x00")

    # .fail:
    fail_off = len(code)
    # mov [rbx+0x40], rsi; and qword ptr [rbx+0x38], 0; mov byte ptr [rbx+0x21], 0; jmp .done
    emit(b"\x48\x89\x73\x40\x48\x83\x63\x38\x00\xC6\x43\x21\x00\xEB")
    jmp_done = len(code)
    emit(b"\x00")

    # .ok:
    ok_off = len(code)
    # mov byte ptr [rbx+0x21], 1
    emit(b"\xC6\x43\x21\x01")
    # If mapped VA [rbx+0x40] is a low VA (sign bit 63 == 0), stash raw PA in [rbx+0x38]
    # so ntoskrnl!BgpFwInitializeDisplay remaps via MmMapIoSpaceEx in Phase 0.
    # cmp qword ptr [rbx+0x40], 0; js .done; mov [rbx+0x38], rsi
    emit(b"\x48\x83\x7B\x40\x00\x78\x04\x48\x89\x73\x38")

    # .done:
    done_off = len(code)
    # add rsp, 0x38; pop r12; pop rdi; pop rsi; jmp return_rva
    emit(b"\x48\x83\xC4\x38\x41\x5C\x5F\x5E")
    jmp_next_rva = cave_rva + len(code) + 5
    emit(b"\xE9" + struct.pack("<i", return_rva - jmp_next_rva))

    code[jz_fail1] = (fail_off - (jz_fail1 + 1)) & 0xFF
    code[jz_fail2] = (fail_off - (jz_fail2 + 1)) & 0xFF
    code[jz_fail3] = (fail_off - (jz_fail3 + 1)) & 0xFF
    code[jns_ok] = (ok_off - (jns_ok + 1)) & 0xFF
    code[jmp_retry1] = (try_map_off - (jmp_retry1 + 1)) & 0xFF
    code[jns_retry2] = (try_map_off - (jns_retry2 + 1)) & 0xFF
    code[jmp_done] = (done_off - (jmp_done + 1)) & 0xFF
    return bytes(code)


def _patch_winload_early_bugcheck_x86(pe: pefile.PE, data: bytearray) -> tuple:
    """Restores framebuffer pre-mapping and expands the Phase -1 scratch buffer in 32-bit winload."""
    report = {
        "winload_fb_mapped": False,
        "winload_scratch_expanded": False,
        "already_supported": False,
    }

    # Locate BgGetContext via BlMmAllocatePhysicalPagesEx(..., 0xD000000E, ...) + 0x4000 scratch map.
    m_bg = None
    for m_tag in re.finditer(rb"\x0E\x00\x00\xD0", data):
        pos = m_tag.start()
        win_start = max(0, pos - 16)
        win_end = min(len(data), pos + 320)
        window = data[win_start:win_end]

        # Check if this is Windows 8.0 / 8.1 (which already natively pre-maps the framebuffer with C6 43 11 01).
        if b"\xC6\x43\x11\x01\x89\x43\x28" in window:
            report["already_supported"] = True
            print(
                "[*] Notice: winload already natively pre-maps the framebuffer (Windows 8.0/8.1). Skipping."
            )
            return data, report

        # Match scratch map + BlMmMapPhysicalAddressEx call (either unpatched 0x4000 or patched 0x20000)
        m_map = re.search(
            rb"\xBE(\x00\x40\x00\x00|\x00\x00\x02\x00).{0,60}?\xE8(.{4})\x85\xC0\x79.{1,28}?\x89\xB3.\x00\x00\x00",
            window,
            re.DOTALL,
        )
        if m_map:
            m_bg = (win_start, pos, m_map)
            break

    if m_bg is None:
        print(
            "[-] Warning: Could not locate BgGetContext in 32-bit winload; skipping early bugcheck patch."
        )
        return data, report

    win_start, tag_pos, m_map = m_bg
    map_size_off = win_start + m_map.start(1)
    call_disp_off = win_start + m_map.start(2)
    call_end_off = win_start + m_map.end(2)
    after_scratch_off = win_start + m_map.end()

    # 1. Expand scratch page allocation (4 -> 32 pages = 128 KB) and map size (0x4000 -> 0x20000)
    # Find `push 4` (6A 04) or already-patched `push 0x20` (6A 20) immediately before BlMmAllocatePhysicalPagesEx
    alloc_slice = data[tag_pos:map_size_off]
    m_alloc = re.search(rb"\x6A(\x04|\x20).{0,12}?\xE8.{4}\x85\xC0\x78", alloc_slice, re.DOTALL)
    if m_alloc:
        pages_off = tag_pos + m_alloc.start(1)
        if data[pages_off] == 0x04 and data[map_size_off : map_size_off + 4] == struct.pack("<I", 0x4000):
            data[pages_off] = SCRATCH_PAGES
            data[map_size_off : map_size_off + 4] = struct.pack("<I", SCRATCH_TOTAL_BYTES)
            report["winload_scratch_expanded"] = True
            print(
                f"[+] Expanded winload Phase -1 scratch buffer at 0x{pages_off:X} / 0x{map_size_off:X} (16 KB -> 128 KB)."
            )
        elif data[pages_off] == SCRATCH_PAGES and data[map_size_off : map_size_off + 4] == struct.pack("<I", SCRATCH_TOTAL_BYTES):
            report["winload_scratch_expanded"] = True
            print("[*] Notice: winload Phase -1 scratch buffer is already expanded to 128 KB.")
        else:
            print("[-] Warning: Unexpected winload scratch buffer size bytes; skipping expansion.")
    else:
        print("[-] Warning: Could not locate winload scratch page count (push 4); skipping expansion.")

    # 2. Check hook site right after `mov [ebx+ScratchSize], esi`:
    #    - 1507-1709: A1 <g_FB_PA> C6 43 11 00 89 43 28        (5 + 7 bytes)
    #    - 1803-22H2/21390: A1 <g_FB_PA> 33 C9 88 4B 11 89 43 28 (5 + 8 bytes)
    tail = data[after_scratch_off : after_scratch_off + 16]
    if len(tail) < 12 or tail[0] != 0xA1:
        print("[-] Warning: Unexpected bytes after scratch map in winload; skipping framebuffer hook.")
        return data, report

    hook_off = after_scratch_off + 5  # keep `A1 <g_FB_PA>` intact so its PE relocation stays valid!
    if tail[5] == 0xE9 and tail[10:12] == b"\x90\x90":
        report["winload_fb_mapped"] = True
        print("[*] Notice: winload framebuffer pre-mapping hook is already applied.")
        return data, report

    if tail[5:12] == bytes.fromhex("C6431100894328"):
        patch_len = 7
    elif tail[5:13] == bytes.fromhex("33C9884B11894328"):
        patch_len = 8
    else:
        print(
            f"[-] Warning: Unrecognized framebuffer store sequence at 0x{hook_off:X}: {tail[:13].hex()}."
        )
        return data, report

    # Determine BlMmMapPhysicalAddressEx RVA and calling convention from its `ret imm16`
    call_end_rva = pe.get_rva_from_offset(call_end_off)
    map_fn_rva = (
        call_end_rva + struct.unpack_from("<i", data, call_disp_off)[0]
    ) & 0xFFFFFFFF
    map_fn_off = pe.get_offset_from_rva(map_fn_rva)
    m_ret = re.search(rb"\xC2(.)\x00", data[map_fn_off : map_fn_off + 0x500])
    if not m_ret:
        print(f"[-] Warning: Could not detect BlMmMapPhysicalAddressEx convention at RVA 0x{map_fn_rva:X}.")
        return data, report

    ret_bytes = m_ret.group(1)[0]
    conv_map = {0x18: "stdcall_18", 0x14: "fastcall_14", 0x10: "fastcall_10"}
    if ret_bytes not in conv_map:
        print(f"[-] Warning: Unsupported BlMmMapPhysicalAddressEx ret 0x{ret_bytes:X} at RVA 0x{map_fn_rva:X}.")
        return data, report
    conv = conv_map[ret_bytes]

    # Assemble cave to measure exact length, locate cave, re-assemble at exact cave_rva
    hook_rva = pe.get_rva_from_offset(hook_off)
    return_rva = hook_rva + patch_len
    probe_cave = _assemble_winload_x86_cave(0, map_fn_rva, return_rva, conv)
    cave_info = _find_exec_cave(pe, data, len(probe_cave))
    if cave_info is None:
        print(f"[-] Warning: No {len(probe_cave)}-byte executable code cave available in 32-bit winload.")
        return data, report

    sec, cave_off, cave_rva = cave_info
    cave_bytes = _assemble_winload_x86_cave(cave_rva, map_fn_rva, return_rva, conv)
    data[cave_off : cave_off + len(cave_bytes)] = cave_bytes

    # Bump section VirtualSize so bootmgr/UEFI loader preserves the cave
    new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
    if new_vsize > sec.Misc_VirtualSize:
        _bump_section_vsize(sec, data, new_vsize)

    # Patch hook site: E9 rel32 + NOPs
    jmp_rel = cave_rva - (hook_rva + 5)
    data[hook_off : hook_off + patch_len] = b"\xE9" + struct.pack("<i", jmp_rel) + (b"\x90" * (patch_len - 5))

    sec_name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
    report["winload_fb_mapped"] = True
    print(
        f"[+] Patched 32-bit winload BgGetContext framebuffer pre-mapping at 0x{hook_off:X} -> "
        f"{sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes, {conv})."
    )
    return data, report


def _patch_winload_early_bugcheck_x64(pe: pefile.PE, data: bytearray) -> tuple:
    """Restores framebuffer pre-mapping and expands the Phase -1 scratch buffer in 64-bit winload."""
    report = {
        "winload_fb_mapped": False,
        "winload_scratch_expanded": False,
        "already_supported": False,
    }

    # Locate BgGetContext via `mov r8d, 0xD000000E` (41 B8 0E 00 00 D0) + scratch map (0x4000 / 0x20000)
    m_bg = None
    for m_tag in re.finditer(rb"\x41\xB8\x0E\x00\x00\xD0", data):
        pos = m_tag.start()
        win_start = max(0, pos - 48)
        win_end = min(len(data), pos + 380)
        window = data[win_start:win_end]

        if b"\xC6\x47\x21\x01\x48\x89\x47\x40" in window or b"\xC6\x43\x21\x01\x48\x89\x43\x40" in window:
            report["already_supported"] = True
            print(
                "[*] Notice: 64-bit winload already natively pre-maps the framebuffer (Windows 8.0/8.1). Skipping."
            )
            return data, report

        m_map = re.search(
            rb"[\xBE\xBF](\x00\x40\x00\x00|\x00\x00\x02\x00).{0,48}?\xE8(.{4})\x85\xC0\x79.{1,24}?\x89[\xB3\xBB]\xF8\x00\x00\x00",
            window,
            re.DOTALL,
        )
        if m_map:
            m_bg = (win_start, pos, m_map)
            break

    if m_bg is None:
        print(
            "[-] Warning: Could not locate BgGetContext in 64-bit winload; skipping early bugcheck patch."
        )
        return data, report

    win_start, tag_pos, m_map = m_bg
    map_size_off = win_start + m_map.start(1)
    call_disp_off = win_start + m_map.start(2)
    call_end_off = win_start + m_map.end(2)
    after_scratch_off = win_start + m_map.end()

    # 1. Expand scratch page allocation (`mov edx, 4` -> `mov edx, 0x20`) and map size (0x4000 -> 0x20000)
    pre_slice = data[win_start:tag_pos]
    m_pages = re.search(rb"\xBA(\x04|\x20)\x00\x00\x00", pre_slice)
    if m_pages:
        pages_off = win_start + m_pages.start(1)
        if data[pages_off] == 0x04 and data[map_size_off : map_size_off + 4] == struct.pack("<I", 0x4000):
            data[pages_off] = SCRATCH_PAGES
            data[map_size_off : map_size_off + 4] = struct.pack("<I", SCRATCH_TOTAL_BYTES)
            report["winload_scratch_expanded"] = True
            print(
                f"[+] Expanded 64-bit winload Phase -1 scratch buffer at 0x{pages_off:X} / 0x{map_size_off:X} (16 KB -> 128 KB)."
            )
        elif data[pages_off] == SCRATCH_PAGES and data[map_size_off : map_size_off + 4] == struct.pack("<I", SCRATCH_TOTAL_BYTES):
            report["winload_scratch_expanded"] = True
            print("[*] Notice: 64-bit winload Phase -1 scratch buffer is already expanded to 128 KB.")
        else:
            print("[-] Warning: Unexpected 64-bit winload scratch size bytes; skipping expansion.")
    else:
        print("[-] Warning: Could not locate 64-bit winload scratch page count (mov edx, 4); skipping expansion.")

    # 2. Check hook site right after `mov [rbx+0xF8], edi/esi`:
    #    48 8B 05 <disp32>   ; mov rax, [rip+g_FrameBufferPA] (7 bytes - keep in-place!)
    #    48 89 43 40         ; mov [rbx+0x40], rax            (4 bytes)
    #    40 88 [6B|7B] 21    ; mov [rbx+0x21], bpl/dil        (4 bytes)
    tail = data[after_scratch_off : after_scratch_off + 16]
    if len(tail) < 15 or tail[:3] != b"\x48\x8B\x05":
        print(
            f"[-] Warning: Unexpected bytes after scratch map in 64-bit winload: {tail[:15].hex()}."
        )
        return data, report

    hook_off = after_scratch_off + 7  # keep RIP-relative `mov rax, [g_FrameBufferPA]` intact!
    if tail[7] == 0xE9 and tail[12:15] == b"\x90\x90\x90":
        report["winload_fb_mapped"] = True
        print("[*] Notice: 64-bit winload framebuffer pre-mapping hook is already applied.")
        return data, report

    if not (
        tail[7:11] == b"\x48\x89\x43\x40"
        and tail[11:13] == b"\x40\x88"
        and tail[13] in (0x6B, 0x7B)
        and tail[14] == 0x21
    ):
        print(
            f"[-] Warning: Unrecognized 64-bit framebuffer store sequence at 0x{hook_off:X}: {tail[7:15].hex()}."
        )
        return data, report

    patch_len = 8
    call_end_rva = pe.get_rva_from_offset(call_end_off)
    map_fn_rva = (
        call_end_rva + struct.unpack_from("<i", data, call_disp_off)[0]
    ) & 0xFFFFFFFF

    hook_rva = pe.get_rva_from_offset(hook_off)
    return_rva = hook_rva + patch_len
    probe_cave = _assemble_winload_x64_cave(0, map_fn_rva, return_rva)
    cave_info = _find_exec_cave(pe, data, len(probe_cave))
    if cave_info is None:
        print(f"[-] Warning: No {len(probe_cave)}-byte executable code cave available in 64-bit winload.")
        return data, report

    sec, cave_off, cave_rva = cave_info
    cave_bytes = _assemble_winload_x64_cave(cave_rva, map_fn_rva, return_rva)
    data[cave_off : cave_off + len(cave_bytes)] = cave_bytes

    new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
    if new_vsize > sec.Misc_VirtualSize:
        _bump_section_vsize(sec, data, new_vsize)

    jmp_rel = cave_rva - (hook_rva + 5)
    data[hook_off : hook_off + patch_len] = b"\xE9" + struct.pack("<i", jmp_rel) + b"\x90\x90\x90"

    sec_name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
    report["winload_fb_mapped"] = True
    print(
        f"[+] Patched 64-bit winload BgGetContext framebuffer pre-mapping at 0x{hook_off:X} -> "
        f"{sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes)."
    )
    return data, report


def patch_winload_early_bugcheck_bytes(data: bytearray) -> tuple:
    """Dispatches early bugcheck restoration patches for x86 or x64 winload.exe / winload.efi."""
    pe = pefile.PE(data=bytes(data), fast_load=True)
    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x014C:
            return _patch_winload_early_bugcheck_x86(pe, data)
        elif machine == 0x8664:
            return _patch_winload_early_bugcheck_x64(pe, data)
        else:
            print(f"[-] Warning: Unsupported PE machine type 0x{machine:04X} for winload early bugcheck patch.")
            return data, {}
    finally:
        pe.close()


def _patch_kernel_early_bugcheck_x86(pe: pefile.PE, data: bytearray) -> tuple:
    """
    Patches 32-bit x86 ntoskrnl.exe for Windows 10 early bugcheck restoration:
      1. Expands BgpFwInitialize Phase -1 BgpHeapInit from 16 KB (static .data bitmap)
         to 112 KB heap + 16 KB in-buffer bitmap (when BgpConsoleOpen uses dynamic 0x5E08
         allocation, i.e., Windows 10 1607+), stripping the overwritten .reloc entry.
      2. Replaces BgpDisplayEarlyBugCheck's 2-byte `8B FF` hotpatch prologue with `0F 06`
         (`CLTS`) so early bugchecks before CR0.TS is cleared do not #NM fault in memset.
    """
    report = {
        "kernel_heap_expanded": False,
        "kernel_clts_patched": False,
        "static_console_kernel": False,
    }

    # Check whether BgpConsoleOpen dynamically allocates 0x5E08 bytes (Windows 10 1607+).
    # Windows 8.0 / 8.1 and Windows 10 1507 / 1511 use a static console struct and do not
    # require Phase -1 heap expansion (leaving 8.0/8.1 completely safe if accidentally invoked).
    has_dynamic_console = b"\x08\x5E\x00\x00" in data

    if has_dynamic_console:
        pat_unpatched = re.compile(
            rb"\x0D\x04\x0C\x00\x00\xA3.{4}.{0,80}?(\x68.{4}\xBA\x00\x40\x00\x00)\xE8",
            re.DOTALL,
        )
        pat_patched = re.compile(
            rb"\x0D\x04\x0C\x00\x00\xA3.{4}.{0,80}?(\xBA\x00\xC0\x01\x00\x8D\x04\x11\x50\x90)\xE8",
            re.DOTALL,
        )
        m = pat_unpatched.search(data)
        if m:
            hs, he = m.span(1)
            hrva = pe.get_rva_from_offset(hs)
            cleared = _strip_reloc_at_rva(pe, data, hrva + 1)
            # Replace:
            #   68 <BgpStaticBitmap>  (5 bytes, reloc at hrva+1)
            #   BA 00 40 00 00        (5 bytes: mov edx, 0x4000)
            # With:
            #   BA 00 C0 01 00        (5 bytes: mov edx, 0x1C000)
            #   8D 04 11              (3 bytes: lea eax, [ecx+edx])
            #   50                    (1 byte:  push eax)
            #   90                    (1 byte:  nop)
            data[hs:he] = bytes.fromhex("BA00C001008D04115090")
            report["kernel_heap_expanded"] = True
            print(
                f"[+] Expanded 32-bit ntoskrnl BgpHeapInit at 0x{hs:X} (RVA 0x{hrva:X}: "
                f"112 KB heap + 16 KB in-buffer bitmap, stripped {cleared} reloc)."
            )
        elif pat_patched.search(data):
            report["kernel_heap_expanded"] = True
            print("[*] Notice: 32-bit ntoskrnl BgpHeapInit is already expanded.")
        else:
            print(
                "[-] Warning: Could not locate 32-bit ntoskrnl BgpFwInitialize BgpHeapInit call."
            )
    else:
        report["static_console_kernel"] = True
        print(
            "[*] Notice: 32-bit ntoskrnl uses a static early boot console (Win8/8.1/10 1507-1511); "
            "Phase -1 heap expansion is not needed."
        )

    # Patch BgpDisplayEarlyBugCheck 2-byte hotpatch NOP (8B FF -> 0F 06 = CLTS).
    # Anchor on the unique BgpConsoleOpen(0xFF000000, 0xFFFFFFFF, 2) call arguments
    # and search backwards for the nearest function prologue so an adjacent small
    # function immediately before BgpDisplayEarlyBugCheck can never be matched.
    anchor = b"\x68\x00\x00\x00\xFF\x6A\xFF\x6A\x02"
    a_idx = data.find(anchor)
    if a_idx != -1:
        win_start = max(0, a_idx - 64)
        p_unpatched = data.rfind(b"\x8B\xFF\x55\x8B\xEC", win_start, a_idx)
        p_patched = data.rfind(b"\x0F\x06\x55\x8B\xEC", win_start, a_idx)
        if p_patched > p_unpatched:
            report["kernel_clts_patched"] = True
            print(
                "[*] Notice: 32-bit ntoskrnl BgpDisplayEarlyBugCheck CLTS patch is already applied."
            )
        elif p_unpatched != -1:
            data[p_unpatched : p_unpatched + 2] = b"\x0F\x06"
            report["kernel_clts_patched"] = True
            print(
                f"[+] Patched 32-bit ntoskrnl BgpDisplayEarlyBugCheck prologue at 0x{p_unpatched:X} (8B FF -> 0F 06 CLTS)."
            )
        else:
            print(
                "[-] Warning: Could not locate 32-bit ntoskrnl BgpDisplayEarlyBugCheck prologue."
            )
    else:
        print(
            "[-] Warning: Could not locate 32-bit ntoskrnl BgpDisplayEarlyBugCheck signature."
        )

    return data, report


def _assemble_kernel_x64_display_remap_cave(
    cave_rva: int, mapped_rva: int, notsup_rva: int, fallthrough_rva: int
) -> bytes:
    """
    Assembles a small position-independent x64 cave for ntoskrnl!BgpFwInitializeDisplay.
    In Phase -1 (ecx == edx): accepts winload's pre-mapped framebuffer VA (even a low VA).
    In Phase 0 (ecx != edx): if winload mapped the framebuffer into a temporary low VA
    (sign bit 63 == 0) and stashed the raw 64-bit physical address in [rdi+0x18], restores
    [rdi+0x20] = raw PA and falls through to MmMapIoSpaceEx so the framebuffer is mapped
    permanently into kernel I/O space before MmInitSystem discards winload's low PTEs.
    """
    code = bytearray()

    def emit(b: bytes):
        code.extend(b)

    # cmp ecx, edx; jne .phase0
    emit(b"\x39\xD1\x75")
    jne_phase0 = len(code)
    emit(b"\x00")

    # Phase -1:
    # cmp byte ptr [rdi+1], 0
    emit(b"\x80\x7F\x01\x00")
    # jnz mapped_rva
    emit(b"\x0F\x85" + struct.pack("<i", mapped_rva - (cave_rva + len(code) + 6)))
    # jmp notsup_rva
    emit(b"\xE9" + struct.pack("<i", notsup_rva - (cave_rva + len(code) + 5)))

    # .phase0:
    phase0_off = len(code)
    # cmp byte ptr [rdi+1], 0; jz fallthrough_rva
    emit(b"\x80\x7F\x01\x00")
    emit(b"\x0F\x84" + struct.pack("<i", fallthrough_rva - (cave_rva + len(code) + 6)))
    # cmp qword ptr [rdi+0x20], 0; js mapped_rva (canonical kernel VA 0xFFFF... -> keep!)
    emit(b"\x48\x83\x7F\x20\x00")
    emit(b"\x0F\x88" + struct.pack("<i", mapped_rva - (cave_rva + len(code) + 6)))
    # mov rax, [rdi+0x18]; test rax, rax; jz mapped_rva
    emit(b"\x48\x8B\x47\x18\x48\x85\xC0")
    emit(b"\x0F\x84" + struct.pack("<i", mapped_rva - (cave_rva + len(code) + 6)))
    # mov [rdi+0x20], rax; and qword ptr [rdi+0x18], 0; mov byte ptr [rdi+1], 0; jmp fallthrough_rva
    emit(b"\x48\x89\x47\x20\x48\x83\x67\x18\x00\xC6\x47\x01\x00")
    emit(b"\xE9" + struct.pack("<i", fallthrough_rva - (cave_rva + len(code) + 5)))

    code[jne_phase0] = (phase0_off - (jne_phase0 + 1)) & 0xFF
    return bytes(code)


def _patch_kernel_early_bugcheck_x64(pe: pefile.PE, data: bytearray) -> tuple:
    """
    Patches 64-bit x64 ntoskrnl.exe (Windows 10/11) for early bugcheck restoration:
      1. Expands BgpFwInitialize Phase -1 BgpHeapInit from 16 KB (static .data bitmap)
         to 112 KB heap + 16 KB in-buffer bitmap inside BgContext->ScratchBuffer.
      2. Hooks BgpFwInitializeDisplay so that if winload mapped the framebuffer into a
         temporary low boot VA for Phase -1, Phase 0 cleanly restores the stashed raw PA
         and remaps it permanently via MmMapIoSpaceEx.
    """
    report = {
        "kernel_heap_expanded": False,
        "kernel_display_remap_patched": False,
        "static_console_kernel": False,
    }

    has_dynamic_console = b"\x10\x5E\x00\x00" in data
    if not has_dynamic_console:
        report["static_console_kernel"] = True
        print(
            "[*] Notice: 64-bit ntoskrnl uses a static early boot console; "
            "Phase -1 heap expansion is not needed."
        )
    else:
        # Match in BgpFwInitialize:
        #   0D 04 0C 00 00          or eax, 0xC04
        #   89 05 ....              mov [BgpFlags], eax
        #   ...
        #   4C 8D 05 <disp32>       lea r8, [rip + BgpStaticBitmap] (7 bytes, RIP-relative, no reloc)
        #   BA 00 40 00 00          mov edx, 0x4000                 (5 bytes)
        #   E8 <disp32>             call BgpHeapInit
        pat_unpatched = re.compile(
            rb"\x0D\x04\x0C\x00\x00\x89\x05.{4}.{20,100}?(\x4C\x8D\x05.{4}\xBA\x00\x40\x00\x00)\xE8",
            re.DOTALL,
        )
        pat_patched = re.compile(
            rb"\x0D\x04\x0C\x00\x00\x89\x05.{4}.{20,100}?(\xBA\x00\xC0\x01\x00\x4C\x8D\x04\x11\x90\x90\x90)\xE8",
            re.DOTALL,
        )

        m = pat_unpatched.search(data)
        if m:
            hs, he = m.span(1)
            hrva = pe.get_rva_from_offset(hs)
            # Replace 12 bytes in-place:
            #   BA 00 C0 01 00   mov edx, 0x1C000   (5 bytes)
            #   4C 8D 04 11      lea r8, [rcx+rdx]  (4 bytes)
            #   90 90 90         nop; nop; nop      (3 bytes)
            data[hs:he] = bytes.fromhex("BA00C001004C8D0411909090")
            report["kernel_heap_expanded"] = True
            print(
                f"[+] Expanded 64-bit ntoskrnl BgpHeapInit at 0x{hs:X} (RVA 0x{hrva:X}: "
                f"112 KB heap + 16 KB in-buffer bitmap)."
            )
        elif pat_patched.search(data):
            report["kernel_heap_expanded"] = True
            print("[*] Notice: 64-bit ntoskrnl BgpHeapInit is already expanded.")
        else:
            print(
                "[-] Warning: Could not locate 64-bit ntoskrnl BgpFwInitialize BgpHeapInit call."
            )

    # 2. Hook BgpFwInitializeDisplay for Phase 0 low-VA -> MmMapIoSpaceEx remap:
    #    40 38 37 0F 84 <jz_ret>        ; cmp [rdi], sil; jz ...
    #    40 38 77 01 0F 85 <jnz_mapped> ; cmp [rdi+1], sil; jnz already_mapped_ok (10 bytes)
    #    3B CA 0F 84 <jz_notsup>        ; cmp ecx, edx; jz return_not_supported   (8 bytes)
    pat_disp_unpatched = re.compile(
        rb"\x40\x38\x37\x0F\x84.{4}(\x40\x38\x77\x01\x0F\x85(.{4})\x3B\xCA\x0F\x84(.{4}))",
        re.DOTALL,
    )
    pat_disp_patched = re.compile(
        rb"\x40\x38\x37\x0F\x84.{4}\xE9.{4}\x90{13}",
        re.DOTALL,
    )
    m_disp = pat_disp_unpatched.search(data)
    if m_disp:
        hook_off = m_disp.start(1)
        hook_end_off = m_disp.end(1)
        hook_rva = pe.get_rva_from_offset(hook_off)
        fallthrough_rva = pe.get_rva_from_offset(hook_end_off)
        jnz_next_rva = pe.get_rva_from_offset(m_disp.end(2))
        mapped_rva = (jnz_next_rva + struct.unpack("<i", m_disp.group(2))[0]) & 0xFFFFFFFF
        jz_next_rva = pe.get_rva_from_offset(m_disp.end(3))
        notsup_rva = (jz_next_rva + struct.unpack("<i", m_disp.group(3))[0]) & 0xFFFFFFFF

        probe = _assemble_kernel_x64_display_remap_cave(0, mapped_rva, notsup_rva, fallthrough_rva)
        cave_info = _find_exec_cave(pe, data, len(probe))
        if cave_info is not None:
            sec, cave_off, cave_rva = cave_info
            cave_bytes = _assemble_kernel_x64_display_remap_cave(
                cave_rva, mapped_rva, notsup_rva, fallthrough_rva
            )
            data[cave_off : cave_off + len(cave_bytes)] = cave_bytes
            new_vsize = (cave_off - sec.PointerToRawData) + len(cave_bytes)
            if new_vsize > sec.Misc_VirtualSize:
                _bump_section_vsize(sec, data, new_vsize)

            jmp_rel = cave_rva - (hook_rva + 5)
            data[hook_off:hook_end_off] = b"\xE9" + struct.pack("<i", jmp_rel) + (b"\x90" * 13)
            sec_name = sec.Name.decode("latin1", errors="ignore").rstrip("\x00")
            report["kernel_display_remap_patched"] = True
            print(
                f"[+] Patched 64-bit ntoskrnl BgpFwInitializeDisplay Phase 0 remap at 0x{hook_off:X} -> "
                f"{sec_name} cave RVA 0x{cave_rva:X} ({len(cave_bytes)} bytes)."
            )
        else:
            print("[-] Warning: No executable code cave available in 64-bit ntoskrnl for display remap.")
    elif pat_disp_patched.search(data):
        report["kernel_display_remap_patched"] = True
        print("[*] Notice: 64-bit ntoskrnl BgpFwInitializeDisplay Phase 0 remap is already applied.")
    elif not report["static_console_kernel"]:
        print("[-] Warning: Could not locate 64-bit ntoskrnl BgpFwInitializeDisplay hook site.")

    return data, report


def patch_kernel_early_bugcheck_bytes(data: bytearray) -> tuple:
    """Dispatches early bugcheck restoration patches for x86 or x64 ntoskrnl.exe."""
    pe = pefile.PE(data=bytes(data), fast_load=True)
    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x014C:
            return _patch_kernel_early_bugcheck_x86(pe, data)
        elif machine == 0x8664:
            return _patch_kernel_early_bugcheck_x64(pe, data)
        else:
            print(f"[-] Warning: Unsupported PE machine type 0x{machine:04X} for kernel early bugcheck patch.")
            return data, {}
    finally:
        pe.close()


def patch_winload_early_bugcheck_file(
    input_path: str, output_path: str = None, **kwargs
) -> bool:
    """Patches a winload.exe or winload.efi file (x86 or x64) to restore early bugcheck support."""
    if not os.path.exists(input_path):
        print(f"[-] Error: winload binary not found: {input_path}")
        return False
    if output_path is None:
        output_path = input_path

    print(f"[*] Applying early bugcheck winload patch to: {input_path}")
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    modified_data, _report = patch_winload_early_bugcheck_bytes(data)

    with open(output_path, "wb") as f:
        f.write(modified_data)

    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True


@register_patcher("early_bugcheck")
def patch_early_bugcheck_file(
    input_path: str, output_path: str = None, **kwargs
) -> bool:
    """
    Standalone registered patcher ('early_bugcheck').
    Auto-detects whether the target binary is ntoskrnl.exe or winload.exe/winload.efi
    (x86 or x64) and applies the corresponding early bugcheck restoration patch.
    Note: Both ntoskrnl.exe and winload.exe/winload.efi must be patched together.
    """
    if not os.path.exists(input_path):
        print(f"[-] Error: Target binary not found: {input_path}")
        return False
    if output_path is None:
        output_path = input_path

    base = os.path.basename(input_path).lower()
    with open(input_path, "rb") as f:
        data = bytearray(f.read())

    is_winload = "winload" in base or (
        b"\x0E\x00\x00\xD0" in data and b"\x0D\x04\x0C\x00\x00" not in data
    )

    if is_winload:
        modified_data, _report = patch_winload_early_bugcheck_bytes(data)
    else:
        modified_data, _report = patch_kernel_early_bugcheck_bytes(data)

    with open(output_path, "wb") as f:
        f.write(modified_data)

    if not fix_pe_checksum(output_path):
        print("[-] Error: Failed to recalculate PE Checksum.")
        return False
    print("[+] Recalculated and updated PE Checksum successfully.")
    return True
