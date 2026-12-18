"""Recovered core of the Win11 24H2..26H2 legacy ntoskrnl patcher.

The original monolith lived in the old ``ntoskrnl_legacy_patcher.exe``.  Its
code is kept here as a normal :mod:`src.core.ops` implementation for the
algorithmic parts that byte-pattern ``.popf`` rules cannot express: dynamic
POPCNT thunk scanning, the 24H2 #UD handler, CPU feature gates, and the timer
/ 8254 PIT restoration passes.

All machine-code bytes are supplied by ``patches/ntoskrnl/legacy_24h2.popf``
payloads (assembled under ``patches/asm/``); this module only wires them.
"""

from __future__ import annotations

import struct

DEFAULT_SHIM = b""
UD_24H2_BIN = b""
POPCNT_CORE_BIN = b""
TIMER_8254_MAGIC = b"WINPOPBIT_8254!"
CX16_PATTERNS = [(bytes.fromhex('f0480fc70f'), bytes.fromhex('41514c8d0f'), '[rdi]'), (bytes.fromhex('f0480fc70e'), bytes.fromhex('41514c8d0e'), '[rsi]'), (bytes.fromhex('f0490fc708'), bytes.fromhex('41514d8d08'), '[r8]'), (bytes.fromhex('f0490fc70a'), bytes.fromhex('41514d8d0a'), '[r10]'), (bytes.fromhex('f0490fc70b'), bytes.fromhex('41514d8d0b'), '[r11]'), (bytes.fromhex('f0490fc70e'), bytes.fromhex('41514d8d0e'), '[r14]'), (bytes.fromhex('f0490fc70f'), bytes.fromhex('41514d8d0f'), '[r15]'), (bytes.fromhex('f0480fc74f20'), bytes.fromhex('41514c8d4f20'), '[rdi+0x20]'), (bytes.fromhex('f0490fc74920'), bytes.fromhex('41514d8d4920'), '[r9+0x20]'), (bytes.fromhex('f0490fc74810'), bytes.fromhex('41514d8d4810'), '[r8+0x10]'), (bytes.fromhex('f0490fc74820'), bytes.fromhex('41514d8d4820'), '[r8+0x20]'), (bytes.fromhex('f0490fc78800010000'), bytes.fromhex('41514d8d8800010000'), '[r8+0x100]'), (bytes.fromhex('f0490fc78850010000'), bytes.fromhex('41514d8d8850010000'), '[r8+0x150]'), (bytes.fromhex('f0490fc78860010000'), bytes.fromhex('41514d8d8860010000'), '[r8+0x160]'), (bytes.fromhex('f0490fc74e20'), bytes.fromhex('41514d8d4e20'), '[r14+0x20]')]
EXTRA_CX16 = [(bytes.fromhex('f0490fc78840010000'), bytes.fromhex('41514d8d8840010000'), '[r8+0x140]'), (bytes.fromhex('f0490fc74910'), bytes.fromhex('41514d8d4910'), '[r9+0x10]')]


def set_runtime_blobs(shim: bytes, ud24: bytes, popcnt_core: bytes) -> None:
    global DEFAULT_SHIM, UD_24H2_BIN, POPCNT_CORE_BIN
    DEFAULT_SHIM = bytes(shim)
    UD_24H2_BIN = bytes(ud24)
    POPCNT_CORE_BIN = bytes(popcnt_core)


IMAGE_SCN_MEM_EXECUTE = 536870912
IMAGE_SCN_MEM_READ = 1073741824
IMAGE_SCN_MEM_NOT_PAGED = 134217728
IMAGE_SCN_MEM_DISCARD = 33554432
IMAGE_SCN_CNT_CODE = 32

def align_up(v, a):
    return (((v + a) - 1) & (~(a - 1)))

def pe_checksum(buf, csum_off):
    struct.pack_into('<I', buf, csum_off, 0)
    s = 0
    n = len(buf)
    for i in range(0, (n - (n & 1)), 2):
        s += (buf[i] | (buf[(i + 1)] << 8))
        s = ((s & 65535) + (s >> 16))
    if n & 1:
        s += buf[-1]
        s = ((s & 65535) + (s >> 16))
    s = ((s & 65535) + (s >> 16))
    return ((s + n) & 4294967295)

class PEImage:
    def __init__(self, data):
        self.data = data
        self.pe_off = struct.unpack_from('<I', data, 60)[0]
        if data[self.pe_off:(self.pe_off + 4)] != b'PE\x00\x00':
            raise ValueError('Not a valid PE file')
        self.opt_off = self.pe_off + 24
        magic = struct.unpack_from('<H', data, self.opt_off)[0]
        if magic != 523:
            mach = struct.unpack_from('<H', data, (self.pe_off + 4))[0]
            raise ValueError(f"Not a PE32+ (x64) executable (Machine=0x{mach:04X}, Magic=0x{magic:04X}; 32-bit x86 kernels do not use x64 CMPXCHG16B)")
        self.num_sec = struct.unpack_from('<H', data, (self.pe_off + 6))[0]
        self.opt_size = struct.unpack_from('<H', data, (self.pe_off + 20))[0]
        self.sec_off = self.opt_off + self.opt_size
        self.image_base = struct.unpack_from('<Q', data, (self.opt_off + 24))[0]
        self.sec_align = struct.unpack_from('<I', data, (self.opt_off + 32))[0]
        self.file_align = struct.unpack_from('<I', data, (self.opt_off + 36))[0]
        self.size_of_image_off = self.opt_off + 56
        self.size_of_headers = struct.unpack_from('<I', data, (self.opt_off + 60))[0]
        self.csum_off = self.opt_off + 64
        self.sections = []
        self._load_sections()

    def _load_sections(self):
        self.sections = []
        for i in range(self.num_sec):
            o = (self.sec_off + (i * 40))
            name = self.data[o:(o + 8)].rstrip(b'\x00').decode('latin1')
            vsz, rva, rsz, roff = struct.unpack_from('<IIII', self.data, (o + 8))
            ch = struct.unpack_from('<I', self.data, (o + 36))[0]
            self.sections.append({'idx': i, 'hdr_off': o, 'name': name, 'vsz': vsz, 'rva': rva, 'rsz': rsz, 'roff': roff, 'ch': ch})

    def get_section(self, name):
        for s in self.sections:
            if not s['name'] == name:
                continue
            return s

    def rva_to_off(self, rva):
        for s in self.sections:
            if s['rva'] <= rva:
                if not rva < (s['rva'] + max(s['vsz'], s['rsz'])):
                    continue
            else:
                pass
            return (s['roff'] + (rva - s['rva']))
        raise ValueError(f"RVA 0x{rva:X} not mapped")

    def alloc_data_bss_lock(self):
        sec = self.get_section('.data')
        if sec is None:
            raise RuntimeError('.data section not found')
        lock_rva = align_up((sec['rva'] + sec['vsz']), 16)
        new_vsz = ((lock_rva + 16) - sec['rva'])
        page_end = align_up((sec['rva'] + sec['vsz']), self.sec_align)
        if (lock_rva + 16) > page_end:
            raise RuntimeError('.data BSS page is full; cannot reserve 16-byte lock without moving sections')
        struct.pack_into('<I', self.data, (sec['hdr_off'] + 8), new_vsz)
        sec['vsz'] = new_vsz
        return lock_rva

    def find_or_alloc_exec_cave(self, size, preferred_names):
        """Return (rva, file_off, section_name) for a 16-byte aligned non-paged executable cave."""
        ordered = []
        for pname in (list(preferred_names) + ['.udshim']):
            s = self.get_section(pname)
            if s is None:
                continue
            if not s not in ordered:
                continue
            ordered.append(s)
        for s in ordered:
            if s['rsz'] == 0:
                continue
            start_rel = align_up(s['vsz'], 16)
            if not (start_rel + size) <= s['rsz']:
                continue
            off = s['roff'] + start_rel
            region = self.data[off:(off + size)]
            if not all((b in (0, 204) for b in region)):
                continue
            new_vsz = start_rel + size
            new_ch = (((s['ch'] | IMAGE_SCN_MEM_NOT_PAGED) | IMAGE_SCN_MEM_EXECUTE) | IMAGE_SCN_MEM_READ)
            struct.pack_into('<I', self.data, (s['hdr_off'] + 8), new_vsz)
            struct.pack_into('<I', self.data, (s['hdr_off'] + 36), new_ch)
            s['vsz'] = new_vsz
            s['ch'] = new_ch
            return ((s['rva'] + start_rel), off, s['name'])
        hdr_end = (self.sec_off + (self.num_sec * 40))
        if (hdr_end + 40) > self.size_of_headers:
            raise RuntimeError('No free space in PE section header table to append .udshim')
        last = max(self.sections, key=(lambda x: x['rva']))
        new_rva = align_up((last['rva'] + max(last['vsz'], last['rsz'])), self.sec_align)
        sec_dir_off = ((self.opt_off + 112) + 32)
        cert_off, cert_sz = struct.unpack_from('<II', self.data, sec_dir_off)
        if cert_off and cert_sz and (cert_off + cert_sz) == len(self.data):
            del self.data[cert_off:]
        struct.pack_into('<II', self.data, sec_dir_off, 0, 0)
        new_roff = align_up(len(self.data), self.file_align)
        if len(self.data) < new_roff:
            self.data.extend((b'\x00' * (new_roff - len(self.data))))
        sec_raw_sz = align_up(max(size, 4096), self.file_align)
        self.data.extend((b'\x00' * sec_raw_sz))
        new_ch = (((IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) | IMAGE_SCN_MEM_READ) | IMAGE_SCN_MEM_NOT_PAGED)
        hdr = struct.pack('<8sIIIIIIHHI', b'.udshim\x00', size, new_rva, sec_raw_sz, new_roff, 0, 0, 0, 0, new_ch)
        self.data[hdr_end:(hdr_end + 40)] = hdr
        self.num_sec += 1
        struct.pack_into('<H', self.data, (self.pe_off + 6), self.num_sec)
        new_soi = align_up((new_rva + sec_raw_sz), self.sec_align)
        struct.pack_into('<I', self.data, self.size_of_image_off, new_soi)
        self._load_sections()
        return (new_rva, new_roff, '.udshim')

def find_ki_invalid_opcode_fault(pe):
    """Locate KiInvalidOpcodeFault via trap prologue pattern + INITDATA IDT table cross-check."""
    text = pe.get_section('.text')
    if text is None:
        raise RuntimeError('.text section not found')
    tb = pe.data[text['roff']:(text['roff'] + text['rsz'])]
    pat = b'H\x81\xecX\x01\x00\x00H\x8d\xac$\x80\x00\x00\x00'
    traps = []
    pos = 0
    while True:
        idx = tb.find(pat, pos)
        if idx == -1:
            break
        if idx >= 5:
            traps.append(((text['rva'] + idx) - 5))
        pos = idx + 1
    if len(traps) <= 6:
        raise RuntimeError(f"Expected >= 7 trap prologues in .text, found {len(traps)}")
    candidate = traps[6]
    off = pe.rva_to_off(candidate)
    if pe.data[off:(off + 5)] != b'H\x83\xec\x08U':
        raise RuntimeError(f"KiInvalidOpcodeFault candidate 0x{candidate:X} prologue is {pe.data[off:(off + 5)].hex()}, expected 4883ec0855 (already patched?)")
    initdata = pe.get_section('INITDATA')
    if initdata is not None:
        va_bytes = struct.pack('<Q', (pe.image_base + candidate))
        idb = pe.data[initdata['roff']:(initdata['roff'] + initdata['rsz'])]
        if idb.find(va_bytes) == -1:
            print(f"[WARN] 0x{candidate:X} not found in INITDATA table; proceeding with traps[6]")
    return candidate

def decode_popcnt64_insn(buf, pos):
    """
    Decode 64-bit `F3 4x 0F B8 ModRM [SIB] [disp]`.
    Returns (insn_len, push_src_bytes, pop_dst_bytes) or None.
    """
    rex = buf[(pos + 1)]
    if 72 <= rex:
        if not rex <= 79:
            return None
            rex
            return None
    modrm = buf[(pos + 4)]
    mod = ((modrm >> 6) & 3)
    reg = (((modrm >> 3) & 7) | ((rex & 4) << 1))
    rm = ((modrm & 7) | ((rex & 1) << 3))
    idx_ext = ((rex & 2) << 2)
    pop_dst = bytes((88 + reg,)) if reg < 8 else b'\x41' + bytes((88 + (reg - 8),))
    if mod == 3:
        push_src = bytes((80 + rm,)) if rm < 8 else b'\x41' + bytes((80 + (rm - 8),))
        return (5, push_src, pop_dst)
    cur = 5
    has_sib = (rm & 7) == 4
    sib = 0
    if has_sib:
        sib = buf[(pos + cur)]
        cur += 1
    disp_len = 0
    if mod == 0:
        if (rm & 7) == 5:
            return None
        if has_sib and (sib & 7) == 5:
            disp_len = 4
    elif mod == 1:
        disp_len = 1
    elif mod == 2:
        disp_len = 4
    disp_bytes = bytes(buf[(pos + cur):((pos + cur) + disp_len)])
    total_len = cur + disp_len
    new_rex = 64
    if rex & 1:
        new_rex |= 1
    if rex & 2:
        new_rex |= 2
    new_modrm = (((mod << 6) | 48) | (modrm & 7))
    if has_sib and ((sib & 7) | ((rex & 1) << 3)) == 4:
        if mod == 0:
            new_modrm = 116
            disp_bytes = b'\x08'
        elif mod == 1:
            d = (struct.unpack('b', disp_bytes)[0] + 8)
            if -128 <= d <= 127:
                disp_bytes = struct.pack('b', d)
            else:
                new_modrm = 180
                disp_bytes = struct.pack('<i', d)
        elif mod == 2:
            d = (struct.unpack('<i', disp_bytes)[0] + 8)
            disp_bytes = struct.pack('<i', d)
    push_src = bytearray()
    if new_rex != 64:
        push_src.append(new_rex)
    push_src.append(255)
    push_src.append(new_modrm)
    if has_sib:
        push_src.append(sib)
    push_src.extend(disp_bytes)
    return (total_len, bytes(push_src), pop_dst)

def scan_ring0_popcnt64(pe):
    sites = []
    for s in pe.sections:
        if not (s['ch'] & IMAGE_SCN_MEM_EXECUTE):
            continue
        if s['name'] in ('.udshim',):
            continue
        end = (s['roff'] + min(s['vsz'], s['rsz']))
        pos = s['roff']
        while pos < (end - 4):
            if pe.data[pos] == 243 and 72 <= pe.data[(pos + 1)] <= 79 and pe.data[(pos + 2)] == 15 and pe.data[(pos + 3)] == 184:
                dec = decode_popcnt64_insn(pe.data, pos)
                if dec is not None:
                    tlen, push_src, pop_dst = dec
                    sites.append((pos, (s['rva'] + (pos - s['roff'])), tlen, (push_src, pop_dst)))
                    pos += tlen
                else:
                    pos += 1
            else:
                pos += 1
    return sites

def get_pe_build_number(pe):
    """Read Windows build number from .rsrc VS_FIXEDFILEINFO (e.g. 26100, 26200, 26300, 29712)."""
    rsrc = pe.get_section('.rsrc')
    search_buf = pe.data[rsrc['roff']:(rsrc['roff'] + rsrc['rsz'])] if rsrc else pe.data
    idx = search_buf.find(b'\xbd\x04\xef\xfe')
    if idx != -1 and (idx + 16) <= len(search_buf):
        _, ls = struct.unpack_from('<II', search_buf, (idx + 8))
        return ((ls >> 16) & 65535)
    return 0

def apply_timer_patches(pe, timer_mode):
    """Apply HPET un-blacklist or APIC-invariant + No-HLT patches (24H2..26H2 / 27H2)."""
    notes = []
    if timer_mode == 'none':
        return notes
    if timer_mode == '8254' and TIMER_8254_MAGIC in pe.data:
        return notes
    text = pe.get_section('.text')
    tx_off, tx_end = text['roff'], text['roff'] + min(text['vsz'], text['rsz'])
    if timer_mode == 'hpet':
        sig = bytes.fromhex('81fbde100000750c')
        idx = pe.data.find(sig, tx_off, tx_end)
        if idx != -1:
            pe.data[(idx + 6)] = 235
            rva = (text['rva'] + (idx - tx_off))
            notes.append(f"HalpHpetDiscover NVIDIA 0x10DE un-blacklisted @ RVA 0x{rva:08X}")
            return notes
        notes.append('[WARN] HalpHpetDiscover 0x10DE signature not found')
        return notes
    if timer_mode in ('apic', 'apic-nohlt'):
        sig_fam = bytes.fromhex('80784015')
        idx = pe.data.find(sig_fam, tx_off, tx_end)
        if idx != -1:
            fn_start = pe.data.rfind(bytes.fromhex('4055488bec'), max(tx_off, (idx - 384)), idx)
            if fn_start != -1:
                pe.data[fn_start:(fn_start + 3)] = bytes.fromhex('b001c3')
                rva = (text['rva'] + (fn_start - tx_off))
                notes.append(f"HalpApicTimerIsInvariant -> mov al,1;ret @ RVA 0x{rva:08X}")
            else:
                notes.append('[WARN] HalpApicTimerIsInvariant prologue not found')
        else:
            notes.append('[WARN] HalpApicTimerIsInvariant Family<0x15 signature not found')
        if timer_mode == 'apic':
            return notes
        hlt1 = pe.data.find(bytes.fromhex('fbf4c3'), tx_off, tx_end)
        if hlt1 != -1 and pe.data[(hlt1 - 1)] in (40, 144, 204):
            pe.data[(hlt1 + 1)] = 144
            rva = (text['rva'] + (hlt1 - tx_off))
            notes.append(f"HalProcessorIdle HLT->NOP @ RVA 0x{rva:08X}")
        miniex = pe.get_section('MINIEX')
        if miniex is not None:
            m_off, m_end = miniex['roff'], miniex['roff'] + min(miniex['vsz'], miniex['rsz'])
            p = m_off
            m_cnt = 0
            while True:
                k = pe.data.find(bytes.fromhex('fbf4fac3'), p, m_end)
                if k == -1:
                    break
                if k > m_off and pe.data[(k - 1)] == 144:
                    pe.data[(k - 1):(k + 4)] = bytes.fromhex('fb9090fac3')
                else:
                    pe.data[(k + 1)] = 144
                m_cnt += 1
                p = k + 4
            if m_cnt:
                notes.append(f"MINIEX idle HLT->NOP ({m_cnt} sites)")
        return notes
    if timer_mode == '8254':
        init_off = pe.data.find(bytes.fromhex('b80200000033d2b9100100400f30'), tx_off, tx_end)
        stop_off = pe.data.find(bytes.fromhex('33c0b91001004033d20f30c3'), tx_off, tx_end)
        arm_off = pe.data.find(bytes.fromhex('498bd0498bc048c1ea20b9110100400f30'), tx_off, tx_end)
        ack_off = pe.data.find(bytes.fromhex('658b0425a4010000488d0440488b44c1'), tx_off, tx_end)
        if min(init_off, stop_off, arm_off, ack_off) == -1:
            raise RuntimeError('8254 PIT: required HalpHvWatchdog*/Ack signatures not found in this kernel.')
        cpuid_off = pe.data.rfind(bytes.fromhex('b8030000400fa2'), max(tx_off, (init_off - 512)), init_off)
        disc_off = pe.data.rfind(bytes.fromhex('48895c240855'), max(tx_off, (cpuid_off - 128)), cpuid_off) if cpuid_off != -1 else -1
        caps_off = pe.data.find(bytes.fromhex('20800200'), cpuid_off, init_off) if cpuid_off != -1 else -1
        reg_call_off = pe.data.find(b'\xe8', caps_off, (caps_off + 16)) if caps_off != -1 else -1
        if min(cpuid_off, disc_off, caps_off, reg_call_off) == -1:
            raise RuntimeError('8254 PIT: HalpHvWatchdogDiscover / HalpTimerRegister signature not found.')
        def off_to_rva(off):
            return (text['rva'] + (off - tx_off))

        init_rva = off_to_rva(init_off)
        stop_rva = off_to_rva(stop_off)
        arm_rva = off_to_rva(arm_off)
        ack_rva = off_to_rva(ack_off)
        disc_rva = off_to_rva(disc_off)
        reg_call_rva = off_to_rva(reg_call_off)
        halp_timer_reg_rva = ((reg_call_rva + 5) + struct.unpack_from('<i', pe.data, (reg_call_off + 1))[0])
        data_sec = pe.get_section('.data')
        if data_sec is None:
            raise RuntimeError('8254 PIT: .data section not found.')
        d_start = data_sec['roff']
        d_end = (d_start + min(data_sec['vsz'], data_sec['rsz']))
        desc_off = -1
        scan = ((((d_start + 8192) + 15) // 16) * 16)
        while (scan + 144) <= d_end:
            if pe.data[scan:(scan + 144)] == b'\x00' * 144:
                desc_off = scan
                break
            scan += 16
        if desc_off == -1:
            raise RuntimeError('8254 PIT: no 0x90-byte zero cave found in .data.')
        desc_rva = (data_sec['rva'] + (desc_off - d_start))
        cave_rva, cave_off, cave_sec = pe.find_or_alloc_exec_cave(
            256 + len(TIMER_8254_MAGIC), ['fothk', 'PAGELK', 'KVASCODE', '.text']
        )
        stub_disc_rva = cave_rva
        stub_arm_rva = cave_rva + 144
        stub_madt_rva = cave_rva + 208
        pe.data[init_off:(init_off + 3)] = bytes.fromhex('33c0c3')
        pe.data[stop_off:(stop_off + 1)] = b'\xc3'
        pe.data[ack_off:(ack_off + 1)] = b'\xc3'
        pe.data[arm_off:(arm_off + 5)] = (b'\xe9' + struct.pack('<i', (stub_arm_rva - (arm_rva + 5))))
        pe.data[disc_off:(disc_off + 5)] = (b'\xe9' + struct.pack('<i', (stub_disc_rva - (disc_rva + 5))))
        struct.pack_into('<II', pe.data, (desc_off + 0), 1, 144)
        struct.pack_into('<IQ', pe.data, (desc_off + 100), 16, 1193182)
        struct.pack_into('<IIIII', pe.data, (desc_off + 116), 352, 0, 0, 0, 0)
        struct.pack_into('<I', pe.data, (desc_off + 136), 4)
        def _lea_rip(reg_code, cur_rva, target_rva):
            return (bytes([72, 141, (5 | (reg_code << 3))]) + struct.pack('<i', (target_rva - (cur_rva + 7))))

        dc = bytearray()
        cur = stub_disc_rva
        def _emit(b):
            nonlocal cur
            dc.extend(b)
            cur += len(b)

        _emit(b'H\x83\xec(')
        _emit(_lea_rip(1, cur, desc_rva))
        _emit(_lea_rip(0, cur, init_rva))
        _emit(b'H\x89A\x08')
        _emit(_lea_rip(0, cur, ack_rva))
        _emit(b'H\x89A\x18')
        _emit(_lea_rip(0, cur, arm_rva))
        _emit(b'H\x89A ')
        _emit(_lea_rip(0, cur, stop_rva))
        _emit(b'H\x89A(')
        _emit(b'3\xd2')
        _emit((b'\xe8' + struct.pack('<i', (halp_timer_reg_rva - (cur + 5)))))
        _emit(b'H\x83\xc4(\xc3')
        if not len(dc) <= 144:
            raise AssertionError
        pe.data[cave_off:(cave_off + 144)] = dc.ljust(144, b'\xcc')
        arm_stub = bytes.fromhex('83ea0283fa017606b8bb0000c0c34181f8a9040000730641b8a90400009cfab034ba43000000ee418ac041c1e808ba40000000ee418ac0ee9d33c0c3')
        pe.data[(cave_off + 144):(cave_off + 208)] = arm_stub.ljust(64, b'\xcc')
        madt_call_off = -1
        p_m = tx_off
        while True:
            k = pe.data.find(bytes.fromhex('8b4f04488d542470e8'), p_m, tx_end)
            if k == -1:
                break
            if pe.data[(k - 9):(k - 7)] == bytes.fromhex('80f9') and pe.data[(k - 18):(k - 16)] == bytes.fromhex('80fa'):
                madt_call_off = k + 8
                break
            p_m = k + 1
        if madt_call_off != -1:
            madt_call_rva = off_to_rva(madt_call_off)
            gsi_to_line_rva = ((madt_call_rva + 5) + struct.unpack_from('<i', pe.data, (madt_call_off + 1))[0])
            pe.data[madt_call_off:(madt_call_off + 5)] = (b'\xe8' + struct.pack('<i', (stub_madt_rva - (madt_call_rva + 5))))
            madt_hook = bytearray.fromhex('807f03007506b8010000c0c3')
            madt_hook += (b'\xe9' + struct.pack('<i', (gsi_to_line_rva - ((stub_madt_rva + len(madt_hook)) + 5))))
            pe.data[(cave_off + 208):(cave_off + 256)] = madt_hook.ljust(48, b'\xcc')
            notes.append(f"MADT IRQ0->Inti00 skip hook @ RVA 0x{madt_call_rva:08X} -> 0x{stub_madt_rva:08X}")
        else:
            notes.append('[WARN] MADT Type 2 override site not found')
        pe.data[(cave_off + 256):(cave_off + 256 + len(TIMER_8254_MAGIC))] = TIMER_8254_MAGIC
        notes.append(f"8254 PIT restored (Caps=0x160, Mode2+CLI): Discover 0x{disc_rva:08X} -> 0x{stub_disc_rva:08X} ({cave_sec}), Desc .data 0x{desc_rva:08X}, Arm 0x{arm_rva:08X} -> 0x{stub_arm_rva:08X}")
        return notes
    raise ValueError(f"Unknown timer mode: {timer_mode}")

def patch_24h2_26h2_kernel(pe, pop_sites, timer_mode, ud_rva_override=None, cfg=None):
    """Patch Win11 24H2 / 25H2 / 26H2 (Germanium branch) according to selected missing CPU features."""
    if cfg is None:
        cfg = {'cx16': True, 'lahf': True, 'prefetchw': True, 'popcnt': True}
    need_cx16 = cfg.get('cx16', True)
    need_lahf = cfg.get('lahf', True)
    need_pw = cfg.get('prefetchw', True)
    need_pop = cfg.get('popcnt', True)
    ki_ud_rva = ud_rva_override if ud_rva_override is not None else find_ki_invalid_opcode_fault(pe)
    ki_ud_off = pe.rva_to_off(ki_ud_rva)
    extra_notes = []
    lock_rva = 0
    shim_rva = 0
    shim_off = -1
    shim_len = 0
    shim_sec = '-'
    cx_patched = 0
    cx_unmatched = []
    if need_cx16:
        lock_rva = pe.alloc_data_bss_lock()
        shim_blob = bytearray(DEFAULT_SHIM)
        extra_offsets = {}
        for cx_pat, lea_prefix, label in EXTRA_CX16:
            th_off = len(shim_blob)
            extra_offsets[cx_pat] = (th_off, label)
            shim_blob.extend(lea_prefix)
            rel = (0 - (len(shim_blob) + 5))
            shim_blob.extend((b'\xe9' + struct.pack('<i', rel)))
            continue
        shim_len = len(shim_blob)
        p_lock = shim_blob.find(b'D3"\x11')
        shim_rva, shim_off, shim_sec = pe.find_or_alloc_exec_cave(len(shim_blob), ['.text', 'KVASCODE', 'PAGELK', 'fothk'])
        struct.pack_into('<i', shim_blob, p_lock, (lock_rva - ((shim_rva + p_lock) + 4)))
        pe.data[shim_off:(shim_off + len(shim_blob))] = shim_blob
        thunk_rvas = {}
        for cx_pat, th_sig, label in CX16_PATTERNS:
            idx = shim_blob.find(th_sig)
            thunk_rvas[cx_pat] = ((shim_rva + idx), label)
            continue
        for cx_pat, (th_off, label) in extra_offsets.items():
            thunk_rvas[cx_pat] = ((shim_rva + th_off), label)
            continue
        for s in pe.sections:
            if (not (s['ch'] & IMAGE_SCN_MEM_EXECUTE) or (s['ch'] & IMAGE_SCN_MEM_DISCARD)):
                continue
            if s['name'] == '.udshim':
                continue
            end = (s['roff'] + min(s['vsz'], s['rsz']))
            pos = s['roff']
            while pos < (end - 4):
                if shim_off <= pos < (shim_off + len(shim_blob)):
                    pos = (shim_off + len(shim_blob))
                elif pe.data[pos] == 240 and pe.data[(pos + 1)] in (72, 73) and pe.data[(pos + 2)] == 15 and pe.data[(pos + 3)] == 199:
                    modrm = pe.data[(pos + 4)]
                    if (modrm & 56) == 8 and (modrm & 192) != 192:
                        site_rva = (s['rva'] + (pos - s['roff']))
                        matched = False
                        for cx_pat, (th_rva, label) in thunk_rvas.items():
                            n = len(cx_pat)
                            if not pe.data[pos:(pos + n)] == cx_pat:
                                continue
                            pe.data[pos:(pos + n)] = ((b'\xe8' + struct.pack('<i', (th_rva - (site_rva + 5)))) + (b'\x90' * (n - 5)))
                            cx_patched += 1
                            pos += n
                            matched = True
                            break
                        if not matched:
                            cx_unmatched.append((hex(site_rva), pe.data[pos:(pos + 9)].hex()))
                            pos += 5
                    else:
                        pos += 1
                else:
                    pos += 1
    if need_pop:
        unique_thunks = {}
        for _item in pop_sites:
            _unpack, _unpack0, _unpack1, _unpack2 = _item
            _unpack
            _unpack0
            _ = _unpack1
            key = _unpack2
            del _unpack, _unpack0, _unpack1, _unpack2
            if not key not in unique_thunks:
                continue
            unique_thunks[key] = None
            continue
        pc_blob = bytearray(POPCNT_CORE_BIN)
        for key in list(unique_thunks.keys()):
            push_src, pop_dst = key
            th_off = len(pc_blob)
            unique_thunks[key] = th_off
            pc_blob.extend(push_src)
            call_rel = (0 - (len(pc_blob) + 5))
            pc_blob.extend((b'\xe8' + struct.pack('<i', call_rel)))
            pc_blob.extend(pop_dst)
            pc_blob.append(195)
            continue
        pc_rva, pc_off, pc_sec = pe.find_or_alloc_exec_cave(len(pc_blob), ['PAGELK', 'KVASCODE', '.text', 'fothk'])
        pe.data[pc_off:(pc_off + len(pc_blob))] = pc_blob
        for pos, site_rva, tlen, key in pop_sites:
            th_rva = pc_rva + unique_thunks[key]
            pe.data[pos:(pos + tlen)] = ((b'\xe8' + struct.pack('<i', (th_rva - (site_rva + 5)))) + (b'\x90' * (tlen - 5)))
            continue
        extra_notes.append(f"POPCNT: {len(pop_sites)} sites -> {len(unique_thunks)} thunks ({len(pc_blob)}B in {pc_sec})")
    ud_rva = 0
    ud_len = 0
    ud_sec = '-'
    if need_cx16 or need_lahf or need_pw or need_pop:
        ud = bytearray(UD_24H2_BIN)
        ud_len = len(ud)
        p_cx = ud.find(b'D3"\x11')
        p_fb = ud.find(b'\x88wfU')
        ud_rva, ud_off, ud_sec = pe.find_or_alloc_exec_cave(len(ud), ['KVASCODE', 'PAGELK', '.text', 'fothk'])
        cx_target = shim_rva if need_cx16 else (ki_ud_rva + 5)
        struct.pack_into('<i', ud, p_cx, (cx_target - ((ud_rva + p_cx) + 4)))
        struct.pack_into('<i', ud, p_fb, ((ki_ud_rva + 5) - ((ud_rva + p_fb) + 4)))
        pe.data[ud_off:(ud_off + len(ud))] = ud
        pe.data[ki_ud_off:(ki_ud_off + 5)] = (b'\xe9' + struct.pack('<i', (ud_rva - (ki_ud_rva + 5))))
    if need_pw:
        pw_cnt = 0
        for s in pe.sections:
            if (not (s['ch'] & IMAGE_SCN_MEM_EXECUTE) or s['name'] in ('.udshim', 'KVASCODE')):
                continue
            end = (s['roff'] + min(s['vsz'], s['rsz']))
            pos = s['roff']
            while pos < (end - 2):
                if pe.data[pos] == 15 and pe.data[(pos + 1)] == 13:
                    m = pe.data[(pos + 2)]
                    if (m & 56) in (0, 8, 16, 24) and (m & 192) != 192:
                        pe.data[(pos + 1)] = 31
                        pw_cnt += 1
                        pos += 3
                    else:
                        pos += 1
                else:
                    pos += 1
            continue
        if pw_cnt:
            extra_notes.append(f"PREFETCHW->NOPL: {pw_cnt} sites")
    rdata = pe.get_section('.rdata')
    rd_off, rd_end = rdata['roff'], rdata['roff'] + min(rdata['vsz'], rdata['rsz'])
    cleared = []
    feat_rules = []
    if need_cx16:
        feat_rules.append((bytes.fromhex('010000000000000000200000020000000100000000000000'), 16, 1, 0, 'CX16'))
    if need_pop:
        feat_rules.append((bytes.fromhex('010000000000000000001000020000000d00000000000000'), 16, 13, 12, 'SSE4.2'))
    if need_lahf:
        feat_rules.append((bytes.fromhex('010000800000000001000000020000000100000000000000'), 16, 1, 0, 'LAHF_LM'))
    for pat, delta, old_b, new_b, name in feat_rules:
        fidx = pe.data.find(pat, rd_off, rd_end)
        if not fidx != -1:
            continue
        if not pe.data[(fidx + delta)] == old_b:
            continue
        pe.data[(fidx + delta)] = new_b
        cleared.append(name)
    if cleared:
        extra_notes.append(f"KiCpuFeatureTable cleared: {', '.join(cleared)}")
    pagelk = pe.get_section('PAGELK')
    pl_off, pl_end = pagelk['roff'], pagelk['roff'] + min(pagelk['vsz'], pagelk['rsz'])
    sig_cx16 = bytes.fromhex('f7442438002000000f84')
    idx = pe.data.find(sig_cx16, pl_off, pl_end)
    if idx != -1:
        rel_list = [-28, -17, -6]
        if need_cx16:
            rel_list.append(8)
        if need_lahf:
            rel_list.append(17)
        if need_pop or need_cx16 or need_lahf:
            rel_list.append(30)
        for rel_off in rel_list:
            joff = idx + rel_off
            if not pe.data[joff] == 15:
                continue
            if not pe.data[(joff + 1)] in (131, 132, 133):
                continue
            pe.data[joff:(joff + 6)] = b'\x90' * 6
            continue
        extra_notes.append(f"0x5D CPUID checks bypassed @ RVA 0x{(pagelk['rva'] + (idx - pl_off)):08X}")
    cet_sig = bytes.fromhex('b9a20600000f30f30f01e8f3410f0128f30f01ea')
    cet_idx = pe.data.find(cet_sig, pl_off, pl_end)
    if cet_idx != -1:
        pe.data[cet_idx:(cet_idx + len(cet_sig))] = (b'\x90' * len(cet_sig))
        extra_notes.append('Early CET wrmsr 0x6A2 bypassed')
    ep_rva = struct.unpack_from('<I', pe.data, (pe.opt_off + 16))[0]
    ep_off = pe.rva_to_off(ep_rva)
    if pe.data[(ep_off + 357)] == 232:
        t_rva = ((ep_rva + 362) + struct.unpack_from('<i', pe.data, (ep_off + 358))[0])
        t_off = pe.rva_to_off(t_rva)
        if pe.data[t_off:(t_off + 3)] == bytes.fromhex('65488b'):
            pe.data[t_off:(t_off + 3)] = bytes.fromhex('33c0c3')
            extra_notes.append(f"Phase 0 0x3E check bypassed @ RVA 0x{t_rva:08X}")
    text = pe.get_section('.text')
    tx_off, tx_end = text['roff'], text['roff'] + min(text['vsz'], text['rsz'])
    for cet_op in (bytes.fromhex('f3480f1eca'), bytes.fromhex('f3480f1ec9'), bytes.fromhex('f30f0129f30f01ea'), bytes.fromhex('f3480faee8'), bytes.fromhex('0f01cb')):
        p = ki_ud_off
        while True:
            k = pe.data.find(cet_op, p, min(tx_end, (ki_ud_off + 1792)))
            if k == -1:
                break
            pe.data[k:(k + len(cet_op))] = (b'\x90' * len(cet_op))
            p = (k + len(cet_op))
    extra_notes.extend(apply_timer_patches(pe, timer_mode))
    enabled = [k.upper() for k in ('cx16', 'lahf', 'prefetchw', 'popcnt') if cfg.get(k)]
    mode = (
        "Win11 24H2..26H2 (" + "+".join(enabled) + ")"
        if enabled
        else "Win11 24H2..26H2 (Timer-Only)"
    )
    return {
        "mode": mode,
        "lock_rva": lock_rva,
        "shim_rva": shim_rva,
        "shim_len": shim_len,
        "shim_sec": shim_sec,
        "cx_patched": cx_patched,
        "cx_unmatched": cx_unmatched,
        "ki_ud_rva": ki_ud_rva,
        "ud_rva": ud_rva,
        "ud_len": ud_len,
        "ud_sec": ud_sec,
        "extra": extra_notes,
    }
