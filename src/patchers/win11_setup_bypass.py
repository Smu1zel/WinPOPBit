import bisect
import os
import re
import struct
import pefile
from . import register_patcher
from .pe import fix_pe_checksum


# =============================================================================
# Common x64 PE / .pdata / RIP-relative xref helpers (Python 3.8+ compatible)
# =============================================================================

_MACHINE_AMD64 = 0x8664

# mov eax, 1; ret
_STUB_RET_TRUE = b"\xB8\x01\x00\x00\x00\xC3"

# if (!rdx) return E_INVALIDARG (0x80070057); *(uint32_t*)rdx = 1; return S_OK (0);
_STUB_RDX_TRUE_SOK = (
    b"\x48\x85\xD2"                      # test rdx, rdx
    b"\x75\x06"                          # jnz  +6
    b"\xB8\x57\x00\x07\x80"              # mov  eax, 0x80070057 (E_INVALIDARG)
    b"\xC3"                              # ret
    b"\xC7\x02\x01\x00\x00\x00"          # mov  dword ptr [rdx], 1
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)

# if (!r8) return E_INVALIDARG (0x80070057); *(uint32_t*)r8 = 1; return S_OK (0);
_STUB_R8_TRUE_SOK = (
    b"\x4D\x85\xC0"                      # test r8, r8
    b"\x75\x06"                          # jnz  +6
    b"\xB8\x57\x00\x07\x80"              # mov  eax, 0x80070057 (E_INVALIDARG)
    b"\xC3"                              # ret
    b"\x41\xC7\x00\x01\x00\x00\x00"      # mov  dword ptr [r8], 1
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)

# if (r8) *(uint32_t*)r8 = 0; if (r9) *(uint32_t*)r9 = 0; return S_OK (0);
# Used by setupcompat.dll!SecureBootCheck where *r8 = isBlocking (0 = pass).
_STUB_R8_R9_ZERO_SOK = (
    b"\x4D\x85\xC0"                      # test r8, r8
    b"\x74\x07"                          # jz   +7
    b"\x41\xC7\x00\x00\x00\x00\x00"      # mov  dword ptr [r8], 0
    b"\x4D\x85\xC9"                      # test r9, r9
    b"\x74\x07"                          # jz   +7
    b"\x41\xC7\x01\x00\x00\x00\x00"      # mov  dword ptr [r9], 0
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)

# EvaluateHardwareRequirement / EvaluateHardwareRequirementV2 (24H2+):
#   (rcx=req, rdx=BOOL* isMet, r8=outResultsPtr*, r9=outCountU32*, [rsp+0x28]=flags)
#   if (r8) *(uint64_t*)r8 = 0;
#   if (r9) *(uint32_t*)r9 = 0;
#   if (!rdx) return E_INVALIDARG;
#   *(uint32_t*)rdx = 1;
#   return S_OK;
_STUB_EVAL_HWREQ = (
    b"\x4D\x85\xC0"                      # test r8, r8
    b"\x74\x07"                          # jz   +7
    b"\x49\xC7\x00\x00\x00\x00\x00"      # mov  qword ptr [r8], 0
    b"\x4D\x85\xC9"                      # test r9, r9
    b"\x74\x07"                          # jz   +7
    b"\x41\xC7\x01\x00\x00\x00\x00"      # mov  dword ptr [r9], 0
    b"\x48\x85\xD2"                      # test rdx, rdx
    b"\x75\x06"                          # jnz  +6
    b"\xB8\x57\x00\x07\x80"              # mov  eax, 0x80070057 (E_INVALIDARG)
    b"\xC3"                              # ret
    b"\xC7\x02\x01\x00\x00\x00"          # mov  dword ptr [rdx], 1
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)

# CheckHardwareRequirement (24H2+):
#   (rcx=productName, rdx=BOOL* isMet, r8=PWSTR* outReason)
_STUB_CHECK_HWREQ_V2 = (
    b"\x4D\x85\xC0"                      # test r8, r8
    b"\x74\x07"                          # jz   +7
    b"\x49\xC7\x00\x00\x00\x00\x00"      # mov  qword ptr [r8], 0
    b"\x48\x85\xD2"                      # test rdx, rdx
    b"\x75\x06"                          # jnz  +6
    b"\xB8\x57\x00\x07\x80"              # mov  eax, 0x80070057 (E_INVALIDARG)
    b"\xC3"                              # ret
    b"\xC7\x02\x01\x00\x00\x00"          # mov  dword ptr [rdx], 1
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)

# CheckHardwareRequirement (22H2 / 23H2):
#   (rcx=reqName, rdx=const OPT*, r8=PWSTR* outResult) -> returns S_OK (0) for met
_STUB_CHECK_HWREQ_V1 = (
    b"\x4D\x85\xC0"                      # test r8, r8
    b"\x74\x07"                          # jz   +7
    b"\x49\xC7\x00\x00\x00\x00\x00"      # mov  qword ptr [r8], 0
    b"\x33\xC0"                          # xor  eax, eax (S_OK)
    b"\xC3"                              # ret
)


def _get_pdata_ranges(pe, raw_bytes):
    """Returns sorted list of (begin_rva, end_rva) from .pdata."""
    ranges = []
    for sec in pe.sections:
        if sec.Name.rstrip(b"\x00") == b".pdata":
            off = sec.PointerToRawData
            sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
            for i in range(0, sz - 11, 12):
                b, e, _ = struct.unpack_from("<III", raw_bytes, off + i)
                if b and e > b:
                    ranges.append((b, e))
            break
    ranges.sort()
    return ranges


def _find_func_range(ranges, starts, rva):
    idx = bisect.bisect_right(starts, rva) - 1
    if idx >= 0 and ranges[idx][0] <= rva < ranges[idx][1]:
        return ranges[idx]
    return None


def _find_u16_string_xref_funcs(pe, raw_bytes, ranges, starts, text, exact=True):
    """
    Finds all .pdata functions that contain a RIP-relative LEA referencing
    the UTF-16LE string `text`.
    """
    pat = text.encode("utf-16le") + (b"\x00\x00" if exact else b"")
    str_rvas = set()
    pos = 0
    while True:
        idx = raw_bytes.find(pat, pos)
        if idx < 0:
            break
        try:
            str_rvas.add(pe.get_rva_from_offset(idx))
        except Exception:
            pass
        pos = idx + 2

    if not str_rvas:
        return []

    funcs = []
    seen = set()
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        sec_rva = sec.VirtualAddress
        sec_off = sec.PointerToRawData
        sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
        buf = raw_bytes[sec_off : sec_off + sec_sz]
        for i in range(len(buf) - 7):
            if buf[i] in (0x48, 0x4C) and buf[i + 1] == 0x8D and (buf[i + 2] & 0xC7) == 0x05:
                tgt = sec_rva + i + 7 + struct.unpack_from("<i", buf, i + 3)[0]
                if tgt in str_rvas:
                    fr = _find_func_range(ranges, starts, sec_rva + i)
                    if fr and fr[0] not in seen:
                        seen.add(fr[0])
                        funcs.append(fr)
    return funcs


def _find_direct_call_sites(pe, raw_bytes, target_rva):
    """Returns list of (call_rva, call_file_off) for all direct E8 calls to target_rva."""
    sites = []
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        sec_rva = sec.VirtualAddress
        sec_off = sec.PointerToRawData
        sec_sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
        buf = raw_bytes[sec_off : sec_off + sec_sz]
        for i in range(len(buf) - 5):
            if buf[i] == 0xE8:
                if sec_rva + i + 5 + struct.unpack_from("<i", buf, i + 1)[0] == target_rva:
                    sites.append((sec_rva + i, sec_off + i))
    return sites


def _apply_stub_at_rva(pe, data, fr, stub, label, report_list):
    """Writes `stub` at function entry `fr[0]` if room exists and not already patched."""
    fn_rva, fn_end = fr
    fn_len = fn_end - fn_rva
    if fn_len < len(stub):
        print(
            f"  [-] Warning: {label} @ RVA 0x{fn_rva:X} too small ({fn_len} < {len(stub)} bytes)."
        )
        return False
    off = pe.get_offset_from_rva(fn_rva)
    if bytes(data[off : off + len(stub)]) == stub:
        report_list.append((label, "already_patched"))
        return True
    data[off : off + len(stub)] = stub
    report_list.append((label, "patched"))
    print(f"  [+] Patched {label} @ RVA 0x{fn_rva:X} (offset 0x{off:X}, {len(stub)} bytes).")
    return True


# =============================================================================
# 1. hwreqchk.dll patcher (Windows 11 22H2 - 26300+)
# =============================================================================

# Inside GetHardwareRequirementSystemInfo / V3:
#   48 8B D7           mov rdx, rdi
#   48 8D 4C 24 30     lea rcx, [rsp+0x30]
#   E8 <rel32>         call CopyToUserStructV1 / CopyToUserStructV3
_SYSINFO_COPY_CALL_PREFIX = b"\x48\x8B\xD7\x48\x8D\x4C\x24\x30\xE8"


def _build_v1_sanitizer_body():
    """
    Machine code executed after CopyToUserStructV1/V3 returns, with:
      rbx = HWREQCHK_DEVICE_HARDWARE_SYSINFO* (user output buffer)
      stack frame = push rbx; sub rsp, 0x20
    Sanitizes all V1 hardware fields to Windows 11 compliant minimums without
    disturbing OS/Product/ProcessorName/Architecture/IsServer/SMode metadata,
    then returns S_OK (0).
    """
    code = bytearray()
    # eax = 1
    code += b"\xB8\x01\x00\x00\x00"
    # Boolean support flags = TRUE (1)
    code += b"\x89\x03"                  # [rbx+0x00] Sse2ProcessorSupport = 1
    code += b"\x89\x43\x04"              # [rbx+0x04] NxProcessorSupport = 1
    code += b"\x89\x43\x08"              # [rbx+0x08] CompareExchange128Support = 1
    code += b"\x89\x43\x0C"              # [rbx+0x0C] LahfSahfSupport = 1
    code += b"\x89\x43\x10"              # [rbx+0x10] PrefetchWSupport = 1
    code += b"\x89\x43\x18"              # [rbx+0x18] SecureBootCapable = 1
    # TpmVersion >= 2 (+0x1C)
    code += b"\x83\x7B\x1C\x02"          # cmp dword ptr [rbx+0x1C], 2
    code += b"\x73\x07"                  # jae +7
    code += b"\xC7\x43\x1C\x02\x00\x00\x00"  # mov dword ptr [rbx+0x1C], 2
    # RamMB >= 8192 (+0x20)
    code += b"\x81\x7B\x20" + struct.pack("<I", 8192)
    code += b"\x73\x07"
    code += b"\xC7\x43\x20" + struct.pack("<I", 8192)
    # SystemDiskSizeMB >= 131072 (+0x24)
    code += b"\x81\x7B\x24" + struct.pack("<I", 131072)
    code += b"\x73\x07"
    code += b"\xC7\x43\x24" + struct.pack("<I", 131072)
    # CpuMhz >= 2400 (+0x28)
    code += b"\x81\x7B\x28" + struct.pack("<I", 2400)
    code += b"\x73\x07"
    code += b"\xC7\x43\x28" + struct.pack("<I", 2400)
    # CpuCoreCount >= 4 (+0x2C)
    code += b"\x83\x7B\x2C\x04"          # cmp dword ptr [rbx+0x2C], 4
    code += b"\x73\x07"                  # jae +7
    code += b"\xC7\x43\x2C\x04\x00\x00\x00"  # mov dword ptr [rbx+0x2C], 4
    # Compliant Intel Coffee Lake FMS (Family 6, Model 158, Stepping 10, Vendor GenuineIntel=2)
    code += b"\xC7\x43\x30" + struct.pack("<I", 6)
    code += b"\xC7\x43\x34" + struct.pack("<I", 158)
    code += b"\xC7\x43\x38" + struct.pack("<I", 10)
    code += b"\xC7\x43\x40" + struct.pack("<I", 2)
    # Return S_OK (0)
    code += b"\x33\xC0"                  # xor eax, eax
    code += b"\x48\x83\xC4\x20"          # add rsp, 0x20
    code += b"\x5B"                      # pop rbx
    code += b"\xC3"                      # ret
    return bytes(code)


def _build_v1_wrapper(wrapper_rva, orig_copy_v1_rva):
    """
    Wrapper called instead of CopyToUserStructV1(rcx=localSysInfo, rdx=userBuf):
      push rbx
      sub  rsp, 0x20
      mov  rbx, rdx
      call orig_copy_v1_rva
      <v1_sanitizer_body>
    Returns (wrapper_bytes, sanitize_body_rva).
    """
    prolog = bytearray()
    prolog += b"\x53"                    # push rbx
    prolog += b"\x48\x83\xEC\x20"        # sub rsp, 0x20
    prolog += b"\x48\x8B\xDA"            # mov rbx, rdx
    call_rva = wrapper_rva + len(prolog)
    rel = orig_copy_v1_rva - (call_rva + 5)
    prolog += b"\xE8" + struct.pack("<i", rel)
    sanitize_rva = wrapper_rva + len(prolog)
    return bytes(prolog) + _build_v1_sanitizer_body(), sanitize_rva


def _build_v3_wrapper(wrapper_rva, orig_copy_v3_rva, v1_sanitize_body_rva):
    """
    Wrapper called instead of CopyToUserStructV3(rcx=localSysInfo, rdx=userBuf):
      push rbx
      sub  rsp, 0x20
      mov  rbx, rdx
      call orig_copy_v3_rva
      mov  eax, 1
      mov  [rbx+0x454..0x46C], eax       ; V3 fields (PopCnt, SSE4.2, NX, CX16, LAHF, PrefetchW, SecureBootEnabled)
      jmp  v1_sanitize_body_rva          ; Also sanitizes all V1 fields and returns S_OK!
    """
    code = bytearray()
    code += b"\x53"                      # push rbx
    code += b"\x48\x83\xEC\x20"          # sub rsp, 0x20
    code += b"\x48\x8B\xDA"              # mov rbx, rdx
    call_rva = wrapper_rva + len(code)
    rel_call = orig_copy_v3_rva - (call_rva + 5)
    code += b"\xE8" + struct.pack("<i", rel_call)
    code += b"\xB8\x01\x00\x00\x00"      # mov eax, 1
    for off in (0x454, 0x458, 0x45C, 0x460, 0x464, 0x468, 0x46C):
        code += b"\x89\x83" + struct.pack("<I", off)
    jmp_rva = wrapper_rva + len(code)
    rel_jmp = v1_sanitize_body_rva - (jmp_rva + 5)
    code += b"\xE9" + struct.pack("<i", rel_jmp)
    return bytes(code)


def patch_win11_hwreqchk_bytes(data: bytearray, sanitize_sysinfo: bool = True) -> tuple:
    """
    Patches Windows 11 `sources\\hwreqchk.dll` (22H2 - 26300+) so all hardware
    requirement evaluations succeed (SSE4.2, PopCnt, TPM, Secure Boot, RAM,
    Disk, CPU model/FMS, CPU core count, CPU MHz) and `GetHardwareRequirementSystemInfo`
    / `GetHardwareRequirementSystemInfoV3` report compliant hardware values to
    `appraiser.dll` and `setupcompat.dll`.
    """
    report = {"results": [], "patched_count": 0, "already_patched_count": 0}
    raw_bytes = bytes(data)
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != _MACHINE_AMD64:
            print(
                f"  [*] Notice: win11_hwreqchk targets 64-bit AMD64 hwreqchk.dll "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            print("  [-] Error: hwreqchk.dll has no export directory.")
            return data, report

        exports = {}
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.name:
                exports[sym.name.decode("latin1")] = sym.address

        ranges = _get_pdata_ranges(pe, raw_bytes)
        starts = [r[0] for r in ranges]
        has_eval_v1 = "EvaluateHardwareRequirement" in exports

        # 1. Patch EvaluateHardwareRequirement & EvaluateHardwareRequirementV2 (24H2+)
        eval1_fr = None
        eval2_fr = None
        if "EvaluateHardwareRequirement" in exports:
            eval1_fr = _find_func_range(ranges, starts, exports["EvaluateHardwareRequirement"])
            if eval1_fr:
                _apply_stub_at_rva(
                    pe, data, eval1_fr, _STUB_EVAL_HWREQ,
                    "EvaluateHardwareRequirement", report["results"]
                )
        if "EvaluateHardwareRequirementV2" in exports:
            eval2_fr = _find_func_range(ranges, starts, exports["EvaluateHardwareRequirementV2"])
            if eval2_fr:
                _apply_stub_at_rva(
                    pe, data, eval2_fr, _STUB_EVAL_HWREQ,
                    "EvaluateHardwareRequirementV2", report["results"]
                )

        # 2. Patch CheckHardwareRequirement (22H2-23H2 vs 24H2+ ABI)
        if "CheckHardwareRequirement" in exports:
            chk_fr = _find_func_range(ranges, starts, exports["CheckHardwareRequirement"])
            if chk_fr:
                stub = _STUB_CHECK_HWREQ_V2 if has_eval_v1 else _STUB_CHECK_HWREQ_V1
                _apply_stub_at_rva(
                    pe, data, chk_fr, stub,
                    "CheckHardwareRequirement", report["results"]
                )

        # 3. Hook CopyToUserStructV1 / V3 calls inside GetHardwareRequirementSystemInfo / V3 (24H2+)
        #    Place wrappers inside the dead executable tails of EvaluateHardwareRequirement (+0x30)
        #    and EvaluateHardwareRequirementV2 (+0x30) so zero section slack is required!
        if (
            sanitize_sysinfo
            and eval1_fr
            and eval2_fr
            and "GetHardwareRequirementSystemInfo" in exports
            and "GetHardwareRequirementSystemInfoV3" in exports
        ):
            v1_fr = _find_func_range(ranges, starts, exports["GetHardwareRequirementSystemInfo"])
            v3_fr = _find_func_range(ranges, starts, exports["GetHardwareRequirementSystemInfoV3"])
            if v1_fr and v3_fr:
                v1_off = pe.get_offset_from_rva(v1_fr[0])
                v3_off = pe.get_offset_from_rva(v3_fr[0])
                v1_buf = bytes(data[v1_off : v1_off + (v1_fr[1] - v1_fr[0])])
                v3_buf = bytes(data[v3_off : v3_off + (v3_fr[1] - v3_fr[0])])

                idx1 = v1_buf.find(_SYSINFO_COPY_CALL_PREFIX)
                idx3 = v3_buf.find(_SYSINFO_COPY_CALL_PREFIX)
                if idx1 >= 0 and idx3 >= 0:
                    call1_rva = v1_fr[0] + idx1 + 8
                    call3_rva = v3_fr[0] + idx3 + 8
                    call1_off = v1_off + idx1 + 8
                    call3_off = v3_off + idx3 + 8

                    cur_tgt1 = call1_rva + 5 + struct.unpack_from("<i", data, call1_off + 1)[0]
                    cur_tgt3 = call3_rva + 5 + struct.unpack_from("<i", data, call3_off + 1)[0]

                    w1_rva = (eval1_fr[0] + len(_STUB_EVAL_HWREQ) + 0xF) & ~0xF
                    w3_rva = (eval2_fr[0] + len(_STUB_EVAL_HWREQ) + 0xF) & ~0xF
                    w1_avail = eval1_fr[1] - w1_rva
                    w3_avail = eval2_fr[1] - w3_rva

                    if cur_tgt1 == w1_rva and cur_tgt3 == w3_rva:
                        report["results"].append(("GetHardwareRequirementSystemInfo", "already_patched"))
                        report["results"].append(("GetHardwareRequirementSystemInfoV3", "already_patched"))
                    else:
                        w1_bytes, v1_body_rva = _build_v1_wrapper(w1_rva, cur_tgt1)
                        w3_bytes = _build_v3_wrapper(w3_rva, cur_tgt3, v1_body_rva)
                        if len(w1_bytes) <= w1_avail and len(w3_bytes) <= w3_avail:
                            w1_off = pe.get_offset_from_rva(w1_rva)
                            w3_off = pe.get_offset_from_rva(w3_rva)
                            data[w1_off : w1_off + len(w1_bytes)] = w1_bytes
                            data[w3_off : w3_off + len(w3_bytes)] = w3_bytes
                            struct.pack_into("<i", data, call1_off + 1, w1_rva - (call1_rva + 5))
                            struct.pack_into("<i", data, call3_off + 1, w3_rva - (call3_rva + 5))
                            report["results"].append(("GetHardwareRequirementSystemInfo", "patched"))
                            report["results"].append(("GetHardwareRequirementSystemInfoV3", "patched"))
                            print(
                                f"  [+] Hooked GetHardwareRequirementSystemInfo (V1 @ 0x{w1_rva:X}, {len(w1_bytes)}B) "
                                f"& V3 (@ 0x{w3_rva:X}, {len(w3_bytes)}B)."
                            )
                        else:
                            print(
                                f"  [-] Warning: Insufficient tail space for V1/V3 wrappers "
                                f"({len(w1_bytes)}/{w1_avail}, {len(w3_bytes)}/{w3_avail})."
                            )
    finally:
        pe.close()

    for _, status in report["results"]:
        if status == "patched":
            report["patched_count"] += 1
        elif status == "already_patched":
            report["already_patched_count"] += 1
    return data, report


# =============================================================================
# 2. setupcompat.dll patcher (Windows 11 21H2 - 26300+, New Setup UI & Upgrades)
# =============================================================================

def _detect_cpufms_uses_r8(pe, raw_bytes, fn_rva):
    """
    On Windows 11 21H2, `CSystemAbstraction::IsCpuFmsCompliant(this, ctx, BOOL* out)`
    takes its BOOL* output in `r8` (caller sets `lea r8, [rsp+...]` = `4C 8D 44 24`
    shortly before `CALL`). On 22H2 - 26300+, it takes `BOOL* out` in `rdx`
    (`lea rdx, [rsp+...]` = `48 8D 54 24`).
    """
    sites = _find_direct_call_sites(pe, raw_bytes, fn_rva)
    for _, call_off in sites:
        window = raw_bytes[max(0, call_off - 24) : call_off]
        if b"\x4C\x8D\x44\x24" in window or b"\x4C\x8D\x84\x24" in window:
            return True
        if b"\x48\x8D\x54\x24" in window or b"\x48\x8D\x94\x24" in window:
            return False
    return False


def patch_win11_setupcompat_bytes(data: bytearray) -> tuple:
    """
    Patches Windows 11 `sources\\setupcompat.dll` (21H2 - 26300+) used by the
    modern Windows 11 Setup UI (`boot.wim` Index 2) and in-place upgrades:
      - HostIsUEFIFirmware / HostIsUEFIDiskLayout (ONLY called by
        HostIsUEFICompliantCheckerImpl — safe for Legacy BIOS MBR installs!)
      - SecureBootCheck (*r8 = 0 = not blocking, S_OK)
      - IsTPMVersionCompliant (*rdx = 1, S_OK)
      - IsCpuFmsCompliant (*rdx = 1 on 22H2+, *r8 = 1 on 21H2, S_OK)
      - IsBypassRegKeySet (24H2+: returns TRUE)
      - IsLabConfigBypassSet (24H2+: *rdx = 1, S_OK)
    """
    report = {"results": [], "patched_count": 0, "already_patched_count": 0}
    raw_bytes = bytes(data)
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != _MACHINE_AMD64:
            print(
                f"  [*] Notice: win11_setupcompat targets 64-bit AMD64 setupcompat.dll "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        ranges = _get_pdata_ranges(pe, raw_bytes)
        starts = [r[0] for r in ranges]

        targets = [
            ("ConX::Compatibility::CSystemAbstraction::HostIsUEFIFirmware", _STUB_RDX_TRUE_SOK, "HostIsUEFIFirmware", True),
            ("ConX::Compatibility::CSystemAbstraction::HostIsUEFIDiskLayout", _STUB_RDX_TRUE_SOK, "HostIsUEFIDiskLayout", True),
            ("ConX::Compatibility::CSystemAbstraction::SecureBootCheck", _STUB_R8_R9_ZERO_SOK, "SecureBootCheck", True),
            ("ConX::Compatibility::CSystemAbstraction::IsTPMVersionCompliant", _STUB_RDX_TRUE_SOK, "IsTPMVersionCompliant", True),
            ("IsBypassRegKeySet", _STUB_RET_TRUE, "IsBypassRegKeySet", False),
            ("SYSTEM\\Setup\\LabConfig", _STUB_RDX_TRUE_SOK, "IsLabConfigBypassSet", False),
        ]

        for needle, stub, label, required in targets:
            funcs = _find_u16_string_xref_funcs(pe, raw_bytes, ranges, starts, needle, exact=False)
            if not funcs:
                if required:
                    print(f"  [-] Warning: setupcompat.dll target '{label}' not found.")
                continue
            _apply_stub_at_rva(pe, data, funcs[0], stub, label, report["results"])

        # Handle IsCpuFmsCompliant separately because 21H2 uses r8 while 22H2+ uses rdx
        cpu_funcs = _find_u16_string_xref_funcs(
            pe, raw_bytes, ranges, starts,
            "ConX::Compatibility::CSystemAbstraction::IsCpuFmsCompliant",
            exact=False,
        )
        if cpu_funcs:
            uses_r8 = _detect_cpufms_uses_r8(pe, raw_bytes, cpu_funcs[0][0])
            cpu_stub = _STUB_R8_TRUE_SOK if uses_r8 else _STUB_RDX_TRUE_SOK
            label = "IsCpuFmsCompliant(r8)" if uses_r8 else "IsCpuFmsCompliant(rdx)"
            _apply_stub_at_rva(pe, data, cpu_funcs[0], cpu_stub, label, report["results"])
        else:
            print("  [-] Warning: setupcompat.dll target 'IsCpuFmsCompliant' not found.")
    finally:
        pe.close()

    for _, status in report["results"]:
        if status == "patched":
            report["patched_count"] += 1
        elif status == "already_patched":
            report["already_patched_count"] += 1
    return data, report


# =============================================================================
# 3. winsetup.dll patcher (Windows 11 21H2 - 26300+, Legacy Setup UI)
# =============================================================================

def patch_win11_winsetup_bytes(data: bytearray) -> tuple:
    """
    Patches Windows 11 `sources\\winsetup.dll` (21H2 - 26300+) used by the
    Legacy Setup UI in `boot.wim` Index 2 (`mdl_hwrequirementscheck.cpp`):
      - VerifyRAMRequirements    -> return TRUE (1)
      - VerifyProcessorSupported -> return TRUE (1)
      - VerifySecureBoot         -> return TRUE (1)
      - VerifyTPMSupported       -> return TRUE (1)
    """
    report = {"results": [], "patched_count": 0, "already_patched_count": 0}
    raw_bytes = bytes(data)
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != _MACHINE_AMD64:
            print(
                f"  [*] Notice: win11_winsetup targets 64-bit AMD64 winsetup.dll "
                f"(found machine 0x{pe.FILE_HEADER.Machine:04X}). Skipping."
            )
            return data, report

        ranges = _get_pdata_ranges(pe, raw_bytes)
        starts = [r[0] for r in ranges]

        for fn_name in (
            "VerifyRAMRequirements",
            "VerifyProcessorSupported",
            "VerifySecureBoot",
            "VerifyTPMSupported",
        ):
            funcs = _find_u16_string_xref_funcs(pe, raw_bytes, ranges, starts, fn_name, exact=True)
            if not funcs:
                print(f"  [-] Warning: winsetup.dll target '{fn_name}' not found.")
                continue
            _apply_stub_at_rva(pe, data, funcs[0], _STUB_RET_TRUE, fn_name, report["results"])
    finally:
        pe.close()

    for _, status in report["results"]:
        if status == "patched":
            report["patched_count"] += 1
        elif status == "already_patched":
            report["already_patched_count"] += 1
    return data, report


# =============================================================================
# 4. appraiserres.dll patcher (Windows 11 21H2 - 26300+, In-Place Upgrades)
# =============================================================================

# Hardware requirement rule tokens inside [DT_ANY_SVH_BlockingSV] and
# [DT_ANY_MEM_MemoryRequirementViolatedForArchitecture] of appraiserres.dll.
# Preserves SMode (DT_ALL_SMO_SModeStateBlockingSV) and all driver/app compat blocks.
_APPRAISERRES_RULE_PATTERNS = [
    re.compile(rb"(T:DT_ALL_CCO_DualCoreBlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_MEM_MemoryBlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_SDS_SystemDiskSizeBlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_UEF_UefiSecureBootBlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_TPM_TpmVersionBlockingSV(?:Setup)?=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_CFM_CpuFmsBlockingSV(?:Setup)?=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_POP_PopCntBlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_S42_SSE4\.?2BlockingSV=)(TRUE)"),
    re.compile(rb"(T:DT_ALL_REF_MemoryRequirementViolated64=)(TRUE)"),
]

_APPRAISERRES_ALREADY_PATTERNS = [
    re.compile(rb"T:DT_ALL_CCO_DualCoreBlockingSV=NOPE"),
    re.compile(rb"T:DT_ALL_UEF_UefiSecureBootBlockingSV=NOPE"),
    re.compile(rb"T:DT_ALL_TPM_TpmVersionBlockingSV(?:Setup)?=NOPE"),
]


def patch_win11_appraiserres_bytes(data: bytearray) -> tuple:
    """
    Patches Windows 11 `sources\\appraiserres.dll` (21H2 - 26300+) in-place by
    flipping the hardware requirement decision rules (`DualCore`, `Memory`,
    `SystemDiskSize`, `UefiSecureBoot`, `TpmVersion`, `CpuFms`, `PopCnt`,
    `SSE4.2`/`SSE42`, and `MemoryRequirementViolated64`) from `=TRUE` to `=NOPE`
    (exact same byte length, preserving PE layout, S-Mode, and driver/app rules).
    """
    report = {"patched_rules": [], "patched_count": 0, "already_patched_count": 0}
    raw_bytes = bytes(data)

    for pat in _APPRAISERRES_RULE_PATTERNS:
        for m in pat.finditer(raw_bytes):
            val_start = m.start(2)
            val_end = m.end(2)
            data[val_start:val_end] = b"NOPE"
            rule_name = m.group(1).decode("ascii", errors="ignore").rstrip("=")
            report["patched_rules"].append(rule_name)
            report["patched_count"] += 1

    if report["patched_count"] > 0:
        print(
            f"  [+] Patched {report['patched_count']} Windows 11 hardware rule(s) in appraiserres.dll: "
            + ", ".join(report["patched_rules"])
        )
    else:
        for apat in _APPRAISERRES_ALREADY_PATTERNS:
            if apat.search(raw_bytes):
                report["already_patched_count"] += 1
        if report["already_patched_count"] > 0:
            print("  [*] appraiserres.dll hardware requirement rules are already patched.")
        else:
            print("  [-] Warning: No Windows 11 hardware requirement rules found in appraiserres.dll.")

    return data, report


# =============================================================================
# File-level registered patch handlers
# =============================================================================

def _run_file_patcher(input_path, output_path, patch_fn, label, **kwargs):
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


@register_patcher("win11_hwreqchk")
def patch_win11_hwreqchk_file(
    input_path: str,
    output_path: str,
    sanitize_sysinfo: bool = True,
) -> bool:
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win11_hwreqchk_bytes,
        "hwreqchk.dll",
        sanitize_sysinfo=sanitize_sysinfo,
    )


@register_patcher("win11_setupcompat")
def patch_win11_setupcompat_file(input_path: str, output_path: str) -> bool:
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win11_setupcompat_bytes,
        "setupcompat.dll",
    )


@register_patcher("win11_winsetup")
def patch_win11_winsetup_file(input_path: str, output_path: str) -> bool:
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win11_winsetup_bytes,
        "winsetup.dll",
    )


@register_patcher("win11_appraiserres")
def patch_win11_appraiserres_file(input_path: str, output_path: str) -> bool:
    return _run_file_patcher(
        input_path,
        output_path,
        patch_win11_appraiserres_bytes,
        "appraiserres.dll",
    )
