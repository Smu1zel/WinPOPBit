"""Resolve kernel symbols from the Microsoft public symbol server.

A handful of legacy-CPU patches need names that move between Windows builds
(``KiInvalidOpcodeFault``, ``KiSetFeatureBits``, ``KiInitializeXSave``, ...).
Rather than hardcoding RVAs, this module checks local caches or downloads the
matching PDB (identified by the image's RSDS record) via WinPOPBit's
``urlopen_verified`` helper (Windows 7 ROOT-store TLS compatible), then extracts
public symbols via a pure-Python MSF 7.00 parser (with ``dbghelp.dll`` fallback
on Windows if needed).

The resulting mapping is cached on the :class:`PEImage` instance so several
``.popf`` operations can share one lookup.

    syms = resolve(img)          # {name: rva}
    rva = syms.get("KiInvalidOpcodeFault")
"""

from __future__ import annotations

import os
import struct
import urllib.request


SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
_CACHE = os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "winpopbit-symbols"
)

# Public kernel symbols used across WinPOPBit legacy-CPU and timer passes.
TARGET_SYMBOLS = frozenset(
    {
        "KiInvalidOpcodeFault",
        "KiCpuFeatureTable",
        "KiSetFeatureBits",
        "KiInitializeXSave",
        "KiInitializeKernelShadowStacks",
        "KiIsKvaShadowDisabled",
        "HalpHpetDiscover",
        "HalpApicTimerIsInvariant",
        "HalProcessorIdle",
        "HalpTimerRegister",
        "HalpHvWatchdogDiscover",
        "HalpHvWatchdogInit",
        "HalpHvWatchdogStop",
        "HalpHvWatchdogArm",
        "HalpHvTimerAcknowledgeInterrupt",
    }
)


def _debug_directory(img):
    try:
        dd = img.pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    except Exception:
        return None
    if not dd.VirtualAddress or not dd.Size:
        return None
    try:
        return img.rva_to_offset(dd.VirtualAddress), dd.Size
    except Exception:
        return None


def pdb_identity(img):
    """Return ``(pdb_name, guid_string, age)`` from the RSDS record, or None."""
    loc = _debug_directory(img)
    if loc is None:
        return None
    off, size = loc
    data = img.data
    for k in range(size // 28):
        o = off + k * 28
        if o + 28 > len(data):
            break
        typ = struct.unpack_from("<I", data, o + 12)[0]
        ptr = struct.unpack_from("<I", data, o + 24)[0]
        if typ != 2 or ptr + 25 > len(data) or data[ptr : ptr + 4] != b"RSDS":
            continue
        guid = data[ptr + 4 : ptr + 20]
        age = struct.unpack_from("<I", data, ptr + 20)[0]
        name = data[ptr + 24 : ptr + 24 + 64].split(b"\x00", 1)[0].decode("latin1")
        name = os.path.basename(name)
        (d1,) = struct.unpack_from("<I", guid, 0)
        (d2,) = struct.unpack_from("<H", guid, 4)
        (d3,) = struct.unpack_from("<H", guid, 6)
        g = "%08X%04X%04X%s" % (d1, d2, d3, guid[8:].hex().upper())
        return name, g, age
    return None


def _find_cached_pdb(name: str, sig: str, cache_dir: str) -> str | None:
    roots = [cache_dir]
    env_sym = os.environ.get("_NT_SYMBOL_PATH", "")
    for part in env_sym.split(";"):
        for sub in part.split("*"):
            if sub and not sub.lower().startswith(("srv", "http")):
                roots.append(sub)
    roots.append(r"C:\Symbols")

    for root in roots:
        for variant in (sig, sig.lower()):
            cand = os.path.join(root, name, variant, name)
            if os.path.isfile(cand):
                return cand
    return None


def download_symbols(img, cache_dir=_CACHE, timeout=30, verbose=False):
    """Fetch the PDB for ``img``. Returns the local path or None."""
    ident = pdb_identity(img)
    if not ident:
        return None
    name, guid, age = ident
    sig = f"{guid}{age:X}"
    cached = _find_cached_pdb(name, sig, cache_dir)
    if cached:
        return cached

    dst_dir = os.path.join(cache_dir, name, sig)
    dst = os.path.join(dst_dir, name)
    os.makedirs(dst_dir, exist_ok=True)
    url = f"{SYMBOL_SERVER}/{name}/{sig}/{name}"
    if verbose:
        print(f"[*] downloading {url}")
    req = urllib.request.Request(
        url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0"}
    )
    for attempt in range(3):
        try:
            # Keep the Windows 7 ROOT-store transport; parsing local symbols
            # and assembling specs must not initialize Windows runtime tools.
            from ..utils import urlopen_verified

            with urlopen_verified(req, timeout=timeout) as r:
                blob = r.read()
            with open(dst, "wb") as f:
                f.write(blob)
            return dst
        except Exception as e:  # noqa: BLE001 - network failures are retried
            if verbose:
                print(f"[-] symbol download attempt {attempt + 1} failed: {e}")
    return None


def parse_pdb_publics(
    pdb_bytes: bytes, img, wanted: frozenset[str] | set[str] | None = None
) -> dict[str, int]:
    """Pure-Python MSF 7.00 PDB public symbol (S_PUB32) -> PE RVA parser."""
    msf_magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    if not pdb_bytes.startswith(msf_magic) or len(pdb_bytes) < 0x38:
        raise ValueError("Invalid PDB MSF 7.00 header")
    page_sz, _fbm, _num_pages, dir_sz, _res, root_map_pg = struct.unpack_from(
        "<IIIIII", pdb_bytes, 0x20
    )

    def read_stream_by_pages(pages, total_sz):
        out = bytearray()
        rem = total_sz
        for pg in pages:
            take = min(page_sz, rem)
            off = pg * page_sz
            out.extend(pdb_bytes[off : off + take])
            rem -= take
            if rem <= 0:
                break
        return bytes(out)

    n_dir_pages = (dir_sz + page_sz - 1) // page_sz
    root_map_off = root_map_pg * page_sz
    dir_pages = struct.unpack_from(f"<{n_dir_pages}I", pdb_bytes, root_map_off)
    dir_bytes = read_stream_by_pages(dir_pages, dir_sz)

    num_streams = struct.unpack_from("<I", dir_bytes, 0)[0]
    sizes = struct.unpack_from(f"<{num_streams}I", dir_bytes, 4)
    pos = 4 + num_streams * 4
    streams = []
    for sz in sizes:
        if sz == 0xFFFFFFFF or sz == 0:
            streams.append((0, ()))
        else:
            np = (sz + page_sz - 1) // page_sz
            pgs = struct.unpack_from(f"<{np}I", dir_bytes, pos)
            pos += np * 4
            streams.append((sz, pgs))

    if len(streams) <= 3 or streams[3][0] < 24:
        raise ValueError("PDB missing DBI stream")
    dbi = read_stream_by_pages(streams[3][1], streams[3][0])
    sym_rec_stream = struct.unpack_from("<H", dbi, 20)[0]
    if sym_rec_stream == 0xFFFF or sym_rec_stream >= len(streams):
        raise ValueError("PDB missing SymRecordStream")
    sym_data = read_stream_by_pages(
        streams[sym_rec_stream][1], streams[sym_rec_stream][0]
    )

    sections = img.sections
    found: dict[str, int] = {}
    i = 0
    n = len(sym_data)
    while i + 4 <= n:
        rec_len, rec_typ = struct.unpack_from("<HH", sym_data, i)
        if rec_len < 2 or i + 2 + rec_len > n:
            break
        if rec_typ == 0x110E and rec_len >= 13:  # S_PUB32
            _flags, seg_off, seg_idx = struct.unpack_from("<IIH", sym_data, i + 4)
            raw_name = sym_data[i + 14 : i + 2 + rec_len].split(b"\x00", 1)[0]
            name = raw_name.decode("utf-8", errors="ignore")
            if (wanted is None or name in wanted) and 1 <= seg_idx <= len(sections):
                found[name] = sections[seg_idx - 1].VirtualAddress + seg_off
                if wanted is not None and len(found) == len(wanted):
                    break
        i += 2 + rec_len
    return found


def _enum_symbols_dbghelp(exe_path: str, pdb_path: str) -> dict[str, int]:
    """Enumerate public function symbols using the Windows dbghelp API."""
    if os.name != "nt" or not exe_path:
        return {}
    import ctypes
    import ctypes.wintypes as wt

    dbghelp = ctypes.WinDLL("dbghelp.dll")
    hproc = ctypes.c_void_p(-1)  # (HANDLE)-1, current process
    base = 0x180000000

    search = os.path.dirname(os.path.dirname(os.path.dirname(pdb_path)))
    dbghelp.SymSetOptions(0x2 | 0x400)  # UNDNAME | AUTO_PUBLICS
    if not dbghelp.SymInitializeW(hproc, search, False):
        return {}
    try:
        loaded = dbghelp.SymLoadModuleExW(
            hproc, None, exe_path, "target", ctypes.c_ulonglong(base), 0, None, 0
        )
        if not loaded:
            return {}

        result: dict[str, int] = {}
        cb_type = ctypes.WINFUNCTYPE(
            wt.BOOL, ctypes.c_void_p, wt.ULONG, ctypes.c_void_p
        )

        def cb(sym_info, size, ctx):
            try:
                addr = ctypes.c_int64.from_address(sym_info + 56).value
                tag = ctypes.c_int32.from_address(sym_info + 72).value
                name = ctypes.wstring_at(sym_info + 84)
                if tag in (5, 10) and addr > base and name:  # Function / PublicSymbol
                    result[name] = addr - base
            except Exception:
                pass
            return True

        dbghelp.SymEnumSymbolsW(hproc, ctypes.c_ulonglong(base), None, cb_type(cb), 0)
        return result
    finally:
        dbghelp.SymCleanup(hproc)


def resolve(img, cache_dir=_CACHE, verbose=False) -> dict[str, int]:
    """Return ``{symbol_name: rva}`` for ``img``, downloading its PDB if needed."""
    if hasattr(img, "_winpopbit_symbols"):
        return img._winpopbit_symbols

    syms: dict[str, int] = {}
    pdb = download_symbols(img, cache_dir, verbose=verbose)
    if pdb:
        try:
            with open(pdb, "rb") as f:
                syms = parse_pdb_publics(f.read(), img, wanted=TARGET_SYMBOLS)
        except Exception:
            syms = {}
        if not syms:
            path = getattr(img, "path", None)
            if path:
                syms = _enum_symbols_dbghelp(path, pdb)
        if verbose:
            print(f"[*] {len(syms)} symbols from {os.path.basename(pdb)}")
    elif verbose:
        print("[-] no PDB available; symbol-derived offsets will be missing")

    img._winpopbit_symbols = syms
    return syms
