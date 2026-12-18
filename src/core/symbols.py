"""Resolve kernel symbols from the Microsoft public symbol server.

A handful of legacy-CPU patches need names that move between Windows builds
(``KiInvalidOpcodeFault``, ``KiSetFeatureBits``, ``KiInitializeXSave``, ...).
Rather than hardcoding RVAs, this module downloads the matching PDB (identified
by the image's RSDS record) and asks ``dbghelp.dll`` for the public symbols.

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
        if typ != 2 or data[ptr : ptr + 4] != b"RSDS":
            continue
        guid = data[ptr + 4 : ptr + 20]
        age = struct.unpack_from("<I", data, ptr + 20)[0]
        name = data[ptr + 24 : ptr + 24 + 48].split(b"\x00")[0].decode("latin1")
        d1, = struct.unpack_from("<I", guid, 0)
        d2, = struct.unpack_from("<H", guid, 4)
        d3, = struct.unpack_from("<H", guid, 6)
        g = "%08X%04X%04X%s" % (d1, d2, d3, guid[8:].hex().upper())
        return name, g, age
    return None


def download_symbols(img, cache_dir=_CACHE, timeout=120, verbose=False):
    """Fetch the PDB for ``img``. Returns the local path or None."""
    path = getattr(img, "path", None)
    if not path:
        return None
    ident = pdb_identity(img)
    if not ident:
        return None
    name, guid, age = ident
    dst_dir = os.path.join(cache_dir, name, guid + "%X" % age)
    dst = os.path.join(dst_dir, name)
    if os.path.exists(dst):
        return dst
    os.makedirs(dst_dir, exist_ok=True)
    url = "%s/%s/%s%X/%s" % (SYMBOL_SERVER, name, guid, age, name)
    if verbose:
        print("[*] downloading %s" % url)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                blob = r.read()
            with open(dst, "wb") as f:
                f.write(blob)
            return dst
        except Exception as e:  # noqa: BLE001 - network failures are retried
            if verbose:
                print("[-] symbol download attempt %d failed: %s" % (attempt + 1, e))
    return None


def _enum_symbols(exe_path, pdb_path):
    """Enumerate public function symbols using the Windows dbghelp API."""
    if os.name != "nt":
        return {}
    import ctypes
    import ctypes.wintypes as wt

    dbghelp = ctypes.WinDLL("dbghelp.dll")
    hproc = ctypes.c_void_p(-1)  # (HANDLE)-1, current process
    base = 0x180000000

    # dbghelp looks for <search>\<pdb>\<guid><age>\<pdb>, exactly the layout
    # download_symbols() creates - no symsrv.dll is needed.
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

        result = {}
        CB = ctypes.WINFUNCTYPE(wt.BOOL, ctypes.c_void_p, wt.ULONG, ctypes.c_void_p)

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

        dbghelp.SymEnumSymbolsW(hproc, ctypes.c_ulonglong(base), None, CB(cb), 0)
        return result
    finally:
        dbghelp.SymCleanup(hproc)


def resolve(img, cache_dir=_CACHE, verbose=False):
    """Return ``{symbol_name: rva}`` for ``img``, downloading its PDB if needed."""
    if hasattr(img, "_winpopbit_symbols"):
        return img._winpopbit_symbols
    path = getattr(img, "path", None)
    if not path or os.name != "nt":
        syms = {}
    else:
        pdb = download_symbols(img, cache_dir, verbose=verbose)
        syms = _enum_symbols(path, pdb) if pdb else {}
        if verbose:
            if pdb:
                print("[*] %d symbols from %s" % (len(syms), os.path.basename(pdb)))
            else:
                print("[-] no PDB available; symbol-derived offsets will be missing")
    img._winpopbit_symbols = syms
    return syms
