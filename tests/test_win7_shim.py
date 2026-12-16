import ctypes
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIM_DLL_PATH = ROOT / "win7_shim" / "api-ms-win-core-path-l1-1-0.dll"

S_OK = 0
S_FALSE = 1
E_INVALIDARG = -0x7FF8FFA9  # 0x80070057 signed 32-bit
STRSAFE_E_INSUFFICIENT_BUFFER = -0x7FF8FF86  # 0x8007007A signed 32-bit

PATHCCH_NONE = 0x0
PATHCCH_ALLOW_LONG_PATHS = 0x1
PATHCCH_DO_NOT_NORMALIZE_SEGMENTS = 0x8
PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH = 0x10
PATHCCH_ENSURE_TRAILING_SLASH = 0x20


def _bind_api(dll):
    dll.PathCchSkipRoot.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_wchar_p)]
    dll.PathCchSkipRoot.restype = ctypes.c_long

    dll.PathCchIsRoot.argtypes = [ctypes.c_wchar_p]
    dll.PathCchIsRoot.restype = ctypes.c_int

    dll.PathIsUNCEx.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_wchar_p)]
    dll.PathIsUNCEx.restype = ctypes.c_int

    dll.PathCchFindExtension.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    dll.PathCchFindExtension.restype = ctypes.c_long

    dll.PathCchCombineEx.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_ulong,
    ]
    dll.PathCchCombineEx.restype = ctypes.c_long

    dll.PathCchCanonicalizeEx.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.c_wchar_p,
        ctypes.c_ulong,
    ]
    dll.PathCchCanonicalizeEx.restype = ctypes.c_long

    dll.PathCchRemoveFileSpec.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t]
    dll.PathCchRemoveFileSpec.restype = ctypes.c_long

    dll.PathCchAddBackslashEx.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    dll.PathCchAddBackslashEx.restype = ctypes.c_long

    dll.PathCchRemoveBackslashEx.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    dll.PathCchRemoveBackslashEx.restype = ctypes.c_long

    dll.PathCchStripPrefix.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t]
    dll.PathCchStripPrefix.restype = ctypes.c_long

    dll.PathCchStripToRoot.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t]
    dll.PathCchStripToRoot.restype = ctypes.c_long

    dll.PathCchRemoveExtension.argtypes = [ctypes.c_wchar_p, ctypes.c_size_t]
    dll.PathCchRemoveExtension.restype = ctypes.c_long

    dll.PathCchAddExtension.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.c_wchar_p,
    ]
    dll.PathCchAddExtension.restype = ctypes.c_long

    dll.PathCchRenameExtension.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_size_t,
        ctypes.c_wchar_p,
    ]
    dll.PathCchRenameExtension.restype = ctypes.c_long
    return dll


@unittest.skipUnless(SHIM_DLL_PATH.is_file(), f"Shim DLL not built at {SHIM_DLL_PATH}")
class TestWin7PathShim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load our clean-room DLL by explicit path (WinDLL on absolute path loads disk file,
        # NOT ApiSetSchema, when LoadLibraryExW is called on a file path with directory).
        cls.shim = _bind_api(ctypes.WinDLL(str(SHIM_DLL_PATH)))
        # Load native Windows 8/10/11 kernelbase implementation for differential testing
        try:
            cls.native = _bind_api(ctypes.WinDLL("kernelbase.dll"))
        except OSError:
            cls.native = None

    def _call_skip_root(self, dll, path):
        out = ctypes.c_wchar_p()
        hr = dll.PathCchSkipRoot(path, ctypes.byref(out))
        return hr, out.value

    def _call_find_ext(self, dll, path):
        out = ctypes.c_wchar_p()
        hr = dll.PathCchFindExtension(path, len(path) + 1, ctypes.byref(out))
        return hr, out.value

    def _call_combine(self, dll, base, more, flags=0, buf_size=512):
        buf = ctypes.create_unicode_buffer(buf_size)
        hr = dll.PathCchCombineEx(buf, buf_size, base, more, flags)
        return hr, buf.value

    def _call_canon(self, dll, path, flags=0, buf_size=512):
        buf = ctypes.create_unicode_buffer(buf_size)
        hr = dll.PathCchCanonicalizeEx(buf, buf_size, path, flags)
        return hr, buf.value

    def test_skip_root_matches_native(self):
        cases = [
            "C:\\Windows\\System32",
            "C:\\",
            "C:",
            "C:relative\\dir",
            "\\rootrel\\file.txt",
            "\\\\server\\share\\dir\\file.txt",
            "\\\\server\\share",
            "\\\\?\\C:\\Windows\\System32",
            "\\\\?\\UNC\\server\\share\\dir",
            "\\\\.\\PhysicalDrive0\\part",
            "relative\\path",
            "",
        ]
        for path in cases:
            with self.subTest(path=path):
                shim_res = self._call_skip_root(self.shim, path)
                if self.native:
                    native_res = self._call_skip_root(self.native, path)
                    self.assertEqual(shim_res, native_res, f"Mismatch for {path!r}")

    def test_find_extension_matches_native(self):
        cases = [
            r"C:\Windows\System32\ntoskrnl.exe",
            r"C:\dir.with.dots\file",
            r"C:\dir\archive.tar.gz",
            r"C:\dir\my file.txt",
            r"C:\dir\not.an ext",
            r"C:\dir\.hidden",
            r"noext",
            r"",
        ]
        for path in cases:
            with self.subTest(path=path):
                shim_res = self._call_find_ext(self.shim, path)
                if self.native:
                    native_res = self._call_find_ext(self.native, path)
                    self.assertEqual(shim_res, native_res, f"Mismatch for {path!r}")

    def test_combine_ex_matches_native(self):
        cases = [
            (r"C:\Python311", r"Lib\site-packages", PATHCCH_NONE),
            ("C:\\Python311\\", r"Lib\..\DLLs", PATHCCH_NONE),
            (r"C:\Python311\Scripts", r"\Windows\System32", PATHCCH_NONE),
            (r"C:\Python311", r"D:\Other\Path", PATHCCH_NONE),
            (r"C:\Python311\Lib", r"C:site-packages", PATHCCH_NONE),
            (r"C:\Python311\Lib", r"D:relative", PATHCCH_NONE),
            (r"\\server\share\dir", r"..\other\file.py", PATHCCH_NONE),
            (r"\\?\C:\Python311", r"Lib\os.py", PATHCCH_ALLOW_LONG_PATHS),
            (r"C:\a\b\c", r"..\..\..\..", PATHCCH_NONE),
            (r"", r"C:\Windows", PATHCCH_NONE),
            (r"C:\Windows", r"", PATHCCH_NONE),
            (r"", r"", PATHCCH_NONE),
            (None, r"C:\Windows", PATHCCH_NONE),
            (r"C:\Windows", None, PATHCCH_NONE),
            (r"C:\a\b", r"c\.", PATHCCH_NONE),
            (r"C:\a\b", r"c", PATHCCH_ENSURE_TRAILING_SLASH),
        ]
        for base, more, flags in cases:
            with self.subTest(base=base, more=more, flags=flags):
                shim_res = self._call_combine(self.shim, base, more, flags)
                if self.native:
                    native_res = self._call_combine(self.native, base, more, flags)
                    self.assertEqual(
                        shim_res, native_res, f"Mismatch for {(base, more, flags)!r}"
                    )

    def test_combine_ex_aliasing_and_buffer_errors(self):
        # Output aliases input
        buf = ctypes.create_unicode_buffer(r"C:\Python311\Lib", 260)
        hr = self.shim.PathCchCombineEx(buf, 260, buf, r"..\DLLs", PATHCCH_NONE)
        self.assertEqual(hr, S_OK)
        self.assertEqual(buf.value, r"C:\Python311\DLLs")

        # Insufficient buffer
        small = ctypes.create_unicode_buffer(5)
        hr = self.shim.PathCchCombineEx(small, 5, r"C:\Python311", r"Lib", PATHCCH_NONE)
        self.assertEqual(hr, STRSAFE_E_INSUFFICIENT_BUFFER)
        self.assertEqual(small.value, "")

    def test_long_path_extended_prefix(self):
        deep = "a" * 150 + "\\" + "b" * 150
        hr, out = self._call_combine(
            self.shim, r"C:\root", deep, PATHCCH_ALLOW_LONG_PATHS, buf_size=1024
        )
        self.assertEqual(hr, S_OK)
        if self.native:
            nhr, nout = self._call_combine(
                self.native, r"C:\root", deep, PATHCCH_ALLOW_LONG_PATHS, buf_size=1024
            )
            self.assertEqual((hr, out), (nhr, nout))

        # Explicitly requesting extended length prefix adds \\?\
        hr2, out2 = self._call_combine(
            self.shim,
            r"C:\root",
            r"sub\file.txt",
            PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH,
            buf_size=512,
        )
        self.assertEqual(hr2, S_OK)
        self.assertEqual(out2, r"\\?\C:\root\sub\file.txt")
        if self.native:
            nhr2, nout2 = self._call_combine(
                self.native,
                r"C:\root",
                r"sub\file.txt",
                PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH,
                buf_size=512,
            )
            self.assertEqual((hr2, out2), (nhr2, nout2))

    def test_remove_filespec_and_slashes(self):
        for path in (
            "C:\\a\\b\\c.txt",
            "C:\\a\\b\\",
            "C:\\",
            "\\\\server\\share\\file",
        ):
            with self.subTest(path=path):
                b1 = ctypes.create_unicode_buffer(path, 260)
                hr1 = self.shim.PathCchRemoveFileSpec(b1, 260)
                if self.native:
                    b2 = ctypes.create_unicode_buffer(path, 260)
                    hr2 = self.native.PathCchRemoveFileSpec(b2, 260)
                    self.assertEqual((hr1, b1.value), (hr2, b2.value))

    def test_strip_prefix_and_is_root(self):
        b = ctypes.create_unicode_buffer(r"\\?\C:\Windows", 260)
        self.assertEqual(self.shim.PathCchStripPrefix(b, 260), S_OK)
        self.assertEqual(b.value, r"C:\Windows")

        b2 = ctypes.create_unicode_buffer(r"\\?\UNC\srv\shr\file", 260)
        self.assertEqual(self.shim.PathCchStripPrefix(b2, 260), S_OK)
        self.assertEqual(b2.value, r"\\srv\shr\file")

        self.assertTrue(bool(self.shim.PathCchIsRoot("C:\\")))
        self.assertFalse(bool(self.shim.PathCchIsRoot(r"C:")))
        self.assertFalse(bool(self.shim.PathCchIsRoot(r"C:\Windows")))


if __name__ == "__main__":
    unittest.main()
