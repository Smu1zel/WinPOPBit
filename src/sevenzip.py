import os
import re
import shutil
import platform
import subprocess
import urllib.request
from .utils import get_app_dir, urlopen_verified

SEVENZIP_VERSION = "2606"  # 7-Zip 26.06
SEVENZIP_EXE = "7z.exe"
SEVENZIP_BASE_URL = "https://www.7-zip.org/a/"

_sevenzip_bin = None


def _installer_name() -> str:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return f"7z{SEVENZIP_VERSION}-arm64.exe"
    if machine in ("x86", "i386", "i686"):
        return f"7z{SEVENZIP_VERSION}.exe"
    return f"7z{SEVENZIP_VERSION}-x64.exe"


def get_7z_version(bin_path: str) -> str:
    """
    Returns the 7-Zip version string (e.g. '26.06') or None if it cannot be run.
    Only the full 7z.exe (with 7z.dll) is accepted: 7za.exe/7zr.exe cannot read ISO images.
    """
    if not bin_path or not os.path.exists(bin_path):
        return None
    if not os.path.exists(os.path.join(os.path.dirname(bin_path), "7z.dll")):
        return None
    try:
        res = subprocess.run(
            [bin_path, "i"], capture_output=True, text=True, errors="replace"
        )
        m = re.search(r"7-Zip\s+(?:\[\d+\]\s+)?([0-9]+\.[0-9]+)", res.stdout)
        # 'Iso' appears in the supported formats table of '7z i'
        if m and re.search(r"\bIso\b", res.stdout):
            return m.group(1)
    except Exception:
        pass
    return None


def _download(url: str, dest: str):
    req = urllib.request.Request(url, headers={"User-Agent": "WinPOPBit"})
    with urlopen_verified(req, timeout=30) as resp, open(dest, "wb") as f:
        f.write(resp.read())


def download_7zip(target_dir: str) -> str:
    """
    Downloads the official 7-Zip release from 7-zip.org and extracts 7z.exe + 7z.dll
    into target_dir without installing anything.

    The 7-Zip installer is itself a 7z archive, so the standalone 7zr.exe (~600 KB)
    is fetched first and used to unpack the installer (~1.6 MB).
    """
    os.makedirs(target_dir, exist_ok=True)
    out_exe = os.path.join(target_dir, SEVENZIP_EXE)
    if get_7z_version(out_exe):
        return out_exe

    parent_dir = os.path.dirname(target_dir)
    temp_dir = os.path.join(parent_dir, "7zip_temp_download")
    temp_extract = os.path.join(temp_dir, "extract")
    sevenzr = os.path.join(temp_dir, "7zr.exe")
    installer = os.path.join(temp_dir, _installer_name())

    print("[*] 7-Zip (7z.exe) not found locally.")
    print(
        f"[*] Downloading official 7-Zip {SEVENZIP_VERSION[:2]}.{SEVENZIP_VERSION[2:]} from 7-zip.org (~2 MB)..."
    )

    try:
        shutil.rmtree(temp_dir, ignore_errors=True)
        os.makedirs(temp_extract, exist_ok=True)
        _download(SEVENZIP_BASE_URL + "7zr.exe", sevenzr)
        _download(SEVENZIP_BASE_URL + _installer_name(), installer)
        print("[+] Download complete. Extracting 7z.exe using 7zr.exe...")

        subprocess.run(
            [sevenzr, "x", installer, f"-o{temp_extract}", "-y"],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        for f in ("7z.exe", "7z.dll", "License.txt"):
            src = os.path.join(temp_extract, f)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(target_dir, f))

        ver = get_7z_version(out_exe)
        if not ver:
            raise RuntimeError("Extracted 7z.exe failed to run or lacks ISO support.")
        print(f"[+] Successfully extracted and configured: {out_exe} (v{ver})")
        return out_exe
    except Exception as e:
        print(f"[-] Failed to download/extract 7-Zip: {e}")
        return None
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def find_7zip(custom_path: str = None) -> str:
    """
    Locates 7z.exe and caches the result for later calls.

    1. Validates custom_path if specified (file or folder).
    2. Checks local ./tools/7zip/7z.exe.
    3. Checks the standard 7-Zip install folders and the system PATH.
    4. If not found, automatically downloads the official release from 7-zip.org.
    """
    global _sevenzip_bin
    if _sevenzip_bin and not custom_path:
        return _sevenzip_bin

    tools_dir = os.path.join(get_app_dir(), "tools", "7zip")
    candidates = []
    if custom_path:
        if os.path.isdir(custom_path):
            custom_path = os.path.join(custom_path, SEVENZIP_EXE)
        candidates.append(custom_path)
    candidates.append(os.path.join(tools_dir, SEVENZIP_EXE))
    for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        base = os.environ.get(env)
        if base:
            candidates.append(os.path.join(base, "7-Zip", SEVENZIP_EXE))
    path_which = shutil.which(SEVENZIP_EXE)
    if path_which:
        candidates.append(path_which)

    found = None
    for p in candidates:
        if get_7z_version(p):
            found = p
            break
        if p == custom_path and os.path.exists(p):
            print(
                f"[-] Warning: Custom 7-Zip at '{p}' could not be run or lacks ISO support."
            )

    if not found:
        found = download_7zip(tools_dir)

    _sevenzip_bin = found
    return found


def extract_iso(iso_path: str, dest_dir: str):
    """Extracts the full contents of an ISO image into dest_dir using 7-Zip."""
    bin_path = find_7zip()
    if not bin_path:
        raise RuntimeError(
            "7z.exe not found and could not be downloaded. Specify --7z-path."
        )
    os.makedirs(dest_dir, exist_ok=True)
    subprocess.run(
        [
            bin_path,
            "x",
            os.path.abspath(iso_path),
            f"-o{dest_dir}",
            "-y",
            "-bso0",
            "-bsp1",
        ],
        check=True,
    )
