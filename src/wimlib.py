import os
import re
import shutil
import platform
import subprocess
import urllib.request
import zipfile
from .utils import get_app_dir, urlopen_verified

WIMLIB_VERSION = "1.14.4"
WIMLIB_EXE = "wimlib-imagex.exe"

_wimlib_bin = None


def _wimlib_url() -> str:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        arch = "aarch64"
    elif machine in ("x86", "i386", "i686"):
        arch = "i686"
    else:
        arch = "x86_64"
    return (
        f"https://wimlib.net/downloads/wimlib-{WIMLIB_VERSION}-windows-{arch}-bin.zip"
    )


def get_wimlib_version(bin_path: str) -> str:
    """Returns the wimlib-imagex version string (e.g. '1.14.4') or None if it cannot be run."""
    if not bin_path or not os.path.exists(bin_path):
        return None
    try:
        res = subprocess.run(
            [bin_path, "--version"], capture_output=True, text=True, errors="replace"
        )
        m = re.search(r"wimlib-imagex\s+([0-9]+(?:\.[0-9]+)+)", res.stdout)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def download_wimlib(target_dir: str) -> str:
    """
    Downloads the official wimlib Windows binary package from wimlib.net and extracts
    wimlib-imagex.exe together with its libwim DLL into target_dir.
    """
    os.makedirs(target_dir, exist_ok=True)
    out_exe = os.path.join(target_dir, WIMLIB_EXE)
    if get_wimlib_version(out_exe):
        return out_exe

    url = _wimlib_url()
    parent_dir = os.path.dirname(target_dir)
    temp_zip = os.path.join(parent_dir, "wimlib_download.zip")
    temp_extract = os.path.join(parent_dir, "wimlib_temp_extract")

    print("[*] wimlib-imagex not found locally.")
    print(f"[*] Downloading wimlib {WIMLIB_VERSION} (~750 KB) from {url}...")

    req = urllib.request.Request(url, headers={"User-Agent": "WinPOPBit"})
    try:
        with urlopen_verified(req, timeout=30) as resp, open(temp_zip, "wb") as f:
            f.write(resp.read())
        print("[+] Download complete. Extracting wimlib-imagex.exe...")

        shutil.rmtree(temp_extract, ignore_errors=True)
        with zipfile.ZipFile(temp_zip) as zf:
            zf.extractall(temp_extract)

        src_dir = None
        for root, _dirs, files in os.walk(temp_extract):
            if any(f.lower() == WIMLIB_EXE for f in files):
                src_dir = root
                break
        if not src_dir:
            raise RuntimeError(f"{WIMLIB_EXE} not found in downloaded archive.")

        # Copy the executable plus its runtime DLL(s) and license files
        for f in os.listdir(src_dir):
            lf = f.lower()
            if lf == WIMLIB_EXE or lf.endswith(".dll") or lf.startswith("copying"):
                shutil.copy2(os.path.join(src_dir, f), os.path.join(target_dir, f))

        ver = get_wimlib_version(out_exe)
        if not ver:
            raise RuntimeError("Extracted wimlib-imagex.exe failed to run.")
        print(f"[+] Successfully extracted and configured: {out_exe} (v{ver})")
        return out_exe
    except Exception as e:
        print(f"[-] Failed to download/extract wimlib: {e}")
        return None
    finally:
        if os.path.exists(temp_zip):
            try:
                os.remove(temp_zip)
            except Exception:
                pass
        shutil.rmtree(temp_extract, ignore_errors=True)


def find_wimlib(custom_path: str = None) -> str:
    """
    Locates wimlib-imagex.exe and caches the result for later calls.

    1. Validates custom_path if specified.
    2. Checks local ./tools/wimlib/wimlib-imagex.exe.
    3. Searches the system PATH.
    4. If not found, automatically downloads the official build from wimlib.net.
    """
    global _wimlib_bin
    if _wimlib_bin and not custom_path:
        return _wimlib_bin

    tools_dir = os.path.join(get_app_dir(), "tools", "wimlib")
    candidates = []
    if custom_path:
        if os.path.isdir(custom_path):
            custom_path = os.path.join(custom_path, WIMLIB_EXE)
        candidates.append(custom_path)
    candidates.append(os.path.join(tools_dir, WIMLIB_EXE))
    path_which = shutil.which(WIMLIB_EXE)
    if path_which:
        candidates.append(path_which)

    found = None
    for p in candidates:
        if get_wimlib_version(p):
            found = p
            break
        if p == custom_path and os.path.exists(p):
            print(f"[-] Warning: Custom wimlib-imagex at '{p}' could not be run.")

    if not found:
        found = download_wimlib(tools_dir)

    _wimlib_bin = found
    return found


def wimlib_bin() -> str:
    """Returns the resolved wimlib-imagex.exe path, locating/downloading it if needed."""
    path = find_wimlib()
    if not path:
        raise RuntimeError(
            "wimlib-imagex.exe not found and could not be downloaded. Specify --wimlib-path."
        )
    return path


def run_wimlib(args: list, **kwargs) -> subprocess.CompletedProcess:
    """Runs wimlib-imagex with the given arguments."""
    return subprocess.run([wimlib_bin()] + [str(a) for a in args], **kwargs)


def get_image_indexes(wim_path: str) -> list:
    """Returns the list of image indexes contained in a WIM/ESD file."""
    res = run_wimlib(
        ["info", wim_path], capture_output=True, text=True, errors="replace"
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"wimlib-imagex info failed for {wim_path}: {res.stderr.strip()}"
        )
    return [int(m.group(1)) for m in re.finditer(r"(?im)^Index:\s*(\d+)", res.stdout)]
