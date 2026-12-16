import os
import sys
import ssl
import subprocess
import shutil
import ctypes
import urllib.request


def is_windows7_or_newer():
    if sys.platform == "win32":
        ver = sys.getwindowsversion()
        return (ver.major, ver.minor) >= (6, 1)
    return False


def is_windows8_or_newer():
    if sys.platform == "win32":
        ver = sys.getwindowsversion()
        return (ver.major, ver.minor) >= (6, 2)
    return False


if not is_windows7_or_newer():
    print("Error: Windows 7 or newer is required.")
    sys.exit(1)


def is_admin() -> bool:
    """
    Checks if the current process is running with elevated Administrator privileges.
    Returns True if elevated, False otherwise.
    """
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


_INITIAL_ARGV0 = sys.argv[0] if sys.argv else ""


def get_app_dir() -> str:
    """
    Returns the root directory where the application/script resides.
    Handles Nuitka onefile and regular Python execution.
    """
    # 1. Nuitka onefile mode: __compiled__.original_argv0 holds original binary path
    try:
        orig = getattr(__compiled__, "original_argv0", None)
        if orig:
            resolved = shutil.which(orig) or os.path.abspath(orig)
            return os.path.dirname(os.path.abspath(resolved))
    except NameError:
        pass

    # 2. Nuitka standalone directory mode (non-onefile)
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        exe_path = os.path.abspath(sys.executable)
        if "onefile_" not in exe_path.lower() and "temp" not in exe_path.lower():
            return os.path.dirname(exe_path)

    # 3. Fallback to initial argv[0] if it points to an actual file on disk
    if _INITIAL_ARGV0:
        candidate = shutil.which(_INITIAL_ARGV0) or os.path.abspath(_INITIAL_ARGV0)
        if os.path.isfile(candidate):
            return os.path.dirname(os.path.abspath(candidate))

    # 4. Raw Python execution (this file is in src/, app root is parent dir)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def create_windows_ssl_context() -> ssl.SSLContext:
    """
    Builds a strict TLS client SSLContext backed ONLY by Windows' Trusted Root
    Certification Authorities ('ROOT') store.

    Python's `ssl.create_default_context()` loads both 'ROOT' and 'CA'
    (Intermediate) stores into OpenSSL's X509_STORE. On Windows systems that
    still carry the expired Sep 2025 cross-signed `ISRG Root X2` intermediate
    in 'CA', OpenSSL 3.0 picks the expired intermediate over the valid 2032
    self-signed `ISRG Root X2` in 'ROOT' and fails with `certificate has expired`
    on modern Let's Encrypt ECDSA sites (e.g. wimlib.net). Loading only 'ROOT'
    avoids the poisoned intermediate while keeping full TLS verification.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    if hasattr(ssl, "VERIFY_X509_TRUSTED_FIRST"):
        ctx.verify_flags |= ssl.VERIFY_X509_TRUSTED_FIRST

    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        cadata = bytearray()
        for cert, encoding, trust in ssl.enum_certificates("ROOT"):
            if encoding == "x509_asn" and (
                trust is True or "1.3.6.1.5.5.7.3.1" in trust
            ):
                cadata.extend(cert)
        if cadata:
            ctx.load_verify_locations(cadata=bytes(cadata))
            return ctx

    ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return ctx


def urlopen_verified(req_or_url, timeout: int = 30):
    """
    Opens an HTTP/HTTPS URL with full TLS certificate verification, using the
    Windows ROOT-only store first (avoiding expired CA-store cross-signs) and
    falling back to Python's default SSL context if a server omits an
    intermediate that Windows cached in 'CA'.
    """
    root_ctx = create_windows_ssl_context()
    try:
        return urllib.request.urlopen(req_or_url, timeout=timeout, context=root_ctx)
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            return urllib.request.urlopen(
                req_or_url, timeout=timeout, context=ssl.create_default_context()
            )
        raise


def require_admin(argv: list = None):
    """
    Ensures the script is running with elevated Administrator privileges.
    If running as standard user, triggers a UAC prompt to re-launch itself elevated,
    forwarding `argv` (or `sys.argv[1:]`) so interactive choices are preserved.
    """
    if not is_admin():
        print("[*] Administrator privileges required for WIM and registry operations.")
        print("[*] Requesting UAC elevation...")
        is_compiled = getattr(sys, "frozen", False) or "__compiled__" in globals()
        args_tail = list(argv) if argv is not None else list(sys.argv[1:])
        elev_argv = (
            args_tail
            if is_compiled
            else [os.path.abspath(sys.argv[0])] + args_tail
        )
        params = subprocess.list2cmdline(elev_argv)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, os.getcwd(), 1
        )
        if ret > 32:
            # Successfully launched elevated child process; terminate standard instance
            sys.exit(0)
        else:
            print(
                "[-] Error: UAC elevation was denied or failed. Please run this script as Administrator."
            )
            sys.exit(1)


def take_ownership_and_grant(file_path: str):
    """
    Takes ownership of protected Windows system files (TrustedInstaller) and grants
    Full Control permissions to the Administrators group.

    Uses the locale-independent SID '*S-1-5-32-544:F' (BUILTIN\\Administrators) to ensure
    compatibility across non-English Windows installations (e.g. German, French, Russian).
    """
    if os.path.exists(file_path):
        # /a grants ownership to Administrators group rather than the current user
        subprocess.run(
            ["takeown", "/f", file_path, "/a"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # *S-1-5-32-544 is the universal SID for Administrators
        subprocess.run(
            ["icacls", file_path, "/grant", "*S-1-5-32-544:F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def clear_readonly(path: str):
    """Recursively removes the Read-Only attribute (FILE_ATTRIBUTE_READONLY) from files and directories."""
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            for d in dirs:
                full_d = os.path.join(root, d)
                try:
                    os.chmod(full_d, 0o777)
                    ctypes.windll.kernel32.SetFileAttributesW(
                        full_d, 0x80
                    )  # FILE_ATTRIBUTE_NORMAL
                except Exception:
                    pass
            for f in files:
                full_f = os.path.join(root, f)
                try:
                    os.chmod(full_f, 0o777)
                    ctypes.windll.kernel32.SetFileAttributesW(full_f, 0x80)
                except Exception:
                    pass
    elif os.path.exists(path):
        try:
            os.chmod(path, 0o777)
            ctypes.windll.kernel32.SetFileAttributesW(path, 0x80)
        except Exception:
            pass


def force_remove_tree(path: str):
    """
    Deletes a directory tree that may contain files extracted with protected
    (TrustedInstaller-owned) security descriptors.
    """
    if not os.path.exists(path):
        return
    subprocess.run(
        ["takeown", "/f", path, "/r", "/a", "/d", "y"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["icacls", path, "/grant", "*S-1-5-32-544:F", "/t", "/c", "/q"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    clear_readonly(path)
    shutil.rmtree(path, ignore_errors=True)


def safe_replace_file(src: str, dst: str):
    """Safely moves src to dst, clearing read-only attributes and overwriting any existing destination file."""
    clear_readonly(dst)
    if os.path.exists(dst):
        try:
            os.remove(dst)
        except Exception:
            pass
    shutil.move(src, dst)
    clear_readonly(dst)
