#!/usr/bin/env python3
"""
================================================================================
WinPOPBit Packaging Script
================================================================================
Compiles winpopbit.py into a standalone onefile Windows executable using Python 3.11
and Nuitka (bundling our clean-room MIT-licensed api-ms-win-core-path-l1-1-0.dll
shim so the executable continues to run on Windows 7 SP1 and 8), then bundles it
into a release zip archive containing:
  - winpopbit.exe
  - patches/**/*.popf and patches/asm/*.s
  - profiles/*.profile
  - docs/POPF_SPEC.md and docs/PATCHES.md
  - LICENSE
  - LICENSE.PEFILE
  - LICNESE.CAPSTONE
  - blobs/README.txt
  - README.html (compiled from README.md at runtime)
  - GUIDE_WIN11.html (compiled from GUIDE_WIN11.md at runtime)
================================================================================
"""

import os
import sys
import shutil
import subprocess
import argparse
import zipfile
import base64
import json
import mimetypes
import re
from pathlib import Path


def find_python_311() -> str:
    """
    Locates the Python 3.11 executable.
    Checks:
      1. Currently running interpreter (if 3.11)
      2. Windows 'py' launcher (-3.11)
      3. PATH (python3.11, python)
      4. Common Windows installation directories
    """
    if sys.version_info[:2] == (3, 11):
        return sys.executable

    # Try py launcher
    py_launcher = shutil.which("py")
    if py_launcher:
        try:
            res = subprocess.run(
                [py_launcher, "-3.11", "-c", "import sys; print(sys.executable)"],
                capture_output=True,
                text=True,
                check=True,
            )
            exe = res.stdout.strip()
            if exe and os.path.isfile(exe):
                return exe
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass

    # Try PATH python3.11
    py311_path = shutil.which("python3.11")
    if py311_path:
        return py311_path

    # Try standard Windows install locations
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        os.path.join(local_app_data, r"Programs\Python\Python311\python.exe"),
        r"C:\Python311\python.exe",
        r"C:\Program Files\Python311\python.exe",
    ]
    for cand in candidates:
        if os.path.isfile(cand):
            return cand

    return ""


def find_mingw_gcc() -> str:
    """Locates a MinGW-w64 gcc.exe (PATH, Nuitka cache, or MSYS2/MinGW)."""
    for name in ("x86_64-w64-mingw32-gcc", "gcc"):
        hit = shutil.which(name)
        if hit:
            return hit

    local_app_data = os.environ.get("LOCALAPPDATA", "")
    nuitka_gcc_root = (
        Path(local_app_data) / "Nuitka" / "Nuitka" / "Cache" / "downloads" / "gcc"
    )
    if nuitka_gcc_root.is_dir():
        for gcc in sorted(nuitka_gcc_root.rglob("gcc.exe"), reverse=True):
            if gcc.is_file():
                return str(gcc)

    for cand in (r"C:\msys64\mingw64\bin\gcc.exe", r"C:\mingw64\bin\gcc.exe"):
        if os.path.isfile(cand):
            return cand

    return ""


def build_win7_shim(root_dir: Path, build_dir: Path, gcc_exe: str = None) -> Path:
    """
    Compiles win7_shim/api-ms-win-core-path-l1-1-0.c into a standalone MIT-licensed
    DLL using MinGW-w64 so Python 3.11 runs cleanly on Windows 7 SP1.
    """
    shim_dir = root_dir / "win7_shim"
    src_c = shim_dir / "api-ms-win-core-path-l1-1-0.c"
    def_file = shim_dir / "api-ms-win-core-path-l1-1-0.def"
    if not src_c.is_file() or not def_file.is_file():
        print(f"[-] Error: Win7 shim sources missing in {shim_dir}")
        sys.exit(1)

    gcc = gcc_exe or find_mingw_gcc()
    if not gcc:
        print("[-] Error: MinGW-w64 gcc.exe not found to build Win7 PathCch shim.")
        print("    Install MinGW-w64 or specify --gcc <path_to_gcc.exe>.")
        sys.exit(1)

    build_dir.mkdir(parents=True, exist_ok=True)
    out_dll = build_dir / "api-ms-win-core-path-l1-1-0.dll"
    print(f"[*] Building MIT Win7 shim ({out_dll.name}) with {gcc}...", flush=True)
    cmd = [
        gcc,
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-std=c99",
        "-fno-builtin",
        "-fno-tree-loop-distribute-patterns",
        "-shared",
        "-s",
        "-nostdlib",
        "-Wl,--entry,DllMain",
        "-Wl,--kill-at",
        "-o",
        str(out_dll),
        str(src_c),
        str(def_file),
        "-lkernel32",
    ]
    res = subprocess.run(cmd, cwd=root_dir)
    if res.returncode != 0 or not out_dll.is_file():
        print(f"[-] Error: Failed to compile Win7 shim DLL (exit {res.returncode}).")
        sys.exit(1)

    print(
        f"[+] Built Win7 shim: {out_dll} ({out_dll.stat().st_size:,} bytes)", flush=True
    )
    return out_dll


def audit_win7_imports(python_exe: str, shim_dll: Path):
    """
    Verifies via pefile that:
      1. Every symbol imported by python311.dll / DLLs/*.pyd from
         api-ms-win-core-path-l1-1-0.dll is exported by our MIT shim.
      2. No unexpected non-CRT api-ms-win-* DLLs or Win8+ kernel32 static
         imports are present in the Python 3.11 runtime.
      3. Our shim DLL itself only imports kernel32.dll (zero CRT dependency).
    """
    audit_code = r"""
import glob, os, sys, pefile

pydir = os.path.dirname(os.path.abspath(sys.executable))
shim_path = sys.argv[1]

shim_pe = pefile.PE(shim_path, fast_load=False)
shim_exports = {
    sym.name.decode("latin1")
    for sym in getattr(getattr(shim_pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
    if sym.name
}
shim_imports = {
    e.dll.decode("latin1").lower()
    for e in getattr(shim_pe, "DIRECTORY_ENTRY_IMPORT", [])
}
shim_pe.close()

unexpected_shim_dlls = shim_imports - {"kernel32.dll"}
if unexpected_shim_dlls:
    print("[-] Win7 shim imports non-baseline DLLs:", sorted(unexpected_shim_dlls))
    sys.exit(1)

WIN8_K32 = {
    "GetSystemTimePreciseAsFileTime", "GetCurrentThreadStackLimits", "CopyFile2",
    "SetDefaultDllDirectories", "AddDllDirectory", "RemoveDllDirectory",
    "PrefetchVirtualMemory", "DiscardVirtualMemory", "GetProcessMitigationPolicy",
    "SetProcessMitigationPolicy", "CreateFile2", "WaitOnAddress",
    "WakeByAddressSingle", "WakeByAddressAll", "GetOsSafeBootMode",
}

targets = [os.path.join(pydir, "python311.dll"), sys.executable] + sorted(
    glob.glob(os.path.join(pydir, "DLLs", "*.pyd"))
)
try:
    import capstone as _cap

    cap_dir = os.path.dirname(os.path.abspath(_cap.__file__))
    targets.extend(sorted(glob.glob(os.path.join(cap_dir, "**", "*.dll"), recursive=True)))
except ImportError:
    pass
needed_path_syms = set()
errors = []

for t in targets:
    if not os.path.isfile(t):
        continue
    pe = pefile.PE(t, fast_load=False)
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin1").lower()
        syms = {imp.name.decode("latin1") for imp in entry.imports if imp.name}
        if dll == "api-ms-win-core-path-l1-1-0.dll":
            needed_path_syms |= syms
        elif dll.startswith("api-ms-win-") and not dll.startswith("api-ms-win-crt-"):
            errors.append(f"{os.path.basename(t)} imports non-CRT API-set {dll}")
        elif dll == "kernel32.dll":
            bad = sorted(syms & WIN8_K32)
            if bad:
                errors.append(f"{os.path.basename(t)} imports Win8+ kernel32: {bad}")
    pe.close()

missing = sorted(needed_path_syms - shim_exports)
if missing:
    errors.append(f"Win7 shim missing required PathCch exports: {missing}")

if errors:
    for err in errors:
        print("[-] Win7 import audit failed:", err)
    sys.exit(1)

print(f"[+] Win7 import audit passed: {len(needed_path_syms)} PathCch import(s) covered ({sorted(needed_path_syms)}), 0 Win8+ kernel32 imports.")
"""
    res = subprocess.run([python_exe, "-c", audit_code, str(shim_dll)])
    if res.returncode != 0:
        sys.exit(res.returncode)


def check_dependencies(python_exe: str):
    """
    Ensures nuitka, pefile, capstone, and zstandard are installed in the target Python 3.11 environment.
    """
    missing = []
    for pkg in ["nuitka", "pefile", "capstone", "zstandard"]:
        try:
            subprocess.run(
                [python_exe, "-c", f"import {pkg}"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.CalledProcessError:
            missing.append(pkg)

    if missing:
        print("[-] Missing required packages in Python 3.11 environment:")
        for m in missing:
            print(f"    - {m}")
        print("\nPlease install them using:")
        print(f'    "{python_exe}" -m pip install {" ".join(missing)}')
        sys.exit(1)


def find_capstone_runtime_libs(python_exe: str) -> list[tuple[str, str]]:
    """
    Returns `(source_path, package_relative_path)` for native Capstone libraries
    (e.g. capstone/lib/capstone.dll) that are loaded at runtime via ctypes.
    """
    probe = r"""
import capstone, glob, json, os
pkg_dir = os.path.dirname(os.path.abspath(capstone.__file__))
found = []
for pattern in ("*.dll", "*.so", "*.so.*", "*.dylib"):
    for path in sorted(glob.glob(os.path.join(pkg_dir, "**", pattern), recursive=True)):
        rel = os.path.relpath(path, pkg_dir).replace(os.sep, "/")
        found.append((os.path.abspath(path), rel))
print(json.dumps(found))
"""
    res = subprocess.run(
        [python_exe, "-c", probe],
        capture_output=True,
        text=True,
        check=True,
    )
    return [tuple(item) for item in json.loads(res.stdout)]


def build_executable(
    python_exe: str, root_dir: Path, build_dir: Path, shim_dll: Path = None
) -> Path:
    """
    Compiles winpopbit.py using Nuitka.
    """
    script_path = root_dir / "winpopbit.py"
    if not script_path.is_file():
        print(f"[-] Error: Script not found: {script_path}")
        sys.exit(1)

    print(f"[*] Compiling {script_path.name} with Nuitka ({python_exe})...")

    cmd = [
        python_exe,
        "-m",
        "nuitka",
        "--onefile",
        "--assume-yes-for-downloads",
        "--include-package=pefile",
        "--include-package=capstone",
        "--include-package=src",
        f"--output-dir={build_dir}",
        "--remove-output",
        "--python-flag=-O",
        "--python-flag=no_site",
        "--mingw64",
        "--lto=yes",
        "--windows-uac-admin",
        "--noinclude-setuptools-mode=nofollow",
        "--noinclude-pytest-mode=nofollow",
        "--no-deployment-flag=self-execution",
    ]
    if shim_dll and shim_dll.is_file():
        cmd.append(f"--include-data-files={shim_dll}=api-ms-win-core-path-l1-1-0.dll")
    capstone_libs = find_capstone_runtime_libs(python_exe)
    if not capstone_libs:
        print(
            "[-] Error: No Capstone runtime library (capstone.dll) found in the Python 3.11 environment."
        )
        sys.exit(1)
    for src_path, rel_path in capstone_libs:
        print(f"[*] Bundling Capstone runtime library: {rel_path}")
        cmd.append(f"--include-data-files={src_path}=capstone/{rel_path}")
    cmd.append(str(script_path))

    print("[*] Running command:")
    print("    " + " ".join(cmd))

    res = subprocess.run(cmd, cwd=root_dir)
    if res.returncode != 0:
        print(f"[-] Nuitka build failed with return code {res.returncode}")
        sys.exit(res.returncode)

    exe_path = build_dir / "winpopbit.exe"
    if not exe_path.is_file():
        # Fallback check directly in root_dir or build_dir
        cand = root_dir / "winpopbit.exe"
        if cand.is_file():
            exe_path = cand
        else:
            print(f"[-] Error: Expected executable not found at {exe_path}")
            sys.exit(1)

    print(f"[+] Successfully built: {exe_path} ({exe_path.stat().st_size:,} bytes)")
    return exe_path


def compile_markdown_to_html(
    root_dir: Path,
    md_name: str = "README.md",
    html_name: str = None,
    title: str = None,
) -> Path:
    """
    Compiles a Markdown file into a standalone, styled HTML file with:
      - GitHub-style alert callouts (> [!NOTE], > [!IMPORTANT], etc.)
      - Fenced code blocks and tables
      - Inlined base64 images (so the HTML is completely self-contained)
      - Responsive GitHub-like CSS with dark/light mode support
    """
    if html_name is None:
        html_name = Path(md_name).stem + ".html"
    if title is None:
        title = Path(md_name).stem

    try:
        import markdown2
    except ImportError:
        print("[-] Warning: 'markdown2' is not installed. Run: pip install markdown2")
        print("    Skipping HTML generation.")
        return None

    md_path = root_dir / md_name
    if not md_path.is_file():
        print(f"[-] Warning: {md_path} not found.")
        return None

    print(f"[*] Compiling {md_path.name} to standalone {html_name}...")
    content = md_path.read_text(encoding="utf-8")

    extras = [
        "fenced-code-blocks",
        "alerts",
        "tables",
        "header-ids",
        "cuddled-lists",
        "strike",
        "task_list",
        "code-friendly",
    ]

    body_html = markdown2.markdown(content, extras=extras)

    # Inline local images into base64 data URIs
    def inline_image_match(match):
        img_src = match.group(1)
        if img_src.startswith(("http://", "https://", "data:")):
            return match.group(0)
        img_path = (root_dir / img_src).resolve()
        if img_path.is_file():
            mime_type, _ = mimetypes.guess_type(str(img_path))
            mime_type = mime_type or "image/png"
            b64_data = base64.b64encode(img_path.read_bytes()).decode("ascii")
            print(
                f"    + Inlined image {img_src} as base64 ({img_path.stat().st_size:,} bytes)"
            )
            return f'src="data:{mime_type};base64,{b64_data}"'
        return match.group(0)

    body_html = re.sub(r'src=["\']([^"\']+)["\']', inline_image_match, body_html)

    # GitHub-like CSS stylesheet
    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{
    --bg-color: #0d1117;
    --text-color: #c9d1d9;
    --border-color: #30363d;
    --code-bg: #161b22;
    --link-color: #58a6ff;
    --blockquote-border: #3b434b;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg-color: #ffffff;
      --text-color: #24292f;
      --border-color: #d0d7de;
      --code-bg: #f6f8fa;
      --link-color: #0969da;
      --blockquote-border: #d0d7de;
    }}
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    line-height: 1.6;
    color: var(--text-color);
    background-color: var(--bg-color);
    max-width: 900px;
    margin: 0 auto;
    padding: 2.5rem 1.5rem;
    box-sizing: border-box;
  }}
  a {{ color: var(--link-color); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  h1, h2, h3, h4 {{
    border-bottom: 1px solid var(--border-color);
    padding-bottom: 0.3em;
    margin-top: 1.8em;
    font-weight: 600;
  }}
  h1 {{ font-size: 2rem; margin-top: 0; }}
  h2 {{ font-size: 1.5rem; }}
  h3 {{ font-size: 1.25rem; }}
  p, ul, ol {{ margin-top: 0; margin-bottom: 16px; }}
  ul, ol {{ padding-left: 2em; }}
  li + li {{ margin-top: 0.25em; }}
  hr {{ height: 0.25em; padding: 0; margin: 24px 0; background-color: var(--border-color); border: 0; }}
  pre, code {{ font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace; }}
  code {{ background-color: var(--code-bg); padding: 0.2em 0.4em; border-radius: 6px; font-size: 85%; }}
  pre {{
    background-color: var(--code-bg);
    border: 1px solid var(--border-color);
    border-radius: 6px;
    padding: 1rem;
    overflow-x: auto;
    line-height: 1.45;
  }}
  pre code {{ background-color: transparent; padding: 0; font-size: 85%; }}
  blockquote {{
    margin: 1em 0;
    padding: 0 1em;
    color: #8b949e;
    border-left: 0.25em solid var(--blockquote-border);
  }}
  table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
  table th, table td {{ border: 1px solid var(--border-color); padding: 6px 13px; }}
  table tr:nth-child(2n) {{ background-color: var(--code-bg); }}
  img {{ max-width: 100%; height: auto; border-radius: 6px; margin: 0.5rem 0; }}
  .alert {{
    padding: 0.75rem 1rem;
    margin: 1rem 0;
    border-left: 4px solid;
    border-radius: 6px;
    background-color: var(--code-bg);
  }}
  .alert em {{
    font-weight: 600;
    font-style: normal;
    display: block;
    margin-bottom: 0.3rem;
    text-transform: uppercase;
    font-size: 0.8rem;
    letter-spacing: 0.5px;
  }}
  .alert p:last-child {{ margin-bottom: 0; }}
  .alert.note {{ border-color: #1f6feb; }}
  .alert.note em {{ color: #58a6ff; }}
  .alert.important {{ border-color: #8957e5; }}
  .alert.important em {{ color: #bc8cff; }}
  .alert.warning {{ border-color: #d29922; }}
  .alert.warning em {{ color: #e3b341; }}
  .alert.tip {{ border-color: #238636; }}
  .alert.tip em {{ color: #3fb950; }}
  .alert.caution {{ border-color: #da3633; }}
  .alert.caution em {{ color: #f85149; }}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""

    out_path = root_dir / html_name
    out_path.write_text(full_html, encoding="utf-8")
    print(
        f"[+] Successfully generated standalone {out_path.name} ({out_path.stat().st_size:,} bytes)"
    )
    return out_path


def compile_readme_to_html(root_dir: Path) -> Path:
    """Compiles README.md into README.html."""
    return compile_markdown_to_html(
        root_dir, "README.md", "README.html", "WinPOPBit - README"
    )


def compile_guide_to_html(root_dir: Path) -> Path:
    """Compiles GUIDE_WIN11.md into GUIDE_WIN11.html."""
    return compile_markdown_to_html(
        root_dir, "GUIDE_WIN11.md", "GUIDE_WIN11.html", "WinPOPBit - Windows 11 Guide"
    )


def create_release_zip(root_dir: Path, exe_path: Path, output_zip: Path):
    """
    Packages the executable and required assets into a zip file.
    """
    readme_html = compile_readme_to_html(root_dir)
    guide_html = compile_guide_to_html(root_dir)

    required_files = [
        (exe_path, "winpopbit.exe"),
        (root_dir / "LICENSE", "LICENSE"),
        (root_dir / "LICENSE.PEFILE", "LICENSE.PEFILE"),
        (root_dir / "LICENSE.CAPSTONE", "LICENSE.CAPSTONE"),
        (root_dir / "blobs" / "README.txt", "blobs/README.txt"),
    ]

    # Include all declarative .popf specs, assembly sources, and device-tree profiles
    for folder, patterns in (
        ("patches", ("*.popf", "*.s")),
        ("profiles", ("*.profile",)),
        ("docs", ("*.md",)),
    ):
        base = root_dir / folder
        if base.is_dir():
            for pat in patterns:
                for p in sorted(base.rglob(pat)):
                    if p.is_file():
                        required_files.append((p, p.relative_to(root_dir).as_posix()))

    if readme_html and readme_html.is_file():
        required_files.append((readme_html, "README.html"))
    if guide_html and guide_html.is_file():
        required_files.append((guide_html, "GUIDE_WIN11.html"))

    for file_path, arcname in required_files:
        if not file_path.is_file():
            print(f"[-] Error: Required file missing for package: {file_path}")
            sys.exit(1)

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    if output_zip.exists():
        output_zip.unlink()

    print(f"[*] Creating release archive: {output_zip}...")
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path, arcname in required_files:
            print(f"    + Adding {arcname} ({file_path.stat().st_size:,} bytes)")
            zf.write(file_path, arcname=arcname)

    print(
        f"[+] Release package created successfully: {output_zip} ({output_zip.stat().st_size:,} bytes)"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Build and package WinPOPBit into a release zip archive."
    )
    parser.add_argument(
        "-o",
        "--output",
        default="dist/winpopbit-release.zip",
        help="Path for output zip file (default: dist/winpopbit-release.zip)",
    )
    parser.add_argument(
        "--build-dir",
        default="build",
        help="Temporary build directory for Nuitka output (default: build)",
    )
    parser.add_argument(
        "--python",
        default=None,
        help="Explicit path to Python 3.11 executable",
    )
    parser.add_argument(
        "--gcc",
        default=None,
        help="Explicit path to MinGW-w64 gcc.exe for building the MIT Win7 PathCch shim",
    )
    parser.add_argument(
        "--no-win7-shim",
        action="store_true",
        help="Skip building/bundling api-ms-win-core-path-l1-1-0.dll (Windows 8+ only)",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip Nuitka compilation and package existing winpopbit.exe from build-dir",
    )
    args = parser.parse_args()

    root_dir = Path(__file__).resolve().parent
    build_dir = (root_dir / args.build_dir).resolve()
    output_zip = (root_dir / args.output).resolve()

    if args.skip_build:
        exe_path = build_dir / "winpopbit.exe"
        if not exe_path.is_file():
            exe_path = root_dir / "winpopbit.exe"
        if not exe_path.is_file():
            print(
                f"[-] Error: --skip-build specified but executable not found at {build_dir / 'winpopbit.exe'}"
            )
            sys.exit(1)
    else:
        python_exe = args.python or find_python_311()
        if not python_exe:
            print("[-] Error: Python 3.11 executable could not be found.")
            print(
                "    Please install Python 3.11 or specify path using --python <path_to_python.exe>"
            )
            sys.exit(1)

        print(f"[+] Using Python 3.11: {python_exe}")
        check_dependencies(python_exe)

        shim_dll = None
        if not args.no_win7_shim:
            shim_dll = build_win7_shim(root_dir, build_dir, gcc_exe=args.gcc)
            audit_win7_imports(python_exe, shim_dll)

        exe_path = build_executable(python_exe, root_dir, build_dir, shim_dll=shim_dll)

    create_release_zip(root_dir, exe_path, output_zip)


if __name__ == "__main__":
    main()
