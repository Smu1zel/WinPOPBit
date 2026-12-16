#!/usr/bin/env python3
"""
================================================================================
WinPOPBit: Windows 11 SSE4.2 Requirements Patcher & ISO Builder
================================================================================
This tool allows CPUs with POPCNT but WITHOUT SSE4.2 (such as AMD Phenom II,
Athlon II, and K10 family CPUs) to install and boot Windows 11 24H2 and beyond.

How it works:
1. Windows 11 24H2 introduced hard CPU instruction requirements checked by
   ntoskrnl.exe and winload.exe via RtlDetectProcessorFeatures.
2. In the Windows kernel, a 59-entry CPUID Requirements Table in .rdata defines
   mandatory CPU features. Entry #6 corresponds to CPUID Leaf 1, Subleaf 0, ECX
   Bit 20 (SSE4.2) with Flags set to 0x0000000D (Mandatory).
3. Flipping this Flags value from 0x0D to 0x0C converts the check into an
   optional feature, bypassing the unsupported processor check without breaking
   kernel stability (since the kernel itself does not execute SSE4.2 instructions).
4. WindowsCodecs.dll is replaced with a 23H2 build to prevent crashes on
   SSE4.1 PMOVSXBW instructions during Windows Setup execution.
5. The offline registry and BCD stores are configured with DISABLE_INTEGRITY_CHECKS
   and TESTSIGNING to allow running the modified kernel with driver signature
   enforcement disabled (via the legacy F8 boot menu or via an experimental patch;
   see badblobs.xml).
================================================================================
"""

import os
import sys
import argparse

from src.utils import is_windows7_or_newer, get_app_dir
from src.patchers import PATCHER_REGISTRY
from src.database import BlobDatabase
from src.iso import build_iso

if not is_windows7_or_newer():
    print("Error: Windows 7 or newer is required.")
    sys.exit(1)


class UnifiedArgumentParser(argparse.ArgumentParser):
    """
    Custom ArgumentParser that automatically appends full parameter documentation
    for all registered subcommands directly into the top-level --help output.
    """

    def format_help(self):
        base_help = super().format_help()
        if hasattr(self, "_subparsers_ref") and self._subparsers_ref:
            sections = []
            sections.append("\n" + "=" * 78)
            sections.append("DETAILED SUBCOMMAND PARAMETER REFERENCE")
            sections.append("=" * 78 + "\n")
            for name, sub in self._subparsers_ref.choices.items():
                sections.append(
                    f"--- [ COMMAND: {name.upper()} ] " + "-" * (58 - len(name))
                )
                sections.append(sub.format_help())
            return base_help + "\n".join(sections)
        return base_help


# =============================================================================
# Interactive menu
# =============================================================================

# Build profiles offered by the interactive menu: (label, XML file, notes)
BUILD_PROFILES = [
    (
        "Windows 11 24H2+  -  SSE4.2 bypass (AMD Phenom II / Athlon II / K10)",
        "badblobs.xml",
        "Needs 23H2 WindowsCodecs.dll + msxml6.dll (64-bit and msxml6_wow64.dll) in blobs\\.",
    ),
    (
        "Windows 11 24H2+  -  VIA U3xxx (CPUs that have SSE4.1)",
        "badblobs_via_u3xxx.xml",
        "SSE4.1 is present, so no replacement DLLs are needed.",
    ),
    (
        "Windows 10 / 8.1 / 8 x86  -  NX bypass (Pentium 4, Pentium M, Athlon XP...)",
        "badblobs_win10_nx.xml",
        "After install you may need 'nx AlwaysOff' and 'nointegritychecks Yes' in the BCD.",
    ),
]

# Standalone patchers: (group, registry name, target file(s), description)
PATCHER_CATALOG = [
    ("Windows 11 (SSE4.2)", "kernel_sse42", "ntoskrnl.exe",
     "Make the SSE4.2 CPUID requirement optional"),
    ("Windows 11 (SSE4.2)", "winload", "winload.exe / winload.efi",
     "Accept patched kernel; keep nointegritychecks/testsigning"),
    ("Windows 11 (SSE4.2)", "provtool_exit", "provtool.exe",
     "Skip provtool (avoids ntdll SSE4.2 CRC32 crash)"),
    ("Windows 11 (SSE4.2)", "win11_hwreqchk", "hwreqchk.dll",
     "Setup: pass all CPU/TPM/RAM/disk requirement checks"),
    ("Windows 11 (SSE4.2)", "win11_setupcompat", "setupcompat.dll",
     "Modern Setup UI / upgrades: TPM, Secure Boot, CPU, UEFI"),
    ("Windows 11 (SSE4.2)", "win11_winsetup", "winsetup.dll",
     "Legacy Setup UI: RAM, CPU, Secure Boot, TPM"),
    ("Windows 11 (SSE4.2)", "win11_appraiserres", "appraiserres.dll",
     "Upgrade appraiser: disable requirement block rules"),
    ("Windows 10 (NX)", "kernel_nx", "ntoskrnl.exe (x86)",
     "Boot without the NX bit"),
    ("Windows 10 (NX)", "winload_nx", "winload.exe / winload.efi (x86)",
     "Disable NX initialization in the boot loader"),
    ("Windows 10 (NX)", "hal_nx", "hal.dll / halmacpi.dll",
     "Strip PTE bit 63 and AP NXE setup"),
    ("Windows 10 (NX)", "winload_pae", "winload.exe / winload.efi (x86)",
     "Force PAE (Pentium M Banias)"),
    ("Windows 10 (NX)", "setup_nx", "appraiser.dll / appraiserwc.dll",
     "Bypass NX check for in-place upgrades"),
    ("Windows 10 (NX)", "refs_cache", "refs.sys",
     "Fallback cache line size (CPUID max leaf < 4)"),
    ("Windows 8 / 8.1", "win8_wica", "wica.dll (x86)",
     "Upgrade advisor: bypass hardware compatibility blocks"),
    ("Windows 8 / 8.1", "win8_winsetup", "winsetup.dll (x86)",
     "Bypass Setup minimum RAM check"),
    ("Shared", "setupplatform_bcd", "setupplatform.dll/.exe, winsetup.dll ...",
     "Inject nointegritychecks into BCD during upgrades"),
    ("Shared", "early_bugcheck", "ntoskrnl.exe + winload (patch both)",
     "Restore the early boot bugcheck screen"),
]

RULE = "=" * 78
THIN = "-" * 78


def _pause():
    try:
        input("\nPress Enter to continue...")
    except EOFError:
        pass


def _ask(prompt, default=None):
    """Prompts for a value. Returns None when the user types 'b' (back)."""
    suffix = f" [{default}]" if default is not None else ""
    value = input(f"{prompt}{suffix}: ").strip()
    if value.lower() in ("b", "back"):
        return None
    if not value and default is not None:
        return default
    return value


def _ask_path(prompt, must_exist=True, allow_dir=False):
    """Prompts for a path, re-asking until it exists. Returns None to go back."""
    while True:
        value = _ask(prompt)
        if value is None:
            return None
        value = value.strip('"')
        if not value:
            continue
        if not must_exist:
            return value
        if os.path.isfile(value) or (allow_dir and os.path.isdir(value)):
            return value
        print(f"    [-] Not found: {value}  (type 'b' to go back)")


def _ask_yes_no(prompt, default=False):
    value = _ask(prompt + (" (Y/n)" if default else " (y/N)"))
    if value is None or value == "":
        return default
    return value.lower().startswith("y")


def _print_header():
    print()
    print(RULE)
    print("  WinPOPBit - Unsupported CPU patcher for Windows 11 (SSE4.2) and")
    print("              Windows 10 / 8.x (NX)")
    print(RULE)


def _menu_build():
    print()
    print(THIN)
    print("  BUILD A PATCHED ISO  -  choose a target profile")
    print(THIN)
    for n, (label, xml, _) in enumerate(BUILD_PROFILES, 1):
        print(f"  {n}. {label}")
        print(f"       profile: {xml}")
    custom_n = len(BUILD_PROFILES) + 1
    print(f"  {custom_n}. Custom XML profile...")
    print("  B. Back")

    choice = _ask(f"\nSelect a profile [1-{custom_n}]")
    if choice is None:
        return None
    if choice.isdigit() and 1 <= int(choice) <= len(BUILD_PROFILES):
        _, xml, notes = BUILD_PROFILES[int(choice) - 1]
        if not os.path.exists(xml):
            xml = os.path.join(get_app_dir(), xml)
        if not os.path.exists(xml):
            print(f"  [-] Profile not found: {xml}")
            return None
        print(f"\n  [i] {notes}")
    elif choice == str(custom_n):
        xml = _ask_path("Path to custom badblobs XML")
        if xml is None:
            return None
    else:
        print("  [-] Invalid selection.")
        return None

    print()
    iso = _ask_path("Source ISO (or extracted setup folder)", allow_dir=True)
    if iso is None:
        return None
    output = _ask("Output ISO", default="patched_install.iso")
    if output is None:
        return None
    output = output.strip('"')

    print("\n  Edition index: a number (e.g. 6 = Pro on retail Win11 ISOs),")
    print("  'all' for every edition, or 'none' to patch boot.wim (Setup) only.")
    index = _ask("Edition index", default="1")
    if index is None:
        return None

    clean = _ask_yes_no("Force a clean re-extraction of the ISO?", default=False)

    args = ["build", "-c", xml, "-i", iso, "-o", output, "--index", index]
    if clean:
        args.append("--clean")

    print()
    print(THIN)
    print("  Equivalent command:")
    prog = os.path.basename(sys.argv[0]) or "winpopbit.py"
    if not getattr(sys, "frozen", False):
        prog = "python " + prog
    print(f"  {prog} " + " ".join(f'"{a}"' if " " in a else a for a in args))
    print(THIN)
    if not _ask_yes_no("Start the build now?", default=True):
        return None
    return args


def _menu_patch():
    catalog = list(PATCHER_CATALOG)
    known = {name for _, name, _, _ in catalog}
    for name in PATCHER_REGISTRY:
        if name not in known:
            catalog.append(("Other", name, "-", "(no description)"))

    print()
    print(THIN)
    print("  PATCH A SINGLE BINARY")
    print(THIN)
    group = None
    for n, (grp, name, target, desc) in enumerate(catalog, 1):
        if grp != group:
            group = grp
            print(f"\n  [ {grp} ]")
        print(f"  {n:>2}. {name:<19} {target}")
        print(f"      {'':<19} {desc}")
    print("\n   B. Back")

    choice = _ask(f"\nSelect a patcher [1-{len(catalog)}]")
    if choice is None:
        return None
    if not (choice.isdigit() and 1 <= int(choice) <= len(catalog)):
        print("  [-] Invalid selection.")
        return None
    _, name, target, _ = catalog[int(choice) - 1]

    print()
    src = _ask_path(f"Input file ({target})")
    if src is None:
        return None
    root, ext = os.path.splitext(src)
    out = _ask("Output file ('-' to overwrite input)", default=f"{root}_patched{ext}")
    if out is None:
        return None
    out = out.strip('"')

    args = ["patch", name, "-i", src]
    if out != "-":
        args += ["-o", out]

    opts = _ask("Extra options as KEY=VALUE, space separated (blank for none)", default="")
    if opts is None:
        return None
    for opt in opts.split():
        args += ["-O", opt]
    return args


def _show_cli_help(parser):
    print()
    parser.print_help()
    _pause()


def interactive_menu(parser):
    """Shows the interactive main menu. Returns argv for argparse, or None to exit."""
    try:
        return _interactive_menu_loop(parser)
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _interactive_menu_loop(parser):
    while True:
        _print_header()
        print("  1. Build a patched ISO      Windows 11 / Windows 10 / VIA profiles")
        print("  2. Patch a single binary    ntoskrnl, winload, hal, Setup DLLs, ...")
        print("  3. Command-line reference   all options and examples")
        print("  4. Exit")
        print(THIN)
        print("  Tip: type 'b' at any prompt to return to this menu.")

        choice = _ask("\nSelect an option [1-4]")
        if choice is None:
            continue
        if choice == "1":
            args = _menu_build()
        elif choice == "2":
            args = _menu_patch()
        elif choice == "3":
            _show_cli_help(parser)
            continue
        elif choice in ("4", "q", "exit", "quit"):
            return None
        else:
            print("  [-] Invalid selection.")
            continue

        if args:
            return args


def main():
    parser = UnifiedArgumentParser(
        prog="winpopbit.py",
        description="""
================================================================================
WinPOPBit: Windows 11 SSE4.2 Requirements Patcher & ISO Builder
================================================================================
Bypasses mandatory SSE4.2 CPU instruction requirements on Windows 11 (24H2+)
for CPUs with POPCNT (AMD Phenom II, Athlon II, K10, etc.) by converting
kernel CPUID table entries from mandatory (0x0D) to optional (0x0C).
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
================================================================================
COMMON USAGE EXAMPLES:
================================================================================
  # 1. Build a full bootable Windows 11 ISO patching only Windows 11 Pro (Index 6):
  python winpopbit.py build -i Win11_24H2_x64.iso -o Win11_Patched.iso --index 6

  # 2. Build ISO patching ONLY boot.wim (skipping install.wim entirely):
  python winpopbit.py build -i Win11_24H2_x64.iso --boot-only

  # 3. Build with custom XML profile:
  python winpopbit.py build -i Win11_24H2_x64.iso -c custom_badblobs.xml

  # 4. Patch a standalone kernel file using the registered 'kernel_sse42' patcher:
  python winpopbit.py patch kernel_sse42 -i C:\\path\\to\\ntoskrnl.exe

  # 5. Patch kernel to a separate file with custom options:
  python winpopbit.py patch kernel_sse42 -i ntoskrnl.exe -o ntoskrnl_debug.exe -O debug_loop=true -O patch_kiset=true

  # 6. Interactive wizard (prompts for ISO path and edition index):
  python winpopbit.py
        """,
    )

    subparsers = parser.add_subparsers(
        dest="mode",
        help="Execution mode (run 'winpopbit.py <command> --help' for command-specific help)",
    )
    parser._subparsers_ref = subparsers

    # Mode 1: PATCH (Standalone binary patcher)
    patch_parser = subparsers.add_parser(
        "patch",
        help="Directly patch an individual binary file using a registered patcher routine",
        description="Applies a registered patch routine (e.g. 'kernel_sse42') directly to an individual PE binary file.",
    )
    patch_parser.add_argument(
        "patcher",
        help="Registered patcher routine to execute (e.g. 'kernel_sse42'). Available: "
        + ", ".join(PATCHER_REGISTRY.keys()),
    )
    patch_parser.add_argument(
        "-i",
        "--input",
        required=True,
        metavar="PATH",
        help="Path to input PE binary to patch (e.g. C:\\path\\to\\ntoskrnl.exe)",
    )
    patch_parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="PATH",
        help="Destination path for patched binary. If omitted, the input binary is modified and overwritten in-place. [Default: overwrite input]",
    )
    patch_parser.add_argument(
        "-O",
        "--option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Pass options to the patcher routine (e.g. -O patch_kiset=true -O debug_loop=true). Can be specified multiple times.",
    )

    # Mode 2: BUILD (Full ISO pipeline)
    build_parser = subparsers.add_parser(
        "build",
        help="Build an end-to-end bootable patched Windows 11 ISO (wimlib + Blobs + Registry + BCD + oscdimg)",
        description="Automates the full ISO build pipeline using configurations from badblobs.xml: mounts/extracts ISO media, patches boot.wim, patches install.wim/install.esd, injects replacement blobs, configures offline registry and BCD stores, and masters a dual-boot (UEFI + BIOS) ISO.",
    )
    build_parser.add_argument(
        "-i",
        "--input-iso",
        required=True,
        metavar="PATH",
        help="Path to source Windows 11 installation ISO file or an extracted directory containing setup media",
    )
    build_parser.add_argument(
        "-o",
        "--output-iso",
        default="patched_install.iso",
        metavar="PATH",
        help="Destination path and filename for the generated bootable patched ISO. [Default: 'patched_install.iso']",
    )
    build_parser.add_argument(
        "-w",
        "--work-dir",
        default=None,
        metavar="DIR",
        help="Temporary directory for ISO file staging, WIM mounting, and registry hives. Deleted automatically after a successful build; kept after a failure so the next run can reuse the extracted ISO. [Default: './build_workspace']",
    )
    build_parser.add_argument(
        "-c",
        "--config",
        default=None,
        metavar="XML",
        help="Path to badblobs.xml profile defining patch handlers, replacement blobs, targets, and BCD commands. [Default: './badblobs.xml']",
    )
    build_parser.add_argument(
        "-b",
        "--blobs-dir",
        default=None,
        metavar="DIR",
        help="Directory containing binary replacement files (e.g. 23H2 WindowsCodecs.dll). [Default: './blobs']",
    )
    index_group = build_parser.add_mutually_exclusive_group()
    index_group.add_argument(
        "--index",
        default=None,
        metavar="INDEX",
        help="Specific Windows edition index in install.wim to keep and patch (e.g. '6' for Windows 11 Pro; exports only the chosen index and removes all others), 'all' for every edition, or 'none' to skip install.wim entirely. Mutually exclusive with --boot-only. [Default: 'all']",
    )
    index_group.add_argument(
        "--boot-only",
        action="store_true",
        help="Only patch boot.wim (Setup wizard) and completely skip install.wim. Mutually exclusive with --index.",
    )
    build_parser.add_argument(
        "--clean",
        action="store_true",
        help="Force clean extraction of source ISO (wipes existing workspace ISO files)",
    )
    build_parser.add_argument(
        "--allow-missing-blobs",
        action="store_true",
        help="Downgrade missing replacement blob errors from fatal failures to warnings. [Default: False (fail-fast validation)]",
    )
    build_parser.add_argument(
        "--oscdimg-path",
        default=None,
        metavar="PATH",
        help="Explicit path to oscdimg.exe. If omitted or outdated (< v2.55), automatically searches ADK/MiniTool/PATH or auto-downloads official Microsoft ADK v2.56 (~74 KB)",
    )
    build_parser.add_argument(
        "--wimlib-path",
        default=None,
        metavar="PATH",
        help="Explicit path to wimlib-imagex.exe (or its folder). If omitted, searches ./tools/wimlib and PATH or auto-downloads the official build from wimlib.net (~750 KB)",
    )
    build_parser.add_argument(
        "--7z-path",
        dest="sevenzip_path",
        default=None,
        metavar="PATH",
        help="Explicit path to 7z.exe (or its folder) used to extract the source ISO. If omitted, searches ./tools/7zip, Program Files and PATH or auto-downloads the official release from 7-zip.org (~2 MB)",
    )
    build_parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Exit immediately after a successful build without waiting for a keypress",
    )

    # Interactive menu when run with no arguments or double-clicked
    custom_args = None
    interactive = len(sys.argv) == 1
    if interactive:
        custom_args = interactive_menu(parser)
        if custom_args is None:
            sys.exit(0)

    args = parser.parse_args(custom_args)
    app_dir = get_app_dir()

    # -------------------------------------------------------------------------
    # Execute Mode 1: PATCH
    # -------------------------------------------------------------------------
    if args.mode == "patch":
        if args.patcher not in PATCHER_REGISTRY:
            print(
                f"[-] Error: Unknown patcher '{args.patcher}'. Available registered patchers: {list(PATCHER_REGISTRY.keys())}"
            )
            sys.exit(1)

        # Parse key=value options from -O / --option
        options = {}
        for opt in args.option:
            if "=" in opt:
                k, v = opt.split("=", 1)
                k = k.strip()
                v = v.strip()
                if v.lower() == "true":
                    val = True
                elif v.lower() == "false":
                    val = False
                else:
                    try:
                        val = int(v)
                    except ValueError:
                        val = v
                options[k] = val
            else:
                options[opt.strip()] = True

        out_file = args.output if args.output else args.input

        print("=" * 70)
        print(f"WinPOPBit Standalone Patch Mode: '{args.patcher}'")
        print(f"  Target:     {args.input}")
        print(f"  Output:     {out_file}")
        if options:
            print(f"  Options:    {options}")
        print("=" * 70)

        handler = PATCHER_REGISTRY[args.patcher]
        success = handler(args.input, out_file, **options)
        if interactive:
            print()
            print("[+] Patch complete." if success else "[-] Patch failed.")
            _pause()
        sys.exit(0 if success else 1)

    # -------------------------------------------------------------------------
    # Execute Mode 2: BUILD
    # -------------------------------------------------------------------------
    elif args.mode == "build":
        if args.config:
            xml_path = args.config
        elif os.path.exists("badblobs.xml"):
            xml_path = os.path.abspath("badblobs.xml")
        else:
            xml_path = os.path.join(app_dir, "badblobs.xml")

        if args.blobs_dir:
            blobs_dir = args.blobs_dir
        elif os.path.isdir("blobs"):
            blobs_dir = os.path.abspath("blobs")
        else:
            blobs_dir = os.path.join(app_dir, "blobs")

        if args.work_dir:
            work_dir = args.work_dir
        else:
            work_dir = os.path.join(app_dir, "build_workspace")

        db = BlobDatabase(xml_path, blobs_dir)
        print(f"[*] Loaded {len(db.blobs)} blob entries from {xml_path}.")

        # Enforce fail-fast integrity validation
        if not db.validate(allow_missing=args.allow_missing_blobs):
            print(
                "[-] Build aborted due to validation errors. Use --allow-missing-blobs to bypass."
            )
            sys.exit(1)

        # Resolve index and boot_only mode
        selected_index = None
        boot_only = args.boot_only

        if args.index is not None:
            idx_str = str(args.index).strip().lower()
            if idx_str in ("none", "0", "bootonly", "boot-only"):
                boot_only = True
                selected_index = None
            elif idx_str in ("all", "*"):
                selected_index = None
            else:
                try:
                    selected_index = int(idx_str)
                except ValueError:
                    print(
                        f"[-] Error: Invalid index '{args.index}'. Must be a number (e.g. 6), 'all', or 'none'."
                    )
                    sys.exit(1)

        build_iso(
            input_iso=args.input_iso,
            output_iso=args.output_iso,
            work_dir=work_dir,
            db=db,
            blobs_dir=blobs_dir,
            selected_index=selected_index,
            boot_only=boot_only,
            clean=args.clean,
            oscdimg_path=args.oscdimg_path,
            wimlib_path=args.wimlib_path,
            sevenzip_path=args.sevenzip_path,
            no_pause=args.no_pause,
        )


if __name__ == "__main__":
    main()
