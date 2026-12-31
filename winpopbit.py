#!/usr/bin/env python3
"""
================================================================================
WinPOPBit: Declarative Windows CPU Requirement Patcher & ISO Builder
================================================================================
Patches Windows 8 / 8.1 / 10 / 11 binaries and installation ISOs to boot on
unsupported processors using declarative `.popf` ("POPFile") patch specs and
device-tree `.profile` build profiles:

  - Windows 11 24H2..27H2 (x64): Unified runtime CPUID-gated bypass (AMD K10,
    Core 2, VIA U3xxx, early Athlon 64, Pentium 4 Prescott), CI bypass,
    HPET/8254/APIC timer fixes, decoupled PREFETCHW pass, and Setup bypasses.
  - Windows 10 / 11 21H2-23H2 (x64): Runtime CPUID-gated CMPXCHG16B, LAHF/SAHF,
    and PREFETCHW support for pre-2006 x64 CPUs (Pentium 4, early Athlon 64).
  - Windows 8 / 8.1 / 10 (x86): Hardware NX / PAE bit-63 bypass (Pentium 4
    Willamette/Northwood, Pentium M Banias/Dothan), HAL AP trampoline dynamic
    CPUID check, ReFS cache-line fallback, and Setup/upgrade BCD hooks.
================================================================================
"""

import argparse
import os
import sys
from pathlib import Path

from src.core.legacy_cpu import PREFETCHW_MODES, TIMER_MODES
from src.core.popf_loader import discover_popf_files
from src.core.profile import (
    Profile,
    discover_profiles,
    load_profile,
    resolve_profile_path,
)
from src.iso import build_iso
from src.patchers import PATCHER_REGISTRY
from src.utils import get_app_dir, is_windows7_or_newer

if not is_windows7_or_newer():
    print("Error: Windows 7 or newer is required.")
    sys.exit(1)


def _find_resource_dir(name: str) -> Path:
    for cand in (
        Path(name),
        Path(get_app_dir()) / name,
        Path(__file__).resolve().parent / name,
    ):
        if cand.is_dir():
            return cand.resolve()
    return (Path(get_app_dir()) / name).resolve()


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
# Auto-Generated Interactive Menu (driven directly by `profiles/` & `patches/`)
# =============================================================================

RULE = "=" * 78
THIN = "-" * 78

_GROUP_ORDER = {
    "Windows 11 (SSE4.2)": 10,
    "Windows 10 (NX)": 20,
    "Windows 8 / 8.1": 30,
    "Legacy CPU (CMPXCHG16B / PREFETCHW)": 35,
    "Shared / Setup": 40,
    "Shared / Diagnostics": 50,
}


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


_TIMER_CAPABLE_PATCHES = frozenset({"ntoskrnl.legacy_24h2", "ntoskrnl.legacy_timer"})
_PREFETCHW_CAPABLE_PATCHES = frozenset(
    {
        "ntoskrnl.legacy_24h2",
        "ntoskrnl.cx16",
        "ntoskrnl.prefetchw",
        "winload.prefetchw",
    }
)


def apply_profile_build_overrides(
    profile: Profile,
    *,
    timer: str | None = None,
    prefetchw: str | None = None,
    early_bugcheck: bool | None = None,
) -> None:
    """Applies CLI / interactive `--timer`, `--prefetchw`, and `--early-bugcheck` overrides."""
    if timer is not None:
        timer_val = timer.strip().lower().replace("_", "-")
        for entry in profile.applies:
            if entry.patch in _TIMER_CAPABLE_PATCHES:
                entry.options["timer"] = timer_val

    if prefetchw is not None:
        pw_val = prefetchw.strip().lower().replace("_", "-")
        for entry in profile.applies:
            if entry.patch in ("winload.prefetchw", "ntoskrnl.prefetchw"):
                entry.options["prefetchw"] = pw_val
                if pw_val == "none":
                    entry.enabled = False
            elif entry.patch in ("ntoskrnl.legacy_24h2", "ntoskrnl.cx16"):
                entry.options["prefetchw"] = pw_val
                if entry.patch == "ntoskrnl.cx16" and pw_val == "none":
                    entry.options["patch_prefetchw"] = False

    if early_bugcheck is not None:
        for entry in profile.applies:
            if entry.patch == "shared.early_bugcheck":
                entry.enabled = bool(early_bugcheck)


def _print_header():
    print()
    print(RULE)
    print("  WinPOPBit - Unsupported CPU patcher for Windows 11 (SSE4.2 / POPCNT /")
    print("              CX16 / PREFETCHW) and Windows 10 / 8.x (x64 Legacy & x86 NX)")
    print(RULE)


def _menu_build():
    profiles_dir = _find_resource_dir("profiles")
    profiles = discover_profiles(profiles_dir)

    print()
    print(THIN)
    print("  BUILD A PATCHED ISO  -  choose a target profile")
    print(THIN)
    for n, prof in enumerate(profiles, 1):
        print(f"  {n}. {prof.title}")
        print(f"       profile: {prof.id} ({prof.path.name})")
    custom_n = len(profiles) + 1
    print(f"  {custom_n}. Custom .profile file...")
    print("  B. Back")

    choice = _ask(f"\nSelect a profile [1-{custom_n}]")
    if choice is None:
        return None
    selected_prof: Profile | None = None
    if choice.isdigit() and 1 <= int(choice) <= len(profiles):
        selected_prof = profiles[int(choice) - 1]
        profile_arg = selected_prof.id
        if selected_prof.notes:
            print(f"\n  [i] {selected_prof.notes}")
    elif choice == str(custom_n):
        profile_arg = _ask_path("Path to custom .profile file")
        if profile_arg is None:
            return None
        try:
            selected_prof = load_profile(profile_arg)
        except Exception:
            selected_prof = None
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

    timer_arg: str | None = None
    prefetchw_arg: str | None = None
    early_bugcheck_arg: bool | None = None

    if selected_prof is not None:
        supports_timer = any(
            a.enabled and a.patch in _TIMER_CAPABLE_PATCHES
            for a in selected_prof.applies
        )
        supports_prefetchw = any(
            a.enabled and a.patch in _PREFETCHW_CAPABLE_PATCHES
            for a in selected_prof.applies
        )
        eb_entries = [
            a for a in selected_prof.applies if a.patch == "shared.early_bugcheck"
        ]

        if supports_timer:
            print("\n  Motherboard timer mode:")
            print("  1. hpet       Un-blacklist NVIDIA nForce HPET (default; HPET-capable boards)")
            print("  2. 8254       PC/AT 8254 PIT (early Athlon 64 / no-HPET nForce3/4 / VIA K8M800, any boards without ACPI HPET)")
            print("\n  [!] The following exist for historical documentation/reference only. Do not use unless you know what you're doing!\n")
            print("  3. apic       Force invariant APIC timer (legacy fallback; unsafe with deep C-states on pre-Nehalem)")
            print("  4. apic-nohlt Force invariant APIC timer + disable idle HLT (legacy fallback; higher idle power)")
            print("  5. none       Skip all timer workarounds")
            t_map = {
                "1": "hpet",
                "2": "8254",
                "3": "apic",
                "4": "apic-nohlt",
                "5": "none",
            }
            t_choice = _ask("Select timer mode [1-5]", default="1")
            if t_choice is None:
                return None
            t_val = t_map.get(t_choice.strip(), t_choice.strip().lower())
            if t_val not in TIMER_MODES:
                print(f"  [-] Invalid timer mode '{t_val}'.")
                return None
            if t_val != "hpet":
                timer_arg = t_val

        if supports_prefetchw:
            print("\n  PREFETCHW handling (ntoskrnl + winload):")
            print("  1. auto       Runtime CPUID-gated (only needed for very early EM64T P4/Xeon; native on AMD K8/K10+)")
            print("  2. force      Statically rewrite verified PREFETCHW sites to NOP")
            print("  3. none       Skip the PREFETCHW pass completely")
            pw_map = {"1": "auto", "2": "force", "3": "none"}
            pw_choice = _ask("Select PREFETCHW mode [1-3]", default="1")
            if pw_choice is None:
                return None
            pw_val = pw_map.get(pw_choice.strip(), pw_choice.strip().lower())
            if pw_val not in PREFETCHW_MODES:
                print(f"  [-] Invalid PREFETCHW mode '{pw_val}'.")
                return None
            if pw_val != "auto":
                prefetchw_arg = pw_val

        if eb_entries:
            eb_default = any(a.enabled for a in eb_entries)
            eb_choice = _ask_yes_no(
                "Restore Phase -1 early boot bugcheck screen?", default=eb_default
            )
            if eb_choice != eb_default:
                early_bugcheck_arg = eb_choice

    clean = _ask_yes_no("Force a clean re-extraction of the ISO?", default=False)

    args = ["build", "-p", profile_arg, "-i", iso, "-o", output, "--index", index]
    if timer_arg and timer_arg != "hpet":
        args += ["--timer", timer_arg]
    if prefetchw_arg:
        args += ["--prefetchw", prefetchw_arg]
    if early_bugcheck_arg is True:
        args.append("--early-bugcheck")
    elif early_bugcheck_arg is False:
        args.append("--no-early-bugcheck")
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
    patches_dir = _find_resource_dir("patches")
    specs = discover_popf_files(patches_dir)

    catalog = []
    for spec in specs.values():
        target_names = list(dict.fromkeys(os.path.basename(t) for t in spec.targets))
        target_disp = " / ".join(target_names[:3]) + (
            " ..." if len(target_names) > 3 else ""
        )
        catalog.append(
            (
                _GROUP_ORDER.get(spec.group, 99),
                spec.group,
                spec.id,
                spec.legacy_name or spec.id,
                target_disp or "-",
                spec.summary,
            )
        )
    catalog.sort(key=lambda item: (item[0], item[1], item[2]))

    print()
    print(THIN)
    print("  PATCH A SINGLE BINARY  (auto-discovered from patches/**/*.popf)")
    print(THIN)
    group = None
    for n, (_, grp, spec_id, alias, target, summary) in enumerate(catalog, 1):
        if grp != group:
            group = grp
            print(f"\n  [ {grp} ]")
        label = f"{spec_id} ({alias})" if alias != spec_id else spec_id
        print(f"  {n:>2}. {label}")
        print(f"      targets: {target}")
        print(f"      {summary}")
    print("\n   B. Back")

    choice = _ask(f"\nSelect a patcher [1-{len(catalog)}]")
    if choice is None:
        return None
    if not (choice.isdigit() and 1 <= int(choice) <= len(catalog)):
        print("  [-] Invalid selection.")
        return None
    _, _, spec_id, _, target, _ = catalog[int(choice) - 1]

    print()
    src = _ask_path(f"Input file ({target})")
    if src is None:
        return None
    root, ext = os.path.splitext(src)
    out = _ask("Output file ('-' to overwrite input)", default=f"{root}_patched{ext}")
    if out is None:
        return None
    out = out.strip('"')

    args = ["patch", spec_id, "-i", src]
    if out != "-":
        args += ["-o", out]

    opts = _ask(
        "Extra options as KEY=VALUE, space separated (blank for none)", default=""
    )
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
        print("  1. Build a patched ISO      Win11 unified / VIA / Win10 x64 Legacy / Win10 x86 NX")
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
WinPOPBit: Declarative Windows CPU Requirement Patcher & ISO Builder
================================================================================
Patches Windows 8 / 8.1 / 10 / 11 binaries and installation ISOs to boot on
unsupported CPUs using declarative `.popf` patch specs and device-tree `.profile`
build configurations.
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
================================================================================
COMMON USAGE EXAMPLES:
================================================================================
  # 1. Build a unified Windows 11 ISO (K10, Core 2, Athlon 64, P4; runtime CPUID-gated):
  python winpopbit.py build -i Win11_24H2_x64.iso -o Win11_Patched.iso --index 6

  # 2. Same Win11 ISO with 8254 PIT timer (no-HPET Athlon 64 / nForce3/4) or APIC (P4):
  python winpopbit.py build -i Win11_24H2_x64.iso -o Win11_K8.iso --index 6 --timer 8254
  python winpopbit.py build -i Win11_24H2_x64.iso -o Win11_P4.iso --index 6 --timer apic

  # 3. Skip the decoupled PREFETCHW pass (or force static NOP rewrites):
  python winpopbit.py build -i Win11_24H2_x64.iso -o Win11_K10.iso --index 6 --prefetchw none

  # 4. Build a Windows 10 / 11 (21H2-23H2) x64 legacy CPU ISO (P4 Prescott / early Athlon 64):
  python winpopbit.py build -p win10_x64_legacy -i Win10_22H2_x64.iso -o Win10_x64_Patched.iso --index 1

  # 5. Build a Windows 10 / 8.x x86 NX-bypass ISO:
  python winpopbit.py build -p win10_nx -i Win10_22H2_x86.iso -o Win10_Patched.iso --index 1

  # 6. Build a Windows 11 VIA U3xxx / SSE4.1 ISO (no replacement DLLs needed):
  python winpopbit.py build -p win11_via_u3xxx -i Win11_24H2_x64.iso -o Win11_VIA.iso --index 6

  # 7. Patch a standalone binary using a .popf ID (or legacy alias):
  python winpopbit.py patch ntoskrnl.legacy_24h2 -i C:\\path\\to\\ntoskrnl.exe -O timer=8254
  python winpopbit.py patch ntoskrnl.sse42 -i ntoskrnl.exe -o ntoskrnl_dbg.exe -O debug_loop=true

  # 8. Interactive wizard:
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
        help="Directly patch an individual PE binary using a `.popf` patch spec",
        description="Applies a `.popf` patch spec (by canonical ID like 'ntoskrnl.sse42' or legacy alias like 'kernel_sse42') directly to an individual PE binary.",
    )
    patch_parser.add_argument(
        "patcher",
        help="Patch ID or legacy alias to execute. Available: "
        + ", ".join(sorted(PATCHER_REGISTRY.keys())),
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
        help="Destination path for patched binary. If omitted, modifies input in-place.",
    )
    patch_parser.add_argument(
        "-O",
        "--option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Pass options to the patch spec (e.g. -O patch_kiset=true -O debug_loop=true). Repeatable.",
    )

    # Mode 2: BUILD (Full ISO pipeline)
    build_parser = subparsers.add_parser(
        "build",
        help="Build an end-to-end bootable patched Windows ISO using a `.profile` configuration",
        description="Automates the full ISO build pipeline from a `.profile` file: extracts ISO media, batches `.popf` patches on boot.wim / install.wim / winre.wim / ISO setup files, applies replacements, offline registry tweaks and BCD commands, and masters a dual-boot (UEFI + BIOS) ISO.",
    )
    build_parser.add_argument(
        "-i",
        "--input-iso",
        required=True,
        metavar="PATH",
        help="Path to source Windows installation ISO file or an extracted setup folder",
    )
    build_parser.add_argument(
        "-o",
        "--output-iso",
        default="patched_install.iso",
        metavar="PATH",
        help="Destination path for the generated bootable patched ISO. [Default: 'patched_install.iso']",
    )
    build_parser.add_argument(
        "-w",
        "--work-dir",
        default=None,
        metavar="DIR",
        help="Temporary directory for ISO extraction and WIM staging. [Default: './build_workspace']",
    )
    build_parser.add_argument(
        "-p",
        "--profile",
        "-c",
        "--config",
        dest="profile",
        default="win11_sse42",
        metavar="PROFILE",
        help="Build profile name (e.g. 'win11_sse42', 'win11_via_u3xxx', 'win10_x64_legacy', 'win10_nx') or path to a custom `.profile` file. [Default: 'win11_sse42']",
    )
    build_parser.add_argument(
        "--timer",
        choices=list(TIMER_MODES),
        default=None,
        help="Override motherboard timer workaround for Windows 11 profiles (hpet, 8254, apic, apic-nohlt, none). [Default: profile setting ('hpet')]",
    )
    build_parser.add_argument(
        "--prefetchw",
        choices=list(PREFETCHW_MODES),
        default=None,
        help="Override PREFETCHW handling for ntoskrnl and winload: 'auto' (runtime CPUID-gated, disabled on AMD K10/modern), 'force' (static NOP), or 'none' (skip pass). [Default: profile setting ('auto')]",
    )
    build_parser.add_argument(
        "--early-bugcheck",
        dest="early_bugcheck",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable Phase -1 early boot bugcheck screen restoration (ntoskrnl + winload). [Default: enabled on Win11 profiles, disabled on Win10 profiles]",
    )
    build_parser.add_argument(
        "-b",
        "--blobs-dir",
        default=None,
        metavar="DIR",
        help="Directory containing replacement DLLs (e.g. 23H2 WindowsCodecs.dll). [Default: './blobs']",
    )
    index_group = build_parser.add_mutually_exclusive_group()
    index_group.add_argument(
        "--index",
        default=None,
        metavar="INDEX",
        help="Specific Windows edition index in install.wim to keep and patch (e.g. '6' for Win11 Pro), 'all' for every edition, or 'none' to patch boot.wim only. [Default: 'all']",
    )
    index_group.add_argument(
        "--boot-only",
        action="store_true",
        help="Only patch boot.wim (Setup wizard) and completely skip install.wim.",
    )
    build_parser.add_argument(
        "--clean",
        action="store_true",
        help="Force clean extraction of source ISO (wipes existing workspace ISO files)",
    )
    build_parser.add_argument(
        "--allow-missing-blobs",
        action="store_true",
        help="Downgrade missing replacement file errors from fatal failures to warnings.",
    )
    build_parser.add_argument(
        "--oscdimg-path",
        default=None,
        metavar="PATH",
        help="Explicit path to oscdimg.exe (>= v2.55). Auto-downloaded from Microsoft ADK if missing.",
    )
    build_parser.add_argument(
        "--wimlib-path",
        default=None,
        metavar="PATH",
        help="Explicit path to wimlib-imagex.exe (or its folder). Auto-downloaded if missing.",
    )
    build_parser.add_argument(
        "--7z-path",
        dest="sevenzip_path",
        default=None,
        metavar="PATH",
        help="Explicit path to 7z.exe (or its folder). Auto-downloaded if missing.",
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
        # Preserve the resolved subcommand/flags in sys.argv so UAC re-elevation
        # jumps straight into the selected build instead of restarting the menu.
        sys.argv = [sys.argv[0]] + list(custom_args)

    args = parser.parse_args(custom_args)
    app_dir = get_app_dir()

    # -------------------------------------------------------------------------
    # Execute Mode 1: PATCH
    # -------------------------------------------------------------------------
    if args.mode == "patch":
        if args.patcher not in PATCHER_REGISTRY:
            print(
                f"[-] Error: Unknown patcher '{args.patcher}'. Available: {sorted(PATCHER_REGISTRY.keys())}"
            )
            sys.exit(1)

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
        profiles_dir = _find_resource_dir("profiles")
        try:
            profile_path = resolve_profile_path(args.profile, profiles_dir)
        except FileNotFoundError as e:
            print(f"[-] Error: {e}")
            sys.exit(1)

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

        profile = load_profile(profile_path)
        apply_profile_build_overrides(
            profile,
            timer=args.timer,
            prefetchw=args.prefetchw,
            early_bugcheck=args.early_bugcheck,
        )
        print(
            f"[*] Loaded profile '{profile.id}' ({len(profile.applies)} patch rules, "
            f"{len(profile.replaces)} replacements, {len(profile.registry)} registry tweaks) "
            f"from {profile.path}."
        )

        if not profile.validate(blobs_dir, allow_missing=args.allow_missing_blobs):
            print(
                "[-] Build aborted due to profile validation errors. Use --allow-missing-blobs to bypass."
            )
            sys.exit(1)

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
            profile=profile,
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
