#!/usr/bin/env python3
"""
WinPOPBit Reverse-Engineering Catalog Generator (`docs/PATCHES.md`).

Generates Markdown documentation directly from `profiles/*.profile` and
`patches/**/*.popf` metadata (`title`, `summary`, `why`, `applies`, `caveats`,
`source`) so the project's reverse-engineering reference never drifts from
the live patch definitions.

Usage:
  python scripts/gen_docs.py          # Regenerate docs/PATCHES.md
  python scripts/gen_docs.py --check  # Fail non-zero if docs/PATCHES.md is out of date
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.core.popf_loader import PopfSpec, discover_popf_files
from src.core.profile import discover_profiles

_GROUP_ORDER = {
    "Windows 11 (SSE4.2)": 10,
    "Windows 10 (NX)": 20,
    "Windows 8 / 8.1": 30,
    "Shared / Setup": 40,
    "Shared / Diagnostics": 50,
}


def render_catalog(root: Path) -> str:
    profiles = discover_profiles(root / "profiles")
    specs = discover_popf_files(root / "patches")

    out: list[str] = [
        "# WinPOPBit Patch & Profile Reference",
        "",
        "> **Auto-generated** from `profiles/*.profile` and `patches/**/*.popf` by "
        "`python scripts/gen_docs.py`. Do not edit by hand.",
        "",
        "## Build Profiles (`profiles/*.profile`)",
        "",
        "| Profile ID | File | Summary | Notes |",
        "| --- | --- | --- | --- |",
    ]

    for prof in profiles:
        rel = prof.path.relative_to(root).as_posix()
        out.append(
            f"| `{prof.id}` | [`{rel}`](../{rel}) | {prof.summary or prof.title} | {prof.notes or '-'} |"
        )

    out.append("")
    out.append("## Patch Catalog (`patches/**/*.popf`)")
    out.append("")

    by_group: dict[str, list[PopfSpec]] = defaultdict(list)
    for spec in specs.values():
        by_group[spec.group].append(spec)

    sorted_groups = sorted(by_group.keys(), key=lambda g: (_GROUP_ORDER.get(g, 99), g))
    for grp in sorted_groups:
        out.append(f"### {grp}")
        out.append("")
        for spec in sorted(by_group[grp], key=lambda s: s.id):
            rel = spec.path.relative_to(root).as_posix()
            alias = f" (legacy alias: `{spec.legacy_name}`)" if spec.legacy_name else ""
            out.append(f"#### `{spec.id}`{alias} — {spec.title}")
            out.append("")
            out.append(f"- **File:** [`{rel}`](../{rel})")
            out.append(f"- **Architecture:** `{spec.arch}`")
            if spec.targets:
                tgts = ", ".join(f"`{t}`" for t in spec.targets)
                out.append(f"- **Targets:** {tgts}")
            out.append(f"- **Summary:** {spec.summary}")
            out.append("")

            for rule in spec.rules:
                opt_badge = (
                    f" (`option: {rule.option}`, default `{str(rule.enabled).lower()}`)"
                    if rule.option
                    else ""
                )
                out.append(f"##### `{rule.name}` — {rule.title}{opt_badge}")
                out.append("")
                if rule.applies:
                    out.append(f"- **Applies:** {rule.applies}")
                if rule.source:
                    links = []
                    for src_item in [
                        s.strip() for s in rule.source.split(",") if s.strip()
                    ]:
                        links.append(f"[`{src_item}`](../{src_item})")
                    out.append(f"- **Assembly source:** {', '.join(links)}")
                if rule.caveats:
                    out.append(f"- **Caveats:** {rule.caveats}")
                out.append("")
                for line in rule.why.splitlines():
                    out.append(line)
                out.append("")

    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify docs/PATCHES.md from .popf & .profile files."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if docs/PATCHES.md is out of sync",
    )
    parser.add_argument("-o", "--output", default=str(ROOT / "docs" / "PATCHES.md"))
    args = parser.parse_args(argv)

    out_path = Path(args.output)
    rendered = render_catalog(ROOT)

    if args.check:
        if not out_path.is_file() or out_path.read_text(encoding="utf-8") != rendered:
            print(
                "[-] docs/PATCHES.md is out of sync. Run `python scripts/gen_docs.py`."
            )
            return 1
        print("[+] gen_docs verified: docs/PATCHES.md is up to date.")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    print(f"[+] Generated {out_path.relative_to(ROOT)} ({len(rendered):,} bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
