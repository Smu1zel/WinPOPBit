#!/usr/bin/env python3
"""
WinPOPBit `.popf` Linter & Schema Validator.

Validates every `*.popf` file under `patches/` for:
  - Strict C99-portable TOML 1.0 subset (no floats, dates, or deep nesting)
  - Mandatory documentation metadata (`title`, `summary`, `why`)
  - Valid C99 byte-pattern syntax on all `find`, `verify_patched`, and `exclude_*` rules
  - Valid concrete byte blocks on all `write`, `stub`, and `cave.payload` fields
  - Unique `id` and `legacy_name` identifiers and valid built-in `op` / `include_popf` refs

Usage:
  python scripts/popf_lint.py [patches_dir]
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.core.ops import OP_REGISTRY
from src.core.pattern import BytePattern, PatternSyntaxError, parse_byte_block
from src.core.popf_loader import PopfSpec, PopfValidationError, load_popf
from src.core.profile import ProfileValidationError, load_profile


class _LintResolver:
    """Dummy PE resolver allowing `$IAT(...)` syntax validation without a live PE."""

    def find_import_iat_va(self, func_name, dll_substr=None):
        return 0x10001000


def lint_spec(spec: PopfSpec) -> list[str]:
    errors: list[str] = []
    resolver = _LintResolver()

    for rule in spec.rules:
        ctx = f"{spec.path.relative_to(ROOT)}:[patch.{rule.name}]"

        if rule.op and rule.op not in OP_REGISTRY:
            errors.append(f"{ctx}: unknown built-in op {rule.op!r}")

        if rule.include_popf:
            inc = (spec.path.parent / rule.include_popf).resolve()
            if not inc.is_file():
                errors.append(
                    f"{ctx}: include_popf target not found: {rule.include_popf!r}"
                )

        for field_name, pat_text in (
            ("find", rule.find),
            ("verify_patched", rule.verify_patched),
            ("require_after", rule.require_after),
        ):
            if pat_text:
                try:
                    BytePattern.compile(pat_text, resolver=resolver)
                except PatternSyntaxError as e:
                    errors.append(f"{ctx}.{field_name}: {e}")

        if rule.follow_rel32:
            for fk in ("find", "verify_patched"):
                if fk in rule.follow_rel32:
                    try:
                        BytePattern.compile(rule.follow_rel32[fk], resolver=resolver)
                    except PatternSyntaxError as e:
                        errors.append(f"{ctx}.follow_rel32.{fk}: {e}")

        if "string_xref" in rule.anchor:
            sx = rule.anchor["string_xref"]
            for ck in ("caller_has", "caller_not_has"):
                if ck in sx:
                    try:
                        BytePattern.compile(sx[ck], resolver=resolver)
                    except PatternSyntaxError as e:
                        errors.append(f"{ctx}.anchor.string_xref.{ck}: {e}")

        for exc_kind, exc_list in (
            ("exclude_before", rule.exclude_before),
            ("exclude_after", rule.exclude_after),
            ("exclude_window", rule.exclude_window),
        ):
            for i, exc in enumerate(exc_list):
                if "pattern" not in exc:
                    errors.append(f"{ctx}.{exc_kind}[{i}]: missing 'pattern'")
                else:
                    try:
                        BytePattern.compile(exc["pattern"], resolver=resolver)
                    except PatternSyntaxError as e:
                        errors.append(f"{ctx}.{exc_kind}[{i}]: {e}")

        if isinstance(rule.write, str):
            try:
                parse_byte_block(rule.write, resolver=resolver)
            except PatternSyntaxError as e:
                errors.append(f"{ctx}.write: {e}")
        elif isinstance(rule.write, dict):
            for k, v in rule.write.items():
                try:
                    parse_byte_block(v, resolver=resolver)
                except PatternSyntaxError as e:
                    errors.append(f"{ctx}.write.{k}: {e}")

        if rule.stub:
            try:
                parse_byte_block(rule.stub, resolver=resolver)
            except PatternSyntaxError as e:
                errors.append(f"{ctx}.stub: {e}")

        if rule.cave and "payload" in rule.cave:
            try:
                parse_byte_block(rule.cave["payload"], resolver=resolver)
            except PatternSyntaxError as e:
                errors.append(f"{ctx}.cave.payload: {e}")

        for i, var in enumerate(rule.variants):
            vctx = f"{ctx}.variant[{i}]"
            if "find" not in var:
                errors.append(f"{vctx}: missing 'find'")
            else:
                try:
                    BytePattern.compile(var["find"], resolver=resolver)
                except PatternSyntaxError as e:
                    errors.append(f"{vctx}.find: {e}")
            if "verify_patched" in var:
                try:
                    BytePattern.compile(var["verify_patched"], resolver=resolver)
                except PatternSyntaxError as e:
                    errors.append(f"{vctx}.verify_patched: {e}")
            vw = var.get("write")
            if isinstance(vw, dict):
                for k, v in vw.items():
                    try:
                        parse_byte_block(v, resolver=resolver)
                    except PatternSyntaxError as e:
                        errors.append(f"{vctx}.write.{k}: {e}")

    return errors


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    patches_dir = Path(args[0]) if args else (ROOT / "patches")
    if not patches_dir.is_dir():
        print(f"[-] Patches directory not found: {patches_dir}")
        return 1

    files = sorted(patches_dir.rglob("*.popf"))
    if not files:
        print(f"[*] No .popf files found under {patches_dir}")
        return 0

    all_errors: list[str] = []
    seen_ids: dict[str, Path] = {}
    seen_legacy: dict[str, Path] = {}

    for p in files:
        try:
            spec = load_popf(p)
        except PopfValidationError as e:
            all_errors.append(str(e))
            continue

        if spec.id in seen_ids:
            all_errors.append(
                f"Duplicate popf id {spec.id!r}: {p} and {seen_ids[spec.id]}"
            )
        seen_ids[spec.id] = p

        if spec.legacy_name:
            if spec.legacy_name in seen_legacy:
                all_errors.append(
                    f"Duplicate legacy_name {spec.legacy_name!r}: {p} and {seen_legacy[spec.legacy_name]}"
                )
            seen_legacy[spec.legacy_name] = p

        all_errors.extend(lint_spec(spec))

    # Also validate all device-tree profiles under profiles/ when linting default root
    valid_patch_names = set(seen_ids.keys()) | set(seen_legacy.keys())
    profiles_dir = ROOT / "profiles"
    profile_count = 0
    if not args and profiles_dir.is_dir():
        for prof_path in sorted(profiles_dir.glob("*.profile")):
            profile_count += 1
            try:
                prof = load_profile(prof_path)
            except (ProfileValidationError, FileNotFoundError) as e:
                all_errors.append(f"profile {prof_path.name}: {e}")
                continue
            for entry in prof.applies:
                if entry.patch not in valid_patch_names:
                    all_errors.append(
                        f"profile {prof_path.name}: apply '{entry.id}' references unknown patch {entry.patch!r}"
                    )

    if all_errors:
        print(
            f"[-] popf_lint FAILED ({len(all_errors)} error(s) across {len(files)} file(s)):"
        )
        for err in all_errors:
            print(f"    - {err}")
        return 1

    extra = f", {profile_count} .profile file(s) valid" if profile_count else ""
    print(f"[+] popf_lint passed: {len(files)} .popf file(s) valid{extra}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
