"""
`.popf` v1 loader and schema validator built on Python 3.11's stdlib `tomllib`.

Enforces a strict C99-portable subset of TOML 1.0 (no floats, no dates/times,
flat scalars/tables/arrays) and mandatory documentation fields (`title`, `why` /
`summary`) so every patch stays both machine-parseable in ~300 lines of C99 and
self-documenting as a reverse-engineering reference.
"""

from __future__ import annotations

import datetime
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PopfValidationError(ValueError):
    """Raised when a `.popf` file violates the v1 schema or C99-safe subset."""


SUPPORTED_POPF_VERSION = 1
VALID_ARCHS = frozenset({"any", "x86", "x64"})
VALID_MATCH_MODES = frozenset({"unique", "first", "all"})
VALID_VARIANT_MODES = frozenset({"first", "all"})

_ALLOWED_TOP_KEYS = frozenset(
    {
        "popf_version",
        "id",
        "title",
        "summary",
        "group",
        "arch",
        "targets",
        "legacy_name",
        "require_any_match",
        "allow_skip",
        "strict_checksum",
        "requires_engine",
        "patch",
    }
)

_ALLOWED_RULE_KEYS = frozenset(
    {
        "title",
        "why",
        "applies",
        "caveats",
        "credits",
        "source",
        "enabled",
        "required",
        "option",
        "option_aliases",
        "arch",
        "target",
        "match",
        "section",
        "require_bytes",
        "forbid_bytes",
        "find",
        "verify_patched",
        "exclude_before",
        "exclude_after",
        "exclude_window",
        "require_after",
        "follow_rel32",
        "anchor",
        "variant",
        "variant_mode",
        "write",
        "nop",
        "bit_and",
        "bit_or",
        "strip_reloc",
        "stub",
        "cave",
        "detour",
        "op",
        "params",
        "include_popf",
    }
)


@dataclass
class PatchRule:
    name: str
    title: str
    why: str
    enabled: bool = True
    required: bool = False
    option: str | None = None
    option_aliases: tuple[str, ...] = ()
    arch: str = "any"
    target: str | None = None
    applies: str = ""
    caveats: str = ""
    credits: str = ""
    source: str = ""
    match: str = "unique"
    section: str | None = None
    require_bytes: tuple[str, ...] = ()
    forbid_bytes: tuple[str, ...] = ()
    find: str | None = None
    verify_patched: str | None = None
    exclude_before: list[dict[str, Any]] = field(default_factory=list)
    exclude_after: list[dict[str, Any]] = field(default_factory=list)
    exclude_window: list[dict[str, Any]] = field(default_factory=list)
    require_after: str | None = None
    follow_rel32: dict[str, Any] | None = None
    anchor: dict[str, Any] = field(default_factory=dict)
    variants: list[dict[str, Any]] = field(default_factory=list)
    variant_mode: str = "first"
    write: str | dict[str, str] | None = None
    nop: list[str] = field(default_factory=list)
    bit_and: list[dict[str, Any]] = field(default_factory=list)
    bit_or: list[dict[str, Any]] = field(default_factory=list)
    strip_reloc: list[dict[str, Any]] = field(default_factory=list)
    stub: str | None = None
    cave: dict[str, Any] | None = None
    detour: dict[str, Any] | None = None
    op: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    include_popf: str | None = None


@dataclass
class PopfSpec:
    path: Path
    popf_version: int
    id: str
    title: str
    summary: str
    targets: tuple[str, ...]
    arch: str = "any"
    group: str = "Other"
    legacy_name: str | None = None
    require_any_match: bool = False
    allow_skip: bool = False
    strict_checksum: bool = True
    rules: tuple[PatchRule, ...] = ()


def _check_c99_subset(obj: Any, ctx: str, depth: int = 0) -> None:
    """Rejects TOML features outside the C99-portable subset (floats, dates, deep nesting)."""
    if isinstance(obj, bool):
        return
    if isinstance(obj, int):
        return
    if isinstance(obj, str):
        return
    if isinstance(obj, float):
        raise PopfValidationError(
            f"{ctx}: floats are forbidden in .popf v1 (C99 subset)"
        )
    if isinstance(obj, (datetime.datetime, datetime.date, datetime.time)):
        raise PopfValidationError(
            f"{ctx}: TOML date/time literals are forbidden in .popf v1 (C99 subset)"
        )
    if depth > 6:
        raise PopfValidationError(
            f"{ctx}: container nesting depth exceeds C99 subset limit"
        )
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _check_c99_subset(item, f"{ctx}[{i}]", depth + 1)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not k:
                raise PopfValidationError(f"{ctx}: invalid table key {k!r}")
            _check_c99_subset(v, f"{ctx}.{k}", depth + 1)
        return
    raise PopfValidationError(f"{ctx}: unsupported value type {type(obj).__name__}")


def _normalize_list_of_dicts(val: Any, ctx: str) -> list[dict[str, Any]]:
    if val is None:
        return []
    if isinstance(val, dict):
        return [val]
    if isinstance(val, list) and all(isinstance(x, dict) for x in val):
        return val
    raise PopfValidationError(f"{ctx}: expected table or array of tables")


def _parse_rule(
    rule_name: str, raw: dict[str, Any], file_arch: str, path: Path
) -> PatchRule:
    ctx = f"{path.name}:[patch.{rule_name}]"
    if not isinstance(raw, dict):
        raise PopfValidationError(f"{ctx}: must be a table")

    unknown = set(raw.keys()) - _ALLOWED_RULE_KEYS
    if unknown:
        raise PopfValidationError(f"{ctx}: unknown key(s): {sorted(unknown)}")

    title = raw.get("title", "")
    why = raw.get("why", "")
    if not isinstance(title, str) or not title.strip():
        raise PopfValidationError(
            f"{ctx}: missing required documentation field 'title'"
        )
    if not isinstance(why, str) or not why.strip():
        raise PopfValidationError(f"{ctx}: missing required documentation field 'why'")

    arch = raw.get("arch", file_arch)
    if arch not in VALID_ARCHS:
        raise PopfValidationError(
            f"{ctx}: invalid arch {arch!r} (expected {sorted(VALID_ARCHS)})"
        )

    match_mode = raw.get("match", "unique")
    if match_mode not in VALID_MATCH_MODES:
        raise PopfValidationError(f"{ctx}: invalid match mode {match_mode!r}")

    variant_mode = raw.get("variant_mode", "first")
    if variant_mode not in VALID_VARIANT_MODES:
        raise PopfValidationError(f"{ctx}: invalid variant_mode {variant_mode!r}")

    nop_raw = raw.get("nop", [])
    if isinstance(nop_raw, str):
        nop_list = [nop_raw]
    elif isinstance(nop_raw, list) and all(isinstance(x, str) for x in nop_raw):
        nop_list = list(nop_raw)
    else:
        raise PopfValidationError(f"{ctx}.nop: expected string or list of strings")

    aliases_raw = raw.get("option_aliases", [])
    if not isinstance(aliases_raw, list) or not all(
        isinstance(x, str) for x in aliases_raw
    ):
        raise PopfValidationError(f"{ctx}.option_aliases: expected list of strings")

    def _str_or_list(key: str) -> tuple[str, ...]:
        val = raw.get(key)
        if val is None:
            return ()
        if isinstance(val, str):
            return (val,)
        if isinstance(val, list) and all(isinstance(x, str) for x in val):
            return tuple(val)
        raise PopfValidationError(f"{ctx}.{key}: expected string or list of strings")

    req_bytes = _str_or_list("require_bytes")
    forbid_bytes = _str_or_list("forbid_bytes")

    variants = _normalize_list_of_dicts(raw.get("variant"), f"{ctx}.variant")
    anchor = raw.get("anchor", {})
    if not isinstance(anchor, dict):
        raise PopfValidationError(f"{ctx}.anchor: expected table")

    has_locator = any(
        [
            raw.get("find"),
            variants,
            anchor,
            raw.get("op"),
            raw.get("include_popf"),
        ]
    )
    if not has_locator:
        raise PopfValidationError(
            f"{ctx}: rule must declare at least one of 'find', 'variant', 'anchor', 'op', or 'include_popf'"
        )

    return PatchRule(
        name=rule_name,
        title=title.strip(),
        why=why.strip(),
        enabled=bool(raw.get("enabled", True)),
        required=bool(raw.get("required", False)),
        option=raw.get("option"),
        option_aliases=tuple(aliases_raw),
        arch=arch,
        target=raw.get("target"),
        applies=str(raw.get("applies", "")).strip(),
        caveats=str(raw.get("caveats", "")).strip(),
        credits=str(raw.get("credits", "")).strip(),
        source=str(raw.get("source", "")).strip(),
        match=match_mode,
        section=raw.get("section"),
        require_bytes=req_bytes,
        forbid_bytes=forbid_bytes,
        find=raw.get("find"),
        verify_patched=raw.get("verify_patched"),
        exclude_before=_normalize_list_of_dicts(
            raw.get("exclude_before"), f"{ctx}.exclude_before"
        ),
        exclude_after=_normalize_list_of_dicts(
            raw.get("exclude_after"), f"{ctx}.exclude_after"
        ),
        exclude_window=_normalize_list_of_dicts(
            raw.get("exclude_window"), f"{ctx}.exclude_window"
        ),
        require_after=raw.get("require_after"),
        follow_rel32=raw.get("follow_rel32"),
        anchor=anchor,
        variants=variants,
        variant_mode=variant_mode,
        write=raw.get("write"),
        nop=nop_list,
        bit_and=_normalize_list_of_dicts(raw.get("bit_and"), f"{ctx}.bit_and"),
        bit_or=_normalize_list_of_dicts(raw.get("bit_or"), f"{ctx}.bit_or"),
        strip_reloc=_normalize_list_of_dicts(
            raw.get("strip_reloc"), f"{ctx}.strip_reloc"
        ),
        stub=raw.get("stub"),
        cave=raw.get("cave"),
        detour=raw.get("detour"),
        op=raw.get("op"),
        params=dict(raw.get("params", {})),
        include_popf=raw.get("include_popf"),
    )


def load_popf(path: str | Path) -> PopfSpec:
    """Loads and strictly validates a `.popf` v1 file using stdlib `tomllib`."""
    p = Path(path)
    try:
        with open(p, "rb") as f:
            raw = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise PopfValidationError(f"{p.name}: TOML syntax error: {e}") from e

    _check_c99_subset(raw, p.name)

    unknown_top = set(raw.keys()) - _ALLOWED_TOP_KEYS
    if unknown_top:
        raise PopfValidationError(
            f"{p.name}: unknown top-level key(s): {sorted(unknown_top)}"
        )

    ver = raw.get("popf_version")
    if ver != SUPPORTED_POPF_VERSION:
        raise PopfValidationError(
            f"{p.name}: unsupported popf_version {ver!r} (expected {SUPPORTED_POPF_VERSION})"
        )

    required_features = raw.get("requires_engine", [])
    if not isinstance(required_features, list) or not all(
        isinstance(feature, str) and feature for feature in required_features
    ):
        raise PopfValidationError(f"{p.name}: requires_engine must be a list of feature names")
    if required_features:
        try:
            from .engine import ENGINE_FEATURES
        except ImportError as exc:
            raise PopfValidationError(f"{p.name}: engine does not support required feature negotiation") from exc
        missing = set(required_features) - ENGINE_FEATURES
        if missing:
            raise PopfValidationError(f"{p.name}: unsupported engine feature(s): {sorted(missing)}")

    for req_str in ("id", "title", "summary"):
        val = raw.get(req_str)
        if not isinstance(val, str) or not val.strip():
            raise PopfValidationError(f"{p.name}: missing required field '{req_str}'")

    arch = raw.get("arch", "any")
    if arch not in VALID_ARCHS:
        raise PopfValidationError(f"{p.name}: invalid arch {arch!r}")

    targets = raw.get("targets", [])
    if not isinstance(targets, list) or not all(
        isinstance(t, str) and t.strip() for t in targets
    ):
        raise PopfValidationError(
            f"{p.name}: 'targets' must be a list of non-empty path strings"
        )

    patch_table = raw.get("patch")
    if not isinstance(patch_table, dict) or not patch_table:
        raise PopfValidationError(
            f"{p.name}: must define at least one [patch.<name>] section"
        )

    rules = tuple(
        _parse_rule(rname, rbody, arch, p) for rname, rbody in patch_table.items()
    )

    return PopfSpec(
        path=p,
        popf_version=ver,
        id=raw["id"].strip(),
        title=raw["title"].strip(),
        summary=raw["summary"].strip(),
        targets=tuple(t.strip() for t in targets),
        arch=arch,
        group=str(raw.get("group", "Other")).strip(),
        legacy_name=raw.get("legacy_name"),
        require_any_match=bool(raw.get("require_any_match", False)),
        allow_skip=bool(raw.get("allow_skip", False)),
        strict_checksum=bool(raw.get("strict_checksum", True)),
        rules=rules,
    )


def discover_popf_files(patches_dir: str | Path) -> dict[str, PopfSpec]:
    """Discovers and validates all `*.popf` files recursively under `patches_dir`."""
    root = Path(patches_dir)
    specs: dict[str, PopfSpec] = {}
    if not root.is_dir():
        return specs
    for p in sorted(root.rglob("*.popf")):
        spec = load_popf(p)
        if spec.id in specs:
            raise PopfValidationError(
                f"Duplicate popf id {spec.id!r} in {p} and {specs[spec.id].path}"
            )
        specs[spec.id] = spec
    return specs
