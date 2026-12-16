"""
Device-tree `.profile` v1 loader and validator for WinPOPBit.

Replaces the legacy `badblobs*.xml` files with composable, TOML-based profiles
that support single or multiple inheritance via `extends`, declarative offline
registry edits (`[[registry]]`), BCD commands (`[bcd]`), file replacements
(`[[replace]]`), and multi-target `.popf` patch applications (`[[apply]]`).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..patchers import PATCHER_REGISTRY

SUPPORTED_PROFILE_VERSION = 1

DEFAULT_BCD_COMMANDS = [
    "/set {bootloadersettings} nointegritychecks Yes",
    "/set {default} bootmenupolicy legacy",
]


class ProfileValidationError(ValueError):
    """Raised when a `.profile` file is malformed or has circular inheritance."""


@dataclass
class ApplyEntry:
    id: str
    patch: str
    targets: tuple[str, ...]
    scope: str = "wim"
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class ReplaceEntry:
    id: str
    file: str
    targets: tuple[str, ...]
    scope: str = "wim"
    enabled: bool = True
    description: str = ""


@dataclass
class RegistryEntry:
    id: str
    hive: str = "SYSTEM"
    controlsets: tuple[str, ...] = ("ControlSet001", "ControlSet002")
    keys: tuple[str, ...] = ()
    set_dword: dict[str, int] = field(default_factory=dict)
    set_string: dict[str, str] = field(default_factory=dict)
    delete: tuple[str, ...] = ()
    enabled: bool = True
    description: str = ""


@dataclass
class Profile:
    path: Path
    id: str
    title: str
    summary: str = ""
    notes: str = ""
    abstract: bool = False
    order: int = 100
    applies: list[ApplyEntry] = field(default_factory=list)
    replaces: list[ReplaceEntry] = field(default_factory=list)
    registry: list[RegistryEntry] = field(default_factory=list)
    bcd_commands: list[str] = field(default_factory=lambda: list(DEFAULT_BCD_COMMANDS))

    def validate(self, blobs_dir: str | Path, allow_missing: bool = False) -> bool:
        """
        Fail-fast validation before touching any ISO or WIM:
          - Every enabled `[[apply]]` patch ID must exist in `PATCHER_REGISTRY`.
          - Every enabled `[[replace]]` file must exist in `blobs_dir`.
          - Scopes and BCD commands must be well-formed.
        """
        errors: list[str] = []
        blobs_root = Path(blobs_dir)

        for entry in self.applies:
            if not entry.enabled:
                continue
            if entry.scope not in ("wim", "iso", "both"):
                errors.append(
                    f"Apply '{entry.id}' has invalid scope '{entry.scope}' (expected wim, iso, or both)."
                )
            if not entry.targets:
                errors.append(f"Apply '{entry.id}' specifies no targets.")
            if entry.patch not in PATCHER_REGISTRY:
                errors.append(
                    f"Apply '{entry.id}' references unknown patch '{entry.patch}'."
                )

        for entry in self.replaces:
            if not entry.enabled:
                continue
            if entry.scope not in ("wim", "iso", "both"):
                errors.append(
                    f"Replace '{entry.id}' has invalid scope '{entry.scope}' (expected wim, iso, or both)."
                )
            if not entry.file:
                errors.append(
                    f"Replace '{entry.id}' is missing required 'file' attribute."
                )
            else:
                src = blobs_root / entry.file
                if not src.is_file():
                    errors.append(
                        f"Missing replacement file '{entry.file}' for '{entry.id}' in '{blobs_root}'."
                    )

        for reg in self.registry:
            if not reg.enabled:
                continue
            if reg.hive.upper() not in ("SYSTEM", "SOFTWARE"):
                errors.append(
                    f"Registry '{reg.id}' has unsupported hive '{reg.hive}' (expected SYSTEM or SOFTWARE)."
                )

        for cmd in self.bcd_commands:
            if not isinstance(cmd, str) or not cmd.strip():
                errors.append("Invalid or empty BCD command in profile.")

        if errors:
            print(f"\n[!] PROFILE VALIDATION FAILED ({self.path.name}):")
            for err in errors:
                print(f"  [-] {err}")
            if allow_missing:
                print(
                    "[!] Warning: --allow-missing-blobs specified. Proceeding with warnings.\n"
                )
                return True
            return False
        return True


def _norm_targets(raw: Any, ctx: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw.strip().replace("\\", "/"),)
    if isinstance(raw, list) and all(isinstance(x, str) and x.strip() for x in raw):
        return tuple(x.strip().replace("\\", "/") for x in raw)
    raise ProfileValidationError(
        f"{ctx}: 'target'/'targets' must be a string or list of strings"
    )


def _load_profile_recursive(path: Path, stack: list[Path]) -> Profile:
    resolved = path.resolve()
    if resolved in stack:
        chain = " -> ".join(p.name for p in stack + [resolved])
        raise ProfileValidationError(f"Circular profile inheritance detected: {chain}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Profile not found: {resolved}")

    try:
        with open(resolved, "rb") as f:
            raw = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ProfileValidationError(f"{resolved.name}: TOML syntax error: {e}") from e

    ver = raw.get("profile_version", 1)
    if ver != SUPPORTED_PROFILE_VERSION:
        raise ProfileValidationError(
            f"{resolved.name}: unsupported profile_version {ver!r} (expected {SUPPORTED_PROFILE_VERSION})"
        )

    applies_by_id: dict[str, ApplyEntry] = {}
    replaces_by_id: dict[str, ReplaceEntry] = {}
    registry_by_id: dict[str, RegistryEntry] = {}
    bcd_commands: list[str] = list(DEFAULT_BCD_COMMANDS)
    has_parent_bcd = False

    # Merge parent profiles in declared order (device-tree inheritance)
    extends_raw = raw.get("extends")
    parents: list[str] = []
    if isinstance(extends_raw, str):
        parents = [extends_raw]
    elif isinstance(extends_raw, list) and all(isinstance(x, str) for x in extends_raw):
        parents = list(extends_raw)
    elif extends_raw is not None:
        raise ProfileValidationError(
            f"{resolved.name}: 'extends' must be a string or list of strings"
        )

    for parent_rel in parents:
        parent_path = (resolved.parent / parent_rel).resolve()
        parent = _load_profile_recursive(parent_path, stack + [resolved])
        for a in parent.applies:
            applies_by_id[a.id] = ApplyEntry(
                id=a.id,
                patch=a.patch,
                targets=a.targets,
                scope=a.scope,
                enabled=a.enabled,
                options=dict(a.options),
                description=a.description,
            )
        for r in parent.replaces:
            replaces_by_id[r.id] = ReplaceEntry(
                id=r.id,
                file=r.file,
                targets=r.targets,
                scope=r.scope,
                enabled=r.enabled,
                description=r.description,
            )
        for reg in parent.registry:
            registry_by_id[reg.id] = RegistryEntry(
                id=reg.id,
                hive=reg.hive,
                controlsets=reg.controlsets,
                keys=reg.keys,
                set_dword=dict(reg.set_dword),
                set_string=dict(reg.set_string),
                delete=reg.delete,
                enabled=reg.enabled,
                description=reg.description,
            )
        bcd_commands = list(parent.bcd_commands)
        has_parent_bcd = True

    # Apply / override [[apply]] entries
    for idx, item in enumerate(raw.get("apply", [])):
        ctx = f"{resolved.name}:apply[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = applies_by_id.get(entry_id)
        if existing is not None:
            patch = str(item.get("patch", existing.patch)).strip()
            t_raw = item.get("targets", item.get("target"))
            targets = (
                _norm_targets(t_raw, ctx) if t_raw is not None else existing.targets
            )
            scope = str(item.get("scope", existing.scope)).lower()
            enabled = bool(item.get("enabled", existing.enabled))
            opts = dict(existing.options)
            opts.update(item.get("options", {}))
            desc = str(item.get("description", existing.description)).strip()
        else:
            patch = str(item.get("patch", "")).strip()
            if not patch:
                raise ProfileValidationError(f"{ctx}: missing required 'patch'")
            targets = _norm_targets(item.get("targets", item.get("target")), ctx)
            scope = str(item.get("scope", "wim")).lower()
            enabled = bool(item.get("enabled", True))
            opts = dict(item.get("options", {}))
            desc = str(item.get("description", "")).strip()

        applies_by_id[entry_id] = ApplyEntry(
            id=entry_id,
            patch=patch,
            targets=targets,
            scope=scope,
            enabled=enabled,
            options=opts,
            description=desc,
        )

    # Apply / override [[replace]] entries
    for idx, item in enumerate(raw.get("replace", [])):
        ctx = f"{resolved.name}:replace[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = replaces_by_id.get(entry_id)
        if existing is not None:
            fname = str(item.get("file", existing.file)).strip()
            t_raw = item.get("targets", item.get("target"))
            targets = (
                _norm_targets(t_raw, ctx) if t_raw is not None else existing.targets
            )
            scope = str(item.get("scope", existing.scope)).lower()
            enabled = bool(item.get("enabled", existing.enabled))
            desc = str(item.get("description", existing.description)).strip()
        else:
            fname = str(item.get("file", "")).strip()
            targets = _norm_targets(item.get("targets", item.get("target")), ctx)
            scope = str(item.get("scope", "wim")).lower()
            enabled = bool(item.get("enabled", True))
            desc = str(item.get("description", "")).strip()

        replaces_by_id[entry_id] = ReplaceEntry(
            id=entry_id,
            file=fname,
            targets=targets,
            scope=scope,
            enabled=enabled,
            description=desc,
        )

    # Apply / override [[registry]] entries
    for idx, item in enumerate(raw.get("registry", [])):
        ctx = f"{resolved.name}:registry[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = registry_by_id.get(entry_id)
        if existing is not None:
            hive = str(item.get("hive", existing.hive)).strip()
            cs = tuple(item.get("controlsets", existing.controlsets))
            keys = tuple(item.get("keys", existing.keys))
            set_dword = dict(existing.set_dword)
            set_dword.update({k: int(v) for k, v in item.get("set_dword", {}).items()})
            set_string = dict(existing.set_string)
            set_string.update(
                {k: str(v) for k, v in item.get("set_string", {}).items()}
            )
            delete = tuple(item.get("delete", existing.delete))
            enabled = bool(item.get("enabled", existing.enabled))
            desc = str(item.get("description", existing.description)).strip()
        else:
            hive = str(item.get("hive", "SYSTEM")).strip()
            cs = tuple(item.get("controlsets", ("ControlSet001", "ControlSet002")))
            keys = tuple(item.get("keys", ()))
            set_dword = {k: int(v) for k, v in item.get("set_dword", {}).items()}
            set_string = {k: str(v) for k, v in item.get("set_string", {}).items()}
            delete = tuple(item.get("delete", ()))
            enabled = bool(item.get("enabled", True))
            desc = str(item.get("description", "")).strip()

        registry_by_id[entry_id] = RegistryEntry(
            id=entry_id,
            hive=hive,
            controlsets=cs,
            keys=keys,
            set_dword=set_dword,
            set_string=set_string,
            delete=delete,
            enabled=enabled,
            description=desc,
        )

    # BCD commands
    bcd_table = raw.get("bcd", {})
    if isinstance(bcd_table, dict):
        if "commands" in bcd_table:
            bcd_commands = [str(c).strip() for c in bcd_table["commands"]]
        elif not has_parent_bcd:
            bcd_commands = list(DEFAULT_BCD_COMMANDS)
        if "extra_commands" in bcd_table:
            bcd_commands.extend(str(c).strip() for c in bcd_table["extra_commands"])

    prof_id = str(raw.get("id", resolved.stem)).strip()
    title = str(raw.get("title", prof_id)).strip()

    return Profile(
        path=resolved,
        id=prof_id,
        title=title,
        summary=str(raw.get("summary", "")).strip(),
        notes=str(raw.get("notes", "")).strip(),
        abstract=bool(raw.get("abstract", False)),
        order=int(raw.get("order", 100)),
        applies=list(applies_by_id.values()),
        replaces=list(replaces_by_id.values()),
        registry=list(registry_by_id.values()),
        bcd_commands=bcd_commands,
    )


def load_profile(path: str | Path) -> Profile:
    """Loads and resolves a `.profile` file (including all `extends` ancestors)."""
    return _load_profile_recursive(Path(path), [])


def discover_profiles(
    profiles_dir: str | Path, *, include_abstract: bool = False
) -> list[Profile]:
    """Discovers all `.profile` files in `profiles_dir`, sorted by `(order, id)`."""
    root = Path(profiles_dir)
    if not root.is_dir():
        return []
    found: list[Profile] = []
    for p in sorted(root.glob("*.profile")):
        prof = load_profile(p)
        if prof.abstract and not include_abstract:
            continue
        found.append(prof)
    found.sort(key=lambda pr: (pr.order, pr.id))
    return found


def resolve_profile_path(name_or_path: str, profiles_dir: str | Path) -> Path:
    """Resolves either an explicit `.profile` file path or a short profile ID/stem."""
    cand = Path(name_or_path)
    if cand.is_file():
        return cand.resolve()
    pdir = Path(profiles_dir)
    for trial in (pdir / name_or_path, pdir / f"{name_or_path}.profile"):
        if trial.is_file():
            return trial.resolve()
    raise FileNotFoundError(
        f"Profile '{name_or_path}' not found (checked path and '{pdir}')."
    )
