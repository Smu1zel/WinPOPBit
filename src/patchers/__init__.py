"""
Patcher Registry and handler exports.
Auto-discovers all declarative `.popf` patch files under `patches/`.
"""

from pathlib import Path

from ..core.engine import load_all_popf_handlers

PATCHER_REGISTRY = {}


def register_patcher(name: str):
    """Decorator to register a custom patch handler function."""

    def decorator(fn):
        PATCHER_REGISTRY[name] = fn
        return fn

    return decorator


def _find_patches_dir() -> Path:
    # Keep Nuitka's resource lookup on Windows; schema/assembler tooling on
    # other hosts should not initialize Windows native libraries.
    import os

    candidates = [Path(__file__).resolve().parents[2] / "patches"]
    if os.name == "nt":
        from ..utils import get_app_dir

        candidates.insert(0, Path(get_app_dir()) / "patches")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[-1]


PATCHER_REGISTRY.update(load_all_popf_handlers(_find_patches_dir()))
