"""
Patcher Registry and handler exports.
Auto-discovers all declarative `.popf` patch files under `patches/`.
"""

from pathlib import Path

from ..core.engine import load_all_popf_handlers
from ..utils import get_app_dir

PATCHER_REGISTRY = {}


def register_patcher(name: str):
    """Decorator to register a custom patch handler function."""

    def decorator(fn):
        PATCHER_REGISTRY[name] = fn
        return fn

    return decorator


def _find_patches_dir() -> Path:
    for cand in (
        Path(get_app_dir()) / "patches",
        Path(__file__).resolve().parents[2] / "patches",
    ):
        if cand.is_dir():
            return cand
    return Path(__file__).resolve().parents[2] / "patches"


PATCHER_REGISTRY.update(load_all_popf_handlers(_find_patches_dir()))
