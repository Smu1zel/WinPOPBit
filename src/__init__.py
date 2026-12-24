"""Library exports loaded without eagerly starting Windows runtime tooling."""

from importlib import import_module

_EXPORTS = {
    "Profile": ".core.profile",
    "discover_profiles": ".core.profile",
    "load_profile": ".core.profile",
    "WimMountSession": ".wim",
    "build_iso": ".iso",
    "PATCHER_REGISTRY": ".patchers",
    "require_admin": ".utils",
    "get_app_dir": ".utils",
    "is_windows7_or_newer": ".utils",
    "is_windows8_or_newer": ".utils",
}
__all__ = list(_EXPORTS)


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(name)
    value = getattr(import_module(_EXPORTS[name], __name__), name)
    globals()[name] = value
    return value
