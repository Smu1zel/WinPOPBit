import shlex
import subprocess

from .core.profile import DEFAULT_BCD_COMMANDS
from .utils import is_windows8_or_newer

# bcdedit operations whose second token is the target entry identifier.
_ENTRY_OPS = ("/set", "/deletevalue", "/debug", "/bootdebug", "/ems", "/event")

# BCD elements introduced in Windows 8+ that Windows 7's bcdedit.exe does not
# recognize by friendly name; map them to Vista/Win7-compatible custom:<hex> syntax.
_WIN8_BCD_ELEMENTS = {
    "bootmenupolicy": (
        "custom:250000c2",
        {"legacy": "0", "standard": "1"},
    ),
}


def _win7_compat_tokens(tokens: list) -> list:
    """Translates Windows 8+ BCD friendly element names to custom:<hex> for Windows 7 bcdedit."""
    if is_windows8_or_newer() or len(tokens) < 2:
        return tokens

    op = tokens[0].lower()
    if op == "/set":
        # /set [{id}] <datatype> <value>
        dt_idx = 2 if len(tokens) >= 4 else 1
        elem = _WIN8_BCD_ELEMENTS.get(tokens[dt_idx].lower())
        if elem and dt_idx + 1 < len(tokens):
            custom_type, val_map = elem
            mapped_val = val_map.get(tokens[dt_idx + 1].lower(), tokens[dt_idx + 1])
            out = list(tokens)
            out[dt_idx] = custom_type
            out[dt_idx + 1] = mapped_val
            return out
    elif op == "/deletevalue":
        # /deletevalue [{id}] <datatype>
        dt_idx = 2 if len(tokens) >= 3 else 1
        elem = _WIN8_BCD_ELEMENTS.get(tokens[dt_idx].lower())
        if elem:
            out = list(tokens)
            out[dt_idx] = elem[0]
            return out

    return tokens


def _command_tokens(item) -> list:
    """Turns a profile `[bcd]` command string (or token list) into bcdedit arguments."""
    if isinstance(item, (list, tuple)):
        tokens = list(item)
    else:
        tokens = [
            t[1:-1] if len(t) >= 2 and t.startswith('"') and t.endswith('"') else t
            for t in shlex.split(item.strip(), posix=False)
        ]

    # Strip redundant bcdedit[.exe] if present
    if tokens and tokens[0].lower() in ("bcdedit", "bcdedit.exe"):
        tokens.pop(0)

    # Strip redundant /store <path> if present
    if len(tokens) >= 2 and tokens[0].lower() == "/store":
        del tokens[:2]

    return tokens


def _run_bcdedit(store: str, tokens: list) -> str:
    cmd = ["bcdedit.exe", "/store", store] + tokens
    res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    output = (res.stdout or "") + (res.stderr or "")
    if res.returncode != 0:
        raise RuntimeError(
            f"bcdedit failed on store '{store}' (exit {res.returncode}): "
            f"{' '.join(tokens)}\n{output.strip()}"
        )
    return output


def apply_bcd_commands(store: str, bcd_commands: list = None, template: bool = False):
    """
    Applies `.profile` `[bcd]` commands (or the defaults) to a BCD store.

    template=True is for an offline Windows\\System32\\config\\BCD-Template. That store
    has no {default} entry, so {default} commands do nothing there and are skipped
    (they still apply to the ISO boot stores). Flags meant to reach the installed
    system must target {bootloadersettings} / {globalsettings}, which Windows Setup
    carries over when it builds the new system's BCD from the template.
    """
    commands = DEFAULT_BCD_COMMANDS if bcd_commands is None else bcd_commands

    for tokens in (_command_tokens(c) for c in commands):
        if not tokens:
            continue
        if (
            template
            and len(tokens) > 1
            and tokens[0].lower() in _ENTRY_OPS
            and tokens[1].lower() == "{default}"
        ):
            print(
                f"   [-] bcdedit: {' '.join(tokens)} (skipped: no {{default}} in BCD-Template)"
            )
            continue
        tokens = _win7_compat_tokens(tokens)
        print(f"   [+] bcdedit: {' '.join(tokens)}")
        _run_bcdedit(store, tokens)
