import shlex
import subprocess

from .database import DEFAULT_BCD_COMMANDS

# bcdedit operations whose second token is the target entry identifier.
_ENTRY_OPS = ("/set", "/deletevalue", "/debug", "/bootdebug", "/ems", "/event")


def _command_tokens(item) -> list:
    """Turns a badblobs <Command> string (or token list) into bcdedit arguments."""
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
    Applies badblobs.xml <Bcd> commands (or the defaults) to a BCD store.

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
            print(f"   [-] bcdedit: {' '.join(tokens)} (skipped: no {{default}} in BCD-Template)")
            continue
        print(f"   [+] bcdedit: {' '.join(tokens)}")
        _run_bcdedit(store, tokens)
