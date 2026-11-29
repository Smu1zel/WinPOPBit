"""Apply profile commands to an explicitly selected offline BCD store."""

import re
import shlex
import subprocess

from .database import DEFAULT_BCD_COMMANDS


def _command_tokens(item):
    if isinstance(item, (list, tuple)):
        tokens = list(item)
    else:
        tokens = [
            t[1:-1] if t.startswith('"') and t.endswith('"') else t
            for t in shlex.split(item.strip(), posix=False)
        ]
    if tokens and tokens[0].lower() in ("bcdedit", "bcdedit.exe"):
        tokens.pop(0)
    if len(tokens) >= 2 and tokens[0].lower() == "/store":
        del tokens[:2]
    return tokens


def _run_bcdedit(store, tokens):
    command = ["bcdedit.exe", "/store", store] + tokens
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")
    if result.returncode != 0:
        details = "\n".join(
            output.strip() for output in (result.stdout, result.stderr) if output
        )
        raise RuntimeError(
            f"BCDEdit failed for '{store}' (exit {result.returncode}): "
            f"{' '.join(tokens)}\n{details}"
        )
    return result.stdout


def apply_bcd_commands(store: str, bcd_commands: list = None, template: bool = False):
    """Keep media aliases; expand {default} to template OS loader entries.

    A real BCD-Template can contain Setup and OS-target entries for both BIOS
    and EFI. Configure every OS loader template so the profile survives whichever
    entry Setup copies to the installed store. Inherited settings alone can be
    overridden by explicit loader values. Explicit profile targets and command
    values are left unchanged.
    """
    commands = DEFAULT_BCD_COMMANDS if bcd_commands is None else bcd_commands
    token_lists = [_command_tokens(item) for item in commands]
    loader_commands = [
        tokens
        for tokens in token_lists
        if len(tokens) > 1
        and tokens[0].lower()
        in ("/set", "/deletevalue", "/debug", "/bootdebug", "/ems", "/event")
        and tokens[1].lower() == "{default}"
    ]
    if template and loader_commands:
        output = _run_bcdedit(store, ["/enum", "osloader", "/v"])
        # /v prints GUIDs. The identifier is the first field after each header;
        # do not match localized field names or GUIDs in the inherit list.
        loaders = re.findall(
            r"(?m)^-+[ \t]*\r?\n[^\r\n]*(\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\})",
            output,
        )
        if not loaders:
            raise RuntimeError(f"No OS loader entries found in BCD-Template '{store}'.")

    for tokens in token_lists:
        if tokens:
            targets = loaders if template and tokens in loader_commands else [None]
            for target in targets:
                command = list(tokens)
                if target is not None:
                    command[1] = target
                print(f"  [+] bcdedit: {' '.join(command)}")
                _run_bcdedit(store, command)
