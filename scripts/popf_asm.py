#!/usr/bin/env python3
"""
WinPOPBit Assembly-to-`.popf` Payload Compiler & CI Sanity Checker.

Uses GNU `as` and `objcopy` (from MinGW-w64 / Binutils) to assemble commented
`.intel_syntax noprefix` assembly files under `patches/asm/*.s`, extract exact
unpadded `.text` machine bytes (via `objcopy -O binary`) and exact COFF32/COFF64
relocations, and either:

  --update   Regenerate `# BEGIN GENERATED` .. `# END GENERATED` blocks in `.popf`
  --check    Re-assemble every `.s` reference and fail non-zero on any byte or
             fixup mismatch (CI integrity gate preventing stealth hex tampering)

Directive syntax inside a `.popf` file:
  # @popf-asm: patches/asm/file.s arch=64 key=payload fixups=true defsym=A=1,B=0 map=sym:@target
  # BEGIN GENERATED
  ...
  # END GENERATED

Assembly symbol conventions inside `.s` files:
  __popf_end:                    Marks exact end of payload (strips section alignment padding)
  __popf_sym_<name>              External REL32 fixup target (default target `@<name>`, or mapped via `map=`)
  __popf_delta_<base>_<name>     External DIR32 delta32 fixup relative to `__popf_base_<base>:`
  __popf_base_<base>:            Base label inside payload for a `delta32` fixup
  __popf_export_<name>:          Internal offset exported as `exports.<name>` in generated TOML
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IMAGE_REL_AMD64_REL32 = 4
IMAGE_REL_I386_DIR32 = 6
IMAGE_REL_I386_REL32 = 20

_DIRECTIVE_RE = re.compile(r"^(\s*)#\s*@popf-asm:\s*(.+?)\s*$")


@dataclass
class AsmFixup:
    offset: int
    kind: str
    target: str
    base: int | None = None
    addend: int = 0


@dataclass
class AsmBuildResult:
    payload: bytes
    fixups: list[AsmFixup] = field(default_factory=list)
    exports: dict[str, int] = field(default_factory=dict)


def find_binutils(bin_dir: str | None = None) -> tuple[str, str]:
    """Locates MinGW-w64 COFF GNU `as` and `objcopy` (custom dir, PATH, Nuitka cache, MSYS2)."""
    candidates: list[Path] = []
    if bin_dir:
        candidates.append(Path(bin_dir))

    # On Linux/macOS, prefer the cross-targeting MinGW-w64 COFF binutils over native ELF `as`.
    if os.name != "nt":
        for prefix in ("x86_64-w64-mingw32-", "i686-w64-mingw32-"):
            a = shutil.which(f"{prefix}as")
            o = shutil.which(f"{prefix}objcopy")
            if a and o:
                return a, o
    else:
        as_path = shutil.which("as")
        oc_path = shutil.which("objcopy")
        if as_path and oc_path:
            return as_path, oc_path

    local_app_data = os.environ.get("LOCALAPPDATA", "")
    nuitka_gcc_root = (
        Path(local_app_data) / "Nuitka" / "Nuitka" / "Cache" / "downloads" / "gcc"
    )
    if nuitka_gcc_root.is_dir():
        for as_exe in sorted(nuitka_gcc_root.rglob("as.exe"), reverse=True):
            candidates.append(as_exe.parent)

    candidates.extend([Path(r"C:\msys64\mingw64\bin"), Path(r"C:\mingw64\bin")])

    for d in candidates:
        a = d / ("as.exe" if os.name == "nt" else "as")
        o = d / ("objcopy.exe" if os.name == "nt" else "objcopy")
        if a.is_file() and o.is_file():
            return str(a), str(o)

    raise FileNotFoundError(
        "MinGW-w64 GNU `as` and `objcopy` not found. Install MinGW-w64/Binutils "
        "(e.g. `binutils-mingw-w64-x86-64` on Debian/Ubuntu) or pass --bin-dir."
    )


def _read_coff_sym_name(raw: bytes, sym_off: int, str_off: int, idx: int) -> str:
    off = sym_off + idx * 18
    first8 = raw[off : off + 8]
    zero, s_off = struct.unpack("<II", first8)
    if zero == 0:
        end = raw.index(b"\x00", str_off + s_off)
        return raw[str_off + s_off : end].decode("latin1")
    return first8.rstrip(b"\x00").decode("latin1")


def assemble_s_file(
    s_path: Path,
    *,
    arch: str = "64",
    defsyms: dict[str, int] | None = None,
    sym_map: dict[str, str] | None = None,
    as_exe: str | None = None,
    objcopy_exe: str | None = None,
) -> AsmBuildResult:
    """Assembles `s_path` via GNU `as` + `objcopy` and extracts payload, fixups, and exports."""
    if not as_exe or not objcopy_exe:
        as_exe, objcopy_exe = find_binutils()

    defsyms = defsyms or {}
    sym_map = sym_map or {}
    flag = "--64" if arch == "64" else "--32"

    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "out.o"
        bin_path = Path(td) / "out.bin"

        cmd = [as_exe, flag]
        for k, v in defsyms.items():
            cmd.extend(["--defsym", f"{k}={v}"])
        cmd.extend(["-o", str(obj_path), str(s_path)])

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"as failed on {s_path.name} ({' '.join(cmd)}):\n{res.stderr or res.stdout}"
            )

        res2 = subprocess.run(
            [
                objcopy_exe,
                "-O",
                "binary",
                "--only-section=.text",
                str(obj_path),
                str(bin_path),
            ],
            capture_output=True,
            text=True,
        )
        if res2.returncode != 0:
            raise RuntimeError(
                f"objcopy failed on {s_path.name}:\n{res2.stderr or res2.stdout}"
            )

        coff = obj_path.read_bytes()
        text_bin = bin_path.read_bytes()

    machine, nsec, _, sym_off, nsym, opt_sz, _ = struct.unpack_from("<HHIIIHH", coff, 0)
    str_off = sym_off + nsym * 18

    # Locate .text section header
    text_hdr = None
    for s_idx in range(nsec):
        sh_off = 20 + opt_sz + s_idx * 40
        s_name = coff[sh_off : sh_off + 8].rstrip(b"\x00")
        if s_name == b".text":
            text_hdr = struct.unpack_from("<8sIIIIIIHHI", coff, sh_off)
            break
    if text_hdr is None:
        raise RuntimeError(f"No .text section in assembled object for {s_path.name}")

    _, _, _, _, raw_ptr, rel_ptr, _, nrel, _, _ = text_hdr

    # Parse symbol table for __popf_end, __popf_base_*, __popf_export_*
    end_off: int | None = None
    bases: dict[str, int] = {}
    exports: dict[str, int] = {}
    i = 0
    while i < nsym:
        off = sym_off + i * 18
        val, secnum, _, _, naux = struct.unpack_from("<IhHBB", coff, off + 8)
        name = _read_coff_sym_name(coff, sym_off, str_off, i)
        if secnum > 0:
            if name == "__popf_end":
                end_off = val
            elif name.startswith("__popf_base_"):
                bases[name[len("__popf_base_") :]] = val
            elif name.startswith("__popf_export_"):
                exports[name[len("__popf_export_") :]] = val
        i += 1 + naux

    payload = text_bin[:end_off] if end_off is not None else text_bin

    # Extract COFF relocations in offset order
    raw_relocs = []
    for r_idx in range(nrel):
        vaddr, sym_idx, rtype = struct.unpack_from("<IIH", coff, rel_ptr + r_idx * 10)
        sym_name = _read_coff_sym_name(coff, sym_off, str_off, sym_idx)
        inline_addend = struct.unpack_from("<i", coff, raw_ptr + vaddr)[0]
        raw_relocs.append((vaddr, rtype, sym_name, inline_addend))
    raw_relocs.sort(key=lambda item: item[0])

    fixups: list[AsmFixup] = []
    for vaddr, rtype, sym_name, addend in raw_relocs:
        if sym_name.startswith("__popf_sym_"):
            short = sym_name[len("__popf_sym_") :]
            target = sym_map.get(short, f"@{short}")
            if rtype in (IMAGE_REL_AMD64_REL32, IMAGE_REL_I386_REL32):
                kind = "rel32"
            else:
                raise RuntimeError(
                    f"{s_path.name}: unexpected COFF reloc type {rtype} on {sym_name}"
                )
            fixups.append(
                AsmFixup(offset=vaddr, kind=kind, target=target, addend=addend)
            )
        elif sym_name.startswith("__popf_delta_"):
            rest = sym_name[len("__popf_delta_") :]
            if "_" not in rest:
                raise RuntimeError(
                    f"{s_path.name}: delta symbol '{sym_name}' must be __popf_delta_<base>_<target>"
                )
            base_name, short = rest.split("_", 1)
            if base_name not in bases:
                raise RuntimeError(
                    f"{s_path.name}: missing __popf_base_{base_name}: label for {sym_name}"
                )
            target = sym_map.get(short, f"@{short}")
            if rtype != IMAGE_REL_I386_DIR32:
                raise RuntimeError(
                    f"{s_path.name}: unexpected COFF reloc type {rtype} on {sym_name}"
                )
            fixups.append(
                AsmFixup(
                    offset=vaddr,
                    kind="delta32",
                    target=target,
                    base=bases[base_name],
                    addend=addend,
                )
            )
        else:
            raise RuntimeError(
                f"{s_path.name}: unresolved external symbol '{sym_name}' at 0x{vaddr:X} "
                f"(prefix with __popf_sym_ or __popf_delta_<base>_)"
            )

    return AsmBuildResult(payload=payload, fixups=fixups, exports=exports)


def _parse_directive(spec_str: str) -> dict[str, str]:
    parts = spec_str.split()
    if not parts:
        raise ValueError("Empty @popf-asm directive")
    cfg: dict[str, str] = {"source": parts[0]}
    for tok in parts[1:]:
        if "=" not in tok:
            raise ValueError(f"Expected key=value in @popf-asm directive, got {tok!r}")
        k, v = tok.split("=", 1)
        cfg[k.strip()] = v.strip()
    return cfg


def _format_generated_block(
    result: AsmBuildResult,
    *,
    indent: str,
    key: str,
    emit_fixups: bool,
    fixups_key: str,
    emit_exports: bool,
    exports_key: str,
) -> list[str]:
    lines: list[str] = []
    lines.append(f'{indent}{key} = """')
    hex_bytes = [f"{b:02X}" for b in result.payload]
    for i in range(0, len(hex_bytes), 16):
        lines.append(f"{indent}  " + " ".join(hex_bytes[i : i + 16]))
    lines.append(f'{indent}"""')

    if emit_fixups:
        if not result.fixups:
            lines.append(f"{indent}{fixups_key} = []")
        else:
            lines.append(f"{indent}{fixups_key} = [")
            for fx in result.fixups:
                fields = [
                    f"offset = 0x{fx.offset:X}",
                    f'kind = "{fx.kind}"',
                    f'target = "{fx.target}"',
                ]
                if fx.base is not None:
                    fields.append(f"base = 0x{fx.base:X}")
                if fx.addend:
                    fields.append(f"addend = {fx.addend}")
                lines.append(f"{indent}  {{ " + ", ".join(fields) + " },")
            lines.append(f"{indent}]")

    if emit_exports and result.exports:
        pairs = ", ".join(f"{k} = 0x{v:X}" for k, v in sorted(result.exports.items()))
        lines.append(f"{indent}{exports_key} = {{ {pairs} }}")

    return lines


def process_popf_file(
    popf_path: Path,
    *,
    update: bool,
    as_exe: str,
    objcopy_exe: str,
) -> tuple[int, list[str]]:
    """
    Processes all `# @popf-asm:` directives in `popf_path`.
    Returns `(directive_count, errors)`.
    """
    orig_text = popf_path.read_text(encoding="utf-8")
    newline = "\r\n" if "\r\n" in orig_text else "\n"
    lines = orig_text.splitlines()
    out_lines: list[str] = []
    errors: list[str] = []
    count = 0
    i = 0

    while i < len(lines):
        m = _DIRECTIVE_RE.match(lines[i])
        if not m:
            out_lines.append(lines[i])
            i += 1
            continue

        count += 1
        indent, spec_str = m.group(1), m.group(2)
        out_lines.append(lines[i])
        i += 1

        if i >= len(lines) or lines[i].strip() != "# BEGIN GENERATED":
            errors.append(f"{popf_path}: missing '# BEGIN GENERATED' after line {i}")
            continue
        out_lines.append(lines[i])
        i += 1

        existing_block: list[str] = []
        while i < len(lines) and lines[i].strip() != "# END GENERATED":
            existing_block.append(lines[i])
            i += 1
        if i >= len(lines):
            errors.append(
                f"{popf_path}: missing '# END GENERATED' for directive '{spec_str}'"
            )
            continue

        cfg = _parse_directive(spec_str)
        src_path = (ROOT / cfg["source"]).resolve()
        if not src_path.is_file():
            errors.append(f"{popf_path}: assembly source not found: {cfg['source']}")
            out_lines.extend(existing_block)
            out_lines.append(lines[i])
            i += 1
            continue

        defsyms: dict[str, int] = {}
        if cfg.get("defsym"):
            for pair in cfg["defsym"].split(","):
                k, v = pair.split("=", 1)
                defsyms[k.strip()] = int(v.strip(), 0)

        sym_map: dict[str, str] = {}
        if cfg.get("map"):
            for pair in cfg["map"].split(","):
                k, v = pair.split(":", 1)
                sym_map[k.strip()] = v.strip()

        res = assemble_s_file(
            src_path,
            arch=cfg.get("arch", "64"),
            defsyms=defsyms,
            sym_map=sym_map,
            as_exe=as_exe,
            objcopy_exe=objcopy_exe,
        )
        gen_block = _format_generated_block(
            res,
            indent=indent,
            key=cfg.get("key", "payload"),
            emit_fixups=cfg.get("fixups", "false").lower() == "true",
            fixups_key=cfg.get("fixups_key", "fixups"),
            emit_exports=cfg.get("exports", "false").lower() == "true",
            exports_key=cfg.get("exports_key", "exports"),
        )

        if existing_block != gen_block:
            if update:
                out_lines.extend(gen_block)
            else:
                try:
                    disp_path = popf_path.relative_to(ROOT)
                except ValueError:
                    disp_path = popf_path
                errors.append(
                    f"{disp_path}: generated block out of sync with {cfg['source']} "
                    f"(run `python scripts/popf_asm.py --update`)"
                )
                out_lines.extend(existing_block)
        else:
            out_lines.extend(existing_block)

        out_lines.append(lines[i])  # # END GENERATED
        i += 1

    if update and count > 0:
        new_text = newline.join(out_lines) + newline
        if new_text != orig_text:
            popf_path.write_text(new_text, encoding="utf-8")

    return count, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Assemble patches/asm/*.s with GNU as+objcopy and update or verify .popf payloads."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--update",
        action="store_true",
        help="Regenerate generated blocks in .popf files",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify .popf payloads match .s sources byte-for-byte",
    )
    parser.add_argument(
        "--bin-dir", default=None, help="Directory containing GNU as and objcopy"
    )
    parser.add_argument("patches_dir", nargs="?", default=str(ROOT / "patches"))
    args = parser.parse_args(argv)

    as_exe, objcopy_exe = find_binutils(args.bin_dir)
    patches_dir = Path(args.patches_dir)
    total_blocks = 0
    all_errors: list[str] = []

    for p in sorted(patches_dir.rglob("*.popf")):
        cnt, errs = process_popf_file(
            p, update=args.update, as_exe=as_exe, objcopy_exe=objcopy_exe
        )
        total_blocks += cnt
        all_errors.extend(errs)

    if all_errors:
        print(
            f"[-] popf_asm FAILED ({len(all_errors)} error(s) across {total_blocks} block(s)):"
        )
        for e in all_errors:
            print(f"    - {e}")
        return 1

    verb = "updated" if args.update else "verified"
    print(
        f"[+] popf_asm {verb}: {total_blocks} assembly block(s) match GNU as + objcopy byte-for-byte."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
