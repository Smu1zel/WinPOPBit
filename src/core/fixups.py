"""Symbolic cave-payload fixups shared by the engine and built-in operations."""

from __future__ import annotations

import struct
from typing import Any

from .pe_image import PEImage


def apply_cave_fixups(
    payload: bytearray,
    cave_rva: int,
    fixups: list[dict[str, Any]],
    symbols: dict[str, int],
    img: PEImage,
) -> str | None:
    """
    Applies symbolic relocation fixups (`rel32`, `rva32`, `delta32`) inside a cave payload.
    Returns `None` on success, or an error string on failure.
    """
    for fx in fixups:
        fx_off = int(fx["offset"])
        kind = fx.get("kind", "rel32")
        target_expr = str(fx["target"]).strip()
        addend = int(fx.get("addend", 0))
        if target_expr in symbols:
            target_rva = symbols[target_expr] + addend
        elif target_expr.startswith("$IAT(") and target_expr.endswith(")"):
            iat_sym = target_expr[5:-1]
            dll_sub = None
            if "!" in iat_sym:
                dll_sub, iat_sym = iat_sym.split("!", 1)
            va = img.find_import_iat_va(iat_sym, dll_substr=dll_sub, delay_first=True)
            if va is None:
                return f"Fixup IAT symbol '{iat_sym}' not found."
            target_rva = (va - img.image_base) + addend
        else:
            return f"Unknown fixup target '{target_expr}'"

        if kind == "rel32":
            next_rva = cave_rva + fx_off + 4
            struct.pack_into("<i", payload, fx_off, target_rva - next_rva)
        elif kind == "rva32":
            struct.pack_into("<I", payload, fx_off, target_rva)
        elif kind == "delta32":
            if "base" not in fx:
                return f"delta32 fixup at 0x{fx_off:X} missing required 'base' offset"
            base_rva = cave_rva + int(fx["base"])
            struct.pack_into("<i", payload, fx_off, target_rva - base_rva)
        else:
            return f"Unsupported fixup kind '{kind}'"
    return None
