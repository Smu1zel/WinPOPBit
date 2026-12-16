"""
C99-portable byte-pattern language and matcher for `.popf` files.

Supported pattern tokens (whitespace and `# ...` line comments are ignored):
  - `81`                  Exact hex byte (case-insensitive)
  - `??`                  Wildcard (any single byte)
  - `C8/F8`               Masked byte: `(b & 0xF8) == (0xC8 & 0xF8)`
  - `[C8..CF]`            Inclusive byte range: `0xC8 <= b <= 0xCF`
  - `90*6`, `??*4`        Fixed repetition of a single byte/wildcard/mask/range
  - `..[0..16]`, `..[4]`  Non-greedy bounded gap of `min..max` arbitrary bytes
  - `(A | B | C)`         Ordered alternation of sub-sequences
  - `@name[ ... ]`        Named capture span recorded in `PatternMatch.marks`
  - `$IAT(Func)`          4-byte little-endian x86 IAT VA resolved from PEImage
  - `$IAT(dll!Func)`      Same, filtered by DLL substring
  - `$ASCII("text")`      Literal ASCII byte sequence
  - `$UTF16("text")`      Literal UTF-16LE byte sequence

No PCRE / regex engine is required; the AST and anchor-accelerated backtracking
matcher map 1:1 to ~200 lines of dependency-free C99.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any


class PatternSyntaxError(ValueError):
    """Raised when a `.popf` byte pattern or byte literal has invalid syntax."""


# ----------------------------------------------------------------------
# Pattern AST nodes
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class LiteralNode:
    data: bytes


@dataclass(frozen=True)
class AnyByteNode:
    pass


@dataclass(frozen=True)
class MaskByteNode:
    value: int
    mask: int


@dataclass(frozen=True)
class RangeByteNode:
    lo: int
    hi: int


@dataclass(frozen=True)
class GapNode:
    min_len: int
    max_len: int


@dataclass(frozen=True)
class AltNode:
    branches: tuple[tuple[Any, ...], ...]


@dataclass(frozen=True)
class CaptureNode:
    name: str
    children: tuple[Any, ...]


@dataclass
class PatternMatch:
    start: int
    end: int
    marks: dict[str, tuple[int, int]] = field(default_factory=dict)

    def span(self, name: str | None = None) -> tuple[int, int]:
        if name is None:
            return (self.start, self.end)
        return self.marks[name]


# ----------------------------------------------------------------------
# Tokenizer
# ----------------------------------------------------------------------


def _unescape_string(s: str) -> str:
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "0":
                out.append("\0")
            elif nxt in ("\\", '"'):
                out.append(nxt)
            else:
                out.append("\\" + nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _tokenize(text: str) -> list[tuple[str, str]]:
    """Lexes a pattern string into `(kind, value)` tokens, stripping `#` comments."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        # Skip whitespace
        if ch in " \t\r\n":
            i += 1
            continue
        # Line comments
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Punctuation
        if ch in "()|]":
            tokens.append((ch, ch))
            i += 1
            continue
        # Named capture start: `@name[`
        if ch == "@":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if j == i + 1 or j >= n or text[j] != "[":
                raise PatternSyntaxError(
                    f"Expected '@name[' capture near {text[i : i + 16]!r}"
                )
            tokens.append(("CAP_START", text[i + 1 : j]))
            i = j + 1
            continue
        # Bounded gap: `..[min..max]` or `..[n]`
        if ch == "." and i + 2 < n and text[i : i + 3] == "..[":
            end_br = text.find("]", i + 3)
            if end_br < 0:
                raise PatternSyntaxError(
                    f"Unterminated gap token near {text[i : i + 16]!r}"
                )
            tokens.append(("GAP", text[i + 3 : end_br].strip()))
            i = end_br + 1
            continue
        # Byte range: `[lo..hi]` (optionally followed by `*N`)
        if ch == "[":
            end_br = text.find("]", i + 1)
            if end_br < 0:
                raise PatternSyntaxError(
                    f"Unterminated range token near {text[i : i + 16]!r}"
                )
            tok_val = text[i + 1 : end_br].strip()
            i = end_br + 1
            if i < n and text[i] == "*":
                j = i + 1
                while j < n and text[j].isdigit():
                    j += 1
                if j == i + 1:
                    raise PatternSyntaxError("Expected repeat count after '*'")
                tok_val = f"{tok_val}*{text[i + 1 : j]}"
                i = j
            tokens.append(("RANGE", tok_val))
            continue
        # Symbol / string macro: `$NAME(...)`
        if ch == "$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if j >= n or text[j] != "(":
                raise PatternSyntaxError(
                    f"Expected '$MACRO(...)' near {text[i : i + 16]!r}"
                )
            macro = text[i + 1 : j]
            k = j + 1
            in_str = False
            while k < n:
                c = text[k]
                if in_str:
                    if c == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if c == '"':
                        in_str = False
                else:
                    if c == '"':
                        in_str = True
                    elif c == ")":
                        break
                k += 1
            if k >= n or text[k] != ")":
                raise PatternSyntaxError(
                    f"Unterminated '${macro}(...)' near {text[i : i + 24]!r}"
                )
            tokens.append(("MACRO", f"{macro}:{text[j + 1 : k].strip()}"))
            i = k + 1
            continue
        # Atom: hex byte, wildcard `??`, masked byte `C8/F8`, with optional `*N` repeat
        j = i
        while j < n and text[j] not in " \t\r\n#()|[]":
            j += 1
        atom = text[i:j]
        tokens.append(("ATOM", atom))
        i = j

    return tokens


def _parse_hex_byte(s: str) -> int:
    if len(s) != 2:
        raise PatternSyntaxError(f"Expected 2-digit hex byte, got {s!r}")
    try:
        return int(s, 16)
    except ValueError as e:
        raise PatternSyntaxError(f"Invalid hex byte {s!r}") from e


def _parse_single_atom(atom: str) -> tuple[Any, int]:
    """Parses `XX`, `??`, `val/mask`, optionally suffixed with `*N`."""
    repeat = 1
    if "*" in atom:
        base, rep_str = atom.rsplit("*", 1)
        if not rep_str.isdigit():
            raise PatternSyntaxError(f"Invalid repeat count in {atom!r}")
        repeat = int(rep_str)
        if repeat < 0 or repeat > 65535:
            raise PatternSyntaxError(f"Repeat count out of range in {atom!r}")
        atom = base

    if atom == "??":
        return AnyByteNode(), repeat
    if "/" in atom:
        v_str, m_str = atom.split("/", 1)
        val = _parse_hex_byte(v_str)
        mask = _parse_hex_byte(m_str)
        return MaskByteNode(val & mask, mask), repeat
    b = _parse_hex_byte(atom)
    return LiteralNode(bytes([b])), repeat


def _parse_range_token(val: str) -> tuple[RangeByteNode, int]:
    repeat = 1
    if "*" in val:
        val, rep_str = val.rsplit("*", 1)
        repeat = int(rep_str)
    if ".." not in val:
        raise PatternSyntaxError(f"Expected '[lo..hi]' range, got [{val}]")
    lo_s, hi_s = val.split("..", 1)
    lo = _parse_hex_byte(lo_s.strip())
    hi = _parse_hex_byte(hi_s.strip())
    if lo > hi:
        raise PatternSyntaxError(f"Inverted byte range [{lo:02X}..{hi:02X}]")
    return RangeByteNode(lo, hi), repeat


def _parse_gap_token(val: str) -> GapNode:
    if ".." in val:
        lo_s, hi_s = val.split("..", 1)
        lo, hi = int(lo_s.strip()), int(hi_s.strip())
    else:
        lo = hi = int(val.strip())
    if lo < 0 or hi < lo or hi > 4096:
        raise PatternSyntaxError(f"Invalid gap bounds ..[{val}]")
    return GapNode(lo, hi)


def _resolve_macro(macro_spec: str, resolver: Any | None) -> bytes:
    name, arg = macro_spec.split(":", 1)
    upper = name.upper()
    if upper in ("ASCII", "UTF16"):
        if len(arg) < 2 or arg[0] != '"' or arg[-1] != '"':
            raise PatternSyntaxError(f"${upper}(...) requires a double-quoted string")
        text = _unescape_string(arg[1:-1])
        return text.encode("ascii") if upper == "ASCII" else text.encode("utf-16le")
    if upper == "IAT":
        if resolver is None:
            raise PatternSyntaxError(
                f"Pattern uses $IAT({arg}) but no PEImage resolver was supplied"
            )
        dll_sub = None
        fn = arg.strip().strip('"')
        if "!" in fn:
            dll_sub, fn = fn.split("!", 1)
        va = resolver.find_import_iat_va(fn, dll_substr=dll_sub)
        if va is None:
            raise LookupError(f"Imported symbol '{arg}' not found in PE IAT")
        return struct.pack("<I", va)
    raise PatternSyntaxError(f"Unknown pattern macro ${name}(...)")


def _coalesce_nodes(nodes: list[Any]) -> tuple[Any, ...]:
    """Merges adjacent `LiteralNode`s so anchor scanning gets maximal literal runs."""
    out: list[Any] = []
    for node in nodes:
        if isinstance(node, LiteralNode):
            if not node.data:
                continue
            if out and isinstance(out[-1], LiteralNode):
                out[-1] = LiteralNode(out[-1].data + node.data)
            else:
                out.append(node)
        else:
            out.append(node)
    return tuple(out)


def _parse_seq(
    tokens: list[tuple[str, str]],
    pos: int,
    stop_kinds: tuple[str, ...],
    resolver: Any | None,
) -> tuple[tuple[Any, ...], int]:
    nodes: list[Any] = []
    n = len(tokens)
    while pos < n:
        kind, val = tokens[pos]
        if kind in stop_kinds:
            break
        if kind == "ATOM":
            node, rep = _parse_single_atom(val)
            if isinstance(node, LiteralNode):
                if rep:
                    nodes.append(LiteralNode(node.data * rep))
            else:
                for _ in range(rep):
                    nodes.append(node)
            pos += 1
        elif kind == "RANGE":
            node, rep = _parse_range_token(val)
            for _ in range(rep):
                nodes.append(node)
            pos += 1
        elif kind == "GAP":
            nodes.append(_parse_gap_token(val))
            pos += 1
        elif kind == "MACRO":
            nodes.append(LiteralNode(_resolve_macro(val, resolver)))
            pos += 1
        elif kind == "CAP_START":
            inner, pos = _parse_seq(tokens, pos + 1, ("]",), resolver)
            if pos >= n or tokens[pos][0] != "]":
                raise PatternSyntaxError(f"Unterminated '@{val}[...]' capture")
            nodes.append(CaptureNode(val, inner))
            pos += 1
        elif kind == "(":
            branches: list[tuple[Any, ...]] = []
            pos += 1
            while True:
                branch, pos = _parse_seq(tokens, pos, ("|", ")"), resolver)
                branches.append(branch)
                if pos >= n:
                    raise PatternSyntaxError("Unterminated '(...)' alternation group")
                if tokens[pos][0] == "|":
                    pos += 1
                    continue
                pos += 1  # consume ')'
                break
            nodes.append(AltNode(tuple(branches)))
        else:
            raise PatternSyntaxError(f"Unexpected token {val!r}")
    return _coalesce_nodes(nodes), pos


# ----------------------------------------------------------------------
# Byte literal helper (for `write`, `stub`, `payload` blocks)
# ----------------------------------------------------------------------


def parse_byte_block(text: str, *, resolver: Any | None = None) -> bytes:
    """
    Parses a comment-annotated hex/ASCII byte block (e.g. `write`, `stub`, `payload`).
    Allows exact hex bytes, `XX*N` repeats, `$ASCII("...")`, `$UTF16("...")`, and `#` comments.
    """
    tokens = _tokenize(text)
    out = bytearray()
    for kind, val in tokens:
        if kind == "ATOM":
            node, rep = _parse_single_atom(val)
            if not isinstance(node, LiteralNode):
                raise PatternSyntaxError(
                    f"Non-concrete token {val!r} is not allowed in a byte block"
                )
            out.extend(node.data * rep)
        elif kind == "MACRO":
            out.extend(_resolve_macro(val, resolver))
        else:
            raise PatternSyntaxError(f"Unexpected token {val!r} in concrete byte block")
    return bytes(out)


# ----------------------------------------------------------------------
# Compiled BytePattern & Anchor-Accelerated Matcher
# ----------------------------------------------------------------------


def _node_possible_lengths(node: Any) -> set[int] | None:
    """Returns exact finite set of byte lengths a node can match, or None if large."""
    if isinstance(node, LiteralNode):
        return {len(node.data)}
    if isinstance(node, (AnyByteNode, MaskByteNode, RangeByteNode)):
        return {1}
    if isinstance(node, GapNode):
        if node.max_len - node.min_len > 16:
            return None
        return set(range(node.min_len, node.max_len + 1))
    if isinstance(node, CaptureNode):
        return _seq_possible_lengths(node.children)
    if isinstance(node, AltNode):
        lengths: set[int] = set()
        for br in node.branches:
            bl = _seq_possible_lengths(br)
            if bl is None:
                return None
            lengths |= bl
        return lengths
    return None


def _seq_possible_lengths(nodes: tuple[Any, ...]) -> set[int] | None:
    totals = {0}
    for node in nodes:
        nl = _node_possible_lengths(node)
        if nl is None:
            return None
        totals = {a + b for a in totals for b in nl}
        if len(totals) > 32:
            return None
    return totals


def _node_min_max_len(node: Any) -> tuple[int, int]:
    """Returns `(min_bytes, max_bytes)` a node can consume."""
    if isinstance(node, LiteralNode):
        n = len(node.data)
        return (n, n)
    if isinstance(node, (AnyByteNode, MaskByteNode, RangeByteNode)):
        return (1, 1)
    if isinstance(node, GapNode):
        return (node.min_len, node.max_len)
    if isinstance(node, CaptureNode):
        return _seq_min_max_len(node.children)
    if isinstance(node, AltNode):
        mins = []
        maxs = []
        for br in node.branches:
            lo, hi = _seq_min_max_len(br)
            mins.append(lo)
            maxs.append(hi)
        return (min(mins), max(maxs))
    return (0, 0)


def _seq_min_max_len(nodes: tuple[Any, ...]) -> tuple[int, int]:
    lo = hi = 0
    for node in nodes:
        nlo, nhi = _node_min_max_len(node)
        lo += nlo
        hi += nhi
    return (lo, hi)


def _find_best_anchor(nodes: tuple[Any, ...]) -> tuple[bytes, int, int] | None:
    """
    Finds the longest mandatory literal anywhere in the top-level pattern
    (outside alternations), along with its `(min_off, max_off)` distance from
    the match start. Using C-speed `bytes.find` on that anchor accelerates
    scanning multi-megabyte kernels by ~100-500x even when the pattern starts
    with an alternation or bounded gap.
    """
    best_lit = b""
    best_min = 0
    best_max = 0
    cur_min = 0
    cur_max = 0

    def walk(seq: tuple[Any, ...]) -> None:
        nonlocal best_lit, best_min, best_max, cur_min, cur_max
        for node in seq:
            if isinstance(node, LiteralNode):
                n = len(node.data)
                # Prefer longer literal; break ties by smaller window (max - min)
                if n > len(best_lit) or (
                    n == len(best_lit)
                    and n > 0
                    and (cur_max - cur_min) < (best_max - best_min)
                ):
                    best_lit = node.data
                    best_min = cur_min
                    best_max = cur_max
                cur_min += n
                cur_max += n
            elif isinstance(node, CaptureNode):
                walk(node.children)
            else:
                nlo, nhi = _node_min_max_len(node)
                cur_min += nlo
                cur_max += nhi

    walk(nodes)
    return (best_lit, best_min, best_max) if best_lit else None


class BytePattern:
    """Compiled C99-portable byte pattern."""

    def __init__(self, nodes: tuple[Any, ...], source: str = ""):
        self.nodes = nodes
        self.source = source
        self._anchor = _find_best_anchor(nodes)

    @classmethod
    def compile(cls, text: str, *, resolver: Any | None = None) -> BytePattern:
        tokens = _tokenize(text)
        nodes, pos = _parse_seq(tokens, 0, (), resolver)
        if pos != len(tokens):
            raise PatternSyntaxError(
                f"Trailing unexpected token {tokens[pos][1]!r} in pattern"
            )
        if not nodes:
            raise PatternSyntaxError("Pattern cannot be empty")
        return cls(nodes, source=text)

    def match_at(
        self, buf: bytes | bytearray, pos: int, end_limit: int | None = None
    ) -> PatternMatch | None:
        """Attempts to match this pattern starting exactly at `pos`."""
        limit = len(buf) if end_limit is None else min(end_limit, len(buf))
        marks: dict[str, tuple[int, int]] = {}
        end = self._match_seq(buf, limit, self.nodes, 0, pos, marks)
        if end is None:
            return None
        return PatternMatch(start=pos, end=end, marks=marks)

    def _match_seq(
        self,
        buf: bytes | bytearray,
        limit: int,
        nodes: tuple[Any, ...],
        idx: int,
        pos: int,
        marks: dict[str, tuple[int, int]],
    ) -> int | None:
        n_nodes = len(nodes)
        while idx < n_nodes:
            node = nodes[idx]
            if isinstance(node, LiteralNode):
                lit = node.data
                end = pos + len(lit)
                if end > limit or buf[pos:end] != lit:
                    return None
                pos = end
                idx += 1
            elif isinstance(node, AnyByteNode):
                if pos >= limit:
                    return None
                pos += 1
                idx += 1
            elif isinstance(node, MaskByteNode):
                if pos >= limit or (buf[pos] & node.mask) != node.value:
                    return None
                pos += 1
                idx += 1
            elif isinstance(node, RangeByteNode):
                if pos >= limit:
                    return None
                b = buf[pos]
                if b < node.lo or b > node.hi:
                    return None
                pos += 1
                idx += 1
            elif isinstance(node, GapNode):
                max_end = min(limit, pos + node.max_len)
                # Non-greedy: try shortest gap first
                for skip in range(node.min_len, max_end - pos + 1):
                    saved = dict(marks)
                    res = self._match_seq(buf, limit, nodes, idx + 1, pos + skip, marks)
                    if res is not None:
                        return res
                    marks.clear()
                    marks.update(saved)
                return None
            elif isinstance(node, AltNode):
                for branch in node.branches:
                    saved = dict(marks)
                    combined = branch + nodes[idx + 1 :]
                    res = self._match_seq(buf, limit, combined, 0, pos, marks)
                    if res is not None:
                        return res
                    marks.clear()
                    marks.update(saved)
                return None
            elif isinstance(node, CaptureNode):
                cap_start = pos
                # Match capture children followed by remaining sequence so gaps/alts
                # inside the capture can backtrack properly if tail fails.
                tail = nodes[idx + 1 :]
                res = self._match_capture(
                    buf, limit, node.name, node.children, tail, cap_start, marks
                )
                return res
            else:
                raise RuntimeError(f"Unknown AST node: {node!r}")
        return pos

    def _match_capture(
        self,
        buf: bytes | bytearray,
        limit: int,
        cap_name: str,
        children: tuple[Any, ...],
        tail: tuple[Any, ...],
        start_pos: int,
        marks: dict[str, tuple[int, int]],
    ) -> int | None:
        # Fast path: no variable-length backtracking needed inside capture
        if not any(isinstance(c, (GapNode, AltNode)) for c in children):
            cap_end = self._match_seq(buf, limit, children, 0, start_pos, marks)
            if cap_end is None:
                return None
            marks[cap_name] = (start_pos, cap_end)
            return self._match_seq(buf, limit, tail, 0, cap_end, marks)

        # General path: enumerate capture end candidates via continuation
        for cap_end, sub_marks in self._iter_seq_matches(
            buf, limit, children, 0, start_pos, dict(marks)
        ):
            trial = dict(sub_marks)
            trial[cap_name] = (start_pos, cap_end)
            res = self._match_seq(buf, limit, tail, 0, cap_end, trial)
            if res is not None:
                marks.clear()
                marks.update(trial)
                return res
        return None

    def _iter_seq_matches(
        self,
        buf: bytes | bytearray,
        limit: int,
        nodes: tuple[Any, ...],
        idx: int,
        pos: int,
        marks: dict[str, tuple[int, int]],
    ):
        if idx == len(nodes):
            yield pos, marks
            return
        node = nodes[idx]
        if isinstance(node, LiteralNode):
            end = pos + len(node.data)
            if end <= limit and buf[pos:end] == node.data:
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, end, marks
                )
        elif isinstance(node, AnyByteNode):
            if pos < limit:
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, pos + 1, marks
                )
        elif isinstance(node, MaskByteNode):
            if pos < limit and (buf[pos] & node.mask) == node.value:
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, pos + 1, marks
                )
        elif isinstance(node, RangeByteNode):
            if pos < limit and node.lo <= buf[pos] <= node.hi:
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, pos + 1, marks
                )
        elif isinstance(node, GapNode):
            max_end = min(limit, pos + node.max_len)
            for skip in range(node.min_len, max_end - pos + 1):
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, pos + skip, dict(marks)
                )
        elif isinstance(node, AltNode):
            for branch in node.branches:
                combined = branch + nodes[idx + 1 :]
                yield from self._iter_seq_matches(
                    buf, limit, combined, 0, pos, dict(marks)
                )
        elif isinstance(node, CaptureNode):
            for cap_end, sub_marks in self._iter_seq_matches(
                buf, limit, node.children, 0, pos, dict(marks)
            ):
                sub_marks[node.name] = (pos, cap_end)
                yield from self._iter_seq_matches(
                    buf, limit, nodes, idx + 1, cap_end, sub_marks
                )

    def finditer(
        self,
        buf: bytes | bytearray,
        start: int = 0,
        end: int | None = None,
    ):
        """Yields non-overlapping `PatternMatch` instances across `buf[start:end]`."""
        limit = len(buf) if end is None else min(end, len(buf))
        if self._anchor is not None:
            anchor_bytes, min_off, max_off = self._anchor
            if min_off == max_off:
                search_pos = start + min_off
                while search_pos <= limit - len(anchor_bytes):
                    hit = buf.find(anchor_bytes, search_pos, limit)
                    if hit < 0:
                        break
                    cand_start = hit - min_off
                    if cand_start >= start:
                        m = self.match_at(buf, cand_start, limit)
                        if m is not None:
                            yield m
                            next_start = max(m.end, cand_start + 1)
                            search_pos = next_start + min_off
                            continue
                    search_pos = hit + 1
            else:
                # Bounded-offset mandatory anchor: find anchor via C-speed `find`,
                # then test candidate starts in `[hit - max_off .. hit - min_off]`.
                min_allowed_start = start
                search_pos = start + min_off
                while search_pos <= limit - len(anchor_bytes):
                    hit = buf.find(anchor_bytes, search_pos, limit)
                    if hit < 0:
                        break
                    lo_cand = max(min_allowed_start, hit - max_off)
                    hi_cand = hit - min_off
                    matched = None
                    for cand_start in range(lo_cand, hi_cand + 1):
                        m = self.match_at(buf, cand_start, limit)
                        if m is not None:
                            matched = m
                            break
                    if matched is not None:
                        yield matched
                        min_allowed_start = max(matched.end, matched.start + 1)
                        search_pos = max(hit + 1, min_allowed_start + min_off)
                    else:
                        search_pos = hit + 1
        else:
            pos = start
            while pos < limit:
                m = self.match_at(buf, pos, limit)
                if m is not None:
                    yield m
                    pos = max(m.end, pos + 1)
                else:
                    pos += 1

    def search(
        self,
        buf: bytes | bytearray,
        start: int = 0,
        end: int | None = None,
    ) -> PatternMatch | None:
        for m in self.finditer(buf, start, end):
            return m
        return None

    def derive_patched(
        self,
        writes: dict[str, bytes] | None = None,
        nops: set[str] | None = None,
    ) -> BytePattern | None:
        """
        Synthesizes an 'already patched' pattern by replacing captured `@name[...]`
        subtrees with their written bytes or same-length `0x90` NOP runs.
        Returns None if any target capture has unbounded length for `nop`.
        """
        writes = writes or {}
        nops = nops or set()
        if not writes and not nops:
            return None

        changed = False
        failed = False

        def transform(seq: tuple[Any, ...]) -> tuple[Any, ...]:
            nonlocal changed, failed
            out: list[Any] = []
            for node in seq:
                if isinstance(node, CaptureNode):
                    if node.name in writes:
                        changed = True
                        out.append(
                            CaptureNode(node.name, (LiteralNode(writes[node.name]),))
                        )
                    elif node.name in nops:
                        lens = _seq_possible_lengths(node.children)
                        if not lens:
                            failed = True
                            return ()
                        changed = True
                        if len(lens) == 1:
                            n_len = next(iter(lens))
                            out.append(
                                CaptureNode(node.name, (LiteralNode(b"\x90" * n_len),))
                            )
                        else:
                            branches = tuple(
                                (LiteralNode(b"\x90" * ln),)
                                for ln in sorted(lens, reverse=True)
                            )
                            out.append(CaptureNode(node.name, (AltNode(branches),)))
                    else:
                        out.append(CaptureNode(node.name, transform(node.children)))
                elif isinstance(node, AltNode):
                    out.append(AltNode(tuple(transform(br) for br in node.branches)))
                else:
                    out.append(node)
            return _coalesce_nodes(out)

        new_nodes = transform(self.nodes)
        if failed or not changed:
            return None
        return BytePattern(new_nodes, source=f"<derived-patched:{self.source[:40]}>")
