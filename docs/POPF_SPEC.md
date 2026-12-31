# WinPOPBit `.popf` (v1) & `.profile` (v1) Specification

WinPOPBit separates **what** to patch (`.popf` patch specifications + GNU `.s`
assembly sources) and **how to assemble an ISO** (`.profile` device-tree build
profiles) from the patcher engine itself. Both formats are designed so that:

1. Any patcher — including a standalone **C99** implementation for Windows PE —
   can parse and execute `.popf` files with zero external dependencies beyond a
   ~300-line TOML-subset parser and a linear byte-pattern matcher.
2. Every patch preserves rich reverse-engineering documentation (`title`,
   `summary`, `why`, `applies`, `caveats`, and inline comments in byte patterns
   and `.s` files).
3. Every injected machine-code cave is compiled from readable `.s` assembly via
   GNU `as` + `objcopy` and verified byte-for-byte in CI (`scripts/popf_asm.py --check`).

---

## 1. `.popf` v1 Format (C99-Portable TOML Subset)

`.popf` files live under `patches/<component>/<name>.popf` and use a strict
subset of TOML 1.0 enforced by `scripts/popf_lint.py`:

- **Allowed scalar types:** strings (single-line and `"""..."""` multi-line),
  booleans (`true`/`false`), and integers (decimal or `0x` hex).
- **Forbidden:** floating-point numbers, TOML date/time literals, and nesting
  deeper than 6 containers.

### Top-Level Header

```toml
popf_version      = 1                         # Required (must be 1)
id                = "ntoskrnl.sse42"          # Required, globally unique
legacy_name       = "kernel_sse42"            # Optional CLI alias
title             = "Short human title"       # Required
summary           = "One-line description"    # Required
group             = "Windows 11 (SSE4.2)"     # Menu / docs grouping
arch              = "x64"                     # "any" | "x86" | "x64"
targets           = ["Windows/System32/ntoskrnl.exe"]
require_any_match = false                     # Fail if 0 rules match (optional)
allow_skip        = false                     # Treat 0 matches as skip (optional)
strict_checksum   = true                      # Fail if PE CheckSum update fails
requires_engine   = ["call_caves_v1", "bounded_exec_caves_v1"] # Optional capability gate
```

### Patch Rules (`[patch.<rule_name>]`)

Every rule MUST provide `title` and `why`, plus at least one locator (`find`,
`[[patch.<name>.variant]]`, `anchor`, `op`, or `include_popf`).

| Key | Purpose |
| --- | --- |
| `title`, `why` | **Mandatory** human-readable reverse-engineering documentation |
| `applies`, `caveats`, `credits`, `source` | Optional provenance & assembly source references |
| `option`, `option_aliases`, `enabled`, `required` | Toggle via CLI `-O option=true` or `.profile` `[apply.options]` |
| `arch` | Override top-level arch (`any` / `x86` / `x64`) |
| `section` | Restrict search to a named PE section (e.g. `".text"`, `".rdata"`) |
| `require_bytes`, `forbid_bytes` | Fast byte-presence pre-filters (hex string or list) |
| `match` | `"unique"` (default, refuses ambiguous hits), `"first"`, or `"all"` |
| `find`, `verify_patched` | Byte-pattern match and optional explicit idempotency pattern |
| `variant`, `variant_mode` | Ordered `[[patch.<name>.variant]]` fallbacks (`"first"` or `"all"`) |
| `exclude_before`, `exclude_after`, `exclude_window`, `require_after` | Negative / positive context guards around matches or marks |
| `follow_rel32` | Follow a 4-byte relative branch mark into a cold block before patching |
| `anchor` | PE-structural anchor: `entrypoint`, `export` (with optional `require_export`/`forbid_export`), `string_xref` (`func_entry`/`func_body` + `caller_has`/`caller_not_has`), or `bytes_anchor` (`lookback` nearest-before) |
| `write`, `nop`, `bit_and`, `bit_or`, `strip_reloc`, `stub` | Concrete byte mutations applied to captured `@mark[...]` spans or anchors |
| `cave`, `detour` | Executable code-cave allocation, symbolic fixups (`rel32`, `rva32`, `delta32`), and `E9` or opt-in `E8` detour installation |
| `op`, `params` | Built-in algorithmic engine operation (e.g. `clear_table_bit63`, `setupplatform_bcd_hook`) |
| `include_popf` | Compose another `.popf` file relative to the current file |

---

## 2. Byte-Pattern DSL Grammar

Patterns are whitespace-separated tokens; `#` starts a comment to end-of-line:

| Token | Meaning |
| --- | --- |
| `0F 84` | Exact literal hex bytes |
| `??` | Any single byte |
| `48/F8` | Masked byte: `(byte & 0xF8) == (0x48 & 0xF8)` |
| `[C0..FF]` | Inclusive single-byte range (`0xC0 <= byte <= 0xFF`) |
| `??*4`, `90*13` | Fixed repeat count `N` |
| `..[0..24]` | Bounded arbitrary gap (`min` to `max` bytes inclusive) |
| `( 74 06 \| 74 0B )` | Alternation (`|` separated branches; empty branch `( 48 \| )` = optional) |
| `@name[ ... ]` | Named capture span referenced by `write.<name>`, `nop`, `strip_reloc`, `detour`, `follow_rel32`, or fixups |
| `$IAT(dll!Func)` | Resolves to the 4-byte little-endian IAT VA of an imported function (x86) |
| `$ASCII("text")` / `$UTF16("text")` | Encodes a string literal into raw ASCII or UTF-16LE bytes |

### Auto-Idempotency

When `verify_patched` is omitted on a `find` rule with `write` or `nop`, the
engine automatically derives the post-patch pattern by substituting each
captured `@mark[...]` span with its replacement bytes or `90*len`. Re-running
any patcher on an already-patched binary reports `ALREADY_PATCHED` without
modifying bytes.

---

## 3. GNU `as` + `objcopy` Assembly Caves

Code caves are authored in `patches/asm/*.s` using `.intel_syntax noprefix`
and embedded into `.popf` via directive comments:

```toml
# @popf-asm: patches/asm/early_bugcheck_kernel_x64.s arch=64 key=payload fixups=true map=mapped:$FOLLOW_REL32(@mapped),notsup:$FOLLOW_REL32(@notsup),fallthrough:return_rva
# BEGIN GENERATED
...
# END GENERATED
```

Assembly label conventions recognized by `scripts/popf_asm.py`:

- `__popf_end:` — marks the exact end of the payload (strips section padding).
- `__popf_sym_<name>` — external symbol emitting a `rel32` fixup (default target `@<name>`, or remapped via `map=`).
- `__popf_base_<base>:` + `__popf_delta_<base>_<name>` — position-independent x86 `delta32` fixup (`target_rva - (cave_rva + base)`).
- `__popf_export_<name>:` — exports an internal byte offset for multi-entry wrappers.

Workflow:

```bash
python scripts/popf_asm.py --update   # Re-assemble .s files and refresh .popf blocks
python scripts/popf_asm.py --check    # CI gate: fails on any byte or fixup mismatch
```

### CALL caves and bounded allocation

An optional top-level `requires_engine` string array names required engine
capabilities. The loader rejects unsupported capabilities before execution.
Older loaders reject this new header key. Specs using the following extensions
must ship with the corresponding loader, engine and PE-image implementation.

`detour.kind = "jmp"` is the existing default. `kind = "call"` requires
`call_caves_v1`, a five-byte `@hook` span, `len = 5`, a nonempty `cave.magic`,
and an explicit `verify_patched` pattern. It installs an `E8 rel32` call;
the payload is responsible for its ABI, ordinary return and any original
callee semantics. The engine does not infer stack or instruction boundaries.
The experimental CPU-vendor payloads are leaf routines replacing reviewed
five-byte calls or immediate loads.

CALL rules may include `write.<mark>` companion replacements in the same
matched context. Every mark must exist, have exactly the replacement length,
and be disjoint from the hook and all other companion spans. These checks
run before the rule writes bytes. Include every companion replacement in
`verify_patched` so idempotency validates the complete context.

Every CALL-cave fixup target must be pinned by an entry in
`cave.expected_targets = [{ target = "$FOLLOW_REL32(@original)", rva = 0x1234 }]`.
Its target names must exactly cover the fixup targets. Initial installation
checks the resolved original targets; idempotency checks the actual installed
fixup destinations, payload bytes, marker, unique call site and executable
mapping. A damaged or missing marker does not fall back to accepting an
unverified CALL destination.

With `bounded_exec_caves_v1`, `alloc = "find_exec_cave"` accepts:

```toml
required_characteristics = 0x68000020 # CODE | EXECUTE | READ | NOT_PAGED
forbidden_characteristics = 0x80000000 # WRITE
excluded_sections = ["INITKDBG", "KVASCODE", "RETPOL", "TRACESUP"]
```

The allocator still excludes discardable sections, uses aligned verified
padding after the existing VirtualSize, and refuses if no suitable space
exists. This mode does not append a section. Updating VirtualSize also updates
the in-memory section object, so subsequent caves cannot reuse the first
payload's space. Existing specs without these filters retain their defaults.

---

## 4. Device-Tree `.profile` v1 Format (`profiles/*.profile`)

Build profiles replace the legacy `badblobs*.xml` format and support single or
multiple inheritance via `extends`:

```toml
profile_version = 1
id              = "win11_sse42"
title           = "Windows 11 24H2+ - SSE4.2 bypass"
notes           = "Needs 23H2 WindowsCodecs.dll + msxml6.dll in blobs\\."
order           = 10
extends         = "_base_win11.profile"

[[apply]]
id      = "ntoskrnl"              # Same id as parent merges/overrides in-place
patch   = "ntoskrnl.sse42"
targets = ["Windows/System32/ntoskrnl.exe"]
scope   = "wim"                   # "wim" | "iso" | "both"
[apply.options]
patch_cpuid = true

[[replace]]
id      = "wincodecs"
file    = "WindowsCodecs.dll"
target  = "Windows/System32/WindowsCodecs.dll"

[[registry]]
id          = "disable_refs"
hive        = "SYSTEM"
controlsets = ["ControlSet001", "ControlSet002"]
keys        = ["Services\\ReFS", "Services\\ReFSv1"]
set_dword   = { Start = 4 }
delete      = ["BootFlags", "Group"]

[bcd]
commands = [
  "/set {bootloadersettings} nointegritychecks Yes",
  "/set {default} bootmenupolicy legacy",
]
```

Multiple `[[apply]]` entries targeting the same binary (or hardlinked inode) are
automatically batched into a single PE read, patch, write, and CheckSum pass.
