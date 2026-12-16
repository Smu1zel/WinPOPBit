"""Core WinPOPBit PE manipulation, `.popf` engine, and pattern matching primitives."""

from .engine import (
    PatchStatus,
    PopfResult,
    RuleResult,
    apply_popf_batch_to_file,
    apply_popf_to_image,
    load_all_popf_handlers,
    make_popf_handler,
)
from .ops import OP_REGISTRY, register_op
from .pattern import BytePattern, PatternMatch, PatternSyntaxError, parse_byte_block
from .pe_image import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    MACHINE_AMD64,
    MACHINE_I386,
    PEImage,
    align_up,
    fix_pe_checksum,
    run_pe_patcher,
)
from .popf_loader import (
    PatchRule,
    PopfSpec,
    PopfValidationError,
    discover_popf_files,
    load_popf,
)

__all__ = [
    "BytePattern",
    "IMAGE_SCN_CNT_CODE",
    "IMAGE_SCN_MEM_DISCARDABLE",
    "IMAGE_SCN_MEM_EXECUTE",
    "IMAGE_SCN_MEM_READ",
    "MACHINE_AMD64",
    "MACHINE_I386",
    "OP_REGISTRY",
    "PEImage",
    "PatchRule",
    "PatchStatus",
    "PatternMatch",
    "PatternSyntaxError",
    "PopfResult",
    "PopfSpec",
    "PopfValidationError",
    "RuleResult",
    "align_up",
    "apply_popf_batch_to_file",
    "apply_popf_to_image",
    "discover_popf_files",
    "fix_pe_checksum",
    "load_all_popf_handlers",
    "load_popf",
    "make_popf_handler",
    "parse_byte_block",
    "register_op",
    "run_pe_patcher",
]
