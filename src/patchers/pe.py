"""Backward-compatible re-export of PE checksum helper from src.core.pe_image."""

from ..core.pe_image import fix_pe_checksum

__all__ = ["fix_pe_checksum"]
