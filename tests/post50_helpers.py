"""Synthetic fixtures; generated images are never executed."""

from pathlib import Path
from src.core.popf_loader import load_popf
from tests.test_pe_image import _make_minimal_x64_pe

ROOT = Path(__file__).resolve().parents[1]


def image():
    return _make_minimal_x64_pe()


def spec(name="system/provtool"):
    return load_popf(ROOT / "patches" / (name + ".popf"))
