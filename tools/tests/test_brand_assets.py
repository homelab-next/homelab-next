# SPDX-License-Identifier: Apache-2.0
"""The brand generator writes the same bytes on a second run (needs the ``brand`` extra)."""

import hashlib
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("fontTools")
pytest.importorskip("cairosvg")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import brand_assets


def _digests(brand: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(brand.iterdir())}


def test_rerun_is_byte_identical_and_matches_the_tree(tmp_path):
    shutil.copy(ROOT / "docs/brand/brand.yml", tmp_path / "brand.yml")
    assert brand_assets.main(["--brand-dir", str(tmp_path)]) == 0
    first = _digests(tmp_path)
    assert brand_assets.main(["--brand-dir", str(tmp_path)]) == 0
    assert _digests(tmp_path) == first
    # the committed SVGs are what the generator makes now (the PNGs depend on the cairo build)
    committed = _digests(ROOT / "docs" / "brand")
    assert {k: v for k, v in first.items() if k.endswith(".svg")} == {
        k: v for k, v in committed.items() if k.endswith(".svg")
    }


def test_svgs_hold_paths_only():
    for svg in (ROOT / "docs" / "brand").glob("*.svg"):
        text = svg.read_text(encoding="utf-8")
        assert "<text" not in text and "font-family" not in text, svg.name
