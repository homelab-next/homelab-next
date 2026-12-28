# SPDX-License-Identifier: Apache-2.0
"""Which destination may hold an export (ADR-0040 decision 6, ADR-0033)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from homelabnext import tlp
from homelabnext.modules import export_ceiling as ec
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("ceiling", "label", "allowed"),
    [
        ("red", "red", True),
        ("amber", "green", True),
        ("amber", "amber", True),
        ("amber", "amber+strict", False),
        ("clear", "green", False),
        ("red", None, True),  # a label that is not known is red
        ("amber+strict", None, False),
        (None, "clear", False),  # a place with no ceiling holds nothing
        ("public", "clear", False),
    ],
)
def test_a_destination_holds_what_is_at_or_below_its_ceiling(ceiling, label, allowed):
    assert (ec.problem(ceiling, label) is None) is allowed


def _entry(path, ceiling):
    return {"path": str(path), "ceiling": ceiling, "why": "test"}


def test_the_ceiling_of_a_path_is_the_lowest_of_the_directories_that_hold_it(tmp_path):
    declared = [_entry(tmp_path / "a", "red"), _entry(tmp_path / "a" / "b", "green")]
    assert ec.ceiling_at(declared, tmp_path / "a" / "x") is tlp.Label.RED
    assert ec.ceiling_at(declared, tmp_path / "a" / "b" / "x") is tlp.Label.GREEN
    assert ec.ceiling_at(declared[::-1], tmp_path / "a" / "b") is tlp.Label.GREEN
    assert ec.ceiling_at(declared, tmp_path / "ab") is None  # a sibling is not beneath it
    assert ec.ceiling_at(declared, tmp_path) is None


def test_a_link_does_not_carry_a_declaration_out_of_its_directory(tmp_path):
    (tmp_path / "kept").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "kept" / "out").symlink_to(tmp_path / "elsewhere")
    declared = [_entry(tmp_path / "kept", "red")]
    assert ec.ceiling_at(declared, tmp_path / "kept" / "out") is None


def test_a_relative_declared_path_declares_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert ec.ceiling_at([_entry(".", "red")], tmp_path / "x") is None


@pytest.mark.parametrize(
    "bad",
    [
        {"path": "exports", "ceiling": "red", "why": "test"},
        {"path": "/srv/exports", "ceiling": "TLP:RED", "why": "test"},
        {"path": "/srv/exports", "why": "test"},
        {"path": "/srv/exports", "ceiling": "red"},
    ],
)
def test_the_site_schema_refuses_a_destination_that_declares_too_little(bad):
    schema = ld._schema("platform", "module_selection.schema.json")
    site = yaml.safe_load((ROOT / "examples/modules/sites/small-lab.yml").read_text())
    site["export_destinations"] = [{"path": "/srv/exports", "ceiling": "red", "why": "test"}]
    assert ld._errors(schema, site) == []
    site["export_destinations"] = [bad]
    assert ld._errors(schema, site)
