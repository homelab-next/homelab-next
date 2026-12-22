# SPDX-License-Identifier: Apache-2.0
"""status/views 1.17 (additive): a source's words say where its things are."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.16", "1.17")
}
DOC = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())


def _errors(place):
    doc = copy.deepcopy(DOC)
    doc["words"]["sources"]["some-source"] = {"title": "Some source", "place": place}
    return sc.errors_for(CURRENT, doc, REG)


def test_1_17_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.16"], FROZEN["1.17"]) == []
    assert sc.is_additive(FROZEN["1.17"], CURRENT) == []


def test_a_place_is_a_short_text():
    assert _errors("on the second store") == []


@pytest.mark.parametrize("place", ["", "x" * 61, "on <b>it</b>", 3])
def test_anything_else_is_refused(place):
    assert _errors(place)
