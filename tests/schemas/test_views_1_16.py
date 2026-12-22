# SPDX-License-Identifier: Apache-2.0
"""status/views 1.16 (additive): a source's words say what a person does, which runbook helps and
where the event opens in its product."""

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
FROZEN_114 = json.loads((ROOT / "schemas/_frozen/1.14/status/views.schema.json").read_text())
FROZEN_116 = json.loads((ROOT / "schemas/_frozen/1.16/status/views.schema.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())
OPEN = {"service": "case-store", "path": "/alerts?id={id}", "title": "Open it there"}


def _errors(**said):
    doc = copy.deepcopy(DOC)
    doc["words"]["sources"]["some-source"] = {"title": "Some source", **said}
    return sc.errors_for(CURRENT, doc, REG)


def test_1_16_is_frozen_and_additive():
    assert sc.is_additive(FROZEN_114, FROZEN_116) == []
    assert sc.is_additive(FROZEN_116, CURRENT) == []


def test_what_to_do_a_runbook_and_a_link_are_accepted():
    assert _errors(do="Open it and decide.", runbook="RB-12", open=OPEN) == []


def test_a_title_for_an_item_is_accepted():
    assert _errors(items={"some-module/one-check": "Every door is shut"}) == []


@pytest.mark.parametrize(
    "said",
    [
        {"items": {}},
        {"items": {"some-module/one-check": ""}},
        {"items": {"some-module/one-check": {"title": "Every door is shut"}}},
        {"runbook": "see the wiki"},
        {"runbook": "RB-12\n"},
        {"open": {**OPEN, "path": "https://elsewhere.example/"}},
        {"open": {**OPEN, "path": '/x" onclick="y'}},
        {"open": {"service": "case-store", "title": "Open it there"}},
        {"open": {**OPEN, "address": "node-a.example"}},
    ],
)
def test_anything_else_is_refused(said):
    assert _errors(**said)
