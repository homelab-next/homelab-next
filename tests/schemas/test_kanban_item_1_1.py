# SPDX-License-Identifier: Apache-2.0
"""registers/kanban_item 1.1 (additive): a short name for a small screen, and whose turn it is."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/registers/kanban_item.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/registers/kanban_item.schema.json").read_text())
    for v in ("1.0", "1.1")
}
CARD = {"column": "todo", "title": "Renew the certificate"}


def test_1_1_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.0"], FROZEN["1.1"]) == []
    assert sc.is_additive(FROZEN["1.1"], CURRENT) == []
    new = set(FROZEN["1.1"]["properties"]) - set(FROZEN["1.0"]["properties"])
    assert new == {"short", "waits_on", "waits_for"}


def errors(card):
    return list(jsonschema.Draft202012Validator(CURRENT).iter_errors(card))


def test_a_card_without_the_new_fields_is_still_a_card():
    assert errors(CARD) == []
    assert errors({**CARD, "short": "New certificate", "waits_on": "lab"}) == []


@pytest.mark.parametrize(
    "wrong",
    [
        {"short": "x" * 61},
        {"short": ""},
        {"waits_on": "alex"},
        {"waits_on": None},
        {"waits_on": "other", "waits_for": "x" * 91},
    ],
)
def test_a_wrong_value_is_refused(wrong):
    assert errors({**CARD, **wrong})
