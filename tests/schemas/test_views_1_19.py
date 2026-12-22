# SPDX-License-Identifier: Apache-2.0
"""status/views 1.19 (additive): the daily brief page as a panel."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.17", "1.19")
}


def _panels(schema):
    return set(schema["$defs"]["view"]["properties"]["panel"]["enum"])


def test_1_19_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.17"], FROZEN["1.19"]) == []
    assert sc.is_additive(FROZEN["1.19"], CURRENT) == []


def test_brief_is_the_new_panel():
    assert _panels(FROZEN["1.19"]) - _panels(FROZEN["1.17"]) == {"brief"}
