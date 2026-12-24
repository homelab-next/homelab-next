# SPDX-License-Identifier: Apache-2.0
"""status/views 1.20 (additive): the What changed page as a panel."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.19", "1.20")
}


def _panels(schema):
    return set(schema["$defs"]["view"]["properties"]["panel"]["enum"])


def test_1_20_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.19"], FROZEN["1.20"]) == []
    assert sc.is_additive(FROZEN["1.20"], CURRENT) == []


def test_changes_is_the_new_panel():
    assert _panels(FROZEN["1.20"]) - _panels(FROZEN["1.19"]) == {"changes"}
