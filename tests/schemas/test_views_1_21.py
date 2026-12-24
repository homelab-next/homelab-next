# SPDX-License-Identifier: Apache-2.0
"""status/views 1.21 (additive): the pages "What changed" (1.20) and "Approved, not done yet" as panels."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

# 1.20 shipped in one change with 1.21, so only 1.19 is frozen before the live schema
ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.19", "1.21")
}


def _panels(schema):
    return set(schema["$defs"]["view"]["properties"]["panel"]["enum"])


def test_1_21_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.19"], FROZEN["1.21"]) == []
    assert sc.is_additive(FROZEN["1.21"], CURRENT) == []


def test_the_two_new_panels():
    assert _panels(FROZEN["1.21"]) - _panels(FROZEN["1.19"]) == {"changes", "approved"}
