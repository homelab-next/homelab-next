# SPDX-License-Identifier: Apache-2.0
"""status/views 1.33 (additive): the attack tests as a panel of the menu."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

from homelabnext.status.views import PAGE_PANELS, WITHHELD_PANELS, WITHHELD_ROUTES, withheld_route

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.32", "1.33")
}


def test_1_33_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.32"], FROZEN["1.33"]) == []
    assert sc.is_additive(FROZEN["1.33"], CURRENT) == []


def test_the_attack_tests_are_a_withheld_page():
    assert PAGE_PANELS["attack-tests"] == "/attack-tests"
    assert "attack-tests" in WITHHELD_PANELS
    assert "/attack-tests" in WITHHELD_ROUTES
    assert withheld_route("/attack-tests/never")
