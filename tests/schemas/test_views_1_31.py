# SPDX-License-Identifier: Apache-2.0
"""status/views 1.31 (additive): the agent runs as a panel of the menu."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

from homelabnext.status.views import PAGE_PANELS, WITHHELD_PANELS, WITHHELD_ROUTES

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.30", "1.31")
}


def test_1_31_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.30"], FROZEN["1.31"]) == []
    assert sc.is_additive(FROZEN["1.31"], CURRENT) == []


def test_the_agent_runs_are_a_withheld_page():
    assert PAGE_PANELS["agent-runs"] == "/agent-runs"
    assert "agent-runs" in WITHHELD_PANELS
    assert "/agent-runs" in WITHHELD_ROUTES
