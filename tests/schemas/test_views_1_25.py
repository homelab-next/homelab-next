# SPDX-License-Identifier: Apache-2.0
"""status/views 1.25 (additive): the agent a person may send to a source's readings."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.status.views import ViewsError, load_views

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.24", "1.25")
}
EXAMPLE = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())


def _with_agent(tmp_path, agent) -> Path:
    doc = copy.deepcopy(EXAMPLE)
    doc["words"]["sources"]["metrics-alerts"]["agent"] = agent
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def test_1_25_is_frozen_and_additive(tmp_path):
    assert sc.is_additive(FROZEN["1.24"], FROZEN["1.25"]) == []
    assert sc.is_additive(FROZEN["1.25"], CURRENT) == []
    load_views(_with_agent(tmp_path, "host-health"), None, None)


@pytest.mark.parametrize("agent", ["", "Host Health", "../x", "a" * 65, "host-health\n", 7])
def test_a_wrong_agent_stops_the_hub_and_names_the_key(tmp_path, agent):
    with pytest.raises(ViewsError) as err:
        load_views(_with_agent(tmp_path, agent), None, None)
    assert "agent" in str(err.value)
