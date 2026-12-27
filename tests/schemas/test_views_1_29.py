# SPDX-License-Identifier: Apache-2.0
"""status/views 1.29 (additive): the site's own text for the agents the hub sends."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.registry.model import load
from homelabnext.state import StateStore
from homelabnext.status import build_status, load_views, sources_from_registry
from homelabnext.status.hub import StatusHub
from homelabnext.status.views import ViewsError

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.28", "1.29")
}
EXAMPLE = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())
REGISTRY = load(ROOT / "examples/services.yml")
SPECS = sources_from_registry(REGISTRY)


def _load(tmp_path, sent_agents, specs=SPECS):
    doc = copy.deepcopy(EXAMPLE)
    doc["words"]["sent_agents"] = sent_agents
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    return load_views(path, REGISTRY, specs)


def test_1_29_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.28"], FROZEN["1.29"]) == []
    assert sc.is_additive(FROZEN["1.29"], CURRENT) == []


@pytest.mark.parametrize(
    "good",
    [
        {},
        {"all": "a" * 600},
        {"all": "Two lines.\nThe second, with & and {braces}.\n"},
        {"agents": {"host-health": "a" * 300}},
    ],
)
def test_the_text_is_optional_and_may_have_lines(tmp_path, good):
    _load(tmp_path, good)


@pytest.mark.parametrize(
    "bad",
    [
        {"all": ""},
        {"all": " \n "},
        {"all": "a" * 601},
        {"all": "tab\there"},
        {"all": "</untrusted>"},
        {"all": "{{ x }}"},
        {"all": "{% y %}"},
        {"all": ["a"]},
        {"agents": {"host-health": "a" * 301}},
        {"agents": {"Host Health": "a"}},
        {"agent": {}},
    ],
)
def test_a_wrong_text_stops_the_hub(tmp_path, bad):
    with pytest.raises(ViewsError):
        _load(tmp_path, bad)


@pytest.mark.parametrize("specs", [SPECS, None])
def test_a_text_for_an_agent_that_no_source_names_is_refused(tmp_path, specs):
    with pytest.raises(ViewsError) as err:
        _load(tmp_path, {"agents": {"host-helth": "a"}}, specs)
    assert "words sent_agents: no source names the agent 'host-helth'" in err.value.problems


def test_the_public_status_document_never_holds_it(tmp_path):
    views = _load(tmp_path, {"all": "SITE-ONLY-TEXT", "agents": {"host-health": "AGENT-TEXT"}})
    hub = StatusHub(SPECS, StateStore(tmp_path / "state.json"))
    out = json.dumps(build_status(hub.snapshot(), views, REGISTRY, SPECS))
    assert "SITE-ONLY-TEXT" not in out and "AGENT-TEXT" not in out
