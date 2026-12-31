# SPDX-License-Identifier: Apache-2.0
"""status/agents 1.6, agent_activity 1.2 and agent.activity 1.4 (all additive): a sender may stay
off the agent pages, an event may name the machine its call is about, and the lab map's layout
may have session cards."""

import json
from pathlib import Path

import pytest
import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)


def _schema(path):
    return json.loads((ROOT / "schemas" / path).read_text())


@pytest.mark.parametrize(
    "name, version, before",
    [
        ("status/agents", "1.6", "1.5"),
        ("status/agent_activity", "1.2", "1.1"),
        ("events/agent.activity", "1.4", "1.3"),
    ],
)
def test_the_new_version_is_frozen_and_additive(name, version, before):
    current = _schema(f"{name}.schema.json")
    assert current["$id"].endswith(f"/{name}/{version}")
    assert current == _schema(f"_frozen/{version}/{name}.schema.json")
    old = _schema(f"_frozen/{before}/{name}.schema.json")
    # the event's one difference: it reads the data as agent_activity 1.2, additive over 1.1
    moved = "$.allOf[1].properties.data.$ref: $ref changed"
    assert [p for p in sc.is_additive(old, current) if not p.startswith(moved)] == []


def test_a_sender_may_stay_off_the_agent_pages():
    doc = {"agents_version": 1, "store": "a.db", "ingest": {"senders": []}}
    for value in (True, False, "no"):
        sender = {"name": "r", "token": "secret:status/ingest/r", "agents_pages": value}
        doc["ingest"]["senders"] = [sender]
        errors = sc.errors_for(_schema("status/agents.schema.json"), doc, REG)
        assert (errors == []) is (value != "no")


@pytest.mark.parametrize(
    "target, fine",
    [("web-01", True), ("two words", False), ("web-01\n", False), ("x" * 64, False)],
)
def test_a_target_is_one_machine_name(target, fine):
    event = {
        "event_id": "e-1",
        "session_id": "s-1",
        "runtime": "claude-code",
        "time": "2026-01-01T00:00:00Z",
        "kind": "tool_start",
        "target": target,
    }
    errors = sc.errors_for(_schema("status/agent_activity.schema.json"), event, REG)
    assert (errors == []) is fine


def test_session_cards_need_agent_cards():
    schema = _schema("status/lab_map.schema.json")
    assert schema["dependentRequired"]["session_cards"] == ["agent_cards"]
