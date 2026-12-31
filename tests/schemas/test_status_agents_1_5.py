# SPDX-License-Identifier: Apache-2.0
"""status/agents 1.5 and agent_activity_detail 1.1 (additive): a sender's ``detail`` may be
``doing``, and a detail record may hold that one short line."""

import json
from pathlib import Path

import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)


def _schema(path):
    return json.loads((ROOT / "schemas" / path).read_text())


def test_agents_1_5_is_frozen_and_adds_only_the_third_detail_value():
    current = _schema("_frozen/1.5/status/agents.schema.json")
    assert current["$id"].endswith("/status/agents/1.5")
    assert sc.is_additive(current, _schema("status/agents.schema.json")) == []
    doc = {"agents_version": 1, "store": "a.db", "ingest": {"senders": []}}
    for value in (True, False, "doing", "all"):
        doc["ingest"]["senders"] = [
            {"name": "r", "token": "secret:status/ingest/r", "detail": value}
        ]
        assert (sc.errors_for(current, doc, REG) == []) is (value != "all")


def test_detail_1_1_is_frozen_and_additive():
    current = _schema("status/agent_activity_detail.schema.json")
    assert current["$id"].endswith("/status/agent_activity_detail/1.1")
    assert current == _schema("_frozen/1.1/status/agent_activity_detail.schema.json")
    old = _schema("_frozen/1.0/status/agent_activity_detail.schema.json")
    assert sc.is_additive(old, current) == []
