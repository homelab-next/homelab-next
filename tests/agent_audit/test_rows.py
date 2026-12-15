# SPDX-License-Identifier: Apache-2.0
"""The flat row of one agent audit event (synthetic events only)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import pytest

from homelabnext.agent_audit.rows import RAW_MAX, canonical_json, row_from_event

NOW = datetime(2026, 12, 1, 8, 30, tzinfo=UTC)


def event(**more) -> dict:
    ev = {
        "schema_version": 1,
        "event_id": "ev-0001",
        "session_id": "sess-1",
        "correlation_id": "corr-1",
        "timestamp_utc": "2026-12-01T07:15:30.250000+00:00",
        "host_id": "host-a.example.test",
        "source": {"tier": "A", "app": "claude", "adapter": "hook"},
        "actor": {"type": "agent", "id": "agent-1", "role": "builder"},
        "action": {"type": "tool_call", "outcome": "success", "reason": ""},
        "model": {"id": "model-x", "provider": "provider-y"},
        "tool": {"name": "Bash", "qualified": "Bash", "command": "ls -la"},
        "mcp": {"server_id": "srv-1"},
        "tool_policy": {
            "rule_id": "rule-9",
            "action": "allow",
            "mode": "enforce",
            "blocked": False,
        },
    }
    ev.update(more)
    return ev


def test_the_row_holds_the_flat_columns_the_tag_and_the_event():
    row = row_from_event(event(), "amber", now=NOW)
    assert row == {
        "uid": "ev-0001",
        "time": "2026-12-01T07:15:30.250000Z",
        "tlp": "amber",
        "session_id": "sess-1",
        "correlation_id": "corr-1",
        "source_app": "claude",
        "host_id": "host-a.example.test",
        "actor_type": "agent",
        "actor_id": "agent-1",
        "action_type": "tool_call",
        "action_outcome": "success",
        "tool_name": "Bash",
        "tool_qualified": "Bash",
        "mcp_server": "srv-1",
        "model_id": "model-x",
        "attack_tactic_id": "TA0002",
        "attack_tactic": "Execution",
        "attack_technique_id": "T1059.004",
        "attack_technique": "Unix Shell",
        "policy_rule_id": "rule-9",
        "policy_action": "allow",
        "policy_blocked": False,
        "raw_data": canonical_json(event()),
    }
    assert json.loads(row["raw_data"]) == event()


def test_a_missing_event_id_gives_the_hash_of_the_canonical_json():
    ev = event()
    del ev["event_id"]
    row = row_from_event(ev, "amber", now=NOW)
    assert row["uid"] == hashlib.sha256(canonical_json(ev).encode()).hexdigest()
    # the same event, its keys in another order, is the same row
    shuffled = dict(reversed(list(ev.items())))
    assert row_from_event(shuffled, "amber", now=NOW)["uid"] == row["uid"]
    other = {**ev, "session_id": "sess-2"}
    assert row_from_event(other, "amber", now=NOW)["uid"] != row["uid"]


def test_an_unusable_event_id_is_replaced_by_the_hash():
    for bad in ("", "   ", "x" * 129, 42, None):
        row = row_from_event(event(event_id=bad), "amber", now=NOW)
        assert len(row["uid"]) == 64 and row["uid"] != bad


def test_the_time_is_utc_whatever_the_offset_and_the_receive_time_fills_a_gap():
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00+02:00"), "red")["time"] == (
        "2026-12-01T07:00:00.000000Z"
    )
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00Z"), "red")["time"].startswith(
        "2026-12-01T09:00:00"
    )
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00"), "red")["time"].startswith(
        "2026-12-01T09:00:00"
    )  # no offset: UTC
    for bad in ("yesterday", "", None, 12):
        assert row_from_event(event(timestamp_utc=bad), "red", now=NOW)["time"] == (
            "2026-12-01T08:30:00.000000Z"
        )


def test_absent_and_malformed_parts_are_left_out_not_refused():
    row = row_from_event({"event_id": "e", "source": "claude", "tool": [1], "actor": None}, "green")
    assert set(row) == {"uid", "time", "tlp", "raw_data"}
    assert (
        row_from_event({"tool_policy": {"blocked": "yes"}}, "green").get("policy_blocked") is None
    )
    assert row_from_event({"tool_policy": {"blocked": True}}, "green")["policy_blocked"] is True


def test_a_tag_the_event_carries_is_kept():
    own = {"tactic_id": "TA0001", "tactic": "Initial Access", "technique_id": "T1190",
           "technique": "Exploit Public-Facing Application"}  # fmt: skip
    ev = event(tool={"qualified": "Bash", "mitre": own})
    row = row_from_event(ev, "amber", now=NOW)
    assert row["attack_technique_id"] == "T1190" and row["attack_tactic"] == "Initial Access"


def test_an_untagged_tool_has_no_attack_columns():
    row = row_from_event(event(tool={"qualified": "some.unknown"}), "amber", now=NOW)
    assert not any(k.startswith("attack_") for k in row)


def test_long_values_are_cut_to_their_columns_and_the_raw_event_to_its_limit():
    row = row_from_event(event(session_id="s" * 1000, note="n" * (RAW_MAX + 10)), "amber", now=NOW)
    assert len(row["session_id"]) == 256
    assert len(row["raw_data"]) == RAW_MAX


def test_the_label_must_be_canonical():
    for good in ("clear", "green", "amber", "amber+strict", "red"):
        assert row_from_event(event(), good, now=NOW)["tlp"] == good
    for bad in ("", "AMBER", "white", "tlp:red", None):
        with pytest.raises(ValueError, match="canonical"):
            row_from_event(event(), bad, now=NOW)


def test_the_event_must_be_an_object():
    with pytest.raises(TypeError):
        row_from_event([1], "amber")  # type: ignore[arg-type]


def test_non_ascii_survives_in_the_raw_event():
    row = row_from_event(event(note="café"), "amber", now=NOW)
    assert "café" in row["raw_data"]
