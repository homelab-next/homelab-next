# SPDX-License-Identifier: Apache-2.0
"""A hook's flat payload becomes a canonical event, and a canonical event is left alone."""

from __future__ import annotations

import pytest

from homelabnext.agent_audit import from_adapter, row_from_event

pytestmark = pytest.mark.static


def payload(**more) -> dict:
    """What an agent client's hook posts, with the empty fields its forwarder adds."""
    return {
        "source_app": "claude",
        "event_type": "tool_called",
        "adapter": "claude_hook",
        "correlation_id": "c-1",
        "session_id": "s-1",
        "outcome": "",
        "reason": "",
        "host_id": "",
        "agent_name": "",
        "timestamp_utc": "",
        "triggered_by": "manual",
        "model_id": "model-x",
        "tool": {
            "qualified": "claude.Bash",
            "server": "claude",
            "arguments": {"command": "ls"},
            "command": "ls",
            "input_hash": "ab" * 32,
            "secrets_masked": False,
        },
        **more,
    }


def row(doc: dict) -> dict:
    return row_from_event(from_adapter(doc), "amber")


def test_a_flat_payload_fills_the_columns():
    got = row(payload())
    want = {
        "source_app": "claude",
        "session_id": "s-1",
        "correlation_id": "c-1",
        "actor_type": "user",
        "actor_id": "local",
        "action_type": "tool_called",
        "action_outcome": "success",
        "tool_name": "Bash",
        "tool_qualified": "claude.Bash",
        "mcp_server": "claude",
        "model_id": "model-x",
    }
    assert {k: got.get(k) for k in want} == want
    assert got["attack_technique_id"].startswith("T")
    assert "host_id" not in got  # the sender named none


def test_the_senders_host_time_and_agent_are_kept():
    event = from_adapter(
        payload(
            source_app="hermes",
            host_id="agent-host",
            agent_name="planner",
            timestamp_utc="2026-12-16T01:02:03Z",
            triggered_by="automated",
        )
    )
    assert event["host_id"] == "agent-host" and event["agent"]["name"] == "planner"
    assert event["actor"]["type"] == "agent"
    assert row_from_event(event, "amber")["time"] == "2026-12-16T01:02:03.000000Z"


@pytest.mark.parametrize(
    "kind, outcome, want",
    [
        ("tool_denied", "", ("tool_called", "denied")),
        ("tool_failed", "", ("tool_called", "error")),
        ("approval_request", "", ("approval_request", "pending")),
        ("approval_request", "denied", ("approval_request", "denied")),
        ("session_end", "", ("session_end", "success")),
        ("something_new", "", ("something_new", "success")),
    ],
)
def test_the_event_type_gives_the_action_and_its_outcome(kind, outcome, want):
    got = row(payload(event_type=kind, outcome=outcome))
    assert (got["action_type"], got["action_outcome"]) == want


def test_an_unknown_application_keeps_its_name():
    assert row(payload(source_app="New-Client"))["source_app"] == "new-client"


def test_two_equal_payloads_are_two_events_and_a_given_id_is_kept():
    assert row(payload())["uid"] != row(payload())["uid"]
    assert row(payload(event_id="given-1"))["uid"] == "given-1"


def test_the_policy_verdict_is_kept():
    verdict = {"rule_id": "r-1", "action": "ask", "mode": "log", "blocked": False}
    got = row(payload(tool_policy=verdict))
    assert (got["policy_rule_id"], got["policy_action"], got["policy_blocked"]) == (
        "r-1",
        "ask",
        False,
    )


def test_a_session_event_has_no_tool():
    got = row({k: v for k, v in payload(event_type="session_start").items() if k != "tool"})
    assert got["action_type"] == "session_start" and "tool_qualified" not in got


@pytest.mark.parametrize(
    "doc",
    [
        {"event_id": "e-1", "source": {"app": "claude"}, "action": {"type": "tool_called"}},
        {"source_app": "claude", "event_type": "tool_called", "source": {"app": "x"}},
        {"source_app": "claude"},
        {},
    ],
)
def test_anything_else_is_returned_as_it_is(doc):
    assert from_adapter(doc) is doc


def test_odd_types_in_a_payload_never_raise():
    odd = payload(tool=[1], outcome=7, initiator="x", dlp=3, session_id=None, triggered_by={})
    assert row(odd)["action_outcome"] == "success"


def test_a_payloads_malformed_event_id_reaches_the_row_as_it_was_sent():
    for bad in (" given-1", 42, "x" * 129):
        assert from_adapter(payload(event_id=bad))["event_id"] == bad
        assert row(payload(event_id=bad))["uid"].startswith("x-")
