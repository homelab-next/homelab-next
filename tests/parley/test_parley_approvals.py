# SPDX-License-Identifier: Apache-2.0
"""PARLEY's list_approvals_waiting: the broker's read-only approvals-waiting as one tool, its
reducer, its page form, the settings and one whole turn."""

from __future__ import annotations

import dataclasses
import json
from typing import ClassVar

import pytest
import yaml
from parley_fakes import (
    LOOP,
    fake_model,
    key_file,
    resolver,
    settings,
    text_round,
    tool_round,
    writer,
)

from homelabnext.parley import approvals
from homelabnext.parley.agent import SYSTEM_PROMPT
from homelabnext.parley.delivery import render
from homelabnext.parley.dispatch import Detail
from homelabnext.parley.mcp_client import McpError
from homelabnext.parley.reducers import reduce_tool
from homelabnext.parley.service import build
from homelabnext.parley.settings import Approvals, SettingsError, load_settings

NOW = 1_800_000_000.0
ROWS = [
    {"request_id": "r1", "action": "ticket.open", "actor": "profile:planner",
     "target": "svc:tasks", "created": "2027-01-15T07:00:00Z", "approved": False,
     "approval_state": "none", "params": {"text": "secret words"}, "digest": "d" * 64},
    {"request_id": "r2", "action": "service.restart", "actor": "profile:triage",
     "target": None, "created": "2027-01-15T07:59:00Z", "approved": True,
     "approval_state": "valid"},
]  # fmt: skip


class Broker:
    calls: ClassVar[list[tuple[str, float]]] = []

    def __init__(self, socket_path, *, timeout_s):
        Broker.calls.append((socket_path, timeout_s))

    def approvals_waiting(self):
        return ROWS


class Down(Broker):
    def approvals_waiting(self):
        raise OSError("broker socket /run/x: secret path detail")


def client(cls=Broker):
    from datetime import UTC, datetime

    now = datetime(2027, 1, 15, 8, 0, tzinfo=UTC).timestamp()
    return approvals.BrokerApprovals("/run/b.sock", make_broker=cls, wall=lambda: now)


def test_the_tool_is_one_read_only_tool_with_no_arguments():
    (tool,) = client().list_tools()
    assert tool.name == "list_approvals_waiting" and tool.read_only
    assert tool.schema == {"type": "object", "properties": {}, "additionalProperties": False}
    with pytest.raises(McpError):
        client().call_tool("list_approvals_waiting", {"all": True}, 1.0)
    with pytest.raises(McpError):
        client().call_tool("approve", {}, 1.0)


def test_the_answer_carries_no_params_or_digest_and_the_age_in_seconds():
    Broker.calls.clear()
    out = client().call_tool("list_approvals_waiting", {}, 2.5)
    doc = json.loads(out.text)
    assert Broker.calls == [("/run/b.sock", 2.5)] and not out.is_error
    assert doc["total"] == 2 and [r["age_s"] for r in doc["approvals"]] == [3600, 60]
    assert "secret words" not in out.text and "d" * 64 not in out.text
    assert all(set(r) == {"action", "actor", "target", "approved", "approval_state", "age_s"}
               for r in doc["approvals"])  # fmt: skip


def test_a_broker_that_fails_is_a_short_error_without_its_words():
    with pytest.raises(McpError) as e:
        client(Down).call_tool("list_approvals_waiting", {}, 1.0)
    assert "secret" not in str(e.value)


def test_the_reducer_names_the_agent_action_target_age_and_approval():
    raw = client().call_tool("list_approvals_waiting", {}, 1.0).text
    got = json.loads(reduce_tool("list_approvals_waiting", raw).text)
    assert got["count"] == 2
    assert got["approvals"][0] == {"action": "ticket open", "agent": "planner",
                                   "target": "tasks", "age": "1 hour", "approved": False}  # fmt: skip
    assert got["approvals"][1]["approved"] is True and "target" not in got["approvals"][1]


def test_the_page_shows_one_short_line_per_request():
    raw = client().call_tool("list_approvals_waiting", {}, 1.0).text
    page = render([Detail("approvals", "list_approvals_waiting", raw)])
    assert page == (
        "2 approvals waiting:\n1. planner: ticket.open on svc:tasks\n"
        "2. triage: service.restart (approved, not yet run)"
    )
    empty = json.dumps({"approvals": [], "total": 0})
    assert render([Detail("approvals", "list_approvals_waiting", empty)]) == "0 approvals waiting"


def test_the_prompt_says_when_to_read_the_approvals():
    assert "list_approvals_waiting" in SYSTEM_PROMPT and "call both tools" in SYSTEM_PROMPT


def _doc(tmp_path, **extra):
    base = {"listen_host": LOOP, "listen_port": 8765,
            "llm": {"service": "g", "model": "m", "api_key_file": key_file(tmp_path)},
            "servers": {"orch": {"url": f"http://{LOOP}:9202/mcp", "tools": ["orch_queue_now"]}}}  # fmt: skip
    base.update(extra)
    (tmp_path / "s.yml").write_text(yaml.safe_dump(base))
    return tmp_path / "s.yml"


def test_the_settings_name_the_socket_and_reserve_the_server_name(tmp_path):
    st = load_settings(_doc(tmp_path, approvals={"broker_socket": "/run/b/broker.sock"}))
    assert st.approvals == Approvals("/run/b/broker.sock")
    assert load_settings(_doc(tmp_path)).approvals is None
    for bad in ({"broker_socket": "relative.sock"}, {"broker_socket": "/a/../b"}, {"x": 1}, "yes"):
        with pytest.raises(SettingsError):
            load_settings(_doc(tmp_path, approvals=bad))
    clash = {"approvals": {"url": f"http://{LOOP}:9203/mcp", "tools": ["orch_queue_now"]}}
    with pytest.raises(SettingsError, match="reserved"):
        load_settings(_doc(tmp_path, approvals={"broker_socket": "/run/b.sock"}, servers=clash))


def test_a_turn_reads_the_approvals_and_the_page_lists_them(tmp_path):
    srv, _cls = fake_model([tool_round("list_approvals_waiting", {}),
                            text_round("Two approvals are waiting.")])  # fmt: skip
    try:
        st = dataclasses.replace(settings(tmp_path, {}), approvals=Approvals("/run/b.sock"))
        sink: list[str] = []
        made: list[str] = []

        def make_approvals(sock, *, proposal_actions):
            made.append(sock)
            assert proposal_actions == ()
            return client()

        p = build(st, resolver(**{"engine-a": srv.url}), writer(sink),
                  make_approvals=make_approvals)  # fmt: skip
        ans = p.ask("what approvals are waiting on me")
    finally:
        srv.stop()
    assert made == ["/run/b.sock"] and ans.text == "Two approvals are waiting."
    rec = [json.loads(x) for x in sink if '"tool"' in x]
    assert [(r["server"], r["tool"], r["status"]) for r in rec] == [
        ("approvals", "list_approvals_waiting", "ok")
    ]


def test_a_target_is_the_agents_text_and_is_still_screened():
    rows = [{"action": "ticket.open", "actor": "profile:planner", "target": "svc:evil.example.com",
             "approved": False, "age_s": 5}]  # fmt: skip
    out = reduce_tool("list_approvals_waiting", json.dumps({"approvals": rows, "total": 1}))
    assert "evil" not in out.text and out.indicators >= 1
    # an action name the broker's manifest would refuse is screened too, not turned into words
    rows[0].update(target="svc:tasks", action="Evil.Example.com")
    out = reduce_tool("list_approvals_waiting", json.dumps({"approvals": rows, "total": 1}))
    assert "Evil" not in out.text


def test_a_proposal_filed_again_for_its_verdict_is_counted_once():
    from datetime import UTC, datetime

    now = datetime(2027, 1, 15, 8, 0, tzinfo=UTC).timestamp()
    c = approvals.BrokerApprovals("/run/b.sock", proposal_actions=("ticket.open",),
                                  make_broker=Broker, wall=lambda: now)  # fmt: skip
    raw = c.call_tool("list_approvals_waiting", {}, 1.0).text
    doc = json.loads(raw)
    assert doc["total"] == 1 and doc["proposals_on_page"] == 1
    assert [r["action"] for r in doc["approvals"]] == ["service.restart"]
    got = json.loads(reduce_tool("list_approvals_waiting", raw).text)
    assert got["count"] == 1 and got["proposals_ready_for_a_verdict"] == 1
    page = render([Detail("approvals", "list_approvals_waiting", raw)])
    assert page == (
        "1 approval waiting:\n1. triage: service.restart (approved, not yet run)\n"
        "(1 of the proposals is ready for your verdict)"
    )
    assert "never add the two numbers" in SYSTEM_PROMPT


def test_the_settings_name_the_proposal_actions(tmp_path):
    ok = {"broker_socket": "/run/b.sock", "proposal_actions": ["vault.gate"]}
    st = load_settings(_doc(tmp_path, approvals=ok))
    assert st.approvals == Approvals("/run/b.sock", ("vault.gate",))
    for bad in ("vault.gate", ["Vault"], ["nodot"], [1]):
        with pytest.raises(SettingsError, match="proposal_actions"):
            load_settings(_doc(tmp_path, approvals={**ok, "proposal_actions": bad}))
