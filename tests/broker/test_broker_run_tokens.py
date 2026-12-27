# SPDX-License-Identifier: Apache-2.0
"""The broker's run tokens and run budgets (ADR-0047 step 5; docs/broker.md, "Runs"): a request
is bound to a run only by a token that verifies for the peer's profile and the request's trace,
a verified run is held to its counts, and no part of a token is kept anywhere."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import logging
import os
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conformance.protocols.broker import CODEMODE_EXECUTE, ArgSpec, BrokerError
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import client as client_module
from homelabnext.broker.client import BrokerClient, run_inputs
from homelabnext.broker.runs import DEFAULT_WRAP_UP_TOOLS, is_wrap_up
from homelabnext.broker.server import CALLER_OPS, BrokerServer, PeerMap, handle_request
from homelabnext.broker.service import (
    BrokerService,
    ManifestError,
    load_manifest,
    validate_manifest,
)
from homelabnext.orchestration.trace import (
    AUDIENCE_BROKER,
    AUDIENCE_GATEWAY,
    make_traceparent,
    mint_run_token,
    new_span_id,
    new_trace_id,
)
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = plain_broker_example.directory() / "manifest.yml"
AGENT, OTHER = "profile:triage", "profile:other"
RUNNER = "svc:codemode-runner"
UID, RELAY, STRANGER = 4_000_001, 4_000_002, 4_000_009
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
#: derived when the tests run: nothing key-shaped is in this file
VALUES = {n: hashlib.sha256(n.encode()).hexdigest() for n in ("RUN_TOKEN_A", "RUN_TOKEN_B")}
KIDS = {"k-a": "RUN_TOKEN_A", "k-b": "RUN_TOKEN_B"}


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> datetime:
        return self.t


def _manifest(**changes):
    doc, docs = load_manifest(EXAMPLE)
    doc = copy.deepcopy(doc)
    doc["callers"] = [{"uid": UID, "profile": AGENT}]
    doc["approval_relays"] = [{"uid": RELAY, "issuer": "sso"}]
    doc["quotas"] = {"calls_per_minute": 1000, "pending_per_actor": 100}
    doc.update(changes)
    return doc, docs


def _svc(tmp_path, *, clock=None, values=VALUES, **changes):
    changes.setdefault("run_token_keys", dict(KIDS))
    doc, docs = _manifest(**{k: v for k, v in changes.items() if v is not None})
    svc = BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLE.parent,
        data_root=tmp_path / "data",
        clock=clock or Clock(),
        resolve_secret=values.__getitem__,
    )
    svc.calls = calls = []
    names = ("echo.one", "finding.file", "recall.ack")
    for name in names:
        svc.register(name, lambda **kw: calls.append(kw) or "ran", {"text": ArgSpec("str")})
    svc.allow(AGENT, [*names, CODEMODE_EXECUTE])
    return svc


class Run:
    """One run's trace and broker token, as a controller would mint them."""

    def __init__(self, *, kid="k-a", profile=AGENT, run_id="run-1", life=600, at=T0, **budgets):
        self.trace_id = new_trace_id()
        self.trace = make_traceparent(self.trace_id, new_span_id())
        self.run_id = run_id
        claims = {
            "max_input_tokens": 1000,
            "max_output_tokens": 1000,
            "max_runtime_s": 600,
            "max_tool_calls": 10,
            **budgets,
        }
        self.mint = {
            "key": VALUES[KIDS[kid]].encode(),
            "kid": kid,
            "aud": AUDIENCE_BROKER,
            "trace_id": self.trace_id,
            "run_id": run_id,
            "profile": profile,
            "budgets": claims,
            "deadline": at.timestamp() + life,
            "now": at.timestamp(),
        }
        self.token = mint_run_token(**self.mint)

    def token_with(self, **changes):
        return mint_run_token(**{**self.mint, **changes})

    @property
    def fields(self):
        return {"trace": self.trace, "run_token": self.token}


def _send(svc, op, uid=UID, bearer=None, **fields):
    raw = json.dumps({"v": 1, "op": op, **fields}).encode()
    return handle_request(svc, PeerMap(svc.manifest), uid, raw, bearer=bearer)


def _call(svc, action="echo.one", op="call", **fields):
    return _send(svc, op, action=action, params={"text": "hello"}, **fields)


def _ok(answer):
    assert answer["ok"], answer
    return answer["result"]


def _refused(answer, reason):
    assert not answer["ok"] and answer["error"] == reason, answer
    return answer


def _records(svc, **match):
    docs = svc.audit_documents(**match)
    for doc in docs:
        assert schema_errors("broker", "audit", doc) == [], doc
    return docs


def _flip(token: str) -> str:
    return token[:-2] + ("AA" if token[-2:] != "AA" else "BB")


# -- refusals -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        lambda run: _flip(run.token),
        lambda run: run.token_with(kid="k-none"),
        lambda run: "hnxrun1.not-a-token",
        lambda run: "",
        lambda run: None,
        lambda run: 7,
        lambda run: run.token_with(now=T0.timestamp() - 1000, deadline=T0.timestamp() - 100),
        lambda run: run.token_with(aud=AUDIENCE_GATEWAY, key_alias="triage"),
    ],
    ids=["mac", "kid", "form", "empty", "null", "number", "expired", "audience"],
)
def test_a_token_that_does_not_verify_is_refused(tmp_path, bad):
    svc, run = _svc(tmp_path), Run()
    _refused(_call(svc, trace=run.trace, run_token=bad(run)), "run-token-invalid")
    assert svc.calls == []
    (rec,) = _records(svc)
    assert (rec["caller"], rec["operation"], rec["outcome"], rec["reason"]) == (
        AGENT,
        "call",
        "denied",
        "run-token-invalid",
    )
    assert rec["trace_id"] == run.trace_id and rec["trace_verified"] is False
    assert "run_id" not in rec


@pytest.mark.parametrize("case", ["profile", "trace", "no-trace", "malformed-trace"])
def test_a_token_for_another_profile_or_trace_is_a_mismatch(tmp_path, case):
    svc = _svc(tmp_path)
    run = Run(profile=OTHER) if case == "profile" else Run()
    fields = dict(run.fields)
    if case == "trace":
        fields["trace"] = Run().trace
    elif case == "no-trace":
        del fields["trace"]
    elif case == "malformed-trace":
        fields["trace"] = run.trace.upper()
    _refused(_call(svc, **fields), "run-token-mismatch")
    assert svc.calls == []
    (rec,) = _records(svc)
    assert rec["caller"] == AGENT and rec["reason"] == "run-token-mismatch"


@pytest.mark.parametrize("op", ["call", "submit", "actions", "status", "run", "cancel"])
def test_from_the_date_every_caller_operation_needs_a_token(tmp_path, op):
    clock = Clock()
    clock.t = datetime(2026, 1, 14, 23, 59, 59, tzinfo=UTC)
    svc = _svc(tmp_path, clock=clock, run_binding_required_from="2026-01-15")
    rid = _ok(_call(svc, op="submit"))["request_id"]  # the day before: served
    clock.t = datetime(2026, 1, 15, tzinfo=UTC)
    fields = {"request_id": rid} if op in ("status", "run", "cancel") else {}
    if op in ("call", "submit"):
        fields = {"action": "echo.one", "params": {"text": "x"}}
    before = len(_records(svc))
    _refused(_send(svc, op, trace=Run().trace, **fields), "run-token-required")
    (rec,) = _records(svc)[before:]
    assert rec["reason"] == "run-token-required" and rec["outcome"] == "denied"
    assert svc.calls == [] and svc.state.state_of(rid) == "pending"
    assert _send(svc, op, **Run(at=clock.t).fields, **fields)["ok"]


def test_without_a_date_a_tokenless_trace_is_recorded_unverified(tmp_path):
    svc, run = _svc(tmp_path), Run(profile=OTHER, max_tool_calls=0)
    _ok(_call(svc, trace=run.trace))
    rec = _records(svc)[-1]
    assert (rec["caller"], rec["trace_id"], rec["trace_verified"]) == (AGENT, run.trace_id, False)
    assert rec["parent_span_id"] == run.trace.split("-")[2]
    assert rec["span_id"] != rec["parent_span_id"] and "run_id" not in rec


def test_a_verified_run_is_recorded_and_the_request_names_its_trace(tmp_path):
    svc, run = _svc(tmp_path), Run(run_id="run-42")
    rid = _ok(_call(svc, op="submit", **run.fields))["request_id"]
    rec = _records(svc)[-1]
    assert (rec["trace_id"], rec["trace_verified"], rec["run_id"]) == (run.trace_id, True, "run-42")
    request = svc.state.get_request(rid)["request"]
    assert request["trace"] == run.trace
    assert schema_errors("broker", "request", request) == []


def test_two_keys_verify_during_a_rotation(tmp_path):
    svc = _svc(tmp_path)
    for kid in ("k-a", "k-b"):
        _ok(_call(svc, **Run(kid=kid).fields))


def test_peer_and_fleet_stop_are_judged_before_the_token(tmp_path):
    stop = tmp_path / "stop"
    svc = _svc(tmp_path)
    svc.fleet = svc.fleet.in_state(svc.state.root, stop)
    bad = {"trace": Run().trace, "run_token": "junk"}
    _refused(_send(svc, "call", uid=STRANGER, action="echo.one", **bad), "unknown-caller")
    stop.touch()
    _refused(_call(svc, **bad), "fleet-stopped")


def test_the_token_is_judged_before_approval_or_handler(tmp_path):
    svc = _svc(tmp_path)
    _refused(_call(svc, action="no.such", run_token="junk"), "run-token-invalid")
    _refused(_call(svc, op="submit", run_token="junk"), "run-token-invalid")
    assert svc.state.open_request_ids() == []


def test_only_a_caller_sends_the_run_fields(tmp_path):
    assert set(CALLER_OPS) == client_module._RUN_OPS
    svc = _svc(tmp_path)
    _refused(_send(svc, "pending", uid=RELAY, run_token="x"), "request-invalid")


# -- the count ------------------------------------------------------------------------------------


def test_past_max_tool_calls_the_run_is_refused_and_a_finding_is_still_filed(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=2)
    for _ in range(2):
        _ok(_call(svc, **run.fields))
    answer = _refused(_call(svc, **run.fields), "run-budget-exhausted")
    assert "tool_calls" in answer["message"] and "limit 2, used 2" in answer["message"]
    assert answer["request_id"] and len(svc.calls) == 2
    assert _records(svc)[-1]["budget"] == {"budget": "tool_calls", "limit": 2, "used": 2}
    _ok(_call(svc, action="finding.file", **run.fields))
    _ok(_call(svc, action="recall.ack", **run.fields))
    answer = _refused(_call(svc, action="finding.file", **run.fields), "run-budget-exhausted")
    assert "wrap_up_calls" in answer["message"] and "limit 2, used 2" in answer["message"]


def test_wrap_up_tools_and_calls_come_from_the_claim(tmp_path):
    svc = _svc(tmp_path)
    run = Run(max_tool_calls=1, wrap_up_calls=1, wrap_up_tools=["echo.one"])
    _ok(_call(svc, **run.fields))  # a wrap-up tool: the one tool call is still there
    _ok(_call(svc, action="finding.file", **run.fields))
    _refused(_call(svc, **run.fields), "run-budget-exhausted")
    none = Run(max_tool_calls=0, wrap_up_tools=[])
    _refused(_call(svc, action="finding.file", **none.fields), "run-budget-exhausted")


def test_denied_and_invalid_requests_count_and_reads_do_not(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=2)
    for op in ("actions", "pending-for-me"):
        _ok(_send(svc, op, **run.fields))
    _refused(_call(svc, action="no.such", **run.fields), "default-deny")
    _refused(_send(svc, "call", action="echo.one", params={}, **run.fields), "invalid-params")
    _refused(_call(svc, **run.fields), "run-budget-exhausted")


def test_a_submitted_request_is_counted_once(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=1)
    rid = _ok(_call(svc, op="submit", **run.fields))["request_id"]
    _ok(_send(svc, "status", request_id=rid, **run.fields))
    _ok(_send(svc, "run", request_id=rid, **run.fields))
    assert len(svc.calls) == 1


def test_a_request_filed_outside_a_run_is_counted_when_a_run_runs_it(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=1)
    first = _ok(_call(svc, op="submit"))["request_id"]
    second = _ok(_call(svc, op="submit"))["request_id"]
    _ok(_send(svc, "run", request_id=first, **run.fields))
    _refused(_send(svc, "run", request_id=second, **run.fields), "run-budget-exhausted")
    assert len(svc.calls) == 1 and svc.state.state_of(second) == "pending"


def test_two_attempts_of_one_trace_share_one_budget_across_a_restart(tmp_path):
    run = Run(max_tool_calls=2)
    _ok(_call(_svc(tmp_path), **run.fields))
    again = run.token_with(deadline=T0.timestamp() + 900)
    svc = _svc(tmp_path)
    _ok(_call(svc, trace=run.trace, run_token=again))
    _refused(_call(svc, **run.fields), "run-budget-exhausted")


def test_a_count_is_dropped_a_day_after_its_token_expired(tmp_path):
    clock = Clock()
    svc, run = _svc(tmp_path, clock=clock), Run(life=100)
    _ok(_call(svc, **run.fields))
    path = svc.state.root / "run-budgets" / f"{run.trace_id}.json"
    clock.t = T0 + timedelta(seconds=160 + 86_399)  # exp is the deadline plus 60 s
    svc.prune_retention(force=True)
    assert path.is_file()
    clock.t = T0 + timedelta(seconds=160 + 86_401)
    svc.prune_retention(force=True)
    assert not path.exists()
    _refused(_call(svc, **run.fields), "run-token-invalid")


def test_a_damaged_count_runs_nothing(tmp_path):
    svc, run = _svc(tmp_path), Run()
    _ok(_call(svc, **run.fields))
    (svc.state.root / "run-budgets" / f"{run.trace_id}.json").write_text("{", encoding="utf-8")
    _refused(_call(svc, **run.fields), "run-budget-unavailable")
    assert len(svc.calls) == 1 and _records(svc)[-1]["outcome"] == "error"


def test_two_requests_at_the_last_place_get_one(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=3)
    read = svc.run_counter._read
    together = threading.Barrier(2)

    def slow(trace_id):
        doc = read(trace_id)
        # both have read before either writes, unless the lock holds one out
        with contextlib.suppress(threading.BrokenBarrierError):
            together.wait(timeout=0.5)
        return doc

    for _ in range(2):
        _ok(_call(svc, **run.fields))
    svc.run_counter._read = slow
    answers = []
    threads = [
        threading.Thread(target=lambda: answers.append(_call(svc, **run.fields))) for _ in range(2)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(a["ok"] for a in answers) == [False, True], answers
    assert len(svc.calls) == 3


# -- Code Mode ------------------------------------------------------------------------------------


def _execute(svc, run, program, *, resume=False, **budget):
    out = {}

    def handler(request):
        try:
            out["value"] = program(request)
        except Exception as exc:  # the broker contains a handler's error: hand it back here
            out["raised"] = exc
        return {"status": "ok"}

    svc._runners[RUNNER] = handler
    params = {"execution_id": "exec-0001", "language": "python", "code": "x = 1"}
    if budget:
        params["budget"] = budget
    if resume:
        params["resume"] = True
    with svc.as_run(AGENT, "call", **(run.fields if run else {})):
        svc.call(AGENT, CODEMODE_EXECUTE, params)
    if "raised" in out:
        raise out["raised"]
    return out["value"]


def _issue(svc, request, actions=("echo.one",), **kw):
    return svc.issue_token(
        RUNNER, request["request_id"], sandbox_id="sandbox-01", actions=list(actions), **kw
    )


def test_a_code_mode_token_gets_at_most_what_the_run_has_left(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=4)

    def program(request):
        token = _issue(svc, request, max_calls=20)
        assert token.claims["max_calls"] == 3  # execute itself took one of the four
        for _ in range(3):
            svc.token_call(token.secret, "echo.one", {"text": "x"})
        return True

    _execute(svc, run, program)
    recs = [r for r in _records(svc, action="echo.one") if r["outcome"] == "ok"]
    assert len(recs) == 3 and all(r["trace_id"] == run.trace_id for r in recs)
    assert all(r["run_id"] == "run-1" and r["token_id"] for r in recs)
    _refused(_call(svc, **run.fields), "run-budget-exhausted")


def test_wrap_up_calls_are_left_to_a_token_that_lists_a_wrap_up_tool(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=1)

    def program(request):
        with pytest.raises(BrokerError) as info:
            _issue(svc, request, ["echo.one"])
        assert info.value.reason == "run-budget-exhausted"
        assert _issue(svc, request, ["echo.one", "finding.file"]).claims["max_calls"] == 2

    _execute(svc, run, program)


def test_token_calls_count_on_the_run(tmp_path):
    svc, run = _svc(tmp_path), Run(max_tool_calls=2)

    def program(request):
        token = _issue(svc, request, ["echo.one", "finding.file"])
        svc.token_call(token.secret, "echo.one", {"text": "x"})
        with pytest.raises(BrokerError) as info:
            svc.token_call(token.secret, "echo.one", {"text": "x"})
        assert info.value.reason == "run-budget-exhausted"
        return True

    _execute(svc, run, program)


def test_a_token_call_after_the_run_token_expired_is_refused(tmp_path):
    clock = Clock()
    svc, run = _svc(tmp_path, clock=clock), Run(life=10)

    def program(request):
        token = _issue(svc, request, ttl_s=200)
        clock.t = T0 + timedelta(seconds=71)
        with pytest.raises(BrokerError) as info:
            svc.token_call(token.secret, "echo.one", {"text": "x"})
        assert info.value.reason == "run-token-invalid"
        return True

    _execute(svc, run, program, wall_s=300)
    assert svc.calls == [] and _records(svc, reason="run-token-invalid")


def test_from_the_date_a_token_of_an_unbound_execution_is_refused(tmp_path):
    clock = Clock()
    clock.t = datetime(2026, 1, 14, 23, 59, 59, tzinfo=UTC)
    svc = _svc(tmp_path, clock=clock, run_binding_required_from="2026-01-15")

    def program(request):
        token = _issue(svc, request)
        clock.t = datetime(2026, 1, 15, 0, 0, 1, tzinfo=UTC)
        with pytest.raises(BrokerError) as info:
            svc.token_call(token.secret, "echo.one", {"text": "x"})
        assert info.value.reason == "run-token-required"
        return True

    _execute(svc, None, program)
    assert svc.calls == []


# -- nothing of the token is kept -----------------------------------------------------------------


def test_no_part_of_a_token_is_in_a_file_a_log_or_an_answer(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    svc, run, other = _svc(tmp_path), Run(max_tool_calls=3), Run(profile=OTHER)
    answers = [
        _call(svc, **run.fields),
        _call(svc, op="submit", **run.fields),
        _call(svc, trace=run.trace, run_token=_flip(run.token)),
        _call(svc, **other.fields),
        _call(svc, trace=run.token, run_token=run.token),
        _call(svc, **run.fields),
        _call(svc, **run.fields),
        _send(svc, "pending", uid=RELAY, run_token=run.token),
    ]

    def program(request):
        _issue(svc, request, ["finding.file"])

    fresh = Run()
    _execute(svc, fresh, program)
    seen = caplog.text + json.dumps(answers)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            seen += path.read_text(encoding="utf-8", errors="replace")
    for token in (run.token, other.token, fresh.token, _flip(run.token)):
        for part in token.split(".")[1:]:
            assert part not in seen
    for value in VALUES.values():
        assert value not in seen


def test_a_record_about_someone_else_does_not_take_the_runs_trace(tmp_path):
    svc, run = _svc(tmp_path), Run()
    with svc.as_run(AGENT, "call", **run.fields):
        svc.audit_refusal(OTHER, "call", "denied", "default-deny")
    assert "trace_id" not in _records(svc)[-1]


@pytest.mark.parametrize(
    ("listed", "action", "wraps"),
    [
        ("finding.write", "finding.write", True),
        ("finding_write", "finding.write", True),
        ("mcp__broker__finding_write", "finding.write", True),
        ("mcp:broker/finding-write", "finding.write", True),
        ("finding.write", "finding.writer", False),
        ("finding.writer", "finding.write", False),
        ("mcp__broker__finding_write", "finding.writ", False),
        ("myfinding.write", "finding.write", False),
        ("finding.write", "findingwrite", False),
        ("finding.write", "Finding.write", False),
        ("case.evidence.add", "evidence.add", False),  # an action's own name matches whole
        ("write", "finding.write", False),  # the listed name carries the prefix, never the action
    ],
)
def test_a_listed_wrap_up_name_matches_an_action(listed, action, wraps):
    assert is_wrap_up([listed], action) is wraps


def test_the_shipped_finding_lane_is_a_wrap_up_tool_by_default():
    assert all(is_wrap_up(DEFAULT_WRAP_UP_TOOLS, a) for a in ("finding.write", "finding.file"))


def _pause(svc, run, **kw):
    """A first Code Mode run of ``run`` that ends paused on a submitted ``echo.one``."""

    def program(request):
        token = _issue(svc, request, **kw)
        return svc.token_submit(token.secret, "echo.one", {"text": "x"})["request_id"]

    return _execute(svc, run, program)


def test_what_a_run_has_left_does_not_shrink_the_executions_cap(tmp_path):
    svc = _svc(tmp_path)
    _pause(svc, Run(max_tool_calls=4), max_calls=10)
    later = Run(run_id="run-2", max_tool_calls=100)
    token = _execute(svc, later, lambda r: _issue(svc, r), resume=True)
    assert token.claims["max_calls"] == 9


def test_a_damaged_count_issues_no_token(tmp_path):
    svc, run = _svc(tmp_path), Run()

    def program(request):
        path = svc.state.root / "run-budgets" / f"{run.trace_id}.json"
        path.write_text("{", encoding="utf-8")
        with pytest.raises(BrokerError) as info:
            _issue(svc, request)
        assert info.value.reason == "run-budget-unavailable"
        return True

    _execute(svc, run, program)
    last = _records(svc, operation="token-issue")[-1]
    assert (last["outcome"], last["reason"]) == ("error", "run-budget-unavailable")


def test_an_empty_request_id_does_not_hide_the_refusal(tmp_path):
    svc, run = _svc(tmp_path), Run()
    answer = _send(svc, "status", request_id="", trace=run.trace, run_token=_flip(run.token))
    _refused(answer, "run-token-invalid")
    assert _records(svc)[-1]["reason"] == "run-token-invalid"


def test_a_token_run_after_the_run_token_expired_is_refused(tmp_path):
    clock = Clock()
    svc = _svc(tmp_path, clock=clock)
    rid = _pause(svc, Run())

    def program(request):
        token = _issue(svc, request, ttl_s=200)
        clock.t = T0 + timedelta(seconds=71)
        with pytest.raises(BrokerError) as info:
            svc.token_run(token.secret, rid)
        assert info.value.reason == "run-token-invalid"
        return True

    _execute(svc, Run(run_id="run-2", life=10), program, resume=True, wall_s=300)
    assert svc.calls == []


def test_a_refused_token_call_is_recorded_with_its_runs_trace(tmp_path):
    svc, run = _svc(tmp_path), Run()

    def program(request):
        token = _issue(svc, request)
        with pytest.raises(BrokerError):
            svc.token_call(token.secret, "finding.file", {"text": "x"})
        return True

    _execute(svc, run, program)
    last = _records(svc, reason="token-action-not-allowed")[-1]
    assert (last["trace_id"], last["run_id"]) == (run.trace_id, "run-1")


# -- the client -----------------------------------------------------------------------------------


def test_the_client_sends_what_the_runs_inputs_hold(tmp_path, monkeypatch):
    run, inputs = Run(), tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "spec").write_text(json.dumps({"trace": run.trace}), encoding="utf-8")
    (inputs / "run-token-broker").write_text(run.token + "\n", encoding="utf-8")
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    assert run_inputs() == {}
    svc = _svc(
        tmp_path,
        callers=[{"uid": os.getuid(), "profile": AGENT}],
        run_binding_required_from="2026-01-01",
    )
    with (
        tempfile.TemporaryDirectory(prefix="hnx-") as short,
        BrokerServer(svc, Path(short) / "s") as server,
    ):
        client = BrokerClient(server.path)
        with pytest.raises(BrokerError) as info:
            client.actions()
        assert info.value.reason == "run-token-required"
        monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(inputs))
        assert client.call("echo.one", {"text": "x"}) == "ran"
        with pytest.raises(BrokerError) as info:
            BrokerClient(server.path, trace=Run().trace, run_token=run.token).actions()
        assert info.value.reason == "run-token-mismatch"
        with pytest.raises(BrokerError) as info:
            client.pending()  # a relay's operation: refused as before, and sent nothing
        assert info.value.reason == "not-an-approval-relay"
    assert _records(svc, outcome="ok")[-1]["run_id"] == "run-1"


def test_an_empty_token_file_is_no_token(tmp_path):
    # a run's unit writes every input, a token that was not issued as an empty file
    (tmp_path / "run-token-broker").write_text("", encoding="utf-8")
    assert run_inputs({"CREDENTIALS_DIRECTORY": str(tmp_path)}) == {}


def test_the_client_sends_no_run_fields_with_a_relays_operation(tmp_path):
    run = Run()
    svc = _svc(tmp_path, approval_relays=[{"uid": os.getuid(), "issuer": "sso"}], callers=[])
    with (
        tempfile.TemporaryDirectory(prefix="hnx-") as short,
        BrokerServer(svc, Path(short) / "s") as server,
    ):
        client = BrokerClient(server.path, **run.fields)
        assert client.pending() == []  # a field the relay may not send would refuse it


# -- configuration --------------------------------------------------------------------------------


def test_without_keys_a_token_is_not_looked_at_and_nothing_changes(tmp_path):
    svc = _svc(tmp_path, run_token_keys=None, values={})
    with_token = _call(svc, run_token="junk")
    plain = _call(svc)
    assert with_token == plain == {"ok": True, "result": {"result": "ran"}}
    first, second = (
        [{k: v for k, v in r.items() if k not in ("audit_id", "at", "request_id")} for r in pair]
        for pair in (_records(svc)[:2], _records(svc)[2:])
    )
    for r in (*first, *second):
        r.pop("request_digest")
    assert first == second
    assert not {"trace_id", "trace_verified", "run_id"} & set().union(*first, *second)
    assert not (svc.state.root / "run-budgets").exists()


def test_the_refusal_of_an_unknown_field_is_as_it_was(tmp_path):
    answer = _refused(_call(_svc(tmp_path), extra=1), "request-invalid")
    assert answer["message"] == "call takes ['action', 'params', 'related', 'target']"


@pytest.mark.parametrize("values", [{}, {"RUN_TOKEN_A": "short", "RUN_TOKEN_B": "short"}])
def test_a_configured_key_that_cannot_be_used_stops_the_broker(tmp_path, values):
    svc = _svc(tmp_path, values=values)
    with pytest.raises(ManifestError) as info:
        BrokerServer(svc, tmp_path / "broker.sock")
    assert "RUN_TOKEN_A" in str(info.value) and "short" not in info.value.problems[0].split()[-1]
    with pytest.raises(ManifestError):
        _call(svc, **Run().fields)
    assert svc.calls == []


def test_the_manifest_refuses_a_date_without_keys_and_a_key_a_handler_takes(tmp_path):
    doc, _ = load_manifest(EXAMPLE)

    def problems(**changes):
        return "\n".join(validate_manifest({**doc, **changes}, EXAMPLE.parent)[1])

    assert problems(run_token_keys=KIDS, run_binding_required_from="2026-01-15") == ""
    assert "needs run_token_keys" in problems(run_binding_required_from="2026-01-15")
    for bad in ("2026-02-30", "2019-12-31"):
        assert "a date" in problems(run_token_keys=KIDS, run_binding_required_from=bad)
    assert "manifest" in problems(run_token_keys={**KIDS, "k-c": "RUN_TOKEN_C"})
    taken = problems(run_token_keys={"k-a": "DEMO_API_TOKEN"})
    assert "no handler is given one" in taken
