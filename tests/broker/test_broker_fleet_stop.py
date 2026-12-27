# SPDX-License-Identifier: Apache-2.0
"""The broker's part of the fleet stop (ADR-0047 decision 11; docs/broker.md, "Fleet stop"):
while stopped every agent request is refused before anything else, operators are served, a
switch that cannot be read stops, and only a person starts again."""

from __future__ import annotations

import contextlib
import copy
import json
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from conformance.protocols.broker import ArgSpec, BrokerError, Denied
from homelabnext import fleet_stop as cli
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import cli as broker_cli
from homelabnext.broker import fleet, server
from homelabnext.broker.server import (
    CALLER_OPS,
    PeerMap,
    RefusalLimiter,
    handle_request,
)
from homelabnext.broker.service import BrokerService, load_manifest, validate_manifest
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = plain_broker_example.directory() / "manifest.yml"
AGENT, PERSON = "profile:triage", "sso:operator-one"
UID, RELAY, RUNNER, SANDBOX, HOST_OP = 4_000_001, 4_000_002, 4_000_003, 4_000_004, 4_000_005
APPROVER = {"issuer": "sso", "subject": "operator-one"}
STOP_ACTION = {
    "action": "fleet.stop",
    "tier": "privileged",
    "handler": "builtin/fleet-stop",
    "requires_approval": True,
}


def _manifest(**changes):
    doc, docs = load_manifest(EXAMPLE)
    doc = copy.deepcopy(doc)
    doc["actions"].append(dict(STOP_ACTION))
    doc["grants"][0]["actions"].append("fleet.stop")
    doc["grants"][0]["max_tier"] = "privileged"
    doc["callers"] = [{"uid": UID, "profile": AGENT}]
    doc["approval_relays"] = [{"uid": RELAY, "issuer": "sso"}]
    doc["operators"] = [{"uid": HOST_OP}]
    doc["codemode"] = {
        "runners": [{"uid": RUNNER, "service": "svc:codemode-runner"}],
        "sandboxes": [{"uid": SANDBOX}],
    }
    doc.update(changes)
    return doc, docs


def _svc(tmp_path, **changes):
    stops = tmp_path / "fleet-stop"
    stops.mkdir(exist_ok=True)
    doc, docs = _manifest(**changes)
    svc = BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLE.parent,
        data_root=tmp_path / "data",
        fleet_stop_file=stops / "stop",
    )
    calls = []
    svc.register("echo.one", lambda **kw: calls.append(kw) or "ran", {"text": ArgSpec("str")})
    svc.allow(AGENT, ["echo.one"])
    svc.calls = calls
    return svc


def _records(svc, **match):
    docs = svc.audit_documents(**match)
    for doc in docs:
        assert schema_errors("broker", "audit", doc) == [], doc
    return docs


def _refused(fn, reason="fleet-stopped"):
    with pytest.raises(BrokerError) as info:
        fn()
    assert info.value.reason == reason, info.value


def _send(svc, uid, op, limiter=None, bearer=None, **fields):
    raw = json.dumps({"v": 1, "op": op, **fields}).encode()
    peers = PeerMap(svc.manifest)
    return handle_request(svc, peers, uid, raw, limiter=limiter, bearer=bearer)


def test_every_agent_request_is_refused_before_anything_else(tmp_path):
    svc = _svc(tmp_path, quotas={"calls_per_minute": 1})
    limiter = RefusalLimiter(1, 60)
    svc.fleet_stop(PERSON)
    for op in CALLER_OPS:
        out = _send(svc, UID, op, limiter, action="echo.one", params={}, request_id="req-1")
        assert out["error"] == "fleet-stopped" and out["kind"] == "Denied", op
    # nor what would otherwise be refused first: an operation that is not a caller's, a field
    # nobody takes, a body that names the actor, an unreadable body
    assert _send(svc, UID, "fleet-start", limiter, approver=APPROVER)["error"] == "fleet-stopped"
    assert _send(svc, UID, "call", limiter, actor="profile:other")["error"] == "fleet-stopped"
    raw = handle_request(svc, PeerMap(svc.manifest), UID, b"{", limiter=limiter)
    assert raw["error"] == "fleet-stopped"
    in_process = (
        lambda: svc.call(AGENT, "echo.one", {"text": "a"}),
        lambda: svc.submit(AGENT, "service.restart", {"grace_s": 1}, target="svc:queue"),
        lambda: svc.status(AGENT, "req-1"),
        lambda: svc.detail(AGENT, "req-1"),
        lambda: svc.run(AGENT, "req-1"),
        lambda: svc.cancel(AGENT, "req-1"),
        lambda: svc.actions_for(AGENT),
        lambda: svc.pending_for(AGENT),
        lambda: svc.approvals_waiting(viewer=AGENT),
        lambda: svc.token_call("hnxcmt_x", "echo.one", {}),
        lambda: svc.token_submit("hnxcmt_x", "echo.one", {}),
        lambda: svc.token_run("hnxcmt_x", "req-1"),
        lambda: svc.issue_token("svc:codemode-runner", "req-1", sandbox_id="s", actions=[]),
    )
    for fn in in_process:
        _refused(fn)
    assert svc.calls == [] and svc.state.request_ids() == []  # no connector, nothing stored
    svc.fleet_start(PERSON)
    # no call was counted and no refusal held against the peer
    out = _send(svc, UID, "call", limiter, action="echo.one", params={"text": "a"})
    assert out == {"ok": True, "result": {"result": "ran"}}


def test_a_stopped_refusal_names_who_asked_and_a_flood_is_counted(tmp_path):
    svc = _svc(tmp_path)
    svc.fleet_stop(PERSON)
    for _ in range(5):
        _send(svc, UID, "call", action="echo.one", params={})
    [rec] = _records(svc, reason="fleet-stopped")
    assert (rec["caller"], rec["action"], rec["operation"], rec["outcome"], rec["via"]) == (
        AGENT,
        "echo.one",
        "call",
        "denied",
        f"uid:{UID}",
    )
    svc._mono = lambda base=svc._mono: base() + 120
    assert svc.flush_coalesced() == 1
    last = _records(svc, reason="fleet-stopped")[-1]
    assert last["caller"] == AGENT and last["args"] == {"coalesced": 4}


def test_sandboxes_and_the_runner_get_no_authority_while_stopped(tmp_path):
    svc = _svc(tmp_path)
    svc.fleet_stop(PERSON)
    out = _send(svc, SANDBOX, "token-call", bearer="hnxcmt_x", action="echo.one", params={})
    assert out["error"] == "fleet-stopped"
    assert _send(svc, RUNNER, "token-issue", request_id="req-1")["error"] == "fleet-stopped"
    # ending or reading a token grants nothing: judged as ever
    assert _send(svc, RUNNER, "token-status", token_id="tok-1")["error"] == "unknown-token"


def test_operators_and_relays_are_served_while_stopped(tmp_path):
    svc = _svc(tmp_path)
    one = svc.submit(AGENT, "service.restart", {"grace_s": 1}, target="svc:queue")
    two = svc.submit(AGENT, "service.restart", {"grace_s": 2}, target="svc:queue")
    svc.fleet_stop(PERSON)
    assert len(_send(svc, RELAY, "pending")["result"]["requests"]) == 2
    assert _send(svc, RELAY, "approve", request_id=one, approver=APPROVER)["ok"]
    assert _send(svc, RELAY, "deny", request_id=two, approver=APPROVER)["ok"]
    assert _send(svc, RELAY, "audit")["ok"]
    assert _send(svc, HOST_OP, "agents")["ok"]
    for uid in (RELAY, HOST_OP):
        assert _send(svc, uid, "health")["result"] == {
            "status": "ok",
            "fleet_stopped": True,
            "held_by": [{"switch": "stop-flag", "reason": "set"}],
        }


@pytest.mark.parametrize("flag", [False, True])
@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda p: p.write_text(""), "set"),
        (lambda p: p.mkdir(), "not a regular file"),
        (lambda p: p.symlink_to(p.parent / "nothing"), "not a regular file"),
        (lambda p: p.parent.rmdir(), "its directory is missing"),
        (lambda p: (p.parent.rmdir(), p.parent.write_text("")), "cannot be read"),
    ],
)
def test_a_switch_that_is_there_or_cannot_be_read_stops(tmp_path, make, reason, flag):
    stops = tmp_path / "s"
    stops.mkdir()
    paths = {"flag": tmp_path / "f" / "flag", "stop": stops / "stop"}
    paths["flag"].parent.mkdir()
    switches = fleet.FleetStop(paths["flag"], paths["stop"])
    assert switches.state() == {"fleet_stopped": False, "held_by": []}
    make(paths["flag" if flag else "stop"])
    name = "stop-flag" if flag else "stop-file"
    assert switches.state() == {
        "fleet_stopped": True,
        "held_by": [{"switch": name, "reason": reason}],
    }


@pytest.mark.parametrize(
    ("error", "reason"), [(PermissionError, "permission denied"), (OSError, "cannot be read")]
)
def test_a_switch_that_cannot_be_looked_at_stops(tmp_path, monkeypatch, error, reason):
    svc = _svc(tmp_path)

    def refuse(path, *a, **kw):
        raise error("no")

    monkeypatch.setattr(fleet.os, "lstat", refuse)
    held = svc.fleet_state()["held_by"]
    monkeypatch.undo()
    assert held == [
        {"switch": "stop-file", "reason": reason},
        {"switch": "stop-flag", "reason": reason},
    ]


def test_a_restart_stays_stopped(tmp_path):
    _svc(tmp_path).fleet_stop(PERSON)
    again = _svc(tmp_path)
    _refused(lambda: again.call(AGENT, "echo.one", {"text": "a"}))
    again.fleet_start(PERSON)
    assert _svc(tmp_path).call(AGENT, "echo.one", {"text": "a"}) == "ran"


class _Up(BaseException):
    """``serve`` got as far as listening."""


def _served(tmp_path, monkeypatch) -> BrokerService:
    """The service ``hnx broker serve`` answers with after its own startup; no socket."""
    got = []

    class Server:
        def __init__(self, service, *a, **kw):
            got.append(service)

        def start(self):
            raise _Up

    monkeypatch.setattr(server, "BrokerServer", Server)
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *a: None)
    argv = ["serve", "--manifest", str(EXAMPLE), "--state", str(tmp_path / "state")]
    with pytest.raises(_Up):
        broker_cli.main([*argv, "--socket", str(tmp_path / "sock")])
    return got[0]


def test_a_start_of_serve_does_not_lose_the_flag_a_relay_set(tmp_path, monkeypatch):
    """The drill shows this with two uids only; here the relay is faked (handle_request with the
    relay's uid) and ``serve`` runs up to its socket."""
    relay = _svc(tmp_path)  # its manifest names the relay and the agent
    peers = PeerMap(relay.manifest)

    def ask(svc, uid, op, **fields):
        raw = json.dumps({"v": 1, "op": op, **fields}).encode()
        return handle_request(svc, peers, uid, raw)

    first = _served(tmp_path, monkeypatch)
    assert ask(first, RELAY, "fleet-stop", approver=APPROVER)["ok"]
    again = _served(tmp_path, monkeypatch)
    assert ask(again, RELAY, "health")["result"]["held_by"] == [
        {"switch": "stop-flag", "reason": "set"}
    ]
    call = ask(again, UID, "call", action="service.status", target="svc:queue", params={})
    assert call["error"] == "fleet-stopped", call


def test_a_start_leaves_a_stop_file_holding(tmp_path):
    svc = _svc(tmp_path)
    svc.fleet_stop(PERSON)
    (tmp_path / "fleet-stop" / "stop").write_text("")
    assert svc.fleet_start(PERSON)["held_by"] == [{"switch": "stop-file", "reason": "set"}]
    _refused(lambda: svc.call(AGENT, "echo.one", {"text": "a"}))


def test_an_agent_can_never_start_the_fleet(tmp_path):
    svc = _svc(tmp_path, allow_agent_approvers=True)
    _refused(lambda: svc.call(AGENT, "fleet.start", {}), "default-deny")
    for op in ("fleet-start", "fleet-stop", "health"):
        assert _send(svc, UID, op)["error"] == "not-an-approval-relay", op
    with pytest.raises(ValueError):
        svc.register("fleet.start", lambda: None, {})
    doc, _ = _manifest()
    doc["actions"].append(dict(STOP_ACTION, action="fleet.start"))
    assert any("operator's operation" in p for p in validate_manifest(doc, EXAMPLE.parent)[1])
    svc.fleet_stop(PERSON)
    svc.manifest["approvers"].append({"issuer": "svc", "subject": "bot", "kind": "agent"})
    for who, reason in (
        ("sso:stranger", "approval-approver-not-allowed"),
        ("svc:bot", "approval-agent-approver"),
        (AGENT, "approval-approver-not-allowed"),
    ):
        _refused(lambda who=who: svc.fleet_start(who), reason)
    out = _send(svc, RELAY, "fleet-start", approver={"issuer": "other", "subject": "operator-one"})
    assert out["error"] == "relay-issuer-mismatch"
    assert svc.fleet.stopped()
    assert _send(svc, RELAY, "fleet-start", approver=APPROVER)["result"]["fleet_stopped"] is False


def test_stops_and_starts_are_audited_with_who(tmp_path):
    svc = _svc(tmp_path)
    assert _send(svc, RELAY, "fleet-stop", approver=APPROVER)["result"]["fleet_stopped"]
    _send(svc, RELAY, "fleet-start", approver=APPROVER)
    got = [
        (r["caller"], r["operation"], r["outcome"], r.get("via"))
        for r in _records(svc)
        if r["operation"].startswith("fleet-")
    ]
    assert got == [
        (PERSON, "fleet-stop", "ok", f"uid:{RELAY}"),
        (PERSON, "fleet-start", "started", f"uid:{RELAY}"),
        (PERSON, "fleet-start", "ok", f"uid:{RELAY}"),
    ]


def test_there_is_no_start_without_a_record(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    svc.fleet_stop(PERSON)

    def full(*a):
        raise OSError(28, "full")

    monkeypatch.setattr(svc.state, "append_audit", full)
    _refused(lambda: svc.fleet_start(PERSON), "audit-unavailable")
    assert svc.fleet.stopped()
    # a stop is set all the same, and says the record is missing
    svc.fleet.start()
    _refused(lambda: svc.fleet_stop(PERSON), "audit-incomplete")
    assert svc.fleet.stopped()


def test_a_stop_that_cannot_be_stored_holds_and_says_so(tmp_path, monkeypatch):
    svc = _svc(tmp_path)

    def full():
        raise OSError(28, "full")

    monkeypatch.setattr(svc.fleet, "_write", full)
    _refused(lambda: svc.fleet_stop(PERSON), "fleet-stop-not-stored")
    assert svc.fleet_state()["held_by"] == [
        {"switch": "stop-flag", "reason": "the stop could not be stored"}
    ]
    _refused(lambda: svc.call(AGENT, "echo.one", {"text": "a"}))
    assert _records(svc, operation="fleet-stop")[-1]["outcome"] == "error"
    assert _svc(tmp_path).fleet_state()["fleet_stopped"] is False  # as the error said
    svc.fleet_start(PERSON)
    assert svc.fleet_state()["fleet_stopped"] is False


def test_an_approved_request_does_not_run_while_stopped_and_keeps_its_approval(tmp_path):
    svc = _svc(tmp_path)
    rid = svc.submit(AGENT, "service.restart", {"grace_s": 1}, target="svc:queue")
    svc.approve(rid, PERSON)
    svc.fleet_stop(PERSON)
    _refused(lambda: svc.run(AGENT, rid))
    assert svc.state.state_of(rid) == "pending"
    assert svc.approval_state(rid, svc.state.get_request(rid)["request"]) == "valid"


@pytest.mark.parametrize("op", ["call", "run"])
def test_a_stop_set_after_admission_still_holds_the_action(tmp_path, monkeypatch, op):
    svc = _svc(tmp_path)
    rid = None
    if op == "run":
        rid = svc.submit(AGENT, "service.restart", {"grace_s": 1}, target="svc:queue")
        svc.approve(rid, PERSON)
    ran = []
    monkeypatch.setattr(svc, "_execute", lambda *a: ran.append(a))
    real = svc._check_args

    def stop_meanwhile(*a):
        real(*a)
        svc.fleet.stop()

    monkeypatch.setattr(svc, "_check_args", stop_meanwhile)
    if op == "run":
        _refused(lambda: svc.run(AGENT, rid))
        assert svc.state.state_of(rid) == "pending"
    else:
        _refused(lambda: svc.call(AGENT, "echo.one", {"text": "a"}))
    assert ran == [] and not _records(svc, outcome="started")


def test_a_running_action_is_left_to_finish(tmp_path):
    svc = _svc(tmp_path)
    svc.register("slow.one", lambda: svc.fleet_stop(PERSON) and "done", {})
    svc.allow(AGENT, ["slow.one"])
    assert svc.call(AGENT, "slow.one", {}) == "done"
    assert _records(svc, action="slow.one")[-1]["outcome"] == "ok"


# -- an agent's request to stop -----------------------------------------------------------------


def test_an_agents_fleet_stop_waits_for_a_person(tmp_path):
    svc = _svc(tmp_path)
    _refused(lambda: svc.call(AGENT, "fleet.stop", {}), "approval-required")
    assert not svc.fleet.stopped()
    rid = svc.submit(AGENT, "fleet.stop", {"reason": "a decoy was read"})
    _refused(lambda: svc.run(AGENT, rid), "approval-required")
    svc.approve(rid, PERSON)
    assert not svc.fleet.stopped()
    assert svc.run(AGENT, rid)["fleet_stopped"] is True
    [rec] = _records(svc, operation="fleet-stop")
    assert rec["caller"] == AGENT and rec["request_id"] == rid and rec["approval_id"]


def test_an_agent_approvers_yes_does_not_stop_the_fleet(tmp_path):
    svc = _svc(
        tmp_path,
        allow_agent_approvers=True,
        approvers=[{"issuer": "svc", "subject": "bot", "kind": "agent"}],
    )
    rid = svc.submit(AGENT, "fleet.stop", {})
    svc.approve(rid, "svc:bot")
    _refused(lambda: svc.run(AGENT, rid), "approval-agent-approver")
    assert not svc.fleet.stopped()


@pytest.mark.parametrize(
    "change",
    [
        {"requires_approval": False},
        {"tier": "write"},
        {"handler": "builtin/lane"},
        {"action": "queue.stop"},
        {"risk": dict.fromkeys(("reversibility", "blast_radius", "sensitivity", "reach"), 0)
         | {"relaxable": True}},
    ],
)  # fmt: skip
def test_the_manifest_cannot_weaken_the_request(tmp_path, change):
    doc, _ = _manifest()
    assert validate_manifest(doc, EXAMPLE.parent)[1] == []
    doc["actions"][-1].update(change)
    doc["grants"][0]["actions"].append(doc["actions"][-1]["action"])
    assert validate_manifest(doc, EXAMPLE.parent)[1]


def test_an_unvalidated_manifest_still_holds_the_request(tmp_path):
    svc = _svc(tmp_path)
    svc.manifest["actions"][-1].update(tier="write", requires_approval=False)
    _refused(lambda: svc.call(AGENT, "fleet.stop", {}), "approval-required")
    assert not svc.fleet.stopped()


def test_the_refusal_stands_when_the_trail_cannot_take_it(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    svc.fleet_stop(PERSON)

    def full(*a):
        raise OSError(28, "full")

    monkeypatch.setattr(svc.state, "append_audit", full)
    with pytest.raises(Denied) as info:
        svc.call(AGENT, "echo.one", {"text": "a"})
    assert info.value.reason == "fleet-stopped"


# -- found by a second reader -------------------------------------------------------------------


@contextlib.contextmanager
def _listening(svc, uid):
    """The broker's request handling behind a real socket, as the peer ``uid``."""
    with tempfile.TemporaryDirectory() as short:
        path = f"{short}/broker.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(path)
        server.listen()

        def serve():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                with conn:
                    raw = conn.makefile("rb").read()
                    out = handle_request(svc, PeerMap(svc.manifest), uid, raw.rstrip(b"\n"))
                    conn.sendall(json.dumps(out).encode() + b"\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield path
        finally:
            server.shutdown(socket.SHUT_RDWR)
            server.close()
            thread.join(5)


def test_the_documented_command_stops_and_starts(tmp_path, capsys):
    svc = _svc(tmp_path)
    with _listening(svc, RELAY) as path:
        cfg = tmp_path / "fleet.yml"
        cfg.write_text(f"points:\n  broker:\n    socket: {path}\n    approver: {PERSON}\n")
        assert cli.main(["stop", "--config", str(cfg)]) == 0, capsys.readouterr().out
        assert svc.fleet.stopped()
        assert cli.main(["start", "--config", str(cfg)]) == 0, capsys.readouterr().out
        assert not svc.fleet.stopped()


@pytest.mark.parametrize("held", [True, False])
def test_a_start_that_cannot_be_made_durable_changes_nothing(tmp_path, monkeypatch, held):
    svc = _svc(tmp_path)
    if held:
        svc.fleet_stop(PERSON)

    def full(path):
        raise OSError(28, "full")

    monkeypatch.setattr(fleet, "_sync_dir", full)
    with pytest.raises(BrokerError) as info:
        svc.fleet_start(PERSON)
    assert info.value.reason == "fleet-start-not-stored"
    assert svc.fleet.stopped() is held
    assert ("stays stopped" if held else "is not stopped") in str(info.value)
    monkeypatch.undo()
    assert svc.fleet_start(PERSON)["fleet_stopped"] is False


def test_a_stop_during_admission_stores_nothing(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    admit = svc._admit

    def then_stop(*a):
        out = admit(*a)
        svc.fleet.stop()
        return out

    monkeypatch.setattr(svc, "_admit", then_stop)
    _refused(lambda: svc.submit(AGENT, "service.restart", {"grace_s": 1}, target="svc:queue"))
    assert svc.state.request_ids() == []


def test_a_stop_while_a_token_is_being_issued_issues_none(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    monkeypatch.setattr(svc, "sweep_tokens", svc.fleet.stop)  # after the first look
    monkeypatch.setitem(svc._runners, "svc:codemode-runner", None)
    _refused(
        lambda: svc.issue_token(
            "svc:codemode-runner", "req-1", sandbox_id="s", actions=["echo.one"]
        )
    )


def test_a_refused_operator_is_audited(tmp_path):
    svc = _svc(tmp_path)
    _refused(lambda: svc.fleet_stop("sso:stranger"), "approval-approver-not-allowed")
    [rec] = _records(svc, operation="fleet-stop")
    assert (rec["caller"], rec["outcome"], rec["reason"]) == (
        "sso:stranger",
        "denied",
        "approval-approver-not-allowed",
    )


def test_a_stop_holds_from_its_first_step(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    seen = []

    class Watched:
        def __enter__(self):  # before the stop has the lock, and so before it has done anything
            seen.append(svc.fleet.state())

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(svc.fleet, "_lock", Watched())
    svc.fleet.stop()
    assert seen == [
        {
            "fleet_stopped": True,
            "held_by": [{"switch": "stop-flag", "reason": "a stop is being stored"}],
        }
    ]


def test_a_stop_holds_whatever_its_writing_raises(tmp_path, monkeypatch):
    svc = _svc(tmp_path)

    def broken():
        raise MemoryError

    monkeypatch.setattr(svc.fleet, "_write", broken)
    with pytest.raises(MemoryError):
        svc.fleet.stop()
    assert svc.fleet.stopped()
