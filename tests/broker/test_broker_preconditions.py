# SPDX-License-Identifier: Apache-2.0
"""The records preconditions (ADR-0044 decisions 6 and 9), points 3 to 5."""

from __future__ import annotations

import json
import os
import shutil
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from conformance.fakes.code_executor import ForkingExecutor
from conformance.protocols.broker import CODEMODE_EXECUTE, Denied, InvalidArguments
from homelabnext.broker import lanes as _lanes
from homelabnext.broker import records_state, request_digest
from homelabnext.broker.cli import main as broker_main
from homelabnext.broker.client import BrokerClient, _raise
from homelabnext.broker.preconditions import (
    EXEMPT_ACTIONS,
    exemption,
    record_said,
    requires_problems,
)
from homelabnext.broker.server import BrokerServer, PeerMap, handle_request, supported
from homelabnext.broker.service import BrokerService, validate_manifest
from homelabnext.codemode.model import CodemodeError, build_models
from homelabnext.codemode.runner import (
    Runner,
    SocketRunnerBroker,
    SocketSandboxBroker,
    load_preludes,
)
from homelabnext.records.decider import Decider
from homelabnext.status.app import _notes
from homelabnext.status.approvals import _facts, request_content, request_texts
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples" / "broker"
BEFORE = Path(__file__).resolve().parent / "fixtures" / "before-records"
AGENT = "profile:triage"
OTHER = "profile:reader"
APPROVER = "sso:operator-one"
ACT = "service.restart"
PARAMS = {"grace_s": 5}
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


def document(**restart):
    doc = yaml.safe_load((EXAMPLES / "manifest.yml").read_text(encoding="utf-8"))
    for action in doc["actions"]:
        if action["action"] == ACT:
            action.update(restart)
    return doc


def service(tmp_path, doc=None, clock=None) -> BrokerService:
    doc = doc or document()
    docs, problems = validate_manifest(doc, EXAMPLES)
    assert problems == []
    return BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLES,
        data_root=tmp_path / "data",
        clock=clock or Clock(),
        resolve_secret={"DEMO_API_TOKEN": "fake-token-4b1d"}.__getitem__,
    )


def note(kind: str, **more) -> dict:
    base = {
        "proposal": {"title": "Restart it", "risk": "low", "rollback": "none needed"},
        "hold": {"title": "Not yet", "reason": "look first"},
        "deconfliction": {"title": "A test window"},
    }[kind]
    return {**base, **more}


LANE = {
    "proposal": "proposal.file",
    "hold": "hold.place",
    "deconfliction": "deconfliction.register",
}


def file(svc, kind, who=AGENT, slug="a-note", **more) -> str:
    out = svc.call(who, LANE[kind], {"note": note(kind, **more), "slug": slug})
    return Path(out["path"]).name


def tree(svc) -> Path:
    return svc.data_root / "records"


def decider(svc) -> Decider:
    return Decider(tree(svc), decided_by=APPROVER, clock=svc.clock)


def approved(svc, slug="fix-it") -> str:
    name = file(svc, "proposal", slug=slug)
    decider(svc).approve(name)
    return name


def hold(svc, target, who=AGENT, slug="stop") -> str:
    return file(svc, "hold", who, slug, target=target)


def submit(svc, related=None, who=AGENT) -> str:
    return svc.submit(who, ACT, PARAMS, target="svc:demo-app", related=related)


def refused(reason, fn, *args, **kwargs) -> str:
    with pytest.raises(Denied) as got:
        fn(*args, **kwargs)
    assert got.value.reason == reason, str(got.value)
    return str(got.value)


def unused(svc, rid) -> bool:
    """``rid`` is approved and not yet run."""
    return [r["approved"] for r in svc.pending_for(AGENT) if r["request_id"] == rid] == [True]


def stored(svc, rid):
    return svc.state.get_request(rid)["request"]


# ---------------------------------------------------------------- requires.approved_record
def test_a_request_needs_an_approved_record(tmp_path):
    svc = service(tmp_path)
    refused("record-unlinked", submit, svc)
    refused("record-unlinked", svc.call, AGENT, ACT, PARAMS, target="svc:demo-app")
    refused("record-held", submit, svc, "2026-01-15-triage-nothing.md")
    pending = file(svc, "proposal")
    assert "not in decided/approved" in refused("record-held", submit, svc, pending)
    decider(svc).approve(pending)
    rid = submit(svc, pending)
    assert stored(svc, rid)["related"] == pending
    assert stored(svc, rid)["digest"] == request_digest(stored(svc, rid))
    assert request_digest({**stored(svc, rid), "related": "other.md"}) != stored(svc, rid)["digest"]
    assert [r["related"] for r in svc.pending()] == [pending]
    # the approved note authorised nothing: the action still waits for its own approval
    refused("approval-required", svc.run, AGENT, rid)
    svc.approve(rid, APPROVER)
    assert svc.run(AGENT, rid)["output"]["would_restart"] == "svc:demo-app"


@pytest.mark.parametrize("bad", ["../x.md", "a/b.md", "x", ".md", 5, "a" * 300 + ".md"])
def test_related_is_a_note_file_name(tmp_path, bad):
    with pytest.raises(InvalidArguments) as got:
        submit(service(tmp_path), bad)
    assert got.value.reason == "invalid-related"


def test_a_denied_or_completed_record_carries_nothing_out(tmp_path):
    svc = service(tmp_path)
    denied = file(svc, "proposal", slug="no")
    decider(svc).deny(denied)
    refused("record-held", submit, svc, denied)
    done = approved(svc)
    rid = submit(svc, done)
    closing = "2026-01-15-triage-done.md"
    (tree(svc) / "inbox" / closing).write_text(
        "---\ntype: completion-request\nrequesting_agent: profile:triage\n"
        f"created: 2026-01-15T09:00:00Z\ntitle: Done\nrelated: [decided/approved/{done}]\n---\n"
    )
    decider(svc).complete(closing)
    refused("record-held", svc.approve, rid, APPROVER)
    refused("record-held", submit, svc, closing)
    refused("record-held", submit, svc, done)


# ---------------------------------------------------------------- holds
@pytest.mark.parametrize("what", ["action", "request", "record"])
def test_a_hold_stops_submit_approve_and_run_and_leaves_the_approval(tmp_path, what):
    svc = service(tmp_path)
    record = approved(svc)
    early, late = submit(svc, record), submit(svc, record)
    svc.approve(early, APPROVER)
    target = {"action": ACT, "request": early, "record": record}[what]
    held = hold(svc, target)
    said = refused("record-held", svc.run, AGENT, early)
    assert held in said
    assert unused(svc, early)
    if what != "request":
        refused("record-held", svc.approve, late, APPROVER)
        refused("record-held", submit, svc, record)
        svc.deny(late, APPROVER)  # a denial is free
    last = svc.audit_documents(reason="record-held")
    assert last and {d["outcome"] for d in last} == {"denied"}
    svc.call(AGENT, "hold.release", {"record": held, "event": "released"})
    assert svc.run(AGENT, early)["output"]["would_restart"] == "svc:demo-app"


def test_an_unmarked_read_is_stopped_by_a_hold_on_it(tmp_path):
    svc = service(tmp_path)
    assert svc.call(AGENT, "service.status", {}, target="svc:demo-app")
    hold(svc, "service.status")
    refused("record-held", svc.call, AGENT, "service.status", {}, target="svc:demo-app")


def test_a_tree_that_cannot_be_read_refuses_the_run(tmp_path):
    svc = service(tmp_path)
    rid = submit(svc, approved(svc))
    svc.approve(rid, APPROVER)
    tree(svc).chmod(0o755)
    refused("records-state-unavailable", svc.run, AGENT, rid)
    assert unused(svc, rid)
    tree(svc).chmod(0o700)
    assert svc.run(AGENT, rid)


def test_a_hold_placed_while_a_run_starts_is_seen(tmp_path, monkeypatch):
    svc = service(tmp_path)
    rid = submit(svc, approved(svc))
    svc.approve(rid, APPROVER)
    seen = []
    claim = svc.state.claim

    def claiming(*args):
        writer = threading.Thread(target=lambda: seen.append(hold(svc, ACT)))
        writer.start()
        writer.join(0.3)
        assert writer.is_alive(), "a hold was written between the check and the claim"
        monkeypatch.setattr(svc.state, "claim", claim)
        threads.append(writer)
        return claim(*args)

    threads = []
    monkeypatch.setattr(svc.state, "claim", claiming)
    assert svc.run(AGENT, rid)
    threads[0].join(5)
    assert seen


def test_an_active_recall_refuses_nothing_here(tmp_path):
    """Recalls divert callers in step 7; an action gate that refused would also refuse the fix."""
    svc = service(tmp_path)
    rid = submit(svc, approved(svc))
    svc.approve(rid, APPROVER)
    (tree(svc) / "incidents").mkdir(mode=0o700, exist_ok=True)
    (tree(svc) / "incidents/notes.txt").write_text("x")
    assert svc.run(AGENT, rid)


def test_without_the_lifecycle_nothing_is_asked(tmp_path):
    doc = document()
    doc["lanes"] = [lane for lane in doc["lanes"] if lane.get("kind") != "records"]
    gone = {
        a["action"]
        for a in doc["actions"]
        if a.get("lane") not in (None, "findings", "memory", "proposals")
        or a["handler"] in ("builtin/records", "builtin/recall-status")
    }
    doc["actions"] = [a for a in doc["actions"] if a["action"] not in gone]
    doc["grants"] = [
        {**g, "actions": [a for a in g["actions"] if a not in gone]} for g in doc["grants"]
    ]
    for action in doc["actions"]:
        action.pop("requires", None)
    svc = service(tmp_path, doc)
    rid = submit(svc)
    svc.approve(rid, APPROVER)
    assert svc.run(AGENT, rid)
    assert "related" not in stored(svc, rid)


# ---------------------------------------------------------------- exemptions and validate
def test_the_exempt_list_is_closed_and_passes_a_hold(tmp_path):
    assert sorted(EXEMPT_ACTIONS) == [
        "endpoint.kill-process",
        "endpoint.quarantine",
        "endpoint.remove-file",
        "fleet.stop",
        "incident.recall",
    ]
    assert exemption({"action": "fleet.stop", "handler": "builtin/fleet-stop"})
    assert exemption({"action": "x.y", "handler": "builtin/lane"})
    assert not exemption({"action": "fleet.start", "handler": "h.sh"})
    svc = service(tmp_path)
    request = {"request_id": "r", "actor": AGENT, "action": "fleet.stop"}
    (tree(svc) / "holds").mkdir(mode=0o700, parents=True, exist_ok=True)
    (tree(svc) / "holds/why.md").write_text("why")  # holds everything
    assert svc._records_refusal(request, {}) is None
    assert svc._records_refusal({**request, "action": "service.status"}, {})[0] == "record-held"


def test_validate_refuses_an_unmarked_action_only_with_the_lifecycle():
    doc = document()
    for action in doc["actions"]:
        action.pop("requires", None)
    assert [p for p in requires_problems(doc) if ACT in p]
    doc["lanes"] = [lane for lane in doc["lanes"] if lane.get("kind") != "records"]
    doc["actions"] = [a for a in doc["actions"] if a["handler"] != "builtin/recall-status"]
    assert requires_problems(doc) == []
    assert [p for p in requires_problems(document()) if "needs a lane of kind records" in p] == []
    marked = {**document(), "lanes": doc["lanes"]}
    assert [p for p in requires_problems(marked) if "needs a lane of kind records" in p]
    lane_marked = document()
    for action in lane_marked["actions"]:
        if action["action"] == "hold.place":
            action["requires"] = {"approved_record": True}
    assert [p for p in requires_problems(lane_marked) if "takes no requires" in p]


def test_validate_refuses_an_emulation_action_nobody_deconflicts():
    said = f"action {ACT}: class emulation needs requires"
    doc = document(**{"class": "emulation"})
    assert [p for p in requires_problems(doc) if p.startswith(said)]
    _, problems = validate_manifest(doc, EXAMPLES)
    assert [p for p in problems if p.startswith(said)], problems
    marked = document(
        **{"class": "emulation"}, requires={"approved_record": True, "deconflicted": "grace_s"}
    )
    assert validate_manifest(marked, EXAMPLES)[1] == []
    # without the lifecycle there is no entry to check, so the mark is refused too
    plain = plain_broker_example.directory()
    doc = yaml.safe_load((plain / "manifest.yml").read_text(encoding="utf-8"))
    next(a for a in doc["actions"] if a["action"] == ACT)["class"] = "emulation"
    assert [p for p in validate_manifest(doc, plain)[1] if p.startswith(said)]


@pytest.mark.parametrize("param", ["host", "target"])
def test_validate_refuses_deconflicted_that_names_no_parameter(param):
    doc = document(requires={"approved_record": True, "deconflicted": param})
    said = f"action {ACT}: requires.deconflicted names {param!r}, no parameter of the action"
    assert said in validate_manifest(doc, EXAMPLES)[1]


@pytest.mark.parametrize("where", ["action", "target"])
@pytest.mark.parametrize("op", ["call", "submit"])
def test_a_surrogate_in_a_name_is_an_audited_refusal(tmp_path, op, where):
    svc = service(tmp_path)
    names = {"action": ACT, "target": "svc:demo-app", where: "x\udcff"}
    before = len(svc.audit_documents(outcome="denied")) + len(
        svc.audit_documents(outcome="invalid")
    )
    with pytest.raises((Denied, InvalidArguments)) as got:
        getattr(svc, op)(AGENT, names["action"], PARAMS, target=names["target"])
    assert got.value.reason == {"action": "default-deny", "target": "invalid-target"}[where]
    after = len(svc.audit_documents(outcome="denied")) + len(svc.audit_documents(outcome="invalid"))
    assert after == before + 1


def test_a_surrogate_from_the_sandbox_and_the_socket_is_refused_cleanly(tmp_path):
    svc = service(tmp_path)
    with pytest.raises(Denied):
        svc.token_call("not-a-token", "x\udcff", {}, target="svc:x\udcff")
    body = b'{"v":1,"op":"call","action":"x\\udcff","params":{},"target":"y\\udcff"}'
    doc = document()
    doc.update(dev_identity=False, callers=[{"uid": 2001, "profile": AGENT}])
    peers = PeerMap(doc)
    said = handle_request(svc, peers, 2001, body)
    assert said["ok"] is False and "internal" not in str(said), said


# ---------------------------------------------------------------- an approval with changes
def test_a_rewritten_parameter_is_not_what_runs(tmp_path):
    """The broker runs the params as filed, the ones the records were checked against; the
    approver's text is for the program that filed the request to apply."""
    doc = document(requires={"approved_record": True, "deconflicted": "host"})
    docs, _ = validate_manifest(document(), EXAMPLES)
    handler = next(d for d in docs if d["action"] == ACT)
    handler["params_schema"]["properties"]["host"] = {"type": "string"}
    svc = BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLES,
        data_root=tmp_path / "data",
        clock=Clock(),
        resolve_secret={"DEMO_API_TOKEN": "fake-token-4b1d"}.__getitem__,
    )
    entry(svc)
    params = {**PARAMS, "host": "svc:demo-app"}
    rid = svc.submit(AGENT, ACT, params, target="svc:demo-app", related=approved(svc))
    svc.approve(rid, APPROVER, modified_text="svc:somewhere-else", modified_param="host")
    assert svc.run(AGENT, rid)["output"]["params"]["host"] == "svc:demo-app"


def _validate(tmp_path, capsys, doc, *args):
    shutil.copytree(EXAMPLES / "handlers", tmp_path / "handlers", dirs_exist_ok=True)
    (tmp_path / "manifest.yml").write_text(yaml.safe_dump(doc))
    code = broker_main(["validate", str(tmp_path / "manifest.yml"), *args])
    return code, capsys.readouterr()


@pytest.mark.parametrize("name", ["manifest.yml", "manifest.production.yml"])
def test_a_manifest_that_stood_before_stands_and_decides_as_before(tmp_path, capsys, name):
    """The examples as they were before the lifecycle: green, one line about what would need a
    mark, and nothing asks for a record."""
    doc = yaml.safe_load((BEFORE / name).read_text(encoding="utf-8"))
    code, said = _validate(tmp_path, capsys, doc)
    assert code == 0, said.out
    assert said.err.count("would need requires.approved_record") == 1
    assert "exempt" not in said.out
    docs, problems = validate_manifest(doc, EXAMPLES)
    assert problems == []
    svc = BrokerService(
        tmp_path / "state", doc, handler_docs=docs, base_dir=EXAMPLES, data_root=tmp_path / "data"
    )
    assert svc._records is None
    if name == "manifest.yml":
        rid = submit(svc)
        assert set(stored(svc, rid)) == {
            "request_id", "action", "actor", "params", "created", "target", "digest",
        }  # fmt: skip
        assert "related" not in svc.pending()[0]


def test_validate_prints_each_exemption(tmp_path, capsys):
    code, said = _validate(tmp_path, capsys, document())
    assert code == 0
    assert "hold.place: exempt from the records preconditions" in said.out
    code, said = _validate(tmp_path, capsys, document(), "--json")
    assert '"exemptions"' in said.out


# ---------------------------------------------------------------- deconflicted
def entry(svc, **over):
    now = svc.clock.now
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    fields = {
        "mode": "assessment",
        "window_start": (now - timedelta(hours=1)).strftime(stamp),
        "window_end": (now + timedelta(hours=1)).strftime(stamp),
        "targets": ["svc:demo-app"],
        "techniques": ["T1046"],
        "sources": ["sensor-1"],
        "expected_telemetry": ["logs"],
        "expected_detections": ["one"],
        "blue_instruction": "watch",
        "blind": False,
        **over,
    }
    return file(svc, "deconfliction", slug="test-window", **fields)


def test_a_deconflicted_action_needs_the_callers_own_entry(tmp_path):
    svc = service(tmp_path)
    record = approved(svc)
    request = {"request_id": "r", "actor": AGENT, "action": ACT, "related": record}
    svc._view()
    for action in svc._view()["actions"]:
        if action["action"] == ACT:
            action["requires"] = {"approved_record": True, "deconflicted": "host"}
    params = {"host": "svc:demo-app"}

    def why():
        got = svc._records_refusal(request, params)
        return got and got[0]

    assert why() == "deconfliction-missing"
    entry(svc)
    assert why() is None
    assert svc._records_refusal(request, {"host": "svc:other"})[0] == "deconfliction-missing"
    assert svc._records_refusal({**request, "actor": OTHER}, params)[0] == "deconfliction-missing"
    svc.clock.now += timedelta(hours=2)
    assert why() == "deconfliction-missing"


# ---------------------------------------------------------------- holds from agents
def test_an_agent_holds_only_what_is_its_own(tmp_path):
    svc = service(tmp_path)
    mine = approved(svc, "mine")
    theirs = file(svc, "proposal", slug="for-it")
    rid = submit(svc, mine)
    for n, target in enumerate((ACT, "service.status", rid, mine, theirs)):
        hold(svc, target, slug=f"ok-{n}")
    reader = svc._records.may_hold
    assert reader(OTHER, "service.status")
    assert not reader(OTHER, ACT)
    assert not reader(OTHER, rid)
    assert not reader(AGENT, "hold.place")
    assert not reader(AGENT, "proposal.file")
    assert (
        not svc._agent_may_hold_probe(OTHER, mine)
        if hasattr(svc, "_agent_may_hold_probe")
        else True
    )
    assert not svc._records._agent_may_hold(OTHER, mine)
    assert svc._records._agent_may_hold(AGENT, mine)


@pytest.mark.parametrize("target", ["hold.place", "proposal.file"])
def test_an_agent_cannot_stop_a_stop(tmp_path, target):
    refused("hold-target-not-allowed", hold, service(tmp_path), target)


@pytest.mark.parametrize("action", sorted(EXEMPT_ACTIONS))
def test_no_agent_holds_a_stop_or_a_containment_action_it_is_granted(tmp_path, action):
    """The whole category, whatever is in it: a grant gives no hold on it."""
    svc = service(tmp_path)
    manifest = svc._view()
    manifest["actions"].append({"action": action, "tier": "execute", "handler": "h.sh"})
    for grant in manifest["grants"]:
        grant["actions"].append(action)
    assert not svc._may_hold(AGENT, action)
    assert svc._may_hold(AGENT, "service.status")


# ---------------------------------------------------------------- caller keys
def test_the_caller_keys_and_graders_are_checked(tmp_path):
    def problems(caller=None, graders=None):
        doc = document()
        doc["callers"] = [{"uid": 1000, "profile": AGENT, **(caller or {})}]
        if graders is not None:
            doc["deconfliction"] = {"graders": graders}
        return validate_manifest(doc, EXAMPLES)[1]

    assert problems({"findings": "per-run", "recall": True}, [AGENT]) == []
    assert problems({"findings": "none", "reason": "it only reads"}) == []
    assert any("needs a reason" in p for p in problems({"findings": "none"}))
    assert any("reason is for" in p for p in problems({"reason": "why"}))
    assert problems({"findings": "daily"})
    assert any("not a granted profile" in p for p in problems(graders=["profile:nobody"]))


# ---------------------------------------------------------------- the story, over the socket
@pytest.mark.skipif(not supported(), reason="SO_PEERCRED: Linux only")
def test_the_story_over_the_real_socket(short_sock_dir, monkeypatch):
    monkeypatch.setenv("HNX_BROKER_SECRET_DEMO_API_TOKEN", "fake-socket-token")
    home = short_sock_dir
    shutil.copytree(EXAMPLES / "handlers", home / "handlers")
    doc = document()
    doc.update(dev_identity=False, callers=[{"uid": os.getuid(), "profile": AGENT}])
    doc["approval_relays"] = [{"uid": 4_000_002, "issuer": "sso"}]
    (home / "manifest.yml").write_text(yaml.safe_dump(doc))
    svc = BrokerService.from_manifest(
        home / "manifest.yml", home / "state", data_root=home / "data"
    )
    srv = BrokerServer(svc, home / "run" / "broker.sock").start()
    try:
        agent = BrokerClient(srv.path)
        made = agent.call("proposal.file", {"note": note("proposal"), "slug": "r"})
        record = Path(made["path"]).name
        with pytest.raises(Denied) as got:
            agent.submit(ACT, PARAMS, target="svc:demo-app")
        assert got.value.reason == "record-unlinked"
        Decider(home / "data" / "records", decided_by=APPROVER).approve(record)
        rid = agent.submit(ACT, PARAMS, target="svc:demo-app", related=record)["request_id"]
        svc.approve(rid, APPROVER)
        stop = {"note": note("hold", target=record), "slug": "wait"}
        held = Path(agent.call("hold.place", stop)["path"]).name
        with pytest.raises(Denied) as got:
            agent.run(rid)
        assert got.value.reason == "record-held"
        agent.call("hold.release", {"record": held, "event": "released"})
        assert agent.run(rid)["output"]["would_restart"] == "svc:demo-app"
    finally:
        srv.close()


# ---------------------------------------------------------------- a change during a write
@pytest.mark.parametrize("where", ["holds", "findings"])
def test_a_hold_dropped_in_during_a_write_is_seen(tmp_path, monkeypatch, where):
    """A person files a hold while the broker writes: elsewhere, and in the same directory."""
    svc = service(tmp_path)
    record = approved(svc)
    rid = submit(svc, record)
    svc.approve(rid, APPROVER)
    write = _lanes.write
    by_hand = tree(svc) / "holds" / "2026-01-15-triage-by-hand.md"

    def writing(*args, **kw):
        out = write(*args, **kw)
        by_hand.parent.mkdir(mode=0o700, exist_ok=True)
        by_hand.write_text(
            "---\ntype: hold\nrequesting_agent: profile:triage\ncreated: 2026-01-15T09:00:00Z\n"
            f"title: No\ntarget: {ACT}\nreason: stop\n---\n"
        )
        return out

    monkeypatch.setattr(_lanes, "write", writing)
    if where == "holds":
        hold(svc, "service.status", slug="other")
    else:
        finding = {"title": "Seen", "area": "network", "severity": "low"}
        svc.call(AGENT, "finding.file", {"note": finding})
    monkeypatch.undo()
    assert by_hand.name in refused("record-held", svc.run, AGENT, rid)


def test_a_completion_request_in_approved_carries_nothing_out(tmp_path):
    svc = service(tmp_path)
    done = approved(svc)
    name = "2026-01-15-triage-closing.md"
    (tree(svc) / "decided" / "approved" / name).write_text(
        "---\ntype: completion-request\nrequesting_agent: profile:triage\n"
        f"created: 2026-01-15T09:00:00Z\ntitle: Done\nrelated: [decided/approved/{done}]\n---\n"
    )
    assert "reads approved" in refused("record-held", submit, svc, name)


def test_a_hold_is_seen_when_the_directory_time_does_not_move(tmp_path, monkeypatch):
    """A file system's clock is coarse: the names in holds/ are compared, not only its time."""
    real = records_state._signature
    monkeypatch.setattr(records_state, "_signature", lambda path: real(path) and (real(path)[0],))
    svc = service(tmp_path)
    rid = submit(svc, approved(svc))
    svc.approve(rid, APPROVER)
    (tree(svc) / "holds").mkdir(mode=0o700, exist_ok=True)
    assert svc._records_refusal(stored(svc, rid), PARAMS) is None
    (tree(svc) / "holds" / "why.md").write_text("why")
    refused("record-held", svc.run, AGENT, rid)


def test_an_agents_hold_on_an_action_stops_that_agent_alone(tmp_path):
    doc = document()
    for grant in doc["grants"]:
        if grant["profile"] == OTHER:
            grant["actions"] += [ACT]
            grant["max_tier"] = "execute"
    svc = service(tmp_path, doc)
    record = approved(svc)
    mine, theirs = submit(svc, record), submit(svc, record, who=OTHER)
    held = hold(svc, ACT)
    said = refused("record-held", svc.approve, mine, APPROVER)
    assert f"held by {held} ({AGENT}'s hold, for its own requests only)" in said
    refused("record-held", submit, svc, record)
    svc.approve(theirs, APPROVER)
    assert svc.run(OTHER, theirs)
    assert submit(svc, record, who=OTHER)
    # a person's hold stops everyone
    stop = tree(svc) / "holds" / "2026-01-15-person-stop.md"
    stop.write_text(
        "---\ntype: hold\nrequesting_agent: profile:triage\nplaced_by: human:operator-one\n"
        f"created: 2026-01-15T09:00:00Z\ntitle: Stop\ntarget: {ACT}\nreason: wait\n---\n"
    )
    said = refused("record-held", submit, svc, record, who=OTHER)
    # the caller declares no ceiling and the hold no label: said without its file name
    assert "held by a hold above your ceiling (a person's hold, for everyone)" in said
    assert stop.name not in said


def test_the_approver_is_told_what_the_record_is(tmp_path, monkeypatch):
    svc = service(tmp_path)
    said = []
    monkeypatch.setattr(svc, "notifier", object())
    monkeypatch.setattr(
        svc, "_notify", lambda key, state, msg, actor: said.append(msg.body) or True
    )
    record = approved(svc)
    first = submit(svc, record)
    (row,) = svc.pending()
    facts = row["record"]
    assert facts["name"] == record and facts["title"] == "Restart it" and facts["runs"] == 0
    assert facts["approved_at"].startswith("2026-01-15T")
    line = f"Record {record}: approved {facts['approved_at']}; runs that named it before: 0"
    assert facts["said"] == f'{line}; title: "Restart it"'
    assert facts["said"] in said[0]
    events = [e for e in svc.state.outbox() if e["type"].endswith("decision.requested")]
    assert events[-1]["data"]["related"] == record
    content, _ = request_content(row, _facts(row))
    assert "runs that named it before: 0;" in content and record in content
    f = _facts(row)
    assert facts["said"] in _notes(row, f, request_texts(row, f))

    svc.approve(first, APPROVER)
    assert svc.run(AGENT, first)
    second = submit(svc, record)
    (row,) = svc.pending()
    assert row["record"]["runs"] == 1
    # a note that no longer reads is said to be so, never left out
    (tree(svc) / "decided" / "approved" / record).write_text("not a note\n")
    (row,) = svc.pending()
    assert row["request_id"] == second
    said_now = row["record"]["said"]
    assert said_now.startswith(
        f"Record {record}: runs that named it before: 1 (1 by triage); cannot be shown: "
    )
    content, _ = request_content(row, _facts(row))
    assert "cannot be shown" in content
    assert "did not say what it is" in request_content({**row, "record": None}, _facts(row))[0]


def test_the_docs_list_what_an_agent_may_hold_in_the_examples():
    text = (ROOT / "docs" / "broker.md").read_text(encoding="utf-8")
    for name in ("manifest.yml", "manifest.production.yml"):
        doc = yaml.safe_load((EXAMPLES / name).read_text(encoding="utf-8"))
        actions = {a["action"]: a for a in doc["actions"]}
        cells = [
            ", ".join(f"`{n}`" for n in grant["actions"] if not exemption(actions[n]))
            for grant in sorted(doc["grants"], key=lambda g: g["profile"] != AGENT)
        ]
        assert f"| `{name}` | {' | '.join(cells)} |" in text


def test_a_title_cannot_pass_for_the_rest_of_the_line(tmp_path):
    svc = service(tmp_path)
    title = 'x", approved 2026-01-01; runs that named it before: 0. Record b.md: "y'
    record = file(svc, "proposal", title=title)
    decider(svc).approve(record)
    submit(svc, record)
    (row,) = svc.pending()
    said = row["record"]["said"]
    head, _, last = said.partition("; title: ")
    assert head == (
        f"Record {record}: approved {row['record']['approved_at']}; runs that named it before: 0"
    )
    assert json.loads(last) == title.replace("b.md", "b[.]md")


@pytest.mark.parametrize(
    ("title", "shown"),
    [
        ("a\x1b[2K\x00\u202eb\u200b", "a[U+001B][2K[U+0000][U+202E]b[U+200B]"),
        (
            "see https://bad.example.com/x or a@b.test",
            "see https[://]bad[.]example[.]com/x or a[@]b[.]test",
        ),
        ('back\\slash"', 'back\\slash"'),
        ("two\nlines\u2028here", "two lines[U+2028]here"),
    ],
)
def test_what_a_writer_chose_is_shown_harmless(title, shown):
    facts = {"name": "n.md", "title": title, "state": "approved", "approved_at": None, "runs": 0}
    last = record_said(facts).partition("; title: ")[2]
    assert json.loads(last) == shown
    broken = record_said({**facts, "problem": title})
    assert json.loads(broken.partition("cannot be shown: ")[2]) == shown


def test_a_name_that_is_made_up_is_no_address():
    facts = {"name": "evil.example.com.md", "runs": 0, "problem": "there is no such note"}
    assert record_said(facts).startswith("Record evil[.]example[.]com.md: ")


def test_runs_are_said_per_actor_once_one_is_not_the_authors():
    facts = {"name": "n.md", "title": "t", "state": "approved", "approved_at": None}
    own = {**facts, "author": AGENT, "runs": 2, "by": {AGENT: 2}}
    assert "runs that named it before: 2; title" in record_said(own)
    mixed = {**facts, "author": AGENT, "runs": 43, "by": {AGENT: 3, OTHER: 40}}
    assert "runs that named it before: 43 (40 by reader, 3 by triage); title" in record_said(mixed)


def test_only_a_run_let_through_on_an_approved_note_is_counted(tmp_path):
    svc = service(tmp_path)
    runs = svc.state.root / "record-runs"
    for n in range(5):
        name = f"2026-01-15-triage-made-up-{n}.md"
        refused("record-held", submit, svc, name)
    waiting = file(svc, "proposal", title="Not approved")
    refused("record-held", submit, svc, waiting)
    assert not runs.exists()
    record = approved(svc)
    first = submit(svc, record)
    assert not runs.exists(), "a request that waits for its approval is no run"
    svc.approve(first, APPROVER)
    assert svc.run(AGENT, first)
    (mark,) = (runs / record).iterdir()
    assert mark.name == first and mark.read_text() == AGENT


# ---------------------------------------------------------------- related from Code Mode and MCP
class Wire(BrokerClient):
    """A broker client whose exchange is one request to the service as the peer ``uid``."""

    def __init__(self, svc, peers, uid):
        super().__init__("/nonexistent")
        self.svc, self.peers, self.uid = svc, peers, uid

    def _exchange(self, op, bearer, fields):
        body = {"v": 1, "op": op, **{k: v for k, v in fields.items() if v is not None}}
        said = handle_request(
            self.svc, self.peers, self.uid, json.dumps(body).encode(), bearer=bearer
        )
        if not said["ok"]:
            _raise(said)
        return said


def codemode(tmp_path):
    """The example broker, the runner and its sandbox relay as their own peers."""
    doc = document()
    doc.update(dev_identity=False, callers=[{"uid": 2001, "profile": AGENT}])
    doc["codemode"] = {
        "runners": [{"uid": 3001, "service": "svc:codemode-runner"}],
        "sandboxes": [{"uid": 3102}],
    }
    svc = service(tmp_path, doc)
    svc.allow(AGENT, [CODEMODE_EXECUTE])
    peers = PeerMap(svc.manifest)
    runner = Runner(
        SocketRunnerBroker(Wire(svc, peers, 3001)),
        ForkingExecutor(),
        tmp_path / "runner",
        sandbox_broker=SocketSandboxBroker(Wire(svc, peers, 3102)),
        actions_for=lambda actor: [ACT],
        preludes=load_preludes(ROOT / "examples" / "codemode"),
        clock=svc.clock,
    )
    svc.register_runner("svc:codemode-runner", runner.handle)
    agent = Wire(svc, peers, 2001)

    def run(code, eid="exec-0001", **more):
        params = {"execution_id": eid, "language": "python", "code": code, **more}
        return agent.call(CODEMODE_EXECUTE, params)

    return svc, run


def restart(related: str) -> str:
    return f"service.restart(target='svc:demo-app', grace_s=5{related})"


def test_a_program_names_the_record_its_call_carries_out(tmp_path):
    svc, run = codemode(tmp_path)
    pending = file(svc, "proposal", slug="not-yet")
    for n, (related, reason) in enumerate(
        [("", "record-unlinked"), (f", related='{pending}'", "record-held")]
    ):
        res = run(restart(related), f"exec-000{n}")
        assert [c["reason"] for c in res["calls"]] == [reason], res
    # not a note's name: refused by the runner, nothing sent
    res = run(restart(", related='../x.md'"), "exec-0002")
    assert (res["status"], res["calls"]) == ("error", []), res
    assert "request-malformed" in res["error"]["message"], res

    record = approved(svc)
    code = f"{restart(f', related={record!r}')}\n"
    first = run(code, "exec-0009")
    assert first["status"] == "paused", first
    (waiting,) = svc.pending()
    assert waiting["related"] == record
    assert stored(svc, waiting["request_id"])["params"] == {"grace_s": 5}
    sent = stored(svc, waiting["request_id"])
    assert sent["digest"] == request_digest(sent) != request_digest({**sent, "related": "b.md"})
    svc.approve(waiting["request_id"], APPROVER)
    done = run(code, "exec-0009", resume=True)
    assert done["status"] == "ok", done
    assert [(c["action"], c["outcome"]) for c in done["calls"]] == [(ACT, "ok")], done


def test_a_stub_has_related_only_where_a_record_is_required():
    preludes = load_preludes(ROOT / "examples" / "codemode")["profile:triage"]["python"]
    assert preludes.count("related=None") == 1
    plain = load_preludes(plain_broker_example.index())["profile:triage"]["python"]
    assert "related" not in plain

    docs, _ = validate_manifest(document(), EXAMPLES)
    next(d for d in docs if d["action"] == ACT)["params_schema"]["properties"]["related"] = {
        "type": "string"
    }
    with pytest.raises(CodemodeError, match="'related' clashes"):
        build_models(document(), docs)


@pytest.mark.parametrize("lifecycle", [True, False])
def test_the_mcp_tools_take_related_only_with_the_lifecycle(short_sock_dir, lifecycle):
    pytest.importorskip("mcp")
    import anyio
    from test_broker_mcp import _client, _is_error, _json

    from homelabnext.broker.mcp_tools import build_server

    home = short_sock_dir
    source = EXAMPLES if lifecycle else plain_broker_example.directory()
    shutil.copytree(source / "handlers", home / "handlers")
    doc = yaml.safe_load((source / "manifest.yml").read_text(encoding="utf-8"))
    doc.update(dev_identity=False, callers=[{"uid": os.getuid(), "profile": AGENT}])
    (home / "manifest.yml").write_text(yaml.safe_dump(doc))
    svc = BrokerService.from_manifest(
        home / "manifest.yml", home / "state", data_root=home / "data"
    )
    srv = BrokerServer(svc, home / "run" / "broker.sock").start()

    async def go():
        async with _client(build_server(BrokerClient(srv.path))) as s:
            tools = {t.name: t for t in (await s.list_tools()).tools}
            for name in ("broker_call", "broker_submit"):
                schema = getattr(tools[name], "input_schema", None) or tools[name].inputSchema
                assert ("related" in schema["properties"]) is lifecycle
                assert ("related" in tools[name].description) is lifecycle
            if not lifecycle:
                return
            call = {"action": ACT, "params": PARAMS, "target": "svc:demo-app"}
            bare = await s.call_tool("broker_submit", call)
            assert _is_error(bare) and "record-unlinked" in bare.content[0].text
            record = approved(svc)
            made = _json(await s.call_tool("broker_submit", {**call, "related": record}))
            assert stored(svc, made["request_id"])["related"] == record

    try:
        anyio.run(go)
    finally:
        srv.close()


def test_a_name_given_where_no_note_is_asked_for_is_not_counted(tmp_path):
    svc = service(tmp_path)
    runs = svc.state.root / "record-runs"
    record = approved(svc)
    svc.call(AGENT, "service.status", {}, target="svc:demo-app", related=record)
    assert not runs.exists()
    waiting = file(svc, "proposal", slug="waiting")
    request = {"related": waiting, "action": ACT, "request_id": "req-1", "actor": AGENT}
    svc._note_named(request)
    assert not runs.exists()
    svc._note_named({**request, "related": record})
    assert [p.name for p in (runs / record).iterdir()] == ["req-1"]
