# SPDX-License-Identifier: Apache-2.0
"""What a person does with the records through a relay (ADR-0044 decisions 2, 5, 6 and 9)."""

from __future__ import annotations

import ast
import fcntl
import hashlib
import json
import os
import select
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from conformance.protocols.broker import BrokerError
from homelabnext.broker import records_relay as relay
from homelabnext.broker.client import RECORDS_HTTP, BrokerClient
from homelabnext.broker.server import BrokerServer, PeerMap, handle_request
from homelabnext.broker.service import BrokerService, validate_manifest
from homelabnext.records import decider as _decider
from homelabnext.records import inbox
from homelabnext.records.notes import parse_note
from homelabnext.records.state import read_tree
from tests import plain_broker_example
from tests.broker.test_broker_preconditions import (
    ACT,
    AGENT,
    approved,
    decider,
    document,
    file,
    refused,
    service,
    submit,
    tree,
)

ROOT = Path(__file__).resolve().parents[2]
PERSON = "sso:operator-one"
TWO = "sso:operator-two"
UID = 4100


def people(*approvers, **more):
    """The example manifest with two approvers, one of them an agent the manifest admits."""
    doc = document()
    doc["approvers"] = list(approvers) or [
        {"issuer": "sso", "subject": "operator-one"},
        {"issuer": "sso", "subject": "operator-two"},
        {"issuer": "sso", "subject": "robot", "kind": "agent"},
        {"issuer": "sso", "subject": "triage"},
    ]
    doc["allow_agent_approvers"] = True
    doc["approval_relays"] = [{"uid": UID, "issuer": "sso"}]
    return doc | more


def do(svc, op, who=PERSON, **fields):
    return svc.records_relay(op, who, fields)


def pending(svc, name=None, ceiling="red", who=PERSON):
    fields = {"ceiling": ceiling} | ({"name": name} if name else {})
    return do(svc, "records-pending", who, **fields)["notes"]


def decide(svc, name, decision="approve", who=PERSON, ceiling="red", sha256=None, **more):
    sha256 = sha256 or pending(svc, name)[0]["sha256"]
    fields = {"name": name, "decision": decision, "ceiling": ceiling, "sha256": sha256} | more
    return do(svc, "records-decide", who, **fields)


def no(why, work, /, *args, **kwargs):
    with pytest.raises(BrokerError) as info:
        work(*args, **kwargs)
    assert info.value.reason == why, info.value
    return str(info.value)


def audited(svc):
    return [r for r in svc.audit_documents() if r["operation"] in relay.RECORDS_RELAY_OPS]


def side(svc, lane, name):
    path = tree(svc) / "decided" / lane / f"{name}.decision.json"
    return json.loads(path.read_text(encoding="utf-8"))


def files(svc):
    """Every file of the records tree with its bytes, the decider's claims apart."""
    root = tree(svc)
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file() and not p.name.startswith(".")
    }


def placed(svc, slug, front):
    """A note no lane files (a completion request, a transition), put in the inbox."""
    name = f"2026-01-15-triage-{slug}.md"
    (tree(svc) / "inbox" / name).write_text(
        f"---\nrequesting_agent: {AGENT}\ncreated: 2026-01-15T09:00:00Z\n{front}---\n"
    )
    return name


def completion(svc, *names):
    related = ", ".join(f"decided/approved/{n}" for n in names)
    return placed(svc, "done", f"type: completion-request\ntitle: Done\nrelated: [{related}]\n")


def svc_(tmp_path, doc=None):
    return service(tmp_path, doc or people())


# ---------------------------------------------------------------- deciding
def test_a_person_approves_what_was_shown(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    (entry,) = pending(svc)
    assert entry["title"] == "Restart it" and entry["requester"] == AGENT and "body" not in entry
    (whole,) = pending(svc, name)
    assert "body" in whole and whole["sha256"] == entry["sha256"]
    got = decide(svc, name)
    assert got["moved"] == [f"decided/approved/{name}"]
    said = side(svc, "approved", name)
    assert said["decided_by"] == PERSON and said["channel"] == "relay" and said["via"]
    last = audited(svc)[-1]
    assert (last["caller"], last["operation"], last["outcome"]) == (PERSON, "records-decide", "ok")
    assert last["args"]["name"] == name and pending(svc) == []
    # and the action gate sees it at once
    submit(svc, name)


def served(svc, path):
    """``svc`` on a real socket, where this test's user is seen as the relay."""
    srv = BrokerServer(svc, path)
    srv.credentials = lambda _conn: (os.getpid(), UID, os.getgid())
    srv.start()
    return srv


def test_the_relay_over_the_socket_names_its_peer(tmp_path, short_sock_dir):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    srv = served(svc, short_sock_dir / "broker.sock")
    client = BrokerClient(srv.path)
    (entry,) = client.records_pending("sso", "operator-one", ceiling="red")
    reason = None
    try:
        client.records_decide(
            "sso",
            "operator-one",
            name=name,
            decision="approve",
            sha256="sha256:" + "0" * 64,
            ceiling="red",
        )
    except BrokerError as exc:
        reason = exc.reason
    assert RECORDS_HTTP[reason] == 409
    client.records_decide(
        "sso", "operator-one", name=name, decision="deny", sha256=entry["sha256"], ceiling="red"
    )
    assert side(svc, "denied", name)["via"] == f"uid:{UID}"
    held = client.hold_place("sso", "operator-one", target=ACT, title="Stop", reason="wait")
    client.hold_release("sso", "operator-one", name=held["name"], note="over")
    raised = client.recall_raise(
        "sso", "operator-one", title="Stop all", parts={"triage": "stop"}, drill=True
    )
    client.recall_resolve("sso", "operator-one", name=raised["name"])
    # another issuer's person, and a caller, get nothing
    no("relay-issuer-mismatch", client.records_pending, "other", "x", ceiling="red")
    body = json.dumps({"v": 1, "op": "records-pending", "ceiling": "red"}).encode()
    got = handle_request(svc, PeerMap(svc.manifest), os.getuid() + 7, body)
    assert got["ok"] is False
    srv.close()


def test_the_digest_must_be_the_one_shown(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    shown = pending(svc, name)[0]["sha256"]
    path = tree(svc) / "inbox" / name
    path.write_bytes(path.read_bytes() + b"more\n")
    before = files(svc)
    no("records-digest-mismatch", decide, svc, name, sha256=shown)
    assert files(svc) == before
    assert audited(svc)[-1]["reason"] == "records-digest-mismatch"


@pytest.mark.parametrize(
    ("who", "reason"),
    [
        ("sso:nobody", "approval-approver-not-allowed"),
        ("sso:robot", "records-agent-decider"),
        ("sso:triage", "records-agent-decider"),
        ("sso:reader", "records-agent-decider"),
    ],
)
@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_who_may_not_decide(tmp_path, who, reason, decision):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    sha = pending(svc, name)[0]["sha256"]
    before = files(svc)
    no(reason, decide, svc, name, decision, who=who, sha256=sha)
    assert files(svc) == before
    assert (audited(svc)[-1]["outcome"], audited(svc)[-1]["reason"]) == ("denied", reason)


def test_no_one_decides_their_own_note(tmp_path):
    svc = service(tmp_path, people({"issuer": "sso", "subject": "other"}))
    name = file(svc, "proposal", title="Mine")
    path = tree(svc) / "inbox" / name
    path.write_text(path.read_text().replace(AGENT, "profile:other"))
    sha = pending(svc, name, who="sso:other")[0]["sha256"]
    no("approval-self-approved", decide, svc, name, who="sso:other", sha256=sha)
    assert (tree(svc) / "inbox" / name).exists()


def test_a_note_above_the_ceiling_shows_no_text_and_is_not_decided(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Secret plan", tlp="amber")
    for asked in (None, name):
        (entry,) = pending(svc, asked, ceiling="green")
        assert entry["hidden"] and entry["tlp"] == "amber"
        given = {"date", "type", "requester", "sha256", "tlp", "hidden"}
        assert set(entry) == given | ({"name"} if asked else set())
    no("records-ceiling", decide, svc, name, ceiling="green", sha256=entry["sha256"])
    assert (tree(svc) / "inbox" / name).exists()
    decide(svc, name, ceiling="amber")
    # no label reads red
    unlabelled = file(svc, "proposal", slug="plain", title="Plain")
    assert pending(svc, unlabelled, ceiling="amber")[0]["hidden"]
    for bad in (None, "", "purple"):
        no("request-invalid", do, svc, "records-pending", ceiling=bad)


def test_a_completion_moves_all_its_items_or_none(tmp_path):
    svc = svc_(tmp_path)
    one, two = approved(svc), approved(svc, slug="second")
    req = completion(svc, one, two)
    (entry,) = [n for n in pending(svc) if n["name"] == req]
    assert [r["name"] for r in entry["related"]] == [one, two]
    sha = entry["sha256"]
    held = (tree(svc) / "decided" / "approved" / two).read_bytes()
    (tree(svc) / "decided" / "approved" / two).unlink()
    before = files(svc)
    no("records-related-missing", decide, svc, req, "complete", sha256=sha)
    assert files(svc) == before
    (tree(svc) / "decided" / "approved" / two).write_bytes(held)
    no("records-not-decidable", decide, svc, req, "approve", sha256=sha)
    got = decide(svc, req, "complete", sha256=sha, note="built")
    assert len(got["moved"]) == 3
    assert side(svc, "completed", one)["completion"] == req
    assert side(svc, "completed", one)["via"] == "in-process"


def test_a_completion_above_the_ceiling_or_over_ones_own_item_is_refused(tmp_path):
    svc = svc_(tmp_path)
    one = file(svc, "proposal", title="Red one")
    decide(svc, one)
    req = completion(svc, one)
    path = tree(svc) / "inbox" / req
    path.write_text(path.read_text().replace("title: Done", "title: Done\ntlp: clear"))
    sha = pending(svc, req)[0]["sha256"]
    no("records-ceiling", decide, svc, req, "complete", ceiling="clear", sha256=sha)
    item = tree(svc) / "decided" / "approved" / one
    item.write_text(item.read_text().replace(AGENT, "profile:operator-one"))
    no("approval-self-approved", decide, svc, req, "complete", sha256=sha)


def test_what_a_relay_does_not_decide(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    sha = pending(svc, name)[0]["sha256"]
    for fields in (
        {"decision": "maybe"},
        {"sha256": "abc"},
        {"name": "../x.md"},
        {"decision": "approve", "note": "why"},
        {"note": "x" * 3000, "decision": "deny"},
    ):
        given = {"name": name, "decision": "approve", "sha256": sha, "ceiling": "red"} | fields
        no("request-invalid", do, svc, "records-decide", **given)
    no("request-invalid", do, svc, "records-decide", name=name, surprise="x")
    no("record-not-found", decide, svc, "2026-01-15-triage-none.md", sha256=sha)
    no("record-not-found", pending, svc, "2026-01-15-triage-none.md")
    example = ROOT / "schemas/records/examples/note.register-transition.md"
    transition = "2026-01-15-example-checker-retire.md"
    (tree(svc) / "inbox" / transition).write_bytes(example.read_bytes())
    no("records-decided-elsewhere", decide, svc, transition)
    decide(svc, name, sha256=sha)
    no("records-state-conflict", decide, svc, name, sha256=sha)
    bad = tree(svc) / "inbox" / "2026-01-15-triage-bad.md"
    bad.write_text("not a note\n")
    assert {"name": bad.name, "problem": "unreadable"} in pending(svc)
    no("records-note-invalid", decide, svc, bad.name, sha256=sha)


# ---------------------------------------------------------------- holds and recalls
def test_a_persons_hold_stops_the_action_until_a_person_releases_it(tmp_path):
    svc = svc_(tmp_path)
    record = approved(svc)
    held = do(svc, "hold-place", target=ACT, title="Stop", reason="wait")["name"]
    said = refused("record-held", submit, svc, record)
    assert "a person's hold, for everyone" in said
    assert do(svc, "hold-release", name=held, note="over")["event"] == "released"
    submit(svc, record)
    no("records-state-conflict", do, svc, "hold-release", name=held)
    ops = [(r["operation"], r["outcome"]) for r in audited(svc)]
    assert ("hold-place", "ok") in ops and ("hold-release", "ok") in ops
    assert ("hold-release", "invalid") in ops


def test_a_hold_that_would_stop_nothing_is_not_filed(tmp_path):
    svc = svc_(tmp_path)
    before = files(svc)
    for target in ("fleet.stop", "memory.write"):
        no("records-hold-exempt", do, svc, "hold-place", target=target, title="t", reason="r")
    no("hold-target-unknown", do, svc, "hold-place", target="no.such", title="t", reason="r")
    no(
        "approval-approver-not-allowed",
        do,
        svc,
        "hold-place",
        "sso:nobody",
        target=ACT,
        title="t",
        reason="r",
    )
    no("request-invalid", do, svc, "hold-place", target=ACT, title="t")
    no(
        "records-note-invalid",
        do,
        svc,
        "hold-place",
        target=ACT,
        title="t",
        reason="r",
        until="soon",
    )
    assert files(svc) == before


def test_a_person_raises_and_resolves_a_recall(tmp_path):
    svc = svc_(tmp_path)
    name = do(svc, "recall-raise", title="Stop", parts={"triage": "stop"}, drill=True)["name"]
    assert svc._records.fold(now=svc._now()).active_recalls == (name,)
    no("record-not-found", do, svc, "hold-release", name=name)
    do(svc, "recall-resolve", name=name)
    assert svc._records.fold(now=svc._now()).active_recalls == ()
    for fields in ({"parts": {}}, {"drill": "yes"}, {"parts": {"triage": 1}}):
        given = {"title": "t", "parts": {"triage": "x"}, "drill": False} | fields
        no("request-invalid", do, svc, "recall-raise", **given)
    no(
        "records-note-invalid",
        do,
        svc,
        "recall-raise",
        title="t",
        parts={"No Role": "x"},
        drill=False,
    )


def test_without_the_lifecycle_every_operation_is_off(tmp_path):
    base = plain_broker_example.directory()
    doc = yaml.safe_load((base / "manifest.yml").read_text(encoding="utf-8"))
    doc["approvers"] = people()["approvers"]
    docs, problems = validate_manifest(doc, base)
    assert problems == []
    svc = BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=base,
        data_root=tmp_path / "data",
        resolve_secret={"DEMO_API_TOKEN": "fake-token-4b1d"}.__getitem__,
    )
    for op in relay.RECORDS_RELAY_OPS:
        no("records-off", do, svc, op)
    svc.hold_served_lock()
    assert not (svc.state.root / "broker.lock").exists()


def test_a_tree_that_cannot_be_read_refuses(tmp_path, monkeypatch):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    sha = pending(svc, name)[0]["sha256"]
    (tree(svc)).chmod(0o755)
    svc._records.changed()
    no("records-state-unavailable", decide, svc, name, sha256=sha)
    assert (tree(svc) / "inbox" / name).exists()


# ---------------------------------------------------------------- the command line
def test_the_command_line_needs_break_glass_on_a_served_tree(tmp_path, capsys):
    svc = svc_(tmp_path)
    one, two = (file(svc, "proposal", slug=t) for t in ("one", "two"))
    argv = ["approve", one, "--root", str(tree(svc)), "--by", "operator"]
    assert not _decider.served(tree(svc))
    svc.hold_served_lock()
    assert _decider.served(tree(svc))
    assert _decider.main(argv) == 1 and "--break-glass" in capsys.readouterr().err
    assert (tree(svc) / "inbox" / one).exists()
    assert _decider.main([*argv, "--break-glass"]) == 0
    assert side(svc, "approved", one)["channel"] == "cli"
    assert not read_tree(tree(svc)).unreadable
    os.close(svc._served_fd)  # the broker is gone
    assert _decider.main(["approve", two, *argv[2:]]) == 0
    assert "channel" not in side(svc, "approved", two)


def test_a_mark_that_cannot_be_followed_reads_as_served(tmp_path):
    (tmp_path / ".served").mkdir()
    assert _decider.served(tmp_path)
    assert not _decider.served(tmp_path / "none")


# ---------------------------------------------------------------- who imports the decider
def test_only_the_broker_service_imports_the_decider():
    code = (
        "import sys, homelabnext.records, homelabnext.records.agent, homelabnext.broker.client,"
        " homelabnext.agent, homelabnext.broker.server, homelabnext.broker.service\n"
        "assert 'homelabnext.records.decider' not in sys.modules\n"
        "print('isolated')\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": str(ROOT), "PATH": ""},
    )
    assert out.stdout.strip() == "isolated", out.stderr
    importers = set()
    for folder in ("agent", "broker", "codemode", "mcp"):
        for path in (ROOT / "homelabnext" / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom | ast.Import):
                    names = [a.name for a in node.names]
                    names.append(getattr(node, "module", None) or "")
                    if any(n.split(".")[-1] == "decider" for n in names):
                        importers.add(path.relative_to(ROOT / "homelabnext").as_posix())
    assert importers == {"broker/records_relay.py", "broker/records_state.py"}


# ---------------------------------------------------------------- killed at each line
def _killed_at(line: int, work, names) -> bool:
    """Run ``work`` in a child that dies before the ``line``-th line it runs in ``names``."""
    pid = os.fork()
    if not pid:
        seen = [0]

        def trace(frame, event, arg):
            if frame.f_code.co_filename not in names:
                return None
            if event == "line":
                seen[0] += 1
                if seen[0] == line:
                    os._exit(9)
            return trace

        try:
            sys.settrace(trace)
            work()
        finally:
            os._exit(0)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9


def _disk(root: Path) -> str:
    """The digest of every name, kind, mode and content under ``root``."""
    seen = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        body = path.read_bytes() if stat.S_ISREG(info.st_mode) else b""
        seen.update(repr((str(path.relative_to(root)), info.st_mode, body)).encode())
    return seen.hexdigest()


def _kill_points(work, names, root: Path) -> list[int]:
    """Run ``work`` once in a child and answer the lines it is worth killing at: each one before
    which the disk is not as it was before the line above, and one past the last. A process that
    dies leaves the disk and nothing else, so a kill at any other line repeats the one before."""
    out, into = os.pipe()
    pid = os.fork()
    if not pid:
        seen, last, points = 0, None, []

        def trace(frame, event, arg):
            nonlocal seen, last
            if frame.f_code.co_filename not in names:
                return None
            if event == "line":
                seen += 1
                now = _disk(root)
                if now != last:
                    last = now
                    points.append(seen)
            return trace

        try:
            sys.settrace(trace)
            work()
            sys.settrace(None)
            os.write(into, json.dumps([*points, seen + 1]).encode())
        finally:
            os._exit(0)
    os.close(into)
    with os.fdopen(out, "rb") as fh:
        got = fh.read()
    os.waitpid(pid, 0)
    return json.loads(got)


def _sound(root: Path) -> None:
    for lane in ("approved", "denied", "completed"):
        for note in (root / "decided" / lane).glob("*.md"):
            assert (note.parent / f"{note.name}.decision.json").is_file(), note
    assert not read_tree(root).unreadable


def _prepared(tmp_path, what):
    """A service and the relay operation ``what`` on it."""
    svc = svc_(tmp_path)
    if what == "complete":
        one, two = approved(svc), approved(svc, slug="second")
        req = completion(svc, one, two)
        sha = pending(svc, req)[0]["sha256"]
        return svc, lambda s: decide(s, req, "complete", sha256=sha), 3
    if what == "hold-place":
        return svc, lambda s: do(s, "hold-place", target=ACT, title="t", reason="r"), 1
    held = do(svc, "hold-place", target=ACT, title="t", reason="r")["name"]
    return svc, lambda s: do(s, "hold-release", name=held), 1


@pytest.mark.parametrize("what", ["complete", "hold-place", "hold-release"])
def test_a_kill_at_every_line_leaves_the_tree_sound_and_the_work_can_be_done(tmp_path, what):
    import shutil

    svc, work, expect = _prepared(tmp_path, what)
    root = tree(svc)
    kept = tmp_path / "kept"
    shutil.copytree(root, kept)
    names = {relay.__file__, inbox.__file__} if what != "complete" else {_decider.__file__}

    def fresh() -> None:
        shutil.rmtree(root)
        shutil.copytree(kept, root)
        svc._records.changed()
        svc._records.fold(now=svc._now())

    points = _kill_points(lambda: work(svc), names, root)
    for line in points:
        fresh()
        killed = _killed_at(line, lambda: work(svc), names)
        _decider.recover_claims(root)
        _sound(root)
        svc._records.changed()
        folded = svc._records.fold(now=svc._now())
        assert not folded.blockers
        if not killed:
            break
        done = what == "hold-place" and len(list((root / "holds").glob("*.md"))) == 1
        done |= what == "hold-release" and bool(list((root / "holds").rglob("*-released-*.yml")))
        done |= what == "complete" and len(list((root / "decided/completed").glob("*.md"))) == 3
        if not done:
            work(svc)  # doing it again finishes it
    else:
        pytest.fail("never ran to the end")
    assert len(points) > expect


def test_a_field_an_operation_does_not_take_is_refused(tmp_path):
    no("request-invalid", do, svc_(tmp_path), "records-pending", ceiling="red", surprise="x")


def test_a_note_an_event_has_decided_and_a_task_are_not_decided(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", title="Restart it")
    events = tree(svc) / "inbox" / f"{name.removesuffix('.md')}.events"
    events.mkdir()
    (events / "20260115T090000Z-decision-human-sso-operator-two.yml").write_text(
        "event: decision\ndecision: deny\nby: human:sso:operator-two\nat: '2026-01-15T09:00:00Z'\n"
    )
    no("records-not-decidable", decide, svc, name)
    task = "2026-01-15-triage-look.md"
    example = ROOT / "schemas/records/examples/note.task.md"
    (tree(svc) / "inbox" / task).write_bytes(example.read_bytes())
    no("records-not-decidable", decide, svc, task)


def test_a_hold_that_ran_out_is_not_released_again(tmp_path):
    svc = svc_(tmp_path)
    held = do(svc, "hold-place", target=ACT, title="t", reason="r", until="2026-01-15T11:00:00Z")
    svc.clock.now += timedelta(hours=2)
    no("records-state-conflict", do, svc, "hold-release", name=held["name"])


def test_a_note_larger_than_the_front_matter_allows_is_not_filed(tmp_path):
    svc = svc_(tmp_path)
    before = files(svc)
    parts = {f"role-{n}": "x" * 2000 for n in range(10)}
    no("records-note-invalid", do, svc, "recall-raise", title="t", parts=parts, drill=True)
    assert files(svc) == before


# ---------------------------------------------------------------- a hold that stops nothing
def _by_person(svc, target, **more):
    return do(svc, "hold-place", target=target, title="t", reason="r", **more)["name"]


def _by_agent(svc, target, **more):
    return file(svc, "hold", target=target, **more)


def _held_target(svc, name):
    return parse_note((tree(svc) / "holds" / name).read_text(encoding="utf-8"))[0]["target"]


PLACED = pytest.mark.parametrize("place", [_by_person, _by_agent], ids=["person", "agent"])


def test_a_hold_names_the_one_thing_in_its_real_spelling(tmp_path):
    svc = svc_(tmp_path)
    record = approved(svc)
    rid = submit(svc, record)
    for place in (_by_person, _by_agent):
        for said, real in ((ACT.title(), ACT), (record.removesuffix(".md").upper(), record)):
            name = (
                place(svc, said, slug=f"s{len(files(svc))}")
                if place is _by_agent
                else place(svc, said)
            )
            assert _held_target(svc, name) == real
    assert _held_target(svc, _by_person(svc, rid.upper())) == rid


@pytest.mark.parametrize("target", ["Hold.Place", "hold.place", "FLEET.STOP"])
def test_a_persons_hold_on_an_exempt_action_in_any_spelling_is_not_filed(tmp_path, target):
    svc = svc_(tmp_path)
    before = files(svc)
    no("records-hold-exempt", _by_person, svc, target)
    assert files(svc) == before


@PLACED
@pytest.mark.parametrize("until", ["2001-01-01T00:00:00Z", "2026-01-15T10:00:00Z"])
def test_a_hold_that_has_already_run_out_is_not_filed(tmp_path, place, until):
    svc = svc_(tmp_path)
    before = files(svc)
    no("records-hold-spent", place, svc, ACT, until=until)
    assert files(svc) == before


@PLACED
@pytest.mark.parametrize("how", ["denied", "completed"])
def test_a_hold_on_a_record_that_is_over_is_not_filed(tmp_path, place, how):
    svc = svc_(tmp_path)
    if how == "denied":
        record = file(svc, "proposal", slug="no")
        decider(svc).deny(record)
    else:
        record = approved(svc)
        req = completion(svc, record)
        decider(svc).complete(req)
    before = files(svc)
    no("records-hold-spent", place, svc, record)
    assert files(svc) == before


@pytest.mark.parametrize("kind", ["hold", "recall"])
def test_a_hold_on_a_released_hold_or_a_resolved_recall_is_not_filed(tmp_path, kind):
    svc = svc_(tmp_path)
    if kind == "hold":
        name = _by_person(svc, ACT)
        do(svc, "hold-release", name=name)
    else:
        name = do(svc, "recall-raise", title="Stop", parts={"triage": "stop"}, drill=True)["name"]
        do(svc, "recall-resolve", name=name)
    before = files(svc)
    no("records-hold-spent", _by_person, svc, name)
    assert files(svc) == before


@PLACED
@pytest.mark.parametrize("how", ["done", "denied", "cancelled"])
def test_a_hold_on_a_request_that_is_over_is_not_filed(tmp_path, place, how):
    svc = svc_(tmp_path)
    rid = submit(svc, approved(svc))
    if how == "done":
        svc.approve(rid, PERSON)
        svc.run(AGENT, rid)
    elif how == "denied":
        svc.deny(rid, PERSON)
    else:
        svc.cancel(AGENT, rid)
    before = files(svc)
    no("records-hold-spent", place, svc, rid)
    assert files(svc) == before


@PLACED
def test_what_still_can_be_stopped_is_held(tmp_path, place):
    svc = svc_(tmp_path)
    waiting = file(svc, "proposal", slug="waiting")
    record = approved(svc)
    pending_rid, ready = submit(svc, record), submit(svc, record)
    svc.approve(ready, PERSON)
    for n, target in enumerate((waiting, record, pending_rid, ready)):
        place(svc, target, **({"slug": f"h{n}"} if place is _by_agent else {}))
    refused("record-held", svc.run, AGENT, ready)


# ---------------------------------------------------------------- the served mark
def _broker_process(svc):
    """A child that serves ``svc``'s tree until told to end: (pid, says, end)."""
    said_r, said_w = os.pipe()
    end_r, end_w = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            os.close(end_w)
            svc.hold_served_lock()
            os.write(said_w, b"up")
            os.read(end_r, 1)
        finally:
            os._exit(0)
    os.close(said_w)
    os.close(end_r)
    return pid, said_r, end_w


def _is_up(child, wait=10.0) -> bool:
    return bool(select.select([child[1]], [], [], wait)[0]) and os.read(child[1], 2) == b"up"


def _ends(child):
    os.write(child[2], b"x")  # a byte, not end of file: a later child holds this pipe too
    os.close(child[2])
    os.waitpid(child[0], 0)


@pytest.mark.parametrize("first", [0, 1])
def test_a_tree_is_served_while_either_of_two_brokers_lives(tmp_path, first):
    svc = svc_(tmp_path)
    brokers = [_broker_process(svc)]
    assert _is_up(brokers[0])
    brokers.append(_broker_process(svc))
    assert _is_up(brokers[1])
    assert _decider.served(tree(svc))
    _ends(brokers[first])
    assert _decider.served(tree(svc)), "the other one still serves"
    _ends(brokers[1 - first])
    assert not _decider.served(tree(svc))


def test_a_broker_that_starts_during_a_probe_still_marks_the_tree(tmp_path):
    svc = svc_(tmp_path)
    fd = os.open(svc.state.root / "broker.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)  # a probe, held long enough to be met
    child = _broker_process(svc)
    try:
        assert not _is_up(child, 0.3), "it waits for the lock"
        fcntl.flock(fd, fcntl.LOCK_UN)  # the child inherited the descriptor
        assert _is_up(child)
        assert _decider.served(tree(svc))
    finally:
        _ends(child)


# ---------------------------------------------------------------- above the ceiling
SECRET = "rotate-the-signing-key"


def _everything(got) -> str:
    return json.dumps(got, default=str)


def test_a_note_above_the_ceiling_is_listed_without_its_name(tmp_path):
    svc = svc_(tmp_path)
    name = file(svc, "proposal", slug=SECRET, title="Rotate it", tlp="amber")
    (entry,) = pending(svc, ceiling="green")
    assert set(entry) == {"date", "type", "requester", "sha256", "tlp", "hidden"}
    assert entry["date"] == "2026-01-15" and SECRET not in _everything(entry)
    (asked,) = pending(svc, name, ceiling="green")
    assert asked["name"] == name and set(asked) == set(entry) | {"name"}


@pytest.mark.parametrize("there", [True, False])
def test_an_item_above_the_ceiling_is_never_named(tmp_path, there):
    svc = svc_(tmp_path)
    one = file(svc, "proposal", slug=SECRET, title="Rotate it")
    decide(svc, one)
    req = completion(svc, one)
    path = tree(svc) / "inbox" / req
    path.write_text(path.read_text().replace("title: Done", "title: Done\ntlp: clear"))
    if not there:
        (tree(svc) / "decided" / "approved" / one).unlink()
    seen = len(audited(svc))  # the viewer typed the name to approve it, above
    for asked in (None, req):
        assert SECRET not in _everything(pending(svc, asked, ceiling="clear"))
    sha = pending(svc, req, ceiling="clear")[0]["sha256"]
    why = "records-ceiling" if there else "records-related-missing"
    said = no(why, decide, svc, req, "complete", ceiling="clear", sha256=sha)
    assert SECRET not in said and SECRET not in _everything(audited(svc)[seen:])
    if there:  # the request is under the ceiling, and a denial moves no item
        assert decide(svc, req, "deny", ceiling="clear", sha256=sha)["decision"] == "deny"


@pytest.mark.parametrize(
    "front",
    [
        "tlp: SECRETVALUE\ntitle: t\n",
        "title: t\nrisk: SECRETVALUE\nrollback: none\n",
        "title: t\nrisk: low\nrollback: none\nSECRETVALUE: 1\nSECRETVALUE: 2\n",
    ],
)
def test_no_error_quotes_what_a_note_that_is_not_valid_holds(tmp_path, front):
    svc = svc_(tmp_path)
    (tree(svc) / "inbox").mkdir(parents=True, exist_ok=True)
    name = placed(svc, "bad", f"type: proposal\n{front}")
    said = no("records-note-invalid", decide, svc, name, sha256="sha256:" + "0" * 64)
    assert "SECRETVALUE" not in said and "SECRETVALUE" not in _everything(audited(svc))
    for ceiling in ("clear", "red"):
        got = _everything(pending(svc, ceiling=ceiling))
        assert "SECRETVALUE" not in got and (name in got) == (ceiling == "red")


# ---------------------------------------------------------------- the one door
LONE = "a\udcff"


@pytest.mark.parametrize(
    ("op", "fields"),
    [
        ("recall-raise", {"title": LONE, "parts": {"triage": "x"}, "drill": True}),
        ("recall-raise", {"title": "t", "parts": {"triage": LONE}, "drill": True}),
        ("recall-raise", {"title": "t", "parts": {LONE: "x"}, "drill": True}),
        ("recall-raise", {"title": "t", "parts": {"triage": "x"}, "drill": True, "body": LONE}),
        ("hold-place", {"target": LONE, "title": "t", "reason": "r"}),
        ("hold-place", {"target": ACT, "title": "t", "reason": LONE}),
        ("hold-place", {"target": ACT, "title": "t", "reason": "r", "until": LONE}),
        ("hold-release", {"name": "x.md", "note": LONE}),
        ("records-pending", {"ceiling": LONE}),
    ],
)
def test_text_that_is_no_utf_8_is_refused_and_audited(tmp_path, op, fields):
    svc = svc_(tmp_path)
    before = files(svc)
    no("request-invalid", do, svc, op, **fields)
    assert files(svc) == before
    assert (audited(svc)[-1]["outcome"], audited(svc)[-1]["reason"]) == (
        "invalid",
        "request-invalid",
    )


def test_a_fault_at_the_door_is_audited_before_it_goes_up(tmp_path, monkeypatch):
    svc = svc_(tmp_path)

    def broken(*_):
        raise KeyError("x")

    monkeypatch.setattr(svc, "_recall_raise", broken)
    with pytest.raises(KeyError):
        do(svc, "recall-raise", title="t", parts={"triage": "x"}, drill=True)
    assert (audited(svc)[-1]["outcome"], audited(svc)[-1]["reason"]) == ("error", "internal-error")


def test_an_item_of_an_item_above_the_ceiling_is_not_named_either(tmp_path):
    svc = svc_(tmp_path)
    hidden = file(svc, "proposal", slug=SECRET, title="Rotate it")
    decide(svc, hidden)
    middle = "2026-01-15-triage-middle.md"
    (tree(svc) / "decided" / "approved" / middle).write_text(
        f"---\ntype: proposal\nrequesting_agent: {AGENT}\ncreated: 2026-01-15T09:00:00Z\n"
        f"title: m\nrisk: low\nrollback: none\ntlp: clear\nrelated: [{hidden}]\n---\n"
    )
    req = completion(svc, middle)
    path = tree(svc) / "inbox" / req
    path.write_text(path.read_text().replace("title: Done", "title: Done\ntlp: clear"))
    (entry,) = pending(svc, req, ceiling="clear")
    assert entry["related"][0]["frontmatter"]["related"] == []
    assert SECRET not in _everything(entry)
