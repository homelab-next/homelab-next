# SPDX-License-Identifier: Apache-2.0
"""The records lanes and the broker's kept state of its records tree (ADR-0044 decisions 2 and 4):
each refusal beside the write it lets through, and the kept state against a fresh fold."""

from __future__ import annotations

import os
import random
import shutil
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from conformance.protocols.broker import BrokerError, Denied
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import lanes as _lanes
from homelabnext.broker.cli import main as broker_main
from homelabnext.broker.service import BrokerService, validate_manifest
from homelabnext.records.agent import Records
from homelabnext.records.notes import NoteError
from homelabnext.records.state import fold, read_tree
from homelabnext.registers.events import render_event

TRIAGE, OTHER = "profile:triage", "profile:scribe"
EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "broker"
NOTE_LANES = {
    "proposals": {"kind": "records-inbox"},
    "findings": {"kind": "records", "dir": "findings", "note_types": ["finding"]},
    "tasks": {
        "kind": "records",
        "dir": "tasks",
        "note_types": ["task"],
        "transitions": ["update", "close"],
    },
    "holds": {
        "kind": "records",
        "dir": "holds",
        "note_types": ["hold"],
        "transitions": ["released"],
    },
    "acks": {"kind": "records", "dir": "incidents", "note_types": ["recall-ack"]},
    "ledger": {
        "kind": "records",
        "dir": "deconfliction",
        "note_types": ["deconfliction"],
        "transitions": ["close"],
    },
}
UNTIL = "2026-06-01T00:00:00Z"


#: (lane, what) -> the action that writes it; any other lane's one action is ``<lane>.file``
ACTIONS = {
    ("proposals", "note"): "proposal.file",
    ("findings", "note"): "finding.file",
    ("tasks", "note"): "task.file",
    ("tasks", "update"): "task.update",
    ("tasks", "close"): "task.close",
    ("holds", "note"): "hold.place",
    ("holds", "released"): "hold.release",
    ("acks", "note"): "recall.ack",
    ("ledger", "note"): "deconfliction.register",
    ("ledger", "close"): "deconfliction.close",
}


TASK_ACTIONS = ["task.file", "task.update", "task.close"]


def action_of(lane: str, params: dict) -> str:
    what = params.get("event") if "record" in params else "note"
    named = [a for (of, _), a in ACTIONS.items() if of == lane]
    return ACTIONS.get((lane, what), named[0] if named else f"{lane}.file")


def manifest(lanes=NOTE_LANES, **over) -> dict:
    docs = [{"name": name, "root": "records", "max_bytes": 65536, **d} for name, d in lanes.items()]
    actions = [
        {
            "action": action,
            "tier": "write",
            "handler": "builtin/lane",
            "lane": d["name"],
            "requires_approval": False,
        }
        for d in docs
        for action in [a for (of, _), a in ACTIONS.items() if of == d["name"]]
        or [f"{d['name']}.file"]
    ]
    actions.append(
        {
            "action": "service.status",
            "tier": "read",
            "handler": "handlers/service-status.sh",
            "requires_approval": False,
        }
    )
    names = [a["action"] for a in actions]
    return {
        "manifest_id": "records-test",
        "default": "deny",
        "mode": "enforce",
        "dev_identity": True,
        "lanes": docs,
        "actions": actions,
        "handler_docs": ["handlers/service-status.handler.json"],
        "grants": [{"profile": p, "actions": names, "max_tier": "write"} for p in (TRIAGE, OTHER)],
        **over,
    }


class Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)

    def __call__(self):
        return self.now


def service(tmp_path, doc=None, clock=None) -> BrokerService:
    doc = doc or manifest()
    docs, problems = validate_manifest(doc, EXAMPLES)
    assert problems == []
    return BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLES,
        data_root=tmp_path / "data",
        clock=clock or Clock(),
    )


def tree(svc) -> Path:
    return svc.data_root / "records"


def file(svc, lane, note, who=TRIAGE, **params) -> str:
    out = svc.call(who, action_of(lane, {"note": note}), {"note": note, **params})
    return Path(out["path"]).name


def proposal(**over):
    return {"title": "Raise the threshold", "risk": "low", "rollback": "revert", **over}


def hold(target, **over):
    return {"title": "Not yet", "target": target, "reason": "waiting", **over}


def task(**over):
    return {
        "title": "Answer the question",
        "assigned_to": "scribe",
        "done_when": "the question is answered in a note",
        "expires": "2026-03-01T00:00:00Z",
        **over,
    }


def refused(svc, lane, params, reason, who=TRIAGE):
    before = snapshot(svc)
    with pytest.raises(Exception) as info:
        svc.call(who, action_of(lane, params), params)
    assert getattr(info.value, "reason", None) == reason, str(info.value)
    assert snapshot(svc) == before, "a refused write changed the tree"
    said = svc.audit_documents(reason=reason)
    assert said and all(schema_errors("broker", "audit", d) == [] for d in said)


def snapshot(svc):
    root = tree(svc)
    return sorted((str(p), p.stat().st_size) for p in root.rglob("*") if p.is_file())


def ask(svc, name, **kw):
    return svc._records.may_proceed(name, now=svc._now(), **kw)


# ---------------------------------------------------------------- the manifest
@pytest.mark.parametrize(
    ("lane", "why"),
    [
        ({"kind": "records", "dir": "nowhere", "note_types": ["task"]}, "is not one a lane writes"),
        (
            {"kind": "records", "dir": "decided/approved", "note_types": ["proposal"]},
            "does not match",
        ),
        ({"kind": "records", "dir": "inbox", "note_types": ["hold"]}, "is not filed in inbox/"),
        ({"kind": "records", "dir": "findings", "note_types": ["proposal"]}, "not filed in"),
        ({"kind": "records", "dir": "incidents", "note_types": ["recall"]}, "'recall' is not"),
        ({"kind": "records", "dir": "tasks", "transitions": ["released"]}, "takes no released"),
        ({"kind": "records", "dir": "tasks", "transitions": ["decision"]}, "is not one of"),
        ({"kind": "records", "dir": "tasks"}, "neither note_types nor transitions"),
        (
            {"kind": "records", "dir": "tasks", "note_types": ["task"], "per_actor": True},
            "shared",
        ),
        (
            {"kind": "records", "dir": "tasks", "note_types": ["task"], "max_bytes": 2**21},
            "at most",
        ),
        ({"kind": "files", "root": "memory", "dir": "tasks"}, "dir is for a records lane"),
    ],
)
def test_validate_refuses_a_records_lane(tmp_path, lane, why):
    doc = manifest({"proposals": NOTE_LANES["proposals"], "x": lane})
    assert any(why in p for p in validate_manifest(doc, tmp_path)[1]), validate_manifest(
        doc, tmp_path
    )[1]


@pytest.mark.parametrize(
    "lanes",
    [
        {"a": NOTE_LANES["tasks"], "b": NOTE_LANES["tasks"]},
        {
            "a": NOTE_LANES["proposals"],
            "b": {"kind": "records", "dir": "inbox", "note_types": ["task"]},
        },
        {"a": NOTE_LANES["tasks"], "b": {"kind": "files", "root": "records/holds"}},
        {"a": NOTE_LANES["tasks"], "b": {"kind": "files", "root": "records"}},
    ],
)
def test_validate_refuses_two_lanes_over_one_directory(tmp_path, lanes):
    assert any("overlap" in p for p in validate_manifest(manifest(lanes), tmp_path)[1])


def test_validate_refuses_two_records_trees(tmp_path):
    lanes = {"a": NOTE_LANES["tasks"], "b": {**NOTE_LANES["holds"], "root": "elsewhere"}}
    assert any("one records tree" in p for p in validate_manifest(manifest(lanes), tmp_path)[1])


def test_without_a_records_lane_the_inbox_is_what_it_was(tmp_path):
    svc = service(tmp_path, manifest({"proposals": NOTE_LANES["proposals"]}))
    assert svc._records is None
    file(svc, "proposals", proposal())
    assert (tree(svc).stat().st_mode & 0o777) != 0o700 or os.umask(os.umask(0)) & 0o077 == 0o077


# ---------------------------------------------------------------- what a lane takes
def test_each_lane_files_its_note_into_a_tree_only_the_broker_reaches(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "proposals", proposal())
    file(svc, "tasks", task())
    file(svc, "holds", hold(name))
    finding = {"title": "Seen", "area": "network", "severity": "low"}
    file(svc, "findings", finding)
    for d in ("", "inbox", "tasks", "holds", "findings"):
        assert (tree(svc) / d).stat().st_mode & 0o777 == 0o700, d
    assert all(p.stat().st_mode & 0o077 == 0 for p in tree(svc).rglob("*.md"))


@pytest.mark.parametrize("field", ["requesting_agent", "placed_by", "executed_by", "by"])
def test_identity_is_never_a_parameter(tmp_path, field):
    svc = service(tmp_path)
    for value in (TRIAGE, OTHER, "human:operator"):
        refused(svc, "tasks", {"note": task(**{field: value})}, "lane-identity-set")
    name = file(svc, "tasks", task())
    event = {"record": name, "event": "update", "note": "done half", field: TRIAGE}
    refused(svc, "tasks", event, "lane-identity-set")
    assert (
        yaml.safe_load((tree(svc) / "tasks" / name).read_text().split("---")[1])["requesting_agent"]
        == TRIAGE
    )


@pytest.mark.parametrize("lane", ["proposals", "tasks"])
def test_imported_is_the_importers(tmp_path, lane):
    svc = service(tmp_path)
    imported = {
        "from": "vault",
        "legacy_id": "1",
        "sha256": "sha256:" + "0" * 64,
        "identity": "asserted",
    }
    note = proposal() if lane == "proposals" else task()
    refused(svc, lane, {"note": {**note, "imported": imported}}, "lane-imported-set")


@pytest.mark.parametrize(
    ("lane", "note", "reason"),
    [
        ("proposals", {"type": "hold", "title": "h"}, "lane-content-invalid"),
        ("proposals", {"type": "recall-ack", "title": "a"}, "lane-content-invalid"),
        ("findings", {"type": "task", "title": "a"}, "lane-content-invalid"),
        ("tasks", task(expires="soon"), "lane-content-invalid"),
        ("tasks", task(done_when="x" * 20000), "lane-too-large"),
        ("tasks", task(done_when="{{ x }} and more of it"), "lane-content-invalid"),
        (
            "ledger",
            {
                "title": "Spray",
                "mode": "live",
                "window_start": "2026-01-16T00:00:00Z",
                "window_end": "2026-01-15T00:00:00Z",
            },
            "lane-content-invalid",
        ),
        ("holds", hold("2026-01-01-triage-nothing.md"), "hold-target-unknown"),
        ("holds", hold("req-nobody"), "hold-target-unknown"),
        ("holds", hold("service.nothing"), "hold-target-unknown"),
        ("holds", hold("service.status", until="later"), "lane-content-invalid"),
        (
            "acks",
            {
                "title": "Back",
                "recall": "2026-01-01-triage-nothing.md",
                "recalled_at": "2026-01-15T00:00:00Z",
                "part": "stopped my scan",
            },
            "lane-content-invalid",
        ),
    ],
)
def test_a_note_the_lane_does_not_take(tmp_path, lane, note, reason):
    svc = service(tmp_path)
    refused(svc, lane, {"note": note}, reason)
    assert ask(svc, None, action="service.status") == (), "a refused note stops nothing"


def test_an_inbox_lane_that_lists_it_takes_a_completion_request(tmp_path):
    """The note that asks the person to close finished items: no lane could take one, since the table
    and the manifest schema did not list its type."""
    lanes = {
        "proposals": {
            "kind": "records",
            "dir": "inbox",
            "note_types": ["proposal", "completion-request"],
        }
    }
    person = "sso:operator-one"
    relayed = {
        "approvers": [{"issuer": "sso", "subject": "operator-one"}],
        "approval_relays": [{"uid": 4100, "issuer": "sso"}],
    }
    svc = service(tmp_path, manifest(lanes, **relayed))
    item = file(svc, "proposals", proposal())
    theirs = file(svc, "proposals", proposal(), who=OTHER, slug="theirs")
    for name in (item, theirs):
        shown = svc.records_relay("records-pending", person, {"name": name, "ceiling": "red"})
        sha = shown["notes"][0]["sha256"]
        fields = {"name": name, "decision": "approve", "ceiling": "red", "sha256": sha}
        svc.records_relay("records-decide", person, fields)
    waiting = file(svc, "proposals", proposal(), slug="waiting")
    # another agent's approved item may be named: a person closes, and sees each requester
    related = [f"decided/approved/{item}", f"decided/approved/{theirs}"]
    note = {"type": "completion-request", "title": "One item is finished", "related": related}
    name = file(svc, "proposals", note)
    assert (tree(svc) / "inbox" / name).is_file()
    assert ask(svc, None, action="service.status") == (), "a request to close stops nothing"

    def booked():
        ledger = tmp_path / "state" / "lanes-ledger"
        return {p.name: p.read_text() for p in ledger.rglob("*") if p.is_file()}

    books = booked()
    assert books
    for missing in (waiting, "2026-01-15-triage-no-such-note.md"):
        entry = f"decided/approved/{missing}"
        bad = note | {"related": [related[0], entry]}
        before = snapshot(svc)
        with pytest.raises(Exception) as info:
            svc.call(
                TRIAGE, action_of("proposals", {"note": bad}), {"note": bad, "slug": "unapproved"}
            )
        assert info.value.reason == "lane-content-invalid"
        assert f"related: {entry} does not exist in the approved lane" in str(info.value)
        assert snapshot(svc) == before, "a refused write changed the tree"
        assert booked() == books, "a refused write counts as one"

    lanes["proposals"]["note_types"] = ["proposal"]
    other = service(tmp_path / "without", manifest(lanes))
    refused(other, "proposals", {"note": note}, "lane-content-invalid")


def test_a_hold_names_an_action_a_request_or_a_record(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "proposals", proposal())
    rid = svc.submit(TRIAGE, "service.status", {}, target="svc:dns")
    for n, target in enumerate(("service.status", rid, name, name.removesuffix(".md"))):
        file(svc, "holds", hold(target), slug=f"h{n}")
    assert ask(svc, None, action="service.status")[0].startswith("held by ")
    assert ask(svc, None, request=rid)[0].startswith("held by ")
    assert ask(svc, None, action="hold.release") == ()


def test_a_finished_request_and_a_dropped_action_stay_known(tmp_path):
    clock = Clock()
    doc = manifest(retention={"runs_days": 1, "audit_days": 1})
    svc = service(tmp_path, doc, clock)
    rid = svc.submit(TRIAGE, "service.status", {}, target="svc:dns")
    file(svc, "holds", hold(rid), slug="one")  # while it still can be stopped
    file(svc, "holds", hold("service.status"), slug="two")
    svc.cancel(TRIAGE, rid)
    clock.now += timedelta(days=40)
    svc.prune_retention(force=True)
    dropped = manifest(retention={"runs_days": 1, "audit_days": 1})
    dropped["actions"].pop()
    dropped["grants"] = [{**g, "actions": g["actions"][:-1]} for g in dropped["grants"]]
    dropped["handler_docs"] = []
    again = service(tmp_path, dropped, clock)
    assert ask(again, None, action="task.file") == ()
    assert ask(again, None, request=rid) and ask(again, None, action="service.status")


def test_who_may_append_an_event(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())  # filed by triage, assigned to scribe
    held = file(svc, "holds", hold(name))
    third = {"record": name, "event": "update", "note": "mine now"}
    doc = manifest()
    doc["grants"].append({"profile": "profile:third", "actions": TASK_ACTIONS, "max_tier": "write"})
    svc = service(tmp_path, doc)
    refused(svc, "tasks", third, "record-event-not-allowed", who="profile:third")
    release = {"record": held, "event": "released"}
    refused(svc, "holds", release, "record-event-not-allowed", who=OTHER)
    svc.call(OTHER, "task.update", third)
    svc.call(TRIAGE, "hold.release", release)
    refused(svc, "holds", release, "record-state-conflict")
    close = {"record": name, "event": "close", "evidence": "answered"}
    svc.call(TRIAGE, "task.close", close)
    refused(svc, "tasks", {**close, "evidence": "again"}, "record-state-conflict", who=OTHER)


@pytest.mark.parametrize(
    ("lane", "over", "reason"),
    [
        ("tasks", {"record": "2026-01-01-triage-none.md"}, "record-not-found"),
        ("tasks", {"record": "../holds/x.md"}, "lane-name-invalid"),
        ("tasks", {"record": "x/y.md"}, "lane-name-invalid"),
        ("holds", {}, "record-event-invalid"),  # update is not this lane's
        ("tasks", {"event": "decision", "decision": "approve"}, "record-event-invalid"),
        ("tasks", {"channel": "relay"}, "record-event-invalid"),
        ("tasks", {"at": "2026-01-01T00:00:00Z"}, "lane-created-set"),
        ("tasks", {"note": "x" * 20000}, "lane-too-large"),
        ("tasks", {"note": "{% raw %}"}, "lane-content-invalid"),
        ("tasks", {"extra": 1}, "record-event-invalid"),
        ("tasks", {"event": "close", "note": "no evidence"}, "record-event-invalid"),
    ],
)
def test_an_event_the_lane_does_not_take(tmp_path, lane, over, reason):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())
    refused(svc, lane, {"record": name, "event": "update", "note": "half", **over}, reason)


def test_the_library_writer_files_no_hold(tmp_path):
    records = Records(tmp_path, agent=TRIAGE, clock=Clock())
    for kind in ("hold", "recall", "recall-ack", "deconfliction"):
        with pytest.raises(NoteError, match="not filed through the inbox"):
            records.submit({"type": kind, "title": "t"})
    with pytest.raises(NoteError, match="importer"):
        records.submit({"type": "finding", "title": "t", "imported": {}})


def test_events_count_in_the_lanes_rate(tmp_path):
    lanes = dict(NOTE_LANES, tasks={**NOTE_LANES["tasks"], "max_writes_per_hour": 2})
    svc = service(tmp_path, manifest(lanes))
    name = file(svc, "tasks", task())
    event = {"record": name, "event": "update", "note": "half"}
    svc.call(TRIAGE, "task.update", event)
    refused(svc, "tasks", event, "lane-rate-exceeded")


# ---------------------------------------------------------------- the kept state
def test_the_tree_is_read_once(tmp_path):
    svc = service(tmp_path)
    built = svc._records.builds
    name = file(svc, "tasks", task())
    file(svc, "holds", hold(name))
    ask(svc, name)
    assert svc._records.builds == built


def test_time_is_computed_on_asking(tmp_path):
    clock = Clock()
    svc = service(tmp_path, clock=clock)
    name = file(svc, "tasks", task())
    file(svc, "holds", hold(name, until=UNTIL))
    assert len(ask(svc, name)) == 1
    clock.now = datetime(2026, 2, 1, tzinfo=UTC)
    assert len(ask(svc, name)) == 1
    clock.now = datetime(2026, 7, 1, tzinfo=UTC)
    assert ask(svc, name) == ("a task that reads expired",)


def _next_tick(tmp_path: Path, after: Path) -> None:
    """Return once the file system stamps a later time than ``after`` has: its clock moves every few
    milliseconds, and an edit of the same length within one tick has the same signature."""
    probe = tmp_path / "tick"
    for _ in range(1_000_000):
        probe.write_text("")
        if probe.stat().st_mtime_ns > after.stat().st_ctime_ns:
            return
    raise AssertionError("the file system's clock does not move")


def _by_hand(root: Path, what: str, name: str, held: str) -> None:
    if what == "a new hold":
        text = (root / "holds" / held).read_text().replace("service.status", name)
        (root / "holds" / "2026-01-15-hand-hold.md").write_text(text)
    elif what == "a hold edited in place":
        path = root / "holds" / held
        with path.open("r+") as handle:
            text = handle.read().replace("target: service.status", "target: hold.release  ")
            handle.seek(0)
            handle.write(text)
    elif what == "an event beside an event":
        folder = root / "tasks" / f"{name.removesuffix('.md')}.events"
        (folder / "junk.yml").write_text("{")
    elif what == "a stray file":
        (root / "holds" / "why.md").write_text("why")
    elif what == "a wider mode":
        root.chmod(0o750)
    else:
        (root / "tasks").rename(root / "was")


@pytest.mark.parametrize(
    "what",
    [
        "a new hold",
        "a hold edited in place",
        "an event beside an event",
        "a stray file",
        "a folder moved away",
    ],
)
def test_a_change_by_hand_is_seen_at_the_next_request(tmp_path, what):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())
    held = file(svc, "holds", hold("service.status"))
    svc.call(TRIAGE, "task.update", {"record": name, "event": "update", "note": "half"})
    before = ask(svc, name, action="hold.release"), ask(svc, name, action="service.status")
    _next_tick(tmp_path, tree(svc) / "holds" / held)
    _by_hand(tree(svc), what, name, held)
    after = ask(svc, name, action="hold.release"), ask(svc, name, action="service.status")
    assert after != before
    assert after == tuple(
        fold(read_tree(tree(svc)), now=svc._now(), known_targets=svc._hold_targets()).may_proceed(
            name, action=a
        )
        for a in ("hold.release", "service.status")
    )


def test_an_event_of_a_hold_that_is_gone_still_stops_everything(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())
    held = file(svc, "holds", hold("service.status"))
    svc.call(TRIAGE, "hold.release", {"record": held, "event": "released"})
    assert ask(svc, name) == ()
    (tree(svc) / "holds" / held).unlink()
    assert ask(svc, name) == (f"held by holds/{held}",)
    assert ask(service(tmp_path), name) == (f"held by holds/{held}",)


def test_a_tree_that_cannot_be_read_refuses(tmp_path):
    svc = service(tmp_path)
    file(svc, "tasks", task())
    _by_hand(tree(svc), "a wider mode", "", "")
    refused(svc, "tasks", {"note": task(title="Another")}, "records-state-unavailable")
    tree(svc).chmod(0o700)
    file(svc, "tasks", task(title="Another"))


def test_a_fault_in_the_build_is_a_refusal_not_a_go_ahead(tmp_path, monkeypatch):
    from homelabnext.broker import records_state

    svc = service(tmp_path)
    monkeypatch.setattr(records_state.state, "read_tree", lambda root: 1 / 0)
    (tree(svc) / "tasks").mkdir(mode=0o700, exist_ok=True)
    with pytest.raises(records_state.StateUnavailable):
        ask(svc, None, action="service.status")


def test_the_kept_state_equals_a_fresh_fold(tmp_path):
    clock = Clock()
    lanes = {k: {**v, "max_writes_per_hour": 100000} for k, v in NOTE_LANES.items()}
    svc = service(tmp_path, manifest(lanes, quotas={"calls_per_minute": 100000}), clock)
    rng = random.Random(44)
    names: dict[str, list[str]] = {"tasks": [], "holds": [], "proposals": []}
    wrote, refusals = 0, set()
    for n in range(160):
        clock.now += timedelta(hours=rng.choice([1, 30]))
        who = rng.choice([TRIAGE, OTHER])
        what = rng.choice(["proposals", "tasks", "holds", "event", "event"])
        every = [x for v in names.values() for x in v]
        try:
            if what == "event":
                lane = rng.choice(["tasks", "holds"])
                if not names[lane]:
                    continue
                kind = rng.choice(["update", "close"]) if lane == "tasks" else "released"
                extra = {"update": {"note": "n"}, "close": {"evidence": "e"}}.get(kind, {})
                record = rng.choice(names[lane])
                svc.call(
                    who,
                    action_of(lane, {"record": record, "event": kind}),
                    {"record": record, "event": kind, **extra},
                )
            else:
                if what == "holds":
                    target = rng.choice([*every, "service.status"]) if every else "service.status"
                    until = (clock.now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    over = rng.choice([{}, {"until": until}])
                    note = hold(target, **over)
                elif what == "tasks":
                    note = task(expires=rng.choice([UNTIL, "2026-01-20T00:00:00Z"]))
                else:
                    note = proposal()
                names[what].append(file(svc, what, note, who=who, slug=f"s{n}"))
            wrote += 1
        except (Denied, BrokerError) as exc:  # a refusal, never a crash
            refusals.add(getattr(exc, "reason", "") or type(exc).__name__)
        fresh = fold(read_tree(tree(svc)), now=clock.now, known_targets=svc._hold_targets())
        for name in rng.sample(every, min(4, len(every))):
            kept = svc._records.fold([name], now=clock.now)
            assert kept.records[name] == fresh.records[name], (n, name)
            assert kept.may_proceed(name) == fresh.may_proceed(name), (n, name)
            assert (kept.blockers, kept.active_recalls) == (fresh.blockers, fresh.active_recalls)
    assert wrote > 60 and svc._records.builds == 1
    assert "" not in refusals, refusals


def test_two_callers_on_one_lane(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())
    out: list = []

    def work(who, n):
        for i in range(8):
            try:
                svc.call(who, "task.update", {"record": name, "event": "update", "note": f"{n}{i}"})
                file(svc, "tasks", task(), who=who, slug=f"{n}-{i}")
            except Exception as exc:  # pragma: no cover - reported below
                out.append(exc)

    threads = [threading.Thread(target=work, args=a) for a in ((TRIAGE, "a"), (OTHER, "b"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert out == []
    assert len(list((tree(svc) / "tasks").glob("*.events/*.yml"))) == 16
    got = svc._records.fold([name], now=svc._now())
    assert got.records[name].applied == 16 and got.records[name].problems == ()


def test_the_same_name_twice_from_two_directories_is_refused(tmp_path):
    svc = service(tmp_path)
    file(svc, "tasks", task(), slug="same")
    refused(
        svc,
        "findings",
        {"note": {"title": "t", "area": "a", "severity": "low"}, "slug": "same"},
        "lane-exists",
    )


def test_a_broker_killed_after_a_note_and_before_its_event(tmp_path, monkeypatch):
    svc = service(tmp_path)
    name = file(svc, "tasks", task())
    held = file(svc, "holds", hold(name))

    def killed(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(_lanes, "_write_in", killed)
    with pytest.raises(KeyboardInterrupt):
        svc.call(TRIAGE, "hold.release", {"record": held, "event": "released"})
    monkeypatch.undo()
    again = service(tmp_path)
    assert ask(again, name) == ("a task that reads open", f"held by {held}")[1:]
    again.call(TRIAGE, "hold.release", {"record": held, "event": "released"})
    assert ask(again, name) == ()


def test_the_start_settles_a_crashed_move(tmp_path):
    svc = service(tmp_path)
    name = file(svc, "proposals", proposal())
    claims = tree(svc) / "decided/.claims"
    claims.mkdir(parents=True, mode=0o700)
    (tree(svc) / "inbox" / name).rename(claims / f"{name}.0123456789abcdef")
    assert any("being moved" in why for why in ask(svc, name))
    again = service(tmp_path)
    assert (tree(again) / "inbox" / name).exists()
    assert ask(again, name) == ("a proposal that reads pending",)


# ---------------------------------------------------------------- validate --data-root
def test_validate_checks_the_tree_and_names_what_stops_everything(tmp_path, capsys):
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest()))
    data = tmp_path / "data"
    shutil.copytree(EXAMPLES / "handlers", tmp_path / "handlers")
    run = lambda: (  # noqa: E731
        broker_main(["validate", str(path), "--data-root", str(data)]),
        capsys.readouterr(),
    )
    assert run()[0] == 0
    svc = service(tmp_path)
    assert run()[0] == 0
    (tree(svc) / "holds").mkdir(mode=0o700, exist_ok=True)
    (tree(svc) / "holds/why.md").write_text("why")
    (tree(svc) / "incidents").mkdir(mode=0o700, exist_ok=True)
    (tree(svc) / "incidents/notes.txt").write_text("why")
    code, said = run()
    assert code == 0 and "holds/why.md: holds everything" in said.err
    assert "incidents/notes.txt: counts as an active recall" in said.err
    tree(svc).chmod(0o755)
    code, said = run()
    assert code == 1 and "not 0700: chmod 700 it" in said.out


# ---------------------------------------------------------------- events: quota, share, number
def _update(svc, name, note="x", who=TRIAGE):
    svc.call(who, "task.update", {"record": name, "event": "update", "note": note})


def _until_refused(write) -> tuple[int, str]:
    done = 0
    while done < 40:
        try:
            write()
        except Exception as exc:
            refusal = exc
            break
        done += 1
    else:
        raise AssertionError("never refused")
    assert refusal.reason == "lane-quota-exceeded", str(refusal)
    return done, str(refusal)


def test_events_count_in_the_quota_and_in_the_writers_share(tmp_path):
    lanes = {k: dict(v) for k, v in NOTE_LANES.items()}
    lanes["tasks"] |= {"max_total_bytes": 70000, "max_bytes": 20000, "max_bytes_per_actor": 20000}
    doc = manifest(lanes)
    doc["grants"].append({"profile": OTHER, "actions": TASK_ACTIONS, "max_tier": "write"})
    svc = service(tmp_path, doc)
    name = file(svc, "tasks", task())
    wide = "é" * 2000
    done, why = _until_refused(lambda: _update(svc, name, wide))
    assert done == 4 and "share" in why
    _update(svc, name, wide, who=OTHER)  # the share is the writer's, whoever wrote the note
    [row] = list(
        _lanes.usage(
            svc._action("task.update").handler,
            svc.data_root,
            actors=(TRIAGE, OTHER),
            key=svc._name_key(),
            ledger=svc._ledger(),
        )
    )
    assert row["bytes"] > 20000 and row["actors"][OTHER]["bytes"] > 4000
    assert row["actors"][TRIAGE]["bytes"] > 16000
    # a close with a short text is kept out by neither
    short = "é" * (_lanes.CLOSE_TEXT_BYTES // 2)
    svc.call(TRIAGE, "task.close", {"record": name, "event": "close", "evidence": short})


def _two_writers(tmp_path, total: int, share: int):
    lanes = {k: dict(v) for k, v in NOTE_LANES.items()}
    lanes["tasks"] |= {"max_total_bytes": total, "max_bytes": 20000, "max_bytes_per_actor": share}
    doc = manifest(lanes)
    doc["grants"].append({"profile": OTHER, "actions": TASK_ACTIONS, "max_tier": "write"})
    return service(tmp_path, doc)


def test_the_events_fill_the_lanes_quota(tmp_path):
    """One writer's events leave the other no room, whose own share is all but empty."""
    svc = _two_writers(tmp_path, 28000, 28000)
    name = file(svc, "tasks", task())
    for _ in range(6):
        _update(svc, name, "é" * 2000)
    with pytest.raises(Exception) as info:
        file(svc, "tasks", task(title="Another", done_when="é" * 3000), who=OTHER)
    assert info.value.reason == "lane-quota-exceeded" and "share" not in str(info.value)
    with pytest.raises(Exception) as info:
        _update(svc, name, "é" * 2000, who=OTHER)
    assert info.value.reason == "lane-quota-exceeded" and "share" not in str(info.value)


def test_events_count_in_the_share_a_note_is_checked_against(tmp_path):
    svc = _two_writers(tmp_path, 100000, 20000)
    name = file(svc, "tasks", task())
    for _ in range(4):
        _update(svc, name, "é" * 2000)
    with pytest.raises(Exception) as info:
        file(svc, "tasks", task(title="Another", done_when="é" * 2000))
    assert info.value.reason == "lane-quota-exceeded" and "share" in str(info.value)


def test_the_event_limit_is_per_writer_and_never_keeps_a_close_out(tmp_path, monkeypatch):
    monkeypatch.setattr(_lanes, "MAX_RECORD_EVENTS", 2)
    doc = manifest()
    doc["grants"].append({"profile": OTHER, "actions": TASK_ACTIONS, "max_tier": "write"})
    svc = service(tmp_path, doc)
    name = file(svc, "tasks", task())
    _update(svc, name, "one")
    _update(svc, name, "two")
    with pytest.raises(Exception) as info:
        _update(svc, name, "three")
    assert info.value.reason == "lane-quota-exceeded"
    _update(svc, name, "theirs", who=OTHER)  # the other party is not used up
    svc.call(TRIAGE, "task.close", {"record": name, "event": "close", "evidence": "done"})


def test_past_the_share_a_close_carries_little_text_and_the_others_still_write(tmp_path):
    lanes = {k: dict(v) for k, v in NOTE_LANES.items()}
    lanes["tasks"] |= {"max_total_bytes": 70000, "max_bytes": 20000, "max_bytes_per_actor": 20000}
    doc = manifest(lanes)
    doc["grants"].append({"profile": OTHER, "actions": TASK_ACTIONS, "max_tier": "write"})
    svc = service(tmp_path, doc)
    first, second = file(svc, "tasks", task()), file(svc, "tasks", task(), slug="b")

    def close(name, text):
        svc.call(TRIAGE, "task.close", {"record": name, "event": "close", "evidence": text})

    # within the share a close says as much as any event
    close(second, "é" * 1000)
    _until_refused(lambda: _update(svc, first, "é" * 2000))
    with pytest.raises(Exception) as info:
        close(first, "é" * 1500)
    assert info.value.reason == "lane-quota-exceeded", info.value
    assert f"at most {_lanes.CLOSE_TEXT_BYTES} bytes" in str(info.value)
    close(first, "é" * (_lanes.CLOSE_TEXT_BYTES // 2))
    file(svc, "tasks", task(), who=OTHER, slug="theirs")


def test_closes_past_the_share_take_no_one_elses_room(tmp_path):
    """The lane's numbers bound what closing comes to, and a second writer keeps its room."""
    total, share = 40000, 20000
    svc = _two_writers(tmp_path, total, share)
    lane = svc._action("task.update").handler
    svc.calls_per_minute = 1000
    names = [file(svc, "tasks", task(), slug=f"n{n}") for n in range(40)]

    _until_refused(lambda: _update(svc, names[0], "é" * 2000))

    def close(name):
        return svc.call(
            TRIAGE, "task.close", {"record": name, "event": "close", "evidence": "é" * 250}
        )

    answers = [close(name) for name in names]
    digested = [a for a in answers if a.get("text") == "digest"]
    assert digested and len(digested) < len(answers), "text while the reserve has room, then none"
    assert all(a["bytes"] <= _lanes.BARE_CLOSE_BYTES for a in digested)
    last = (svc.data_root / digested[-1]["path"]).read_text(encoding="utf-8")
    assert "sha256:" in last and "é" not in last
    (row,) = _lanes.usage(lane, svc.data_root, ledger=svc._ledger())
    assert row["bytes"] <= total, "the reserve's events are no part of the lane's room"
    assert row["reserve_bytes"] > 0
    held = sum(
        p.stat().st_size for p in (svc.data_root / "records" / "tasks").rglob("*") if p.is_file()
    )
    assert held == row["bytes"] + row["reserve_bytes"]
    assert held <= _lanes.close_bound(lane)
    assert _lanes.close_bound(lane) == total + total // 8 + total // 80 * 768
    file(svc, "tasks", task(), who=OTHER, slug="theirs")


def test_no_note_is_smaller_and_no_bare_close_larger_than_the_bound_says():
    front = "---\ntype: task\ntitle: t\nrequesting_agent: profile:a\ncreated: '2026-01-15T12:00:00Z'\n---\n"
    assert len(front) >= _lanes.MIN_NOTE_BYTES
    digest = "sha256:" + "0" * 64
    widest = {
        "event": "close",
        "by": "profile:" + "a" * 120,
        "at": "2026-01-15T12:00:00.000000+00:00",
        "expected_revision": digest,
        "verdict": "cancelled",
        "time_to_detect_s": 100000000,
        "outcome": digest,
        "evidence": digest,
        "note": digest,
    }
    assert len(render_event(widest).encode()) <= _lanes.BARE_CLOSE_BYTES


# ---------------------------------------------------------------- identity and odd params
@pytest.mark.parametrize("field", ["placed_by", "by", "executed_by"])
def test_the_inbox_lane_takes_no_identity_field(tmp_path, field):
    refused(service(tmp_path), "proposals", {"note": proposal(**{field: "x"})}, "lane-identity-set")


def _deep(n):
    value: object = "x"
    for _ in range(n):
        value = [value]
    return value


@pytest.mark.parametrize(
    "params",
    [
        {"note": {"title": "T", "risk": "low", "rollback": "r"}, "body": "\ud800"},
        {"record": "\ud800.md", "event": "update", "note": "x"},
        {"note": {"title": "T", "extra": _deep(600)}},
    ],
)
def test_what_cannot_be_digested_is_refused_audited_and_counted(tmp_path, params):
    svc = service(tmp_path)
    lane = "tasks" if "record" in params else "proposals"
    with pytest.raises(Exception) as info:
        svc.call(TRIAGE, action_of(lane, params), params)
    assert info.value.reason == "lane-content-invalid", str(info.value)
    [record] = svc.audit_documents(reason="lane-content-invalid")
    assert record["outcome"] == "invalid"
    assert len(svc._calls) == 1
