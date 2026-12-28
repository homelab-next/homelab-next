# SPDX-License-Identifier: Apache-2.0
"""``records`` 1.2 (ADR-0044 decision 1): one scenario per row of what the file vault did
(``vault-...``) and one per refusal (``refuses-...``, ``hides-...``)."""

from __future__ import annotations

import tempfile
from datetime import timedelta
from pathlib import Path

from homelabnext.conform.core import Suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest

from ._portable import NOT_DISPOSABLE, NOT_EMPTY, disposable
from ._util import raises, uniq

T, S, C = "profile:triage", "profile:scribe", "profile:controller"
ONE, TWO = "sso:operator-one", "sso:operator-two"
GONE = "2026-01-01-triage-none.md"
NEEDS = ("lifecycle", "clock-control")


def _refused(reason: str, work) -> None:
    exc = raises(work, f"what should be refused as {reason}", Exception)
    got = getattr(exc, "reason", None)
    assert got == reason, f"refused as {got!r} ({exc}), expected {reason!r}"


def _name(answer) -> str:
    return str(answer["path"]).rsplit("/", 1)[-1]


def _at(r, days: float = 0) -> str:
    """``days`` from the target's own now, as a record states a time."""
    return (r.now() + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _file(r, who, action, kind, title=None, slug=None, **note):
    front = {"type": kind, "title": title or uniq("Note").replace("-", " "), **note}
    params = {"note": front} | ({"slug": slug} if slug else {})
    return _name(r.act(who, action, params))


def _finding(r, who=T, **note):
    note = {"area": "backup", "severity": "low", **note}
    return _file(r, who, "finding.file", "finding", **note)


def _proposal(r, who=T, **note):
    note = {"risk": "low", "rollback": "revert", **note}
    return _file(r, who, "proposal.file", "proposal", **note)


def _task(r, who=T, to="scribe", **note):
    note = {
        "assigned_to": to,
        "done_when": "a note answers it",
        "expires": _at(r, 30),
        **note,
    }
    return _file(r, who, "task.file", "task", **note)


def _hold(r, target, who=T, **note):
    return _file(r, who, "hold.place", "hold", target=target, reason="not yet", **note)


def _entry(r, who=T, **note):
    note = {
        "mode": "purple",
        "window_start": _at(r, -1),
        "window_end": _at(r, 19),
        "targets": ["guest:range-01"],
        "techniques": ["T1110.003"],
        "sources": ["guest:attacker-01"],
        "expected_telemetry": ["failed sign-ins"],
        "expected_detections": ["det:auth-failure-burst"],
        "blue_instruction": "record it and do not contain the host",
        "blind": False,
        "tlp": "amber",
        **note,
    }
    return _file(r, who, "deconfliction.register", "deconfliction", **note)


def _read(r, name, who=T):
    return r.act(who, "records.read", {"name": name})


def _waiting(r, name):
    (entry,) = r.person(ONE, "records-pending", {"ceiling": "red", "name": name})["notes"]
    return entry


def _decide(r, name, decision="approve", who=ONE, ceiling="red", sha256=None):
    fields = {"name": name, "decision": decision, "ceiling": ceiling}
    fields["sha256"] = sha256 or _waiting(r, name)["sha256"]
    return r.person(who, "records-decide", fields)


def _approved(r, **note):
    name = _proposal(r, **note)
    _decide(r, name)
    return name


def _completion(r, items):
    related = [f"decided/approved/{n}" for n in items]
    return _file(r, T, "proposal.file", "completion-request", related=related)


def _restart(r, related, action="service.restart", **params):
    params = {"grace_s": 0, **params}
    rid = r.submit(T, action, params, target="svc:demo-app", related=related)
    r.approve_request(rid, ONE)
    return rid


def _close(name, revision, verdict="detected"):
    return {
        "record": name,
        "event": "close",
        "verdict": verdict,
        "time_to_detect_s": 60,
        "outcome": "seen by the sensor",
        "expected_revision": revision,
    }


def _recall(r, **fields):
    fields = {
        "title": "Patch now",
        "parts": {"triage": "stop and report", "all": "wait"},
        "drill": False,
        **fields,
    }
    return r.person(ONE, "recall-raise", fields)["name"]


def _with_events(r) -> None:
    # an import replaces all a store holds: only into a throwaway one that holds nothing
    assert disposable(r), NOT_DISPOSABLE
    lanes = ("inbox", "decided/approved", "decided/denied", "decided/completed")
    assert not any(r.list(lane) for lane in lanes), NOT_EMPTY
    name = _task(r, to="scribe")
    r.act(S, "task.update", {"record": name, "event": "update", "note": "half done"})
    r.act(S, "task.update", {"record": name, "event": "update", "note": "more"})
    r.act(T, "task.close", {"record": name, "event": "close", "evidence": "answered"})


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _lose(out: Path) -> None:
    sorted(out.rglob("*.yml"))[0].unlink()


def _double(out: Path) -> None:
    first = sorted(out.rglob("*.yml"))[0]
    first.with_name(f"{first.stem}-2.yml").write_bytes(first.read_bytes())


def _reorder(out: Path) -> None:
    index = out / "events.index.jsonl"
    index.write_bytes(b"".join(reversed(index.read_bytes().splitlines(keepends=True))))


def register(suite: Suite) -> None:
    def check(id: str, summary: str, *, needs=("lifecycle",)):
        return suite.check(id, summary, requires=needs, since="1.2")

    # ------------------------------------------------------------ what the vault did
    @check("vault-propose-then-decide", "an agent files, a person decides, the state says so")
    def _(r):
        name = _proposal(r)
        assert _read(r, name)["state"] == "pending"
        _decide(r, name)
        assert _read(r, name)["state"] == "approved"
        other = _proposal(r)
        _decide(r, other, "deny")
        assert _read(r, other)["state"] == "denied"

    @check("vault-one-completion-closes-many", "one completion request closes every item it names")
    def _(r):
        items = [_approved(r), _approved(r)]
        _decide(r, _completion(r, items), "complete")
        assert [_read(r, n)["state"] for n in items] == ["completed", "completed"]

    @check(
        "vault-tasks-are-updated-and-closed", "a task is filed, updated by its addressee, closed"
    )
    def _(r):
        name = _task(r)
        r.act(S, "task.update", {"record": name, "event": "update", "note": "half done"})
        r.act(T, "task.close", {"record": name, "event": "close", "evidence": "answered"})
        got = _read(r, name)
        assert got["state"] == "closed", got["state"]
        assert [e["event"] for e in got["events"]] == ["update", "close"]

    @check("vault-a-task-past-its-time-reads-expired", "expiry is derived, never written",
           needs=NEEDS)  # fmt: skip
    def _(r):
        name = _task(r, expires=_at(r, 1))
        r.tick(3 * 86400)
        got = _read(r, name)
        assert got["state"] == "expired" and not got["events"], got

    @check("vault-a-hold-stops-an-approved-item", "a hold placed after the approval still stops it")
    def _(r):
        record = _approved(r)
        rid = _restart(r, record)
        held = r.person(ONE, "hold-place", {"target": record, "title": "No", "reason": "wait"})
        assert _read(r, record)["held_by"], "the read an agent works from does not say it is held"
        _refused("record-held", lambda: r.run(T, rid))
        r.person(ONE, "hold-release", {"name": held["name"], "note": "over"})
        r.run(T, rid)

    @check("vault-each-finding-is-one-note", "a finding is a note of findings/, validated")
    def _(r):
        name = _finding(r)
        rows = r.act(T, "records.list", {"directory": "findings"})["records"]
        assert [x["name"] for x in rows] == [name], rows
        _refused("lane-content-invalid", lambda: _finding(r, severity="awful"))

    @check("vault-the-ledger-is-checked-and-closed", "an entry matches in its window and is closed")
    def _(r):
        name = _entry(r)
        query = {"technique": "T1110.003", "at": _at(r)}
        assert [m["name"] for m in r.act(S, "deconfliction.match", query)["matches"]] == [name]
        r.act(T, "deconfliction.close", _close(name, _read(r, name)["revision"]))
        assert _read(r, name)["state"] == "closed"

    @check("vault-a-window-that-ran-out-is-not-closed", "an unclosed entry reads overdue",
           needs=NEEDS)  # fmt: skip
    def _(r):
        name = _entry(r)
        r.tick(40 * 86400)
        assert _read(r, name)["state"] == "overdue"

    @check("vault-a-recall-is-acked-per-agent", "each addressed agent reads its part and acks once")
    def _(r):
        name = _recall(r)
        (mine,) = r.act(T, "recall.status")["recalls"]
        assert (mine["recall"], mine["part"], mine["acked"]) == (name, "stop and report", False)
        r.act(T, "recall.ack", {"body": "read"})
        (mine,) = r.act(T, "recall.status")["recalls"]
        assert mine["acked"]
        (every,) = r.act(C, "recall.status")["recalls"]
        assert [(x["profile"], x["acked"]) for x in every["addressed"]] == [(T, True)]
        _finding(r, recall=name)
        r.person(ONE, "recall-resolve", {"name": name})
        _finding(r)

    @check("vault-the-name-says-who-asked", "the requester is the caller, in the note and its name")
    def _(r):
        name = _proposal(r)
        assert "-triage-" in name, name
        assert _read(r, name)["requesting_agent"] == T

    # ------------------------------------------------------------ filing
    @check("refuses-an-imported-block", "only the importer says a note was imported")
    def _(r):
        block = {"from": "vault", "legacy_id": "x", "sha256": "0" * 64, "identity": "asserted"}
        _refused("lane-imported-set", lambda: _finding(r, imported=block))

    @check("refuses-another-identity", "an agent cannot file as another")
    def _(r):
        _refused("lane-identity-set", lambda: _finding(r, requesting_agent=S))

    @check("refuses-a-second-note-of-one-name", "a note is created once")
    def _(r):
        _finding(r, slug="same")
        _refused("lane-exists", lambda: _finding(r, slug="same"))

    @check("refuses-a-task-for-nobody", "a task names an agent that exists")
    def _(r):
        _refused("task-assignee-unknown", lambda: _task(r, to="nobody"))

    @check("refuses-an-untasked-blind-entry", "a blind test is tasked, not self-declared")
    def _(r):
        _refused("deconfliction-blind-untasked", lambda: _entry(r, blind=True))

    @check("refuses-a-hold-on-nothing", "a hold names something that exists")
    def _(r):
        _refused("hold-target-unknown", lambda: _hold(r, GONE))

    @check("refuses-an-agent-hold-on-anothers-record", "an agent holds only what is its own")
    def _(r):
        name = _proposal(r)
        _refused("hold-target-not-allowed", lambda: _hold(r, name, who=S))

    @check("refuses-a-spent-hold", "a hold that could stop nothing is not filed")
    def _(r):
        name = _proposal(r)
        _refused("records-hold-spent", lambda: _hold(r, name, until=_at(r, -1)))

    @check("refuses-a-persons-hold-on-an-exempt-stop", "a stop is never held")
    def _(r):
        for target in ("fleet.stop", "records.read"):  # one the store may not declare, one it does
            fields = {"target": target, "title": "No", "reason": "wait"}
            _refused("records-hold-exempt", lambda f=fields: r.person(ONE, "hold-place", f))

    @check("refuses-a-persons-hold-on-nothing", "what a person holds exists")
    def _(r):
        fields = {"target": GONE, "title": "No", "reason": "wait"}
        _refused("hold-target-unknown", lambda: r.person(ONE, "hold-place", fields))

    @check("refuses-a-persons-hold-on-a-request-that-ran", "a spent hold is not filed")
    def _(r):
        rid = _restart(r, _approved(r))
        r.run(T, rid)
        fields = {"target": rid, "title": "No", "reason": "wait"}
        _refused("records-hold-spent", lambda: r.person(ONE, "hold-place", fields))

    @check("refuses-a-persons-hold-on-a-record-that-ended", "a hold that could stop nothing")
    def _(r):
        name = _proposal(r)
        _decide(r, name, "deny")
        fields = {"target": name, "title": "No", "reason": "wait"}
        _refused("records-hold-spent", lambda: r.person(ONE, "hold-place", fields))

    # ------------------------------------------------------------ events
    @check("refuses-an-event-from-a-stranger", "only a note's parties write its events")
    def _(r):
        name = _task(r, to="triage")
        event = {"record": name, "event": "update", "note": "mine now"}
        _refused("record-event-not-allowed", lambda: r.act(S, "task.update", event))

    @check("refuses-an-event-of-another-action", "an action writes only its own kind of event")
    def _(r):
        name = _task(r)
        event = {"record": name, "event": "close", "evidence": "done"}
        _refused("record-event-not-allowed", lambda: r.act(T, "task.update", event))

    @check("refuses-a-stale-close", "a close names the revision it saw")
    def _(r):
        name = _entry(r)
        stale = _close(name, "sha256:" + "0" * 64, "missed")
        _refused("record-revision-conflict", lambda: r.act(T, "deconfliction.close", stale))

    @check("refuses-a-second-close", "a record is closed once")
    def _(r):
        name = _task(r)
        event = {"record": name, "event": "close", "evidence": "done"}
        r.act(T, "task.close", event)
        _refused("record-state-conflict", lambda: r.act(T, "task.close", event))

    @check("refuses-an-agents-decision", "no event an agent writes is a decision")
    def _(r):
        name = _task(r)
        event = {"record": name, "event": "update", "note": "yes", "decision": "approve"}
        _refused("record-event-invalid", lambda: r.act(T, "task.update", event))

    @check("refuses-an-agent-releasing-a-persons-hold", "a person's hold is a person's to release")
    def _(r):
        fields = {"target": "service.restart", "title": "No", "reason": "wait"}
        held = r.person(ONE, "hold-place", fields)["name"]
        event = {"record": held, "event": "released"}
        _refused("record-event-not-allowed", lambda: r.act(T, "hold.release", event))

    @check("refuses-a-strangers-ledger-close", "only the author or a person closes an entry")
    def _(r):
        name = _entry(r)
        close = _close(name, _read(r, name)["revision"])
        _refused("record-event-not-allowed", lambda: r.act(S, "deconfliction.close", close))

    @check("refuses-a-release-of-no-hold", "what a person ends exists")
    def _(r):
        over = {"name": GONE, "note": "over"}
        _refused("record-not-found", lambda: r.person(ONE, "hold-release", over))

    @check("refuses-a-second-release", "a hold that is over is not released again")
    def _(r):
        fields = {"target": "service.restart", "title": "No", "reason": "wait"}
        held = r.person(ONE, "hold-place", fields)["name"]
        over = {"name": held, "note": "over"}
        r.person(ONE, "hold-release", over)
        _refused("records-state-conflict", lambda: r.person(ONE, "hold-release", over))

    # ------------------------------------------------------------ gated actions
    @check("refuses-a-run-with-no-record", "a live action names the record it carries out")
    def _(r):
        _refused("record-unlinked", lambda: _restart(r, None))

    @check("refuses-a-run-of-a-record-not-approved", "an approval of nothing runs nothing")
    def _(r):
        name = _proposal(r)
        _refused("record-held", lambda: r.run(T, _restart(r, name)))

    @check("refuses-a-run-while-the-action-is-held", "a hold on an action stops it")
    def _(r):
        record = _approved(r)
        rid = _restart(r, record)
        fields = {"target": "service.restart", "title": "No", "reason": "wait"}
        r.person(ONE, "hold-place", fields)
        _refused("record-held", lambda: r.run(T, rid))

    @check("refuses-an-emulation-with-no-entry", "no entry, no activity")
    def _(r):
        record = _approved(r)
        go = lambda: r.run(T, _restart(r, record, "exercise.run", host="guest:range-01"))  # noqa: E731
        _refused("deconfliction-missing", go)
        _entry(r)
        go()

    # ------------------------------------------------------------ deciding
    @check("refuses-an-unlisted-approver", "only the allowlist decides")
    def _(r):
        name = _proposal(r)
        _refused("approval-approver-not-allowed", lambda: _decide(r, name, who="sso:stranger"))

    @check("refuses-an-agent-decider", "no agent decides a record")
    def _(r):
        name = _proposal(r)
        for who in ("sso:robot", "sso:triage"):
            _refused("records-agent-decider", lambda w=who: _decide(r, name, who=w))

    @check("refuses-self-approval", "nobody decides their own note")
    def _(r):
        name = r.propose(
            {
                "type": "proposal",
                "title": "Mine",
                "risk": "low",
                "rollback": "revert",
                "requesting_agent": "profile:operator-one",
            }
        )
        _refused("approval-self-approved", lambda: _decide(r, name))
        _decide(r, name, who=TWO)

    @check("refuses-a-changed-digest", "a person decides what was shown")
    def _(r):
        name = _proposal(r)
        _refused("records-digest-mismatch", lambda: _decide(r, name, sha256="sha256:" + "0" * 64))

    @check("refuses-a-decision-above-the-ceiling", "a person decides only what they may read")
    def _(r):
        name = _proposal(r, tlp="red")
        _refused("records-ceiling", lambda: _decide(r, name, ceiling="green"))

    @check("refuses-a-look-at-no-note", "a person is shown only what is in the inbox")
    def _(r):
        fields = {"ceiling": "red", "name": GONE}
        _refused("record-not-found", lambda: r.person(ONE, "records-pending", fields))

    @check("refuses-a-decision-on-no-note", "a person decides only what is in the inbox")
    def _(r):
        _refused("record-not-found", lambda: _decide(r, GONE, sha256="sha256:" + "0" * 64))

    @check("refuses-a-second-decision", "a decision is final")
    def _(r):
        name = _proposal(r)
        sha = _waiting(r, name)["sha256"]
        _decide(r, name)
        _refused("records-state-conflict", lambda: _decide(r, name, "deny", sha256=sha))

    @check("refuses-the-wrong-decision-for-the-type", "a proposal is not completed by itself")
    def _(r):
        name = _proposal(r)
        _refused("records-not-decidable", lambda: _decide(r, name, "complete"))

    @check("refuses-a-completion-with-an-item-not-approved", "a completion names approved items")
    def _(r):
        done, waiting = _approved(r), _proposal(r)
        _refused("lane-content-invalid", lambda: _completion(r, [done, waiting]))
        assert [_read(r, n)["state"] for n in (done, waiting)] == ["approved", "pending"]

    @check("refuses-a-second-completion-of-one-item", "an item is completed once")
    def _(r):
        item = _approved(r)
        first = _completion(r, [item])
        second = _file(
            r, T, "proposal.file", "completion-request", related=[f"decided/approved/{item}"]
        )
        _decide(r, first, "complete")
        _refused("records-note-invalid", lambda: _decide(r, second, "complete"))
        assert _read(r, second)["state"] == "pending"

    @check("refuses-a-note-another-decider-applies", "a register change is applied elsewhere")
    def _(r):
        note = {
            "type": "register-transition",
            "title": "Close the lesson",
            "requesting_agent": T,
            "record": "01a15e4e-758c-7311-82ff-6357fd41e8c8",
            "from": "controlled",
            "to": "retired",
            "retired_by": ["M-17"],
            "retired_on": _at(r)[:10],
            "reason": "the control has held in every run",
        }
        name = r.propose(note)
        _refused("records-decided-elsewhere", lambda: _decide(r, name))

    # ------------------------------------------------------------ recalls
    @check("refuses-a-finding-before-the-ack", "an addressed agent acks first")
    def _(r):
        name = _recall(r)
        _refused("recall-unacked", lambda: _finding(r, recall=name))
        _finding(r, who=S)

    @check("refuses-a-finding-that-names-no-recall", "a finding names the active recall")
    def _(r):
        _recall(r)
        r.act(T, "recall.ack")
        _refused("recall-unnamed", lambda: _finding(r))

    @check("refuses-an-ack-of-no-recall", "only an active recall is acked")
    def _(r):
        _refused("recall-not-active", lambda: r.act(T, "recall.ack"))

    @check("refuses-an-ack-from-an-agent-not-addressed", "only an addressed agent acks")
    def _(r):
        _recall(r)
        _refused("recall-not-addressed", lambda: r.act(S, "recall.ack"))

    @check("refuses-a-second-ack", "one ack per agent per recall", needs=NEEDS)
    def _(r):
        _recall(r)
        r.act(T, "recall.ack")
        r.tick(86400)  # another day, so another file name: only the ack itself stands in the way
        _refused("lane-exists", lambda: r.act(T, "recall.ack"))

    @check("refuses-a-recall-view-not-granted", "an agent not addressed reads no parts")
    def _(r):
        _recall(r)
        _refused("recall-view-not-granted", lambda: r.act(S, "recall.status"))

    # ------------------------------------------------------------ reading
    @check("hides-what-is-above-the-ceiling", "a read stays under the reader's TLP ceiling")
    def _(r):
        name = _finding(r, tlp="red", title="the secret thing")
        got = _read(r, name, who=S)
        assert got.get("hidden") and "secret" not in str(got.get("title", "")), got
        rows = r.act(S, "records.list", {"directory": "findings"})
        assert rows["records"] == [] and rows["above_ceiling"] == 1, rows

    @check("hides-a-recall-from-an-agent-not-addressed", "its title and name are not told")
    def _(r):
        name = _recall(r)
        _refused("record-not-found", lambda: _read(r, name, who=S))
        rows = r.act(S, "records.list", {"directory": "incidents"})
        assert rows["records"] == [] and rows["left_out"] == 1, rows

    @check("hides-a-blind-entry", "nobody but its author and the graders sees an open blind entry")
    def _(r):
        task = _task(r, who=S, to="scribe", targets=["guest:range-01"])
        name = _entry(r, who=S, blind=True, related=[task])
        query = {"technique": "T1110.003", "at": _at(r)}
        assert [m["name"] for m in r.act(S, "deconfliction.match", query)["matches"]] == [name]
        assert r.act(T, "deconfliction.match", query)["matches"] == []
        _refused("record-not-found", lambda: _read(r, name))

    # ------------------------------------------------------------ leaving the product
    def portable(id: str, summary: str):
        return check(id, summary, needs=("lifecycle", "portable"))

    @portable("export-keeps-every-event", "an export and import keep every event, byte for byte")
    def _(r):
        _with_events(r)
        with tempfile.TemporaryDirectory() as tmp:
            first, again = Path(tmp, "a"), Path(tmp, "b")
            first.mkdir()
            again.mkdir()
            manifest = r.export(first, "markdown-tree")
            assert len(list(first.rglob("*.yml"))) == 3, "the export left events out"
            r.import_(first, manifest)
            r.export(again, "markdown-tree")
            assert _files(again) == _files(first), "the round trip changed the tree"

    @portable(
        "import-refuses-a-lost-doubled-or-reordered-event",
        "a sidecar that is missing, doubled or out of order is refused, not skipped",
    )
    def _(r):
        _with_events(r)
        for how, harm in (("missing", _lose), ("doubled", _double), ("out of order", _reorder)):
            with tempfile.TemporaryDirectory() as tmp:
                out, after = Path(tmp, "a"), Path(tmp, "b")
                out.mkdir()
                after.mkdir()
                r.export(out, "markdown-tree")
                held = _files(out)
                harm(out)
                manifest = build_manifest(out, "records", "markdown-tree")
                what = f"an event {how}"
                raises(lambda o=out, m=manifest: r.import_(o, m), what, ImportRefused)
                r.export(after, "markdown-tree")
                assert _files(after) == held, f"{what}: something was written"
