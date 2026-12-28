# SPDX-License-Identifier: Apache-2.0
"""The fold of records events into state (ADR-0044 step 3, homelabnext/records/state.py)."""

from __future__ import annotations

import itertools
import os
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext.records.notes import parse_note, render_note
from homelabnext.records.state import (
    NOTE_DIRS,
    EventSource,
    Source,
    Tree,
    Unreadable,
    fold,
    note_problems,
    read_tree,
)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas/records/examples"
NOW = datetime(2026, 1, 2, 3, 0, tzinfo=UTC)
AT = "2026-01-02T00:00:00Z"

PROPOSAL = "2026-01-01-triage-raise-threshold.md"
TASK = "2026-01-01-triage-answer.md"
HOLD = "2026-01-01-triage-not-now.md"
RECALL = "2026-01-01-triage-stop.md"
LEDGER = "2026-01-01-triage-spray.md"


def example(label: str, **change) -> dict:
    fm = parse_note((EXAMPLES / f"note.{label}.md").read_text(encoding="utf-8"))[0]
    fm.update(change)
    return {k: v for k, v in fm.items() if v is not None}


def note(directory: str, name: str, fm: dict) -> Source:
    return Source(directory, name, render_note(fm, "Body."))


def proposal(directory="inbox", name=PROPOSAL):
    return note(directory, name, example("proposal"))


def task(**change):
    return note("tasks", TASK, example("task-rfi", **change))


def hold(target=PROPOSAL, name=HOLD, **change):
    fields = {"target": target, "until": None, "placed_by": None, **change}
    return note("holds", name, example("hold", **fields))


def recall(name=RECALL):
    return note("incidents", name, example("recall"))


def ledger(**change):
    return note("deconfliction", LEDGER, example("deconfliction", **change))


def ack(agent="triage", name=None, of=RECALL):
    fm = example("recall-ack", recall=of, requesting_agent=f"profile:{agent}")
    return note("incidents", name or f"2026-01-01-{agent}-ack.md", fm)


def event(source: Source, kind: str, *, by="human:operator", at=AT, n=1, **fields) -> EventSource:
    stamp = at.replace("-", "").replace(":", "")
    actor = by.lower().replace(":", "-")
    name = f"{stamp}-{kind}-{actor}{'' if n == 1 else f'-{n}'}.yml"
    body = {"event": kind, "by": by, "at": at, **fields}
    text = "".join(f"{k}: {v!r}\n" for k, v in body.items())
    return EventSource(source.dir, source.name, name, text)


def run(*items, now=NOW):
    notes = tuple(i for i in items if isinstance(i, Source))
    events = tuple(i for i in items if isinstance(i, EventSource))
    return fold(Tree(notes=notes, events=events), now=now)


def one(*items, name=None, now=NOW):
    return run(*items, now=now).records[name or items[0].name]


def decide(src, what, **kw):
    return event(src, "decision", decision=what, **kw)


VERDICT = {"verdict": "detected", "time_to_detect_s": 30, "outcome": "fired"}


# ------------------------------------------------------------------ order
def everything() -> list:
    p, t, h, r, d = proposal(), task(), hold(), recall(), ledger()
    revision = one(d).revision
    return [
        p, t, h, r, d, ack(), ack("reader"),
        decide(p, "approve"), decide(p, "deny", n=2),
        event(t, "update", by="profile:executor", note="waiting"),
        event(t, "close", by="profile:executor", evidence="answered"),
        event(h, "released"), event(h, "released", n=2),
        event(r, "resolved", at="2026-01-02T01:00:00Z"),
        event(d, "close", expected_revision=revision, **VERDICT),
        event(d, "close", by="profile:triage", expected_revision=revision, **VERDICT),
        event(p, "resolved"),
        EventSource("tasks", TASK, "torn.yml", "event: clo"),
        EventSource("holds", "2026-01-01-triage-gone.md", "x.yml", None, "no permission"),
    ]  # fmt: skip


def test_any_file_order_folds_to_the_same_state():
    items = everything()
    first = run(*items)
    assert first.problems
    rng = random.Random(44)
    for _ in range(200):
        rng.shuffle(items)
        assert run(*items) == first


KINDS = {
    "proposal": (
        proposal(),
        lambda s: [decide(s, "approve"), decide(s, "deny"), decide(s, "complete")],
    ),
    "task": (
        task(),
        lambda s: [
            event(s, "update", note="n"),
            event(s, "close", evidence="e"),
            event(s, "close", by="profile:reader", evidence="e"),
        ],
    ),
    "hold": (hold(), lambda s: [event(s, "released"), event(s, "released", by="profile:reader")]),
    "recall": (
        recall(),
        lambda s: [event(s, "resolved"), event(s, "resolved", by="profile:triage")],
    ),
    "ledger": (
        ledger(),
        lambda s: [
            event(s, "close", expected_revision=one(s).revision, **VERDICT),
            event(s, "close", expected_revision="sha256:" + "0" * 64, **VERDICT),
        ],
    ),
}


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_every_pair_of_events_in_both_orders(kind):
    source, make = KINDS[kind]
    wrong = [
        event(source, "update", note="x"),
        event(source, "released"),
        decide(source, "approve"),
    ]
    broken = EventSource(source.dir, source.name, "broken.yml", "{")
    events = [*make(source), *wrong, broken]
    stamps = (AT, "2026-01-02T01:00:00Z")
    for a, b in itertools.combinations_with_replacement(events, 2):
        for at_a, at_b in itertools.product(stamps, stamps):
            pair = [at(a, at_a, 1), at(b, at_b, 2)]
            state = run(source, *pair)
            assert state == run(source, *reversed(pair))
            record = state.records[source.name]
            # nothing is dropped: a pair that did not both apply is reported
            assert record.applied + len(record.problems) >= 2, (pair, record)
            if "deny" in (pair[0].text or "") + (pair[1].text or "") and kind == "proposal":
                assert record.state == "denied" and not record.clear
            if record.problems:
                assert not record.clear


def at(src: EventSource, when: str, n: int) -> EventSource:
    """``src`` re-dated and re-named (the sequence keeps two copies apart)."""
    if src.name == "broken.yml":
        return EventSource(src.dir, src.record, "broken.yml", src.text)
    stamp = when.replace("-", "").replace(":", "")
    stem = src.name.split("-", 1)[1].removesuffix(".yml")
    text = "".join(
        f"at: {when!r}\n" if line.startswith("at:") else line + "\n"
        for line in src.text.splitlines()
    )
    return EventSource(src.dir, src.record, f"{stamp}-{stem}-{n + 1}.yml", text)


# ------------------------------------------------------------------ decisions and holds
def test_decisions():
    p = proposal()
    assert one(p).state == "pending" and not one(p).clear
    approved = one(p, decide(p, "approve"))
    assert (approved.state, approved.clear, approved.problems) == ("approved", True, ())
    assert one(proposal("decided/approved")).clear
    assert one(p, decide(p, "approve"), decide(p, "complete")).state == "completed"
    assert not one(p, decide(p, "approve"), decide(p, "complete")).clear


@pytest.mark.parametrize("first", ["approve", "deny"])
def test_two_decisions_in_the_same_second_stop(first):
    p = proposal()
    other = "deny" if first == "approve" else "approve"
    got = one(p, decide(p, first), decide(p, other, n=2))
    assert got.state == "denied" and not got.clear and got.problems


def test_a_directory_and_an_event_that_disagree_stop():
    p = proposal("decided/approved")
    assert one(p, decide(p, "deny")).state == "denied"
    q = proposal("decided/denied")
    got = one(q, decide(q, "approve"))
    assert got.state == "denied" and got.problems


def test_one_name_in_two_directories_is_never_clear():
    got = one(proposal("inbox"), proposal("decided/approved"))
    assert got.problems and not got.clear


def test_an_agent_decides_nothing():
    p = proposal()
    got = one(p, decide(p, "approve", by="profile:triage"))
    assert got.state == "pending" and "record-event-not-allowed" in got.problems[0]


def test_a_permission_dated_in_the_future_waits():
    p, h = proposal("decided/approved"), hold()
    late = "2026-01-03T00:00:00Z"
    q = proposal()
    assert one(q, decide(q, "approve", at=late)).state == "pending"
    assert one(p, h, event(h, "released", at=late)).held_by == (HOLD,)
    assert one(q, decide(q, "deny", at=late)).state == "denied"


@pytest.mark.parametrize("when", ["2025-12-31T00:00:00Z", "2026-01-02T02:00:00Z"])
def test_an_active_hold_wins_over_an_approval_whatever_their_order(when):
    p = proposal()
    h = note("holds", HOLD, example("hold", until=None, created=when))
    for items in ((p, decide(p, "approve"), h), (h, p, decide(p, "approve"))):
        got = run(*items).records[PROPOSAL]
        assert (got.state, got.held_by, got.clear) == ("approved", (HOLD,), False)


def test_release_until_and_twice():
    p, h = proposal("decided/approved"), hold()
    assert one(p, h, event(h, "released")).clear
    twice = run(p, h, event(h, "released"), event(h, "released", n=2))
    assert twice.records[HOLD].state == "released" and twice.records[HOLD].problems
    until = hold(until="2026-01-02T03:00:00Z")
    assert one(p, until).held_by == (HOLD,)  # at the instant it still holds
    assert one(p, until, now=NOW + timedelta(seconds=1)).clear
    second = hold(name="2026-01-01-triage-also.md")
    assert one(p, h, second, event(h, "released")).held_by == (second.name,)


def test_who_releases_a_hold():
    mine, placed = hold(), hold(placed_by="human:operator")
    assert one(mine, event(mine, "released", by="profile:triage")).state == "released"
    assert one(mine, event(mine, "released", by="profile:reader")).state == "open"
    got = one(placed, event(placed, "released", by="profile:triage"))
    assert got.state == "open" and got.problems
    assert one(placed, event(placed, "released")).state == "released"


def test_a_hold_names_an_action_or_a_request():
    got = run(hold(target="service.restart"))
    assert got.holds_on("service.restart") == (HOLD,) and got.holds_on("fleet.stop") == ()


def test_a_hold_on_a_note_that_is_not_there_is_reported():
    assert any("no record" in p for p in run(hold()).problems)


@pytest.mark.parametrize(
    "broken",
    [
        Source("holds", HOLD, "---\ntype: ho"),
        Source("holds", HOLD, None, "no permission"),
        Source("holds", HOLD, render_note({"type": "hold"}, "")),
        Source("holds", HOLD, render_note({"type": "snooze", "target": []}, "")),
    ],
)
def test_a_hold_that_cannot_be_read_holds_everything(broken):
    p = proposal("decided/approved")
    got = run(p, broken)
    assert got.records[PROPOSAL].held_by == (f"holds/{HOLD}",)
    assert not got.records[PROPOSAL].clear and got.holds_on("service.restart")
    assert any(HOLD in x for x in got.problems)


def test_a_broken_hold_that_still_names_its_target_holds_that():
    broken = hold(until="soon")
    got = run(proposal("decided/approved"), broken, proposal("inbox", "2026-01-01-triage-b.md"))
    assert got.records[PROPOSAL].held_by == (HOLD,)
    assert got.records["2026-01-01-triage-b.md"].held_by == ()


@pytest.mark.parametrize("directory", ["decided/approved", "inbox"])
def test_a_hold_or_recall_is_not_lost_to_a_note_of_the_same_name(directory):
    held = proposal(), proposal(directory, HOLD), hold(), decide(proposal(), "approve")
    assert run(*held).records[PROPOSAL].held_by == (HOLD,)
    got = run(recall(), proposal(directory, RECALL))
    assert got.active_recalls and got.problems


def test_a_hold_that_leaves_out_md_still_holds():
    got = run(proposal("decided/approved"), hold(target=PROPOSAL[:-3]))
    assert got.records[PROPOSAL].held_by == (HOLD,) and got.problems == ()


# ------------------------------------------------------------------ tasks
def test_a_task_past_expires_reads_expired():
    expires = datetime(2026, 1, 8, tzinfo=UTC)
    assert one(task(), now=expires - timedelta(seconds=1)).state == "open"
    got = one(task(), now=expires)
    assert got.state == "expired" and not got.clear and not got.problems
    closed = event(task(), "close", evidence="e")
    assert one(task(), closed, now=expires).state == "closed"


def test_who_closes_a_task_and_close_twice():
    t = task()
    assert one(t, event(t, "close", by="profile:executor", evidence="e")).state == "closed"
    assert one(t, event(t, "close", by="profile:reader", evidence="e")).state == "open"
    got = one(t, event(t, "close", evidence="e"), event(t, "close", evidence="e", n=2))
    assert got.state == "closed" and got.problems
    assert one(t, event(t, "close", by="profile:executor", **VERDICT,
                        expected_revision=one(t).revision)).state == "open"  # fmt: skip


def test_a_1_4_task_keeps_its_written_status():
    old = note("inbox", TASK, example("task", status="closed"))
    assert one(old).state == "closed"


# ------------------------------------------------------------------ ledger
def test_ledger_states_and_overdue_is_never_closed():
    d = ledger()
    start, end = datetime(2026, 1, 2, tzinfo=UTC), datetime(2026, 1, 2, 6, tzinfo=UTC)
    assert one(d, now=start - timedelta(seconds=1)).state == "planned"
    assert one(d, now=start).state == "active" and one(d, now=start).clear
    for late in (end, end + timedelta(days=400)):
        got = one(d, now=late)
        assert got.state == "overdue" and not got.clear


def test_a_close_with_a_stale_revision_is_refused():
    d = ledger()
    revision = one(d).revision
    stale = event(d, "close", expected_revision="sha256:" + "0" * 64, **VERDICT)
    got = one(d, stale)
    assert got.state == "active" and not got.clear
    assert "record-revision-conflict" in got.problems[0]
    good = event(d, "close", expected_revision=revision, **VERDICT)
    assert one(d, good).state == "closed" and one(d, good).revision != revision
    both = one(d, good, event(d, "close", expected_revision=revision, n=2, **VERDICT))
    assert both.state == "closed" and "record-revision-conflict" in both.problems[0]
    # the clock is no part of a revision: a close computed before the window still lands after it
    assert one(d, now=NOW + timedelta(days=9)).revision == revision


def test_an_edited_note_changes_the_revision():
    assert one(ledger()).revision != one(ledger(blind=True)).revision


def test_who_closes_an_entry():
    d = ledger()
    fields = {"expected_revision": one(d).revision, **VERDICT}
    assert one(d, event(d, "close", by="profile:reader", **fields)).state == "active"
    assert one(d, event(d, "close", by="profile:triage", **fields)).state == "closed"


def test_an_entry_in_the_wrong_place_or_too_long_is_not_clear():
    assert not one(note("inbox", LEDGER, example("deconfliction"))).clear
    long = one(ledger(window_end="2026-12-01T00:00:00Z"))
    assert long.state == "invalid" and not long.clear and long.problems


# ------------------------------------------------------------------ recall
def test_the_last_ack_does_not_close_a_recall():
    got = run(recall(), ack(), ack("reader"))
    assert got.records[RECALL].state == "active"
    assert got.records[RECALL].acked_by == ("profile:reader", "profile:triage")
    assert got.active_recalls == (RECALL,)
    r = recall()
    assert run(r, event(r, "resolved")).active_recalls == ()
    assert run(r, event(r, "resolved", by="profile:triage")).active_recalls == (RECALL,)


def test_a_second_ack_and_an_ack_for_nothing_are_reported():
    got = run(recall(), ack(), ack(name="2026-01-01-triage-ack-again.md"))
    assert any("second ack" in p for p in got.problems)
    assert any("no recall" in p for p in run(ack()).problems)


def test_a_recall_that_cannot_be_read_still_diverts():
    got = run(Source("incidents", RECALL, "---\n: ["))
    assert got.active_recalls == (f"incidents/{RECALL}",) and got.problems


# ------------------------------------------------------------------ torn, unknown, unreadable
@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "event: decision\nby: human:ope",
        "event: reopened\nby: human:operator\nat: '2026-01-02T00:00:00Z'\n",
        "event: released\nevent: released\nby: human:operator\nat: '2026-01-02T00:00:00Z'\n",
        "event: released\nby: human:operator\nat: '2026-13-02T00:00:00Z'\n",
        "&a [*a]",
        "[" * 100000,
    ],
)
def test_a_bad_event_is_reported_and_the_record_is_not_clear(text):
    p = proposal("decided/approved")
    bad = EventSource(p.dir, p.name, "20260102T000000Z-released-human-operator.yml", text)
    got = run(p, bad)
    assert got.records[PROPOSAL].problems and not got.records[PROPOSAL].clear
    assert any("20260102T000000Z" in x for x in got.problems)


def test_an_event_name_must_agree_with_the_event():
    h = hold()
    good = event(h, "released")
    for name in ("released.yml", good.name.replace("operator", "triage"), good.name[:-4] + "-1.yml",
                 good.name.replace("000000Z", "000001Z"), good.name[:-4] + ".yaml"):  # fmt: skip
        got = one(h, EventSource(h.dir, h.name, name, good.text))
        assert got.state == "open" and got.problems, name


def test_an_event_for_a_note_that_does_not_exist():
    p = proposal()
    got = run(decide(p, "approve"))
    assert got.records == {} and any("does not exist" in x for x in got.problems)
    gone = run(proposal("decided/approved", "2026-01-01-triage-b.md"), event(hold(), "released"))
    assert gone.holds_on("x") == (f"holds/{HOLD}",)  # a lost hold note holds everything


def test_the_clock_is_timezone_aware():
    with pytest.raises(ValueError):
        fold(Tree(), now=datetime(2026, 1, 1))


# ------------------------------------------------------------------ the reader
def write(root: Path, src):
    if isinstance(src, Source):
        path = root / src.dir / src.name
    else:
        path = root / src.dir / (src.record[:-3] + ".events") / src.name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(src.text, encoding="utf-8")
    return path


def snapshot(root: Path):
    return sorted((str(p), p.lstat().st_mtime_ns, p.lstat().st_size) for p in root.rglob("*"))


def test_read_tree_reads_and_writes_nothing(tmp_path):
    p, t, h = proposal("decided/approved"), task(), hold()
    for item in (p, t, h, event(t, "update", note="n")):
        write(tmp_path, item)
    (tmp_path / "decided/approved" / f"{PROPOSAL}.decision.json").write_text("{}")
    (tmp_path / "inbox").mkdir()
    (tmp_path / "inbox/.x.md.1.tmp").write_text("in flight")
    (tmp_path / "decided/.claims").mkdir()
    before = snapshot(tmp_path)
    got = fold(read_tree(tmp_path), now=datetime(2027, 1, 1, tzinfo=UTC))
    assert got.records[TASK].state == "expired" and got.records[TASK].applied == 1
    assert got.problems == ()
    assert snapshot(tmp_path) == before


def test_events_follow_a_note_that_was_moved(tmp_path):
    p = proposal("inbox")
    write(tmp_path, proposal("decided/approved"))
    write(tmp_path, decide(p, "complete"))
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.records[PROPOSAL].state == "completed" and got.problems == ()


@pytest.mark.parametrize(
    "make",
    [
        lambda d: (d / "note.md.bak").write_text("x"),
        lambda d: (d / "sub").mkdir(),
        lambda d: (d / "link.md").symlink_to("/etc/hostname"),
        lambda d: os.mkfifo(d / "pipe.md"),
        lambda d: (d / "big.md").write_bytes(b"x" * 2_000_000),
        lambda d: (d / "bytes.md").write_bytes(b"\xff\xfe"),
    ],
)
def test_what_cannot_be_read_under_holds_holds_everything(tmp_path, make):
    write(tmp_path, proposal("decided/approved"))
    (tmp_path / "holds").mkdir()
    make(tmp_path / "holds")
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.records[PROPOSAL].held_by and got.problems


def test_a_linked_or_missing_directory_is_not_followed(tmp_path):
    write(tmp_path / "root", proposal("decided/approved"))
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "root/holds").symlink_to(tmp_path / "elsewhere")
    got = fold(read_tree(tmp_path / "root"), now=NOW)
    assert got.records[PROPOSAL].held_by and got.problems
    missing = fold(read_tree(tmp_path / "none"), now=NOW)
    assert missing.problems and missing.holds_on("service.restart")


def test_stray_entries_and_bad_event_entries_are_reported(tmp_path):
    write(tmp_path, proposal("decided/approved"))
    (tmp_path / "hold").mkdir()
    events = tmp_path / "decided/approved" / (PROPOSAL[:-3] + ".events")
    (events / "nested").mkdir(parents=True)
    got = fold(read_tree(tmp_path), now=NOW)
    assert not got.records[PROPOSAL].clear
    assert any("hold" in p for p in got.problems) and any("nested" in p for p in got.problems)


@pytest.mark.parametrize("folder", [PROPOSAL[:-3] + ".events", PROPOSAL + ".events"])
def test_a_denial_that_cannot_be_listed_is_not_lost(tmp_path, folder):
    write(tmp_path, proposal("decided/approved"))
    (tmp_path / "decided/approved" / folder).write_text("not a directory")
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.records[PROPOSAL].problems and not got.records[PROPOSAL].clear


def test_either_name_of_an_events_directory_is_read(tmp_path):
    write(tmp_path, proposal("decided/approved"))
    deny = decide(proposal("decided/approved"), "deny")
    folder = tmp_path / "decided/approved" / f"{PROPOSAL}.events"
    folder.mkdir()
    (folder / deny.name).write_text(deny.text)
    assert fold(read_tree(tmp_path), now=NOW).records[PROPOSAL].state == "denied"


# ------------------------------------------------------------------ the second reader's cases
def cleared():
    return proposal("decided/approved")


@pytest.mark.parametrize("missing", ["verdict", "time_to_detect_s", "outcome", "expected_revision"])
def test_a_close_that_lacks_a_field_is_reported(missing):
    d = ledger()
    fields = {**VERDICT, "expected_revision": one(d).revision, "evidence": "e"}
    del fields[missing]
    got = one(d, event(d, "close", **fields))
    assert got.state == "active" and missing in got.problems[0] and not got.clear


@pytest.mark.parametrize("kind", ["update", "close"])
def test_a_task_event_that_lacks_its_field_is_reported(kind):
    t = task()
    got = one(t, event(t, kind, verdict="missed", time_to_detect_s=None, outcome="o",
                       expected_revision=one(t).revision))  # fmt: skip
    assert got.state == "open" and got.problems


def test_a_huge_number_is_reported():
    d = ledger()
    for huge in ("0x" + "f" * 5000, "100000001"):
        good = event(d, "close", expected_revision=one(d).revision, **VERDICT)
        text = good.text.replace("time_to_detect_s: 30", f"time_to_detect_s: {huge}")
        got = one(d, EventSource(d.dir, d.name, good.name, text))
        assert got.state == "active" and got.problems
    h = hold()
    text = h.text.replace("---\n", "---\nextra: 0x" + "f" * 5000 + "\n", 1)
    got = run(cleared(), Source("holds", HOLD, text))
    assert got.records[PROPOSAL].held_by == (HOLD,) and got.problems
    elsewhere = run(cleared(), Source("inbox", HOLD, text))
    assert elsewhere.records[PROPOSAL].held_by == (HOLD,)


NB_HYPHEN = chr(0x2011)
MISWRITTEN = [
    PROPOSAL + " ",
    " " + PROPOSAL,
    PROPOSAL + "\n",
    "decided/approved/" + PROPOSAL,
    PROPOSAL.replace("-", NB_HYPHEN, 1),
    "",
    "x" * 201,
    7,
    True,
    None,
    [PROPOSAL],
    {"a": PROPOSAL},
]


@pytest.mark.parametrize("target", MISWRITTEN, ids=repr)
def test_a_miswritten_target_holds_everything(target):
    fm = example("hold", until=None, placed_by=None)
    fm["target"] = target
    got = run(cleared(), note("holds", HOLD, fm))
    assert got.records[PROPOSAL].held_by and not got.records[PROPOSAL].clear
    assert got.holds_on("service.restart") and got.problems


@pytest.mark.parametrize(
    "target",
    [PROPOSAL.upper(), PROPOSAL[:-3] + ".MD", PROPOSAL[:-3].upper(), PROPOSAL],
)
def test_a_note_name_in_any_case_holds_that_note(target):
    got = run(cleared(), hold(target=target))
    assert got.records[PROPOSAL].held_by == (HOLD,) and got.blockers == ()
    assert got.holds_on(target) == got.holds_on(PROPOSAL) == (HOLD,)


@pytest.mark.parametrize(
    "target",
    [
        "2026-01-01-triage-other.md",
        PROPOSAL + ".",
        PROPOSAL[:-1],
        "raise-threshold.md",
        "2026-01-01-triage-other",
    ],
)
def test_a_hold_on_a_note_that_no_record_has_holds_everything(target):
    got = run(cleared(), hold(target=target))
    assert got.records[PROPOSAL].held_by == (f"holds/{HOLD}",) and got.problems


def test_known_targets():
    items = cleared(), hold(target="service.restart")
    blind = run(*items)
    assert blind.records[PROPOSAL].clear
    assert any("cannot tell whether service.restart exists" in p for p in blind.problems)
    tree = Tree(notes=items)
    knows = fold(tree, now=NOW, known_targets=["service.restart"])
    assert knows.records[PROPOSAL].clear and knows.problems == ()
    assert knows.holds_on("service.restart") == (HOLD,)
    other = fold(tree, now=NOW, known_targets=["service.start"])
    assert not other.records[PROPOSAL].clear and other.holds_on("fleet.stop")


@pytest.mark.parametrize(
    "fm",
    [
        example("finding-escalate", target=["a"]),
        example("finding-escalate", target="x "),
        example("proposal"),
        {"type": ["hold"]},
    ],
)
def test_another_note_in_holds_holds(fm):
    stray = note("holds", RECALL, fm)
    for extra in ((), (note("inbox", RECALL, fm),)):
        got = run(cleared(), stray, *extra)
        assert got.records[PROPOSAL].held_by and got.problems


def test_another_note_in_holds_with_a_good_target_holds_that():
    got = run(cleared(), note("holds", HOLD, example("finding-escalate", target=PROPOSAL)))
    assert got.records[PROPOSAL].held_by == (HOLD,) and got.blockers == ()


@pytest.mark.parametrize("label", ["proposal", "hold", "finding-escalate"])
def test_another_note_in_incidents_diverts(label):
    got = run(note("incidents", RECALL, example(label, until=None)))
    assert got.active_recalls == (f"incidents/{RECALL}",)


@pytest.mark.parametrize("when", ["2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z"])
def test_an_impossible_until_holds_until_released(when):
    h = hold(until=when)
    held = run(cleared(), h).records[PROPOSAL]
    assert held.held_by == (HOLD,) and not held.clear
    got = run(cleared(), h, event(h, "released"))
    assert got.records[HOLD].state == "released" and got.records[PROPOSAL].clear
    assert got.records[HOLD].problems == ("until: not a time",)


@pytest.mark.parametrize(
    ("label", "key"), [("hold", "until"), ("task-rfi", "expires"), ("recall-ack", "recalled_at")]
)
def test_note_problems_refuses_an_impossible_date(label, key):
    assert note_problems(example(label, **{key: "2026-02-30T00:00:00Z"})) == [f"{key}: not a time"]


def test_without_placed_by_the_requesting_agent_releases():
    h = hold()
    assert "placed_by" not in h.text
    assert one(h, event(h, "released", by="profile:triage")).state == "released"


def test_may_proceed_asks_about_holds_and_recalls():
    p = cleared()
    assert run(p).may_proceed(PROPOSAL) == ()
    assert run(p, recall()).records[PROPOSAL].clear
    assert run(p, recall()).may_proceed(PROPOSAL) == (f"recall {RECALL} is active",)
    assert run(p, hold()).may_proceed(PROPOSAL) == (f"held by {HOLD}",)
    assert run(proposal()).may_proceed(PROPOSAL) == ("a proposal that reads pending",)
    assert run(p).may_proceed("nothing.md") == ("there is no record nothing.md",)
    broken = run(p, Source("holds", HOLD, None, "gone")).may_proceed(PROPOSAL)
    assert broken == (f"held by holds/{HOLD}",)
    assert run(p, Source("incidents", RECALL, "")).may_proceed(PROPOSAL)


STEM = PROPOSAL[:-3]


@pytest.mark.parametrize(
    "path",
    [
        f"decided/approved/{STEM}.Events",
        f"decided/approved/{STEM}.event",
        f"decided/approved/{STEM.upper()}.events.d",
        f"decided/approved/{PROPOSAL}.EVENTS",
        f"inbox/{STEM}.event",
        f"holds/{STEM}.event",
        f"decided/{STEM}.events",
        f"{STEM}.events",
        f"decided/approved/{STEM.upper()}.events",
    ],
)
def test_a_misnamed_events_folder_is_the_records_problem(tmp_path, path):
    write(tmp_path, cleared())
    deny = decide(cleared(), "deny")
    (tmp_path / path).mkdir(parents=True)
    (tmp_path / path / deny.name).write_text(deny.text)
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.records[PROPOSAL].problems and got.may_proceed(PROPOSAL)


@pytest.mark.parametrize(
    "folder",
    [
        "Holds",
        "HOLDS",
        "Incidents",
        "Tasks",
        "Inbox",
        "Findings",
        "Deconfliction",
        "Decided",
        "decided/Denied",
        "decided/COMPLETED",
    ],
)
def test_a_folder_in_another_case_counts_as_unreadable(tmp_path, folder):
    write(tmp_path / "r", proposal("inbox" if folder == "Decided" else "decided/approved"))
    (tmp_path / "r" / folder).mkdir(parents=True)
    got = fold(read_tree(tmp_path / "r"), now=NOW)
    assert got.records[PROPOSAL].held_by and got.problems
    assert bool(got.active_recalls) == (folder == "Incidents")


@pytest.mark.parametrize("own", [False, True])
def test_the_blockers_are_one_tuple(own):
    a, b = cleared(), proposal("inbox", "2026-01-01-triage-b.md")
    holds = [hold()] if own else []
    broken = [Source("holds", f"2026-01-01-triage-{n}.md", "") for n in range(3)]
    got = run(a, b, *holds, *broken)
    first, second = got.records[a.name], got.records[b.name]
    assert first.blockers is second.blockers is got.blockers and len(got.blockers) == 3
    assert second.held_by is got.blockers and len(first.held_by) == 3 + own


def test_a_fault_in_the_fold_stops_and_does_not_raise(monkeypatch):
    def boom(*args):
        raise KeyError("x")

    monkeypatch.setattr("homelabnext.records.state._state", boom)
    got = run(cleared())
    assert got.may_proceed(PROPOSAL) and got.holds_on("x") and got.active_recalls


# ------------------------------------------------------------------ no tree makes the fold raise
ODD = [
    None, True, False, 0, -1, 1.5, float("nan"), float("inf"), "", " ", "x", "x" * 5000, "HUGE",
    [], {}, ["a"], [["a"]], {"a": {"b": []}}, [None, 1], "2026-02-30T00:00:00Z",
    "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59", "2026-01-02T00:00:00",
    "profile:triage", "human:x", "legacy:y", "hold", "recall", "task", "closed", PROPOSAL,
    PROPOSAL.upper(), HOLD, RECALL, TASK, chr(0x2011), chr(0), "a\nb", "x.md",
]  # fmt: skip
NAMES = [PROPOSAL, TASK, HOLD, RECALL, LEDGER, PROPOSAL.upper(), "x.md", ".md", "a.md"]
LABELS = sorted(p.name.split(".")[1] for p in EXAMPLES.glob("note.*.md"))
KEYS = sorted({k for label in LABELS for k in example(label)} | {"status", "placed_by", "until"})
EVENT_KEYS = ["event", "by", "at", "note", "channel", "decision", "evidence", "verdict",
              "time_to_detect_s", "outcome", "expected_revision", "extra"]  # fmt: skip


def text_of(rng, data: dict, front: bool) -> str:
    if rng.random() < 0.05:
        return rng.choice(["", "---", "---\n", "[", "&a [*a]", "- 1", "[" * 3000, "a: !!set {x}",
                           "---\n? [1]\n: 2\n---\n", "\x00", "a: !!binary aGk="])  # fmt: skip
    body = yaml.safe_dump(data, allow_unicode=True).replace("HUGE", "0x" + "f" * 5000)
    body = body.replace("'0x", "0x").replace("f'\n", "f\n")
    return f"---\n{body}---\n\nBody.\n" if front else body


def mutate(rng, data: dict, keys: list[str]) -> dict:
    for _ in range(rng.choice([0, 0, 1, 1, 2, 4])):
        key = rng.choice(keys)
        if rng.random() < 0.2:
            data.pop(key, None)
        else:
            data[key] = rng.choice(ODD)
    return data


def random_tree(rng) -> Tree:
    notes, events, bad = [], [], []
    for _ in range(rng.randrange(6)):
        fm = mutate(rng, example(rng.choice(LABELS)), KEYS)
        source = None if rng.random() < 0.05 else text_of(rng, fm, True)
        notes.append(Source(rng.choice(NOTE_DIRS), rng.choice(NAMES), source))
    for _ in range(rng.randrange(8)):
        kind = rng.choice(["decision", "update", "close", "released", "resolved"])
        who = rng.choice(["profile:triage", "human:operator", "profile:executor"])
        data = {"event": kind, "by": who, "at": AT}
        for key in rng.sample(EVENT_KEYS[3:-1], rng.randrange(5)):
            data[key] = {"decision": "approve", "verdict": "missed", "time_to_detect_s": 3,
                         "channel": "relay", "expected_revision": "sha256:" + "0" * 64}.get(key, "y")  # fmt: skip
        data = mutate(rng, data, EVENT_KEYS)
        name = f"20260102T000000Z-{kind}-{who.replace(':', '-')}.yml"
        if rng.random() < 0.1:
            name = rng.choice(["x.yml", "", name + ".bak", name[:-4] + "-2.yml"])
        record = rng.choice([n.name for n in notes] + NAMES)
        events.append(EventSource(rng.choice(NOTE_DIRS), record, name, text_of(rng, data, False)))
    for _ in range(rng.choice([0, 0, 0, 1, 2])):
        where = rng.choice([*NOTE_DIRS, "."])
        path = rng.choice([where, f"{where}/{rng.choice(NAMES)}.bak"])
        bad.append(Unreadable(path, where, "why", rng.random() < 0.5))
    return Tree(tuple(notes), tuple(events), tuple(bad))


def test_no_tree_makes_the_fold_raise():
    rng = random.Random(1415)
    states = set()
    for n in range(2500):
        tree = random_tree(rng)
        known = rng.choice([None, [], ["x", "service.restart"]])
        now = rng.choice([NOW, datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)])
        got = fold(tree, now=now, known_targets=known)
        assert not [p for p in got.problems if "could not be folded" in p], (n, tree)
        for name, record in got.records.items():
            states.add(record.state)
            if record.clear:
                assert not record.held_by and not record.problems, (n, tree)
            assert isinstance(got.may_proceed(name), tuple)
    assert {"pending", "approved", "open", "active", "unreadable", "released"} <= states


def claimed(root: Path, name: str, text: str, *, lock: str | None = None) -> Path:
    claims = root / "decided/.claims"
    claims.mkdir(parents=True, exist_ok=True)
    entry = claims / f"{name}.0123456789abcdef"
    entry.write_text(text, encoding="utf-8")
    if lock is not None:
        (claims / f"{name}.lock").write_text(lock, encoding="utf-8")
    return entry


def put(root: Path, src: Source) -> Path:
    path = root / src.dir / src.name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(src.text, encoding="utf-8")
    return path


def test_a_note_being_moved_is_known_and_never_clear(tmp_path):
    put(tmp_path, hold())
    claimed(tmp_path, PROPOSAL, proposal().text)
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.records[PROPOSAL].state == "moving" and not got.records[PROPOSAL].clear
    assert got.blockers == (), "a hold on a note being moved must not hold everything"
    assert got.records[PROPOSAL].held_by == (HOLD,)
    assert any("being moved" in why for why in got.may_proceed(PROPOSAL))
    (tmp_path / "decided/.claims" / f"{PROPOSAL}.0123456789abcdef").unlink()
    assert fold(read_tree(tmp_path), now=NOW).blockers == (f"holds/{HOLD}",)


def test_a_claimed_hold_still_holds_and_a_copy_already_filed_is_still_moving(tmp_path):
    put(tmp_path, proposal("decided/approved"))
    claimed(tmp_path, HOLD, hold().text)
    assert fold(read_tree(tmp_path), now=NOW).records[PROPOSAL].held_by == (HOLD,)
    claimed(tmp_path, PROPOSAL, proposal().text)
    assert fold(read_tree(tmp_path), now=NOW).records[PROPOSAL].state == "moving"


def test_the_claims_directory_is_the_deciders():
    from homelabnext.records import decider, state

    assert state.CLAIMS_DIR == decider.CLAIMS


def test_recovery_after_a_crashed_move(tmp_path):
    from homelabnext.records.decider import recover_claims

    host = __import__("socket").gethostname()
    dead = f"pid=999999999 host={host} from=decided/approved\n"
    # filed, the claim left behind: the claim goes, the decided note stays
    put(tmp_path, proposal("decided/approved"))
    claimed(tmp_path, PROPOSAL, proposal().text, lock=dead)
    # not filed: back where the lock says it came from
    claimed(tmp_path, TASK, task().text, lock=dead)
    # no lock at all: the inbox, where it is undecided
    claimed(tmp_path, RECALL, recall().text)
    # a move that still runs is left alone
    claimed(tmp_path, LEDGER, ledger().text, lock=f"pid=1 host={host} from=inbox\n")
    assert len(recover_claims(tmp_path)) == 3
    assert (tmp_path / "decided/approved" / PROPOSAL).exists()
    assert (tmp_path / "decided/approved" / TASK).exists()
    assert (tmp_path / "inbox" / RECALL).exists()
    left = sorted(p.name for p in (tmp_path / "decided/.claims").iterdir())
    assert left == [f"{LEDGER}.0123456789abcdef", f"{LEDGER}.lock"]
    # the broker's own pid is an earlier life of it (a container's pid 1)
    (tmp_path / "decided/.claims" / f"{LEDGER}.lock").write_text(
        f"pid={os.getpid()} host={host} from=inbox\n"
    )
    assert recover_claims(tmp_path) and (tmp_path / "inbox" / LEDGER).exists()
    assert list((tmp_path / "decided/.claims").iterdir()) == []


@pytest.mark.parametrize(
    "folder",
    [
        " {s}.events",
        "{s} .events",
        "_{s}.events",
        ".{s}.events",
        "{s}.events ",
        "{s}.EVENTS",
        "{s}.event",
        "copy of {s}.events",
        "{s} (2).events",
        "{u}.events",
    ],
)
def test_a_folder_that_was_meant_for_a_record_stops_it(tmp_path, folder):
    src = proposal("decided/approved")
    put(tmp_path, src)
    other = task()
    put(tmp_path, other)
    stem = PROPOSAL.removesuffix(".md")
    where = tmp_path / "decided/approved" / folder.format(s=stem, u=stem.upper().replace("-", "_"))
    where.mkdir()
    denial = event(src, "decision", decision="deny")
    (where / denial.name).write_text(denial.text)
    got = fold(read_tree(tmp_path), now=NOW)
    assert got.may_proceed(PROPOSAL), folder
    assert got.may_proceed(TASK) == (), "it must not stop everything"


def test_may_proceed_asks_about_the_action_and_the_request():
    got = run(
        proposal("decided/approved"),
        hold("service.restart"),
        hold("req-1", name="2026-01-01-triage-that-one.md"),
    )
    assert got.may_proceed(PROPOSAL) == ()
    assert got.may_proceed(PROPOSAL, action="service.restart") == (f"held by {HOLD}",)
    assert got.may_proceed(None, request="req-1") == ("held by 2026-01-01-triage-that-one.md",)
    assert got.may_proceed(None, action="service.status", request="req-2") == ()


def test_a_fault_in_the_fold_names_the_folder(monkeypatch):
    from homelabnext.records import state

    def boom(*a, **k):
        raise KeyError("x")

    monkeypatch.setattr(state, "_record", boom)
    got = run(proposal("decided/approved"))
    assert got.records[PROPOSAL].problems == ("could not be folded in decided/approved (KeyError)",)
