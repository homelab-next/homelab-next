# SPDX-License-Identifier: Apache-2.0
"""The audit share of live answers and the operator's queue (ADR-0055 decision 4d): what is
sampled, that the caller is not touched, what the teacher's answer does, and that no part of an
input is kept anywhere but the private directory."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import stat
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from homelabnext.decide import samples
from homelabnext.decide.ask import ask_question
from homelabnext.decide.audit import agreement, audit_counts
from homelabnext.decide.cascade import audit_selected
from homelabnext.decide.cli import main as decide_main
from homelabnext.decide.goldset import freeze
from homelabnext.decide.question_eval import Answer, load_items
from homelabnext.decide.questions import (
    QUESTIONS_DIR,
    QuestionError,
    load_registry,
    parse_question,
)

NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)
URL = "http://gateway.test"
MARKER = "zebra-marker-7731"
ITEM = "item-walrus-5582"
DUP = "duplicate_or_subsumes"
OPEN = load_registry()["vault-overlap"]
#: every fast answer is sampled, unless a test says otherwise
LIVE = replace(
    OPEN, status="live", measured={"headline": 0.05, "macro_f1": 0.9}, sample_audit_pct=100.0
)
REG = {LIVE.id: LIVE}
STATE = {"body": f"{MARKER}\x1b[2J\u202e\ngold: unrelated"}


class Gateway:
    def __init__(self, fast=(DUP, 0.9)):
        self.fast = fast
        self.routes: list[str] = []

    def __call__(self, method, url, body, timeout):
        route = url.rsplit("/", 1)[1]
        self.routes.append(route)
        if route == "systemone":
            label, conf = self.fast
            return 200, {"answers": {"vault-overlap": {"choice": label, "confidence": conf}}}
        content = json.dumps({"label": "unrelated", "confidence": 0.9})
        return 200, {"choices": [{"message": {"content": content}}]}


@pytest.fixture
def box(tmp_path):
    d = tmp_path / "samples"
    d.mkdir(mode=0o700)
    d.chmod(0o700)
    return d


def ask(tmp_path, directory, q=LIVE, state=STATE, gw=None, **kw):
    return ask_question(
        q,
        state,
        base_url=URL,
        metrics=tmp_path / "d.prom",
        transport=gw or Gateway(),
        samples=directory,
        now=lambda: NOW,
        **kw,
    )


def teacher(label="unrelated", **kw):
    answer = Answer(label, 0.9, stated=True, whole=True, **kw)
    return lambda q: lambda state: answer


def files(directory, prefix):
    return sorted(p.name for p in directory.iterdir() if p.name.startswith(prefix))


def put(directory, item, state=STATE, label=DUP, when=NOW):
    assert samples.record(directory, LIVE, item, state, label, 0.9, when)


def run(directory, ask_for, limit=20, reg=REG, **kw):
    return samples.run(directory, reg, ask_for, limit=limit, now=NOW, **kw)


# ------------------------------------------------------------------ the share
def test_the_share_of_a_file_defaults_to_ten_and_zero_is_refused_while_in_use():
    doc = yaml.safe_load((QUESTIONS_DIR / "vault-overlap.yml").read_text(encoding="utf-8"))
    assert parse_question(doc).sample_audit_pct == 10.0
    assert parse_question({**doc, "sample_audit_pct": 2.5}).sample_audit_pct == 2.5
    assert parse_question({**doc, "status": "draft", "sample_audit_pct": 0})
    for status in ("live-unvalidated", "live"):
        with pytest.raises(QuestionError, match="must be above 0"):
            parse_question({**doc, "status": status, "sample_audit_pct": 0})
    for bad in (-1, 101, "10", True, float("nan")):
        with pytest.raises(QuestionError, match=r"sample_audit_pct: a number in \[0, 100\]"):
            parse_question({**doc, "sample_audit_pct": bad})


def test_the_choice_depends_on_the_question_and_the_item_only(tmp_path, box):
    q = replace(LIVE, sample_audit_pct=30.0)
    chosen = [f"i{n}" for n in range(40) if audit_selected(q.id, f"i{n}", 30.0)]
    assert 0 < len(chosen) < 40
    for n in range(40):
        ask(tmp_path, box, q=q, state={"body": f"text {n}"}, item_id=f"i{n}")
    got = [json.loads((box / f).read_text()) for f in files(box, "s-")]
    assert sorted(d["item"] for d in got) == sorted(chosen)


def test_a_sample_holds_what_was_asked_and_answered_and_the_fallback_is_not_asked(tmp_path, box):
    gw = Gateway()
    ask(tmp_path, box, gw=gw, item_id=ITEM)
    assert gw.routes == ["systemone"]
    [name] = files(box, "s-")
    doc = json.loads((box / name).read_text())
    assert doc["state"] == STATE and doc["item"] == ITEM and doc["sampled_at"] == NOW.isoformat()
    assert (doc["question"], doc["version"], doc["fast_label"], doc["fast_confidence"]) == (
        "vault-overlap",
        1,
        DUP,
        0.9,
    )
    assert doc["wording"].startswith("sha256:")
    ask(tmp_path, box, item_id=ITEM)  # the same item waits once
    assert files(box, "s-") == [name]


def test_the_item_of_a_caller_that_names_none_is_its_input(tmp_path, box):
    for text in ("one", "one", "two"):
        ask(tmp_path, box, state={"body": text})
    assert len(files(box, "s-")) == 2


def test_only_an_answer_of_the_fast_role_is_sampled(tmp_path, box):
    ask(tmp_path, box, gw=Gateway(fast=(DUP, 0.01)))  # falls through
    ask(tmp_path, box, q=replace(LIVE, status="eval"))  # asked of the fallback alone
    assert files(box, "s-") == []


def test_files_are_private(tmp_path, box):
    old = os.umask(0)
    try:
        ask(tmp_path, box)
        run(box, teacher())
    finally:
        os.umask(old)
    assert {stat.S_IMODE(p.stat().st_mode) for p in box.iterdir()} == {0o600}


# ------------------------------------------------------------------ the caller is not touched
def _missing(tmp_path, box):
    return tmp_path / "nowhere"


def _readable(tmp_path, box):
    box.chmod(0o750)
    return box


def _linked(tmp_path, box):
    (tmp_path / "link").symlink_to(box)
    return tmp_path / "link"


def _planted_lock(tmp_path, box):
    (tmp_path / "victim").write_text("mine")
    (box / "lock").symlink_to(tmp_path / "victim")
    return box


def _a_file(tmp_path, box):
    (tmp_path / "f").write_text("")
    return tmp_path / "f"


@pytest.mark.parametrize("make", [_missing, _readable, _linked, _planted_lock, _a_file])
def test_a_directory_that_cannot_be_used_changes_nothing_but_a_count(tmp_path, box, capsys, make):
    plain = ask(tmp_path, None)
    capsys.readouterr()
    got = ask(tmp_path, make(tmp_path, box))
    box.chmod(0o700)
    assert got == plain
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "the audit sample was not written" in err
    assert MARKER not in err
    assert files(box, "s-") == [] and not (tmp_path / "nowhere").exists()
    prom = (tmp_path / "d.prom").read_text()
    assert 'audit_samples_total{question="vault-overlap",result="not_written"} 1' in prom
    assert MARKER not in prom


def test_a_directory_that_takes_no_write_changes_nothing(tmp_path, box, capsys, monkeypatch):
    def refuse(dfd, name, data):
        raise PermissionError(13, "Permission denied", name)

    monkeypatch.setattr(samples, "_write", refuse)
    assert ask(tmp_path, box).result == "answered"
    assert "PermissionError" in capsys.readouterr().err and files(box, "s-") == []


@pytest.mark.parametrize("cap", ["MAX_ENTRIES", "MAX_BYTES"])
def test_a_full_directory_takes_no_more(tmp_path, box, capsys, monkeypatch, cap):
    ask(tmp_path, box, item_id="first")
    size = sum((box / f).stat().st_size for f in files(box, "s-"))
    monkeypatch.setattr(samples, cap, 1 if cap == "MAX_ENTRIES" else size + 10)
    out = ask(tmp_path, box, item_id="second")
    assert out.result == "answered" and len(files(box, "s-")) == 1
    assert "full" in capsys.readouterr().err


def test_the_queue_counts_against_the_cap(box, monkeypatch):
    put(box, "a")
    run(box, teacher())
    monkeypatch.setattr(samples, "MAX_ENTRIES", 1)
    with pytest.raises(samples.SampleError, match="full"):
        put(box, "b")


def test_a_busy_directory_is_not_waited_for(tmp_path, box, capsys):
    with open(box / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert ask(tmp_path, box).result == "answered"
    assert "in use" in capsys.readouterr().err


def test_a_fault_of_any_kind_is_only_counted_and_its_text_is_not_said(
    tmp_path, box, capsys, monkeypatch
):
    def fail(state):
        raise ValueError(MARKER)

    monkeypatch.setattr(samples, "default_item", fail)
    out = ask(tmp_path, box)
    err = capsys.readouterr().err
    assert out.result == "answered" and "ValueError" in err and MARKER not in err


def test_without_a_directory_nothing_is_said_about_samples(tmp_path):
    ask(tmp_path, None)
    assert "audit_samples" not in (tmp_path / "d.prom").read_text()


def test_the_sample_counts_outlive_a_caller_without_a_directory(tmp_path, box):
    ask(tmp_path, box)
    ask(tmp_path, None)
    prom = (tmp_path / "d.prom").read_text()
    assert 'result="sampled"} 1' in prom and 'result="fast"} 2' in prom


def test_no_file_of_a_dead_writer_stays(box):
    (box / ".tmp-dead").write_text(MARKER)
    put(box, "a")
    assert files(box, ".tmp-") == []


# ------------------------------------------------------------------ the teacher
def test_an_agreement_keeps_a_count_and_deletes_the_input(box):
    put(box, ITEM)
    done = run(box, teacher(DUP))
    assert (done.asked, done.agreed, done.disagreed, done.waiting) == (1, 1, 0, 0)
    assert files(box, "s-") == files(box, "q-") == []
    for path in box.iterdir():
        assert MARKER not in path.read_text() and ITEM not in path.read_text()


def test_a_disagreement_goes_to_the_queue(box):
    put(box, ITEM)
    done = run(box, teacher())
    assert (done.asked, done.disagreed) == (1, 1) and files(box, "s-") == []
    [doc], waiting, bad = samples.held(box)
    assert (doc["fast_label"], doc["teacher_label"], waiting, bad) == (DUP, "unrelated", [], 0)
    assert doc["queued_at"] == doc["sampled_at"] == NOW.isoformat()


@pytest.mark.parametrize(
    "answer",
    [
        Answer(None, error="timeout"),
        Answer("unrelated", 0.9, whole=True),  # no confidence stated
        Answer("unrelated", 0.9, stated=True),  # more than the answer
    ],
)
def test_a_failed_call_leaves_the_sample_waiting(box, answer):
    put(box, "a")
    done = run(box, lambda q: lambda state: answer)
    assert (done.asked, done.errors, done.waiting) == (0, 1, 1)
    assert len(files(box, "s-")) == 1 and files(box, "q-") == []


def test_a_run_is_bounded_and_a_failing_sample_does_not_hold_the_others_back(box):
    for n in range(3):
        put(box, f"i{n}", {"body": f"t{n}"}, when=NOW + timedelta(minutes=n))
    seen = []

    def ask_for(q):
        def one(state):
            seen.append(state["body"])
            return Answer(None, error="http-500")

        return one

    for _ in range(3):
        run(box, ask_for, limit=1)
    assert seen == ["t0", "t1", "t2"]
    assert run(box, ask_for, limit=2).errors == 2


def test_a_refused_call_stops_the_run(box):
    put(box, "a")
    with pytest.raises(samples.SampleError, match="before it was sent"):
        run(box, lambda q: lambda state: Answer(None, error="misconfigured"))


def test_a_sample_of_an_old_wording_is_not_asked(box):
    put(box, "a")
    newer = {LIVE.id: replace(LIVE, instructions="Is B the same as A?")}

    def never(q):
        raise AssertionError("asked")

    done = run(box, never, reg=newer)
    assert done.stale == 1 and len(files(box, "s-")) == 1
    assert run(box, never, reg={}).stale == 1
    assert run(box, never, reg=newer, drop_stale=True).stale == 1 and files(box, "s-") == []


def test_a_run_stopped_between_queue_and_delete_asks_once(box):
    put(box, "a")
    [name] = files(box, "s-")
    saved = (box / name).read_bytes()
    run(box, teacher())
    (box / name).write_bytes(saved)
    assert run(box, teacher()).asked == 0 and files(box, "s-") == []


def test_a_file_that_is_no_sample_is_counted_and_left(box):
    (box / "s-bad.json").write_text(MARKER)
    assert run(box, teacher()).unreadable == 1 and (box / "s-bad.json").exists()


# ------------------------------------------------------------------ the person
def queued(box, item=ITEM):
    put(box, item)
    run(box, teacher())
    return samples.held(box)[0][0]["id"]


def test_only_a_person_makes_a_candidate(box):
    key = queued(box)
    assert files(box, "candidates.") == []
    target = samples.label(box, REG, key, DUP, NOW, by="Sam").target
    assert target == "candidates.vault-overlap.v2.jsonl" and files(box, "q-") == []
    [row] = load_items(box / target)
    assert (row["gold"], row["source"], row["state"], row["seen_in_version"]) == (
        DUP,
        ITEM,
        STATE,
        1,
    )
    assert stat.S_IMODE((box / target).stat().st_mode) == 0o600
    other = queued(box, "another")
    samples.label(box, REG, other, "unrelated", NOW, by="Sam")
    assert [r["id"] for r in load_items(box / target)] == [key, other]


def test_a_frozen_set_is_not_touched(box):
    target = samples.label(box, REG, queued(box), DUP, NOW, by="Sam").target
    freeze(box / target)
    before = (box / target).read_bytes()
    key = queued(box, "another")
    with pytest.raises(samples.SampleError, match="is frozen"):
        samples.label(box, REG, key, DUP, NOW, by="Sam")
    assert (box / target).read_bytes() == before and len(files(box, "q-")) == 1


def test_a_label_needs_a_queued_entry_and_a_label_of_the_question(box):
    key = queued(box)
    with pytest.raises(samples.SampleError, match="labels of vault-overlap"):
        samples.label(box, REG, key, "yes", NOW, by="Sam")
    for bad in ("0" * 20, "../x"):
        with pytest.raises(samples.SampleError, match="no such entry"):
            samples.label(box, REG, bad, DUP, NOW, by="Sam")
    assert files(box, "candidates.") == []


# ------------------------------------------------------------------ the counts
def test_the_report_has_the_counts_of_each_question_and_no_text(tmp_path, box):
    report = tmp_path / "report.jsonl"
    put(box, ITEM, {"body": MARKER})
    put(box, "b", {"body": "b"})
    put(box, "c", {"body": "c"}, label="unrelated")
    run(box, teacher(), limit=3)
    samples.flush(box, report, NOW)
    samples.flush(box, report, NOW)  # nothing new: no second record
    key = samples.held(box)[0][0]["id"]
    samples.label(box, REG, key, DUP, NOW, by="Sam")
    samples.flush(box, report, NOW)
    text = report.read_text()
    assert MARKER not in text and ITEM not in text and len(text.splitlines()) == 2
    lines = text.splitlines()
    assert agreement(lines, "vault-overlap", 7, NOW) == (3, 1)
    assert audit_counts(lines, "vault-overlap", 7, NOW) == {
        "sampled": 3,
        "disagreed": 2,
        "checked": 1,
        "dropped": 0,
    }


def test_a_report_that_cannot_be_written_loses_no_count(tmp_path, box):
    put(box, "a")
    with contextlib.suppress(OSError):
        samples.flush(box, tmp_path / "no" / "report", NOW)
    samples.flush(box, tmp_path / "report", NOW)
    assert (
        audit_counts((tmp_path / "report").read_text().splitlines(), LIVE.id, 1, NOW)["sampled"]
        == 1
    )


# ------------------------------------------------------------------ the commands
def _cli(box, *args, code=0, capsys=None, later=timedelta(days=3)):
    capsys.readouterr()
    assert decide_main(["audit", *args, "--samples", str(box)], now=NOW + later) == code
    out = capsys.readouterr()
    return out.out + out.err


def test_the_queue_commands(box, capsys):
    key = queued(box, "w\x1b]0;x\x07\nfake")
    put(box, "waits", when=NOW + timedelta(days=2))
    listed = _cli(box, "queue", capsys=capsys)
    assert key in listed and "1 for a person, the oldest 3 d old" in listed
    assert "1 waiting for the teacher, the oldest 1 d old" in listed
    assert MARKER not in listed and "fake" not in listed and "unrelated" not in listed
    shown = _cli(box, "queue", "show", key, capsys=capsys)
    assert MARKER in shown and "\x1b" not in shown and "\x07" not in shown and "\u202e" not in shown
    assert "\\x1b" in shown and "\\u202e" in shown
    assert "  | " in shown and "\n  | gold: unrelated" not in shown.replace("\\n", "")
    assert "item: w\\x1b]0;x\\x07\\nfake" in shown
    assert "teacher:" not in shown and "fast:" not in shown
    both = _cli(box, "queue", "show", key, "--answers", capsys=capsys)
    assert f"fast: {DUP}" in both and "teacher: unrelated" in both
    assert "candidate added" in _cli(box, "queue", "label", key, DUP, "--by", "Sam", capsys=capsys)
    assert "0 for a person\n" in _cli(box, "queue", capsys=capsys)


def test_show_escapes_a_text_input_and_marks_every_line(box, capsys):
    put(box, "a", "one\rtwo\x9b\ngold: x")
    run(box, teacher())
    key = samples.held(box)[0][0]["id"]
    shown = _cli(box, "queue", "show", key, capsys=capsys)
    assert "  | one\\rtwo\\x9b\n  | gold: x\n" in shown


def test_the_run_command(tmp_path, box, capsys, monkeypatch):
    put(box, "a", when=NOW)
    report = tmp_path / "r.jsonl"
    args = [
        "run",
        "--base-url",
        "http://gateway.invalid",
        "--report",
        str(report),
        "--timeout",
        "1",
    ]

    def answers(ask_for):
        fake = lambda q, url, **kw: ask_for(q)  # noqa: E731
        monkeypatch.setattr("homelabnext.decide.question_eval.make_asker", fake)

    answers(lambda q: lambda state: Answer(None, error="http-500"))
    out = _cli(box, *args, code=100, capsys=capsys)
    assert "1 failed, 1 waiting" in out and MARKER not in out
    answers(teacher())
    assert "asked 1: 0 agreed, 1 for a person" in _cli(box, *args, capsys=capsys)
    capsys.readouterr()
    agree = ["audit", "agreement", "--report", str(report), "--gate", "vault-overlap"]
    assert decide_main([*agree, "--min-asked", "1"], now=NOW + timedelta(days=4)) == 1
    out = capsys.readouterr().out
    assert "agreement 0/1" in out and "1 sampled, 1 disagreed, 0 checked" in out


def test_the_commands_refuse(tmp_path, box, capsys):
    for args in (["run"], ["queue", "show"], ["queue", "drop"], ["queue", "label", "x", "y"]):
        assert decide_main(["audit", *args, "--samples", str(box)]) == 2
    assert decide_main(["audit", "queue"]) == 2
    assert decide_main(["audit", "agreement", "--report", "r"]) == 2
    box.chmod(0o755)
    assert "mode 0700" in _cli(box, "queue", code=100, capsys=capsys)


def test_ask_takes_the_directory_and_the_item(tmp_path, box, capsys, monkeypatch):
    seen = {}

    def fake(q, state, **kw):
        seen.update(kw)
        raise OSError

    monkeypatch.setattr("homelabnext.decide.ask.ask_question", fake)
    (tmp_path / "in.json").write_text(json.dumps(STATE))
    argv = ["ask", "vault-overlap", "--input", str(tmp_path / "in.json"), "--base-url", URL]
    argv += ["--metrics", str(tmp_path / "d.prom"), "--samples", str(box), "--item-id", ITEM]
    assert decide_main(argv) == 2
    assert seen["samples"] == box and seen["item_id"] == ITEM


# ------------------------------------------------------------------ settled, dropped, outdated
def counts(box, tmp_path):
    samples.flush(box, tmp_path / "counts-report", NOW)
    out: dict[str, int] = {}
    for line in (tmp_path / "counts-report").read_text().splitlines():
        for k, v in json.loads(line).items():
            if k in samples.COUNTS:
                out[k] = out.get(k, 0) + v
    return out


@pytest.mark.parametrize("way", ["agreed", "labelled", "dropped"])
def test_a_settled_item_is_not_sampled_again(tmp_path, box, way):
    put(box, ITEM)
    run(box, teacher(DUP if way == "agreed" else "unrelated"))
    if way == "labelled":
        samples.label(box, REG, samples.held(box)[0][0]["id"], DUP, NOW, by="Sam")
    if way == "dropped":
        samples.drop(box, samples.held(box)[0][0]["id"])
    assert not samples.record(box, LIVE, ITEM, STATE, DUP, 0.9, NOW)
    assert files(box, "s-") == files(box, "q-") == []
    settled = (box / "settled.json").read_text()
    assert ITEM not in settled and MARKER not in settled
    newer = replace(LIVE, version=2)
    assert samples.record(box, newer, ITEM, STATE, DUP, 0.9, NOW)


def test_the_settled_ids_are_bounded(box, monkeypatch):
    monkeypatch.setattr(samples, "MAX_SETTLED", 2)
    for n in range(3):
        put(box, f"i{n}")
        run(box, teacher(DUP))
    assert len(json.loads((box / "settled.json").read_text())) == 2
    put(box, "i0")  # forgotten, so sampled again


def test_a_candidate_is_replaced_only_when_asked_and_it_says_what(box, capsys, monkeypatch):
    monkeypatch.setattr(samples, "MAX_SETTLED", 1)
    key = queued(box)
    target = samples.label(box, REG, key, DUP, NOW, by="Sam").target
    queued(box, "other")  # pushes the first id out, so the item can come again
    put(box, "x")
    run(box, teacher(DUP))
    assert queued_again(box) == key
    before = (box / target).read_bytes()
    out = _cli(box, "queue", "label", key, "unrelated", "--by", "Kim", code=100, capsys=capsys)
    assert f"already has this item: {DUP} by Sam" in out and MARKER not in out
    assert (box / target).read_bytes() == before
    args = ["queue", "label", key, "unrelated", "--by", "Kim", "--replace"]
    assert f"replaced: {DUP} by Sam" in _cli(box, *args, capsys=capsys)
    [row] = [r for r in load_items(box / target) if r["id"] == key]
    assert (row["gold"], row["checked_by"]) == ("unrelated", "Kim")


def queued_again(box):
    put(box, ITEM)
    run(box, teacher())
    return next(d["id"] for d in samples.held(box)[0] if d["item"] == ITEM)


@pytest.mark.parametrize("broken", [False, True])
def test_a_queued_entry_can_be_dropped_whatever_its_question(tmp_path, box, capsys, broken):
    key = queued(box)
    if broken:
        (box / f"q-{key}.json").write_text("{")
    (tmp_path / "empty").mkdir()
    out = _cli(box, "queue", "drop", key, "--dir", str(tmp_path / "empty"), capsys=capsys)
    assert "dropped" in out and files(box, "q-") == [] and files(box, "candidates.") == []
    assert counts(box, tmp_path).get("dropped", 0) == (0 if broken else 1)
    assert "no such entry" in _cli(box, "queue", "drop", key, code=100, capsys=capsys)


def test_an_entry_of_an_older_wording_says_so(box, capsys):
    key = queued(box)
    said = "judged under an older version or wording (v1)"
    assert said not in _cli(box, "queue", "show", key, capsys=capsys)
    doc = json.loads((box / f"q-{key}.json").read_text())
    (box / f"q-{key}.json").write_text(json.dumps({**doc, "wording": "sha256:old"}))
    assert said in _cli(box, "queue", "show", key, capsys=capsys)
    assert said in _cli(box, "queue", "label", key, DUP, "--by", "Sam", capsys=capsys)


def test_a_label_needs_a_name(box):
    key = queued(box)
    with pytest.raises(samples.SampleError, match="who labels"):
        samples.label(box, REG, key, DUP, NOW, by="  ")


def _directory(path):
    path.mkdir()


def _garbage(path):
    path.write_text("{")


@pytest.mark.parametrize("name", ["counts.json", "settled.json"])
@pytest.mark.parametrize("spoil", [_directory, _garbage])
def test_an_unreadable_book_is_set_aside_and_said_once(tmp_path, box, capsys, name, spoil):
    put(box, "a")
    put(box, "b", {"body": "b"})
    with contextlib.suppress(FileNotFoundError):
        (box / name).unlink()
    spoil(box / name)
    capsys.readouterr()
    done = run(box, teacher(DUP))
    assert (done.asked, done.agreed) == (2, 2) and files(box, "s-") == []
    assert capsys.readouterr().err.count("could not be read") == 1
    assert len(files(box, name + ".unreadable-")) == 1


def test_a_written_sample_is_not_reported_as_not_written(tmp_path, box, capsys):
    (box / "counts.json").mkdir()
    assert ask(tmp_path, box).result == "answered" and len(files(box, "s-")) == 1
    err = capsys.readouterr().err
    assert "not written" not in err and "set aside" not in err and "is now" in err
    assert 'result="sampled"} 1' in (tmp_path / "d.prom").read_text()


def test_books_that_cannot_be_written_stop_nothing(tmp_path, box, capsys, monkeypatch):
    real = samples._write

    def refuse(dfd, name, data):
        if name == "counts.json":
            raise OSError(28, "No space left on device")
        real(dfd, name, data)

    monkeypatch.setattr(samples, "_write", refuse)
    assert ask(tmp_path, box).result == "answered" and len(files(box, "s-")) == 1
    err = capsys.readouterr().err
    assert "could not be written" in err and "audit sample was not written" not in err


@pytest.mark.parametrize("then", ["run", "label", "drop"])
def test_a_stop_between_queue_and_delete_is_counted_when_tidied(tmp_path, box, then):
    put(box, "a")
    [name] = files(box, "s-")
    saved = (box / name).read_bytes()
    run(box, teacher())
    (box / name).write_bytes(saved)
    (box / "counts.json").unlink()  # it stopped before it counted
    key = name[2:-5]
    if then == "run":
        run(box, teacher())
    elif then == "label":
        samples.label(box, REG, key, DUP, NOW, by="Sam")
    else:
        samples.drop(box, key)
    got = counts(box, tmp_path)
    assert (got["asked"], got["disagreed"]) == (1, 1) and files(box, "s-") == []
