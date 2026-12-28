# SPDX-License-Identifier: Apache-2.0
"""Which memory passes the platform starts, and the page for a stuck one (ADR-0050 step 6c)."""

import http.client
import io
import json
import os
import urllib.error
from datetime import timedelta

import pytest
from agent_support import library, spec, verified
from test_agent_memory_pass import NOW, ROLES, add
from test_agent_run_pack import MARK, PassSite

from homelabnext.agent import (
    compile_profile,
    consolidate,
    consolidate_due,
    memory_index,
    run_report,
)
from homelabnext.agent.consolidation import Stuck
from homelabnext.notify import FakeSender, Notifier


@pytest.fixture(autouse=True)
def _trusted_from_the_test_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(memory_index, "_TRUST_ABOVE", tmp_path.parent)
    # the tests' own user stands for root: the sources file is root's alone
    monkeypatch.setattr(memory_index, "_ROOT_OWNERS", frozenset({0, os.geteuid()}))


def stamp(at):
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


class Controller:
    """The job API as the timer's token sees it: passes only."""

    def __init__(self):
        self.jobs, self.submitted, self.refuse = [], [], None
        self.replay = None  # the run id a submit is answered with, as a repeat of its key

    def add(self, run_id, state, *, age=timedelta(0), **more):
        job = {"run_id": run_id, "agent_key": "reader", "purpose": "consolidate", "state": state,
               "created_at": stamp(NOW - age), **more}  # fmt: skip
        if state not in ("queued", "running", "awaiting_inference"):
            job["finished_at"] = stamp(NOW - age)
        self.jobs.insert(0, job)

    def __call__(self, req, timeout):
        path = req.full_url.split("example.com", 1)[1]
        if req.data is not None:
            if self.refuse:
                body = io.BytesIO(json.dumps({"reason": self.refuse}).encode())
                raise urllib.error.HTTPError(req.full_url, 422, "no", {}, body)
            if self.replay:
                body = io.BytesIO(json.dumps({"run_id": self.replay}).encode())
                body.status = 200
                return body
            self.submitted.append(json.loads(req.data))
            doc = {"run_id": f"new-{len(self.submitted)}"}
        elif path.startswith("/jobs?"):
            doc = {"jobs": self.jobs}
        else:
            doc = next(j for j in self.jobs if path == f"/jobs/{j['run_id']}")
        return io.BytesIO(json.dumps(doc).encode())


class Timer(PassSite):
    def __init__(self, tmp):
        super().__init__(tmp)
        self.owner = self.world.profile["id"]
        self.api, self.sender, self.kept = Controller(), FakeSender(), {}
        self.opener = None
        token = tmp / "token"
        token.write_text("t" * 40)
        token.chmod(0o600)
        self.config = tmp / "consolidate.yml"
        self.config.write_text(json.dumps({
            "controller_url": "https://controller.example.com", "token_file": str(token),
            "notify_state": str(tmp / "notify.json"), "notify": {"topic": "lab-topic"},
        }))  # fmt: skip

    def notifier(self):
        kept = self.kept

        class Store:
            def get(self, key, default=None):
                return kept.get(key, default)

            def put(self, key, value):
                kept[key] = value

        return Notifier(self.sender, Store())

    def go(self, *, due=True, at=NOW):
        return consolidate_due.run(
            self.args["profiles"],
            due=due,
            config=str(self.config),
            sources=str(self.sources),
            policy=self.args["policy"],
            lock=self.args["lock"],
            state=self.args["state"],
            deny=self.args["deny"],
            now=lambda: at,
            opener=self.opener or self.api,
            notifier=self.notifier(),
        )

    def stuck(self):
        return self.world.store.pass_stuck(self.world.profile)

    def titles(self):
        return [m.title for m in self.sender.sent]


@pytest.fixture
def timer(tmp_path):
    return Timer(tmp_path)


def line(capsys, timer):
    out = capsys.readouterr().out.strip()
    assert out.startswith(f"{timer.owner}: ")
    return out.split(": ", 1)[1]


def test_a_pass_is_submitted_when_due_and_not_before(timer, capsys):
    assert timer.go() == 0
    assert line(capsys, timer) == "submitted new-1"  # the first one
    assert timer.api.submitted == [
        {"agent_key": "reader", "purpose": "consolidate",
         "idempotency_key": "consolidate:reader:first"}
    ]  # fmt: skip
    every = timedelta(hours=24)
    assert timer.world.profile["memory_consolidation"]["every"] == "24h"
    timer.api.add("p1", "done", age=every - timedelta(minutes=1))
    assert timer.go() == 0
    assert line(capsys, timer).startswith("not due (next after 2026-01-15T12:01Z)")
    assert timer.go(at=NOW + timedelta(minutes=1)) == 0
    assert line(capsys, timer) == "submitted new-2"
    assert timer.api.submitted[-1]["idempotency_key"] == "consolidate:reader:p1"


@pytest.mark.parametrize("state", ["queued", "running", "awaiting_inference"])
def test_no_second_pass_while_one_is_queued_or_running(timer, capsys, state):
    timer.api.add("old", "done", age=timedelta(days=9))
    timer.api.add("p1", state, age=timedelta(hours=2))
    for due in (True, False):  # the operator's form too
        assert timer.go(due=due) == 0
        assert line(capsys, timer) == "waiting (a pass is queued or running)"
    assert timer.api.submitted == []


def test_a_pass_queued_longer_than_its_every_says_since_when_and_pages_nothing(timer, capsys):
    timer.api.add("p1", "queued", age=timedelta(hours=25))
    assert timer.go() == 0
    assert line(capsys, timer) == "waiting since 2026-01-14T11:00Z"
    assert timer.sender.sent == []


def test_a_named_profile_without_due_is_submitted_due_or_not(timer, capsys):
    timer.api.add("p1", "done")
    assert timer.go(due=False) == 0
    assert line(capsys, timer) == "submitted new-1"


def test_off_without_memory_consolidation_or_a_place_in_the_sources_file(
    timer, capsys, monkeypatch
):
    timer.sources.write_text(json.dumps({timer.owner: None}))  # null is in the file
    assert timer.go() == 0
    assert line(capsys, timer).startswith("submitted")
    timer.sources.write_text(json.dumps({"profile:other": "spool:/x"}))
    assert timer.go() == 0
    assert line(capsys, timer) == "off (not in the sources file)"
    s = spec()
    plain = verified(compile_profile(s, library(), roles=ROLES))
    monkeypatch.setattr(consolidate_due, "load_verified_profile", lambda *a: plain)
    assert timer.go() == 0
    assert capsys.readouterr().out == f"{plain['id']}: off (no memory_consolidation)\n"
    assert len(timer.api.submitted) == 1


def test_a_refused_submit_is_off_without_a_pack_and_an_error_otherwise(timer, capsys):
    timer.api.refuse = "pack_off"
    assert timer.go() == 0
    assert line(capsys, timer) == "off (the controller builds no pack for it)"
    timer.api.refuse = "stopped"
    assert timer.go() == 100
    assert "the controller answered 422 stopped" in capsys.readouterr().err


def fail_without_a_pack(timer, n):
    timer.api.add(f"f{n}", "failed")
    assert timer.go() == 0


def test_the_third_pass_without_a_pack_pages_once_and_names_the_profile_alone(timer):
    for n in (1, 2):
        fail_without_a_pack(timer, n)
        timer.go()  # the same run counts once
    assert timer.sender.sent == [] and timer.stuck() == Stuck(None, 2)
    for n in (3, 4):
        fail_without_a_pack(timer, n)
    assert timer.titles() == ["Agent memory consolidation stuck"]
    [page] = timer.sender.sent
    assert page.body.startswith(f"{timer.owner}: ") and "analyst" not in page.body


def test_a_pass_with_a_pack_is_left_to_the_report_helper(timer):
    timer.api.add("f1", "failed", pack_id="sha256:" + "0" * 64)
    assert timer.go() == 0
    assert timer.stuck() == Stuck()


def report(timer, run_id, *, state="done", answer=None):
    result = timer.pack(run_id=run_id)
    request = {"run_id": run_id, "state": state, "finished_at": stamp(NOW),
               "pack_id": result["pack_id"], "prompt_sha256": result["prompt_sha256"]}  # fmt: skip
    path = timer.world.tmp / "answer"
    block = f"<<<report {MARK}>>>\n{json.dumps(answer)}\n<<<end report {MARK}>>>\n"
    path.write_text(block if answer is not None else "I have no report.")
    keys = ("profiles", "policy", "lock", "state", "deny", "index_dir", "records")
    return run_report.report_run(
        request, now=lambda: NOW, answer=path, report_file=None,
        **{k: timer.args[k] for k in keys},
    )  # fmt: skip


def run_id(n):
    return f"{n:032x}"


def nothing_to_suggest(status="ok"):
    """The form the pass's task asks for when it has read its runs and has nothing to say."""
    return {"status": status, "summary": "read every run, nothing to suggest",
            "cites": [{"source": "run-0000", "ref": "run-0000"}]}  # fmt: skip


def test_the_task_of_a_pass_says_how_to_answer_with_nothing_to_suggest():
    assert "status ok" in consolidate.TASK and "cites" in consolidate.TASK
    assert '"source": "run-0000"' in consolidate.TASK


def test_an_ok_report_with_no_updates_moves_the_cursor(timer):
    timer.world.run(1)
    outcome = report(timer, run_id(1), answer=nothing_to_suggest())
    assert outcome["state"] == "applied", outcome
    assert timer.world.cursor() == "2026-01-15T10:01:00.500000Z"
    assert timer.stuck() == Stuck()


@pytest.mark.parametrize("status", ["partial", "deferred"])
def test_a_report_that_does_not_move_the_cursor_counts_and_recovers_nothing(timer, status):
    timer.world.run(1)
    for n in (1, 2, 3):
        report(timer, run_id(n))
    assert timer.go() == 0
    outcome = report(timer, run_id(4), answer=nothing_to_suggest(status))
    assert outcome["state"] == "applied", outcome  # taken, and nothing consolidated
    assert timer.stuck() == Stuck(None, 4)
    assert timer.go() == 0
    assert timer.titles() == ["Agent memory consolidation stuck"]


def test_a_pass_with_nothing_to_show_counts_neither_way(timer):
    for n in (1, 2):
        fail_without_a_pack(timer, n)
    for n in (3, 4, 5):
        timer.api.add(f"f{n}", "failed", pack_notice="deferred")
        assert timer.go() == 0
    assert timer.stuck() == Stuck(None, 2) and timer.sender.sent == []


@pytest.mark.parametrize("notice", ["unit-failed", "timeout", "profile", "deny-file",
                                    "over-bound", "mismatch", "grants", None])  # fmt: skip
def test_every_other_failure_without_a_pack_counts(timer, notice):
    timer.api.add("f1", "failed", **({"pack_notice": notice} if notice else {}))
    assert timer.go() == 0
    assert timer.stuck() == Stuck(None, 1)


def test_every_pass_since_the_last_look_is_counted(timer):
    timer.api.add("f1", "failed", age=timedelta(hours=3))
    assert timer.go() == 0
    timer.api.add("f2", "failed", age=timedelta(hours=2))
    timer.api.add("f3", "failed", age=timedelta(hours=1))
    assert timer.go() == 0 and timer.go() == 0
    assert timer.stuck() == Stuck(None, 3)
    assert timer.titles() == ["Agent memory consolidation stuck"]


def test_the_first_look_counts_the_newest_pass_alone_and_marks_it(timer):
    for n, state in enumerate(["failed", "done", "failed", "done", "failed"]):
        timer.api.add(f"h{n}", state, age=timedelta(days=9 - n))
    assert timer.go() == 0 and timer.go() == 0
    assert timer.stuck() == Stuck(None, 1) and timer.sender.sent == []
    assert timer.world.store.pass_marks(timer.world.profile)[0] == "h4"


def test_a_pass_whose_own_pack_is_deferred_is_counted_not_taken_for_idle(timer, monkeypatch):
    timer.world.run(1)
    real = consolidate.assemble_pack

    def deferred(*args, **kwargs):
        pack, digest = real(*args, **kwargs)
        return {**pack, "status": "deferred", "deferred_reasons": ["stable context"]}, digest

    monkeypatch.setattr(consolidate, "assemble_pack", deferred)
    result = timer.pack(run_id=run_id(1))
    assert (result["status"], result["failure"]) == ("failed", "over-bound")


def test_a_failure_older_than_an_applied_pass_is_not_counted_after_it(timer):
    timer.world.run(1)
    timer.api.add("f1", "failed", age=timedelta(hours=1))
    report(timer, run_id(1), answer=nothing_to_suggest())
    assert timer.go() == 0
    assert timer.stuck() == Stuck()


def test_a_replayed_submit_of_a_run_that_is_over_is_not_submitted(timer, capsys):
    timer.api.add("p0", "failed", age=timedelta(days=9))
    timer.api.replay = "p0"
    assert timer.go(due=False) == 100
    got = capsys.readouterr()
    assert "submitted" not in got.out and "a run that is over" in got.err
    timer.api.jobs[0]["state"] = "queued"
    timer.api.jobs.clear()
    timer.api.add("p1", "done", age=timedelta(days=9))
    timer.api.add("p2", "running")
    timer.api.replay = "p2"
    hidden = timer.api.jobs.pop(0)
    real = timer.api.__call__

    def answered_late(req, timeout):  # p2 is listed only after the submit
        if req.data is None and "/jobs/p2" in req.full_url:
            return io.BytesIO(json.dumps(hidden).encode())
        return real(req, timeout)

    timer.opener = answered_late
    assert timer.go(due=False) == 0
    assert line(capsys, timer) == "waiting (a pass is queued or running)"


def test_a_full_list_with_no_pass_in_it_is_an_error(timer, capsys):
    timer.api.jobs = [{"run_id": f"o{n}", "state": "done"} for n in range(500)]
    assert timer.go() == 100
    assert "none of them a memory pass" in capsys.readouterr().err
    assert timer.api.submitted == []


@pytest.mark.parametrize("fault", [KeyError("run_id"), http.client.IncompleteRead(b"")])
def test_a_fault_of_one_profile_does_not_end_the_others(timer, capsys, fault):
    calls = []

    def once(req, timeout):
        calls.append(req)
        if len(calls) == 1:
            raise fault
        return timer.api(req, timeout)

    timer.opener = once
    timer.args["profiles"] *= 2
    assert timer.go(due=False) == 100
    got = capsys.readouterr()
    assert got.err.strip().endswith(f"{timer.owner}: {type(fault).__name__}")
    assert got.out == f"{timer.owner}: submitted new-1\n"


def test_an_applied_pass_or_a_moved_cursor_recovers_once(timer):
    timer.world.run(1)
    for n in (1, 2, 3):
        assert report(timer, run_id(n))["state"] == "none"  # no report handed in
        assert timer.stuck() == Stuck(None, n)
    assert timer.go() == 0 and timer.go() == 0
    assert timer.titles() == ["Agent memory consolidation stuck"]
    good = nothing_to_suggest()
    outcome = report(timer, run_id(4), answer=good)
    assert outcome["state"] == "applied", outcome
    assert timer.stuck() == Stuck()
    assert timer.go() == 0 and timer.go() == 0
    assert timer.titles()[1:] == ["Agent memory consolidation passes apply again"]


def test_the_counter_of_a_window_the_cursor_has_left_is_nothing(timer):
    timer.world.run(1)
    for n in (1, 2, 3):
        report(timer, run_id(n))
    built = timer.world.build()
    timer.world.apply(built, add("k", "v"))  # an operator's own apply moves the cursor
    assert timer.world.cursor() is not None
    assert timer.stuck() == Stuck()


def test_a_report_helper_killed_after_the_count_does_not_count_twice(timer, monkeypatch):
    timer.world.run(1)
    real = run_report._create

    def killed(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(run_report, "_create", killed)
    with pytest.raises(KeyboardInterrupt):
        report(timer, run_id(1))
    assert timer.stuck() == Stuck(None, 1)
    monkeypatch.setattr(run_report, "_create", real)
    report(timer, run_id(1))
    assert timer.stuck() == Stuck(None, 1)


def test_a_cancelled_pass_counts_nothing_and_a_failed_one_counts(timer):
    timer.world.run(1)
    report(timer, run_id(1), state="cancelled")
    assert timer.stuck() == Stuck()
    report(timer, run_id(2), state="failed")
    assert timer.stuck() == Stuck(None, 1)
