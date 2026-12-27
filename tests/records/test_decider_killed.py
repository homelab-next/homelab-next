# SPDX-License-Identifier: Apache-2.0
"""The decider killed at each of its lines, then the broker's recovery (ADR-0044 step 4)."""

from __future__ import annotations

import os
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from homelabnext.records import decider as _decider
from homelabnext.records.decider import Decider, recover_claims
from homelabnext.records.state import fold, read_tree

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
FIRST = "2026-01-15-triage-first.md"
SECOND = "2026-01-15-triage-second.md"
DONE = "2026-01-15-triage-done.md"
pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="kills a forked child")


def proposal(path: Path) -> None:
    path.write_text(
        "---\ntype: proposal\nrequesting_agent: profile:triage\ncreated: 2026-01-15T09:00:00Z\n"
        "title: T\nrisk: low\nrollback: none\n---\n"
    )


def tree(tmp_path: Path, *, completing: bool) -> Path:
    root = tmp_path / "records"
    _decider.init_tree(root)
    for name in (FIRST, SECOND):
        proposal(root / "inbox" / name)
    if completing:
        d = Decider(root, decided_by="sso:one", clock=lambda: NOW)
        d.approve(FIRST)
        d.approve(SECOND)
        (root / "inbox" / DONE).write_text(
            "---\ntype: completion-request\nrequesting_agent: profile:triage\n"
            "created: 2026-01-15T09:00:00Z\ntitle: Done\n"
            f"related: [decided/approved/{FIRST}, decided/approved/{SECOND}]\n---\n"
        )
    return root


def killed_at(line: int, work) -> bool:
    """Run ``work`` in a child that dies before the ``line``-th line it runs in the decider."""
    pid = os.fork()
    if not pid:
        seen = [0]

        def trace(frame, event, arg):
            if frame.f_code.co_filename != _decider.__file__:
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


def sound(root: Path) -> None:
    """No decided note without the record of who decided, none with two names."""
    for lane in ("approved", "denied", "completed"):
        for note in (root / "decided" / lane).glob("*.md"):
            assert (note.parent / f"{note.name}.decision.json").is_file(), note
    for note in root.rglob("*.md"):
        assert note.stat().st_nlink == 1, note


def sweep(tmp_path, *, completing, move, finished) -> int:
    for line in range(1, 2000):
        root = tree(tmp_path / str(line), completing=completing)
        d = Decider(root, decided_by="sso:one", clock=lambda: NOW)
        if not killed_at(line, lambda d=d: move(d)):
            return line
        for lane in ("approved", "denied", "completed"):
            for note in (root / "decided" / lane).glob("*.md"):
                assert (note.parent / f"{note.name}.decision.json").is_file(), (line, note)
        recover_claims(root)
        sound(root)
        folded = fold(read_tree(root), now=NOW)
        assert not folded.blockers, (line, folded.blockers)
        assert not list(root.rglob("*.tmp")), line
        if not finished(root):  # undecided: the same decision can be made again
            move(Decider(root, decided_by="sso:two", clock=lambda: NOW))
        assert finished(root), line
        sound(root)
    raise AssertionError("the move never ran to its end")


def test_an_approval_killed_at_any_line_is_finished_or_undone(tmp_path):
    lines = sweep(
        tmp_path,
        completing=False,
        move=lambda d: d.approve(FIRST),
        finished=lambda root: (root / "decided/approved" / FIRST).is_file(),
    )
    assert lines > 30


def test_a_completion_killed_at_any_line_can_be_completed(tmp_path):
    done = {FIRST, SECOND, DONE}
    lines = sweep(
        tmp_path,
        completing=True,
        move=lambda d: d.complete(DONE),
        finished=lambda root: {p.name for p in (root / "decided/completed").glob("*.md")} == done,
    )
    assert lines > 60


def test_recovery_names_a_completion_that_did_not_finish(tmp_path):
    root = tree(tmp_path, completing=True)
    d = Decider(root, decided_by="sso:one", clock=lambda: NOW)
    d._move(d._load("decided/approved", FIRST), "decided/completed", "completed", None, via=DONE)
    assert recover_claims(root) == [f"{DONE}: a completion did not finish; complete it again"]


@pytest.mark.parametrize("pid", ["²", "9" * 20, "", "-1", "x"])
def test_an_odd_pid_is_a_stale_lock_by_its_age_and_never_an_error(tmp_path, pid):
    root = tree(tmp_path, completing=False)
    claims = root / "decided/.claims"
    claims.mkdir(parents=True)
    lock = claims / f"{FIRST}.lock"
    lock.write_text(f"pid={pid} host={socket.gethostname()} from=inbox\n", encoding="utf-8")
    recover_claims(root)
    assert lock.exists(), "a young one may be in use"
    os.utime(lock, (0, 0))
    recover_claims(root)
    assert not lock.exists()


def test_a_stranger_with_the_owners_pid_is_not_the_owner(tmp_path):
    root = tree(tmp_path, completing=False)
    claims = root / "decided/.claims"
    claims.mkdir(parents=True)
    lock = claims / f"{FIRST}.lock"
    host, parent = socket.gethostname(), os.getppid()
    lock.write_text(f"pid={parent} host={host} start={_decider._started(parent)} from=inbox\n")
    recover_claims(root)
    assert lock.exists()
    lock.write_text(f"pid={parent} host={host} start=1 from=inbox\n")
    recover_claims(root)
    assert not lock.exists()
    assert f"start={_decider._started(os.getpid())} " in _decider._lock_record("inbox")


def test_the_lock_is_never_seen_empty(tmp_path, monkeypatch):
    """A recovery that runs while a command-line decision is being made leaves it alone."""
    root = tree(tmp_path, completing=False)
    seen = []
    link = os.link

    def watching(src, dst, **kw):
        link(src, dst, **kw)
        if str(dst).endswith(".lock"):
            seen.append((root / "decided/.claims" / dst).read_text())

    monkeypatch.setattr(os, "link", watching)
    Decider(root, decided_by="sso:one", clock=lambda: NOW).approve(FIRST)
    assert seen and seen[0].startswith("pid=")
