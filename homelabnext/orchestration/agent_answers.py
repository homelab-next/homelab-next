# SPDX-License-Identifier: Apache-2.0
"""``hnx orchestration agent-answers``: what agents found in the runs a person sent them on.

The status hub sends an agent to an item (docs/status.md, "Send an agent") and knows the run's id
from then on. The agent writes what it found as a note into its own findings folder, and nothing in
that note says which run wrote it. This makes the one file that the hub shows an answer from
(``homelabnext.agent_answers/1``, ``schemas/status/agent_answers.schema.json``), in two steps that a
site runs as two users, because each needs a right the other must not have::

    hnx orchestration agent-answers runs --db FILE --agent KEY [--agent KEY] --out FILE [--days N]
    hnx orchestration agent-answers record --runs FILE --findings [AGENT=]DIR [...] --out FILE

``runs`` reads the controller's ``jobs`` table: when each run of the agents it is given started and
ended, and the ids of those that the hub asked for. No task, no answer, no other agent, and no id
of a run that somebody else asked for. ``record`` reads that and those agents' findings folders, and
nothing else: a site gives its user those folders alone.

With one agent the files have the form of one agent. With several, each agent's runs are held apart
and judged by themselves, and every answer of the record names its agent.

**Which run wrote a note is never the agent's word.** The controller knows when a run started and
ended, and the file system when the note was written. A note belongs to a run when it was written
while that run was at work and no other run of the agent was. Written while two were at work, it
belongs to nobody: ``unclear``, and its text stays where it is. The server that writes the notes puts
its own time into each; a note whose file has another one (a copy put back later) is not shown.

The text is an agent's: it is screened as the hub screens what agents send (credentials and
personal data), addresses are left out, and it is cut at a fixed length. Whoever shows it escapes it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from homelabnext._sqlite import DatabaseError, transaction
from homelabnext._yaml import safe_load
from homelabnext.agent.screen import screen_text
from homelabnext.state import atomic_write_text
from homelabnext.status.dispatch import SENT_KEY

__all__ = ["RUNS_SCHEMA", "SCHEMA", "main", "read_runs", "record", "runs_of"]

SCHEMA = "homelabnext.agent_answers/1"
RUNS_SCHEMA = "homelabnext.agent_answers.runs/1"
DAYS = 14
RUNS_MAX = 5000
#: the newest runs the hub asked for that the record holds, of all its agents together
ANSWERS_MAX = 40
NOTE_BYTES_MAX = 512 * 1024
RUNS_BYTES_MAX = 4 << 20
TITLE_MAX, TEXT_MAX = 300, 12_000

_AGENT = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RUN = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_TIME = re.compile(
    r"([12][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z"
)
_MAC = re.compile(
    r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2}){4}(?![0-9A-Fa-f:-])"
)
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} ([01][0-9]|2[0-3])[0-5][0-9]Z")
#: how long after the server's own time (whole minutes) the file may have been written
STAMP_S = 180
_SCREENED = re.compile(r"\[REDACTED:([a-z-]+):[0-9]+\]")

#: a start and an end in nanoseconds; no start: it never ran, no end: it is still at work
Turn = tuple[int | None, int | None]


def _ns(value: Any) -> int | None:
    """A time of the controller (UTC, up to nanoseconds) in nanoseconds; None for no time."""
    if value is None or value == "":
        return None
    found = _TIME.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        raise ValueError("a time in another form")
    whole = datetime.fromisoformat(found[1] + "+00:00")
    return int(whole.timestamp()) * 10**9 + int((found[2] or "").ljust(9, "0"))


def _iso(ns: int) -> str:
    return datetime.fromtimestamp(ns // 10**9, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- the controller's side: ids and times ----------------------------------------------------------
def read_runs(db: str | Path, agent: str, since: str) -> list[dict[str, Any]]:
    """The runs of ``agent`` that have not ended, or ended at or after ``since``, newest first.
    Read-only, beside the controller that has the database open; while it does not, this refuses.
    A run in the shadow lane is left out: it writes into another folder."""
    columns = ("run_id", "seq", "retry_of_run_id", "idempotency_key", "started_at", "finished_at")
    with transaction(db, read_only=True, beside_writer=True) as con:
        # a byte that is not UTF-8 spoils its own word only; else SQLite stops the whole read
        con.text_factory = lambda raw: raw.decode("utf-8", "replace")
        got = con.execute(
            f"SELECT {', '.join(columns)} FROM jobs WHERE agent_key = ? AND shadow = 0"
            " AND (finished_at IS NULL OR finished_at = '' OR finished_at >= ?)"
            " ORDER BY seq DESC LIMIT ?",
            (agent, since, RUNS_MAX + 1),
        ).fetchall()
    if len(got) > RUNS_MAX:
        raise ValueError(f"more than {RUNS_MAX} runs in the window")
    return [dict(zip(columns, row, strict=True)) for row in got]


def runs_of(
    rows: Iterable[Mapping[str, Any]], since: str, *, numbered: bool = False
) -> dict[str, list[Any]]:
    """One agent's part of the runs document. A run the hub asked for has its id and its turns (the
    run itself, then the controller's own retries of it); any other is only a time at which the agent
    was at work. ``numbered``: with the controller's number of each asked run, by which the runs of
    several agents are put in one order.

    A run that started before ``since`` is named no more: ``rows`` ends there, so a run that was at
    work beside it may be missing, and its note would look sure when it is not."""
    rows = list(rows)
    retry = {r["retry_of_run_id"]: r for r in rows if r["retry_of_run_id"]}
    asked, taken = [], set()
    for row in rows:
        if not SENT_KEY.fullmatch(row["idempotency_key"] or ""):
            continue
        if (row["started_at"] or since) < since:
            continue
        turns, at = [], row
        while at is not None and at["run_id"] not in taken:
            taken.add(at["run_id"])
            turns.append([at["started_at"] or None, at["finished_at"] or None])
            at = retry.get(at["run_id"])
        if turns:
            number = {"seq": row["seq"]} if numbered else {}
            asked.append({"run_id": row["run_id"], **number, "turns": turns})
    others = [
        [r["started_at"], r["finished_at"] or None]
        for r in rows
        if r["run_id"] not in taken and r["started_at"]
    ]
    return {"asked": asked, "others": others}


# --- the findings' side: what the agent wrote ------------------------------------------------------
class _Note(NamedTuple):
    name: str
    at: int


def _turn(raw: Any) -> Turn:
    if not isinstance(raw, list) or len(raw) != 2:
        raise ValueError("a run is a start and an end")
    return _ns(raw[0]), _ns(raw[1])


def _at_work(turns: Iterable[Turn], at: int) -> bool:
    """Whether one of ``turns`` was at work at ``at``. One that never started was not; one without
    an end still is."""
    return any(
        start is not None and start <= at and (end is None or at <= end) for start, end in turns
    )


def _notes(folder: int) -> list[_Note]:
    """The notes of the folder and when each was written, the newest first. A finding is never
    written over. A verdict is, in a lane that files verdicts: the second on one proposal takes the
    place of the first and has its own time, so it belongs to the later run, and the earlier run has
    no note any more."""
    out = []
    for name in os.listdir(folder):
        if not name.endswith(".md") or name.startswith("."):
            continue
        try:
            info = os.stat(name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            out.append(_Note(name, info.st_mtime_ns))
    return sorted(out, key=lambda n: (n.at, n.name), reverse=True)


def _clean(text: str) -> str:
    """Without credentials, personal data and addresses, each with a word in its place."""
    screened = _MAC.sub("[address]", screen_text(text))
    return _SCREENED.sub(lambda m: "[address]" if m[1] == "ip" else "[left out]", screened)


def _cut(text: str, most: int) -> tuple[str, bool]:
    return (text, False) if len(text) <= most else (text[: most - 1].rstrip() + "\u2026", True)


def _written_then(front: Mapping[str, Any], at: int) -> bool:
    """Whether the server's own time in a note is that of its file."""
    stamp = f"{front.get('date')} {front.get('time')}"
    if not _STAMP.fullmatch(stamp):
        return False
    then = datetime.strptime(stamp, "%Y-%m-%d %H%MZ").replace(tzinfo=UTC).timestamp()
    return 0 <= at / 10**9 - then < STAMP_S


def _read(folder: int, note: _Note, agent: str) -> dict[str, Any]:
    """The title and the text of a note; ValueError when it is not a note of this agent, or not of
    the time its file says."""
    fd = os.open(
        note.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder
    )
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fd)
        # a second name of the file may stand in another agent's folder: O_NOFOLLOW lets it through
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("not a plain file with one name")
        if info.st_mtime_ns != note.at:
            raise ValueError("written anew since the folder was listed")
        raw = fh.read(NOTE_BYTES_MAX + 1)
    if len(raw) > NOTE_BYTES_MAX:
        raise ValueError("a note over the limit")
    head, rule, body = raw.decode("utf-8").removeprefix("---\n").partition("\n---\n")
    front = safe_load(head) if rule else None
    if not isinstance(front, Mapping) or front.get("agent") != agent:
        raise ValueError("no note of this agent")
    if not _written_then(front, note.at):
        raise ValueError("a note of another time than its file")
    title = front.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("a note without a title")
    # screened before it is cut: a cut through a credential would hide it from the screen
    title, short = _cut(" ".join(_clean(title).split()), TITLE_MAX)
    text, long = _cut(_clean(body).strip(), TEXT_MAX)
    return {"title": title, "text": text, "cut": short or long}


class _Runs(NamedTuple):
    """One agent's runs: the asked ones, the times of the others, and the asked ones' numbers."""

    asked: dict[str, list[Turn]]
    others: list[Turn]
    seq: dict[str, int]


def _agents_runs(part: Any, numbered: bool) -> _Runs:
    asked = part.get("asked") if isinstance(part, Mapping) else None
    others = part.get("others") if isinstance(part, Mapping) else None
    if not isinstance(asked, list) or not isinstance(others, list):
        raise ValueError(f"not a {RUNS_SCHEMA} document")
    turns, numbers = {}, {}
    for run in asked:
        run_id = run.get("run_id") if isinstance(run, Mapping) else None
        if not isinstance(run_id, str) or not _RUN.fullmatch(run_id) or not run.get("turns"):
            raise ValueError("a run without an id or a turn")
        turns[run_id] = [_turn(t) for t in run["turns"]]
        if numbered:
            if type(run.get("seq")) is not int:
                raise ValueError("a run without its number")
            numbers[run_id] = run["seq"]
    return _Runs(turns, [_turn(t) for t in others], numbers)


def _parsed(runs: Mapping[str, Any]) -> tuple[int, bool, dict[str, _Runs]]:
    """``(when the runs were read, whether the document is of several agents, each one's runs)``."""
    several = "agents" in runs
    parts = runs.get("agents") if several else {runs.get("agent"): runs}
    if (
        runs.get("schema") != RUNS_SCHEMA
        or not isinstance(parts, Mapping)
        or not parts
        or not all(isinstance(k, str) and _AGENT.fullmatch(k) for k in parts)
    ):
        raise ValueError(f"not a {RUNS_SCHEMA} document")
    if (read_at := _ns(runs.get("read_at"))) is None:
        raise ValueError("the runs do not say when they were read")
    by_agent = {agent: _agents_runs(part, several) for agent, part in parts.items()}
    ids = list(chain.from_iterable(r.asked for r in by_agent.values()))
    if len(set(ids)) < len(ids):
        raise ValueError("one run of two agents")
    return read_at, several, by_agent


def _folders(findings: Sequence[str], agents: Sequence[str]) -> dict[str, str]:
    """Each agent's folder from the ``--findings`` of the command: ``AGENT=DIR``, or one plain
    ``DIR`` for runs of one agent. ValueError names what is missing or too much."""
    named = [
        (a, d) for a, eq, d in (f.partition("=") for f in findings) if eq and _AGENT.fullmatch(a)
    ]
    if not named and len(findings) == 1:
        if len(agents) == 1:
            return {agents[0]: findings[0]}
        raise ValueError(f"the runs are of {', '.join(agents)}: give --findings AGENT=DIR for each")
    if len(named) < len(findings):
        raise ValueError("with more than one --findings each is AGENT=DIR")
    folders = dict(named)
    if len(folders) < len(named):
        raise ValueError("two folders for one agent")
    if gone := [a for a in agents if not folders.get(a)]:
        raise ValueError(f"no findings folder for {', '.join(gone)}")
    if extra := [a for a in folders if a not in agents]:
        raise ValueError(f"the runs do not have {', '.join(extra)}, which has a findings folder")
    return folders


def _answer(
    folder: int, notes: list[_Note], agent: str, runs: _Runs, run_id: str, problems: list[str]
) -> dict[str, Any]:
    """What is said of one run of ``agent`` that has ended. Only runs of the same agent can make it
    unclear whose a note is."""
    rest = runs.others + [t for i, theirs in runs.asked.items() if i != run_id for t in theirs]
    mine = [n for n in notes if _at_work(runs.asked[run_id], n.at)]
    sure = [n for n in mine if not _at_work(rest, n.at)]
    # the last word counts: an earlier note is not shown as if nothing had followed it
    if not sure or sure[0] != mine[0]:
        return {"state": "unclear" if mine else "none"}
    answer: dict[str, Any] = {"written_at": _iso(sure[0].at)}
    try:
        return answer | {"state": "here", **_read(folder, sure[0], agent)}
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
        problems.append(type(exc).__name__)
        return answer | {"state": "unreadable"}


def record(
    runs: Mapping[str, Any], findings: Sequence[str]
) -> tuple[dict[str, Any], list[str], dict[str, str]]:
    """The record; the kind of each error that kept a note from being read (never its text); and, of
    several agents, those whose folder cannot be read, each with its error's kind. ``findings`` as
    :func:`_folders` takes them. ValueError for runs or folders in another form; OSError when the one
    folder of one agent cannot be read."""
    read_at, several, by_agent = _parsed(runs)
    folders = _folders(findings, list(by_agent))
    asked = [(agent, run_id) for agent, theirs in by_agent.items() for run_id in theirs.asked]
    if several:  # newest first across the agents, by the controller's own numbers
        asked.sort(key=lambda x: by_agent[x[0]].seq[x[1]], reverse=True)
    problems: list[str] = []
    lost: dict[str, str] = {}
    opened: dict[str, tuple[int, list[_Note]]] = {}
    answers: list[dict[str, Any]] = []
    try:
        for agent, path in folders.items():
            try:
                folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                opened[agent] = (folder, [])
                opened[agent] = (folder, _notes(folder))
            except OSError as exc:
                if not several:
                    raise
                # the other agents' answers are not held back for this one
                lost[agent] = type(exc).__name__
        for agent, run_id in asked[:ANSWERS_MAX]:
            answer: dict[str, Any] = {"run_id": run_id} | ({"agent": agent} if several else {})
            answers.append(answer)
            if any(end is None for _start, end in by_agent[agent].asked[run_id]):
                answer["state"] = "working"
            elif agent in lost:
                answer["state"] = "unreadable"  # without written_at: no note was seen
            else:
                answer |= _answer(*opened[agent], agent, by_agent[agent], run_id, problems)
    finally:
        for folder, _notes_of in opened.values():
            os.close(folder)
    of = {"agents": list(by_agent)} if several else {"agent": next(iter(by_agent))}
    return {"schema": SCHEMA, **of, "read_at": _iso(read_at), "answers": answers}, problems, lost


# --- the command -----------------------------------------------------------------------------------
def _runs(a: argparse.Namespace, clock: Callable[[], float]) -> str:
    now = datetime.fromtimestamp(clock(), UTC)
    since = (now - timedelta(days=a.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # the time before the read: whatever ended by then is in it
    read_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    agents = list(dict.fromkeys(a.agent))
    several = len(agents) > 1
    parts = {
        agent: runs_of(read_runs(a.db, agent, since), since, numbered=several) for agent in agents
    }
    doc: dict[str, Any] = {"schema": RUNS_SCHEMA}
    if several:
        doc |= {"read_at": read_at, "agents": parts}
    else:
        doc |= {"agent": agents[0], "read_at": read_at, **parts[agents[0]]}
    atomic_write_text(a.out, json.dumps(doc) + "\n", mode=0o640)
    asked = sum(len(p["asked"]) for p in parts.values())
    return f"{asked} asked for by the hub, {sum(len(p['others']) for p in parts.values())} other"


def _record(a: argparse.Namespace) -> tuple[str, dict[str, str]]:
    most = RUNS_BYTES_MAX * len(a.findings)  # one limit for each agent's part
    with open(a.runs, "rb") as fh:
        raw = fh.read(most + 1)
    if len(raw) > most:
        raise ValueError(f"the runs are larger than {most} bytes")
    runs = json.loads(raw)
    if not isinstance(runs, Mapping):
        raise ValueError("the runs are an object")
    doc, problems, lost = record(runs, a.findings)
    atomic_write_text(a.out, json.dumps(doc, ensure_ascii=False) + "\n", mode=0o640)
    states = [x["state"] for x in doc["answers"]]
    said = ", ".join(f"{states.count(s)} {s}" for s in sorted(set(states))) or "no run"
    return said + (f" (not read: {', '.join(problems)})" if problems else ""), lost


def _agent(value: str) -> str:
    if not _AGENT.fullmatch(value):
        raise argparse.ArgumentTypeError("the key of one agent")
    return value


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], float] = time.time) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx orchestration agent-answers", description=__doc__.split("\n")[0]
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("runs", help="when the runs of the agents were at work (ids and times only)")
    p.add_argument("--db", required=True, type=Path, help="the controller's database (SQLite)")
    p.add_argument(
        "--agent",
        required=True,
        type=_agent,
        action="append",
        help="the key of an agent; may be given several times",
    )
    p.add_argument(
        "--days", type=int, default=DAYS, help="how far back a run may have ended (%(default)s)"
    )
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("record", help="what the agents wrote in each run the hub asked for")
    p.add_argument("--runs", required=True, type=Path, help="the file that 'runs' wrote")
    p.add_argument(
        "--findings",
        required=True,
        action="append",
        metavar="[AGENT=]DIR",
        help="an agent's own findings folder; AGENT=DIR for each agent when the runs are of several",
    )
    p.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "runs" and not 1 <= a.days <= 366:
        ap.error("--days is 1 to 366")
    try:
        said, lost = (_runs(a, clock), {}) if a.cmd == "runs" else _record(a)
    except (OSError, ValueError, RecursionError, DatabaseError) as exc:
        # the old file stays, and its own time says how old it is
        print(
            f"hnx orchestration agent-answers {a.cmd}: not written: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    print(f"agent answers {a.cmd}: {said}")
    for agent, kind in lost.items():
        print(
            f"hnx orchestration agent-answers {a.cmd}: written, but the findings folder of {agent}"
            f" cannot be read: {kind}",
            file=sys.stderr,
        )
    return 1 if lost else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
