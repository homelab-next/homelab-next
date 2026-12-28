# SPDX-License-Identifier: Apache-2.0
"""The one reader of the activity detail tier for a memory-consolidation pass (ADR-0050 decision
3).  It reads and writes nothing else.

A transcript is one finished run of the owner: its report, the pack it ran on and its activity
detail records.  It is read from three places:

* the controller's job rows (its SQLite database, read only), by the owner's agent key;
* a directory with ``<run_id>/pack.json`` and ``<run_id>/report.json``;
* the activity store (read only), joined on the job row's session id.

A session is bound when the first record stored of it came from the profile's own source.  In a
bound one, a record stored under another source is dropped and counted.  A run of any other
session, or of no session, is shown with no step records and is marked ``unbound``: no record of
it is read, and like any transcript without records it can never confirm.  The ``approval``
payload is dropped here, so nothing later can show it.

Every run that is not made a transcript is counted under one reason of :data:`REASONS`, except
that a run which is not ready yet (:data:`UNREADY`) and ended less than :data:`READY_WAIT` ago
ends the read: the cursor must not pass it.

Runs are ordered by the time they ended, then by run id, and each gets a time of its own (those
of one instant a microsecond apart), so the cursor, a time, can stand between any two.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from homelabnext._sqlite import ChangedWhileRead, DatabaseError, read_wal, transaction

from .. import tlp
from .deny import DenySet
from .digest import digest_of, sha256_text
from .errors import AgentError
from .pack import (
    MAX_RENDERED,
    PURPOSE_CONSOLIDATE,
    memory_refs,
    pack_pairs,
    rendered_names,
)

#: the job states that end a run
FINISHED = ("done", "failed", "cancelled", "budget_killed")
#: how often a read of the activity store starts over when the store changes under it
READ_TRIES = 3
#: the most finished runs of one agent read from the job rows after the cursor
MAX_ROWS = 100_000
#: the most bytes of one pack or report file
MAX_FILE = 4 * 1024 * 1024
#: why a finished run is not a transcript
REASONS = (
    "shadow",
    "session-shared",
    "no-pack",
    "no-outcome",
    "no-report",
    "other-profile",
    "own-pass",
    "report-mismatch",
    "session-not-bound",
    "denied",
    "over-ceiling",
    "too-many-sources",
)
#: the reasons that may pass: the run's files or records have not arrived (a run whose session
#: has no record yet is waited for, then shown ``unbound``)
UNREADY = ("no-pack", "no-outcome", "session-not-bound")
#: how long a run is waited for, and every run after it with it
READY_WAIT = timedelta(hours=24)
#: the same for a run whose report has no outcome yet (ADR-0068 decision 9, ``report_wait``)
REPORT_WAIT = timedelta(hours=1)
_STAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)")
_DETAIL = ("time", "prompt", "command", "tool_input", "tool_output", "error", "truncated")


@dataclass(frozen=True)
class Run:
    """A finished run's job row."""

    run_id: str
    session_id: str
    state: str
    shadow: bool
    finished_at: str  # a memory log stamp: fixed width, so it sorts as text
    shared: bool = False  # another job row names the same session


@dataclass(frozen=True)
class Transcript:
    """One run as a pass is given it.  ``content`` is canonical JSON."""

    uid: str
    run_id: str
    pack_id: str
    finished_at: str
    content: str
    truncated: bool
    redacted: bool
    rendered: tuple[str, ...]  # what the run's pack rendered
    memory: tuple[str, ...]  # the memory revisions its pack showed
    pairs: tuple[tuple[str, ...], ...]
    unbound: bool = False  # shown without its step records

    @property
    def digest(self) -> str:
        return sha256_text(self.content)


@dataclass
class Dropped:
    """What a read left out: runs by reason, and records stored under a foreign source."""

    runs: Counter = field(default_factory=Counter)
    foreign_rows: int = 0
    waiting: str | None = None  # why the read ended at a run that is waited for
    source_absent: bool = False  # the store has records, and none from the profile's source


def stamp(text: str) -> str:
    """The controller's RFC 3339 time as a memory log stamp (microseconds, cut)."""
    m = _STAMP.fullmatch(text)
    if not m:
        raise AgentError(f"not an RFC 3339 time: {text[:40]!r}")
    whole = datetime.fromisoformat(m[1] + ("+00:00" if m[3] == "Z" else m[3])).astimezone(UTC)
    return f"{whole:%Y-%m-%dT%H:%M:%S}.{(m[2] or '')[:6]:0<6}Z"


def read_jobs(db: str | Path, agent_key: str, after: str | None) -> list[Run]:
    """The finished runs of ``agent_key`` after ``after`` (a cursor), oldest first.  Read only,
    beside the controller that has the database open."""
    # the seconds of the cursor less a margin: every run of its instant is needed to order them
    floor = None if after is None else after[:19]
    try:
        with transaction(db, read_only=True, beside_writer=True) as con:
            con.text_factory = lambda raw: raw.decode("utf-8", "replace")
            got = con.execute(
                "SELECT run_id, session_id, state, shadow, finished_at FROM jobs"
                f" WHERE agent_key = ? AND state IN ({','.join('?' * len(FINISHED))})"
                " AND finished_at IS NOT NULL AND finished_at != ''"
                " AND (? IS NULL OR datetime(finished_at) IS NULL"  # stamp() then refuses it
                " OR datetime(finished_at) >= datetime(?, '-60 seconds')) LIMIT ?",
                (agent_key, *FINISHED, floor, floor, MAX_ROWS + 1),
            ).fetchall()
            # by every job row there is: any agent's, running or finished
            shared = {
                r[0]
                for r in con.execute(
                    "SELECT session_id FROM jobs WHERE session_id != ''"
                    " GROUP BY session_id HAVING COUNT(*) > 1"
                )
            }
    except (DatabaseError, OSError) as exc:
        raise AgentError(f"cannot read the job rows: {type(exc).__name__}") from None
    if len(got) > MAX_ROWS:  # an unordered part of them would skip runs for good
        raise AgentError(f"more than {MAX_ROWS} finished runs of {agent_key} to read")
    return _ordered(got, shared, after)


def given_runs(rows: Iterable[Mapping[str, Any]], after: str | None) -> list[Run]:
    """What :func:`read_jobs` gives, of job rows handed over instead of read (a pass's request).
    A session is shared here when two of these rows name it: no other row is known."""
    got = [(r["run_id"], r["session_id"], r["state"], r["shadow"], r["finished_at"]) for r in rows]
    named = Counter(r[1] for r in got if r[1])
    return _ordered(got, {s for s, n in named.items() if n > 1}, after)


def _ordered(got: list[Any], shared: set[str], after: str | None) -> list[Run]:
    """Rows as :class:`Run`, oldest first, each with a time of its own, after ``after``."""
    out, last = [], ""
    for at, row in sorted(((stamp(r[4]), r) for r in got), key=lambda x: (x[0], x[1][0])):
        if at <= last:
            then = datetime.strptime(last, _STAMP_FORMAT) + timedelta(microseconds=1)
            at = then.strftime(_STAMP_FORMAT)
        last = at
        if after is None or at > after:
            out.append(Run(row[0], row[1] or "", row[2], bool(row[3]), at, row[1] in shared))
    return out


def _document(directory: str | Path, run_id: str, name: str) -> dict[str, Any] | None:
    """``<directory>/<run_id>/<name>.json``: a JSON object in a plain file of a real folder, or
    None."""
    if not _RUN_ID.fullmatch(run_id):
        return None
    try:
        folder = os.open(Path(directory) / run_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(f"{name}.json", flags, dir_fd=folder)
        finally:
            os.close(folder)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
                return None
            doc = json.loads(fh.read(MAX_FILE + 1))
    except (OSError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _records(
    con: Any, session_id: str, via: str, since: float
) -> tuple[list[dict[str, Any]], int] | Literal[False] | None:
    """The detail records of a session bound to ``via`` and how many foreign rows were left
    out; None when nothing is stored of the session (yet), False when it is another source's."""
    union = (
        "SELECT event_id, via, received FROM summary WHERE session_id = ?"
        " UNION ALL SELECT event_id, via, received FROM detail WHERE session_id = ?"
    )
    first = con.execute(
        f"SELECT via FROM ({union}) ORDER BY received, via = ? LIMIT 1",
        (session_id, session_id, via),
    ).fetchone()
    if first is None:
        return None
    if first[0] != via:
        return False
    foreign = con.execute(
        f"SELECT COUNT(DISTINCT event_id) FROM ({union}) WHERE via != ?",
        (session_id, session_id, via),
    ).fetchone()[0]
    rows = con.execute(
        "SELECT doc FROM detail WHERE session_id = ? AND via = ? AND time >= ? AND received >= ?"
        " ORDER BY time, event_id",
        (session_id, via, since, since),
    ).fetchall()
    return [json.loads(r[0]) for r in rows], int(foreign)


def _kept(record: Mapping[str, Any]) -> dict[str, Any]:
    """A detail record without the approval payload: only that an approval happened."""
    out = {k: record[k] for k in _DETAIL if record.get(k)}
    if isinstance(record.get("approval"), Mapping):
        out["approval"] = {"decision": record["approval"].get("decision")}
    return out


def _uid(finished_at: str, key: str) -> str:
    """The platform-issued identity of a transcript: a UUIDv7 of when the run ended and of what
    was read of it, so the same transcript has the same uid in every pass."""
    at = datetime.strptime(finished_at, _STAMP_FORMAT).replace(tzinfo=UTC)
    ms = int(at.timestamp() * 1000)
    bits = int.from_bytes(sha256(key.encode()).digest()[:10], "big")
    value = (
        (ms << 80) | (7 << 76) | ((bits >> 62 & 0xFFF) << 64) | (2 << 62) | (bits & (1 << 62) - 1)
    )
    text = f"{value:032x}"
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"


def read_runs(
    runs: Iterable[Run],
    *,
    owner: str,
    runs_dir: str | Path,
    activity: str | Path,
    via: str | None,
    since: float,
    ceiling: tlp.Label,
    deny: DenySet,
    now: datetime,
    full: Callable[[list[Transcript], Transcript], bool] = lambda _taken, _next: False,
) -> tuple[list[Transcript], Dropped]:
    """A :class:`Transcript` for each of ``runs`` (in their order) that may be one, and what was
    left out.  ``since`` is the retention cutoff (epoch seconds): no record past it is read,
    whether or not the store has purged it.  The read ends at a run waited for
    (``Dropped.waiting``), or before the transcript ``full`` says no longer fits.  The store is
    another user's: it is read without a file being made, all of it again when it changed
    meanwhile.  ``via`` None: the profile has no source of its own, so the store is not opened and
    every run is ``unbound``."""
    young, unreported = (
        (now - wait).astimezone(UTC).strftime(_STAMP_FORMAT) for wait in (READY_WAIT, REPORT_WAIT)
    )
    runs = list(runs)
    for _ in range(READ_TRIES):
        taken: list[Transcript] = []
        dropped = Dropped()
        try:
            with contextlib.nullcontext() if via is None else read_wal(activity) as con:
                dropped.source_absent = via is not None and _absent(con, via)
                for run in runs:
                    got = _one(run, owner, runs_dir, con, via, since, ceiling, deny, dropped, young)
                    since_when = unreported if got == "no-outcome" else young
                    if got in UNREADY and run.finished_at > since_when:
                        dropped.waiting = got
                        break
                    if isinstance(got, str):
                        dropped.runs[got] += 1
                    elif full(taken, got):
                        break
                    else:
                        taken.append(got)
        except ChangedWhileRead:
            continue
        except (DatabaseError, OSError) as exc:
            raise AgentError(f"cannot read the activity store: {type(exc).__name__}") from None
        return taken, dropped
    raise AgentError(f"the activity store changed while it was read, {READ_TRIES} times over")


def _absent(con: Any, via: str) -> bool:
    """True when the store has records and none of them came from ``via``."""

    def any_of(where: str, *args: str) -> bool:
        return any(
            con.execute(f"SELECT 1 FROM {table}{where} LIMIT 1", args).fetchone()
            for table in ("summary", "detail")
        )

    return any_of("") and not any_of(" WHERE via = ?", via)


def _one(
    run: Run,
    owner: str,
    runs_dir: str | Path,
    con: Any,
    via: str | None,
    since: float,
    ceiling: tlp.Label,
    deny: DenySet,
    dropped: Dropped,
    young: str,
) -> Transcript | str:
    if run.shadow:
        return "shadow"
    if run.shared:  # its records cannot be told from the other run's, a denied one's included
        return "session-shared"
    pack = _document(runs_dir, run.run_id, "pack")
    if pack is None:
        return "no-pack"
    if _document(runs_dir, run.run_id, "outcome") is None:  # its report may still be applied
        return "no-outcome"
    report = _document(runs_dir, run.run_id, "report")
    if report is None:
        return "no-report"
    bound = pack.get("profile")
    if not isinstance(bound, Mapping) or bound.get("id") != owner:
        return "other-profile"
    if pack.get("purpose") == PURPOSE_CONSOLIDATE:
        return "own-pass"
    pack_id = digest_of(pack)
    if report.get("pack_id") != pack_id:
        return "report-mismatch"
    try:
        names = rendered_names(pack)
        shown = memory_refs(pack)
        pairs = tuple(tuple(str(x) for x in g) for g in pack_pairs(pack))
        provenance = pack.get("provenance") or {}
        label = tlp.read_stored(provenance.get("tlp"))
    except (AgentError, KeyError, TypeError, ValueError, AttributeError):
        return "no-pack"  # what it rendered cannot be told
    if len(names) > MAX_RENDERED:
        return "too-many-sources"
    if label > ceiling:
        return "over-ceiling"
    # checked before anything of the run is read further
    if deny.reaches([*names, *shown]):
        return "denied"
    # no session, or no source of the profile's: no record can ever be the run's
    found = _records(con, run.session_id, via, since) if via and run.session_id else False
    if found is None and run.finished_at > young:  # its records may still arrive
        return "session-not-bound"
    records, foreign = found or ([], 0)
    dropped.foreign_rows += foreign
    kept = [_kept(r) for r in records]
    content = json.dumps(
        {"run_id": run.run_id, "finished_at": run.finished_at, "state": run.state,
         "report": report, "records": kept, **({} if found else {"unbound": True})},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    )  # fmt: skip
    uid = _uid(run.finished_at, f"{owner}\0{run.run_id}\0{sha256_text(content)}")
    if deny.denies_input(uid, sha256_text(content)):
        return "denied"
    return Transcript(
        uid=uid,
        run_id=run.run_id,
        pack_id=pack_id,
        finished_at=run.finished_at,
        content=content,
        # without records it can inform a judgement, never confirm one
        truncated=not records or any(r.get("truncated") for r in records),
        redacted=any(r.get("redactions") for r in records),
        rendered=tuple(sorted(names)),
        memory=tuple(shown),
        pairs=pairs,
        unbound=not found,
    )
