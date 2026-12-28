# SPDX-License-Identifier: Apache-2.0
"""``hnx orchestration fleet-record``: who works on what, what is blocked, what was handed over.

One bounded file, folded by code from what the site's programs already record (the first step of
ADR-0035; docs/orchestration-telemetry.md, "The fleet record"). No model is asked anywhere.

    hnx orchestration fleet-record jobs --db FILE --out FILE [--days N]
    hnx orchestration fleet-record fold --sources FILE --out FILE

``jobs`` reads the controller's ``jobs`` table (read-only, eight columns of fixed fields; never a
task or an answer) and writes one *source*. ``fold`` takes the site's sources and writes the record
(``homelabnext.fleet_record/1``, ``schemas/status/fleet_record.schema.json``).

A sources document::

    {"schema": "homelabnext.fleet_record.sources/1", "window_days": 7,
     "sources": {"jobs":  {"feeds": ["in_flight", "closed", "runs"], "rows": {"in_flight": [...]},
                           "read_at": "2027-01-15T08:03:01Z"},
                 "queue": {"feeds": ["blocked"], "last_good": "2027-01-15T07:53:02Z"}}}

A source with ``rows`` was read, and says when (``read_at``; for a copy that another machine
delivers, the time of the copy). One without was not, and every section it feeds then names it
under ``not_measured`` with the time it was last read. A section none of whose sources was read has
``rows: null``: never an empty list, which would read as "nothing to do". The fields of a row are in
:data:`SECTIONS`. ``runs`` has none of its own: the fold counts the ended runs of ``closed`` per
agent, and the source that has them says so in its ``feeds``.

What the fold promises:

* **The same input gives the same bytes**, whatever the order of the rows. The clock is never read:
  ``as_of`` is the newest time in the rows, and the window counts back from it.
* **Its age can be told.** ``read_at`` has the time of each source, as the sources document gives
  it. A stopped timer or a failing run leaves the old file, which only these times give away: the
  schema says from what age on a reader must not take the record for the present.
* **No free text.** An id has the exact form of its kind, a name is a short slug, every other field
  is a word from a fixed list or a time. An id or a name of another form is replaced by a short
  digest, a word by ``other``, a time by null: the row stays, the text does not. A time more than
  an hour after its source was read is no time either: it would move the window.
* **Bounded.** At most :data:`ROWS_MAX` rows and :data:`BYTES_MAX` bytes. The oldest closed work
  goes first, work in flight last, and ``cut`` says how many rows each section lost.

What may not be shown is left out before the fold by whoever writes the sources: the record cannot
know of it, so it cannot say that something is missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext._sqlite import DatabaseError, transaction
from homelabnext.agent.digest import canonical_json
from homelabnext.identity.uid import UID_PATTERN
from homelabnext.state import atomic_write_text

__all__ = [
    "BYTES_MAX",
    "ROWS_MAX",
    "SCHEMA",
    "SECTIONS",
    "SOURCES_SCHEMA",
    "encode",
    "fold",
    "job_rows",
    "main",
    "read_jobs",
    "time_of",
]

SCHEMA = "homelabnext.fleet_record/1"
SOURCES_SCHEMA = "homelabnext.fleet_record.sources/1"
ROWS_MAX = 300
BYTES_MAX = 64 * 1024
WINDOW_DAYS = 7
SOURCES_BYTES_MAX = 16 << 20
JOBS_MAX = 50_000

#: the form of an id, by the kind of thing it names; a record may go by its uid as well
IDS = {
    "run": r"[A-Za-z0-9._:-]{1,128}",  # a job of the controller, as agent.job.finished has it
    "item": r"[0-9a-f]{12}",  # an approved item of the vault, by the digest of its name and text
    "task": rf"(?:RFI|TASK)-[0-9]{{8}}-[0-9]{{2}}|{UID_PATTERN}",
    "hold": rf"HOLD-[0-9]{{8}}-[0-9]{{2}}|{UID_PATTERN}",
    "card": rf"[A-Z]{{1,8}}-[0-9]{{1,6}}|{UID_PATTERN}",
    "step": rf"(?:[A-Z]{{1,8}}-[0-9]{{1,6}}|{UID_PATTERN})\.[0-9]{{1,3}}",
}
_SLUG = r"[a-z0-9][a-z0-9_-]{0,63}"
_TIME = re.compile(r"[12][0-9]{3}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?")

#: who acts next: a person, a coding session, an agent that goes on by itself, or somebody else
ACTORS = ("person", "session", "agent", "other")
#: a job that has not ended, in the controller's words
ACTIVE = ("queued", "admitted", "running", "awaiting_inference")
#: section -> its fields: the words a field may have, or what it is
SECTIONS: dict[str, dict[str, Any]] = {
    "in_flight": {
        "who": "slug",
        "since": "time",
        # a job's states, then a builder's
        "state": (
            *ACTIVE,
            "seen",
            "triaged",
            "dispatched",
            "built",
            "pr-open",
            "merged",
            "live",
            "verified",
            "moot",  # nothing to build; the builder still closes it
            "in-progress",
        ),
    },
    "blocked": {
        "by": (
            "decision",
            "hold",
            "release",
            "confirmation",
            "failed",
            "refused",
            "stopped",
            "merge",
            "deploy",
            "hunt",
            "turn",
        ),
        "since": "time",
        "who_acts": ACTORS,
    },
    "ready": {"since": "time"},
    "handed_over": {
        "from": "slug",
        "to": ACTORS,
        "at": "time",
        # a run that pages, a task that was filed, or an investigator's verdict
        "how": ("page", "filed", "decide", "build", "done", "moot", "unknown"),
    },
    "closed": {
        "who": "slug",
        "at": "time",
        "how": ("done", "rejected", "failed", "killed", "cancelled", "moot"),
    },
}
#: which section loses rows first; each list is sorted so that its last row is the next to go
CUT_ORDER = ("closed", "runs", "handed_over", "ready", "blocked", "in_flight")
_NEWEST_FIRST = ("closed", "handed_over", "runs")


def _digest(value: Any) -> str:
    return "x-" + hashlib.sha256(repr(value).encode("utf-8", "replace")).hexdigest()[:12]


def time_of(value: Any) -> str | None:
    """``value`` to the second in UTC, or as the plain date it is; None when it is no time."""
    if not isinstance(value, str):
        return None
    if not _TIME.fullmatch(value):
        # the controller writes nanoseconds: cut them, so that the text still compares as a time
        value = re.sub(r"\.[0-9]{1,9}Z\Z", "Z", value)
        if not _TIME.fullmatch(value):
            return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _shift(when: str, delta: timedelta) -> str:
    return (datetime.fromisoformat(when) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row(section: str, raw: Any, latest: str) -> dict[str, Any]:
    kind = raw.get("kind") if isinstance(raw, Mapping) else None
    if not isinstance(kind, str) or kind not in IDS:
        raise ValueError(f"a row of {section} names no known kind")
    ident = raw.get("id")
    good = isinstance(ident, str) and re.fullmatch(IDS[kind], ident)
    row: dict[str, Any] = {"kind": kind, "id": ident if good else _digest(ident)}
    for name, form in SECTIONS[section].items():
        value = raw.get(name)
        if form == "time":
            at = time_of(value)
            row[name] = at if at and at <= latest else None
        elif form == "slug":
            row[name] = (
                value if isinstance(value, str) and re.fullmatch(_SLUG, value) else _digest(value)
            )
        else:
            row[name] = value if isinstance(value, str) and value in form else "other"
    return row


def _when(row: Mapping[str, Any]) -> str:
    return row.get("since") or row.get("at") or row.get("last") or ""


def _ordered(section: str, rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Without repeats, in one order: the newest first where age makes a row less useful, the
    longest waiting first (and one of unknown age before it) where it makes it more so."""
    unique = {canonical_json(r): r for r in rows}
    keys = sorted(unique, key=lambda k: (_when(unique[k]), k), reverse=section in _NEWEST_FIRST)
    return [unique[k] for k in keys]


def _runs(closed: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The ended runs per agent, as counts."""
    got: dict[str, dict[str, Any]] = {}
    for r in closed:
        row = got.setdefault(
            r["who"], {"who": r["who"], "done": 0, "rejected": 0, "failed": 0, "last": None}
        )
        row[r["how"] if r["how"] in ("done", "rejected") else "failed"] += 1
        row["last"] = max(row["last"] or "", r["at"] or "") or None
    return list(got.values())


def fold(
    doc: Mapping[str, Any], *, rows_max: int = ROWS_MAX, bytes_max: int = BYTES_MAX
) -> dict[str, Any]:
    """The record of a sources document; ValueError when it is not one."""
    sources, days = doc.get("sources"), doc.get("window_days", WINDOW_DAYS)
    if doc.get("schema") != SOURCES_SCHEMA or not isinstance(sources, Mapping) or not sources:
        raise ValueError(f"not a {SOURCES_SCHEMA} document with sources")
    if type(days) is not int or not 1 <= days <= 366:
        raise ValueError("window_days is 1 to 366")
    rows: dict[str, list[dict[str, Any]] | None] = dict.fromkeys(CUT_ORDER)
    missing: dict[str, dict[str, str | None]] = {s: {} for s in CUT_ORDER}
    read_at: dict[str, str | None] = {}
    for name, source in sorted(sources.items()):
        if not re.fullmatch(_SLUG, name) or not isinstance(source, Mapping):
            raise ValueError("a source has a plain name and is an object")
        feeds, given = source.get("feeds"), source.get("rows")
        if not isinstance(feeds, list) or not feeds or any(f not in CUT_ORDER for f in feeds):
            raise ValueError(f"source {name}: feeds lists the sections it fills")
        read_at[name] = time_of(source.get("last_good" if given is None else "read_at"))
        if given is None:
            for section in feeds:
                missing[section][name] = read_at[name]
            continue
        if not isinstance(given, Mapping) or set(given) - (set(feeds) & set(SECTIONS)):
            raise ValueError(f"source {name}: rows is an object of the sections it feeds")
        if not (at := read_at[name]) or "T" not in at:
            raise ValueError(f"source {name}: read_at says when it was read")
        latest = _shift(at, timedelta(hours=1))
        for section in feeds:
            here = rows[section] = rows[section] or []
            here += [_row(section, r, latest) for r in given.get(section) or []]

    as_of = max((_when(r) for part in rows.values() for r in part or []), default="") or None
    if as_of:
        oldest = _shift(as_of, timedelta(days=-days))

        def recent(row: Mapping[str, Any]) -> bool:
            return row["at"] is None or row["at"] >= oldest[: len(row["at"])]

        # a page is an event, so it ages; any other handover is listed because it is still open
        for section, ages in (("closed", None), ("handed_over", "page")):
            if part := rows[section]:
                rows[section] = [r for r in part if ages not in (None, r["how"]) or recent(r)]

    if rows["runs"] is not None:
        ended = [r for r in _ordered("closed", rows["closed"] or []) if r["kind"] == "run"]
        rows["runs"] = _runs(ended)
    if rows["closed"]:
        # a routine run is a number per agent; only one that went wrong is a row of its own
        rows["closed"] = [r for r in rows["closed"] if (r["kind"], r["how"]) != ("run", "done")]
    parts = {
        name: {
            "rows": None if part is None else _ordered(name, part),
            "not_measured": missing[name],
            "cut": 0,
        }
        for name, part in rows.items()
    }
    record = {
        "schema": SCHEMA,
        "as_of": as_of,
        "read_at": read_at,
        "window_days": days,
        **parts,
    }
    for name in CUT_ORDER:
        part = parts[name]
        while part["rows"] and (
            sum(len(p["rows"] or ()) for p in parts.values()) > rows_max
            or len(encode(record).encode()) > bytes_max
        ):
            part["rows"].pop()
            part["cut"] += 1
    return record


def encode(record: Mapping[str, Any]) -> str:
    return canonical_json(record) + "\n"


# --- the controller's jobs ----------------------------------------------------------------------

#: identity, state and times; the task, the answer and every other text stay in the database
_JOB_COLUMNS = (
    "run_id",
    "agent_key",
    "state",
    "shadow",
    "created_at",
    "started_at",
    "finished_at",
    "acceptance",
)
_ENDED = {"done": "done", "failed": "failed", "budget_killed": "killed", "cancelled": "cancelled"}


def _acceptance(text: Any) -> Mapping[str, Any]:
    try:
        got = json.loads(text) if isinstance(text, str) and text else {}
    except (ValueError, RecursionError):
        got = {}
    return got if isinstance(got, Mapping) else {}


def job_rows(jobs: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """The rows of the controller's jobs: a run that has not ended, one that has (``rejected`` when
    its acceptance contract refused it), and a page of a run whose answer counts (no shadow run)."""
    rows: dict[str, list[dict[str, Any]]] = {"in_flight": [], "handed_over": [], "closed": []}
    for job in jobs:
        run = {"kind": "run", "id": job["run_id"]}
        if job["state"] not in _ENDED:
            since = job["started_at"] or job["created_at"]
            rows["in_flight"].append(
                {**run, "who": job["agent_key"], "since": since, "state": job["state"]}
            )
            continue
        how, said = _ENDED[job["state"]], _acceptance(job["acceptance"])
        if how == "done" and said.get("state") == "rejected":
            how = "rejected"
        rows["closed"].append(
            {**run, "who": job["agent_key"], "at": job["finished_at"], "how": how}
        )
        if job["state"] == "done" and not job["shadow"] and said.get("verdict") == "page":
            rows["handed_over"].append(
                {
                    **run,
                    "from": job["agent_key"],
                    "to": "person",
                    "at": job["finished_at"],
                    "how": "page",
                }
            )
    return rows


def read_jobs(db: str | Path, since: str) -> list[dict[str, Any]]:
    """The jobs that have not ended or ended at or after ``since``. Read-only, beside the
    controller that has the database open; while it does not, this refuses (nothing is created)."""
    with transaction(db, read_only=True, beside_writer=True) as con:
        # a byte that is not UTF-8 spoils its own word only; else SQLite stops the read, and its
        # error quotes the column
        con.text_factory = lambda raw: raw.decode("utf-8", "replace")
        got = con.execute(
            f"SELECT {', '.join(_JOB_COLUMNS)} FROM jobs"
            " WHERE (finished_at IS NULL OR finished_at = '' OR finished_at >= ?)"
            # a memory pass is stored under "pass.<key>": no run of the agent's
            " AND substr(agent_key, 1, 5) != 'pass.'"
            " ORDER BY seq DESC LIMIT ?",
            (since, JOBS_MAX + 1),
        ).fetchall()
    if len(got) > JOBS_MAX:
        raise ValueError(f"more than {JOBS_MAX} jobs in the window")
    return [dict(zip(_JOB_COLUMNS, row, strict=True)) for row in got]


def _jobs(a: argparse.Namespace, clock: Callable[[], float]) -> str:
    now = datetime.fromtimestamp(clock(), UTC)
    # one day more than the window: the fold counts back from the newest row, not from now
    since = (now - timedelta(days=a.days + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = job_rows(read_jobs(a.db, since))
    source = {
        "feeds": [*rows, "runs"],
        "read_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rows": rows,
    }
    atomic_write_text(a.out, encode(source), mode=0o640)
    return ", ".join(f"{k} {len(v)}" for k, v in rows.items())


def _fold(a: argparse.Namespace) -> str:
    with open(a.sources, "rb") as fh:
        raw = fh.read(SOURCES_BYTES_MAX + 1)
    if len(raw) > SOURCES_BYTES_MAX:
        raise ValueError(f"the sources are larger than {SOURCES_BYTES_MAX} bytes")
    doc = json.loads(raw)
    if not isinstance(doc, Mapping):
        raise ValueError("the sources are an object")
    record = fold(doc)
    atomic_write_text(a.out, encode(record), mode=0o640)
    said = []
    for name in reversed(CUT_ORDER):
        part = record[name]
        words = "not measured" if part["rows"] is None else str(len(part["rows"]))
        words += f" ({part['cut']} cut)" if part["cut"] else ""
        words += f" (not read: {', '.join(part['not_measured'])})" if part["not_measured"] else ""
        said.append(f"{name} {words}")
    return ", ".join(said)


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], float] = time.time) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx orchestration fleet-record", description=__doc__.split("\n")[0]
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("jobs", help="the controller's jobs as one source (fixed fields only)")
    p.add_argument("--db", required=True, type=Path, help="the controller's database (SQLite)")
    p.add_argument(
        "--days", type=int, default=WINDOW_DAYS, help="the fold's window (default: %(default)s)"
    )
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("fold", help="the sources of a site as one bounded record")
    p.add_argument("--sources", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "jobs" and not 1 <= a.days <= 366:
        ap.error("--days is 1 to 366")
    try:
        said = _jobs(a, clock) if a.cmd == "jobs" else _fold(a)
    except (OSError, ValueError, RecursionError, DatabaseError) as exc:
        # the old file stays, and its own times say how old it is
        print(
            f"hnx orchestration fleet-record {a.cmd}: not written: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    print(f"fleet record {a.cmd}: {said}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
