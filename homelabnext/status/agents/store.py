# SPDX-License-Identifier: Apache-2.0
"""The activity store: both tiers in one SQLite file, redacted and capped before anything is
written, purged by age.

**Order on the way in, for every record, always** (``add``):

1. validate against its schema (``summary_problems`` / ``detail_problems``) -- refused otherwise;
2. **redact**: every private text field goes through the shared screener
   (:class:`homelabnext.agent.screen.Screener`) with the secret types always on (private keys,
   JWTs, vendor tokens and ``Authorization: Bearer`` credentials, secret-key values) and the
   personal-data types (e-mail, phone, card, national id, addresses) when
   ``redact_personal_data`` is set.  Replacements are typed labels (``[REDACTED:token:1]``); the
   counts are kept in ``redactions``, never the values.  The summary tier's few names (host,
   project, model, agent, tool) are screened too: one that holds a secret becomes ``redacted``;
3. **cap**: each field is cut to its configured size *after* redaction (cutting first could
   leave half a secret the screener no longer recognises) and listed in ``truncated``;
4. validate again, then write.

So a secret in a command never reaches the disk, not even in the WAL.  **Retention**: rows older
than ``retention_days`` -- by event time or by arrival, whichever is older -- are deleted when the
store opens, on every write batch, by every read when the last purge is ``purge_interval_s``
(default 60 s) old (skipped, never waited for, while a writer holds the lock: the next read tries
again), so a long-running console that only reads never serves a row much past retention, and by :meth:`ActivityStore.retention_timer`, which the long-running ``hnx status
serve`` and ``hnx status ingest`` start so an idle store is purged on disk too
(:meth:`ActivityStore.purge`, with the injected clock).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext._sqlite import transaction
from homelabnext.agent.screen import Screener

from ..model import parse_iso
from .model import (
    DETAIL_TEXT,
    DOING_MAX,
    Thresholds,
    derive_sessions,
    detail_problems,
    summary_problems,
)

#: how long a write waits for another writer's lock (sqlite's busy timeout)
_BUSY_TIMEOUT_MS = 10_000
SECRET_TYPES = ("private-key", "jwt", "token", "secret")
PERSONAL_TYPES = ("card", "email", "national-id", "ip", "phone")
DEFAULT_CAPS = {
    "prompt": 4000,
    "command": 2000,
    "tool_input": 4000,
    "tool_output": 8000,
    "error": 2000,
    "approval_payload": 4000,
}
_SUMMARY_NAMES = ("host", "project", "model", "agent", "tool", "target")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS summary(
  event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time REAL NOT NULL, received REAL NOT NULL,
  runtime TEXT NOT NULL, kind TEXT NOT NULL, outcome TEXT, tool TEXT, model TEXT, project TEXT,
  via TEXT NOT NULL, doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS summary_session ON summary(session_id);
CREATE INDEX IF NOT EXISTS summary_time ON summary(time);
CREATE TABLE IF NOT EXISTS detail(
  event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, time REAL NOT NULL, received REAL NOT NULL,
  via TEXT NOT NULL, doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS detail_session ON detail(session_id);
CREATE INDEX IF NOT EXISTS summary_received ON summary(received);
CREATE INDEX IF NOT EXISTS detail_time ON detail(time);
CREATE INDEX IF NOT EXISTS detail_received ON detail(received);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class ActivityError(ValueError):
    """A record the store refuses (schema problems)."""

    def __init__(self, message: str, problems: list[str] | None = None):
        self.problems = list(problems or [])
        super().__init__(message + "".join(f"\n  - {p}" for p in self.problems))


class ActivityOwnershipError(ActivityError):
    """A batch written with ``owner=`` names a session or event another writer holds."""


@dataclass
class AddResult:
    added: int = 0
    duplicates: int = 0
    details: int = 0
    redactions: dict[str, int] = field(default_factory=dict)
    #: the summaries this batch actually stored (redacted copies, duplicates left out): what a
    #: bus publisher may send on
    accepted: list[dict[str, Any]] = field(default_factory=list)


# ``doing`` is a short line in the model's own words, where a credential can stand with no key and
# separator before it.  These run after the screener, on that line only; they may take more than
# a secret, which costs a few words of a reason.
_SPOKEN = tuple(
    re.compile(p, re.A)
    for p in (
        # "with password Hunter2x", "the pass is correct-horse", "api key 9f86...": a value that is
        # not a plain word (a plain word, or a CamelCase alert name, stays)
        r"(?i:\b(?:password|passwd|pwd|passphrase|pass|pw|secret|token|key)(?:\s+is)?\s+)"
        r"(?P<v>(?=[A-Za-z]*[^A-Za-z\s\[\]])[^\s\[\]]*[^\s\[\].,;:])",
        r"(?<![\w-])-p\s*(?P<v>(?=\S*[A-Za-z])(?=\S*[^A-Za-z\s])[^\s\[\]]{4,})",
        r"(?<![\w-])(?:-u|--user)[\s=]+[^\s:]+:(?P<v>[^\s\[\]]+)",
        # "admin/<password>": the word after a login name, when it is more than letters
        r"(?i:(?<![\w/.-])(?:admin|root|user))/"
        r"(?P<v>(?=[^\s/]*[0-9!@#$%^&*])(?=[^\s/]*[A-Za-z])[^\s/\[\]]{6,})",
        r"(?P<v>(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f]))",
        # base64-like: upper, lower and digit in one run of 20 or more
        r"(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_=-]*?[a-z])(?=[A-Za-z0-9+/_=-]*?[A-Z])"
        r"(?=[A-Za-z0-9+/_=-]*?[0-9])(?P<v>[A-Za-z0-9+/_=-]{20,})",
    )
)


def _one_line(text: str) -> str:
    """One line with no control or format characters, NFKC: what the screen reads is what shows."""
    kept = []
    for c in text:
        kind = unicodedata.category(c)
        if kind in ("Cc", "Zl", "Zp"):
            kept.append(" ")
        elif not kind.startswith("C"):
            kept.append(c)
    return " ".join(unicodedata.normalize("NFKC", "".join(kept)).split())


class Redactor:
    """The screener settings of one store: secrets always, personal data on request."""

    def __init__(self, *, personal: bool = False, caps: Mapping[str, int] | None = None):
        self.types = SECRET_TYPES + (PERSONAL_TYPES if personal else ())
        self.caps = {**DEFAULT_CAPS, **dict(caps or {})}

    def _screen(self, screener: Screener, text: str) -> str:
        return screener.screen(text)[0]

    def detail(self, doc: Mapping[str, Any]) -> dict[str, Any]:
        """Redact, then cap, one (schema-valid) detail record."""
        screener = Screener(types=self.types, redact_private_ips=True)
        out = {k: v for k, v in doc.items() if k not in ("truncated", "redactions")}
        truncated: list[str] = []

        def clean(value: str, cap_key: str, name: str) -> str:
            text = self._screen(screener, value)
            cap = self.caps[cap_key]
            if len(text) > cap:
                truncated.append(name)
                text = text[:cap]
            return text

        spoken = 0
        for k in DETAIL_TEXT:
            if isinstance(out.get(k), str):
                out[k] = clean(out[k], k, k)
        if isinstance(out.get("doing"), str):
            text = self._screen(screener, _one_line(out["doing"]))
            for rx in _SPOKEN:
                text, n = rx.subn(
                    lambda m: m.group(0)[: m.start("v") - m.start()] + "[REDACTED]", text
                )
                spoken += n
            if len(text) > DOING_MAX:
                truncated.append("doing")
                text = text[:DOING_MAX]
            out["doing"] = text
        if isinstance(out.get("approval"), Mapping):
            appr = dict(out["approval"])
            if isinstance(appr.get("payload"), str):
                appr["payload"] = clean(appr["payload"], "approval_payload", "approval.payload")
            out["approval"] = appr
        if truncated:
            out["truncated"] = truncated
        counts = dict(screener.redactions)
        if spoken:
            counts["secret"] = counts.get("secret", 0) + spoken
        out["redactions"] = dict(sorted(counts.items()))
        return out

    def summary(self, doc: Mapping[str, Any]) -> dict[str, Any]:
        """A summary event with any name that holds a secret replaced by ``redacted``."""
        screener = Screener(types=SECRET_TYPES)
        out = dict(doc)
        for k in _SUMMARY_NAMES:
            if isinstance(out.get(k), str) and screener.find(out[k]):
                out[k] = "redacted"
        if isinstance(out.get("workflow"), Mapping):
            out["workflow"] = {
                k: "redacted" if screener.find(v) else v for k, v in out["workflow"].items()
            }
        return out


class ActivityStore:
    """Both tiers of agent activity in one SQLite file (``path``)."""

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        retention_days: float = 14,
        redactor: Redactor | None = None,
        keep_detail: bool = True,
        thresholds: Thresholds | None = None,
        purge_interval_s: float = 60.0,
        map_only: Iterable[str] = (),
    ):
        self.path = Path(path)
        #: writers (``via``) whose rows only a reader that asks for them by name sees
        self.map_only = tuple(sorted(set(map_only)))
        self.purge_interval_s = float(purge_interval_s)
        self._purged_at = float("-inf")
        self.clock = clock
        self.writes = 0  # in-process change counter: a read memo's key, beside the files' stat
        self.retention_s = float(retention_days) * 86400
        self.redactor = redactor or Redactor()
        self.keep_detail = keep_detail
        self.thresholds = thresholds or Thresholds()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(_SCHEMA)
        self.purge()

    def _db(self) -> AbstractContextManager[sqlite3.Connection]:
        # secure_delete: a purged row is overwritten, not left in a page
        return transaction(self.path, secure_delete=True)

    # ---------------------------------------------------------------- writes
    def purge(self, now: float | None = None) -> int:
        """Delete every row past retention (by event time or arrival); returns rows deleted."""
        with self._db() as db:
            return self._purge(db, self.clock() if now is None else now)

    @contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection]:
        """A connection for a read, purging first when the last purge is ``purge_interval_s``
        old: a reader that never writes or reopens still never serves past retention.  The purge
        is a write: when a writer holds the database it is skipped at once (no busy wait) and
        tried again by the next read, so a page that only reads never fails on the lock."""
        with self._db() as db:
            now = self.clock()
            if now - self._purged_at >= self.purge_interval_s:
                last = self._purged_at
                db.execute("PRAGMA busy_timeout = 0")
                try:
                    self._purge(db, now)
                except sqlite3.OperationalError:  # locked: the next read, write or timer purges
                    db.rollback()
                    self._purged_at = last
                finally:
                    db.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            yield db

    def retention_timer(
        self, stop: threading.Event, *, interval_s: float | None = None
    ) -> threading.Thread:
        """Start a daemon thread that purges every ``interval_s`` (default
        ``purge_interval_s``) until ``stop`` is set; a failed purge is retried next time."""
        every = self.purge_interval_s if interval_s is None else float(interval_s)

        def loop() -> None:
            while not stop.wait(every):
                try:
                    self.purge()
                except sqlite3.Error:
                    continue

        thread = threading.Thread(target=loop, name="activity-retention", daemon=True)
        thread.start()
        return thread

    def _purge(self, db: sqlite3.Connection, now: float) -> int:
        self._purged_at = now
        cutoff = now - self.retention_s  # both columns are indexed: no full scan per batch
        n = db.execute("DELETE FROM summary WHERE time < ? OR received < ?", (cutoff, cutoff))
        m = db.execute("DELETE FROM detail WHERE time < ? OR received < ?", (cutoff, cutoff))
        if n.rowcount + m.rowcount:
            self.writes += 1
        return n.rowcount + m.rowcount

    def add(
        self,
        summaries: Iterable[Mapping[str, Any]],
        details: Iterable[Mapping[str, Any]] = (),
        *,
        via: str,
        owner: bool = False,
    ) -> AddResult:
        """Validate, redact, cap and store a batch (atomically); duplicates are counted, not
        rewritten.  Raises :class:`ActivityError` if any record is invalid (nothing is stored).

        ``owner``: ``via`` must own every session and event the batch names, checked in the
        write transaction itself (``BEGIN IMMEDIATE``), so two writers racing for one new session
        cannot both pass a check made before it; :class:`ActivityOwnershipError` (nothing is
        stored) when a session holds rows of another ``via`` or an event id is stored under
        another session or ``via``."""
        now = self.clock()
        s_rows, d_rows, problems = [], [], []
        for i, s in enumerate(summaries):
            problems += [f"summary[{i}] {p}" for p in summary_problems(s)]
            if not problems:
                clean = self.redactor.summary(s)
                if not self.keep_detail and clean.get("has_detail"):
                    clean["has_detail"] = False  # this store keeps no detail: none exists
                s_rows.append(clean)
        details = list(details) if self.keep_detail else []
        result = AddResult()
        for i, d in enumerate(details):
            errs = detail_problems(d)
            problems += [f"detail[{i}] {p}" for p in errs]
            if errs:
                continue
            clean = self.redactor.detail(d)
            again = detail_problems(clean)
            problems += [f"detail[{i}] after redaction: {p}" for p in again]
            d_rows.append(clean)
            for t, n in clean["redactions"].items():
                result.redactions[t] = result.redactions.get(t, 0) + n
        if problems:
            raise ActivityError("invalid agent activity", problems)
        self.writes += 1
        with self._db() as db:
            if owner:
                db.execute("BEGIN IMMEDIATE")  # the check and the writes: one transaction
                taken = self._not_owned(db, s_rows, d_rows, via)
                if taken:
                    raise ActivityOwnershipError("not this writer's activity", taken)
            for s in s_rows:
                cur = db.execute(
                    "INSERT OR IGNORE INTO summary VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        s["event_id"], s["session_id"], parse_iso(s["time"]), now, s["runtime"],
                        s["kind"], s.get("outcome"), s.get("tool"), s.get("model"),
                        s.get("project"), via, json.dumps(s, sort_keys=True),
                    ),
                )  # fmt: skip
                if cur.rowcount:
                    result.added += 1
                    result.accepted.append(s)
                else:
                    result.duplicates += 1
            for d in d_rows:
                cur = db.execute(
                    "INSERT OR IGNORE INTO detail VALUES (?,?,?,?,?,?)",
                    (
                        d["event_id"], d["session_id"], parse_iso(d["time"]), now, via,
                        json.dumps(d, sort_keys=True),
                    ),
                )  # fmt: skip
                result.details += cur.rowcount
            self._purge(db, now)  # in the same transaction: one connection, one commit
        return result

    @staticmethod
    def _not_owned(
        db: sqlite3.Connection,
        s_rows: Sequence[Mapping[str, Any]],
        d_rows: Sequence[Mapping[str, Any]],
        via: str,
    ) -> list[str]:
        """What a batch for ``via`` names that ``via`` does not own (inside the transaction)."""
        sessions = sorted({r["session_id"] for r in (*s_rows, *d_rows)})
        events = {r["event_id"]: r["session_id"] for r in (*s_rows, *d_rows)}
        out = []
        if sessions:
            marks = ",".join("?" * len(sessions))
            rows = db.execute(
                f"SELECT DISTINCT session_id FROM summary WHERE session_id IN ({marks}) "
                "AND via != ?",
                [*sessions, via],
            ).fetchall()
            out += [f"session {sid!r} belongs to another sender or source" for (sid,) in rows]
        if events:
            ids = sorted(events)
            marks = ",".join("?" * len(ids))
            rows = db.execute(
                f"SELECT event_id, session_id, via FROM summary WHERE event_id IN ({marks})", ids
            ).fetchall()
            out += [
                f"event {eid!r} is stored for another session or sender"
                for eid, sid, v in rows
                if (sid, v) != (events[eid], via)
            ]
        return out

    def _only(self, map_only: bool = False) -> tuple[str, list[str]]:
        """The SQL that keeps a read to the rows it may see, and its arguments."""
        if not self.map_only:
            return ("0" if map_only else "1"), []
        marks = ",".join("?" * len(self.map_only))
        return f"via {'IN' if map_only else 'NOT IN'} ({marks})", list(self.map_only)

    def get_meta(self, key: str) -> str | None:
        with self._db() as db:
            row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    # ---------------------------------------------------------------- reads (summary tier)
    def events(
        self,
        *,
        session: str | None = None,
        runtime: str | None = None,
        outcome: str | None = None,
        kind: str | None = None,
        via: str | None = None,
        limit: int | None = 200,
        oldest_first: bool = False,
        map_only: bool = False,
        since: float | None = None,
    ) -> list[dict[str, Any]]:
        """Summary events, newest first (``oldest_first`` for a timeline), filtered.  Rows of a
        ``map_only`` writer are left out, or with ``map_only`` are the only ones; ``since``:
        only events of that time or later."""
        clause, args = self._only(map_only)
        where = [clause]
        if since is not None:
            where.append("time >= ?")
            args.append(since)
        for col, val in (
            ("session_id", session),
            ("runtime", runtime),
            ("outcome", outcome),
            ("kind", kind),
        ):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        if via:
            where.append("(via = ? OR via LIKE ?)")
            args += [via, f"{via}:%"]
        sql = "SELECT doc FROM summary WHERE " + " AND ".join(where)
        sql += " ORDER BY time " + ("ASC" if oldest_first else "DESC") + ", event_id"
        if limit:
            sql += f" LIMIT {int(limit)}"
        with self._reading() as db:
            return [json.loads(r[0]) for r in db.execute(sql, args)]

    def state_token(self, bucket_s: float = 60.0) -> tuple:
        """Changes when the stored events may have: a write here or by another process, or a new
        clock bucket (a purge runs on reading).  A reader's memo key."""
        files = []
        for suffix in ("", "-wal"):
            try:
                st = os.stat(f"{self.path}{suffix}")
                files.append((st.st_ino, st.st_mtime_ns, st.st_size))
            except OSError:
                files.append(None)
        return (int(self.clock() // bucket_s), self.writes, *files)

    def numbered_events(self, *, limit: int) -> list[tuple[int, dict[str, Any]]]:
        """The newest ``limit`` summary events by arrival, oldest first, each with its arrival
        number: a reader's cursor.  An event's time is the sender's and a batch may arrive late,
        so "everything after time t" would skip it; its number is the store's."""
        clause, args = self._only()
        sql = f"SELECT rowid, doc FROM summary WHERE {clause} ORDER BY rowid DESC LIMIT ?"
        with self._reading() as db:
            rows = db.execute(sql, (*args, int(limit))).fetchall()
        return [(n, json.loads(doc)) for n, doc in reversed(rows)]

    def event(self, event_id: str) -> dict[str, Any] | None:
        clause, args = self._only()
        with self._reading() as db:
            row = db.execute(
                f"SELECT doc FROM summary WHERE event_id = ? AND {clause}", (event_id, *args)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def owners(self, session_ids: Iterable[str]) -> dict[str, set[str]]:
        """session_id -> every ``via`` that has written to it (who owns a session)."""
        ids = sorted(set(session_ids))
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        with self._reading() as db:
            rows = db.execute(
                f"SELECT session_id, via FROM summary WHERE session_id IN ({marks})", ids
            ).fetchall()
        out: dict[str, set[str]] = {}
        for sid, via in rows:
            out.setdefault(sid, set()).add(via)
        return out

    def event_owners(self, event_ids: Iterable[str]) -> dict[str, tuple[str, str]]:
        """event_id -> ``(session_id, via)`` of each stored event: what an event belongs to is
        decided by what was stored first, never by a later batch that names it again."""
        ids = sorted(set(event_ids))
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        with self._reading() as db:
            rows = db.execute(
                f"SELECT event_id, session_id, via FROM summary WHERE event_id IN ({marks})", ids
            ).fetchall()
        return {eid: (sid, via) for eid, sid, via in rows}

    def has_event(self, event_id: str) -> bool:
        with self._reading() as db:
            sql = "SELECT 1 FROM summary WHERE event_id = ?"
            return db.execute(sql, (event_id,)).fetchone() is not None

    def sessions(self, now: float | None = None, *, via: str | None = None) -> list[dict[str, Any]]:
        """Derived sessions (``homelabnext.status.agents.model.derive_sessions``)."""
        now = self.clock() if now is None else now
        return derive_sessions(self.events(via=via, limit=None), now, self.thresholds)

    # ---------------------------------------------------------------- reads (detail tier)
    def detail(self, event_id: str) -> dict[str, Any] | None:
        """The private detail of one event (callers: the authorized private view only)."""
        clause, args = self._only()
        with self._reading() as db:
            row = db.execute(
                f"SELECT doc FROM detail WHERE event_id = ? AND {clause}", (event_id, *args)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def details_of(self, event_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """event_id -> the stored detail, for those of ``event_ids`` that have one."""
        ids = sorted(set(event_ids))
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        with self._reading() as db:
            rows = db.execute(f"SELECT event_id, doc FROM detail WHERE event_id IN ({marks})", ids)
            return {r[0]: json.loads(r[1]) for r in rows}

    def doing(self, session_ids: Iterable[str]) -> dict[str, str]:
        """event_id -> what the agent said it was doing with that call, for these sessions (the
        screened text and no other detail field; callers: the signed-in private view only)."""
        ids = sorted(set(session_ids))
        out: dict[str, str] = {}
        with self._reading() as db:
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                marks = ",".join("?" * len(chunk))
                rows = db.execute(
                    f"SELECT event_id, doc FROM detail WHERE session_id IN ({marks})", chunk
                )
                for event_id, doc in rows:
                    text = json.loads(doc).get("doing")
                    if isinstance(text, str) and text:
                        out[event_id] = text
        return out

    def details(self, session: str) -> dict[str, dict[str, Any]]:
        """event_id -> detail for one session (callers: the authorized private view only)."""
        clause, args = self._only()
        with self._reading() as db:
            rows = db.execute(
                f"SELECT event_id, doc FROM detail WHERE session_id = ? AND {clause}",
                (session, *args),
            )
            return {r[0]: json.loads(r[1]) for r in rows}
