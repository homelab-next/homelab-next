# SPDX-License-Identifier: Apache-2.0
"""The telemetry status source: a read-only snapshot the store's owner writes and the hub reads.

ADR-0040 decision 2: the status hub does not open the telemetry store's SQLite file.  The store's
owner (``hnx orchestration status-source``, one pass per timer) writes one JSON file beside the
store, whole and atomically; the hub reads that file like any other source
(``hnx status serve --orchestration-source FILE``).  The file is names and numbers only, the
same job records and neutral turn records the store holds, for the last ``days`` days.

``homelabnext.orchestration.status-source/1``::

    {"schema": "homelabnext.orchestration.status-source/1", "written_at": "<ISO>",
     "days": 7, "jobs": [{<agent.job.finished data>}, ...], "turns": {"<gateway_tag>": [...]}}

Jobs are most recently finished first, turns oldest first, as :class:`.store.TelemetryStore`
returns them.  Evolve additively; an incompatible change is ``status-source/2``.

:class:`SourceView` is the hub's side: the read methods of the store the Orchestration page
uses, over the file, re-read when the file changes.  It opens no database.

The deprecated ``--orchestration DB`` flag is served from :func:`open_site` too, so the hub's own
code never touches the store; it goes after one release (ADR-0040 decision 2).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from homelabnext.status.model import iso, parse_iso

from .pages import OrchestrationSite
from .store import TelemetryStore

__all__ = ["SOURCE_SCHEMA", "SourceView", "open_site", "snapshot_text"]

SOURCE_SCHEMA = "homelabnext.orchestration.status-source/1"
DEFAULT_DAYS = 7
MAX_DAYS = 90
DEPRECATION = (
    "hnx status: --orchestration DB is deprecated (ADR-0040): the hub no longer opens the "
    "telemetry store; have its owner write a status source with 'hnx orchestration "
    "status-source' and serve it with --orchestration-source FILE. The flag goes after one release."
)


def snapshot_text(store: TelemetryStore, *, days: int = DEFAULT_DAYS) -> str:
    """The status source for the last ``days`` days of ``store`` (1 to 90), as JSON text."""
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
        raise ValueError(f"days {days!r:.20}: a whole number, 1 to {MAX_DAYS}")
    now = store.clock()
    since = now - days * 86400
    doc = {
        "schema": SOURCE_SCHEMA,
        "written_at": iso(now),
        "days": days,
        "jobs": store.jobs(since=since),
        "turns": store.turns(since=since),
    }
    return json.dumps(doc, sort_keys=True) + "\n"


class SourceView:
    """The store's read methods over a status source file.  Each call checks the file and
    re-reads it only when it changed; a file that is gone or not a status source is
    :class:`ValueError` (a 500 page for the request, never a stale answer)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._seen: tuple[int, int] | None = None
        self._doc: dict[str, Any] = {}
        self._load()  # a bad path is an error when the hub starts

    @property
    def written_at(self) -> float:
        return parse_iso(self._load()["written_at"])

    def _load(self) -> dict[str, Any]:
        try:
            st = self.path.stat()
        except OSError as exc:
            raise ValueError(f"no status source at {self.path} ({type(exc).__name__})") from None
        key = (st.st_mtime_ns, st.st_size)
        if key == self._seen:
            return self._doc
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"{self.path} is not a status source ({type(exc).__name__})") from None
        if (
            not isinstance(doc, dict)
            or doc.get("schema") != SOURCE_SCHEMA
            or not isinstance(doc.get("jobs"), list)
            or not isinstance(doc.get("turns"), dict)
            or not isinstance(doc.get("written_at"), str)
        ):
            raise ValueError(f"{self.path} is not a status source ({SOURCE_SCHEMA})")
        self._seen, self._doc = key, doc
        return doc

    def jobs(self, *, since: float | None = None, limit: int | None = None) -> list[dict[str, Any]]:
        out = [
            j for j in self._load()["jobs"] if since is None or parse_iso(j["finished_at"]) >= since
        ]
        return out[:limit] if limit else out

    def job(self, run_id: str) -> dict[str, Any] | None:
        return next((j for j in self._load()["jobs"] if j.get("run_id") == run_id), None)

    def turns(
        self, tags: Iterable[str] | None = None, *, since: float | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        held: Mapping[str, list[dict[str, Any]]] = self._load()["turns"]
        wanted = None if tags is None else set(tags)
        if since is not None:
            keep = {j["gateway_tag"] for j in self.jobs(since=since)}
            wanted = keep if wanted is None else wanted & keep
        return {t: list(v) for t, v in held.items() if wanted is None or t in wanted}

    def job_turns(self, tag: str) -> list[dict[str, Any]]:
        return list(self._load()["turns"].get(tag, ()))


def open_site(
    *,
    source: str | None,
    legacy_db: str | None,
    clock: Callable[[], float],
    note: Callable[[str], None] = lambda text: None,
) -> OrchestrationSite | None:
    """The Orchestration page for the hub's flags, or None when neither is given.  ``source`` is
    a status source file; ``legacy_db`` the deprecated store path (``note`` gets the deprecation
    text; the store is opened read-only, so nothing is created).  Both is :class:`ValueError`."""
    if source and legacy_db:
        raise ValueError("--orchestration-source and --orchestration are alternatives: give one")
    if source:
        return OrchestrationSite(SourceView(source), clock=clock)
    if legacy_db:
        note(DEPRECATION)
        return OrchestrationSite(
            TelemetryStore(legacy_db, clock=clock, read_only=True), clock=clock
        )
    return None
