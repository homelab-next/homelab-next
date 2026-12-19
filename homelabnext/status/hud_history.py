# SPDX-License-Identifier: Apache-2.0
"""The HUD's value history: one SQLite file of readings over time (the hub itself keeps only the
last 20 changes of state).

The collector writes it (``hnx status collect --hud-history FILE``); the server only reads it
(``hnx status serve --hud-history FILE``).  A request never writes: a page asks for series and
normal ranges through :meth:`HudHistory.series_many` and :meth:`HudHistory.normals`, which open the
file, read, and close it.  No history file means no trend and no normal range, and every page says
so; the hub works as before.

A sample is ``(key, at, value)``: ``key`` is ``source/module/item``, ``at`` whole seconds since the
epoch.  At most one sample per key per :data:`MIN_STEP_S`, and a sample older than :data:`KEEP_S` is
dropped in the transaction that adds new ones.  That is data retention, not a reading changing
state on a date.  A reading the hub cannot read (stale or unknown) is never sampled: its last value
is not news.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from homelabnext._sqlite import transaction

MIN_STEP_S = 300
KEEP_S = 7 * 86400
MAX_POINTS = 300
#: ``normal`` needs the samples to span at least this long and to number at least MIN_SAMPLES
NORMAL_SPAN_S = 86400
MIN_SAMPLES = 100
#: the window a spark shows
WINDOW_S = 86400

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS samples(key TEXT NOT NULL, at INTEGER NOT NULL, value REAL NOT NULL,"
    " PRIMARY KEY(key, at)) WITHOUT ROWID"
)

Point = tuple[int, float]


def key_of(row: Mapping[str, Any]) -> str:
    return f"{row.get('source')}/{row.get('module')}/{row.get('item')}"


def _finite(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    f = float(v)
    return f if math.isfinite(f) else None


def thin(points: Sequence[Point], cap: int = MAX_POINTS) -> list[Point]:
    """At most ``cap`` points, evenly spread, the first and the last kept."""
    n = len(points)
    if n <= cap:
        return list(points)
    return [points[round(i * (n - 1) / (cap - 1))] for i in range(cap)]


def percentile(sorted_values: Sequence[float], q: float) -> float:
    """The ``q`` (0..1) percentile of an ascending list, by linear interpolation."""
    pos = q * (len(sorted_values) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


class HudHistory:
    def __init__(self, path: str | Path, *, clock: Callable[[], float]):
        self.path = Path(path)
        self.clock = clock

    def _open(self):
        # a rollback journal (no -wal or -shm files): a collector and a server of two processes
        # share the file, each waits for the other's short transaction
        return transaction(self.path, journal_mode="DELETE")

    def record(self, observations: Iterable[Mapping[str, Any]]) -> int:
        """One sample per readable reading with a finite value, at most one per key per
        :data:`MIN_STEP_S`; samples older than :data:`KEEP_S` go in the same transaction.  Returns
        the number of samples added."""
        now = int(self.clock())
        rows = []
        for o in observations:
            v = _finite(o.get("value"))
            if v is not None and o.get("state") not in ("stale", "unknown"):
                rows.append((key_of(o), v))
        with self._open() as db:
            db.execute(_SCHEMA)
            db.execute("DELETE FROM samples WHERE at < ?", (now - KEEP_S,))
            recent = {
                k
                for (k,) in db.execute(
                    "SELECT DISTINCT key FROM samples WHERE at > ?", (now - MIN_STEP_S,)
                )
            }
            fresh = {k: v for k, v in rows if k not in recent}
            db.executemany(
                "INSERT OR IGNORE INTO samples(key, at, value) VALUES(?, ?, ?)",
                [(k, now, v) for k, v in fresh.items()],
            )
        return len(fresh)

    def series_many(self, keys: Iterable[str], window_s: int = WINDOW_S) -> dict[str, list[Point]]:
        """The samples of each key in the last ``window_s`` seconds, oldest first, at most
        :data:`MAX_POINTS` each.  A missing file, or one that cannot be read, is no history."""
        wanted = sorted(set(keys))
        if not wanted:
            return {}
        now = int(self.clock())
        out: dict[str, list[Point]] = {}
        for k, pts in self._read(wanted, now - window_s).items():
            out[k] = thin(pts)
        return out

    def series(self, key: str, window_s: int = WINDOW_S) -> list[Point]:
        return self.series_many([key], window_s).get(key, [])

    def normals(self, keys: Iterable[str]) -> dict[str, tuple[float, float]]:
        """The 5th and 95th percentile of the last 7 days for each key that has enough samples:
        at least :data:`MIN_SAMPLES`, spanning at least :data:`NORMAL_SPAN_S`."""
        wanted = sorted(set(keys))
        if not wanted:
            return {}
        out: dict[str, tuple[float, float]] = {}
        for k, pts in self._read(wanted, int(self.clock()) - KEEP_S).items():
            if len(pts) >= MIN_SAMPLES and pts[-1][0] - pts[0][0] >= NORMAL_SPAN_S:
                vs = sorted(v for _, v in pts)
                out[k] = (percentile(vs, 0.05), percentile(vs, 0.95))
        return out

    def normal(self, key: str) -> tuple[float, float] | None:
        return self.normals([key]).get(key)

    def _read(self, keys: Sequence[str], since: int) -> dict[str, list[Point]]:
        if not self.path.is_file():
            return {}
        out: dict[str, list[Point]] = {}
        try:
            with self._open() as db:
                have = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='samples'"
                ).fetchone()
                if not have:
                    return {}
                for i in range(0, len(keys), 500):
                    chunk = keys[i : i + 500]
                    marks = ",".join("?" * len(chunk))
                    for k, at, v in db.execute(
                        f"SELECT key, at, value FROM samples WHERE key IN ({marks}) AND at >= ? "
                        "ORDER BY key, at",
                        (*chunk, since),
                    ):
                        out.setdefault(k, []).append((at, v))
        except Exception:  # a history that cannot be read is no history; a page never fails on it
            return {}
        return out
