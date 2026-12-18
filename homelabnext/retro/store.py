# SPDX-License-Identifier: Apache-2.0
"""The retro store: four tables in the lake's own ``retro`` schema, written by the retro login only.

``indicator``, ``sighting``, ``run`` and ``ruling`` are append only, as the blue planner's tables are
(the login may insert and never update): nothing here changes or removes a row.  An indicator
changes state (queued, then swept or skipped) by a newer row; the newest row of an indicator wins.
A ruling is a row; the newest ruling of a sighting wins and older ones stay as the history.

``run(sql)`` executes one statement and returns its rows.  ``write`` is the engine catalog the
schema is written through and ``read`` the one it is read through (a site may hold the second
read-only); every table name is fully qualified.  Every statement names the ``retro`` schema only: no
``soc`` table is ever a write target and none is read here.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.lake.defence_graph import _cell, _q, literal

from .model import RetroError
from .sweep import read_time

__all__ = ["RULINGS", "TABLES", "RetroStore"]

_TS, _STR, _INT, _BOOL, _LIST = "timestamp(6) with time zone", "varchar", "bigint", "boolean", "array(varchar)"  # fmt: skip
#: what a person may rule on a sighting
RULINGS = ("benign", "confirmed", "needs_case", "wrong_indicator")
STATES = ("queued", "swept", "skipped")
TABLES: dict[str, tuple[tuple[str, str], ...]] = {
    "indicator": (
        ("indicator_id", _STR), ("kind", _STR), ("value", _STR), ("intel_attribute_id", _STR),
        ("intel_type", _STR), ("intel_event_id", _STR), ("learned_at", _TS), ("batch_id", _STR),
        ("state", _STR), ("skip_reason", _STR), ("swept_at", _TS), ("lookback_from", _TS),
        ("lookback_to", _TS), ("tables_short", _LIST), ("recorded_at", _TS), ("run_id", _STR),
        ("source", _STR), ("tlp", _STR),
    ),
    "sighting": (
        ("sighting_id", _STR), ("indicator_id", _STR), ("kind", _STR), ("value", _STR),
        ("found_how", _STR), ("caught_at_the_time", _BOOL), ("table", _STR), ("column", _STR),
        ("entity_kind", _STR), ("entity", _STR), ("first_event", _TS), ("last_event", _TS),
        ("events", _INT), ("learned_at", _TS), ("found_at", _TS), ("lag_s", _INT),
        ("noisy", _BOOL), ("run_id", _STR), ("source", _STR), ("tlp", _STR),
    ),
    "run": (
        ("run_id", _STR), ("started_at", _TS), ("finished_at", _TS), ("status", _STR),
        ("indicators_new", _INT), ("indicators_swept", _INT), ("waiting", _INT),
        ("skipped", _INT), ("skipped_budget", _INT), ("skipped_reasons", _LIST),
        ("statements", _INT), ("statements_failed", _INT), ("seconds", _INT),
        ("sightings_new", _INT), ("watermark", _LIST), ("notes", _LIST), ("source", _STR),
        ("tlp", _STR),
    ),
    "ruling": (
        ("sighting_id", _STR), ("ruling", _STR), ("by", _STR), ("at", _TS), ("note", _STR),
        ("source", _STR), ("tlp", _STR),
    ),
}  # fmt: skip
_DEFAULTS = {"source": "retro", "tlp": "red"}  # ADR-0033: a lab sighting is red
_INSERT_CHUNK = 50
_IN_CHUNK = 200


def _time(value: Any) -> datetime | None:
    return None if value is None else read_time(value)


def _list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        import json

        value = json.loads(value)
    return [str(x) for x in value]


class RetroStore:
    def __init__(
        self,
        run: Callable[[str], list[dict[str, Any]]],
        *,
        write: str,
        read: str | None = None,
        namespace: str = "retro",
    ):
        self._run = run
        self.write, self.read, self.namespace = _q(write), _q(read or write), _q(namespace)

    # -- names and DDL
    def table(self, name: str, *, reading: bool = False) -> str:
        if name not in TABLES:
            raise RetroError(f"not a retro table: {name!r}")
        return f"{self.read if reading else self.write}.{self.namespace}.{_q(name)}"

    def ddl(self) -> list[str]:
        head, tail = "CREATE TABLE IF NOT EXISTS ", " WITH (format = 'PARQUET')"
        return [
            f"{head}{self.table(n)} ({', '.join(f'{_q(c)} {t}' for c, t in cols)}){tail}"
            for n, cols in TABLES.items()
        ]

    def ensure(self) -> None:
        for sql in self.ddl():
            self._run(sql)

    # -- writes (inserts only)
    def insert(self, name: str, rows: Iterable[Mapping[str, Any]]) -> int:
        cols = TABLES[name]
        known = {c for c, _ in cols}
        batch = []
        for row in rows:
            full = {**_DEFAULTS, **row}
            unknown = sorted(set(full) - known)
            if unknown:
                raise RetroError(f"{name}: not a column: {', '.join(unknown)}")
            batch.append("(" + ", ".join(_cell(full.get(c), t) for c, t in cols) + ")")
        head = f"INSERT INTO {self.table(name)} ({', '.join(_q(c) for c, _ in cols)}) VALUES "
        for i in range(0, len(batch), _INSERT_CHUNK):
            self._run(head + ", ".join(batch[i : i + _INSERT_CHUNK]))
        return len(batch)

    # -- reads
    def _t(self, name: str) -> str:
        return self.table(name, reading=True)

    def known_indicator_ids(self, ids: Sequence[str]) -> set[str]:
        """Which of ``ids`` the store already holds in any state."""
        found: set[str] = set()
        for i in range(0, len(ids), _IN_CHUNK):
            part = ids[i : i + _IN_CHUNK]
            marks = ", ".join(literal(x) for x in part)
            rows = self._run(
                f"SELECT DISTINCT indicator_id FROM {self._t('indicator')} "
                f"WHERE indicator_id IN ({marks})"
            )
            found |= {str(r["indicator_id"]) for r in rows}
        return found

    def _current(self, where: str, limit: int | None, order: str = "") -> str:
        t = self._t("indicator")
        q = (
            f"SELECT i.* FROM {t} i WHERE {where} AND NOT EXISTS (SELECT 1 FROM {t} j "
            "WHERE j.indicator_id = i.indicator_id AND (j.recorded_at > i.recorded_at OR "
            "(j.recorded_at = i.recorded_at AND j.state <> 'queued' AND i.state = 'queued')))"
        )
        return q + (f" ORDER BY {order} LIMIT {int(limit)}" if limit else "")

    def queued(self, limit: int) -> list[dict[str, Any]]:
        """The indicators whose newest row says ``queued``, the oldest learned first."""
        rows = self._run(self._current("i.state = 'queued'", limit, "i.learned_at, i.indicator_id"))
        return [self._indicator(r) for r in rows]

    def count_state(self, state: str) -> int:
        rows = self._run(
            self._current(f"i.state = {literal(state)}", None).replace(
                "SELECT i.*", "SELECT count(*) AS n", 1
            )
        )
        return int(rows[0]["n"]) if rows else 0

    def skip_reasons(self) -> dict[str, int]:
        base = self._current("i.state = 'skipped'", None).replace(
            "SELECT i.*", "SELECT i.skip_reason AS reason, count(*) AS n", 1
        )
        rows = self._run(base + " GROUP BY i.skip_reason")
        return {str(r["reason"]): int(r["n"]) for r in rows}

    def swept_since(self, since: datetime) -> int:
        """Indicators swept at or after ``since`` (the day's spend, for the per-day cap)."""
        rows = self._run(
            f"SELECT count(DISTINCT indicator_id) AS n FROM {self._t('indicator')} "
            f"WHERE state = 'swept' AND recorded_at >= {literal(since)}"
        )
        return int(rows[0]["n"]) if rows else 0

    def existing_sighting_ids(self, ids: Sequence[str]) -> set[str]:
        found: set[str] = set()
        for i in range(0, len(ids), _IN_CHUNK):
            marks = ", ".join(literal(x) for x in ids[i : i + _IN_CHUNK])
            rows = self._run(
                f"SELECT sighting_id FROM {self._t('sighting')} WHERE sighting_id IN ({marks})"
            )
            found |= {str(r["sighting_id"]) for r in rows}
        return found

    def sightings(self, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._run(
            f"SELECT * FROM {self._t('sighting')} ORDER BY found_at DESC, sighting_id LIMIT {int(limit)}"
        )
        out = [self._sighting(r) for r in rows]
        latest = self.newest_rulings([s["sighting_id"] for s in out])
        for s in out:
            r = latest.get(s["sighting_id"])
            s["ruling"] = r["ruling"] if r else None
        return out

    def sighting(self, sighting_id: str) -> dict[str, Any] | None:
        rows = self._run(
            f"SELECT * FROM {self._t('sighting')} WHERE sighting_id = {literal(sighting_id)} LIMIT 1"
        )
        return self._sighting(rows[0]) if rows else None

    def indicator_history(self, indicator_id: str) -> list[dict[str, Any]]:
        rows = self._run(
            f"SELECT * FROM {self._t('indicator')} WHERE indicator_id = {literal(indicator_id)} "
            "ORDER BY recorded_at LIMIT 50"
        )
        return [self._indicator(r) for r in rows]

    def rulings(self, sighting_id: str) -> list[dict[str, Any]]:
        """Every ruling of a sighting, the oldest first; the last one stands."""
        rows = self._run(
            f"SELECT * FROM {self._t('ruling')} WHERE sighting_id = {literal(sighting_id)} "
            'ORDER BY "at" LIMIT 1000'
        )
        return [
            {
                "sighting_id": r["sighting_id"], "ruling": r["ruling"], "by": r["by"],
                "at": _time(r["at"]), "note": r.get("note") or "",
            }
            for r in rows
        ]  # fmt: skip

    def newest_rulings(self, ids: Sequence[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for i in range(0, len(ids), _IN_CHUNK):
            marks = ", ".join(literal(x) for x in ids[i : i + _IN_CHUNK])
            rows = self._run(
                f'SELECT sighting_id, ruling, "at" FROM {self._t("ruling")} '
                f"WHERE sighting_id IN ({marks})"
            )
            for r in rows:
                at = _time(r["at"])
                cur = out.get(r["sighting_id"])
                if cur is None or at >= cur["at"]:
                    out[r["sighting_id"]] = {"ruling": r["ruling"], "at": at}
        return out

    def rule(
        self, sighting_id: str, ruling: str, *, by: str, note: str, now: datetime
    ) -> dict[str, Any]:
        """Append a ruling.  It can be given or changed at any time; nothing is edited or removed.
        The row's time is after every earlier ruling of the sighting, so the newest wins."""
        if ruling not in RULINGS:
            raise RetroError(f"a ruling is one of: {', '.join(RULINGS)}")
        if not by.strip():
            raise RetroError("a ruling names who made it (--by)")
        if self.sighting(sighting_id) is None:
            raise RetroError(f"no sighting {sighting_id!r}")
        at = now.astimezone(UTC)
        history = self.rulings(sighting_id)
        if history and at <= history[-1]["at"]:
            at = history[-1]["at"] + timedelta(microseconds=1)
        row = {
            "sighting_id": sighting_id, "ruling": ruling, "by": by.strip()[:120], "at": at,
            "note": note[:2000],
        }  # fmt: skip
        self.insert("ruling", [row])
        return row

    def last_run(self) -> dict[str, Any] | None:
        rows = self._run(f"SELECT * FROM {self._t('run')} ORDER BY started_at DESC, run_id LIMIT 1")
        if not rows:
            return None
        r = dict(rows[0])
        for k in ("started_at", "finished_at"):
            r[k] = _time(r.get(k))
        for k in ("skipped_reasons", "watermark", "notes"):
            r[k] = _list(r.get(k))
        return r

    def count_sightings(self) -> int:
        rows = self._run(f"SELECT count(*) AS n FROM {self._t('sighting')}")
        return int(rows[0]["n"]) if rows else 0

    # -- row shapes
    @staticmethod
    def _indicator(r: Mapping[str, Any]) -> dict[str, Any]:
        d = dict(r)
        for k in ("learned_at", "swept_at", "lookback_from", "lookback_to", "recorded_at"):
            d[k] = _time(d.get(k))
        d["tables_short"] = _list(d.get("tables_short"))
        return d

    @staticmethod
    def _sighting(r: Mapping[str, Any]) -> dict[str, Any]:
        d = dict(r)
        for k in ("first_event", "last_event", "learned_at", "found_at"):
            d[k] = _time(d.get(k))
        d["noisy"], d["caught_at_the_time"] = (
            bool(d.get("noisy")),
            bool(d.get("caught_at_the_time")),
        )
        return d
