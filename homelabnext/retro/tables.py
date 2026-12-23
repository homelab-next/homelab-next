# SPDX-License-Identifier: Apache-2.0
"""The job's tables, their DDL, and every statement that writes: the one place that writes.

The namespace is the constant :data:`NAMESPACE`; no function here or elsewhere takes a namespace
to write to.  Each table is one definition (the ``x-lake`` JSON Schema shape, held in Python and
pinned by golden DDL files), turned into a :class:`~homelabnext.lake.tables.TableSchema`; the DDL,
the in-memory test table and every insert's column list come from that one object.

Versions: version 1 columns never change type or meaning.  A later slice adds optional columns only
(``add_column_sql``), bumps the minor and adds a golden file; :meth:`Store.ensure` never drops or
alters a column.

Every value travels as a bound parameter; a table name is checked against :data:`TABLES` before it
is placed in a statement.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from homelabnext.lake.ddl import engine_ddl
from homelabnext.lake.sqlparams import quote_table
from homelabnext.lake.tables import Column, TableSchema, schema_from_json

from .model import IndicatorRow, RetroError, SightingRow

__all__ = [
    "NAMESPACE",
    "TABLES",
    "TABLE_VERSIONS",
    "Store",
    "ddl",
    "delete_batch_sql",
    "delete_old_sql",
    "delete_range_sql",
    "delete_run_sql",
    "insert_sql",
    "schema",
]

NAMESPACE = "retro"
#: the version of each table's columns; a golden file pins the DDL of each
TABLE_VERSIONS = {
    "indicator": 1,
    "sighting": 1,
    "self_test": 1,
    "ingress_pair": 1,
    "ingress_new": 1,
    "rare_domain": 1,
}
_ID = "https://schemas.example.com/homelabnext/retro/{}/1.0"

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_TS = {"type": "string", "format": "date-time"}


def _doc(name: str, key: list[str], time_column: str, props: dict, required: list[str]) -> dict:
    return {
        "$id": _ID.format(name),
        "type": "object",
        "properties": props,
        "required": required,
        "x-lake": {
            "table": name,
            "key": key,
            "time_column": time_column,
            "partition": f"day({time_column})",
            "ocsf_class_uid": 0,
            "ocsf_version": "0",
        },
    }


_DEFINITIONS: dict[str, dict] = {
    "indicator": _doc(
        "indicator",
        ["indicator_id", "batch_id"],
        "seen_at",
        {
            "indicator_id": _STR,
            "kind": _STR,
            "value": _STR,
            "intel_type": _STR,
            "attribute_id": _INT,
            "batch_id": _STR,
            "status": _STR,
            "reason": _STR,
            "seen_at": _TS,
            "run_id": _STR,
            "tlp": _STR,
            "source": _STR,
        },
        [
            "indicator_id",
            "kind",
            "value",
            "intel_type",
            "attribute_id",
            "batch_id",
            "status",
            "seen_at",
            "run_id",
            "tlp",
            "source",
        ],
    ),
    "sighting": _doc(
        "sighting",
        ["sighting_id"],
        "found_at",
        {
            "sighting_id": _STR,
            "indicator_id": _STR,
            "kind": _STR,
            "value": _STR,
            "event_table": _STR,
            "event_column": _STR,
            "entity_kind": _STR,
            "entity": _STR,
            "events": _INT,
            "entities": _INT,
            "noisy": _BOOL,
            "first_event": _TS,
            "last_event": _TS,
            "window_from": _TS,
            "window_to": _TS,
            "table_oldest": _TS,
            "intel_at": _TS,
            "lag_s": _INT,
            "found_at": _TS,
            "found_how": _STR,
            "caught_at_the_time": _BOOL,
            "batch_id": _STR,
            "run_id": _STR,
            "tlp": _STR,
            "source": _STR,
        },
        [
            "sighting_id",
            "indicator_id",
            "kind",
            "value",
            "event_table",
            "event_column",
            "entity_kind",
            "entity",
            "events",
            "entities",
            "noisy",
            "first_event",
            "last_event",
            "window_from",
            "window_to",
            "intel_at",
            "lag_s",
            "found_at",
            "found_how",
            "caught_at_the_time",
            "batch_id",
            "run_id",
            "tlp",
            "source",
        ],
    ),
    "self_test": _doc(
        "self_test",
        ["uid"],
        "time",
        {
            "uid": _STR,
            "time": _TS,
            "query_hostname": _STR,
            "src_endpoint": {
                "type": "object",
                "properties": {"ip": _STR},
                "required": ["ip"],
            },
            "run_id": _STR,
            "tlp": _STR,
        },
        ["uid", "time", "query_hostname", "src_endpoint", "run_id", "tlp"],
    ),
    # -- the derived feeds (baseline.py)
    "ingress_pair": _doc(
        "ingress_pair",
        ["dst_ip", "port", "protocol"],
        "as_of",
        {
            "dst_ip": _STR,
            "port": _INT,
            "protocol": _STR,
            "first_seen": _TS,
            "last_seen": _TS,
            "days_seen": _INT,
            "connections": _INT,
            "max_sources_day": _INT,
            "as_of": _TS,
            "tlp": _STR,
        },
        [
            "dst_ip",
            "port",
            "protocol",
            "first_seen",
            "last_seen",
            "days_seen",
            "connections",
            "max_sources_day",
            "as_of",
            "tlp",
        ],
    ),
    "ingress_new": _doc(
        "ingress_new",
        ["day", "dst_ip", "port", "protocol"],
        "day",
        {
            "day": _TS,
            "dst_ip": _STR,
            "port": _INT,
            "protocol": _STR,
            "first_seen": _TS,
            "connections": _INT,
            "sources": _INT,
            "found_at": _TS,
            "tlp": _STR,
        },
        [
            "day",
            "dst_ip",
            "port",
            "protocol",
            "first_seen",
            "connections",
            "sources",
            "found_at",
            "tlp",
        ],
    ),
    "rare_domain": _doc(
        "rare_domain",
        ["day", "domain"],
        "day",
        {
            "day": _TS,
            "domain": _STR,
            "hosts": _INT,
            "queries": _INT,
            "first_query": _TS,
            "example_src": _STR,
            "first_listed": _STR,
            "band": _STR,
            "is_dga": _BOOL,
            "found_at": _TS,
            "tlp": _STR,
        },
        ["day", "domain", "hosts", "queries", "first_query", "found_at", "tlp"],
    ),
}
TABLES = tuple(_DEFINITIONS)
_SCHEMAS = {n: schema_from_json(d) for n, d in _DEFINITIONS.items()}


def schema(name: str) -> TableSchema:
    try:
        return _SCHEMAS[name]
    except KeyError:
        raise RetroError(f"not a retro table: {name!r}") from None


def _q(name: str) -> str:
    return quote_table(name)


def _target(name: str, catalog: str) -> str:
    """The quoted ``catalog.retro.table``; only a table of this package passes."""
    if name not in _SCHEMAS:
        raise RetroError(f"not a retro table: {name!r}")
    return _q(f"{catalog}.{NAMESPACE}.{name}")


def ddl(catalog: str) -> list[str]:
    """The namespace, then each table, as ``IF NOT EXISTS`` statements; nothing else."""
    out = [f"CREATE SCHEMA IF NOT EXISTS {_q(catalog)}.{_q(NAMESPACE)}"]
    for name in TABLES:
        out.append(
            engine_ddl(_SCHEMAS[name], catalog=catalog, schema_name=NAMESPACE).strip().rstrip(";")
        )
    return out


def _cell(col: Column, value: Any, params: dict[str, Any], n: list[int]) -> str:
    if value is None:
        if col.required:
            raise RetroError(f"{col.name} is required")
        return "NULL"
    if col.type == "struct":
        if not isinstance(value, Mapping) or any(f.type != "string" for f in col.fields):
            raise RetroError(f"{col.name}: only a struct of text fields is written")
        names = [f.name for f in col.fields]
        if set(value) != set(names):
            raise RetroError(f"{col.name}: the fields are {names}")
        marks = []
        for f in names:
            key = f"p{n[0]}"
            n[0] += 1
            params[key] = str(value[f])
            marks.append(f":{key}")
        rowtype = ", ".join(f'"{f}" VARCHAR' for f in names)
        return f"CAST(ROW({', '.join(marks)}) AS ROW({rowtype}))"
    if col.type == "timestamp" and not (isinstance(value, datetime) and value.tzinfo):
        raise RetroError(f"{col.name}: a time is timezone-aware")
    if col.type == "string" and type(value) is not str:
        raise RetroError(f"{col.name}: text expected")
    if col.type == "long" and type(value) is not int:
        raise RetroError(f"{col.name}: a whole number expected")
    if col.type == "boolean" and type(value) is not bool:
        raise RetroError(f"{col.name}: true or false expected")
    key = f"p{n[0]}"
    n[0] += 1
    params[key] = value
    return f":{key}"


def insert_sql(
    name: str, rows: Sequence[Mapping[str, Any]], *, catalog: str, max_chars: int = 400_000
) -> list[tuple[str, dict[str, Any]]]:
    """``rows`` as ``INSERT`` statements with bound values, each under ``max_chars`` characters.
    A row with a key that is not a column is refused."""
    sch = schema(name)
    cols = sch.columns
    head = (
        f"INSERT INTO {_target(name, catalog)} ({', '.join(_q_col(c.name) for c in cols)}) VALUES "
    )
    out: list[tuple[str, dict[str, Any]]] = []
    batch: list[str] = []
    params: dict[str, Any] = {}
    counter = [0]  # bound names are unique across the whole call
    size = len(head)
    names = {c.name for c in cols}
    for r in rows:
        extra = sorted(set(r) - names)
        if extra:
            raise RetroError(f"{name}: not a column: {', '.join(extra)}")
        local: dict[str, Any] = {}
        tup = "(" + ", ".join(_cell(c, r.get(c.name), local, counter) for c in cols) + ")"
        if batch and size + len(tup) + 2 > max_chars:
            out.append((head + ", ".join(batch), params))
            batch, params, size = [], {}, len(head)
        params.update(local)
        batch.append(tup)
        size += len(tup) + 2
    if batch:
        out.append((head + ", ".join(batch), params))
    return out


def _q_col(name: str) -> str:
    return f'"{name}"'


def delete_batch_sql(name: str, *, catalog: str) -> str:
    """Remove one batch's rows of a table (``:batch``) inside a time range (``:lo`` to ``:hi``),
    so a retried batch starts clean and the delete reads whole day partitions only."""
    if name not in ("indicator", "sighting"):
        raise RetroError(f"a batch has no rows in {name!r}")
    t = _q_col(schema(name).time_column)
    return (
        f'DELETE FROM {_target(name, catalog)} WHERE "batch_id" = :batch '
        f"AND {t} >= :lo AND {t} < :hi"
    )


def delete_run_sql(*, catalog: str) -> str:
    """Remove the self-test rows of one run (``:run``) inside a time range."""
    return (
        f'DELETE FROM {_target("self_test", catalog)} WHERE "run_id" = :run '
        f'AND "time" >= :lo AND "time" < :hi'
    )


_DERIVED = ("ingress_pair", "ingress_new", "rare_domain")


def delete_range_sql(name: str, *, catalog: str) -> str:
    """Remove a derived table's rows from ``:lo`` to ``:hi`` of its time column."""
    if name not in _DERIVED:
        raise RetroError(f"not a derived table: {name!r}")
    t = _q_col(schema(name).time_column)
    return f"DELETE FROM {_target(name, catalog)} WHERE {t} >= :lo AND {t} < :hi"


def delete_old_sql(*, catalog: str) -> str:
    """Remove self-test rows older than ``:hi`` (and not older than ``:lo``): the bounded sweep of
    leftovers."""
    return f'DELETE FROM {_target("self_test", catalog)} WHERE "time" >= :lo AND "time" < :hi'


class Store:
    """The job's tables on the engine.  ``run(sql, params)`` executes one statement (the engine
    signed in as the job); ``write`` is the catalog the namespace is written through, ``read`` the
    one the event tables are read through."""

    def __init__(
        self,
        run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
        *,
        write: str,
        read: str | None = None,
        max_chars: int = 400_000,
    ):
        self._run = run
        self.write = write
        self.read = read or write
        self.max_chars = max_chars

    def table(self, name: str) -> str:
        return _target(name, self.write)

    def ensure(self) -> None:
        for sql in ddl(self.write):
            self._run(sql, {})

    def _insert(self, name: str, rows: Sequence[Mapping[str, Any]]) -> None:
        for sql, params in insert_sql(name, rows, catalog=self.write, max_chars=self.max_chars):
            self._run(sql, params)

    def write_indicators(
        self, rows: Sequence[IndicatorRow], *, day: tuple[datetime, datetime]
    ) -> None:
        """Store rows of one batch (``day`` is the whole UTC day they are stamped with); a retried
        batch is deleted first."""
        for batch_id in dict.fromkeys(r.batch_id for r in rows):
            self._run(
                delete_batch_sql("indicator", catalog=self.write),
                {"batch": batch_id, "lo": day[0], "hi": day[1]},
            )
        self._insert("indicator", [r.as_row() for r in rows])

    def known_indicators(
        self, ids: Sequence[str], *, lo: datetime, hi: datetime
    ) -> set[tuple[str, str]]:
        """``(indicator_id, status)`` of the rows of ``ids`` (one page of them) seen from ``lo`` to
        ``hi``."""
        if not ids:
            return set()
        params: dict[str, Any] = {f"i{n}": i for n, i in enumerate(ids)}
        rows = self._run(
            f'SELECT DISTINCT "indicator_id", "status" FROM {self.table("indicator")} '
            f'WHERE "indicator_id" IN ({", ".join(f":{k}" for k in params)}) '
            'AND "seen_at" >= :lo AND "seen_at" < :hi',
            {**params, "lo": lo, "hi": hi},
        )
        return {(r["indicator_id"], r["status"]) for r in rows}

    def write_sightings(
        self, batch: str, rows: Sequence[SightingRow], *, since: datetime, until: datetime
    ) -> None:
        """Store the sightings of one batch: that batch's rows from ``since`` to ``until`` are
        deleted first, so a retried batch starts clean."""
        self._run(
            delete_batch_sql("sighting", catalog=self.write),
            {"batch": batch, "lo": since, "hi": until},
        )
        self._insert("sighting", [r.as_row() for r in rows])

    def replace(
        self, name: str, rows: Sequence[Mapping[str, Any]], *, lo: datetime, hi: datetime
    ) -> None:
        """Put ``rows`` in place of a derived table's rows from ``lo`` to ``hi``."""
        self._run(delete_range_sql(name, catalog=self.write), {"lo": lo, "hi": hi})
        self._insert(name, rows)

    # -- the negative control's own rows
    def write_self_test(self, row: Mapping[str, Any]) -> None:
        self._insert("self_test", [row])

    def delete_self_test_run(self, run_id: str, *, lo: datetime, hi: datetime) -> None:
        self._run(delete_run_sql(catalog=self.write), {"run": run_id, "lo": lo, "hi": hi})

    def delete_self_test_old(self, *, lo: datetime, hi: datetime) -> None:
        self._run(delete_old_sql(catalog=self.write), {"lo": lo, "hi": hi})

    def delete_indicator_batch(self, batch_id: str, *, lo: datetime, hi: datetime) -> None:
        self._run(
            delete_batch_sql("indicator", catalog=self.write),
            {"batch": batch_id, "lo": lo, "hi": hi},
        )
