# SPDX-License-Identifier: Apache-2.0
"""``TrinoRestLake``: the full ``LakeClient`` over a Trino query engine and an Iceberg REST
catalog, standard library only (:mod:`.trino_http`, :mod:`.rest_catalog`).

Who does what:

* **reads** (``query``, ``named``) go to Trino with server-side parameter binding;
* **metadata** (``list_tables``, ``describe``: schema check, row count, committed marks) comes
  from the REST catalog (Lakekeeper), the system of record for the Iceberg tables;
* **writes** (``write_batch``) validate the whole batch first (the same rules as every adapter),
  skip rows whose content key is already present, append the rest with ``INSERT`` statements
  (an Iceberg commit each, done by Trino through the same catalog), as few as fit under
  ``max_query_length`` characters (Trino refuses a longer query text: ``query.max-length``,
  1,000,000 by default), then record the batch id and the source's high-water mark as table
  properties through the REST catalog.  Each ``INSERT`` is guarded on the server too: it is
  ``INSERT INTO t SELECT * FROM (VALUES ...) AS v WHERE NOT EXISTS (SELECT 1 FROM t WHERE`` the
  content key matches`` and the time is within the statement's own range ``)``, so the same
  statement run twice (a coordinator that took a query whose reply was lost, a client that sent it
  again) appends its rows once, and the engine reads only the day partitions of that range, not
  the whole table (``_inserts`` says why the bound changes nothing a write stores).  Every INSERT of a
  write carries the client tag ``hnx-batch:<digest of the batch id>``
  (:data:`.trino_http.CLIENT_TAGS`), so the engine's query history ties it to its batch;
* **setup** (``ensure_tables``) creates the namespace and the pinned tables with the generated
  Trino DDL and refuses an existing table whose schema differs (``SchemaMismatch``).

A limit worth knowing (a real finding, not a fake): Trino cannot attach properties to the
snapshot it commits, so the rows and the ledger entry are **two** commits, not one as in
``IcebergLake`` (snapshot summary) or ``FakeLake`` (one transaction).  A crash between them leaves
the rows without their ledger entry; a retry of the same batch then writes nothing (every row is
skipped by its content key) but is reported as ``replayed=False`` and the source mark stays at the
previous batch.  No duplicate is written by a retry; only the replay flag and the mark lag.  The
same holds for a crash between the INSERTs of a batch split in several: the retry writes only the
rows not yet present.  The guard is a read of the table's current snapshot, not a lock: two
writers of one table at the same moment could still both append a row (two appends do not
conflict in the table format), which is why one writer per ``(table, source)`` is assumed.  The snapshot recorded is the one whose summary carries the last INSERT's
``trino_query_id``.

Without the lookup (a table named in ``dedupe_lookup_off``): the lookup only supplies the exact
``rows_skipped`` and spares the engine rows it would skip anyway, and it finds a stored copy
whatever its time; the INSERT's guard finds a stored copy only within the statement's own time
range.  Replay after a crash is therefore safe without the lookup exactly when a re-sent row has
the same time as its stored copy (the content key contains the time, or is a digest of a record
that includes it): a crash after any statement k of n leaves k statements' rows stored; the retry
rebuilds the statements from the same rows (their boundaries do not matter: the guard matches on
the content key within the statement's own time range, which always contains the time of every row
of that statement, and a stored copy of a row has that same time) and each row already stored is
skipped by its statement's guard, the rest are appended once.  The counts come from the engine
(``update_count``): ``rows_written`` is what the statements wrote and ``rows_skipped`` is the rest
of the batch.  An engine that reports no update count (or one outside 0..rows offered) makes the
result ``counts_exact=False``: ``rows_written`` is then the rows offered, an upper bound.
A key whose stored copy has a different time than the replayed row (a source that re-sends an
event under one key with a new time) is NOT found by the bounded guard; with the lookup on it is.
That is why the lookup is off per table, never globally.

The guard is not a uniqueness guarantee across writers: two writers' statements each evaluate
``NOT EXISTS`` on the snapshot they read, and both can append.  One writer host per table is a
requirement (the writer's flock keeps two runs on one host apart; nothing keeps two hosts apart), and
for a table without the lookup a second writer can store duplicates.  The one detector is purely
observational: with ``host`` set, each batch ledger entry records the host and the commit time (in
the commit that is made anyway), and a write that finds the table's newest entry from ANOTHER host
within ``FOREIGN_WINDOW_S`` counts it in ``foreign_batches`` and logs it.  It never refuses or raises.
OPTIMIZE and other maintenance rewrite files and insert no rows, so they are not a second writer.

The batch ledger is bounded: each table keeps the newest ``ledger_size`` batch entries (each
numbered by a ``seq``), and the commit that records a batch removes older ones in the same
catalog update.  Iceberg rewrites every property in each metadata file, so an unbounded ledger
would make every commit, and every ``describe``, larger for good.  The per-source marks are one
property each and are kept.  A batch replayed after its entry was dropped is written as nothing
(every row is skipped by its content key) and reported as ``replayed=False``, exactly as in
``IcebergLake`` once its snapshots have expired.
One writer per ``(table, source)`` is assumed, as everywhere in the lake library.

:class:`InsertOnlyLake` is the writer without the catalog: its docstring says what it gives up.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from .base import AdapterBase
from .ddl import _column_sql, _trino_type, add_column_sql, trino_ddl
from .errors import (
    LakeError,
    SchemaMismatch,
    UnknownTable,
    WriteNotSupported,
    check_replay_source,
    claimed_source,
)
from .protocol import Mark, TableInfo, WriteResult
from .rest_catalog import CommitConflict, RestCatalog, current_schema_fields, current_snapshot
from .sqlparams import check_params, to_qmark
from .tables import Column, TableSchema, column_diffs, load_schemas, table_name
from .trino_http import Row, TrinoHTTP, execute_immediate, literal
from .validate import content_key, normalize_rows

__all__ = ["InsertOnlyLake", "TrinoRestLake", "rest_schema_diffs"]

PROP_BATCH = "hnx.batch."
PROP_MARK = "hnx.mark."
#: a newest ledger entry from another host this recent counts as a foreign batch (observation only)
FOREIGN_WINDOW_S = 3600

log = logging.getLogger(__name__)

_QUERY_TOO_LARGE = "QUERY_TEXT_TOO_LARGE"
#: the client tag every INSERT of a write carries, followed by the batch id's digest
BATCH_TAG = "hnx-batch:"
KEY_CHUNK = 500
#: the longest query text sent (key lookups and INSERTs): safely below Trino's default
#: ``query.max-length`` (1,000,000)
MAX_QUERY_LENGTH = 900_000
#: batch ledger entries kept per table (older ones are removed when a batch is recorded)
LEDGER_SIZE = 1000
#: the slack on each side of a statement's own time range in its NOT EXISTS guard.  The bounds
#: are the very values the statement casts its rows from (timestamp(6) with time zone literals in
#: UTC, compared as instants, so neither the session zone nor the day transform can move them):
#: zero would be exact; one second is belt and braces and costs at most one more day partition.
GUARD_MARGIN = timedelta(seconds=1)
#: the longest timestamp literal (a four-digit year), reserved twice in every bounded statement
_TS_LITERAL = len(literal(datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)))
_NS = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
#: setups already done in this process: (catalog root, Trino catalog, namespace, schemas digest).
#: Only the constructor's ``ensure=True`` consults it; an explicit ``ensure_tables()`` always runs.
_ENSURED: set[tuple[str, str, str, str]] = set()


def _time_range(
    s: TableSchema, rows: Iterable[Mapping[str, Any]], pad: timedelta
) -> tuple[datetime, datetime] | None:
    """``(lo, hi)``: the rows' own time range widened by ``pad`` on each side, or ``None`` (no
    bound may be used) when the time column is not a timestamp, a row has no time, or the
    widened range leaves the representable one."""
    if s.column(s.time_column).type != "timestamp":
        return None
    times = [r.get(s.time_column) for r in rows]
    if not times or not all(isinstance(t, datetime) for t in times):
        return None
    try:
        return min(times) - pad, max(times) + pad
    except OverflowError:
        return None


def _qi(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _digest(text: str, n: int) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


# ---------------------------------------------------------------- schema comparison
def _ice_type(t: Any) -> str:
    if isinstance(t, str):
        return {"timestamptz": "timestamp"}.get(t, t)
    kind = t.get("type")
    if kind == "list":
        return f"list<{_ice_type(t.get('element'))}>"
    if kind == "struct":
        return "struct<" + ", ".join(_ice_field(f) for f in t.get("fields") or []) + ">"
    return json.dumps(t, sort_keys=True)


def _ice_field(f: Mapping[str, Any]) -> str:
    return f"{f['name']}: {_ice_type(f['type'])}" + (" not null" if f.get("required") else "")


def _col_text(c: Column, nested_required: bool, top: bool = True) -> str:
    req = c.required and (top or nested_required)
    if c.type == "struct":
        inner = ", ".join(_col_text(f, nested_required, False) for f in c.fields)
        return f"{c.name}: struct<{inner}>" + (" not null" if req else "")
    return f"{c.name}: {c.type}" + (" not null" if req else "")


def rest_schema_diffs(
    expected: TableSchema, fields: Sequence[Mapping[str, Any]], *, nested_required: bool = False
) -> list[str]:
    """Differences between the pinned schema and a REST catalog schema's ``fields``.

    Trino's DDL cannot declare ``NOT NULL`` inside a ``ROW``, so a table it created has every
    struct field optional.  With ``nested_required=False`` (the default) a pinned *required*
    struct field may be optional in the table (the batch validation still refuses a null there);
    a table that is *stricter* than the pinned schema, or differs in any type, is still a diff.
    """
    want = {c.name: _col_text(c, nested_required) for c in expected.columns}
    have = {f["name"]: _ice_field(f) for f in fields}
    return column_diffs(want, have)


# ---------------------------------------------------------------- the lake
class TrinoRestLake(AdapterBase):
    features: tuple[str, ...] = ()
    sql_dialect = "struct"

    def __init__(
        self,
        trino: TrinoHTTP,
        catalog: RestCatalog,
        *,
        namespace: str,
        trino_catalog: str = "iceberg",
        schemas: Iterable[TableSchema] | Mapping[str, TableSchema] | None = None,
        named_queries: Mapping[str, str] | None = None,
        ensure: bool = True,
        evolve_additive: bool = False,
        max_query_length: int = MAX_QUERY_LENGTH,
        ledger_size: int = LEDGER_SIZE,
        dedupe_lookup_off: Collection[str] = (),
        host: str | None = None,
        clock=time.time,
    ):
        if not _NS.fullmatch(namespace):
            raise LakeError(f"namespace must be a lower-case identifier, got {namespace!r}")
        if not isinstance(max_query_length, int) or max_query_length < 1024:
            raise LakeError(
                f"max_query_length must be an integer >= 1024, got {max_query_length!r}"
            )
        self.max_query_length = max_query_length
        #: tables whose ``write_batch`` makes no content-key lookup: the statements' own
        #: ``NOT EXISTS`` guard alone keeps a duplicate out (module docstring, "Without the
        #: lookup"), bounded to each statement's time range.  Every other table (the default:
        #: all) looks the keys up first, over the schema's whole window.
        self.dedupe_lookup_off = frozenset(dedupe_lookup_off)
        #: this writer's host name, recorded in each batch ledger entry (None: nothing recorded, nothing
        #: observed); ``foreign_batches`` counts the writes that found another host's batch just before
        self.host, self._clock, self.foreign_batches = host, clock, 0
        #: ``(from, to)`` of each time the engine refused a statement as too long and the cap was
        #: halved for the rest of this process (the writer records it in its run record)
        self.query_cap_reductions: list[tuple[int, int]] = []
        if not isinstance(ledger_size, int) or ledger_size < 1:
            raise LakeError(f"ledger_size must be a positive integer, got {ledger_size!r}")
        self.ledger_size = ledger_size
        if schemas is None:
            schemas = load_schemas()
        pool = schemas.values() if isinstance(schemas, Mapping) else schemas
        self._schemas = {s.name: s for s in pool}
        self._trino = trino
        self._rest = catalog
        self._ns = namespace
        self._cat = trino_catalog
        self._named = dict(named_queries or {})
        self._evolve = bool(evolve_additive)
        trino.catalog, trino.schema = trino_catalog, namespace
        if ensure and self._setup_key() not in _ENSURED:
            self.ensure_tables()

    def __repr__(self) -> str:
        return f"TrinoRestLake(namespace={self._ns!r})"

    def close(self) -> None:
        pass

    # ---------------------------------------------------------------- setup
    def _fq(self, table: str) -> str:
        return f"{_qi(self._cat)}.{_qi(self._ns)}.{_qi(table)}"

    def _setup_key(self) -> tuple[str, str, str, str]:
        """What one setup covers: the catalog, the Trino catalog, the namespace and the exact
        table definitions (a digest of their DDL), so a lake with other tables is set up again."""
        ddl = "\n".join(
            trino_ddl(self._schemas[n], catalog=self._cat, schema_name=self._ns)
            for n in sorted(self._schemas)
        )
        return (self._rest.root, self._cat, self._ns, _digest(ddl, 64))

    def ensure_tables(self, names: Iterable[str] | None = None) -> None:
        """Create the namespace and missing tables; refuse a table whose schema differs.

        Always runs (a table dropped since an earlier setup is created again); the constructor
        skips it when this process already set up the same catalog, namespace and tables."""
        self._trino.execute(f"CREATE SCHEMA IF NOT EXISTS {_qi(self._cat)}.{_qi(self._ns)}")
        for n in names if names is not None else sorted(self._schemas):
            s = self._schema(n)
            ddl = trino_ddl(s, catalog=self._cat, schema_name=self._ns).strip().rstrip(";")
            self._trino.execute(ddl)
            meta = self._rest.load_table(self._ns, s.name)
            if self._evolve:
                meta = self._add_missing_optional(s, meta)
            self._check_schema(s, meta)
        if names is None:
            _ENSURED.add(self._setup_key())

    def _add_missing_optional(self, s: TableSchema, meta: Mapping[str, Any]) -> Mapping[str, Any]:
        """With ``evolve_additive``: add the pinned OPTIONAL columns an existing table lacks
        (``ADD COLUMN``, nothing else), only when that is the table's whole difference; any other
        difference is left for the schema check to refuse.  A new nullable column changes no row."""
        have = {f["name"] for f in current_schema_fields(meta)}
        missing = [c for c in s.columns if c.name not in have]
        if not missing or any(c.required for c in missing):
            return meta
        rest = rest_schema_diffs(s, current_schema_fields(meta))
        if len(rest) != len(missing) or not all(d.startswith("missing column:") for d in rest):
            return meta
        for c in missing:
            self.query(add_column_sql(c, catalog=self._cat, schema_name=self._ns, table=s.name))
        return self._rest.load_table(self._ns, s.name)

    def _schema(self, table: str) -> TableSchema:
        n = table_name(table)
        try:
            return self._schemas[n]
        except KeyError:
            raise UnknownTable(f"unknown table {n!r}; known: {sorted(self._schemas)}") from None

    @staticmethod
    def _check_schema(s: TableSchema, meta: Mapping[str, Any]) -> None:
        diffs = rest_schema_diffs(s, current_schema_fields(meta))
        if diffs:
            raise SchemaMismatch(s.name, diffs)

    def _meta(self, s: TableSchema) -> dict[str, Any]:
        try:
            meta = self._rest.load_table(self._ns, s.name)
        except UnknownTable:
            raise UnknownTable(f"table {s.name!r} does not exist; call ensure_tables()") from None
        self._check_schema(s, meta)
        return meta

    # ---------------------------------------------------------------- LakeClient
    def query(self, sql: str, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        bound = check_params(sql, params)
        text, args = to_qmark(sql, bound)
        return self._trino.execute(text, args).rows

    def list_tables(self) -> list[str]:
        have = set(self._rest.list_tables(self._ns))
        return sorted(n for n in self._schemas if n in have)

    def expire_snapshots(
        self,
        table: str,
        *,
        keep: int = 0,
        max_age_ms: int = 0,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Expire the table's old snapshots through the catalog (metadata only: no data, manifest
        or metadata file is deleted; orphan files are a separate maintenance).

        A snapshot is expired when it is beyond the newest ``keep`` (0: no count limit) or older
        than ``max_age_ms`` (0: no age limit); the snapshot ``main`` points at is never expired.
        Only a table whose refs are exactly ``{main}`` is touched: a tag or a branch pins history
        this method does not judge, so it is refused (``skipped`` says so). The commit asserts
        the table uuid and that ``main`` is unchanged, so a concurrent commit makes it retry on
        fresh metadata. Returns ``{"expired", "kept", "before", "skipped"}``."""
        s = self._schema(table)
        if keep < 0 or max_age_ms < 0:
            raise LakeError("expire_snapshots: keep and max_age_ms must not be negative")
        if not keep and not max_age_ms:
            raise LakeError("expire_snapshots: give keep or max_age_ms (nothing to expire by)")
        now = int(time.time() * 1000) if now_ms is None else now_ms
        for attempt in range(3):
            meta = self._rest.load_table(self._ns, s.name)
            snaps = list(meta.get("snapshots") or [])
            out: dict[str, Any] = {"expired": 0, "kept": len(snaps), "before": len(snaps)}
            refs = meta.get("refs") or {}
            if set(refs) != {"main"}:
                out["skipped"] = f"refs other than main only: {sorted(refs) or 'no main'}"
                return out
            main = refs["main"].get("snapshot-id")

            def stamp(
                x: Mapping[str, Any],
            ) -> int:  # a snapshot without a time reads as new: never aged out
                return int(x.get("timestamp-ms", now))

            order = sorted(snaps, key=stamp, reverse=True)
            newest = {x["snapshot-id"] for x in order[:keep]}
            drop = [
                x["snapshot-id"]
                for x in order
                if x["snapshot-id"] != main
                and (
                    (keep and x["snapshot-id"] not in newest)
                    or (max_age_ms and now - stamp(x) > max_age_ms)
                )
            ]
            if not drop:
                return out
            try:
                after = self._rest.remove_snapshots(
                    self._ns,
                    s.name,
                    drop,
                    main_snapshot_id=main,
                    table_uuid=str(meta.get("table-uuid")),
                )
            except CommitConflict:
                if attempt == 2:
                    raise
                continue
            out["expired"] = len(drop)
            out["kept"] = len(after.get("snapshots") or []) if after else len(snaps) - len(drop)
            return out
        return out  # pragma: no cover - the loop returns or raises

    def describe(self, table: str) -> TableInfo:
        s = self._schema(table)
        meta = self._meta(s)
        snap = current_snapshot(meta)
        count: int | None = 0
        if snap is not None:
            total = (snap.get("summary") or {}).get("total-records")
            if total is not None:
                count = int(total)
            else:
                (row,) = self.query(f"SELECT count(*) AS n FROM {self._fq(s.name)}")
                count = int(row["n"])
        committed: dict[str, Mark] = {}
        for k, v in sorted((meta.get("properties") or {}).items()):
            if not k.startswith(PROP_MARK):
                continue
            try:
                doc = json.loads(v)
                committed[str(doc["source"])] = Mark(
                    str(doc["batch_id"]), doc.get("high_water"), doc.get("snapshot_id")
                )
            except (ValueError, KeyError, TypeError):
                raise LakeError(f"table {s.name!r}: unreadable mark property {k!r}") from None
        return TableInfo(
            s.name,
            s.schema_id,
            s.columns,
            s.key,
            count,
            None if snap is None else str(snap["snapshot-id"]),
            committed,
        )

    def _existing_keys(self, s: TableSchema, rows: list[dict[str, Any]]) -> set[tuple]:
        found: set[tuple] = set()
        for sql, args in self._key_lookups(s, rows):
            for r in self._trino.execute(sql, args).rows:
                found.add(tuple(r[k] for k in s.key))
        return found

    @staticmethod
    def _lookup_range(
        s: TableSchema, rows: list[dict[str, Any]]
    ) -> tuple[datetime, datetime] | None:
        """The time range the content-key lookups of ``rows`` may be bounded to, or ``None``
        (the whole table).  Exact when the key holds the time column (equal keys, equal times);
        otherwise only for a schema that opts in with ``x-lake.dedupe_window_hours``, which
        accepts that a key stored more than that many hours outside the batch's own range is not
        found (``homelabnext/lake/README.md``, "Content-key lookup")."""
        if s.time_column in s.key:
            return _time_range(s, rows, timedelta(0))
        if s.dedupe_window_hours is not None:
            return _time_range(s, rows, timedelta(hours=s.dedupe_window_hours))
        return None

    def _key_lookups(self, s: TableSchema, rows: list[dict[str, Any]]) -> list[tuple[str, list]]:
        """The content-key lookups for ``rows``: at most ``KEY_CHUNK`` keys each, and each
        query text (as sent) within ``max_query_length``, like the INSERTs; bounded to
        :meth:`_lookup_range` when there is one (its two bounds come first in each one's args)."""
        keys = sorted({content_key(s, r) for r in rows}, key=repr)
        cols = ", ".join(_qi(k) for k in s.key)
        head = f"SELECT {cols} FROM {self._fq(s.name)} WHERE "
        bound = self._lookup_range(s, rows)
        lead: list[Any] = []
        close = ""
        if bound is not None:
            tc = _qi(s.time_column)
            head += f"{tc} >= ? AND {tc} <= ? AND ("
            lead, close = list(bound), ")"
        if len(s.key) == 1:
            one, sep = "?", ", "
            head += f"{_qi(s.key[0])} IN ("

            def text(n: int) -> str:
                return head + ", ".join("?" for _ in range(n)) + ")" + close
        else:
            one, sep = "(" + " AND ".join(f"{_qi(k)} = ?" for k in s.key) + ")", " OR "

            def text(n: int) -> str:
                return head + sep.join(one for _ in range(n)) + close

        # the frame, the bounds and one spare separator
        base = len(execute_immediate(text(0), [*lead, None]))
        per = len(one) + len(sep)
        out: list[tuple[str, list]] = []
        n, args, size = 0, list(lead), base
        for k in keys:
            cost = per + sum(len(literal(v)) + 2 for v in k)
            if base + cost > self.max_query_length:
                raise LakeError(
                    f"a content key of {s.name!r} needs {base + cost} characters of query text,"
                    f" more than max_query_length ({self.max_query_length})"
                )
            if n and (n >= KEY_CHUNK or size + cost > self.max_query_length):
                out.append((text(n), args))
                n, args, size = 0, list(lead), base
            n, size = n + 1, size + cost
            args.extend(k)
        if n:
            out.append((text(n), args))
        return out

    @staticmethod
    def _value(c: Column, v: Any) -> Any:
        if v is None:
            return None
        if c.type == "struct":
            return Row(TrinoRestLake._value(f, v.get(f.name)) for f in c.fields)
        if c.type.startswith("list<"):
            return list(v)
        return v

    def write_batch(
        self,
        table: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        idempotency_key: str,
        source: str | None = None,
        high_water: str | None = None,
        expect_source: str | None = None,
    ) -> WriteResult:
        if not idempotency_key:
            raise LakeError("idempotency_key must be a non-empty string")
        claimed = claimed_source(source, expect_source)  # refuses a contradictory pair
        s = self._schema(table)
        norm = normalize_rows(s, rows)  # the whole batch is validated before anything is sent
        meta = self._meta(s)
        prior = (meta.get("properties") or {}).get(PROP_BATCH + _digest(idempotency_key, 32))
        if prior is not None:
            entry = json.loads(prior)
            check_replay_source(
                s.name,
                idempotency_key,
                entry.get("source"),
                claimed,
            )
            return WriteResult(len(norm), 0, len(norm), True, entry.get("snapshot_id"))
        fresh = self._fresh(table, s, norm)
        if not fresh:  # nothing new: no commit (same as the other adapters)
            return WriteResult(len(norm), 0, len(norm), False, None)
        self._observe_foreign(s, meta)
        query_id, written, exact = self._append(s, fresh, idempotency_key)
        snap_id = self._record(s, query_id, idempotency_key, source, high_water)
        return WriteResult(len(norm), written, len(norm) - written, False, snap_id, exact)

    def _fresh(
        self, table: str, s: TableSchema, norm: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """``norm`` without the rows whose key is stored (when the table is looked up) or repeats."""
        fresh: list[dict[str, Any]] = []
        if norm:
            have: set[tuple] = set()
            while table not in self.dedupe_lookup_off:
                try:
                    have = self._existing_keys(s, norm)
                    break
                except LakeError as exc:
                    if not self._halve_cap(s, exc):
                        raise
            seen: set[tuple] = set()
            for r in norm:
                k = content_key(s, r)
                if k in have or k in seen:
                    continue
                seen.add(k)
                fresh.append(r)
        return fresh

    def _append(
        self, s: TableSchema, fresh: list[dict[str, Any]], idempotency_key: str
    ) -> tuple[str, int, bool]:
        """``fresh`` in guarded INSERTs: the last query id, the rows written, whether counted."""
        query_id, written, exact = "", 0, True
        before = 0
        tags = (BATCH_TAG + _digest(idempotency_key, 32),)
        while True:  # a statement the engine refuses as too long: halve the cap, cut again
            written = 0
            try:
                for sql, args in self._inserts(
                    s, fresh
                ):  # the ledger is written once, after the last
                    offered = (len(args) - (2 if sql.endswith(" <= ?)") else 0)) // len(s.columns)
                    res = self._trino.execute(sql, args, client_tags=tags)
                    query_id = res.query_id
                    # the server's own count: a row the NOT EXISTS guard skipped was not written
                    n = res.update_count
                    if n is None or not 0 <= n <= offered:
                        log.warning(
                            "%s: the engine's insert count %r is not within 0..%d rows offered; "
                            "counting the rows offered (counts_exact=False)",
                            s.name,
                            n,
                            offered,
                        )
                        exact, n = False, offered
                    written += n
                break
            except LakeError as exc:
                if not self._halve_cap(s, exc):
                    raise
                # the statements of the failed attempt wrote ``written`` rows (as far as the engine
                # said); the next attempt cuts the SAME rows again and its guard skips those.  The
                # totals of the attempts are added, never the attempts' rows, and the result is
                # inexact: a statement the engine refused may have landed without a reply
                before, exact = before + written, False
        written = min(before + written, len(fresh))
        return query_id, written, exact

    def _halve_cap(self, s: TableSchema, exc: LakeError) -> bool:
        """Handle the engine's "query text too long" refusal: its ``query.max-length`` is below
        ``max_query_length`` (another host, another setting).  Halve the cap for the rest of this
        process and say so; False when the error is another one or the cap cannot go lower.  A
        statement is cut again from the same rows: the guard skips what earlier statements stored."""
        if getattr(exc, "error_name", "") != _QUERY_TOO_LARGE or self.max_query_length <= 1024:
            return False
        new = max(1024, self.max_query_length // 2)
        log.warning(
            "%s: the engine refused a statement over its query.max-length; max_query_length "
            "%d -> %d for this process",
            s.name,
            self.max_query_length,
            new,
        )
        self.query_cap_reductions.append((self.max_query_length, new))
        self.max_query_length = new
        return True

    def _observe_foreign(self, s: TableSchema, meta: Mapping[str, Any]) -> None:
        """Count (and log) a table whose newest batch came from another host within
        :data:`FOREIGN_WINDOW_S`.  Observation only: it never refuses, raises or waits."""
        if self.host is None:
            return
        try:
            ledger = _ledger(meta.get("properties") or {}, exclude="")
            if not ledger:
                return
            last = json.loads(meta["properties"][ledger[-1][1]])
            other, at = last.get("host"), float(last.get("at"))
            if (
                other is None
                or other == self.host
                or not 0 <= self._clock() - at < FOREIGN_WINDOW_S
            ):
                return
        except (ValueError, TypeError, KeyError, AttributeError):
            return
        self.foreign_batches += 1
        log.warning(
            "%s: the newest batch was committed by host %r %d s ago; this writer is %r "
            "(one writer host per table: a second writer can store duplicates)",
            s.name,
            other,
            int(self._clock() - at),
            self.host,
        )

    def _inserts(self, s: TableSchema, rows: list[dict[str, Any]]) -> list[tuple[str, list[Any]]]:
        """``rows`` as guarded INSERT statements (``INSERT INTO t (cols) SELECT * FROM (VALUES
        ...) AS v (cols) WHERE NOT EXISTS`` a row of ``t`` with ``v``'s content key) whose query
        text (as sent: ``EXECUTE IMMEDIATE '<sql>' USING <literals>``) stays within
        ``max_query_length``; refuses a row that alone exceeds it before anything is sent.

        Each statement's guard is also bounded to the statement's own time range (its rows'
        min and max time, :data:`GUARD_MARGIN` either side, the last two args), so the engine
        reads only those day partitions instead of the whole table.  That is the same guard: run
        again, the statement finds its own rows, which lie in its own range, and appends nothing;
        a key stored at another time is the client lookup's to find (``write_batch`` looks over
        the whole table unless the schema opts out), and the guard's only other duty, a row a
        concurrent writer added in between, is outside the one-writer assumption.  A statement
        with a row whose time is missing keeps the unbounded guard."""
        cols = ", ".join(_qi(c.name) for c in s.columns)
        one = "(" + ", ".join(f"CAST(? AS {_trino_type(c)})" for c in s.columns) + ")"
        fq = self._fq(s.name)
        match = " AND ".join(f"{_qi('t')}.{_qi(k)} = {_qi('v')}.{_qi(k)}" for k in s.key)
        tc = f"{_qi('t')}.{_qi(s.time_column)}"
        head = f"INSERT INTO {fq} ({cols}) SELECT * FROM (VALUES "
        guard = (
            f") AS {_qi('v')} ({cols}) WHERE NOT EXISTS"
            f" (SELECT 1 FROM {fq} AS {_qi('t')} WHERE {match}"
        )
        bounded, plain = guard + f" AND {tc} >= ? AND {tc} <= ?)", guard + ")"
        # the frame, head, the longer tail, one ", " spare and the two longest bound literals
        base = len(execute_immediate(head + bounded, [None])) + 2 * (_TS_LITERAL + 2)
        out: list[tuple[str, list[Any]]] = []

        def emit(chunk: list[dict[str, Any]], args: list[Any]) -> None:
            values = ", ".join(one for _ in chunk)
            bound = _time_range(s, chunk, GUARD_MARGIN)
            if bound is None:
                out.append((head + values + plain, args))
            else:
                out.append((head + values + bounded, [*args, *bound]))

        chunk: list[dict[str, Any]] = []
        args: list[Any] = []
        size = base
        for r in rows:
            vals = [self._value(c, r[c.name]) for c in s.columns]
            # one more "(CAST(...), ...)" (with its ", ") in the quoted SQL, and its literals
            cost = len(literal(one)) + sum(len(literal(v)) + 2 for v in vals)
            if base + cost > self.max_query_length:
                raise LakeError(
                    f"a row of {s.name!r} needs {base + cost} characters of query text, more"
                    f" than max_query_length ({self.max_query_length})"
                )
            if chunk and size + cost > self.max_query_length:
                emit(chunk, args)
                chunk, args, size = [], [], base
            chunk.append(r)
            size += cost
            args.extend(vals)
        if chunk:
            emit(chunk, args)
        return out

    def _record(
        self,
        s: TableSchema,
        query_id: str,
        batch_id: str,
        source: str | None,
        high_water: str | None,
    ) -> str | None:
        for attempt in range(4):
            meta = self._rest.load_table(self._ns, s.name)
            snap = next(
                (
                    x
                    for x in meta.get("snapshots") or []
                    if (x.get("summary") or {}).get("trino_query_id") == query_id
                ),
                None,
            ) or current_snapshot(meta)
            snap_id = None if snap is None else str(snap["snapshot-id"])
            key = PROP_BATCH + _digest(batch_id, 32)
            ledger = _ledger(meta.get("properties") or {}, exclude=key)
            seq = max((n for n, _ in ledger), default=0) + 1
            props = {
                key: json.dumps(
                    {
                        "batch_id": batch_id,
                        "snapshot_id": snap_id,
                        "seq": seq,
                        "source": source,
                        **(
                            {}
                            if self.host is None
                            else {"host": self.host, "at": int(self._clock())}
                        ),
                    },
                    sort_keys=True,
                )
            }
            keep = self.ledger_size - 1  # the entry recorded now is the newest
            removals = [k for _, k in ledger[: max(0, len(ledger) - keep)]]
            if source is not None:
                props[PROP_MARK + _digest(source, 24)] = json.dumps(
                    {
                        "source": source,
                        "batch_id": batch_id,
                        "high_water": high_water,
                        "snapshot_id": snap_id,
                    },
                    sort_keys=True,
                )
            try:
                self._rest.set_properties(
                    self._ns,
                    s.name,
                    props,
                    table_uuid=str(meta.get("table-uuid")),
                    removals=removals,
                )
                return snap_id
            except CommitConflict:
                if attempt == 3:
                    raise
        return None  # pragma: no cover - the loop returns or raises


def _ledger(props: Mapping[str, Any], *, exclude: str) -> list[tuple[int, str]]:
    """The batch ledger entries of ``props`` (but ``exclude``) as ``(seq, key)``, oldest first;
    an entry written before entries were numbered (or unreadable) counts as the oldest."""
    out = []
    for k, v in props.items():
        if not k.startswith(PROP_BATCH) or k == exclude:
            continue
        try:
            seq = int(json.loads(v).get("seq") or 0)
        except (ValueError, TypeError, AttributeError):
            seq = 0
        out.append((seq, k))
    return sorted(out)


class InsertOnlyLake(TrinoRestLake):
    """A writer with one entrance: the query engine, and no catalog.  It needs SELECT and INSERT on
    a table that exists and nothing else: it creates, alters, drops and maintains nothing.

    ``write_batch`` reads the table's columns (``SHOW COLUMNS``; a missing table is
    ``UnknownTable``, another set of columns or types ``SchemaMismatch``, both before any row is
    sent), looks the keys up and appends the missing rows with the guarded INSERT of the module
    docstring (ADR-0053).  Refused: the source mark arguments, ``ensure_tables``,
    ``list_tables``, ``describe`` and ``expire_snapshots``.

    What is lost against the ledger mode: there is no record of a batch.  A replay writes nothing
    only because every key is found (``replayed`` is always False), no source mark is kept, and
    no other writer is noticed.  The rows' safety is the content key alone, and the guard reads a
    snapshot, it takes no lock.  So a row lands twice when two writers send the same key at the
    same moment, or when a statement whose answer was lost commits after the retry's guard has
    read the table and before the retry commits.  A reader sees it as one key twice
    (``GROUP BY`` the key ``HAVING count(*) > 1``).  A stored copy whose time differs from the
    sent row's is found by the lookup only, as in the ledger mode."""

    def __init__(self, engine: Any, *, engine_catalog: str | None = None, **options: Any):
        # no catalog: every method that would use it is refused below
        super().__init__(engine, None, ensure=False, **options)  # type: ignore[arg-type]
        if engine_catalog is not None:
            self._cat = engine.catalog = engine_catalog

    def __repr__(self) -> str:
        return f"InsertOnlyLake(namespace={self._ns!r})"

    @staticmethod
    def _refused(what: str) -> WriteNotSupported:
        return WriteNotSupported(
            f"{what} needs the lake's catalog, and this lake writes through the query engine only"
        )

    def ensure_tables(self, names: Iterable[str] | None = None) -> None:
        raise self._refused("making or changing a table")

    def list_tables(self) -> list[str]:
        raise self._refused("list_tables")

    def describe(self, table: str) -> TableInfo:
        raise self._refused("describe")

    def expire_snapshots(self, *args: Any, **kwargs: Any) -> Any:
        raise self._refused("maintenance")

    def check_columns(self, table: str) -> None:
        """``UnknownTable`` or ``SchemaMismatch`` unless the table is there with the schema's
        columns; asked of the engine, nothing written."""
        self._check_columns(self._schema(table))

    def _check_columns(self, s: TableSchema) -> None:
        def plain(text: str) -> str:
            return text.replace('"', "").lower()

        rows = self.query(f"SHOW COLUMNS FROM {self._fq(s.name)}")
        want = {c.name: plain(_column_sql(c)) for c in s.columns}
        have = {r["Column"]: plain(f"{r['Column']} {r['Type']}") for r in rows}
        if diffs := column_diffs(want, have):
            raise SchemaMismatch(s.name, diffs)

    def write_batch(
        self,
        table: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        idempotency_key: str,
        source: str | None = None,
        high_water: str | None = None,
        expect_source: str | None = None,
    ) -> WriteResult:
        if not idempotency_key:
            raise LakeError("idempotency_key must be a non-empty string")
        if source is not None or high_water is not None or expect_source is not None:
            raise self._refused("a source mark")
        s = self._schema(table)
        norm = normalize_rows(s, rows)  # the whole batch is validated before anything is sent
        if not norm:
            return WriteResult(0, 0, 0, False, None)
        self._check_columns(s)
        fresh = self._fresh(table, s, norm)
        _, written, exact = self._append(s, fresh, idempotency_key) if fresh else ("", 0, True)
        return WriteResult(len(norm), written, len(norm) - written, False, None, exact)
