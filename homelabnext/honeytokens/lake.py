# SPDX-License-Identifier: Apache-2.0
"""``hnx honeytokens lake`` (ADR-0047 decision 10, docs/honeytokens.md): a planted value in a lake
column it was not planted in.

The lake is never asked to hash.  The query engine keeps the text of every statement, its parameters
included, so a statement that carried the digest key or a digest would hand both to whoever may
read the query history.  The statements here name declared tables, columns and a time window and
nothing else; the distinct values come back, bounded, and are digested in this process.

What is printed, stored and filed holds table and column names, token ids and kinds: never a
value, a digest, the key or a server's error message (which can quote a value).  A read that was
cut or failed is said, and the run is then not clean.
"""

from __future__ import annotations

import datetime
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext.broker.common import ManifestError
from homelabnext.broker.decoys import MAX_SET_BYTES, Decoys, _parse_set
from homelabnext.events.publisher import PublishResult
from homelabnext.lake.defence_graph import literal

from . import MIN_KEY_BYTES, HoneytokenError, Store, parse_placements, zone_of
from .collect import LAKE_SOURCE, collect

CREDENTIAL_REF = "secret:honeytokens/lake-password"
MAX_VALUES, MAX_CHARS, DEADLINE_S = 100_000, 65_536, 600
#: how far before a table's mark the next read starts, for rows that reach the lake late
OVERLAP_S = 3600
_READ_TO = "honeytokens/lake_read_to/"
_SEEN = "honeytokens/lake/"
_NAME = r"[a-z_][a-z0-9_]{0,62}"
#: ``namespace.table``; it is also the event's ``action``, so at most 64 characters
_TABLE = re.compile(rf"{_NAME}\.{_NAME}")
#: a column, or a field of a struct column
_COLUMN = re.compile(rf"{_NAME}(\.{_NAME}){{0,2}}")
_CATALOG = re.compile(_NAME)
_ERROR_NAME = re.compile(r"[A-Z0-9_]{1,64}")
_KEYS = {
    "enabled", "lake", "canary_zone", "digest_key", "digests", "placements", "tables",
    "max_values", "max_chars", "deadline_s", "overlap_s",
}  # fmt: skip

#: ``(statement, most rows) -> (rows, cut)``
Read = Callable[[str, int], "tuple[Sequence[Mapping[str, Any]], bool]"]


@dataclass(frozen=True)
class Table:
    name: str
    columns: tuple[str, ...]
    time_column: str = "time"


def tables_of(declared: Any) -> list[Table]:
    """The declared tables.  Every name is a plain identifier: they go into the statement."""
    if not isinstance(declared, list) or not declared:
        raise HoneytokenError("tables: at least one {table, columns}")
    out = []
    for i, t in enumerate(declared):
        where = f"tables[{i}]"
        if not isinstance(t, Mapping) or set(t) - {"table", "columns", "time_column"}:
            raise HoneytokenError(f"{where}: table, columns and time_column only")
        name, columns, clock = t.get("table"), t.get("columns"), t.get("time_column", "time")
        if not (isinstance(name, str) and _TABLE.fullmatch(name) and len(name) <= 64):
            raise HoneytokenError(f"{where}.table: namespace.table, lower-case identifiers")
        if not (
            isinstance(columns, list)
            and columns
            and all(isinstance(c, str) and _COLUMN.fullmatch(c) for c in columns)
        ):
            raise HoneytokenError(f"{where}.columns: lower-case column identifiers")
        if not (isinstance(clock, str) and _CATALOG.fullmatch(clock)):
            raise HoneytokenError(f"{where}.time_column: a lower-case identifier")
        out.append(Table(name, tuple(columns), clock))
    return out


def planted(records: Sequence[Mapping[str, Any]]) -> dict[str, set[tuple[str, str]]]:
    """``{token id: {(table, column)}}`` of the tokens planted in the lake.  A ``ref`` names each
    place as ``namespace.table:column[:column]``, spaces between places.  The ``:`` is required: an
    older ``namespace.table.row`` must not be read as a column and hide what is there."""
    out = {}
    for r in records:
        if r["planted_in"]["type"] != "lake-row":
            continue
        places: set[tuple[str, str]] = set()
        for item in r["planted_in"]["ref"].split() or [""]:
            table, _, rest = item.partition(":")
            columns = rest.split(":")
            if not (_TABLE.fullmatch(table) and all(_COLUMN.fullmatch(c) for c in columns)):
                raise HoneytokenError(
                    f"{r['id']}: a lake-row ref is namespace.table:column, one for each place"
                )
            places |= {(table, c) for c in columns}
        out[r["id"]] = places
    return out


def _quoted(name: str) -> str:
    return ".".join(f'"{part}"' for part in name.split("."))


def statement(
    catalog: str,
    table: Table,
    column: str,
    since: datetime.datetime,
    until: datetime.datetime,
    max_values: int,
    max_chars: int,
) -> str:
    """One column's distinct values of the window: one row and one character past each bound, so
    that a cut shows."""
    col, clock = _quoted(column), _quoted(table.time_column)
    return (
        f"SELECT DISTINCT substr(CAST({col} AS varchar), 1, {int(max_chars) + 1}) AS v "
        f"FROM {_quoted(catalog)}.{_quoted(table.name)} "
        f"WHERE {clock} >= {literal(since)} AND {clock} < {literal(until)} "
        f"AND {col} IS NOT NULL LIMIT {int(max_values) + 1}"
    )


def scan(
    read: Read,
    detector: Decoys,
    tables: Sequence[Table],
    own: Mapping[str, set[tuple[str, str]]],
    *,
    catalog: str,
    since: Mapping[str, datetime.datetime],
    until: datetime.datetime,
    max_values: int = MAX_VALUES,
    max_chars: int = MAX_CHARS,
) -> tuple[dict[tuple[str, str], str], list[str], set[str]]:
    """``({(table, token id): kind}, what was not measured, the tables not read whole)``; each
    table is read from its ``since``."""
    found: dict[tuple[str, str], str] = {}
    problems: list[str] = []
    unread: set[str] = set()
    if not _CATALOG.fullmatch(catalog):
        raise HoneytokenError("lake.catalog: a lower-case identifier")
    for table in tables:
        for column in table.columns:
            where = f"{table.name}.{column}"
            sql = statement(catalog, table, column, since[table.name], until, max_values, max_chars)
            try:
                rows, cut = read(sql, max_values + 1)
                values = [r["v"] for r in rows]
            except Exception as exc:  # the class and the server's code only, never its message
                code = str(getattr(exc, "error_name", ""))
                code = code if _ERROR_NAME.fullmatch(code) else type(exc).__name__
                problems.append(f"could not measure {where} ({code})")
                unread.add(table.name)
                continue
            if cut or len(values) > max_values:
                problems.append(f"cut: {where} has more than {max_values} distinct values")
                unread.add(table.name)
            long = False
            for v in values[:max_values]:
                if not isinstance(v, str):
                    continue
                long = long or len(v) > max_chars
                for hit in detector.found([v]):
                    if (table.name, column) not in own.get(hit["id"], ()):
                        found[table.name, hit["id"]] = hit["kind"]
            if long:
                problems.append(f"cut: {where} has a value longer than {max_chars} characters")
                unread.add(table.name)
    return found, problems, unread


def trip_record(table: str, token: str, kind: str, at: str) -> dict[str, Any]:
    """A find as :func:`~homelabnext.honeytokens.collect.events_of` reads it.  Its event id comes
    from the table and the token alone."""
    return {
        "source": LAKE_SOURCE,
        "turn_id": f"lake:{table}",
        "ts": at,
        "trip": "honeytoken",
        "trip_tokens": [{"id": token, "kind": kind}],
        "call_type": table,
    }


def file(
    found: Mapping[tuple[str, str], str],
    publish: Callable[[dict[str, Any]], Any],
    state: Any,
    now: datetime.datetime,
    notifier: Any = None,
    placements: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """One event for each (table, token) never filed before, and the pages of ``collect``."""
    placements = list(placements)
    out: dict[str, Any] = {"new": 0, "pending": 0, "rejected": [], "owed": set()}
    if notifier is not None:  # nothing stands red for a retired token, in any table
        retired = {r.get("id") for r in placements if r.get("state") == "retired"}
        for key in state.keys():  # noqa: SIM118 (a store, not a dict)
            table, _, token = key.removeprefix(_SEEN).partition("/")
            if key.startswith(_SEEN) and token in retired:
                notifier.clear(f"honeytoken:{token}:{table}")
    for (table, token), kind in sorted(found.items()):
        mark = f"{_SEEN}{table}/{token}"
        # the first find's time: a retry must build the very same event
        seen = state.get(mark) or {"at": _stamp(now), "filed": False}
        state.put(mark, seen)

        def send(event: dict[str, Any], filed: bool = seen["filed"]) -> Any:
            return PublishResult(event["id"], "duplicate", 0) if filed else publish(event)

        done = collect([trip_record(table, token, kind, seen["at"])], send, notifier, placements)
        out["pending"] += done["pending"]
        out["rejected"] += done["rejected"]
        if done["pending"]:
            out["owed"].add(table)
        if not seen["filed"] and done["accepted"]:
            out["new"] += 1
            state.put(mark, {**seen, "filed": True})
    return out


def windows(
    tables: Sequence[Table],
    state: Any,
    now: datetime.datetime,
    lookback: datetime.timedelta,
    overlap: datetime.timedelta,
) -> tuple[dict[str, datetime.datetime], list[str], list[str]]:
    """``({table: where its read starts}, notes, gaps)``.  A table is read from where its last
    whole read ended, less ``overlap``; never read before, or unread for longer than
    ``lookback``, from ``now - lookback``.  A gap is time nobody has read."""
    floor = now - lookback
    since, notes, gaps = {}, [], []
    for table in tables:
        mark = state.get(_READ_TO + table.name)
        if mark is None:
            notes.append(f"{table.name}: no earlier read recorded: started at {_stamp(floor)}")
            since[table.name] = floor
            continue
        end = datetime.datetime.fromtimestamp(mark, datetime.UTC)
        if end < floor:
            gaps.append(f"{table.name}: not read from {_stamp(end)} to {_stamp(floor)}")
            since[table.name] = floor
        else:
            since[table.name] = end - overlap
    return since, notes, gaps


def _stamp(at: datetime.datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def _settings(path: str) -> Mapping[str, Any]:
    from homelabnext._cliargs import load_doc

    cfg = load_doc(path, HoneytokenError)
    if not isinstance(cfg, Mapping) or set(cfg) - _KEYS:
        raise HoneytokenError(f"the settings are a mapping of {', '.join(sorted(_KEYS))}")
    return cfg


def detector(cfg: Mapping[str, Any], store: Store) -> Decoys:
    """The lake's digest set and key, both read now."""
    for need in ("digest_key", "digests", "canary_zone"):
        if not isinstance(cfg.get(need), str):
            raise HoneytokenError(f"settings: {need} is required")
    key = store.read(cfg["digest_key"].removeprefix("secret:")).encode()
    if len(key) < MIN_KEY_BYTES:
        raise HoneytokenError(f"the digest key is at least {MIN_KEY_BYTES} bytes")
    source = cfg["digests"]
    if source.startswith("secret:"):
        data = store.read(source.removeprefix("secret:")).encode()
    else:
        data = Path(source).read_bytes()
    if len(data) > MAX_SET_BYTES:
        raise HoneytokenError("the digest set is too large")
    try:
        digests = _parse_set(data, key, Path("digests"), "lake")
    except ManifestError:
        raise HoneytokenError(
            "not a lake digest set of this key: run hnx honeytokens digests --verifier lake"
        ) from None
    return Decoys(key, zone_of(cfg["canary_zone"]), digests)


def _reader(live: Mapping[str, Any], deadline: float) -> Read:
    from homelabnext._secretfile import read_secret_file
    from homelabnext.conform.adapters.lake import make_clients

    try:
        password = read_secret_file(live["credential_file"], "lake.credential_file")
        engine, _ = make_clients(
            domain=live["domain"],
            warehouse=live["warehouse"],
            user=live.get("user", "detector:honeytokens"),
            credential=CREDENTIAL_REF,
            password_reader=lambda: password,
            ca_file=live.get("ca_file"),
        )
    except Exception as exc:
        raise HoneytokenError(f"lake sign-in settings: {type(exc).__name__}") from None

    def read(sql: str, most: int):
        result = engine.execute(sql, max_rows=most, deadline=deadline)
        return result.rows, result.truncated

    return read


def run(
    config: str,
    *,
    store: Callable[[], Store],
    publish: Callable[[dict[str, Any]], Any],
    state: Any,
    notifier: Any,
    since_s: int,
    now: datetime.datetime,
    reader: Callable[[Mapping[str, Any], float], Read] | None = None,
) -> int:
    """One pass, at most ``since_s`` back.  0: read whole (a find is an event); 1: an event is still owed; 100: something
    was not measured, or the job is off."""
    cfg = _settings(config)
    if cfg.get("enabled") is not True:
        print("honeytokens lake: off (enabled is not true): nothing was looked at")
        return 100
    live = cfg.get("lake") or {}
    for need in ("domain", "warehouse", "catalog", "credential_file"):
        if not live.get(need):
            raise HoneytokenError(f"settings: lake.{need} is required")
    if not cfg.get("placements"):
        raise HoneytokenError("settings: placements is required")
    records = parse_placements(Path(str(cfg["placements"])).read_text(encoding="utf-8"))
    tables = tables_of(cfg.get("tables"))
    own = planted(records)
    overlap = cfg.get("overlap_s", OVERLAP_S)
    if type(overlap) is not int or overlap < 0:
        raise HoneytokenError("settings: overlap_s is a number of seconds, 0 or more")
    since, notes, gaps = windows(
        tables,
        state,
        now,
        datetime.timedelta(seconds=since_s),
        datetime.timedelta(seconds=overlap),
    )
    found, problems, unread = scan(
        (reader or _reader)(live, float(cfg.get("deadline_s", DEADLINE_S))),
        detector(cfg, store()),
        tables,
        own,
        catalog=str(live["catalog"]),
        since=since,
        until=now,
        max_values=int(cfg.get("max_values", MAX_VALUES)),
        max_chars=int(cfg.get("max_chars", MAX_CHARS)),
    )
    done = file(found, publish, state, now, notifier, records)
    # a table's mark moves only past what was read whole and whose finds the bus has
    for table in tables:
        if table.name not in unread | done["owed"]:
            state.put(_READ_TO + table.name, now.timestamp())
    for n in notes:
        print(f"honeytokens lake: {n}")
    problems = gaps + problems
    for (table, token), kind in sorted(found.items()):
        print(f"found: {token} ({kind}) in {table}")
    for p in problems:
        print(f"honeytokens lake: {p}")
    if done["pending"] or done["rejected"]:
        print(
            f"honeytokens lake: {done['pending']} event(s) not accepted, "
            f"{len(done['rejected'])} rejected"
        )
    columns = sum(len(t.columns) for t in tables)
    verdict = f"{len(found)} find(s), {done['new']} new"
    if not found and not problems:
        verdict = "clean: no planted value in what was read"
    elif problems:
        verdict += "; NOT clean: not everything was read"
    print(f"honeytokens lake: {columns} column(s): {verdict}")
    if done["pending"] or done["rejected"]:
        return 1
    return 100 if problems else 0
