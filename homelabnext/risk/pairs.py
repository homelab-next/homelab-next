# SPDX-License-Identifier: Apache-2.0
"""Which parent starts which child, per host: the baseline a hunt asks for new pairs.

One closed UTC day at a time is read from the raw archive and kept in the ledger as
``(host, parent, child)`` with the first day it was seen.  Both names are normalised base names, so a
new version folder, a temporary file or a container layer is not a new pair.

What counts as a process start:

* a Sysmon (parent image, image) or Windows Security 4688 (parent and new process name) record;
* a Linux audit ``EXECVE`` record whose rule key is one of ``process_keys``: a rule on the execve
  call itself.  A watch on single programs (``sudo``) is not one: a host that only has those would
  get a baseline of nothing, so it stays "not measured".  The baseline holds only what that rule
  records: one limited to login sessions leaves out everything a service starts.  Linux
  audit names the parent's pid only; its program is the newest audit record of that pid on the same
  day or the day before.  A start whose parent is not found is counted and makes no pair.

A start inside the site's own rollout of that host (the applies file of
:mod:`homelabnext.risk.expected`) does not enter the baseline and is not new; the same pair seen
later outside a rollout is new then.

A host is ``learning`` for its first ``learn_days`` days with process starts; pairs of those days are
the baseline.  A host with none in the days asked about is ``not measured``, never "nothing new".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .._sqlite import transaction
from ..lake.dialect import STRUCT, dialect_of
from ..lake.sqlparams import quote_table
from .expected import Applies, ExpectedChangeConfig
from .ledger import Ledger
from .text import plain

__all__ = [
    "PairsConfig",
    "normalise",
    "pairs_view",
    "read_day_sql",
    "render_pairs",
    "update_pairs",
]

UNKNOWN = "?"
SETTLE = timedelta(hours=2)  # a day is read this long after it ended: late events and applies
BUCKET = timedelta(minutes=10)
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX = re.compile(r"(?=[a-f]*[0-9])[0-9a-f]{8,}")
_DIGITS = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_NAME_CHARS = 128
# the SIEM decoders whose events carry a process: a plain column, so the engine parses no other event
_DECODERS = "\"decoder_name\" IN ('auditd', 'windows_eventchannel')"

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS process_pair (host TEXT NOT NULL, parent TEXT NOT NULL, "
    "child TEXT NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL, count INTEGER NOT NULL, "
    "PRIMARY KEY (host, parent, child))",
    "CREATE TABLE IF NOT EXISTS process_day (host TEXT NOT NULL, day TEXT NOT NULL, "
    "starts INTEGER NOT NULL, unknown_parent INTEGER NOT NULL, rollout INTEGER NOT NULL, "
    "pairs INTEGER NOT NULL, new INTEGER, capped INTEGER NOT NULL, PRIMARY KEY (host, day))",
    "CREATE TABLE IF NOT EXISTS process_read (day TEXT PRIMARY KEY)",
)


@dataclass(frozen=True)
class PairsConfig:
    process_keys: tuple[str, ...] = ("user_exec", "privileged_exec")
    learn_days: int = 7
    max_pairs_per_host: int = 5000
    backfill_days: int = 14
    days_per_run: int = 2
    max_rows: int = 100_000  # of one day; more and the day is not read, never read in part

    def __post_init__(self) -> None:
        if not self.process_keys or not all(
            re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", k) for k in self.process_keys
        ):
            raise ValueError("process_keys is a list of audit rule keys")
        if not 1 <= self.learn_days <= 60:
            raise ValueError("learn_days is 1 to 60")
        if not 100 <= self.max_pairs_per_host <= 100_000:
            raise ValueError("max_pairs_per_host is 100 to 100000")
        if not 1 <= self.backfill_days <= 60:
            raise ValueError("backfill_days is 1 to 60")
        if not 1 <= self.days_per_run <= 14:
            raise ValueError("days_per_run is 1 to 14")
        if not 1000 <= self.max_rows <= 500_000:
            raise ValueError("max_rows is 1000 to 500000")


def normalise(path: str | None) -> str:
    """The base name of an executable, without what changes from one version or run to the next;
    ``?`` when there is none."""
    if not isinstance(path, str):
        return UNKNOWN
    text = path.strip().strip('"').removesuffix(" (deleted)").lower()
    if text.startswith(("/memfd:", "memfd:")):
        return "memfd"
    parts = [p for p in re.split(r"[\\/]", text) if p]
    if not parts:
        return UNKNOWN
    name = parts[-1]
    if name.endswith(".tmp"):
        return "<tmp>.tmp"
    name = _GUID.sub("<id>", name)
    name = _HEX.sub("<id>", name)
    return _DIGITS.sub("<n>", name)[:_NAME_CHARS]


def _raw(dialect: str, path: str) -> str:
    """The text at ``path`` inside the raw event; NULL where the event has none or is no JSON."""
    if dialect == STRUCT:
        return f"json_extract_scalar(\"raw\", '{path}')"
    return f'CASE WHEN json_valid("raw") THEN json_extract("raw", \'{path}\') END'


def read_day_sql(lake: Any, catalog: str, cfg: PairsConfig) -> str:
    """The process starts of ``[:since, :until)`` grouped by host, ten-minute stretch, parent path
    and child path.  Parents of audit records are looked up from ``:parents`` on.  The keys and the
    row limit are inlined (checked words and an int)."""
    d = dialect_of(lake)
    table = quote_table(f"{catalog}.soc.raw_archive")
    pid = _raw(d, "$.data.audit.pid")
    ppid = _raw(d, "$.data.audit.ppid")
    exe = _raw(d, "$.data.audit.exe")
    a0 = _raw(d, "$.data.audit.execve.a0")
    key = _raw(d, "$.data.audit.key")
    cast = "TRY_CAST" if d == STRUCT else "CAST"  # the engine refuses a serial that is no number
    serial = f"{cast}({_raw(d, '$.data.audit.id')} AS bigint)"
    wp, wc = (
        f"COALESCE({_raw(d, f'$.data.win.eventdata.{a}')}, {_raw(d, f'$.data.win.eventdata.{b}')})"
        for a, b in (("parentImage", "parentProcessName"), ("image", "newProcessName"))
    )
    keys = ", ".join(f"'{k}'" for k in cfg.process_keys)
    stretch = 'substr(CAST("time" AS varchar), 1, 15)'
    return (
        f'WITH s AS (SELECT "uid" AS id, "agent_name" AS h, "time" AS t, {stretch} AS b, '
        f"{ppid} AS pp, {exe} AS exe, {wp} AS wp, {wc} AS wc FROM {table} "
        f'WHERE "time" >= :since AND "time" < :until AND {_DECODERS} '
        f"AND (({key} IN ({keys}) AND {a0} IS NOT NULL AND {exe} IS NOT NULL) "
        f"OR ({wp} IS NOT NULL AND {wc} IS NOT NULL))), "
        f'p AS (SELECT "agent_name" AS h, {pid} AS pid, {exe} AS exe, "time" AS t, {serial} AS serial FROM {table} '
        f'WHERE "time" >= :parents AND "time" < :until AND {_DECODERS} AND {exe} IS NOT NULL '
        f'AND "agent_name" IN (SELECT h FROM s WHERE wp IS NULL)), '
        f"j AS (SELECT s.id, s.h, s.b, COALESCE(s.wp, p.exe) AS parent, "
        f"COALESCE(s.wc, s.exe) AS child, "
        f"row_number() OVER (PARTITION BY s.id ORDER BY p.t DESC, p.serial DESC) AS n "
        f"FROM s LEFT JOIN p ON s.wp IS NULL AND p.h = s.h AND p.pid = s.pp AND p.t <= s.t) "
        f"SELECT h AS host, b AS stretch, parent, child, count(*) AS n FROM j WHERE n = 1 "
        f"GROUP BY h, b, parent, child LIMIT {cfg.max_rows + 1}"
    )


def _in_rollout(
    applies: Applies | None, cfg: ExpectedChangeConfig | None, host: str, start: datetime
) -> bool:
    """Whether the ten minutes from ``start`` touch an apply of ``host``."""
    if applies is None or cfg is None:
        return False
    return any(
        a.started - cfg.margin < start + BUCKET and a.finished + cfg.live_lag >= start
        for a in applies.by_host.get(host.casefold(), ())
    )


def _stretch(text: str) -> datetime:
    """``2026-03-01 11:0`` (or with a ``T``) as the start of its ten minutes."""
    return datetime.fromisoformat(f"{text}0").replace(tzinfo=UTC)


def _store_day(
    ledger: Ledger,
    day: date,
    rows: list[dict[str, Any]],
    cfg: PairsConfig,
    applies: Applies | None,
    rollout_cfg: ExpectedChangeConfig | None,
) -> None:
    iso = day.isoformat()
    hosts: dict[str, dict[str, Any]] = {}
    for r in rows:
        host, n = r["host"], int(r["n"])
        if not host:
            continue
        h = hosts.setdefault(host, {"starts": 0, "unknown": 0, "rollout": 0, "pairs": {}})
        h["starts"] += n
        parent, child = normalise(r["parent"]), normalise(r["child"])
        if parent == UNKNOWN or child == UNKNOWN:
            h["unknown"] += n
        elif _in_rollout(applies, rollout_cfg, host, _stretch(r["stretch"])):
            h["rollout"] += n
        else:
            h["pairs"][(parent, child)] = h["pairs"].get((parent, child), 0) + n
    with transaction(ledger.path) as db:
        for host, h in sorted(hosts.items()):
            have = db.execute(
                "SELECT count(*) FROM process_pair WHERE host = ?", (host,)
            ).fetchone()[0]
            new, capped = 0, 0
            for (parent, child), n in sorted(h["pairs"].items()):
                done = db.execute(
                    "UPDATE process_pair SET last = ?, count = count + ? "
                    "WHERE host = ? AND parent = ? AND child = ?",
                    (iso, n, host, parent, child),
                )
                if done.rowcount:
                    continue
                if have >= cfg.max_pairs_per_host:
                    capped = 1
                    continue
                db.execute(
                    "INSERT INTO process_pair VALUES (?, ?, ?, ?, ?, ?)",
                    (host, parent, child, iso, iso, n),
                )
                have += 1
                new += 1
            before = db.execute(
                "SELECT count(*) FROM process_day WHERE host = ? AND day < ?", (host, iso)
            ).fetchone()[0]
            db.execute(
                "INSERT OR REPLACE INTO process_day VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    host,
                    iso,
                    h["starts"],
                    h["unknown"],
                    h["rollout"],
                    len(h["pairs"]),
                    None if capped or before < cfg.learn_days else new,
                    capped,
                ),
            )
        db.execute("INSERT OR REPLACE INTO process_read VALUES (?)", (iso,))


def _prepare(ledger: Ledger) -> None:
    with transaction(ledger.path) as db:
        for statement in _SCHEMA:
            db.execute(statement)


def update_pairs(
    ledger: Ledger,
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    catalog: str,
    cfg: PairsConfig,
    applies: Applies | None,
    rollout_cfg: ExpectedChangeConfig | None,
    now: datetime,
) -> dict[str, Any]:
    """Read the next closed days (at most ``days_per_run``) into the baseline, oldest first.  A
    day that fails or is too large stops the pass; it is read again next time.  Never raises."""
    out: dict[str, Any] = {"ok": True, "days_read": [], "days_left": 0, "error": ""}
    day = None
    try:
        _prepare(ledger)
        with transaction(ledger.path) as db:
            newest = db.execute("SELECT max(day) FROM process_read").fetchone()[0]
        last = (now - SETTLE).date() - timedelta(days=1)  # the newest day that is closed
        day = last - timedelta(days=cfg.backfill_days - 1)
        if newest is not None:
            day = date.fromisoformat(newest) + timedelta(days=1)
        sql = read_day_sql(lake, catalog, cfg)
        archive = quote_table(f"{catalog}.soc.raw_archive")
        later = f'SELECT 1 AS one FROM {archive} WHERE "time" >= :until LIMIT 1'
        while day <= last and len(out["days_read"]) < cfg.days_per_run:
            since = datetime(day.year, day.month, day.day, tzinfo=UTC)
            # an archive that has nothing after the day may still be behind: leave the day for later
            if not run(later, {"until": since + timedelta(days=1)}):
                break
            rows = run(
                sql,
                {
                    "since": since,
                    "until": since + timedelta(days=1),
                    "parents": since - timedelta(days=1),
                },
            )
            if len(rows) > cfg.max_rows:
                raise ValueError(f"more than max_rows ({cfg.max_rows}) rows in one day")
            _store_day(ledger, day, rows, cfg, applies, rollout_cfg)
            out["days_read"].append(day.isoformat())
            day += timedelta(days=1)
        out["days_left"] = max(0, (last - day).days + 1)
    except Exception as exc:  # reported in the run summary; the scores are not touched
        out["ok"] = False
        out["error"] = f"{day}: {type(exc).__name__}: {exc}"[:300]
    return out


def pairs_view(
    ledger: Ledger,
    cfg: PairsConfig,
    expected: Sequence[str],
    *,
    days: int = 1,
    host: str | None = None,
) -> dict[str, Any]:
    """Per host: its state on the last day read and the pairs first seen in the last ``days`` days
    read, learning days left out.  Reads the ledger alone."""
    _prepare(ledger)
    with transaction(ledger.path) as db:
        last = db.execute("SELECT max(day) FROM process_read").fetchone()[0]
        if last is None:
            return {"last_day": None, "hosts": []}
        since = (date.fromisoformat(last) - timedelta(days=days - 1)).isoformat()
        names = {h.casefold(): h for h in expected}
        for (h,) in db.execute("SELECT DISTINCT host FROM process_day").fetchall():
            names[h.casefold()] = h
        hosts = []
        for key in sorted(names):
            name = names[key]
            if host is not None and key != host.casefold():
                continue
            seen = db.execute(
                "SELECT day, capped, starts, unknown_parent FROM process_day "
                "WHERE host = ? ORDER BY day",
                (name,),
            ).fetchall()
            entry: dict[str, Any] = {"host": name, "days": len(seen), "new": []}
            window = [row for row in seen if row[0] >= since]
            entry["starts"] = sum(row[2] for row in window)
            entry["unknown_parent"] = sum(row[3] for row in window)
            if entry["starts"] == entry["unknown_parent"]:  # none, or no parent found for any
                entry["state"] = "not measured"
            elif len(seen) <= cfg.learn_days:
                entry["state"] = "learning"
            else:
                entry["state"] = "capped" if any(row[1] for row in window) else "measured"
                learned = seen[cfg.learn_days][0]  # the first day after the learning days
                entry["new"] = [
                    {"day": d, "parent": p, "child": c, "count": n}
                    for d, p, c, n in db.execute(
                        "SELECT first, parent, child, count FROM process_pair "
                        "WHERE host = ? AND first >= ? ORDER BY first, parent, child",
                        (name, max(since, learned)),
                    ).fetchall()
                ]
            hosts.append(entry)
    return {"last_day": last, "since": since, "learn_days": cfg.learn_days, "hosts": hosts}


def render_pairs(view: Mapping[str, Any]) -> str:
    if view["last_day"] is None:
        return "no day has been read yet: nothing is measured\n"
    lines = [f"process pairs, new since {view['since']} (read up to {view['last_day']})"]
    unmeasured = []
    for h in view["hosts"]:
        host = plain(h["host"])
        if h["state"] == "not measured":
            unmeasured.append(host)
            continue
        if h["state"] == "learning":
            lines.append(f"{host}: learning, {h['days']} of {view['learn_days']} days")
            continue
        note = f"; {h['unknown_parent']} of {h['starts']} starts without a known parent"
        if h["state"] == "capped":
            note += "; at the pair limit: not every new pair is stored"
        lines.append(f"{host}: {len(h['new'])} new{note}")
        lines += [
            f"  {p['day']}  {plain(p['parent'])} > {plain(p['child'])}  x{p['count']}"
            for p in h["new"]
        ]
    if unmeasured:
        lines.append(f"not measured ({len(unmeasured)}): {', '.join(unmeasured)}")
    return "\n".join(lines) + "\n"
