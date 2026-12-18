# SPDX-License-Identifier: Apache-2.0
"""Score a run: for each step, did the lab see it?

:func:`score` is a pure function of a run record, the findings read for it and the telemetry
read for it.  Nothing here reads a clock or writes anywhere.  :func:`read_findings` and
:func:`read_telemetry` are the two bounded lake reads: each carries the run's own day range
(whole days, on the table's time column) and its own host list, binds every value, and a read
that reaches its row limit raises (a shorter answer would be silently wrong).

The verdict of a step (the window is ``[started_at, finished_at + grace]``, both ends inside,
on the step's target host):

``not_run``    Caldera says the step did not execute.  Never a miss.
``not_yet``    the findings table's newest row is older than the window's end: score again later.
``caught``     a finding in the window names the step's technique (``basis`` ``exact``, or
               ``related``: the same parent technique).
``seen_other`` findings in the window, none naming the technique.
``blind``      no finding, and no raw event at all from the host in the window: the lab could not
               see, which is not a miss.
``missed``     no finding, and the host was sending.

A finding in the window decides ``caught`` or ``seen_other`` before ``blind`` is asked: a host that
produced a finding was seen.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ..lake.dialect import dialect_of, field_expr
from ..lake.sqlparams import quote_table
from .record import RunRecord, StepRecord

__all__ = [
    "DEFAULT_GRACE",
    "SCORER_VERSION",
    "VERDICTS",
    "Finding",
    "Findings",
    "ReadConfig",
    "ScoreError",
    "ScoreResult",
    "StepVerdict",
    "Telemetry",
    "read_findings",
    "read_telemetry",
    "score",
    "step_windows",
]

SCORER_VERSION = "1"
DEFAULT_GRACE = timedelta(minutes=10)
VERDICTS = ("caught", "seen_other", "missed", "blind", "not_run", "not_yet")
DAY = timedelta(days=1)


class ScoreError(Exception):
    """A read that could not be made whole (a bad setting, a row limit hit, a nonsense answer)."""


# ----------------------------------------------------------------------------- values
def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ScoreError("a time without a zone was given")
    return value.astimezone(UTC)


def _host(name: str) -> str:
    return str(name).strip().lower()


def _technique(name: str) -> str:
    return str(name).strip().upper()


def _parent(technique: str) -> str:
    return technique.partition(".")[0]


@dataclass(frozen=True)
class Finding:
    """One row of ``soc.detection_finding``, as far as scoring needs it."""

    uid: str
    detection_id: str
    host: str
    time: datetime
    techniques: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "time", _utc(self.time))
        object.__setattr__(self, "techniques", tuple(_technique(t) for t in self.techniques if t))


@dataclass(frozen=True)
class Findings:
    """What the findings read returned: the rows, and the newest row's time anywhere in the table
    over the same days (``None`` when there is none, which proves nothing has arrived)."""

    rows: tuple[Finding, ...] = ()
    newest: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rows", tuple(self.rows))
        if self.newest is not None:
            object.__setattr__(self, "newest", _utc(self.newest))


@dataclass(frozen=True)
class Telemetry:
    """Raw events from a step's target in the step's window: ``(host, step_no)`` to a count.  A
    pair that is absent is zero.  The windows are :func:`step_windows`, the same ones
    :func:`read_telemetry` asks for."""

    counts: Mapping[tuple[str, int], int] = field(default_factory=dict)

    def events(self, host: str, step_no: int) -> int:
        return int(self.counts.get((_host(host), step_no), 0))


@dataclass(frozen=True)
class StepVerdict:
    step_no: int
    verdict: str
    basis: str  # "exact" or "related" for caught, else ""
    window_start: datetime | None
    window_end: datetime | None
    detection_ids: tuple[str, ...] = ()
    finding_uids: tuple[str, ...] = ()
    seconds_to_finding: float | None = None


@dataclass(frozen=True)
class ScoreResult:
    run_id: str
    scorer_version: str
    steps: tuple[StepVerdict, ...]

    def counts(self) -> dict[str, int]:
        """The steps per verdict; every verdict is present, so a count of zero is shown."""
        out = dict.fromkeys(VERDICTS, 0)
        for s in self.steps:
            out[s.verdict] += 1
        return out


# ----------------------------------------------------------------------------- the pure part
def step_windows(
    record: RunRecord, grace: timedelta = DEFAULT_GRACE
) -> dict[int, tuple[datetime, datetime]]:
    """``step_no`` to ``(start, end)`` for each step that ran; both ends are inside the window."""
    if grace < timedelta(0):
        raise ScoreError("grace is not negative")
    out: dict[int, tuple[datetime, datetime]] = {}
    for s in record.steps:
        if s.ran:
            assert s.started_at is not None and s.finished_at is not None
            out[s.step_no] = (s.started_at, s.finished_at + grace)
    return out


def _verdict(
    step: StepRecord,
    window: tuple[datetime, datetime] | None,
    findings: Findings,
    telemetry: Telemetry,
) -> StepVerdict:
    if window is None:
        return StepVerdict(step.step_no, "not_run", "", None, None)
    start, end = window

    def done(verdict: str, basis: str = "", hits: list[Finding] | None = None) -> StepVerdict:
        hits = sorted(hits or (), key=lambda f: (f.time, f.uid))
        return StepVerdict(
            step.step_no,
            verdict,
            basis,
            start,
            end,
            detection_ids=tuple(dict.fromkeys(f.detection_id for f in hits if f.detection_id)),
            finding_uids=tuple(dict.fromkeys(f.uid for f in hits)),
            seconds_to_finding=(hits[0].time - start).total_seconds() if hits else None,
        )

    if findings.newest is None or findings.newest < end:
        return done("not_yet")
    host = _host(step.target)
    inside = [f for f in findings.rows if _host(f.host) == host and start <= f.time <= end]
    technique = _technique(step.technique)
    exact = [f for f in inside if technique in f.techniques]
    if exact:
        return done("caught", "exact", exact)
    related = [f for f in inside if any(_parent(t) == _parent(technique) for t in f.techniques)]
    if related:
        return done("caught", "related", related)
    if inside:
        return done("seen_other", "", inside)
    if telemetry.events(step.target, step.step_no) <= 0:
        return done("blind")
    return done("missed")


def score(
    record: RunRecord,
    findings: Findings,
    telemetry: Telemetry,
    *,
    grace: timedelta = DEFAULT_GRACE,
    scorer_version: str = SCORER_VERSION,
) -> ScoreResult:
    """The verdict of every step of ``record``.  Pure: the same inputs give the same result."""
    windows = step_windows(record, grace)
    steps = tuple(_verdict(s, windows.get(s.step_no), findings, telemetry) for s in record.steps)
    return ScoreResult(record.run_id, scorer_version, steps)


# ----------------------------------------------------------------------------- the lake reads
Runner = Callable[[str, Mapping[str, Any]], list[dict[str, Any]]]


@dataclass(frozen=True)
class ReadConfig:
    """Where the two reads go.  ``telemetry_host_column`` names the column of the raw table that
    holds the sending host's name (``agent_name`` in ``soc.raw_archive``, as the risk scorer's coverage reads it); a nested struct field is written ``a.b``."""

    catalog: str
    findings_table: str = "soc.detection_finding"
    telemetry_table: str = "soc.raw_archive"
    telemetry_host_column: str = "agent_name"
    time_column: str = "time"
    max_rows: int = 20_000
    grace: timedelta = DEFAULT_GRACE

    def __post_init__(self) -> None:
        quote_table(self.full(self.findings_table))
        quote_table(self.full(self.telemetry_table))
        if self.max_rows < 1:
            raise ScoreError("max_rows is at least 1")
        if self.grace < timedelta(0):
            raise ScoreError("grace is not negative")

    def full(self, table: str) -> str:
        return f"{self.catalog}.{table}"


def _day_range(windows: Mapping[int, tuple[datetime, datetime]]) -> tuple[datetime, datetime]:
    """The whole days that hold every window: midnight of the first, midnight after the last, so
    the engine reads only those day partitions."""
    first = min(w[0] for w in windows.values())
    last = max(w[1] for w in windows.values())
    since = first.replace(hour=0, minute=0, second=0, microsecond=0)
    until = last.replace(hour=0, minute=0, second=0, microsecond=0) + DAY
    return since, until


def _hosts(record: RunRecord, windows: Mapping[int, Any]) -> list[str]:
    return sorted({_host(s.target) for s in record.steps if s.step_no in windows})


def _host_in(expr: str, hosts: list[str]) -> tuple[str, dict[str, str]]:
    names = {f"h{i}": h for i, h in enumerate(hosts)}
    return f"lower({expr}) IN ({', '.join(':' + n for n in names)})", names


def _time_of(value: Any) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise ScoreError(f"the lake returned {value!r} where a time was expected") from None
    if not isinstance(value, datetime):
        raise ScoreError(f"the lake returned {value!r} where a time was expected")
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _techniques(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = [value]
    found: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            if v:
                found.append(v)
        elif isinstance(v, Iterable):
            for x in v:
                walk(x)

    walk(value)
    return tuple(found)


def _path(column: str) -> list[str]:
    return column.split(".")


def findings_sql(lake: Any, cfg: ReadConfig, hosts: list[str]) -> tuple[str, str, dict[str, str]]:
    """(the rows read, the newest row's time, the host parameters).  The values are ``:since``,
    ``:until`` and ``:h0``...; the row limit is an inlined int."""
    d = dialect_of(lake)
    table = quote_table(cfg.full(cfg.findings_table))
    time = field_expr(d, [cfg.time_column])
    host = field_expr(d, ["host_name"])
    cond_host, names = _host_in(host, hosts)
    window = f"{time} >= :since AND {time} < :until"
    rows = (
        f'SELECT "uid" AS uid, "detection_id" AS detection_id, {host} AS host, {time} AS t, '
        f'"attack_techniques" AS techs FROM {table} '
        f'WHERE {window} AND {cond_host} ORDER BY {time}, "uid" LIMIT {cfg.max_rows + 1}'
    )
    newest = f"SELECT max({time}) AS newest FROM {table} WHERE {window}"
    return rows, newest, names


def read_findings(run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord) -> Findings:
    """Read the findings of the run's hosts over the run's whole days, and the newest finding of
    any host over the same days.  ``run(sql, params)`` is the lake client's ``query``."""
    windows = step_windows(record, cfg.grace)
    if not windows:
        return Findings()
    hosts = _hosts(record, windows)
    since, until = _day_range(windows)
    rows_sql, newest_sql, names = findings_sql(lake, cfg, hosts)
    got = run(rows_sql, {"since": since, "until": until, **names})
    if len(got) > cfg.max_rows:
        raise ScoreError(
            f"more than {cfg.max_rows} findings on the run's hosts: not read "
            "(a shorter answer would be silently wrong)"
        )
    top = run(newest_sql, {"since": since, "until": until})
    newest = top[0]["newest"] if top else None
    return Findings(
        rows=tuple(
            Finding(
                uid=str(r["uid"]),
                detection_id=str(r["detection_id"] or ""),
                host=str(r["host"] or ""),
                time=_time_of(r["t"]),
                techniques=_techniques(r["techs"]),
            )
            for r in got
        ),
        newest=None if newest is None else _time_of(newest),
    )


def telemetry_sql(
    lake: Any, cfg: ReadConfig, hosts: list[str], windows: Mapping[int, tuple[datetime, datetime]]
) -> tuple[str, dict[str, Any]]:
    """One grouped read: per host, the raw events inside each step's window (both ends inside).
    Step numbers are ints, so the column names built from them carry no outside text."""
    d = dialect_of(lake)
    table = quote_table(cfg.full(cfg.telemetry_table))
    time = field_expr(d, [cfg.time_column])
    host = field_expr(d, _path(cfg.telemetry_host_column))
    cond_host, params = _host_in(host, hosts)
    sums, values = [], {}
    for n, (start, end) in sorted(windows.items()):
        sums.append(
            f"sum(CASE WHEN {time} >= :s{int(n)} AND {time} <= :e{int(n)} THEN 1 ELSE 0 END) "
            f"AS c{int(n)}"
        )
        values[f"s{int(n)}"], values[f"e{int(n)}"] = start, end
    since, until = _day_range(windows)
    sql = (
        f"SELECT lower({host}) AS host, {', '.join(sums)} FROM {table} "
        f"WHERE {time} >= :since AND {time} < :until AND {cond_host} GROUP BY lower({host})"
    )
    return sql, {"since": since, "until": until, **params, **values}


def read_telemetry(run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord) -> Telemetry:
    """Count the raw events of each step's target inside each step's window."""
    windows = step_windows(record, cfg.grace)
    if not windows:
        return Telemetry()
    hosts = _hosts(record, windows)
    sql, params = telemetry_sql(lake, cfg, hosts, windows)
    got = run(sql, params)
    if len(got) > len(hosts):  # a group per host at most
        raise ScoreError("the telemetry read returned more groups than hosts")
    counts: dict[tuple[str, int], int] = {}
    for r in got:
        for n in windows:
            counts[(_host(r["host"]), n)] = int(r.get(f"c{n}") or 0)
    return Telemetry(counts)


def score_from_lake(run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord) -> ScoreResult:
    """Both reads, then :func:`score`.  A record with no step that ran reads nothing."""
    return score(
        record,
        read_findings(run, lake, cfg, record),
        read_telemetry(run, lake, cfg, record),
        grace=cfg.grace,
    )


__all__ += ["findings_sql", "score_from_lake", "telemetry_sql"]
