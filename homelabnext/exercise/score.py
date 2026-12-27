# SPDX-License-Identifier: Apache-2.0
"""Score a run: for each step, did the lab see it?

:func:`score` is a pure function of a run record, the findings read for it and the telemetry
read for it.  Nothing here reads a clock or writes anywhere.  :func:`read_findings` and
:func:`read_telemetry` are the two bounded lake reads: each carries the run's own day range
(whole days, on the table's time column) and its own host list, binds every value, and a read
that reaches its row limit raises (a shorter answer would be silently wrong).

The verdict of a step.  Its window is ``[started_at, finished_at + grace]`` on the step's target
host; a finding up to ``clock_slack_s`` before the start counts too (clocks differ).  Every finding
counts for exactly one step: of the steps whose window covers it, one that names its technique
exactly, else one of the same parent technique, else any; of several, the latest started.  Only
``caught``, ``seen_other`` and ``missed`` are measurements; the rest say why there is none.

``not_run``    Caldera says the step did not execute.  Never a miss.
``blind``      the lab could not measure: the step did not finish; the lake has the host under
               another form of its name; the host sent nothing in the window; or it sent nothing
               after the window, so a late finding cannot be ruled out.
``not_yet``    less than ``settle_minutes`` have passed since the window's end: score again later.
``caught``     a finding of the step names its technique (``basis`` ``exact``, or ``related``).
``seen_other`` findings of the step, none naming the technique.
``missed``     no finding, and the host was sending, also after the window.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ..lake.dialect import dialect_of, field_expr
from ..lake.sqlparams import quote_table
from .record import EXEC_NOT_RUN, RunRecord, StepRecord

__all__ = [
    "DEFAULT_GRACE",
    "SCORER_VERSION",
    "SILENT",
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

SCORER_VERSION = "2"
DEFAULT_GRACE = timedelta(minutes=10)
DEFAULT_SLACK = timedelta(seconds=5)
DEFAULT_SETTLE = timedelta(minutes=30)
MAX_SLACK = timedelta(seconds=60)
#: the reason of the one ``blind`` that a telemetry fix answers
SILENT = "the host sent no raw event in the step's window"
MAX_NAMES = 200  # host names (all forms) one telemetry read may return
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


def _short(name: str) -> str:
    return _host(name).partition(".")[0]


def _other_form(name: str, target: str, targets: set[str]) -> bool:
    """``name`` is a dotted or short form of ``target`` and no target of the run itself."""
    return _host(name) not in targets and _short(name) == _short(target)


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
    """What the findings read returned."""

    rows: tuple[Finding, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "rows", tuple(self.rows))


@dataclass(frozen=True)
class Telemetry:
    """Raw events from a step's target: ``(host, step_no)`` to a count inside the window
    (``counts``) and after its end (``after``); a pair that is absent is zero.  ``others`` holds,
    per step number, other forms of the target's name that sent events in or after the window."""

    counts: Mapping[tuple[str, int], int] = field(default_factory=dict)
    after: Mapping[tuple[str, int], int] = field(default_factory=dict)
    others: Mapping[int, tuple[str, ...]] = field(default_factory=dict)

    def events(self, host: str, step_no: int) -> int:
        return int(self.counts.get((_host(host), step_no), 0))

    def later(self, host: str, step_no: int) -> int:
        return int(self.after.get((_host(host), step_no), 0))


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
    reason: str = ""  # why a step is not measured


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


def _assign(
    record: RunRecord, findings: Findings, grace: timedelta, slack: timedelta
) -> dict[int, list[Finding]]:
    """Each finding to exactly one step (the module's rule).  A step that did not finish still
    takes its own findings, up to ``grace`` after its start, so they reach no other step."""
    spans = []
    for s in record.steps:
        if s.exec_status != EXEC_NOT_RUN and s.started_at is not None:
            spans.append((s, s.started_at, (s.finished_at or s.started_at) + grace))
    out: dict[int, list[Finding]] = {}
    for f in findings.rows:
        covering = []
        for s, start, end in spans:
            if _host(s.target) != _host(f.host) or not start - slack <= f.time <= end:
                continue
            technique = _technique(s.technique)
            rank = 0
            if technique in f.techniques:
                rank = 2
            elif any(_parent(t) == _parent(technique) for t in f.techniques):
                rank = 1
            # a step that had started outranks one reached only through the clock tolerance
            covering.append((rank, start <= f.time, start, s.step_no))
        if covering:
            out.setdefault(max(covering)[-1], []).append(f)
    return out


def _verdict(
    step: StepRecord,
    window: tuple[datetime, datetime] | None,
    hits: list[Finding],
    telemetry: Telemetry,
    others: list[str],
    due: datetime | None,
) -> StepVerdict:
    def done(
        verdict: str, basis: str = "", found: list[Finding] | None = None, reason: str = ""
    ) -> StepVerdict:
        found = sorted(found or (), key=lambda f: (f.time, f.uid))
        start, end = window or (None, None)
        return StepVerdict(
            step.step_no,
            verdict,
            basis,
            start,
            end,
            detection_ids=tuple(dict.fromkeys(f.detection_id for f in found if f.detection_id)),
            finding_uids=tuple(dict.fromkeys(f.uid for f in found)),
            seconds_to_finding=max(0.0, (found[0].time - start).total_seconds()) if found else None,
            reason=reason,
        )

    if window is None:
        if step.exec_status != EXEC_NOT_RUN and step.started_at is not None:
            return done("blind", reason="the step was collected and did not finish")
        return done("not_run")
    if others:
        return done(
            "blind",
            reason=f"the lake also has {', '.join(others[:5])}: another form of the target's name "
            f"{step.target}; make the guest's name and the sensor's name agree",
        )
    if due is not None:
        return done("not_yet", reason=f"score again after {due:%Y-%m-%d %H:%M} UTC")
    technique = _technique(step.technique)
    exact = [f for f in hits if technique in f.techniques]
    if exact:
        return done("caught", "exact", exact)
    related = [f for f in hits if any(_parent(t) == _parent(technique) for t in f.techniques)]
    if related:
        return done("caught", "related", related)
    if hits:
        return done("seen_other", "", hits)
    if telemetry.events(step.target, step.step_no) <= 0:
        return done("blind", reason=SILENT)
    if telemetry.later(step.target, step.step_no) <= 0:
        return done(
            "blind",
            reason="the host sent nothing after the window, so a late finding cannot be ruled out",
        )
    return done("missed")


def score(
    record: RunRecord,
    findings: Findings,
    telemetry: Telemetry,
    *,
    now: datetime,
    grace: timedelta = DEFAULT_GRACE,
    slack: timedelta = DEFAULT_SLACK,
    settle: timedelta = DEFAULT_SETTLE,
    scorer_version: str = SCORER_VERSION,
) -> ScoreResult:
    """The verdict of every step of ``record`` as of ``now``.  Pure."""
    windows = step_windows(record, grace)
    hits = _assign(record, findings, grace, slack)
    targets = {_host(s.target) for s in record.steps}
    now = _utc(now)
    steps = []
    for s in record.steps:
        window = windows.get(s.step_no)
        others: set[str] = set(telemetry.others.get(s.step_no, ()))
        due = None  # set while the step's window has not settled
        if window is not None:
            start, end = window
            others |= {
                _host(f.host)
                for f in findings.rows
                if start - slack <= f.time <= end and _other_form(f.host, s.target, targets)
            }
            due = end + settle if now < end + settle else None
        steps.append(_verdict(s, window, hits.get(s.step_no, []), telemetry, sorted(others), due))
    return ScoreResult(record.run_id, scorer_version, tuple(steps))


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
    slack: timedelta = DEFAULT_SLACK
    settle: timedelta = DEFAULT_SETTLE

    def __post_init__(self) -> None:
        quote_table(self.full(self.findings_table))
        quote_table(self.full(self.telemetry_table))
        if self.max_rows < 1:
            raise ScoreError("max_rows is at least 1")
        if self.grace < timedelta(0):
            raise ScoreError("grace is not negative")
        if not timedelta(0) <= self.slack <= MAX_SLACK:
            raise ScoreError("clock_slack_s is 0 to 60")
        if self.settle < timedelta(0):
            raise ScoreError("settle_minutes is not negative")

    def full(self, table: str) -> str:
        return f"{self.catalog}.{table}"


def _day_range(
    windows: Mapping[int, tuple[datetime, datetime]], slack: timedelta
) -> tuple[datetime, datetime]:
    """Whole days from the first window to a full day past the last (events after a window are
    counted), so the engine reads only those day partitions."""
    first = min(w[0] for w in windows.values()) - slack
    last = max(w[1] for w in windows.values()) + DAY
    since = first.replace(hour=0, minute=0, second=0, microsecond=0)
    until = last.replace(hour=0, minute=0, second=0, microsecond=0) + DAY
    return since, until


def _hosts(record: RunRecord, windows: Mapping[int, Any]) -> list[str]:
    return sorted({_host(s.target) for s in record.steps if s.step_no in windows})


def _host_in(expr: str, hosts: list[str]) -> tuple[str, dict[str, str]]:
    """The hosts by name, and every other form of them: the short name and ``short.anything``."""
    names = {f"h{i}": h for i, h in enumerate(hosts)}
    conds = [f"lower({expr}) IN ({', '.join(':' + n for n in names)})"]
    for i, short in enumerate(sorted({_short(h) for h in hosts})):
        names[f"d{i}"], names[f"p{i}"] = short, f"{short}."
        conds.append(f"lower({expr}) = :d{i}")
        conds.append(f"substr(lower({expr}), 1, {len(short) + 1}) = :p{i}")
    return f"({' OR '.join(conds)})", names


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


def findings_sql(lake: Any, cfg: ReadConfig, hosts: list[str]) -> tuple[str, dict[str, str]]:
    """(the rows read, the host parameters).  Every value is bound; the limits are inlined ints."""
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
    return rows, names


def read_findings(run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord) -> Findings:
    """Read the findings of the run's hosts over the run's whole days.  ``run(sql, params)`` is
    the lake client's ``query``."""
    windows = step_windows(record, cfg.grace)
    if not windows:
        return Findings()
    hosts = _hosts(record, windows)
    since, until = _day_range(windows, cfg.slack)
    rows_sql, names = findings_sql(lake, cfg, hosts)
    got = run(rows_sql, {"since": since, "until": until, **names})
    if len(got) > cfg.max_rows:
        raise ScoreError(
            f"more than {cfg.max_rows} findings on the run's hosts: not read "
            "(a shorter answer would be silently wrong)"
        )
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
        )
    )


def telemetry_sql(
    lake: Any, cfg: ReadConfig, hosts: list[str], windows: Mapping[int, tuple[datetime, datetime]]
) -> tuple[str, dict[str, Any]]:
    """One grouped read: per host name, the raw events inside each step's window (both ends
    inside) and after it.  Step numbers are ints, so the column names carry no outside text."""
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
        sums.append(f"sum(CASE WHEN {time} > :e{int(n)} THEN 1 ELSE 0 END) AS a{int(n)}")
        values[f"s{int(n)}"], values[f"e{int(n)}"] = start - cfg.slack, end
    since, until = _day_range(windows, cfg.slack)
    sql = (
        f"SELECT lower({host}) AS host, {', '.join(sums)} FROM {table} "
        f"WHERE {time} >= :since AND {time} < :until AND {cond_host} GROUP BY lower({host}) "
        f"LIMIT {MAX_NAMES + 1}"
    )
    return sql, {"since": since, "until": until, **params, **values}


def read_telemetry(run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord) -> Telemetry:
    """Count the raw events of each step's target inside and after each step's window."""
    windows = step_windows(record, cfg.grace)
    if not windows:
        return Telemetry()
    sql, params = telemetry_sql(lake, cfg, _hosts(record, windows), windows)
    got = run(sql, params)
    if len(got) > MAX_NAMES:
        raise ScoreError(f"more than {MAX_NAMES} host names match the run's targets: not read")
    targets = {_host(s.target) for s in record.steps}
    counts: dict[tuple[str, int], int] = {}
    after: dict[tuple[str, int], int] = {}
    others: dict[int, list[str]] = {}
    for r in got:
        name = _host(r["host"])
        for s in record.steps:
            n = s.step_no
            if n not in windows:
                continue
            inside, later = int(r.get(f"c{n}") or 0), int(r.get(f"a{n}") or 0)
            if name == _host(s.target):
                counts[(name, n)], after[(name, n)] = inside, later
            elif (inside or later) and _other_form(name, s.target, targets):
                others.setdefault(n, []).append(name)
    return Telemetry(counts, after, {n: tuple(v) for n, v in others.items()})


def score_from_lake(
    run: Runner, lake: Any, cfg: ReadConfig, record: RunRecord, *, now: datetime
) -> ScoreResult:
    """Both reads, then :func:`score`.  A record with no step that ran reads nothing."""
    return score(
        record,
        read_findings(run, lake, cfg, record),
        read_telemetry(run, lake, cfg, record),
        now=now,
        grace=cfg.grace,
        slack=cfg.slack,
        settle=cfg.settle,
    )


__all__ += ["findings_sql", "score_from_lake", "telemetry_sql"]
