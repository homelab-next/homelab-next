# SPDX-License-Identifier: Apache-2.0
"""File changes that the site's own rollout explains get no points.

A file-integrity event gives two lake rows: a detection finding and a file activity row.  They have
the same host and time, and the file row's ``message`` is the finding's title; no id is shared.

A file change on host H, seen at time T, is EXPECTED only when both hold:

1. an apply record for H exists with ``started - margin <= T`` and ``finished >= T - lag`` (the
   periodic integrity scan reports a change up to about twelve hours after it was made, so ``lag``
   is 13 hours by default; a time window alone would be wrong).  For a path under ``live_paths``,
   which the sensor reports at once, ``live_lag_minutes`` (15) takes the place of ``lag``;
2. the same (file path, activity, sha-256) was seen within ``lag`` of T on at least ``min_hosts``
   hosts (H included, never fewer than two), each of which meets condition 1 for its own sighting.
   A change with no hash matches only another with no hash (a deletion never has one).

An observation (entity, rule, hour) is expected only when EVERY finding in it is matched, by host,
time and title, to expected file changes; when several file rows share host, time and title, all of
them must be expected.  One unexplained finding keeps the whole observation's points.

A change on a path under ``never_paths`` (by default the account, sudo, ssh and pam files), on a
path that is not absolute or has ``..`` in it, or on any ``authorized_keys`` or ``authorized_keys2``
file is never expected.  A path list holds absolute prefixes, matched on whole path components:
``/etc/cron.d`` covers ``/etc/cron.d/x`` and not ``/etc/cron.daily/x``.

Anything missing, unreadable, over a row limit or unclear means NOT expected, so a failure leaves a
score as it would be without this module, never lower.  The decision is made by a pass over the
ledger's stored observations after each intake (:meth:`ExpectedChange.mark_range`), so a partner
that is seen hours later still explains an earlier sighting; the intake itself writes every
observation as not expected, and a failed pass leaves the rows as they are.  The score's arithmetic
(:mod:`homelabnext.risk.score`) never sees an expected observation (:func:`split_expected`).

The applies file is JSON lines, one apply per line::

    {"host": "host-a.example.com", "started": "2026-03-01T10:00:00+00:00",
     "finished": "2026-03-01T10:20:00+00:00", "id": "run-1"}

How it is produced and shipped is not this module's concern.  A bad line is ignored and counted; so
is an apply longer than six hours, one that ends in the future and one that ends before it starts.
Only the last :data:`MAX_FILE_BYTES` of the file are read.  Host names are compared ignoring case,
as the scorer compares its expected hosts.  Limit: any identical change on two or more hosts that
were both rolled out to shortly before looks the same as the rollout, whether or not it went through
the deploy path, so it is treated as expected (``live_paths`` narrows this for files the sensor
reports at once).  Those lines stay visible in ``hnx risk explain``.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ..lake.dialect import dialect_of, field_expr
from ..lake.errors import LakeError
from ..lake.sqlparams import quote_table
from .intake import IntakeConfig, IntakeError, _hour, _keep, _time, finding_columns
from .ledger import Ledger
from .model import Observation, hour_of, utc

__all__ = [
    "MAX_APPLY",
    "MAX_FILE_BYTES",
    "Applies",
    "Apply",
    "Change",
    "ExpectedChange",
    "ExpectedChangeConfig",
    "expected_keys",
    "read_applies",
    "read_changes_sql",
    "read_findings_sql",
    "split_expected",
]

MAX_APPLY = timedelta(hours=6)
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_LINE_CHARS = 4096
MAX_WINDOWS = 24  # separate stretches of time one span may need to read; more is not read
PIECE = timedelta(hours=6)  # the hours of observations decided together
HEADING = "expected change (no points)"
DEFAULT_NEVER_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/pam.d",
)
_ALWAYS_NEVER_NAMES = ("authorized_keys", "authorized_keys2")


def path_parts(path: str) -> tuple[str, ...] | None:
    """The components of an absolute path, empty and ``.`` parts dropped; None for a path that is
    not absolute or has a ``..`` in it (such a path is never expected)."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        return None
    parts = tuple(p for p in path.split("/") if p not in ("", "."))
    return None if ".." in parts else parts


def under(parts: tuple[str, ...], prefixes: Iterable[tuple[str, ...]]) -> bool:
    """Whether ``parts`` is one of ``prefixes`` or below one, whole components only."""
    return any(parts[: len(p)] == p for p in prefixes)


@dataclass(frozen=True)
class ExpectedChangeConfig:
    applies_file: Path
    lag_hours: float = 13.0
    margin_minutes: float = 5.0
    min_hosts: int = 2
    max_rows: int = (
        20_000  # per statement; hitting it means nothing is expected, never a short answer
    )
    live_paths: tuple[str, ...] = ()  # the sensor reports these at once
    live_lag_minutes: float = 15.0
    never_paths: tuple[str, ...] = DEFAULT_NEVER_PATHS

    def __post_init__(self) -> None:
        object.__setattr__(self, "applies_file", Path(self.applies_file))
        if not self.applies_file.is_absolute():
            raise ValueError("applies_file is an absolute path")
        if not 0 < self.lag_hours <= 72:
            raise ValueError("lag_hours is more than 0 and at most 72")
        if not 0 <= self.margin_minutes <= 120:
            raise ValueError("margin_minutes is 0 to 120")
        if self.min_hosts < 2:
            raise ValueError("min_hosts is at least 2")
        if self.max_rows < 1:
            raise ValueError("max_rows is at least 1")
        if not 0 < self.live_lag_minutes <= self.lag_hours * 60:
            raise ValueError("live_lag_minutes is more than 0 and at most lag_hours")
        for name in ("live_paths", "never_paths"):
            paths = tuple(getattr(self, name))
            for p in paths:
                parts = path_parts(p)
                if parts is None or not parts:
                    raise ValueError(f"{name}: {p!r} is an absolute path without ..")
            object.__setattr__(self, name, paths)

    @property
    def lag(self) -> timedelta:
        return timedelta(hours=self.lag_hours)

    @property
    def live_lag(self) -> timedelta:
        return timedelta(minutes=self.live_lag_minutes)

    @property
    def live_prefixes(self) -> list[tuple[str, ...]]:
        return [path_parts(p) for p in self.live_paths]  # type: ignore[misc]

    @property
    def never_prefixes(self) -> list[tuple[str, ...]]:
        return [path_parts(p) for p in self.never_paths]  # type: ignore[misc]

    @property
    def margin(self) -> timedelta:
        return timedelta(minutes=self.margin_minutes)

    def digest_doc(self) -> dict[str, Any]:
        return {
            "applies_file": str(self.applies_file),
            "lag_hours": self.lag_hours,
            "margin_minutes": self.margin_minutes,
            "min_hosts": self.min_hosts,
            "max_rows": self.max_rows,
            "live_paths": sorted(self.live_paths),
            "live_lag_minutes": self.live_lag_minutes,
            "never_paths": sorted(self.never_paths),
        }


# ----------------------------------------------------------------------------- the applies
@dataclass(frozen=True)
class Apply:
    host: str  # as written
    started: datetime
    finished: datetime
    id: str = ""


@dataclass
class Applies:
    by_host: dict[str, list[Apply]] = field(default_factory=dict)  # by case-folded host
    lines: int = 0
    accepted: int = 0
    bad: int = 0  # not a JSON object with a host and two times with an offset
    refused: int = 0  # longer than six hours, ending in the future, or ending before it starts
    truncated: bool = False  # the file was longer than the bound: only its end was read
    problem: str = ""  # why no file could be read

    def summary(self) -> dict[str, Any]:
        return {
            "lines": self.lines,
            "accepted": self.accepted,
            "bad_lines": self.bad,
            "refused": self.refused,
            "truncated": self.truncated,
            "problem": self.problem,
        }


def _when(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("a time is text")
    when = datetime.fromisoformat(value)
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("a time without an offset")
    return utc(when)


def read_applies(path: Path, now: datetime) -> Applies:
    """The applies in ``path``, judged at ``now``.  Never raises: what cannot be read is counted."""
    now = utc(now)
    out = Applies()
    try:
        with open(path, "rb") as f:
            size = f.seek(0, 2)
            if size > MAX_FILE_BYTES:
                f.seek(size - MAX_FILE_BYTES)
                out.truncated = True
            else:
                f.seek(0)
            raw = f.read(MAX_FILE_BYTES)
    except FileNotFoundError:
        out.problem = "the applies file is missing"
        return out
    except OSError as exc:
        out.problem = f"the applies file cannot be read: {type(exc).__name__}"
        return out
    lines = raw.split(b"\n")
    if out.truncated:
        lines = lines[1:]  # the first line is most likely cut in the middle
    for line in lines:
        if not line.strip():
            continue
        out.lines += 1
        try:
            text = line.decode("utf-8")
            if len(text) > MAX_LINE_CHARS:
                raise ValueError("a line that long")
            doc = json.loads(text)
            if not isinstance(doc, dict):
                raise ValueError("not an object")
            host = doc.get("host")
            if not isinstance(host, str) or not host.strip():
                raise ValueError("no host")
            ident = doc.get("id", "")
            if not isinstance(ident, str):
                raise ValueError("an id is text")
            started, finished = _when(doc.get("started")), _when(doc.get("finished"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            out.bad += 1
            continue
        if finished < started or finished - started > MAX_APPLY or finished > now:
            out.refused += 1
            continue
        out.by_host.setdefault(host.strip().casefold(), []).append(
            Apply(host.strip(), started, finished, ident)
        )
        out.accepted += 1
    return out


def covered(
    applies: Applies,
    host: str,
    when: datetime,
    cfg: ExpectedChangeConfig,
    lag: timedelta | None = None,
) -> bool:
    """Condition 1: an apply for ``host`` with ``started - margin <= when`` and
    ``finished >= when - lag`` (``lag`` is the config's unless one is given)."""
    lag = cfg.lag if lag is None else lag
    return any(
        a.started - cfg.margin <= when and a.finished >= when - lag
        for a in applies.by_host.get(host.casefold(), ())
    )


def _eligible(path: str, cfg: ExpectedChangeConfig) -> tuple[str, timedelta] | None:
    """(the normalised path, the lag condition 1 uses for it), or None for a path that is never
    expected."""
    parts = path_parts(path)
    if not parts or parts[-1] in _ALWAYS_NEVER_NAMES or under(parts, cfg.never_prefixes):
        return None
    live = under(parts, cfg.live_prefixes)
    return "/" + "/".join(parts), cfg.live_lag if live else cfg.lag


# ----------------------------------------------------------------------------- the decision
@dataclass(frozen=True)
class Change:
    """One group of identical file rows: same host, time, path, activity, hash and message."""

    host: str
    time: datetime
    path: str
    activity: int
    sha256: str  # "" when the row has none
    message: str


def expected_keys(
    changes: Iterable[Change], applies: Applies, cfg: ExpectedChangeConfig
) -> set[tuple[str, datetime, str]]:
    """The (host, time, message) keys, host case-folded, whose file rows are ALL expected."""
    changes = list(changes)
    groups: dict[tuple[str, int, str], list[Change]] = {}
    for c in changes:
        found = _eligible(c.path, cfg)
        if found is not None and covered(applies, c.host, c.time, cfg, found[1]):
            groups.setdefault((found[0], c.activity, c.sha256), []).append(c)
    ok: set[int] = set()
    for group in groups.values():
        group.sort(key=lambda c: c.time)
        seen: Counter[str] = Counter()
        lo = hi = 0
        for c in group:  # the hosts within ``lag`` either way of c, by two moving ends
            while hi < len(group) and group[hi].time <= c.time + cfg.lag:
                seen[group[hi].host.casefold()] += 1
                hi += 1
            while group[lo].time < c.time - cfg.lag:
                host = group[lo].host.casefold()
                seen[host] -= 1
                if not seen[host]:
                    del seen[host]
                lo += 1
            if len(seen) >= cfg.min_hosts:
                ok.add(id(c))
    good: set[tuple[str, datetime, str]] = set()
    bad: set[tuple[str, datetime, str]] = set()
    for c in changes:
        key = (c.host.casefold(), c.time, c.message)
        (good if id(c) in ok and c.message else bad).add(key)
    return good - bad


# ----------------------------------------------------------------------------- the statements
def read_changes_sql(lake: Any, catalog: str, cfg: ExpectedChangeConfig) -> str:
    """The grouped read of file rows in ``[:since, :until)``; the row limit is inlined (an int)."""
    d = dialect_of(lake)
    table = quote_table(f"{catalog}.soc.file_activity")
    cols = {n: field_expr(d, [n]) for n in (
        "host_name", "time", "file_path", "activity_id", "file_hash_sha256", "message"
    )}  # fmt: skip
    group = ", ".join(cols.values())
    return (
        f"SELECT {cols['host_name']} AS host, {cols['time']} AS t, {cols['file_path']} AS path, "
        f"{cols['activity_id']} AS act, {cols['file_hash_sha256']} AS sha, "
        f"{cols['message']} AS msg, count(*) AS n FROM {table} "
        f"WHERE {cols['time']} >= :since AND {cols['time']} < :until "
        f"GROUP BY {group} LIMIT {cfg.max_rows + 1}"
    )


def _qualified(dialect: str, alias: str, column: str) -> str:
    """The flat column ``column`` of the table aliased ``alias`` (checked as every name is)."""
    field_expr(dialect, [column])
    return f'"{alias}"."{column}"'


def read_findings_sql(lake: Any, intake: IntakeConfig, cfg: ExpectedChangeConfig) -> str:
    """The findings of ``[:since, :until)`` that have a file row with the same host, time and
    message, one row per host, rule, time and title, with the same filter as the intake's read (so
    the counts add up to the observation's).  The lake does the match (EXISTS, so a finding is
    counted once however many file rows it has), and both tables carry the time bounds."""
    d = dialect_of(lake)
    table = quote_table(intake.table)
    files = quote_table(f"{intake.catalog}.soc.file_activity")
    host, product, uid, time, title, hr = finding_columns(d)
    match = (
        f'EXISTS (SELECT 1 FROM {files} AS "f" WHERE {_qualified(d, "f", "time")} >= :since '
        f"AND {_qualified(d, 'f', 'time')} < :until "
        f"AND {_qualified(d, 'f', 'time')} = {_qualified(d, 'd', 'time')} "
        f"AND lower({_qualified(d, 'f', 'host_name')}) = lower({_qualified(d, 'd', 'host_name')}) "
        f"AND {_qualified(d, 'f', 'message')} = {_qualified(d, 'd', 'finding_title')})"
    )
    return (
        f"SELECT {host} AS host, {product} AS product, {uid} AS uid, {hr} AS h, {time} AS t, "
        f'{title} AS title, count(*) AS n FROM {table} AS "d" '
        f"WHERE {time} >= :since AND {time} < :until AND {_keep(d)} AND {match} "
        f"GROUP BY {host}, {product}, {uid}, {hr}, {time}, {title} LIMIT {cfg.max_rows + 1}"
    )


# ----------------------------------------------------------------------------- the marker
Run = Callable[[str, Mapping[str, Any]], list[dict[str, Any]]]


class ExpectedChange:
    """Marks the stored observations that the rollout explains.  One instance serves one run: the
    applies file is read once, at the first piece that needs it.  :meth:`mark_range` never raises."""

    def __init__(
        self, cfg: ExpectedChangeConfig, intake: IntakeConfig, run: Run, lake: Any, now: datetime
    ):
        self.cfg, self.intake, self.run, self.lake, self.now = cfg, intake, run, lake, utc(now)
        self._applies: Applies | None = None
        self.checked = 0  # observations the last pass decided
        self.problems: list[str] = []

    @property
    def applies(self) -> Applies:
        if self._applies is None:
            self._applies = read_applies(self.cfg.applies_file, self.now)
            if self._applies.problem:
                self.problems.append(self._applies.problem)
        return self._applies

    def _problem(self, text: str) -> None:
        if text not in self.problems and len(self.problems) < 10:
            self.problems.append(text[:300])

    def _windows(
        self, start: datetime, end: datetime
    ) -> list[tuple[datetime, datetime]]:  # fmt: skip
        """The stretches of [start, end) in which a finding could be covered by an apply."""
        cfg = self.cfg
        spans = sorted(
            (a.started - cfg.margin, a.finished + cfg.lag)
            for group in self.applies.by_host.values()
            for a in group
        )
        merged: list[list[datetime]] = []
        for lo, hi in spans:
            lo, hi = max(lo, start), min(hi, end)
            if lo >= hi:
                continue
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        return [(a, b) for a, b in merged]

    def mark_range(self, ledger: Ledger, since: datetime, until: datetime) -> int:
        """Decide, for every stored observation with an hour in [``since``, ``until``), whether it
        is expected, and write all the decisions in one ledger transaction.  Hours are taken in
        pieces of six.  When anything fails nothing is written and the rows stay as they were.
        Returns the number of observations looked at (0 on a failure)."""
        since, until = hour_of(since), utc(until)
        try:
            obs = ledger.observations(since=since, until=until)
            marks: list[tuple[str, str, datetime, bool]] = []
            at = since
            while at < until:
                end = min(at + PIECE, until)
                piece = [o for o in obs if at <= o.hour < end]
                if piece:
                    matched = self._decide(at, end)
                    marks += [
                        (
                            o.entity,
                            o.rule,
                            o.hour,
                            matched.get((o.entity, o.rule, o.hour)) == o.count,
                        )
                        for o in piece
                    ]
                at = end
            ledger.set_expected(
                marks, current={(o.entity, o.rule, o.hour): o.expected for o in obs}
            )
        except (LakeError, IntakeError, ValueError, KeyError, TypeError, ArithmeticError) as exc:
            self._problem(f"{type(exc).__name__}: {exc}")
            return 0
        self.checked = len(marks)
        return len(marks)

    def _decide(self, start: datetime, end: datetime) -> dict[tuple[str, str, datetime], int]:
        """{(host, rule, hour): findings matched to expected file changes} for the span."""
        cfg = self.cfg
        windows = self._windows(start, end)
        if not windows:
            return {}
        if len(windows) > MAX_WINDOWS:
            raise IntakeError(f"{len(windows)} separate rollout stretches in one span: not read")
        lo = min(a for a, _ in windows) - cfg.lag
        hi = max(b for _, b in windows) + cfg.lag
        read_f = read_changes_sql(self.lake, self.intake.catalog, cfg)
        rows = self.run(read_f, {"since": lo, "until": hi})
        if len(rows) > cfg.max_rows:
            raise IntakeError(f"more than {cfg.max_rows} file changes in one read: not used")
        changes = []
        for r in rows:
            if r["host"] is None or not str(r["host"]).strip() or r["path"] is None:
                continue  # it can neither be matched nor corroborate; the finding stays unexplained
            changes.append(
                Change(
                    host=str(r["host"]).strip(),
                    time=_time(r["t"]),
                    path=str(r["path"]),
                    activity=int(r["act"] if r["act"] is not None else -1),
                    sha256=str(r["sha"] or "").lower(),
                    message=str(r["msg"] or ""),
                )
            )
        keys = expected_keys(changes, self.applies, cfg)
        if not keys:
            return {}
        flo = min(a for a, _ in windows)
        fhi = max(b for _, b in windows)
        findings = self.run(
            read_findings_sql(self.lake, self.intake, cfg),
            {"since": flo, "until": fhi, "min_severity": self.intake.min_severity},
        )
        if len(findings) > cfg.max_rows:
            raise IntakeError(f"more than {cfg.max_rows} findings in one read: not used")
        matched: dict[tuple[str, str, datetime], int] = {}
        for r in findings:
            host = r["host"]
            if host is None or not str(host).strip():
                continue
            if (str(host).strip().casefold(), _time(r["t"]), str(r["title"] or "")) not in keys:
                continue
            rule = f"{r['product'] or 'unknown'}:{r['uid'] or 'unknown'}"
            k = (str(host), rule, _hour(r["h"]))
            matched[k] = matched.get(k, 0) + int(r["n"])
        return matched

    def summary(self, observations: int) -> dict[str, Any]:
        """What a run says about this feature: ``observations`` is how many expected observations
        the ledger holds in the scored window."""
        applies = self.applies
        return {
            "observations": observations,
            "checked": self.checked,
            "applies": applies.summary(),
            "problems": list(self.problems),
        }


def split_expected(
    observations: Iterable[Observation],
) -> tuple[list[Observation], list[Observation]]:
    """(the observations that score, the expected ones): the decision is taken here, outside the
    score's arithmetic."""
    scored: list[Observation] = []
    expected: list[Observation] = []
    for o in observations:
        (expected if o.expected else scored).append(o)
    return scored, expected
