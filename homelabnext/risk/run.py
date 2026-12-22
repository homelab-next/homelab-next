# SPDX-License-Identifier: Apache-2.0
"""One run of the risk scorer, and the backfill: intake, coverage, score, remember.

A run, under the ledger's file lock (a second start while one is running changes nothing and exits
0):

1. reads the lake's findings into the ledger (:func:`~homelabnext.risk.intake.run_intake`);
2. proves which expected hosts can be seen (:mod:`homelabnext.risk.coverage`);
3. scores every entity coverage says is scored, over 24 and 168 hours, at ``now``;
4. stores the run, the coverage and, only when the run is ok, the snapshots; then prunes.

Seen and dark are different things, and stay different everywhere.  An expected host that is SEEN
but has no finding has a stored score of 0.  A host that is not seen (dark, never seen, no sensor,
source stale) has no snapshot at all: its score is unknown, never zero.  A name that is in the data
and not in the expected list is scored and marked ``unlisted``.

A run is NOT ok when intake failed or is behind by more than the stale limit, or when coverage
could not be read.  It still records coverage, stores no snapshot (a score computed from a
half-read window must never become a baseline) and the command exits 1.  A stale source with a
healthy intake is not a failed run: every host reads ``unknown`` and is listed as blind.

What a snapshot holds, and how a past score is rebuilt: a snapshot keeps only (entity, window, time,
value, breadth).  The tree behind it is NOT stored; ``explain`` recomputes it from the stored
observations (entity, rule, hour: count, severity, first and last time, techniques, title) with the
score settings, which :func:`~homelabnext.risk.settings.RiskSettings.score_digest` fingerprints
into the run record.  The observations are kept 35 days, the snapshots 90.  If the settings changed
or a late read replaced an hour, the recomputed value can differ from the stored one; ``explain``
prints both and says so.

With the settings' ``expected_change`` section, an observation whose every finding is a file change
that the site's own rollout explains (:mod:`homelabnext.risk.expected`) is stored marked, shown by
``explain`` and given no points: the marked ones are taken out before the score is computed.  Any
failure of that decision leaves the observation unmarked, so a score is never lower for it.

Nothing here notifies anyone, publishes an event or calls a webhook.  Time is an argument.
"""

from __future__ import annotations

import bisect
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.lake.ceiling import RedGrant, raw_query

from .coverage import (
    CoverageError,
    CoverageResult,
    Expected,
    Sighting,
    judge,
    read_sightings,
    read_source_newest,
)
from .entities import group_by_entity
from .expected import ExpectedChange, read_applies, split_expected
from .intake import IntakeResult, plan_spans, read_range, run_intake
from .ledger import OBSERVATION_DAYS, Ledger
from .model import Observation, Score, hour_of, utc
from .pairs import update_pairs
from .score import score as score_entity
from .settings import WINDOWS, RiskSettings
from .tactics import source as attack_source

__all__ = ["MAX_BACKFILL_HOURS", "RunResult", "backfill", "run_once"]

HOUR = timedelta(hours=1)
MAX_BACKFILL_HOURS = OBSERVATION_DAYS * 24  # older hours would be pruned as soon as they were read
_GRANT = RedGrant(
    "risk-score", "counts, names, times and finding titles; read to score, never sent"
)
_PAIRS_GRANT = RedGrant(
    "risk-score", "program names, pids and times of process starts; kept as base names, never sent"
)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class RunResult:
    ran: bool  # False: another run held the lock and nothing was done
    ok: bool
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def exit_code(self) -> int:
        return 0 if (not self.ran or self.ok) else 1


def _reader(lake: Any) -> Callable[[str, Mapping[str, Any]], list[dict[str, Any]]]:
    return lambda sql, params: raw_query(lake, _GRANT, sql, params)


def _canonical(expected: Sequence[Expected], coverage: CoverageResult) -> dict[str, str]:
    """case-folded name -> the spelling to show, for every entity that is scored."""
    return {
        c.entity.casefold(): c.entity for c in (*coverage.hosts, *coverage.unlisted) if c.scored
    }


def _judge(
    cfg: RiskSettings, ledger: Ledger, lake: Any, expected: Sequence[Expected], now: datetime
) -> tuple[CoverageResult | None, str]:
    """Coverage as of ``now``, or (None, why).  A name that findings carry but the list lacks is
    offered to the judge as sighted, so a finding on an unlisted name is never silently unscored;
    a listed host is judged by the raw archive alone."""
    try:
        hours = max(24, math.ceil(cfg.silence_hours))
        sightings = read_sightings(lake, cfg.catalog, now, hours=hours)
        newest = read_source_newest(lake, cfg.catalog, now)
    except CoverageError as exc:
        return None, f"coverage: {exc}"[:500]
    listed = {e.name.casefold() for e in expected}
    extra: dict[str, list[Observation]] = {}
    for o in ledger.observations(since=hour_of(now - 168 * HOUR), until=now + HOUR):
        if o.entity.casefold() not in listed:
            extra.setdefault(o.entity.casefold(), []).append(o)
    found = [
        Sighting(
            sorted(group, key=lambda o: (-o.count, o.entity))[0].entity,
            sum(o.count for o in group),
            max(o.last for o in group),
        )
        for group in extra.values()
    ]
    result = judge(
        expected,
        [*sightings.hosts, *found],
        newest,
        now,
        cfg.silence_hours,
        cfg.stale_minutes,
        cfg.max_unlisted,
        unnamed=sightings.unnamed,
    )
    return result, ""


def _marker(
    cfg: RiskSettings, lake: Any, now: datetime
) -> ExpectedChange | None:  # fmt: skip
    if cfg.expected_change is None:
        return None
    return ExpectedChange(cfg.expected_change, cfg.intake, _reader(lake), lake, now)


def _reach(cfg: RiskSettings) -> timedelta:
    """How far before ``now`` a run looks again at stored observations when it decides which are
    expected: a partner that is seen up to ``lag`` later still explains the first sighting."""
    lag = cfg.expected_change.lag if cfg.expected_change is not None else timedelta(0)
    return lag + cfg.intake.overlap_hours * HOUR


def _first_read(cfg: RiskSettings, ledger: Ledger, now: datetime) -> datetime:
    """The first hour this run's intake will read again (``now`` when it will read nothing)."""
    spans = plan_spans(cfg.intake, ledger.cursor(cfg.intake.source).position, now)
    return spans[0][0] if spans else now


def _mark(
    marker: ExpectedChange | None, cfg: RiskSettings, ledger: Ledger, since: datetime, now: datetime
) -> None:
    """The pass over the stored observations from ``since`` (never before the ledger's memory) to
    now; the hours the intake just read are in it, and were stored as not expected."""
    if marker is not None:
        oldest = now - timedelta(days=OBSERVATION_DAYS)
        marker.mark_range(ledger, max(since, oldest), hour_of(now) + HOUR)


def _expected_summary(
    marker: ExpectedChange | None,
    ledger: Ledger,
    canon: Mapping[str, str],
    since: datetime,
    until: datetime,
) -> dict[str, Any] | None:
    """The run's account of the feature (None when it is off): expected observations of the scored
    entities in the window, what this run marked, the applies file and what went wrong."""
    if marker is None:
        return None
    grouped = group_by_entity(ledger.observations(since=since, until=until), canon)
    n = sum(1 for obs in grouped.values() for o in obs if o.expected)
    return marker.summary(n)


def _score_now(
    cfg: RiskSettings, ledger: Ledger, coverage: CoverageResult, expected: Sequence[Expected],
    now: datetime,
) -> list[Score]:  # fmt: skip
    canon = _canonical(expected, coverage)
    grouped = group_by_entity(
        ledger.observations(since=hour_of(now - max(WINDOWS) * HOUR), until=now + HOUR), canon
    )
    return [
        score_entity(name, split_expected(grouped.get(name, ()))[0], w, now, cfg.score)
        for name in canon.values()
        for w in WINDOWS
    ]


def _summary(
    cfg: RiskSettings,
    now: datetime,
    intake: IntakeResult,
    coverage: CoverageResult | None,
    problems: list[str],
    scores: Sequence[Score],
    stored: int,
    expected_change: dict[str, Any] | None = None,
) -> dict[str, Any]:
    highest: dict[str, Any] = {}
    for w in WINDOWS:
        best = max((s for s in scores if s.window_hours == w), key=lambda s: s.value, default=None)
        highest[str(w)] = None if best is None else {"entity": best.entity, "value": best.value}
    scored = {s.entity for s in scores}
    quiet = sorted(
        {s.entity for s in scores if s.window_hours == WINDOWS[0] and not s.contributions}
    )
    out = {
        "ok": not problems,
        "problems": problems,
        "now": now.isoformat(),
        "intake": intake.summary(),
        "coverage": None if coverage is None else coverage.counts,
        "source_stale": None if coverage is None else coverage.source_stale,
        "unlisted_alarm": None if coverage is None else coverage.unlisted_alarm,
        "blind": [] if coverage is None else list(coverage.blind),
        "scored": len(scored),
        "scored_zero": len(quiet),  # seen, no finding in the window: a stored 0
        "snapshots": stored,
        "highest": highest,
        "attack_version": attack_source().get("attack_version"),
        "settings_digest": cfg.score_digest,
    }
    if expected_change is not None:  # a run without the section says nothing about it
        out["expected_change"] = expected_change
    return out


def _problems(cfg: RiskSettings, intake: IntakeResult, coverage_error: str) -> list[str]:
    out = []
    if not intake.ok:
        out.append(f"intake failed: {intake.error}")
    elif intake.behind_hours * 60 > cfg.stale_minutes:
        out.append(
            f"intake is {intake.behind_hours:g} hours behind (more than the stale limit of "
            f"{cfg.stale_minutes:g} minutes); more to read: {intake.more_to_read}"
        )
    if coverage_error:
        out.append(coverage_error)
    return out


def _pairs(cfg: RiskSettings, ledger: Ledger, lake: Any, now: datetime) -> dict[str, Any] | None:
    if cfg.process_pairs is None:
        return None
    change = cfg.expected_change
    applies = None if change is None else read_applies(change.applies_file, now)
    return update_pairs(
        ledger,
        lambda sql, params: raw_query(lake, _PAIRS_GRANT, sql, params),
        lake,
        cfg.catalog,
        cfg.process_pairs,
        applies,
        change,
        now,
    )


def _remember(
    ledger: Ledger,
    started: datetime,
    clock: Callable[[], datetime],
    now: datetime,
    summary: dict[str, Any],
    coverage: CoverageResult | None,
) -> None:
    """Store the run and its coverage, then prune; what pruning removed joins the summary."""
    run_id = ledger.add_run(started, utc(clock()), summary)
    if coverage is not None:
        ledger.add_coverage(run_id, [*coverage.hosts, *coverage.unlisted])
    summary["pruned"] = ledger.prune(now)


def run_once(
    cfg: RiskSettings,
    ledger: Ledger,
    lake: Any,
    expected: Sequence[Expected],
    *,
    now: datetime,
    clock: Callable[[], datetime] = _now,
) -> RunResult:
    """One run at ``now``; see the module text.  ``clock`` stamps the run record only."""
    now = utc(now)
    with ledger.lock() as got:
        if not got:
            return RunResult(False, True, {"status": "already running: nothing was done"})
        started = utc(clock())
        marker = _marker(cfg, lake, now)
        first_read = _first_read(cfg, ledger, now)
        intake = run_intake(_reader(lake), lake, cfg.intake, ledger, now=now)
        _mark(marker, cfg, ledger, min(first_read, now - _reach(cfg)), now)
        coverage, coverage_error = _judge(cfg, ledger, lake, expected, now)
        problems = _problems(cfg, intake, coverage_error)
        scores: list[Score] = []
        if coverage is not None:
            scores = _score_now(cfg, ledger, coverage, expected, now)
        stored = 0
        if not problems and scores:
            stored = ledger.add_snapshots(scores)
        extra = _expected_summary(
            marker,
            ledger,
            {} if coverage is None else _canonical(expected, coverage),
            hour_of(now - max(WINDOWS) * HOUR),
            now + HOUR,
        )
        summary = _summary(
            cfg, now, intake, coverage, problems, scores if not problems else [], stored, extra
        )
        pairs = _pairs(cfg, ledger, lake, now)
        if pairs is not None:  # after the scores: a failed read loses no score, and fails the run
            summary["process_pairs"] = pairs
            if not pairs["ok"]:
                problems.append(f"process pairs: {pairs['error']}")
                summary["ok"] = False
        _remember(ledger, started, clock, now, summary, coverage)
        return RunResult(True, not problems, summary)


def backfill(
    cfg: RiskSettings,
    ledger: Ledger,
    lake: Any,
    expected: Sequence[Expected],
    *,
    hours: int,
    now: datetime,
    clock: Callable[[], datetime] = _now,
) -> RunResult:
    """Read the last ``hours`` hours (at most 35 days), then store a snapshot for every past hour
    that has a FULL window behind it inside what was just read: the 24 hour snapshot of hour T needs
    the hours T-24 to T, the 168 hour one T-168 to T.  An hour whose window reaches before the first
    hour read gets no snapshot of that window.  Nothing is stored when any span failed to read.
    The entities scored are those coverage says are scored NOW (the past cannot be re-judged).
    Reading the same range twice replaces the same rows, so the second run changes nothing."""
    now = utc(now)
    if not 1 <= hours <= MAX_BACKFILL_HOURS:
        raise ValueError(f"hours is 1 to {MAX_BACKFILL_HOURS}")
    with ledger.lock() as got:
        if not got:
            return RunResult(False, True, {"status": "already running: nothing was done"})
        started = utc(clock())
        first = hour_of(now) - timedelta(hours=hours)
        marker = _marker(cfg, lake, now)
        intake = read_range(_reader(lake), lake, cfg.intake, ledger, start=first, now=now)
        _mark(marker, cfg, ledger, first, now)
        coverage, coverage_error = _judge(cfg, ledger, lake, expected, now)
        problems = _problems(cfg, intake, coverage_error)
        per_window = dict.fromkeys(WINDOWS, 0)
        stored = 0
        if not problems and coverage is not None:
            canon = _canonical(expected, coverage)
            grouped = group_by_entity(
                ledger.observations(since=first, until=hour_of(now) + HOUR), canon
            )
            batch: list[Score] = []
            hour = hour_of(now)
            for name in canon.values():
                obs = sorted(split_expected(grouped.get(name, ()))[0], key=lambda o: o.hour)
                hours_of = [o.hour for o in obs]
                t = first
                while t <= hour:
                    for w in WINDOWS:
                        if t - timedelta(hours=w) < first:
                            continue
                        lo = bisect.bisect_left(hours_of, t - timedelta(hours=w))
                        hi = bisect.bisect_right(hours_of, t)
                        batch.append(score_entity(name, obs[lo:hi], w, t, cfg.score))
                        per_window[w] += 1
                    t += HOUR
            stored = ledger.add_snapshots(batch)
        extra = _expected_summary(
            marker,
            ledger,
            {} if coverage is None else _canonical(expected, coverage),
            first,
            hour_of(now) + HOUR,
        )
        summary = _summary(cfg, now, intake, coverage, problems, [], stored, extra)
        summary.update(
            kind="backfill",
            hours=hours,
            first_hour=first.isoformat(),
            snapshots_by_window={str(w): n for w, n in per_window.items()},
        )
        _remember(ledger, started, clock, now, summary, coverage)
        return RunResult(True, not problems, summary)
