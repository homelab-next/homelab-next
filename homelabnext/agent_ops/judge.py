# SPDX-License-Identifier: Apache-2.0
"""The two criteria over one :class:`Snapshot`, with three answers only.

``pass``, ``fail`` (red) and ``unmeasured`` (could not measure). A gateway that lost a usage record
inside what is read (or does not say when) answers ``unmeasured`` whatever else is seen. Otherwise one red run or call is red; else
one run that cannot be judged is ``unmeasured``; and so is a window whose every finished run is
left out. A run is judged once it has been finished for ``settle_s`` (its records are written
after it) and for ``window_s`` after that."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from . import spend
from .spans import agent_principal, broker_judged, when

__all__ = ["CRITERIA", "Limits", "Snapshot", "Verdict", "judge"]

PASS, FAIL, UNMEASURED = "pass", "fail", "unmeasured"
TERMINAL = frozenset({"done", "failed", "budget_killed", "cancelled"})
SHOWN = 20


@dataclass(frozen=True)
class Limits:
    #: runs finished, and calls made, before this are older than the module
    measure_from: datetime
    window_s: int = 86400
    settle_s: int = 3600
    #: the day on and after which a call without a trace is red (decision 5); None: not set
    binding_from: str | None = None
    #: the controller's ``events.gateway_tag_prefix``: a run's tag is this and its run id
    tag_prefix: str = ""


@dataclass(frozen=True)
class Snapshot:
    now: datetime
    #: the controller's jobs: run_id, trace_id, profile, state, created_at, finished_at,
    #: api_calls, cloud_fallback_used
    runs: Sequence[Mapping[str, Any]]
    #: rows of the spans table (kind, trace_id, run_id), run and model-call spans
    spans: Sequence[Mapping[str, Any]]
    #: gateway usage records and broker audit records, as their readers give them
    usage: Sequence[Mapping[str, Any]]
    audit: Sequence[Mapping[str, Any]]
    #: the gateway's usage_records_dropped, and when it last lost one (None: it does not say)
    dropped: int
    dropped_at: datetime | None = None
    #: profile id to {budgets, gateway_key_alias}, the controller's profile files
    profiles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class Verdict:
    status: str
    evidence: str


@dataclass
class _Tally:
    red: list[str] = field(default_factory=list)
    blind: list[str] = field(default_factory=list)
    judged: int = 0
    #: why a finished run is left out, and how many
    left: dict[str, int] = field(default_factory=dict)

    def leave(self, why: str) -> None:
        self.left[why] = self.left.get(why, 0) + 1

    def verdict(self) -> Verdict:
        left = "".join(f"; {n} left out: {why}" for why, n in sorted(self.left.items()))
        head = f"{self.judged} judged{left}"
        lines, status = [], PASS
        if self.red:
            lines, status = self.red, FAIL
        elif self.blind:
            lines, status = self.blind, UNMEASURED
        elif self.left and not self.judged:
            status = UNMEASURED
        more = [f"(+{len(lines) - SHOWN} more)"] if len(lines) > SHOWN else []
        return Verdict(status, "\n".join([head, *lines[:SHOWN], *more]))


def _finished(snap: Snapshot, limits: Limits):
    """The runs that finished inside the window and have settled."""
    until = snap.now - timedelta(seconds=limits.settle_s)
    since = until - timedelta(seconds=limits.window_s)
    for run in snap.runs:
        at = when(run.get("finished_at"))
        if run.get("state") in TERMINAL and at is not None and since <= at <= until:
            yield run, at


def _unverified(snap: Snapshot, run: Mapping[str, Any]) -> bool:
    """A profile without ``gateway_key_alias`` gets no run token: its calls name no trace."""
    profile = snap.profiles.get(run.get("profile"))
    return profile is not None and not profile.get("gateway_key_alias")


def _runs_whole(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    spanned = {s.get("run_id") for s in snap.spans if s.get("kind") == "run"}
    called = {s.get("trace_id") for s in snap.spans if s.get("kind") == "model-call"}
    for run, at in _finished(snap, limits):
        rid, trace = run.get("run_id"), run.get("trace_id")
        if at < limits.measure_from:
            tally.blind.append(f"run {rid}: finished before the module measured")
        elif not trace:
            tally.blind.append(f"run {rid}: the controller gave it no trace")
        elif rid not in spanned:
            tally.judged += 1
            tally.red.append(f"run {rid}: no run span")
        elif not run.get("api_calls") or trace in called:
            tally.judged += 1
        elif _unverified(snap, run):
            tally.leave("no gateway key alias, records unverified")
        elif run.get("cloud_fallback_used"):
            tally.blind.append(f"run {rid}: its cloud leg's calls may not pass the gateway")
        else:
            tally.judged += 1
            tally.red.append(f"run {rid}: {run['api_calls']} api calls, no model-call span")


def _calls_traced(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    known = {r.get("trace_id") for r in snap.runs}
    known |= {s.get("trace_id") for s in snap.spans if s.get("kind") == "run"}
    until = snap.now - timedelta(seconds=limits.settle_s)
    since = max(until - timedelta(seconds=limits.window_s), limits.measure_from)
    calls = [
        ("gateway call", r.get("turn_id"), r.get("owner"), r.get("ts"), r.get("trace_id"))
        for r in snap.usage
        if agent_principal(r.get("owner"))
    ]
    calls += [
        ("broker request", r.get("request_id"), r.get("caller"), r.get("at"), r.get("trace_id"))
        for r in broker_judged(snap.audit)
    ]
    for what, ident, who, stamp, trace in calls:
        at = when(stamp)
        if at is None:
            tally.blind.append(f"{what} {ident}: no readable time")
        elif not since <= at <= until:
            continue
        elif trace and trace not in known:
            tally.red.append(f"{what} {ident} of {who}: its trace is no run's")
        elif not trace and limits.binding_from and at.date().isoformat() >= limits.binding_from:
            tally.red.append(f"{what} {ident} of {who}: no trace")


def complete(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    _runs_whole(snap, limits, tally)
    _calls_traced(snap, limits, tally)


def within_budget(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    for run, at in _finished(snap, limits):
        rid, trace = run.get("run_id"), run.get("trace_id")
        profile = snap.profiles.get(run.get("profile"))
        if at < limits.measure_from:
            tally.blind.append(f"run {rid}: finished before the module measured")
        elif profile is None:
            tally.blind.append(f"run {rid}: no profile file for {run.get('profile')}")
        elif not profile.get("budgets"):
            tally.leave("the profile sets no budget")
        elif _unverified(snap, run):
            tally.leave("no gateway key alias, records unverified")
        elif not trace:
            tally.blind.append(f"run {rid}: the controller gave it no trace")
        else:
            used = spend.total(
                snap.usage,
                trace,
                f"{limits.tag_prefix}{rid}",
                profile["gateway_key_alias"],
            )
            past = spend.over(used, profile["budgets"])
            if past:
                tally.judged += 1
                tally.red.append(
                    f"run {rid}: {past} {used.total[past]:g} of {profile['budgets'][f'max_{past}']:g}"
                )
            elif run.get("api_calls") and not used.records:
                tally.blind.append(f"run {rid}: api calls but no usage record")
            elif run.get("cloud_fallback_used"):
                tally.blind.append(f"run {rid}: its cloud leg's spend may not be recorded")
            else:
                tally.judged += 1


CRITERIA = {"trace-complete": complete, "within-budget": within_budget}


def _read_from(snap: Snapshot, limits: Limits) -> datetime:
    """The oldest time a record is judged from: the window's start, or an earlier judged run's."""
    start = snap.now - timedelta(seconds=limits.settle_s + limits.window_s)
    begun = (when(run.get("created_at")) for run, _ in _finished(snap, limits))
    return min([start, *(at for at in begun if at is not None)])


def judge(name: str, snap: Snapshot, limits: Limits) -> Verdict:
    # a loss before everything read here lost none of it
    if snap.dropped and (snap.dropped_at is None or snap.dropped_at >= _read_from(snap, limits)):
        return Verdict(
            UNMEASURED, f"the gateway dropped usage records, {snap.dropped} since it started"
        )
    tally = _Tally()
    CRITERIA[name](snap, limits, tally)
    return tally.verdict()
