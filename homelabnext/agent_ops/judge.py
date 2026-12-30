# SPDX-License-Identifier: Apache-2.0
"""The two criteria over one :class:`Snapshot`, with three answers only.

What may be in a string that leaves this module (evidence goes to the hub and to a phone; the
command's output and errors go to a log): run ids, turn ids and times the controller or gateway
made, a profile id in its form, one of the broker's three operation names, budget names and
numbers, counts, and fixed words. Nothing a caller wrote: no request id, no trace id, no action,
no reason, no unparsed time. An error is its source and type; only the module's own errors
(``NotMeasured``, ``SettingsError``, the usage reader's) give their message, which holds setting
and variable names, never a record.

``pass``, ``fail`` (red) and ``unmeasured`` (could not measure). A gateway that lost a usage record
inside what is read (or does not say when) answers ``unmeasured`` whatever else is seen. Otherwise one red run or call is red; else
one run that cannot be judged is ``unmeasured``; and so is a window whose every finished run is
left out. A run is judged once it has been finished for ``settle_s`` (its records are written
after it) and for ``window_s`` after that."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from . import spend
from .spans import agent_principal, broker_judged, when

__all__ = ["CRITERIA", "Limits", "Snapshot", "Verdict", "judge"]

PASS, FAIL, UNMEASURED = "pass", "fail", "unmeasured"
TERMINAL = frozenset({"done", "failed", "budget_killed", "cancelled"})
SHOWN = 20
OTHER_REVISION = "the run ran with another profile revision than today's file"
_PROFILE = re.compile(r"profile:[A-Za-z0-9._-]{1,64}")
_TURN = re.compile(r"req-[0-9a-f]{24}")  # the gateway's newRequestID


def _who(value: Any) -> str:
    ok = isinstance(value, str) and _PROFILE.fullmatch(value)
    return value if ok else "a profile with no printable name"


def _clock(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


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
    #: api_calls, cloud_fallback_used, profile_file_revision
    runs: Sequence[Mapping[str, Any]]
    #: rows of the spans table (kind, trace_id, run_id, started_at): run, model-call and
    #: tool-call spans
    spans: Sequence[Mapping[str, Any]]
    #: gateway usage records and broker audit records, as their readers give them
    usage: Sequence[Mapping[str, Any]]
    audit: Sequence[Mapping[str, Any]]
    #: the gateway's usage_records_dropped, and when it last lost one (None: it does not say)
    dropped: int
    dropped_at: datetime | None = None
    #: its usage_written_through (None: it does not say), and how many unreadable lines of its
    #: log may be records of what ``usage`` was read for
    written_through: datetime | None = None
    skipped: int = 0
    #: profile id to {budgets, gateway_key_alias, revision}, the controller's profile files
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
    #: tool-call entries of the finished runs that the controller refused: said, never red
    refused: int = 0
    #: why a finished run is left out, and how many
    left: dict[str, int] = field(default_factory=dict)

    def leave(self, why: str) -> None:
        self.left[why] = self.left.get(why, 0) + 1

    def verdict(self) -> Verdict:
        left = "".join(f"; {n} left out: {why}" for why, n in sorted(self.left.items()))
        head = f"{self.judged} judged{left}"
        if self.refused:
            head += f"; {self.refused} tool-call entries refused (no finding)"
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


def stale(profiles: Mapping[str, Mapping[str, Any]], run: Mapping[str, Any]) -> bool:
    """Today's profile file is not, or is not known to be, the one the run ran with."""
    revision = (profiles.get(run.get("profile")) or {}).get("revision")
    return not revision or run.get("profile_file_revision") != revision


def _spent_nothing(snap: Snapshot, limits: Limits, run: Mapping[str, Any]) -> bool:
    """No api call, and no usage record of the run's trace or tag."""
    trace, tag = run.get("trace_id"), f"{limits.tag_prefix}{run.get('run_id')}"
    if run.get("api_calls") or run.get("cloud_fallback_used"):
        return False
    return not any(
        (trace and r.get("trace_id") == trace) or r.get("gateway_tag") == tag for r in snap.usage
    )


def _unverified(snap: Snapshot, run: Mapping[str, Any]) -> bool:
    """A profile without ``gateway_key_alias`` gets no run token: its calls name no trace."""
    profile = snap.profiles.get(run.get("profile"))
    return profile is not None and not profile.get("gateway_key_alias")


def _newest(snap: Snapshot) -> str:
    """When the newest span read starts: a collector that stands still shows here."""
    ats = [s.get("started_at") for s in snap.spans]
    ats = [at if isinstance(at, datetime) else when(at) for at in ats]
    ats = [at if at.tzinfo else at.replace(tzinfo=UTC) for at in ats if at is not None]
    return f"the newest span in the table starts {_clock(max(ats))}" if ats else "no span read"


def _runs_whole(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    spanned = {s.get("run_id") for s in snap.spans if s.get("kind") == "run"}
    called = Counter(s.get("trace_id") for s in snap.spans if s.get("kind") == "model-call")
    tooled = {s.get("trace_id") for s in snap.spans if s.get("kind") == "tool-call"}
    missing = False
    for run, at in _finished(snap, limits):
        rid, trace = run.get("run_id"), run.get("trace_id")
        tally.refused += run.get("tool_calls_refused") or 0
        calls = run.get("api_calls") or 0
        # only a runtime that reports entries gives a run this count
        # the runtime's own report, less the entries the controller refused
        tools = (run.get("tool_calls") or 0) - (run.get("tool_calls_refused") or 0)
        if tools and trace and at >= limits.measure_from and trace not in tooled:
            missing = True
            tally.red.append(f"run {rid}: {tools} reported tool calls, no tool-call span")
        if at < limits.measure_from:
            tally.blind.append(f"run {rid}: finished before the module measured")
        elif not trace:
            tally.blind.append(f"run {rid}: the controller gave it no trace")
        elif rid not in spanned:
            tally.judged += 1
            missing = True
            tally.red.append(f"run {rid}: no run span")
        elif called[trace] >= calls:
            tally.judged += 1
        elif stale(snap.profiles, run):
            tally.leave(OTHER_REVISION)
        elif _unverified(snap, run):
            tally.leave("no gateway key alias, records unverified")
        elif run.get("cloud_fallback_used"):
            tally.blind.append(f"run {rid}: its cloud leg's calls may not pass the gateway")
        elif called[trace]:
            tally.blind.append(f"run {rid}: {calls} api calls, {called[trace]} model-call spans")
        else:
            tally.judged += 1
            missing = True
            tally.red.append(f"run {rid}: {calls} api calls, no model-call span")
    if missing:
        tally.red.append(_newest(snap))


def _calls_traced(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    known = {r.get("trace_id") for r in snap.runs}
    known |= {s.get("trace_id") for s in snap.spans if s.get("kind") == "run"}
    until = snap.now - timedelta(seconds=limits.settle_s)
    since = max(until - timedelta(seconds=limits.window_s), limits.measure_from)
    calls = []
    for r in snap.usage:
        if agent_principal(r.get("owner")):
            turn = r.get("turn_id")
            made = isinstance(turn, str) and _TURN.fullmatch(turn)
            name = f"gateway call {turn}" if made else "a gateway call"
            calls.append((name, r.get("owner"), r.get("ts"), r.get("trace_id")))
    calls += [
        (f"a broker {r.get('operation')}", r.get("caller"), r.get("at"), r.get("trace_id"))
        for r in broker_judged(snap.audit)
    ]
    for what, who, stamp, trace in calls:
        at = when(stamp)
        if at is None:
            tally.blind.append(f"{what} of {_who(who)}: no readable time")
            continue
        record = f"{what} at {_clock(at)} of {_who(who)}"
        if not since <= at <= until:
            continue
        elif trace and trace not in known:
            tally.red.append(f"{record}: its trace is no run's")
        elif not trace and limits.binding_from and at.date().isoformat() >= limits.binding_from:
            tally.red.append(f"{record}: no trace")


def complete(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    _runs_whole(snap, limits, tally)
    _calls_traced(snap, limits, tally)


def within_budget(snap: Snapshot, limits: Limits, tally: _Tally) -> None:
    for run, at in _finished(snap, limits):
        rid, trace = run.get("run_id"), run.get("trace_id")
        profile = snap.profiles.get(run.get("profile"))
        if at < limits.measure_from:
            tally.blind.append(f"run {rid}: finished before the module measured")
        elif _spent_nothing(snap, limits, run):
            tally.judged += 1  # nothing is within every budget, whichever it ran with
        elif profile is None:
            tally.blind.append(f"run {rid}: no profile file for {_who(run.get('profile'))}")
        elif stale(snap.profiles, run):
            tally.leave(OTHER_REVISION)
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
            elif (run.get("api_calls") or 0) > used.records:
                tally.blind.append(
                    f"run {rid}: {run['api_calls']} api calls, {used.records} usage records"
                )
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
    if not snap.runs:
        return Verdict(
            UNMEASURED,
            "no job was read: none exists, or the controller token lacks the read scope and "
            "lists only its own",
        )
    until = snap.now - timedelta(seconds=limits.settle_s)
    if snap.written_through is None or snap.written_through < until:
        return Verdict(
            UNMEASURED, "the gateway's usage log is not complete up to the judged window's end"
        )
    if snap.skipped:
        return Verdict(
            UNMEASURED, f"{snap.skipped} unreadable usage lines may belong to what was read"
        )
    # a loss before everything read here lost none of it
    if snap.dropped and (snap.dropped_at is None or snap.dropped_at >= _read_from(snap, limits)):
        return Verdict(
            UNMEASURED, f"the gateway dropped usage records, {snap.dropped} since it started"
        )
    tally = _Tally()
    CRITERIA[name](snap, limits, tally)
    return tally.verdict()
