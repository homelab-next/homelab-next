# SPDX-License-Identifier: Apache-2.0
"""The rules of consolidated memory (ADR-0050 decisions 4 and 5): rungs, what a run and a pass
may each write, expiry and the review queue.  Pure functions over entries and records; the store
(:mod:`homelabnext.agent.memory`) applies them, and only for a profile with
``memory_consolidation``.

**The pass only suggests** (the operator's answer of 2026-12-25 on ADR-0050).  A pass adds
hypotheses, confirms them and proposes promotions.  Whatever would correct, retire, merge or
demote an entry is stored as a *suggestion* on it, which changes nothing until an operator
approves it (``MemoryAdmin.review``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from .compiler import CONSOLIDATION_SCOPE

#: the platform keys a pass's batch writes in :data:`~.compiler.CONSOLIDATION_SCOPE`: the newest
#: run rendered, and (once) when existing entries started their clocks
CURSOR_KEY, MIGRATED_KEY = "through", "migrated"
#: the platform key of the stuck counter, and the runs it remembers as counted
STUCK_KEY, STUCK_RUNS = "stuck", 8
#: the most closure identifiers of an index entry
INDEX_MAX_CLOSURE = 32
#: the most characters of a topic's summary line (ADR-0032's level 0)
SUMMARY_MAX = 160
#: how long before now the store's own record must already show a hypothesis expired
EXPIRY_CONFIRM = timedelta(hours=1)
#: expired hypotheses retired in one transaction
EXPIRY_BATCH = 500
#: what a record and an entry of consolidated memory carry beside ADR-0037's fields
STATE_FIELDS = (
    "rung",
    "kind",
    "shadow",
    "hyp_since",
    "pending",
    "suggestion",
    "live_only",
    "expired",
    "consolidation_reason",
    "expect_rev",
)
STATE_KEYS = frozenset(STATE_FIELDS)
#: the state a value-preserving write keeps
_KEPT = ("rung", "kind", "shadow", "hyp_since", "live_only")
_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


#: refusals of the same window in a row that page the operator
STUCK_AFTER = 3


@dataclass(frozen=True)
class Stuck:
    """How often in a row the pass that starts at ``window`` (its cursor) was refused."""

    window: str | None = None
    refusals: int = 0


def after_pass(state: Stuck, window: str | None, applied: bool) -> tuple[Stuck, str | None]:
    """The state after a pass that started at ``window``, and ``"page"`` (the third refusal in a
    row, once), ``"recover"`` (a paged window was accepted, or the cursor has left it) or
    None.  The cursor is not moved
    here: only the store moves it, in the transaction that applies the report."""
    if applied:
        return Stuck(), "recover" if state.refusals >= STUCK_AFTER else None
    count = state.refusals + 1 if state.refusals and state.window == window else 1
    if state.refusals >= STUCK_AFTER and state.window != window:  # only an apply moves it
        return Stuck(window, count), "recover"
    return Stuck(window, count), "page" if count == STUCK_AFTER else None


def read_stuck(entries: Mapping[str, Any]) -> tuple[Stuck, dict[str, Any]]:
    """The stored counter of ``entries``, and the whole record beside it: ``runs`` counted
    already, ``seen`` (the newest pass ``--due`` looked at) and ``applied_at``."""
    found = (entries.get(CONSOLIDATION_SCOPE) or {}).get(STUCK_KEY)
    doc = json.loads(found["value"]) if found and found.get("value") else {}
    return Stuck(doc.get("window"), doc.get("refusals", 0)), {
        "runs": list(doc.get("runs") or ()),
        "seen": doc.get("seen"),
        "applied_at": doc.get("applied_at"),
    }


class Refusal(Exception):
    """An update the rules refuse: ``problem`` (no key, no value) and its reason class, one of
    the ``agent.memory.consolidated`` event's ``refusals``."""

    def __init__(self, problem: str, kind: str = "schema") -> None:
        super().__init__(problem)
        self.problem, self.kind = problem, kind


def digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def duration(text: str) -> timedelta:
    """``"24h"`` or ``"14d"`` as a timedelta."""
    return timedelta(**{{"h": "hours", "d": "days"}[text[-1]]: int(text[:-1])})


def enabled(profile: Mapping[str, Any]) -> bool:
    return bool(profile.get("memory_consolidation"))


def consolidated(profile: Mapping[str, Any], scope: str) -> bool:
    """Whether ``scope`` of ``profile`` has rungs: an opted-in profile's model-written scopes."""
    return enabled(profile) and scope not in (profile.get("platform_scopes") or ())


def rung(entry: Mapping[str, Any]) -> str:
    """An entry without a rung (written before its profile opted in) is a hypothesis."""
    return str(entry.get("rung") or "hypothesis")


def marker(entries: Mapping[str, Any]) -> str | None:
    """When the first pass started the clocks of the entries that had no rung, or None."""
    found = (entries.get(CONSOLIDATION_SCOPE) or {}).get(MIGRATED_KEY)
    return found.get("value") if found else None


def clock(
    entry: Mapping[str, Any], scope: str, key: str, start: str | None, ttl: timedelta
) -> str | None:
    """When a hypothesis's ttl started, or None (not yet).  An entry from before its profile
    opted in starts at the first pass's cursor time, spread by a hash of the key across one ttl."""
    if entry.get("hyp_since"):
        return str(entry["hyp_since"])
    if start is None:
        return None
    spread = int.from_bytes(hashlib.sha256(f"{scope}\0{key}".encode()).digest()[:8], "big")
    offset = timedelta(microseconds=spread % max(1, ttl // timedelta(microseconds=1)))
    began = datetime.strptime(start, _FMT).replace(tzinfo=UTC) + offset
    return began.strftime(_FMT)


def expired(
    entry: Mapping[str, Any],
    scope: str,
    key: str,
    start: str | None,
    ttl: timedelta,
    now: str,
) -> bool:
    """Whether ``entry`` is a live hypothesis older than ``ttl`` at ``now`` (log stamps)."""
    if entry.get("status") != "live" or rung(entry) != "hypothesis":
        return False
    since = clock(entry, scope, key, start, ttl)
    if since is None:
        return False
    return since <= _before(now, ttl)  # log stamps are fixed width: they sort as text


@lru_cache(maxsize=64)
def _before(now: str, ttl: timedelta) -> str:
    return (datetime.strptime(now, _FMT) - ttl).strftime(_FMT)


def is_withdrawal(entry: Mapping[str, Any]) -> bool:
    """An open suggestion to stop showing an approved index value (demote or retire)."""
    s = entry.get("suggestion")
    if not s or entry.get("rung") != "index":
        return False
    return s["what"] in ("retirement", "demotion")


def is_pending(entry: Mapping[str, Any]) -> bool:
    """Whether ``entry`` holds a pending revision (ADR-0050 decision 5): a promotion, or a
    suggested change of an index value.  A withdrawal is not one."""
    if entry.get("status") != "live":
        return False
    if entry.get("pending"):
        return True
    return (
        bool(entry.get("suggestion")) and entry.get("rung") == "index" and not is_withdrawal(entry)
    )


@dataclass(frozen=True)
class Cite:
    """One transcript an update cites, as the pass's pack records it."""

    uid: str
    finished_at: str
    truncated: bool
    redacted: bool
    names: frozenset[str]  # its identity and its aliases
    pack_id: str  # the pack its run ran on: a run that wrote the key does not confirm it


def carry(cur: Mapping[str, Any] | None) -> dict[str, Any]:
    """The state a value-preserving write of ``cur`` keeps.  A waiting suggestion is not
    listed here: the fold keeps it until an operator decides it."""
    out = {f: cur[f] for f in _KEPT if cur and cur.get(f) is not None}
    if cur and cur.get("pending"):
        out["pending"] = cur["pending"]
    return out


def run_write(
    op: str,
    cur: Mapping[str, Any] | None,
    value: str | None,
    at: str,
    live_only: bool,
) -> dict[str, Any]:
    """The state fields of the record an ordinary run appends (decision 4).  ``cur`` is the live
    entry (None for an ``add``)."""
    if cur is not None and cur.get("rung") == "index":
        raise Refusal("a run may not change an index entry")
    if op == "retire":
        return {}
    if op == "verify":
        out = carry(cur)
        out.setdefault("rung", "hypothesis")
        if live_only:
            out["live_only"] = True
        return out
    out = {"rung": "hypothesis"}
    if live_only:
        out["live_only"] = True
    if op == "add" or cur is None:
        out["hyp_since"] = at
        return out
    if cur.get("rung") == "note":  # the confirmed value stays as the shadow
        if cur.get("value") is not None:
            out["shadow"] = {"rev": cur["rev"], "value_digest": digest(cur["value"])}
        out["hyp_since"] = at
    else:  # still the same hypothesis: its clock does not restart
        out.update({f: cur[f] for f in ("shadow", "hyp_since") if cur.get(f)})
    return out


#: the reasons each kind of pass update may give
_ADD = ("corrected", "merged")
_RETIRE = ("duplicate", "merged", "contradicted", "corrected", "demoted", "live-state")
_CHANGE = ("corrected", "contradicted", "merged")
_SAME = ("confirmed", "promoted", "demoted", "merged")
_RUNGS = ("hypothesis", "note", "index")


@dataclass(frozen=True)
class Proposal:
    """What a pass's update comes to: ``state`` of a record to append, or ``suggest``, what is
    stored for the operator instead (``{op, value?, value_digest, rung, kind?}``).  Neither:
    the update changes nothing and writes no revision."""

    state: dict[str, Any] | None = None
    suggest: dict[str, Any] | None = None


def _summary(value: str) -> bool:
    lines = value.splitlines()
    return bool(lines) and lines[0].strip() != "" and len(lines[0]) <= SUMMARY_MAX


def pass_write(
    update: Mapping[str, Any],
    cur: Mapping[str, Any] | None,
    cites: tuple[Cite, ...],
    closure_before: frozenset[str],
    closure_after: int,
    merged_floor: str | None,
    *,
    written_by: frozenset[str],
    at: str,
    live_only: bool,
    auto_promote: bool,
) -> Proposal:
    """What the pass update ``update`` of the entry ``cur`` (None: a new key) comes to.
    ``closure_before`` is the entry's closure, ``closure_after`` the size it would have after,
    ``merged_floor`` the lowest rung among the entries the batch retires as ``merged``."""
    op, reason = update["op"], update["consolidation_reason"]
    value = update.get("value")
    wanted_rung = update.get("rung")
    rejected = set((cur or {}).get("rejected") or ())

    def check_rung(result: str) -> None:
        if wanted_rung is not None and wanted_rung != result:
            raise Refusal(f"rung does not fit the {reason} {op}: nothing above note is written "
                          "except by a promotion")  # fmt: skip

    def kind_only_on_promotion() -> None:
        if update.get("kind") is not None:
            raise Refusal("kind is stated on a promotion only")

    def suggest(what: str, value_digest: str, result: str, **extra: Any) -> Proposal:
        if f"{what}:{value_digest}" in rejected:
            raise Refusal("the operator rejected this change: a new proposal needs a changed "
                          "value", "deny")  # fmt: skip
        return Proposal(suggest={"op": op, "value_digest": value_digest, "rung": result,
                                 "what": what, **extra})  # fmt: skip

    if op == "add":
        if reason not in _ADD:
            raise Refusal(f"a pass's add may not give the reason {reason}")
        check_rung("hypothesis")
        kind_only_on_promotion()
        state = {"rung": "hypothesis", "hyp_since": at}
        if live_only:
            state["live_only"] = True
        return Proposal(state=state)
    assert cur is not None  # the store refuses every other op of a key that is not live
    now_rung = rung(cur)
    current = digest(cur.get("value") or "")
    if op == "retire":
        if reason not in _RETIRE:
            raise Refusal(f"a retire may not give the reason {reason}")
        if reason == "live-state" and not cur.get("live_only"):
            raise Refusal("live-state is accepted only on retiring a live-only entry")
        kind_only_on_promotion()
        check_rung(now_rung)
        return suggest("retirement", current, now_rung)
    changed = value is not None and digest(value) != current
    if op == "verify" and reason != "confirmed":
        raise Refusal("a pass's verify is a confirmation")
    if op == "replace" and changed:
        if reason not in _CHANGE:
            raise Refusal(f"a value change may not give the reason {reason}")
        new = digest(value)
        shadow = cur.get("shadow")
        kind_only_on_promotion()
        if shadow and shadow["value_digest"] == new:
            result = "note"  # back to the confirmed value: not a demotion
        elif now_rung == "index":
            result = "index"
            if closure_after > INDEX_MAX_CLOSURE:
                raise Refusal(f"an index entry holds at most {INDEX_MAX_CLOSURE} closure "
                              "identifiers", "source")  # fmt: skip
            if cur.get("kind") == "topic" and not _summary(value):
                raise Refusal(f"a topic starts with a summary line of at most {SUMMARY_MAX}")
        else:
            result = "hypothesis"
        check_rung("hypothesis" if result == "index" else result)
        return suggest("change", new, result, value=value)
    # value-preserving
    if reason not in _SAME:
        raise Refusal(f"an update that keeps the value may not give the reason {reason}")
    if reason != "promoted":
        kind_only_on_promotion()
    if reason == "confirmed":
        check_rung("note")
        if now_rung != "hypothesis":
            raise Refusal("only a hypothesis is confirmed")
        later = [c for c in cites if c.finished_at > str(cur.get("updated_at"))]
        if not later:
            raise Refusal("a confirmation cites a run that finished after the hypothesis was "
                          "written", "source")  # fmt: skip
        others = [c for c in later if c.pack_id not in written_by]
        if not others:
            raise Refusal("a confirmation needs another run than one that wrote the entry",
                          "source")  # fmt: skip
        fresh = [c for c in others if not c.names & closure_before]
        if not fresh:
            raise Refusal("a confirmation may not rest on a transcript the entry already holds",
                          "source")  # fmt: skip
        if all(c.truncated or c.redacted for c in fresh):
            raise Refusal("a truncated or redacted transcript cannot be the only cite", "source")
        state = carry(cur)
        state.pop("shadow", None)
        state.pop("hyp_since", None)
        state["rung"] = "note"
        return Proposal(state=state)
    if reason == "promoted":
        check_rung("index")
        kind = update.get("kind")
        if now_rung != "note" or cur.get("pending"):
            raise Refusal("only a note with no promotion pending is promoted")
        if kind is None:
            raise Refusal("a promotion states its kind")
        if cur.get("live_only"):
            raise Refusal("a live-only entry is never promoted")
        if closure_after > INDEX_MAX_CLOSURE:
            raise Refusal(f"an index entry holds at most {INDEX_MAX_CLOSURE} closure "
                          "identifiers", "source")  # fmt: skip
        if kind == "topic" and not _summary(cur.get("value") or ""):
            raise Refusal(f"a topic starts with a summary line of at most {SUMMARY_MAX}")
        if f"promotion:{current}" in rejected:
            raise Refusal("the operator rejected this promotion: a new proposal needs a changed "
                          "value", "deny")  # fmt: skip
        state = carry(cur)
        if auto_promote:
            state.update(rung="index", kind=kind)
        else:
            state["pending"] = {"kind": kind}
        return Proposal(state=state)
    if reason == "demoted":
        if now_rung == "hypothesis":
            raise Refusal("a hypothesis cannot be demoted")
        result = wanted_rung or "note"
        if _RUNGS.index(result) >= _RUNGS.index(now_rung):
            raise Refusal("a demotion lowers the rung")
        return suggest("demotion", current, result)
    # merged: a survivor whose value did not change takes the lowest merged rung
    result = min((now_rung, merged_floor or now_rung), key=_RUNGS.index)
    check_rung(result)
    if result != now_rung:
        return suggest("demotion", current, result)
    if merged_floor is None or closure_after <= len(closure_before):
        return Proposal()  # nothing was merged into it: no revision
    if now_rung == "index":  # an approved entry changes only by a review, sources included
        if closure_after > INDEX_MAX_CLOSURE:
            raise Refusal(f"an index entry holds at most {INDEX_MAX_CLOSURE} closure "
                          "identifiers", "source")  # fmt: skip
        return suggest("merge", current, "index")
    return Proposal(state=carry(cur) or {"rung": now_rung})
