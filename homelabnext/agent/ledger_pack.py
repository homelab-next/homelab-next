# SPDX-License-Identifier: Apache-2.0
"""The fleet ledger as a part of the coordinator's context pack (ADR-0035, decisions 6 and 7).

:func:`render` is pure: the same entries, times and budget give the same bytes. It shows counts,
then one line for each entry, filled by priority until the ledger's share of the pack is full:

1. open entries that are blocked, overdue or failed;
2. open entries changed since the last cycle;
3. other open entries;
4. closed entries kept as exceptions;
5. routine work, as counts per profile and period.

Above the lines stand the patterns that are due (:mod:`~homelabnext.agent.coordinator_notes`),
each with the keys it rests on. Within a level newer entries go first. What does not fit is
counted by level in the text. Only
live entries that pass their schema are shown; the rest are counted, never shown, and make the
label ``red``. A profile is named only when the caller says it knows it; another is shown as
``unknown`` and counted. "Changed" goes by the fold's own time, so late news counts.

The text comes from records and events outside the platform, so it is in the untrusted-data
envelope (:mod:`~homelabnext.agent.envelope`). It belongs in a manifest section of ``source:
input``, which the pack assembler screens and fences; never in a static or stable one.
:attr:`Rendered.tlp` is the strictest label among the values read (ADR-0033 decision 4).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from homelabnext import tlp

from . import ledger_values as values
from .coordinator_notes import PATTERN_MAX, PATTERN_THRESHOLD, due_patterns
from .envelope import wrap_untrusted

__all__ = ["LEDGER_CHARS", "LEVELS", "Rendered", "render"]

#: the ledger's share of a pack's character budget when the caller names none
LEDGER_CHARS = 8000
LEVELS = ("needs attention", "changed", "open", "kept exceptions", "routine counts")
_ATTENTION = frozenset({"blocked", "overdue", "failed", "timeout"})


@dataclass(frozen=True)
class Rendered:
    text: str
    #: the label of what was read, for the section that carries the text
    tlp: str
    #: level (1 to 5) -> lines left out for size
    left_out: Mapping[int, int]
    #: live values that fail their schema, by key
    invalid: tuple[str, ...]
    #: the ledger keys and report digests in the text: what a reader of it may cite
    keys: tuple[str, ...]
    digests: tuple[str, ...]
    #: the counts alone are over the budget
    exceeded: bool
    #: values naming a profile that is not known
    unknown_profiles: int
    #: the cycle's time, the ``now`` it was rendered at
    at: str
    #: each due pattern and the line that shows it
    patterns: tuple[tuple[Mapping[str, Any], str], ...] = ()
    #: every due pattern, those past the most a cycle shows included
    patterns_due: tuple[Mapping[str, Any], ...] = ()


def _when(t: datetime, name: str) -> str:
    if not isinstance(t, datetime) or t.tzinfo is None:
        raise ValueError(f"{name} must be an aware datetime")
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _since(value: Mapping[str, Any]) -> str:
    """When the ledger learned of this state: the fold's time, else the source's."""
    return value.get("folded_at") or value["updated_at"] or ""


def _line(key: str, value: Mapping[str, Any]) -> str:
    fields = ["status", "profile", "blocked_on", "reopened", "updated_at", "closed_at"]
    out = [f"- {key}"]
    out += [f"{f}={'-' if value[f] is None else value[f]}" for f in fields if f in value]
    if value.get("report_digest"):
        out.append(f"report={value['report_digest']}")
    return " ".join(out)


def _newest(found: list[tuple[str, Mapping[str, Any]]], at: str) -> list:
    """Newest first, ties by key; an entry with no time goes last."""
    by_key = sorted(found, key=lambda f: f[0])
    return sorted(by_key, key=lambda f: f[1][at] or "", reverse=True)


def _routine(docs: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """One line per profile and period from the rollups and the warm ``count`` entries."""
    totals: dict[tuple[str, str], Counter[str]] = {}
    for key, value in docs.items():
        if key.startswith("rollup-"):
            counts = Counter(value["counts"])
            counts["exceptions"] += value["exceptions"]
            period = value["period"]
        elif key.startswith("warm-") and value["class"] == "count":
            counts, period = Counter({value["status"]: 1}), value["closed_at"][:7]
        else:
            continue
        totals.setdefault((period, value["profile"] or "-"), Counter()).update(counts)
    order = sorted(totals, key=lambda t: t[1])
    order.sort(key=lambda t: "" if t[0] == "all" else t[0], reverse=True)
    return [
        f"- routine profile={profile} period={period} "
        + " ".join(f"{k}={n}" for k, n in sorted(totals[period, profile].items()) if n)
        for period, profile in order
    ]


def render(
    entries: Mapping[str, str],
    *,
    now: datetime,
    since: datetime | None,
    profiles: Collection[str],
    budget_chars: int = LEDGER_CHARS,
    pattern_threshold: int = PATTERN_THRESHOLD,
) -> Rendered:
    """The ledger's text for the cycle at ``now``; ``since`` is the last cycle's time, None for
    the first. ``entries`` are the live entries (:func:`~homelabnext.agent.ledger.entries`),
    ``profiles`` the ids of the profiles that exist (``profile:<name>``). A kind of exception that
    reached ``pattern_threshold`` since ``since`` is shown as a pattern."""
    present = _when(now, "now")
    last = "" if since is None else _when(since, "since")
    behind = last > present
    if behind:  # the clock went back: show everything as changed rather than hide a change
        last = ""
    docs: dict[str, dict[str, Any]] = {}
    invalid = []
    for key in sorted(entries):
        if key.startswith("cursor-"):
            continue
        value = values.load(key, entries[key])
        if value is None:
            invalid.append(key)
        else:
            docs[key] = value
    due = due_patterns(docs, last=last, threshold=pattern_threshold)
    unknown = 0
    for key, value in docs.items():
        if value["profile"] is not None and value["profile"] not in profiles:
            unknown += 1
            docs[key] = {**value, "profile": "unknown"}

    hot = [(k, v) for k, v in docs.items() if values.tier_of(k) == "hot"]
    attention = [f for f in hot if f[1]["status"] in _ATTENTION or f[1]["blocked_on"]]
    calm = [f for f in hot if f not in attention]
    changed = [f for f in calm if not last or _since(f[1]) > last]
    others = [f for f in calm if f not in changed]
    kept = [
        (k, v)
        for k, v in docs.items()
        if k.startswith("exc-") or (k.startswith("warm-") and v["class"] == "keep")
    ]
    levels = [
        [(_line(k, v), k, v) for k, v in _newest(found, at)]
        for found, at in (
            (attention, "updated_at"),
            (changed, "updated_at"),
            (others, "updated_at"),
            (kept, "closed_at"),
        )
    ]
    levels.append([(line, None, None) for line in _routine(docs)])

    statuses = Counter(v["status"] for _, v in hot)
    fresh = sum(not last or _since(v) > last for _, v in hot)
    closed = sum(k.startswith("warm-") and (not last or _since(v) > last) for k, v in docs.items())
    # what fails the schema cannot be shown to carry no stricter label
    label = "red" if invalid else str(tlp.strictest(v["tlp"] for v in docs.values()))
    head = [
        f"fleet ledger, TLP:{label.upper()}",
        f"open: {len(hot)}" + "".join(f" {s}={n}" for s, n in sorted(statuses.items())),
        f"open and blocked, overdue or failed: {len(attention)}",
        f"changed since the last cycle: {fresh} open, {closed} closed",
    ]
    if behind:
        head.append("the clock is behind the last cycle's time: everything counts as changed")
    known = {"-", *profiles}
    due = [{**p, "profile": p["profile"] if p["profile"] in known else "unknown"} for p in due]
    patterns = []
    for p in due[:PATTERN_MAX]:
        line = f"pattern kind={p['kind']} profile={p['profile']} count={p['count']} keys: "
        patterns.append((p, line + " ".join(p["keys"]) + " ."))
    head += [line for _, line in patterns]
    if len(due) > PATTERN_MAX:
        head.append(f"patterns left out: {len(due) - PATTERN_MAX}")

    def foot(left: Mapping[int, int]) -> list[str]:
        cut = ", ".join(f"level {n} ({LEVELS[n - 1]}): {c}" for n, c in sorted(left.items()))
        out = [f"left out for size: {cut or 'nothing'}"]
        if unknown:
            out.append(f"profile names not known, shown as unknown: {unknown}")
        if invalid:
            out.append(f"values that fail the schema, not shown: {len(invalid)}")
        return out

    def wrapped(lines: list[str]) -> str:
        return wrap_untrusted("\n".join(lines), "fleet-ledger", "ledger-pack")

    # room for the footer as long as it can get, then lines until one does not fit
    everything = [line for found in levels for line, _, _ in found]
    if len(wrapped(head + everything + foot({}))) <= budget_chars:
        free = sum(len(line) + 1 for line in everything)
    else:
        worst = {n: len(found) for n, found in enumerate(levels, 1) if found}
        free = budget_chars - len(wrapped(head + foot(worst)))
    shown: list[str] = []
    keys: list[str] = []
    digests: set[str] = set()
    left: dict[int, int] = {}
    for n, found in enumerate(levels, 1):
        for line, key, value in found:
            if left or len(line) + 1 > free:
                left[n] = left.get(n, 0) + 1
                continue
            free -= len(line) + 1
            shown.append(line)
            if key is not None:
                keys.append(key)
                if value["report_digest"]:
                    digests.add(value["report_digest"])
    text = wrapped(head + shown + foot(left))
    return Rendered(
        text=text,
        tlp=label,
        left_out=left,
        invalid=tuple(invalid),
        keys=tuple(keys),
        digests=tuple(sorted(digests)),
        exceeded=len(text) > budget_chars,
        unknown_profiles=unknown,
        at=present,
        patterns=tuple(patterns),
        patterns_due=tuple(due),
    )
