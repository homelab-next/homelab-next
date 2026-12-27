# SPDX-License-Identifier: Apache-2.0
"""Every sentence of the brief that code writes.  Counts and fixed words only: code cannot judge
whether a day was quiet, so no adjective says so."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

__all__ = [
    "NAMES",
    "NO_SOURCE_TEXT",
    "SEVERITY",
    "WITHHELD",
    "WITHHELD_TITLE",
    "more_text",
    "needs_text",
    "reading_text",
    "rule_text",
    "summary",
    "titles_text",
    "unread_text",
    "where_text",
]

SEVERITY = {0: "Unknown", 1: "Info", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}

#: a card none of whose titles may be copied: it names the setting that says so
WITHHELD_TITLE = "Title withheld by the setting fired.private_hosts"
#: one opened alert of such a host, on a card that does show a title
WITHHELD = "title withheld (fired.private_hosts)"

#: the sections' headings, in the page's order after "Needs you"
NAMES = {
    "fired": "What fired",
    "wild": "Reported in the wild, and we run it",
    "cases": "Cases and response",
    "honeypot": "Honeypot",
    "agents": "Our own agents",
    "blind_spots": "Blind spots",
}

#: what will feed a section that has no source yet
NO_SOURCE_TEXT = {
    "wild": "Not connected. It needs the vulnerability findings and a list of CVEs seen exploited.",
    "cases": "Not connected. It needs the case store and the automation runs.",
    "honeypot": "Not connected. It needs the decoy's event table.",
    "agents": "Not connected. It needs the agent audit table.",
}


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count:,} {one if count == 1 else many or one + 's'}"


def where_text(hosts: int, host: str, names: Sequence[str] = ()) -> str:
    """``names``: the first of them; a file of an earlier release has none."""
    if hosts == 1:
        return host or "(no name)"
    if not names:
        return _n(hosts, "host")
    more = hosts - len(names)
    return ", ".join(names) + (f" and {more:,} more" if more > 0 else "")


def titles_text(titles: int) -> str:
    """What a closed card says beside its one title; empty when there is no other."""
    return f"and {_n(titles - 1, 'other title')}" if titles > 1 else ""


def more_text(count: int) -> str:
    return f"and {count:,} more not shown" if count > 0 else ""


def unread_text(why: str) -> str:
    return f"Its alerts could not be read: {why}"


def rule_text(rule: str, techniques: Sequence[str]) -> str:
    """``rule``: ``product:number``."""
    number = rule.partition(":")[2] or "(no number)"
    return " · ".join([f"Rule {number}", *([", ".join(techniques)] if techniques else [])])


def reading_text(reading: str, trend: str, first_in_window: str) -> str:
    """``first_in_window``: an ISO time."""
    if reading == "new":
        return f"New. Starts {first_in_window[11:16]} UTC"
    if reading == "unknown":
        return "No earlier days to compare"
    return f"{reading.capitalize()}, {trend}" if trend else reading.capitalize()


def needs_text(kind: str, *, count: int = 0, section: str = "") -> str:
    if kind == "section-failed":
        return f"“{NAMES[section]}” could not be read, so this brief is incomplete."
    if kind == "section-stale":
        return f"The source of “{NAMES[section]}” has stopped or lags: its newest event is old."
    if kind == "section-empty":
        return f"The source of “{NAMES[section]}” holds nothing for the last 24 hours."
    if kind == "silent-hosts":
        return (
            f"{_n(count, 'sender')} that reported earlier this week did not report in the last "
            "24 hours."
        )
    if kind == "new-high":
        return f"{_n(count, 'alert')} at High or above fired for the first time this week."
    raise ValueError(f"unknown kind {kind!r}")


def _fired_sentences(s: Mapping[str, Any]) -> list[str]:
    status = s["status"]
    if status == "failed":
        return ["What fired could not be read."]
    if status == "empty":
        return [
            "No finding at all reached the lake in the last 24 hours. That is not the same as a "
            "quiet day."
        ]
    out = []
    if status == "stale":
        out.append(
            f"The newest finding in the lake is from {s['newest'][:16].replace('T', ' ')} UTC."
        )
    kinds = len(s["rows"]) + s["more"]
    out.append(
        f"{_n(kinds, 'kind')} of alert fired at {SEVERITY[s['bar']]} or above in the last 24 hours."
    )
    if kinds and s["history_days"]:
        out.append(f"{s['new']:,} of them did not fire on any earlier day of this week.")
    return out


def _blind_sentences(s: Mapping[str, Any]) -> list[str]:
    status = s["status"]
    if status == "failed":
        return ["Who reported could not be read."]
    if status == "empty":
        return ["No sender reported anything in the last 24 hours."]
    if status == "stale":
        newest = s["newest"][:16].replace("T", " ")
        return [f"Nothing has arrived from any sender since {newest} UTC."]
    quiet = len(s["silent"]) + s["silent_more"]
    gone = (
        "none that reported earlier this week went silent"
        if not quiet
        else f"{quiet:,} went silent"
    )
    return [f"{_n(s['seen_24h'], 'sender')} reported; {gone}."]


def summary(sections: Mapping[str, Mapping[str, Any]]) -> str:
    out = _fired_sentences(sections["fired"]) + _blind_sentences(sections["blind_spots"])
    waiting = sum(1 for s in sections.values() if s["status"] == "no_source")
    if waiting:
        out.append(f"{_n(waiting, 'section')} {'has' if waiting == 1 else 'have'} no source yet.")
    return " ".join(out)
