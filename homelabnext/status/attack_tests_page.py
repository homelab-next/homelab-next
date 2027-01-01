# SPDX-License-Identifier: Apache-2.0
"""The page "Attack tests": the results of the site's own harmless attack tests, the missed ones
first (docs/status.md, "Attack tests page").

Read only.  The input is one file (``schemas/status/attack_tests``) that the site's exporter
writes and delivers into a folder of this host.  Each entry is checked field by field; one that
fails is left out and counted, and no value of it is shown.  Since when a test is missed, how many
runs in a row and how old its last run is are computed here from the runs, never read.  Days are
those of the hub's zone (``--time-zone``).
"""

from __future__ import annotations

import functools
import json
import math
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any

from .. import paths
from . import delivered
from . import hud_words as W
from .changes import HTML, Response
from .clocktime import LocalClock
from .hud_words import esc

__all__ = ["FILE", "ROUTES", "AttackTestsSite"]

ROUTE = "/attack-tests"
NEVER = ROUTE + "/never"
ROUTES = (ROUTE, NEVER)
FILE = "attack-tests.json"
TITLE = "Attack tests"
MAX_BYTES = 1024 * 1024
#: the newest runs of a test the file may hold
KEEP = 6
#: a file delivered or made longer ago than this is old
STALE_AFTER_S = 2 * 3600.0
#: a test whose last run is more days ago than this is marked old
OLD_DAYS = 14
#: two clocks may differ by this much; a time later than that cannot be right
SKEW_S = 300.0
NO_NEXT = "Nobody has written down yet what happens next."
_PARTS = {"tests": "test", "controls": "control", "never_tested": "rule_never"}

HEAD = f"<h2>{TITLE}</h2>"


@functools.cache
def _validators():
    """(the file without its entries' form, one validator for each kind of entry)."""
    import jsonschema

    schema = json.loads(paths.schema_file("status", "attack_tests.schema.json").read_text("utf-8"))
    outer = json.loads(json.dumps(schema))
    for part in _PARTS:
        outer["properties"][part]["items"] = True
    each = {
        part: jsonschema.Draft202012Validator({"$defs": schema["$defs"], "$ref": f"#/$defs/{name}"})
        for part, name in _PARTS.items()
    }
    return jsonschema.Draft202012Validator(outer), each


def _whole(*numbers: Any) -> bool:
    # JSON Schema takes 5.0 for an integer
    return all(type(n) is int for n in numbers)


def _checked(part: str, entry: Any, now: float) -> dict[str, Any] | None:
    """The entry, its runs oldest first with their times as numbers; None when any field is not
    of its exact form or a time is still to come."""
    if next(_validators()[1][part].iter_errors(entry), None) is not None:
        return None
    if part == "never_tested":
        return entry if _whole(entry["number"], entry["level"]) else None
    if not _whole(*(r["number"] for r in entry.get("rules", ()))):
        return None
    runs = []
    for run in entry["runs"]:
        at, seconds = W._ts(run["at"]), run["seconds_to_alert"]
        if at is None or at > now + SKEW_S:
            return None
        # Python's JSON reads NaN, which passes a number's limits
        if seconds is not None and not math.isfinite(seconds):
            return None
        runs.append({**run, "t": at})
    return {**entry, "runs": sorted(runs, key=lambda r: r["t"])}


def _missed(test: Mapping[str, Any]) -> bool:
    return test["runs"][-1]["verdict"] == "missed"


def _streak(test: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The missed runs at the end, oldest first."""
    runs = test["runs"]
    first = len(runs)
    while first and runs[first - 1]["verdict"] == "missed":
        first -= 1
    return runs[first:]


def _took(seconds: float | None) -> str:
    if seconds is None:
        return "time not recorded"
    if seconds < 1:
        return "under 1 s"
    s = int(seconds + 0.5)
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60} s" if s % 60 else f"{s // 60} min"
    return f"{s // 3600} h {s % 3600 // 60} min" if s % 3600 >= 60 else f"{s // 3600} h"


class _Days:
    """Days as the page says them."""

    def __init__(self, local: LocalClock, now: float) -> None:
        self.zone, self.today = local, local.day(now)

    def _day(self, t: float, month: str) -> str:
        day: date = self.zone.day(t)
        # without its year a day stands for itself for less than a year
        year = f" {day.year}" if (self.today - day).days > 300 else ""
        return f"{day.day} {day:{month}}{year}"

    def long(self, t: float) -> str:
        return self._day(t, "%B")

    def short(self, t: float) -> str:
        return self._day(t, "%b")

    def age(self, t: float) -> int:
        return max(0, (self.today - self.zone.day(t)).days)

    def ago(self, t: float) -> str:
        n = self.age(t)
        return "today" if n == 0 else "yesterday" if n == 1 else f"{n} days ago"


def _boxes(test: Mapping[str, Any], days: _Days) -> str:
    said, boxes = [], []
    for run in test["runs"]:
        ok = run["verdict"] == "caught"
        word = "noticed" if ok else "missed"
        said.append(f"{days.long(run['t'])} {word}")
        boxes.append(
            f'<li class="at-{"ok" if ok else "no"}" title="{days.long(run["t"])}: {word}">'
            f"<b>{'&#10003;' if ok else '&#10005;'}</b><span>{days.short(run['t'])}</span></li>"
        )
    return (
        f'<ol class="at-hist" aria-label="Last runs, oldest first: {", ".join(said)}">'
        f"{''.join(boxes)}</ol>"
    )


def _rules(test: Mapping[str, Any]) -> str:
    said = [f"{esc(r['title'])} <small>rule {r['number']}</small>" for r in test["rules"]]
    return "<br>".join(said) or "No alarm rule is written for this yet."


def _since(test: Mapping[str, Any], days: _Days) -> str:
    streak, runs = _streak(test), test["runs"]
    first = days.long(streak[0]["t"])
    # with as many runs as are kept and none noticed, what came before is not known
    if len(streak) == KEEP:
        return f"Not noticed in any of the last {KEEP} runs, the oldest of them on {first}."
    count = "1 run" if len(streak) == 1 else f"{len(streak)} runs in a row"
    if len(streak) == len(runs):
        return f"{first}, {count}. Never noticed so far."
    return f"{first}, {count}. Last noticed on {days.long(runs[-len(streak) - 1]['t'])}."


def _card(test: Mapping[str, Any], days: _Days) -> str:
    return (
        '<article class="at-miss"><p class="at-tag"><b>&#10005;</b> Missed</p>'
        f"<h4>{esc(test['title'])} <small>{esc(test['technique'])}</small></h4>"
        f"<dl><dt>Alarm that should have fired</dt><dd>{_rules(test)}</dd>"
        f"<dt>Missed since</dt><dd>{_since(test, days)}</dd>"
        f"<dt>What happens next</dt><dd>{esc(test.get('next', NO_NEXT))}</dd>"
        f"<dt>Last runs on {esc(test['target'])}</dt><dd>{_boxes(test, days)}</dd></dl></article>"
    )


def _row(test: Mapping[str, Any], days: _Days) -> str:
    last = test["runs"][-1]
    t = last["t"]
    took = _took(last["seconds_to_alert"])
    to = "" if last["seconds_to_alert"] is None else "<small> to alarm</small>"
    if (age := days.age(t)) > OLD_DAYS:
        ago = f'<small class="at-old">! Old: {age} days ago</small>'
    else:
        ago = f"<small>{days.ago(t)}</small>"
    return (
        '<li class="at-item"><div class="at-what"><b class="at-yes">&#10003;</b>'
        f"<span>{esc(test['title'])} <small>{esc(test['technique'])} &middot; "
        f"{esc(test['target'])}</small></span></div>"
        f'<div class="at-secs">{took}{to}</div><div class="at-when">{days.short(t)}{ago}</div>'
        f"{_boxes(test, days)}</li>"
    )


def _lead(tests: int, missed: int) -> str:
    if not missed:
        if tests == 1:
            return "The one test was noticed at its last run."
        return f"All {tests} tests were noticed at their last run."
    if missed == tests:
        if tests == 1:
            return "The one test went unnoticed at its last run."
        return f"All {tests} tests went unnoticed at their last run."
    its = "its" if missed == 1 else "their"
    rest = tests - missed
    other = "the other one" if rest == 1 else f"the other {rest}"
    return (
        f"{missed} of {tests} tests went unnoticed at {its} last run. The alarms noticed {other}."
    )


def _newest(tests: list[dict[str, Any]], days: _Days) -> str:
    last = [t["runs"][-1]["t"] for t in tests]
    new, old = max(last), min(last)
    said = f"Newest test: {days.long(new)}, {days.ago(new)}."
    if days.age(old) != days.age(new):
        said += f" The longest untested one was last run {days.long(old)}, {days.ago(old)}."
    return said


def _never_line(n: int) -> str:
    if not n:
        return ""
    rules = "1 alarm rule has" if n == 1 else f"{n} alarm rules have"
    return f'<p class="at-quiet">{rules} never been tested this way. <a href="{NEVER}">See the list</a></p>'


class AttackTestsSite(delivered.DeliveredSite):
    """``/attack-tests`` and ``/attack-tests/never`` over the folder the file is delivered into."""

    ROUTE, TITLE, HEAD = ROUTE, TITLE, HEAD
    CANNOT = "This page cannot say what the attack tests showed."

    def __init__(
        self, root: str | Path, *, clock: Callable[[], float], local: LocalClock | None = None
    ):
        super().__init__(root, clock=clock)
        self.zone = local or LocalClock()

    def _read(self) -> tuple[dict[str, list[dict[str, Any]]], int, str]:
        """(the entries that can be shown, the number left out, the note of an old file)."""
        now = self.clock()
        doc, mtime = delivered.read_json(self.root, FILE, MAX_BYTES)
        if next(_validators()[0].iter_errors(doc), None) is not None:
            raise delivered.Unusable("form")
        made = W._ts(doc["made_at"])
        if made is None:
            raise delivered.Unusable("form")
        if made > now + SKEW_S:
            raise delivered.Unusable("future")
        good = {
            part: [c for entry in doc[part] if (c := _checked(part, entry, now)) is not None]
            for part in _PARTS
        }
        dropped = sum(len(doc[part]) - len(good[part]) for part in _PARTS)
        stale = ""
        if now - (oldest := min(made, mtime)) > STALE_AFTER_S:
            days = _Days(self.zone, now)
            stale = (
                '<div class="hcard stale"><b class="t">This is not the present</b><p>The results '
                f"were last brought here on {days.long(oldest)}, {days.ago(oldest)}. Tests run "
                "since then are not below.</p></div>"
            )
        return good, dropped, stale

    def _notes(self, dropped: int, stale: str) -> str:
        if not dropped:
            return stale
        n = "1 entry" if dropped == 1 else f"{dropped} entries"
        return stale + (
            f'<div class="hcard unknown"><b class="t">{n} could not be read</b><p>What cannot be '
            "read is left out and not counted. Nothing of it is shown.</p></div>"
        )

    def _made(self) -> str:
        good, dropped, stale = self._read()
        days = _Days(self.zone, self.clock())
        tests = good["tests"]
        missed = sorted((t for t in tests if _missed(t)), key=lambda t: _streak(t)[0]["t"])
        noticed = sorted(
            (t for t in tests if not _missed(t)), key=lambda t: t["runs"][-1]["t"], reverse=True
        )
        out = [HEAD]
        if tests:
            out.append(f'<p class="at-lead">{_lead(len(tests), len(missed))}</p>')
            out.append(f'<p class="at-sub">{_newest(tests, days)}</p>')
        else:
            none = "No test can be shown." if dropped else "No test has been run yet."
            out.append(f'<p class="at-lead">{none}</p>')
        out.append(self._notes(dropped, stale))
        for control in good["controls"]:
            if not _missed(control):
                out.append(
                    '<div class="hcard fail"><b class="t">A test that must go unnoticed was '
                    f"noticed</b><p>{esc(control['title'])}, on {esc(control['target'])}, "
                    f"{days.long(control['runs'][-1]['t'])}. Either the test or an alarm rule is "
                    "wrong.</p></div>"
                )
        if missed:
            cards = "".join(_card(t, days) for t in missed)
            out.append(f'<h3>Missed ({len(missed)})</h3><div class="at-misses">{cards}</div>')
        if noticed:
            rows = "".join(_row(t, days) for t in noticed)
            out.append(
                f'<h3>Noticed ({len(noticed)})</h3><p class="at-key">Small boxes: earlier and '
                "latest runs, oldest first. &#10003; noticed, &#10005; missed.</p>"
                f'<ul class="at-list">{rows}</ul>'
            )
        if n := sum(_missed(c) for c in good["controls"]):
            said = (
                "1 test that must go unnoticed did go unnoticed, as it should."
                if n == 1
                else f"{n} tests that must go unnoticed did go unnoticed, as they should."
            )
            out.append(f'<p class="at-quiet">{said}</p>')
        out.append(_never_line(len(good["never_tested"])))
        return f'<div class="at">{"".join(out)}</div>'

    def _never(self) -> str:
        good, dropped, stale = self._read()
        rules = sorted(good["never_tested"], key=lambda r: (-r["level"], r["number"]))
        out = [
            f'<h2>Alarm rules never tested</h2><p><a href="{ROUTE}">Back to {TITLE.lower()}</a></p>',
            self._notes(dropped, stale),
        ]
        if not rules:
            out.append('<p class="at-sub">The file names no such rule.</p>')
        else:
            rows = "".join(
                f"<li>{esc(r['title'])} <small>rule {r['number']} &middot; level {r['level']}"
                "</small></li>"
                for r in rules
            )
            out.append(
                f'<p class="at-sub">{len(rules)} in all, written here and expected by no attack '
                "test. The higher the level, the more serious the alarm.</p>"
                f'<ul class="at-rules">{rows}</ul>'
            )
        return f'<div class="at">{"".join(out)}</div>'

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route == NEVER:
            listed = _Never(self)
            return 200, HTML, listed.page(doc).encode("utf-8"), {}
        return super().handle(route, query, doc)


class _Never(delivered.DeliveredSite):
    """The second page, with the same care about the file as the first."""

    ROUTE, TITLE = NEVER, TITLE
    HEAD, CANNOT = "<h2>Alarm rules never tested</h2>", AttackTestsSite.CANNOT

    def __init__(self, site: AttackTestsSite) -> None:
        super().__init__(site.root, clock=site.clock)
        self.site = site

    def _made(self) -> str:
        return self.site._never()
