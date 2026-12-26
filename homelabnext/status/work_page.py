# SPDX-License-Identifier: Apache-2.0
"""The page "Who works on what": the fleet record, drawn (docs/status.md, "Who works on what page").

Read only.  The record (``homelabnext.fleet_record/1``, ``schemas/status/fleet_record``, written
by :mod:`homelabnext.orchestration.fleet_record`) is one file delivered into a folder of this host.
It holds ids, fixed words, names of agents and times, and the words shown here are this module's.
The page says no more than the record can: a section that was not measured is never "nothing", rows
that were cut are counted, and a record whose sources were all read long ago is not the present.
A board step is named from the hub's own board register, never from the record.
"""

from __future__ import annotations

import functools
import json
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .. import paths
from . import delivered
from . import hud_words as W
from .hud_words import esc
from .model import iso

__all__ = ["FILE", "ROUTES", "WorkSite"]

ROUTE = "/work"
ROUTES = (ROUTE,)
FILE = "fleet-record.json"
TITLE = "Who works on what"
#: the record's writer keeps it under 64 KiB
MAX_BYTES = 256 * 1024
#: the schema's own limit: with no source read for longer, the record is not the present
STALE_AFTER_S = 1800.0
#: two clocks may differ by this much; a source read later than that cannot be right
SKEW_S = 300.0

HEAD = (
    f'<h2>{TITLE}</h2><p class="muted">What the lab\u2019s programs record about the work, as ids '
    "and times. It may leave out what may not be shown. Read only.</p>"
)
KIND = {
    "run": "run",
    "item": "approved item",
    "task": "task",
    "hold": "hold",
    "card": "card",
    "step": "step",
}
STATE = {
    "queued": "waits in the queue",
    "admitted": "about to start",
    "running": "running",
    "awaiting_inference": "waits for a model",
    "seen": "seen",
    "triaged": "sorted",
    "dispatched": "handed to a builder",
    "built": "built",
    "pr-open": "its pull request is open",
    "merged": "merged",
    "live": "installed",
    "verified": "checked",
    "moot": "nothing to build, to be closed",
    "in-progress": "in progress",
}
BY = {
    "decision": "somebody has to decide or build it",
    "hold": "the queue holds it",
    "release": "approved, not yet released to the builder",
    "confirmation": "finished, to be closed",
    "failed": "a build failed",
    "refused": "the builder does not take it",
    "stopped": "the builder is switched off",
    "merge": "its pull request waits to be merged",
    "deploy": "merged, not installed yet",
    "hunt": "a hunting idea waits for its hunt",
    "turn": "the board says whose turn it is",
}
ACTOR = {"person": "you", "session": "a session", "agent": "an agent", "other": "somebody else"}
HANDED = {
    "page": "paged",
    "filed": "filed a task",
    "decide": "a person decides",
    "build": "to be built",
    "done": "found already done",
    "moot": "no longer needed",
    "unknown": "no answer",
}
ENDED = {
    "done": "done",
    "rejected": "result rejected",
    "failed": "failed",
    "killed": "stopped at its limit",
    "cancelled": "cancelled",
    "moot": "no longer needed",
}


@functools.cache
def _validator():
    import jsonschema

    schema = json.loads(paths.schema_file("status", "fleet_record.schema.json").read_text("utf-8"))
    return jsonschema.Draft202012Validator(schema)


def _short(ident: str) -> str:
    """A long id cut for reading; a step keeps its number."""
    if len(ident) <= 20:
        return ident
    head, dot, step = ident.rpartition(".")
    return f"{head[:8]}\u2026.{step}" if dot and step.isdigit() else f"{ident[:8]}\u2026"


def _when(now: float, text: str | None) -> str:
    if text is None:
        return "at an unknown time"
    return text if len(text) == 10 else W.stamp_text(now, text)


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


class _View:
    """One record on its way to HTML."""

    def __init__(self, record: Mapping[str, Any], names: Mapping[str, tuple[str, str]], now: float):
        self.record, self.names, self.now = record, names, now
        times = [t for t in record["read_at"].values() if t is not None]
        stamps = [s for t in times if (s := W._ts(t)) is not None]
        self.newest = max(stamps, default=None)
        self.old = self.newest is None or now - self.newest > STALE_AFTER_S

    def thing(self, row: Mapping[str, Any]) -> str:
        ident = row["id"]
        named = self.names.get(ident) if row["kind"] == "step" else None
        if named:
            title, card = named
            href = f"/kanban?{urllib.parse.urlencode({'id': card})}"
            return f'<a href="{esc(href)}">{esc(title)}</a> <code>{esc(_short(ident))}</code>'
        return f"{KIND[row['kind']]} <code>{esc(_short(ident))}</code>"

    def missing(self, section: str) -> str:
        """What could not be read of a section; empty when all of it was."""
        part = self.record[section]
        said = [
            f"{name} could not be read ("
            + ("never read" if at is None else f"last read {_when(self.now, at)}")
            + ")"
            for name, at in part["not_measured"].items()
        ]
        if not said and part["rows"] is not None:
            return ""
        lead = "Not measured" if part["rows"] is None else "Not all of it was measured"
        why = "; ".join(said) or "no source fills this part"
        return f'<p><span class="s unknown">{lead}:</span> {esc(why)}.</p>'

    def cut(self, section: str, what: str = "") -> str:
        n = self.record[section]["cut"]
        return f'<p class="muted">and {n} more{what} that the record leaves out.</p>' if n else ""

    def rows(self, section: str, draw: Callable[[Mapping[str, Any]], str], nothing: str) -> str:
        """A section: what was not measured, its rows, and how many were cut.  ``nothing`` is
        said only of a section that was measured whole and has no row."""
        part = self.record[section]
        out = self.missing(section)
        if part["rows"]:
            out += f'<ul class="rsteps">{"".join(f"<li>{draw(r)}</li>" for r in part["rows"])}</ul>'
        elif not out and not part["cut"]:
            out = f'<p class="calm">{nothing}</p>'
        return out + self.cut(section)

    def head(self, title: str) -> str:
        return f"<h3>{title}{' (then, not now)' if self.old else ''}</h3>"

    def blocked_row(self, r: Mapping[str, Any]) -> str:
        why = BY.get(r["by"], "for another reason")
        return f"{self.thing(r)}: {why}, since {esc(_when(self.now, r['since']))}"

    def for_you(self) -> str:
        part = self.record["blocked"]
        mine = [r for r in part["rows"] or () if r["who_acts"] == "person"]
        out = self.head("Waiting for you") + self.missing("blocked")
        out += "".join(f'<div class="hcard warn"><p>{self.blocked_row(r)}</p></div>' for r in mine)
        if not mine and part["rows"] is not None and not part["not_measured"]:
            said = "None among the rows shown." if part["cut"] else "Nothing is waiting for you."
            out += f'<p class="calm">{said}</p>'
        return out + self.cut("blocked", " blocked, of any owner,")

    def blocked(self) -> str:
        part = self.record["blocked"]
        out = self.head("Blocked, not on you") + self.missing("blocked")
        for title, actors in (
            ("The lab acts", ("session", "agent")),
            ("Something else acts", ("other",)),
        ):
            rows = [r for r in part["rows"] or () if r["who_acts"] in actors]
            if rows:
                items = "".join(f"<li>{self.blocked_row(r)}</li>" for r in rows)
                out += f'<p><b>{title}</b></p><ul class="rsteps">{items}</ul>'
        others = any(r["who_acts"] != "person" for r in part["rows"] or ())
        if not others and part["rows"] is not None and not part["not_measured"]:
            said = "None among the rows shown." if part["cut"] else "Nothing else is blocked."
            out += f'<p class="calm">{said}</p>'
        return out + self.cut("blocked", " blocked, of any owner,")

    def sources(self) -> str:
        items = []
        for name, at in sorted(self.record["read_at"].items()):
            then = None if at is None else W._ts(at)
            old = then is None or self.now - then > STALE_AFTER_S
            flag = ' <span class="s warn">old</span>' if old else ""
            said = "never read" if at is None else f"read {_when(self.now, at)}"
            items.append(f"<li>{esc(name)}: {esc(said)}{flag}</li>")
        return f'<h3>When each source was read</h3><ul class="rsteps">{"".join(items)}</ul>'

    def notice(self) -> str:
        if self.old:
            since = (
                "No source says when it was read."
                if self.newest is None
                else f"The newest source was read {_when(self.now, iso(self.newest))}."
            )
            return (
                '<div class="hcard stale"><b class="t">This is not the present</b>'
                f"<p>{esc(since)} What is below is how things stood then.</p></div>"
            )
        old = [
            name
            for name, at in sorted(self.record["read_at"].items())
            if at is None or (t := W._ts(at)) is None or self.now - t > STALE_AFTER_S
        ]
        if not old:
            return ""
        return (
            '<div class="hcard stale"><p><b>Old sources:</b> '
            f"{esc(', '.join(old))}. What comes from them may have changed.</p></div>"
        )

    def body(self) -> str:
        now = self.now
        days = self.record["window_days"]

        def working(r: Mapping[str, Any]) -> str:
            state = STATE.get(r["state"], "in another state")
            return (
                f"<b>{esc(r['who'])}</b>: {self.thing(r)}, {state}, "
                f"since {esc(_when(now, r['since']))}"
            )

        def ready(r: Mapping[str, Any]) -> str:
            return f"{self.thing(r)}, open since {esc(_when(now, r['since']))}"

        def handed(r: Mapping[str, Any]) -> str:
            return (
                f"{self.thing(r)}: <b>{esc(r['from'])}</b> to {ACTOR.get(r['to'], 'somebody else')}, "
                f"{HANDED.get(r['how'], 'in another way')}, {esc(_when(now, r['at']))}"
            )

        def ended(r: Mapping[str, Any]) -> str:
            return (
                f"{self.thing(r)}: {ENDED.get(r['how'], 'ended another way')}, "
                f"<b>{esc(r['who'])}</b>, {esc(_when(now, r['at']))}"
            )

        def agent(r: Mapping[str, Any]) -> str:
            return (
                f"<b>{esc(r['who'])}</b>: {r['done']} done, {r['failed']} failed, "
                f"{r['rejected']} rejected; last {esc(_when(now, r['last']))}"
            )

        return "".join(
            (
                HEAD,
                self.notice(),
                self.for_you(),
                self.head("Working now"),
                self.rows("in_flight", working, "Nothing is being worked on."),
                self.blocked(),
                self.head("Ready to start"),
                self.rows("ready", ready, "Nothing is ready to start."),
                self.head("Handed over"),
                self.rows("handed_over", handed, "Nothing was handed over."),
                self.head("Ended"),
                f'<p class="muted">The last {_count(days, "day", "days")}. A run that ended well '
                "is only counted, under Agents.</p>",
                self.rows("closed", ended, "Nothing else has ended."),
                self.head(f"Agents, last {_count(days, 'day', 'days')}"),
                self.rows("runs", agent, "No run has ended."),
                self.sources(),
            )
        )


class WorkSite(delivered.DeliveredSite):
    """``/work`` over the folder the fleet record is delivered into.  ``names``: what the hub's
    board register calls a step (:meth:`.registers.RegistersSite.step_names`)."""

    ROUTE, TITLE, HEAD = ROUTE, TITLE, HEAD
    CANNOT = "This page cannot say who works on what."

    def __init__(
        self,
        root: str | Path,
        *,
        clock: Callable[[], float],
        names: Callable[[], Mapping[str, tuple[str, str]]] | None = None,
    ):
        super().__init__(root, clock=clock)
        self.names = names

    def _made(self) -> str:
        now = self.clock()
        record, _ = delivered.read_json(self.root, FILE, MAX_BYTES)
        if next(_validator().iter_errors(record), None) is not None:
            raise delivered.Unusable("form")
        view = _View(record, self.names() if self.names else {}, now)
        if view.newest is not None and view.newest > now + SKEW_S:
            raise delivered.Unusable("future")
        return view.body()
