# SPDX-License-Identifier: Apache-2.0
"""The broker's three records reads for an agent (ADR-0044 decisions 9 and 11): ``records.read``,
``records.list`` and ``deconfliction.match``, actions whose manifest handler is
``builtin/records``.  They change nothing.

A caller reads at or below the ``tlp_ceiling`` of its grant; read by name, a note above it gives
its label and nothing else (no file name: it holds the title); a list counts such notes, a match
never compares them, and their file names inside another note are replaced.  A blind ledger entry that is not closed is not there at all for anyone but its
author and ``deconfliction.graders``.  A note's text, title and events were written by others:
data, not instructions."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from datetime import datetime
from typing import Any

from homelabnext import tlp
from homelabnext.records import state
from homelabnext.records.notes import NoteError, parse_note

from .common import _Refused
from .lanes import RECORDS_HANDLER
from .records_state import StateUnavailable, Summary

__all__ = ["READ_ACTIONS", "READ_DOCS", "RECORDS_HANDLER", "read_problems"]

#: rows of one answer, events of one note, and characters of a note's text in one answer
MAX_ROWS = 100
DEFAULT_ROWS = 50
MAX_EVENTS = 50
MAX_BODY_CHARS = 100_000
HIDDEN = "(not shown to you)"
STATES = (
    *("pending", "approved", "denied", "completed", "open", "closed", "expired", "released"),
    *("active", "resolved", "planned", "overdue", "filed", "moving", "invalid", "unreadable"),
)
_EVENT_FIELDS = (
    *("event", "decision", "by", "at", "note", "evidence", "verdict"),
    *("time_to_detect_s", "outcome"),
)
_TEXT = {"type": "string", "minLength": 1, "maxLength": 300}
_OFFSET = {"type": "integer", "minimum": 0}


def _schema(properties: Mapping[str, Any], required: tuple[str, ...]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": dict(properties),
        "required": list(required),
        "additionalProperties": False,
    }


#: action -> what a handler document would say of it
READ_DOCS: dict[str, dict[str, Any]] = {
    "records.read": {
        "description": "One record by its file name, with its state, holds, text and events.",
        "params_schema": _schema(
            {"name": _TEXT, "offset": {**_OFFSET, "description": "where its text goes on"}},
            ("name",),
        ),
    },
    "records.list": {
        "description": "The records of one directory, newest first, optionally in one state.",
        "params_schema": _schema(
            {
                "directory": {"enum": list(state.NOTE_DIRS)},
                "state": {"enum": list(STATES)},
                "offset": _OFFSET,
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS},
            },
            ("directory",),
        ),
    },
    "deconfliction.match": {
        "description": "The ledger entries that cover a time and share a target, technique or "
        "source with an event.",
        "params_schema": _schema(
            {"at": _TEXT, "target": _TEXT, "technique": _TEXT, "source": _TEXT}, ("at",)
        ),
    },
}
READ_ACTIONS = frozenset(READ_DOCS)
_MATCHED = (("target", "targets"), ("technique", "techniques"), ("source", "sources"))


def _match_problem(params: Mapping[str, Any]) -> str:
    """What the schema does not say about ``deconfliction.match``'s params, or ""."""
    if state._time(params["at"]) is None:
        return "at: not a time with its offset"
    if not any(key in params for key, _ in _MATCHED):
        return "name a target, a technique or a source"
    return ""


def read_problems(manifest: Mapping[str, Any], entry: Mapping[str, Any]) -> list[str]:
    """Configuration problems of an action with the handler ``builtin/records``."""
    name, out = entry["action"], []
    if name not in READ_ACTIONS:
        return [f"{name}: {RECORDS_HANDLER} is for {', '.join(sorted(READ_ACTIONS))}"]
    if entry["tier"] != "read" or "lane" in entry:
        out.append(f"{name}: a records read is tier read, with no lane")
    if not any(lane.get("kind") == "records" for lane in manifest.get("lanes", [])):
        out.append(f"{name}: needs a lane of kind records")
    out += [
        f"{name}: grants: {g['profile']} declares no tlp_ceiling"
        for g in manifest.get("grants", [])
        if name in g["actions"] and "tlp_ceiling" not in g
    ]
    return out


#: said by every ``deconfliction.match``, whether or not there is such an entry
CEILING_SAID = "entries above your ceiling are never matched"
#: a run of the characters a note's file name is made of: one pass over any text
_WORD = re.compile(r"[A-Za-z0-9._-]+")


def _name_in(word: str) -> str:
    """The file name ``word`` may spell, from its first letter or digit to its last ``.md``."""
    word = word.lstrip("._-")
    end = word.lower().rfind(".md")
    return word[: end + 3] if end > 0 else ""


def _keys_in(value: Any) -> Iterator[str]:
    """The :func:`~homelabnext.records.state.target_key` of all that may name a record."""
    if isinstance(value, Mapping):
        for pair in value.items():
            yield from _keys_in(pair)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _keys_in(item)
    elif isinstance(value, str):
        # the whole value too: a target may name a note without its ``.md``
        yield state.target_key(value.rsplit("/", 1)[-1])
        if ".md" in value.lower():
            for word in _WORD.finditer(value):
                if name := _name_in(word[0]):
                    yield state.target_key(name)


def redacted(value: Any, hidden: frozenset[str]) -> Any:
    """``value`` without the file names whose keys are in ``hidden``, wherever they stand."""
    if isinstance(value, Mapping):
        return {redacted(k, hidden): redacted(v, hidden) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redacted(v, hidden) for v in value]
    if not isinstance(value, str) or not hidden:
        return value
    if state.target_key(value.rsplit("/", 1)[-1]) in hidden:
        return HIDDEN
    if ".md" not in value.lower():
        return value

    def said(word: re.Match[str]) -> str:
        name = _name_in(word[0])
        if not name or state.target_key(name) not in hidden:
            return word[0]
        return word[0].replace(name, HIDDEN)

    return _WORD.sub(said, value)


class _View:
    """The records as ``actor`` may see them at ``now``.  Its methods take the tree's lock only
    to copy what they need, except where they say otherwise."""

    def __init__(
        self,
        records: Any,
        actor: str,
        ceiling: tlp.Label,
        graders,
        now: datetime,
        *,
        addressed: bool,
        every_part: bool,
    ):
        self.records, self.actor, self.ceiling, self.now = records, actor, ceiling, now
        self.grader = actor in graders
        self.addressed, self.every_part = addressed, every_part

    def own_part_only(self, record: state.Record, out: dict[str, Any]) -> None:
        """A recall and its acks say what each profile does: without ``recall_sees_all`` an
        addressed caller gets its own part of a recall, and its own ack whole."""
        kind = record.type
        if not (kind in ("recall", "recall-ack") or "incidents" in record.dirs):
            return
        if kind == "recall-ack" and record.frontmatter.get("requesting_agent") == self.actor:
            return
        front = out["frontmatter"]
        parts = front.pop("parts", None)
        front.pop("part", None)
        for event in out["events"]:  # a person's words on the resolve may say the parts too
            event.pop("note", None)
            event.pop("evidence", None)
        if kind == "recall" and isinstance(parts, Mapping):
            role = self.actor.removeprefix("profile:")
            role = role if role in parts else "all"
            if role in parts:
                front["parts"] = {role: parts[role]}
        out["body"] = ""
        out["left_out"] = "the parts of others and the text are left out"

    def known(self, summary: Summary) -> bool:
        """Whether the caller may know the record is there: not another's blind ledger entry,
        and not a recall that does not address it."""
        return self._unblind(summary) and not self.withheld(summary)

    def _unblind(self, summary: Summary) -> bool:
        return self.grader or summary.blind is None or summary.blind <= {self.actor}

    def withheld(self, summary: Summary) -> bool:
        return summary.recall and not (self.addressed or self.every_part)

    def allowed(self, summary: Summary) -> bool:
        return tlp.allows(self.ceiling, summary.label.value)

    def _copy(self, directory: str | None) -> dict[str, Summary]:
        """The summaries of a directory's records."""
        with self.records.lock:
            self.records.fold(now=self.now)  # builds, or builds again, the kept state
            names = [
                name
                for name, sources in self.records.sources().items()
                if any(s.dir == directory for s in sources)
            ]
            return self.records.summaries(names, now=self.now)

    def clean(self, answer: Any) -> Any:
        """``answer`` without the name of a record the caller may not see.  The records it names
        are looked at again on disk; the texts are read and rewritten outside the lock."""
        found = set(_keys_in(answer))
        summaries = self.records.fresh(found, now=self.now)
        hidden = frozenset(
            state.target_key(name)
            for name, s in summaries.items()
            if not (self.known(s) and self.allowed(s))
        )
        return redacted(answer, hidden)

    def row(self, record: state.Record, summary: Summary) -> dict[str, Any]:
        """A list's row of a record the caller may see, not yet cleaned."""
        fm = record.frontmatter
        out = {
            "name": record.name,
            "type": record.type,
            "state": record.state,
            "tlp": summary.label.value,
            "title": str(fm.get("title", "")),
            "requesting_agent": str(fm.get("requesting_agent", "")),
            "created": str(fm.get("created", "")),
            "held_by": list(record.held_by),
        }
        for key in ("assigned_to", "target", "window_start", "window_end"):
            if key in fm:
                out[key] = fm[key]
        if record.problems:
            out["broken"] = True
        if record.imported_approval:  # approved in a vault: it starts nothing
            out["imported_approval"] = True
        return out

    def _rows(self, names: list[str]) -> list[tuple[state.Record, Summary]]:
        """Each of ``names`` the caller may see, as it is now: a copy, taken under the lock."""
        with self.records.lock:
            records = self.records.fold(names, now=self.now).records
            summaries = self.records.summaries(names, now=self.now)
        return [
            (records[n], summaries[n])
            for n in names
            if n in records and self.known(summaries[n]) and self.allowed(summaries[n])
        ]

    def one(self, name: str, offset: int) -> dict[str, Any]:
        name = self.records.alias(name)
        with self.records.lock:
            record = self.records.fold([name], now=self.now).records.get(name)
            summary = self.records.summaries([name], now=self.now).get(name)
            if record is None or summary is None or not self.known(summary):
                raise _Refused("denied", "record-not-found", f"there is no record {name}")
            sources = self.records.sources()[name]
            events = self.records.events(name)
        if not self.allowed(summary):
            # the name is the caller's own words
            return {"name": name, "tlp": summary.label.value, "hidden": True}
        out = self.row(record, summary)
        out["directories"] = list(record.dirs)
        out["revision"] = record.revision
        out["frontmatter"] = dict(record.frontmatter)
        out["frontmatter"].pop("title", None)
        text = next((s.text for s in sources if s.text is not None), "")
        try:
            out["body"] = parse_note(text)[1]
        except NoteError:
            out["body"] = ""
        events = sorted(events, key=lambda e: (e.at, e.seq, e.name))
        out["events"] = [
            {k: e.data[k] for k in _EVENT_FIELDS if k in e.data} for e in events[-MAX_EVENTS:]
        ]
        if len(events) > MAX_EVENTS:
            out["earlier_events_left_out"] = len(events) - MAX_EVENTS
        if not self.every_part:
            self.own_part_only(record, out)
        out = self.clean(out)
        # cut after cleaning: an offset counts in the text the caller gets
        body, end = out["body"], offset + MAX_BODY_CHARS
        out["body"] = body[offset:end]
        if end < len(body):
            out["body_cut"], out["next_offset"] = True, end
        return out

    def listing(self, params: Mapping[str, Any]) -> dict[str, Any]:
        directory, wanted = params["directory"], params.get("state")
        offset, limit = params.get("offset", 0), params.get("limit", DEFAULT_ROWS)
        summaries = self._copy(directory)
        known = {n: s for n, s in summaries.items() if self.known(s)}
        # what is above the ceiling is counted before any filter, and takes part in none
        mine = {n: s for n, s in known.items() if self.allowed(s)}
        found = sorted((n for n, s in mine.items() if wanted in (None, s.state)), reverse=True)
        page = found[offset : offset + limit]
        rows = self.clean([self.row(*found) for found in self._rows(page)])
        out: dict[str, Any] = {
            "directory": directory,
            "state": wanted or "any",
            "total": len(found),
            "records": rows,
            "above_ceiling": len(known) - len(mine),
            "cut": offset + limit < len(found),
        }
        if left := sum(self.withheld(s) for s in summaries.values()):
            out["left_out"] = left  # how many, never which
        if out["cut"]:
            out["next_offset"] = offset + limit
        return out

    def match(self, params: Mapping[str, Any]) -> dict[str, Any]:
        at = state._time(params["at"])
        summaries = self._copy("deconfliction")
        # nothing above the ceiling is compared with anything: a match would tell what it says
        names = sorted(
            (n for n, s in summaries.items() if self.known(s) and self.allowed(s)), reverse=True
        )
        found = []
        for record, summary in self._rows(names):
            fm = record.frontmatter
            if record.type != "deconfliction" or record.state in ("invalid", "unreadable"):
                continue
            start, end = (state._time(fm.get(k)) for k in ("window_start", "window_end"))
            if start is None or end is None or not start <= at < end:
                continue
            if not any(params.get(k) in (fm.get(many) or ()) for k, many in _MATCHED):
                continue
            keys = ("mode", "targets", "techniques", "sources", "blue_instruction")
            found.append(self.row(record, summary) | {k: fm[k] for k in keys if k in fm})
        return {
            "at": params["at"],
            "matches": self.clean(found[:MAX_ROWS]),
            "total": len(found),
            "cut": len(found) > MAX_ROWS,
            "ceiling": CEILING_SAID,
        }


class _RecordsReadMixin:
    """What :class:`~homelabnext.broker.service.BrokerService` does for ``builtin/records``."""

    def _ceiling_of(self, actor: str) -> tlp.Label:
        """The lowest ``tlp_ceiling`` of the actor's grants; none declared reads nothing."""
        declared = [
            tlp.parse(g["tlp_ceiling"])
            for g in self._view().get("grants", [])
            if g["profile"] == actor and "tlp_ceiling" in g
        ]
        if not declared:
            raise _Refused("denied", "records-no-ceiling", f"{actor} declares no tlp_ceiling")
        return min(declared)

    def _read_records(self, action: str, actor: str, params: Mapping[str, Any]) -> dict[str, Any]:
        if action == "deconfliction.match" and (problem := _match_problem(params)):
            raise _Refused("invalid", "invalid-params", f"params: {problem}")
        ceiling = self._ceiling_of(actor)
        graders = (self.manifest.get("deconfliction") or {}).get("graders", [])
        try:
            view = _View(
                self._records,
                actor,
                ceiling,
                graders,
                self._now(),
                addressed=actor in self._addressed(),
                every_part=self._sees_every_part(actor),
            )
            if action == "records.read":
                return view.one(params["name"], params.get("offset", 0))
            if action == "records.list":
                return view.listing(params)
            return view.match(params)
        except StateUnavailable as exc:
            raise _Refused("denied", "records-state-unavailable", str(exc)) from None
