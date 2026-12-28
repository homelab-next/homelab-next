# SPDX-License-Identifier: Apache-2.0
"""``hnx broker import-vault DIR``: bring a file vault's history into the records tree
(ADR-0044 decision 10).

The vault is a directory of Markdown notes whose folders are the workflow.  **The folder an item
lies in is its state**; its ``status:`` field is not read for it.  What is read:

============  =====================================  ==================================
source        default folder (``folders:`` in map)   becomes
============  =====================================  ==================================
proposed      ``proposed/``                          ``inbox/`` (waiting)
approved      ``approved/``                          ``decided/approved/``
denied        ``denied/``                            ``decided/denied/``
completed     ``completed/``                         ``decided/completed/``
findings      ``findings/`` (any depth)              ``findings/``
queue         ``tasking/queue.md`` (``###`` items)   ``tasks/``, ``holds/``
ledger        ``deconfliction/`` (``*.yaml``)        ``deconfliction/`` and its close
recalls       ``incident/`` (markers and acks)       ``incidents/`` and its resolve
============  =====================================  ==================================

Every file under ``DIR``, and every line of the queue that opens with an item's id, ends as one row of the report: ``imported``, ``unchanged`` (imported by
an earlier run), ``advanced`` or ``kept`` (``--incremental``), ``ignored`` (no vault item: a hidden file, a README, a cache) or
``not-imported`` with the reason.  Nothing is guessed: what a note does not say and the records
contract needs is taken from the map file or the operator's defaults, else the item is not
imported; an agent name, a note type, a hold's target or a recall's parts that the map does not
give **stop the whole import**.

Every imported note carries ``imported`` (identity ``asserted``) and the source's front matter
under ``vault``; every decision's sidecar says ``decided_by: legacy:...`` and ``channel:
import``.  The names are derived from the source, so a second run finds what the first wrote.
``--apply`` writes nothing while any item cannot be imported, unless it is given their number,
and each hold among them by name; what such a hold holds stays out with it.  No link is followed.
The writes are ordered so that a run stopped part way is finished by running it again: holds and
recalls first, and each record's note after all its other parts.

``--incremental`` brings what an earlier run wrote up to the vault: a waiting note that the vault
has decided is moved as the decider moves one (sidecar ``channel: import``), everything else is a
new event on the record.  What was decided in the broker since is never changed (``kept``), and a
record's text is never edited.  :func:`compare` folds both sides and reports what differs.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from homelabnext._tempfile import replace_temp
from homelabnext._yaml import UniqueKeyStrDateLoader, safe_load
from homelabnext.records import inbox, state
from homelabnext.records.notes import (
    DECIDED_LANES,
    NoteError,
    check_filename,
    parse_note,
    render_note,
    slugify,
    validate_note,
)

from . import importer
from .records_relay import RELAY_PROFILE
from .records_state import _as_source, records_lanes

__all__ = ["Comparison", "Result", "StopImport", "compare", "import_vault", "load_map"]

FOLDERS = {
    "proposed": "proposed",
    "approved": "approved",
    "denied": "denied",
    "completed": "completed",
    "findings": "findings",
    "queue": "tasking/queue.md",
    "ledger": "deconfliction",
    "recalls": "incident",
}
_DIRS = dict(
    zip(("proposed", "approved", "denied", "completed"), ("inbox", *DECIDED_LANES), strict=True)
)
_DECIDED = {"approved": "approved", "denied": "denied", "completed": "completed"}
_TYPES = {
    "proposal": "proposal",
    "approval-request": "proposal",
    "finding": "finding",
    "completion-request": "completion-request",
}
_MAP_KEYS = {"agents", "holds", "recalls", "types", "folders", "defaults"}
_AGENT_KEYS = ("requesting_agent", "agent", "created_by", "author", "executed_by")
_ITEM = re.compile(r"(RFI|TASK|HOLD)-\d{8}-\d+\Z")
_FIELD = re.compile(r"^- ([A-Za-z_]+):\s*(.*)$")
_FENCE = re.compile(r"^```.*?^```[^\n]*$", re.M | re.S)
_ID = r"(?:RFI|TASK|HOLD)-\d{8}-\d+"
#: a line that opens with an item's id, however it is marked up
_ID_LINE = re.compile(rf"^[\W_]*(?:\[[ xX]\]\s*)?({_ID})", re.M | re.I)
_BLOCK_END = re.compile(rf"^(?:#{{1,2}} |#{{4,}} |[\W_]*(?:{_ID}))", re.M | re.I)
_ENDED_ITEM = ("done", "closed", "completed", "cancelled", "released")
_DEFAULTS = {"risk": ("low", "medium", "high"), "rollback": str, "blind": bool}
_ACK = re.compile(r"^(?P<recall>.+-recall)-ack-(?P<agent>.+)\.md$")
_PROFILE = re.compile(r"profile:[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")


class StopImport(ValueError):
    """The import cannot go on as a whole; nothing was written."""


@dataclass
class Item:
    """One source file or queue item, and what it becomes."""

    folder: str
    source: str
    legacy_id: str
    sha: str = ""
    kind: str = ""
    outcome: str = "planned"
    reason: str = ""
    remarks: list[str] = field(default_factory=list)
    #: the record: its directory, name, front matter, body, decision and events
    dir: str = ""
    name: str = ""
    front: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    decision: dict[str, Any] | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    #: what is resolved once every item is read
    refs: Any = None
    #: the file it came from, under DIR; a queue item's status says it holds nothing any more
    file: str = ""
    ended: bool = False
    #: the hold that keeps it out
    held_out_by: str = ""
    #: the notes a record of this hold holds already
    covered: set[str] = field(default_factory=set)
    #: (directory, name, front matter, body) of the record an earlier run made of this item
    held: tuple[str, str, dict[str, Any], str] | None = None
    #: --incremental: ("move", directory, sidecar) or ("event", data) on that record
    ops: list[tuple] = field(default_factory=list)

    def skip(self, why: str, outcome: str = "not-imported") -> None:
        if self.outcome == "planned":
            self.outcome, self.reason = outcome, why

    def row(self) -> dict[str, Any]:
        out = {"folder": self.folder, "source": self.source, "outcome": self.outcome}
        if self.sha:
            out["sha256"] = "sha256:" + self.sha
        if self.outcome in ("imported", "unchanged", "advanced", "kept"):
            where = self.held[0] if self.held else self.dir
            out |= {"record": f"{where}/{self.name}", "legacy_id": self.legacy_id}
            if self.outcome == "imported":
                out["events"] = [e["event"] for e in self.events]
            if self.outcome == "advanced":
                out["changes"] = [
                    f"moved to {op[1]}" if op[0] == "move" else op[1]["event"] for op in self.ops
                ]
        if self.reason:
            out["reason"] = self.reason
        if self.remarks:
            out["remarks"] = self.remarks
        return out


@dataclass
class Result:
    items: list[Item]
    stops: list[str]
    problems: list[str]
    #: what each source folder held, counted apart from the rows
    found: dict[str, int]
    usage: dict[str, dict[str, int]] = field(default_factory=dict)
    applied: bool = False
    #: why --apply wrote nothing
    refused: str = ""
    #: runs that stopped part way before this one
    earlier: list[dict[str, Any]] = field(default_factory=list)
    #: every file under DIR, listed apart from what reads them; and the ids the queue names
    files: tuple[str, ...] = ()
    ids: tuple[str, ...] = ()

    @property
    def counts(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {f: {} for f in self.found}
        for item in self.items:
            row = out.setdefault(item.folder, {})
            row[item.outcome] = row.get(item.outcome, 0) + 1
        return out

    @property
    def unaccounted(self) -> list[str]:
        """The files and queue ids no row speaks for."""
        files = {i.file for i in self.items}
        ids = {i.legacy_id.split(":")[0].upper() for i in self.items if i.folder == "queue"}
        return [f for f in self.files if f not in files] + [
            i for i in self.ids if i.upper() not in ids
        ]

    @property
    def exit_code(self) -> int:
        if self.stops or self.refused:
            return 2
        bad = any(i.outcome in ("not-imported", "planned") for i in self.items)
        return 1 if bad or self.problems or self.unaccounted else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "refused": self.refused,
            "stopped_earlier": self.earlier,
            "stops": self.stops,
            "problems": self.problems,
            "unaccounted": self.unaccounted,
            "files": len(self.files),
            "found": self.found,
            "counts": self.counts,
            "usage": self.usage,
            "items": [i.row() for i in self.items],
        }


# ---------------------------------------------------------------- the map and the sources
def load_map(path: str | os.PathLike[str]) -> dict[str, Any]:
    import yaml

    try:
        text = Path(path).read_text(encoding="utf-8")
        data = yaml.load(text, Loader=UniqueKeyStrDateLoader) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise StopImport(f"the map file cannot be read: {exc}") from None
    if not isinstance(data, dict) or set(data) - _MAP_KEYS:
        raise StopImport(f"the map file takes the sections {', '.join(sorted(_MAP_KEYS))}")
    out = {k: data.get(k) or {} for k in _MAP_KEYS}
    if not all(isinstance(v, dict) for v in out.values()):
        raise StopImport("each section of the map file is a mapping")
    bad = [f"agents: {k}" for k, v in out["agents"].items() if not _PROFILE.match(str(v))]
    bad += [f"types: {k}" for k, v in out["types"].items() if v not in set(_TYPES.values())]
    bad += [f"folders: {k}" for k in out["folders"] if k not in FOLDERS]
    bad += [f"holds: {k}" for k in out["holds"] if not re.fullmatch(r"HOLD-\d{8}-\d+", str(k))]
    for key, value in out["defaults"].items():
        wanted = _DEFAULTS.get(key)
        right = value in wanted if isinstance(wanted, tuple) else wanted and type(value) is wanted
        if not right:
            bad.append(f"defaults: {key}")
    if bad:
        raise StopImport(f"the map file is wrong at {', '.join(bad)}")
    return out


def _walk(top: Path) -> list[Path]:
    """Every entry under ``top`` that is not a directory; a link is an entry, never followed.  A
    folder that cannot be listed stops the import: what is in it would not be named."""

    def refuse(exc: OSError) -> None:
        raise StopImport(f"{exc.filename} cannot be listed ({exc.strerror})")

    out: list[Path] = []
    for base, dirs, names in os.walk(top, onerror=refuse, followlinks=False):
        out += [Path(base, d) for d in dirs if Path(base, d).is_symlink()]
        out += [Path(base, n) for n in names]
    return sorted(out)


def _noise(rel: Path) -> str:
    if any(part.startswith(".") for part in rel.parts):
        return "a hidden file"
    if "__pycache__" in rel.parts:
        return "a cache"
    if rel.name == "README.md":
        return "a README"
    return ""


def _text(item: Item, path: Path) -> str | None:
    """The file's text with its line ends made one kind, or None and the item says why."""
    try:
        data, _ = importer.read_bytes(path)
    except importer._NotRegular:
        return item.skip("not a regular file")
    except importer._TooLarge:
        return item.skip("too large")
    except OSError as exc:
        return item.skip(f"cannot be read ({exc.strerror})")
    item.sha = hashlib.sha256(data).hexdigest()
    try:
        return data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return item.skip("not UTF-8")


# ---------------------------------------------------------------- what a source says
def _first(fm: Mapping[str, Any], *keys: str) -> Any:
    return next((fm[k] for k in keys if fm.get(k) not in (None, "", [])), None)


def _stamp(value: Any, clock_time: Any = None) -> str | None:
    """``value`` as a record states a time, or None when it is none.  A date alone is midnight
    UTC, or the ``HHMMZ`` beside it."""
    if isinstance(value, date):  # a datetime is one
        value = value.isoformat()
    text = str(value or "").strip().replace(" ", "T")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        hhmm = re.fullmatch(r"(\d{2})(\d{2})Z", str(clock_time or ""))
        text += f"T{hhmm[1]}:{hhmm[2]}:00Z" if hhmm else "T00:00:00Z"
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _legacy(value: Any) -> str:
    said = "-".join(str(value or "").split())[:100]
    return f"legacy:{said or 'unrecorded'}"


class _Plan:
    def __init__(self, map_: Mapping[str, Any], now: str, defaults: Mapping[str, Any]) -> None:
        self.map, self.now = map_, now
        self.defaults = {**map_["defaults"], **{k: v for k, v in defaults.items() if v}}
        self.items: list[Item] = []
        self.stops: dict[str, None] = {}
        self.found: dict[str, int] = {}
        #: "kind:legacy id" of what is gone and was accepted -> the run that accepted it
        self.accepted: dict[str, str] = {}
        #: the hold records an earlier run released
        self.let_go: set[str] = set()
        self.files: tuple[str, ...] = ()
        self.ids: tuple[str, ...] = ()
        #: (from, legacy id) -> (directory, name, front matter, body) of earlier runs
        self.records: dict[tuple[str, str], tuple[str, str, dict[str, Any], str]] = {}

    def stop(self, why: str) -> None:
        self.stops[why] = None

    def add(self, folder: str, source: str, legacy_id: str) -> Item:
        item = Item(
            folder, source, legacy_id, file=source.split("#")[0] if "#" in source else source
        )
        self.items.append(item)
        self.found[folder] = self.found.get(folder, 0) + 1
        return item

    def agent(self, item: Item, value: Any) -> str | None:
        if value in (None, ""):
            item.skip("names no requester")
            return None
        profile = self.map["agents"].get(str(value))
        if profile is None:
            self.stop(f"unmapped agent name {value!r} (agents: in the map)")
            item.skip("its requester is not in the map")
        return profile

    def record(self, item: Item, kind: str, agent: str, created: str, title: str) -> None:
        """The part every record has, and its name."""
        base = Path(item.legacy_id).stem
        base = re.sub(r"^\d{4}-\d{2}-\d{2}-?", "", base)
        who = agent.partition(":")[2]
        base = base.removeprefix(f"{who}-")
        try:
            base = slugify(base, max_len=40)
        except NoteError:
            base = item.kind
        key = hashlib.sha256(f"{item.kind}:{item.legacy_id}".encode()).hexdigest()[:8]
        item.name = f"{created[:10]}-{who}-{base}-{key}.md"
        item.front = {
            "type": kind,
            "title": " ".join(str(title).split())[:200],
            "requesting_agent": agent,
            "created": created,
            "imported": {
                "from": f"vault:{item.kind}",
                "legacy_id": item.legacy_id,
                "sha256": "sha256:" + item.sha,
                "identity": "asserted",
            },
        }

    # ------------------------------------------------------------ one Markdown note
    def note(self, item: Item, text: str, rel: Path) -> None:
        try:
            fm, body = parse_note(text)
        except NoteError as exc:
            return item.skip(str(exc))
        said = str(fm.get("type") or ("finding" if item.folder == "findings" else "proposal"))
        kind = self.map["types"].get(said) or _TYPES.get(said)
        if kind is None:
            self.stop(f"unmapped note type {said!r} (types: in the map)")
            return item.skip("its type is not in the map")
        if item.folder == "findings" and kind != "finding":
            return item.skip(f"a {kind} among the findings")
        if kind == "completion-request" and item.folder == "approved":
            return item.skip("a completion request in approved/: it is waiting or completed")
        item.kind = "finding" if kind == "finding" else "note"
        agent = self.agent(item, _first(fm, *_AGENT_KEYS))
        if agent is None:
            return None
        stated = _first(fm, "created", "date")
        named = re.match(r"\d{4}-\d{2}-\d{2}", item.legacy_id.rsplit("/", 1)[-1])
        if stated is None and named:
            stated = named[0]
            item.remarks.append("created from the date in its name")
        created = _stamp(stated, fm.get("time"))
        if created is None:
            return item.skip(f"its date is no date: {stated!r}")
        heading = re.search(r"^#\s+(.+?)\s*#*\s*$", body, re.M)
        title = _first(fm, "title", "summary", "subject") or (heading and heading[1])
        if not title:
            return item.skip("no title and no heading")
        self.record(item, kind, agent, created, title)
        item.body = body.lstrip("\n")
        item.dir = "findings" if item.folder == "findings" else _DIRS[item.folder]
        front = item.front
        front["vault"] = {str(k): v for k, v in fm.items()}
        tlp = str(fm.get("tlp", "")).lower()
        if tlp in ("clear", "green", "amber", "amber+strict", "red"):
            front["tlp"] = tlp
        elif tlp:
            item.remarks.append("its tlp is none of the labels: it reads red")
        status = str(fm.get("status", "")).lower()
        if status and status not in (item.folder, "action-needed", "proposed"):
            item.remarks.append(f"status {status!r} not read: the folder says {item.folder}")
        if kind == "proposal":
            risk = _first(fm, "risk", "risk_level", "severity")
            risk = importer._RISKS.get(str(risk).strip().lower())
            if risk is None and self.defaults.get("risk"):
                risk = self.defaults["risk"]
                item.remarks.append(f"risk defaulted to {risk}")
            rollback = _first(fm, "rollback", "rollback_plan", "backout")
            if not rollback and self.defaults.get("rollback"):
                rollback = self.defaults["rollback"]
                item.remarks.append("rollback defaulted")
            if not risk or not rollback:
                return item.skip("a proposal needs a risk and a rollback (--default-...)")
            front |= {"risk": risk, "rollback": str(rollback)}
        elif kind == "finding":
            area = _first(fm, "area", "domain")
            if area is None and item.folder == "findings" and len(rel.parts) > 1:
                area = rel.parts[0]
            if area is None or not fm.get("severity"):
                return item.skip("a finding needs an area and a severity")
            front |= {"area": str(area).lower(), "severity": str(fm["severity"]).lower()}
        else:
            related = fm.get("related")
            if not isinstance(related, list) or not related:
                return item.skip("a completion request names no items")
            item.refs = [str(r).rsplit("/", 1)[-1] for r in related]
            if fm.get("outcome") in ("implemented", "already-done", "superseded"):
                front["outcome"] = fm["outcome"]
        if item.folder in _DECIDED:
            item.decision = {
                "decision": _DECIDED[item.folder],
                "decided_by": _legacy(_first(fm, "approved_by", "decided_by")),
                "decided_at": _stamp(_first(fm, "decided_at", "approved_at")) or self.now,
                "from_lane": "inbox",
                "channel": "import",
            }
        return None

    # ------------------------------------------------------------ the tasking queue
    def queue(self, path: Path, rel: str) -> None:
        self.found.setdefault("queue", 0)
        holder = Item("queue", rel, rel, file=rel)
        text = _text(holder, path)
        if text is None:
            self.items.append(holder)
            self.found["queue"] += 1
            self.stop(f"{rel} cannot be read ({holder.reason}): its holds are not known")
            return
        # the format's example stands in a fence: no item of it is read
        parts = re.split(r"^### +(.*?)[ \t]*$", _FENCE.sub("", text), flags=re.M)
        seen: dict[str, Item] = {}
        read: dict[str, int] = {}
        pairs = iter(parts[1:])
        for head, block in zip(pairs, pairs, strict=True):
            item = self.add("queue", f"{rel}#{head}", head)
            item.file = rel
            end = _BLOCK_END.search(block)
            block = block[: end.start() if end else len(block)].strip()
            item.sha = hashlib.sha256(f"{head}\n{block}".encode()).hexdigest()
            read[head.upper()] = read.get(head.upper(), 0) + 1
            fields = self.fields(item, block)
            if not _ITEM.match(head):
                item.skip("its id is no RFI-, TASK- or HOLD- id")
            elif head in seen:
                seen[head].skip("the id stands twice in the queue")
                item.skip("the id stands twice in the queue")
            else:
                seen[head] = item
                self.queue_item(item, fields)
        self.unread(rel, text, read)
        if not any(i.file == rel for i in self.items):
            holder.skip("no item in it", "ignored")
            self.items.append(holder)
            self.found["queue"] += 1

    def unread(self, rel: str, text: str, read: Mapping[str, int]) -> None:
        """A row for each id that opens more lines of the raw text, fenced or not, than the
        items read with it."""
        lines: dict[str, list[int]] = {}
        for found in _ID_LINE.finditer(text):
            lines.setdefault(found[1].upper(), []).append(found.start(1))
        self.ids = tuple(lines)
        for ident, at in lines.items():
            if len(at) <= read.get(ident, 0):
                continue
            item = self.add("queue", f"{rel}#{ident}:unread", ident)
            item.file = rel
            if ident not in read:
                rest = text[at[-1] :].partition("\n")[2]
                end = _BLOCK_END.search(rest)
                self.fields(item, rest[: end.start() if end else len(rest)])
            else:
                item.ended = True  # the item read with this id says what it holds
            item.skip("a line opens with this id and is not read as an item (a fence or a heading)")

    def fields(self, item: Item, block: str) -> dict[str, str]:
        fields: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if line.lstrip().startswith("```"):  # a fence is no part of a field
                key = None
            elif m := _FIELD.match(line):
                key = m[1].lower()
                fields[key] = m[2].strip()
            elif key and line.strip():
                fields[key] += " " + line.strip()
        item.kind = "hold" if item.legacy_id.upper().startswith("HOLD-") else "task"
        item.refs = fields
        item.ended = fields.get("status", "").lower() in _ENDED_ITEM
        return fields

    def queue_item(self, item: Item, fields: dict[str, str]) -> None:
        is_hold = item.kind == "hold"
        status = fields.get("status", "").lower()
        ended = item.ended
        if not ended and status != "open":
            return item.skip(f"status {status!r} is neither open nor ended")
        agent = self.agent(item, fields.get("created_by"))
        if agent is None:
            return None
        created = _stamp(fields.get("created"))
        if created is None:
            return item.skip(f"its date is no date: {fields.get('created')!r}")
        action = fields.get("action", "")
        if not action:
            return item.skip("no action")
        body = "".join(f"- {k}: {v}\n" for k, v in fields.items())
        item.body = body
        closing = _first(fields, "resolution", "result", "closed_note")
        if is_hold:
            self.record(item, "hold", agent, created, action)
            item.front |= {
                "reason": (fields.get("rationale") or action)[:2000],
                "placed_by": "human:vault",
            }
            item.dir = "holds"
            if ended:
                item.events = [self.event("released", closing)]
            return None
        self.record(item, "task", agent, created, action)
        to = self.agent(item, fields.get("assigned_to"))
        if to is None:
            return None
        expires = _stamp(fields.get("ltov") or fields.get("ltiov"))
        if expires is None or len(fields.get("done_when", "")) < 10:
            return item.skip("a task needs done_when and an expiry (ltov)")
        item.front |= {
            "assigned_to": to.partition(":")[2],
            "done_when": fields["done_when"],
            "expires": expires,
        }
        if item.legacy_id.startswith("RFI-"):
            item.front["kind"] = "rfi"
        item.dir = "tasks"
        if ended:
            said = closing or f"{status} in the vault; no evidence recorded"
            item.events = [self.event("close", None) | {"evidence": said[:2000]}]
        return None

    def event(self, what: str, note: Any, by: str = "legacy:vault", at: Any = None) -> dict:
        out = {"event": what, "by": by, "at": _stamp(at) or self.now, "channel": "import"}
        if note:
            out["note"] = str(note)[:2000]
        return out

    # ------------------------------------------------------------ the ledger
    def entry(self, item: Item, text: str) -> None:
        import yaml

        try:
            fm = yaml.load(text, Loader=UniqueKeyStrDateLoader)
        except yaml.YAMLError:
            fm = None
        if not isinstance(fm, dict):
            return item.skip("not a YAML mapping")
        item.kind = "deconfliction"
        item.legacy_id = str(fm.get("exercise_id") or Path(item.legacy_id).stem)
        agent = self.agent(item, _first(fm, "executed_by", "requesting_agent"))
        if agent is None:
            return None
        start, end = _stamp(fm.get("window_start")), _stamp(fm.get("window_end"))
        created = _stamp(fm.get("authored_at")) or start
        if start is None or end is None:
            return item.skip("its window is no pair of times")
        blind = fm.get("blind", self.defaults.get("blind"))
        if not isinstance(blind, bool):
            return item.skip("it does not say whether it is blind (defaults: blind in the map)")
        detections = next((v for k, v in fm.items() if str(k).startswith("expected_detect")), None)
        self.record(item, "deconfliction", agent, created, item.legacy_id)
        said = {
            "mode": str(fm.get("mode", "")).lower(),
            "window_start": start,
            "window_end": end,
            "targets": fm.get("targets"),
            "techniques": _first(fm, "techniques", "attack_techniques"),
            "sources": _first(fm, "sources", "source_ips"),
            "expected_telemetry": fm.get("expected_telemetry"),
            "expected_detections": detections,
            "blue_instruction": fm.get("blue_instruction"),
        }
        missing = [k for k, v in said.items() if not v]
        if missing:
            return item.skip(f"the contract needs {', '.join(missing)}")
        for key in ("targets", "techniques", "sources", "expected_telemetry"):
            said[key] = [str(v) for v in said[key]] if isinstance(said[key], list) else said[key]
        said["expected_detections"] = (
            [str(v) for v in detections] if isinstance(detections, list) else detections
        )
        item.front |= said | {"blind": blind, "executed_by": agent, "vault": {"entry": text}}
        item.dir = "deconfliction"
        status = str(fm.get("status", "")).lower()
        verdict = str(fm.get("verdict", "")).lower() or ("cancelled" * (status == "cancelled"))
        if verdict:
            took = _first(fm, "time_to_detect_s", "mttd_seconds")
            close = self.event("close", None, at=fm.get("closed_at"))
            close |= {
                "verdict": verdict,
                "time_to_detect_s": None if took is None else round(float(took)),
                "outcome": str(fm.get("outcome") or f"{verdict} in the vault")[:2000],
            }
            item.events = [close]
        elif status in ("closed", "completed"):
            return item.skip("closed with no verdict: it would read overdue")
        return None

    # ------------------------------------------------------------ recalls and acks
    def recall(self, item: Item, text: str, stem: str) -> None:
        try:
            fm, body = parse_note(text)
        except NoteError as exc:
            return item.skip(str(exc))
        item.kind, item.legacy_id = "recall", stem
        given = self.map["recalls"].get(stem) or {}
        parts, drill = fm.get("parts") or given.get("parts"), fm.get("drill", given.get("drill"))
        if not isinstance(parts, dict) or not isinstance(drill, bool):
            self.stop(f"recall {stem}: its parts and drill (recalls: in the map)")
            return item.skip("no parts or drill")
        created = _stamp(fm.get("created"))
        status = str(fm.get("status", "")).lower()
        if created is None or status not in ("active", "resolved"):
            return item.skip("a recall needs created and status active or resolved")
        heading = re.search(r"^#\s+(.+?)\s*$", body, re.M)
        title = fm.get("title") or (heading and heading[1]) or stem
        self.record(item, "recall", RELAY_PROFILE, created, title)
        item.front |= {
            "parts": {str(k): str(v) for k, v in parts.items()},
            "drill": drill,
            "placed_by": "human:vault",
        }
        item.body, item.dir = body.lstrip("\n"), "incidents"
        if status == "resolved":
            at = _first(fm, "resolved_at", "closed_at")
            item.events = [self.event("resolved", None, at=at)]
        return None

    def ack(self, item: Item, text: str, stem: str, who: str) -> None:
        try:
            fm, body = parse_note(text)
        except NoteError as exc:
            return item.skip(str(exc))
        item.kind, item.legacy_id = "recall-ack", f"{stem}/{who}"
        agent = self.agent(item, fm.get("agent") or who)
        if agent is None:
            return None
        item.body, item.dir = body.lstrip("\n"), "incidents"
        item.refs = (stem, agent, fm)
        return None


# ---------------------------------------------------------------- reading the vault
def _linked(root: Path, rel: str) -> bool:
    parts = Path(rel).parts
    return any(root.joinpath(*parts[:n]).is_symlink() for n in range(1, len(parts) + 1))


def _read(plan: _Plan, root: Path) -> None:
    folders = {k: v for k, v in {**FOLDERS, **plan.map["folders"]}.items() if v is not None}
    queue = folders.pop("queue", None)
    entries = [p.relative_to(root).as_posix() for p in _walk(root)]
    plan.files = tuple(entries)
    for key, rel in [*folders.items(), ("queue", queue)]:
        if rel is None:
            continue
        plan.found.setdefault(key, 0)
        path = root / rel
        if _linked(root, rel):
            if key == "queue":
                plan.stop(f"{rel} is behind a link: its holds are not known")
        elif not (path.is_file() if key == "queue" else path.is_dir()):
            plan.stop(f"folders: {key}: {rel} is not there (null in the map when there is none)")
    for rel in entries:
        found = root / rel
        if rel == queue and not _linked(root, rel):
            plan.queue(found, rel)
            continue
        within = [
            (len(top), key, top)
            for key, top in folders.items()
            if rel == top or rel.startswith(f"{top}/")
        ]
        key, top = max(within)[1:] if within else ("outside", "")
        inside = Path(rel).relative_to(top) if top and rel != top else Path(rel)
        item = plan.add(key, rel, inside.as_posix())
        item.file = rel
        if why := _noise(inside):
            item.skip(why, "ignored")
        elif found.is_symlink():
            item.skip("a link: not followed")
        elif key == "outside":
            item.skip("in no folder the map names")
        elif key == "ledger":
            if found.suffix not in (".yaml", ".yml"):
                item.skip("not a YAML entry")
            elif (text := _text(item, found)) is not None:
                plan.entry(item, text)
        elif found.suffix != ".md":
            item.skip("not a Markdown note")
        elif key == "recalls":
            if (text := _text(item, found)) is None:
                continue
            if len(inside.parts) == 3 and inside.parts[0] == "acks":
                plan.ack(item, text, inside.parts[1], found.stem)
            elif m := _ACK.match(inside.as_posix()):
                plan.ack(item, text, m["recall"], m["agent"])
            elif len(inside.parts) == 1 and found.stem.endswith("-recall"):
                plan.recall(item, text, found.stem)
            else:
                item.skip("neither a recall marker nor an ack")
        elif key != "findings" and len(inside.parts) > 1:
            item.skip("in a folder inside the folder")
        elif (text := _text(item, found)) is not None:
            plan.note(item, text, inside)


# ---------------------------------------------------------------- what names what
def _one_name_one_folder(plan: _Plan) -> None:
    held: dict[str, list[Item]] = {}
    for item in plan.items:
        if item.folder in _DIRS and item.outcome != "ignored":
            held.setdefault(item.legacy_id, []).append(item)
    for same in held.values():
        if len(same) > 1:
            where = " and ".join(sorted(i.folder for i in same))
            for item in same:
                item.skip(f"one name in {where}: which holds is not for the import to say")


def _one_entry_one_id(plan: _Plan) -> None:
    same: dict[str, list[Item]] = {}
    for item in plan.items:
        if item.kind == "deconfliction" and item.folder == "ledger":
            same.setdefault(item.legacy_id, []).append(item)
    for ident, items in same.items():
        if len(items) > 1:
            for item in items:
                item.skip(f"{len(items)} files say exercise_id {ident}")


def _completions(plan: _Plan) -> None:
    notes = {i.legacy_id: i for i in plan.items if i.folder in _DIRS and i.outcome == "planned"}
    for item in plan.items:
        if item.outcome != "planned" or item.front.get("type") != "completion-request":
            continue
        related = []
        for name in item.refs:
            other = notes.get(name)
            if other is None or other is item:
                item.skip(f"names {name}, which is not imported")
            elif item.folder == "proposed" and other.folder != "approved":
                item.skip(f"is waiting and names {name}, which is not approved")
            else:
                related.append(f"decided/approved/{other.name}")
        item.front["related"] = related


def _holds(plan: _Plan, actions: set[str]) -> None:
    notes = {i.legacy_id: i for i in plan.items if i.folder in _DIRS and i.outcome == "planned"}

    def target(said: str) -> str | None:
        if said in actions:
            return said
        found = notes.get(said.rsplit("/", 1)[-1])
        return found.name if found else None

    for key in plan.map["holds"]:
        if not any(i.folder == "queue" and i.legacy_id == key for i in plan.items):
            plan.stop(f"holds: {key} is no hold of the queue")
    for item in list(plan.items):
        if item.outcome != "planned" or item.kind != "hold":
            continue
        fields = item.refs
        earlier = _holds_of(plan, item.legacy_id)
        item.covered = {front["target"] for _, _, front, _ in earlier.values()}
        given = plan.map["holds"].get(item.legacy_id)
        if given is not None:
            said = given if isinstance(given, list) else [given]
            targets = [target(str(s)) for s in said]
        elif fields.get("target"):
            targets = [target(fields["target"])]
        else:
            named = re.split(r"[,;]\s*", fields.get("related", ""))
            targets = [t for t in map(target, named) if t]
        if not targets or None in targets:
            if item.events and earlier:  # released: what it held no longer has to be there
                targets = [front["target"] for _, _, front, _ in earlier.values()]
            else:
                plan.stop(f"hold {item.legacy_id}: its target (holds: in the map)")
                item.skip("its target is not known")
                continue
        _one_hold_per_target(plan, item, list(dict.fromkeys(targets)), earlier)


def _holds_of(plan: _Plan, ident: str) -> dict[str, tuple[str, str, dict[str, Any], str]]:
    """The records earlier runs made of the hold ``ident``, by their legacy id."""
    own = re.compile(rf"{re.escape(ident)}(:\d+)?")
    return {
        legacy: was
        for (source, legacy), was in plan.records.items()
        if source == "vault:hold" and own.fullmatch(legacy)
    }


def _one_hold_per_target(plan: _Plan, item: Item, targets: list[str], earlier: dict) -> None:
    """One record holds one thing and is never edited: a target with no record gets a new one,
    and a record whose target the vault's hold no longer names is released."""
    ident, base = item.legacy_id, item.name.removesuffix(".md")
    # an open hold of the vault takes a record the import itself released for none; a live
    # record of a target is taken before a released one
    by_target = {
        was[2]["target"]: (legacy, was)
        for legacy, was in sorted(earlier.items(), key=lambda e: e[1][1] not in plan.let_go)
        if item.events or was[1] not in plan.let_go
    }
    used = set(earlier)
    number, first = 1, True
    for said in targets:
        if first:
            one, first = item, False
        else:
            one = Item("queue", "", "", item.sha, "hold", file=item.file)
            one.dir, one.body, one.events = item.dir, item.body, list(item.events)
            one.front = dict(item.front)
            plan.items.append(one)
            plan.found["queue"] += 1
        if said in by_target:
            legacy, one.held = by_target.pop(said)
            one.name = one.held[1]
        else:
            legacy = ident
            while legacy in used:
                number += 1
                legacy = f"{ident}:{number}"
            one.name = f"{base}.md" if legacy == ident else f"{base}-{number}.md"
        used.add(legacy)
        one.legacy_id = legacy
        if one is not item:
            one.source = f"{item.source}>{legacy}"
        imported = item.front["imported"] | {"legacy_id": legacy}
        one.front = one.front | {"target": said, "imported": imported}
    for legacy, was in by_target.values():
        plan.items.append(_release(f"{item.source}>{legacy}", legacy, was, plan, item.file))
        plan.found["queue"] += 1


def _release(source: str, legacy: str, was: tuple, plan: _Plan, file: str) -> Item:
    """The item that releases the hold record ``was``."""
    one = Item("queue", source, legacy, was[2]["imported"]["sha256"][7:], "hold", file=file)
    one.held, one.name, one.dir = was, was[1], was[0]
    one.front, one.body = dict(was[2]), was[3]
    one.events = [plan.event("released", "the vault's hold no longer names this")]
    return one


def _acks(plan: _Plan) -> None:
    recalls = {i.legacy_id: i for i in plan.items if i.kind == "recall" and i.outcome == "planned"}
    acked: set[tuple[str, str]] = set()
    # the folder of a recall's own acks first: the other layout is the older copy
    for item in sorted(plan.items, key=lambda i: (i.source.count("/"), i.source), reverse=True):
        if item.kind != "recall-ack" or item.outcome != "planned":
            continue
        stem, agent, fm = item.refs
        recall = recalls.get(stem)
        if recall is None:
            item.skip(f"an ack of {stem}, which is not imported")
            continue
        if (stem, agent) in acked:
            item.skip("a second ack of the same recall by the same agent")
            continue
        parts, role = recall.front["parts"], agent.partition(":")[2]
        part = fm.get("part") or parts.get(role) or parts.get("all")
        at = _stamp(fm.get("recalled_at")) or recall.front["created"]
        created = _stamp(fm.get("acked_at") or fm.get("created"))
        if not part or created is None:
            item.skip("an ack needs the time it was given and a part")
            continue
        acked.add((stem, agent))
        plan.record(item, "recall-ack", agent, created, "Recall acknowledged")
        item.front |= {"recall": recall.name, "recalled_at": at, "part": str(part)}


def _valid(plan: _Plan) -> None:
    for item in plan.items:
        if item.outcome != "planned":
            continue
        try:
            validate_note(item.front)
            wrong = state.note_problems(item.front) + check_filename(item.name, item.front)
            if wrong:
                raise NoteError(wrong[0])
            if len(render_note(item.front, item.body).encode()) > state.MAX_FILE_BYTES:
                raise NoteError("too large as a record")
            for event in item.events:
                probe = dict(event)
                if event["event"] == "close" and item.kind == "deconfliction":
                    probe["expected_revision"] = "sha256:" + "0" * 64
                if bad := state.event_problems(probe):
                    raise NoteError(f"its {event['event']}: {bad[0]}")
        except (NoteError, TypeError, ValueError) as exc:
            item.skip(f"the contract cannot hold it: {exc}")


def _future(plan: _Plan) -> None:
    """A thing said to have happened after now did not: it is named, not imported."""
    for item in plan.items:
        if item.outcome != "planned":
            continue
        said = [item.front.get("recalled_at"), (item.decision or {}).get("decided_at")]
        said += [e["at"] for e in item.events]
        created = item.front.get("created")
        if created != item.front.get("window_start"):  # a planned window is ahead of us
            said.append(created)
        if any(at and at > plan.now for at in said):
            item.skip("dated in the future")


def _keep_out(plan: _Plan, actions: set[str]) -> None:
    """A hold that is not imported keeps what it holds out as well, and what shares that."""
    by_name = {i.legacy_id: i for i in plan.items if i.folder in _DIRS}
    again = True
    while again:
        again = False
        for hold in plan.items:
            if hold.kind != "hold" or hold.outcome != "not-imported" or hold.ended:
                continue
            fields = hold.refs or {}
            given = plan.map["holds"].get(hold.legacy_id) or []
            said = [*(given if isinstance(given, list) else [given]), fields.get("target", "")]
            said += re.split(r"[,;]\s*", fields.get("related", ""))
            said = [str(x) for x in said if x]
            notes = [by_name[n] for x in said if (n := x.rsplit("/", 1)[-1]) in by_name]
            if not notes and not any(x in actions for x in said):
                plan.stop(
                    f"hold {hold.legacy_id} is not imported and what it holds is not known "
                    "(holds: in the map)"
                )
            for other in notes:
                if other.outcome == "planned" and other.name not in hold.covered:
                    other.skip(f"held by {hold.legacy_id}, which is not imported")
                    other.held_out_by, again = hold.legacy_id, True
        out = {i.name: i for i in plan.items if i.name and i.outcome == "not-imported"}
        gone = {i.legacy_id for i in out.values() if i.folder in _DIRS}
        for item in plan.items:
            if item.outcome != "planned":
                continue
            target = out.get(item.front.get("target")) if item.kind == "hold" else None
            if target and target.held_out_by:
                item.skip(f"holds what {target.held_out_by} keeps out")
                again = True
            elif target and not target.held:
                plan.stop(f"hold {item.legacy_id}: what it holds is not imported")
            elif item.front.get("type") == "completion-request" and gone & set(item.refs):
                item.skip("names an item that is not imported")
                again = True


# ---------------------------------------------------------------- the tree
def _imported(records: Path) -> dict[tuple[str, str], tuple[str, str, dict[str, Any], str]]:
    """(from, legacy id) -> (directory, name, front matter, body) of what earlier runs wrote."""
    out = {}
    for src in state.read_tree(records).notes if records.is_dir() else ():
        try:
            front, body = parse_note(src.text or "")
            mark = front["imported"]
            out[mark["from"], mark["legacy_id"]] = (src.dir, src.name, front, body)
        except (NoteError, KeyError, TypeError):
            continue
    return out


def _let_go(records: Path) -> set[str]:
    out = set()
    for src in state.read_tree(records).events if records.is_dir() else ():
        event = safe_load(src.text or "") or {}
        if event.get("event") == "released" and event.get("channel") == "import":
            out.add(src.record)
    return out


def _known(plan: _Plan) -> None:
    """Give each item an earlier run imported the record it became, and that record's name."""
    for item in plan.items:
        if item.outcome == "planned" and item.front and not item.held and item.kind != "hold":
            was = plan.records.get((f"vault:{item.kind}", item.legacy_id))
            if was:
                item.held, item.name = was, was[1]


#: what a vault rewrites as it moves a thing on, and what is compared as a typed field
_MOVES_WITH = ("status", "approved_by", "approved_at", "decided_by", "decided_at", "related")
_QUEUE_MOVES = ("status", "resolution", "result", "closed_note", "related", "target")
#: what of a task no event can change
_TASK_FIXED = ("assigned_to", "done_when", "expires", "kind")
#: the legacy id of the hold an import places on an item the vault denied after it was approved
_DENIED = "denied:"


def _material(front: Mapping[str, Any], body: str) -> str:
    """The digest of what a record says, apart from where it stands: a record is never edited, so
    a source that now says anything else is not the same thing."""
    kind = front.get("type")
    # what a hold holds is compared apart, one record to each target
    skipped = ("imported", "vault", "outcome", *(("target",) if kind == "hold" else ()))
    said = {k: v for k, v in front.items() if k not in skipped}
    if isinstance(vault := front.get("vault"), Mapping) and kind != "deconfliction":
        said["vault"] = {k: v for k, v in vault.items() if k not in _MOVES_WITH}
    if kind in ("task", "hold"):
        skip = tuple(f"- {k}:" for k in _QUEUE_MOVES)
        body = "\n".join(x for x in body.splitlines() if not x.startswith(skip))
    text = json.dumps([said, body.strip()], sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


_DONE = ("closed", "released", "resolved")
_MARK = re.compile(r"vault sha256:([0-9a-f]{64})")


def _settle(plan: _Plan, records: Path, known: set[str], now: datetime, incremental: bool) -> None:
    """What becomes of each item an earlier run imported, and of each it no longer finds."""
    if not plan.records:
        return
    tree = state.read_tree(records)
    folded = state.fold(tree, now=now, known_targets=known)
    _gone(plan, folded)
    for item in [i for i in plan.items if i.outcome == "planned" and i.held]:
        where, name, front, _ = item.held
        if not incremental:
            same = front["imported"]["sha256"] == "sha256:" + item.sha and where == item.dir
            if same and not (item.kind == "hold" and front["target"] != item.front["target"]):
                item.outcome = "unchanged"
            else:
                plan.stop(
                    f"{item.source} was imported before and has changed or moved since: "
                    "run with --incremental"
                )
            continue
        record = folded.records.get(name)
        if record is None or record.state in ("invalid", "unreadable", "moving"):
            item.skip("its record in the broker is not sound: see hnx records check")
            continue
        seen, touched = _history(records, tree, item.held)
        note = item.kind in ("note", "finding")
        if note:
            want = "filed" if item.dir == "findings" else _DECIDED.get(item.folder, "pending")
            agrees = record.state == want
            if item.kind == "note" and _denial(plan, records, folded, item, want, touched):
                continue
        else:
            want = item.events[0]["event"] if item.events else "open"
            agrees = bool(item.events) == (record.state in _DONE)
        now_says = _material(item.front, item.body)
        same = now_says in seen
        mark = f"vault sha256:{now_says}"
        rewritten = (
            item.kind == "task"
            and agrees
            and not (item.events or touched)
            and all(item.front.get(k) == front.get(k) for k in _TASK_FIXED)
        )
        if agrees and same:
            item.outcome = "unchanged"
        elif not same and not rewritten:
            if touched:
                item.skip(
                    f"not what the record says, and the broker decided it ({record.state}): "
                    "file it under another name or id"
                )
            else:
                item.skip("its text changed since it was imported: a record is never edited")
        elif touched:
            item.outcome = "kept"
            item.reason = f"decided in the broker ({record.state}); the vault says {want}"
        elif agrees:  # an open task, rewritten
            said = f"{mark}\n{item.body}"[:2000]
            item.ops.append(("event", plan.event("update", said)))
        elif note and record.state == "pending" and where == "inbox" and item.decision:
            item.ops.append(("move", item.dir, item.decision))
        elif note and record.state == "approved" and want == "completed":
            by = item.decision["decided_by"]
            event = plan.event("decision", mark, by, item.decision["decided_at"])
            item.ops.append(("event", event | {"decision": "complete"}))
        elif not note and item.events and record.state not in _DONE:
            item.ops += [("event", event) for event in item.events]
        else:
            item.skip(f"the lifecycle has no move from {record.state} to {want}")
        if item.ops:
            item.outcome = "advanced"


def _history(records: Path, tree: state.Tree, held: tuple) -> tuple[set[str], bool]:
    """(the digests of what the record has said, whether the broker decided anything on it)."""
    where, name, front, body = held
    events, seen = [], {_material(front, body)}
    for src in tree.events:
        if src.record != name or src.text is None:
            continue
        event = safe_load(src.text)
        events.append(event)
        if event.get("channel") == "import":
            seen.update(_MARK.findall(str(event.get("note", ""))))
    sidecar = records / where / f"{name}.decision.json"
    here = sidecar.is_file() and json.loads(sidecar.read_text("utf-8")).get("channel")
    touched = (sidecar.is_file() and here != "import") or any(
        e.get("channel") != "import" and e.get("event") != "update" for e in events
    )
    return seen, touched


def _denial(
    plan: _Plan, records: Path, folded: state.Folded, item: Item, want: str, touched: bool
) -> bool:
    """The vault took an approval back.  The records contract has no move from approved to
    denied, so the import holds the record; True when that is all there is to do.  A denial holds
    a record a person approved at the broker too, whose decision stays; a note the vault merely
    still shows as proposed does not (the vault has not said no to that one)."""
    name = item.held[1]
    legacy = _DENIED + item.legacy_id
    was = plan.records.get(("vault:hold", legacy))
    hold = folded.records.get(was[1]) if was else None
    stopped = want == "denied" or (want == "pending" and not touched)
    if not stopped:
        if want != "pending" and hold and hold.state == "open":  # approved there again
            plan.items.append(_release(f"denial:{item.legacy_id}>off", legacy, was, plan, ""))
            plan.items[-1].folder = "denials"
            plan.items[-1].ops = [("event", plan.items[-1].events[0])]
            plan.items[-1].outcome = "advanced"
            plan.found["denials"] = plan.found.get("denials", 0) + 1
        return False
    if folded.records[name].state not in ("approved", "completed"):
        return False
    if hold and hold.state == "open":
        item.outcome, item.reason = "unchanged", "held: the vault took its approval back"
    elif hold:
        item.outcome, item.reason = "kept", "the hold on it was released in the broker"
    else:
        said = "denied" if want == "denied" else "sent back to proposed"
        date = (item.decision or {}).get("decided_at", plan.now)[:10]
        reason = f"{said} in the vault on {date}"
        one = plan.add("denials", f"denial:{item.legacy_id}", legacy)
        one.kind, one.sha, one.file = "hold", item.sha, ""
        plan.record(one, "hold", RELAY_PROFILE, plan.now, f"{reason}: {item.legacy_id}")
        one.front |= {"target": name, "reason": reason, "placed_by": "human:vault"}
        one.body, one.dir = "", "holds"
        kept = "; the approval given at the broker is kept" if touched else ""
        item.outcome, item.reason = "advanced", f"{reason}: a hold is placed on it{kept}"
    return True


def _gone(plan: _Plan, folded: state.Folded) -> None:
    """Each record of an earlier run whose source is no longer in the vault, by name."""
    there = {i.legacy_id for i in plan.items}
    there |= {i.split(":")[0] for i in there if i.upper().startswith("HOLD-")}
    for (source, legacy), was in sorted(plan.records.items()):
        if legacy.startswith(_DENIED) or legacy in there:
            continue
        kind = source.removeprefix("vault:")
        if kind == "hold" and legacy.split(":")[0] in there:
            continue
        item = plan.add("gone", f"gone:{legacy}", legacy)
        item.kind, item.ended, item.file = kind, True, ""
        record = folded.records.get(was[1])
        now_is = record.state if record else "not there"
        said = f"no longer in the vault; {was[1]} stays as it is ({now_is})"
        if run := plan.accepted.get(f"{kind}:{legacy}"):
            item.skip(f"{said}; accepted in run {run}", "gone")
        else:
            item.skip(said)


def _rename(source: Path, target: Path) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.rename(source, target)


def _put(records: Path, rel: str, name: str, data: bytes) -> None:
    """Create ``records/rel/name``, directories as the broker keeps them."""
    where = records
    for part in Path(rel).parts:
        where = where / part
        where.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(where, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        inbox.write_inbox(fd, name, data)
    finally:
        os.close(fd)


def _clear(records: Path, rel: str, name: str) -> None:
    """Remove what a stopped run left beside a note it never wrote: without the note nothing
    of it is a record."""
    if (records / rel / name).exists():
        return
    (records / rel / f"{name}.decision.json").unlink(missing_ok=True)
    events = records / rel / f"{name.removesuffix('.md')}.events"
    if events.is_dir():
        for left in events.iterdir():
            left.unlink()


def _advance(records: Path, item: Item, now: datetime) -> None:
    where, name = item.held[:2]
    for op in item.ops:
        if op[0] == "move":  # who decided first, then the note, in one rename
            side = json.dumps(op[2], indent=1, sort_keys=True) + "\n"
            _clear(records, op[1], name)
            _put(records, op[1], f"{name}.decision.json", side.encode())
            _rename(records / where / name, records / op[1] / name)
            continue
        event = dict(op[1])
        tree = state.read_tree(records)
        if event["event"] == "close" and item.kind == "deconfliction":
            event["expected_revision"] = state.fold(tree, now=now).records[name].revision
        earlier = [e for e in tree.events if e.record == name]
        number = state.next_sequence(earlier, datetime.fromisoformat(event["at"]))
        source = _as_source(where, name, event, number)
        _put(records, f"{where}/{source.folder}", source.name, source.text.encode())


def _create(records: Path, item: Item, now: datetime) -> None:
    """One new record: every other part of it, then its note, which says it is there."""
    text = render_note(item.front, item.body)
    _clear(records, item.dir, item.name)
    if item.decision:
        side = json.dumps(item.decision, indent=1, sort_keys=True) + "\n"
        _put(records, item.dir, f"{item.name}.decision.json", side.encode())
    for event in item.events:
        data = dict(event)
        if event["event"] == "close" and item.kind == "deconfliction":
            tree = state.Tree(notes=(state.Source(item.dir, item.name, text),))
            data["expected_revision"] = state.fold(tree, now=now).records[item.name].revision
        source = _as_source(item.dir, item.name, data, 1)
        _put(records, f"{item.dir}/{source.folder}", source.name, source.text.encode())
    _put(records, item.dir, item.name, text.encode("utf-8"))


def _order(item: Item) -> int:
    """New holds and recalls, then every other new or moved thing, then what releases: a run
    that stops between leaves more held, never less."""
    if any(op[0] == "event" and op[1]["event"] == "released" for op in item.ops):
        return 2
    return 0 if item.kind in ("hold", "recall") else 1


def _write(records: Path, items: list[Item], now: datetime, done: Any = None) -> None:
    """The aliases, then what holds (a hold on several: its base record last, since that one
    says the hold is there), then the rest."""
    records.mkdir(mode=0o700, parents=True, exist_ok=True)
    _aliases(records, items)
    for item in sorted(items, key=_order):
        if item.outcome == "advanced":
            _advance(records, item, now)
        elif item.outcome == "planned":
            _create(records, item, now)
        else:
            continue
        if done:
            done(item)


def _aliases(records: Path, items: list[Item]) -> None:
    """``aliases.yml``: a legacy id -> the record's name."""
    import yaml

    path = records / state.ALIASES_FILE
    was = safe_load(path.read_text("utf-8"))["aliases"] if path.is_file() else {}
    there = ("planned", "advanced", "unchanged", "kept")
    held = was | {i.legacy_id: i.name for i in items if i.outcome in there and i.name}
    if held == was:
        return
    text = yaml.safe_dump({"aliases_version": 1, "aliases": held}, allow_unicode=True)
    fd = os.open(records, os.O_RDONLY | os.O_DIRECTORY)
    try:
        replace_temp(state.ALIASES_FILE, text.encode("utf-8"), dir_fd=fd)
    finally:
        os.close(fd)


#: what is gone from the vault and was accepted as such
_ACCEPTED = "accepted-gone.json"


class Journal:
    """``<state>/imports``: a ``started`` record before the first write of a run, one line per
    item as it is written, and a ``finished`` record; a later run finishes what one left."""

    def __init__(self, directory: Path, run: str, audit: Any) -> None:
        self.directory, self.run, self.audit = directory, run, audit

    def _read(self, path: Path, key: str) -> Any:
        try:
            return json.loads(path.read_text("utf-8"))[key]
        except (OSError, ValueError, KeyError, TypeError):
            raise StopImport(
                f"{path} cannot be read: look at what the records tree holds, move the file "
                "away, and run again"
            ) from None

    def accepted(self) -> dict[str, str]:
        path = self.directory / _ACCEPTED
        return dict(self._read(path, "gone")) if path.exists() else {}

    def earlier(self) -> list[dict[str, Any]]:
        out = []
        for started in sorted(self.directory.glob("*.started.json")):
            run = started.name.removesuffix(".started.json")
            if (self.directory / f"{run}.finished").exists():
                continue
            planned = self._read(started, "planned")
            progress = self.directory / f"{run}.progress"
            written = progress.read_text("utf-8").splitlines() if progress.is_file() else []
            out.append({"run": run, "written": written, "planned": planned})
        return out

    def _new(self, name: str, text: str) -> None:
        """``name``, written whole or not at all."""
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            replace_temp(name, text.encode("utf-8"), dir_fd=fd)
        finally:
            os.close(fd)

    def start(self, result: Result) -> None:
        planned = [i.source for i in result.items if i.outcome in ("planned", "advanced")]
        report = json.dumps(result.as_dict(), sort_keys=True, default=str)
        said = {
            "report_sha256": hashlib.sha256(report.encode()).hexdigest(),
            "counts": result.counts,
            "planned": planned,
        }
        self._new(f"{self.run}.started.json", json.dumps(said, indent=1) + "\n")
        short = {"source": self.run, "sha256": said["report_sha256"]}
        self.audit("ok", short | {"record": f"started: {len(planned)} to write"})

    def done(self, item: Item) -> None:
        self.audit("ok", _audited(item))
        with open(self.directory / f"{self.run}.progress", "a", encoding="utf-8") as handle:
            handle.write(item.source + "\n")

    def finish(self, result: Result, earlier: list[dict[str, Any]]) -> None:
        by_source = {i.source: i for i in result.items}
        for old in earlier:
            # what it wrote and had no time to record
            for source in set(old["planned"]) - set(old["written"]):
                item = by_source.get(source)
                if item and item.outcome == "unchanged":
                    self.audit("ok", _audited(item))
            self._new(f"{old['run']}.finished", f"finished by {self.run}\n")
        for item in result.items:
            if item.outcome in ("not-imported", "kept"):
                outcome = "ok" if item.outcome == "kept" else "invalid"
                self.audit(outcome, _audited(item))
        gone = {
            f"{i.kind}:{i.legacy_id}": (self.accepted().get(f"{i.kind}:{i.legacy_id}") or self.run)
            for i in result.items
            if i.folder == "gone"
        }
        if gone or (self.directory / _ACCEPTED).exists():  # what came back asks again
            self._new(_ACCEPTED, json.dumps({"gone": gone}, indent=1, sort_keys=True) + "\n")
        self._new(f"{self.run}.finished", "finished\n")


def _audited(item: Item) -> dict[str, str]:
    row = item.row()
    return {k: str(v) for k, v in row.items() if k in ("source", "record", "sha256")}


def _lock(state_dir: Path) -> int:
    """``<state>/broker.lock``, exclusive: no broker serves this state while it is held."""
    fd = os.open(state_dir / "broker.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise StopImport("a broker is serving this state directory: stop it first") from None
    return fd


def _usage(records: Path, caps: Mapping[str, int]) -> dict[str, dict[str, int]]:
    out = {}
    for d in state.NOTE_DIRS:
        top = records / d
        used = sum(p.stat().st_size for p in _walk(top)) if top.is_dir() else 0
        if used or d in caps:
            out[d] = {"bytes": used} | ({"max_bytes": caps[d]} if d in caps else {})
    return out


def import_vault(
    vault: str | os.PathLike[str],
    map_: Mapping[str, Any],
    *,
    state_dir: str | os.PathLike[str],
    records: str | os.PathLike[str],
    actions: set[str],
    profiles: set[str],
    caps: Mapping[str, int],
    now: datetime,
    apply: bool = False,
    defaults: Mapping[str, Any] | None = None,
    incremental: bool = False,
    accept_not_imported: int | None = None,
    accept_holds: tuple[str, ...] = (),
    journal: Journal | None = None,
) -> Result:
    """Plan the import of ``vault`` into ``records``, try it on a copy, and with ``apply`` write
    it.  ``actions`` and ``profiles`` are the manifest's, ``caps`` each records directory's."""
    root, records, state_dir = Path(vault), Path(records), Path(state_dir)
    if not root.is_dir():
        raise StopImport(f"{root} is not a directory")
    if not state_dir.is_dir() or state_dir.stat().st_uid != os.geteuid():
        raise StopImport(f"run as the broker's user, the owner of {state_dir}")
    lock = _lock(state_dir)
    try:
        stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        plan = _Plan(map_, stamp, defaults or {})
        plan.records = _imported(records)
        plan.accepted = journal.accepted() if journal else {}
        plan.let_go = _let_go(records)
        _read(plan, root)
        _one_name_one_folder(plan)
        _one_entry_one_id(plan)
        _known(plan)
        _completions(plan)
        _holds(plan, actions)
        _acks(plan)
        _known(plan)  # acks and twins have their names now
        for item in plan.items:
            to = item.front.get("assigned_to")
            waits = item.outcome == "planned" and to and not (item.events or item.held)
            if waits and f"profile:{to}" not in profiles:
                plan.stop(f"open tasks are assigned to profile:{to}, no profile of the manifest")
        _valid(plan)
        _future(plan)
        _keep_out(plan, actions)
        requests = {p.stem for p in (state_dir / "requests").glob("*.json")}
        known = actions | requests
        _settle(plan, records, known, now, incremental)
        result = Result(plan.items, list(plan.stops), [], plan.found)
        result.files, result.ids = plan.files, plan.ids
        if result.stops:
            return result
        with tempfile.TemporaryDirectory(prefix="hnx-import-vault-") as tmp:
            trial = Path(tmp, "records")
            if records.is_dir():
                shutil.copytree(records, trial, symlinks=True)
            _write(trial, plan.items, now)
            before = state.fold(state.read_tree(records), now=now, known_targets=known)
            after = state.fold(state.read_tree(trial), now=now, known_targets=known)
            new = set(after.problems) - set(before.problems)
            result.problems = sorted(new) if records.is_dir() else list(after.problems)
            result.usage = _usage(trial, caps)
        if apply:
            result.refused = _refusal(plan.items, accept_not_imported, accept_holds)
        earlier = journal.earlier() if journal else []
        result.earlier = [
            {"run": e["run"], "written": len(e["written"]), "of": len(e["planned"])}
            for e in earlier
        ]
        if apply and not (result.refused or result.problems or result.unaccounted):
            if journal:
                journal.start(result)
            _write(records, plan.items, now, journal.done if journal else None)
            result.applied = True
        for item in plan.items:
            if item.outcome == "planned" and not result.problems:
                item.outcome = "imported"
        if journal and result.applied:
            journal.finish(result, earlier)
        return result
    finally:
        os.close(lock)


def _refusal(items: list[Item], number: int | None, holds: tuple[str, ...]) -> str:
    """Why --apply writes nothing: what stays out was not named, or not as it is."""
    out = [i for i in items if i.outcome == "not-imported"]
    names = sorted({i.legacy_id for i in out if i.kind == "hold"})
    if len(out) == (number or 0) and names == sorted(set(holds)):
        return ""
    said = f"{len(out)} items cannot be imported, so nothing is written; to write the rest, give "
    said += f"--accept-not-imported {len(out)}"
    return said + "".join(f" --accept-hold {n}" for n in names)


# ---------------------------------------------------------------- compare
#: the folders whose items are compared (completed items are only compared by their text)
_COMPARED_FROM = ("proposed", "approved", "denied", "findings", "queue", "ledger", "recalls")
STATES = (
    *("waiting", "approved and not completed", "denied", "findings"),
    *("held", "active recalls", "open tasks", "open ledger"),
)
NOT_COMPARED = (
    "whether a completed item, an ended task, a released hold, a resolved recall or a closed "
    "ledger entry is there; acks of a recall; events; who decided and when"
)


def _states(records: Path, known: set[str], now: datetime) -> tuple[dict, dict]:
    """(for each compared state: legacy id, else record name -> what it holds, for a hold;
    legacy id -> the digests of what its record says or has said)."""
    out: dict[str, dict[str, str]] = {s: {} for s in (*STATES, "cannot be judged")}
    texts: dict[str, set[str]] = {}
    if not records.is_dir():
        return out, texts
    tree = state.read_tree(records)
    folded = state.fold(tree, now=now, known_targets=known)
    ids = {
        n: str((r.frontmatter.get("imported") or {}).get("legacy_id", n))
        for n, r in folded.records.items()
    }
    taken_back = {
        str(r.frontmatter.get("target"))
        for n, r in folded.records.items()
        if ids[n].startswith(_DENIED) and r.state == "open"
    }
    held: dict[str, set[str]] = {}
    bodies = {
        s.name: (s.dir, parse_note(s.text)[1])
        for s in tree.notes
        if ids.get(s.name)
        and folded.records[s.name].state not in ("invalid", "unreadable", "moving")
    }
    for name, record in folded.records.items():
        kind, now_is, key = record.type, record.state, ids[name]
        if key.startswith(_DENIED):
            continue
        if kind == "hold":
            key = key.split(":")[0]
        if name in bodies and record.frontmatter.get("imported"):
            where, body = bodies[name]
            was = (where, name, dict(record.frontmatter), body)
            texts.setdefault(key, set()).update(_history(records, tree, was)[0])
        if now_is in ("invalid", "unreadable", "moving"):
            out["cannot be judged"][key] = ""
        elif kind == "hold" and now_is == "open":
            target = str(record.frontmatter["target"])
            held.setdefault(key, set()).add(ids.get(target, target))
        elif kind == "recall" and now_is == "active":
            out["active recalls"][key] = ""
        elif kind == "task" and now_is == "open":
            out["open tasks"][key] = ""
        elif kind == "deconfliction" and now_is in ("planned", "active", "overdue"):
            out["open ledger"][key] = ""
        elif now_is == "denied" or name in taken_back:
            out["denied"][key] = ""
        elif now_is == "approved":
            out["approved and not completed"][key] = ""
        elif now_is == "pending":
            out["waiting"][key] = ""
        elif kind == "finding" and now_is == "filed":
            out["findings"][key] = ""
    out["held"] = {k: ", ".join(sorted(v)) for k, v in held.items()}
    return out, texts


@dataclass
class Comparison:
    vault: Result
    differences: list[str]
    #: what was compared, and what was not
    scope: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return 2 if self.vault.stops else 1 if self.differences else 0

    def as_dict(self) -> dict[str, Any]:
        return {"stops": self.vault.stops, "differences": self.differences, "scope": self.scope}


def compare(vault: str | os.PathLike[str], map_: Mapping[str, Any], **tree: Any) -> Comparison:
    """Fold an import of ``vault`` into an empty tree, and the records tree; report every
    difference in :data:`STATES` and in what a record says.  Writes nothing."""
    records, now = Path(tree.pop("records")), tree["now"]
    with tempfile.TemporaryDirectory(prefix="hnx-import-vault-") as tmp:
        side = Path(tmp, "records")
        requests = (Path(tree["state_dir"]) / "requests").glob("*.json")
        known = tree["actions"] | {p.stem for p in requests}
        seen = import_vault(vault, map_, records=side, **tree)
        if seen.stops:
            return Comparison(seen, [])
        planned = [i for i in seen.items if i.outcome == "imported"]
        _write(side, [replace(i, outcome="planned") for i in planned], now)
        (ours, said), (theirs, say) = (_states(d, known, now) for d in (side, records))
    out = [f"the vault's side: {p}" for p in seen.problems]
    out += [
        f"not judged: {i.source} is not imported ({i.reason})"
        for i in seen.items
        if i.outcome == "not-imported" and i.folder in _COMPARED_FROM
    ]
    for where in ours:
        a, b = ours[where], theirs[where]
        out += [f"{where}: {k} only in the vault" for k in sorted(set(a) - set(b))]
        out += [f"{where}: {k} only in the broker" for k in sorted(set(b) - set(a))]
        out += [
            f"{where}: {k} holds {a[k]} in the vault, {b[k]} in the broker"
            for k in sorted(set(a) & set(b))
            if a[k] != b[k]
        ]
    both = sorted(set(said) & set(say))
    out += [f"text: {k} says something else in the vault" for k in both if not said[k] <= say[k]]
    scope = [
        "compared: "
        + ", ".join(f"{s} ({len(ours[s])} in the vault, {len(theirs[s])} here)" for s in STATES)
        + f"; the text of {len(both)} records that are on both sides",
        f"not compared: {NOT_COMPARED}",
    ]
    return Comparison(seen, out, scope)


def run(
    service: Any,
    vault: str,
    map_file: str,
    *,
    apply: bool = False,
    defaults: Mapping[str, Any],
    incremental: bool = False,
    accept_not_imported: int | None = None,
    accept_holds: tuple[str, ...] = (),
    comparing: bool = False,
):
    """:func:`import_vault` (or :func:`compare`) on ``service``'s records tree: (result, the
    report ``<state>/imports/<run>.json``); with ``apply``, one audit record per item."""
    lanes = [a for a in records_lanes(service.manifest) if a.record_dir]
    if not lanes:
        raise StopImport("the manifest has no records lane")
    now = service._now()
    run_id = f"{now.astimezone(UTC).strftime('%Y%m%dT%H%M%S%fZ')}-{secrets.token_hex(3)}"
    tree = {
        "state_dir": service.state.root,
        "records": Path(service.data_root) / lanes[0].root,
        "actions": service.state.known_actions(a["action"] for a in service.manifest["actions"]),
        "profiles": service._mapped_profiles(),
        "caps": {a.record_dir: a.max_total_bytes for a in lanes},
        "now": now,
        "defaults": defaults,
    }
    if comparing:
        result = compare(vault, load_map(map_file), **tree)
    else:
        reports = Path(service.state.root) / "imports"
        reports.mkdir(mode=0o700, exist_ok=True)

        def audit(outcome: str, args: Mapping[str, str]) -> None:
            service._audit(
                f"uid:{os.geteuid()}",
                "import-vault",
                "import",
                outcome,
                reason="records-not-imported",
                args=dict(args),
            )

        result = import_vault(
            vault,
            load_map(map_file),
            apply=apply,
            incremental=incremental,
            accept_not_imported=accept_not_imported,
            accept_holds=accept_holds,
            journal=Journal(reports, run_id, audit),
            **tree,
        )
    reports = Path(service.state.root) / "imports"
    reports.mkdir(mode=0o700, exist_ok=True)
    name = f"{run_id}.json"
    text = json.dumps(result.as_dict(), indent=1, default=str) + "\n"
    fd = os.open(reports / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    return result, reports / name
