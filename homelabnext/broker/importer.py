# SPDX-License-Identifier: Apache-2.0
"""``hnx broker import-proposals DIR``: move a vault-style proposal queue onto the broker.

The pattern this replaces (ADR-0017's context) kept proposals as Markdown files with YAML
front-matter in an agent-writable directory; a person approved them in a dashboard that moved
the file.  This reads such a directory and files each proposal as a ``proposal.file`` lane record
**through the broker**, so it is validated, named and audited like any agent's proposal.

Mapping (generic; field names vary between labs, so each target has a few accepted spellings):

=================  ==============================================  ============================
records note       taken from                                      if absent or unusable
=================  ==============================================  ============================
``title``          ``title`` / ``summary`` / ``subject``, else      the file is not imported
                   the body's first ``# heading``
``risk``           ``risk`` / ``risk_level`` / ``severity``         ``--default-risk``, else not
                   (low, medium, high; med/moderate -> medium,      imported
                   critical -> high)
``rollback``       ``rollback`` / ``rollback_plan`` / ``backout``   ``--default-rollback``, else
                                                                    not imported
original date      ``created`` / ``date`` (a date alone is          the filename's leading date,
                   midnight UTC), kept as provenance                else the file's mtime
                   ``created:<timestamp>`` (the broker dates the
                   filed note itself)
``affects``,       the same keys, when every entry is valid         dropped and reported
``related``
``provenance``     ``inputs``: ``imported-from:<file>`` and, when   -
                   the file names one, ``requested-by:<agent>``;
                   ``source``: the importing caller
slug               the original requester (sanitised), then the     from the title
                   filename after its date and that requester's
                   name
body               the Markdown after the front-matter              empty
=================  ==============================================  ============================

The filed name is ``<date>-<importer>-<slug>-<tag>.md`` (the lane binds ``requesting_agent`` to
the importing caller and ``created`` to the broker's clock, so ``date`` is the day of the import),
so the original requester is kept in the slug: two agents' proposals with the same title land in
two files.  Two source files that still map to one name are a
``conflict`` -- the second is not filed and the command exits nonzero -- rather than an
``exists`` that would hide a different proposal behind the first.

``requesting_agent`` is **never** carried over: the broker binds it to the caller doing the
import, so an import cannot file a note as someone else (the original requester survives as
provenance).  ``status`` is dropped (the request's state is the broker's, not the note's).
A ``type`` other than ``proposal`` is skipped -- a ``completion-request`` is a records-lifecycle
transition, not a new proposal.  Every other key is reported as unmapped and left behind.

Dry run (the default) maps and validates every file against the records schema and reports;
``--apply`` files them.  The filename is derived from the day and the slug, so a second
``--apply`` the same day answers ``lane-exists`` for what is already filed and adds nothing; a
re-run on a later day files the queue again (run ``--apply`` once, after a clean dry run).
"""

from __future__ import annotations

import errno
import os
import re
import stat
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 1 << 20
DRY_RUN_SOURCE = "profile:importer"
_TITLE_KEYS = ("title", "summary", "subject")
_RISK_KEYS = ("risk", "risk_level", "severity")
_ROLLBACK_KEYS = ("rollback", "rollback_plan", "backout")
_CREATED_KEYS = ("created", "date")
_AGENT_KEYS = ("requesting_agent", "requesting-agent", "agent", "author", "requested_by")
_LIST_KEYS = ("affects", "related")
_DROPPED = ("status", "type")
_RISKS = {
    "low": "low",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "high": "high",
    "critical": "high",
}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-(.+)\.md$")
_HEADING_RE = re.compile(r"^#\s+(.+?)\s*#*\s*$", re.M)


@dataclass
class Mapped:
    """One source file: the ``proposal.file`` params, or why it cannot be filed."""

    source: str
    params: dict[str, Any] | None = None
    problem: str | None = None
    unmapped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    outcome: str = "mapped"  # mapped | skipped | unmappable | conflict | filed | exists | refused
    # | not-attempted (after a refusal every later file would get, :data:`STOP_REASONS`)
    result: str | None = None

    def as_dict(self) -> dict[str, Any]:
        out = {
            "source": self.source,
            "outcome": self.outcome,
            "unmapped": self.unmapped,
            "notes": self.notes,
        }
        if self.problem:
            out["problem"] = self.problem
        if self.result:
            out["result"] = self.result
        if self.params is not None:
            out["note"] = self.params["note"]
            out["slug"] = self.params.get("slug")
        return out


def _first(fm: Mapping[str, Any], keys: Iterable[str]) -> tuple[str | None, Any]:
    for k in keys:
        if fm.get(k) not in (None, "", []):
            return k, fm[k]
    return None, None


def _created(value: Any, name: str, mtime: float) -> tuple[str, str]:
    """(timestamp, where it came from)."""
    text = str(value).strip() if value is not None else ""
    if _TS_RE.match(text):
        return text, "front-matter"
    if _DATE_RE.match(text):
        return f"{text}T00:00:00Z", "front-matter date"
    m = _NAME_RE.match(name)
    if m:
        return f"{m.group(1)}T00:00:00Z", "filename date"
    stamp = datetime.fromtimestamp(mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return stamp, "file mtime"


def _slug(name: str, agent: str | None, title: str) -> str | None:
    from homelabnext.records.notes import NoteError, slugify

    from .lanes import MAX_CALLER_SLUG as most  # the broker appends its name tag

    rest = _NAME_RE.match(name)
    text = rest.group(2) if rest else ""
    prefix = ""
    if agent:
        try:
            prefix = slugify(agent.partition(":")[2] or agent, max_len=most)
        except NoteError:
            prefix = ""
    if prefix and text.startswith(prefix + "-"):
        text = text[len(prefix) + 1 :]
    for candidate in (text, title):
        if not candidate:
            continue
        try:
            base = slugify(candidate, max_len=most)
        except NoteError:
            continue
        return slugify(f"{prefix}-{base}", max_len=most) if prefix else base
    return None


def map_proposal(
    name: str,
    text: str,
    *,
    mtime: float = 0.0,
    default_risk: str | None = None,
    default_rollback: str | None = None,
    source: str = DRY_RUN_SOURCE,
) -> Mapped:
    """Map one proposal file's text to ``proposal.file`` params (see the module doc)."""
    from homelabnext.records.notes import NoteError, parse_note, validate_note

    out = Mapped(source=name)
    try:
        fm, body = parse_note(text)
    except NoteError as exc:
        out.outcome, out.problem = "unmappable", str(exc)
        return out
    kind = str(fm.get("type") or "proposal")
    if kind != "proposal":
        out.outcome = "skipped"
        out.problem = f"type {kind} is not a proposal" + (
            " (close it with a records-lifecycle transition)"
            if kind == "completion-request"
            else ""
        )
        return out
    used: set[str] = set()
    tkey, title = _first(fm, _TITLE_KEYS)
    if tkey:
        used.add(tkey)
    else:
        m = _HEADING_RE.search(body)
        title = m.group(1) if m else None
        if title:
            out.notes.append("title from the first heading")
    rkey, risk = _first(fm, _RISK_KEYS)
    if rkey:
        used.add(rkey)
    risk = _RISKS.get(str(risk).strip().lower()) if risk is not None else None
    if risk is None and default_risk:
        risk = default_risk
        out.notes.append(f"risk defaulted to {default_risk}")
    bkey, rollback = _first(fm, _ROLLBACK_KEYS)
    if bkey:
        used.add(bkey)
    if not rollback and default_rollback:
        rollback = default_rollback
        out.notes.append("rollback defaulted")
    ckey, created_raw = _first(fm, _CREATED_KEYS)
    if ckey:
        used.add(ckey)
    created, origin = _created(created_raw, name, mtime)
    if origin != "front-matter":
        out.notes.append(f"created from the {origin}")
    akey, agent = _first(fm, _AGENT_KEYS)
    if akey:
        used.add(akey)
    missing = [f for f, v in (("title", title), ("risk", risk), ("rollback", rollback)) if not v]
    if missing:
        out.outcome = "unmappable"
        out.problem = "no usable " + ", ".join(missing)
    note: dict[str, Any] = {
        "type": "proposal",
        "title": str(title or "")[:200],
        "risk": risk,
        "rollback": str(rollback or ""),
    }
    # the broker dates the filed note itself; the original date survives as provenance
    inputs = [f"imported-from:{name}", f"created:{created}"]
    if agent:
        inputs.append(f"requested-by:{agent}")
        out.notes.append("original requester kept as provenance, not as requesting_agent")
    note["provenance"] = {"source": source, "inputs": inputs}
    for key in _LIST_KEYS:
        if key in fm:
            used.add(key)
            value = fm[key]
            trial = {**note, key: value, "requesting_agent": source, "created": created}
            try:
                validate_note(trial)
                note[key] = value
            except NoteError as exc:
                out.unmapped.append(f"{key} (invalid: {exc})")
    used.update(k for k in _DROPPED if k in fm)
    if "status" in fm:
        out.notes.append("status dropped: the broker keeps the state")
    out.unmapped.extend(sorted(str(k) for k in fm if k not in used))
    if out.outcome == "unmappable":
        return out
    slug = _slug(name, str(agent) if agent else None, note["title"])
    try:
        validate_note({**note, "requesting_agent": source, "created": created})
        if slug is None:
            raise NoteError("cannot derive a slug")
    except NoteError as exc:
        out.outcome, out.problem = "unmappable", str(exc)
        return out
    out.params = {"note": note, "body": body, "slug": slug}
    return out


class _NotRegular(Exception):
    pass


class _TooLarge(Exception):
    pass


def read_bytes(path: Path) -> tuple[bytes, float]:
    """(bytes, mtime) of one file, opened ONCE: refusing a link at the open, never blocking on a
    FIFO, checked as a regular file on the descriptor and read at most MAX_FILE_BYTES + 1 bytes
    from it.  The directory is agent-writable: a name swapped for a link between a check and a
    second open by path would otherwise have the importer read any file its user can."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # a symlink
            raise _NotRegular from None
        raise
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise _NotRegular
        if st.st_size > MAX_FILE_BYTES:
            raise _TooLarge
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise _TooLarge
    return data, st.st_mtime


def _read_regular(path: Path) -> tuple[str, float]:
    """(text, mtime) of one file, read as :func:`read_bytes` does."""
    data, mtime = read_bytes(path)
    return data.decode("utf-8"), mtime


def read_dir(
    directory: str | Path,
    **kw: Any,
) -> list[Mapped]:
    """Map every ``*.md`` regular file directly in ``directory`` (sorted; symlinks skipped)."""
    root = Path(directory)
    if not root.is_dir():
        raise ValueError(f"{root} is not a directory")
    out = []
    for p in sorted(root.glob("*.md")):
        if p.is_symlink() or not p.is_file():
            out.append(Mapped(p.name, outcome="skipped", problem="not a regular file"))
            continue
        try:
            text, mtime = _read_regular(p)
        except _TooLarge:
            out.append(Mapped(p.name, outcome="unmappable", problem="file too large"))
            continue
        except _NotRegular:
            out.append(Mapped(p.name, outcome="skipped", problem="not a regular file"))
            continue
        except (OSError, UnicodeDecodeError) as exc:
            out.append(Mapped(p.name, outcome="unmappable", problem=f"unreadable: {exc}"))
            continue
        out.append(map_proposal(p.name, text, mtime=mtime, **kw))
    return mark_conflicts(out)


def mark_conflicts(rows: list[Mapped]) -> list[Mapped]:
    """Mark every mapped row whose filed name (its slug: one import files them all on one day)
    an earlier row already takes as a ``conflict``: it would otherwise be answered ``exists`` and
    silently not filed."""
    first: dict[str, str] = {}
    for row in rows:
        if row.params is None or row.outcome != "mapped":
            continue
        key = str(row.params["slug"])
        if key in first:
            row.outcome = "conflict"
            row.problem = f"maps to the same file name as {first[key]}; rename one and re-run"
        else:
            first[key] = row.source
    return rows


#: refusals that every later file would get too: the import stops at the first one
STOP_REASONS = frozenset({"lane-rate-exceeded", "lane-quota-exceeded", "rate-limited"})


def apply(rows: list[Mapped], call: Callable[[dict[str, Any]], Any], source: str) -> list[Mapped]:
    """File every mapped row with ``call(params)`` (the broker's ``proposal.file``), setting
    ``provenance.source`` to ``source`` (the importing caller).  A ``conflict`` is not filed.

    A refusal in :data:`STOP_REASONS` (the lane's write rate or quota, the socket's refusal
    limit) stops the import: every row after it is ``not-attempted``, never sent to be refused
    in turn (each refusal over the socket also counts against the importer's refusal limit).
    Re-running ``--apply`` later the same day files the rest; what was filed reports
    ``exists``."""
    stopped: str | None = None
    for row in mark_conflicts(rows):
        if row.params is None or row.outcome != "mapped":
            continue
        if stopped:
            row.outcome = "not-attempted"
            row.problem = f"the import stopped at {stopped}; re-run --apply once it clears"
            continue
        row.params["note"]["provenance"]["source"] = source
        try:
            result = call(row.params)
        except Exception as exc:
            reason = str(getattr(exc, "reason", "") or type(exc).__name__)
            row.outcome = "exists" if reason == "lane-exists" else "refused"
            row.result = reason
            if reason in STOP_REASONS:
                stopped = reason
            continue
        row.outcome = "filed"
        row.result = str((result or {}).get("path", "")) if isinstance(result, Mapping) else ""
    return rows
