# SPDX-License-Identifier: Apache-2.0
"""What a person does with the records through an approval relay (ADR-0044 decisions 2, 5, 6 and
9): read the inbox, approve, deny or complete a note, place or release a hold, raise or resolve a
recall.

A part of the broker service, and the one place in it that runs the decider.  Every operation
takes ``approver`` (``issuer:subject``, as the relay authenticated the person).  An agent is
refused here whatever ``allow_agent_approvers`` says.  Every change and every refusal is audited.
Without a ``records`` lane every operation is refused ``records-off``."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
from collections.abc import Callable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from conformance.protocols.broker import BrokerError, Denied
from homelabnext import tlp
from homelabnext._tempfile import write_temp
from homelabnext.records import inbox, state
from homelabnext.records.notes import (
    AGENT_LANE,
    DECIDED_LANES,
    Note,
    NoteError,
    build_filename,
    render_note,
    schema_dir,
    slugify,
    validate_note,
)

from . import _profile_name, approver_kind, approver_refusal, normalize_identity
from . import lanes as _lanes
from .common import TRANSPORT_PEER, _reasoned, _reasoned_invalid, _stamp, log
from .preconditions import exemption, printable
from .records_state import StateUnavailable, _RecordsMixin

if TYPE_CHECKING:  # loaded only for a relay operation: importing the broker does not load it
    from homelabnext.records.decider import Decider

__all__ = ["DECIDED_ELSEWHERE", "RECORDS_RELAY_OPS"]

APPROVED, _, COMPLETED = DECIDED_LANES

#: operation -> the fields it takes besides ``approver``
RECORDS_RELAY_OPS: dict[str, frozenset[str]] = {
    "records-pending": frozenset({"ceiling", "name"}),
    "records-decide": frozenset({"ceiling", "name", "decision", "sha256", "note"}),
    "hold-place": frozenset({"target", "title", "reason", "until"}),
    "hold-release": frozenset({"name", "note"}),
    "recall-raise": frozenset({"title", "parts", "drill", "exercise_id", "body"}),
    "recall-resolve": frozenset({"name", "note"}),
}
#: note types whose approval is applied by another decider, which reads the inbox
DECIDED_ELSEWHERE = frozenset({"register-transition", "strategy-transition", "strategy-rfi"})
#: who files a note a person writes through a relay: a note names a profile, ``placed_by`` the person
RELAY_PROFILE = "profile:person"
#: where the served tree says which lock its broker holds (read by ``hnx records decide``)
SERVED_MARK = ".served"
_MAX_TEXT = 2000
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _invalid(message: str, reason: str = "request-invalid") -> BrokerError:
    return _reasoned_invalid(message, reason)


def _text(fields: Mapping[str, Any], name: str, *, optional: bool = False) -> str | None:
    value = fields.get(name)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_TEXT:
        raise _invalid(f"{name} is text of at most {_MAX_TEXT} characters")
    return value


@lru_cache(maxsize=4)
def _note_fields(sdir: str) -> frozenset[str]:
    schema = json.loads((Path(sdir) / "records" / "note.schema.json").read_text(encoding="utf-8"))
    return frozenset(schema["properties"])


def _what_is_wrong(exc: Exception) -> str:
    """Which field of a note is wrong, from a :class:`NoteError` or the fold's problem, and
    never what it holds: an error may quote a value, or a key the author made up."""
    field, colon, _ = str(exc).partition(":")
    field = field.partition("/")[0]
    if colon and field in _note_fields(str(schema_dir())):
        return f"its field {field} is wrong"
    return "its front matter or file name is wrong"


def _not_utf8(value: Any) -> bool:
    """Whether any text in ``value`` cannot be written as UTF-8 (a lone surrogate)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return True
    if isinstance(value, Mapping):
        return any(_not_utf8(k) or _not_utf8(v) for k, v in value.items())
    return isinstance(value, (list, tuple)) and any(map(_not_utf8, value))


def _ceiling(fields: Mapping[str, Any]) -> tlp.Label:
    try:
        return tlp.parse(fields.get("ceiling"))
    except ValueError:
        raise _invalid("ceiling is the viewer's TLP ceiling") from None


def _note_name(fields: Mapping[str, Any]) -> str:
    name = fields.get("name")
    if not (
        isinstance(name, str)
        and name.endswith(".md")
        and not name.startswith(".")
        and "/" not in name
        and "\x00" not in name
        and len(name.encode("utf-8", "replace")) <= 255
    ):
        raise _invalid("name is a note's file name")
    return name


class _RecordsRelayMixin(_RecordsMixin):
    """The relay operations on records, of :class:`~homelabnext.broker.service.BrokerService`."""

    def hold_served_lock(self) -> None:
        """Say that a broker serves this records tree: a shared lock on
        ``<state>/broker.lock`` for this process's life, named in the tree.  Every broker takes
        it, waiting out a probe's exclusive one; a lock that cannot be taken fails the start."""
        if self._records is None:
            return
        lock = self.state.root / "broker.lock"
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        fcntl.flock(fd, fcntl.LOCK_SH)
        self._served_fd = fd  # kept open: closing it would drop the lock
        where = os.open(self._records.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            data = f"{lock.resolve()}\n".encode()
            tmp = write_temp(SERVED_MARK, data, dir_fd=where)
            os.replace(tmp, SERVED_MARK, src_dir_fd=where, dst_dir_fd=where)
        finally:
            os.close(where)

    # ---------------------------------------------------------------- the one door
    def records_relay(self, op: str, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        """The relay operation ``op`` for the person ``approver``; refusals and changes are
        audited."""
        work: dict[str, Callable] = {
            "records-pending": self._records_pending,
            "records-decide": self._records_decide,
            "hold-place": self._hold_place,
            "hold-release": self._hold_release,
            "recall-raise": self._recall_raise,
            "recall-resolve": self._recall_resolve,
        }
        said = {
            k: printable(fields[k])
            for k in ("name", "decision", "target", "sha256")
            if isinstance(fields.get(k), str) and len(fields[k]) <= 300
        }
        try:
            if _not_utf8((op, approver, fields)):
                raise _invalid("every text is valid UTF-8")
            if op not in work or not set(fields) <= RECORDS_RELAY_OPS[op]:
                raise _invalid(f"{op} takes {sorted(RECORDS_RELAY_OPS.get(op, ()))}")
            if self._records is None:
                raise Denied("this broker keeps no records", reason="records-off")
            self._judge_person(approver)
            with self._records.lock:
                result = work[op](approver, fields)
        except Denied as exc:
            self._audit(printable(approver), "", op, "denied", reason=exc.reason, args=said)
            raise
        except BrokerError as exc:
            reason = getattr(exc, "reason", "request-invalid")
            self._audit(printable(approver), "", printable(op), "invalid", reason=reason, args=said)
            raise
        except (StateUnavailable, OSError) as exc:
            reason = "records-write-failed"
            if isinstance(exc, StateUnavailable):
                reason = "records-state-unavailable"
            self._audit(approver, "", op, "invalid", reason=reason, args=said)
            log.error("records: %s by %s failed: %s", op, approver, exc)
            raise _reasoned(f"{op}: {reason}; see the broker's log", reason) from None
        except Exception:  # whatever it is, it leaves a record before it goes up
            self._audit(approver, "", op, "error", reason="internal-error", args=said)
            raise
        if op != "records-pending":
            said |= {"name": result["name"]} if "name" in result else {}
            self._audit(approver, "", op, "ok", args=said)
        return result

    def _judge_person(self, approver: str, authors: tuple[str, ...] = ()) -> None:
        """Refuse an agent; with ``authors``, judge ``approver`` as for an action's approval: on
        the manifest's list, and none of them."""
        issuer, _, subject = str(approver).partition(":")
        who, view = {"issuer": issuer, "subject": subject}, self._view()
        agents = {_profile_name(g["profile"]) for g in view.get("grants", [])}
        if approver_kind(view, who) == "agent" or normalize_identity(subject) in agents:
            raise Denied("no agent decides a record", reason="records-agent-decider")
        for author in authors:
            if reason := approver_refusal(view, {"actor": author}, who):
                raise Denied(f"{approver!r} may not decide this record", reason=reason)

    def _settled(self) -> None:
        """Read the tree again after a move."""
        self._records.changed()
        with contextlib.suppress(StateUnavailable):
            self._records.fold(now=self._now())

    # ---------------------------------------------------------------- reading
    def _records_pending(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        ceiling, whole = _ceiling(fields), fields.get("name") is not None
        inbox_dir = self._records.path / AGENT_LANE
        if whole:
            names = [_note_name(fields)]
            if not os.path.lexists(inbox_dir / names[0]):
                raise _reasoned(f"there is no {names[0]} in the inbox", "record-not-found")
        else:
            names = sorted(p.name for p in inbox_dir.glob("*.md") if not p.name.startswith("."))
        from homelabnext.records.decider import Decider

        with Decider(self._records.path, decided_by=approver) as d:
            notes = [self._shown(d, AGENT_LANE, n, ceiling, whole) for n in names]
            for entry, name in zip(notes, names, strict=True):
                if entry.get("type") == "completion-request":
                    named = d.read(AGENT_LANE, name).frontmatter.get("related", [])
                    entry["related"] = [self._related(d, str(r), ceiling, whole) for r in named]
        return {"notes": notes}

    def _related(self, d: Decider, entry: str, ceiling, whole: bool) -> dict[str, Any]:
        name = entry.rsplit("/", 1)[-1]
        lane = APPROVED if os.path.lexists(self._records.path / APPROVED / name) else COMPLETED
        shown = self._shown(d, lane, name, ceiling, False)
        if shown.get("hidden"):
            return shown  # its path is its name, and its name is its title
        return {"related": entry, **self._shown(d, lane, name, ceiling, whole)}

    def _shown(self, d: Decider, lane: str, name: str, ceiling, whole: bool) -> dict[str, Any]:
        """One note as ``ceiling`` may see it; its text only when asked for by name."""
        try:
            note = d.read(lane, name)
        except (NoteError, OSError) as exc:
            missing = isinstance(exc, FileNotFoundError)
            problem = {"problem": "there is no such note" if missing else "unreadable"}
            # its label cannot be read either, so it is red
            if tlp.allows(ceiling, tlp.read(None).value):
                return {"name": name, **problem}
            return {**({"name": name} if whole else {}), **problem, "hidden": True}
        front = note.frontmatter
        label = tlp.read(front.get("tlp"))
        out = {
            "type": note.type,
            "requester": str(front.get("requesting_agent", "")),
            "sha256": "sha256:" + hashlib.sha256(d.data(note)).hexdigest(),
            "tlp": label.value,
        }
        if not tlp.allows(ceiling, label.value):
            out["date"] = str(front.get("created", ""))[:10]
            # a name asked for is the viewer's own words; no other name is given
            return {**({"name": name} if whole else {}), **out, "hidden": True}
        out = {"name": name, **out}
        out["title"] = str(front.get("title", ""))
        if whole:
            shown = {k: v for k, v in front.items() if k != "title"}
            if "related" in shown:  # an item above the ceiling is not named here either
                shown["related"] = [
                    r
                    for r in shown["related"]
                    if "related" in self._related(d, str(r), ceiling, False)
                ]
            out["frontmatter"] = shown
            out["body"] = note.body
        return out

    # ---------------------------------------------------------------- deciding
    def _records_decide(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        ceiling, name = _ceiling(fields), _note_name(fields)
        decision, seen = fields.get("decision"), fields.get("sha256")
        if decision not in ("approve", "deny", "complete"):
            raise _invalid("decision is approve, deny or complete")
        if not (isinstance(seen, str) and _DIGEST.fullmatch(seen)):
            raise _invalid("sha256 is the digest that was shown")
        reason = _text(fields, "note", optional=True)
        if decision == "approve" and reason:
            raise _invalid("a note goes with deny and complete")
        from homelabnext.records.decider import Decider

        sidecar = {"channel": "relay", "via": TRANSPORT_PEER.get() or "in-process"}
        with Decider(
            self._records.path, decided_by=approver, clock=self._now, sidecar=sidecar
        ) as d:
            note = self._loaded(d, name)
            kind = note.type
            authors = [str(note.frontmatter.get("requesting_agent", ""))]
            labels = [note.frontmatter.get("tlp")]
            if decision == "complete" and kind == "completion-request":
                for item in self._items(d, note):
                    authors.append(str(item.frontmatter.get("requesting_agent", "")))
                    labels.append(item.frontmatter.get("tlp"))
            self._judge_person(approver, tuple(authors))
            if not all(tlp.allows(ceiling, label) for label in labels):
                raise Denied(f"{name} is above your TLP ceiling", reason="records-ceiling")
            if seen != "sha256:" + hashlib.sha256(d.data(note)).hexdigest():
                raise _reasoned(f"{name} is not what was shown", "records-digest-mismatch")
            record = self._records.fold([name], now=self._now()).records.get(name)
            if kind not in state.DECISION_TYPES or record is None or record.state != "pending":
                raise _reasoned(f"{name} is not waiting for a decision", "records-not-decidable")
            if decision != "deny":
                if kind in DECIDED_ELSEWHERE:
                    raise _reasoned(
                        f"a {kind} is applied by its own decider", "records-decided-elsewhere"
                    )
                if (decision == "complete") != (kind == "completion-request"):
                    raise _reasoned(f"{name} is a {kind}", "records-not-decidable")
            try:
                if decision == "approve":
                    moved = [d.approve(name)]
                elif decision == "deny":
                    moved = [d.deny(name, reason)]
                else:
                    moved = d.complete(name, reason)
            except FileNotFoundError as exc:
                raise _reasoned(str(exc), "records-state-conflict") from None
            except PermissionError as exc:  # a link where a note should be
                raise _invalid(str(exc), "records-note-invalid") from None
            except FileExistsError as exc:
                raise _reasoned(str(exc), "records-state-conflict") from None
            except NoteError as exc:
                why = f"{name}: {_what_is_wrong(exc)}"
                raise _invalid(why, "records-note-invalid") from None
            finally:
                self._settled()
        root = self._records.path
        return {
            "name": name,
            "decision": decision,
            "moved": [p.relative_to(root).as_posix() for p in moved],
        }

    def _loaded(self, d: Decider, name: str) -> Note:
        try:
            return d.read(AGENT_LANE, name)
        except FileNotFoundError:
            if any(os.path.lexists(self._records.path / lane / name) for lane in DECIDED_LANES):
                raise _reasoned(f"{name} is decided already", "records-state-conflict") from None
            raise _reasoned(f"there is no {name} in the inbox", "record-not-found") from None
        except NoteError as exc:
            why = f"{name} cannot be read: {_what_is_wrong(exc)}"
            raise _invalid(why, "records-note-invalid") from None
        except PermissionError:
            why = f"{name} cannot be read: it is not a plain file"
            raise _invalid(why, "records-note-invalid") from None

    def _items(self, d: Decider, request: Note) -> list[Note]:
        """The related notes of a completion request, from approved/ or, when an earlier try was
        cut off, completed/.  A missing one refuses the whole completion."""
        out = []
        # an item is named by its place in the list: its file name may be above the ceiling
        for n, entry in enumerate(request.frontmatter.get("related", []), 1):
            name = str(entry).rsplit("/", 1)[-1]
            for lane in (APPROVED, COMPLETED):
                try:
                    out.append(d.read(lane, name))
                    break
                except FileNotFoundError:
                    continue
                except (NoteError, OSError):
                    why = f"related item {n} cannot be read"
                    raise _invalid(why, "records-note-invalid") from None
            else:
                raise _reasoned(f"related item {n} is not approved", "records-related-missing")
        return out

    # ---------------------------------------------------------------- holds and recalls
    def _hold_place(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        self._judge_person(approver, ("",))
        target = _text(fields, "target")
        until = _text(fields, "until", optional=True)
        real = self._records.held_thing(target)
        if real is None:
            # a stop the manifest does not declare is still one a hold does not stop
            if why := exemption({"action": target.casefold()}):
                raise _reasoned(f"a hold would not stop {target}: {why}", "records-hold-exempt")
            raise _invalid(
                f"there is no record, request or action called {target!r}", "hold-target-unknown"
            )
        if spent := self._records.spent_hold(real, until, now=self._now()):
            raise _reasoned(spent[1], spent[0])
        front = {
            "type": "hold",
            "title": _text(fields, "title"),
            "target": real,
            "reason": _text(fields, "reason"),
        }
        if until:
            front["until"] = until
        return self._person_note("holds", approver, front, "")

    def _recall_raise(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        self._judge_person(approver, ("",))
        parts, drill = fields.get("parts"), fields.get("drill")
        if not (isinstance(parts, Mapping) and parts and isinstance(drill, bool)):
            raise _invalid("parts is each role's part in words, drill is true or false")
        if not all(
            isinstance(k, str) and isinstance(v, str) and 0 < len(v) <= _MAX_TEXT
            for k, v in parts.items()
        ):
            raise _invalid(f"each part is text of at most {_MAX_TEXT} characters")
        front = {
            "type": "recall",
            "title": _text(fields, "title"),
            "parts": dict(parts),
            "drill": drill,
        }
        if exercise := _text(fields, "exercise_id", optional=True):
            front["exercise_id"] = exercise
        body = _text(fields, "body", optional=True) or ""
        return self._person_note("incidents", approver, front, body)

    def _person_note(
        self, d: str, approver: str, front: dict[str, Any], body: str
    ) -> dict[str, Any]:
        """File a person's note in ``d`` once the fold takes it as it is meant."""
        now = self._now()
        front |= {
            "requesting_agent": RELAY_PROFILE,
            "created": _stamp(now),
            "placed_by": f"human:{approver}",
        }
        try:
            validate_note(front)
            slug = slugify(front["title"], max_len=_lanes.MAX_CALLER_SLUG)
            name = build_filename(front, f"{slug}-{secrets.token_hex(4)}")
            wrong = state.note_problems(front)
        except NoteError as exc:
            raise _invalid(f"note: {exc}", "records-note-invalid") from None
        data = render_note(front, body).encode("utf-8")
        if wrong or len(data) > _lanes.MAX_FRONT_BYTES:
            why = wrong[0] if wrong else "it is too large"
            raise _invalid(f"note: {why}", "records-note-invalid")
        records = self._records
        before = records.fold([name], now=now)
        after = records.with_extra([name], now, state.Source(d, name, data.decode("utf-8")))
        record = after.records[name]
        new = [p for p in after.problems if p not in before.problems]
        new += [b for b in after.blockers if b not in before.blockers]
        if new or record.problems or record.state == "unreadable":
            why = "; ".join(new or record.problems) or "it cannot be read"
            raise _invalid(f"note: {why}", "records-note-invalid")
        where = self._open_record_dir(d)
        try:
            inbox.write_inbox(where, name, data)
        finally:
            os.close(where)
        records.wrote(d, name)
        return {"name": name}

    def _open_record_dir(self, *parts: str) -> int:
        """A directory of the records tree, made when missing, following no symlink."""
        fd = os.open(self._records.path, os.O_RDONLY | os.O_DIRECTORY)
        for part in parts:
            try:
                below = _lanes._open_dir(fd, part, 0o700)
            finally:
                os.close(fd)
            fd = below
        return fd

    def _hold_release(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        return self._person_event(approver, fields, "holds", "hold", "released", "open")

    def _recall_resolve(self, approver: str, fields: Mapping[str, Any]) -> dict[str, Any]:
        return self._person_event(approver, fields, "incidents", "recall", "resolved", "active")

    def _person_event(
        self,
        approver: str,
        fields: Mapping[str, Any],
        d: str,
        kind: str,
        event: str,
        start: str,
    ) -> dict[str, Any]:
        self._judge_person(approver, ("",))
        name = _note_name(fields)
        said = _text(fields, "note", optional=True)
        records, now = self._records, self._now()
        before = records.fold([name], now=now)
        record = before.records.get(name)
        if record is None or record.type != kind or d not in record.dirs:
            raise _reasoned(f"there is no {kind} {name}", "record-not-found")
        if record.state != start:
            raise _reasoned(f"{name} is {record.state}", "records-state-conflict")
        data = {"event": event, "by": f"human:{approver}", "at": _stamp(now), "channel": "relay"}
        if said:
            data["note"] = said
        if problems := state.event_problems(data):
            raise _invalid(f"event: {problems[0]}", "record-event-invalid")
        file, folder, text = records.event_file(d, name, data)
        after = records.with_extra([name], now, state.EventSource(d, name, file, text, "", folder))
        if after.records[name].applied != record.applied + 1:
            raise _reasoned(f"{name}: it would not take effect", "records-state-conflict")
        where = self._open_record_dir(d, folder)
        try:
            inbox.write_inbox(where, file, text.encode("utf-8"))
        finally:
            os.close(where)
        records.wrote(d, name)
        return {"name": name, "event": event}
