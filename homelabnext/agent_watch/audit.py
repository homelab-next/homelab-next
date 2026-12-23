# SPDX-License-Identifier: Apache-2.0
"""The broker's audit records by UTC day, read from its files.

The source is the broker's ``audit/`` folder (one JSON record per file, its name starting with the
UTC time), or a file with one JSON record per line or one JSON array (``hnx broker audit --json``).
A record that cannot be used is never skipped in silence: it is returned as :class:`Damaged` with
its file name or line number and the reason, never with its content.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from homelabnext import paths

__all__ = ["AuditError", "Damaged", "Trail"]

#: a record's file name: the broker's stamp (state.AUDIT_STAMP), then its process, number and suffix
_NAME = re.compile(r"(\d{4})(\d{2})(\d{2})T\d{12}Z-[A-Za-z0-9-]{1,80}\.json")
_PRINTABLE = re.compile(r"[A-Za-z0-9._-]{1,120}")
_REASON = re.compile(r"[a-z][a-z0-9-]{0,63}")
MAX_RECORD = 1024 * 1024


class AuditError(Exception):
    """The records cannot be read at all; the message holds no record content."""


@dataclass(frozen=True)
class Damaged:
    record: str
    why: str
    #: the record could not be opened: it may be whole, so its day is judged again
    unread: bool = False


class _TooLarge(ValueError):
    """A record over :data:`MAX_RECORD`."""


@cache
def _outcomes() -> frozenset[str]:
    schema = json.loads(paths.schema_file("broker", "audit.schema.json").read_text("utf-8"))
    return frozenset(schema["properties"]["outcome"]["enum"])


def when(value: Any) -> datetime | None:
    """A record's ``at`` as UTC, or None."""
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return None if at.utcoffset() is None else at.astimezone(UTC)
    except (AttributeError, OverflowError, TypeError, ValueError):
        return None


def problem(rec: Any) -> str | None:
    """Why ``rec`` cannot be judged, or None.  Only what the watch reads is checked."""
    if not isinstance(rec, dict):
        return "not a JSON object"
    if when(rec.get("at")) is None:
        return "no readable time"
    outcome = rec.get("outcome")
    if not isinstance(outcome, str) or outcome not in _outcomes():
        return "unknown outcome"
    if outcome != "denied":
        return None
    if not isinstance(rec.get("caller"), str) or not rec["caller"]:
        return "a refusal without a caller"
    if not isinstance(rec.get("action"), str):
        return "a refusal without an action"
    if not isinstance(rec.get("reason"), str) or not _REASON.fullmatch(rec["reason"]):
        return "a refusal without a reason"
    return None


def _read_file(path: Path) -> Any:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(MAX_RECORD + 1)
    if len(data) > MAX_RECORD:
        raise _TooLarge
    return json.loads(data)


class Trail:
    """The records of ``source``.  A folder is listed once; a day's files are read when asked for."""

    def __init__(self, source: Path) -> None:
        self._days: dict[str, list[tuple[str, Callable[[], Any]]]] = {}
        #: what cannot be put on a day
        self.undated: list[Damaged] = []
        try:
            if source.is_dir():
                self._list(source / "audit" if (source / "audit").is_dir() else source)
            else:
                self._load(source.read_text("utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            what = getattr(exc, "strerror", None) or type(exc).__name__
            raise AuditError(f"the broker's audit records cannot be read: {what}") from None

    def _list(self, folder: Path) -> None:
        for name in sorted(os.listdir(folder)):
            if name.startswith(".") or not name.endswith(".json"):
                continue  # the broker's own unfinished writes (homelabnext._tempfile)
            match = _NAME.fullmatch(name)
            if match is None:
                shown = name if _PRINTABLE.fullmatch(name) else "(a name that is not shown)"
                self.undated.append(Damaged(shown, "the file name holds no date"))
                continue
            self._add("-".join(match.groups()), name, lambda p=folder / name: _read_file(p))

    def _load(self, text: str) -> None:
        if text.lstrip().startswith("["):
            try:
                rows = list(enumerate(json.loads(text), 1))
            except (ValueError, RecursionError):
                raise AuditError("the audit file is not a whole JSON array") from None
            word = "record"
        else:
            rows = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
            word = "line"
        for number, row in rows:
            name = f"{word} {number}"
            try:
                rec = json.loads(row) if word == "line" else row
            except (ValueError, RecursionError):
                self.undated.append(Damaged(name, "not JSON"))
                continue
            at = when(rec.get("at")) if isinstance(rec, dict) else None
            if at is None:
                self.undated.append(Damaged(name, problem(rec) or "no readable time"))
            else:
                self._add(at.date().isoformat(), name, lambda r=rec: r)

    def _add(self, day: str, name: str, load: Callable[[], Any]) -> None:
        self._days.setdefault(day, []).append((name, load))

    @property
    def count(self) -> int:
        """How many days have records."""
        return len(self._days)

    def after(self, today: str) -> list[Damaged]:
        """The records whose date has not come: no run judges them before that day has ended."""
        why = "dated in the future"
        return [
            Damaged(name, why) for d in sorted(self._days) if d > today for name, _ in self._days[d]
        ]

    def day(self, day: str) -> tuple[list[dict[str, Any]], list[Damaged]]:
        """The usable records of the UTC date ``day``, oldest first, and the damaged ones."""
        good: list[dict[str, Any]] = []
        bad: list[Damaged] = []
        for name, load in self._days.get(day, ()):
            try:
                rec = load()
            except OSError as exc:
                bad.append(Damaged(name, f"cannot be read: {exc.strerror or 'I/O error'}", True))
                continue
            except (ValueError, RecursionError) as exc:
                bad.append(Damaged(name, "too large" if isinstance(exc, _TooLarge) else "not JSON"))
                continue
            why = problem(rec)
            if why:
                bad.append(Damaged(name, why))
            else:
                good.append(rec)
        return sorted(good, key=lambda r: when(r["at"])), bad
