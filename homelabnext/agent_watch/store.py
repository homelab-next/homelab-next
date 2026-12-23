# SPDX-License-Identifier: Apache-2.0
"""What a run writes: one document a day, and the JSON lines the SIEM agent reads.

The day's document is also the memory: a day that has a complete one is not judged again, and a
finding it holds is not told again.  The lines are appended before the document is written, so a
crash between the two repeats a line (with the same id) and never loses one.  Nothing here deletes.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from homelabnext._tempfile import replace_temp

__all__ = ["StoreError", "append", "days", "finding_line", "locked", "read", "since", "write"]

_NAME = re.compile(r"\d{4}-\d{2}-\d{2}\.json")
#: every field is a text under this prefix: a SIEM's own names (host, id, status) are never taken
PREFIX = "aw_"


class StoreError(Exception):
    """A day's document or the findings file cannot be used."""


@contextmanager
def locked(folder: Path) -> Iterator[None]:
    """One run at a time: a run by hand waits for the timer's."""
    folder.mkdir(parents=True, exist_ok=True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def days(folder: Path) -> list[str]:
    """The days that have a document, newest first."""
    try:
        return sorted((n[:10] for n in os.listdir(folder) if _NAME.fullmatch(n)), reverse=True)
    except FileNotFoundError:
        return []


def read(folder: Path, day: str) -> dict[str, Any]:
    path = folder / f"{day}.json"
    try:
        doc = json.loads(path.read_text("utf-8"))
        whole = doc["day"] == day and isinstance(doc["complete"], bool)
        whole = whole and all(isinstance(f["id"], str) for f in doc["findings"])
    except FileNotFoundError:
        raise StoreError(f"nothing was written for {day}") from None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise StoreError(f"{path} cannot be read ({type(exc).__name__})") from None
    if not whole:
        raise StoreError(f"{path} is not the document of {day}")
    return doc


def write(folder: Path, doc: Mapping[str, Any]) -> None:
    data = (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        replace_temp(f"{doc['day']}.json", data, dir_fd=fd, mode=0o640)
    finally:
        os.close(fd)


def since(folder: Path) -> dict[tuple[str, str], str]:
    """When each (caller, action) was first refused, over every document."""
    first: dict[tuple[str, str], str] = {}
    for day in days(folder):
        for found in read(folder, day)["findings"]:
            key = (found["caller"], found["action"])
            first[key] = min(found["since"], first.get(key, found["since"]))
    return first


def _line(**fields: object) -> str:
    texts = {PREFIX + k: v if isinstance(v, str) else str(v) for k, v in fields.items()}
    return json.dumps(texts, sort_keys=True, separators=(",", ":"))


def finding_line(day: str, found: Mapping[str, Any]) -> str:
    return _line(
        kind="finding",
        day=day,
        **{
            k: v
            for k, v in found.items()
            if k not in ("reasons", "allowed_now", "count_is_minimum")
        },
        reasons=" ".join(found["reasons"]),
        allowed_now="yes" if found["allowed_now"] else "no",
        count_is_minimum="yes" if found["count_is_minimum"] else "no",
    )


def _counted(counts: Mapping[str, int]) -> str:
    return " ".join(f"{name}={n}" for name, n in counts.items())


def summary_line(doc: Mapping[str, Any]) -> str:
    bad = doc["damaged"]
    text = (
        f"Agent watch for {doc['day']}: {doc['records']} audit records, {doc['refused']} refused, "
        f"{len(doc['findings'])} findings, {sum(doc['expected'].values())} refused on purpose"
    )
    if bad["count"]:
        text += f"; {bad['count']} damaged records could not be judged"
    if doc["status"] == "empty":
        text += "; the broker recorded nothing that day"
    return _line(
        kind="summary",
        day=doc["day"],
        status=doc["status"],
        records=doc["records"],
        refused=doc["refused"],
        findings=len(doc["findings"]),
        expected=_counted(doc["expected"]),
        other_refusals=_counted(doc["other_refusals"]),
        damaged=bad["count"],
        damaged_records="; ".join(f"{r['record']}: {r['why']}" for r in bad["records"][:5]),
        text=text,
    )


def unmeasured_line(day: str, why: str, first: str = "") -> str:
    """``day`` could not be judged; with ``first``, nor could any day from there on."""
    what = f"{first} to {day}" if first and first != day else day
    return _line(
        kind="summary",
        day=day,
        status="could-not-measure",
        text=f"Agent watch could not judge {what}: {why}",
    )


def append(path: Path, lines: Sequence[str]) -> None:
    """Add whole lines.  After a write that stopped in the middle of a line, a new line is begun."""
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o640)
    with os.fdopen(fd, "ab") as out:
        size = os.fstat(fd).st_size
        torn = size > 0 and os.pread(fd, 1, size - 1) != b"\n"
        out.write(("\n" * torn + "".join(line + "\n" for line in lines)).encode())
        out.flush()
        os.fsync(out.fileno())
