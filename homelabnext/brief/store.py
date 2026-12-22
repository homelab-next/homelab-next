# SPDX-License-Identifier: Apache-2.0
"""The folder of briefs: one file per UTC date, written whole, read bounded, never deleted."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext.schema_registry import validator

__all__ = ["MAX_BYTES", "MAX_READ_BYTES", "BriefError", "dates", "read", "validate", "write"]

NAME = re.compile(r"\d{4}-\d{2}-\d{2}\.json")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
MAX_BYTES = 1024 * 1024  # written
MAX_READ_BYTES = 2 * 1024 * 1024  # read
FILE_MODE = 0o640


class BriefError(Exception):
    """A brief is missing, unreadable or not one; the message holds no file content."""


def validate(doc: Any) -> list[str]:
    """Where the document breaks the schema (paths and rule names, never a value)."""
    errors = validator("status", "brief.schema.json").iter_errors(doc)
    return sorted(f"{e.json_path}: breaks '{e.validator}'" for e in errors)[:10]


def write(root: Path, doc: Mapping[str, Any], *, replace: bool = False) -> Path | None:
    """Write the document for its date; None when that date is already written and not
    ``replace``."""
    problems = validate(doc)
    if problems:
        raise BriefError("the brief does not fit its schema: " + "; ".join(problems))
    data = (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise BriefError(f"the brief is larger than {MAX_BYTES} bytes")
    path = root / f"{doc['date']}.json"
    root.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".brief-", dir=root)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), FILE_MODE)
            os.fsync(out.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path)  # atomic, and refuses a date that is already written
            except FileExistsError:
                return None
    finally:
        Path(tmp).unlink(missing_ok=True)  # the temporary name only
    handle = os.open(root, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)
    return path


def read(root: Path, date: str) -> dict[str, Any]:
    if not DATE.fullmatch(date):
        raise BriefError("not a date")
    path = root / f"{date}.json"
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_READ_BYTES + 1)
    except FileNotFoundError:
        raise BriefError(f"no brief was written for {date}") from None
    except OSError as exc:
        raise BriefError(f"{path.name} cannot be read: {exc.strerror or 'I/O'}") from None
    if len(data) > MAX_READ_BYTES:
        raise BriefError(f"{path.name} is larger than {MAX_READ_BYTES} bytes")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise BriefError(f"{path.name} is not valid JSON") from None
    if validate(doc) or doc.get("date") != date:
        raise BriefError(f"{path.name} is not a brief for {date} that this release can read")
    return doc


def dates(root: Path) -> list[str]:
    """The dates that have a file, newest first."""
    try:
        names = [p.name for p in root.iterdir()]
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise BriefError(f"the briefs folder cannot be read: {exc.strerror or 'I/O'}") from None
    return sorted((n[:10] for n in names if NAME.fullmatch(n)), reverse=True)
