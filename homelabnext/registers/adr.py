# SPDX-License-Identifier: Apache-2.0
"""``hnx registers adr DIR``: the design decisions as data, ``adr.json`` of the status hub.

A decision's page says whether it was accepted.  Whether it was *built* is a second question, and
the page answers it only where somebody wrote it down in the front matter::

    build: none | partly | built | not_needed
    build_done: 1        # with a "Status of the build" table: the rows that are built
    build_total: 11      # ... and all of its rows

``build`` is ``null`` for every other page: it is never read out of the text, so an accepted
decision that nobody looked at cannot pass for a built one.  Where a page has the table, the two
numbers must agree with it (a row counts as built when its state starts with "Built" and not with
"Built, with gaps"), so a table that is updated without its numbers fails the check.  A row whose
state starts with "Dropped" is not one of the rows: it is neither built nor part of the total, and
a table in which every row is dropped is a problem, not a built decision.  What does
not fit is a problem **and** leaves ``build`` null.

``--pull N=DIR`` adds the decisions an open pull request brings in: the pages in ``DIR`` whose
file names main does not have.  They carry ``pull_request: N``, whatever their status line says.
Nobody has reviewed them: a page that cannot be read is left out and named, a symbolic link is
never followed, and nothing in them can keep main's list from being written.
"""

from __future__ import annotations

import datetime as dt
import re
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from homelabnext.context.levels import check_summary, clean, cut, front_matter, parse, visible

from . import RegisterError

__all__ = ["BUILD", "SCHEMA", "adr_index", "read_adr"]

SCHEMA = "homelabnext.adr_index/1"
BUILD = ("none", "partly", "built", "not_needed")
STATUS = ("proposed", "accepted", "superseded", "rejected")
#: the longest status line that is passed on (it often says in words what is built)
MAX_STATUS_CHARS = 400
#: a longer page is refused, and a longer header line is not read to its end
MAX_PAGE_BYTES = 1 << 20
MAX_LINE_CHARS = 4 * MAX_STATUS_CHARS
MAX_ROWS = 999

_FILE = re.compile(r"(?!0000)[0-9]{4}-[a-z0-9][a-z0-9-]*\.md")
_TITLE = re.compile(r"ADR-([0-9]{4}): (\S.*)")
_ITEM = re.compile(r"- \*\*([^*:]+):\*\*(.*)")
_ADR = re.compile(r"\bADR-(?!0000)([0-9]{4})\b")
_DATE = re.compile(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b")
_TABLE = re.compile(r"#{2,4} Status of the build\b(.*)")


def _header(body: str) -> list[tuple[str, str]]:
    """The ``- **Key:** text`` items before the first ``##``, continuation lines joined."""
    items: list[tuple[str, str]] = []
    for line in body.split("\n## ", 1)[0].splitlines():
        if m := _ITEM.match(line):
            items.append((m[1].strip(), m[2].strip()))
        elif line.startswith("  ") and items:
            key, text = items[-1]
            if len(text) < MAX_LINE_CHARS:
                items[-1] = (key, f"{text} {line.strip()}")
    return [(k, v[:MAX_LINE_CHARS]) for k, v in items]


def _date(text: str) -> str | None:
    """The first day of the calendar in ``text``."""
    for m in _DATE.finditer(text):
        try:
            return dt.date.fromisoformat(m[0]).isoformat()
        except ValueError:
            continue
    return None


def _table(body: str) -> tuple[int, int, str | None] | str | None:
    """``(rows built, rows, the date in its heading)`` of the "Status of the build" table, without
    its dropped rows; what is wrong with the table; or ``None`` for a page without one."""
    lines = body.splitlines()
    at = next((i for i, line in enumerate(lines) if _TABLE.match(line)), None)
    if at is None:
        return None
    rows: list[list[str]] = []
    for line in lines[at + 1 :]:
        if line.startswith("|"):
            rows.append([c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))])
        elif rows or line.startswith("#"):
            break
    if len(rows) < 3 or "State" not in rows[0]:
        return '"Status of the build" has no table with a column "State"'
    col = rows[0].index("State")
    states = [r for r in rows[2:] if not (len(r) > col and re.match(r"Dropped\b", r[col]))]
    if not states:
        return 'every row of the "Status of the build" table is dropped'
    done = sum(
        1
        for r in states
        if len(r) > col
        and re.match(r"Built\b(?!,? with| in part)", r[col])
        and "not built" not in r[col].lower()
    )
    return done, len(states), _date(lines[at])


def _build(front: dict[str, Any], body: str) -> tuple[dict[str, Any], str | None]:
    """``(the four fields, what is wrong)``: all four are null when something is wrong."""
    build, done, total = (front.get(k) for k in ("build", "build_done", "build_total"))
    table, wrong = _table(body), None
    counted = done is not None or total is not None
    if build is not None and build not in BUILD:
        wrong = f"build is not one of {', '.join(BUILD)}"
    elif counted and not all(type(n) is int and 0 <= n <= MAX_ROWS for n in (done, total)):
        wrong = f"build_done and build_total are two whole numbers up to {MAX_ROWS}, or neither"
    elif counted and (build is None or total == 0 or done > total):
        wrong = "build_done needs a build, and is at most build_total"
    elif isinstance(table, str):
        wrong = table
    elif table is not None and (done, total) != table[:2]:
        wrong = (
            f"the table has {table[0]} of {table[1]} rows built, build_done and build_total say "
        )
        wrong += f"{done} of {total}" if counted else "nothing"
    elif counted and ((build == "built") != (done == total) or (build == "none" and done)):
        wrong = f"build is {build!r} with {done} of {total}"
    if wrong:
        build = done = total = None
    as_of = table[2] if table and build else None
    fields = {"build": build, "build_done": done, "build_total": total, "build_as_of": as_of}
    return fields, wrong


def _text(path: Path) -> str:
    """The page, a regular file of a sane size: ``OSError`` or ``ValueError`` for anything else."""
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("not a regular file")
    if info.st_size > MAX_PAGE_BYTES:
        raise ValueError(f"larger than {MAX_PAGE_BYTES} bytes")
    return path.read_text(encoding="utf-8")


def read_adr(path: str | Path) -> tuple[dict[str, Any], list[str]]:
    """``(the entry, what is wrong with the page)``."""
    path = Path(path)
    text = _text(path)
    front, offset = front_matter(text)
    body, problems = text[offset:], []
    if front is None and text.startswith("---"):
        problems.append("its front matter does not read")
    number = int(path.name[:4])
    first = next((h.title for h in parse(text).headings if h.level == 1), "")
    title = _TITLE.fullmatch(first)
    if title is None or int(title[1]) != number:
        problems.append(f"its first heading is not 'ADR-{number:04d}: <title>'")
    items = _header(body)
    status = next((v for k, v in items if k == "Status"), "")
    word = re.match(r"[a-z]*", status)[0]
    if word not in STATUS:
        problems.append(f"its status is not one of {', '.join(STATUS)}")
    date = _date(status) or _date(next((v for k, v in items if k == "Date"), ""))
    if date is None:
        problems.append("neither its status nor its date line holds a date")
    front = front or {}
    summary = front.get("summary")
    if check_summary(summary) is not None:  # the lint of `summaries` says why
        summary = None
    build, wrong = _build(front, body)
    if wrong:
        problems.append(wrong)
    related = {
        int(n)
        for k, v in items
        if k in ("Related", "Amends", "Depends-on")
        for n in _ADR.findall(v)
    }
    entry = {
        "number": number,
        "file": path.name,
        "title": cut((visible(title[2]) if title else clean(first)) or path.stem, 200),
        "summary": summary,
        "status": word if word in STATUS else None,
        "status_text": cut(visible(status), MAX_STATUS_CHARS) or None,
        "date": date,
        **build,
        "related": sorted(related - {number}),
        "pull_request": None,
    }
    return entry, [f"{path.name}: {p}" for p in problems]


def _pages(directory: str | Path) -> list[Path]:
    root = Path(directory)
    try:
        return sorted(p for p in root.iterdir() if _FILE.fullmatch(p.name))
    except OSError as ex:
        raise RegisterError("adr", [f"{directory}: {ex.strerror}"]) from None


def _why(ex: Exception) -> str:
    """The reason without a value or a path of the page."""
    if isinstance(ex, UnicodeDecodeError):
        return "not UTF-8"
    return (ex.strerror or type(ex).__name__) if isinstance(ex, OSError) else str(ex)


def adr_index(
    directory: str | Path, pulls: Iterable[tuple[int, str | Path]] = ()
) -> tuple[dict[str, Any], list[str]]:
    """``(the document, the problems)``.  A page of main that cannot be read is fatal; a problem
    of a pull request's page is named with the pull request, and never fatal."""
    pages = _pages(directory)
    if not pages:  # an empty list would read as "no decision is open"
        raise RegisterError("adr", [f"{directory}: no NNNN-title.md in it"])
    entries, problems = [], []
    for page in pages:
        try:
            entry, wrong = read_adr(page)
        except (OSError, ValueError) as ex:
            raise RegisterError("adr", [f"{page.name}: {_why(ex)}"]) from None
        entries.append(entry)
        problems += wrong
    numbers = [e["number"] for e in entries]
    problems += [f"ADR-{n:04d}: two pages have this number" for n in sorted(
        {n for n in numbers if numbers.count(n) > 1})]  # fmt: skip
    known = {p.name for p in pages}
    for pull, brought in pulls:
        for page in _pages(brought):
            if page.name in known:
                continue
            try:
                entry, wrong = read_adr(page)
            except (OSError, ValueError) as ex:
                wrong = [f"{page.name}: left out: {_why(ex)}"]
            else:
                entries.append({**entry, "pull_request": pull})
            problems += [f"pull request {pull}: {w}" for w in wrong]
    entries.sort(key=lambda e: (e["number"], e["pull_request"] or 0, e["file"]))
    return {"schema": SCHEMA, "decisions": entries}, problems
