# SPDX-License-Identifier: Apache-2.0
"""The agent page's rows of memory passes (ADR-0050 decision 7): the newest
``homelabnext.agent.memory.consolidated`` event of each profile, as ``hnx agent run report
--passes-dir`` keeps them.  Numbers and names only, and labelled red: shown to a signed-in person.
What was not measured is said in words, never shown as 0."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext.agent.memory_report import EVENT_TYPE, ratio
from homelabnext.events.envelope import event_problems

from ..render import _e

#: the most bytes of one profile's file, and the most files read
MAX_FILE, MAX_FILES = 64 * 1024, 200
HEAD = (
    "Profile", "Last pass", "Report", "Changes", "Suggested", "Pending", "Expired",
    "Transcripts dropped", "Foreign rows", "Headroom", "Size ratio",
)  # fmt: skip
UNREADABLE = "not read"


def _read(path: Path) -> Mapping[str, Any] | None:
    try:
        if not path.is_file():
            return None
        with path.open("rb") as fh:
            data = fh.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            return None
        event = json.loads(data)
    except (OSError, ValueError, RecursionError):
        return None
    if event_problems(event) or event["type"] != EVENT_TYPE:
        return None
    return event


def size_words(size: Mapping[str, Any]) -> str:
    found, left = ratio(size), size["unmeasured"]
    if found is None:
        return "not measured" + (f" ({left} cited names could not be)" if left else "")
    said = f"{found:.2f}" if found >= 0.005 else "under 0.01"
    return said + (f" (partial: {left} cited names not measured)" if size["partial"] else "")


def cells(event: Mapping[str, Any]) -> tuple[str, ...]:
    """One profile's row, as text, in :data:`HEAD`'s order."""
    d = event["data"]
    refused = [k for k, n in d["refusals"].items() if n]
    changes = ", ".join(f"{k} {n}" for k, n in d["reasons"].items() if n)
    headroom = ", ".join(f"{k} {n}" for k, n in sorted(d["headroom"].items()))
    suggested = d.get("suggested")
    return (
        d["profile"],
        event["time"],
        "refused: " + ", ".join(refused) if refused else "applied",
        changes or "none",
        "not measured" if suggested is None else str(suggested),
        str(d["pending"]),
        str(d["expired"]),
        str(d["dropped_transcripts"]),
        str(d["foreign_rows"]),
        headroom or "not measured",
        size_words(d["size_ratio"]),
    )


def section(directory: str | Path) -> str:
    """The HTML under the agent page's table: a row per profile, or in words why there is none."""
    title = "<h3>Memory passes</h3>"
    try:
        files = sorted(Path(directory).glob("*.json"))
        if not Path(directory).is_dir():
            raise OSError
    except OSError:
        return f'{title}<p class="muted">The record of memory passes could not be read.</p>'
    if not files:
        return f'{title}<p class="muted">No memory pass yet.</p>'
    rows = []
    for path in files[:MAX_FILES]:
        event = _read(path)
        row = cells(event) if event else (path.stem, UNREADABLE, *[""] * (len(HEAD) - 2))
        rows.append("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in row) + "</tr>")
    head = "".join(f"<th>{_e(h)}</th>" for h in HEAD)
    return f"{title}<table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
