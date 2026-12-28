# SPDX-License-Identifier: Apache-2.0
"""The events of an exported records tree (ADR-0044 decision 1, ADR-0040 decision 6).

A note's state is folded from its event files, so a copy that lost, doubled or reordered one
says something else.  An export carries :data:`INDEX` beside the tree: one line per event, in the
order the fold applies them, with its digest.  :func:`check_events` refuses a tree whose events
are not exactly those, in that order."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import state

__all__ = ["INDEX", "check_events", "event_index"]

#: the index of an export, at its root; it is no part of a records tree
INDEX = "events.index.jsonl"


def event_index(root: str | os.PathLike[str]) -> bytes:
    """The index of the event files under ``root``.  ``ValueError`` on a file that is no event:
    an export leaves nothing out."""
    root, rows = Path(root), []
    for d in state.NOTE_DIRS:
        for folder in sorted((root / d).glob("*.events")):
            record = folder.name.removesuffix(".events").removesuffix(".md") + ".md"
            for path in sorted(folder.iterdir()):
                data = path.read_bytes()
                where = path.relative_to(root).as_posix()
                event = state._read_event(
                    state.EventSource(d, record, path.name, data.decode("utf-8", "replace"))
                )
                if isinstance(event, str):
                    raise ValueError(f"{where}: {event}")
                line = {
                    "record": record,
                    "path": where,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                rows.append(((record, event.at, event.seq, path.name), line))
    rows.sort(key=lambda row: row[0])
    return "".join(json.dumps(line, sort_keys=True) + "\n" for _, line in rows).encode("utf-8")


def check_events(root: str | os.PathLike[str]) -> None:
    """``ValueError`` when the events of the exported tree ``root`` are not those its
    :data:`INDEX` lists, each once and in its order.  A tree without events needs no index."""
    path = Path(root) / INDEX
    want = path.read_bytes().splitlines() if path.is_file() else []
    have = event_index(root).splitlines()
    for line in have:
        if line not in want:
            raise ValueError(f"an event the index does not list: {json.loads(line)['path']}")
    for line in want:
        if line not in have:
            raise ValueError(f"an event is missing: {json.loads(line)['path']}")
    if len(want) != len(set(want)):
        raise ValueError("the index lists an event twice")
    same = [(json.loads(x)["record"], json.loads(x)["sha256"]) for x in have]
    if len(same) != len(set(same)):
        raise ValueError("a record holds one event twice")
    if want != have:
        raise ValueError("the index lists the events out of order")
