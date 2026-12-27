# SPDX-License-Identifier: Apache-2.0
"""What the agent found that a person sent to an item: the part under "an agent is on it"
(docs/status.md, "Send an agent").

The hub reads one record, delivered into a folder of this host: the answers of one agent, or of
several, to the runs the hub asked for (``homelabnext.agent_answers/1``, written by
:mod:`homelabnext.orchestration.agent_answers`). It has no way to the agent's notes themselves. An
answer is shown for the run and the agent that the sender's ledger names and for no other. Why there
is none is said in the hub's own words, and never as if nothing had been found.

The title and the text are an agent's: words on a page, cut at the schema's length, with no link
made of them; whoever draws them escapes them. Nothing reads them to act.
"""

from __future__ import annotations

import functools
import json
import os
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import paths
from . import hud_words as W
from . import mdsafe
from .changes import OPEN_FLAGS
from .model import iso, parse_iso

__all__ = ["FILE", "Answers", "Found"]

FILE = "agent-answers.json"
MAX_BYTES = 4 * 1024 * 1024
#: a record read longer ago than this is old (it is written and fetched every few minutes)
STALE_AFTER_S = 1800.0
#: two clocks may differ by this much; a record read later than that cannot be right
SKEW_S = 300.0

CANNOT = "What it found cannot be shown"
NOT_YET = "Its answer is not here yet. It comes a few minutes after the agent has ended."
OWN_WORDS = "In the agent\u2019s own words. Advice, not a decision."
CUT = "The answer was longer; the rest is in the agent\u2019s own note."
#: the word of the record for a run -> what is said in place of an answer
WHY = {
    "working": NOT_YET,
    # it wrote nothing, or was refused or cancelled before it began
    "none": "No answer was written for this run. That does not mean nothing is wrong.",
    "unclear": "It wrote something while another run of it was at work too. Whose answer that is "
    "cannot be said, so it is not shown here.",
    "unreadable": "It wrote an answer that cannot be read here, so it is not shown.",
}
#: "unreadable" without a time: no note was seen, so it is not said that one was written
NO_FOLDER = f"{CANNOT}: what it wrote could not be read on its host."


@dataclass(frozen=True)
class Found:
    """What a page says of one run's answer.  ``title`` is empty when there is none to show."""

    said: str  # the hub's own words
    run_id: str
    title: str = ""
    text: str = ""
    written_at: str = ""


class _Bad(ValueError):
    """The record is there and cannot be believed."""


@functools.cache
def _validator():
    import jsonschema

    schema = json.loads(paths.schema_file("status", "agent_answers.schema.json").read_text("utf-8"))
    return jsonschema.Draft202012Validator(schema)


def _read(root: Path) -> Mapping[str, Any]:
    """The record, whole and checked, from a plain file (``OPEN_FLAGS``: never what a link points
    to).  ``FileNotFoundError``: there is none; any other exception: it cannot be believed."""
    with os.fdopen(os.open(root / FILE, OPEN_FLAGS), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise _Bad("not a plain file")
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise _Bad("too large")
    doc = json.loads(data.decode("utf-8"))
    try:
        validator = _validator()
    except FileNotFoundError as exc:  # the hub's own schema is missing, not the record
        raise _Bad("no schema to check it with") from exc
    if next(validator.iter_errors(doc), None) is not None:
        raise _Bad("not the record's schema")
    if len({a["run_id"] for a in doc["answers"]}) < len(doc["answers"]):
        raise _Bad("two answers for one run")
    return doc


class Answers:
    """Over the folder the record is delivered into."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)

    def of(
        self, run_id: str, *, agent: str, sent_at: float, working: bool, now: float
    ) -> Found | None:
        """What to say of the run ``run_id``.  None while the agent is at work and has not
        answered: the line above says so already."""

        def why(said: str) -> Found | None:
            return None if working else Found(said, run_id)

        try:
            doc = _read(self.root)
            read_at = parse_iso(doc["read_at"])
            if read_at > now + SKEW_S:
                raise _Bad("a time still to come")
        except FileNotFoundError:
            return why(f"{CANNOT}: no record of its answers has arrived at this hub.")
        except Exception as exc:  # whatever a record does to its reader, it is a record not read
            # its type only: the text of an error may quote the record
            print(f"hnx status serve: agent answers: {type(exc).__name__}", file=sys.stderr)
            return why(f"{CANNOT}: the record of its answers cannot be read.")
        one = doc.get("agent")  # a record of one agent; of several, each answer names its own
        if agent not in doc.get("agents", [one]):
            return why(f"{CANNOT}: this hub does not get the answers of {agent}.")
        rows = (a for a in doc["answers"] if a.get("agent", one) == agent)
        answer = next((a for a in rows if a["run_id"] == run_id), None)
        if answer is not None and answer["state"] == "here":
            words = {k: mdsafe.as_words(answer[k]) for k in ("title", "text")}
            said = f"{OWN_WORDS} {CUT}" if answer["cut"] else OWN_WORDS
            return Found(said, run_id, **words, written_at=answer["written_at"])
        final = answer is not None and answer["state"] != "working"
        if not final and now - read_at > STALE_AFTER_S:
            last = W.stamp_text(now, iso(read_at))
            return why(f"{CANNOT}: the record of its answers has not been renewed since {last}.")
        if answer is not None:
            if answer["state"] == "unreadable" and "written_at" not in answer:
                return why(NO_FOLDER)
            return why(WHY[answer["state"]])
        # sent after the runs were read (the two hosts' clocks may differ a little)
        if sent_at > read_at - SKEW_S:
            return why(NOT_YET)
        return why(f"{CANNOT}: the record of its answers does not name this run.")
