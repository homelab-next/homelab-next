# SPDX-License-Identifier: Apache-2.0
"""The page "Files handed in": one line for each finished submission of a malware sandbox
(docs/status.md, "Files handed in page").

Read only.  The input is one file (``schemas/status/file_results``) made from the triage log of
the AssemblyLine module (modules/assemblyline/README.md), delivered into a folder of this host.
**All of it is untrusted**: a machine that runs malware wrote it.  Each line is checked field by
field against its exact form; a line that fails is dropped and counted, and no value of it is
shown.  The verdict word is computed here from the score (:data:`LIMITS`), never read.  A bad
verdict is a fact about a file, not a fault of the lab: the page has no alarm look for it.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Mapping
from typing import Any

from .. import paths
from . import delivered
from . import hud_words as W
from .hud_words import esc
from .model import iso

__all__ = ["FILE", "LIMITS", "ROUTES", "FileResultsSite", "verdict_of"]

ROUTE = "/file-results"
ROUTES = (ROUTE,)
FILE = "file-results.json"
TITLE = "Files handed in"
MAX_BYTES = 1024 * 1024
MAX_SHOWN = 50
#: a file delivered or written longer ago than this is old
STALE_AFTER_S = 3600.0
#: two clocks may differ by this much; a file written later than that cannot be right
SKEW_S = 300.0
#: (from this score on, the word), highest first; below the last one the file is "safe".  The
#: defaults of the module's ``assemblyline_verdict_*``
LIMITS = ((1000, "malicious"), (500, "highly suspicious"), (100, "suspicious"), (0, "informative"))
_LOOK = {"malicious": "warn", "highly suspicious": "warn", "suspicious": "warn"}

HEAD = (
    f'<h2>{TITLE}</h2><p class="muted">Files given to the malware sandbox, as its log records '
    "them. A verdict is about the file, not about the lab. A short job may never be seen as "
    "running. Read only.</p>"
)


def verdict_of(score: int) -> str:
    return next((word for limit, word in LIMITS if score >= limit), "safe")


@functools.cache
def _validators():
    """(the file without its lines' form, one line)."""
    import jsonschema

    schema = json.loads(paths.schema_file("status", "file_results.schema.json").read_text("utf-8"))
    line = {"$defs": schema["$defs"], "$ref": "#/$defs/line"}
    outer = json.loads(json.dumps(schema))
    outer["properties"]["lines"]["items"] = True
    return jsonschema.Draft202012Validator(outer), jsonschema.Draft202012Validator(line)


def _checked(line: Any, now: float) -> dict[str, Any] | None:
    """The line with its times as numbers, or None when any field is not of its exact form or a
    time is still to come (such a line would stand above every real one)."""
    if next(_validators()[1].iter_errors(line), None) is not None:
        return None
    # JSON Schema takes 5.0 for an integer; the log writes whole numbers
    if type(line["score"]) is not int:
        return None
    submitted = W._ts(line["submitted_utc"])
    done = line["completed_utc"]
    completed = None if done is None else W._ts(done)
    if submitted is None or (done is not None and completed is None):
        return None
    if max(submitted, completed or submitted) > now + SKEW_S:
        return None
    return {**line, "submitted": submitted, "completed": completed}


def _sorted_lines(lines: list[Any], now: float) -> tuple[list[dict[str, Any]], int]:
    """(one line per submission, newest first; the number of lines dropped).  A submission that
    has finished is not also shown as running."""
    good = [c for line in lines if (c := _checked(line, now)) is not None]
    by_sid: dict[str, dict[str, Any]] = {}
    for line in sorted(good, key=lambda c: (not c["running"], c["completed"] or c["submitted"])):
        by_sid[line["sid"]] = line
    newest = sorted(
        by_sid.values(),
        key=lambda c: (c["completed"] or c["submitted"], c["sid"]),
        reverse=True,
    )
    return newest, len(lines) - len(good)


def _took(seconds: float) -> str:
    if seconds < 0:
        return ""
    if seconds < 90:
        return f", took {int(seconds)}s"
    return f", took {W.age_text(seconds)}"


def _card(line: Mapping[str, Any], now: float) -> str:
    ids = (
        f"file <code>{esc(line['sha12'])}</code> \u00b7 submission <code>{esc(line['sid'])}</code>"
        f" \u00b7 handed in by {esc(line['account'])}"
    )
    if line["running"]:
        word, look, rest = "running", "unknown", "no finish recorded"
        when = f"handed in {W.stamp_text(now, line['submitted_utc'])}"
    else:
        word = verdict_of(line["score"])
        look = _LOOK.get(word, "unknown")
        rest = f"score {line['score']}"
        when = f"finished {W.stamp_text(now, line['completed_utc'])}"
        when += _took(line["completed"] - line["submitted"])
    return (
        f'<div class="hcard {look}"><span class="k"><span class="s {look}">{word}</span>'
        f'<span>{rest}</span></span><p>{esc(when)}</p><p class="meta">{ids}</p></div>'
    )


class FileResultsSite(delivered.DeliveredSite):
    """``/file-results`` over the folder the file is delivered into."""

    ROUTE, TITLE, HEAD = ROUTE, TITLE, HEAD
    CANNOT = "This page cannot say what was handed in."

    def _made(self) -> str:
        now = self.clock()
        doc, mtime = delivered.read_json(self.root, FILE, MAX_BYTES)
        if next(_validators()[0].iter_errors(doc), None) is not None:
            raise delivered.Unusable("form")
        written = W._ts(doc["written_at"])
        if written is None:
            raise delivered.Unusable("form")
        if written > now + SKEW_S:
            raise delivered.Unusable("future")
        lines, dropped = _sorted_lines(doc["lines"], now)
        at = W.stamp_text(now, iso(mtime))
        out = [
            HEAD,
            f'<p class="muted">The file was last delivered {esc(at)}, written '
            f"{esc(W.stamp_text(now, doc['written_at']))}.</p>",
        ]
        if now - min(written, mtime) > STALE_AFTER_S:
            out.append(
                '<div class="hcard stale"><b class="t">This is not the present</b><p>The file is '
                "old. Files handed in since are not below.</p></div>"
            )
        if dropped:
            n = "1 line was" if dropped == 1 else f"{dropped} lines were"
            out.append(
                f'<p><span class="s unknown">{n} dropped</span> because a field did not have its '
                "form or a time was still to come. Nothing of it is shown.</p>"
            )
        if not lines:
            out.append('<p class="calm">The file holds no submission that can be shown.</p>')
        out += [_card(line, now) for line in lines[:MAX_SHOWN]]
        if (more := len(lines) - MAX_SHOWN) > 0:
            out.append(f'<p class="muted">and {more} more, older.</p>')
        return "".join(out)
