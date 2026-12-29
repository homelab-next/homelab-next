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
#: the schema's words for a program the sandbox lacks, as the page says them, in this order
PROGRAMS = {
    "word": "Word",
    "excel": "Excel",
    "powerpoint": "PowerPoint",
    "onenote": "OneNote",
    "pdf-reader": "PDF reader",
    "other": "",
}

HEAD = (
    f'<h2>{TITLE}</h2><p class="muted">Files given to the malware sandbox, as its log records '
    "them. A verdict is about the file, not about the lab. A Word, Excel or PowerPoint file often "
    "scores up to about 500 here, even an empty one. A short job may never be seen as running. "
    "Read only.</p>"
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
    if (box := line.get("sandbox")) is not None:
        if any(type(v) is not int for k, v in box.items() if k != "missing"):
            return None
        if box["no_program"] + box.get("opened", 0) > box["not_run"]:
            return None
        if bool(box["missing"]) != bool(box["no_program"]):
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


def _lacks(missing: set[str]) -> str:
    """``has no Word and no PDF reader``."""
    named = [f"no {name}" for key, name in PROGRAMS.items() if name and key in missing]
    if "other" in missing:
        if not named:
            return "does not have the program for it"
        named.append("not the program for it")
    head, last = named[:-1], named[-1]
    return f"has {', '.join(head)} and {last}" if head else f"has {last}"


def _files(n: int, one: str, many: str) -> str:
    return f"1 file {one}" if n == 1 else f"{n} files {many}"


def _not_opened(box: Mapping[str, Any]) -> str:
    said = []
    if n := box["no_program"]:
        text = _files(n, "was not opened", "were not opened")
        what = "it does" if n == 1 else "they do"
        said.append(
            f"{text}: the sandbox {_lacks(set(box['missing']))}. "
            f"What {what} when opened is not known."
        )
    opened = box.get("opened", 0)
    if n := box["not_run"] - box["no_program"] - opened:
        text = _files(n, "did not run", "did not run")
        if said:
            text = text.replace("file", "other file", 1)
        said.append(f"{text} in the sandbox; the reason is not known here.")
    if opened:
        text = _files(opened, "was opened", "were opened")
        if said:
            text = text.replace("file", "other file", 1)
        what = "it" if opened == 1 else "they"
        said.append(
            f"{text} in the sandbox, but what {what} did there was not recorded, "
            "so this is no all-clear."
        )
    return " ".join(said)


def _counts(box: Mapping[str, Any]) -> str:
    """What else the sandbox did, only the counts above 0."""
    said = []
    if n := box["ran"]:
        said.append(_files(n, "ran in the sandbox", "ran in the sandbox"))
    if n := box["not_taken"]:
        kind = "of a kind the sandbox does not take"
        said.append(_files(n, f"is {kind}", f"are {kind}"))
    if n := box["not_sent"]:
        to = "it" if said else "the sandbox"
        came = "it" if n == 1 else "they"
        why = f"to {to} (for example because {came} came out of a run)"
        said.append(_files(n, f"was not sent {why}", f"were not sent {why}"))
    text = f"{'; '.join(said)}." if said else ""
    if not box["ran"] and not box["not_run"]:
        text = f"Nothing of it ran in the sandbox. {text}".rstrip()
    return text


def _ran_later(lines: list[dict[str, Any]]) -> set[str]:
    """The sids of submissions that did not fully run and whose file ran in a later one."""
    last: dict[str, float] = {}
    for line in lines:
        box = line.get("sandbox")
        if box and box["ran"] and not box["not_run"]:
            last[line["sha12"]] = max(line["completed"], last.get(line["sha12"], 0))
    return {
        line["sid"]
        for line in lines
        if (line.get("sandbox") or {}).get("not_run")
        and last.get(line["sha12"], 0) > line["completed"]
    }


def _could_not_open(lines: list[dict[str, Any]], later: set[str]) -> str:
    """The one line at the top of the page, "" when no shown file lacked a program."""
    lacking = [
        c for c in lines if c["sid"] not in later and (c.get("sandbox") or {}).get("missing")
    ]
    if not lacking:
        return ""
    n = len({c["sha12"] for c in lacking})
    missing = {m for c in lacking for m in c["sandbox"]["missing"]}
    return (
        f'<p><span class="s warn">The sandbox could not open {n} of the files below: it '
        f"{_lacks(missing)}.</span></p>"
    )


def _card(line: Mapping[str, Any], now: float, later: bool = False) -> str:
    ids = (
        f"file <code>{esc(line['sha12'])}</code> \u00b7 submission <code>{esc(line['sid'])}</code>"
        f" \u00b7 handed in by {esc(line['account'])}"
    )
    said = beside = ""
    if line["running"]:
        word, look, rest = "running", "unknown", "no finish recorded"
        when = f"handed in {W.stamp_text(now, line['submitted_utc'])}"
    else:
        word = verdict_of(line["score"])
        look = _LOOK.get(word, "unknown")
        rest = f"score {line['score']}"
        when = f"finished {W.stamp_text(now, line['completed_utc'])}"
        when += _took(line["completed"] - line["submitted"])
        if box := line.get("sandbox"):
            if box["not_run"]:
                # no calm word for a file that was not looked at; a bad one still counts
                if line["score"] >= 100:
                    beside = f' <span class="s {look}">{word}</span>'
                every = box.get("opened", 0) == box["not_run"]
                word, look = "opened, not monitored" if every else "not run", "warn"
                without = "was not recorded" if every else "did not run"
                rest += (
                    f", without what {without}" if box["ran"] else ", from the other checks only"
                )
                said = f"<p>{_not_opened(box)}{' The same file ran later.' if later else ''}</p>"
            if counts := _counts(box):
                said += f'<p class="meta">{counts}</p>'
        elif "sandbox" in line:
            said = "<p>What the sandbox did with it is not known.</p>"
    badge = f'<span class="s {look}">{word}</span>'
    if beside:
        badge = f"<span>{badge}{beside}</span>"
    return (
        f'<div class="hcard {look}"><span class="k">{badge}'
        f'<span>{rest}</span></span>{said}<p>{esc(when)}</p><p class="meta">{ids}</p></div>'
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
        later = _ran_later(lines)
        out.append(_could_not_open(lines[:MAX_SHOWN], later))
        out += [_card(line, now, line["sid"] in later) for line in lines[:MAX_SHOWN]]
        if (more := len(lines) - MAX_SHOWN) > 0:
            out.append(f'<p class="muted">and {more} more, older.</p>')
        return "".join(out)
