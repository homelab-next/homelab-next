# SPDX-License-Identifier: Apache-2.0
"""The "what changed" page: the deployments of the last 24 hours (docs/status.md, "What changed
page").

Read only.  The deploy machine records one JSON line per machine a run touched, in
``applies.jsonl`` (the run changed it) or ``applies.unchanged.jsonl`` (it did not), and delivers
both files into one folder; the lines of one run share an ``id``.  The page shows one card per run.

What it cannot read it says, in words first and once when both files share it, and a count is then
"at least": a missing, old,
cut or unreadable file is never shown as "nothing changed".  Every value of a line is outside data:
cleaned, bounded and escaped here, and no class name or link comes from it but a commit id that is
exactly 40 hexadecimal digits.  Built for a narrow screen: cards and links, no table, no script.
"""

from __future__ import annotations

import collections
import dataclasses
import datetime as dt
import json
import os
import re
import stat
import sys
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .hud_words import esc
from .render import nav_html, shell_html

__all__ = ["FILES", "ROUTES", "ChangesSite"]

ROUTE = "/changes"
ROUTES = (ROUTE,)
#: (file, what is missing from the page without it)
FILES = (
    ("applies.jsonl", "runs that changed a machine"),
    ("applies.unchanged.jsonl", "runs with no change, failed ones included,"),
)
HTML = "text/html; charset=utf-8"
Response = tuple[int, str, bytes, dict[str, str]]
WINDOW = dt.timedelta(hours=24)
#: a delivered file older than this is old (it is delivered every few minutes, changed or not)
STALE_AFTER = dt.timedelta(hours=1)
#: two old files delivered this close together stopped arriving at the same time: said once
SAME_DELIVERY = dt.timedelta(minutes=10)
#: the sender delivers at most this many of the newest lines
SENT_LINES = 5000
MAX_FILE_BYTES = 8 * 1024 * 1024
#: a link in the folder is not followed out of it, and a pipe does not hold the page
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
MAX_LINE_CHARS = 20_000
MAX_RUNS_SHOWN = 500
MAX_ITEMS = 20
COMMIT_URL = "https://github.com/homelab-next/homelab-next/commit/"

_COMMIT = re.compile(r"[0-9a-f]{40}")
_WHO = re.compile(r"seat|req-[0-9a-f]{16}")
#: control and format characters and line breaks (they reorder or hide text)
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
#: the Hangul fillers: letters by category, drawn as nothing
_FILLERS = frozenset("\u115f\u1160\u3164\uffa0")


def _clean(value: Any, limit: int = 80) -> str:
    """``value`` as one bounded printable line; anything but text is empty."""
    if not isinstance(value, str):
        return ""
    plain = value.encode("utf-8", "replace").decode("utf-8")
    text = " ".join(
        "".join(
            " " if c in _FILLERS or unicodedata.category(c) in _HIDDEN_CATEGORIES else c
            for c in plain
        ).split()
    )
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _names(value: Any) -> tuple[str, ...] | None:
    """A list of names, or None when the field is not one or a name cannot be shown."""
    if not isinstance(value, list):
        return None
    out = [_clean(v) for v in value[:MAX_ITEMS]]
    if not all(out):
        return None
    if len(value) > MAX_ITEMS:
        out.append(f"and {len(value) - MAX_ITEMS} more")
    return tuple(out)


def _time(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        when = dt.datetime.fromisoformat(value)
        return None if when.tzinfo is None else when.astimezone(dt.UTC)
    except (ValueError, OverflowError):
        return None


def _stamp(when: dt.datetime) -> str:
    return f"{when.day} {when:%b %H:%M}"


def _words(name: str) -> str:
    return name.replace("_", " ").replace("-", " ")


def _what(line: Mapping[str, Any]) -> str:
    """The playbooks and tags in plain words.  "everything" only when tags, the parts left out and
    the start task can all be read."""
    playbooks = _names(line.get("playbooks"))
    said = (
        ", ".join(_words(p.removesuffix(".yml").removesuffix(".yaml")) for p in playbooks)
        if playbooks
        else "playbook not recorded"
    )
    tags = _names(line.get("tags"))
    skipped = _names(line.get("skip_tags", []))
    start = _clean(line.get("start_at"))
    if tags is None or skipped is None or (line.get("start_at") is not None and not start):
        return said + ": parts not recorded"
    if tags and tags != ("all",):
        said += ": " + ", ".join(_words(t.removeprefix("mod_")) for t in tags)
    else:
        said += ": everything"
    if skipped:
        said += " (without " + ", ".join(_words(t) for t in skipped) + ")"
    if start:
        said += f", from the task \u201c{start}\u201d on"
    return said


@dataclasses.dataclass
class _Run:
    what: str
    started: dt.datetime | None
    finished: dt.datetime | None
    changed: set[str] = dataclasses.field(default_factory=set)
    same: set[str] = dataclasses.field(default_factory=set)  # lines of the .unchanged file
    failed: list[Any] = dataclasses.field(default_factory=list)
    versions: set[str] = dataclasses.field(default_factory=set)
    overlays: set[str] = dataclasses.field(default_factory=set)
    who: set[str] = dataclasses.field(default_factory=set)
    short: bool = False  # several playbooks, and no line from the end of the last one

    @property
    def hosts(self) -> set[str]:
        return self.changed | self.same

    @property
    def when(self) -> dt.datetime:
        return self.finished or self.started  # type: ignore[return-value]  # one is set

    @property
    def outcome(self) -> str:
        """``failed``, ``unfinished``, ``ok`` or ``unknown``.  Only a run that says it did not
        fail, and has an end, is ok."""
        if any(f is True for f in self.failed):
            return "failed"
        if self.finished is None:
            return "unfinished"
        if self.short:
            return "unknown"
        return "ok" if all(f is False for f in self.failed) else "unknown"


_OUTCOME = {
    "failed": ("fail", "\u25a0 FAILED"),
    "unfinished": ("warn", "\u25b2 DID NOT FINISH"),
    "unknown": ("unknown", "? RESULT NOT RECORDED"),
    "ok": ("ok", "\u25cf OK"),
}


@dataclasses.dataclass
class _File:
    name: str
    lacking: str  # what the page does not list without it
    lines: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    #: "missing", "unreadable", "old", "empty", "cut"
    problems: set[str] = dataclasses.field(default_factory=set)
    bad: int = 0
    delivered: dt.datetime | None = None
    read: bool = False


def _read(path: Path, lacking: str, now: dt.datetime) -> _File:
    """One delivered file.  Never raises: what cannot be read becomes a problem."""
    out = _File(path.name, lacking)
    try:
        fd = os.open(path, OPEN_FLAGS)
        try:
            info = os.fstat(fd)  # size and time of the file that is read, not of the name
            if not stat.S_ISREG(info.st_mode):
                out.problems.add("unreadable")
                return out
            with os.fdopen(fd, "rb", closefd=False) as fh:
                size = info.st_size
                fh.seek(max(0, size - MAX_FILE_BYTES))
                raw = fh.read(MAX_FILE_BYTES)
        finally:
            os.close(fd)
        out.delivered = dt.datetime.fromtimestamp(info.st_mtime, dt.UTC)
    except FileNotFoundError:
        out.problems.add("missing")
        return out
    except (OSError, OverflowError, ValueError):
        out.problems.add("unreadable")
        return out
    out.read = True
    if now - out.delivered > STALE_AFTER:
        out.problems.add("old")
    rows = raw.split(b"\n")
    cut = size > MAX_FILE_BYTES
    if cut:
        rows = rows[1:]  # the first line is most likely cut in the middle
    rows = [r for r in rows if r.strip()]
    for row in rows:
        try:
            text = row.decode("utf-8")
            if len(text) > MAX_LINE_CHARS:
                raise ValueError("a line that long")
            doc = json.loads(text)
            ident, host = doc["id"], doc["host"]
            if not (_clean(ident) and _clean(host)):
                raise ValueError("no run id or machine")
            if not (_time(doc.get("finished")) or _time(doc.get("started"))):
                raise ValueError("no time")
        except (ValueError, KeyError, TypeError, RecursionError):
            out.bad += 1
            continue
        out.lines.append(doc)
    if not rows:
        out.problems.add("empty")
    if cut or len(rows) >= SENT_LINES:
        times = [t for d in out.lines if (t := _time(d.get("finished")) or _time(d.get("started")))]
        if not times or min(times) > now - WINDOW:
            out.problems.add("cut")
    return out


#: problem -> (both files have it, one file has it); ``{0}`` is what that file holds
_SENTENCES = {
    "missing": (
        "The record of deployments has not arrived.",
        "Part of the record has not arrived: {0} are not listed.",
    ),
    "unreadable": (
        "The record of deployments cannot be read.",
        "Part of the record cannot be read: {0} are not listed.",
    ),
    "empty": (
        "The record of deployments holds no line.",
        "Part of the record holds no line: {0} are not listed.",
    ),
    "cut": (
        "The record does not reach back 24 hours, so earlier runs are not listed.",
        "Part of the record does not reach back 24 hours: earlier {0} are not listed.",
    ),
}


def _notices(files: list[_File]) -> list[tuple[str, str]]:
    """(sentence, the file names it is about), each thing said once."""
    out = []
    for problem, (both, one) in _SENTENCES.items():
        hit = [f for f in files if problem in f.problems]
        if len(hit) == len(files):
            out.append((both, ", ".join(f.name for f in hit)))
        else:
            out += [(one.format(f.lacking), f.name) for f in hit]
    old = [f for f in files if "old" in f.problems]
    times = [f.delivered for f in old if f.delivered]
    if len(old) == len(files) and max(times) - min(times) <= SAME_DELIVERY:
        said = (
            "The record of deployments stopped arriving: last delivered "
            f"{_stamp(min(times))} UTC. Nothing after that is listed."
        )
        out.append((said, ", ".join(f.name for f in old)))
    else:
        out += [
            (
                f"Part of the record stopped arriving: last delivered {_stamp(f.delivered)} UTC. "
                f"Of the {f.lacking.rstrip(',')}, none after that is listed.",
                f.name,
            )
            for f in old
            if f.delivered
        ]
    if bad := [f for f in files if f.bad]:
        n = sum(f.bad for f in bad)
        said = f"{_count(n, 'line')} of the record could not be read."
        out.append((said, ", ".join(f"{f.name}: {f.bad:,}" for f in bad)))
    return out


def _short(group: list[tuple[dict[str, Any], bool]]) -> bool:
    """Whether a command of several playbooks lacks lines.  The recorder writes every machine it has
    seen once at the end of each playbook, so a command that got through them all has a machine with
    one line per playbook; a crash in a later playbook leaves fewer."""
    wanted = max(len(p) if isinstance(p := d.get("playbooks"), list) else 0 for d, _ in group)
    seen = collections.Counter(_clean(d["host"]) for d, _ in group)
    return max(seen.values()) < wanted > 1


def _runs(
    lines: list[tuple[dict[str, Any], bool]], since: dt.datetime
) -> tuple[list[_Run], list[tuple[set[str], bool]]]:
    """The runs that ended (or, with no end, started) after ``since``, newest first, and the runs
    left out because their times cannot be trusted, each as (machines, whether a line says it
    failed): only those with any time after ``since``.  ``lines``: each with whether it says the run changed the
    machine.  One run may hold several lines for a machine (one per playbook): its end is the
    latest, unless a line has none."""
    groups: dict[str, list[tuple[dict[str, Any], bool]]] = {}
    for line, changed in lines:
        groups.setdefault(line["id"], []).append((line, changed))
    kept: list[_Run] = []
    left_out: list[tuple[set[str], bool]] = []
    for group in groups.values():
        starts = [t for d, _ in group if (t := _time(d.get("started")))]
        ends = [_time(d.get("finished")) for d, _ in group]
        finished = None if None in ends else max(ends)  # type: ignore[type-var]
        started = min(starts) if starts else None
        # a line without an end and another without a start: no time of this run can be trusted
        if finished is None and len(starts) < len(group):
            if max(starts + [t for t in ends if t]) >= since:
                machines = {_clean(d["host"]) for d, _ in group}
                left_out.append((machines, any(d.get("failed") is True for d, _ in group)))
            continue
        run = _Run(_what(group[-1][0]), started, finished, short=_short(group))
        for line, changed in group:
            (run.changed if changed else run.same).add(_clean(line["host"]))
            run.failed.append(line.get("failed"))
            rev = line.get("hnx_rev")
            run.versions.add(rev if isinstance(rev, str) and _COMMIT.fullmatch(rev) else "")
            overlay = line.get("overlay_rev")
            ok = isinstance(overlay, str) and _COMMIT.fullmatch(overlay)
            run.overlays.add(overlay if ok else "")
            who = line.get("approver")
            run.who.add(who if isinstance(who, str) and _WHO.fullmatch(who) else "")
        run.same -= run.changed  # changed by any playbook of the run is changed
        if run.when >= since:
            kept.append(run)
    return sorted(kept, key=lambda r: r.when, reverse=True), left_out


def _one(values: set[str]) -> str:
    """The value all lines of a run agree on, else empty."""
    return next(iter(values)) if len(values) == 1 else ""


def _count(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _summary(runs: list[_Run], complete: bool, failed_out: int) -> str:
    """``failed_out``: runs that are not listed and say they failed."""
    out_said = f"{_count(failed_out, 'run')} left out of the list failed"
    if not runs:
        if complete:
            return "No deployment is recorded in the last 24 hours."
        said = (
            "No deployment is listed, but the record is incomplete: this does not mean "
            "nothing changed."
        )
        return f"{said} {out_said}." if failed_out else said
    hosts = {h for r in runs for h in r.hosts}
    tally = {k: sum(r.outcome == k for r in runs) for k in _OUTCOME}
    parts = [f"{_count(len(runs), 'deployment')} on {_count(len(hosts), 'machine')}"]
    if tally["failed"]:
        parts.append(f"{tally['failed']:,} failed")
    if tally["unfinished"]:
        parts.append(f"{tally['unfinished']:,} did not finish")
    if tally["unknown"]:
        parts.append(f"{tally['unknown']:,} with no recorded result")
    if failed_out:
        parts.append(out_said)
    elif tally["ok"] == len(runs):
        # "recorded": a run that crashed left no line
        parts.append("none of the recorded runs failed")
    return ("" if complete else "At least ") + ", ".join(parts) + "."


def _version(run: _Run) -> str:
    rev, overlay = _one(run.versions), _one(run.overlays)
    if not (rev or overlay):
        return "version not recorded"
    link = f'<a href="{COMMIT_URL}{rev}" rel="noopener noreferrer">{rev[:8]}</a>' if rev else ""
    return (
        f"homelab-next {link or 'version not recorded'} \u00b7 "
        f"overlay {overlay[:8] or 'version not recorded'}"
    )


def _machines(run: _Run, known_until: dt.datetime | None) -> str:
    """Which machines, and whether the run changed them.  A machine without a line in the file of
    changed machines is "no change" only when the run is OK, that file is whole and it was delivered
    at or after the run's end (``known_until``: its delivery, None when it is not whole).  The record
    counts only finished changes, and says only of the whole run that it failed: after a failure a
    machine may have been written to and have no line in that file."""
    said = [f"changed: {', '.join(sorted(run.changed))}"] if run.changed else []
    if run.same:
        same = ", ".join(sorted(run.same))
        if run.outcome == "failed":
            said.append(f"the run failed: cannot tell what it changed on {same}")
        elif run.outcome == "ok" and known_until and run.finished <= known_until:
            said.append(f"no change: {same}")
        else:
            said.append(f"{same}: what it changed is not known yet")
    return "; ".join(said)


def _who(run: _Run, approvals: bool) -> str:
    """Who started it, as HTML."""
    who = _one(run.who)
    if who == "seat":
        return "started by a Claude session or by hand"
    if not who:
        return "who started it: not said"
    if approvals:  # ``who`` is "req-" and hex digits: it needs no escaping
        return f'after request <a href="/approvals?request={who}">{who}</a>'
    return f"after request {who}"


def _card(run: _Run, *, known_until: dt.datetime | None, approvals: bool) -> str:
    cls, word = _OUTCOME[run.outcome]
    end = run.finished
    when = f"{_stamp(end)} UTC" if end else f"started {_stamp(run.when)} UTC"
    whole = (
        "<p>The result is the whole run\u2019s, not one machine\u2019s.</p>"
        if run.outcome == "failed" and len(run.hosts) > 1
        else ""
    )
    return (
        f'<div class="hcard {cls}"><span class="k"><span class="s {cls}">{word}</span>'
        f'<span>{esc(when)}</span></span><b class="t">{esc(run.what)}</b>'
        f"<p>{esc(_machines(run, known_until))}</p>{whole}"
        f'<p class="meta">{_version(run)} \u00b7 {_who(run, approvals)}</p></div>'
    )


class ChangesSite:
    """``/changes`` (``?host=``) over the folder the two files are delivered into."""

    def __init__(self, root: str | Path, *, clock: Callable[[], float]):
        self.root, self.clock = Path(root), clock

    def _body(self, host: str, approvals: bool) -> str:
        now = dt.datetime.fromtimestamp(self.clock(), dt.UTC)
        files = [_read(self.root / name, lacking, now) for name, lacking in FILES]
        changed_file, same_file = files
        lines = [(d, True) for d in changed_file.lines] + [(d, False) for d in same_file.lines]
        runs, left_out = _runs(lines, now - WINDOW)
        notices = _notices(files)
        if left_out:
            notices.append((f"{_count(len(left_out), 'run')} with no usable time left out.", ""))
        banners = "".join(
            f'<div class="pane private"><b class="s fail">CHECK</b> {esc(said)}'
            f"{f' <small class=muted>{esc(names)}</small>' if names else ''}</div>"
            for said, names in notices
        )
        # "raw" is the stylesheet's margin above and below
        head = "<h2>What changed in the last 24 hours</h2>" + (
            f'<div class="raw">{banners}</div>' if banners else ""
        )
        if not any(f.read for f in files):
            return head + '<p class="lead">This page cannot say what changed.</p>'
        hosts = sorted({h for r in runs for h in r.hosts})
        complete = not notices
        if host:
            runs = [r for r in runs if host in r.hosts]
        failed_out = sum(failed and (not host or host in m) for m, failed in left_out)
        chips = [f'<a href="{ROUTE}">All machines</a>' if host else "<b>All machines</b>"]
        for name in hosts:
            link = f"{ROUTE}?{urllib.parse.urlencode({'host': name})}"
            chips.append(
                f"<b>{esc(name)}</b>" if name == host else f'<a href="{esc(link)}">{esc(name)}</a>'
            )
        if not host:
            summary = _summary(runs, complete, failed_out)
        elif runs:
            said = _summary(runs, complete, failed_out)
            summary = f"Runs that touched {host}: {said[:1].lower()}{said[1:]}"
        else:
            summary = f"No deployment on {host} is listed for the last 24 hours."
            if not complete:
                summary += " The record is incomplete: this does not mean nothing changed."
            if failed_out:
                summary += f" {_count(failed_out, 'run')} left out of the list failed."
        delivered = min(f.delivered for f in files if f.delivered)
        newest = [t for d, _ in lines if (t := _time(d.get("finished")) or _time(d.get("started")))]
        seen = f"Newest entry in the record: {_stamp(max(newest))} UTC. " if newest else ""
        # an old file is still right about the runs that ended before it was delivered
        whole = not (changed_file.problems - {"old"} or changed_file.bad)
        known_until = changed_file.delivered if whole else None
        cards = "".join(
            _card(r, known_until=known_until, approvals=approvals) for r in runs[:MAX_RUNS_SHOWN]
        )
        if len(runs) > MAX_RUNS_SHOWN:
            cards += (
                f'<p class="muted">{len(runs) - MAX_RUNS_SHOWN:,} older runs are not shown.</p>'
            )
        return "".join(
            [
                head,
                f'<p class="lead">{esc(summary)} <span class="muted">Record delivered '
                f"{_stamp(delivered)} UTC.</span></p>",
                f'<p class="chips">{"".join(chips)}</p>' if hosts else "",
                cards,
                f'<p class="muted">{seen}Not listed: a run that crashed or was stopped halfway, '
                "a run started without the recorder, and changes made by hand. Only runs from the "
                "recording deploy machine against the machines its record covers are listed.</p>",
            ]
        )

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route not in ROUTES:
            return None
        host = _clean(urllib.parse.parse_qs(query).get("host", [""])[0])
        approvals = any(m.get("panel") == "approvals" and m.get("available") for m in doc["menu"])
        try:
            body = self._body(host, approvals)
        except Exception as exc:  # a record must never become a 500 for its page
            print(f"hnx status serve: {route}: {type(exc).__name__}", file=sys.stderr)
            body = (
                '<div class="pane private"><b class="s fail">CHECK</b> The page could not be '
                f"made ({esc(type(exc).__name__)}): it cannot say what changed.</div>"
            )
        html = shell_html(doc, "What changed", body, nav=nav_html(doc, live=True, private=True))
        return 200, HTML, html.encode("utf-8"), {}
