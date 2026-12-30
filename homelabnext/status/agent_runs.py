# SPDX-License-Identifier: Apache-2.0
"""``/agent-runs``: the agent runs and one run step by step (ADR-0047 step 8, ``docs/status.md``).

Read only.  The run file (``homelabnext.agent_ops.runs/1``, one JSON file the agent-ops collector
writes whole and atomically) is names and numbers only.  The hub reads it again when it changes; a
file that is gone or not of this form is a 500 page that names the kind of error, never an old
answer, and never keeps the hub from starting: another service writes it.  Both pages are withheld: they are served only through the trusted front door.

The page draws what the file holds and no more: a number it does not have is "not known", never 0,
and rows that were left out are counted.  Every string is escaped.  The bars are inline SVG,
because the hub's policy blocks a ``style`` attribute.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import hud_words as W
from .model import iso, parse_iso
from .render import _e, nav_html, shell_html, style_hash

__all__ = ["CSP", "ROUTES", "SCHEMA", "AgentRunsSite", "RunFileError"]

log = logging.getLogger(__name__)

SCHEMA = "homelabnext.agent_ops.runs/1"
ROUTE = "/agent-runs"
RUN_ROUTE = f"{ROUTE}/run"
ROUTES = (ROUTE, RUN_ROUTE)
TITLE = "Agent runs"
HTML = "text/html; charset=utf-8"
PER_PAGE = 100
#: a file written longer ago than this is said to be old
OLD_AFTER_S = 3600.0

OUTCOME = {"ok": "Finished", "error": "Failed", "refused": "Refused", "cancelled": "Stopped"}
# the class names are this page's own: the hub's stylesheet has a ``.broker`` of its own
KINDS = {
    "model-call": ("smodel", "Model thinks", "model call"),
    "tool-call": ("stool", "Looks something up or writes", "tool call"),
    "broker-request": ("sbroker", "Asks the broker for an action", "request"),
}
_NUMBERS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")
UNKNOWN = "not known"

CSS = """
.runs{max-width:70rem}.runs h2{margin:.2rem 0;font-size:1.35rem}.runs h3{margin:1.3rem 0 .5rem;font-size:1.02rem}
.runs .rlead{margin:0 0 1rem;color:var(--mute)}.runs .rold{color:var(--warn);margin:0 0 .75rem}
.runs .rtiles{display:grid;grid-template-columns:repeat(4,1fr);gap:.7rem}
.rtile{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;padding:.65rem .8rem}
.rtile small{color:var(--mute);display:block}.rtile strong{font-size:1.25rem;font-weight:600}
.runs .rgood{color:var(--ok)}.runs .rbad{color:var(--fail)}
.rof,.rfoot{color:var(--mute);font-size:.88rem}.rfoot{margin-top:.8rem}
svg.rmeter{display:block;width:100%;height:.4rem;margin-top:.4rem}
.rmeter .rwhole{fill:var(--line)}.rmeter .rused{fill:var(--link)}
.rlegend{display:flex;flex-wrap:wrap;gap:.3rem 1.3rem;color:var(--mute);font-size:.9rem;margin-bottom:.6rem}
.rlegend b{color:var(--ink);font-weight:500}
.runs i{display:inline-block;width:.65rem;height:.65rem;border-radius:.15rem;margin-right:.5rem;flex:none}
.runs i.smodel{background:#3987e5}.runs i.stool{background:#199e70}.runs i.sbroker{background:#d95926}
svg.rbar .smodel{fill:#3987e5}svg.rbar .stool{fill:#199e70}svg.rbar .sbroker{fill:#d95926}
.rsteplist{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;padding:.35rem .8rem}
.srow{display:grid;grid-template-columns:3rem minmax(0,19.5rem) minmax(0,1fr) 5.2rem 6.6rem;gap:.7rem;
align-items:center;padding:.3rem 0;border-top:1px solid var(--line)}.srow:first-child{border-top:0}
.srow .rt,.srow .rk,.srow .rd{font-size:.86rem;font-variant-numeric:tabular-nums}
.srow .rt,.srow .rk{color:var(--mute)}.srow .rd,.srow .rk{text-align:right}
.srow .rn{display:flex;align-items:center;flex-wrap:wrap;min-width:0;overflow-wrap:anywhere}
.srow .rflag{color:var(--fail);font-weight:600;font-size:.86rem;margin-left:.6rem}
svg.rbar{display:block;width:100%;height:.75rem;
background:linear-gradient(90deg,transparent calc(100% - 1px),var(--line) 0) 0 0/25% 100%}
.rfilter{margin:0 0 .5rem;font-size:.9rem}.rfilter a,.rfilter b{display:inline-block;margin:0 .6rem .3rem 0}
.runs td.num,.runs th.num{text-align:right;white-space:nowrap}
@media (max-width:640px){.runs .rtiles{grid-template-columns:1fr 1fr}
.srow{grid-template-columns:2.8rem minmax(0,1fr) auto;gap:.15rem .5rem;padding:.45rem 0}
.srow svg.rbar{grid-column:2/4;grid-row:2}.srow .rk,.runs .rtok{display:none}
.runs th,.runs td{padding:.35rem .25rem}}
"""


def _sha(text: str) -> str:
    return (
        "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    )


#: the hub's policy, with this page's own style by hash
CSP = (
    f"default-src 'none'; style-src {style_hash()} {_sha(CSS)}; img-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


# ---------------------------------------------------------------- the file
class RunFileError(ValueError):
    """The file is not a run file of :data:`SCHEMA`."""


def _bad(what: str) -> RunFileError:
    return RunFileError(f"not a run file ({SCHEMA}): {what}")


def _count(v: Any) -> bool:
    return type(v) is int and v >= 0


def _text(v: Any) -> bool:
    return isinstance(v, str)


def _time(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    try:
        parse_iso(v)
    except (ValueError, OverflowError):
        return False
    return True


def _or_null(check: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda v: v is None or check(v)


_STATUS = OUTCOME.__contains__
_SHARED = {
    "started_at": _time,
    "duration_ms": _or_null(_count),
    "status": lambda v: _text(v) and _STATUS(v),
    "code": _or_null(_text),
    "input_tokens": _or_null(_count),
    "output_tokens": _or_null(_count),
}
_FILE = {
    "written_at": _time,
    "days": _count,
    "left_out": _count,
    "runs": lambda v: isinstance(v, list),
}
_RUN = {
    **_SHARED,
    "run_id": _text,
    "agent": _text,
    "token_budget": _or_null(_count),
    "cloud_fallback": _or_null(lambda v: type(v) is bool),
    "steps_left_out": _count,
    "steps": lambda v: isinstance(v, list),
}
_STEP = {
    **_SHARED,
    "kind": lambda v: _text(v) and v in KINDS,
    "component": _text,
    "name": _or_null(_text),
}


def _check(obj: Any, keys: Mapping[str, Callable[[Any], bool]], where: str) -> None:
    if not isinstance(obj, dict):
        raise _bad(f"{where} is no object")
    for key, fits in keys.items():
        if key not in obj or not fits(obj[key]):
            raise _bad(f"{where}: {key}")


def _parsed(raw: bytes) -> dict[str, Any]:
    """The file's document, checked, newest run first and each run's steps oldest first."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise _bad("not JSON") from None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise _bad("schema")
    _check(doc, _FILE, "the file")
    for run in doc["runs"]:
        _check(run, _RUN, "a run")
        for step in run["steps"]:
            _check(step, _STEP, "a step")
        run["steps"].sort(key=lambda s: parse_iso(s["started_at"]))
    doc["runs"].sort(key=lambda r: parse_iso(r["started_at"]), reverse=True)
    return doc


# ---------------------------------------------------------------- words
def _took(ms: int | None) -> str:
    if ms is None:
        return UNKNOWN
    if ms < 9950:
        return f"{ms / 1000:.1f} s"
    seconds = max(10, ms // 1000)  # whole seconds that have passed
    if seconds < 60:
        return f"{seconds} s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"


def _used(run: Mapping[str, Any]) -> int | None:
    a, b = run["input_tokens"], run["output_tokens"]
    return None if a is None or b is None else a + b


def _num(n: int | None) -> str:
    return UNKNOWN if n is None else f"{n:,}"


def _times(n: int) -> str:
    return f"{n:,} {'time' if n == 1 else 'times'}"


def _few(n: int) -> str:
    return _NUMBERS[n] if n < len(_NUMBERS) else f"{n:,}"


def _problem_word(step: Mapping[str, Any]) -> str:
    """What the page says beside a step that did not work, without the code."""
    if step["status"] == "refused":
        return "Refused" if step["kind"] == "model-call" else "Not allowed"
    return OUTCOME[step["status"]]


def _name(step: Mapping[str, Any]) -> str:
    if step["kind"] == "model-call":
        return "Model thinks"
    if step["name"] is None:
        return "unknown tool"
    if step["kind"] == "broker-request":
        return f"broker / {step['name']}"
    return f"{step['component'].removeprefix('svc:')} / {step['name']}"


def _failed_steps(run: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [s for s in run["steps"] if s["status"] != "ok"]


def _problem(run: Mapping[str, Any]) -> bool:
    return run["status"] != "ok" or bool(_failed_steps(run))


def _sentence(run: Mapping[str, Any]) -> str:
    total = len(run["steps"]) + run["steps_left_out"]
    steps = f"{total:,} step{'' if total == 1 else 's'}"
    took = run["duration_ms"]
    out = f"{OUTCOME[run['status']]}. " + (
        f"{steps}, time taken {UNKNOWN}." if took is None else f"{steps} in {_took(took)}."
    )
    failed = _failed_steps(run)
    if not failed:
        return out
    groups: dict[tuple[str, str], int] = {}
    for s in failed:
        said = {"Not allowed": "not allowed", "Refused": "refused", "Stopped": "stopped"}
        key = (KINDS[s["kind"]][2], said.get(_problem_word(s), "failed"))
        groups[key] = groups.get(key, 0) + 1
    parts = []
    for (noun, how), n in groups.items():
        verb = "was" if n == 1 else "were"
        nouns = noun if n == 1 else f"{noun}s"
        parts.append(f"{_few(n)} {nouns} {how if how == 'failed' else f'{verb} {how}'}")
    of = "the steps shown" if run["steps_left_out"] else "them"
    return f"{out} {_few(len(failed)).capitalize()} of {of} did not work: {', '.join(parts)}."


def _stamp(now: float, text: str) -> str:
    return W.stamp_text(now, iso(parse_iso(text)))


def _href(route: str, **query: str | None) -> str:
    q = urllib.parse.urlencode({k: v for k, v in query.items() if v})
    return _e(f"{route}?{q}" if q else route)


# ---------------------------------------------------------------- drawing
def _tile(label: str, value: str, more: str = "") -> str:
    return f'<div class="rtile"><small>{label}</small><strong>{value}</strong>{more}</div>'


def _meter(used: int, budget: int) -> str:
    fill = max(4, min(1000, round(used / budget * 1000))) if used else 0
    rect = f'<rect class="rused" width="{fill}" height="12"/>' if fill else ""
    return (
        '<svg class="rmeter" viewBox="0 0 1000 12" preserveAspectRatio="none">'
        f'<rect class="rwhole" width="1000" height="12"/>{rect}</svg>'
    )


def _tiles(run: Mapping[str, Any]) -> str:
    ok = run["status"] == "ok"
    mark = "\u2713" if ok else "!"
    code = f' <span class="rof">{_e(run["code"])}</span>' if run["code"] else ""
    result = f'<span class="{"rgood" if ok else "rbad"}">{mark}</span> {OUTCOME[run["status"]]}'
    used, budget = _used(run), run["token_budget"]
    more = ""
    if used is not None and budget:
        more = f' <span class="rof">of {budget:,}</span>{_meter(used, budget)}'
    fallback = {True: "Used", False: "Not used", None: "Not known"}[run["cloud_fallback"]]
    return (
        '<div class="rtiles">'
        + _tile("Result", result, code)
        + _tile("Time", _took(run["duration_ms"]))
        + _tile("Tokens used", _num(used), more)
        + _tile("Cloud fallback", fallback)
        + "</div>"
    )


def _legend(run: Mapping[str, Any]) -> str:
    out = []
    for kind, (cls, words, _) in KINDS.items():
        took = [s["duration_ms"] for s in run["steps"] if s["kind"] == kind]
        said = _times(len(took))
        if took:
            said += f", {'time ' + UNKNOWN if None in took else _took(sum(took))}"
        out.append(f'<span><i class="{cls}"></i><b>{words}</b> {said}</span>')
    return f'<div class="rlegend">{"".join(out)}</div>'


def _rows(run: Mapping[str, Any]) -> str:
    began = parse_iso(run["started_at"])
    # a step that began before its run by the clock stands at the start
    offsets = [max(0, round((parse_iso(s["started_at"]) - began) * 1000)) for s in run["steps"]]
    ends = (at + (s["duration_ms"] or 0) for at, s in zip(offsets, run["steps"], strict=True))
    scale = max(1, run["duration_ms"] or 0, *ends) if run["steps"] else 1
    out = []
    for at, s in zip(offsets, run["steps"], strict=True):
        cls = KINDS[s["kind"]][0]
        start = "{}:{:02d}".format(*divmod(at // 1000, 60))
        name, took = _e(_name(s)), s["duration_ms"]
        rect = ""
        if took is not None:
            x = min(996, at * 1000 // scale)
            width = min(1000 - x, max(4, round(took * 1000 / scale)))
            rect = (
                f'<rect class="{cls}" x="{x}" width="{width}" height="12" rx="3" ry="2">'
                f"<title>{name}: started {start}, took {_took(took)}</title></rect>"
            )
        flag = ""
        if s["status"] != "ok":
            code = f" ({_e(s['code'])})" if s["code"] else ""
            flag = f'<b class="rflag">! {_problem_word(s)}{code}</b>'
        tokens = ""
        if s["kind"] == "model-call":
            used = _used(s)
            tokens = f"tokens {UNKNOWN}" if used is None else f"{used:,} tokens"
        out.append(
            f'<div class="srow"><span class="rt">{start}</span>'
            f'<span class="rn"><i class="{cls}"></i>{name}{flag}</span>'
            '<svg class="rbar" viewBox="0 0 1000 12" preserveAspectRatio="none">'
            f'{rect}</svg><span class="rd">{_took(took)}</span><span class="rk">{tokens}</span></div>'
        )
    return f'<div class="rsteplist">{"".join(out)}</div>' if out else ""


# ---------------------------------------------------------------- the site
class AgentRunsSite:
    """The pages over one run file.  Each request looks at the file and reads it again only when
    it changed."""

    def __init__(self, path: str | Path, *, clock: Callable[[], float]):
        self.path = Path(path)
        self.clock = clock
        self._seen: tuple[tuple[int, int, int], dict[str, Any]] | None = None

    def _load(self) -> dict[str, Any]:
        st = self.path.stat()
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
        seen = self._seen
        if seen is not None and seen[0] == key:
            return seen[1]
        doc = _parsed(self.path.read_bytes())
        self._seen = (key, doc)
        return doc

    def handle(
        self, route: str, query: str, doc: Mapping[str, Any]
    ) -> tuple[int, str, bytes, dict[str, str]] | None:
        """The ``GET`` response of the two routes, or None when ``route`` is another."""
        if route not in ROUTES:
            return None
        asked = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        try:
            data = self._load()
            old = self._old(data)
            if route == RUN_ROUTE:
                code, title, main = self._run(data, asked.get("id", ""))
            else:
                code, title, main = 200, TITLE, self._list(data, asked)
            main = old + main
        except Exception as exc:  # the file or a value in it: say the kind, never drop
            log.error("agent runs page %s failed (%s)", route, type(exc).__name__)
            code, title = 500, TITLE
            main = (
                f'<h2>{TITLE}</h2><p class="rbad">The run file could not be shown '
                f"({_e(type(exc).__name__)}).</p>"
            )
        page = shell_html(
            doc,
            title,
            f'<div class="runs">{main}</div>',
            nav=nav_html(doc, live=True, private=True),
            head=f"<style>{CSS}</style>",
        )
        return code, HTML, page.encode("utf-8"), {"Content-Security-Policy": CSP}

    def _old(self, data: Mapping[str, Any]) -> str:
        now = self.clock()
        if now - parse_iso(data["written_at"]) <= OLD_AFTER_S:
            return ""
        return f'<p class="rold">Nothing new since {_e(_stamp(now, data["written_at"]))}.</p>'

    def _run(self, data: Mapping[str, Any], run_id: str) -> tuple[int, str, str]:
        back = f'<a href="{ROUTE}">\u2039 {TITLE}</a>'
        run = next((r for r in data["runs"] if r["run_id"] == run_id), None)
        if run is None:
            said = "No run with this id is in the file. It may have aged out."
            return 404, TITLE, f'{back}<h2>{TITLE}</h2><p class="rlead">{said}</p>'
        title = f"{run['agent']}, {_stamp(self.clock(), run['started_at'])}"
        left = run["steps_left_out"]
        left_said = (
            f'<p class="rfoot">{left:,} more step{"" if left == 1 else "s"} left out: '
            "the file keeps the oldest of a run.</p>"
            if left
            else ""
        )
        main = (
            f'{back}<h2>{_e(title)}</h2><p class="rlead">{_e(_sentence(run))}</p>{_tiles(run)}'
            f"<h3>What it did, in order</h3>{_legend(run)}{_rows(run)}{left_said}"
            '<p class="rfoot">Names and numbers only: what the agent asked, read or wrote is not '
            "kept here.</p>"
        )
        return 200, title, main

    def _list(self, data: Mapping[str, Any], asked: Mapping[str, str]) -> str:
        now, runs = self.clock(), data["runs"]
        agent, problems = asked.get("agent", ""), asked.get("problems") == "1"
        only = "1" if problems else None

        def chip(on: bool, label: str, **q: str | None) -> str:
            return f"<b>{label}</b>" if on else f'<a href="{_href(ROUTE, **q)}">{label}</a>'

        agents = [chip(not agent, "All agents", problems=only)] + [
            chip(a == agent, _e(a), agent=a, problems=only)
            for a in sorted({r["agent"] for r in runs})
        ]
        which = [
            chip(not problems, "All runs", agent=agent),
            chip(problems, "Only with a problem", agent=agent, problems="1"),
        ]
        out = (
            f'<h2>{TITLE}</h2><p class="rlead">The runs of the last {data["days"]:,} '
            f"day{'' if data['days'] == 1 else 's'}, newest first. Names and numbers only.</p>"
            f'<p class="rfilter">{"".join(agents)}</p><p class="rfilter">{"".join(which)}</p>'
        )
        start = 0
        if before := asked.get("before"):
            start = next((i + 1 for i, r in enumerate(runs) if r["run_id"] == before), 0)
            if not start:
                out += '<p class="rfoot">That run is no longer in the file: the newest follow.</p>'
        found = [
            r
            for r in runs[start:]
            if (not agent or r["agent"] == agent) and (not problems or _problem(r))
        ]
        rows = []
        for r in found[:PER_PAGE]:
            ok = r["status"] == "ok"
            code = f" ({_e(r['code'])})" if r["code"] else ""
            left = r["steps_left_out"]
            failed = f"{len(_failed_steps(r)):,}" + (" of those kept" if left else "")
            rows.append(
                f'<tr><td><a href="{_href(RUN_ROUTE, id=r["run_id"])}">'
                f"{_e(_stamp(now, r['started_at']))}</a></td><td>{_e(r['agent'])}</td>"
                f'<td class="{"rgood" if ok else "rbad"}">{OUTCOME[r["status"]]}{code}</td>'
                f'<td class="num">{_took(r["duration_ms"])}</td>'
                f'<td class="num">{len(r["steps"]) + left:,}</td><td class="num">{failed}</td>'
                f'<td class="num rtok">{_num(_used(r))}</td></tr>'
            )
        if rows:
            out += (
                '<div class="tblwrap"><table><thead><tr><th>When</th><th>Agent</th><th>Outcome</th>'
                '<th class="num">Time taken</th><th class="num">Steps</th>'
                '<th class="num">Did not work</th><th class="num rtok">Tokens</th></tr></thead>'
                f"<tbody>{''.join(rows)}</tbody></table></div>"
            )
        else:
            out += '<p class="muted">No run to show.</p>'
        if len(found) > PER_PAGE:
            older = _href(ROUTE, agent=agent, problems=only, before=found[PER_PAGE - 1]["run_id"])
            out += f'<p><a href="{older}">The next {PER_PAGE} \u203a</a></p>'
        if data["left_out"]:
            out += f'<p class="rfoot">{data["left_out"]:,} older runs are not in the file.</p>'
        return out
