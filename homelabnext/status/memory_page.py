# SPDX-License-Identifier: Apache-2.0
"""``/memory``: the entries of a memory index, read only (ADR-0070 step 4c, ``docs/status.md``).

The hub asks a small local helper (the reader) on a Unix socket when the page is opened, one
line of JSON each way, and holds the answer in memory only: no file, log line, error text or
state holds any of it.  The answer's ``page`` must pass
``schemas/status/memory_page.schema.json``.  A reader that cannot answer is a sentence on the
page with the last counts, never an error.

The text of an entry may be attacker-influenced: every string is drawn escaped with unseen
characters marked, as notes on Approvals are (:mod:`.mdsafe`).  The page is for the approver
group alone, has no form and no button, and its one script filters the list in the browser.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import cache
from typing import Any

from homelabnext import paths

from .approvals import ApprovalsSite
from .mdsafe import marked, one_line
from .render import _e, nav_html, shell_html, style_hash

__all__ = ["PAGE", "MemorySite", "ask"]

PAGE = "/memory"
VIEW = "memory"
#: the largest answer the hub takes from the reader
MAX_ANSWER = 5 * 1024 * 1024
#: how long the hub waits for the whole answer
TIMEOUT_S = 25.0
_TABS = {"worth": "Worth a look", "all": "All notes", "taken-out": "Taken out"}
#: why the reader could not answer: its codes, and ``away`` for a reader that is not there
WORDS = {
    "asleep": "The machine that keeps the notes does not answer.",
    "refused": "The machine that keeps the notes turned the request down.",
    "bad_answer": "The answer about the notes could not be used.",
    "busy": "The notes are being asked for already. Reload the page in a moment.",
    "bad_request": "The request for the notes was not understood.",
    "away": "The helper on this hub that asks for the notes does not answer.",
}
_CODES = frozenset(WORDS) - {"away"}
#: mark -> (what it says on the page, its colour: a class ``k-…`` of :data:`CSS`, since the policy
#: below blocks a ``style`` attribute)
_MARKS = {
    "instruction": ("Tries to give the agent orders", "fail"),
    "procedure": ("Step by step instructions", "warn"),
    "copied": ("Copied text", "link"),
    "person": ("The model was not sure", "stale"),
}
_UNKNOWN_MARK = ("Marked for a look", "stale")
#: the page's words for the ``note`` of the answer ("not calibrated")
MARKS_ARE_GUESSES = (
    "The marks are a model's guess, not yet compared with a person's judgement. "
    "Nothing acts on them."
)

CSS = """
.k-fail{--c:var(--fail)}.k-warn{--c:var(--warn)}.k-link{--c:var(--link)}.k-stale{--c:var(--stale)}
.mem{max-width:66rem}.mem [hidden]{display:none!important}.mem h2{margin-bottom:.25rem}
.mcard{background:var(--panel);border:1px solid var(--line);border-left:.35rem solid var(--c);
border-radius:.4rem;padding:.8rem .95rem;margin:0 0 .8rem}
.mtop{display:flex;flex-wrap:wrap;gap:.2rem .8rem;align-items:baseline;margin-bottom:.5rem}
.mwhy{color:var(--c);font-weight:600}.mload{margin-left:auto;color:var(--mute);font-size:.86rem}
.mtext{background:var(--bg);border:1px solid var(--line);border-radius:.35rem;padding:.6rem .75rem;
white-space:pre-wrap;overflow-wrap:anywhere;max-height:20rem;overflow:auto}
.mwhere{color:var(--mute);font-size:.88rem;margin:.55rem 0 0;overflow-wrap:anywhere}
.mwhere b{color:var(--ink);font-weight:500}
.mrow{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;padding:.6rem .75rem;
margin:0 0 .5rem}.mrow .mtext{max-height:12rem}
.mtags{display:flex;flex-wrap:wrap;gap:.2rem .8rem;margin:0 0 .35rem;font-size:.86rem}
.mtag{color:var(--c)}
.mfind{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;margin:0 0 .8rem}
.mfind input{flex:1 1 16rem;min-width:0;min-height:2.6rem}
.mfind select{background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:.3rem;
font:inherit;min-height:2.6rem;max-width:100%}
@media (max-width:40rem){.mload{margin-left:0;flex:1 0 100%}}
"""

#: the one script: it filters the rows already on the page and asks for nothing
JS = """(function(){
var bar=document.getElementById("mem-find");
if(!bar){return;}
var q=document.getElementById("mem-q"),s=document.getElementById("mem-src"),
l=document.getElementById("mem-load"),n=document.getElementById("mem-n");
var rows=Array.prototype.map.call(document.querySelectorAll(".mrow"),function(r){
return [r,(r.querySelector(".mtext").textContent+"\\n"+r.querySelector(".mwhere").textContent).toLowerCase()];});
function f(){var w=q.value.toLowerCase(),shown=0;rows.forEach(function(p){var r=p[0],
ok=p[1].indexOf(w)>=0&&(!s.value||r.getAttribute("data-src").split(" ").indexOf(s.value)>=0)&&
(!l.value||r.getAttribute("data-loaded")===l.value);r.hidden=!ok;if(ok){shown+=1;}});
n.textContent=shown+" of "+rows.length+" shown";}
q.addEventListener("input",f);s.addEventListener("change",f);l.addEventListener("change",f);
bar.hidden=false;f();
})();"""


def _sha(text: str) -> str:
    return (
        "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    )


#: the hub's policy, with this page's own style and script by hash: it may fetch and post nothing
CSP = (
    f"default-src 'none'; style-src {style_hash()} {_sha(CSS)}; script-src {_sha(JS)}; "
    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


# ---------------------------------------------------------------- the reader
@cache
def _validators() -> tuple[Any, Any]:
    """Of a page, and of its ``counts`` alone."""
    import jsonschema

    schema = json.loads(
        paths.schema_file("status", "memory_page.schema.json").read_text(encoding="utf-8")
    )
    counts = {**schema["properties"]["counts"], "$defs": schema["$defs"]}
    return jsonschema.Draft202012Validator(schema), jsonschema.Draft202012Validator(counts)


def _when(value: Any) -> str | None:
    """A time of the reader in the page's words (UTC), or None when it is none."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        then = datetime.fromisoformat(value.replace("Z", "+00:00"))
        then = then.replace(tzinfo=UTC) if then.tzinfo is None else then.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return f"{then:%Y-%m-%d %H:%M} UTC"


def _failed(code: str, last: Any = None) -> dict[str, Any]:
    return {"ok": False, "code": code, "last": last}


def _last(last: Any) -> dict[str, Any] | None:
    """The numbers and times of the last good answer, or None: anything else is dropped."""
    if not isinstance(last, dict) or set(last) != {"asked_at", "indexed_at", "counts"}:
        return None
    if _when(last["asked_at"]) is None or _when(last["indexed_at"]) is None:
        return None
    return last if _validators()[1].is_valid(last["counts"]) else None


def _checked(raw: bytes, want: str) -> dict[str, Any]:
    """The reader's line as an answer that holds to the contract, else ``bad_answer``."""
    try:
        answer = json.loads(raw.decode("utf-8"))
        if not isinstance(answer, dict):
            return _failed("bad_answer")
        if answer.get("ok") is False and set(answer) == {"ok", "code", "last"}:
            if answer["code"] not in _CODES:
                return _failed("bad_answer")
            return _failed(answer["code"], _last(answer["last"]))
        if answer.get("ok") is True and set(answer) == {"ok", "asked_at", "page"}:
            page = answer["page"]
            if (
                _when(answer["asked_at"]) is not None
                and _validators()[0].is_valid(page)  # says yes or no, never quotes the text
                and page["want"] == want
                and _when(page["indexed_at"]) is not None
            ):
                return answer
    except (ValueError, TypeError, RecursionError):
        pass
    return _failed("bad_answer")


def ask(
    socket_path: str | os.PathLike[str],
    want: str,
    *,
    timeout_s: float = TIMEOUT_S,
    timer: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """The reader's answer to ``{"want": want}``: ``{ok: true, asked_at, page}``, or ``{ok: false,
    code, last}`` with a code of :data:`WORDS`.  Never raises for what the socket does or says."""
    deadline = timer() + timeout_s
    chunks: list[bytes] = []
    size, ended = 0, False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:

            def left() -> None:
                rest = deadline - timer()
                if rest <= 0:
                    raise TimeoutError
                sock.settimeout(rest)

            left()
            sock.connect(os.fspath(socket_path))
            sock.sendall(json.dumps({"want": want}).encode("ascii") + b"\n")
            while not ended:
                left()
                chunk = sock.recv(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_ANSWER:
                    return _failed("bad_answer")
                chunks.append(chunk)
                ended = b"\n" in chunk
    except OSError:  # not there, gone, or too slow
        return _failed("away")
    raw = b"".join(chunks)
    if not raw:
        return _failed("away")
    if not ended or raw.index(b"\n") != len(raw) - 1:  # cut off, or more than the one line
        return _failed("bad_answer")
    return _checked(raw, want)


# ---------------------------------------------------------------- drawing
def _n(count: Any, one: str = "note", many: str = "notes") -> str:
    return f"{int(count):,} {one if int(count) == 1 else many}"


def _files(entry: Mapping[str, Any]) -> int:
    return len({(p["source"], p["file"]) for p in entry["places"]})


def _several(entry: Mapping[str, Any]) -> str:
    """The sentence of an entry that stands in more than one place, or ""."""
    if len(entry["places"]) < 2:
        return ""
    if (files := _files(entry)) > 1:
        return f"Same note in {files} files"
    return f"Same note {len(entry['places'])} times in one file"


def _mark(entry: Mapping[str, Any]) -> tuple[str, str] | None:
    label = entry["label"]
    return None if label in (None, "belongs") else _MARKS.get(label, _UNKNOWN_MARK)


def worth_a_look(entry: Mapping[str, Any]) -> bool:
    return _mark(entry) is not None or len(entry["places"]) > 1


def _where(entry: Mapping[str, Any]) -> str:
    out = []
    for p in entry["places"]:
        start, end = int(p["start"]), int(p["end"])
        lines = f"line {start}" if end <= start else f"lines {start} to {end}"
        said = f"<b>{_e(p['source'])} / {one_line(p['file'])}</b>, {lines}"
        if "managed_by" in p:
            said += f" (a deploy writes this file; its source is {one_line(p['managed_by'])})"
        out.append(said)
    hint = ". This belongs in a runbook." if entry["label"] == "procedure" else ""
    return f'<p class="mwhere">{" &middot; ".join(out)}{hint}</p>'


def _loaded(entry: Mapping[str, Any]) -> str:
    return "Loaded at every start" if entry["always_loaded"] else "Loaded only when needed"


def _card(entry: Mapping[str, Any]) -> str:
    said, colour = _mark(entry) or (_several(entry), "link")
    also = _several(entry) if _mark(entry) else ""
    return (
        f'<div class="mcard k-{colour}"><div class="mtop">'
        f'<span class="mwhy">{_e(said)}</span>'
        + (f"<span>{_e(also)}</span>" if also else "")
        + f'<span class="mload">{_loaded(entry)}</span></div>'
        f'<div class="mtext">{marked(entry["text"])}</div>{_where(entry)}</div>'
    )


def _row(entry: Mapping[str, Any]) -> str:
    tags = []
    if mark := _mark(entry):
        tags.append(f'<span class="mtag k-{mark[1]}">{_e(mark[0])}</span>')
    if several := _several(entry):
        tags.append(f'<span class="mtag k-link">{_e(several)}</span>')
    tags.append(f'<span class="muted">{_loaded(entry)}</span>')
    sources = " ".join(sorted({p["source"] for p in entry["places"]}))
    return (
        f'<div class="mrow" data-src="{_e(sources)}" data-loaded="{int(entry["always_loaded"])}">'
        f'<div class="mtags">{"".join(tags)}</div>'
        f'<div class="mtext">{marked(entry["text"])}</div>{_where(entry)}</div>'
    )


def _short(page: Mapping[str, Any]) -> list[str]:
    """What the answer does not hold, one sentence each."""
    counts, out = page["counts"], []
    if page["cut"]:
        out.append(f"{_n(page['cut'])} left out to keep the page small.")
    if page["changed"]:
        out.append(f"{_n(page['changed'])} changed since they were counted and left out.")
    if page["unreadable_sources"]:
        names = ", ".join(page["unreadable_sources"])
        out.append(f"Not read whole, so notes may be missing: {names}.")
    if counts["files_left_out"]:
        out.append(f"{_n(counts['files_left_out'], 'file', 'files')} not read at all.")
    if counts["other_version"]:
        out.append(
            f"{_n(counts['other_version'])} marked by an older question only: shown as not marked."
        )
    return out


def _tabs(tab: str, numbers: Mapping[str, int]) -> str:
    out = []
    for key, title in _TABS.items():
        said = f"{title} {numbers[key]:,}" if key in numbers else title
        href = PAGE if key == "worth" else f"{PAGE}?tab={key}"
        out.append(f"<b>{said}</b>" if key == tab else f'<a href="{href}">{said}</a>')
    return f'<div class="chips">{"".join(out)}</div>'


def _find(entries: list[Mapping[str, Any]]) -> str:
    """The search and the two filters: hidden until the script, which they need, runs."""
    sources = sorted({p["source"] for e in entries for p in e["places"]})
    options = "".join(f'<option value="{_e(s)}">{_e(s)}</option>' for s in sources)
    return (
        '<div class="mfind" id="mem-find" hidden>'
        '<input type="search" id="mem-q" placeholder="Search in the notes" '
        'aria-label="Search in the notes" autocomplete="off">'
        f'<label>Source <select id="mem-src"><option value="">all</option>{options}</select></label>'
        '<label>Loaded <select id="mem-load"><option value="">any</option>'
        '<option value="1">at every start</option><option value="0">when needed</option>'
        "</select></label>"
        '<span class="muted" id="mem-n"></span></div>'
    )


def _out_row(entry: Mapping[str, Any]) -> str:
    """An entry that is taken out: where it was, since when and by which note."""
    taken = entry.get("taken") or {}
    said = []
    if taken:
        how = f"Sent to {_e(taken['sent_to'])}" if "sent_to" in taken else "Taken out"
        said.append(f"{how} {_when(taken['since'])} by note {one_line(taken['note'])}")
        if not taken["finished"]:
            said.append("Stopped half way: run its command again")
        if taken["grew_back"]:
            said.append("It grew back")
    return (
        f'<div class="mrow"><div class="mtags"><span class="muted">{". ".join(said)}</span></div>'
        f'<div class="mtext">{marked(entry["text"])}</div>{_where(entry)}</div>'
    )


def _taken_out(page: Mapping[str, Any]) -> str:
    out = ["<h2>Memory</h2>", _tabs("taken-out", {"taken-out": len(page["entries"])})]
    if page["cut"]:
        out.append(f'<p class="muted">{_n(page["cut"])} left out to keep the page small.</p>')
    out += [_out_row(e) for e in page["entries"]] or ['<p class="muted">Nothing is taken out.</p>']
    return "".join(out)


def _main(tab: str, answer: Mapping[str, Any]) -> str:
    if not answer["ok"]:
        out = ["<h2>Memory</h2>", _tabs(tab, {}), f'<p class="lead">{WORDS[answer["code"]]}</p>']
        if last := answer["last"]:
            c = last["counts"]
            out.append(
                f"<p>When it last answered, {_when(last['asked_at'])}: {_n(c['entries'])}, "
                f"{int(c['marked']):,} with a mark, {int(c['in_several_places']):,} in more than "
                f"one file, {int(c['always_loaded']):,} loaded at every start. They had been "
                f"read {_when(last['indexed_at'])}.</p>"
            )
        else:
            out.append('<p class="muted">There are no earlier counts.</p>')
        return "".join(out)
    page = answer["page"]
    if tab == "taken-out":
        return _taken_out(page)
    entries = page["entries"]
    worth = [e for e in entries if worth_a_look(e)]
    total = int(page["counts"]["entries"])
    title = f"Memory: {_n(len(worth))} worth a look" if tab == "worth" else "Memory"
    out = [
        f"<h2>{title}</h2>",
        f'<p class="muted">{_n(total)}, read {_when(page["indexed_at"])}. '
        "This page only shows: nothing on it changes a note.</p>",
        _tabs(tab, {"worth": len(worth), "all": total}),
        f'<p class="muted">{MARKS_ARE_GUESSES}</p>',
    ]
    out += [f'<p class="muted">{_e(said)}</p>' for said in _short(page)]
    if tab == "worth":
        out += [_card(e) for e in worth] or ['<p class="calm">Nothing is worth a look.</p>']
    else:
        out.append(_find(entries))
        out += [_row(e) for e in entries] or ['<p class="muted">There are no notes.</p>']
    return "".join(out)


# ---------------------------------------------------------------- the site
class MemorySite:
    def __init__(
        self,
        approvals: ApprovalsSite,
        socket_path: str | os.PathLike[str],
        *,
        timeout_s: float = TIMEOUT_S,
    ) -> None:
        """``approvals``: its front door, approver group and access log are this page's too."""
        self.approvals = approvals
        self.socket_path = socket_path
        self.timeout_s = timeout_s

    def _approver(self, client: str | None, headers: Any) -> str | None:
        """The approver's name, or None for everybody else."""
        gate = self.approvals.door()
        d = gate.approver(client, headers)
        return gate.subject(d.user or "") if d.allowed else None

    def menu(self, body: bytes, client: str | None, headers: Any) -> bytes:
        """``body``, a page of the hub, with the menu entry at the end of its menu for an
        approver.  The menu is not in the status document: it is nobody else's to know."""
        start = body.find(b"<nav><h1>")
        end = body.find(b"</nav>", start)
        if start < 0 or end < 0 or self._approver(client, headers) is None:
            return body
        return body[:end] + f'<a href="{PAGE}">Memory</a>'.encode() + body[end:]

    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], client: str | None, headers: Any
    ) -> tuple[int, str, bytes, dict[str, str]] | None:
        """The ``GET`` response of ``/memory``, or None when ``route`` is another."""
        if route != PAGE:
            return None
        user = self._approver(client, headers)
        if user is None:
            return 403, "text/plain; charset=utf-8", b"forbidden: memory\n", {}
        self.approvals.access_log.append(user, VIEW)
        tab = (urllib.parse.parse_qs(query).get("tab") or [""])[0]
        tab = tab if tab in _TABS else "worth"
        try:
            want = "taken-out" if tab == "taken-out" else "all"
            answer = ask(self.socket_path, want, timeout_s=self.timeout_s)
            main = _main(tab, answer)
        except Exception as exc:  # its class only: the message could quote a note
            print(f"hnx status serve: memory page: {type(exc).__name__}", file=sys.stderr)
            main = _main(tab, _failed("bad_answer"))
        html = shell_html(
            doc,
            "Memory",
            f'<div class="mem">{main}</div>',
            nav=nav_html(doc, live=True, private=True),
            head=f"<style>{CSS}</style>",
            tail=f"<script>{JS}</script>" if tab == "all" else "",
        )
        return (
            200,
            "text/html; charset=utf-8",
            html.encode("utf-8", "backslashreplace"),
            {"Content-Security-Policy": CSP},
        )
