# SPDX-License-Identifier: Apache-2.0
"""``/memory``: the entries of a memory index, read only (ADR-0070 step 4c, ``docs/status.md``).

The hub asks a small local helper (the reader) on a Unix socket when the page is opened, one
line of JSON each way, and holds the answer in memory only: no file, log line, error text or
state holds any of it.  The answer's ``page`` must pass
``schemas/status/memory_page.schema.json``.  A reader that cannot answer is a sentence on the
page with the last counts, never an error.

The text of an entry may be attacker-influenced: every string is drawn escaped with unseen
characters marked, as notes on Approvals are (:mod:`.mdsafe`).  The page is for the approver
group alone.  As it ships it has no form and no button, and its one script filters the list in
the browser.

With picking on (``--memory-pick``) each entry has a tick box and ``POST /memory/pick``, through
the hub's one door, asks the reader to make one proposal for the ticked ids.  The hub holds and
forwards no text there: ids, a target and the time of the index alone.  Nothing is changed by it:
the proposal is approved on Approvals and then run by a person.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import cache
from typing import Any

from homelabnext import paths

from . import door
from .approvals import ApprovalsSite
from .mdsafe import marked, one_line
from .render import _e, nav_html, shell_html, style_hash

__all__ = ["PAGE", "MemorySite", "ask", "propose"]

PAGE = "/memory"
VIEW = "memory"
#: the largest answer the hub takes from the reader
MAX_ANSWER = 5 * 1024 * 1024
#: how long the hub waits for the whole answer
TIMEOUT_S = 25.0
VIEW_PICK = "memory-pick"
#: how long the hub waits for a proposal: the reader asks the machine, then the broker
PICK_TIMEOUT_S = 45.0
#: the most entries of one press, and the largest form that holds them
MAX_PICKED = 50
MAX_FORM_BYTES = 4096
FIELDS = frozenset({"token", "action", "to", "entries", "seen", "tab"})
_ENTRY_ID = re.compile(r"[0-9a-f]{16}")
_SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_NOTE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,209}")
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
#: what a press on a button ended in, after "Nothing was made: ": the reader's codes above, the
#: folder machine's refusals of a note, the reader's on filing one, and ``away``
_NOT_MADE = {
    "changed": "a note is no longer as the page showed it. Run the scan again, then pick anew.",
    "at_source": "a deploy writes one of the notes, so it is changed at its source.",
    "not_received": "the target does not take notes from where one of them stands.",
    "front_matter": "front matter means nothing in another file, so it cannot be sent.",
    "already_there": "one of the notes stands in the target only.",
    "other": "the machine that keeps the notes could not make a proposal for these.",
    "off": "proposals from this page are not set up.",
    "too_many": "too many proposals in the last hour (at most 6). Try again later.",
    "denied": "the broker refused the proposal.",
    "asleep": "the machine that keeps the notes does not answer.",
    "refused": "the machine that keeps the notes turned the request down.",
    "bad_answer": "the answer about the notes could not be used.",
    "busy": "the notes are being asked for already. Try again in a moment.",
    "bad_request": "the request for the notes was not understood.",
    "away": "the helper on this hub that asks for the notes does not answer.",
}
#: the sentence of each way a press can end that made no proposal; ``unconfirmed``: nobody knows
SAID = {code: f"Nothing was made: {said}" for code, said in _NOT_MADE.items()}
SAID["unconfirmed"] = (
    "It is not known whether a proposal was made. Look on Approvals before you press again."
)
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


#: added with picking on, so that the page without it keeps its bytes
CSS_PICK = """
.mpickable{position:relative;padding-left:3rem}
.mtick{position:absolute;left:0;top:0;padding:.7rem .8rem;cursor:pointer}
.mtick input{width:1.2rem;height:1.2rem;margin:0;accent-color:var(--link)}
.mcard.picked,.mrow.picked{border-top-color:var(--link);border-right-color:var(--link);
border-bottom-color:var(--link)}.mrow.picked{border-left-color:var(--link)}
.mno{color:var(--mute);font-size:.86rem;margin:.35rem 0 0}
.mpickbar{position:sticky;bottom:0;padding:.5rem 0;background:var(--bg)}
.mbar{display:flex;flex-wrap:wrap;gap:.6rem 1rem;align-items:center;justify-content:space-between;
background:var(--panel);border:1px solid var(--link);border-radius:.4rem;padding:.65rem .9rem}
.mbtns{display:flex;flex-wrap:wrap;gap:.6rem}
.mpickbar button{font:inherit;min-height:2.6rem;padding:.3rem 1rem;background:var(--bg);
color:var(--ink);border:1px solid var(--line);border-radius:.3rem;cursor:pointer;white-space:nowrap}
.mpickbar #mem-send{color:var(--link);border-color:var(--link)}
.mpickbar #mem-out{color:var(--fail);border-color:var(--fail)}
.mpickbar button:disabled{opacity:.45;cursor:default}
.mmenu{margin:.4rem 0 0 auto;max-width:28rem;max-height:40vh;overflow:auto;background:var(--panel);
border:1px solid var(--line);border-radius:.4rem}
.mmenu p{margin:0;padding:.6rem .9rem}
.mpickbar .mmenu button{display:block;width:100%;text-align:left;background:none;border:0;
border-bottom:1px solid var(--line);border-radius:0;padding:.55rem .9rem;white-space:normal}
.mmenu span{display:block;color:var(--mute);font-size:.86rem}
@media (max-width:40rem){.mbtns{flex:1 0 100%}.mpickbar .mbtns button{flex:1;padding:.3rem .5rem}
.mmenu{max-width:none}}
"""

#: with picking on: the bar of the ticked entries and what its buttons put into the form.  It
#: asks for nothing; the browser posts the form.  The ids of a press that made nothing are ticked again
JS_PICK = """(function(){
var form=document.getElementById("mem-pick");
if(!form){return;}
function id(x){return document.getElementById(x);}
function all(s){return Array.prototype.slice.call(document.querySelectorAll(s));}
var bar=id("mem-bar"),menu=id("mem-menu"),send=id("mem-send"),out=id("mem-out"),
boxes=all(".mpick"),targets=all("[data-to]"),sent=false;
function picked(){return boxes.filter(function(b){return b.checked;});}
function words(t){return t?t.split(" "):[];}
function open(yes){menu.hidden=!yes;send.setAttribute("aria-expanded",yes?"true":"false");}
function draw(){var p=picked(),n=p.length,gone=0,many=n>50,any=false;
boxes.forEach(function(b){var r=b.closest(".mpickable");r.classList.toggle("picked",b.checked);
if(b.checked&&r.hidden){gone+=1;}});
bar.hidden=!n;if(!n||many){open(false);}
id("mem-picked").textContent=n+(n===1?" note":" notes")+" picked"+
(gone?", "+gone+" of them hidden by the search":"")+(many?". At most 50 in one press.":"");
send.disabled=out.disabled=many;
targets.forEach(function(t){var from=words(t.getAttribute("data-takes"));
var ok=n>0&&p.every(function(b){var at=words(b.getAttribute("data-from"));
return at.length>0&&at.every(function(s){return from.indexOf(s)>=0;});});
t.hidden=!ok;if(ok){any=true;}});
id("mem-none").hidden=any;}
form.addEventListener("change",draw);
var find=id("mem-find");
if(find){find.addEventListener("input",draw);find.addEventListener("change",draw);}
send.addEventListener("click",function(){open(menu.hidden);});
id("mem-clear").addEventListener("click",function(){boxes.forEach(function(b){b.checked=false;});draw();});
all("[data-action]").forEach(function(b){b.addEventListener("click",function(){
form.elements.action.value=b.getAttribute("data-action");
form.elements.to.value=b.getAttribute("data-to")||"";
form.elements.entries.value=picked().map(function(x){return x.getAttribute("data-id");}).join(" ");});});
form.addEventListener("submit",function(e){
if(sent||!form.elements.entries.value){e.preventDefault();return;}sent=true;
try{sessionStorage.setItem("mem-picked",form.elements.entries.value);}catch(x){}});
window.addEventListener("pageshow",function(){sent=false;draw();});
try{var kept=form.hasAttribute("data-again")?words(sessionStorage.getItem("mem-picked")):[];
sessionStorage.removeItem("mem-picked");
boxes.forEach(function(b){if(kept.indexOf(b.getAttribute("data-id"))>=0){b.checked=true;}});}catch(x){}
draw();
})();"""


def _sha(text: str) -> str:
    return (
        "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    )


def _policy(css: str, scripts: str, form_action: str) -> str:
    return (
        f"default-src 'none'; style-src {style_hash()} {_sha(css)}; script-src {scripts}; "
        f"img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action {form_action}"
    )


#: the hub's policy, with this page's own style and script by hash: it may fetch and post nothing
CSP = _policy(CSS, _sha(JS), "'none'")
#: with picking on, its one form may be posted to the hub itself
CSP_PICK = _policy(CSS + CSS_PICK, f"{_sha(JS)} {_sha(JS_PICK)}", "'self'")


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


def _exchange(
    socket_path: str | os.PathLike[str],
    request: Mapping[str, Any],
    *,
    timeout_s: float,
    timer: Callable[[], float],
) -> tuple[bytes | None, bool]:
    """One line to the reader and its one line back, without the newline's check: ``(bytes,
    sent)``, the bytes None for what cannot be used.  ``sent``: whether the request may have left,
    which is all that is known of a reader that then did not answer (empty bytes)."""
    deadline = timer() + timeout_s
    chunks: list[bytes] = []
    size, ended, sent = 0, False, False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:

            def left() -> None:
                rest = deadline - timer()
                if rest <= 0:
                    raise TimeoutError
                sock.settimeout(rest)

            left()
            sock.connect(os.fspath(socket_path))
            sent = True
            sock.sendall(json.dumps(request).encode("ascii") + b"\n")
            while not ended:
                left()
                chunk = sock.recv(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_ANSWER:
                    return None, sent
                chunks.append(chunk)
                ended = b"\n" in chunk
    except OSError:  # not there, gone, or too slow
        return b"", sent
    raw = b"".join(chunks)
    if raw and (not ended or raw.index(b"\n") != len(raw) - 1):  # cut off, or more than one line
        return None, sent
    return raw, sent


def ask(
    socket_path: str | os.PathLike[str],
    want: str,
    *,
    timeout_s: float = TIMEOUT_S,
    timer: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """The reader's answer to ``{"want": want}``: ``{ok: true, asked_at, page}``, or ``{ok: false,
    code, last}`` with a code of :data:`WORDS`.  Never raises for what the socket does or says."""
    raw, _ = _exchange(socket_path, {"want": want}, timeout_s=timeout_s, timer=timer)
    if raw is None:
        return _failed("bad_answer")
    return _checked(raw, want) if raw else _failed("away")


def propose(
    socket_path: str | os.PathLike[str],
    action: str,
    to: str,
    entries: list[str],
    *,
    timeout_s: float = PICK_TIMEOUT_S,
    timer: Callable[[], float] = time.monotonic,
) -> tuple[str, str]:
    """Ask the reader for one proposal: ``("made", note name)``, or ``(code, "")`` with a code of
    :data:`SAID`.  Never raises for what the socket does or says."""
    request: dict[str, Any] = {"want": "propose", "action": action, "entries": entries}
    if action == "send":
        request["to"] = to
    raw, sent = _exchange(socket_path, request, timeout_s=timeout_s, timer=timer)
    unknown = ("unconfirmed" if sent else "away"), ""
    if not raw:
        return unknown
    try:
        answer = json.loads(raw.decode("utf-8"))
        if answer["ok"] is True:
            name = answer["name"]
            return ("made", name) if _NOTE_NAME.fullmatch(name) else unknown
        if answer["ok"] is False and answer["code"] in SAID:
            return answer["code"], ""
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    return unknown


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


def _tick(entry: Mapping[str, Any]) -> tuple[str, str]:
    """With picking on: what an entry gets before and after what it shows.  A tick box, or for an
    entry that only a deploy writes the sentence why there is none.  ``data-from``: where it
    stands, empty for front matter, which cannot be sent."""
    if all("managed_by" in p for p in entry["places"]):
        return "", '<p class="mno">Only a deploy writes this: change it at its source.</p>'
    sources = sorted({p["source"] for p in entry["places"]})
    where = "" if entry["kind"] == "frontmatter" else " ".join(sources)
    return (
        '<label class="mtick"><input type="checkbox" class="mpick" aria-label="Pick this note" '
        f'data-id="{_e(entry["id"])}" data-from="{_e(where)}"></label>'
    ), ""


def _card(entry: Mapping[str, Any], pick: bool = False) -> str:
    said, colour = _mark(entry) or (_several(entry), "link")
    also = _several(entry) if _mark(entry) else ""
    before, after = _tick(entry) if pick else ("", "")
    return (
        f'<div class="mcard k-{colour}{" mpickable" if pick else ""}">{before}<div class="mtop">'
        f'<span class="mwhy">{_e(said)}</span>'
        + (f"<span>{_e(also)}</span>" if also else "")
        + f'<span class="mload">{_loaded(entry)}</span></div>'
        f'<div class="mtext">{marked(entry["text"])}</div>{_where(entry)}{after}</div>'
    )


def _row(entry: Mapping[str, Any], pick: bool = False) -> str:
    tags = []
    if mark := _mark(entry):
        tags.append(f'<span class="mtag k-{mark[1]}">{_e(mark[0])}</span>')
    if several := _several(entry):
        tags.append(f'<span class="mtag k-link">{_e(several)}</span>')
    tags.append(f'<span class="muted">{_loaded(entry)}</span>')
    sources = " ".join(sorted({p["source"] for p in entry["places"]}))
    before, after = _tick(entry) if pick else ("", "")
    return (
        f'<div class="mrow{" mpickable" if pick else ""}" data-src="{_e(sources)}" '
        f'data-loaded="{int(entry["always_loaded"])}">{before}'
        f'<div class="mtags">{"".join(tags)}</div>'
        f'<div class="mtext">{marked(entry["text"])}</div>{_where(entry)}{after}</div>'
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


def _bar(targets: list[Mapping[str, Any]]) -> str:
    """The bar of the picked entries, and the list of the sources that can receive: hidden until
    the script, which they need, shows them."""
    options = []
    for target in targets:
        said = "Adds the notes there and takes them out where they are."
        if target["always_loaded"]:
            said += " Loaded at every start there."
        options.append(
            f'<button type="submit" data-action="send" data-to="{_e(target["source"])}" '
            f'data-takes="{_e(" ".join(target["from"]))}" hidden>'
            f"<b>{_e(target['source'])}</b><span>{said}</span></button>"
        )
    return (
        '<div class="mpickbar" id="mem-bar" hidden><div class="mbar">'
        '<b id="mem-picked" role="status"></b><span class="mbtns">'
        '<button type="button" id="mem-send" aria-expanded="false">Send to &#9662;</button>'
        '<button type="submit" id="mem-out" data-action="take-out">Take out</button>'
        '<button type="button" id="mem-clear">Clear</button></span></div>'
        f'<div class="mmenu" id="mem-menu" hidden>{"".join(options)}'
        '<p class="muted" id="mem-none">No source can take all of these.</p></div></div>'
    )


def _form(
    token: str, seen: str, tab: str, again: bool, rows: list[str], targets: list[Mapping[str, Any]]
) -> str:
    """The entries inside the one form.  Its first button is disabled, so that Enter on a tick
    box presses nothing."""
    hidden = "".join(
        f'<input type="hidden" name="{name}" value="{_e(value)}">'
        for name, value in (
            ("token", token),
            ("seen", seen),
            ("tab", tab),
            ("action", ""),
            ("to", ""),
            ("entries", ""),
        )
    )
    return (
        f'<form method="post" action="{door.PICK}" id="mem-pick" autocomplete="off"'
        f"{' data-again' if again else ''}>"
        f'<button type="submit" disabled hidden></button>{hidden}{"".join(rows)}'
        f"{_bar(targets)}</form>"
    )


def _said(query: Mapping[str, list[str]]) -> str:
    """The sentence of the press that led here; empty for none and for a word that is none."""
    code = (query.get("said") or [""])[0]
    if code in SAID:
        return f'<p class="lead" role="status">{SAID[code]}</p>'
    count = (query.get("n") or [""])[0]
    if code != "made" or not re.fullmatch(r"[1-9][0-9]?", count) or int(count) > MAX_PICKED:
        return ""
    return (
        f'<p class="lead" role="status">One proposal was made for {_n(count)}. '
        '<a href="/approvals">Approve or deny it on Approvals.</a></p>'
    )


def _main(
    tab: str, answer: Mapping[str, Any], token: str = "", said: str = "", again: bool = False
) -> str:
    """``token``: of the form, with picking on; ``said``: what the last press ended in;
    ``again``: it made nothing, so its ticks come back."""
    if not answer["ok"]:
        lead = f'<p class="lead">{WORDS[answer["code"]]}</p>'
        out = ["<h2>Memory</h2>", said, _tabs(tab, {}), lead]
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
    does = (
        "Pressing a button makes one proposal. Nothing changes until you approve it on "
        "Approvals and it is run."
        if token
        else "This page only shows: nothing on it changes a note."
    )
    out = [
        f"<h2>{title}</h2>",
        said,
        f'<p class="muted">{_n(total)}, read {_when(page["indexed_at"])}. {does}</p>',
        _tabs(tab, {"worth": len(worth), "all": total}),
        f'<p class="muted">{MARKS_ARE_GUESSES}</p>',
    ]
    out += [f'<p class="muted">{_e(said)}</p>' for said in _short(page)]
    if tab == "worth":
        draw, shown, none = _card, worth, '<p class="calm">Nothing is worth a look.</p>'
    else:
        out.append(_find(entries))
        draw, shown, none = _row, entries, '<p class="muted">There are no notes.</p>'
    if token and shown:
        rows = [draw(e, True) for e in shown]
        out.append(_form(token, page["indexed_at"], tab, again, rows, page.get("targets") or []))
    else:
        out += [draw(e) for e in shown] or [none]
    return "".join(out)


# ---------------------------------------------------------------- the site
class MemorySite:
    def __init__(
        self,
        approvals: ApprovalsSite,
        socket_path: str | os.PathLike[str],
        *,
        timeout_s: float = TIMEOUT_S,
        pick: bool = False,
    ) -> None:
        """``approvals``: its front door, approver group and access log are this page's too.
        ``pick``: the tick boxes and ``POST /memory/pick``."""
        self.pick = pick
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
        asked = urllib.parse.parse_qs(query)
        tab = (asked.get("tab") or [""])[0]
        tab = tab if tab in _TABS else "worth"
        said = _said(asked) if self.pick else ""
        again = (asked.get("said") or [""])[0] in SAID
        try:
            want = "taken-out" if tab == "taken-out" else "all"
            answer = ask(self.socket_path, want, timeout_s=self.timeout_s)
            token = ""
            if self.pick and answer["ok"] and tab != "taken-out":
                seen = answer["page"]["indexed_at"]
                token = self.approvals.door().item_token(door.PICK, VIEW, seen, user)
            main = _main(tab, answer, token, said, again)
        except Exception as exc:  # its class only: the message could quote a note
            print(f"hnx status serve: memory page: {type(exc).__name__}", file=sys.stderr)
            main = _main(tab, _failed("bad_answer"), said=said)
        scripts = f"<script>{JS}</script>" if tab == "all" else ""
        headers = {"Content-Security-Policy": CSP}
        if self.pick:
            if tab != "taken-out":
                scripts += f"<script>{JS_PICK}</script>"
            # under the hub's ``no-referrer`` a browser posts ``Origin: null``
            headers = {"Content-Security-Policy": CSP_PICK, "Referrer-Policy": "same-origin"}
        html = shell_html(
            doc,
            "Memory",
            f'<div class="mem">{main}</div>',
            nav=nav_html(doc, live=True, private=True),
            head=f"<style>{CSS}{CSS_PICK if self.pick else ''}</style>",
            tail=scripts,
        )
        return (
            200,
            "text/html; charset=utf-8",
            html.encode("utf-8", "backslashreplace"),
            headers,
        )

    # ---------------------------------------------------------------- POST /memory/pick
    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> door.Response:
        return self.approvals.door().refuse_host(client, headers, VIEW_PICK, code, reason)

    def write(
        self, client: str | None, headers: Any, read_body: Callable[[int], bytes]
    ) -> door.Response:
        """One press: one proposal for the picked entries, and ``303`` back to the page with what
        came of it, so that a reload asks nothing again."""
        gate = self.approvals.door()
        attempt = gate.attempt(client, headers)
        f = attempt.form(
            VIEW_PICK, read_body, max_bytes=MAX_FORM_BYTES, fields=FIELDS, required=FIELDS
        )
        if not isinstance(f, dict):
            return f
        action, to, seen = f["action"], f["to"], f["seen"]
        if not gate.item_token_ok(f["token"], door.PICK, VIEW, seen, attempt.user):
            return attempt.refuse(403, VIEW_PICK, door.STALE_FORM)
        if action not in ("take-out", "send"):
            return attempt.refuse(400, VIEW_PICK, "an action is take-out or send")
        attempt.log["action"] = action
        if not (_SOURCE_ID.fullmatch(to) if action == "send" else to == ""):
            return attempt.refuse(400, VIEW_PICK, "a send names one source, a take-out none")
        if f["tab"] not in ("worth", "all"):
            return attempt.refuse(400, VIEW_PICK, "a tab is worth or all")
        entries = f["entries"].split(" ")
        if (
            not all(_ENTRY_ID.fullmatch(e) for e in entries)
            or len(entries) > MAX_PICKED
            or len(set(entries)) != len(entries)
        ):
            return attempt.refuse(400, VIEW_PICK, f"1 to {MAX_PICKED} different entry ids")
        code, name = propose(self.socket_path, action, to, entries)
        self.approvals.access_log.append(
            attempt.user,
            VIEW_PICK,
            outcome=code,
            action=action,
            count=str(len(entries)),
            note=name,
        )
        back = {"tab": "all"} if f["tab"] == "all" else {}
        where = f"{PAGE}?" + urllib.parse.urlencode({**back, "said": code, "n": len(entries)})
        return 303, "text/plain; charset=utf-8", b"see the memory page\n", {"Location": where}
