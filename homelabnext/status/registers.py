# SPDX-License-Identifier: Apache-2.0
"""The register pages of the status hub: Kanban, Lessons, Runbooks and Invariants.

``hnx status serve --registers DIR`` serves four read-only, server-rendered pages (no script,
the hub's own stylesheet) from YAML register files in ``DIR``:

======================  ==================  ======================================================
``/kanban``             ``kanban.yml``      cards by column (projects with their steps, step cards,
                                            blocked, to do, in progress); ``?status=done`` is the
                                            archive
``/lessons``            ``lessons.yml``     the lessons-learned register: symptom, root cause,
                                            controls, status, recurrences, systems
``/runbooks``           ``runbooks.yml``    checklists whose every step has its own verify, plus the
                                            lessons sharing the runbook's systems
``/invariants``         ``invariants.yml``  statement, observable, expected, with the live
                                            pass/fail of ``invariants.results.json`` and one
                                            line from ``detection-checks.json``
======================  ==================  ======================================================

The first Kanban column (``rfi``, "Open RFIs/Tasks") is not in ``kanban.yml``: it is the vault's
open tasks and approved items, read from ``rfi-feed.json`` in the same directory (the document
:mod:`homelabnext.status.rfi_feed` exports, soonest LTOV first and then the approved items oldest
first).  A feed that is missing, unreadable, malformed, an error document or older than
:data:`RFI_STALE_AFTER_S` makes the column say "not measured" with the reason and the age of what it
last had, never an empty column.  The rest of the board does not depend on it.

``meta.json`` (``{"commit", "fetched_at"}``) says which git commit the files are a snapshot of
and when they were fetched; every page shows both and a loud STALE banner when the snapshot is
older than :data:`STALE_AFTER_S`.  The pages are withheld (ADR-0033 decision 8): private group,
``red``, only through the trusted front door; they are in no public view.

Filters are query-string only, and the only form is a ``GET`` search box back to the same page
(these routes send ``form-action 'self'``; there is still no script): ``?q=`` text search,
``?status=`` (the column on Kanban, the kind on Runbooks, the verdict on Invariants),
``?system=`` (Lessons, Runbooks), ``?pillar=`` (Invariants), ``?owner=`` (Kanban), ``?id=`` (one
record, opened), and ``?page=``.  A page holds at most :data:`PAGE_SIZE` records.

An optional ``questions.yml`` (:mod:`homelabnext.status.questions`) adds the questions to the owner
to ``/kanban``, and ``/kanban?question=`` shows one; this module only reads them.  A hub that takes
answers draws that page with a form (:mod:`homelabnext.status.answers`).

An optional ``scopes.yml`` splits the Lessons into named scopes (for example two generations of
one estate) so the page can lead with the work that is still live; see :class:`_ScopeRules` for
the shape and :func:`_scope_of` for the four-step rule.  Without it, or when it is malformed,
nothing is scoped and nothing is hidden.

Reading: each file is parsed once with the repository's budgeted unique-key loader (a file above
:data:`MAX_FILE_BYTES` is refused unread) and cached by (mtime, size, inode); a request never
re-parses an unchanged file.  A file that is missing or malformed gives *its* page an error
banner and nothing else a failure.  Every value is HTML-escaped; the inline markup the registers
carry in prose (``<code>``, ``<strong>``) is re-allowed by a fixed tag list, and everything else,
links included, is shown as text.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import functools
import html
import json
import re
import threading
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader

from . import rfi_feed
from .hud_words import broken_words, plain_reason
from .mapping import deciding_line
from .render import _e, nav_html, shell_html, style_hash

__all__ = ["MAX_FILE_BYTES", "PAGE_SIZE", "ROUTES", "STALE_AFTER_S", "RegistersSite"]

Response = tuple[int, str, bytes, dict[str, str]]
HTML = "text/html; charset=utf-8"
#: the hub's CSP with a form allowed to ``GET`` back to the hub (the search box); still no script
CSP = (
    f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
_PAGE_HEADERS = {"Content-Security-Policy": CSP}
ROUTES = ("/kanban", "/lessons", "/runbooks", "/invariants")
#: the design decisions as ``hnx registers adr`` writes them: no page, read by the phone app
DECISIONS = "decisions"
#: what the lab asks its owner, optional: read by the phone app and shown on ``/kanban``
QUESTIONS = "questions"
FILES = {
    DECISIONS: "adr.json",
    QUESTIONS: "questions.yml",
    "/kanban": "kanban.yml",
    "/lessons": "lessons.yml",
    "/runbooks": "runbooks.yml",
    "/invariants": "invariants.yml",
}
RESULTS_FILE = "invariants.results.json"
#: optional: what the harmless alarm tests (``hnx exercise check``) answered, collected by the site, one row per test
CHECKS_FILE = "detection-checks.json"
CHECKS_SCHEMA = "hnx-detection-results/v1"
#: the test that must stay silent: an alarm for it would mean the alarm says yes to everything
CONTROL_CHECKS = ("dns-reserved",)
MAX_CHECK_ROWS = 2000
#: the verdicts that are an answer; any other means that the run could not measure
_ANSWERS = ("caught", "seen_other", "missed")
SCOPES_FILE = "scopes.yml"
META_FILE = "meta.json"
MAX_FILE_BYTES = 16 * 1024 * 1024
#: the RFI feed's file name, and how old its content may be before the column is "not measured"
RFI_FILE = rfi_feed.FEED_FILE
RFI_COLUMN = "rfi"
RFI_STALE_AFTER_S = 2 * 3600
MAX_META_BYTES = 64 * 1024
#: a snapshot older than this is shown with a loud STALE banner
STALE_AFTER_S = 2 * 3600
PAGE_SIZE = 25
NEW_DAYS = 7  # "new" on the Lessons page: dated within this many days
MAX_SCOPES = 8
MAX_GLOBS = 200
KANBAN_PAGE_SIZE = 40
#: runbooks per page: each carries its checklist and up to 30 lessons, 18 kB a row, so 20 keep
#: a page under 400 kB on the real register
RUNBOOK_PAGE_SIZE = 20
#: cards drawn per board column; the rest are one link away (``?status=<column>``)
KANBAN_COLUMN_CAP = 30
#: a card or a project with no closed step this old is "watch" (class ``age-1``) ...
AGE_WATCH_DAYS = 14
#: ... and this old is "act" (class ``age-3``)
AGE_ACT_DAYS = 30
MAX_TEXT = 20_000
MAX_Q = 100
_VALUE = re.compile(r"[A-Za-z0-9._:/@ -]{1,64}")
_SCOPE_ID = re.compile(r"[a-z][a-z0-9-]{0,23}")
_SCOPE_GLOB = re.compile(r"[a-z0-9.*-]{1,64}")
_SCOPE_FIELD = re.compile(r"[a-z][a-z0-9_]{0,31}")
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_ALLOWED_TAG = re.compile(r"</?(?:code|strong|b|em|i)>")
_STRIP_TAG = re.compile(r"</?a\b[^>]*>", re.IGNORECASE)
_CLASS = {
    "controlled": "ok", "partial": "warn", "open": "fail", "retired": "unknown",
    "grandfathered": "unknown", "pass": "ok", "fail": "fail", "error": "warn",
    "never-run": "unknown", "untested": "unknown", "deferred": "unknown", "done": "ok", "blocked": "fail",
    "progress": "warn", "todo": "unknown"
}  # fmt: skip
INVARIANT_STATUSES = ("pass", "fail", "error", "never-run", "untested", "deferred")
#: what each verdict means on the page
_VERDICT_WORDS = {
    "pass": "HOLDS", "fail": "BROKEN", "error": "COULD NOT MEASURE", "never-run": "NEVER RUN",
    "untested": "NOT CHECKED YET", "deferred": "ON HOLD",
}  # fmt: skip
#: the same behind a count ("3 holding")
_COUNT_WORDS = {s: w.lower() for s, w in _VERDICT_WORDS.items()} | {"pass": "holding"}
DEFAULT_COLUMNS = (
    ("rfi", "Open RFIs/Tasks"), ("blocked", "Blocked"), ("todo", "To Do"),
    ("progress", "In Progress"), ("partial", "Projects (partial)"), ("done", "Archive"),
)  # fmt: skip


# --- text helpers ----------------------------------------------------------------------------


def _t(v: Any, limit: int = MAX_TEXT) -> str:
    """Any YAML value as bounded plain text."""
    if v is None:
        return ""
    if isinstance(v, str):
        s = v
    elif isinstance(v, (list, tuple)):
        s = "\n".join(_t(x, limit) for x in v)
    elif isinstance(v, Mapping):
        s = "; ".join(f"{k}: {_t(x, limit)}" for k, x in v.items())
    else:
        s = str(v)
    return s if len(s) <= limit else s[:limit] + " ... (truncated)"


def _words(v: Any) -> str:
    """A title as one short line of plain words: the board's few tags taken out, not drawn."""
    text = " ".join(html.unescape(_ALLOWED_TAG.sub("", _t(v, 200))).split())
    return text if len(text) <= 90 else text[:89] + "\u2026"


def _inline(v: Any) -> str:
    """Escaped text that keeps a fixed list of formatting tags (``<code>`` ``<strong>`` ``<b>``
    ``<em>`` ``<i>``, no attributes); links lose their tag and keep their text, and every other
    tag or character is escaped.  Entities already in the source (``&amp;``) are read first so
    they are not escaped twice."""
    s = _STRIP_TAG.sub("", html.unescape(_t(v)))
    out, pos = [], 0
    for m in _ALLOWED_TAG.finditer(s):
        out.append(html.escape(s[pos : m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(html.escape(s[pos:]))
    return _balance("".join(out))


def _balance(s: str) -> str:
    """Close any allowed tag left open and drop a close with no open, so one card's stray tag
    cannot reshape the page around it."""
    stack: list[str] = []
    out, pos = [], 0
    for m in re.finditer(r"<(/?)(code|strong|b|em|i)>", s):
        out.append(s[pos : m.start()])
        pos = m.end()
        closing, name = m.group(1) == "/", m.group(2)
        if not closing:
            stack.append(name)
            out.append(m.group(0))
        elif name in stack:
            while stack:
                top = stack.pop()
                out.append(f"</{top}>")
                if top == name:
                    break
    out.append(s[pos:])
    out.extend(f"</{n}>" for n in reversed(stack))
    return "".join(out)


def _paras(v: Any) -> str:
    """Escaped plain text as paragraphs (a blank line splits, a newline breaks)."""
    s = _t(v).strip()
    if not s:
        return '<p class="muted">not recorded</p>'
    return "".join(
        "<p>" + "<br>".join(_e(line) for line in block.split("\n")) + "</p>"
        for block in re.split(r"\n\s*\n", s)
    )


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else ([] if v is None else [v])


def _badge(text: str, cls: str | None = None) -> str:
    return f'<span class="s {_CLASS.get(cls or text, "unknown")}">{_e(text)}</span>'


def _field(label: str, body_html: str) -> str:
    return f"<h4>{_e(label)}</h4>{body_html}"


def _ul(items: Sequence[Any], render: Callable[[Any], str] = _inline) -> str:
    return "<ul>" + "".join(f"<li>{render(i)}</li>" for i in items) + "</ul>" if items else ""


# --- query -----------------------------------------------------------------------------------


def _params(query: str) -> dict[str, str]:
    """Single-valued, shape-checked parameters; anything else is ignored.  ``q`` is free text
    (bounded, control characters dropped); it is only ever searched and escaped."""
    out: dict[str, str] = {}
    for k, vals in urllib.parse.parse_qs(query, keep_blank_values=False).items():
        if len(vals) != 1:
            continue
        v = vals[0]
        if k == "q":
            v = "".join(c for c in v if c.isprintable())[:MAX_Q].strip()
            if v:
                out["q"] = v
        elif k == "page":
            if v.isdigit() and len(v) <= 6:
                out["page"] = v
        elif k in ("status", "system", "id", "pillar", "owner", "scope", "question") and (
            _VALUE.fullmatch(v)
        ):
            out[k] = v.strip().lower() if k in ("owner", "scope") else v.strip()
    return out


def _href(route: str, params: Mapping[str, str], **change: str | None) -> str:
    merged = {**params, **change}
    q = urllib.parse.urlencode({k: v for k, v in merged.items() if v})
    return f"{route}?{q}" if q else route


def _id_key(cid: str) -> tuple[int, str, int, str]:
    """Sort key for ids like ``N-2`` < ``N-10``; an id without a number sorts after, by string."""
    m = re.fullmatch(r"(.*?)-?(\d+)", cid)
    return (0, m.group(1), int(m.group(2)), cid) if m else (1, cid, 0, cid)


def _chips(
    route: str,
    params: Mapping[str, str],
    key: str,
    counts: Mapping[str, int],
    limit: int = 40,
    order: Sequence[str] = (),
    words: Mapping[str, str] | None = None,
) -> str:
    """Filter links for ``key``: ``all`` and one per value (most frequent first), the active
    one in bold.  ``words``: what a value is called on the page, when not itself."""
    if not counts:
        return ""
    cur = params.get(key, "")
    parts = [f'<span class="muted">{_e(key)}:</span> ']
    shown = list(order) or [v for v, _ in Counter(counts).most_common(limit)]
    if cur and cur not in shown:
        shown.append(cur)
    for v in ("", *shown):
        said = (words or {}).get(v) or v
        label = f"{said} ({counts[v]})" if v and v in counts else (said or "all")
        if cur == v:
            parts.append(f"<b>{_e(label)}</b>")
        else:
            href = _href(route, params, **{key: v or None, "page": None, "id": None})
            parts.append(f'<a href="{_e(href)}">{_e(label)}</a>')
    return f'<div class="chips">{"".join(parts)}</div>'


def _paginate(rows: list, params: Mapping[str, str], size: int) -> tuple[list, int, int]:
    pages = max(1, -(-len(rows) // size))
    page = min(max(int(params.get("page", "1") or 1), 1), pages)
    return rows[(page - 1) * size : page * size], page, pages


def _pager(route: str, params: Mapping[str, str], page: int, pages: int, total: int, size: int):
    first = (page - 1) * size + 1 if total else 0
    last = min(page * size, total)
    nav = []
    if page > 1:
        nav.append(f'<a href="{_e(_href(route, params, page=str(page - 1)))}">previous</a>')
    if page < pages:
        nav.append(f'<a href="{_e(_href(route, params, page=str(page + 1)))}">next</a>')
    return (
        f'<p class="muted">{total} records, showing {first}-{last} (page {page} of {pages})'
        f"{' &middot; ' if nav else ''}{' &middot; '.join(nav)}</p>"
    )


_FILTERS = ("q", "status", "system", "id", "pillar", "owner", "scope")


def _search(route: str, params: Mapping[str, str], placeholder: str) -> str:
    """The search box: a ``GET`` form to the page's own route that keeps the active filters
    (never the page or the opened record)."""
    keep = "".join(
        f'<input type="hidden" name="{k}" value="{_e(params[k])}">'
        for k in ("status", "system", "pillar", "owner", "scope")
        if k in params
    )
    return (
        f'<form class="search" method="get" action="{_e(route)}">{keep}'
        f'<input type="search" name="q" value="{_e(params.get("q", ""))}" maxlength="{MAX_Q}" '
        f'placeholder="{_e(placeholder)}" aria-label="{_e(placeholder)}">'
        "<button>Search</button></form>"
    )


def _answer(lines: Sequence[tuple[str, str]]) -> str:
    """The page header: one labelled line per question the page answers.  The label is escaped
    here; the value is HTML the caller has already escaped."""
    rows = "".join(f"<div><i>{_e(label)}</i> {body}</div>" for label, body in lines)
    return f'<div class="answer">{rows}</div>'


def _stat(label: str, value: int | str, state: str, meaning: str, href: str) -> str:
    """One tile: a count is never shown without its name and one line of what it means."""
    st = state if state in ("ok", "warn", "fail", "unknown", "stale") else "unknown"
    return (
        f'<a class="stat {st}" href="{_e(href)}"><b>{_e(value)}</b>{_e(label)}'
        f"<span>{_e(meaning)}</span></a>"
    )


def _stats(items: Sequence[str]) -> str:
    return f'<div class="stats">{"".join(items)}</div>' if items else ""


def _days(date_text: Any, now: float) -> int | None:
    """Whole days from a ``YYYY-MM-DD`` text to ``now`` (UTC), or None when it is not a date."""
    s = _t(date_text, 20)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return None
    try:
        then = dt.date.fromisoformat(s)
    except ValueError:
        return None
    return (dt.datetime.fromtimestamp(now, dt.UTC).date() - then).days


def _age_text(days: int) -> str:
    if days < 1:
        return "today"
    if days < AGE_WATCH_DAYS:
        return f"{days} d"
    if days < 90:
        return f"{days // 7} wk"
    return f"{days // 30} mo"


def _age_badge(days: int | None, *, ago: bool = False) -> str:
    """How old, as ``today`` / ``3 d`` / ``5 wk`` / ``4 mo``; coloured ``age-1`` from
    :data:`AGE_WATCH_DAYS` days and ``age-3`` from :data:`AGE_ACT_DAYS`.  Empty for no date."""
    if days is None:
        return ""
    cls = "age-3" if days >= AGE_ACT_DAYS else "age-1" if days >= AGE_WATCH_DAYS else ""
    text = _age_text(days) + (" ago" if ago and days >= 1 else "")
    return f'<span class="{cls}">{text}</span>' if cls else f"<span>{text}</span>"


def _choice_chips(
    route: str,
    params: Mapping[str, str],
    key: str,
    name: str,
    items: Sequence[tuple[str | None, str]],
    current: str | None,
) -> str:
    """Links that each set ``key`` to one value (``None`` clears it), in the given order, the
    current one in bold."""
    parts = [f'<span class="muted">{_e(name)}:</span> ']
    for value, text in items:
        if value == current:
            parts.append(f"<b>{_e(text)}</b>")
        else:
            href = _href(route, params, **{key: value, "page": None, "id": None})
            parts.append(f'<a href="{_e(href)}">{_e(text)}</a>')
    return f'<div class="chips">{"".join(parts)}</div>'


def _recurrences(d: Mapping[str, Any]) -> int:
    try:
        return max(0, int(d.get("recurrences") or 0))
    except (TypeError, ValueError):
        return 0


def _status_rank(status: str, order: Mapping[str, int]) -> int:
    return {"open": 0, "partial": 1}.get(status, 2 + order.get(status, 0))


def _scope_rules_note(rules: _ScopeRules) -> str:
    """The rule the page applies, and the patterns loaded, so the page states how it sorts."""
    rows = []
    for sc in rules.scopes:
        bits = [f"systems: {', '.join(sc.globs) or 'none'}"]
        if sc.since:
            bits.append(f"since {sc.since}")
        if sc.dim:
            bits.append("dimmed")
        rows.append(
            f"<li><b>{_e(sc.label)}</b> (<code>{_e(sc.id)}</code>): {_e('; '.join(bits))}</li>"
        )
    fld = f"field <code>{_e(rules.field)}</code> naming a scope" if rules.field else "no field"
    return (
        "<details><summary>How lessons are sorted into scopes</summary>"
        "<p>For one lesson, the first hit wins:</p><ol>"
        f"<li>Explicit field: {fld}.</li>"
        "<li>System tag: the first scope, in the order below, with a pattern matching one of the "
        "lesson's systems (lower case, <code>_</code> equals <code>-</code>).</li>"
        "<li>Date: the first scope whose since date is on or before the lesson's date.</li>"
        f"<li>Fallback: <code>{_e(rules.fallback)}</code>.</li></ol>"
        f"<p>Default view: <code>{_e(rules.default)}</code>.</p><ul>{''.join(rows)}</ul></details>"
    )


def _filter_note(route: str, params: Mapping[str, str]) -> str:
    active = {k: v for k, v in params.items() if k in _FILTERS}
    if not active:
        return ""
    shown = ", ".join(f"{_e(k)} = <code>{_e(v)}</code>" for k, v in active.items())
    return f'<p>Filtered by {shown} &middot; <a href="{_e(route)}">clear</a></p>'


# --- reading ---------------------------------------------------------------------------------


class RegisterError(Exception):
    """A register file that cannot be shown; the message is the page's banner."""


@dataclass(frozen=True)
class _Row:
    d: Mapping[str, Any]
    hay: str  # lower-cased text of the record, the ``?q=`` search target


@dataclass(frozen=True)
class _Loaded:
    rows: tuple[_Row, ...]
    extra: Mapping[str, Any]


def _hay(d: Mapping[str, Any]) -> str:
    return _t(d, 8000).lower()


def _read_bounded(path: Path, limit: int) -> bytes:
    try:
        size = path.stat().st_size
        if size > limit:
            raise RegisterError(f"{path.name} is {size} bytes, above the {limit} byte limit")
        with path.open("rb") as fh:
            raw = fh.read(limit + 1)
    except FileNotFoundError:
        raise RegisterError(f"{path.name} not found in the register directory") from None
    except OSError as exc:
        raise RegisterError(f"{path.name} cannot be read: {exc.strerror or 'I/O error'}") from None
    if len(raw) > limit:
        raise RegisterError(f"{path.name} is above the {limit} byte limit")
    return raw


def _parse_yaml(path: Path) -> Any:
    raw = _read_bounded(path, MAX_FILE_BYTES)
    try:
        return yaml.load(raw.decode("utf-8"), Loader=UniqueKeyStrDateLoader)  # budgeted, safe
    except UnicodeDecodeError:
        raise RegisterError(f"{path.name} is not UTF-8 text") from None
    except yaml.YAMLError as exc:
        why = " ".join(str(exc).split())[:300]
        raise RegisterError(f"{path.name} is not valid YAML: {why}") from None
    except RecursionError:
        raise RegisterError(f"{path.name} is nested too deeply") from None


def _records(doc: Any, name: str, key: str, id_key: str = "id") -> tuple[_Row, ...]:
    if not isinstance(doc, Mapping) or not isinstance(doc.get(key), list):
        raise RegisterError(f"{name} has no '{key}' list at its top level")
    rows = []
    for n, rec in enumerate(doc[key], 1):
        if not isinstance(rec, Mapping):
            raise RegisterError(f"{name}: entry {n} of '{key}' is not a mapping")
        rows.append(_Row(rec, _hay(rec)))
    return tuple(rows)


def _load_kanban(path: Path) -> _Loaded:
    doc = _parse_yaml(path)
    rows = _records(doc, path.name, "cards")
    cols = doc.get("columns")
    return _Loaded(rows, {"columns": cols if isinstance(cols, list) else []})


def _load_lessons(path: Path) -> _Loaded:
    return _Loaded(_records(_parse_yaml(path), path.name, "lessons"), {})


def _load_runbooks(path: Path) -> _Loaded:
    return _Loaded(_records(_parse_yaml(path), path.name, "runbooks"), {})


def _load_invariants(path: Path) -> _Loaded:
    doc = _parse_yaml(path)
    rows = _records(doc, path.name, "criteria")
    pillars = []
    for p in _list(doc.get("pillars")):
        if isinstance(p, Mapping):
            # two schemas: {id, name} and {letter, title}; a card needs a key to hold criteria
            pid = _t(p.get("id")) or _t(p.get("letter"), 20)
            if pid:
                pillars.append({**p, "id": pid, "name": _t(p.get("name")) or _t(p.get("title"))})
    # a criterion without a pillar belongs to the one named by its id prefix (N-01 -> N)
    rows = tuple(
        r
        if _t(r.d.get("pillar")) or "-" not in _t(r.d.get("id"))
        else _Row({**r.d, "pillar": _t(r.d.get("id")).split("-", 1)[0]}, r.hay)
        for r in rows
    )
    keep = ("version", "definition", "how_to_run", "how_to_read_a_red", "declared_on")
    return _Loaded(rows, {"pillars": pillars, **{k: doc.get(k) for k in keep}})


@dataclass(frozen=True)
class _Scope:
    id: str
    label: str
    globs: tuple[str, ...]
    since: str
    dim: bool


@dataclass(frozen=True)
class _ScopeRules:
    """One register's scope rules: ``field`` (a per-record scope id that wins), the scope shown
    by default, the scope of a record no rule places, and the scopes in priority order."""

    field: str
    default: str
    fallback: str
    scopes: tuple[_Scope, ...]

    def get(self, sid: str) -> _Scope:
        return next(sc for sc in self.scopes if sc.id == sid)


def _parse_scope_block(key: str, block: Any) -> _ScopeRules:
    def bad(why: str) -> RegisterError:
        return RegisterError(f"{SCOPES_FILE}: '{key}' {why}")

    if not isinstance(block, Mapping) or not isinstance(block.get("scopes"), list):
        raise bad("needs a mapping with a 'scopes' list")
    raw = block["scopes"]
    if not 1 <= len(raw) <= MAX_SCOPES:
        raise bad(f"needs 1 to {MAX_SCOPES} scopes")
    scopes: list[_Scope] = []
    for sc in raw:
        sid = _t(sc.get("id"), 64) if isinstance(sc, Mapping) else ""
        if not _SCOPE_ID.fullmatch(sid) or any(x.id == sid for x in scopes):
            raise bad(f"has a missing, invalid or repeated scope id ({sid[:30]!r})")
        label = _t(sc.get("label"), 200) or sid
        if len(label) > 40:
            raise bad(f"scope '{sid}': label is longer than 40 characters")
        globs = [_norm(_t(g, 100)) for g in _list(sc.get("systems"))]
        if len(globs) > MAX_GLOBS or not all(_SCOPE_GLOB.fullmatch(g) for g in globs):
            raise bad(f"scope '{sid}': systems must be up to {MAX_GLOBS} patterns of [a-z0-9.*-]")
        since = _t(sc.get("since"), 20)
        if since:
            try:
                dt.date.fromisoformat(since)
            except ValueError:
                since = ""
            if not _ISO_DATE.fullmatch(since):
                raise bad(f"scope '{sid}': since must be a YYYY-MM-DD date")
        if not isinstance(sc.get("dim", False), bool):
            raise bad(f"scope '{sid}': dim must be true or false")
        scopes.append(_Scope(sid, label, tuple(globs), since, bool(sc.get("dim", False))))
    ids = [x.id for x in scopes]
    default = _t(block.get("default"), 64) or ids[0]
    fallback = _t(block.get("fallback"), 64) or ids[-1]
    if default not in ids or fallback not in ids:
        raise bad("default and fallback must each name a declared scope")
    fld = _t(block.get("field"), 64)
    if fld and not _SCOPE_FIELD.fullmatch(fld):
        raise bad("field is not a plain field name")
    return _ScopeRules(fld, default, fallback, tuple(scopes))


def _load_scopes(path: Path) -> dict[str, _ScopeRules]:
    """``{register key: rules}`` from ``scopes.yml``; strict and bounded, any violation is a
    :class:`RegisterError` naming the key."""
    doc = _parse_yaml(path)
    if not isinstance(doc, Mapping):
        raise RegisterError(f"{SCOPES_FILE} is not a mapping")
    if doc.get("schema_version", 1) != 1:
        raise RegisterError(f"{SCOPES_FILE}: schema_version must be 1")
    return {k: _parse_scope_block(k, doc[k]) for k in ("lessons", "runbooks") if k in doc}


def _scope_of(d: Mapping[str, Any], rules: _ScopeRules) -> tuple[str, str]:
    """The scope id of one record and the reason, first hit wins: (1) its explicit ``field``
    when that names a scope; (2) the first scope, in order, with a glob matching one of its
    ``systems`` tags (compared lower-cased, ``_`` equal to ``-``); (3) the first scope whose
    ``since`` is on or before its ``date``; (4) the fallback scope."""
    if rules.field:
        v = _t(d.get(rules.field), 64).lower()
        if any(sc.id == v for sc in rules.scopes):
            return v, f"field {rules.field}"
    tags = [_norm(t) for t in _systems(d)]
    for sc in rules.scopes:
        for t in tags:
            if any(fnmatch.fnmatchcase(t, g) for g in sc.globs):
                return sc.id, f"system tag {t}"
    date = _date_key(d)
    if date:
        for sc in rules.scopes:
            if sc.since and sc.since <= date:
                return sc.id, f"date on or after {sc.since}"
    return rules.fallback, "fallback (no rule matched)"


@functools.cache
def _decisions_schema():
    import jsonschema

    from homelabnext import paths

    schema = json.loads(paths.schema_file("registers", "adr_index.schema.json").read_text("utf-8"))
    return jsonschema.Draft202012Validator(schema)


def _load_decisions(path: Path) -> _Loaded:
    try:
        doc = json.loads(_read_bounded(path, MAX_FILE_BYTES))
    except (ValueError, RecursionError):
        raise RegisterError(f"{path.name} is not valid JSON") from None
    if isinstance(doc, Mapping) and doc.get("error"):  # what is delivered when it could not be made
        raise RegisterError(f"the list was not made: {_t(doc['error'], 300)}")
    if next(_decisions_schema().iter_errors(doc), None) is not None:
        raise RegisterError(f"{path.name} does not follow its schema")
    return _Loaded(tuple(_Row(d, "") for d in doc["decisions"]), {"pages": doc.get("pages")})


def _load_questions(path: Path) -> _Loaded:
    from .questions import parse  # it reads this module's helpers

    doc = _parse_yaml(path)
    if not isinstance(doc, Mapping) or not isinstance(doc.get("questions"), list):
        raise RegisterError(f"{path.name} has no 'questions' list at its top level")
    found, unread = parse(doc["questions"])
    return _Loaded(tuple(_Row(q, "") for q in found), {"unread": unread})


_LOADERS = {
    DECISIONS: _load_decisions,
    QUESTIONS: _load_questions,
    "/kanban": _load_kanban,
    "/lessons": _load_lessons,
    "/runbooks": _load_runbooks,
    "/invariants": _load_invariants,
}


class Snapshot(NamedTuple):
    """The copy of the registers a hub shows.  ``fetched``: the time as the file says it; ``at``: the
    same in UTC, or None where it cannot be read; ``stale``: a sentence, or None while the copy is
    fresh."""

    commit: str
    fetched: str
    at: str | None
    stale: str | None


class RegistersSite:
    """The register routes of ``hnx status serve`` over one directory of register files.

    Each file is parsed at most once per change (cache keyed by mtime, size and inode, errors
    included, so a malformed file is not re-parsed per request either); a parse holds a lock of
    its own file, so concurrent requests for one page parse it once and the other pages never
    wait."""

    def __init__(self, root: str | Path, *, clock: Callable[[], float]):
        self.root, self.clock = Path(root), clock
        #: the site that takes answers (:mod:`.answers`); set where the server has one
        self.answers: Any = None
        self._locks = {r: threading.Lock() for r in FILES}
        self._cache: dict[str, tuple[tuple, _Loaded | RegisterError]] = {}
        self.parses = 0
        self.scope_runs = 0  # how many times records were sorted into scopes (a test counter)
        self._scopes_lock = threading.Lock()
        self._scopes_cache: tuple[tuple, dict[str, _ScopeRules] | RegisterError] | None = None
        self._scope_memo: tuple[_Loaded, _ScopeRules, list[tuple[str, str]]] | None = None

    # -- cache --

    def _scope_rules(self, key: str) -> tuple[_ScopeRules | None, str | None]:
        """The rules of register ``key`` and a problem text.  No file, or no block for the key:
        ``(None, None)``.  A malformed file: ``(None, banner)``, never an error page."""
        path = self.root / SCOPES_FILE
        try:
            st = path.stat()
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            return None, f"{SCOPES_FILE} cannot be read: {exc.strerror or 'I/O'}"
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        with self._scopes_lock:
            hit = self._scopes_cache
            if hit is None or hit[0] != sig:
                self.parses += 1
                try:
                    value: dict[str, _ScopeRules] | RegisterError = _load_scopes(path)
                except RegisterError as exc:
                    value = exc
                self._scopes_cache = hit = (sig, value)
        if isinstance(hit[1], RegisterError):
            return None, str(hit[1])
        return hit[1].get(key), None

    def _classified(self, loaded: _Loaded, rules: _ScopeRules) -> list[tuple[str, str]]:
        """``(scope id, reason)`` per row of ``loaded``, computed once per (file, rules) pair."""
        with self._scopes_lock:
            memo = self._scope_memo
            if memo is None or memo[0] is not loaded or memo[1] is not rules:
                self.scope_runs += 1
                memo = (loaded, rules, [_scope_of(r.d, rules) for r in loaded.rows])
                self._scope_memo = memo
            return memo[2]

    def _load(self, route: str) -> _Loaded:
        path = self.root / FILES[route]
        try:
            st = path.stat()
        except FileNotFoundError:
            raise RegisterError(f"{path.name} not found in the register directory") from None
        except OSError as exc:
            raise RegisterError(f"{path.name} cannot be read: {exc.strerror or 'I/O'}") from None
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        with self._locks[route]:
            hit = self._cache.get(route)
            if hit is None or hit[0] != sig:
                self.parses += 1
                try:
                    value: _Loaded | RegisterError = _LOADERS[route](path)
                except RegisterError as exc:
                    value = exc
                self._cache[route] = hit = (sig, value)
        if isinstance(hit[1], RegisterError):
            raise hit[1]
        return hit[1]

    def step_names(self) -> dict[str, tuple[str, str]]:
        """Step id (``PRJ-001.2``) to its title in a few words and the card ``/kanban?id=`` opens:
        the step's own card, else its project.  Empty when the board cannot be read."""
        try:
            rows = self._load("/kanban").rows
        except RegisterError:
            return {}
        out: dict[str, tuple[str, str]] = {}
        own: dict[str, tuple[str, str]] = {}
        for r in rows:
            cid = _t(r.d.get("id"), 40)
            if not cid:
                continue
            if _STEP_ID.fullmatch(cid):
                own[cid] = (_words(r.d.get("short") or r.d.get("title")), cid)
            for s in _steps_of(r.d):
                if n := _t(s.get("n"), 6):
                    out[f"{cid}.{n}"] = (_words(s.get("short") or s.get("text")), cid)
        return {k: v for k, v in (out | own).items() if v[0]}

    def criterion_titles(self) -> dict[str, str]:
        """Criterion id to its title in words (its statement when it has none); empty when the
        register cannot be read (the Invariants page is where that is said)."""
        return {k: _criterion_title(d) for k, d in self._criteria().items()}

    def criterion_broken(self) -> dict[str, str]:
        """Criterion id to its ``broken`` text (:func:`.hud_words.broken_words`), where it has one."""
        return {k: _t(d["broken"], 200) for k, d in self._criteria().items() if d.get("broken")}

    def criterion_seats(self) -> dict[str, str]:
        """Criterion id to the seat that takes it when it does not hold: its ``seat``, else the
        word ``seat``.  Only for a check with ``route: seat``; any other is a person's."""
        return {
            k: _t(d.get("seat") or "seat", 40)
            for k, d in self._criteria().items()
            if d.get("route") == "seat"
        }

    def _criteria(self) -> dict[str, Mapping[str, Any]]:
        try:
            rows = self._load("/invariants").rows
        except RegisterError:
            return {}
        return {_t(r.d.get("id"), 40): r.d for r in rows if r.d.get("id")}

    def _meta(self) -> tuple[dict[str, str], str | None]:
        """The snapshot's ``commit`` and ``fetched_at`` and a problem text, if any."""
        try:
            raw = _read_bounded(self.root / META_FILE, MAX_META_BYTES)
            doc = json.loads(raw.decode("utf-8"))
        except RegisterError as exc:
            return {}, str(exc)
        except (ValueError, UnicodeDecodeError):
            return {}, f"{META_FILE} is not valid JSON"
        if not isinstance(doc, dict):
            return {}, f"{META_FILE} is not a JSON object"
        return {k: _t(doc.get(k), 200) for k in ("commit", "fetched_at")}, None

    def _results(self) -> tuple[dict[str, Any], str, str | None]:
        try:
            doc = json.loads(_read_bounded(self.root / RESULTS_FILE, MAX_FILE_BYTES))
        except RegisterError as exc:
            return {}, "", str(exc)
        except (ValueError, UnicodeDecodeError):
            return {}, "", f"{RESULTS_FILE} is not valid JSON"
        res = doc.get("results") if isinstance(doc, dict) else None
        if not isinstance(res, dict):
            return {}, "", f"{RESULTS_FILE} has no 'results' object"
        # a scheduled run says until when it counts: past that nothing it said still holds
        if "valid_until" in doc:
            until = rfi_feed.parse_iso(doc["valid_until"])
            ran = _t(doc.get("generated_at"), 40) or "an unknown time"
            if until is None:
                return {}, "", f"{RESULTS_FILE} has a bad valid_until"
            if self.clock() >= until.timestamp():
                return {}, "", f"{RESULTS_FILE} has expired (the last run was {ran})"
        return res, _t(doc.get("last_run"), 40), None

    def _alarm_tests(self) -> str | None:
        """One line on the harmless alarm tests: the newest answer of each test; no file, no line."""
        if not (self.root / CHECKS_FILE).exists():
            return None
        unread = "the results of the alarm tests cannot be read."
        try:
            doc = json.loads(_read_bounded(self.root / CHECKS_FILE, MAX_FILE_BYTES))
        except (RegisterError, ValueError):
            return unread
        rows = doc.get("rows") if isinstance(doc, dict) else None
        if not isinstance(rows, list) or doc.get("schema") != CHECKS_SCHEMA:
            return unread
        if len(rows) > MAX_CHECK_ROWS:
            return unread
        kept: dict[tuple[str, str, str], tuple[dt.datetime, str]] = {}
        last = None
        for r in rows:
            at = rfi_feed.parse_iso(r.get("started_at")) if isinstance(r, dict) else None
            if at is None:
                return unread
            last = max(last or at, at)
            # one check may have several entries (a listed name each): each is a test of its own
            key = (_t(r.get("check"), 60), _t(r.get("target"), 60), _t(r.get("entry"), 60))
            verdict = _t(r.get("verdict"), 40)
            old = kept.get(key)
            # a run that could not measure never replaces an answer, or it would hide a silent alarm
            if old and (verdict in _ANSWERS) != (old[1] in _ANSWERS):
                better = verdict in _ANSWERS
            else:
                better = old is None or at >= old[0]
            if better:
                kept[key] = (at, verdict)
        if last is None:
            return "no alarm test has run yet."
        tests = {k: v[1] for k, v in kept.items() if k[0] not in CONTROL_CHECKS}
        controls = {v[1] for k, v in kept.items() if k[0] in CONTROL_CHECKS}
        caught = sum(v == "caught" for v in tests.values())
        silent = sorted(
            f"{k[0]}{f' ({k[2]})' if k[2] else ''} on {k[1]}"
            for k, v in tests.items()
            if v in ("missed", "seen_other")
        )
        unclear = len(tests) - caught - len(silent)
        out = [f"{caught} of {len(tests)} harmless tests raised their alarm"]
        if silent:
            more = f" and {len(silent) - 5} more" if len(silent) > 5 else ""
            out.append(f"<b>no alarm for {_e(', '.join(silent[:5]))}{more}</b>")
        if unclear:
            out.append(f"{unclear} could not be measured")
        if controls & {"caught", "seen_other"}:
            out.append("<b>the test that must stay silent did not</b>")
        elif controls == {"missed"}:
            out.append("the test that must stay silent did")
        elif controls:
            out.append("the test that must stay silent could not be measured")
        return f"{'; '.join(out)}. Newest test: {last.astimezone(dt.UTC):%Y-%m-%d}."

    # -- chrome --

    def snapshot(self) -> Snapshot:
        """What copy of the registers this is, and in words why it may be out of date."""
        meta, problem = self._meta()
        now = self.clock()
        commit = meta.get("commit", "")[:40]
        fetched = meta.get("fetched_at", "")
        age = at = None
        if fetched:
            try:
                ts = dt.datetime.fromisoformat(fetched.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=dt.UTC)
                age = max(0.0, now - ts.timestamp())
                at = ts.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, OverflowError):
                age = at = None
        stale = None
        if age is None:
            why = problem or "meta.json carries no readable fetched_at"
            stale = f"the age of this snapshot is unknown ({why}); treat it as out of date."
        elif age > STALE_AFTER_S:
            stale = (
                f"this snapshot was fetched {_human_age(age)} ago (limit "
                f"{STALE_AFTER_S // 3600} hours): the register may have changed since."
            )
        return Snapshot(commit, fetched, at, stale)

    def _snapshot(self) -> str:
        snap = self.snapshot()
        line = (
            f"Snapshot of git commit <code>{_e(snap.commit) or 'unknown'}</code>, fetched "
            f"<code>{_e(snap.fetched) or 'unknown'}</code>. Read-only: edit the register in its "
            "repository."
        )
        out = [f'<p class="muted">{line}</p>']
        if snap.stale:
            out.append(
                f'<div class="pane private"><b class="s fail">STALE{"" if snap.at else "?"}</b> '
                f"{_e(snap.stale)}</div>"
            )
        return "".join(out)

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route not in ROUTES:
            return None
        title = route[1:].capitalize()
        params = _params(query)
        body = ""
        try:
            page = None
            if route == "/kanban" and "question" in params:
                page = self._question_page(params["question"])
            if page is not None:
                title, body = "Question", page
            else:
                params.pop("question", None)
                body = {
                    "/kanban": self._kanban,
                    "/lessons": self._lessons,
                    "/runbooks": self._runbooks,
                    "/invariants": self._invariants,
                }[route](route, params)
        except RegisterError as exc:
            body = (
                '<div class="pane private"><b class="s fail">ERROR</b> this register cannot be '
                f"shown: {_e(exc)}</div>"
            )
        except Exception as exc:  # a register must never become a 500 for its page
            body = (
                '<div class="pane private"><b class="s fail">ERROR</b> this register could not '
                f"be rendered ({_e(type(exc).__name__)}).</div>"
            )
        main = f"<h2>{_e(title)}</h2>{self._snapshot()}{body}"
        html_ = shell_html(doc, title, main, nav=nav_html(doc, live=True, private=True))
        return 200, HTML, html_.encode("utf-8"), dict(_PAGE_HEADERS)

    # -- kanban --

    def _kanban(self, route: str, params: Mapping[str, str]) -> str:
        """The board (no ``status``, no ``id``): the open columns side by side.  The list
        (``?status=<column>``, ``done`` included, or ``?id=``): the paginated records."""
        loaded = self._load(route)
        now = self.clock()
        cols, subtitles = [], {}
        for c in loaded.extra["columns"]:
            if isinstance(c, Mapping) and c.get("id"):
                cid = _t(c["id"], 64)
                cols.append((cid, _t(c.get("title"), 120) or cid))
                if c.get("subtitle"):
                    subtitles[cid] = _t(c["subtitle"], 300)
        cols = cols or list(DEFAULT_COLUMNS)
        titles = dict(cols)
        projects = {
            _t(r.d.get("id"), 40): _t(r.d.get("title"), 80)
            for r in loaded.rows
            if _is_project(r.d) and r.d.get("id")
        }
        rows, rfi = self._with_rfi(loaded.rows, titles, now)
        counts = Counter(_t(r.d.get("column")) or "?" for r in rows)
        want = params.get("status")
        listing = bool(want) or "id" in params
        owner_counts = Counter(
            o
            for r in rows
            if (_t(r.d.get("column")) or "?") != "done"
            and (o := _owner(r.d))
            and _VALUE.fullmatch(o)
        )
        visible = {c: n for c, n in counts.items() if c != "done"}
        if rfi is not None and not rfi.ok:
            visible.pop(RFI_COLUMN, None)  # a chip with a number would read as zero
        out = []
        if not listing:
            out.append(self._kanban_answer(rows, titles, now, rfi))
            out.append(self._questions_section())
        out += [
            _search(route, params, "Search cards"),
            _chips(route, params, "owner", owner_counts),
            _chips(route, params, "status", {**visible, "done": counts.get("done", 0)}),
            _filter_note(route, params),
        ]
        if listing:
            out += self._kanban_list(route, params, rows, cols, titles, projects, now, rfi)
        else:
            out.append(_board(route, params, rows, cols, subtitles, projects, now, counts, rfi))
        return "".join(out)

    def decisions(self) -> tuple[list[Mapping[str, Any]], Mapping[str, str]] | None:
        """The design decisions of the snapshot and where their pages are; None: this hub is given
        no such list.  Raises :class:`RegisterError` for one that cannot be read."""
        path = self.root / FILES[DECISIONS]
        if not path.exists() and not path.is_symlink():  # a link to nowhere is a list that is lost
            return None
        loaded = self._load(DECISIONS)
        return [r.d for r in loaded.rows], loaded.extra["pages"] or {}

    def questions(self) -> tuple[list[Mapping[str, Any]], int] | None:
        """The questions to the owner and how many entries could not be read; None: this hub is
        given no such file.  Raises :class:`RegisterError` for one that cannot be read."""
        path = self.root / FILES[QUESTIONS]
        if not path.exists() and not path.is_symlink():
            return None
        loaded = self._load(QUESTIONS)
        return [r.d for r in loaded.rows], loaded.extra["unread"]

    def cards(self) -> list[Mapping[str, Any]]:
        """Every card of the board, the done ones too; empty when it cannot be read."""
        try:
            return [r.d for r in self._load("/kanban").rows if r.d.get("kind") != "notice"]
        except RegisterError:
            return []

    def _questions_section(self) -> str:
        """The questions on the board's page; empty where this hub is given none."""
        from . import questions as Q

        try:
            found = self.questions()
        except RegisterError as exc:
            return (
                '<div class="pane private"><b class="s fail">ERROR</b> the questions cannot be '
                f"shown: {_e(exc)}</div>"
            )
        if found is None:
            return ""
        board = Q.Board(found[0], self.cards())
        taken = "" if self.answers is None else self.answers.listed_html(board)
        return Q.section_html(board, found[1], self.open_cards()) + taken

    def _question_page(self, qid: str) -> str | None:
        """``/kanban?question=``; None where this hub is given no questions."""
        from . import questions as Q

        found = self.questions()
        if found is None:
            return None
        return Q.question_html(Q.Board(found[0], self.cards()), qid)

    def open_cards(self) -> list[Mapping[str, Any]]:
        """The register's own cards that are not done, in the board's order: newest first, the
        parked ones last.  A notice is no card, and the generated RFI column is not part of the
        register.  Raises
        :class:`RegisterError` for a file that cannot be read."""
        cards = [
            r.d
            for r in self._load("/kanban").rows
            if (_t(r.d.get("column")) or "?") not in ("done", RFI_COLUMN)
            and r.d.get("kind") != "notice"
        ]
        cards.sort(key=_date_key, reverse=True)
        cards.sort(key=lambda d: bool(d.get("parked")))
        return cards

    def _with_rfi(
        self, rows: Sequence[_Row], titles: Mapping[str, str], now: float
    ) -> tuple[Sequence[_Row], rfi_feed.FeedState | None]:
        """The board's rows with the ``rfi`` column filled from the feed, and the feed's state.
        Only when the board has that column: hand-written cards in it are dropped (the column is
        generated).  ``None`` for a board without the column."""
        if RFI_COLUMN not in titles:
            return rows, None
        state = rfi_feed.load_feed(self.root / RFI_FILE, now, stale_after_s=RFI_STALE_AFTER_S)
        kept = [r for r in rows if (_t(r.d.get("column")) or "?") != RFI_COLUMN]
        cards = _feed_cards(state, now)
        return [*kept, *(_Row(c, _hay(c)) for c in cards)], state

    def _kanban_answer(
        self,
        rows: Sequence[_Row],
        titles: Mapping[str, str],
        now: float,
        rfi: rfi_feed.FeedState | None = None,
    ) -> str:
        """Waiting / Moving / Stuck / Projects, over the open cards before any filter."""
        live = [r.d for r in rows if (_t(r.d.get("column")) or "?") != "done"]
        by = Counter(_t(d.get("column")) or "?" for d in live)

        def name(col: str) -> str:
            return _e(titles.get(col, col))

        blocked = [d for d in live if _t(d.get("column")) == "blocked"]
        ages = [a for d in blocked if (a := _days(d.get("date"), now)) is not None]
        stuck = f"{by.get('blocked', 0)} {name('blocked')}"
        if ages:
            stuck += f"; oldest {_age_badge(max(ages))}"
        parked = sum(1 for d in live if d.get("parked"))
        if parked:
            stuck += f"; {parked} parked"
        stale = []
        for d in live:
            if _is_project(d):
                age = _project_idle_days(d, now)
                if _not_moving(age):
                    stale.append((age, _t(d.get("id"), 40), _t(d.get("title"), 60)))
        stale.sort(key=lambda t: (t[0] is not None, -(t[0] or 0)))
        links = "; ".join(
            (f'<a href="{_e(_href("/kanban", {}, id=pid))}">{_e(pid)}</a> ' if pid else "")
            + _inline(title)
            for _, pid, title in stale[:5]
        )
        projects = sum(1 for d in live if _is_project(d))
        proj = f"{projects} open; {len(stale)} with no step closed in {AGE_WATCH_DAYS} days"
        if links:
            proj += f": {links}"
        waiting = []
        if rfi is not None:
            label = _e(re.sub(r"\s*\([^)]*\)\s*$", "", titles.get(RFI_COLUMN, RFI_COLUMN)))
            if rfi.ok:
                tasks, appr = len(rfi.tasks), len(rfi.approved)
                text = (
                    f"{rfi.total} {label} ({tasks} task{'s' * (tasks != 1)}, "
                    f"{appr} approved item{'s' * (appr != 1)}"
                )
                if rfi.completion_filed:
                    text += f", {rfi.completion_filed} with a completion filed"
                waiting = [("Waiting", text + ").")]
            else:
                waiting = [("Waiting", f"{label} not measured: {_e(rfi.reason)}.")]
        return _answer(
            [
                *waiting,
                (
                    "Moving",
                    f"{by.get('progress', 0)} {name('progress')}, {by.get('todo', 0)} "
                    f"{name('todo')}.",
                ),
                ("Stuck", stuck + "."),
                ("Projects", proj + "."),
            ]
        )

    def _kanban_list(
        self,
        route: str,
        params: Mapping[str, str],
        all_rows: Sequence[_Row],
        cols: Sequence[tuple[str, str]],
        titles: Mapping[str, str],
        projects: Mapping[str, str],
        now: float,
        rfi: rfi_feed.FeedState | None = None,
    ) -> list[str]:
        order = {cid: i for i, (cid, _) in enumerate(cols)}
        want = params.get("status")
        rows = []
        for r in all_rows:
            col = _t(r.d.get("column")) or "?"
            if (want and col != want) or (not want and col == "done"):
                continue
            if "q" in params and params["q"].lower() not in r.hay:
                continue
            if "owner" in params and _owner(r.d) != params["owner"]:
                continue
            if "id" in params and not _kanban_has_id(r.d, params["id"]):
                continue
            rows.append((col, r))
        rows.sort(key=lambda cr: _date_key(cr[1].d), reverse=True)
        # the RFI column keeps the feed's order (soonest LTOV first, then oldest approved first)
        rows.sort(key=lambda cr: cr[1].d.get("_order", 0) if cr[0] == RFI_COLUMN else 0)
        rows.sort(key=lambda cr: order.get(cr[0], len(order)))
        page_rows, page, pages = _paginate(rows, params, KANBAN_PAGE_SIZE)
        out = [
            '<p class="muted">The RFI column is the vault\'s open tasks and approved items, read '
            "from the feed the vault's host exports, not from this snapshot. Completed cards are "
            "the archive: <code>?status=done</code>.</p>",
        ]
        if rfi is not None and not rfi.ok and want in (None, RFI_COLUMN):
            out.append(_rfi_note(rfi))
        out.append(_pager(route, params, page, pages, len(rows), KANBAN_PAGE_SIZE))
        last = None
        opened = "id" in params
        for col, r in page_rows:
            if col != last:
                out.append(f"<h3>{_e(titles.get(col, col))}</h3>")
                last = col
            out.append(_card(r.d, col, now=now, projects=projects, opened=opened))
        if not page_rows:
            out.append('<p class="muted">no card matches</p>')
        return out

    # -- lessons --

    def _lessons(self, route: str, params: Mapping[str, str]) -> str:
        """Lessons, scoped by ``scopes.yml`` when it exists.  The default view is the work
        still to do (``open`` and ``partial``) in the default scope; ``?scope=all`` and
        ``?status=all`` widen it, and ``?id=`` always resolves."""
        loaded = self._load(route)
        rules, problem = self._scope_rules("lessons")
        now = self.clock()
        marks = self._classified(loaded, rules) if rules else [("", "")] * len(loaded.rows)
        pairs = list(zip(loaded.rows, marks, strict=True))
        want = params.get("scope", "")
        active = want if rules and (want == "all" or want in {x.id for x in rules.scopes}) else ""
        active = active or (rules.default if rules else "all")
        eff = {**params, "scope": active} if rules else dict(params)
        in_scope = [p for p in pairs if active == "all" or p[1][0] == active]
        by_status = Counter(_t(r.d.get("status")) or "?" for r, _ in in_scope)
        status = params.get("status", "")
        needs = by_status["open"] + by_status["partial"]
        label = rules.get(active).label if rules and active != "all" else "every scope"
        out = []
        if problem:
            out.append(
                '<div class="pane private"><b class="s fail">SCOPES</b> scope rules cannot be '
                f"read: showing every record ({_e(problem)}).</div>"
            )
        out.append(self._lessons_answer(in_scope, rules, pairs, label, now, by_status))
        if rules:
            out.append(_choice_chips(route, eff, "scope", "scope", [
                *[(x.id, f"{x.label} ({sum(1 for _, m in pairs if m[0] == x.id)})")
                  for x in rules.scopes], ("all", f"all ({len(pairs)})")], active))  # fmt: skip
        st_items: list[tuple[str | None, str]] = [(None, f"needs work ({needs})")]
        st_items += [(k, f"{k} ({n})") for k, n in by_status.most_common()]
        st_items.append(("all", f"all ({len(in_scope)})"))
        stats = [
            ("Open", "open", "fail", "no control exists yet"),
            ("Partial", "partial", "warn", "a control exists; not yet proven on a real case"),
            ("Controlled", "controlled", "ok", "recurrence is prevented or loudly detected"),
            ("Retired", "retired", "unknown", "superseded by a mechanism"),
        ]
        out.append(_stats([
            _stat(lbl, by_status[k], st, why, _href(route, eff, status=k, page=None, id=None))
            for lbl, k, st, why in stats]))  # fmt: skip
        out.append(_search(route, eff if rules else params, "Search lessons"))
        out.append(_choice_chips(route, eff, "status", "status", st_items, status or None))
        systems = Counter(s for r, _ in in_scope for s in _systems(r.d))
        out.append(_chips(route, eff, "system", systems))
        out.append(_filter_note(route, params))
        # which records: an id resolves anywhere; otherwise scope, then status, then system
        text = {k: v for k, v in params.items() if k in ("q", "id")}
        hits = [p for p in pairs if _match(p[0], text)]
        if "id" in params:
            shown = hits
        else:
            shown = [p for p in hits if active == "all" or p[1][0] == active]
            if not status:
                shown = [p for p in shown if _t(p[0].d.get("status")) in ("open", "partial")]
                out.append(
                    '<p class="muted">showing open and partial: '
                    f'<a href="{_e(_href(route, eff, status="all", page=None))}">show every '
                    "status</a></p>"
                )
            elif status != "all":
                shown = [p for p in shown if _t(p[0].d.get("status")) == status]
            shown = [p for p in shown if _has_system(p[0].d, params.get("system"))]
        order = {}
        for r, _ in pairs:
            order.setdefault(_t(r.d.get("status")), len(order))
        shown.sort(key=lambda p: _date_key(p[0].d), reverse=True)
        shown.sort(key=lambda p: -_recurrences(p[0].d))
        shown.sort(key=lambda p: _status_rank(_t(p[0].d.get("status")), order))
        page_rows, page, pages = _paginate(shown, params, PAGE_SIZE)
        out.append(_pager(route, params, page, pages, len(shown), PAGE_SIZE))
        opened = "id" in params
        for r, (sid, why) in page_rows:
            sc = rules.get(sid) if rules and sid else None
            out.append(_lesson(r.d, opened, sc, why, show_scope=active == "all" or opened))
        if not page_rows:
            out.append('<p class="muted">no lesson matches</p>')
            if "q" in params and "id" not in params:
                n = sum(1 for p in hits if _has_system(p[0].d, params.get("system")))
                if n:
                    all_href = _href(route, eff, scope="all" if rules else None, status="all",
                                     page=None)  # fmt: skip
                    out.append(
                        f'<p>{n} matches in other scopes or statuses: <a href="{_e(all_href)}">'
                        "search all</a></p>"
                    )
        if rules:
            out.append(_scope_rules_note(rules))
        return "".join(out)

    def _lessons_answer(
        self,
        in_scope: Sequence[tuple[_Row, tuple[str, str]]],
        rules: _ScopeRules | None,
        pairs: Sequence[tuple[_Row, tuple[str, str]]],
        label: str,
        now: float,
        by_status: Counter,
    ) -> str:
        bitten = sum(
            1
            for r, _ in in_scope
            if _t(r.d.get("status")) in ("open", "partial") and _recurrences(r.d) >= 2
        )
        fresh = sum(
            1
            for r, _ in in_scope
            if (a := _days(r.d.get("date"), now)) is not None and 0 <= a <= NEW_DAYS
        )
        where = f" in {_e(label)}" if rules else ""
        lines = [
            (
                "Needs work",
                f"{by_status['open']} open (no control yet), {by_status['partial']} partial "
                f"(control not proven){where}. {bitten} of them have bitten more than once.",
            ),
            ("New", f"{fresh} lessons dated in the last {NEW_DAYS} days{where}."),
        ]
        reg = f"{len(pairs)} lessons are kept; none is ever removed."
        if rules:
            parts = []
            for sc in rules.scopes:
                n = sum(1 for _, m in pairs if m[0] == sc.id)
                href = _href("/lessons", {}, scope=sc.id)
                note = " (kept for reference, not worked)" if sc.dim else ""
                parts.append(f'<a href="{_e(href)}">{_e(sc.label)}</a>: {n}{note}')
            reg += " " + "; ".join(parts) + "."
        lines.append(("Register", reg))
        return _answer(lines)

    # -- runbooks --

    def _runbooks(self, route: str, params: Mapping[str, str]) -> str:
        loaded = self._load(route)
        kinds = Counter(_t(r.d.get("kind")) or "?" for r in loaded.rows)
        step_n: Counter[str] = Counter()
        for r in loaded.rows:
            step_n[_t(r.d.get("kind")) or "?"] += len(_steps_of_runbook(r.d))
        systems = Counter(s for r in loaded.rows for s in _systems(r.d))
        rows = _filter(loaded.rows, params, status_of=lambda d: _t(d.get("kind")))
        rows = [r for r in rows if _has_system(r.d, params.get("system"))]
        page_rows, page, pages = _paginate(rows, params, RUNBOOK_PAGE_SIZE)
        opened = "id" in params
        lessons = self._lessons_by_system() if page_rows else {}
        tiles = [
            _stat(
                f"{kind} runbooks",
                n,
                "unknown",
                f"{step_n[kind]} checklist steps, each with its own verify",
                _href(route, {}, status=kind),
            )
            for kind, n in kinds.most_common()
        ]
        out = [
            _answer(
                [
                    (
                        "Register",
                        f"{len(loaded.rows)} runbooks: "
                        + ", ".join(f"{n} {_e(k)}" for k, n in kinds.most_common())
                        + ".",
                    ),
                    (
                        "Use",
                        "open the runbook of a system before touching it; each step carries "
                        "its own verify.",
                    ),
                ]
            ),
            _stats(tiles),
            _search(route, params, "Search runbooks"),
            _chips(route, params, "status", kinds),
            _chips(route, params, "system", systems),
            _filter_note(route, params),
            _pager(route, params, page, pages, len(rows), RUNBOOK_PAGE_SIZE),
        ]
        out += [_runbook(r.d, opened, lessons) for r in page_rows]
        if not page_rows:
            out.append('<p class="muted">no runbook matches</p>')
        return "".join(out)

    def _lessons_by_system(self) -> dict[str, list[tuple[str, str, str, bool]]]:
        """``{normalised system: [(id, title, status, dimmed)]}`` from the lessons register, empty
        when that file cannot be read (the runbook page does not fail for it); ``dimmed`` is true
        for a lesson in a dim scope."""
        try:
            loaded = self._load("/lessons")
        except RegisterError:
            return {}
        rules, _ = self._scope_rules("lessons")
        marks = self._classified(loaded, rules) if rules else [("", "")] * len(loaded.rows)
        idx: dict[str, list[tuple[str, str, str, bool]]] = {}
        for r, (sid, _) in zip(loaded.rows, marks, strict=True):
            dim = bool(rules and sid and rules.get(sid).dim)
            entry = (
                _t(r.d.get("id"), 40),
                _t(r.d.get("title"), 200),
                _t(r.d.get("status"), 40),
                dim,
            )
            for s in _systems(r.d):
                idx.setdefault(_norm(s), []).append(entry)
        return idx

    # -- invariants --

    def _invariants(self, route: str, params: Mapping[str, str]) -> str:
        loaded = self._load(route)
        results, last_run, problem = self._results()
        ran = "" if problem else (last_run or "an unknown day")
        merged = [(_merge(r.d, results, ran), r) for r in loaded.rows]
        tally = Counter(m["status"] for m, _ in merged)
        pillars = Counter(_t(r.d.get("pillar")) or "?" for r in loaded.rows)
        live = [m for m, _ in merged if m["status"] != "deferred"]
        broken = [m for m in live if m["status"] != "pass"]
        names = {_t(p.get("id")): _t(p.get("name"), 120) for p in loaded.extra["pillars"]}
        order = [*names, *(p for p in pillars if p not in names)]
        by_pillar = {
            p: sorted(
                (m for m, _ in merged if (_t(m.get("pillar")) or "?") == p),
                key=lambda m: _id_key(_t(m.get("id"))),
            )
            for p in order
        }
        out = []
        if problem:
            out.append(
                '<div class="pane private"><b class="s fail">NO LIVE RESULTS</b> '
                f"{_e(problem)}: criteria a machine checks show as not checked yet.</div>"
            )
        if live and not broken:
            now = '<b class="s ok">ALL INVARIANTS HOLD</b>'
        else:
            now = f"{_parts(live)}, of {len(live)} live criteria" if live else "no live criteria"
        worst = max(
            (
                (sum(1 for m in ms if m["status"] not in ("pass", "deferred")), p)
                for p, ms in by_pillar.items()
            ),
            default=(0, ""),
            key=lambda t: (
                sum(1 for m in by_pillar[t[1]] if m["status"] == "fail") if t[1] else 0,
                t[0],
            ),
        )  # fmt: skip
        counts = ", ".join(f"{tally.get(s, 0)} {_COUNT_WORDS[s]}" for s in INVARIANT_STATUSES)
        lines = [
            ("Now", f"{now}."),
            ("Criteria", f"{len(merged)} criteria: {_e(counts)}."),
            (
                "Checked",
                f"the machine checks last ran on {_e(last_run)}."
                if last_run
                else "no result of a machine check.",
            ),
        ]
        if tests := self._alarm_tests():
            lines.append(("Alarm tests", tests))
        if worst[0]:
            wp = worst[1]
            lines.append(
                (
                    "Worst pillar",
                    f'<a href="{_e(_href(route, {}, pillar=wp))}">{_e(wp)}'
                    f"{' &mdash; ' + _e(names[wp]) if names.get(wp) else ''}</a>: {_parts(by_pillar[wp], bold=False)}.",
                )
            )
        out.append(_answer(lines))
        out.append(_pillar_rows(order, names, by_pillar, route))
        if loaded.extra.get("definition"):
            out.append(f'<div class="pane">{_paras(loaded.extra["definition"])}</div>')
        if "id" in params:
            hit = [m for m, _ in merged if _t(m.get("id")) == params["id"]]
            out.append(
                _drill(hit[0], names) if hit else '<p class="muted">no criterion matches</p>'
            )
            out.append(f'<p><a href="{_e(route)}">all criteria</a></p>')
            return "".join(out)
        rows = [
            (m, r)
            for m, r in merged
            if _match(r, params, status=m["status"])
            and ("pillar" not in params or _t(r.d.get("pillar")) == params["pillar"])
        ]
        rank = {
            s: i
            for i, s in enumerate(("fail", "error", "never-run", "untested", "pass", "deferred"))
        }
        pos = {p: i for i, p in enumerate(order)}
        rows.sort(
            key=lambda t: (
                rank[t[0]["status"]],
                pos.get(_t(t[0].get("pillar")) or "?", len(pos)),
                _id_key(_t(t[0].get("id"))),
            )
        )
        page_rows, page, pages = _paginate(rows, params, PAGE_SIZE)
        out += [
            _search(route, params, "Search criteria"),
            _chips(
                route,
                params,
                "status",
                {s: tally.get(s, 0) for s in INVARIANT_STATUSES},
                order=INVARIANT_STATUSES,
                words=_COUNT_WORDS,
            ),
            _chips(route, params, "pillar", pillars, words=names),
            _filter_note(route, params),
            _pager(route, params, page, pages, len(rows), PAGE_SIZE),
        ]
        out += [_criterion(m, names) for m, _ in page_rows]
        if not page_rows:
            out.append('<p class="muted">no criterion matches</p>')
        return "".join(out)


# --- filtering helpers -----------------------------------------------------------------------


def _match(row: _Row, params: Mapping[str, str], *, status: str = "") -> bool:
    if "id" in params and _t(row.d.get("id")) != params["id"]:
        return False
    if "status" in params and status != params["status"]:
        return False
    return "q" not in params or params["q"].lower() in row.hay


def _filter(rows: Sequence[_Row], params: Mapping[str, str], *, status_of: Callable) -> list[_Row]:
    return [r for r in rows if _match(r, params, status=status_of(r.d))]


def _norm(tag: Any) -> str:
    return str(tag).lower().replace("_", "-")


def _systems(d: Mapping[str, Any]) -> list[str]:
    return [_t(s, 60) for s in _list(d.get("systems")) if _t(s, 60)]


def _has_system(d: Mapping[str, Any], want: str | None) -> bool:
    return not want or _norm(want) in {_norm(s) for s in _systems(d)}


def _date_key(d: Mapping[str, Any]) -> str:
    s = _t(d.get("date"), 20)
    return s if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s) else ""


def _kanban_has_id(card: Mapping[str, Any], want: str) -> bool:
    cid = _t(card.get("id"), 40)
    return cid == want or cid.startswith(want + ".")


def _human_age(seconds: float) -> str:
    h, m = divmod(int(seconds) // 60, 60)
    return f"{h // 24}d {h % 24}h" if h >= 24 else f"{h}h {m}m"


# --- rendering one record --------------------------------------------------------------------


_STEP_ID = re.compile(r"[A-Za-z]+-\d+\.\d+")
_COLUMN_CLASS = frozenset({"rfi", "blocked", "todo", "progress", "partial", "done"})
#: the kanban schema's tag classes -> hub badge classes; anything else is ``bd sev-none``, so
#: a class name from the data never reaches a ``class=`` attribute
_TAG_CLASS = {
    "tag-priority-critical": "bd sev-critical", "tag-priority-high": "bd sev-high",
    "tag-priority-medium": "bd sev-medium", "tag-priority-med": "bd sev-medium",
    "tag-priority-low": "bd sev-low", "tag-owner": "bd agent", "tag-host": "bd kind-prop",
    "tag-waiting": "bd kind-esc", "tag-bug": "bd sev-high", "tag-hw": "bd kind-done",
    "tag-jcode": "bd kind-act", "tag-type": "bd kind-act",
}  # fmt: skip


def _steps_of(c: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The steps of a card.  One that is only a text counts, as open: dropped, it would leave a
    project that looks finished."""
    return [s if isinstance(s, Mapping) else {"text": _t(s)} for s in _list(c.get("steps"))]


def _is_project(c: Mapping[str, Any]) -> bool:
    return bool(_steps_of(c))


def _owner(c: Mapping[str, Any]) -> str:
    """Who a card is for: the top-level ``owner``, else the first ``owner:`` tag; lower-cased."""
    o = _t(c.get("owner"), 40).strip()
    if not o:
        for t in _list(c.get("tags")):
            if isinstance(t, Mapping) and t.get("class") == "tag-owner":
                o = _t(t.get("text"), 60).strip().removeprefix("owner:").strip()
                break
    return o.lower()[:40]


def _not_moving(idle: int | None) -> bool:
    """Whether a project counts as one that does not move: no step closed in a while, or no date."""
    return idle is None or idle >= AGE_WATCH_DAYS


def _project_idle_days(c: Mapping[str, Any], now: float) -> int | None:
    """Days since the newest closed step (the card's own date when none is closed yet)."""
    closed = [
        d
        for s in _steps_of(c)
        if _t(s.get("status")) == "done" and (d := _days(s.get("date"), now)) is not None
    ]
    if closed:
        return min(closed)
    return _days(c.get("date"), now)


def _board(
    route: str,
    params: Mapping[str, str],
    rows: Sequence[_Row],
    cols: Sequence[tuple[str, str]],
    subtitles: Mapping[str, str],
    projects: Mapping[str, str],
    now: float,
    counts: Mapping[str, int],
    rfi: rfi_feed.FeedState | None = None,
) -> str:
    """The open columns side by side: the file's order, then any column only cards name."""
    board = [(cid, title) for cid, title in cols if cid != "done"]
    known = {cid for cid, _ in board}
    for col in counts:
        if col != "done" and col not in known:
            board.append((col, col))
            known.add(col)
    filtered = "q" in params or "owner" in params
    grouped: dict[str, list[Mapping[str, Any]]] = {cid: [] for cid, _ in board}
    totals: Counter[str] = Counter()
    for r in rows:
        col = _t(r.d.get("column")) or "?"
        if col == "done":
            continue
        totals[col] += 1
        if "q" in params and params["q"].lower() not in r.hay:
            continue
        if "owner" in params and _owner(r.d) != params["owner"]:
            continue
        grouped[col].append(r.d)
    out = ['<div class="board">']
    for i, (cid, title) in enumerate(board):
        cards = grouped[cid]
        generated = cid == RFI_COLUMN and rfi is not None
        if not generated:  # the RFI column keeps the feed's order
            cards.sort(key=_date_key, reverse=True)
        cards.sort(key=lambda d: bool(d.get("parked")))
        k = cid if cid in _COLUMN_CLASS else "other"
        pill = f"{len(cards)} / {totals[cid]}" if filtered else str(totals[cid])
        if generated and not rfi.ok:
            pill = "not measured"
        out.append(
            f'<section class="kcol c-{k}"><h3>{_e(title)} <span class="cnt">{pill}</span></h3>'
        )
        if generated and not rfi.ok:
            out.append(_rfi_note(rfi))
        elif not cards:
            sub = subtitles.get(cid) if i == 0 and not totals[cid] else None
            out.append(f'<p class="muted">{_e(sub) if sub else "none"}</p>')
        out += [
            _card(d, cid, now=now, projects=projects, opened=False)
            for d in cards[:KANBAN_COLUMN_CAP]
        ]
        if len(cards) > KANBAN_COLUMN_CAP:
            link = _href(
                route, {k2: v for k2, v in params.items() if k2 in ("q", "owner")}, status=cid
            )
            out.append(f'<p><a href="{_e(link)}">+{len(cards) - KANBAN_COLUMN_CAP} more</a></p>')
        out.append("</section>")
    out.append("</div>")
    return "".join(out)


def _rfi_note(state: rfi_feed.FeedState) -> str:
    """The RFI column's body when the feed cannot be trusted: the reason and the content's age."""
    age = (
        f" The newest data is {_e(_human_age(state.age_s))} old." if state.age_s is not None else ""
    )
    return f'<p class="muted">not measured: {_e(state.reason)}.{age}</p>'


def _feed_cards(state: rfi_feed.FeedState, now: float) -> list[dict[str, Any]]:
    """The feed as kanban cards of column ``rfi``, in the feed's order (``_order``): the same
    card the page draws for any other, so the column looks like its neighbours."""
    cards: list[dict[str, Any]] = []
    if not state.ok:
        return cards
    for t in state.tasks:
        ltov = t.get("ltov", "")
        passed = False
        parsed = rfi_feed.parse_iso(ltov)
        if parsed is not None:
            passed = parsed.timestamp() <= now
        created = t.get("created", "")[:10]
        cards.append(
            {
                "id": t["id"],
                "title": t.get("title") or t["id"],
                "column": RFI_COLUMN,
                "date": created,
                "tags": [
                    {"class": "tag-priority-high", "text": "LTOV passed"} if passed else
                    {"class": "tag-priority-medium", "text": f"LTOV {ltov[:10]}"}
                ],
                "body": [f"Created {created or 'unknown'}; LTOV {ltov or 'unknown'}."],
                "_order": len(cards),
            }
        )  # fmt: skip
    for a in state.approved:
        date = a.get("date", "")
        days = _days(date, now)
        filed = (
            f"Filed {date}, {days} days ago." if days is not None else "Filing date not recorded."
        )
        tags = [{"class": "tag-owner", "text": f"agent:{a.get('agent') or 'unknown'}"}]
        if a.get("kind"):
            tags.append({"class": "tag-jcode", "text": a["kind"].replace("-", " ")})
        tags.append(
            {"class": "tag-priority-medium", "text": "completion filed"}
            if a.get("completion_filed")
            else {"class": "tag-priority-low", "text": "approved, unbuilt"}
        )
        cards.append(
            {
                "title": a.get("title") or a["file"],
                "column": RFI_COLUMN,
                "date": date,
                "tags": tags,
                "body": [f"<code>human/approved/{_e(a['file'])}</code>", filed],
                "_order": len(cards),
            }
        )
    return cards


def _tag_badge(cls: Any, text: str) -> str:
    return f'<span class="{_TAG_CLASS.get(_t(cls, 60), "bd sev-none")}">{_e(text)}</span>'


def _card(
    c: Mapping[str, Any],
    column: str,
    *,
    now: float,
    projects: Mapping[str, str],
    opened: bool = False,
) -> str:
    """One card.  A project (it has ``steps``) shows its step progress and next step, a step
    card names its project, a task is just a task; the body and the full step list fold."""
    cid = _t(c.get("id"), 40)
    steps = _steps_of(c)
    kind = "project" if steps else "step" if _STEP_ID.fullmatch(cid) else "task"
    done_n = sum(1 for s in steps if _t(s.get("status")) == "done")
    head = ""
    if cid:
        link = _href(
            "/kanban", {}, id=cid.split(".")[0], status=column if column == "done" else None
        )
        head = f'<a class="kid" href="{_e(link)}">{_e(cid)}</a>'
    title = f'<span class="t">{_inline(_t(c.get("title"), 300))}</span>'
    lines = [f"<div>{head}{title}</div>"]
    if kind == "step" and projects.get(cid.split(".")[0]):
        lines.append(f'<span class="muted">step of {_e(projects[cid.split(".")[0]])}</span>')
    if kind == "project":
        total = len(steps)
        lines.append(
            f'<progress max="{total}" value="{done_n}">{done_n}/{total}</progress>'
            f'<span class="muted">{done_n}/{total} steps</span>'
        )
        nxt = next((s for s in steps if _t(s.get("status")) != "done"), None)
        if nxt is not None:
            lines.append(
                f"<div>next: {_e(_t(nxt.get('n'), 6))}. {_inline(_t(nxt.get('text'), 160))}</div>"
            )
        idle = [
            d
            for s in steps
            if _t(s.get("status")) == "done" and (d := _days(s.get("date"), now)) is not None
        ]
        lines.append(
            f'<div class="muted">last step closed {_age_badge(min(idle), ago=True)}</div>'
            if idle
            else '<div class="muted">no step closed yet</div>'
        )
    meta = []
    date = _t(c.get("date"), 20)
    if column != "done":
        age = _age_badge(_days(date, now))
        if age:
            meta.append(age)
    elif date:
        meta.append(f"<span>{_e(date)}</span>")
    seen = set()
    for t in _list(c.get("tags")):
        if isinstance(t, Mapping) and t.get("text"):
            text = _t(t["text"], 60)
            seen.add(text)
            meta.append(_tag_badge(t.get("class"), text))
    for key, cls in (("owner", "tag-owner"), ("tag", "tag-type")):
        text = _t(c.get(key), 60).strip()
        if text and text not in seen and f"{key}:{text}" not in seen:
            meta.append(_tag_badge(cls, f"{key}:{text}" if key == "owner" else text))
    if c.get("parked"):
        meta.append(_badge("parked", "unknown"))
    if meta:
        lines.append(f'<div class="meta">{"".join(meta)}</div>')
    fold = "".join(f"<p>{_inline(p)}</p>" for p in _list(c.get("body")))
    if steps:
        fold += _step_list(steps)
    if fold:
        lines.append(
            f"<details{' open' if opened else ''}><summary>details</summary>{fold}</details>"
        )
    return f'<div class="kc k-{kind}{" parked" if c.get("parked") else ""}">{"".join(lines)}</div>'


def _step_list(steps: Sequence[Mapping[str, Any]]) -> str:
    items = []
    for s in steps:
        done = _t(s.get("status")) == "done"
        tail = ""
        if done and (s.get("date") or s.get("result")):
            result = f" - {_inline(s['result'])}" if s.get("result") else ""
            tail = f' <span class="muted">({_e(_t(s.get("date"), 20))}{result})</span>'
        elif s.get("result"):
            tail = f' <span class="muted">({_inline(s["result"])})</span>'
        mark = "\u2611" if done else "\u2610"
        cls = ' class="d"' if done else ""
        items.append(
            f"<li{cls}>{mark} {_e(_t(s.get('n'), 6))}. {_inline(s.get('text'))}{tail}</li>"
        )
    return f'<ul class="steps">{"".join(items)}</ul>'


def _lesson(
    d: Mapping[str, Any],
    opened: bool,
    scope: _Scope | None = None,
    why: str = "",
    *,
    show_scope: bool = False,
) -> str:
    lid, status = _t(d.get("id"), 40), _t(d.get("status"), 40)
    rec = d.get("recurrences")
    bit = f"bitten {_e(_t(rec, 10) or '?')}x"
    if _recurrences(d) >= 2:
        bit = f'<span class="warn">{bit}</span>'
    tag = f'<span class="bd sev-none">{_e(scope.label)}</span> ' if scope and show_scope else ""
    head = (
        f"<summary><code>{_e(lid)}</code> {_badge(status or '?')} {tag}"
        f"{_e(_t(d.get('title'), 300))} "
        f'<span class="muted">{_e(_t(d.get("date"), 20))} &middot; '
        f"{_e(', '.join(_systems(d)))} &middot; {bit}</span></summary>"
    )
    parts = [
        _field("Symptom: what it looks like", _paras(d.get("symptom"))),
        _field("Contributing factors", _ul(_list(d.get("contributing_factors")), _e)),
        _field("Root cause", _paras(d.get("root_cause"))),
        _field("Corrective action", _paras(d.get("corrective_action"))),
        _field("Preventive control", _paras(d.get("preventive_control"))),
        _field("Verification: the falsifiable test", _paras(d.get("verification"))),
    ]
    for key, label in (("retired_by", "Retired by"), ("detection", "Early detection"),
                       ("note", "Note")):  # fmt: skip
        if d.get(key):
            parts.append(_field(label, _paras(d[key])))
    if d.get("severity"):
        parts.append(f'<p class="muted">severity {_e(_t(d["severity"], 20))}</p>')
    if opened and scope:
        parts.append(f'<p class="muted">Scope: {_e(scope.label)}, by {_e(why)}</p>')
    dim = " dim" if scope and scope.dim else ""
    return (
        f'<div class="pane{dim}" id="{_e(lid)}"><details{" open" if opened else ""}>{head}'
        f"{''.join(parts)}</details></div>"
    )


#: runbook kind -> badge class; any other kind is the neutral badge, never a class from data
_KIND_CLASS = {
    "flow": "bd kind-prop", "host": "bd kind-done", "app": "bd kind-act", "skill": "bd kind-sup"
}  # fmt: skip


def _steps_of_runbook(d: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [s for s in _list(d.get("checklist")) if isinstance(s, Mapping)]


def _applied_lessons(
    d: Mapping[str, Any], lessons: Mapping[str, list[tuple[str, str, str, bool]]]
) -> dict[str, tuple[str, str, bool]]:
    """``{lesson id: (title, status, dimmed)}`` for every lesson that shares a system with the
    runbook."""
    applied: dict[str, tuple[str, str, bool]] = {}
    for s in _systems(d):
        for lid, title, status, dim in lessons.get(_norm(s), []):
            applied[lid] = (title, status, dim)
    return applied


def _runbook(
    d: Mapping[str, Any], opened: bool, lessons: Mapping[str, list[tuple[str, str, str, bool]]]
) -> str:
    rid, kind = _t(d.get("id"), 40), _t(d.get("kind"), 20)
    applied = _applied_lessons(d, lessons)
    n_open = sum(1 for _, st, _ in applied.values() if st == "open")
    kind_cls = _KIND_CLASS.get(kind, "bd sev-none")
    head = (
        f"<summary><code>{_e(rid)}</code> "
        f'<span class="{kind_cls}">{_e(kind or "?")}</span> '
        f'{_e(_t(d.get("name"), 300))} <span class="muted">'
        f"{len(_steps_of_runbook(d))} steps &middot; {len(applied)} lessons apply "
        f"({n_open} open) &middot; {_e(', '.join(_systems(d)))}</span></summary>"
    )
    steps = []
    for s in _steps_of_runbook(d):
        steps.append(
            f'{_inline(s.get("step"))}<br><span class="muted">verify: '
            f"{_inline(s.get('verify'))}</span>"
        )
    parts = [
        _field("What this is", _paras(d.get("summary"))),
        _field("When to use it", _paras(d.get("when_to_use"))),
        _field("Access", _paras(d.get("access"))),
    ]
    ident = d.get("identity")
    if isinstance(ident, Mapping) and ident:
        parts.append(
            _field(
                "Identity",
                "<dl>"
                + "".join(
                    f"<dt>{_e(k)}</dt><dd><code>{_e(_t(v, 200))}</code></dd>"
                    for k, v in ident.items()
                )
                + "</dl>",
            )
        )
    if d.get("dataflow"):
        parts.append(_field("Dataflow", _paras(d["dataflow"])))
    if _list(d.get("gotchas")):
        parts.append(_field("Gotchas", _ul(_list(d["gotchas"]))))
    parts.append(
        _field(
            "Checklist: every step has its own verify",
            '<ol class="rsteps">' + "".join(f"<li>{s}</li>" for s in steps) + "</ol>"
            if steps
            else '<p class="muted">no checklist</p>',
        )
    )
    kf = [k for k in _list(d.get("key_files")) if isinstance(k, Mapping)]
    if kf:
        parts.append(
            _field(
                "Key files",
                _ul(
                    kf,
                    lambda k: f"<code>{_e(_t(k.get('path'), 300))}</code> {_inline(k.get('why'))}",
                ),
            )
        )
    for key, label in (("connections", "Connections"), ("alerts", "Alerts")):
        if d.get(key):
            parts.append(_field(label, _ul(_list(d[key]))))
    parts.append(_field("Done when: the falsifiable check", _paras(d.get("verification"))))
    for key, label in (("rollback", "Rollback"), ("references", "References")):
        if d.get(key):
            parts.append(_field(label, _paras(d[key])))
    aids = d.get("aids")
    if isinstance(aids, Mapping) and aids:
        flat = [(k, v) for k, vs in aids.items() for v in _list(vs)]
        parts.append(
            _field("Aids", _ul(flat, lambda kv: f"{_e(kv[0])}: <code>{_e(_t(kv[1], 300))}</code>"))
        )
    if applied:
        shown = sorted(applied.items(), key=lambda kv: (kv[1][2], kv[0]))[:30]  # dimmed last
        more = len(applied) - len(shown)
        items = [
            f'<span class="{"dim" if dim else ""}">'
            f'<a href="{_e(_href("/lessons", {}, id=lid))}"><code>{_e(lid)}</code></a> '
            f"{_badge(st or '?')} {_e(title)}</span>"
            for lid, (title, st, dim) in shown
        ]
        if more > 0:
            items.append(f'<span class="muted">and {more} more: filter /lessons by system</span>')
        parts.append(_field("Lessons that apply here: read before you touch this",
                            _ul(items, lambda x: x)))  # fmt: skip
    return (
        f'<div class="pane" id="{_e(rid)}"><details{" open" if opened else ""}>{head}'
        f"{''.join(parts)}</details></div>"
    )


def _merge(d: Mapping[str, Any], results: Mapping[str, Any], ran: str = "") -> dict[str, Any]:
    """An invariant with its live verdict: an ``auto`` criterion takes status and evidence from
    the results file, a manual one keeps the register's stamp.  ``ran``: the day of the last run,
    empty when there is no results file to read.  An ``auto`` criterion that run brought no result
    for is ``never-run`` (nothing measures it), which is not the ``untested`` of a missing file."""
    out = dict(d)
    if _t(d.get("evidence")) == "auto":
        r = results.get(_t(d.get("id"))) if isinstance(results, Mapping) else None
        r = r if isinstance(r, Mapping) else {}
        out["status"] = _t(r.get("status")) or (
            "deferred" if d.get("status") == "deferred" else "never-run" if ran else "untested"
        )
        out["evidence_text"] = _t(r.get("evidence"))
        out["checked_at"] = _t(r.get("checked_at"), 40)
        out["last_seen"] = _t(r.get("last_seen"), 40)
        out["ran"] = ran
    else:
        out["status"] = _t(d.get("status")) or "untested"
        out["evidence_text"] = _t(d.get("evidence_note"))
        out["checked_at"] = _t(d.get("last_checked"), 40)
        out["last_seen"] = ""
    if out["status"] not in INVARIANT_STATUSES:
        out["status"] = "error"
    return out


def _criterion_title(d: Mapping[str, Any]) -> str:
    """The criterion in a few words: its ``title``, else the first sentence of its statement
    without its formatting."""
    if title := _t(d.get("title"), 120).strip():
        return title
    text = " ".join(html.unescape(_ALLOWED_TAG.sub("", _t(d.get("statement"), 400))).split())
    text = text.replace("`", "")
    first = re.split(r"(?<!e\.g)(?<!i\.e)(?<=[a-z0-9)])[.:] ", text, maxsplit=1)[0].rstrip(".")
    return first if len(first) <= 120 else first[:117].rsplit(" ", 1)[0] + "..."


def _measured(m: Mapping[str, Any]) -> str:
    """When the verdict was last measured, as plain text.  A result's ``checked_at`` moves only
    when its verdict or evidence changes, so it is told as "the same since", never as the time of
    the last measurement."""
    at = m["checked_at"].replace("T", " ")[:16]
    if m["status"] == "never-run":
        return f"the last run ({m['ran']}) brought no result for it"
    if _t(m.get("evidence")) != "auto":
        return f"last checked by hand {at}" if at else "never checked by hand"
    if not at:
        return "no result yet"
    return f"last run {m['ran']}, the same result since {at}"


def _parts(ms: Sequence[Mapping[str, Any]], *, bold: bool = True) -> str:
    """The parts of a set of criteria in one phrase, counted here and never summed by hand:
    failing (red when above 0), erroring and never run (only when any), not yet tested, holding.
    Deferred criteria are not counted."""
    n = Counter(m["status"] for m in ms)
    fail = f"{n['fail']} failing"
    if n["fail"] and bold:
        fail = f'<b class="s fail">{fail}</b>'
    out = [fail]
    if n["error"]:
        out.append(f"{n['error']} erroring")
    if n["never-run"]:
        out.append(f"{n['never-run']} never run")
    out += [f"{n['untested']} not yet tested", f"{n['pass']} holding"]
    return ", ".join(out)


def _pillar_state(ms: Sequence[Mapping[str, Any]]) -> str:
    """``fail`` if any live criterion fails, ``warn`` if any is errored, never run or untested,
    ``ok`` if all hold, ``unknown`` when none is live.  Deferred criteria do not count."""
    live = [m["status"] for m in ms if m["status"] != "deferred"]
    if not live:
        return "unknown"
    if "fail" in live:
        return "fail"
    return "ok" if all(x == "pass" for x in live) else "warn"


def _pillar_rows(
    order: Sequence[str],
    names: Mapping[str, str],
    by_pillar: Mapping[str, Sequence[Mapping[str, Any]]],
    route: str,
) -> str:
    """One row per pillar: its name and how its criteria stand, in words.  The criteria
    themselves are the cards below: a cell here could hold no more than a number."""
    rows = []
    for p in order:
        ms = by_pillar.get(p, [])
        live = [m for m in ms if m["status"] != "deferred"]
        held = sum(1 for m in live if m["status"] == "pass")
        rows.append(
            f'<div class="prow {_pillar_state(ms)}"><div>'
            f'<a href="{_e(_href(route, {}, pillar=p))}"><b>{_e(p)}</b>'
            f"{' &mdash; ' + _e(names[p]) if names.get(p) else ''}</a><br>"
            f'<span class="muted">{held}/{len(live)} hold</span></div>'
            f"<div>{_parts(ms)}</div></div>"
        )
    return f'<div class="pgrid">{"".join(rows)}</div>'


def _evidence_line(m: Mapping[str, Any]) -> str:
    """The line of the evidence that explains the verdict, in words, 160 characters at most; the
    query and its raw answer stand under "how it is checked"."""
    line = deciding_line(_t(m.get("evidence_text"), 4000), _t(m.get("status"), 20))
    failed = m.get("status") == "fail"
    said = broken_words(_t(m.get("broken"), 200), line) if failed else ""
    said = said or plain_reason(line, _t(m.get("id"), 80))
    return said if len(said) <= 160 else said[:157] + "..."


def _remediation_part(m: Mapping[str, Any]) -> list[str]:
    if m.get("remediation"):
        return [_field("What to do", _paras(m["remediation"]))]
    if m["status"] in ("fail", "error"):
        return [
            '<p><b class="s fail">No remediation recorded</b> this criterion is red and does '
            "not say what to do about it.</p>"
        ]
    return []


def _check_and_remedy(m: Mapping[str, Any]) -> list[str]:
    """The check script, what to do about a red, and the note: the end of every criterion."""
    parts = []
    if m.get("check"):
        parts.append(_field("Check", f"<pre>{_e(_t(m['check'], 4000))}</pre>"))
    parts += _remediation_part(m)
    if m.get("note"):
        parts.append(_field("Note", _paras(m["note"])))
    return parts


def _verdict(m: Mapping[str, Any]) -> str:
    return _badge(_VERDICT_WORDS[m["status"]], m["status"])


def _kind_words(m: Mapping[str, Any], pillars: Mapping[str, str]) -> str:
    pillar = _t(m.get("pillar"), 20)
    how = {"auto": "checked by a machine", "manual": "checked by hand"}
    return " · ".join(
        x
        for x in (
            f"{pillar} {pillars.get(pillar, '')}".strip(),
            how.get(_t(m.get("evidence")), _t(m.get("evidence"), 20)),
            "slow" if m.get("slow") else "",
        )
        if x
    )


def _drill(m: Mapping[str, Any], pillars: Mapping[str, str]) -> str:
    """One criterion, fully open: title, statement, why it matters, observable, expected, the
    last result with its evidence, the check, and what to do."""
    cid = _t(m.get("id"), 40)
    parts = [
        f"<h3><code>{_e(cid)}</code> {_e(_criterion_title(m))} {_verdict(m)}</h3>"
        f'<p class="muted">{_e(_kind_words(m, pillars))}</p>',
        _field("Statement", _inline(m.get("statement")).join(("<p>", "</p>"))),
    ]
    if m.get("why_it_matters"):
        parts.append(_field("Why it matters", _paras(m["why_it_matters"])))
    parts += [
        _field("Observable", _paras(m.get("observable"))),
        _field("Expected", _paras(m.get("expected"))),
    ]
    when = _e(_measured(m))
    if m.get("last_seen"):
        when += f" &middot; last seen {_e(m['last_seen'])}"
    result = f"<p>{_verdict(m)} {when}</p>"
    if m.get("evidence_text"):
        result += f"<pre>{_e(_t(m['evidence_text'], 4000))}</pre>"
    parts.append(_field("Last result", result))
    parts += _check_and_remedy(m)
    return f'<div class="pane" id="{_e(cid)}">{"".join(parts)}</div>'


def _criterion(m: Mapping[str, Any], pillars: Mapping[str, str]) -> str:
    """A card: the id with the title in words, the verdict, what it checks, when it was measured
    and, for one that does not hold, the reason.  How it is checked and what to do fold away."""
    cid, status = _t(m.get("id"), 40), m["status"]
    title = _criterion_title(m)
    line = _evidence_line(m) if status not in ("pass", "deferred") else ""
    statement = " ".join(_t(m.get("statement"), 4000).split())
    out = [
        f'<div class="hcard {_CLASS.get(status, "unknown")}" id="{_e(cid)}"><div class="mh">'
        f'<b class="t"><code>{_e(cid)}</code> {_e(title)}</b>{_verdict(m)}</div>'
    ]
    if statement.rstrip(".") != title:
        out.append(f'<p class="what">{_inline(statement)}</p>')
    if line:
        out.append(f"<p>Why: {_e(line)}</p>")
    if status in ("fail", "error") and not m.get("remediation"):
        out.append('<p><span class="bd sev-none">no remediation</span></p>')
    out.append(f'<div class="meta">{_e(_measured(m))} &middot; {_e(_kind_words(m, pillars))}</div>')
    parts = [
        _field("Observable", _paras(m.get("observable"))),
        _field("Expected", _paras(m.get("expected"))),
    ]
    if m.get("evidence_text"):
        parts.append(_field("Evidence", f"<pre>{_e(_t(m['evidence_text'], 4000))}</pre>"))
    parts += _check_and_remedy(m)
    href = _e(_href("/invariants", {}, id=cid))
    parts.append(f'<p><a href="{href}">open this criterion</a></p>')
    out.append(f"<details><summary>how it is checked</summary>{''.join(parts)}</details></div>")
    return "".join(out)
