# SPDX-License-Identifier: Apache-2.0
"""The signed-in hub as JSON, for the phone app (docs/status.md, "The hub's data for the phone app").

The ``GET`` routes under ``/app`` answer what the pages already say.  Nothing is worked out here:
every state, word and count comes from the function the page itself draws from.

=========================  =======================================================================
``/app/home.json``         the home page: sections, the three lanes, lines, running work, pins
``/app/reading.json``      ``?source=&item=``: the page of one reading
``/app/requests.json``     the requests waiting on the Approvals page, without their text, with
                           what a card needs to take a decision
``/app/request.json``      ``?request=``: one of them in full, with its form token for an approver
``/app/brief.json``        the newest daily brief, as stored and in the page's words
``/app/projects.json``     the unfinished work of the kanban register: projects with their steps,
                           single tasks, whose turn it is, and how old the hub's copy is; and the
                           design decisions, with what is built
``/app/site.json``         what this hub is called, what to say when it cannot be reached, which
                           parts of the app it has, and the version of these answers
=========================  =======================================================================

**Who.**  ``/app`` is withheld (:data:`homelabnext.status.views.APP_ROUTES`), so
:mod:`homelabnext.status.serve` refuses a request (``403``) before anything here runs: by the
viewer group, and the two about requests by the Approvals page's own rule (:meth:`AppSite.door`).  A viewer who may not decide gets ``can_decide: false`` and no token.

**What a phone may rely on.**  A figure that could not be read is ``null``, never ``0``, and a
sentence beside it says why.  ``last_read`` is when the hub last read the source, not when the
phone asked; there is no age.  Every string is plain text as its source gave it, for the app to
insert as text; only a field whose name ends in ``_html`` holds HTML, which
:mod:`homelabnext.status.mdsafe` rendered.  Each answer has a schema in ``schemas/status``
(``app_<name>.schema.json``); it is checked by the tests, not at run time.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from homelabnext.broker.state import is_id

from . import approvals as A
from . import brief as B
from . import dismiss, mdsafe
from . import hud as H
from . import hud_words as W
from . import registers as R
from .agents.auth import AccessLog, Decision
from .appshell import FEATURES
from .model import iso
from .send_site import confirm_words
from .views import REGISTER_PANELS
from .webapp import AppNames
from .worklist import decisions, open_work, questions, replies

__all__ = ["ROUTES", "AppSite"]

HOME = "/app/home.json"
READING = "/app/reading.json"
REQUESTS = "/app/requests.json"
REQUEST = "/app/request.json"
BRIEF = "/app/brief.json"
PROJECTS = "/app/projects.json"
SITE = "/app/site.json"
ROUTES = (HOME, READING, REQUESTS, REQUEST, BRIEF, PROJECTS, SITE)
#: the version of all these answers together: a phone that knows another one says so
API = 1
JSON_TYPE = "application/json"

Response = tuple[int, str, bytes, dict[str, str]]
Answer = tuple[int, dict[str, Any]]

NOT_CONNECTED = W.unmapped_words()[0]  # what a page says of a thing this hub does not have
NO_READING = "The hub has no such source, or the address does not name one reading."
NOT_WAITING = "This request is not waiting for a decision."
NOT_TOLD = f"{NOT_WAITING} What became of it could not be read."
NO_VALIDATOR = "no validator answer"
#: the website's pages of their own, which the app links instead of drawing them
WIDE_PAGES = REGISTER_PANELS | {"topology", "dataflow", "changes", "approved", "board"}
NO_WORK_READ = "Running work could not be measured: no source that reports it has been read."
WORK_SILENT = "Running work could not be measured: a source that reports it is silent."
NOT_KNOWN_WHO = "Who decided this, and when, could not be read."
#: which site of this hub each part of the app needs
_PART = {"requests": "approvals", "brief": "brief", "projects": "registers"}
#: the approval states the broker reports (docs/broker.md)
APPROVAL_STATES = ("none", "valid", "expired", "consumed", "denied", "invalid")


def _schema(route: str) -> str:
    return f"homelabnext.app_{route.removeprefix('/app/').removesuffix('.json')}/1"


#: requests whose judgement of what can be shown is kept
MAX_KEPT = 1000


def _or_none(text: Any) -> str | None:
    """An empty text as ``null``: nothing is known, or nothing is to be said."""
    return str(text) if text else None


# ---------------------------------------------------------------- readings
def _tag(state: str) -> dict[str, str]:
    return {"state": W.clean_state(state), "tag": W.state_tag(state)}


def _group(g: H.Group) -> dict[str, Any]:
    look, tag = g.tagged
    return {
        "id": g.id,
        "title": g.title,
        "state": W.clean_state(g.state),
        "look": look,
        "tag": tag,
        "sentence": g.sentence,
        "short": g.few_words,
        "href": g.href,
    }


def _section(g: H.Group, home: H.Home) -> dict[str, Any]:
    hidden = list(home.shown.hidden.values()) if home.shown is not None else []
    # none is said only where everything behind the section was read: else null, not 0, and the
    # sentence says what is silent or not connected.  A section that repeats the count of waiting
    # requests has no cards to count: its sentence holds the number
    read = g.connected and not g.silent and g.state not in ("unknown", "stale") and not g.requests
    with_you, with_lab = H.HudSite.with_whom(g, home.lanes["now"], home.lanes["lab"])
    return {
        **_group(g),
        "watches": H.SECTION_WORDS[g.id][1],
        "with_you": with_you if with_you or read else None,
        "with_lab": with_lab if with_lab or read else None,
        "dismissed_said": _or_none(H.HudSite.dismissed_words(g, with_you + with_lab, hidden)),
    }


def _trend(t: H.Trend | None) -> dict[str, Any] | None:
    if t is None:
        return None
    return {"said": t.words, "points": [[at, v] for at, v in t.points], "bound": t.bound}


#: (the sender's site, the person) when this hub sends agents
Sending = tuple[Any, str] | None


def _send(key: str, sent: Any, sending: Sending) -> dict[str, Any] | None:
    """What a page says of sending an agent to one reading; ``ask`` holds the confirm step and its
    form, only for a person who may send now."""
    if sent is None or sending is None:
        return None
    site, user = sending
    ask = None
    if sent.offer and user:
        ask = {
            "item": key,
            "occurrence": sent.occurrence,
            "token": site.token(key, sent.occurrence, user, sent.after),
            "confirm": confirm_words(sent.goes, site.max_per_hour),
            **({"after": sent.after} if sent.after else {}),
        }
    if not (sent.said or ask):
        return None
    return {
        "state": sent.state,
        # who goes now where a press would send; who was sent is named in the sentence
        "agent": sent.goes if ask else sent.agent,
        "said": _or_none(sent.said),
        "request": _or_none(sent.request),
        "ask": ask,
    }


def _found(sent: Any, ctx: H.Ctx, sending: Sending) -> dict[str, Any] | None:
    """What the sent agent found, as words: its own only in ``title`` and ``text``."""
    found = sending[0].found(sent, ctx.now) if sending is not None else None
    if found is None:
        return None
    return {
        "said": found.said,
        "run": found.run_id,
        "title": _or_none(found.title),
        "text": _or_none(found.text),
        "written": _or_none(found.written_at),
    }


def _item(i: H.Item, ctx: H.Ctx, sending: Sending = None) -> dict[str, Any]:
    words = H.HudSite.card_words(i, ctx)
    r = ctx.readings.get(i.key) if i.kind == "status" else None
    # an item that is a source nobody could read carries its last try there, its last read here
    read = i.since if i.kind == "source" else i.observed_at
    may = bool(sending and sending[1])
    sent, why = H.card_send(ctx, i)
    if r is not None:
        send = _send(r.key, i.send, sending)
    else:  # the form names the card, or the one source
        send = _send(i.id if i.kind == "group" else i.key, sent, sending)
    # one reading has a page of its own that says it
    found = _found(sent, ctx, sending) if r is None else None
    return {
        "id": i.id,
        "kind": i.kind,
        **_tag(i.state),
        "title": i.title,
        "sentence": i.sentence,
        "who": _or_none(words.who),
        "do": _or_none(words.do),
        "when": words.when,
        "since": _or_none(i.since),
        "last_read": _or_none(read),
        "stands_for": i.folded,
        "trend_said": words.trend.words if words.trend is not None else None,
        "reading": {"source": r.source, "item": r.item} if r is not None else None,
        "links": [{"said": said, "href": href} for said, href in words.links],
        # absent where no agent can be or was sent: the answer of a hub without the sender
        **({"send": send} if send else {}),
        # absent where there is nothing to say, and for a person who may not send
        **({"send_why": why} if why and may else {}),
        **({"found": found} if found else {}),
        # absent on the card of one reading
        **({} if i.kind == "status" else {"members": _members(i, ctx, sending)}),
    }


def _members(i: H.Item, ctx: H.Ctx, sending: Sending) -> list[dict[str, Any]]:
    """What a card stands for, one line each: its readings, or the sources that cannot be read,
    each of which has its own send when there are several."""
    out = []
    if i.kind == "group":
        for key in list(dict.fromkeys(i.of))[: H.LIST_CAP]:
            if (r := ctx.readings.get(key)) is not None:
                out.append(
                    {
                        "reading": {"source": r.source, "item": r.item},
                        "name": r.name,
                        **_tag(r.state),
                        "sentence": r.sentence,
                    }
                )
        return out
    may = bool(sending and sending[1])
    for s in ctx.sources:
        sid = str(s["id"])
        if sid not in i.of:
            continue
        card = H._one_source(ctx, sid, s, 0)
        one = {"reading": None, "name": card.title, **_tag(card.state), "sentence": card.sentence}
        if len(i.of) > 1:  # one source alone: the card's own send is its
            key = f"{sid}/_source"
            sent = ctx.sent(key) if ctx.sent else None
            if send := _send(key, sent, sending):
                one["send"] = send
                if found := _found(sent, ctx, sending):
                    one["found"] = found
            elif sent is None and may and ctx.can_send and not ctx.agent_of(sid):
                one["send_why"] = H.NO_AGENT
        out.append(one)
    return out[: H.LIST_CAP]


def _lane(
    lane: str, home: H.Home, sending: Sending, offer: Callable[[H.Item], Any]
) -> dict[str, Any]:
    rows = home.lanes[lane]
    cap = H.INCOMING_CAP if lane == "incoming" else H.NOW_CAP
    return {
        "id": lane,
        "title": H.LANES[lane],
        "count": len(rows),
        "calm": home.calm[lane],
        "items": [{**_item(i, home.ctx, sending), "dismiss": offer(i)} for i in rows[:cap]],
    }


def _pin(p: H.Pin) -> dict[str, Any]:
    r = p.reading
    return {
        "source": p.source,
        "item": p.item,
        "name": p.name,
        **_tag(r.state if r is not None else "unknown"),
        "value": _or_none(r.value_text) if r is not None else None,
        "said": p.said,
        "limit": _or_none(r.limit_text) if r is not None else None,
        "normal": _or_none(p.normal),
        "last_read": _or_none(p.last_read),
        "trend": _trend(p.trend),
    }


def _uncounted(ctx: H.Ctx) -> str | None:
    """Why the running jobs cannot be counted; None when they can.  A source that was never read
    is not known to report work: it stands in ``sources`` as unread."""
    reports = {str(r.get("source")) for r in ctx.obs if r.get("work")}
    if not reports:
        return NO_WORK_READ
    silent = {str(s["id"]) for s in ctx.sources if s["state"] in ("stale", "fail", "unknown")}
    return WORK_SILENT if reports & silent else None


def _source(ctx: H.Ctx, s: Mapping[str, Any]) -> dict[str, Any]:
    sid = str(s["id"])
    return {
        "id": sid,
        "title": ctx.source_title(sid),
        **_tag(s["state"]),
        "last_read": _or_none(s.get("last_ok")),
        "last_try": _or_none(s.get("last_attempt")),
    }


def _told(t: H.Told, ctx: H.Ctx, sending: Sending = None) -> dict[str, Any]:
    r = t.reading
    sent = ctx.sent(r.key) if ctx.sent else None
    send = _send(r.key, sent, sending)
    found = _found(sent, ctx, sending)
    may = bool(sending and sending[1])
    unnamed = sent is None and may and ctx.can_send and r.state != "ok" and not ctx.agent_of(r.key)
    return {
        **({"send": send} if send else {}),
        **({"send_why": H.NO_AGENT} if unnamed else {}),
        # absent where nothing is said of an answer: the answer of a hub that gets none
        **({"found": found} if found else {}),
        "id": r.key,
        "name": r.name,
        **_tag(r.state),
        "sentence": _or_none(t.lead),
        "value": _or_none(r.value_text),
        "normal": _or_none(ctx.normal(r)),
        "since": _or_none(r.since),
        "last_read": _or_none(r.observed_at),
        # "Last read: 3m ago" is an age, which is wrong as soon as the phone keeps the answer
        "facts": [
            {"id": f.id, "word": f.word, "text": f.text, "href": _or_none(f.href)}
            for f in t.facts
            if f.id != "last-read"
        ],
        "trend": _trend(t.trend),
        "what": _or_none(r.what),
        "technical": t.technical,
    }


# ---------------------------------------------------------------- requests
def _grounding(texts: A.Texts) -> dict[str, Any]:
    """The counts of the grounding badge and its words, never the values it found missing."""
    if not texts.review.strip():
        m = None
    else:
        m = A.measure_response(texts.review, texts.proposal[1] if texts.proposal else None)
    if m is None or m.outcome == "error":
        said = NO_VALIDATOR if m is None else f"{A.grounding_words(m)}: {m.reason}"
        return {
            "outcome": "none" if m is None else "error",
            "said": said,
            "cited": None,
            "grounded": None,
            "absent": None,
            "unknown_technique": None,
        }
    return {
        **m.counts(),
        "said": A.grounding_words(m),
        "absent": [{"kind": k, "count": len(v)} for k, v in sorted(m.absent.items())],
    }


def _approval_state(r: Mapping[str, Any]) -> str | None:
    """As the page judges it; None for a word this hub does not know."""
    if A.approval_valid(r):
        return "valid"
    if A.approval_lapsed(r):
        return "expired"
    state = r.get("approval_state") or "none"
    return state if state in APPROVAL_STATES else None


def _broken(f: Mapping[str, Any], error: str) -> tuple[dict[str, Any], A.Texts]:
    said = A.undrawable(error)
    bare = {**f, "error": error, "review": "", "body": None, "format": None}
    return bare, A.Texts("", None, [], said)


def _read(r: Mapping[str, Any], site: A.ApprovalsSite) -> tuple[Mapping[str, Any], A.Texts]:
    """The facts and texts of a row, or for one that cannot be read, words that say so."""
    f = site.read(r)
    if "error" in f:
        return _broken(f, f["error"])
    try:
        return f, A.request_texts(r, f)
    except Exception as exc:
        return _broken(f, type(exc).__name__)


def _notes(r: Mapping[str, Any], f: Mapping[str, Any], texts: A.Texts) -> list[str]:
    """The lines the card says about the request beside its texts and parameters."""
    said = (
        (A.RTL_WORDS, A._right_to_left(r)),
        (A.UNREAD_WORDS, f.get("unread_header")),
        (A.COMPACT_WORDS, texts.compact),
    )
    notes = [words for words, on in said if on]
    if record := A.record_line(r):
        notes.append(record)
    if cut := A._cut_words(f):
        notes.append(re.sub(r"<[^>]*>", "", cut))
    raw = r.get("params")
    if not texts.proposal and isinstance(raw, Mapping):
        notes += [
            f"hidden by the lab: parameter {mdsafe.quoted_name(k)}"
            for k, v in sorted(raw.items())
            if isinstance(v, str) and A._KEYED_RE.fullmatch(v)
        ]
    return notes


def _broker(j: A.Judged, f: Mapping[str, Any]) -> dict[str, Any]:
    """The broker's judgement as the card says it; with none, null and the sentence that says why.
    ``f`` and ``j`` as :func:`.approvals.rated` gave them."""
    judged = j.state == "judged"
    return {
        "state": "not_judged" if j.state == "none" else j.state,
        "said": j.line,
        "score": j.score,
        "of": j.most,
        "tier": _or_none(j.tier),
        "gate_only_watching": j.watching if judged else None,
        "gate_applies": j.applies if judged else None,
        "reasons": list(j.reasons),
        "risk_by": f["risk_by"],
        "claimed_risk": _or_none(f["claimed"]),
    }


def _unshown(
    r: Mapping[str, Any], f: Mapping[str, Any], texts: A.Texts
) -> tuple[Mapping[str, Any], A.Texts, list[str], list[str]]:
    """``(facts, texts, the names the card does not show, its notes)``: the Approvals page's own
    judgement.  A request with anything not shown cannot be approved."""
    unshown: list[str] = []
    notes: list[str] = []
    if "error" not in f:
        try:
            unshown = A.request_content(r, f)[1]
            notes = _notes(r, f, texts)
        except Exception as exc:
            f, texts = _broken(f, type(exc).__name__)
    if "error" in f:
        unshown, notes = ["params"], []
    return f, texts, unshown, notes


def _why_not(f: Mapping[str, Any], unshown: list[str]) -> str | None:
    if not unshown:
        return None
    return A.undrawable(f["error"]) if "error" in f else A.lock_words(f, unshown)


def _request_row(
    r: Mapping[str, Any], f: Mapping[str, Any], texts: A.Texts, may_decide: bool, j: A.Judged
) -> dict[str, Any]:
    evidence = texts.proposal[1] if texts.proposal else None
    cls, label = A.verdict_shown(f["verdict"], A.grounding_of(texts.review, evidence), f["format"])
    return {
        "id": str(r.get("request_id", "")),
        "digest": str(r.get("digest", "")),
        "risk": f["risk"] or "unrated",
        "broker": _broker(j, f),
        "kind": f["kind"],
        "agent": f["agent"],
        "title": f["title"],
        "summary": f["summary"],
        "created": _or_none(r.get("created")),
        "verdict": {"said": label, "look": cls.removeprefix("vd-") or "none"},
        "grounding": _grounding(texts),
        "approval_state": _approval_state(r),
        "can_decide": may_decide and not A.approval_valid(r),
    }


# ---------------------------------------------------------------- the site
class AppSite:
    """The routes over the sites whose pages they repeat.  A page this hub does not serve is
    None; its route then answers ``404`` and says that it is not connected."""

    def __init__(
        self,
        hud: H.HudSite | None,
        *,
        approvals: A.ApprovalsSite | None = None,
        brief: B.BriefSite | None = None,
        registers: R.RegistersSite | None = None,
        names: AppNames | None = None,
    ) -> None:
        self.hud, self.approvals, self.brief = hud, approvals, brief
        self.registers = registers
        #: the site that takes answers (:mod:`.answers`); set where the server has one
        self.answers: Any = None
        #: "Close this alert" (:mod:`.close_site`), the same
        self.closer: Any = None
        self.names = names or AppNames()
        #: the parts this hub has (:data:`homelabnext.status.appshell.FEATURES`)
        self.features = tuple(k for k in FEATURES if getattr(self, _PART[k]) is not None)
        self._answered: float | None = None  # when the broker last listed the requests here
        self._shown: dict[tuple[str, str], tuple[str | None, list[str]]] = {}  # see _listed

    def door(self, route: str, client: str | None, headers: Any) -> Decision | None:
        """The Approvals page's own judgement for the two routes about its requests; None for a
        route that is judged like every withheld page."""
        if self.approvals is None or route not in (REQUESTS, REQUEST):
            return None
        return self.approvals._viewer(client, headers)

    def handle(
        self,
        route: str,
        query: str,
        document: Callable[[], Mapping[str, Any]],
        client: str | None,
        headers: Any,
        *,
        user: str,
        log: AccessLog | None,
    ) -> Response | None:
        """The answer for one of :data:`ROUTES`, or None for another route.  The caller has judged
        the request at the front door.  ``log``: the viewers' access log; the routes about requests
        write to the Approvals page's own.  Polling is written once an hour per person, the opening
        of one request every time."""
        if route not in ROUTES:
            return None
        q = H._params(query)
        rid = q.get("request")
        rid = rid if is_id(rid) else None
        if self.approvals is not None and route in (REQUESTS, REQUEST):
            log = self.approvals.access_log
        if log is not None:
            if route == REQUEST:
                log.append(user, route.lstrip("/"), request=rid)
            else:
                log.append_throttled(user, route.lstrip("/"))
        try:
            actor = None
            if route in (HOME, READING) and self.hud is not None:
                actor = self.hud.actor(client, headers, user)
            if route == HOME:
                code, said = self._home(document, user, self._sending(client, headers, user), actor)
                if code == 200:
                    said |= self._decide(client, headers, user, said["requests"])
                    self._mark_closable(said["lanes"], self._closing(client, headers, user))
            elif route == READING:
                sending = self._sending(client, headers, user)
                code, said = self._reading(q, document, user, sending, actor)
                if code == 200 and (who := self._closing(client, headers, user)):
                    for one in said["readings"]:
                        if offer := self.closer.offer(one["id"], who):
                            one["close"] = offer
            elif route == BRIEF:
                code, said = self._brief()
            elif route == SITE:
                code, said = 200, self._site()
            else:
                can = self.approvals is not None and self.approvals.may_decide(
                    client, headers, user
                )
                if route == PROJECTS:
                    code, said = self._projects(can, user)
                elif route == REQUESTS:
                    code, said = self._requests(can, user)
                else:
                    code, said = self._request(rid, user, can)
            return self._reply(route, code, said)
        except Exception as exc:  # an answer that cannot be built says so; nothing in it is a zero
            print(f"hnx status serve: {route}: {type(exc).__name__}", file=sys.stderr)
            return self._reply(route, 500, {**_EMPTY[route], "why": H.unbuilt(exc)})

    @staticmethod
    def _reply(route: str, code: int, said: Mapping[str, Any]) -> Response:
        doc = {"schema": _schema(route), **said}
        # allow_nan: a figure JSON cannot carry fails here, on the hub, not in the phone's parser
        return code, JSON_TYPE, json.dumps(doc, allow_nan=False).encode("utf-8"), {}

    def _sending(self, client: str | None, headers: Any, user: str) -> Sending:
        """The sender's site and who may send here: nobody is an empty name."""
        site = self.hud.sender if self.hud is not None else None
        if site is None:
            return None
        return site, user if site.approvals.may_decide(client, headers, user) else ""

    def _closing(self, client: str | None, headers: Any, user: str) -> str:
        """Who may close an alert here: empty for nobody."""
        site = self.closer
        if site is None or not site.approvals.may_decide(client, headers, user):
            return ""
        return user

    def _mark_closable(self, lanes: Sequence[Mapping[str, Any]], who: str) -> None:
        """A card or a member of a card that is one open alert says so: the app then draws the way
        to its page."""
        if not who:
            return
        can = self.closer.closable_readings()
        for item in (i for lane in lanes for i in lane["items"]):
            for one in (item, *item.get("members", ())):
                reading = one.get("reading")
                if reading and (reading["source"], reading["item"]) in can:
                    one["closable"] = True

    # -- readings ---------------------------------------------------------
    # -- dismiss and undo -------------------------------------------------
    def _offer(self, facts: Any, shown: Any, card: str, of: Sequence[str], actor: str) -> Any:
        """The fields a Dismiss of this card posts, without ``how`` and ``back``; None: none."""
        if shown is None or shown.error or not facts.dismissable(of):
            return None
        site = self.hud.dismissals
        return site.fields(dismiss.DISMISS, shown.handle(facts, card, of), actor)

    def _undo(self, mark: Any, actor: str) -> dict[str, str]:
        return self.hud.dismissals.fields(dismiss.UNDO, mark.handle, actor)

    def _dismissed(self, home: H.Home, actor: str | None) -> list[dict[str, Any]] | None:
        if home.shown is None or actor is None:
            return None
        out = []
        for mark in sorted(home.shown.hidden.values(), key=lambda m: m.card.id):
            r = home.ctx.readings.get(mark.card.key) if mark.card.kind == "status" else None
            out.append(
                {
                    "id": mark.card.id,
                    "title": mark.card.title,
                    **_tag(mark.state),
                    "colour": mark.colour,
                    "said": mark.said,
                    "reading": {"source": r.source, "item": r.item} if r is not None else None,
                    "undo": self._undo(mark, actor),
                }
            )
        return out

    def _home(
        self,
        document: Callable[[], Mapping[str, Any]],
        user: str,
        sending: Sending,
        actor: str | None,
    ) -> Answer:
        if self.hud is None:
            return 404, {**_EMPTY[HOME], "why": NOT_CONNECTED}
        # asked for before the page takes its count: the time can be too old, never too new
        read = self.approvals.counted()[1] if self.approvals is not None else None
        doc = document()
        home = self.hud.homepage(doc, actor, user)
        ctx = home.ctx

        def offer(i: H.Item) -> Any:
            if home.shown is None:
                return None
            return self._offer(home.facts, home.shown, i.id, dismiss.members(i), actor)

        unread = home.shown is not None and home.shown.error
        jobs, uncounted = H.running(ctx.obs), _uncounted(ctx)
        # the app's number is the requests its list shows; the notes have their own line
        requests = ctx.waiting_count
        if requests is not None:
            requests -= ctx.notes_count
        waits = W.waiting_words(requests)[1] if ctx.waiting is not None else NOT_CONNECTED
        return 200, {
            "why": None,
            "title": str(doc.get("title") or "Status"),
            "user": _or_none(user),
            "website": [
                {"title": str(m["title"]), "href": m["href"]}
                for m in doc["menu"]
                if m.get("panel") in WIDE_PAGES and m["available"]
            ],
            "requests": requests,
            "requests_said": waits,
            "notes": None if requests is None else ctx.notes_count,
            "notes_said": None if requests is None else W.notes_words(requests, ctx.notes_count),
            "requests_last_read": iso(read) if read is not None else None,
            "sections": [_section(g, home) for g in home.sections],
            "lanes": [_lane(lane, home, sending, offer) for lane in H.LANES],
            "dismissed": self._dismissed(home, actor),
            "dismissed_why": dismiss.UNREADABLE if unread else None,
            "lines": [
                {"title": title, "note": note, "stations": [_group(g) for g in stations]}
                for title, note, stations in home.lines
            ],
            "running": [
                {
                    "module": str(r["module"]),
                    "item": str(r["item"]),
                    "summary": str(r["summary"]),
                    "last_read": _or_none(r.get("observed_at")),
                }
                for r in jobs[: H.RUNNING_CAP]
            ],
            "running_count": None if uncounted else len(jobs),
            "running_said": uncounted,
            "pins": [_pin(p) for p in home.pins],
            "sources": [_source(ctx, s) for s in ctx.sources],
        }

    def _reading(
        self,
        q: Mapping[str, str],
        document: Callable[[], Mapping[str, Any]],
        user: str,
        sending: Sending,
        actor: str | None,
    ) -> Answer:
        sid, item = q.get("source", ""), q.get("item", "")
        if self.hud is None or sid not in self.hud.specs or not item:
            why = NOT_CONNECTED if self.hud is None else NO_READING
            return 404, {**_EMPTY[READING], "why": why}
        ctx, told = self.hud.told(document(), sid, item, user, q.get("module"))
        row = next((s for s in ctx.sources if s["id"] == sid), {"id": sid, "state": "unknown"})
        gone = None
        if not told and ctx.sent and sending:
            gone = (
                ctx.sent(f"{sid}/{q['module']}/{item}")
                if "module" in q
                else ctx.sent(f"{sid}/{item}", gone=True)
            )
        facts, shown = self.hud._dismissals(ctx, actor)
        readings = []
        for t in told:
            offer, mine = None, None
            if shown is not None and (card := facts.reading_card(t.reading.key)) is not None:
                if mark := shown.mark(facts, *card, t.reading.state):
                    mine = {"said": mark.said, "undo": self._undo(mark, actor)}
                else:
                    offer = self._offer(facts, shown, *card, actor)
            readings.append({**_told(t, ctx, sending), "dismiss": offer, "dismissed": mine})
        unread = shown is not None and shown.error
        return 200, {
            # a reading its source no longer lists, after an agent was sent to it
            **({"sent_said": gone.said} if gone is not None and gone.said else {}),
            "why": None if told else H.NOT_REPORTED,
            "source": _source(ctx, row),
            "readings": readings,
            "dismissed_why": dismiss.UNREADABLE if unread else None,
        }

    # -- requests ---------------------------------------------------------
    def _pending(
        self, empty: Mapping[str, Any]
    ) -> tuple[tuple[list[Mapping[str, Any]], int, int] | None, Any]:
        """``((rows, how many were no object, how many notes wait), None)``, or
        ``(None, the answer)`` when there are none to be had."""
        if self.approvals is None:
            return None, (404, {**empty, "why": NOT_CONNECTED})
        try:
            both = getattr(self.approvals.client, "waiting_counts", None)
            answered, notes = both() if both else (self.approvals.client.pending(), None)
            answered = list(answered)
            rows = [r for r in answered if isinstance(r, Mapping)]
            left = len(answered) - len(rows)
            if left:
                print(f"hnx status serve: approvals: {left} row(s) not an object", file=sys.stderr)
            self._answered = self.approvals.clock()
            return (rows, left, notes or 0), None
        except Exception as exc:  # down, or it refused the relay: the page's own status and words
            times = [t for t in (self._answered, self.approvals.last_counted()) if t is not None]
            last = iso(max(times)) if times else None
            return None, (502, {**empty, "why": A.broker_silent(exc), "last_read": last})

    def _requests(self, can: bool, user: str) -> Answer:
        got, failed = self._pending({**_EMPTY[REQUESTS], "can_decide": can})
        if got is None or self.approvals is None:
            return failed
        rows, unread, notes = got
        said = []
        scores = self.approvals.judgements(rows)
        for r in rows:
            f, texts, unshown = self._listed(r)
            f, j = A.rated(r, f, scores.get(A.id_of(r), A.UNREAD))
            row = _request_row(r, f, texts, can, j)
            # what a card of the list needs to take a decision: never the text itself
            said.append(
                {
                    **row,
                    "action": str(r.get("action") or ""),
                    "target": _or_none(r.get("target")),
                    "not_shown": unshown,
                    "not_shown_why": _why_not(f, unshown),
                    "more": bool(texts.proposal or texts.params or texts.others or texts.review),
                    "token": self.approvals.token(row["id"], row["digest"], user)
                    if row["can_decide"]
                    else None,
                }
            )
        return 200, {
            "why": None,
            "last_read": iso(self.approvals.clock()),
            "can_decide": can,
            "waiting": A.undecided(rows) + unread,  # as the page counts them
            "unread": unread,
            "notes": notes,
            "notes_said": W.notes_words(A.undecided(rows) + unread, notes),
            "requests": said,
        }

    def _listed(self, r: Mapping[str, Any]) -> tuple[Mapping[str, Any], A.Texts, list[str]]:
        """A row of the list. What of it cannot be shown costs a rendering of its texts, so it is
        worked out once for each id and digest and kept."""
        site = self.approvals
        assert site is not None
        f, texts = _read(r, site)
        key = (A.id_of(r), str(r.get("digest")))
        if (kept := self._shown.get(key)) is None:
            f, texts, unshown, _ = _unshown(r, f, texts)
            if len(self._shown) >= MAX_KEPT:
                self._shown.clear()
            self._shown[key] = (f.get("error"), unshown)
            return f, texts, unshown
        error, unshown = kept
        if error and "error" not in f:
            f, texts = _broken(f, error)
        return f, texts, unshown

    def _request(self, rid: str | None, user: str, can: bool) -> Answer:
        empty = _EMPTY[REQUEST]
        if rid is None:
            return 404, {**empty, "why": NOT_WAITING}
        got, failed = self._pending(empty)
        if got is None or self.approvals is None:
            return failed
        rows = got[0]
        site, now = self.approvals, self.approvals.clock()
        read = {"last_read": iso(now)}
        r = next((r for r in rows if r.get("request_id") == rid), None)
        if r is None:
            try:
                hit = site.became(rid)
            except Exception:
                return 404, {**empty, **read, "why": NOT_TOLD}
            became = _decision(*hit, now) if hit else None
            return 404, {**empty, **read, "why": NOT_WAITING, "became": became}
        j = site.judgements(rows, first=rid).get(rid, A.UNREAD)
        known = site._known_refs(rows) if site.form is not None else None
        return 200, {**empty, **read, "request": self._one(r, user, can, now, j, known)}

    def _one(
        self,
        r: Mapping[str, Any],
        user: str,
        can: bool,
        now: float,
        j: A.Judged = A.UNJUDGED,
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> dict[str, Any]:
        assert self.approvals is not None
        f, texts = _read(r, self.approvals)
        f, texts, unshown, notes = _unshown(r, f, texts)
        f, j = A.rated(r, f, j)
        row = _request_row(r, f, texts, can, j)
        decided = self.approvals._decided_by([r], ()).get(row["id"])
        kind = "approved" if A.approval_valid(r) else "lapsed" if A.approval_lapsed(r) else None
        proposal = texts.proposal
        may = row["can_decide"]
        return {
            **row,
            "action": str(r.get("action") or ""),
            "files_a_text": f["files_a_text"],
            "reviewer": f["format"].reviewer if f["format"] else None,
            "actor": str(r.get("actor") or ""),
            "target": _or_none(r.get("target")),
            "file": _or_none(f["file"]),
            "approval": _decision(kind, decided, now) if kind else None,
            # the page says one thing: an approval that waits to be applied, or who may decide
            "note": (
                None
                if can or A.approval_valid(r)
                else "".join(A.ApprovalsSite.state_words("readonly", None, now))
            ),
            "review_html": mdsafe.literal(texts.review) if texts.review else None,
            "form": None if "error" in f else self.approvals.form_data(r, f, known),
            "proposal_html": mdsafe.literal(proposal[1]) if proposal else None,
            "proposal_text": proposal[1] if proposal else None,
            "others": [
                {"name": k, "text": v, "text_html": mdsafe.literal(v)} for k, v in texts.others
            ],
            "params_text": _or_none(texts.params),
            "also": [] if "error" in f else [e._asdict() for e in A.also_params(r, f)],
            "not_shown": unshown,
            "not_shown_why": _why_not(f, unshown),
            "text_param": proposal[0] if proposal else None,
            "notes": notes,
            "modified_param": (
                proposal[0]
                if may
                and not unshown
                and proposal
                and A.editable(proposal)
                and A.takes_changes(f, j)
                else None
            ),
            "token": self.approvals.token(row["id"], row["digest"], user) if may else None,
        }

    # -- what waits for a decision ----------------------------------------
    def _decide(
        self, client: str | None, headers: Any, user: str, requests: int | None
    ) -> dict[str, Any]:
        """Questions and requests together, for the number on Now; nothing for a hub that is
        given no ``questions.yml``.  A count that could not be taken is null, and so is the sum."""
        if self.registers is None:
            return {}
        try:
            found = self.registers.questions()
        except R.RegisterError:
            count, unread = None, True
        else:
            if found is None:
                return {}
            if self.answers is None:
                count = sum(q["state"] == "open" for q in found[0])
            else:  # an answered question waits for the lab, not for a person
                count = self.answers.waiting(found[0], self.registers.cards())
            unread = bool(found[1])
        may = self.approvals is not None and self.approvals.may_decide(client, headers, user)
        asked = None if self.approvals is None else requests
        total = None
        if count is not None and not unread and (self.approvals is None or asked is not None):
            total = count + (asked or 0)
        parts, lost = [], []
        for n, one, known in (
            (count, "question", True),
            (asked, "request", self.approvals is not None),
        ):
            if not known:
                continue
            if n is None:
                lost.append(f"The {one}s could not be counted.")
            else:
                parts.append(f"{n} {one}{'' if n == 1 else 's'}")
        if unread and count is not None:
            lost.append("Some questions could not be read.")
        who = "you" if may else "the operator"
        if total is None:
            said = "Could not count the decisions"
        elif not total:
            said = f"No decision waits for {who}"
        else:
            said = f"{'decision waits' if total == 1 else 'decisions wait'} for {who}"
        joined = " and ".join(parts)
        if lost:  # each of them is a sentence
            joined = " ".join([f"{joined}."] * bool(parts) + lost)
        return {
            "questions": count,
            "decide": total,
            "decide_said": said,
            "decide_parts": joined,
        }

    # -- the unfinished work ----------------------------------------------
    def _projects(self, can: bool, user: str) -> Answer:
        if self.registers is None:
            return 404, {**_EMPTY[PROJECTS], "why": NOT_CONNECTED}
        snap = self.registers.snapshot()
        said = {
            **_EMPTY[PROJECTS],
            "stale": snap.stale and snap.stale[0].upper() + snap.stale[1:],
            "last_read": snap.at,
            "commit": _or_none(snap.commit),
            "can_decide": can,
            **decisions(self.registers),
        }
        asked, board = questions(self.registers)
        said.update(asked)
        if self.answers is not None and board is not None:
            said.update(replies(self.answers, board, said, user if can else ""))
        try:
            return 200, {**said, **open_work(self.registers, board)}
        except R.RegisterError as exc:  # as the page says it, and no list, not an empty one
            return 200, {**said, "why": f"This register cannot be shown: {exc}"}

    # -- the hub itself ---------------------------------------------------
    def _site(self) -> dict[str, Any]:
        return {"why": None, "api": API, **self.names._asdict(), "features": list(self.features)}

    # -- the brief --------------------------------------------------------
    def _brief(self) -> Answer:
        if self.brief is None:
            return 404, {**_EMPTY[BRIEF], "why": NOT_CONNECTED}
        doc, why, stale = self.brief.newest()
        if doc is None:
            return 200, {**_EMPTY[BRIEF], "why": why, "stale": _or_none(stale)}
        title, covers, who = B.head_words(doc)
        sections = []
        for name, title_ in B.words.NAMES.items():
            look, tag, said, rows = B.section_words(name, doc["sections"][name])
            cards = [
                # a field a card does not have is left out, not sent empty
                {k: v for k, v in r._asdict().items() if v or k not in ("also", "opens")}
                | {"look": r.look or "unknown"}
                for r in rows
            ]
            sections.append(
                {
                    "id": name,
                    "title": title_,
                    "look": look,
                    "tag": tag,
                    "said": said,
                    "cards": cards,
                }
            )
        needs = [{"look": k, "tag": W.state_tag(k), "said": said} for k, said in B.needs_rows(doc)]
        return 200, {
            "why": None,
            "stale": _or_none(stale),
            # the job reads the sources when it writes the brief; the page asks none
            "last_read": doc["generated_at"],
            "page": {
                "title": title,
                "covers": covers,
                "summary": doc["summary"]["text"],
                "written_by": who,
                "needs": needs,
                "calm": B.NO_NEED,
                "sections": sections,
            },
            "brief": doc,
        }


def _decision(kind: str, rec: Mapping[str, Any] | None, now: float) -> dict[str, Any]:
    """Who decided a request and when, in the page's words; a part the record lacks is null."""
    rec = rec or {}
    return {
        "kind": kind,
        "said": "".join(A.ApprovalsSite.state_words(kind, rec, now)),
        "by": _or_none(rec.get("caller")),
        "at": _or_none(rec.get("at")),
        "with_changes": bool(rec.get("modified_digest")) if rec else None,
        "why": None if rec else NOT_KNOWN_WHO,
    }


#: each answer with nothing in it: every figure null, for a route that has none to give
_EMPTY: dict[str, dict[str, Any]] = {
    HOME: dict.fromkeys(
        (
            "why", "title", "user", "website", "requests", "requests_said", "requests_last_read",
            "notes", "notes_said",
            "sections", "lanes", "lines", "running", "running_count", "running_said", "pins",
            "sources", "dismissed", "dismissed_why",
        )
    ),
    READING: dict.fromkeys(("why", "source", "readings", "dismissed_why")),
    REQUESTS: {
        **dict.fromkeys(
            ("why", "last_read", "waiting", "unread", "notes", "notes_said", "requests")
        ),
        "can_decide": False,
    },
    REQUEST: dict.fromkeys(("why", "last_read", "request", "became")),
    BRIEF: dict.fromkeys(("why", "stale", "last_read", "page", "brief")),
    PROJECTS: {
        **dict.fromkeys(
            ("why", "stale", "last_read", "commit", "projects", "tasks", "decisions",
             "decisions_why")
        ),
        "can_decide": False,
    },
    SITE: dict.fromkeys(("why", "api", "name", "short_name", "reach_hint", "features")),
}  # fmt: skip
