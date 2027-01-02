# SPDX-License-Identifier: Apache-2.0
"""The hub's Approvals page: people approve broker requests through the front door (ADR-0017,
stage 2b).

``GET /approvals`` lists the broker requests awaiting an approver (action, actor, target, params,
created, digest, age) and the recent decisions; ``POST /approvals/decide`` approves or denies one.
The hub is the broker's **approval relay** (``approval_relays`` in the broker manifest): it speaks
to the broker socket with :class:`homelabnext.broker.client.BrokerClient`, as its own system user,
and names the human it authenticated.  The broker still judges that human (approver allowlist, no
self-approval, no agent approver).

Who may do what -- the private tier's front door (:func:`.agents.auth.authorize`: trusted proxy
address, shared front-door secret header, the forward-auth identity header), then a group:

=========================  ==================================================================
see the queue (``GET``)    a **viewer group** (the private tier's) *or* an approver group:
                           pending params are as sensitive as the private tier's details
approve / deny (``POST``)  an **approver group** only, none of them a viewer group
=========================  ==================================================================

The approver sent to the broker is ``issuer`` = the configured SSO issuer and ``subject`` = the
forward-auth username **unchanged**: the IdP's ``preferred_username`` claim
(:data:`homelabnext.edge_identity.USERNAME_CLAIM`), which the reference auth proxy sends as
``X-Auth-Request-Preferred-Username`` and the edge copies (never ``X-Auth-Request-User``: that is
the proxy's user-id claim, an email or ``sub`` under its defaults, which no allowlist names; the
SSH CA signs from the same claim, so a person is one name on both) -- **never anything from the
form body**, which may carry only ``request_id``, ``digest``, ``decision``, ``token``, ``note`` and,
for ``decision=modify`` (approve with the approver's changes), ``modified_text`` and ``modified_param``.
The broker matches its approver allowlist exactly, and an IdP's usernames may be case-sensitive (in
some IdPs ``Bob`` and ``bob`` can be two accounts; the default IdP stores them lower case), so the
hub never folds one into another: a username that is not already a canonical approver subject
(:data:`SUBJECT_RE`, the approval schema's: lower-case, a letter first, then letters, digits,
``.``, ``_`` or ``-``) cannot decide (``403``) and the page says why.

This is the hub's only state-changing endpoint, so a decision passes, in order (first failure
answers): the front door and the approver group (``403``); a same-origin ``Origin`` (or, without
one, ``Referer``) -- scheme, host and port equal to the configured ``public_origin``, or, without
one, host and port equal to the request's ``Host`` (:func:`same_origin`) -- and no cross-site
``Sec-Fetch-Site`` (``403``);
``application/x-www-form-urlencoded`` (``415``) with a ``Content-Length`` (``411``) of at most
:data:`MAX_FORM_BYTES` (``413``) holding exactly the fields above, each well-formed (``400``); the CSRF token
(``403``): an HMAC over the issue time, the request id, the digest shown and the approver, valid
for :data:`TOKEN_TTL_S`, under the key ``approvals.csrf_key`` names in the secret store (so a token
survives a restart and verifies on every hub instance with that key; without it, a key drawn when
the hub starts, and a startup warning); then the broker's **current** digest
for that request must equal the one the form carries -- the human approves exactly what they saw
(``409``).  A re-submit of a decision the same approver already made answers ``200`` "already
decided" and files nothing; a request no longer awaiting approval is ``409``; a broker refusal is
``403`` with its reason; an unreachable broker ``502``.  Every attempt, refused or not, is one line
in the hub's access log (``view: approve | deny | decide``, ``request``, ``outcome``, ``reason``).

**"Nothing was sent" and "refused" are said only when known.**  A failure before the broker is asked
to act answers "refused, nothing was sent".  A failure of ``approve``/``deny`` that is not a refusal
the broker states (:func:`_outcome_unknown`) may have left the decision filed: ``502``, ``outcome:
unknown`` (in the JSON and the access log) and :data:`UNKNOWN` (:data:`UNKNOWN_FORM` without the
script).  The script says the same for a lost answer or one that is not the hub's (JSON naming this
request, or a one-line refusal), marks the card, and after a later poll says :data:`DECIDED` or
:data:`STILL`.  A press on a request whose approval on file carries other text than the press
(``modified_digest`` of its audit record) is ``409`` and says what is on file.  A board asked for
before the latest answer to a decision is dropped.  A ``401`` that is not the hub's reads
:data:`SIGNED_OUT`.

Rendering is escaped text only.  The page carries one small inline script (its hash is in the page's
CSP, with ``connect-src 'self'``), and **everything works with it off**: the buttons of a card stand
under its title, above its text, open or closed; a card opens and closes with the native
``<details>`` of its title, and the page's style shows the text below the buttons while that is
open; Approve, Deny and "Approve with changes" are plain forms; the filter
and sort chips are plain links.  With the script on, nothing navigates: a decision is posted with
``fetch`` (``Accept: application/json``) and the card is updated in place (the decided state, no
buttons, the count), and a chip fetches the board and swaps it, with ``history.replaceState``, so
the browser's Back button is never needed.  Without the script a decision answers ``303`` back to
the page (``?flash=...`` says what happened), not a result page to click away from.  Its CSP is the
hub's, except that ``form-action`` is ``'self'`` so the forms can post back to the hub, and its
``Referrer-Policy`` is ``same-origin`` (the hub's ``no-referrer`` would make a browser send
``Origin: null`` with the form, which the same-origin check refuses).  A request shows its form
again when its approval expired (``approval_state``, else ``approved``: :func:`approval_valid`),
under a line that says who approved it and that nothing used the approval in time.
A request that cannot be decided (already approved and waiting to be applied, or the viewer is
not an approver) shows a plain-words state line instead of buttons, never a disabled row of them.

**Auto-refresh is a poll, not a reload.**  ``?refresh=30`` puts ``data-poll`` on the board; the script
fetches the page in the background and merges it: a card the person is working in (focus inside it,
text typed into it, its edit box open, a refusal shown on it) keeps its DOM nodes, so the text, the
caret, the focus and the scroll position survive, and only its badges and its form token follow the
server; an expanded card is left as it is until what can be done with it changes; every other card
is re-rendered, new ones arrive and decided ones leave.  A reload erased a
note being typed.  Only a browser without the script reloads (the ``meta`` is inside ``noscript``).

**The grounding record.**  Each validator response on a waiting card is measured
(:func:`measure_response`); the page shows the counts, ``GET /approvals/grounding.json`` serves
them to the same viewers, and :mod:`.grounding_record` keeps them after the card is gone.  A card
is recorded only if it was waiting when the page or the JSON was read.

**The validator's response.**  When the text's header declares ``response marker: <hex>``, the text
under the line carrying that marker is the proposal-validator's response (:func:`split_review`): the
card shows it above the proposal, and the edit box and *Approve with changes* never include it.  The
marker is random per filing, so text inside a proposal cannot pose as the validator.

**Every parameter.**  The card shows every name and value of the params (:func:`also_params`
lists what nothing else shows), and checks its finished HTML for them (:func:`not_shown`): with
one missing, the card says so and no approval is filed.

**The broker's score.**  With the risk gate on, the broker records its judgement of a request on
the audit record of its filing; the card reads it from there (:meth:`ApprovalsSite.judgements`) and
shows it between the title and the buttons (:func:`rated`): the score when it was filed, what follows
from the record's verdict (in shadow: would follow; for a caller the policy does not apply to,
that; once approved, nothing) and the reasons in words.  A program's request the broker judged is
coloured, filtered and sorted by its tier (``auto`` low, ``auto_notify`` medium,
``needs_approval`` high, ``operator_only`` critical), its tag says "high, by the broker", and
what it calls itself is one small line.  For an action that files a text (a request format names it)
the broker judged only the filing of a proposal: the line says so, gives no reasons, and the rating stays the filer's own word, as its tag
says.  A score that cannot be read leaves a program's request ``unrated``.  Where the
gate judged no waiting request, the board looks as it would without the gate.  A program's request,
judged or not read, gets no *Approve with changes*, says why, and the POST refuses one (``409``).

**Records.**  With a broker that keeps records (ADR-0044) the page also has the notes that wait
for a decision, the holds and the calls to all agents (:mod:`.approvals_records`): the same door,
form token and ``POST``; a changed note is ``409``.  Without one the page has none of their lines,
style or script.

**Approve with changes.**  A card whose proposal has text carries an *Edit before approving* box
(a ``<details>`` holding a ``<textarea>`` of the proposal body, never its header, and a note);
its form posts ``decision=modify`` with ``modified_text`` (UTF-8, bounded, no control characters; line
ends normalised to ``\\n``) and ``modified_param`` (the request param it replaces, which must be the
card's own proposal param).  The hub sends the text and its sha256 to the broker, which binds the
approval to the request digest as filed **and** to that sha256 (``docs/broker.md``).
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import json
import os
import re
import sys
import threading
import time
import traceback
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, NamedTuple

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext import grounding
from homelabnext.broker import (
    approval_note_max,
    modified_text_digest,
    modified_text_max,
    modified_text_problem,
)
from homelabnext.broker.state import is_id

from . import approval_form as aform
from . import approvals_records as records
from . import grounding_record, mdsafe
from .agents.auth import AccessLog, Decision, authorize
from .agents.config import ApprovalsSettings, FrontDoor
from .door import DECIDE, SUBJECT_RE, Door, mac, verify
from .door import TOKEN_TTL_S as TOKEN_TTL_S  # the names this module had before the door
from .door import origin_tuple as origin_tuple
from .door import same_origin as same_origin
from .door import text_response as _text
from .mdsafe import marked, name_html, name_words, one_line
from .render import _e, nav_html, shell_html
from .request_formats import DEFAULT, Formats, header_rest, parse_header, split_review
from .serve import RefusalLimiter, style_hash
from .views import route_ceiling

#: the built-in format's action and actor, for a site program that reads a text with
#: :func:`_facts`; they go when the built-in format does
BRIDGE_ACTION, BRIDGE_ACTOR = DEFAULT.all[0].action, DEFAULT.all[0].actor

Response = tuple[int, str, bytes, dict[str, str]]
HTML = "text/html; charset=utf-8"
PAGE = "/approvals"
#: the grounding check of the waiting cards as JSON: counts and request ids, no text
RECORD = "/approvals/grounding.json"
#: how long one count of the waiting requests serves the other pages, and how long it may take
COUNT_TTL_S = 30
COUNT_TIMEOUT_S = 3.0
MAX_NOTE = approval_note_max()  # the approval schema's limit: one source
MAX_MODIFIED = modified_text_max()  # likewise the schema's, in UTF-8 bytes
#: the largest form: a note, the ids and a token, and the edited text with every byte percent-encoded
#: and every newline sent as ``%0D%0A`` (six bytes), as a browser's textarea does
MAX_FORM_BYTES = 6 * MAX_MODIFIED + 8192
RECENT = 20
FORM_FIELDS = frozenset(
    {"request_id", "digest", "decision", "token", "note", "modified_text", "modified_param"}
)
_REQUIRED = frozenset({"request_id", "digest", "decision", "token"})
_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
#: what ``?flash=<word>.<request id>`` may say after a decision made without the script
_FLASH = {
    "approved": "approved",
    "approved-changes": "approved with changes",
    "denied": "denied",
    "already-approved": "was already approved",
    "already-approved-changes": "was already approved with changes",
    "already-denied": "was already denied",
}
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_DECISIONS = {"approve": "approved", "deny": "denied", "modify": "approved with changes"}
#: the outcome of a decision is not known: the hub's own answer, and the script's words when none came
UNKNOWN = (
    "No answer came back, so it is not known whether your decision arrived. "
    "Reload this page: it shows what is recorded."
)
#: the script's words, after a lost answer, for a request the poll finds decided, or still waiting
DECIDED = (
    "This request no longer waits for a decision (decided or withdrawn). Your decision may be the "
    "one that counted: see the recent decisions below."
)
STILL = "This request is still waiting. You can give your decision again."
#: the script's words after a refusal of a later press, on a card whose earlier answer was lost
EARLIER = "Your earlier decision is still not known: reload this page."
#: the script's words when the decision was made and the card could not be updated
UNSHOWN = (
    "Your decision was recorded, but this page could not show it. Reload this page: it shows what "
    "is recorded."
)
#: :data:`UNKNOWN` for a form posted without the script: a reload there would send it again
UNKNOWN_FORM = (
    "No answer came back, so it is not known whether your decision arrived. "
    "Open /approvals: it shows what is recorded."
)
#: the script's words for a ``401`` that is not the hub's: whatever stands in front refused the press
SIGNED_OUT = "You are signed out, so nothing was sent. Reload this page to sign in."
#: how the refusal of a press that differs from the approval on file starts
ON_FILE = "this request is already approved "
#: broker reasons under which the decision may have been filed all the same: only the answer was
#: lost, or the broker failed part way through.  So is a failure with no reason of its own: none, or
#: the class name the broker puts there (``BrokerError``)
_UNKNOWN_REASONS = frozenset({"transport-error", "internal-error", "broker-error"})
#: the page's one script: every interaction is an enhancement of a link or a form that works without
#: it.  It reads attributes and sets ``textContent``; the HTML it inserts is what this module
#: rendered (escaped) in answer to the page's own POST or GET.
_JS = r"""
(function () {
  "use strict";
  var doc = document;
  function q(s, r) { return (r || doc).querySelector(s); }
  function qa(s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); }
  var UNKNOWN = __UNKNOWN__;
  var DECIDED = __DECIDED__;
  var STILL = __STILL__;
  var EARLIER = __EARLIER__;
  var UNSHOWN = __UNSHOWN__;
  var ON_FILE = "refused: " + __ON_FILE__;
  var SIGNED_OUT = __SIGNED_OUT__;
  // answers to decisions (and answers lost), counted: a board asked for before one is out of date
  var answers = 0;
  // "nothing was sent" and "refused" are said only when known: a card whose answer was lost is marked
  function lost(card) {
    card.setAttribute("data-lost", "1");
    say(card, UNKNOWN, true);
  }
  // a refusal speaks of this press only: an earlier lost one stays unknown.  Not said after ON_FILE,
  // whose Deny button a reload would take away
  function refused(card, text) {
    if (card.hasAttribute("data-lost") && text.indexOf(ON_FILE) !== 0) {
      text = text.trim();
      text += (text.slice(-1) === "." ? " " : ". ") + EARLIER;
    }
    say(card, text, true);
  }
  // decided, and the card could not be updated: no buttons, and no other words about it
  function unshown(card, message) {
    card.setAttribute("data-gone", "1");
    qa("button", card).forEach(function (b) { b.disabled = true; });
    say(card, (message ? message + " " : "") + UNSHOWN, false);
  }
  function said(card) {
    var m = q(".fb", card);
    return m ? m.textContent : "";
  }
  function say(card, text, bad) {
    var m = q(".fb", card);
    // beside the buttons, above the text: the end of a long text may be far off the screen
    if (!m) { m = doc.createElement("p"); (q(".ap", card) || card).insertBefore(m, q(".aptext", card)); }
    m.className = "fb" + (bad ? " bad" : "");
    m.setAttribute("role", "status");
    m.textContent = text;
  }
  function recount() {
    var c = q(".aps-h .cnt");
    if (!c) { return; }
    var shown = qa(".pane[data-needs='1']").length;
    var total = Math.max(shown, parseInt(c.getAttribute("data-total") || "0", 10));
    c.setAttribute("data-total", String(total));
    c.textContent = shown === total ? String(total) : shown + " of " + total;
  }
  function settle(card, j) {
    qa("form, .editbox, .state, .fb", card).forEach(function (n) { n.remove(); });
    var ap = q(".ap", card);
    if (ap && j.state_html) { ap.insertAdjacentHTML("beforeend", j.state_html); }
    var text = q(".aptext", card);
    if (text) { ap.appendChild(text); }  // the state stands where the buttons were, above the text
    var d = q("details", card);
    if (d) { d.open = false; }
    var c = q(".aps-h .cnt");
    if (c && card.getAttribute("data-needs") === "1") {
      c.setAttribute("data-total", String(Math.max(0, parseInt(c.getAttribute("data-total") || "1", 10) - 1)));
    }
    card.setAttribute("data-needs", "0");
    recount();
    var tb = q("#recent tbody");
    if (tb && j.recent_html) {
      tb.insertAdjacentHTML("afterbegin", j.recent_html);
      qa("#recent .none").forEach(function (n) { n.remove(); });
      var w = tb.closest(".tblwrap");
      if (w) { w.hidden = false; }
    }
  }
  doc.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!f || !f.classList || !(f.classList.contains("act") || f.classList.contains("edit"))) { return; }
    if (!window.fetch || !window.URLSearchParams || !window.FormData) { return; }
    var btn = ev.submitter;
    if (f.classList.contains("act") && !(btn && btn.name)) { return; }
    var card = f.closest(".pane");
    if (!card) { return; }
    ev.preventDefault();
    var body = new URLSearchParams(new FormData(f));
    if (btn && btn.name) { body.set(btn.name, btn.value); }
    var btns = qa("button__REC_BTNS__", card);
    btns.forEach(function (b) { b.disabled = true; });
    function undo() { __REC_UNDO__.forEach(function (b) { b.disabled = false; }); }
    card.setAttribute("data-sending", "1");
    var sent = body.get("request_id");
    var made = null;  // the hub's words, once it has said the decision was made
    fetch(f.action, {
      method: "POST",
      credentials: "same-origin",
      headers: {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
      body: body.toString()
    }).then(function (r) {
      return r.text().then(function (t) { return {ok: r.ok, status: r.status, text: t}; });
    }).then(function (x) {
      card.removeAttribute("data-sending");
      answers += 1;
      var j = null;
      try { j = JSON.parse(x.text); } catch (e) { j = null; }
      // the hub's own words only: its JSON about this request, or its one-line plain-text refusal
      // of a request it did not act on.  Anything else (an error page or JSON from something in
      // between, a sign-in page) says nothing about the decision and is never printed.
      var ours = j && j.request_id === sent ? j : null;
      if (x.ok && ours && ours.ok === true && typeof ours.state_html === "string") {
        made = typeof ours.message === "string" ? ours.message : "";
        card.removeAttribute("data-lost");
        settle(card, ours);
__REC_DONE__        return;
      }
__REC_CONFIRM__      var refusal = null;
      if (ours && ours.ok === false && ours.outcome === "refused" && typeof ours.message === "string") {
        refusal = ours.message;
      } else if (x.status >= 400 && x.status < 500 && /^(refused|forbidden): [^\n]*\n?$/.test(x.text)) {
        refusal = x.text;
      } else if (x.status === 401 && !ours) {
        refusal = SIGNED_OUT;
      }
      if (refusal === null) { lost(card); } else { refused(card, refusal); }
      undo();
    }).catch(function (e) {
      console.error(e);
      card.removeAttribute("data-sending");
      answers += 1;
      if (made !== null) { unshown(card, made); return; }
      lost(card);
      undo();
    });
  });
  doc.addEventListener("click", function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest("a") : null;
    if (!a || ev.defaultPrevented || ev.button || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
    var u;
    try { u = new URL(a.href, location.href); } catch (e) { return; }
    if (u.origin !== location.origin || u.pathname !== "/approvals") { return; }
    var swap = a.closest(".aps .chips");
    var plain = a.hasAttribute("data-replace");
    if (!swap && !plain) { return; }
    ev.preventDefault();
    var to = u.pathname + u.search;
    if (plain || !window.fetch || !window.DOMParser || !history.replaceState) { location.replace(to); return; }
    // a swapped board would take the answer to a decision on its way with it
    if (q(".pane[data-sending]")) { return; }
    var asked = answers;
    fetch(to, {credentials: "same-origin", headers: {"Accept": "text/html"}}).then(function (r) {
      if (!r.ok) { throw new Error("status"); }
      return r.text();
    }).then(function (t) {
      var n = new DOMParser().parseFromString(t, "text/html").querySelector(".aps");
      var o = q(".aps");
      if (!n || !o) { throw new Error("shape"); }
      if (q(".pane[data-sending]") || answers !== asked) { return; }
      o.replaceWith(doc.importNode(n, true));
      fresh(new DOMParser().parseFromString(t, "text/html"), "#grounding");
      history.replaceState(null, "", to);
    }).catch(function () { location.replace(to); });
  });
  // Auto-refresh: a background poll that merges the fresh board into this one.  A card the person is
  // working in (focus inside it, text typed into it, its edit box open, a refusal shown on it) is
  // never re-rendered or moved: only its badges and its form token follow the server; an expanded
  // card is left alone too until its state changes.  Every other
  // card is replaced, new ones appear, decided ones leave, and the scroll position is held.
  function engaged(card) {
    var a = doc.activeElement;
    if (card.hasAttribute("data-sending") || card.hasAttribute("data-lost")) { return true; }
    if (a && a !== doc.body && card.contains(a)) { return true; }
    if (q(".editbox[open]", card) || (q(".fb.bad", card) && !card.hasAttribute("data-gone"))) { return true; }
    return qa("input[type=text], textarea", card).some(function (n) { return n.value !== n.defaultValue; });
  }
  // an expanded card is being read: it is left as it is (a selection, the raw-text view and the
  // place in a long proposal survive) unless what can be done with it changed
  function reading(card) {
    var d = q("details", card);
    return !!(d && d.open);
  }
  function gone(card, text) {
    if (card.hasAttribute("data-gone")) { return; }
    card.setAttribute("data-gone", "1");
    qa("button", card).forEach(function (b) { b.disabled = true; });
    say(card, text, true);
  }
  // the request this card is about has left the list, or takes no decision any more
  function closed(card, text) {
    if (card.hasAttribute("data-sending")) { return; }  // its own answer is still on the way
    gone(card, card.hasAttribute("data-lost") ? DECIDED : text);
  }
  function sync(oc, nc) {
    var om = q(".meta", oc), nm = q(".meta", nc);
    if (om && nm && om.innerHTML !== nm.innerHTML) { om.replaceWith(doc.importNode(nm, true)); }
    var nt = q("input[name=token]", nc);
    if (nt) {
      qa("input[name=token]", oc).forEach(function (i) { i.value = nt.value; });
      // the approval on file ran out unused, or the lost decision is not there: it can be given
      var again = said(oc).indexOf(ON_FILE) === 0 ? q(".st-lapsed", nc) : oc.hasAttribute("data-lost") && said(oc) === UNKNOWN;
      if (again) { say(oc, STILL, true); }
    } else if (q("input[name=token]", oc) && nc.getAttribute("data-needs") !== "1" && said(oc).indexOf(ON_FILE) !== 0) {
      // (still needing a decision but without a form: this viewer may no longer decide.  A card
      // told what approval is on file keeps those words and its Deny button)
      closed(oc, "This request was decided elsewhere while you were working on it. What you typed is kept here; nothing was sent.");
    }
  }
  // what was typed into a card, and what was open, carried to the card that replaces it
  function keepTyped(oc, nc) {
    ["form.act", "form.edit"].forEach(function (f) {
      qa(f + " input[type=text], " + f + " textarea", oc).forEach(function (n) {
        var t = q(f + " [name=" + n.name + "]", nc);
        if (t && n.value !== n.defaultValue) { t.value = n.value; }
      });
    });
    ["details", "details.editbox", "details.review", "details.bwhy"].forEach(function (s) {
      var od = q(s, oc), nd = q(s, nc);
      if (od && nd) { nd.open = od.open; }
    });
  }
  // a part outside the board follows the server too: the grounding score counts the cards shown
  function fresh(nd, id) {
    var o = q(id), n = nd.querySelector(id);
    if (o && n) { o.replaceWith(doc.importNode(n, true)); }
  }
  function merge(nd) {
    var n = nd.querySelector(".aps"), o = q(".aps");
    if (!n || !o) { return; }
    var a = doc.activeElement;
    var held = a && a !== doc.body && o.contains(a) ? a : null;
    var first = held ? held.closest(".pane") : qa(".pane", o).filter(function (c) {
      return c.getBoundingClientRect().bottom > 0;
    })[0];
    var anchorId = first ? first.id : "";
    var top0 = (held || first) ? (held || first).getBoundingClientRect().top : 0;
    var oh = q(".aps-h", o), nh = q(".aps-h", n);
    if (oh && nh) { oh.replaceWith(doc.importNode(nh, true)); }
    var ot = q(".tools", o), nt = q(".tools", n);
    if (ot && nt && !(held && ot.contains(held))) { ot.replaceWith(doc.importNode(nt, true)); }
    qa("p", o).forEach(function (p) { if (p.parentNode === o) { p.remove(); } });
    var seen = {};
    var prev = q(".tools", o) || q(".aps-h", o) || null;
    function place(node) {
      var after = prev ? prev.nextSibling : o.firstChild;
      if (after !== node) { o.insertBefore(node, after); }
    }
    qa(".pane", n).forEach(function (nc) {
      var oc = null;
      qa(".pane", o).forEach(function (c) { if (c.id === nc.id) { oc = c; } });
      seen[nc.id] = 1;
      var cur;
      if (!oc) {
        cur = doc.importNode(nc, true);
        place(cur);
      } else if (oc.hasAttribute("data-gone") && q("input[name=token]", nc)) {
        // it takes a decision again (an approval that ran out unused): the live card, not dead buttons
        cur = doc.importNode(nc, true);
        keepTyped(oc, cur);
        oc.replaceWith(cur);
        place(cur);
      } else if (engaged(oc) || (reading(oc) && oc.getAttribute("data-needs") === nc.getAttribute("data-needs"))) {
        sync(oc, nc);
        cur = oc;
      } else {
        cur = doc.importNode(nc, true);
        var od = q("details", oc), cd = q("details", cur);
        if (od && cd && od.open) { cd.open = true; }
        var orv = q("details.review", oc), crv = q("details.review", cur);
        if (orv && crv) { crv.open = orv.open; }
        oc.replaceWith(cur);
        place(cur);
      }
      prev = cur;
    });
    qa(".pane", o).forEach(function (oc) {
      if (seen[oc.id]) { return; }
      if (engaged(oc)) {
        closed(oc, "This request is no longer awaiting a decision (decided, withdrawn or re-filed elsewhere). What you typed is kept here; nothing was sent.");
      } else {
        oc.remove();
      }
    });
    if (!q(".pane", o)) {
      qa("p", n).forEach(function (p) { if (p.parentNode === n) { o.appendChild(doc.importNode(p, true)); } });
    }
    fresh(nd, "#recent");
    fresh(nd, "#grounding");
    var anchor = held && doc.contains(held) ? held : null;
    if (!anchor && anchorId) { qa(".pane", o).forEach(function (c) { if (c.id === anchorId) { anchor = c; } }); }
    if (anchor && window.scrollBy) {
      var dy = anchor.getBoundingClientRect().top - top0;
      if (dy) { window.scrollBy(0, dy); }
    }
__REC_MERGE__  }
__REC_FUNCS__  var polling = false;
  function poll() {
    if (polling || doc.hidden || !window.fetch || !window.DOMParser) { return; }
    var at = location.pathname + location.search;
    var asked = answers;
    polling = true;
    fetch(at, {credentials: "same-origin"__REC_HAVE__}).then(function (r) {
      if (!r.ok) { throw new Error("status"); }
      return r.text();
    }).then(function (t) {
      if (location.pathname + location.search !== at || answers !== asked) { return; }
      merge(new DOMParser().parseFromString(t, "text/html"));
    }).catch(function () {}).then(function () { polling = false; });
  }
  function period() {
    var o = q(".aps");
    return o ? parseInt(o.getAttribute("data-poll") || "0", 10) : 0;
  }
  function tick() {
    var s = period();
    if (s > 0) { poll(); }
    setTimeout(tick, (s > 0 ? s : 5) * 1000);
  }
  setTimeout(tick, (period() > 0 ? period() : 5) * 1000);
})();
"""
for _name, _words in (
    ("UNKNOWN", UNKNOWN),
    ("DECIDED", DECIDED),
    ("STILL", STILL),
    ("EARLIER", EARLIER),
    ("UNSHOWN", UNSHOWN),
    ("ON_FILE", ON_FILE),
    ("SIGNED_OUT", SIGNED_OUT),
):
    _JS = _JS.replace(f"__{_name}__", json.dumps(_words))
#: the script of a page with records, and of one without: the latter has none of their lines,
#: and these where the former has its own
_PLAIN = {"__REC_HAVE__": ', headers: {"Accept": "text/html"}', "__REC_UNDO__": "btns"}
_JS_RECORDS = _JS
for _place, _lines in records.JS.items():
    _JS_RECORDS = _JS_RECORDS.replace(_place, _lines)
    _JS = _JS.replace(_place, _PLAIN.get(_place, ""))


def _sha(text: str) -> str:
    return (
        "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"
    )


def script_hash(with_records: bool = False) -> str:
    """CSP source for the page's one inline ``<script>``."""
    return _sha(_JS_RECORDS if with_records else _JS)


#: the hub's CSP with forms allowed to post back to the hub (and nowhere else), and the one inline
#: script (by hash) allowed to fetch from the hub only
CSP = (
    f"default-src 'none'; style-src {style_hash()}; script-src {script_hash()}; "
    "connect-src 'self'; img-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
#: ``Referrer-Policy: same-origin`` on these pages (the hub's is ``no-referrer``): under
#: ``no-referrer`` a browser sends ``Origin: null`` and no ``Referer`` with the form's ``POST``,
#: which the same-origin check rightly refuses; ``same-origin`` sends the real Origin to this host
#: and still nothing to any other
_PAGE_HEADERS = {"Content-Security-Policy": CSP, "Referrer-Policy": "same-origin"}
#: the same with the records' own style and script
_RECORDS_HEADERS = {
    **_PAGE_HEADERS,
    "Content-Security-Policy": CSP.replace(
        f"style-src {style_hash()}", f"style-src {style_hash()} {_sha(records.CSS)}"
    ).replace(script_hash(), script_hash(True)),
}


def _age(created: str, now: float) -> str:
    try:
        then = datetime.fromisoformat(str(created).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return ""
    s = max(0, int(now - then))
    if s < 120:
        return f"{s}s"
    if s < 7200:
        return f"{s // 60}m"
    if s < 172800:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def _age_s(created: str, now: float) -> int | None:
    try:
        then = datetime.fromisoformat(str(created).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
    return max(0, int(now - then))


#: risk order, worst first; anything else is "unrated".  Class names below come from these fixed
#: tables, never from request text.  ``info`` is a rating (the agents' "nothing to weigh"), not a
#: missing one.
RISKS = ("critical", "high", "medium", "low", "info")
#: other spellings the agents write, mapped onto ``RISKS`` (the broker's importer accepts the same)
_RISK_ALIASES = {"med": "medium", "moderate": "medium", "informational": "info", "none": "info"}
_RISK_KEYS = ("risk", "risk_level", "severity")
_SORTS = {"queue": "queue order", "oldest": "oldest first", "newest": "newest first",
          "risk": "worst risk first"}  # fmt: skip
_REFRESH = (15, 30, 60)
#: the broker's tier for a request it judged (docs/broker.md, "Risk gate"): the level the board
#: colours, filters and sorts a program's request by
_TIERS = {"auto": "low", "auto_notify": "medium", "needs_approval": "high",
          "operator_only": "critical"}  # fmt: skip
#: what becomes of it, after the record's own verdict: enforced, and (the gate's own) watched only
_DOES = {"needs-approval": "waits for you", "deny": "the broker will not run it",
         "allow": "runs on its own", "notify": "runs and tells you"}  # fmt: skip
_WOULD = {"needs-approval": "would wait for you", "deny": "the broker would not run it",
          "allow": "would run on its own", "notify": "would run and tell you"}  # fmt: skip
#: a proposal the broker could not score: what it did, or would do, with the filing
_FILING_DOES = {"needs-approval": "holds the filing for you", "deny": "refuses the filing",
                "allow": "lets the filing run", "notify": "lets the filing run and tells you"}  # fmt: skip
_FILING_WOULD = {"needs-approval": "would hold the filing for you", "deny": "would refuse the filing",
                 "allow": "would let the filing run",
                 "notify": "would let the filing run and tell you"}  # fmt: skip
#: shadow is what the record says of the day it was filed; the gate may enforce by now
WATCHED = "The gate was only watching then."
#: each risk attribute's values 1 to 3 in plain words; a 0 says nothing
_ATTRIBUTE_WORDS = {
    "reversibility": ("can easily be undone", "takes effort to undo (a restore)",
                      "cannot be undone"),
    "blast_radius": ("touches one guest", "touches several guests",
                     "touches the whole fleet or a hypervisor"),
    "sensitivity": ("touches app settings", "touches accounts, firewall rules or secrets",
                    "touches the data lake, backups or GPU cards"),
    "reach": ("reaches a service you use", "reaches your phone or your alerts",
              "reaches outside the lab (cloud or money)"),
}  # fmt: skip
NOT_JUDGED = "The broker did not score this request."
NOT_READ = "The broker's score for this request could not be read."
NO_CHANGES = (
    "this request takes no changes: its program would get the params as they were filed; "
    "approve or deny it"
)
CHANGES_UNKNOWN = (
    "the broker's score could not be read, so it is not known whether your changes would be used; "
    "reload, or approve or deny it"
)
#: the most ``submit`` records one read asks for, when several requests are wanted
SUBMIT_TAIL = 100
#: how long a request whose record was not found is not looked for again, and how long while the
#: request is young: the broker stores a request a moment before it writes the record
NOT_FOUND_TTL_S = 300
NOT_FOUND_YOUNG_S = 5
YOUNG_S = 120
#: how long after a read of the records failed none is asked
FAILED_TTL_S = 45
#: one load starts no further read of records after this long, and one read waits this long
SCORE_BUDGET_S = 3.0
SCORE_CALL_S = 2.0
NO_EDIT_JUDGED = "No editing here: the program gets the request as it was filed."
NO_EDIT_UNREAD = "No editing here: it is not known whether a change would be used."
#: the params a request's text may stand in, in the order they are asked: never chosen by a
#: text's length or its lines, so a short harmless one cannot stand in front of the real one
_TEXT_PARAMS = ("content", "body", "text", "proposal", "note")
#: more parameters than this are not drawn, and such a request is not approved here
MAX_PARAMS = 500


def _kind_class(kind: str) -> str:
    """The colour class of a request kind: a fixed table over the note ``type`` (or, with none,
    the action).  Unknown kinds are ``act`` (the action colour); the label is escaped text."""
    k = kind.lower()
    if k.endswith("completion-request"):
        return "kind-done"
    if k in ("escalation", "incident") or k.startswith("escalat"):
        return "kind-esc"
    if k == "request-for-support" or k.startswith("support"):
        return "kind-sup"
    if k == "proposal" or k.endswith("-proposal") or k == "exercise-scheduling":
        return "kind-prop"
    return "kind-act"


def kind_words(kind: str) -> str:
    """The label of a request's kind.  The requester wrote it, and it stands among the hub's own tags:
    a kind that is more than one word says that it is one."""
    return kind if re.fullmatch(r"[\w.-]+", kind, re.ASCII) else f"type: {kind}"


_DATE_NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-(.*)$")


def _humanize(slug: str) -> str:
    """``evidence-for-t1098-004-spot-check`` -> ``Evidence for t1098-004 spot check``: words split on
    hyphens, but a hyphen between two number-bearing tokens (ids, dates) stays."""
    toks = [t for t in slug.split("-") if t]
    out = ""
    for i, t in enumerate(toks):
        if i:
            p = toks[i - 1]
            keep = any(c.isdigit() for c in p) and any(c.isdigit() for c in t)
            out += ("-" if keep else " ") + t
        else:
            out = t
    return (out[:1].upper() + out[1:])[:200]


def _slug_of(name: str, agent: str) -> str:
    """What the file name ``YYYY-MM-DD-<agent>-<slug>.md`` says besides the date and ``agent``.
    With no agent known, or another one in the name, all of it: agent names hold hyphens, so where
    one ends in a file name cannot be told, and a guess would name the wrong author."""
    base = name.rsplit("/", 1)[-1].removesuffix(".md")
    m = _DATE_NAME_RE.match(base)
    rest = (m.group(1) if m else base).lstrip("-")
    if agent and (rest == agent or rest.startswith(agent + "-")):
        rest = rest[len(agent) :].lstrip("-")
    return rest


#: validator verdicts the hub colours (the vocabulary of the proposal-validator); anything else is
#: shown grey and dashed, never green
_VERDICT_CLASS = {
    "VALIDATED": "vd-ok",
    "VALIDATED-WITH-CAVEATS": "vd-caveat",
    "NOT-URGENT": "vd-sky",
    "STALE": "vd-stale",
    "SCOPE-MISMATCH": "vd-warn",
    "DUPLICATE": "vd-warn",
    "SUPERSEDED": "vd-warn",
    "CONTRADICTED": "vd-bad",
}


def verdict_pane_class(verdict: str) -> str:
    """The response pane's tint, from the same fixed table as the badge (``vd-ok`` -> ``rv-ok``):
    the whole validator response carries its ruling's colour, so it never reads like the proposal
    below it.  An unknown or missing verdict is the grey ``rv-none``."""
    word = "-".join(verdict.upper().replace("_", " ").split())
    cls = _VERDICT_CLASS.get(word)
    return "rv-" + cls.removeprefix("vd-") if cls else "rv-none"


def verdict_words(verdict: str) -> tuple[str, str]:
    """``(class, label)`` of a verdict: a fixed class table over the verdict word.  An unknown or
    missing value has no class, and is its own label when there is one."""
    word = "-".join(verdict.upper().replace("_", " ").split())
    if cls := _VERDICT_CLASS.get(word):
        return cls, word.lower().replace("-", " ")
    return "", (word.lower() if word and word != "UNVALIDATED" else "unvalidated")[:40]


#: what an unfinished grounding check adds to a verdict that would be green
_UNGROUNDED = {
    "review": "not all grounded",
    "no-claims": "nothing to check",
    "error": "grounding not measured",
    "none": "grounding not recorded",
}


def verdict_shown(verdict: str, grounded: str, read: Any = True) -> tuple[str, str]:
    """``(class, label)`` of the verdict as page and phone app say it.  ``read``: the format that
    read the request; without one there is no validator's answer.  A validated verdict is green only when :func:`grounding_of` the card's
    answer found everything; else it is amber and says why."""
    if not read:
        return "", "no validator answer"
    cls, label = verdict_words(verdict)
    if cls in ("vd-ok", "vd-caveat") and grounded != "grounded":
        cls, label = "vd-stale", f"{label}, {_UNGROUNDED[grounded]}"
    return cls, label


def verdict_badge(verdict: str, grounded: str = "none", read: Any = True) -> str:
    """The verdict badge; an unknown or missing value is a dashed grey look."""
    cls, label = verdict_shown(verdict, grounded, read)
    who = _e(getattr(read, "reviewer", "reviewer"))
    if cls:
        return f'<span class="bd {cls}" title="{who} verdict">{_e(label)}</span>'
    return (
        f'<span class="unval" title="no recognised {who} verdict; advisory only, '
        f'the request is decidable as normal">{marked(label)}</span>'
    )


#: characters of response plus proposal above which the badge is not computed: the check's time
#: grows with the square of an indicator-dense text, and the page must not wait on a badge
GROUNDING_MAX_CHARS = 20_000


@functools.lru_cache(maxsize=256)
def _grounding_check(review: str, evidence: str) -> grounding.Result:
    """``grounding.check``, once per pair of texts: the page is rendered again on every refresh."""
    return grounding.check(review, evidence)


#: the note a filing program leaves where it cut a long text: what was cut is not measured
_CUT = "[TRUNCATED at "
#: a leading front matter block: the program that keeps the notes writes one onto the verdict note.  Only
#: ``key:`` lines and their continuations, so a response that opens with a rule line and prose is
#: measured whole.  ``[ \t]`` without ``+``: with it the match backtracks exponentially
_FRONT_RE = re.compile(
    r"\A---[ \t]*\n((?:(?:[A-Za-z_][\w-]*:(?:[ \t][^\n]*)?|[ \t][^\n]*|- [^\n]*)?\n)+?)---[ \t]*(?:\n|\Z)"
)
#: the keys of that block whose values the server writes or has checked (file names, digest, dates,
#: fixed words).  Every other line, ``new_items`` and an ``event:`` of ``superseded_by`` among them,
#: is text the validator wrote and is measured
_SERVER_KEYS = frozenset(
    {"type", "agent", "date", "time", "verdict", "status", "severity", "title", "proposal"}
    | {"proposal_sha256", "written_at", "modifies_access", "deletes_existing"}
    | {"affects_other_systems", "duplicate_of", "superseded_by"}
)
#: the two lists of file names, the only server lines that are not ``key: value``
_FILE_LISTS = frozenset({"duplicate_of", "superseded_by"})


def _claims(review: str) -> str:
    """``review`` without the server's own lines of a leading front matter block."""
    m = _FRONT_RE.match(review)
    if not m:
        return review
    kept, files = [], False
    for line in m[1].split("\n"):
        key, colon, _ = line.partition(":")
        if colon and key in _SERVER_KEYS:
            files = key in _FILE_LISTS
        elif not (files and line.startswith('  - "') and not line.startswith('  - "event:')):
            kept.append(line)
            files = files and line.startswith("  - ")
    return "\n".join(kept) + review[m.end() :]


class Measured(NamedTuple):
    """One grounding check: counts, and the missing values for the badge's hover text only."""

    outcome: str  # grounded | review | no-claims | error
    cited: int
    grounded: int
    reason: str
    absent: dict[str, list[str]]  # kind -> values not in the proposal
    unknown: list[str]  # technique ids outside the pinned table

    def counts(self) -> dict[str, Any]:
        """What may be recorded and served: no value, no text."""
        return {
            "outcome": self.outcome,
            "cited": self.cited,
            "grounded": self.grounded,
            "absent": {k: len(v) for k, v in sorted(self.absent.items())},
            "unknown_technique": len(self.unknown),
        }


def _not_measured(reason: str) -> Measured:
    return Measured("error", 0, 0, reason, {}, [])


def measure_response(review: str, evidence: str | None) -> Measured:
    """The grounding check of a validator response against the proposal text.  Never raises.  A
    text its filer cut is not measured where the cut could change the answer: a cut response
    cannot be ``grounded`` (or cite nothing), and a cut proposal cannot show that a value is
    missing.  The server's lines of a front matter block that opens the response are not checked."""
    evidence = evidence or ""
    try:
        review = _claims(review)
        if len(review) + len(evidence) > GROUNDING_MAX_CHARS:
            return _not_measured("too large to check on this page")
        res = _grounding_check(review, evidence)
        # an id outside the pinned ATT&CK table is never grounded, even when the proposal has it:
        # it is listed on its own, never as "not in the proposal"
        absent: dict[str, list[str]] = {}
        unknown: list[str] = []
        for i in res.indicators:
            if i.status == "unknown-technique":
                unknown.append(i.value)
            elif i.status != "grounded":
                absent.setdefault(i.kind, []).append(i.value)
        if _CUT in review and res.outcome in ("grounded", "no-claims"):
            return _not_measured("the response was cut short before it reached the hub")
        if _CUT in evidence and res.outcome == "review" and absent:
            return _not_measured("the proposal was cut short before it reached the hub")
        return Measured(res.outcome, res.cited, res.grounded, res.reason, absent, unknown)
    except Exception as exc:  # the badge must never break the card or read as a pass
        return _not_measured(f"check failed: {type(exc).__name__}")


def grounding_of(review: str, evidence: str | None) -> str:
    """The outcome of :func:`measure_response`, or ``none`` with no answer to measure."""
    return measure_response(review, evidence).outcome if review.strip() else "none"


def grounding_words(m: Measured) -> str:
    """What the grounding badge says; the missing values are not in it."""
    if m.outcome == "no-claims":
        return "grounding: cites nothing checkable"
    if m.outcome not in ("grounded", "review"):
        return "grounding not measured"
    shown = [f"not in the proposal: {', '.join(sorted(m.absent)[:4])}"] if m.absent else []
    shown += ["unknown technique id"] if m.unknown else []
    if m.outcome == "review":
        return f"grounding {m.grounded} of {m.cited}, {'; '.join(shown)}"
    return f"grounding {m.grounded} of {m.cited}"


def grounding_note(review: str, evidence: str | None) -> str:
    """The grounding badge of a validator response (ADR-0061, observe mode): how many of the
    indicators the response cites are in the proposal text the validator was given
    (``homelabnext.grounding.check``, plain code, no model).  Display only: it never changes,
    hides or blocks the verdict or the decision.  No response gives no badge (there is no answer to
    measure).  A response with no proposal text to check against, or a check that failed, is shown
    as "not measured", never as a score and never as a pass; a response that cites nothing
    checkable is "cites nothing checkable" (not a pass either)."""
    if not review.strip():
        return ""
    m = measure_response(review, evidence)
    said = _e(grounding_words(m))
    if m.outcome == "grounded":
        return (
            f'<span class="bd gr-ok" title="every indicator the validator response cites is in '
            f'the proposal text (observe only)">{said}</span>'
        )
    if m.outcome == "review":
        listed = [f"{k}: {', '.join(v[:5])}" for k, v in sorted(m.absent.items())]
        if m.unknown:
            listed.append(f"unknown technique id: {', '.join(m.unknown[:5])}")
        return (
            f'<span class="bd gr-bad" title="cited by the validator response and not grounded '
            f'in the proposal text (observe only; a person decides): {_e("; ".join(listed))}">'
            f"{said}</span>"
        )
    if m.outcome == "no-claims":
        return (
            '<span class="unval" title="the validator response cites no address, hash, host, '
            'account, CVE or technique id; nothing was checked (not a pass)">'
            f"{said}</span>"
        )
    return (
        f'<span class="unval" title="grounding not measured: {_e(m.reason[:120])} '
        f'(not a pass; the verdict is unchanged)">{said}</span>'
    )


class Judged(NamedTuple):
    """What the broker said about one request when it was filed, for the card and the phone app.
    Every word of it comes from the broker's own audit record, none from the request."""

    state: str  # "judged", "none" (no gate judged it) or "unread" (not known)
    line: str  # the card's line, or the sentence that says why there is no score
    score: int | None = None
    most: int | None = None  # the highest score the weights allow
    tier: str = ""  # a key of _TIERS, or ""
    level: str = ""  # the level the broker rates it: one of RISKS, or ""
    watching: bool = False  # shadow: recorded only, the gate changes nothing
    applies: bool = True  # False: the policy does not apply to this caller
    outcome: str = ""  # a key of _DOES, or ""
    reasons: tuple[str, ...] = ()


UNJUDGED = Judged("none", NOT_JUDGED)
UNREAD = Judged("unread", NOT_READ)


def _reasons(block: Mapping[str, Any]) -> tuple[str, ...]:
    """The reasons of a judgement in plain words, one each: from its attributes, then from what
    else raised or set the tier.  A policy's own ``why`` is the operator's text."""
    out: list[str] = []
    attributes = block.get("attributes")
    if isinstance(attributes, Mapping):
        for name, words in _ATTRIBUTE_WORDS.items():
            value = attributes.get(name)
            if type(value) is int and 1 <= value <= 3:
                out.append(words[value - 1])
    said = [str(t) for k in ("reasons", "floors") for t in block.get(k) or ()]
    for text in said:
        if text.startswith("hard-deny: "):
            out.append("on the never-run list: " + text.removeprefix("hard-deny: "))
        elif text.startswith("override to "):
            out.append("set by the policy: " + text.partition(": ")[2])
        elif text.startswith("target floor ") and ": " in text:
            out.append("this target is held higher: " + text.partition(": ")[2])
        elif text.startswith("risk-undeclared"):
            out.append("the action does not say how risky it is")
        elif text.startswith("the gate failed"):
            out.append("the broker's risk check failed")
        elif text.startswith("no notifier"):
            out.append("the broker has no way to send a notice, so it waits")
        elif text.endswith("judged by the built-in fallback"):
            out.append("the risk policy could not be read, so built-in rules were used")
        elif text.startswith("emergency switch: its state"):
            out.append("the emergency switch cannot be read, so it counts as on")
        elif text.startswith("emergency switch: lockdown"):
            out.append("the emergency switch is on")
        elif text.startswith(("manifest: privileged", "manifest: requires_approval")):
            out.append("this action always needs a person")
    if block.get("rate_limit_hit"):
        out.append("run many times in the last hour without an approval")
    return tuple(dict.fromkeys(t[:200] for t in out))


def judged(block: Any) -> Judged:
    """The ``risk`` block of a request's ``submit`` audit record as :class:`Judged`, worded from
    its ``verdict``, ``gate``, ``gated`` and ``mode``."""
    if block is None:
        return UNJUDGED
    if not isinstance(block, Mapping) or block.get("tier") not in _TIERS:
        return UNREAD
    tier = block["tier"]
    watching = block.get("mode") != "enforce"
    # shadow: what the gate would do is its own verdict, not what the broker did
    said = block.get("gate") if watching else block.get("verdict")
    if said not in _DOES:
        return UNREAD
    outcome = "notify" if said == "allow" and tier == "auto_notify" else said
    score, weights = block.get("score"), block.get("weights")
    most = None
    if isinstance(weights, Mapping) and all(type(w) is int for w in weights.values()):
        most = 3 * sum(weights.values()) or None
    if score is None:
        most = None
    elif type(score) is not int or most is None or not 0 <= score <= most:
        return UNREAD
    j = Judged(
        "judged", "", score, most, tier, _TIERS[tier], watching,
        block.get("gated") is not False, outcome, _reasons(block),
    )  # fmt: skip
    return j._replace(line=_line(j))


def _line(j: Judged, proposal: bool = False, approved: bool = False) -> str:
    """The broker's line.  ``proposal``: the score is of filing a proposal, never of what the
    proposal asks for.  An approved request is told no outcome: it is decided."""
    unscored = proposal and j.score is None
    if unscored:
        line = (
            "The broker could not score the filing of this proposal "
            "(this says nothing about what it proposes)"
        )
    elif j.score is None:
        line = "The broker could not score this request when it was filed"
    elif proposal:
        line = f"Broker's score {j.score} of {j.most} for filing this proposal, not for what it proposes"
    else:
        line = f"Broker's score {j.score} of {j.most} when filed"
    if not j.applies:
        return f"{line}. The gate does not apply to this caller."
    if not approved:
        if unscored:
            does = "it " + (_FILING_WOULD if j.watching else _FILING_DOES)[j.outcome]
        else:
            does = (_WOULD if j.watching else _DOES)[j.outcome]
            if proposal and j.outcome == "deny":
                does = f"the broker {'would refuse' if j.watching else 'refuses'} the filing"
            elif proposal:
                does = f"the filing {does}"
        line += f": {does}"
    if j.watching:
        line += f". {WATCHED}"
    elif unscored:
        line += "."
    return line


def id_of(r: Mapping[str, Any]) -> str:
    """The request's id, or "" for a row whose id is none: safe to look things up by."""
    rid = r.get("request_id")
    return rid if is_id(rid) else ""


def rated(r: Mapping[str, Any], f: Mapping[str, Any], j: Judged) -> tuple[dict[str, Any], Judged]:
    """:func:`_facts` of ``r`` with the level the board goes by, and the judgement as this request's
    card says it: what page and phone app both show.  ``claimed`` keeps what the request calls
    itself and ``risk_by`` says whose level ``risk`` is: the ``broker``'s for a program it judged,
    the ``request``'s own for a proposal (the broker judged only its filing) and where no gate
    judged, ``unknown`` (unrated) where the score could not be read."""
    claimed, proposal = f["risk"], f["files_a_text"]
    by, risk = "request", claimed
    if j.state == "judged":
        if proposal:
            j = j._replace(reasons=())
        else:
            by, risk = "broker", j.level
        j = j._replace(line=_line(j, proposal, approval_valid(r)))
    elif j.state == "unread" and not proposal:
        by, risk = "unknown", ""
    return {**f, "claimed": claimed, "risk": risk, "risk_by": by}, j


def takes_changes(f: Mapping[str, Any], j: Judged) -> bool:
    """Whether "Approve with changes" may be offered: not when the changed text might be dropped
    because the program gets the params as filed."""
    return j.state == "none" or bool(f["applies_changes"])


def _facts(r: Mapping[str, Any], formats: Formats = DEFAULT) -> dict[str, Any]:
    """What colour coding and the card header use, read from the request the broker carries: the
    header block (``title``/``agent``/``type``/``file``/``validator verdict``) of a text one of the
    hub's request formats reads -- where the header does not carry them, the title from the front
    matter or the file name and the agent from the front matter only -- else the action, actor and a
    ``risk`` param.  Display only -- nothing here reaches the decision."""
    raw = r.get("params", {})
    raw = raw if isinstance(raw, Mapping) else {}
    fmt = formats.of_request(r)
    primary: tuple[str, str] | None = next(
        ((k, raw[k]) for k in _TEXT_PARAMS if isinstance(raw.get(k), str)), None
    )
    hdr: dict[str, str] | None = None
    review = ""
    unread = False
    if fmt and primary:
        unread = primary[1].startswith(fmt.first_line)
        h, body = parse_header(fmt, primary[1])
        if h is not None:
            unread = False
            body, review = split_review(fmt, h, body)
            hdr, primary = h, (primary[0], body)
    fm: dict[str, str] = {}
    if primary:
        fm = mdsafe.split_frontmatter(primary[1][: mdsafe.MAX_CHARS])[0] or {}
    risk = next(
        (
            r
            for v in (*(fm.get(k) for k in _RISK_KEYS), *(raw.get(k) for k in _RISK_KEYS))
            if v
            for r in (_RISK_ALIASES.get(str(v).strip().lower(), str(v).strip().lower()),)
            if r in RISKS
        ),
        "",
    )
    fname = ""
    # who asks is what the broker recorded; only a program with a format speaks for another agent
    agent = fm.get("agent", "").strip() if fmt else str(r.get("actor") or "")
    title = fm.get("title") or next(
        (str(raw[k]) for k in ("title", "name") if isinstance(raw.get(k), str) and raw[k]), ""
    )
    if hdr is not None:
        fname = hdr.get("file", "").rsplit("/", 1)[-1]
        agent = hdr.get("agent") or agent
        title = hdr.get("title") or fm.get("title") or _humanize(_slug_of(fname, agent))
        kind = hdr.get("type") or fm.get("subtype") or fm.get("type") or "proposal"
    else:
        kind = fm.get("type") or str(r.get("action") or "request")
        agent = agent or str(r.get("actor") or "")
    return {
        "risk": risk,
        "kind": kind.strip()[:60],
        "title": title or f"{r.get('action') or 'request'} {r.get('target') or ''}".strip(),
        "summary": fm.get("summary", ""),
        "agent": agent.strip()[:80],
        "date": fm.get("date", ""),
        "file": fname,
        "verdict": (hdr or {}).get("validator verdict", ""),
        "review": review,
        "body": primary,
        "format": fmt,
        "files_a_text": formats.files_texts(r.get("action")),
        "applies_changes": formats.applies_changes(r),
        "unread_header": unread,
    }


def _read(r: Mapping[str, Any], formats: Formats) -> dict[str, Any]:
    """:func:`_facts`, or for a row it cannot read, facts that say which error: the page stays."""
    try:
        if isinstance(r, _NotARow):
            raise TypeError("not an object")
        return _facts(r, formats)
    except Exception as exc:
        print(f"hnx status serve: approvals row: {type(exc).__name__}", file=sys.stderr)
        return {
            "risk": "",
            "kind": "request",
            "title": str(r.get("request_id", "")),
            "summary": "",
            "agent": "",
            "date": "",
            "file": "",
            "verdict": "",
            "review": "",
            "body": None,
            "format": None,
            "files_a_text": formats.files_texts(r.get("action")),
            "applies_changes": formats.applies_changes(r),
            "unread_header": False,
            "error": type(exc).__name__,
        }


def undrawable(error: str) -> str:
    return f"this request cannot be drawn: {error}"


def undrawable_why(error: str) -> str:
    """The plain reason after :func:`undrawable`, where the error's name does not tell a person."""
    if error == "RecursionError":  # Python before 3.12 stops near 1000 levels
        return " Something in it is nested too deeply to show."
    return ""


def cannot_approve(r: Mapping[str, Any], formats: Formats) -> str:
    """Why the card of ``r`` offers no Approve, or "": part of it is not shown, or not drawn."""
    f = _read(r, formats)
    if "error" in f:
        return undrawable(f["error"])
    try:
        unshown = request_content(r, f)[1]
    except Exception as exc:
        return undrawable(type(exc).__name__)
    return lock_words(f, unshown) if unshown else ""


class Texts(NamedTuple):
    """The texts of a request a person reads before deciding, as they came."""

    review: str  # the validator's response, or ""
    proposal: tuple[str, str] | None  # (param, the text without its header)
    others: list[tuple[str, str]]  # every other param of several lines
    params: str  # with no proposal text: every param, as JSON
    compact: bool = False  # that JSON is on one line: too deep or too large to lay out


#: nesting past this, or a layout longer than this, is not laid out: each level indents every line
#: under it, so the page grows with the square of the depth
MAX_DEPTH = 32
MAX_LAID_OUT = 500_000
COMPACT_WORDS = "Nested too deeply or too large to lay out: shown as compact JSON, whole."


def _laid_out(value: Any) -> tuple[str, bool]:
    """``value`` as JSON for a person, and whether it had to stay compact."""
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (Mapping, list, tuple)):
            if depth >= MAX_DEPTH:
                break
            stack.extend((x, depth + 1) for x in (v.values() if isinstance(v, Mapping) else v))
    else:
        text = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)
        if len(text) <= MAX_LAID_OUT:
            return text, False
    return json.dumps(value, sort_keys=True, ensure_ascii=False), True


def request_texts(r: Mapping[str, Any], f: Mapping[str, Any]) -> Texts:
    """``f``: :func:`_facts` of ``r``."""
    raw = r.get("params", {})
    raw = raw if isinstance(raw, Mapping) else {}
    primary = f.get("body")
    many = len(raw) > MAX_PARAMS
    if not primary:
        params, compact = (
            (f"({len(raw)} parameters: too many to show)", False) if many else _laid_out(raw)
        )
        return Texts(f.get("review") or "", None, [], params, compact)
    if many:
        return Texts(f.get("review") or "", primary, [], "")
    others = [
        (k, v)
        for k, v in sorted(raw.items())
        if k != primary[0] and isinstance(v, str) and "\n" in v
    ]
    return Texts(f.get("review") or "", primary, others, "")


# ---- every parameter in sight: what the card shows of the params, and the net under it --------
#: characters of a listed value shown before "show all"
LONG_VALUE = 200
ALSO_HEADING = "Also part of this request"
#: the broker's stand-in for a secret argument (docs/broker.md, ``hmac-sha256:<hex>``)
_KEYED_RE = re.compile(r"hmac-sha256:[0-9a-f]{64}")


class Also(NamedTuple):
    """One parameter the card lists on its own line."""

    name: str
    value: str  # a text as it is; anything else as JSON
    is_json: bool
    header_lines: bool = False  # lines of the text's header in that param


def _also(name: str, value: Any) -> Also:
    if isinstance(value, str):
        return Also(name, value, False)
    return Also(name, json.dumps(value, sort_keys=True, ensure_ascii=False), True)


def _quoted(text: str) -> str:
    """A text that would be read as something else (nothing, a number, ``true``, or one with
    blanks at an end) stands in quotes.  A text of several lines is never quoted."""
    if "\n" in text:
        return text
    if text and text == text.strip():
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return text
    return json.dumps(text, ensure_ascii=False)


def _also_line(e: Also) -> str:
    value = e.value if e.is_json or e.header_lines else _quoted(e.value)
    whole = f"<code>{one_line(value)}</code>"
    if len(value) > LONG_VALUE:
        whole = (
            f'<details class="more"><summary>{one_line(value[:LONG_VALUE])}… show all '
            f"({len(value)} characters)</summary>{whole}</details>"
        )
    hidden = ""
    if not e.is_json and _KEYED_RE.fullmatch(e.value):
        hidden = f"<em>hidden by the lab: {name_html(e.name)}</em> "
    of = "header lines of " if e.header_lines else ""
    return f'<div class="xp">{of}{name_html(e.name)}: {hidden}{whole}</div>'


#: the header keys whose value stands on the card, and as which fact
_ON_CARD = {"title": "title", "agent": "agent", "type": "kind", "file": "file"}


def _header_entry(name: str, text: str, f: Mapping[str, Any]) -> Also | None:
    fmt = f.get("format")
    if not fmt or parse_header(fmt, text)[0] is None:
        return None
    rest = header_rest(
        fmt,
        text,
        shown={k: str(f.get(v) or "") for k, v in _ON_CARD.items()},
        drawn_verdict=verdict_words(str(f.get("verdict", "")))[1].replace("-", " "),
        answered=bool(f.get("review")),
    )
    return Also(name, rest, False, True) if rest else None


def also_params(r: Mapping[str, Any], f: Mapping[str, Any]) -> list[Also]:
    """Every parameter of a request with a proposal text that the card does not show otherwise.
    Without a proposal text the card shows all params as JSON: none here."""
    raw, primary = r.get("params", {}), f.get("body")
    if not primary or not isinstance(raw, Mapping) or len(raw) > MAX_PARAMS:
        return []
    out = []
    for k, v in sorted(raw.items()):
        if k == primary[0]:
            if entry := _header_entry(k, v, f):
                out.append(entry)
        elif not (isinstance(v, str) and "\n" in v):
            out.append(_also(k, v))
    return out


def _other_html(name: str, text: str, draw: Callable[[str], str]) -> str:
    return f'<p class="muted">{name_html(name)}</p><div class="body">{draw(text)}</div>'


def _text_name_html(name: str) -> str:
    return f'<p class="muted prop-h">the proposal is the {name_html(name)}</p>'


def _proposal_html(name: str, text: str, draw: Callable[[str], str]) -> str:
    return _text_name_html(name) + f'<div class="body">{draw(text)}</div>'


RTL_WORDS = "Right-to-left letters here are shown in stored order, so they read reversed."
UNREAD_REASON = "the header of this text cannot be read"
UNREAD_WORDS = (
    "The header of this text cannot be read: no verdict and no answer is taken from it. "
    "All its lines stand in the text below."
)
#: that note at the end of a text: how much of it is here, and of how much
_CUT_RE = re.compile(r"\[TRUNCATED at (\d{1,12}) bytes: (\d{1,12}) in the [a-z ]{1,40}\]\s*\Z")


def _right_to_left(r: Mapping[str, Any]) -> bool:
    said = json.dumps(
        [r.get("params"), r.get("action"), r.get("actor"), r.get("target")], ensure_ascii=False
    )
    return any(
        unicodedata.bidirectional(c) in ("R", "AL") and not mdsafe.unseen(c) for c in set(said)
    )


def _cut_words(f: Mapping[str, Any]) -> str:
    body = f.get("body")
    m = _CUT_RE.search(body[1][-200:]) if f.get("format") and body else None
    if not m:
        return ""
    return f'<p class="muted cut">cut: {int(m[1]):,} of {int(m[2]):,} bytes</p>'


def _has(content: str, piece: str, at: list[int]) -> bool:
    """``piece in content``, asked first from where the last one ended: pieces come in the
    page's own order, so the net reads the page once, not once for each."""
    i = content.find(piece, at[0])
    if i < 0:
        i = content.find(piece)
    if i < 0:
        return False
    at[0] = i + len(piece)
    return True


def not_shown(
    r: Mapping[str, Any],
    f: Mapping[str, Any],
    content: str,
    draw: Callable[[str], str] | None = None,
    line: Callable[[Also], str] | None = None,
) -> list[str]:
    """The net: the names of the params whose name and value are not both in ``content``, the
    HTML the card shows.  It asks the finished page, so a kind of value nobody thought of is
    caught rather than left out in silence.  Past :data:`MAX_PARAMS` nothing is drawn or
    looked for.  ``draw`` and ``line`` hand in the card's own drawing of a text and of a listed
    line, so that nothing is drawn twice."""
    raw, primary, review = r.get("params", {}), f.get("body"), f.get("review")
    if not isinstance(raw, Mapping):
        return ["params"] if raw else []
    if len(raw) > MAX_PARAMS:
        return sorted(raw)
    draw, line = draw or functools.cache(mdsafe.literal_with_raw), line or _also_line
    compact = not primary and _laid_out(raw)[1]
    at_others, at_listed = [0], [0]
    missing = []
    for k, v in sorted(raw.items()):
        if primary and k == primary[0]:
            entry = _header_entry(k, v, f)
            texts = [primary[1], review] if review else [primary[1]]
            shown = (
                all(map(draw, texts))  # a text drawn as nothing is not shown
                and _proposal_html(k, primary[1], draw) in content
                and all(draw(t) in content for t in texts)
                and (entry is None or line(entry) in content)
            )
        elif primary and isinstance(v, str) and "\n" in v:
            shown = bool(draw(v)) and _has(content, _other_html(k, v, draw), at_others)
        elif _has(content, line(_also(k, v)), at_listed):
            shown = True
        elif not primary:
            key = json.dumps(k, ensure_ascii=False)
            if compact:
                member = f"{key}: {json.dumps(v, sort_keys=True, ensure_ascii=False)}"
                around = [(a, b) for a in ("{", ", ") for b in (", ", "}")]
            else:
                member = json.dumps(v, indent=2, sort_keys=True, ensure_ascii=False)
                member = f"{key}: " + member.replace("\n", "\n  ")
                around = [("\n  ", ",\n"), ("\n  ", "\n}")]
            # to its end: a 1 that is drawn does not stand for a 10 that is filed
            shown = any(marked(a + member + b) in content for a, b in around)
        else:
            shown = False
        if not shown:
            missing.append(k)
    return missing


def not_shown_words(names: list[str]) -> str:
    if len(names) > MAX_PARAMS:
        return f"too many parameters to show ({len(names)})"
    said = ", ".join(map(name_words, names[:10]))
    more = f" and {len(names) - 10} more" if len(names) > 10 else ""
    return f"part of this request is not shown here: {said}{more}"


def lock_words(f: Mapping[str, Any], unshown: list[str]) -> str:
    """Why a card with ``unshown`` parts offers no Approve."""
    return UNREAD_REASON if f.get("unread_header") else not_shown_words(unshown)


def record_line(r: Mapping[str, Any]) -> str:
    """The broker's sentence about the note the request names, "" when it names none.  A note the
    broker said nothing about is said to be so, never left out."""
    name, facts = r.get("related"), r.get("record")
    if not name:
        return ""
    said = facts.get("said") if isinstance(facts, Mapping) else None
    return str(said or f"Record {name}: the broker did not say what it is.")


def request_content(r: Mapping[str, Any], f: Mapping[str, Any]) -> tuple[str, list[str]]:
    """``(the card's text of the request, the names it does not show)``; ``f``: :func:`_facts`."""
    # the proposal text (its header block already stripped) is the card's main content,
    # drawn by ``mdsafe.literal``: every character stands where it was written, markup only
    # styles it, and the unstyled text stays one click away.  A request with no text body (a plain
    # action) shows its params as JSON instead, so a person still sees what they approve.
    # Display only: the digest the form carries is the broker's, over the params as filed.
    # The reviewer's answer, when the filing program sent one, sits above the proposal it is about:
    # the person reads the reasoning behind the verdict badge before the text they decide on
    review, primary, others, params, compact = request_texts(r, f)
    grounded = grounding_of(review, primary[1] if primary else None)
    pane = verdict_pane_class(f.get("verdict", ""))
    if pane in ("rv-ok", "rv-caveat") and grounded != "grounded":
        pane = "rv-stale"  # amber: a green answer beside an unfinished check reads as praise
    # each text and line is drawn once, for the page and for the net under it
    draw, line = functools.cache(mdsafe.literal_with_raw), functools.cache(_also_line)
    answer = draw(review) if review else ""
    review_html = (
        f'<details class="review {pane}" open>'
        f'<summary class="muted">{_e(f["format"].reviewer)} response '
        f"{verdict_badge(f.get('verdict', ''), grounded, f['format'])} (advisory; not part of the proposal; "
        "model: not recorded)</summary>"
        f'<div class="body">{answer}</div></details>'
        if review
        else ""
    )
    said = [w for w, on in ((RTL_WORDS, _right_to_left(r)), (UNREAD_WORDS, f.get("unread_header")),
                            (COMPACT_WORDS, compact)) if on]  # fmt: skip
    content = "".join(f'<p class="muted">{w}</p>' for w in said)
    if record := record_line(r):
        content += f'<p class="muted">{one_line(record)}</p>'
    if primary:
        content += review_html + _proposal_html(*primary, draw)
        content += "".join(_other_html(k, v, draw) for k, v in others)
        cut, entries = _cut_words(f), also_params(r, f)
        if entries:
            content += f'<p class="muted">{ALSO_HEADING}</p>'
            for e in entries:
                content += line(e) + (cut if e.header_lines else "")
        if not any(e.header_lines for e in entries):
            content += cut
    else:
        content += f'<pre class="body">{marked(params)}</pre>'
        raw = r.get("params", {})
        content += "".join(
            f'<p class="muted">hidden by the lab: {name_html(k)}</p>'
            for k, v in sorted(raw.items() if isinstance(raw, Mapping) else ())
            if isinstance(v, str) and _KEYED_RE.fullmatch(v)
        )
    unshown = not_shown(r, f, content, draw, line)
    if f.get("unread_header") and primary and primary[0] not in unshown:
        unshown.append(primary[0])  # its verdict is not shown as what it is: nothing to approve
    return content, unshown


def editable(primary: tuple[str, str] | None) -> bool:
    """Whether a proposal text can be approved with changes.  Not without one, nor when the
    approval cannot carry it (too big, or with control characters)."""
    return bool(
        primary and modified_text_problem(primary[1]) is None and _PARAM_RE.match(primary[0])
    )


def broker_silent(exc: Exception) -> str:
    return f"The broker did not answer ({_reason(exc)})."


def _reason(exc: Exception) -> str:
    return str(getattr(exc, "reason", "") or type(exc).__name__)


def _outcome_unknown(exc: Exception) -> bool:
    """Whether a failure of ``approve``/``deny`` leaves it unknown if the decision was filed.  A
    refusal the broker states (:class:`Denied`, invalid arguments, or a reason of its own such as
    ``not-awaiting-approval``) is not."""
    if isinstance(exc, (Denied, InvalidArguments)):
        return False
    reason = getattr(exc, "reason", "")
    return not reason or reason != reason.lower() or reason in _UNKNOWN_REASONS


def _report(exc: Exception) -> None:
    """A failed decision, on stderr; never at the cost of the answer.  A message is printed only for
    ``transport-error``, whose text is the client's own; the broker's refusals by their reason; and
    anything else is a bug in the hub or under it: its type and stack.  So nothing the approver sent
    (note, edited text, token) can be quoted."""
    with contextlib.suppress(OSError, ValueError):
        head = f"hnx status serve: decide: {type(exc).__name__}"
        if not isinstance(exc, BrokerError):
            print(head, file=sys.stderr)
            traceback.print_tb(exc.__traceback__, file=sys.stderr)
            return
        reason = _reason(exc)
        detail = " ".join(str(exc).split())[:300] if reason == "transport-error" else reason
        print(f"{head}: {detail}", file=sys.stderr)


def approval_valid(row: Mapping[str, Any]) -> bool:
    """True when a pending row has a still-valid, unconsumed approval: ``approval_state`` when
    the broker reports it (``none | valid | expired | consumed``), else its ``approved`` flag."""
    state = row.get("approval_state")
    if state is not None:
        return state == "valid"
    return bool(row.get("approved"))


class _NotARow(dict):
    """A row of the broker's answer that is not an object: a card without an id or a button."""


def as_rows(pending: Any) -> list[Mapping[str, Any]]:
    return [r if isinstance(r, Mapping) else _NotARow() for r in pending]


def undecided(rows: Any) -> int:
    """How many pending rows still need a decision."""
    return sum(1 for r in rows if not approval_valid(r))


def approval_lapsed(row: Mapping[str, Any]) -> bool:
    """True when a pending row was approved and nothing used the approval before it ended."""
    return row.get("approval_state") == "expired"


class ApprovalsSite(records._RecordsPages):
    """``/approvals`` over one broker relay client (``BrokerClient`` or anything with its
    ``pending``, ``audit``, ``approve`` and ``deny`` methods)."""

    def __init__(
        self,
        client: Any,
        settings: ApprovalsSettings,
        front_door: FrontDoor,
        *,
        clock: Callable[[], float] = time.time,
        key: bytes | None = None,
        count_client: Any = None,
        score_client: Any = None,
        timer: Callable[[], float] = time.monotonic,
        formats: Formats = DEFAULT,
        ceiling: str | None = None,
        form: aform.Form | None = None,
    ) -> None:
        """``count_client``: the client :meth:`waiting` asks, when it is not ``client`` (one that
        gives up sooner).  ``score_client``: likewise for the records of the broker's scores;
        ``timer`` measures the time one load spends on them.  ``formats``: how this hub reads the
        texts filed for a decision.  ``form``: the proposal form's labels; ``None`` (the default)
        draws the page as it is without one."""
        self.client = client
        self.formats = formats
        #: the proposal form of the cards (``None``: the page as it is without one)
        self.form = form
        #: the TLP ceiling of this page's readers (ADR-0033): what of the records is shown
        self.ceiling = ceiling or route_ceiling(PAGE).value
        self._init_records()
        self.settings = settings
        self.front_door = front_door
        self.clock = clock
        self.access_log = AccessLog(front_door.access_log, clock=clock)
        self.ledger = grounding_record.Ledger(
            front_door.access_log.parent / "grounding.jsonl", clock=clock
        )
        #: a caller who is not let in cannot make one fsynced log line per request: past the
        #: limit its refusals are counted and the count rides on its next logged line
        self._refusals = RefusalLimiter(clock=clock)
        #: True when the token key came from the secret store (``approvals.csrf_key``): tokens
        #: then survive a restart and verify on every hub instance given the same key
        self.persistent_key = key is not None or settings.csrf_key is not None
        self._key = key if key is not None else (settings.csrf_key or os.urandom(32))
        #: the key of the tokens of the hub's other writes (:mod:`.door`): never ``_key``
        self._item_key = os.urandom(32)
        self._count_client = count_client if count_client is not None else client
        self._count_lock = threading.Lock()
        #: (asked at, the answer, when the broker last gave one)
        self._notes = 0  # of the count below, the notes
        self._count: tuple[float, int | None, float | None] | None = None
        self._judged_lock = threading.Lock()
        #: request id -> (judgement, when to look again; None: a filed record never changes).
        #: Changed in place, and only under the lock; no broker call is made while it is held
        self._judged: dict[str, tuple[Judged, float | None]] = {}
        self._reads_failed_until = float("-inf")
        #: the read of the newest filings failed: the next load asks one request at a time
        self._bulk_failed = False
        self._score_client = score_client if score_client is not None else client
        self._timer = timer

    #: what the records' pages (:mod:`.approvals_records`) take from this one
    unknown_words = UNKNOWN
    _age_of = staticmethod(_age)

    @classmethod
    def from_settings(
        cls, settings: ApprovalsSettings, front_door: FrontDoor, **kw: Any
    ) -> ApprovalsSite:
        from homelabnext.broker.client import BrokerClient

        kw.setdefault(
            "count_client",
            BrokerClient(settings.socket, timeout_s=min(COUNT_TIMEOUT_S, settings.timeout_s)),
        )
        kw.setdefault(
            "score_client",
            BrokerClient(settings.socket, timeout_s=min(SCORE_CALL_S, settings.timeout_s)),
        )
        return cls(
            BrokerClient(settings.socket, timeout_s=settings.timeout_s), settings, front_door, **kw
        )

    def read(self, r: Mapping[str, Any]) -> dict[str, Any]:
        """The facts of ``r`` as this hub's formats read it (:func:`_read`)."""
        return _read(r, self.formats)

    # ---------------------------------------------------------------- the count
    def waiting(self) -> int | None:
        """How many requests wait for a decision: the rows the page lists, without those that are
        approved and only not yet run.  None when the broker did not answer, never 0.  An answer,
        or its absence, counts for :data:`COUNT_TTL_S`, so a page that reloads neither floods the
        broker nor waits for a silent one each time."""
        return self.counted()[0]

    def counted(self) -> tuple[int | None, float | None]:
        """:meth:`waiting`, and when the broker last answered it (None: not since the start)."""
        with self._count_lock:
            now = self.clock()
            if self._count is None or not 0 <= now - self._count[0] < COUNT_TTL_S:
                answered = self._count[2] if self._count is not None else None
                try:
                    n: int | None = self._waiting_now()
                    answered = now
                except Exception as exc:  # down, refused or not understood: not measured
                    print(
                        f"hnx status serve: approvals count: {type(exc).__name__}", file=sys.stderr
                    )
                    n = None
                self._count = (now, n, answered)
            return self._count[1:]

    @staticmethod
    def _asked(client: Any) -> tuple[list[Mapping[str, Any]], int | None]:
        """The pending rows, and with records how many notes wait (None: no records).  One call;
        a broker without records is never asked anything of them."""
        both = getattr(client, "waiting_counts", None)
        if both is None:
            return as_rows(client.pending()), None
        rows, notes = both()
        return as_rows(rows), notes

    def _waiting_now(self) -> int:
        """The one count of what waits for a person: the requests, and with records the notes."""
        if not hasattr(self._count_client, "waiting_counts"):
            self._notes = 0
            return undecided(self._count_client.pending())  # an answer that is no list raises
        rows, notes = self._count_client.waiting_counts()
        self._notes = notes or 0
        return undecided(rows) + self._notes

    def waiting_apart(self) -> tuple[int | None, int]:
        """:meth:`waiting` and how many of it are notes, both of one answer of the broker."""
        self.counted()
        with self._count_lock:
            n = self._count[1] if self._count is not None else None
            return n, (self._notes if n is not None else 0)

    def last_counted(self) -> float | None:
        """When the broker last answered :meth:`counted`, without asking it now."""
        with self._count_lock:
            return self._count[2] if self._count is not None else None

    # ---------------------------------------------------------------- the broker's judgement
    def judgements(self, rows, first: str | None = None) -> dict[str, Judged]:
        """The broker's judgement of each of ``rows`` (all the waiting requests; ``first`` is read
        before the rest), from the audit record of its filing.  A record is read once and kept
        while its request waits.  One load asks at most ``1 + RECENT`` times: one read of as many
        of the newest filings as requests wait (so it goes no further back than the oldest of
        them), then one per request that read did not hold; none is started after
        :data:`SCORE_BUDGET_S`, or for :data:`FAILED_TTL_S` after a read failed.  What was not
        read is ``unread`` this time and asked for on a later load.

        A request whose own read fails is ``unread`` for :data:`NOT_FOUND_TTL_S`, so later loads
        get to the others; after a failed read of the newest filings the next load asks one at a
        time, newest first.  A judgement already kept is never replaced by ``unread``."""
        ids = [r["request_id"] for r in rows if is_id(r.get("request_id"))]
        now = self.clock()
        with self._judged_lock:
            for rid, (_, until) in list(self._judged.items()):
                if rid not in ids or (until is not None and now >= until):
                    del self._judged[rid]
            found = {rid: self._judged[rid][0] for rid in ids if rid in self._judged}
            silent = now < self._reads_failed_until
            want = [rid for rid in ids if rid not in found]
            one_by_one = bool(want) and not silent and self._bulk_failed
            if one_by_one:
                self._bulk_failed = False
        if one_by_one:
            created = {id_of(r): str(r.get("created") or "") for r in rows}
            want.sort(key=lambda rid: created[rid], reverse=True)
        want.sort(key=lambda rid: rid != first)
        if want and not silent:
            read = self._read_scores(rows, ids, want, one_by_one)
            with self._judged_lock:
                for rid, entry in read.items():
                    kept = self._judged.get(rid)
                    # another load may have read it while this one was asking
                    if entry[0].state != "unread" or kept is None or kept[0].state == "unread":
                        self._judged[rid] = entry
                found.update((rid, self._judged[rid][0]) for rid in want if rid in self._judged)
        return {rid: found.get(rid, UNREAD) for rid in ids}

    def _read_scores(
        self, rows, ids, want, one_by_one: bool
    ) -> dict[str, tuple[Judged, float | None]]:
        """:meth:`judgements`' reads for the requests in ``want``."""
        read: dict[str, tuple[Judged, float | None]] = {}
        created = {id_of(r): str(r.get("created") or "") for r in rows}
        now, deadline = self.clock(), self._timer() + SCORE_BUDGET_S

        def take(rid: str, rec: Any) -> None:
            try:
                read[rid] = (judged(rec.get("risk")), None)
            except Exception as exc:  # this one record; the others are still read
                print(f"hnx status serve: broker score: {type(exc).__name__}", file=sys.stderr)
                read[rid] = (UNREAD, None)

        def failed(exc: Exception, *, bulk: bool) -> None:
            print(f"hnx status serve: broker scores: {type(exc).__name__}", file=sys.stderr)
            with self._judged_lock:
                self._reads_failed_until = self.clock() + FAILED_TTL_S
                self._bulk_failed = self._bulk_failed or bulk

        if len(want) > 1 and not one_by_one:
            try:
                for rec in self._score_client.audit(
                    operation="submit", outcome="ok", tail=min(len(ids), SUBMIT_TAIL)
                ):
                    rid = rec.get("request_id") if isinstance(rec, Mapping) else None
                    if rid in want:
                        take(rid, rec)
            except Exception as exc:  # said on each card as not read; asked again later
                failed(exc, bulk=True)
                return read
        for rid in [w for w in want if w not in read][:RECENT]:
            if self._timer() >= deadline:
                break
            try:
                got = self._score_client.audit(
                    request_id=rid, operation="submit", outcome="ok", tail=1
                )
            except Exception as exc:  # this request waits its turn again, after the others
                failed(exc, bulk=False)
                read[rid] = (UNREAD, now + NOT_FOUND_TTL_S)
                break
            if got:
                take(rid, got[-1])
                continue
            age = _age_s(created.get(rid, ""), now)
            young = age is not None and age < YOUNG_S
            read[rid] = (UNREAD, now + (NOT_FOUND_YOUNG_S if young else NOT_FOUND_TTL_S))
        return read

    # ---------------------------------------------------------------- who
    def _viewer(self, client: str | None, headers: Any) -> Decision:
        d = authorize(self.front_door, client, headers)
        if d.allowed:
            return d
        a = self._approver(client, headers)
        return a if a.allowed else d

    def _approver(self, client: str | None, headers: Any) -> Decision:
        return authorize(self.front_door, client, headers, groups=self.settings.approver_groups)

    def may_decide(self, client: str | None, headers: Any, user: str) -> bool:
        """Whether the front door's ``user`` is an approver under a name the broker can take."""
        return self._approver(client, headers).allowed and self.subject(user) is not None

    def subject(self, user: str) -> str | None:
        """The approver subject for the front door's ``user``: the username unchanged when it is
        canonical, else None (never folded: two spellings may be two accounts)."""
        return user if SUBJECT_RE.fullmatch(user) else None

    # ---------------------------------------------------------------- the CSRF token
    def token(self, request_id: str, digest: str, user: str, *, at: float | None = None) -> str:
        issued = int(self.clock() if at is None else at)
        return f"{issued}.{self._mac(issued, request_id, digest, user)}"

    def _mac(self, issued: int, request_id: str, digest: str, user: str) -> str:
        return mac(self._key, issued, request_id, digest, self.settings.issuer, user)

    def token_ok(self, token: str, request_id: str, digest: str, user: str) -> bool:
        bound = (request_id, digest, self.settings.issuer, user)
        return verify(self._key, token, self.clock(), *bound)

    @property
    def count_client(self) -> Any:
        """The broker client that gives up soon, for what a page can do without."""
        return self._count_client

    def door(self) -> Door:
        """The door every write of this hub passes (:mod:`.door`): this page's front door,
        approver group, access log and refusal limit."""
        return Door(
            self.front_door,
            self.settings.approver_groups,
            self.settings.public_origin,
            self.settings.issuer,
            access_log=self.access_log,
            refusals=self._refusals,
            item_key=self._item_key,
            clock=self.clock,
        )

    # ---------------------------------------------------------------- routes
    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], client: str | None, headers: Any
    ) -> Response | None:
        """The ``GET`` response for an approvals route, or None when ``route`` is not one."""
        if route == DECIDE:
            return 405, "text/plain; charset=utf-8", b"POST only\n", {"Allow": "POST"}
        if route not in (PAGE, RECORD):
            return None
        d = self._viewer(client, headers)
        if not d.allowed:
            return _text(403, "forbidden: approvals")
        if route == RECORD:
            self.access_log.append_throttled(d.user or "", "approvals-grounding")
            return self._record_json()
        q = urllib.parse.parse_qs(query)
        note = q.get("note", [None])[0]
        have = frozenset(str(headers.get("X-Have-Notes") or "").split(","))
        only = q.get("request", [None])[0]
        only = only if is_id(only) else None
        self.access_log.append(d.user or "", "approvals", request=only)
        can_decide = self.may_decide(client, headers, d.user or "")
        private = authorize(self.front_door, client, headers).allowed
        if note is not None and records.is_note_name(note):
            return self.records_note_page(doc, d, private, can_decide, note)
        return self._page(doc, d, private, can_decide, only, q, have=have)

    def _page(
        self,
        doc,
        d: Decision,
        private: bool,
        can_decide: bool,
        only: str | None,
        q: Mapping[str, list[str]] | None = None,
        said: records.Said | None = None,
        code: int = 200,
        have: frozenset[str] = frozenset(),
    ) -> Response:
        user = d.user or ""
        try:
            pending, notes = self._asked(self.client)
            recent = self._recent()
        except Exception as exc:  # the broker is down or refused the relay: say so, show nothing
            main = f'<h2>Approvals</h2><p class="fail">{_e(broker_silent(exc))}</p>'
            return self._shell(doc, private, main, code=502)
        rows = [r for r in pending if only is None or r.get("request_id") == only]
        now = self.clock()
        subject = self.subject(user)
        role = "approver" if can_decide else "viewer (read only)"
        filed = (
            f"decisions are filed as <code>{_e(f'{self.settings.issuer}:{subject}')}</code>"
            if subject is not None
            else "this username is not a canonical approver subject (lower-case), so it cannot "
            "decide"
        )
        parts = [
            "<h2>Approvals</h2>",
            f'<p class="muted">signed in as <code>{_e(user)}</code> &middot; {_e(role)} &middot; '
            f"{filed}</p>",
        ]
        # the records stand only where the broker keeps them, and not beside one request
        read = None if only or notes is None else self.records_read(subject, can_decide)
        flash = self._flash(q or {}) or self._records_flashed(q or {}, read, now)
        if flash:
            parts.append(f'<p class="flash" role="status">{_e(flash)}</p>')
        if only:
            parts.append(
                f"<p>Showing request <code>{_e(only)}</code> &middot; "
                f'<a href="{PAGE}" data-replace>all</a></p>'
            )
        parts.append(self._grounding_line(*self._grounding(pending)))
        if self.form is not None:
            parts.append(f"<style>{aform.CSS}</style>")
        decided = self._decided_by(rows, recent)
        scores = self.judgements(pending)
        parts.append(self._board(rows, user, now, can_decide, only, q or {}, decided, scores))
        if read is not None:
            expand = self._view(q or {}, "open") == "all"
            parts.append(self.records_html(read, rows, user, now, can_decide, expand, said, have))
        if only and not rows:
            parts.append(self._gone(only, recent, now))
        parts.append('<h3>Recent decisions</h3><div id="recent">')
        parts.append(self._recent_table(recent))
        parts.append("</div>")
        refresh = self._view(q or {}, "refresh")
        return self._shell(
            doc,
            private,
            "".join(parts),
            code=code,
            refresh_s=int(refresh) if refresh in map(str, _REFRESH) else None,
            with_records=read is not None,
        )

    def records_page(
        self, doc, attempt, client: str | None, headers: Any, said: records.Said, code: int
    ) -> Response:
        """The page again, with what a record's form posted without the script is told."""
        private = authorize(self.front_door, client, headers).allowed
        return self._page(doc, attempt.decision, private, True, None, {}, said, code)

    def _records_flashed(self, q, read: records.Read | None, now: float) -> str:
        word, _, name = (q.get("flash") or [""])[0].partition(".")
        said = self.records_flash(word, name)
        if said and word == "held" and read is not None and read.held is not None:
            for hold in read.held.get("holds") or []:
                if hold.get("name") == name:  # said back
                    end = hold.get("until")
                    when = f"until {self._when(end, now)}" if end else "until released"
                    said = f"On hold {when}."
        return said

    # ---------------------------------------------------------------- the grounding record
    def _grounding(self, pending) -> tuple[list[dict], int, dict[str, Any] | None]:
        """``(measured, without an answer, recorded totals)`` for the waiting cards, after
        writing what is new to the record.  Totals are None when the record cannot be read or
        written: never zeros."""
        measured: list[dict] = []
        silent = 0
        for r in pending:
            f = self.read(r)
            review = f.get("review") or ""
            if not review.strip():
                silent += 1
                continue
            primary = f.get("body")
            m = measure_response(review, primary[1] if primary else None)
            measured.append(
                {
                    "request_id": str(r.get("request_id", "")),
                    "digest": str(r.get("digest", "")),
                    # the hub is given no model name with a validator response
                    "model": "not recorded",
                    **m.counts(),
                }
            )
        try:
            self.ledger.add(measured)
            totals: dict[str, Any] | None = self.ledger.totals()
        except Exception as exc:  # the page must still be served, and say the record is missing
            print(f"hnx status serve: grounding record: {type(exc).__name__}", file=sys.stderr)
            totals = None
        return measured, silent, totals

    @staticmethod
    def _grounding_line(measured, silent: int, totals: Mapping[str, Any] | None) -> str:
        def words(t: Mapping[str, Any]) -> str:
            checked = t["grounded"] + t["review"]
            score = (
                f"{t['grounded_indicators']} of {t['cited']} cited values checked out"
                if checked
                else "no score"
            )
            return (
                f"validator answers: {t['answers']}; {t['grounded']} cite only what is in the "
                f"proposal, {t['review']} cite something that is not (or an unknown technique id), "
                f"{t['no-claims']} cite "
                f"nothing that can be checked, {t['error']} not measured ({score})"
            )

        now = grounding_record.tally(measured)
        kept = (
            "The record could not be read or written, so there are no totals."
            if totals is None
            else f"Recorded since {totals['since'][:10]}, one per filed card: {words(totals)}."
            if totals["answers"]
            else "Nothing recorded yet."
        )
        return (
            '<p class="muted" id="grounding">Grounding check (watching only, it changes nothing). '
            "Waiting now: "
            f"{_e(words(now))}. Cards without a validator answer: {silent}. {_e(kept)} "
            f'<a href="{RECORD}">as JSON</a></p>'
        )

    def _record_json(self) -> Response:
        """The waiting cards' measurements and the record's totals, for a program."""
        try:
            pending = as_rows(self.client.pending())
        except Exception as exc:
            body = {"error": f"the broker did not answer ({_reason(exc)})"}
            return 502, "application/json", json.dumps(body).encode("utf-8"), {}
        measured, silent, totals = self._grounding(pending)
        doc = {
            "schema": "homelabnext.grounding-record/1",
            "mode": "watching: records and shows, changes no answer and no decision",
            "waiting": {
                **grounding_record.tally(measured),
                "without_answer": silent,
                "cards": measured,
            },
            # null, never zeros, when the record cannot be read or written
            "recorded": totals,
        }
        return 200, "application/json", json.dumps(doc, sort_keys=True).encode("utf-8"), {}

    @staticmethod
    def _flash(q: Mapping[str, list[str]]) -> str:
        """The sentence for ``?flash=<word>.<request id>`` (a decision made without the script),
        else "": only a word from :data:`_FLASH` and a well-formed id are ever shown."""
        word, _, rid = (q.get("flash") or [""])[0].partition(".")
        if word in _FLASH and is_id(rid):
            return f"Request {rid} {_FLASH[word]}."
        return ""

    def _decided_by(self, rows, recent) -> dict[str, Mapping[str, Any]]:
        """Who approved each request that waits only to be applied (a valid approval) or whose
        approval ended unused, when and with what changes: the latest ``approve`` audit record of
        it, from the recent decisions already read, else one bounded lookup (at most
        :data:`RECENT` of them).  Display only."""
        # the waiting ones first: requests nobody decides again must not use up the lookups
        want = [
            r["request_id"]
            for test in (approval_valid, approval_lapsed)
            for r in rows
            if test(r) and is_id(r.get("request_id"))
        ]
        found: dict[str, Mapping[str, Any]] = {}
        for rec in recent:  # newest first
            rid = rec.get("request_id")
            if rec.get("operation") == "approve" and rid in want and rid not in found:
                found[rid] = rec
        for rid in [w for w in want if w not in found][:RECENT]:
            try:
                got = self.client.audit(request_id=rid, operation="approve", outcome="ok", tail=1)
            except Exception:
                continue
            if got:
                found[rid] = got[-1]
        return found

    @staticmethod
    def state_words(kind: str, rec: Mapping[str, Any] | None, now: float) -> tuple[str, str, str]:
        """The plain-words state of a request without buttons: who decided, how long ago, and what
        happens next, as ``(before, who, after)``.  ``kind``: ``approved`` (waiting to be applied),
        ``applied``, ``denied``, ``lapsed`` (approved, but the approval ended unused; the one line
        that stands above the buttons), ``readonly`` (the viewer may not decide) or ``waiting``."""
        rec = rec or {}
        who = str(rec.get("caller") or "")
        at = str(rec.get("at") or "")
        ago = _age(at, now) if at else ""
        when = "" if not ago else " just now" if ago in ("0s", "1s") else f" {ago} ago"
        by = " by " if who else ""
        yes = f"Approved{' with changes' if rec.get('modified_digest') else ''}{by}"
        if who.startswith("policy:"):  # a written policy's (ADR-0069): never read as a person's
            who, yes = who.removeprefix("policy:"), "Approved by no person, by the written policy "
        return {
            "approved": (yes, who, f"{when} - waiting for the bridge to apply it."),
            "applied": (yes, who, f"{when}. Applied: nothing more to do."),
            "denied": (f"Denied{by}", who, f"{when}. It will not be applied."),
            "lapsed": (
                yes,
                who,
                f"{when}, but nothing used that approval before it ended. It needs a new decision.",
            ),
            "readonly": (
                "Waiting for an approver. You can read this request but not decide it.", "", ""
            ),
            "waiting": ("Waiting for an approver.", "", ""),
        }[kind]  # fmt: skip

    @staticmethod
    def _state_line(kind: str, rec: Mapping[str, Any] | None, now: float, cls: str = "") -> str:
        """:meth:`state_words` as the line of a card.  All text is escaped."""
        before, who, after = ApprovalsSite.state_words(kind, rec, now)
        name = f"<b>{_e(who)}</b>" if who else ""
        text = f"{_e(before)}{name}{_e(after)}"
        return f'<div class="state st-{kind}{cls}" role="status">{text}</div>'

    def became(self, rid: str, recent: Any = ()) -> tuple[str, Mapping[str, Any]] | None:
        """What became of a request that waits no more, from the decisions on record: the kind for
        :meth:`state_words` and the record.  None when none is on record; raises when the broker
        does not answer and ``recent`` has none either."""
        failed: Exception | None = None
        try:
            rows = self.client.audit(request_id=rid, outcome="ok", tail=20)
        except Exception as exc:
            rows, failed = [], exc
        rows = [r for r in [*rows, *(x for x in recent if x.get("request_id") == rid)]
                if r.get("operation") in ("approve", "deny")]  # fmt: skip
        if not rows:
            if failed is not None:
                raise failed
            return None
        last = max(rows, key=lambda r: str(r.get("at", "")))
        return ("applied" if last.get("operation") == "approve" else "denied"), last

    def _gone(self, rid: str, recent, now: float) -> str:
        """``?request=ID`` of a request no longer awaiting an approver: what became of it."""
        try:
            hit = self.became(rid, recent)
        except Exception:
            hit = None
        return f'<div class="gone">{self._state_line(*hit, now)}</div>' if hit else ""

    # ---------------------------------------------------------------- the board
    @staticmethod
    def _view(q: Mapping[str, list[str]], key: str) -> str:
        return (q.get(key) or [""])[0]

    def _board(
        self, rows, user: str, now: float, can_decide: bool, only, q, decided=None, scores=None
    ) -> str:
        """The agentmetry board, server-rendered: an amber panel headed "Needs your approval" with
        a count of the requests still needing a decision, filter/sort chips (query-string links, which
        the page's script swaps in place), then one card per request -- a risk-coloured edge, title,
        summary, badges, and the decision forms or, when it cannot be decided, a plain-words state
        line, and below them the text -- shown while the ``<details>`` of the title is open
        (``open=all`` opens every one)."""
        decided, scores = decided or {}, scores or {}
        items = []
        for r in rows:
            f, j = rated(r, self.read(r), scores.get(id_of(r), UNREAD))
            age = _age_s(str(r.get("created", "")), now)
            items.append({"row": r, "f": f, "j": j, "age": age, "armed": approval_valid(r)})
        # where the gate judged any waiting request, the others say that it did not judge them
        some = any(j.state == "judged" for j in scores.values())

        def present(key: str) -> list[str]:
            seen: dict[str, int] = {}
            for i in items:
                seen[i["f"][key]] = seen.get(i["f"][key], 0) + 1
            return sorted(seen, key=lambda v: (-seen[v], v))

        sel = {"risk": self._view(q, "risk"), "kind": self._view(q, "kind"),
               "agent": self._view(q, "agent"), "state": self._view(q, "state")}  # fmt: skip
        sel["risk"] = sel["risk"] if sel["risk"] in (*RISKS, "unrated") else ""
        sel["kind"] = sel["kind"] if sel["kind"] in present("kind") else ""
        sel["agent"] = sel["agent"] if sel["agent"] in present("agent") else ""
        sel["state"] = sel["state"] if sel["state"] in ("pending", "approved") else ""
        sort = self._view(q, "sort")
        sort = sort if sort in _SORTS else "queue"
        expand = self._view(q, "open") == "all" or only is not None
        refresh = self._view(q, "refresh")
        refresh = refresh if refresh in map(str, _REFRESH) else ""

        def keep(i) -> bool:
            f = i["f"]
            return (
                (not sel["risk"] or (f["risk"] or "unrated") == sel["risk"])
                and (not sel["kind"] or f["kind"] == sel["kind"])
                and (not sel["agent"] or f["agent"] == sel["agent"])
                and (not sel["state"] or (sel["state"] == "approved") == i["armed"])
            )

        shown = [i for i in items if keep(i)]
        if sort == "oldest":
            shown.sort(key=lambda i: -(i["age"] if i["age"] is not None else -1))
        elif sort == "newest":
            shown.sort(key=lambda i: i["age"] if i["age"] is not None else 1 << 60)
        elif sort == "risk":
            order = {r: n for n, r in enumerate(RISKS)}
            # with scores about, "unrated" is not "harmless": it sorts with those that wait for you
            weighed = some or any(i["j"].state == "unread" for i in items)
            unrated = order["high"] if weighed else len(RISKS)
            shown.sort(
                key=lambda i: (
                    # unread waits for the person, whatever a proposal claims of itself
                    order["high"]
                    if i["j"].state == "unread"
                    else order.get(i["f"]["risk"], unrated),
                    -(i["age"] if i["age"] is not None else -1),
                )
            )

        def href(**change: str) -> str:
            want = {**sel, "sort": "" if sort == "queue" else sort,
                    "open": "all" if self._view(q, "open") == "all" else "",
                    "refresh": refresh, **change}  # fmt: skip
            # a lone surrogate a filer wrote must not take the page away
            kept = {k: v for k, v in want.items() if v}
            qs = urllib.parse.urlencode(kept, errors="surrogatepass")
            return _e(PAGE + ("?" + qs if qs else ""))

        def chip(label: str, key: str, value: str, cls: str = "", count: int | None = None) -> str:
            text = one_line(label) + (f" {count}" if count is not None else "")
            if sel.get(key, "") == value:
                return f'<b class="on {cls}">{text}</b>'
            return f'<a class="{cls}" href="{href(**{key: value})}">{text}</a>'

        rc = {r: sum(1 for i in items if i["f"]["risk"] == r) for r in RISKS}
        rc["unrated"] = sum(1 for i in items if not i["f"]["risk"])
        risk_chips = [chip("all", "risk", "", count=len(items))] + [
            chip(r, "risk", r, "sev-none" if r == "unrated" else f"sev-{r}", rc[r])
            for r in (*RISKS, "unrated")
            if rc[r]
        ]
        kinds = present("kind")
        kind_chips = [chip("all", "kind", "")] + [
            chip(k, "kind", k, _kind_class(k), sum(1 for i in items if i["f"]["kind"] == k))
            for k in kinds[:12]
        ]
        agents = present("agent")
        agent_chips = [chip("all", "agent", "")] + [
            chip(a or "unknown", "agent", a, "", sum(1 for i in items if i["f"]["agent"] == a))
            for a in agents[:12]
            if a
        ]
        state_chips = [chip("all", "state", ""), chip("needs a decision", "state", "pending"),
                       chip("approved, not yet run", "state", "approved")]  # fmt: skip
        sort_chips = [
            f"<b class='on'>{_e(t)}</b>"
            if sort == k
            else f'<a href="{href(sort="" if k == "queue" else k)}">{_e(t)}</a>'
            for k, t in _SORTS.items()
        ]
        view_chips = [
            f'<a href="{href(open="" if self._view(q, "open") == "all" else "all")}">'
            f"{'collapse all' if self._view(q, 'open') == 'all' else 'expand all'}</a>",
            f'<a href="{href(refresh="" if refresh else "30")}">auto-refresh: '
            f"{'on (30s, in the background), turn off' if refresh else 'off, turn on'}</a>",
        ]

        def row(label: str, chips: list[str]) -> str:
            return f'<div class="flt"><span>{label}</span><div class="chips">{"".join(chips)}</div></div>'

        toolbar = (
            row("risk", risk_chips)
            + (row("kind", kind_chips) if len(kinds) > 1 else "")
            + (row("agent", agent_chips) if len([a for a in agents if a]) > 1 else "")
            + (row("state", state_chips) if any(i["armed"] for i in items) else "")
            + row("sort", sort_chips)
            + row("view", view_chips)
        )
        need_shown = sum(1 for i in shown if not i["armed"])
        need_all = sum(1 for i in items if not i["armed"])
        count = f"{need_shown} of {need_all}" if need_shown != need_all else str(need_all)
        oldest = max(
            (i for i in items if i["age"] is not None), key=lambda i: i["age"], default=None
        )
        waiting = (
            f'<span class="muted">oldest waiting: {_e(_age(str(oldest["row"].get("created")), now))}</span>'
            if oldest
            else ""
        )
        head = (
            f'<div class="aps-h"><b>Needs your approval</b>'
            f'<span class="cnt" data-total="{need_all}">{count}</span>'
            f'<span class="sp"></span>{waiting}</div>'
        )
        if not items:
            body = '<p class="muted">nothing awaits an approver</p>'
        elif not shown:
            body = '<p class="muted">no request matches these filters</p>'
        else:
            # of every request in hand, also those the filters hide: a denied note is rarely shown
            known = self._known_refs(rows) if self.form is not None else {}
            body = "".join(
                self._request_block(
                    i["row"],
                    user,
                    now,
                    can_decide,
                    (i["f"], i["j"]),
                    i["age"],
                    expand,
                    decided,
                    some,
                    known,
                )
                for i in shown
            )
        poll = f' data-poll="{refresh}"' if refresh else ""
        return (
            f'<div class="aps"{poll}>{head}<div class="tools">{toolbar}</div>'
            f"{body}{self._unknowns_block(shown)}</div>"
        )

    def _request_block(
        self,
        r: Mapping[str, Any],
        user: str,
        now: float,
        can_decide: bool,
        said: tuple[Mapping[str, Any], Judged] | None = None,
        age: int | None = None,
        expand: bool = False,
        decided: Mapping[str, Mapping[str, Any]] | None = None,
        some: bool = False,
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> str:
        f, j = said if said is not None else rated(r, self.read(r), UNJUDGED)
        if "error" not in f:
            try:
                return self._card(
                    r, user, now, can_decide, (f, j), age, expand, decided, some, known
                )
            except Exception as exc:
                print(f"hnx status serve: approvals card: {type(exc).__name__}", file=sys.stderr)
                f = {**f, "error": type(exc).__name__}
        return self._bare_card(r, user, can_decide, f["error"])

    def _bare_card(self, r: Mapping[str, Any], user: str, can_decide: bool, error: str) -> str:
        """The card of a request that cannot be drawn: what it is, why, and Deny."""
        rid, digest = str(r.get("request_id", "")), str(r.get("digest", ""))
        said = undrawable(error)
        facts = "".join(
            f"<dt>{k}</dt><dd><code>{one_line(str(r.get(k) or '')[:200])}</code></dd>"
            for k in ("action", "actor", "digest")
        )
        out = (
            f'<div class="pane" id="{_e(rid)}" data-needs="1"><div class="ap r-none">'
            f'<details open><summary><span class="t">{_e(rid)}</span></summary></details>'
            f'<p class="xmiss">{_e(said[0].upper() + said[1:])}.{undrawable_why(error)} '
            "It cannot be approved here; denying it stays possible.</p>"
        )
        if can_decide and not isinstance(r, _NotARow) and not approval_valid(r):
            values = (
                ("request_id", rid),
                ("digest", digest),
                ("token", self.token(rid, digest, user)),
            )
            hidden = "".join(f'<input type="hidden" name="{k}" value="{_e(v)}">' for k, v in values)
            out += (
                f'<form class="act" method="post" action="{DECIDE}">{hidden}'
                f'<input type="text" name="note" maxlength="{MAX_NOTE}" '
                'placeholder="reason / note (optional)" aria-label="reason or note">'
                '<div class="btns"><button type="submit" class="btn deny" name="decision" '
                'value="deny">Deny</button></div></form>'
            )
        return out + f'<div class="aptext"><dl>{facts}</dl></div></div></div>'

    def _card(
        self,
        r: Mapping[str, Any],
        user: str,
        now: float,
        can_decide: bool,
        said: tuple[Mapping[str, Any], Judged],
        age: int | None,
        expand: bool,
        decided: Mapping[str, Mapping[str, Any]] | None,
        some: bool,
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> str:
        f, j = said
        rid, digest = str(r.get("request_id", "")), str(r.get("digest", ""))
        primary, review = f.get("body"), f.get("review") or ""
        content, unshown = request_content(r, f)
        facts = "".join(
            f"<dt>{_e(k)}</dt><dd>{v}</dd>"
            for k, v in (
                ("action", f"<code>{one_line(str(r.get('action') or ''))}</code>"),
                ("actor", f"<code>{one_line(str(r.get('actor') or ''))}</code>"),
                (
                    "target",
                    f"<code>{one_line(str(r.get('target') or ''))}</code>"
                    if r.get("target")
                    else "",
                ),
                ("file", f"<code>{marked(f['file'])}</code>" if f.get("file") else ""),
                ("created", _e(r.get("created"))),
                ("age", _e(_age(str(r.get("created", "")), now))),
                ("digest", f"<code>{_e(digest)}</code>"),
            )
            if v
        )
        valid = approval_valid(r)
        risk = f["risk"]
        # the tag says whose word the edge's colour is: the broker's, or the filer's own
        broker = f["risk_by"] == "broker"
        tone = "none" if risk == "low" and not broker else risk  # nobody's green but the broker's
        if broker:
            sev = f'<span class="bd sev-{risk}">{risk}, by the broker</span>'
        elif risk:
            sev = (
                f'<span class="bd sev-{tone}" title="rated by whoever filed it; the lab has not '
                f"checked it\">{risk}, the filer's own word</span>"
            )
        else:
            sev = '<span class="bd sev-none">unrated</span>' if some or j.state != "none" else ""
        agecls = (
            "" if age is None else " age-3" if age >= 259200 else " age-1" if age >= 86400 else ""
        )
        meta = (
            (
                f'<span class="bd agent" title="originating agent">{one_line(f["agent"])}</span>'
                if f["agent"]
                else ""
            )
            + f'<span class="bd {_kind_class(f["kind"])}" title="request type">{one_line(kind_words(f["kind"]))}</span>'
            + verdict_badge(
                f.get("verdict", ""),
                grounding_of(review, primary[1] if primary else None),
                f["format"],
            )
            + grounding_note(review, primary[1] if primary else None)
            + sev
            + f'<span class="{agecls.strip()}" title="{_e(r.get("created") or "")}">'
            f"{_e(_age(str(r.get('created', '')), now)) or '?'} old</span>"
            + (f"<span>{marked(f['date'])}</span>" if f["date"] else "")
            + f'<code class="rid" title="request id">{_e(rid)}</code>'
            + ('<span class="bd armed">approved, not yet run</span>' if valid else "")
        )
        summ = f'<div class="sm">{marked(f["summary"])}</div>' if f["summary"] else ""
        opened = " open" if expand else ""
        needs = can_decide and not valid
        out = [
            f'<div class="pane" id="{_e(rid)}" data-needs="{1 if not valid else 0}">'
            f'<div class="ap r-{tone or "none"}">'
            f'<details{opened}><summary><span class="t">{one_line(f["title"])}</span>{summ}'
            f'<div class="meta">{meta}</div></summary></details>',
            self._form_block(r, f, known),
            self._score_block(j, f["claimed"] if f["risk_by"] != "request" else "", some),
        ]
        if unshown:
            said = lock_words(f, unshown)
            out.append(
                f'<p class="xmiss">{_e(said[0].upper() + said[1:])}. It cannot be '
                "approved here; denying it stays possible.</p>"
            )
        if approval_lapsed(r):
            out.append(self._state_line("lapsed", (decided or {}).get(rid), now))
        if needs:
            token = self.token(rid, digest, user)
            hidden = "".join(
                f'<input type="hidden" name="{k}" value="{_e(v)}">'
                for k, v in (("request_id", rid), ("digest", digest), ("token", token))
            )
            out.append(
                f'<form class="act" method="post" action="{DECIDE}">{hidden}'
                f'<input type="text" name="note" maxlength="{MAX_NOTE}" '
                'placeholder="reason / note (optional)" aria-label="reason or note">'
                '<div class="btns">'
                '<button type="submit" class="btn deny" name="decision" value="deny">Deny</button>'
                + (
                    ""
                    if unshown
                    else '<button type="submit" class="btn approve" name="decision" '
                    'value="approve">Approve</button>'
                )
                + "</div></form>"
            )
            if takes_changes(f, j):
                out.append("" if unshown else self._edit_form(rid, hidden, primary))
            elif editable(primary):
                why = NO_EDIT_JUDGED if j.state == "judged" else NO_EDIT_UNREAD
                out.append(f'<p class="bclaim">{_e(why)}</p>')
        elif valid:
            out.append(self._state_line("approved", (decided or {}).get(rid), now))
        elif not can_decide:
            out.append(self._state_line("readonly", None, now))
        # the text comes last, so that nobody scrolls past it to the buttons; the page's style shows it
        # while the title above is open
        out.append(f'<div class="aptext">{content}<dl>{facts}</dl></div></div></div>')
        return "".join(out)

    @staticmethod
    def _form_err(where: str, rid: str, exc: BaseException) -> None:
        safe = " ".join(str(rid or "").split())
        at = f" {safe}" if safe else ""
        print(f"hnx status serve: approvals {where}{at}: {type(exc).__name__}", file=sys.stderr)

    def _unknowns_block(self, items) -> str:
        """ "What the agents could not say" at the end of the board, folded, of the cards that
        still wait.  ``""`` without ``form`` or without such a card; on any exception, one plain
        line so the fault is visible and the board stays decidable."""
        if self.form is None:
            return ""
        try:
            rows: dict[str, tuple[str, str, str]] = {}
            for idx, i in enumerate(items):
                rid = ""
                try:
                    row_obj = i["row"]
                    if isinstance(row_obj, Mapping):
                        rid = str(row_obj.get("request_id") or "")
                        rid_id = id_of(row_obj)
                    else:
                        rid_id = ""
                    if i["armed"]:
                        continue  # approved already: nobody has to say anything to it now
                    body = i["f"].get("body")
                    text = (
                        body[1]
                        if isinstance(body, tuple) and len(body) > 1 and isinstance(body[1], str)
                        else ""
                    )
                    if not text:
                        continue
                    url = f"{PAGE}?request={urllib.parse.quote(rid_id, safe='')}" if rid_id else ""
                    key = rid_id if rid_id and rid_id not in rows else f"\0{idx}"
                    rows[key] = (text, str(i["f"].get("title") or ""), url)
                except Exception as exc:
                    self._form_err("unknowns", rid, exc)
            return aform.unknowns(self.form, rows)
        except Exception as exc:
            self._form_err("unknowns", "", exc)
            return f'<p class="oldform">{_e(aform.UNKNOWNS_UNREADABLE)}</p>'

    def _known_refs(self, rows) -> dict[str, list[tuple[str, str, str]]]:
        """file name -> ``[(url, title, when), ...]`` of every request this page has in hand, for
        the form's "denied before" line.  Read from the rows already answered: no new broker read."""
        out: dict[str, list[tuple[str, str, str]]] = {}
        for other in rows:
            if not isinstance(other, Mapping):
                continue
            rid = ""
            try:
                rid = str(other.get("request_id") or "")
                rid_id = id_of(other)
                o = self.read(other)
                name = str(o.get("file") or "")
                if not name:
                    continue
                url = f"{PAGE}?request={urllib.parse.quote(rid_id, safe='')}" if rid_id else ""
                out.setdefault(name, []).append(
                    (
                        url,
                        str(o.get("title") or name),
                        _age(str(other.get("created", "")), self.clock()),
                    )
                )
            except Exception as exc:
                self._form_err("known_refs", rid, exc)
        return out

    def _form_fields(
        self,
        r: Mapping[str, Any],
        f: Mapping[str, Any],
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> tuple[dict[str, str] | None, Callable[[str], tuple[str, str, str] | None]]:
        """Read one request's form fields and build the link lookup for "denied before"."""
        assert self.form is not None
        rid_id = id_of(r) if isinstance(r, Mapping) else ""
        body = f.get("body")
        text = (
            body[1]
            if isinstance(body, tuple) and len(body) > 1 and isinstance(body[1], str)
            else ""
        )
        fields = aform.fields_of(text, self.form.names)
        own = f"{PAGE}?request={urllib.parse.quote(rid_id, safe='')}" if rid_id else ""
        refs = known or {}

        def _link(name: str) -> tuple[str, str, str] | None:
            base = name.rsplit("/", 1)[-1]
            for found in refs.get(base, ()):
                if not own or found[0] != own:
                    return found
            if base.endswith(".md") and not any(c.isspace() for c in name):
                title = _humanize(_slug_of(base, ""))
                if title:
                    date = base[:10] if _DATE_NAME_RE.match(base) else ""
                    return ("", title, date)
            return None

        return fields, _link

    def _form_block(
        self,
        r: Mapping[str, Any],
        f: Mapping[str, Any],
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> str:
        """The proposal form of one card, right under its title and above its buttons: ``""``
        without ``form`` (the page as it is today), the one line that says a note was written
        before the form, and, when anything in the form code fails, that line alone -- a card
        stays decidable."""
        if self.form is None:
            return ""
        rid = str(r.get("request_id") or "") if isinstance(r, Mapping) else ""
        try:
            fields, link = self._form_fields(r, f, known)
            if not fields:
                return f'<p class="oldform">{_e(aform.NO_FORM)}</p>'
            return aform.block(self.form, fields, link)
        except Exception as exc:
            self._form_err("form", rid, exc)
            return f'<p class="oldform">{_e(aform.UNREADABLE)}</p>'

    def form_data(
        self,
        r: Mapping[str, Any],
        f: Mapping[str, Any],
        known: Mapping[str, list[tuple[str, str, str]]] | None = None,
    ) -> dict[str, Any] | None:
        """The proposal form of one request as plain data for the phone app, or ``None`` when
        this site has no form.  Never raises: a note before the form gets ``{"note": NO_FORM}``,
        and any exception gets ``{"note": UNREADABLE}`` with one line on stderr."""
        if self.form is None:
            return None
        rid = str(r.get("request_id") or "") if isinstance(r, Mapping) else ""
        try:
            fields, link = self._form_fields(r, f, known)
            if not fields:
                return {"note": aform.NO_FORM}
            return aform.plain(self.form, fields, link) or {"note": aform.NO_FORM}
        except Exception as exc:
            self._form_err("form", rid, exc)
            return {"note": aform.UNREADABLE}

    @staticmethod
    def _score_block(j: Judged, claimed: str, some: bool) -> str:
        """The broker's line, between the card's title and its buttons and outside the request's own
        text, so nothing a requester writes stands in its box.  Empty for a request no gate judged,
        unless ``some`` other was."""
        if j.state == "none" and not some:
            return ""
        level = j.level or "none"
        out = [f'<div class="broker b-{level}"><p>{_e(j.line)}</p>']
        if j.reasons:
            items = "<ul>" + "".join(f"<li>{_e(t)}</li>" for t in j.reasons) + "</ul>"
            if len(j.reasons) > 2:
                items = (
                    f'<details class="bwhy"><summary>{len(j.reasons)} reasons</summary>'
                    f"{items}</details>"
                )
            out.append(items)
        if claimed:
            out.append(f'<p class="bclaim">the request calls itself: {_e(claimed)}</p>')
        out.append("</div>")
        return "".join(out)

    @staticmethod
    def _edit_form(rid: str, hidden: str, primary: tuple[str, str] | None) -> str:
        """The *Edit before approving* box: the proposal body (its header block already
        stripped) in a ``<textarea>`` inside a native ``<details>``, a note, and "Approve with
        changes".  None for a text that is not :func:`editable`: there is nothing to edit, or
        editing would be refused."""
        if not primary or not editable(primary):
            return ""
        name, body = primary
        return (
            '<details class="editbox"><summary class="btn edit-open">Edit before approving'
            f'</summary><form class="edit" method="post" action="{DECIDE}">{hidden}'
            '<input type="hidden" name="decision" value="modify">'
            f'<input type="hidden" name="modified_param" value="{_e(name)}">'
            '<label class="muted">Proposal text (plain text; its header is not shown and '
            f'is kept)<textarea name="modified_text" rows="14" maxlength="{MAX_MODIFIED}" '
            f'spellcheck="false">\n{_e(body)}</textarea></label>'
            f'<input type="text" name="note" maxlength="{MAX_NOTE}" '
            'placeholder="what you changed and why (optional)" aria-label="note">'
            '<div class="btns"><button type="submit" class="btn approve">'
            "Approve with changes</button></div></form></details>"
        )

    def _recent(self) -> list[Mapping[str, Any]]:
        # two bounded reads (``tail``): the hub never pulls more than RECENT rows of each; the
        # broker answers both from its decisions index, not by walking its whole audit trail
        rows = [
            *self.client.audit(operation="approve", outcome="ok", tail=RECENT),
            *self.client.audit(operation="deny", outcome="ok", tail=RECENT),
        ]
        return sorted(rows, key=lambda r: str(r.get("at", "")), reverse=True)[:RECENT]

    @staticmethod
    def _recent_row(r: Mapping[str, Any]) -> str:
        """One row of the recent decisions: an approval with changes says so."""

        def cell(k: str) -> str:
            op = str(r.get("operation"))
            cls = (
                {"approve": ' class="dec-approve"', "deny": ' class="dec-deny"'}.get(op, "")
                if k == "operation"
                else ""
            )
            text = r.get(k) or ""
            if k == "operation" and op == "approve" and r.get("modified_digest"):
                text = "approve (with changes)"
            return f"<td{cls}>{_e(text)}</td>"

        keys = ("at", "operation", "caller", "action", "request_id")
        return "<tr>" + "".join(cell(k) for k in keys) + "</tr>"

    @classmethod
    def _recent_table(cls, rows) -> str:
        """The recent decisions.  With none, the table is there but hidden, under "no decisions
        yet": the page's script fills it in place when a decision is made."""
        body = "".join(cls._recent_row(r) for r in rows)
        head = "".join(f"<th>{h}</th>" for h in ("When", "Decision", "By", "Action", "Request"))
        return (
            ("" if rows else '<p class="muted none">no decisions yet</p>')
            + f'<div class="tblwrap"{"" if rows else " hidden"}><table><thead><tr>{head}</tr>'
            f"</thead><tbody>{body}</tbody></table></div>"
        )

    def _shell(
        self,
        doc,
        private: bool,
        main: str,
        *,
        code: int = 200,
        refresh_s: int | None = None,
        with_records: bool = False,
    ) -> Response:
        """``private``: the request may see the private menu group (the viewer group)."""
        # auto-refresh is a background poll by the page's script (:data:`_JS`, ``data-poll`` on the
        # board): a reload of the page would erase a note or an edit being typed.  Only a browser
        # without the script falls back to reloading, so the ``meta`` is inside ``noscript``.
        head = (
            f'<noscript><meta http-equiv="refresh" content="{int(refresh_s)}"></noscript>'
            if refresh_s
            else ""
        )
        if with_records:
            main = f"<style>{records.CSS}</style>{main}"
        html = shell_html(
            doc,
            "Approvals",
            main,
            nav=nav_html(doc, live=True, private=private),
            head=head,
            tail=f"<script>{_JS_RECORDS if with_records else _JS}</script>",
            app=private,  # an approver outside the viewer groups cannot fetch what the tags link
        )
        headers = _RECORDS_HEADERS if with_records else _PAGE_HEADERS
        return code, HTML, html.encode("utf-8", "backslashreplace"), dict(headers)

    # ---------------------------------------------------------------- the decision
    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> Response:
        """A decision refused before the form is read (the server's host guard), logged."""
        return self.door().refuse_host(client, headers, "decide", code, reason)

    def decide(
        self,
        doc: Mapping[str, Any],
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
    ) -> Response:
        """``POST /approvals/decide`` (see the module doc).  ``read_body(n)`` reads ``n`` bytes."""
        attempt = self.door().attempt(client, headers, request=None, decision=None)
        user, log, refuse = attempt.user, attempt.log, attempt.refuse
        f = attempt.form(
            "decide",
            read_body,
            max_bytes=MAX_FORM_BYTES,
            fields=FORM_FIELDS | records.FIELDS,
            required=_REQUIRED,
        )
        if not isinstance(f, dict):
            return f
        rid = f["request_id"]
        if rid.endswith(".md") or rid in ("hold", "call"):  # no request is called so
            return self.records_write(doc, attempt, client, headers, f)
        if not set(f) <= FORM_FIELDS:
            return refuse(400, "decide", "unexpected or repeated form fields")
        subject = user  # the door let it through: a canonical subject, unchanged
        rid, digest, op, note = f["request_id"], f["digest"], f["decision"], f.get("note") or None
        if not is_id(rid):
            return refuse(400, "decide", "malformed request_id")
        log["request"] = rid
        if op not in _DECISIONS:
            return refuse(400, "decide", "decision is approve, deny or modify")
        log["decision"] = op
        if not _DIGEST_RE.match(digest):
            return refuse(400, op, "malformed digest")
        if note is not None and len(note) > MAX_NOTE:
            return refuse(400, op, "note too long")
        text = param = None
        if op == "modify":
            if "modified_text" not in f or "modified_param" not in f:
                return refuse(400, op, "modify needs modified_text and modified_param")
            # a browser sends a textarea's line ends as CRLF; the approval carries LF only
            text = f["modified_text"].replace("\r\n", "\n").replace("\r", "\n")
            param = f["modified_param"]
            bad = modified_text_problem(text)
            if bad:
                return refuse(400, op, bad)
            if not _PARAM_RE.match(param):
                return refuse(400, op, "malformed modified_param")
        elif "modified_text" in f or "modified_param" in f:
            return refuse(400, op, "modified_text goes only with decision=modify")
        if not self.token_ok(f["token"], rid, digest, user):
            return refuse(403, op, "bad or expired form token")

        bop = "deny" if op == "deny" else "approve"  # the broker's operation (and audit name)
        who = f"{self.settings.issuer}:{subject}"
        now = self.clock()
        sent = False  # whether the broker has been asked to act
        try:
            pending = {id_of(r): r for r in as_rows(self.client.pending())}
            row = pending.get(rid)
            if row is None or (approval_valid(row) and bop == "approve"):
                # "already" only while the decision still stands: a denial removes the request,
                # a valid approval keeps it pending; an approval that ran (the request is gone)
                # or expired (the request is pending without one) is not "already approved"
                standing = bop == "deny" if row is None else True
                filed = []
                if row is not None:  # approved already: with the text this press carries?
                    filed = self.client.audit(
                        request_id=rid, operation="approve", outcome="ok", tail=1
                    )
                    pressed = modified_text_digest(text) if text is not None else None
                    if filed and filed[-1].get("modified_digest") != pressed:
                        how = (
                            "without your changes"
                            if not filed[-1].get("modified_digest")
                            else "with changes"
                            if pressed is None
                            else "with other changes than yours"
                        )
                        # the Deny button is on the card that pressed; without script there
                        # is no such card
                        deny = (
                            " Denying it with the Deny button on this card stops it only if it "
                            "has not run yet."
                            if "application/json" in (headers.get("Accept") or "")
                            else ""
                        )
                        return refuse(
                            409, op, f"{ON_FILE}{how}; nothing was changed by this press.{deny}"
                        )
                if standing and self._already(rid, bop, subject):
                    self.access_log.append(user, op, outcome="unchanged", reason="already", **log)
                    # the approval on file says who gave it and with what, not this press
                    rec = filed[-1] if filed else {"caller": who}
                    changed = bool(rec.get("modified_digest"))
                    said = _DECISIONS["modify" if changed else bop]
                    word = "already-approved" if bop == "approve" else "already-denied"
                    return self._answer(
                        headers,
                        rid,
                        word + ("-changes" if changed else ""),
                        f"Request {rid} was already {said}.",
                        self._state_line("approved" if bop == "approve" else "denied", rec, now),
                    )
                return refuse(409, op, "not awaiting approval")
            if row.get("digest") != digest:
                return refuse(409, op, "digest mismatch: the request is not what was shown")
            if bop == "approve" and (why := cannot_approve(row, self.formats)):
                return refuse(409, op, f"{why}; nothing was filed")
            if op == "modify":
                facts = _facts(row, self.formats)
                if not facts["applies_changes"]:  # else no score is needed
                    j = self.judgements(pending.values(), first=rid).get(rid, UNREAD)
                    if not takes_changes(facts, j):
                        why = NO_CHANGES if j.state == "judged" else CHANGES_UNKNOWN
                        return refuse(409, op, why)
                primary = facts["body"]
                if primary is None or primary[0] != param:
                    return refuse(400, op, "modified_param is not this request's proposal text")
                if text == primary[1].replace("\r\n", "\n"):
                    return refuse(400, op, "no changes to the text: use Approve")
                sent = True
                self.client.approve(
                    rid,
                    self.settings.issuer,
                    subject,
                    note=note,
                    modified_text=text,
                    modified_param=param,
                    modified_digest=modified_text_digest(text),
                )
            elif op == "approve":
                sent = True
                self.client.approve(rid, self.settings.issuer, subject, note=note)
            else:
                sent = True
                self.client.deny(rid, self.settings.issuer, subject, note=note)
        except Exception as exc:
            _report(exc)
            reason = _reason(exc)
            code = 502 if reason == "transport-error" else 403
            if not sent:  # nothing reached the broker's decision: this one is known
                self.access_log.append(
                    user, op, outcome="refused", reason=f"broker: {reason}", **log
                )
                message = f"refused, nothing was sent: broker: {reason}"
                return self._failed(headers, rid, code, "refused", message)
            if _outcome_unknown(exc):
                self.access_log.append(
                    user, op, outcome="unknown", reason=f"broker: {reason}", **log
                )
                return self._failed(headers, rid, 502, "unknown", UNKNOWN)
            return refuse(code, op, f"broker: {reason}")
        self.access_log.append(user, op, outcome="ok", **log)
        stamp = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = {
            "at": stamp, "operation": bop, "caller": who, "request_id": rid,
            "action": row.get("action"),
            "modified_digest": modified_text_digest(text) if text is not None else None,
        }  # fmt: skip
        word = {"approve": "approved", "deny": "denied", "modify": "approved-changes"}[op]
        return self._answer(
            headers, rid, word, f"Request {rid} {_DECISIONS[op]}.",
            self._state_line("approved" if bop == "approve" else "denied", rec, now),
            self._recent_row(rec),
        )  # fmt: skip

    def _already(self, rid: str, op: str, subject: str) -> bool:
        who = f"{self.settings.issuer}:{subject}"
        rows = self.client.audit(request_id=rid, operation=op, outcome="ok", tail=50)
        return any(r.get("caller") == who for r in rows)

    @staticmethod
    def _failed(headers: Any, rid: str, code: int, outcome: str, message: str) -> Response:
        """A decision that got no answer from the broker to act on: JSON for the page's script
        (``outcome``: ``refused`` when nothing was sent, ``unknown`` when it may have been filed),
        else the same words as text."""
        if "application/json" in (headers.get("Accept") or ""):
            doc = {"ok": False, "outcome": outcome, "request_id": rid, "message": message}
            return code, "application/json", json.dumps(doc).encode("utf-8"), {}
        return _text(code, UNKNOWN_FORM if outcome == "unknown" else message)

    @staticmethod
    def _answer(
        headers: Any,
        rid: str,
        word: str,
        message: str,
        state_html: str,
        recent_html: str = "",
        asked: str = "",
    ) -> Response:
        """A decision made: JSON for the page's script (it updates the card in place), else ``303``
        back to the page, so a form post without the script leaves no result page to click away
        from.  ``word`` is one of :data:`_FLASH`'s keys."""
        if "application/json" in (headers.get("Accept") or ""):
            doc = {"ok": True, "request_id": asked or rid, "outcome": word, "message": message,
                   "state_html": state_html, "recent_html": recent_html}  # fmt: skip
            return 200, "application/json", json.dumps(doc).encode("utf-8"), {}
        return (
            303,
            "text/plain; charset=utf-8",
            b"see /approvals\n",
            {"Location": f"{PAGE}?{urllib.parse.urlencode({'flash': f'{word}.{rid}'})}"},
        )
