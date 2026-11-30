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
form body**, which may carry only ``request_id``, ``digest``, ``decision``, ``token`` and ``note``.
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
8 KiB (``413``) holding exactly the fields above, each well-formed (``400``); the CSRF token
(``403``): an HMAC over the issue time, the request id, the digest shown and the approver, valid
for :data:`TOKEN_TTL_S`, under the key ``approvals.csrf_key`` names in the secret store (so a token
survives a restart and verifies on every hub instance with that key; without it, a key drawn when
the hub starts, and a startup warning); then the broker's **current** digest
for that request must equal the one the form carries -- the human approves exactly what they saw
(``409``).  A re-submit of a decision the same approver already made answers ``200`` "already
decided" and files nothing; a request no longer awaiting approval is ``409``; a broker refusal is
``403`` with its reason; an unreachable broker ``502``.  Every attempt, refused or not, is one line
in the hub's access log (``view: approve | deny | decide``, ``request``, ``outcome``, ``reason``).

Rendering is escaped text only and the page has no script; its CSP is the hub's, except that
``form-action`` is ``'self'`` so the decision forms can post back to the hub, and its
``Referrer-Policy`` is ``same-origin`` (the hub's ``no-referrer`` would make a browser send
``Origin: null`` with the form, which the same-origin check refuses).  A request shows its form
again when its approval expired (``approval_state``, else ``approved``: :func:`approval_valid`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from homelabnext._http import content_length
from homelabnext.broker import approval_note_max
from homelabnext.broker.state import is_id

from . import mdsafe
from .agents.auth import AccessLog, Decision, authorize
from .agents.config import ApprovalsSettings, FrontDoor
from .render import _e, nav_html, shell_html
from .serve import RefusalLimiter, host_header_name, style_hash

Response = tuple[int, str, bytes, dict[str, str]]
HTML = "text/html; charset=utf-8"
PAGE = "/approvals"
DECIDE = "/approvals/decide"
TOKEN_TTL_S = 1800
MAX_FORM_BYTES = 8192
MAX_NOTE = approval_note_max()  # the approval schema's limit: one source
RECENT = 20
FORM_FIELDS = frozenset({"request_id", "digest", "decision", "token", "note"})
_REQUIRED = FORM_FIELDS - {"note"}
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
#: an approver subject as ``schemas/broker/approval`` takes it, and as the allowlist names it
SUBJECT_RE = re.compile(r"[a-z][a-z0-9._-]{0,63}")  # fullmatch: "$" would take a "\n"
_TOKEN_RE = re.compile(r"^[0-9]{1,12}\.[0-9a-f]{64}$")
_DECISIONS = {"approve": "approved", "deny": "denied"}
#: the hub's CSP with forms allowed to post back to the hub (and nowhere else)
CSP = (
    f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
#: ``Referrer-Policy: same-origin`` on these pages (the hub's is ``no-referrer``): under
#: ``no-referrer`` a browser sends ``Origin: null`` and no ``Referer`` with the form's ``POST``,
#: which the same-origin check rightly refuses; ``same-origin`` sends the real Origin to this host
#: and still nothing to any other
_PAGE_HEADERS = {"Content-Security-Policy": CSP, "Referrer-Policy": "same-origin"}


def _text(code: int, message: str) -> Response:
    return code, "text/plain; charset=utf-8", (message + "\n").encode("utf-8"), {}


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
#: tables, never from request text.
RISKS = ("critical", "high", "medium", "low")
_RISK_KEYS = ("risk", "risk_level", "severity")
_SORTS = {"queue": "queue order", "oldest": "oldest first", "newest": "newest first",
          "risk": "worst risk first"}  # fmt: skip
_REFRESH = (15, 30, 60)
_TEXT_PARAMS = ("content", "body", "text", "proposal", "note")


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


#: the lab's agent names (the charters under the hermes agents role), longest prefix wins when an old
#: proposal's file name ``YYYY-MM-DD-<agent>-<slug>.md`` has to be split; agent names hold hyphens
_ROSTER = (
    "actor-analyst", "adversary-emulation", "alertmanager-reader", "aoc-range-builder",
    "asset-bom-curator", "backup-outcome-monitor", "baseline-analyst", "cloud-identity-agent",
    "concierge", "crypto-zt-debt-agent", "detection-engineering", "dns-network-monitor",
    "exploit-research", "honeypot-analyst", "identity-posture-agent", "j1-lead", "j3-lead",
    "j5-lead", "j6-lead", "j66-patch-manager", "j7-lead", "j8-lead", "malware-analyst",
    "media-monitor", "pipeline-health-analyst", "pm-agent", "power-health-monitor",
    "proposal-validator", "raptor-code-auditor", "rfi-manager", "tax-advisor", "threat-hunt-agent",
    "yardi-helpdesk",
)  # fmt: skip
_ROSTER_BY_LEN = tuple(sorted(_ROSTER, key=len, reverse=True))
_BRIDGE_FIRST = "Hermes vault proposal"
_RULE_RE = re.compile(r"^-{20,}\s*$")
_HDR_RE = re.compile(r"^([a-z][a-z ]{0,30}):[ \t]*(.*)$")
_HDR_KEYS = {"file": 200, "title": 300, "agent": 80, "type": 60, "validator verdict": 60}
_DATE_NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-(.*)$")


def parse_bridge(text: str) -> tuple[dict[str, str] | None, str]:
    """``(header, body)`` of a vault.gate ``content`` param: the bridge's header block (its first line,
    ``key: value`` lines, a rule of dashes) and the proposal text after it; ``(None, text)`` for
    anything else.  ``approve = ...`` and any unknown line are skipped, so header versions 1 and 2
    both parse.  Display only."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines[0].startswith(_BRIDGE_FIRST):
        return None, text
    hdr: dict[str, str] = {}
    for i, ln in enumerate(lines[1:60], 1):
        if _RULE_RE.match(ln):
            rest = lines[i + 1 :]
            if rest and not rest[0].strip():
                rest = rest[1:]
            return hdr, "\n".join(rest)
        m = _HDR_RE.match(ln)
        if m and m.group(1).strip() in _HDR_KEYS and m.group(1).strip() not in hdr:
            key = m.group(1).strip()
            hdr[key] = " ".join(m.group(2).split())[: _HDR_KEYS[key]]
    return None, text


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


def split_name(name: str, known_agent: str = "") -> tuple[str, str]:
    """``(agent, slug)`` of a vault file name ``YYYY-MM-DD-<agent>-<slug>.md``: the known agent
    (the note's own front matter) when it prefixes the name, else the longest roster name, else the
    first token; an empty agent field (``2026-11-12--slug.md``) gives no agent."""
    base = name.rsplit("/", 1)[-1].removesuffix(".md")
    m = _DATE_NAME_RE.match(base)
    rest = m.group(1) if m else base
    if rest.startswith("-"):
        return "", rest.lstrip("-")
    for cand in ([known_agent] if known_agent else []) + list(_ROSTER_BY_LEN):
        if cand and (rest == cand or rest.startswith(cand + "-")):
            return cand, rest[len(cand) :].lstrip("-")
    first, _, slug = rest.partition("-")
    return first, slug


#: validator verdicts the hub colours (the vocabulary of the proposal-validator); anything else is
#: shown grey and dashed, never green
_VERDICT_CLASS = {
    "VALIDATED": "vd-ok",
    "VALIDATED-WITH-CAVEATS": "vd-caveat",
    "CONTRADICTED": "vd-bad",
}


def verdict_badge(verdict: str) -> str:
    """The verdict badge: a fixed class table over the verdict word; an unknown or missing value is
    the dashed grey ``unvalidated`` look (the value, escaped, is the label when there is one)."""
    word = " ".join(verdict.upper().split())
    cls = _VERDICT_CLASS.get(word)
    if cls:
        return f'<span class="bd {cls}" title="proposal-validator verdict">{_e(word.lower().replace("-", " "))}</span>'
    label = word.lower() if word and word != "UNVALIDATED" else "unvalidated"
    return (
        f'<span class="unval" title="no recognised proposal-validator verdict; advisory only, '
        f'the request is decidable as normal">{_e(label[:40])}</span>'
    )


def _facts(r: Mapping[str, Any]) -> dict[str, Any]:
    """What colour coding and the card header use, read from the request the broker carries: the
    bridge's header block (``title``/``agent``/``type``/``file``/``validator verdict``) of a vault
    proposal -- derived from the file name and the proposal's own front matter for requests filed
    before the header carried them -- else the action, actor and a ``risk`` param.  Display only --
    nothing here reaches the decision."""
    raw = r.get("params", {})
    raw = raw if isinstance(raw, Mapping) else {}
    pairs = [(k, raw[k]) for k in _TEXT_PARAMS if isinstance(raw.get(k), str)]
    pairs += [(k, v) for k, v in sorted(raw.items()) if isinstance(v, str) and (k, v) not in pairs]
    hdr: dict[str, str] | None = None
    primary: tuple[str, str] | None = None
    for k, v in pairs:
        h, body = parse_bridge(v)
        if h is not None:
            hdr, primary = h, (k, body)
            break
    if primary is None:
        primary = next(((k, v) for k, v in pairs if "\n" in v), None)
    fm: dict[str, str] = {}
    for text in ([primary[1]] if primary else []) + [v for _, v in pairs]:
        found, _ = mdsafe.split_frontmatter(text[: mdsafe.MAX_CHARS])
        if found:
            fm = found
            break
    risk = next(
        (
            str(v).strip().lower()
            for v in (*(fm.get(k) for k in _RISK_KEYS), *(raw.get(k) for k in _RISK_KEYS))
            if v and str(v).strip().lower() in RISKS
        ),
        "",
    )
    fname = ""
    agent = fm.get("agent", "").strip()
    title = fm.get("title") or next(
        (str(raw[k]) for k in ("title", "name") if isinstance(raw.get(k), str) and raw[k]), ""
    )
    if hdr is not None:
        fname = hdr.get("file", "").rsplit("/", 1)[-1]
        derived_agent, slug = split_name(fname, agent) if fname else ("", "")
        agent = hdr.get("agent") or agent or derived_agent
        title = hdr.get("title") or fm.get("title") or (_humanize(slug) if slug else "")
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
        "body": primary,
    }


def _reason(exc: Exception) -> str:
    return str(getattr(exc, "reason", "") or type(exc).__name__)


def approval_valid(row: Mapping[str, Any]) -> bool:
    """True when a pending row has a still-valid, unconsumed approval: ``approval_state`` when
    the broker reports it (``none | valid | expired | consumed``), else its ``approved`` flag."""
    state = row.get("approval_state")
    if state is not None:
        return state == "valid"
    return bool(row.get("approved"))


_DEFAULT_PORTS = {"http": 80, "https": 443}


def origin_tuple(value: str | None) -> tuple[str, str, int] | None:
    """(scheme, host, port) of an http(s) origin or URL, the port made explicit; None for
    ``null``, other schemes and garbage."""
    try:
        parts = urllib.parse.urlsplit((value or "").strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    return scheme, parts.hostname.rstrip(".").lower(), port or _DEFAULT_PORTS[scheme]


def _host_port(value: str | None) -> tuple[str, int | None] | None:
    name = host_header_name(value)
    if name is None:
        return None
    try:
        return name.lower(), urllib.parse.urlsplit(f"//{value.strip()}").port  # type: ignore[union-attr]
    except ValueError:
        return None


def same_origin(headers: Any, public_origin: str | None = None) -> tuple[bool, str]:
    """True when a state-changing request comes from a page of this hub: its ``Origin`` (or,
    when absent, its ``Referer``) is ``public_origin`` -- scheme, host and port, compared
    exactly -- or, when no public origin is configured, names the ``Host`` it was sent to, host
    and port (a ``Host`` without a port matches the origin scheme's default port; the scheme
    itself cannot be checked behind a TLS-terminating proxy, which is why ``public_origin`` is
    the better setting).  ``Sec-Fetch-Site``, when sent, must be ``same-origin``.  No header at
    all is refused (fail closed); so is another port or scheme on the same hostname, which is
    another origin."""
    site = headers.get("Sec-Fetch-Site")
    if site is not None and site.strip().lower() != "same-origin":
        return False, "cross-site request"
    origin = headers.get("Origin")
    if origin is None:
        origin = headers.get("Referer")
        if origin is None:
            return False, "no Origin or Referer"
    got = origin_tuple(origin)
    if got is None:
        return False, "foreign Origin"
    if public_origin is not None:
        return (True, "") if got == origin_tuple(public_origin) else (False, "foreign Origin")
    host = _host_port(headers.get("Host"))
    if host is None or host[0] != got[1] or (host[1] or _DEFAULT_PORTS[got[0]]) != got[2]:
        return False, "foreign Origin"
    return True, ""


class ApprovalsSite:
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
    ) -> None:
        self.client = client
        self.settings = settings
        self.front_door = front_door
        self.clock = clock
        self.access_log = AccessLog(front_door.access_log, clock=clock)
        #: a caller who is not let in cannot make one fsynced log line per request: past the
        #: limit its refusals are counted and the count rides on its next logged line
        self._refusals = RefusalLimiter(clock=clock)
        #: True when the token key came from the secret store (``approvals.csrf_key``): tokens
        #: then survive a restart and verify on every hub instance given the same key
        self.persistent_key = key is not None or settings.csrf_key is not None
        self._key = key if key is not None else (settings.csrf_key or os.urandom(32))

    @classmethod
    def from_settings(
        cls, settings: ApprovalsSettings, front_door: FrontDoor, **kw: Any
    ) -> ApprovalsSite:
        from homelabnext.broker.client import BrokerClient

        return cls(
            BrokerClient(settings.socket, timeout_s=settings.timeout_s), settings, front_door, **kw
        )

    # ---------------------------------------------------------------- who
    def _viewer(self, client: str | None, headers: Any) -> Decision:
        d = authorize(self.front_door, client, headers)
        if d.allowed:
            return d
        a = self._approver(client, headers)
        return a if a.allowed else d

    def _approver(self, client: str | None, headers: Any) -> Decision:
        return authorize(self.front_door, client, headers, groups=self.settings.approver_groups)

    def subject(self, user: str) -> str | None:
        """The approver subject for the front door's ``user``: the username unchanged when it is
        canonical, else None (never folded: two spellings may be two accounts)."""
        return user if SUBJECT_RE.fullmatch(user) else None

    # ---------------------------------------------------------------- the CSRF token
    def token(self, request_id: str, digest: str, user: str, *, at: float | None = None) -> str:
        issued = int(self.clock() if at is None else at)
        return f"{issued}.{self._mac(issued, request_id, digest, user)}"

    def _mac(self, issued: int, request_id: str, digest: str, user: str) -> str:
        msg = "\n".join((str(issued), request_id, digest, self.settings.issuer, user))
        return hmac.new(self._key, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def token_ok(self, token: str, request_id: str, digest: str, user: str) -> bool:
        if not _TOKEN_RE.match(token):
            return False
        issued_s, mac = token.split(".")
        issued = int(issued_s)
        now = self.clock()
        if issued > now + 60 or now - issued > TOKEN_TTL_S:
            return False
        return hmac.compare_digest(mac, self._mac(issued, request_id, digest, user))

    # ---------------------------------------------------------------- routes
    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], client: str | None, headers: Any
    ) -> Response | None:
        """The ``GET`` response for an approvals route, or None when ``route`` is not one."""
        if route == DECIDE:
            return 405, "text/plain; charset=utf-8", b"POST only\n", {"Allow": "POST"}
        if route != PAGE:
            return None
        d = self._viewer(client, headers)
        if not d.allowed:
            return _text(403, "forbidden: approvals")
        q = urllib.parse.parse_qs(query)
        only = q.get("request", [None])[0]
        only = only if is_id(only) else None
        self.access_log.append(d.user or "", "approvals", request=only)
        can_decide = self._approver(client, headers).allowed
        private = authorize(self.front_door, client, headers).allowed
        return self._page(doc, d, private, can_decide, only, q)

    def _page(
        self,
        doc,
        d: Decision,
        private: bool,
        can_decide: bool,
        only: str | None,
        q: Mapping[str, list[str]] | None = None,
    ) -> Response:
        user = d.user or ""
        try:
            pending = self.client.pending()
            recent = self._recent()
        except Exception as exc:  # the broker is down or refused the relay: say so, show nothing
            main = (
                "<h2>Approvals</h2>"
                f'<p class="fail">The broker did not answer ({_e(_reason(exc))}).</p>'
            )
            return self._shell(doc, private, main, code=502)
        rows = [r for r in pending if only is None or r.get("request_id") == only]
        now = self.clock()
        subject = self.subject(user)
        if subject is None:
            can_decide = False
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
        if only:
            parts.append(
                f'<p>Showing request <code>{_e(only)}</code> &middot; <a href="{PAGE}">all</a></p>'
            )
        parts.append(self._board(rows, user, now, can_decide, only, q or {}))
        parts.append("<h3>Recent decisions</h3>")
        parts.append(self._recent_table(recent))
        refresh = self._view(q or {}, "refresh")
        return self._shell(
            doc,
            private,
            "".join(parts),
            refresh_s=int(refresh) if refresh in map(str, _REFRESH) else None,
        )

    # ---------------------------------------------------------------- the board
    @staticmethod
    def _view(q: Mapping[str, list[str]], key: str) -> str:
        return (q.get(key) or [""])[0]

    def _board(self, rows, user: str, now: float, can_decide: bool, only, q) -> str:
        """The agentmetry board, server-rendered: an amber panel headed "Needs your approval" with
        a count, filter/sort chips (query-string links), then one card per request -- a risk-coloured
        edge, title, summary, badges, and the decision form -- each expandable through
        ``<details>`` (``open=all`` opens every one)."""
        items = []
        for r in rows:
            f = _facts(r)
            age = _age_s(str(r.get("created", "")), now)
            items.append({"row": r, "f": f, "age": age, "armed": approval_valid(r)})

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
            shown.sort(
                key=lambda i: (
                    order.get(i["f"]["risk"], len(RISKS)),
                    -(i["age"] if i["age"] is not None else -1),
                )
            )

        def href(**change: str) -> str:
            want = {**sel, "sort": "" if sort == "queue" else sort,
                    "open": "all" if self._view(q, "open") == "all" else "",
                    "refresh": refresh, **change}  # fmt: skip
            qs = urllib.parse.urlencode({k: v for k, v in want.items() if v})
            return _e(PAGE + ("?" + qs if qs else ""))

        def chip(label: str, key: str, value: str, cls: str = "", count: int | None = None) -> str:
            text = _e(label) + (f" {count}" if count is not None else "")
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
            f"{'on (30s), turn off' if refresh else 'off, turn on'}</a>",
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
        count = f"{len(shown)} of {len(items)}" if len(shown) != len(items) else str(len(items))
        oldest = max(
            (i for i in items if i["age"] is not None), key=lambda i: i["age"], default=None
        )
        waiting = (
            f'<span class="muted">oldest waiting: {_e(_age(str(oldest["row"].get("created")), now))}</span>'
            if oldest
            else ""
        )
        head = (
            f'<div class="aps-h"><b>Needs your approval</b><span class="cnt">{count}</span>'
            f'<span class="sp"></span>{waiting}</div>'
        )
        if not items:
            body = '<p class="muted" style="padding:0 1rem">nothing awaits an approver</p>'
        elif not shown:
            body = '<p class="muted" style="padding:0 1rem">no request matches these filters</p>'
        else:
            body = "".join(
                self._request_block(i["row"], user, now, can_decide, i["f"], i["age"], expand)
                for i in shown
            )
        return (
            f'<div class="aps">{head}<div style="padding:.5rem 1rem 0">{toolbar}</div>{body}</div>'
        )

    def _request_block(
        self,
        r: Mapping[str, Any],
        user: str,
        now: float,
        can_decide: bool,
        f: Mapping[str, Any] | None = None,
        age: int | None = None,
        expand: bool = False,
    ) -> str:
        f = f if f is not None else _facts(r)
        rid, digest = str(r.get("request_id", "")), str(r.get("digest", ""))
        raw = r.get("params", {})
        raw = raw if isinstance(raw, Mapping) else {}
        # the proposal text (the bridge's header block already stripped) is the card's main content,
        # rendered by ``mdsafe``: it escapes every character and emits only its own small tag set,
        # and the exact raw text stays one click away.  A request with no text body (a plain
        # action) shows its params as JSON instead, so a person still sees what they approve.
        # Display only: the digest the form carries is the broker's, over the params as filed.
        primary = f.get("body")
        if primary:
            content = f'<div class="body">{mdsafe.with_raw(primary[1])}</div>'
            extra = {
                k: v for k, v in raw.items() if k != primary[0] and isinstance(v, str) and "\n" in v
            }
            content += "".join(
                f'<p class="muted">{_e(k)}</p><div class="body">{mdsafe.with_raw(v)}</div>'
                for k, v in sorted(extra.items())
            )
        else:
            rawjson = json.dumps(raw, indent=2, sort_keys=True, ensure_ascii=False)
            content = f'<pre class="body">{_e(rawjson)}</pre>'
        facts = "".join(
            f"<dt>{_e(k)}</dt><dd>{v}</dd>"
            for k, v in (
                ("action", f"<code>{_e(r.get('action'))}</code>"),
                ("actor", f"<code>{_e(r.get('actor'))}</code>"),
                ("target", _e(r.get("target") or "")),
                ("file", f"<code>{_e(f['file'])}</code>" if f.get("file") else ""),
                ("created", _e(r.get("created"))),
                ("age", _e(_age(str(r.get("created", "")), now))),
                ("digest", f"<code>{_e(digest)}</code>"),
            )
            if v
        )
        valid = approval_valid(r)
        risk = f["risk"]
        sev = f'<span class="bd sev-{risk}">{risk}</span>' if risk else ""
        agecls = (
            "" if age is None else " age-3" if age >= 259200 else " age-1" if age >= 86400 else ""
        )
        meta = (
            (
                f'<span class="bd agent" title="originating agent">{_e(f["agent"])}</span>'
                if f["agent"]
                else ""
            )
            + f'<span class="bd {_kind_class(f["kind"])}" title="request type">{_e(f["kind"])}</span>'
            + verdict_badge(f.get("verdict", ""))
            + sev
            + f'<span class="{agecls.strip()}" title="{_e(r.get("created") or "")}">'
            f"{_e(_age(str(r.get('created', '')), now)) or '?'} old</span>"
            + (f"<span>{_e(f['date'])}</span>" if f["date"] else "")
            + f'<code class="rid" title="request id">{_e(rid)}</code>'
            + ('<span class="bd armed">approved, not yet run</span>' if valid else "")
        )
        summ = f'<div class="sm">{_e(f["summary"])}</div>' if f["summary"] else ""
        opened = " open" if expand else ""
        out = [
            f'<div class="pane" id="{_e(rid)}"><div class="ap r-{risk or "none"}">'
            f'<details{opened}><summary><span class="t">{_e(f["title"])}</span>{summ}'
            f'<div class="meta">{meta}</div></summary>'
            f"{content}<dl>{facts}</dl></details>",
        ]
        if can_decide and not valid:
            hidden = "".join(
                f'<input type="hidden" name="{k}" value="{_e(v)}">'
                for k, v in (
                    ("request_id", rid),
                    ("digest", digest),
                    ("token", self.token(rid, digest, user)),
                )
            )
            out.append(
                f'<form class="act" method="post" action="{DECIDE}">{hidden}'
                f'<input type="text" name="note" maxlength="{MAX_NOTE}" '
                'placeholder="reason / note (optional)" aria-label="reason or note">'
                '<div class="btns">'
                '<button type="submit" class="btn deny" name="decision" value="deny">Deny</button>'
                '<button type="submit" class="btn approve" name="decision" value="approve">'
                "Approve</button></div></form>"
            )
        out.append("</div></div>")
        return "".join(out)

    def _recent(self) -> list[Mapping[str, Any]]:
        # two bounded reads (``tail``): the hub never pulls more than RECENT rows of each; the
        # broker answers both from its decisions index, not by walking its whole audit trail
        rows = [
            *self.client.audit(operation="approve", outcome="ok", tail=RECENT),
            *self.client.audit(operation="deny", outcome="ok", tail=RECENT),
        ]
        return sorted(rows, key=lambda r: str(r.get("at", "")), reverse=True)[:RECENT]

    @staticmethod
    def _recent_table(rows) -> str:
        if not rows:
            return '<p class="muted">no decisions yet</p>'

        def cell(r, k: str) -> str:
            cls = (
                {"approve": ' class="dec-approve"', "deny": ' class="dec-deny"'}.get(
                    str(r.get(k)), ""
                )
                if k == "operation"
                else ""
            )
            return f"<td{cls}>{_e(r.get(k) or '')}</td>"

        body = "".join(
            "<tr>"
            + "".join(cell(r, k) for k in ("at", "operation", "caller", "action", "request_id"))
            + "</tr>"
            for r in rows
        )
        head = "".join(f"<th>{h}</th>" for h in ("When", "Decision", "By", "Action", "Request"))
        return (
            f'<div class="tblwrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody>'
            "</table></div>"
        )

    def _shell(
        self, doc, private: bool, main: str, *, code: int = 200, refresh_s: int | None = None
    ) -> Response:
        """``private``: the request may see the private menu group (the viewer group)."""
        html = shell_html(
            doc,
            "Approvals",
            main,
            nav=nav_html(doc, live=True, private=private),
            refresh_s=refresh_s,
        )
        return code, HTML, html.encode("utf-8"), dict(_PAGE_HEADERS)

    # ---------------------------------------------------------------- the decision
    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> Response:
        """A decision refused before the form is read (the server's host guard), logged."""
        user = self._approver(client, headers).user or ""
        log_it, dropped = self._refusals.take(client or "-")
        if log_it:
            self.access_log.append(
                user, "decide", outcome="refused", reason=reason, suppressed=str(dropped or "")
            )
        return _text(code, f"forbidden: {reason}")

    def decide(
        self,
        doc: Mapping[str, Any],
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
    ) -> Response:
        """``POST /approvals/decide`` (see the module doc).  ``read_body(n)`` reads ``n`` bytes."""
        d = self._approver(client, headers)
        user = d.user or ""
        log = {"request": None, "decision": None}

        def refuse(code: int, view: str, reason: str) -> Response:
            log_it, dropped = (True, 0) if d.allowed else self._refusals.take(client or "-")
            if log_it:
                self.access_log.append(
                    user,
                    view,
                    outcome="refused",
                    reason=reason,
                    suppressed=str(dropped or ""),
                    **log,
                )
            return _text(code, f"refused: {reason}")

        if not d.allowed:
            return refuse(403, "decide", "not an approver through the front door")
        subject = self.subject(user)
        if subject is None:
            return refuse(403, "decide", "username is not a canonical approver subject")
        ok, why = same_origin(headers, self.settings.public_origin)
        if not ok:
            return refuse(403, "decide", why)
        ctype = (headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            return refuse(415, "decide", "not a form")
        length = content_length(headers.get("Content-Length"))
        if length is None:  # absent, or not ASCII digits: refused (and logged), never parsed
            return refuse(411, "decide", "no Content-Length")
        if length > MAX_FORM_BYTES:
            return refuse(413, "decide", "form too large")
        try:
            raw = read_body(length).decode("utf-8")
            form = urllib.parse.parse_qs(raw, keep_blank_values=True, strict_parsing=bool(raw))
        except (UnicodeDecodeError, ValueError):
            return refuse(400, "decide", "malformed form")
        if any(len(v) != 1 for v in form.values()) or not set(form) <= FORM_FIELDS:
            return refuse(400, "decide", "unexpected or repeated form fields")
        f = {k: v[0] for k, v in form.items()}
        if not set(f) >= _REQUIRED:
            return refuse(400, "decide", "missing form fields")
        rid, digest, op, note = f["request_id"], f["digest"], f["decision"], f.get("note") or None
        if not is_id(rid):
            return refuse(400, "decide", "malformed request_id")
        log["request"] = rid
        if op not in _DECISIONS:
            return refuse(400, "decide", "decision is approve or deny")
        log["decision"] = op
        if not _DIGEST_RE.match(digest):
            return refuse(400, op, "malformed digest")
        if note is not None and len(note) > MAX_NOTE:
            return refuse(400, op, "note too long")
        if not self.token_ok(f["token"], rid, digest, user):
            return refuse(403, op, "bad or expired form token")

        private = authorize(self.front_door, client, headers).allowed
        try:
            pending = {r.get("request_id"): r for r in self.client.pending()}
            row = pending.get(rid)
            if row is None or (approval_valid(row) and op == "approve"):
                # "already" only while the decision still stands: a denial removes the request,
                # a valid approval keeps it pending; an approval that ran (the request is gone)
                # or expired (the request is pending without one) is not "already approved"
                standing = op == "deny" if row is None else True
                if standing and self._already(rid, op, subject):
                    self.access_log.append(user, op, outcome="unchanged", reason="already", **log)
                    return self._result(
                        doc, private, f"Request {rid} was already {_DECISIONS[op]}."
                    )
                return refuse(409, op, "not awaiting approval")
            if row.get("digest") != digest:
                return refuse(409, op, "digest mismatch: the request is not what was shown")
            fn = self.client.approve if op == "approve" else self.client.deny
            fn(rid, self.settings.issuer, subject, note=note)
        except Exception as exc:
            reason = _reason(exc)
            code = 502 if reason == "transport-error" else 403
            return refuse(code, op, f"broker: {reason}")
        self.access_log.append(user, op, outcome="ok", **log)
        return self._result(doc, private, f"Request {rid} {_DECISIONS[op]}.")

    def _already(self, rid: str, op: str, subject: str) -> bool:
        who = f"{self.settings.issuer}:{subject}"
        rows = self.client.audit(request_id=rid, operation=op, outcome="ok", tail=50)
        return any(r.get("caller") == who for r in rows)

    def _result(self, doc, private: bool, message: str) -> Response:
        main = (
            f'<h2>Approvals</h2><p>{_e(message)}</p><p><a href="{PAGE}">Back to approvals</a></p>'
        )
        return self._shell(doc, private, main)
