# SPDX-License-Identifier: Apache-2.0
"""Reference evaluator for the broker contracts in ``schemas/broker/``.

This is the decision logic the schemas imply, kept small so the table-driven fixtures
(``tests/broker/fixtures/decision_table.yml``) have something to run against and so a real
broker can be tested against the same table.  Default deny: every path that is not an explicit
allow is a ``deny`` or ``needs-approval``.

Order of checks (first failure wins):

1. the action is in ``manifest.actions``            else ``default-deny``
2. the actor has a grant naming the action          else ``not-granted``
3. the action's tier is at or below the grant tier  else ``tier-exceeds-grant``
4. a handler is declared for the action             else ``handler-missing``
5. approval, when required (always for execute / privileged):

   - none -> ``needs-approval``;
   - wrong request id or digest -> ``approval-digest-mismatch``;
   - decision is not ``approved`` -> ``approval-denied``;
   - approver is the actor (compared normalized, see :func:`normalize_identity`)
     -> ``approval-self-approved``;
   - approver not in ``manifest.approvers`` (issuer and subject, compared **exactly**)
     -> ``approval-approver-not-allowed``;
   - approver is an agent (compared normalized) and ``allow_agent_approvers`` is not true
     -> ``approval-agent-approver``;
   - an approver of kind ``policy`` (manifest 1.16, ADR-0069) on an action it does not name, or
     not in :data:`POLICY_APPROVABLE` -> ``approval-policy-action``; an approval with no complete
     ``policy`` block, or one carrying it that is not a policy's -> ``approval-policy-fields``;
     another policy digest than the manifest's -> ``approval-policy-digest``; with changes ->
     ``approval-policy-modified``; a request whose header is not what the entry's ``only``
     names, or does not carry the approved text's sha256 -> ``approval-policy-scope``;
   - ``approved_at`` before the request was created, or after ``now`` -> ``approval-time-invalid``;
   - ``now`` past ``expires_at`` or past ``approved_at + approval_ttl_s`` -> ``approval-expired``;
   - the approval id was already consumed -> ``approval-replayed``;
   - otherwise ``approved``, and the approval id is consumed.

Time: ``now`` defaults to the current UTC clock; it is never optional in effect.  A manifest
without ``approval_ttl_s`` gets :data:`DEFAULT_APPROVAL_TTL_S` (15 minutes); the stricter of the
TTL and the approval's own ``expires_at`` wins.

Approvers: a manifest without ``approvers`` accepts no approval at all (fail closed).  An
approver counts as an agent when its allowlist entry says ``kind: agent`` or when its normalized
subject is the name of any profile the manifest grants actions to.

A policy (kind ``policy``, issuer ``policy``) is never a person: it reports what a written policy
file decided, may approve :data:`POLICY_APPROVABLE` unchanged, and nothing else.

Normalization folds only where folding is the cautious direction: it widens what counts as the
actor (self-approval) or as an agent, so a spelling variant cannot slip past either refusal.  The
allowlist itself is matched **exactly** on (issuer, subject): ``operator_one``, ``operator.one``
and ``Operator-One`` are distinct accounts at an IdP, and folding them would let any of them
approve for an allowlist entry naming ``operator-one``.  An allowlist entry is therefore the
approver's canonical subject exactly as the approval relay sends it (the hub sends the front
door's username unchanged and refuses one that is not already canonical: ``docs/broker.md``).

Single use: an approval allows exactly one request.  :class:`ApprovalStore` is the interface a
broker implements over durable storage; :class:`MemoryApprovalStore` is the in-process default.
Pass one store per broker (``store=``); without one, a module-level in-memory store is used,
which only protects a single process.

In ``shadow`` mode the verdict is computed identically but ``enforced`` is false, and the
approval is not consumed (nothing runs).

Ownership: a request belongs to its ``actor``.  :func:`decide_access` is the verdict on a caller
reading or cancelling an existing request: only the owner (compared normalized) is allowed;
anyone else is ``deny`` / ``not-request-owner``.  The decision names the ``operation`` and the
``caller``, so the document itself is the audit record of the attempt.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import unicodedata
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any, Protocol

from homelabnext.agent.digest import digest_of
from homelabnext.grants import TIER_RANK, grant_for, tier_exceeds

#: what a caller may do to a request that already exists (``execute`` is :func:`decide`)
ACCESS_OPERATIONS = ("read", "cancel")
DEFAULT_APPROVAL_TTL_S = 900
#: the approver kind, and the one issuer, of a written policy (manifest 1.16, ADR-0069)
POLICY_KIND = POLICY_ISSUER = "policy"
#: every action a policy may approve, whatever a manifest says
POLICY_APPROVABLE = frozenset({"vault.gate"})
#: an approval's ``policy`` object: all of them
POLICY_FIELDS = frozenset({"digest", "rule", "text_sha256", "verdict_sha256"})
#: the line that ends a request text's header: dashes only, at least this many
_HEADER_END_RE = re.compile(r"-{20,}")
#: what an approval binds; ``tlp`` (request 1.1) only when the request carries one, so a request
#: without it keeps its digest
_DIGEST_FIELDS = ("action", "actor", "target", "params", "tlp", "related")
_SEP_RE = re.compile(r"[._\s]+")


class ApprovalStore(Protocol):
    """Records which approval ids have been used.  ``consume`` must be atomic."""

    def consume(self, approval_id: str) -> bool:
        """Mark ``approval_id`` used; True the first time, False on every later call."""
        ...

    def consumed(self, approval_id: str) -> bool:
        """True when ``approval_id`` has already been used (read only)."""
        ...


class MemoryApprovalStore:
    """Thread-safe in-memory :class:`ApprovalStore` (one process, lost on restart)."""

    def __init__(self) -> None:
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def consume(self, approval_id: str) -> bool:
        with self._lock:
            if approval_id in self._used:
                return False
            self._used.add(approval_id)
            return True

    def consumed(self, approval_id: str) -> bool:
        with self._lock:
            return approval_id in self._used


_DEFAULT_STORE = MemoryApprovalStore()


@cache
def approval_note_max() -> int:
    """The longest ``note`` an approval may carry: ``schemas/broker/approval``'s ``maxLength``,
    the one source the service, the socket relay and the hub's form all read."""
    from homelabnext import paths

    schema = json.loads(paths.schema_file("broker", "approval.schema.json").read_text("utf-8"))
    return int(schema["properties"]["note"]["maxLength"])


@cache
def modified_text_max() -> int:
    """The longest ``modified_text`` an approval may carry, in UTF-8 **bytes** (so also in
    characters): ``schemas/broker/approval``'s ``modified_text.maxLength``, the one source the
    service, the socket relay and the hub's form all read."""
    from homelabnext import paths

    schema = json.loads(paths.schema_file("broker", "approval.schema.json").read_text("utf-8"))
    return int(schema["properties"]["modified_text"]["maxLength"])


def modified_text_problem(text: Any) -> str | None:
    """Why ``text`` cannot be an approver's ``modified_text``, else None: it is non-empty text,
    valid UTF-8 (no lone surrogate), at most :func:`modified_text_max` bytes, and holds no control
    character but newline and tab (a carriage return is refused: a client sends ``\\n``).  The text
    is never echoed back."""
    if not isinstance(text, str) or not text.strip():
        return "modified_text is non-empty text"
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        return "modified_text is not valid UTF-8"
    if len(raw) > modified_text_max():
        return f"modified_text is at most {modified_text_max()} bytes"
    if any(unicodedata.category(c) == "Cc" and c not in "\n\t" for c in text):
        return "modified_text holds a control character"
    return None


def modified_text_digest(text: str) -> str:
    """``sha256:<hex>`` of the UTF-8 bytes of ``text``: what an approval-with-changes binds to,
    beside the request's own digest."""
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def request_digest(request: Mapping[str, Any]) -> str:
    """sha256 of the canonical JSON of the fields an approval binds to."""
    return digest_of({k: request[k] for k in _DIGEST_FIELDS if k in request})


def normalize_identity(value: str) -> str:
    """Case-folded, with ``.``, ``_`` and whitespace runs folded to ``-``.

    ``ops_bot``, ``Ops.Bot`` and ``ops-bot`` fold to one value.  The broker uses it only where a
    match *refuses* (the actor approving its own request, an agent approving, the owner of a
    request), never to grant: the approver allowlist is matched exactly (see the module doc).
    """
    return _SEP_RE.sub("-", value.strip().casefold()).strip("-")


def qualified_identity(issuer: str, subject: str) -> tuple[str, str]:
    """(issuer, subject), each normalized: for comparisons that refuse a match (the review model
    in :mod:`homelabnext.reviews`: an author never reviews their own record).  Not for an
    allowlist, which is matched exactly."""
    return normalize_identity(issuer), normalize_identity(subject)


def _profile_name(profile_id: str) -> str:
    return normalize_identity(profile_id.split(":", 1)[-1])


def _ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _now_str() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def decide(
    manifest: Mapping[str, Any],
    request: Mapping[str, Any],
    approval: Mapping[str, Any] | None = None,
    *,
    now: str | None = None,
    store: ApprovalStore | None = None,
    approval_required: bool | None = None,
) -> dict[str, Any]:
    """Decision document (``schemas/broker/decision``) for ``request`` under ``manifest``.

    ``now`` defaults to the UTC clock.  ``store`` records consumed approvals (see module doc).
    ``approval_required`` replaces check 5's "when required": the risk gate's
    (:mod:`homelabnext.broker.gate`, ADR-0054), True to hold an action the manifest lets run,
    False to run one it declares ``relaxable``.  None: the manifest's rule.  It changes no other
    check, so it never lifts a ``deny``.
    """
    now = now or _now_str()
    actual = request_digest(request)
    mode = manifest.get("mode", "enforce")
    verdict, reason, approval_id = _evaluate(
        manifest, request, approval, actual, now, approval_required
    )
    if reason == "approved":
        st = _DEFAULT_STORE if store is None else store
        fresh = st.consume(approval_id) if mode == "enforce" else not st.consumed(approval_id)
        if not fresh:
            verdict, reason = "deny", "approval-replayed"
    out = {
        "request_id": request["request_id"],
        "request_digest": actual,
        "verdict": verdict,
        "reason": reason,
        "mode": mode,
        "enforced": mode == "enforce",
        "decided_at": now,
    }
    if approval_id:
        out["approval_id"] = approval_id
    return out


def decide_access(
    manifest: Mapping[str, Any],
    request: Mapping[str, Any],
    caller: str,
    operation: str,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Decision document for ``caller`` performing ``operation`` (read / cancel) on ``request``.

    A request is bound to its ``actor``: only that identity, compared with
    :func:`normalize_identity`, may read or cancel it.  Every other caller - another profile, an
    empty or non-string caller - is ``deny`` / ``not-request-owner``.  Being granted the same
    action, or being an approver, does not make a caller the owner.  The verdict follows the
    manifest's ``mode`` like :func:`decide`; it never consumes anything.
    """
    if operation not in ACCESS_OPERATIONS:
        raise ValueError(f"operation must be one of {ACCESS_OPERATIONS}, got {operation!r}")
    now = now or _now_str()
    mode = manifest.get("mode", "enforce")
    owner = normalize_identity(str(request["actor"]))
    is_owner = isinstance(caller, str) and bool(owner) and normalize_identity(caller) == owner
    verdict, reason = ("allow", "allowed") if is_owner else ("deny", "not-request-owner")
    return {
        "request_id": request["request_id"],
        "request_digest": request_digest(request),
        "verdict": verdict,
        "reason": reason,
        "mode": mode,
        "enforced": mode == "enforce",
        "decided_at": now,
        "operation": operation,
        "caller": caller if isinstance(caller, str) else repr(caller),
    }


def _evaluate(manifest, request, approval, actual, now, approval_required=None):
    if manifest.get("default", "deny") != "deny":
        return "deny", "default-deny", None  # a manifest that is not default-deny is refused
    entry = next((a for a in manifest.get("actions", []) if a["action"] == request["action"]), None)
    if entry is None:
        return "deny", "default-deny", None
    grant = grant_for(manifest, request["actor"], request["action"])
    if grant is None:
        return "deny", "not-granted", None
    if tier_exceeds(entry["tier"], grant["max_tier"]):
        return "deny", "tier-exceeds-grant", None
    if not entry.get("handler"):
        return "deny", "handler-missing", None
    needs = entry["requires_approval"] or entry["tier"] in ("execute", "privileged")
    if approval_required is not None:
        needs = approval_required
    if not needs:
        return "allow", "allowed", None
    if approval is None:
        return "needs-approval", "approval-required", None
    aid = approval.get("approval_id")
    if approval["request_digest"] != actual or approval["request_id"] != request["request_id"]:
        return "deny", "approval-digest-mismatch", aid
    if "modified_text" in approval and (
        not isinstance(approval["modified_text"], str)
        or approval.get("modified_digest") != modified_text_digest(approval["modified_text"])
    ):  # an approval with changes binds the text too: edited on disk, it is void
        return "deny", "approval-digest-mismatch", aid
    if approval["decision"] != "approved":
        return "deny", "approval-denied", aid
    refused = approver_refusal(manifest, request, approval["approver"]) or policy_refusal(
        manifest, request, approval
    )
    if refused:
        return "deny", refused, aid
    t_now, t_appr = _ts(now), _ts(approval["approved_at"])
    if t_appr > t_now or ("created" in request and t_appr < _ts(request["created"])):
        return "deny", "approval-time-invalid", aid
    ttl = manifest.get("approval_ttl_s") or DEFAULT_APPROVAL_TTL_S
    expiry = t_appr + timedelta(seconds=ttl)
    if approval.get("expires_at"):
        expiry = min(expiry, _ts(approval["expires_at"]))
    if t_now > expiry:
        return "deny", "approval-expired", aid
    return "allow", "approved", aid


def approver_refusal(
    manifest: Mapping[str, Any], request: Mapping[str, Any], who: Mapping[str, Any]
) -> str | None:
    """The reason ``who`` may not decide ``request`` (approve **or** deny it), else None.

    The approver rules only, in :func:`decide`'s order: the actor itself (compared normalized)
    -> ``approval-self-approved``; not on the allowlist (matched exactly) ->
    ``approval-approver-not-allowed``; an agent while ``allow_agent_approvers`` is not true ->
    ``approval-agent-approver``.  A denial is judged by these alone: whether the request could
    still run (its grant, tier or handler) has no bearing on who may refuse it.

    Anything under the issuer or kind ``policy`` is judged more narrowly: an entry that reads as
    an agent is refused whatever ``allow_agent_approvers`` says; the issuer and the kind go
    together; and the request's action is in the entry's ``actions`` and in
    :data:`POLICY_APPROVABLE` (else ``approval-policy-action``).  That a policy never denies is
    the service's rule: this says who may decide at all.
    """
    # folded: refusing a spelling variant of the actor is the cautious direction
    if normalize_identity(str(who.get("subject", ""))) == _profile_name(request["actor"]):
        return "approval-self-approved"
    kind = approver_kind(manifest, who)
    if kind is None:
        return "approval-approver-not-allowed"
    if is_policy(manifest, who):
        if kind == "agent":
            return "approval-agent-approver"
        entry = approver_entry(manifest, who) or {}
        if who.get("issuer") != POLICY_ISSUER or entry.get("kind") != POLICY_KIND:
            return "approval-approver-not-allowed"
        action = request.get("action")
        if action not in POLICY_APPROVABLE or action not in (entry.get("actions") or ()):
            return "approval-policy-action"
        return None
    if kind == "agent" and manifest.get("allow_agent_approvers") is not True:
        return "approval-agent-approver"
    return None


def policy_block_complete(block: Any) -> bool:
    """True when ``block`` is an approval's ``policy`` object with every field, as text."""
    return (
        isinstance(block, Mapping)
        and set(block) == POLICY_FIELDS
        and all(isinstance(v, str) and v for v in block.values())
    )


def request_header(text: Any) -> list[tuple[str, str]] | None:
    """The ``key: value`` lines above the first line of 20 or more dashes, in order, each key
    case-folded and both trimmed; None when ``text`` is not text, has no such line, or a header
    line holds a line break of another kind.  Only a newline starts a line, so nothing inside one
    value can end the header early."""
    if not isinstance(text, str):
        return None
    pairs: list[tuple[str, str]] = []
    for line in text.split("\n"):
        line = line.rstrip()
        if _HEADER_END_RE.fullmatch(line):
            return pairs
        if len(line.splitlines()) > 1:
            return None
        key, colon, value = line.partition(":")
        if colon:
            pairs.append((key.strip().casefold(), value.strip()))
    return None


def policy_in_scope(entry: Mapping[str, Any], request: Mapping[str, Any], text_sha256: str) -> bool:
    """True when ``request`` is one the policy entry's ``only`` names: the header of the text in
    ``only.param`` holds each key of ``only.header`` exactly once with exactly that value, and
    ``sha256`` exactly once, the bare hex of ``text_sha256``.  An entry without a whole ``only``
    names nothing."""
    only, params = entry.get("only"), request.get("params")
    if not (isinstance(only, Mapping) and isinstance(params, Mapping)):
        return False
    wanted, param = only.get("header"), only.get("param")
    if not (isinstance(wanted, Mapping) and wanted and isinstance(param, str)):
        return False
    header = request_header(params.get(param))
    if header is None:
        return False

    def once(key: str, value: Any) -> bool:
        return [v for k, v in header if k == key] == [value]

    return once("sha256", text_sha256.removeprefix("sha256:")) and all(
        once(k, v) for k, v in wanted.items()
    )


def policy_refusal(
    manifest: Mapping[str, Any], request: Mapping[str, Any], approval: Mapping[str, Any]
) -> str | None:
    """What an approval's document adds to :func:`approver_refusal`: a policy's approval names
    the policy (``policy``) whose digest the manifest holds *now*, changes nothing, and is of a
    request the entry's ``only`` names (:func:`policy_in_scope`); nobody else's carries that
    object."""
    who = approval["approver"]
    if not is_policy(manifest, who):
        return "approval-policy-fields" if "policy" in approval else None
    block = approval.get("policy")
    if not policy_block_complete(block):
        return "approval-policy-fields"
    entry = approver_entry(manifest, who) or {}
    if block["digest"] != entry.get("policy_digest"):
        return "approval-policy-digest"
    if any(k in approval for k in ("modified_text", "modified_digest", "modified_param")):
        return "approval-policy-modified"
    if not policy_in_scope(entry, request, block["text_sha256"]):
        return "approval-policy-scope"
    return None


def approver_entry(manifest: Mapping[str, Any], who: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The ``approvers`` entry that names ``who``, matched exactly (one account, never its
    spelling variants), else None."""
    exact = (who.get("issuer"), who.get("subject"))
    return next(
        (a for a in manifest.get("approvers", []) if (a["issuer"], a["subject"]) == exact),
        None,
    )


def is_policy(manifest: Mapping[str, Any], who: Mapping[str, Any]) -> bool:
    """True when ``who`` is under the issuer ``policy`` or listed with kind ``policy``: never a
    person, listed or not."""
    entry = approver_entry(manifest, who)
    return who.get("issuer") == POLICY_ISSUER or (
        entry is not None and entry.get("kind") == POLICY_KIND
    )


def approver_kind(manifest: Mapping[str, Any], who: Mapping[str, Any]) -> str | None:
    """``"human"``, ``"agent"`` or ``"policy"`` for an approver the manifest allowlists, else
    None.  An entry of kind ``agent``, or one whose subject names a granted profile (compared
    normalized), is an agent; of the others, one of kind ``policy`` or issuer ``policy`` is a
    policy.  A person is ``"human"`` and nothing else."""
    allowed = approver_entry(manifest, who)
    if allowed is None:
        return None
    agents = {_profile_name(g["profile"]) for g in manifest.get("grants", [])}
    folded = normalize_identity(str(who.get("subject", "")))
    if allowed.get("kind", "human") == "agent" or folded in agents:
        return "agent"
    return "policy" if is_policy(manifest, who) else "human"


def policy_approver_problems(manifest: Mapping[str, Any]) -> list[str]:
    """What the schema cannot say of a policy approver (ADR-0069): its subject names no granted
    profile (it would be an agent), it is listed once, and it names only what a policy may
    approve."""
    out, seen = [], set()
    agents = {
        normalize_identity(g["profile"].split(":", 1)[-1]) for g in manifest.get("grants", [])
    }
    for a in manifest.get("approvers", []):
        who = f"{a['issuer']}:{a['subject']}"
        if who in seen and is_policy(manifest, a):
            out.append(f"approvers: policy approver {who} is listed twice")
        seen.add(who)
        if a.get("kind") != POLICY_KIND and a["issuer"] != POLICY_ISSUER:
            if "actions" in a or "policy_digest" in a or "only" in a:
                out.append(
                    f"approvers: {who}: actions, policy_digest and only are a policy's alone"
                )
            continue
        if a.get("kind") != POLICY_KIND or a["issuer"] != POLICY_ISSUER:
            out.append(f"approvers: {who}: issuer policy and kind policy go together")
        if normalize_identity(a["subject"]) in agents:
            out.append(f"approvers: {who}: a policy's name is no granted profile's")
        actions = a.get("actions") or []
        if not actions or not set(actions) <= POLICY_APPROVABLE:
            out.append(f"approvers: {who}: a policy approves {sorted(POLICY_APPROVABLE)} only")
        if not a.get("policy_digest"):
            out.append(f"approvers: {who}: a policy approver names its policy_digest")
        only = a.get("only")
        if not only:
            out.append(f"approvers: {who}: a policy approver names what it is for (only)")
        elif any(v != v.strip() or len(v.splitlines()) != 1 for v in only["header"].values()):
            out.append(f"approvers: {who}: an only.header value is one line, no space around it")
    return out


def check_manifest_handlers(
    manifest: Mapping[str, Any], handlers: list[Mapping[str, Any]]
) -> list[str]:
    """Consistency between a manifest and the ``handler.json`` documents it points at.

    Every manifest action needs exactly one handler document with the same path, tier and
    ``requires_approval``: :func:`decide` reads the manifest's flag, so a handler that asks for
    a person's approval the manifest does not would be silently ignored, and a manifest that
    asks for one its handler does not names a handler document that misdescribes it.  Handlers nobody
    allowlists are reported too: a handler that exists but is not in the manifest is dead code
    or a mistake, and default deny keeps it unreachable either way.
    """
    problems: list[str] = []
    by_action: dict[str, list[Mapping[str, Any]]] = {}
    for h in handlers:
        by_action.setdefault(h["action"], []).append(h)
    for a in manifest.get("actions", []):
        found = by_action.get(a["action"], [])
        if len(found) != 1:
            problems.append(
                f"{a['action']}: expected exactly one handler document, got {len(found)}"
            )
            continue
        h = found[0]
        if h["handler"] != a["handler"]:
            problems.append(
                f"{a['action']}: handler path {h['handler']!r} != manifest {a['handler']!r}"
            )
        if h["tier"] != a["tier"]:
            problems.append(
                f"{a['action']}: handler tier {h['tier']!r} != manifest tier {a['tier']!r}"
            )
        if bool(a["requires_approval"]) != bool(h["requires_approval"]):
            problems.append(
                f"{a['action']}: handler requires_approval {h['requires_approval']} != "
                f"manifest requires_approval {a['requires_approval']}"
            )
    listed = {a["action"] for a in manifest.get("actions", [])}
    for action in sorted(set(by_action) - listed):
        problems.append(f"{action}: handler present but not in the manifest")
    return problems


def decision_table_problems(
    served: Mapping[str, Any], table: Mapping[str, Any], *, table_name: str = "the table"
) -> list[str]:
    """How ``served`` (the manifest a broker enforces) is *less strict* than ``table``.

    A decision table is a manifest the repository checks other documents against (the workflow
    packs' ``workflows/broker.manifest.json``) whose handlers are the site's, so it cannot be
    served itself.  The served manifest may omit any of its actions (default deny) and add its
    own, but for each action both declare it keeps the table's tier and approval, and it grants
    a profile the table names no action the table does not grant it, nor at a higher tier.  It
    may not admit agent approvers the table does not, nor a policy approver the table does not
    (the same issuer, subject, policy digest and ``only``, for no action beyond the table's).
    Its ``risk`` for such an action may not
    score an attribute lower than the table's, nor add ``relaxable`` or a ``class`` the table does
    not give (ADR-0054).  Empty: the served manifest enforces the table.
    """
    from .risk import declaration_widenings

    problems: list[str] = []
    mine = {a["action"]: a for a in table.get("actions", [])}
    for a in served.get("actions", []):
        t = mine.get(a["action"])
        if t is None:
            continue
        if a["tier"] != t["tier"]:
            problems.append(f"{a['action']}: tier {a['tier']} != {table_name}'s {t['tier']}")
        if t["requires_approval"] and not a["requires_approval"]:
            problems.append(f"{a['action']}: {table_name} requires approval; this does not")
        problems += [
            f"{a['action']}: risk is less strict than {table_name}'s: {why}"
            for why in declaration_widenings(a.get("risk"), t.get("risk"))
        ]
    grants: dict[str, tuple[set[str], int]] = {}
    for g in table.get("grants", []):
        acts, rank = grants.get(g["profile"], (set(), -1))
        grants[g["profile"]] = (acts | set(g["actions"]), max(rank, TIER_RANK[g["max_tier"]]))
    for g in served.get("grants", []):
        if g["profile"] not in grants:
            continue
        acts, rank = grants[g["profile"]]
        for extra in sorted(set(g["actions"]) - acts):
            problems.append(f"{g['profile']}: granted {extra}, which {table_name} does not")
        if TIER_RANK[g["max_tier"]] > rank:
            problems.append(f"{g['profile']}: max_tier {g['max_tier']} above {table_name}'s")
    if (
        served.get("allow_agent_approvers") is True
        and table.get("allow_agent_approvers") is not True
    ):
        problems.append(f"allow_agent_approvers: {table_name} does not admit agent approvers")
    for a in served.get("approvers", []):
        if not is_policy(served, a):
            continue
        t = approver_entry(table, a)
        if (
            t is None
            or t.get("kind") != POLICY_KIND
            or t.get("policy_digest") != a.get("policy_digest")
            or t.get("only") != a.get("only")
            or not set(a.get("actions") or ()) <= set(t.get("actions") or ())
        ):
            problems.append(
                f"approvers: {a['issuer']}:{a['subject']}: {table_name} does not admit this "
                "policy approver"
            )
    return problems
