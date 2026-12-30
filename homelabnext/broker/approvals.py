# SPDX-License-Identifier: Apache-2.0
"""The broker's approval boundary: filing an approver's verdict (``approve``/``deny``, bound to
the request digest), what an approval's state is, the pending listings, and the
``decision.requested`` event with its link to the Approvals page.

A part of :class:`homelabnext.broker.service.BrokerService` (its module doc says how the parts
fit); the methods read and write the service's own attributes, set in its ``__init__``."""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from conformance.protocols.broker import (
    Denied,
)
from homelabnext.agent.schemas import schema_errors

from . import (
    DEFAULT_APPROVAL_TTL_S,
    POLICY_APPROVABLE,
    POLICY_ISSUER,
    POLICY_KIND,
    approval_note_max,
    approver_kind,
    approver_refusal,
    decide,
    is_policy,
    modified_text_digest,
    modified_text_problem,
    policy_block_complete,
)
from .common import (
    _APPROVAL_STATES,
    POLICY_OFF_FILE,
    _reasoned,
    _reasoned_invalid,
    _stamp,
    log,
)
from .fleet import FLEET_STOPPED, read_switch
from .gate import emergency_state
from .state import (
    is_id,
    new_id,
)


class _ApprovalsMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    # ---------------------------------------------------------------- approvals
    @staticmethod
    def _gate_held(record: Mapping[str, Any] | None) -> bool | None:
        """:func:`decide`'s ``approval_required`` for a stored request: True when the risk gate
        held what the manifest lets run, else None (the manifest's rule)."""
        return True if record and record.get("gate_held") else None

    def _latest_approval(self, request_id: str) -> dict[str, Any] | None:
        """The approval that counts: the newest, except that once a person's decision is on file a
        policy's approval never stands, however late it was written."""
        docs = self.state.approvals(request_id)
        if any(map(self._persons_word, docs)):
            view = self._view()
            docs = [a for a in docs if not self._policys(view, a)]
        approved = [a for a in docs if a["decision"] == "approved"]
        return approved[-1] if approved else None

    @staticmethod
    def _policys(view: Mapping[str, Any], doc: Mapping[str, Any]) -> bool:
        return "policy" in doc or is_policy(view, doc["approver"])

    def _persons_word(self, doc: Mapping[str, Any]) -> bool:
        """True for a filed approval or denial that is not a policy's nor an agent's.  An approver
        since taken off the manifest still counts as the person they were."""
        view = self._view()
        return not self._policys(view, doc) and approver_kind(view, doc["approver"]) != "agent"

    # ---------------------------------------------------------------- the policy's switches
    def policy_off(self) -> str | None:
        """Why no policy may approve now, else None: the fleet stop, the emergency switch, or the
        broker's own switch (``policy-approvals.off`` in its state directory; ``hnx broker gate
        policy``).  A switch that cannot be looked at counts as set."""
        if self.fleet.stopped():
            return FLEET_STOPPED
        if emergency_state(self.emergency_file) is not False:
            return "approval-policy-emergency"
        if read_switch(self.state.root / POLICY_OFF_FILE):
            return "approval-policy-off"
        return None

    def _policy_voided(self, approval: Mapping[str, Any] | None) -> str | None:
        """:meth:`policy_off` when ``approval`` is a policy's: a switch set after it voids it."""
        if approval is None or not self._policys(self._view(), approval):
            return None
        return self.policy_off()

    def approval_state(self, request_id: str, request: Mapping[str, Any]) -> str:
        """Where a request's latest approval stands, judged by :func:`decide` itself (shadow
        mode: nothing consumed): ``none`` (no approval filed), ``valid`` (it would let the
        request run now), ``expired`` (past its TTL: a fresh approval may be filed),
        ``consumed`` (already used), ``denied`` or ``invalid`` (it no longer matches the request
        or the manifest's approver rules)."""
        docs = self.state.approvals(request_id)
        if docs and docs[-1]["decision"] != "approved":
            return "denied"
        approval = self._latest_approval(request_id)
        if approval is None:
            return "none"
        if self._policy_voided(approval):
            return "invalid"
        probe = decide(
            dict(self._view(), mode="shadow"),
            request,
            approval,
            now=_stamp(self._now()),
            store=self.approvals,
            approval_required=self._gate_held(self.state.get_request(request_id)),
        )
        return _APPROVAL_STATES.get(probe["reason"], "invalid")

    def _open_rows(self, keep: Callable[[Mapping[str, Any]], bool]) -> list[dict[str, Any]]:
        """One row per pending request whose stored record ``keep`` selects, oldest first.  Reads only the open-request index, so it costs O(open), not O(history)."""
        out = []
        for rid in self.state.open_request_ids():
            rec = self.state.get_request(rid)
            if not rec or not keep(rec):
                continue
            needs = rec["verdict"] == "needs-approval"
            state = self.approval_state(rid, rec["request"]) if needs else "not-required"
            req = rec["request"]
            related = {"related": req["related"]} if "related" in req else {}
            out.append(
                {
                    **related,
                    "request_id": rid,
                    "action": req["action"],
                    "actor": req["actor"],
                    "target": req.get("target"),
                    "params": req["params"],
                    "created": req["created"],
                    "digest": req["digest"],
                    "approved": state == "valid",
                    "approval_state": state,
                    "awaiting_approval": needs and state != "valid",
                }
            )
        return out

    def pending(self) -> list[dict[str, Any]]:
        """Requests waiting for an approver: needs-approval and still pending.  ``approved`` is
        true while a valid, unconsumed approval is on file (it can run now); ``approval_state``
        says why not otherwise, and an ``expired`` one takes a fresh approval."""
        if self.notifier is not None:
            try:  # the hub lists this every few seconds: a deferred page is sent on time
                self.poll_pages()
            except Exception:
                log.exception("approval pages could not be polled")
        fields = (
            "request_id",
            "action",
            "actor",
            "target",
            "params",
            "created",
            "digest",
            "approved",
            "approval_state",
        )
        rows = [
            {k: r[k] for k in (*fields, "related") if k in r}
            for r in self._open_rows(lambda rec: rec["verdict"] == "needs-approval")
        ]
        for row in rows:  # the person approving sees the note the request names
            if "related" in row and self._records is not None:
                row["record"] = self._record_facts(row["related"], row["request_id"])
        return rows

    def policy_pending(self) -> list[dict[str, Any]]:
        """:meth:`pending` for a policy's relay: only the rows of an action a listed policy
        approver names (and :data:`POLICY_APPROVABLE`), without the note a request names."""
        view = self._view()
        named = {
            action
            for a in view.get("approvers", [])
            if approver_kind(view, a) == POLICY_KIND and a["issuer"] == POLICY_ISSUER
            for action in a.get("actions") or ()
        } & POLICY_APPROVABLE
        return [
            {k: v for k, v in row.items() if k != "record"}
            for row in self.pending()
            if row["action"] in named
        ]

    def approvals_waiting(self, viewer: str | None = None) -> list[dict[str, Any]]:
        """The requests waiting for an approver, for a caller that may only look (manifest 1.12
        ``approvals_view``): the rows :meth:`pending` lists, with only ``request_id``, ``action``,
        ``actor``, ``target``, ``created``, ``approved`` and ``approval_state``: never the params,
        the digest or a note.  Unlike :meth:`pending` it pages no one (``poll_pages`` is the
        relay's poll).  With ``viewer`` (the asking profile) the answer is audited, operation
        ``approvals-waiting``; the record names no request."""
        if viewer is not None:
            self.refuse_if_stopped(viewer, "approvals-waiting")
        fields = (
            "request_id",
            "action",
            "actor",
            "target",
            "created",
            "approved",
            "approval_state",
        )
        rows = [
            {k: r[k] for k in fields}
            for r in self._open_rows(lambda rec: rec["verdict"] == "needs-approval")
        ]
        if viewer is not None:
            self._audit(viewer, "", "approvals-waiting", "ok")
        return rows

    def pending_for(self, caller: str) -> list[dict[str, Any]]:
        """``caller``'s own requests still ``pending`` (awaiting approval, or approved and not yet
        run, or allowed and not yet run): what an agent may still run or cancel."""
        self.refuse_if_stopped(caller, "connect")
        fields = (
            "request_id",
            "action",
            "target",
            "created",
            "awaiting_approval",
            "approved",
            "approval_state",
        )
        return [
            {k: r[k] for k in fields}
            for r in self._open_rows(lambda rec: rec["request"]["actor"] == caller)
        ]

    def _decide_for_test(self, request_id: str, verdict: str) -> None:
        """The conformance hook ``approval-control`` (:func:`make` only): an approver's verdict
        on a pending request.  ``denied`` takes its one transition, as a denial filed through
        :meth:`deny` would; an in-process command needs no approval, so ``approved`` changes
        nothing."""
        if verdict == "denied":
            self.state.claim(
                request_id, {"op": "deny", "by": "conformance", "at": _stamp(self._now())}
            )

    def approve(
        self,
        request_id,
        approver: str,
        *,
        note: str | None = None,
        modified_text: str | None = None,
        modified_param: str | None = None,
        modified_digest: str | None = None,
        policy: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """File an approval of ``request_id`` by ``approver`` (``issuer:subject``): as filed, or --
        with ``modified_text`` and ``modified_param`` (the request param whose text it replaces)
        -- with the approver's changes.  The approval binds the request digest (the request as
        filed, which is never altered) and, with changes, ``sha256(modified_text)``: a
        ``modified_digest`` the caller supplies must equal it (``modified-digest-mismatch``).

        A policy approver (``policy:<name>``) says in ``policy`` what it decided by (``digest``,
        ``rule``, ``text_sha256``, ``verdict_sha256``); nobody else may (ADR-0069)."""
        return self._decide_request(
            request_id,
            approver,
            "approved",
            note,
            modified_text,
            modified_param,
            modified_digest,
            policy,
        )

    def deny(self, request_id, approver: str, *, note: str | None = None) -> dict[str, Any]:
        """File a denial: the request becomes ``denied`` and can never run."""
        return self._decide_request(request_id, approver, "denied", note)

    def _decide_request(
        self,
        request_id,
        approver,
        decision,
        note,
        modified_text=None,
        modified_param=None,
        modified_digest=None,
        policy=None,
    ):
        op = "approve" if decision == "approved" else "deny"
        who = approver if isinstance(approver, str) else repr(approver)
        rec = self.state.get_request(request_id) if is_id(request_id) else None
        if rec is None:
            self._audit(
                who, "", op, "denied", reason="unknown-request", request_id=str(request_id)[:128]
            )
            raise Denied(f"no request {request_id!r}", reason="unknown-request")
        req = rec["request"]
        extra = {"request_id": request_id, "request_digest": req["digest"]}
        state = self.state.state_of(request_id)
        if rec["verdict"] != "needs-approval" or state != "pending":
            self._audit(who, req["action"], op, "invalid", reason="not-awaiting-approval", **extra)
            raise _reasoned(
                f"request {request_id!r} is not awaiting approval ({state})",
                "not-awaiting-approval",
            )
        issuer, sep, subject = who.partition(":")
        now = self._now()
        ttl = self.manifest.get("approval_ttl_s") or DEFAULT_APPROVAL_TTL_S
        doc: dict[str, Any] = {
            "approval_id": new_id("appr"),
            "request_id": request_id,
            "request_digest": req["digest"],
            "decision": decision,
            "approver": {"issuer": issuer, "subject": subject},
            "approved_at": _stamp(now),
            "expires_at": _stamp(now + timedelta(seconds=ttl)),
        }
        if note:
            doc["note"] = note
        limit = approval_note_max()
        modified = any(v is not None for v in (modified_text, modified_param, modified_digest))
        by_policy = is_policy(self._view(), doc["approver"])
        early = self._policy_early(request_id, req, who, decision, modified, by_policy, policy)
        if early:
            self._audit(who, req["action"], op, "denied", reason=early, **extra)
            raise Denied(f"{who!r} may not {op} {request_id!r}", reason=early)
        if policy is not None:
            doc["policy"] = dict(policy)
        modified = modified_text is not None or modified_param is not None
        mod_reason = "approval-invalid"
        if modified and decision != "approved":
            problems, mod_reason = ["a denial carries no modified_text"], "modified-text-invalid"
        elif modified:
            problems, mod_reason = self._modification(
                req, doc, modified_text, modified_param, modified_digest
            )
        else:
            problems = []
        if problems:
            pass
        elif not sep:
            problems = ["approver is issuer:subject"]
        elif isinstance(note, str) and len(note) > limit:
            problems = [f"note is at most {limit} characters"]  # never echoed back
        else:
            problems = schema_errors("broker", "approval", doc)
        if problems:
            self._audit(who, req["action"], op, "invalid", reason=mod_reason, **extra)
            raise _reasoned_invalid(f"approval: {problems[0]}", mod_reason)
        # an approval is judged by decide() itself: the approver rules (allowlist, self, agent)
        # and whether the request could run now.  A denial by the approver rules alone, the same
        # ones, so a stranger cannot deny someone's request either; but a request whose grant,
        # tier or handler was withdrawn can still be denied (that is when one most wants to)
        if decision == "approved":
            refused = decide(
                dict(self._view(), mode="shadow"),
                req,
                doc,
                now=doc["approved_at"],
                store=self.approvals,
                approval_required=self._gate_held(rec),
            )["reason"]
            refused = None if refused == "approved" else refused
            if refused is None:  # a held or unlinked request is not approved; a denial is free
                act = self._action(req["action"])
                self._refuse_by_records(who, req, op, act.spec if act else None)
        else:
            refused = approver_refusal(self._view(), req, doc["approver"])
        if refused:
            self._audit(who, req["action"], op, "denied", reason=refused, **extra)
            raise Denied(f"{who!r} may not {op} {request_id!r}", reason=refused)
        if decision == "denied" and not self.state.claim(
            request_id, {"op": "deny", "by": who, "at": doc["approved_at"]}
        ):
            self._audit(who, req["action"], op, "invalid", reason="not-awaiting-approval", **extra)
            raise _reasoned(f"request {request_id!r} is no longer pending", "not-pending")
        self.state.put_approval(doc)
        self._audit(
            who,
            req["action"],
            op,
            "ok",
            args={"policy": doc["policy"]} if "policy" in doc else None,
            approval_id=doc["approval_id"],
            modified_digest=doc.get("modified_digest"),
            **extra,
        )
        # who decided: a person (``human``), an approver of kind agent the manifest admits
        # (``allow_agent_approvers``) or a written policy: StackStorm's A03 acts on ``human`` only
        kind = approver_kind(self._view(), doc["approver"])
        tier = kind if kind in ("human", POLICY_KIND) else "agent"
        self._emit(
            "homelabnext.decision.returned",
            {
                "decision_id": request_id,
                "verdict": "accept" if decision == "approved" else "reject",
                "confidence": 1.0,
                "tier_used": tier,
            },
            request_id,
            key=f"returned:{doc['approval_id']}",
        )
        self._notify_settled(request_id, f"{decision} by {who}", req["actor"])
        if decision == "approved" and self.notifier is not None:
            # if it is not run before the approval expires, it waits again: page it then
            expires = datetime.fromisoformat(doc["expires_at"].replace("Z", "+00:00"))
            left = (expires - self._now()).total_seconds()
            self._wake_at(self._mono() + max(0.0, left) + 1.0)
        return doc

    def _policy_early(
        self, request_id, req, who, decision, modified, by_policy, policy
    ) -> str | None:
        """The rules on a policy's verdict that come before the approver rules, else None: it
        never denies or changes; its ``policy`` object is its own alone and whole; the switches
        are off; and no person has spoken on this request."""
        if not by_policy:
            return None if policy is None else "approval-policy-fields"
        if decision != "approved":
            return "approval-policy-deny"
        if modified:
            return "approval-policy-modified"
        if not policy_block_complete(policy):
            return "approval-policy-fields"
        self.refuse_if_stopped(who, "approve", req["action"], request_id)
        if off := self.policy_off():
            return off
        if any(map(self._persons_word, self.state.approvals(request_id))):
            return "approval-person-decided"
        return None

    def _modification(self, req, doc, text, param, digest) -> tuple[list[str], str]:
        """Check an approval's changes and put them in ``doc``: ``(problems, reason)``.  The text
        is bounded text (:func:`modified_text_problem`), ``param`` names a text param of the request
        as filed, and a supplied digest equals the text's own: an approval binds both."""
        bad = modified_text_problem(text)
        if bad:
            return [bad], "modified-text-invalid"
        params = req.get("params")
        if not (
            isinstance(param, str)
            and isinstance(params, Mapping)
            and isinstance(params.get(param), str)
        ):
            return ["modified_param names a text param of the request"], "modified-param-invalid"
        actual = modified_text_digest(text)
        if digest is not None and digest != actual:
            return [
                "modified_digest is not the digest of modified_text"
            ], "modified-digest-mismatch"
        doc.update(modified_text=text, modified_digest=actual, modified_param=param)
        return [], ""

    # ---------------------------------------------------------------- events and notify
    def _emit(self, event_type: str, data: Mapping[str, Any], rid: str, *, key: str) -> None:
        from homelabnext.events.envelope import build_event, canonical_body

        ev = build_event(
            event_type, self.source, data, dedupe_key=key, subject=rid, time=_stamp(self._now())
        )
        if self.bus is None:
            self.state.put_outbox(ev)
        else:
            self.bus.publish(event_type, canonical_body(ev), msg_id=ev["id"])

    def approval_link(self, rid: str) -> str | None:
        """The hub Approvals page for one request, when ``approvals_url`` is configured."""
        if not self.approvals_url:
            return None
        return f"{self.approvals_url}?{urllib.parse.urlencode({'request': rid})}"

    def _approval_requested(self, request: Mapping[str, Any]) -> None:
        rid = request["request_id"]
        link = self.approval_link(rid)
        data = {
            "decision_id": rid,
            "spec": "broker-approval",
            "subject": f"requests/{rid}.json",
            "action": request["action"],
            "actor": request["actor"],
            "request_digest": request["digest"],
        }
        if "related" in request:
            data["related"] = request["related"]
        if link:
            data["link"] = link
        self._emit("homelabnext.decision.requested", data, rid, key=f"requested:{rid}")
        if self.notifier is not None:
            self.poll_pages()  # this actor's page among any other that is due


def check_approvals_url(url: str | None) -> str | None:
    """``url`` when it is an absolute http(s) URL of a page (no credentials, query or fragment),
    else :class:`ValueError`; None and "" pass as None (no link)."""
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or any(c.isspace() for c in url)
    ):
        raise ValueError(f"approvals URL {url!r} is not an http(s) page URL")
    return url
