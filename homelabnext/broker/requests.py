# SPDX-License-Identifier: Apache-2.0
"""The broker's request lifecycle: ``call`` and ``submit``, storing a request under the
pending quota, ``status``/``detail``, running an approved request once (``run``), ``cancel``, and
what a caller may see (``served_agents``, ``list_agents``, ``actions_for``).

A part of :class:`homelabnext.broker.service.BrokerService` (its module doc says how the parts
fit); the methods read and write the service's own attributes, set in its ``__init__``."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Mapping
from typing import Any

from conformance.protocols.broker import (
    ArgSpec,
    Denied,
    RequestStatus,
)

from . import (
    approver_kind,
    decide,
    decide_access,
    modified_text_digest,
    modified_text_problem,
)
from . import gate as _gate
from . import lanes as _lanes
from .common import (
    CALL_RATE_EXCEEDED,
    CALL_RATE_WINDOW_S,
    NOT_OWNER,
    TOO_MANY_PENDING,
    _carry,
    _contract_error,
    _reasoned,
    _Refused,
    _stamp,
    log,
)
from .recall import RECALL_STATUS_DOC
from .runs import _RUN
from .state import (
    StateError,
    is_id,
    process_identity,
)


class _RequestsMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    # ---------------------------------------------------------------- the contract: calls
    def call(self, caller, command, args, *, target: str | None = None, related=None):
        args = dict(args) if isinstance(args, Mapping) else args  # check and run one snapshot
        act, request, decision = self._admit(caller, command, args, "call", target, related)
        if not decision["enforced"]:
            return self._shadow(caller, act, request, decision, "call")
        if decision["verdict"] == "needs-approval":
            self._audit(
                caller,
                command,
                "call",
                "denied",
                reason="approval-required",
                args=args,
                spec=act.spec,
                request_id=request["request_id"],
                request_digest=request["digest"],
            )
            judged = _gate.CURRENT.get()
            why = ""
            if judged is not None and judged[1]["enforced"]:
                why = f" (risk gate: {judged[1]['tier']}, score {judged[1]['score']})"
            raise Denied(f"{command!r} needs approval{why}: submit it", reason="approval-required")
        self._note_named(request)
        return self._run_audited(caller, act, request, args, "call")

    def submit(self, caller, command, args, *, target: str | None = None, related=None):
        # the copy that is checked is the copy that is kept: a caller's later change to its
        # mapping never reaches the handler
        args = dict(args) if isinstance(args, Mapping) else args
        act, request, decision = self._admit(caller, command, args, "submit", target, related)
        return self._store(caller, command, args, act, request, decision)

    def _store(self, caller, command, args, act, request, decision, *, page=True) -> str:
        """Keep an admitted request ``pending`` (the second half of ``submit``); ``page=False``
        leaves its approval request to the caller (one that holds a lock)."""
        rid = request["request_id"]
        secret = {}
        if act.kind == "callable":
            secret = {k: v for k, v in args.items() if act.spec.get(k, ArgSpec("str")).secret}
        record = {
            "request": request,
            "kind": act.kind,
            "verdict": decision["verdict"],
            "decision_reason": decision["reason"],
        }
        if decision.get("gate_held"):  # the manifest would let it run: only this says it waits
            record["gate_held"] = True
        run = _RUN.get()
        if run is not None and run.verified:
            record["counted"] = True  # on this run at admission: its run counts no second one
        with self._submit_lock:
            # read again where it is stored: a stop set since admission keeps nothing
            self.refuse_if_stopped(caller, "submit", command, rid)
            limit = self.pending_limit(request["actor"])
            if len(self._pending_of(request["actor"])) >= limit:
                self._audit(
                    caller,
                    command,
                    "submit",
                    "denied",
                    reason=TOO_MANY_PENDING,
                    args=args,
                    spec=act.spec,
                    request_id=rid,
                    request_digest=request["digest"],
                )
                err = Denied(
                    f"{caller!r} has {limit} requests pending: run, cancel or "
                    "wait for a decision on one first",
                    reason=TOO_MANY_PENDING,
                )
                raise _carry(err, request)
            self.state.put_request(rid, record)
        if secret:
            self._secret_args[rid] = secret
        self._audit(
            caller,
            command,
            "submit",
            "ok",
            args=args,
            spec=act.spec,
            request_id=rid,
            request_digest=request["digest"],
            decision_reason=decision["reason"],
        )
        if page and decision["verdict"] == "needs-approval":
            self._approval_requested(request)
        return rid

    def pending_limit(self, actor: str) -> int:
        """How many requests ``actor`` may have pending at once: its own
        ``quotas.pending_overrides`` entry (manifest 1.11), else ``quotas.pending_per_actor``."""
        return self.pending_overrides.get(actor, self.pending_per_actor)

    def _pending_of(self, actor: str) -> list[dict[str, Any]]:
        """The stored records of ``actor``'s pending requests (the open index: O(open))."""
        out = []
        for rid in self.state.open_request_ids():
            rec = self.state.get_request(rid)
            if rec and rec["request"]["actor"] == actor:
                out.append(rec)
        return out

    def _awaiting(self, actor: str) -> list[dict[str, Any]]:
        """``actor``'s requests waiting for an approver (no valid approval yet), oldest first."""
        return [
            rec["request"]
            for rec in self._pending_of(actor)
            if rec["verdict"] == "needs-approval"
            and self.approval_state(rec["request"]["request_id"], rec["request"]) != "valid"
        ]

    def _owned(self, caller, request_id, operation):
        """The stored record when ``caller`` owns ``request_id``; otherwise audit and refuse.

        An unknown id and someone else's id get the same answer, so a foreign request's existence
        is not disclosed."""
        self.refuse_if_stopped(caller, operation, request_id=request_id)
        rec = self.state.get_request(request_id) if is_id(request_id) else None
        if rec is not None:
            op = "cancel" if operation == "cancel" else "read"
            access = decide_access(
                self.manifest, rec["request"], caller, op, now=_stamp(self._now())
            )
            if access["verdict"] == "allow":
                self._prune_soon()
                # an owner operation writes its own audit record, ok or not: it counts against
                # the call rate as an admitted call does, or a loop of ok status reads (the
                # one owner operation that can succeed again and again) fills the trail
                who = caller if isinstance(caller, str) else repr(caller)
                # counted under the request's actor (the spelling admission counted the submit
                # under), so one owner's spellings of itself share one bucket
                if self._take_call(rec["request"]["actor"]):
                    return rec
                self._audit(
                    caller,
                    rec["request"]["action"],
                    operation,
                    "denied",
                    reason=CALL_RATE_EXCEEDED,
                    request_id=request_id,
                )
                raise Denied(
                    f"{who} made {self.calls_per_minute} calls in the last "
                    f"{CALL_RATE_WINDOW_S:g} s: try again later",
                    reason=CALL_RATE_EXCEEDED,
                )
        action = rec["request"]["action"] if rec else ""
        self._audit(
            caller,
            action,
            operation,
            "denied",
            reason=NOT_OWNER,
            # the caller's text: a lone surrogate cannot be encoded into the audit record, and a
            # refusal must always be recordable
            request_id=str(request_id).encode("utf-8", "backslashreplace").decode("ascii")[:128],
        )
        raise Denied(f"no request {request_id!r} for {caller!r}", reason=NOT_OWNER)

    def status(self, caller, request_id):
        rec = self._owned(caller, request_id, "status")
        req = rec["request"]
        self._audit(caller, req["action"], "status", "ok", request_id=request_id)
        return RequestStatus(
            request_id, req["actor"], req["action"], self.state.state_of(request_id)
        )

    def detail(self, caller, request_id) -> dict[str, Any]:
        """The owner's full view: request, state, approvals and result (``hnx broker status``).
        Each approval carries ``approver_kind``: ``human``, ``agent`` or None (no longer an
        allowlisted approver), judged now against the manifest -- the authoritative answer to
        "did a person approve this", where an event's ``tier_used`` is only advisory.  ``modified`` is
        true when the latest approval carries the approver's changes: ``approved_text``,
        ``modified_param``, ``modified_digest`` and ``approval_id`` say what to apply where, and
        ``original_digest`` is the request as filed (the approval binds both)."""
        st = self.status(caller, request_id)
        rec = self.state.get_request(request_id)
        view = self._view()
        approvals = [
            {**a, "approver_kind": approver_kind(view, a.get("approver") or {})}
            for a in self.state.approvals(request_id)
        ]
        out = {
            "request": rec["request"],
            "state": st.state,
            "verdict": rec["verdict"],
            "approvals": approvals,
            "result": self.state.get_result(request_id),
            "modified": False,
            "original_digest": rec["request"]["digest"],
        }
        out.update(self._approved_text(request_id))
        return out

    def _approved_text(self, request_id) -> dict[str, Any]:
        """What the latest approval says to apply: ``modified: true`` with ``approved_text`` (the
        approver's text), ``modified_param`` (the param it replaces), ``modified_digest`` and the
        ``approval_id``, only when its text still matches its digest; an approval whose text no
        longer does says ``modified_invalid: true`` and gives no text.  An approval as filed
        says nothing."""
        appr = self._latest_approval(request_id)
        if appr is None or "modified_text" not in appr:
            return {}
        text = appr["modified_text"]
        if (
            not isinstance(text, str)
            or modified_text_problem(text)
            or appr.get("modified_digest") != modified_text_digest(text)
        ):
            return {"modified_invalid": True, "approval_id": appr.get("approval_id")}
        return {
            "modified": True,
            "approved_text": text,
            "modified_param": appr["modified_param"],
            "modified_digest": appr["modified_digest"],
            "approval_id": appr["approval_id"],
        }

    def run(self, caller, request_id):
        _gate.CURRENT.set(None)
        rec = self._owned(caller, request_id, "run")
        req = rec["request"]
        extra = {"request_id": request_id, "request_digest": req["digest"]}
        state = self.state.state_of(request_id)
        if state != "pending":
            self._audit(caller, req["action"], "run", "invalid", reason="not-pending", **extra)
            raise _reasoned(f"request {request_id!r} is {state}, not pending", "not-pending")
        act = self._action(req["action"])
        args = {**req["params"], **self._secret_args.get(request_id, {})}
        approval = self._latest_approval(request_id)
        now = _stamp(self._now())
        view = self._view()
        # decide without consuming: the approval is consumed only once this run holds the
        # request's claim, so a refusal on the way (arguments, a lost claim) never burns it
        enforce = view.get("mode", "enforce") == "enforce"
        held = rec["verdict"] == "needs-approval"

        def judge_again(required):
            return decide(
                dict(view, mode="shadow") if enforce else view,
                req,
                approval,
                now=now,
                store=self.approvals,
                approval_required=required,
            )

        # a request the gate stored as waiting keeps waiting, whatever the gate says today
        decision = judge_again(True if rec.get("gate_held") else None)
        off = self._policy_voided(approval)
        if off and decision["reason"] == "approved":  # a switch set since the policy approved
            decision = dict(decision, verdict="deny", reason=off)
        # judged again under today's policy (ADR-0054 decision 12): what is operator_only now
        # is refused whatever was approved
        judged = self._judge(
            req,
            decision,
            runs=enforce,
            held=held,
            approved=decision["reason"] == "approved",
        )
        if judged is not None and judged.enforced and enforce:
            if judged.refuse:
                self._audit(
                    caller,
                    req["action"],
                    "run",
                    "denied",
                    reason=judged.refuse,
                    args=req["params"],
                    spec=act.spec if act else None,
                    **extra,
                )
                raise Denied(judged.message(req["action"]), reason=judged.refuse)
            if not held and judged.approval_required is not None:
                decision = judge_again(judged.approval_required)
                if off and decision["reason"] == "approved":
                    decision = dict(decision, verdict="deny", reason=off)
        if not enforce:
            return self._shadow(caller, act, req, decision, "run")
        if decision["verdict"] != "allow":
            reason = decision["reason"]
            self._audit(
                caller,
                req["action"],
                "run",
                "denied",
                reason=reason,
                args=req["params"],
                spec=act.spec if act else None,
                approval_id=decision.get("approval_id"),
                **extra,
            )
            raise Denied(f"request {request_id!r} may not run: {reason}", reason=reason)
        try:
            held = self._secret_args.get(request_id, {})
            if (
                act
                and act.kind == "callable"
                and any(
                    act.spec.get(k, ArgSpec("str")).secret and k not in held for k in req["params"]
                )
            ):
                raise _Refused("error", "secret-args-lost", "a secret argument is not held here")
            self._check_args(act, req["actor"], args, req["created"])
        except _Refused as exc:
            self._audit(
                caller,
                req["action"],
                "run",
                exc.outcome,
                reason=exc.reason,
                args=req["params"],
                spec=act.spec,
                **extra,
            )
            raise _contract_error(exc) from None
        # the intent is on record before anything changes: when it cannot be written, the request
        # stays pending and its approval unused, to run once the trail can take it
        # no record is written between the records check and the claim: a hold placed after the
        # approval stops the run here and leaves the approval unused
        records = self._records.lock if self._records is not None else contextlib.nullcontext()
        with records:
            self._refuse_by_records(caller, req, "run", act.spec if act else None)
            # read again before the claim: a stop set meanwhile leaves the request pending and its
            # approval unused
            self.refuse_if_stopped(caller, "run", req["action"], request_id)
            # and the policy's switches, for a policy's approval
            if decision["reason"] == "approved" and (off := self._policy_voided(approval)):
                self._audit(caller, req["action"], "run", "denied", reason=off, **extra)
                raise Denied(f"request {request_id!r} may not run: {off}", reason=off)
            if not rec.get("counted"):  # filed outside any run: running it is this run's request
                self._take_run(caller, req, "run", req["params"], act.spec)
            self._started(caller, act, req, args, "run")
            claimed = self.state.claim(
                request_id,
                {
                    "op": "run",
                    "by": caller,
                    "at": now,
                    "instance": self.state.instance_id(),
                    **process_identity(),
                },
            )
        if not claimed:
            self._audit(caller, req["action"], "run", "invalid", reason="not-pending", **extra)
            raise _reasoned(f"request {request_id!r} is no longer pending", "not-pending")
        aid = decision.get("approval_id")
        if decision["reason"] == "approved" and not self.approvals.consume(aid):
            # only a run holding the claim consumes, so this means the approval was used
            # outside this request's run: refuse, and end the claimed request as an error
            self._secret_args.pop(request_id, None)
            self._finish(request_id, {"state": "error", "at": now, "reason": "approval-replayed"})
            self._audit(
                caller,
                req["action"],
                "run",
                "denied",
                reason="approval-replayed",
                approval_id=aid,
                **extra,
            )
            raise Denied(
                f"request {request_id!r}: approval already used", reason="approval-replayed"
            )
        self._note_named(req)
        try:
            result = self._run_audited(caller, act, req, args, "run", started=True)
        except Exception as exc:  # whatever ends the run, it ends: never "running" forever
            reason = getattr(exc, "reason", "") or "internal-error"
            self._finish(request_id, {"state": "error", "at": now, "reason": reason})
            raise
        finally:
            self._secret_args.pop(request_id, None)
        done = {"state": "done", "at": _stamp(self._now())}
        if act.kind != "callable" and isinstance(result, Mapping):
            done["result"] = json.loads(json.dumps(result, default=repr))
        self._finish(request_id, done)
        return result

    def _finish(self, request_id: str, doc: dict[str, Any]) -> None:
        """Record how a claimed run ended.  When the result cannot be written (a full disk), the
        request reads ``interrupted`` rather than ``running`` forever; the audit trail holds what
        happened."""
        try:
            self.state.put_result(request_id, doc)
        except (OSError, StateError) as exc:
            self.state.mark_unfinished(request_id)
            log.error("request %s: its result cannot be written (%s)", request_id, exc)

    def cancel(self, caller, request_id):
        rec = self._owned(caller, request_id, "cancel")
        req = rec["request"]
        extra = {"request_id": request_id, "request_digest": req["digest"]}
        claimed = self.state.claim(
            request_id, {"op": "cancel", "by": caller, "at": _stamp(self._now())}
        )
        if not claimed:
            state = self.state.state_of(request_id)
            self._audit(caller, req["action"], "cancel", "invalid", reason="not-pending", **extra)
            raise _reasoned(f"request {request_id!r} is {state}, not pending", "not-pending")
        self._secret_args.pop(request_id, None)
        self._audit(caller, req["action"], "cancel", "ok", **extra)
        if rec["verdict"] == "needs-approval":  # withdrawn by its owner: closed without a message
            self._notify_settled(request_id, "cancelled by its owner", req["actor"], quiet=True)

    def served_agents(self) -> list[str]:
        """The agent keys this broker serves: each profile (``profile:<key>``) that the manifest
        both maps a transport peer to (``callers``) and grants something (``grants``), as
        ``<key>``, sorted.  Names only: no uid, grant, action or token (what an operator's
        ``agents`` answers, for the deploy's census; :meth:`list_agents` is the audited ask)."""
        peers = {c.get("profile") for c in self.manifest.get("callers", [])}
        granted = {g.get("profile") for g in self.manifest.get("grants", [])}
        return sorted(
            p.removeprefix("profile:")
            for p in peers & granted
            if isinstance(p, str) and p.startswith("profile:")
        )

    def list_agents(self, operator: str) -> list[str]:
        """:meth:`served_agents` for an operator over the socket (``uid:<n>``), audited as
        operation ``agents``, outcome ``ok``; the record names no key."""
        keys = self.served_agents()
        self._audit(operator, "", "agents", "ok")
        return keys

    def actions_for(self, caller: str) -> list[dict[str, Any]]:
        """What ``caller`` may ask for: every action a grant of its names that :func:`decide`
        would admit (``allow`` or ``needs-approval``), with its tier, kind and parameters.
        Derived by asking ``decide`` itself (shadow mode, nothing consumed), so it cannot
        disagree with what a call would get."""
        self.refuse_if_stopped(caller, "connect")
        view = self._view()
        names = sorted({a for g in view["grants"] if g["profile"] == caller for a in g["actions"]})
        out = []
        for name in names:
            verdict = self._probe(view, caller, name)
            if verdict not in ("allow", "needs-approval"):
                continue
            entry = next(a for a in view["actions"] if a["action"] == name)
            act = self._action(name)
            row: dict[str, Any] = {
                "action": name,
                "tier": entry["tier"],
                "kind": act.kind,
                "needs_approval": verdict == "needs-approval",
            }
            if "requires" in entry:  # only with the lifecycle on: what related is for
                row["requires"] = dict(entry["requires"])
            if act.kind == "lane" and act.handler is not None:
                row["lane"] = act.handler.name
                row["params"] = _lane_params(act.handler)
            elif act.kind == "recall":
                row["params_schema"] = RECALL_STATUS_DOC["params_schema"]
                row["description"] = RECALL_STATUS_DOC["description"]
            elif act.kind == "fleet":
                row["params"] = {"reason": "why the fleet should stop (optional)"}
            elif act.kind in ("exec", "records") and act.handler is not None:
                row["params_schema"] = act.handler["params_schema"]
                row["description"] = act.handler.get("description", "")
            out.append(row)
        return out


def _lane_params(lane: _lanes.Lane) -> dict[str, str]:
    """A caller's description of a lane action's params (``actions_for``)."""
    if _lanes.takes_ack(lane):
        return {
            "recall": "optional: which recall; absent, the oldest you owe an ack",
            "body": "optional Markdown body",
        }
    if lane.kind == "records" and lane.transitions:
        return {
            "record": f"the file name of a note in {lane.dir}/",
            "event": f"one of {', '.join(lane.transitions)}",
            "note, evidence, verdict, time_to_detect_s, outcome, expected_revision": "what the "
            "event needs",
            **(
                {"note": "a new note's front matter (instead of record and event)"}
                if lane.note_types
                else {}
            ),
        }
    if lane.record_dir:
        return {
            "note": "records note frontmatter: title, risk, rollback, ...; requesting_agent is "
            f"bound to the caller; type one of {', '.join(lane.note_types)}",
            "body": "optional Markdown body",
            "slug": "optional file name slug",
        }
    return {
        "name": f"file name matching {lane.filename_pattern}",
        "content": f"{lane.format}, at most {lane.max_bytes} bytes"
        + ("" if lane.overwrite else "; an existing file is never replaced"),
    }
