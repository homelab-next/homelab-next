# SPDX-License-Identifier: Apache-2.0
"""What a records tree asks of an action before it runs (ADR-0044 decisions 6 and 9).

A manifest with a ``records`` lane has the lifecycle on.  Then an open hold on the request, the
action or the record the request is ``related`` to refuses it (``record-held``);
``requires.approved_record`` needs that record (``record-unlinked`` without one) in
``decided/approved``; ``requires.deconflicted`` needs the caller's own active ledger entry for the
target (``deconfliction-missing``).  A tree that cannot be read refuses
(``records-state-unavailable``).  Lane writes and the stop and containment actions of
:data:`EXEMPT_ACTIONS` pass without any of this.  An approved record authorises nothing by itself:
every action keeps its own grant, tier and approval."""

from __future__ import annotations

import contextlib
import json
import os
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from conformance.protocols.broker import Denied
from homelabnext import tlp

from .common import _Refused, log
from .lanes import LANE_HANDLER, MAX_DEPTH, RECORDS_HANDLER, unstorable

__all__ = [
    "EXEMPT_ACTIONS",
    "RELATED_RE",
    "caller_problems",
    "check_related",
    "exemption",
    "record_said",
    "requires_problems",
    "unmarked_line",
]

#: what must work before anyone has filed a note.  Closed: no manifest field adds to it
EXEMPT_ACTIONS = frozenset(
    {
        "incident.recall",
        "fleet.stop",
        "endpoint.quarantine",
        "endpoint.remove-file",
        "endpoint.kill-process",
    }
)
#: the built-in that reads the active recalls, and the one action it may be
RECALL_STATUS_HANDLER = "builtin/recall-status"
RECALL_STATUS = "recall.status"
#: the tiers that change a live system
CHANGING_TIERS = ("write", "execute", "privileged")


#: a request's ``related``: the bare file name of a note
RELATED_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,196}\.md\Z")


def check_related(related: Any) -> None:
    """Raise :class:`_Refused` for a ``related`` that is no note's file name."""
    if related is not None and not (isinstance(related, str) and RELATED_RE.match(related)):
        raise _Refused("invalid", "invalid-related", "related is a note's file name")


def storable(args: Any, related: Any, lane: bool) -> tuple[Any, Any, str]:
    """``args`` and ``related`` as a request may carry them, and why they were refused: what
    cannot be digested must not reach the digest (it would be no refusal, audited, but a
    fault)."""
    why = unstorable(args, MAX_DEPTH if lane else None) or unstorable(related)
    return ({}, None, why) if why else (args, related, "")


def printable(value: Any) -> Any:
    """A name as a request and its audit record can carry it: a lone surrogate is written as its
    escape, which names no action and no target, so it is refused like any other."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    return value


def exemption(action: Mapping[str, Any]) -> str:
    """Why the manifest action ``action`` passes the records preconditions, "" if it does not."""
    if action.get("handler") == LANE_HANDLER:
        return "a lane write changes no live system"
    if action.get("handler") == RECALL_STATUS_HANDLER:
        return "a recall must be readable whatever is held"
    if action.get("handler") == RECORDS_HANDLER:
        return "a records read changes nothing, and it shows the holds"
    if action.get("action") in EXEMPT_ACTIONS:
        return "a stop or containment action must work before anyone filed a note"
    return ""


def _lifecycle(manifest: Mapping[str, Any]) -> bool:
    return any(lane.get("kind") == "records" for lane in manifest.get("lanes", []))


def _needing(manifest: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The actions that need ``requires.approved_record`` while the lifecycle is on."""
    return [a for a in manifest["actions"] if a["tier"] in CHANGING_TIERS and not exemption(a)]


def requires_problems(
    manifest: Mapping[str, Any], handler_docs: Sequence[Mapping[str, Any]] = ()
) -> list[str]:
    """Configuration problems of the actions' ``requires`` (``hnx broker validate``)."""
    params = {d["action"]: d["params_schema"].get("properties", {}) for d in handler_docs}
    # a name that is no parameter would be read as no target and refuse every call
    unnamed = [
        f"action {a['action']}: requires.deconflicted names {p!r}, no parameter of the action"
        for a in manifest["actions"]
        if (p := (a.get("requires") or {}).get("deconflicted"))
        and a["action"] in params
        and p not in params[a["action"]]
    ]
    # an emulation action with no entry to check would be an opt-in gate failing open
    emulation = [
        f"action {a['action']}: class emulation needs requires: {{deconflicted: <target param>}}"
        for a in manifest["actions"]
        if a.get("class") == "emulation" and not (a.get("requires") or {}).get("deconflicted")
    ]
    for a in manifest["actions"]:
        if a["handler"] != RECALL_STATUS_HANDLER:
            continue
        want = (RECALL_STATUS, "read", False)
        if (a["action"], a["tier"], a["requires_approval"]) != want or not _lifecycle(manifest):
            emulation.append(
                f"action {a['action']}: {RECALL_STATUS_HANDLER} is {RECALL_STATUS}, tier read, "
                "without approval, in a manifest with a lane of kind records"
            )
    if not _lifecycle(manifest):
        return emulation + [
            f"action {a['action']}: requires needs a lane of kind records to check it against"
            for a in manifest["actions"]
            if "requires" in a
        ]
    out = [
        f"action {a['action']}: tier {a['tier']} changes a live system, so it needs "
        "requires: {approved_record: true}"
        for a in _needing(manifest)
        if not (a.get("requires") or {}).get("approved_record")
    ]
    out += [
        f"action {a['action']}: it takes no requires ({exemption(a)})"
        for a in manifest["actions"]
        if "requires" in a and exemption(a)
    ]
    return emulation + unnamed + out


def unmarked_line(manifest: Mapping[str, Any]) -> str:
    """For a manifest without the lifecycle: how many actions would need a mark with it, or ""."""
    n = 0 if _lifecycle(manifest) else len(_needing(manifest))
    if not n:
        return ""
    return (
        f"{n} action(s) would need requires.approved_record once a lane of kind records switches "
        "the records lifecycle on"
    )


def exemption_lines(manifest: Mapping[str, Any]) -> list[str]:
    """Each exemption applied, for ``validate`` to print."""
    if not _lifecycle(manifest):
        return []
    return [
        f"{a['action']}: exempt from the records preconditions ({exemption(a)})"
        for a in manifest["actions"]
        if exemption(a) and a["tier"] in CHANGING_TIERS
    ]


def caller_problems(manifest: Mapping[str, Any]) -> list[str]:
    """The caller keys ``findings`` and ``reason`` and ``deconfliction.graders``."""
    out = []
    for caller in manifest.get("callers", []):
        who = caller.get("profile")
        if caller.get("findings") == "none" and not str(caller.get("reason", "")).strip():
            out.append(f"callers: {who}: findings: none needs a reason")
        if "reason" in caller and caller.get("findings") != "none":
            out.append(f"callers: {who}: reason is for findings: none")
    addressed = {c.get("profile") for c in manifest.get("callers", []) if c.get("recall") is True}
    out += [
        f"grants: {g['profile']}: recall_sees_all is not for a profile a recall addresses"
        for g in manifest.get("grants", [])
        if g.get("recall_sees_all") and g["profile"] in addressed
    ]
    granted = {g["profile"] for g in manifest.get("grants", [])}
    out += [
        f"deconfliction.graders: {who} is not a granted profile"
        for who in (manifest.get("deconfliction") or {}).get("graders", [])
        if who not in granted
    ]
    return out


def _no_address(text: str) -> str:
    """``text`` with nothing a phone makes a link of."""
    text = text.replace("://", "[://]").replace("@", "[@]")
    return re.sub(r"(?<=[\w-])\.(?=[\w-])", "[.]", text)


def _quoted(value: Any) -> str:
    """What a note's writer chose, for one line: hidden and direction characters written as the
    page marks them, no address, and in quotes it cannot end."""
    from homelabnext.status.mdsafe import as_marks  # the status package is heavy

    text = " ".join(as_marks(str(value)).split())
    text = text if len(text) <= 120 else text[:117] + "..."
    return json.dumps(_no_address(text), ensure_ascii=False)


def _runs_said(facts: Mapping[str, Any]) -> str:
    """How many runs named the note before; per actor once one was not its author's."""
    by = facts.get("by") or {}
    said = f"runs that named it before: {facts['runs']}"
    if set(by) <= {facts.get("author")}:
        return said
    most = sorted(by.items(), key=lambda item: (-item[1], item[0]))
    each = [f"{n} by {_quoted(who.removeprefix('profile:'))[1:-1]}" for who, n in most[:6]]
    if len(most) > 6:
        each.append(f"{sum(n for _, n in most[6:])} by others")
    return f"{said} ({', '.join(each)})"


def record_said(facts: Mapping[str, Any]) -> str:
    """The one line an approver reads about the note a request names (``related``): the broker's
    facts first and, last, what the note's writer chose (its title, or what is wrong with it),
    quoted so that it cannot pass for the rest of the line."""
    stem, suffix = facts["name"].removesuffix(".md"), ".md"
    line = f"Record {_quoted(stem)[1:-1]}{suffix}: "
    runs = _runs_said(facts)
    if problem := facts.get("problem"):
        return f"{line}{runs}; cannot be shown: {_quoted(problem)}"
    when = facts.get("approved_at")
    approved = f"approved {_quoted(when)[1:-1]}" if when else "approved, time not recorded"
    if facts["state"] != "approved":
        approved = f"NOT approved now (reads {_quoted(facts['state'])[1:-1]})"
    return f"{line}{approved}; {runs}; title: {_quoted(facts['title'])}"


class _PreconditionsMixin:
    """What :class:`~homelabnext.broker.service.BrokerService` asks the records tree."""

    def _runs_of(self, name: str) -> Path:
        return self.state.root / "record-runs" / name

    def _note_named(self, request: Mapping[str, Any]) -> None:
        """Count a run that was let through on the approved note it names, under its actor: one
        file per run.  Only for an action that requires a note, so that a name made up, or given
        to an action that asks for none, adds nothing."""
        name = request.get("related")
        if self._records is None or name is None:
            return
        action = request["action"]
        entry = next((a for a in self._view()["actions"] if a["action"] == action), None)
        if not ((entry or {}).get("requires") or {}).get("approved_record"):
            return
        from .records_state import StateUnavailable  # it imports this module

        try:
            record = self._records.fold([name], now=self._now()).records.get(name)
            if record is None or record.state != "approved":
                return
            where = self._runs_of(name)
            where.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(where / request["request_id"], os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                os.write(fd, request["actor"].encode("utf-8", "backslashreplace")[:256])
            finally:
                os.close(fd)
        except (OSError, StateUnavailable) as exc:  # the run goes on: the count is for reading
            log.error("records: a run naming %s is not counted (%s)", name, exc)

    def _record_facts(self, name: str, rid: str) -> dict[str, Any]:
        """What the approver is shown of the note ``name``: its title, state, when it was approved
        and how many runs other than ``rid`` named it; ``problem`` when it cannot be read."""
        from .records_state import StateUnavailable  # it imports this module

        facts: dict[str, Any] = {"name": name, "title": "", "state": "", "approved_at": None}
        try:
            by = Counter(
                p.read_text("utf-8", "replace") or "unknown"
                for p in self._runs_of(name).glob("*")
                if p.name != rid
            )
            facts["runs"], facts["by"] = sum(by.values()), dict(by)
            record = self._records.fold([name], now=self._now()).records.get(name)
            if record is None:
                facts["problem"] = "there is no such note"
            elif record.state == "unreadable" or record.problems:
                facts["problem"] = "; ".join(record.problems) or "it cannot be read"
            else:
                facts["state"] = record.state
                facts["author"] = record.frontmatter.get("requesting_agent")
                facts["title"] = str(record.frontmatter.get("title", ""))
                sidecar = self._records.path / "decided" / "approved" / f"{name}.decision.json"
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    facts["approved_at"] = str(json.loads(sidecar.read_text("utf-8"))["decided_at"])
        except (StateUnavailable, OSError) as exc:
            facts.setdefault("runs", "unknown")
            facts["problem"] = f"the records cannot be read ({type(exc).__name__})"
        return {**facts, "said": record_said(facts)}

    def _records_refusal(
        self, request: Mapping[str, Any], params: Mapping[str, Any], reader: str | None = None
    ) -> tuple[str, str] | None:
        """(reason, message) why the records tree refuses ``request`` now, else None.  An agent
        ``reader`` is not told the name of a hold above its ceiling."""
        if self._records is None:
            return None
        from .records_state import StateUnavailable  # it imports this module

        action = request["action"]
        entry = next((a for a in self._view()["actions"] if a["action"] == action), None)
        if exemption(entry or {"action": action}):
            return None
        requires = (entry or {}).get("requires") or {}
        related = request.get("related")
        if requires.get("approved_record") and related is None:
            return "record-unlinked", f"{action}: name the approved record it carries out (related)"
        now = self._now()
        try:
            folded = self._records.fold([related] if related else [], now=now)
            why = list(
                folded.may_proceed(
                    None,
                    action=action,
                    request=request["request_id"],
                    recalls=False,
                    actor=request["actor"],
                )
            )
            record = folded.records.get(related) if related else None
            if requires.get("approved_record") and record and record.imported_approval:
                return (
                    "record-imported",
                    f"{action}: {related} was approved in a vault an import read, not by anyone "
                    "the broker saw: file a new note that names it, and a person approves that",
                )
            if related is not None:
                if requires.get("approved_record"):
                    if record is None or "decided/approved" not in record.dirs:
                        why.insert(0, f"{related} is not in decided/approved")
                    elif record.state != "approved" or record.type == "completion-request":
                        why.insert(0, f"{related} reads {record.state}")
                    elif record.problems:
                        why += record.problems
                held = record.held_by if record else folded.holds_on(related)
                why += [w for h in held if (w := f"held by {h}") not in why]
            why = [
                f"{self._hold_said(w[8:], reader, now)} ({folded.whose(w[8:], action=action)})"
                if w.startswith("held by ")
                else w
                for w in why
            ]
            why = list(dict.fromkeys(why))
            if why:
                return "record-held", f"{action}: {'; '.join(why)}"
            param = requires.get("deconflicted")
            if param is not None and not self._records.deconflicted(
                request["actor"], params.get(param), now=now
            ):
                return (
                    "deconfliction-missing",
                    f"{action}: {request['actor']} has no active ledger entry for this {param}",
                )
        except StateUnavailable as exc:
            return "records-state-unavailable", f"{action}: {exc}"
        return None

    def _hold_said(self, hold: str, reader: str | None, now: Any) -> str:
        """``held by <hold>``; its file name holds its title, so without it for an agent whose
        lowest ``tlp_ceiling`` (none declared: the lowest there is) is under the hold's label."""
        name = hold.rsplit("/", 1)[-1]
        if reader is None or not name.lower().endswith(".md"):
            return f"held by {hold}"
        with self._records.lock:
            if any(fm.get("requesting_agent") == reader for _, fm, _ in self._records.fronts(name)):
                return f"held by {hold}"
            summary = self._records.summaries([name], now=now).get(name)
        ceiling = min(
            (
                tlp.parse(g["tlp_ceiling"])
                for g in self._view().get("grants", [])
                if g["profile"] == reader and "tlp_ceiling" in g
            ),
            default=tlp.Label.CLEAR,
        )
        # a copy that cannot be read, or no note at all, has no label: the strictest one
        label = summary.label if summary else tlp.Label.RED
        if tlp.allows(ceiling, label.value):
            return f"held by {hold}"
        return "held by a hold above your ceiling"

    def _check_odd(self, actor: str, odd: str, lane: bool) -> None:
        """Raise for params :func:`storable` refused, counted against the call rate."""
        if odd:
            self._take_call(actor)
            reason = "lane-content-invalid" if lane else "invalid-params"
            raise _Refused("invalid", reason, f"params: {odd}")

    def _check_records(self, request: Mapping[str, Any], params: Mapping[str, Any]) -> None:
        """Raise :class:`_Refused` when the records tree refuses ``request``."""
        refusal = self._records_refusal(request, params, request["actor"])
        if refusal is not None:
            raise _Refused("denied", *refusal)

    def _refuse_by_records(
        self, caller: str, request: Mapping[str, Any], operation: str, spec: Any, **extra: Any
    ) -> None:
        """The audited refusal of an operation on a stored request."""
        reader = request["actor"] if caller == request["actor"] else None
        refusal = self._records_refusal(request, request["params"], reader)
        if refusal is None:
            return
        reason, message = refusal
        self._audit(
            caller,
            request["action"],
            operation,
            "denied",
            reason=reason,
            args=request["params"],
            spec=spec,
            request_id=request["request_id"],
            request_digest=request["digest"],
            **extra,
        )
        raise Denied(message, reason=reason)
