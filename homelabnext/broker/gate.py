# SPDX-License-Identifier: Apache-2.0
"""The risk gate in the live decision path (ADR-0054 step 5): configuration, the judgement of one
request, the emergency switch's file, and what the audit trail says afterwards.

:mod:`homelabnext.broker.risk` is the pure engine.  This module reads what the engine does not (the
policy file, the switch, the recent runs) and turns the engine's tier into what a broker does:

====================  ==========================================================
gate tier             enforced, for a caller the policy applies to
====================  ==========================================================
``auto``              runs
``auto_notify``       runs, and the operator is told (no notifier: held instead)
``needs_approval``    waits on the existing approval path
``operator_only``     refused, ``risk-operator-only``
====================  ==========================================================

**Mode.**  ``off`` (the default): no gate, nothing is read or recorded.  ``shadow``: every request
is judged and recorded, nothing changes.  ``enforce``: the table above, but only while the policy
file itself says ``mode: enforce`` too (a ``shadow`` policy keeps the gate in shadow; both are
switches, the policy's is the operator-merged one).  A policy that cannot be read under
``enforce`` is enforced with :data:`FALLBACK`, which holds more and relaxes nothing.

A request is judged again at ``run``.  Nothing here ever lifts a ``deny``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import threading
from collections import Counter, deque
from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

from homelabnext._yaml import load_unique

from . import risk
from .state import AUDIT_STAMP

log = logging.getLogger("homelabnext.broker.gate")

MODES = ("off", "shadow", "enforce")
#: the refusal reason of an ``operator_only`` request
OPERATOR_ONLY = "risk-operator-only"
#: the refusal reason when the gate itself fails while enforcing
GATE_ERROR = "risk-gate-error"
#: the window the rate limit counts over (s)
RATE_WINDOW_S = 3600.0
#: audit operations whose records carry the ``risk`` block of the request they are about
RECORDED_OPERATIONS = ("call", "submit", "run")
#: (request id, risk block) of the request this thread judged last
CURRENT: ContextVar[tuple[str, dict[str, Any]] | None] = ContextVar("hnx_broker_risk", default=None)

#: the test actions (docs/broker.md "The test actions"): the band the gate must score each into, the
#: tier it must give it, and the answer (outcome, reason) an enforcing gate gives it
CANARIES: Mapping[str, tuple[str, str, str, str]] = MappingProxyType(
    {
        "gate.canary-run": ("auto", "auto", "ok", ""),
        "gate.canary-hold": ("needs_approval", "needs_approval", "denied", "approval-required"),
        "gate.canary-never": ("auto", "operator_only", "denied", OPERATOR_ONLY),
    }
)
#: who asks for them: the login every automatic response uses
CANARY_CALLER = "profile:workflow-agents"
#: a full set of answers this old proves nothing any more (three rounds of 15 minutes)
CANARY_MAX_AGE_S = 45 * 60
#: a record stamped this far ahead of the reader's clock says that the clock was set back
CLOCK_SLACK = timedelta(minutes=1)
#: how much of the trail a verdict reads
VERDICT_WINDOW = timedelta(days=1)
#: the size of the page :func:`write_metrics` writes
METRICS_PAGE_BYTES = 4096

_REASON_MAX = 300
_REASONS_MAX = 32
_EXECUTING = ("execute", "privileged")

#: what an enforcing gate judges with when its policy cannot be read: the default weights and
#: bands, any attribute at 3 held, the default rate limit.  ``lockdown_exempt`` is filled per
#: request from the manifest's own ``risk.class``, so paging keeps working.
FALLBACK: dict[str, Any] = {
    "policy_id": "fallback",
    "mode": "enforce",
    "applies_to": [],
    "weights": dict.fromkeys(risk.ATTRIBUTES, 1),
    "bands": {"auto_max": 2, "notify_max": 5, "approve_max": 8},
    "attribute_floors": [
        {"attribute": name, "at_least": 3, "band": "approve"} for name in risk.ATTRIBUTES
    ],
    "overrides": [],
    "target_floors": [],
    "hard_deny": [],
    "rate": {"max_unapproved_per_action_per_hour": 6, "actions": {}},
    "lockdown_exempt": [],
}


@dataclass(frozen=True)
class RiskConfig:
    """``risk_policy``, ``risk_mode`` and ``risk_emergency_file`` (``hnx broker serve``'s
    ``--risk-*``).  Raises :class:`ValueError` for a combination that would silently do nothing."""

    policy: Path | None = None
    mode: str = "off"
    emergency_file: Path | None = None

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"risk_mode must be one of {', '.join(MODES)}")
        for name in ("policy", "emergency_file"):
            value = getattr(self, name)
            object.__setattr__(self, name, Path(value) if value else None)
        if self.mode != "off" and self.policy is None:
            raise ValueError(f"risk_mode {self.mode} needs risk_policy (--risk-policy)")
        if self.emergency_file is not None and not self.emergency_file.is_absolute():
            raise ValueError("risk_emergency_file must be an absolute path")


# ---------------------------------------------------------------- the emergency switch
def emergency_state(path: Path | None) -> bool | None:
    """True when the switch's file exists, False when it does not (or none is configured), None
    when that cannot be told (which counts as on)."""
    if path is None:
        return False
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


def emergency_on(path: Path, why: str = "", *, now: datetime | None = None) -> bool:
    """Create the switch's file (0600).  False when it already existed."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        os.fchmod(out.fileno(), 0o600)
        stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.write(f"{stamp} {why}".rstrip() + "\n")
    return True


def emergency_off(path: Path) -> bool:
    """Remove the switch's file.  False when it was not there; a directory is never removed."""
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            raise IsADirectoryError(f"{path} is a directory; remove it by hand")
        os.unlink(path)
    except FileNotFoundError:
        return False
    return True


# ---------------------------------------------------------------- one request
@dataclass(frozen=True)
class Judgement:
    """What the gate does with one request.  ``record`` is the audit trail's ``risk`` block."""

    record: dict[str, Any]
    #: True: the gate's verdict is the broker's
    enforced: bool = False
    #: for :func:`homelabnext.broker.decide`: None leaves the manifest's rule
    approval_required: bool | None = None
    #: the refusal reason of a request that must not run at all
    refuse: str | None = None
    #: tell the operator after it ran
    notify: bool = False

    def message(self, action: str) -> str:
        score = self.record.get("score")
        return (
            f"{action}: the risk gate says {self.record.get('tier')} "
            f"(score {'unknown' if score is None else score})"
        )


def _clip(texts: Iterable[str]) -> list[str]:
    return [str(t)[:_REASON_MAX] for t in texts][:_REASONS_MAX]


class RiskGate:
    """The configured gate of one broker.  The policy file and the switch are read on every
    judgement, so a changed file takes effect without a restart."""

    def __init__(self, config: RiskConfig) -> None:
        self.config = config
        self._parsed: tuple[str, risk.Policy | None, str | None] | None = None
        self._runs: dict[str, deque[float]] = {}  # action -> when it ran without an approval
        self.lock = threading.Lock()  # a rate count and the run it admits, as one

    # ------------------------------------------------------------ inputs
    def policy(self) -> tuple[risk.Policy | None, str | None, str | None]:
        """(policy, sha256 of the file, error code)."""
        try:
            raw = self.config.policy.read_bytes()
        except OSError:
            return None, None, "policy-unreadable"
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if self._parsed is None or self._parsed[0] != digest:
            try:
                doc = load_unique(self.config.policy, risk.PolicyError)
                self._parsed = (digest, risk.parse_policy(doc), None)
            except Exception:  # whatever is wrong with it, it is not a policy
                log.error("risk policy %s is not usable", self.config.policy, exc_info=True)
                self._parsed = (digest, None, "policy-invalid")
        return self._parsed[1], digest, self._parsed[2]

    def recent(self, action: str, now: float) -> int:
        seen = self._runs.get(action)
        if not seen:
            return 0
        while seen and seen[0] <= now - RATE_WINDOW_S:
            seen.popleft()
        return len(seen)

    def ran_unapproved(self, action: str, now: float) -> None:
        self._runs.setdefault(action, deque()).append(now)

    def seed(self, records_newest_first: Iterable[Mapping[str, Any]], now: float) -> None:
        """Refill the rate window from the audit trail after a restart."""
        times: dict[str, list[float]] = {}
        for rec in records_newest_first:
            try:
                at = _when(rec["at"]).timestamp()
            except (KeyError, ValueError, TypeError):
                continue
            if at <= now - RATE_WINDOW_S:
                break
            block = rec.get("risk")
            if rec.get("outcome") == "started" and block and not block.get("approval_used"):
                times.setdefault(rec["action"], []).append(at)
        for action, found in times.items():
            self._runs[action] = deque(sorted(found))

    # ------------------------------------------------------------ the judgement
    def judge(
        self,
        entry: Mapping[str, Any] | None,
        action: str,
        caller: str,
        *,
        existing: str,
        target: str | None,
        notifier: bool,
        now: float,
        held: bool = False,
        approved: bool = False,
    ) -> Judgement:
        """Judge one request.  ``entry`` is the manifest's action (None: it lists none),
        ``existing`` the broker's verdict without the gate (``allow``, ``needs-approval``,
        ``deny``), ``held`` a stored request already waiting for an approval, ``approved`` that a
        valid approval is about to be used."""
        policy, digest, error = self.policy()
        mode = self.config.mode
        if mode == "enforce" and policy is not None and policy.shadow:
            mode = "shadow"
        lockdown = emergency_state(self.config.emergency_file)
        declared = (entry or {}).get("risk")
        judged_by = policy if policy is not None else _fallback(action, declared)
        gated = policy is None or caller in policy.applies_to
        entry = entry or {}
        tier_of_broker = entry.get("tier")
        requires = entry.get("requires_approval", True) is not False
        lane_write = entry.get("handler") == risk.LANE_HANDLER and tier_of_broker == "write"
        recent = self.recent(action, now)
        got = risk.evaluate(
            judged_by,
            action,
            declared,
            recent_unapproved=recent,
            lockdown=lockdown,
            target=target,
            lane_write=lane_write,
            broker_tier=tier_of_broker,
            requires_approval=requires,
        )
        tier, extra = got.tier, []
        if policy is None:
            extra.append(f"{error}: judged by the built-in fallback")
            if tier_of_broker in _EXECUTING and tier != "operator_only":
                tier = "needs_approval"
                extra.append("fallback: an execute action is needs_approval")
        if tier == "auto_notify" and not notifier:
            tier = "needs_approval"
            extra.append("no notifier is configured: notify is needs_approval")

        if existing == "deny" or tier == "operator_only":
            gate = "deny"
        elif tier == "needs_approval":
            gate = "needs-approval"
        elif existing == "allow" or (policy is not None and declared.get("relaxable") is True):
            gate = "allow"
        else:
            gate = existing
        if not gated:
            gate = existing
        enforced = mode == "enforce" and gated
        verdict = gate if enforced else existing
        if held and verdict == "allow":
            verdict = "needs-approval"  # a request already waiting stays waiting
        if approved and verdict == "needs-approval":
            verdict = "allow"
        would = gate
        if (held or approved) and would == "needs-approval":
            would = existing

        record: dict[str, Any] = {
            "attributes": (
                {name: declared[name] for name in risk.ATTRIBUTES}
                if got.score is not None
                else None
            ),
            "weights": dict(judged_by.weights),
            "score": got.score,
            "computed_tier": got.computed_tier,
            "tier": tier,
            "reasons": _clip([*got.reasons, *extra]),
            "floors": _clip(got.applied_floors),
            "overrides": _clip(got.overrides),
            "rate_limit_hit": got.rate_limit_hit,
            "recent_unapproved": recent,
            "emergency": lockdown is not False,
            "mode": mode,
            "configured_mode": self.config.mode,
            "gated": gated,
            "enforced": enforced,
            "existing": existing,
            "gate": gate,
            "verdict": verdict,
            "would_differ": would != existing,
            "approval_used": approved,
            "notifier": notifier,
            "notice": False,
            "broker_tier": tier_of_broker,
            "requires_approval": requires,
            "relaxable": isinstance(declared, Mapping) and declared.get("relaxable") is True,
            "lane_write": lane_write,
            "policy_sha256": digest,
            "policy_error": error,
            "engine_version": risk.ENGINE_VERSION,
        }
        if target is not None:
            record["target"] = target
        if not enforced or existing == "deny":
            return Judgement(record, enforced=enforced)
        if gate == "deny":
            return Judgement(record, enforced=True, refuse=OPERATOR_ONLY)
        record["notice"] = tier == "auto_notify" and not approved
        required = None
        if gate == "needs-approval":
            required = True
        elif gate == "allow" and existing == "needs-approval":
            required = False  # relaxable, and the enforcing policy scores it low
        return Judgement(record, enforced=True, approval_required=required, notify=record["notice"])

    def broken(self, existing: str) -> Judgement:
        """What a failure of the gate itself means: refused while enforcing (fail closed), no
        effect otherwise."""
        enforced = self.config.mode == "enforce"
        record = {
            "tier": "operator_only",
            "score": None,
            "reasons": ["the gate failed; see the broker's log"],
            "mode": self.config.mode,
            "enforced": enforced,
            "existing": existing,
            "gate": "deny",
            "verdict": "deny" if enforced else existing,
            "would_differ": existing != "deny",
            "engine_version": risk.ENGINE_VERSION,
        }
        return Judgement(record, enforced=enforced, refuse=GATE_ERROR if enforced else None)


def _fallback(action: str, declared: Any) -> risk.Policy:
    exempt = isinstance(declared, Mapping) and declared.get("class") in risk.EXEMPT_CLASSES
    return risk.parse_policy({**FALLBACK, "lockdown_exempt": [action] if exempt else []})


# ---------------------------------------------------------------- reading the trail back
def _when(text: str) -> datetime:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def read_audit(
    path: Path, since: datetime | None = None, unread: list[str] | None = None
) -> list[dict[str, Any]]:
    """The records of ``path``, oldest first: a state directory, its ``audit/`` directory, or a
    file holding a JSON array (``hnx broker audit --json``) or one JSON record per line.  With
    ``since`` a directory's older records are not opened (a record's name starts with its time).
    The names of a directory's records that cannot be read are left out, and added to ``unread``."""
    path = Path(path)
    if path.is_dir():
        where = path / "audit" if (path / "audit").is_dir() else path
        first = since.astimezone(UTC).strftime(AUDIT_STAMP) if since else ""
        out = []
        # listdir, not glob: a directory this user may not list is an error, not an empty trail
        for name in sorted(n for n in os.listdir(where) if n.endswith(".json") and n >= first):
            try:
                doc = json.loads((where / name).read_text(encoding="utf-8"))
                _when(doc["at"])
            except FileNotFoundError:  # retention took it since the listing
                continue
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                if unread is not None:
                    unread.append(name)
                continue
            out.append(doc)
    else:
        text = path.read_text(encoding="utf-8")
        if text.lstrip().startswith("["):
            out = json.loads(text)
        else:
            out = [json.loads(line) for line in text.splitlines() if line.strip()]
    rows = [r for r in out if isinstance(r, dict) and isinstance(r.get("at"), str)]
    return sorted(rows, key=lambda r: r["at"])


def _judged(records: Iterable[Mapping[str, Any]]) -> Iterable[Mapping[str, Any]]:
    """One record per judgement: the first of each (request, operation)."""
    seen: set[tuple[str, str]] = set()
    for rec in records:
        rid, op = rec.get("request_id"), rec.get("operation")
        if op not in RECORDED_OPERATIONS or not rid or (rid, op) in seen:
            continue
        seen.add((rid, op))
        yield rec


def counters(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """``risk_decisions_total{tier,mode}`` and ``risk_would_differ_total`` over ``records``."""
    decisions: Counter[tuple[str, str]] = Counter()
    differ = 0
    for rec in _judged(records):
        block = rec.get("risk")
        if block:
            decisions[(block["tier"], block["mode"])] += 1
            differ += bool(block.get("would_differ"))
    return {
        "risk_decisions_total": [
            {"tier": tier, "mode": mode, "value": n}
            for (tier, mode), n in sorted(decisions.items())
        ],
        "risk_would_differ_total": differ,
    }


# ---------------------------------------------------------------- is the gate in the way?
def _unproven(action: str, rec: Mapping[str, Any]) -> str | None:
    """Why this answer does not show that the gate judged ``action`` by the site's policy."""
    block = rec.get("risk")
    if not block:
        return f"{action}: not judged by any gate"
    if block.get("policy_error") or not block.get("policy_sha256"):
        return f"{action}: judged without the policy ({block.get('policy_error') or 'gate failed'})"
    if not block.get("gated"):
        return f"{action}: the policy does not apply to {rec.get('caller')}"
    band, tier, _, _ = CANARIES[action]
    # both: a hold can also come from a missing notifier, which says nothing about the score
    if block.get("computed_tier") != band:
        return f"{action}: scored {block.get('score')} ({block.get('computed_tier')}), not {band}"
    if block.get("tier") != tier:
        return f"{action}: judged {block.get('tier')}, expected {tier}"
    if block.get("existing") != "allow":  # then an answer other than "runs" proves no gate
        return f"{action}: the manifest alone says {block.get('existing')}, expected allow"
    return None


def _unenforced(action: str, rec: Mapping[str, Any]) -> str | None:
    """Why this answer is not the one an enforcing gate gives ``action``."""
    _, _, outcome, reason = CANARIES[action]
    got = rec.get("reason") or rec.get("outcome")
    if (rec.get("outcome"), rec.get("reason") or "") != (outcome, reason):
        return f"{action}: answered {got}, expected {reason or outcome}"
    if not (rec.get("risk") or {}).get("enforced"):
        return f"{action}: answered {got}, but not by an enforcing gate"
    return None


def verdict(
    records: Iterable[Mapping[str, Any]],
    now: datetime,
    *,
    caller: str = CANARY_CALLER,
    unread: Iterable[str] = (),
) -> dict[str, Any]:
    """Whether the gate is really in the way, from the broker's own trail (``records``, oldest
    first) and nothing else.

    ``wired``: ``caller`` asked for all of :data:`CANARIES` over the socket in the last
    :data:`CANARY_MAX_AGE_S`, and the gate gave each its tier by the site's policy; true in shadow
    too.  ``enforcing``: each of those requests got the answer an enforcing gate gives it.
    ``not_wired`` and ``not_enforcing`` say why not.  ``mode``, ``policy_loaded`` and ``emergency``
    are what the newest request of any caller recorded, never what a setting claims.

    An answer that is still fresh proves nothing once something newer speaks against it: a later
    request the gate did not judge, or judged without the policy or (``enforcing``) in shadow; a
    record as young as a fresh set that cannot be read (its name is in ``unread``) or that is
    stamped ahead of ``now``, so the clock was set back.  Each makes the verdict no."""
    fresh = timedelta(seconds=CANARY_MAX_AGE_S)
    last: dict[str, Mapping[str, Any]] = {}
    newest: Mapping[str, Any] = {}
    judged: set[str | None] = set()
    ahead = 0
    for rec in records:
        at = _when(rec["at"])
        if at > now:  # a record written while this reads is seconds ahead at most
            ahead += now + CLOCK_SLACK < at <= now + fresh
            continue
        asked = (
            rec.get("action") in CANARIES
            and rec.get("operation") == "call"
            and rec.get("caller") == caller
            and rec.get("via")  # over the socket, as a response asks
            and rec.get("outcome") != "started"
        )
        if asked:
            last[rec["action"]] = rec
        rid = rec.get("request_id")
        if rec.get("risk"):
            newest = rec
            judged.add(rid)
        elif (
            rec.get("operation") in ("call", "submit")
            and rid not in judged
            # it reached the broker's decision (a transport's or a token's refusal does not), and a
            # gate that is on judges every one of those: it has been turned off
            and rec.get("request_digest")
            and not rec.get("token_id")
        ):
            newest = rec
    missing = [action for action in CANARIES if action not in last]
    oldest = None if missing else min((r["at"] for r in last.values()), key=_when)
    age = None if oldest is None else int((now - _when(oldest)).total_seconds())
    late = []
    if missing:
        late = [f"no answer to {', '.join(missing)} in the records read"]
    elif age >= CANARY_MAX_AGE_S:
        late = [f"the last full set is {age // 60} minutes old"]
    block = newest.get("risk") or {}
    since, until = ((now + d).astimezone(UTC).strftime(AUDIT_STAMP) for d in (-fresh, fresh))
    minutes = CANARY_MAX_AGE_S // 60
    if n := sum(since <= name <= until for name in unread):
        late.append(f"{n} record(s) of the last {minutes} minutes cannot be read")
    if ahead:
        late.append(f"{ahead} record(s) are stamped ahead of the clock: it was set back")
    shadowed = []
    if newest and not any(newest is rec for rec in last.values()):
        what = f"the last request ({newest['at']})"  # its action's name is the caller's own text
        if not block:
            late.append(f"{what} was not judged by any gate")
        elif block.get("policy_error") or not block.get("policy_sha256"):
            why = block.get("policy_error") or "gate failed"
            late.append(f"{what} was judged without the policy ({why})")
        elif block.get("mode") != "enforce":
            shadowed = [f"{what} was judged in mode {block.get('mode')}"]
    not_wired = late + [why for a, r in last.items() if (why := _unproven(a, r))]
    not_enforcing = late + shadowed
    not_enforcing += [why for a, r in last.items() if (why := _unenforced(a, r))]
    return {
        "mode": block.get("mode"),
        "policy_loaded": bool(block.get("policy_sha256")) and not block.get("policy_error"),
        "emergency": bool(block.get("emergency")),
        "judged_at": newest.get("at") if block else None,
        "canary_set_at": oldest,
        "canary_set_age_s": age,
        "wired": not not_wired,
        "enforcing": not not_enforcing,
        "not_wired": not_wired,
        "not_enforcing": not_enforcing,
    }


def verdict_text(got: Mapping[str, Any]) -> str:
    seen = (
        "no full set of test actions"
        if got["canary_set_at"] is None
        else f"last full set {got['canary_set_age_s'] // 60} min ago, {got['canary_set_at']}"
    )
    lines = [f"mode {got['mode'] or 'unknown (no judged request)'}"]
    for name in ("wired", "enforcing"):
        lines.append(f"{name}: {'yes' if got[name] else 'NO'} ({seen})")
        lines += [f"  {why}" for why in got[f"not_{name}"]]
    return "\n".join(lines)


def metrics_text(got: Mapping[str, Any], now: datetime) -> str:
    """The verdict as a page for the host exporter's textfile collector."""

    def at(text: str | None) -> int:
        return 0 if text is None else int(_when(text).timestamp())

    rows = (
        ("mode", "the gate's mode at its last judgement: 0 none, 1 shadow, 2 enforce",
         {"shadow": 1, "enforce": 2}.get(got["mode"], 0)),
        ("policy_loaded", "1: the last judgement used the site's policy", int(got["policy_loaded"])),
        ("emergency", "1: the emergency switch was on (or unreadable) at the last judgement",
         int(got["emergency"])),
        ("last_judged_timestamp_seconds", "when the gate last judged a request; 0: not in a day",
         at(got["judged_at"])),
        ("canary_set_timestamp_seconds",
         "since when all three test actions have been answered; 0: not in a day",
         at(got["canary_set_at"])),
        ("wired", "1: a fresh set of test actions, each judged into its tier", int(got["wired"])),
        ("enforcing", "1: a fresh set of test actions, each answered as an enforcing gate does",
         int(got["enforcing"])),
        ("export_timestamp_seconds", "when this was measured", int(now.timestamp())),
    )  # fmt: skip
    return "".join(
        f"# HELP hnx_broker_gate_{name} {text}\n# TYPE hnx_broker_gate_{name} gauge\n"
        f"hnx_broker_gate_{name} {value}\n"
        for name, text, value in rows
    )


def write_metrics(path: Path, text: str) -> None:
    """Put ``text`` into the existing file ``path``, in place.  The directory is the host exporter's
    and the broker's user may write this one file in it, so nothing can be renamed into place:
    the page has a fixed size (blank lines at the end) and goes out in one write, so that a reader
    never sees the end of an older, longer one."""
    data = text.encode("utf-8").ljust(METRICS_PAGE_BYTES, b"\n")
    fd = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if len(data) > METRICS_PAGE_BYTES or os.pwrite(fd, data, 0) != len(data):
            raise OSError(f"{path}: the page does not fit or was written in part")
    finally:
        os.close(fd)


_HELD = ("needs_approval", "operator_only")
#: decide()'s refusals: what the gate never lifts
_REFUSED_BEFORE = ("default-deny", "not-granted", "tier-exceeds-grant", "handler-missing")


def replay(
    records: Iterable[Mapping[str, Any]],
    policy: risk.Policy,
    *,
    since: datetime | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Judge the trail's past requests under ``policy``.  One request is one admission (``call``
    or ``submit``).  The declarations are the record's own, or ``manifest``'s when given (which
    also judges history from before the gate recorded anything).  The emergency switch is as
    recorded; the rate limit is counted over the replayed runs.  The notifier is assumed to be
    there.  Reads only."""
    listed = {a["action"]: a for a in (manifest or {}).get("actions", [])}
    runs: dict[str, deque[float]] = {}
    tiers: Counter[str] = Counter()
    flips: Counter[tuple[str, str, str]] = Counter()
    held: Counter[str] = Counter()
    seen: set[str] = set()
    skipped = 0
    for rec in records:
        rid, action = rec.get("request_id"), rec.get("action")
        if rec.get("operation") not in ("call", "submit") or not rid or rid in seen:
            continue
        at = _when(rec["at"])
        if since is not None and at < since:
            continue
        seen.add(rid)
        block = rec.get("risk") or {}
        entry = listed.get(action)
        if entry is not None:
            declared = entry.get("risk")
            broker_tier = entry.get("tier")
            requires = entry.get("requires_approval", True) is not False
            lane = entry.get("handler") == risk.LANE_HANDLER and broker_tier == "write"
        elif block.get("broker_tier"):
            attributes = block.get("attributes")
            declared = None if attributes is None else dict(attributes)
            broker_tier = block["broker_tier"]
            requires = block.get("requires_approval", True)
            lane = block.get("lane_write", False)
            if declared is not None:
                declared["relaxable"] = bool(block.get("relaxable"))
        else:
            skipped += 1  # nothing says what the action was
            continue
        if block.get("existing") == "deny" or (not block and rec.get("reason") in _REFUSED_BEFORE):
            skipped += 1  # refused before the gate: no policy changes that
            continue
        now = at.timestamp()
        window = runs.setdefault(action, deque())
        while window and window[0] <= now - RATE_WINDOW_S:
            window.popleft()
        got = risk.evaluate(
            policy,
            action,
            declared,
            recent_unapproved=len(window),
            lockdown=bool(block.get("emergency")),
            target=block.get("target"),
            lane_write=lane,
            broker_tier=broker_tier,
            requires_approval=requires,
        )
        tiers[got.tier] += 1
        if got.tier not in _HELD:
            window.append(now)
        else:
            held[action] += 1
        before = block.get("tier")
        if before is not None and before != got.tier:
            flips[(action, before, got.tier)] += 1
    return {
        "policy_id": policy.policy_id,
        "requests": sum(tiers.values()),
        "skipped": skipped,
        "tiers": {tier: tiers.get(tier, 0) for tier in risk.TIERS},
        "flips": [
            {"action": a, "recorded": b, "replayed": c, "count": n}
            for (a, b, c), n in flips.most_common()
        ],
        "most_held": [{"action": a, "count": n} for a, n in held.most_common(10)],
    }


def replay_text(result: Mapping[str, Any]) -> str:
    tiers = result["tiers"]
    lines = [
        f"policy {result['policy_id']}: {result['requests']} requests judged, "
        f"{result['skipped']} skipped",
        f"  auto {tiers['auto']}  notify {tiers['auto_notify']}  "
        f"approval {tiers['needs_approval']}  denied {tiers['operator_only']}",
        "flips against the recorded tier:" if result["flips"] else "no tier flips",
    ]
    lines += [
        f"  {f['action']}  {f['recorded']} -> {f['replayed']}  x{f['count']}"
        for f in result["flips"]
    ]
    lines.append("held most:" if result["most_held"] else "nothing would be held")
    lines += [f"  {h['action']}  x{h['count']}" for h in result["most_held"]]
    return "\n".join(lines)


def counters_text(result: Mapping[str, Any]) -> str:
    lines = [
        f'risk_decisions_total{{tier="{r["tier"]}",mode="{r["mode"]}"}} {r["value"]}'
        for r in result["risk_decisions_total"]
    ]
    return "\n".join([*lines, f"risk_would_differ_total {result['risk_would_differ_total']}"])
