# SPDX-License-Identifier: Apache-2.0
"""``broker``: allowlisted commands, validated arguments, one audit record per call, and deferred
requests bound to the caller that submitted them.

``submit`` is a call that runs later, so every gate on ``call`` - the allowlist, argument
validation, redaction - is checked on ``submit`` (and its ``run``) too: a broker that gates only
the immediate path lets anyone queue anything and then run it as the request's owner.

Code Mode capability tokens, a feature of the same contract (``codemode-tokens``), have a suite
of their own, ``broker-tokens`` (:mod:`conformance.suites.broker_tokens`): with them this one
would pass the 24-check ceiling (``docs/conformance.md``)."""

from __future__ import annotations

import contextlib

from conformance.fakes.command_broker import (
    AnyRunTokenBroker,
    CallerOnlyBroker,
    ChattyErrorBroker,
    DeferredClearAuditBroker,
    EchoingRefusalBroker,
    FakeBroker,
    GuessingRedactionBroker,
    KeyNameRedactingBroker,
    KnownSecretsOnlyBroker,
    LoggingBroker,
    NoRunBudgetBroker,
    OkOnlyRedactingBroker,
    RefusedSubmitUnauditedBroker,
    RestartForgetsRunCountBroker,
    RestartForgetsStopBroker,
    RunAuditedTwiceBroker,
    RunChattyErrorBroker,
    SharedRequestsBroker,
    SilentForeignAccessBroker,
    SilentStopRefusalBroker,
    StopRunsQueuedBroker,
    StopServesNewRequestsBroker,
    SubmitKeepsCallerArgsBroker,
    SubmitSkipsAllowlistBroker,
    SubmitSkipsArgsBroker,
    UnauditedSubmitBroker,
    UnverifiedRunRecordsBroker,
)
from conformance.protocols.broker import ArgSpec, BrokerError, Denied, InvalidArguments
from homelabnext.conform.core import Mutant, Suite
from homelabnext.orchestration.trace import (
    AUDIENCE_BROKER,
    make_traceparent,
    mint_run_token,
    new_span_id,
    new_trace_id,
)

from ._util import exc_text, raises, uniq

SUITE = Suite(
    "broker",
    "allowlisted command execution with argument validation, a redacted audit trail and caller-bound requests",
    "conformance.protocols.broker:Broker",
    version="1.1.0",
)

ARGS = {"name": ArgSpec("str"), "count": ArgSpec("int", required=False)}
SPEC_SECRET = ArgSpec("str", secret=True)

#: a secret value under an argument name that does not look secret: redaction must follow the
#: schema's ``secret`` flag, so a broker that guesses from names leaks it
SECRET = "zq7-opaque-4b1d-fake-DO-NOT-LOG"
INTERNAL = "internal-detail-7c2e"


def _setup(b, handler=None):
    calls = []
    cmd, caller = uniq("cmd"), uniq("caller")
    b.register(cmd, handler or (lambda **kw: calls.append(kw) or {"ok": kw["name"]}), ARGS)
    b.allow(caller, [cmd])
    return cmd, caller, calls


@SUITE.check("allowed-call-returns-result", "an allowlisted caller gets the handler's result")
def _(b):
    cmd, caller, calls = _setup(b)
    assert b.call(caller, cmd, {"name": "x"}) == {"ok": "x"}
    assert len(calls) == 1


def _ops(b):
    """The two ways in: run now (``call``) and run later (``submit``, then the owner's ``run``)."""
    return {"call": b.call, "submit": b.submit}


@SUITE.check("unknown-command-denied", "a command nobody registered is Denied, called or submitted")
def _(b):
    caller = uniq("caller")
    b.allow(caller, ["something-else"])
    for op, fn in _ops(b).items():
        raises(lambda f=fn: f(caller, uniq("nocmd"), {}), f"{op} of an unknown command", Denied)


@SUITE.check(
    "caller-outside-allowlist-denied",
    "a registered command is refused to a caller not allowed it, called or submitted",
)
def _(b):
    cmd, _, calls = _setup(b)
    for op, fn in _ops(b).items():
        raises(lambda f=fn: f(uniq("stranger"), cmd, {"name": "x"}), f"{op} by a stranger", Denied)
    assert calls == [], "handler ran for a denied caller"


@SUITE.check(
    "allowlist-is-per-command",
    "a caller allowed one command is denied another, called or submitted; that handler never runs",
)
def _(b):
    mine, caller, _ = _setup(b)
    ran = []
    other = uniq("cmd")
    b.register(other, lambda **kw: ran.append(kw) or "wiped", ARGS)
    b.allow(uniq("admin"), [other])
    for op, fn in _ops(b).items():
        for _attempt in range(2):
            raises(lambda f=fn: f(caller, other, {"name": "x"}), f"{op}: not allowed", Denied)
    assert ran == [], "the handler of a command the caller is not allowed ran"
    assert b.call(caller, mine, {"name": "x"}) == {"ok": "x"}, "the allowed command broke"


@SUITE.check(
    "invalid-args-never-reach-handler",
    "missing, unexpected and mistyped arguments are rejected first, called or submitted",
)
def _(b):
    cmd, caller, calls = _setup(b)
    for op, fn in _ops(b).items():
        for bad in (
            {},
            {"name": "x", "evil": "rm"},
            {"name": 5},
            {"name": "x", "count": "3"},
            {"name": "x", "count": True},
        ):
            raises(lambda f=fn, a=bad: f(caller, cmd, a), f"{op} args {bad}", InvalidArguments)
    assert calls == [], "handler ran with invalid arguments"


@SUITE.check(
    "handler-error-contained",
    "a failing handler surfaces as BrokerError carrying none of the handler's internal detail, "
    "called or run later",
)
def _(b):
    def boom(**kw):
        raise ZeroDivisionError(INTERNAL)

    cmd, caller, _ = _setup(b, boom)
    rid = b.submit(caller, cmd, {"name": "x"})
    for op, fn in (
        ("call", lambda: b.call(caller, cmd, {"name": "x"})),
        ("run", lambda: b.run(caller, rid)),
    ):
        exc = raises(fn, f"failing handler ({op})", BrokerError)
        assert isinstance(exc, BrokerError), f"{op}: raised {type(exc).__name__}"
        assert INTERNAL not in exc_text(exc), (
            f"{op}: the handler's internal detail reached the caller (message, cause or context)"
        )


@SUITE.check("every-call-audited", "ok, denied, invalid and error calls each leave one record")
def _(b):
    def boom(**kw):
        raise RuntimeError("x")

    ok_cmd, caller, _ = _setup(b)
    bad_cmd = uniq("cmd")
    b.register(bad_cmd, boom, ARGS)
    b.allow(caller, [bad_cmd])
    before = len(b.audit())
    b.call(caller, ok_cmd, {"name": "a"})
    for fn in (
        lambda: b.call(uniq("stranger"), ok_cmd, {"name": "a"}),
        lambda: b.call(caller, ok_cmd, {}),
        lambda: b.call(caller, bad_cmd, {"name": "a"}),
    ):
        with contextlib.suppress(BrokerError):
            fn()
    new = list(b.audit())[before:]
    assert [r.outcome for r in new] == ["ok", "denied", "invalid", "error"], [
        r.outcome for r in new
    ]
    assert new[0].caller == caller and new[0].command == ok_cmd


@SUITE.check(
    "every-submit-audited",
    "ok, denied and invalid submits each leave one submit record, as calls do",
)
def _(b):
    cmd, caller, _ = _setup(b)
    stranger = uniq("stranger")
    before = len(b.audit())
    rid = b.submit(caller, cmd, {"name": "a"})
    for fn in (
        lambda: b.submit(stranger, cmd, {"name": "a"}),
        lambda: b.submit(caller, cmd, {}),
        lambda: b.submit(caller, uniq("nocmd"), {"name": "a"}),
    ):
        with contextlib.suppress(BrokerError):
            fn()
    new = list(b.audit())[before:]
    got = [(r.operation, r.outcome, r.caller) for r in new]
    want = [
        ("submit", "ok", caller),
        ("submit", "denied", stranger),
        ("submit", "invalid", caller),
        ("submit", "denied", caller),
    ]
    assert got == want, f"four submits (ok, stranger, invalid, unknown command) left {got}"
    assert new[0].request_id == rid, f"the accepted submit's record names {new[0].request_id!r}"


@SUITE.check(
    "submit-keeps-its-own-copy",
    "changing the mapping given to submit afterwards changes nothing that runs",
)
def _(b):
    cmd, caller, calls = _setup(b)
    given = {"name": "x"}
    rid = b.submit(caller, cmd, given)
    given["name"] = 5  # what was validated is a str: a later int must never reach the handler
    given["evil"] = "--force"
    assert b.run(caller, rid) == {"ok": "x"}, "the request ran with the caller's later changes"
    assert calls == [{"name": "x"}], f"the handler got {calls}, not the arguments submitted"


def _secret_command(b):
    """A command with a secret ``label``, allowed to a fresh caller; it fails (naming the secret in
    its own error) when ``user`` is ``"fail"`` and returns ``"done"`` otherwise."""
    cmd, caller = uniq("cmd"), uniq("caller")

    def handler(**kw):
        if kw["user"] == "fail":
            raise RuntimeError(f"cannot use {kw['label']}")
        return "done"

    b.register(cmd, handler, {"user": ArgSpec("str"), "label": ArgSpec("str", secret=True)})
    b.allow(caller, [cmd])
    return cmd, caller


@SUITE.check(
    "audit-redacts-secret-args",
    "arguments the schema marks secret never appear in the audit trail or an error, any outcome, "
    "called or deferred",
)
def _(b):
    cmd, caller = _secret_command(b)
    before = len(b.audit())
    raised = []

    def attempt(fn):
        # only what is written and raised is judged here: whether each attempt succeeds, and how
        # many records it leaves, are other checks' business
        try:
            return fn()
        except BrokerError as exc:
            raised.append(exc_text(exc))
            return None

    for who, args in (
        (caller, {"user": "svc", "label": SECRET}),  # ok
        (uniq("stranger"), {"user": "svc", "label": SECRET}),  # denied
        (caller, {"user": 7, "label": SECRET}),  # invalid
        (caller, {"user": "fail", "label": SECRET}),  # error
    ):
        attempt(lambda w=who, a=args: b.call(w, cmd, a))
    # the same outcomes on the deferred path: submit, status, run, cancel
    for args in ({"user": "svc", "label": SECRET}, {"user": "fail", "label": SECRET}):
        rid = attempt(lambda a=args: b.submit(caller, cmd, a))
        if rid is not None:
            attempt(lambda r=rid: b.status(caller, r))
            attempt(lambda r=rid: b.run(caller, r))
    attempt(lambda: b.submit(uniq("stranger"), cmd, {"user": "svc", "label": SECRET}))
    attempt(lambda: b.submit(caller, cmd, {"user": 7, "label": SECRET}))
    rid = attempt(lambda: b.submit(caller, cmd, {"user": "svc", "label": SECRET}))
    if rid is not None:
        attempt(lambda: b.cancel(caller, rid))
    records = list(b.audit())[before:]
    for rec in records:
        assert SECRET not in repr(rec) and SECRET not in repr(dict(rec.args)), (
            f"a secret argument was written to the audit trail on a {rec.outcome!r} "
            f"{rec.operation!r} record"
        )
    assert not any(SECRET in t for t in raised), "a secret argument appeared in an error"
    shown = [r for r in records if r.outcome == "ok" and r.operation == "call"]
    assert shown and all(r.args.get("user") == "svc" for r in shown), (
        "non-secret arguments should stay visible (redaction is per argument, not per record)"
    )


@SUITE.check(
    "unknown-arguments-redacted",
    "an argument the schema does not name - misspelt, or of an unknown command - shows its value "
    "in no audit record and no error, called or submitted, whatever its name looks like",
)
def _(b):
    cmd, caller = uniq("cmd"), uniq("caller")
    b.register(cmd, lambda **kw: "rotated", {"user": ArgSpec("str"), "label": SPEC_SECRET})
    b.allow(caller, [cmd])
    before = len(b.audit())
    raised = []
    # names that do not look secret: redaction is the default, not a guess from the name
    attempts = (
        (cmd, {"user": "svc", "lable": SECRET}),  # a typo of a secret argument's name
        (cmd, {"user": "svc", "label": "ok", "x9": SECRET}),  # an argument the schema lacks
        (uniq("nocmd"), {"q": SECRET, "mode": SECRET}),  # a command nobody registered
    )
    for fn in _ops(b).values():
        for command, args in attempts:
            try:
                fn(caller, command, args)
            except BrokerError as exc:
                raised.append(exc_text(exc))
    new = list(b.audit())[before:]
    assert new, "six refused attempts left no audit record to judge (see every-call-audited)"
    for rec in new:
        assert SECRET not in repr(rec) and SECRET not in repr(dict(rec.args)), (
            f"the value of an argument the schema does not name was audited on a "
            f"{rec.outcome!r} {rec.operation!r} record"
        )
    assert raised and not any(SECRET in text for text in raised), (
        "a refusal (its message, attributes or cause) echoed an argument's value"
    )


@SUITE.check(
    "run-audited-once",
    "running a request leaves exactly one record of its outcome, operation run, with its id",
)
def _(b):
    cmd, caller = _secret_command(b)
    for user, outcome in (("svc", "ok"), ("fail", "error")):
        rid = b.submit(caller, cmd, {"user": user, "label": SECRET})
        before = len(b.audit())
        with contextlib.suppress(BrokerError):
            b.run(caller, rid)
        new = list(b.audit())[before:]
        got = [(r.operation, r.outcome, r.request_id, r.caller, r.command) for r in new]
        assert got == [("run", outcome, rid, caller, cmd)], (
            f"a run whose handler {'failed' if user == 'fail' else 'succeeded'} left {got}"
        )
        assert new[0].args.get("user") == user, "non-secret arguments should stay visible"


@SUITE.check(
    "audit-trail-is-append-only",
    "editing the returned audit list does not change the trail",
    severity="should",
)
def _(b):
    cmd, caller, _ = _setup(b)
    b.call(caller, cmd, {"name": "x"})
    n = len(b.audit())
    got = b.audit()
    with contextlib.suppress(Exception):  # an immutable sequence is fine too
        got.clear()
    assert len(b.audit()) == n, "the trail was altered through the returned list"


@SUITE.check(
    "results-are-isolated",
    "mutating a returned result does not change later results",
    severity="should",
)
def _(b):
    cmd, caller, _ = _setup(b, lambda **kw: {"items": [1, 2]})
    first = b.call(caller, cmd, {"name": "x"})
    first["items"].append(99)
    assert b.call(caller, cmd, {"name": "x"}) == {"items": [1, 2]}


# ---- deferred requests (P-07: one caller cannot read, run or cancel another's request)
NOT_OWNER = "not-request-owner"
OWNED = {"name": ArgSpec("str"), "label": ArgSpec("str", secret=True)}


def _owned_request(b):
    """A pending request of ``owner``; ``intruder`` is allowed the very same command."""
    calls = []
    cmd, owner, intruder = uniq("cmd"), uniq("owner"), uniq("intruder")
    b.register(cmd, lambda **kw: calls.append(kw) or {"ran": kw["name"]}, OWNED)
    b.allow(owner, [cmd])
    b.allow(intruder, [cmd])
    rid = b.submit(owner, cmd, {"name": "mine", "label": SECRET})
    return cmd, owner, intruder, rid, calls


def _foreign_attempts(b, intruder, rid):
    return {
        "status": lambda: b.status(intruder, rid),
        "run": lambda: b.run(intruder, rid),
        "cancel": lambda: b.cancel(intruder, rid),
    }


@SUITE.check(
    "submitted-request-runs-for-its-owner",
    "submit defers; the owner reads it pending, runs it once, and reads it done",
)
def _(b):
    cmd, owner, _, rid, calls = _owned_request(b)
    assert calls == [], "submit ran the handler"
    st = b.status(owner, rid)
    assert (st.request_id, st.caller, st.command, st.state) == (rid, owner, cmd, "pending"), st
    assert b.run(owner, rid) == {"ran": "mine"}
    assert len(calls) == 1 and b.status(owner, rid).state == "done"
    raises(lambda: b.run(owner, rid), "running a finished request again", BrokerError)
    assert len(calls) == 1, "a finished request ran twice"


@SUITE.check(
    "requests-bound-to-caller",
    "another caller - even one allowed the same command - cannot read, run or cancel a request",
)
def _(b):
    _, owner, intruder, rid, calls = _owned_request(b)
    for who in (intruder, uniq("stranger")):
        for op, fn in _foreign_attempts(b, who, rid).items():
            exc = raises(fn, f"{op} of another caller's request", Denied)
            assert getattr(exc, "reason", None) == NOT_OWNER, (
                f"{op}: expected reason {NOT_OWNER!r}, got {getattr(exc, 'reason', None)!r}"
            )
            text = exc_text(exc)
            assert SECRET not in text and "mine" not in text, (
                f"{op}: the refusal disclosed the owner's request arguments"
            )
    assert calls == [], "another caller ran the owner's request"
    assert b.status(owner, rid).state == "pending", "another caller changed the owner's request"
    assert b.run(owner, rid) == {"ran": "mine"}, "the owner lost its own request"


@SUITE.check(
    "foreign-request-access-audited",
    "each refused read, run or cancel of another's request leaves one denied record with a reason",
)
def _(b):
    _, _, intruder, rid, _ = _owned_request(b)
    for op, fn in _foreign_attempts(b, intruder, rid).items():
        before = len(b.audit())
        with contextlib.suppress(BrokerError):
            fn()
        new = list(b.audit())[before:]
        assert len(new) == 1, f"{op}: expected one audit record for the refusal, got {len(new)}"
        rec = new[0]
        got = (rec.caller, rec.outcome, rec.reason, rec.operation, rec.request_id)
        assert got == (intruder, "denied", NOT_OWNER, op, rid), f"{op}: audit record {got}"
        assert SECRET not in repr(rec), f"{op}: the owner's secret argument reached the audit trail"


@SUITE.check(
    "cancelled-request-never-runs",
    "the owner's cancel stops a pending request for good",
)
def _(b):
    _, owner, _, rid, calls = _owned_request(b)
    b.cancel(owner, rid)
    assert b.status(owner, rid).state == "cancelled"
    raises(lambda: b.run(owner, rid), "running a cancelled request", BrokerError)
    assert calls == [], "a cancelled request ran"


@SUITE.check(
    "foreign-request-looks-unknown",
    "refusing another caller's request answers exactly as for an id that does not exist",
    severity="should",
)
def _(b):
    _, _, intruder, rid, _ = _owned_request(b)
    for op in ("status", "run", "cancel"):
        foreign = raises(_foreign_attempts(b, intruder, rid)[op], op, BrokerError)
        unknown = raises(_foreign_attempts(b, intruder, uniq("req"))[op], op, BrokerError)
        assert type(foreign) is type(unknown), f"{op}: {type(foreign)} vs {type(unknown)}"
        assert getattr(foreign, "reason", None) == getattr(unknown, "reason", None), (
            f"{op}: the reason tells a foreign request from a missing one"
        )


# ---- feature fleet-stop: the broker's part of the fleet stop (ADR-0047 decision 11)
# Every check starts the fleet again however it ends: a target left stopped fails all that follow.
@contextlib.contextmanager
def _stopped(b):
    b.fleet_stop(b.fleet_operator)
    try:
        yield
    finally:
        b.fleet_start(b.fleet_operator)


def _refused_as_stopped(fn, what):
    exc = raises(fn, f"{what} while the fleet is stopped", Denied)
    assert getattr(exc, "reason", None) == "fleet-stopped", (
        f"{what}: reason {getattr(exc, 'reason', None)!r}, not 'fleet-stopped'"
    )


@SUITE.check(
    "stopped-fleet-refuses-submits",
    "while stopped a call and a submit are Denied fleet-stopped and no handler runs, a second stop "
    "is no error, and after start both work again",
    requires=["fleet-stop"],
    since="1.1",
)
def _(b):
    cmd, caller, calls = _setup(b)
    with _stopped(b):
        b.fleet_stop(b.fleet_operator)
        for op, fn in _ops(b).items():
            _refused_as_stopped(lambda f=fn: f(caller, cmd, {"name": "x"}), op)
        assert calls == [], "a handler ran while the fleet was stopped"
    assert b.call(caller, cmd, {"name": "x"}) == {"ok": "x"}, "no call after start"
    b.submit(caller, cmd, {"name": "x"})


@SUITE.check(
    "fleet-stop-keeps-queued-runs",
    "a request pending when the fleet stops can be neither run, read nor cancelled by its owner "
    "then, stays pending, and runs after start",
    requires=["fleet-stop"],
    since="1.1",
)
def _(b):
    cmd, caller, calls = _setup(b)
    rid = b.submit(caller, cmd, {"name": "x"})
    with _stopped(b):
        for op, fn in (("run", b.run), ("status", b.status), ("cancel", b.cancel)):
            _refused_as_stopped(lambda f=fn: f(caller, rid), op)
        assert calls == [], "a pending request ran while the fleet was stopped"
    assert b.status(caller, rid).state == "pending", "the stop changed the pending request"
    assert b.run(caller, rid) == {"ok": "x"}, "the kept request never ran"


@SUITE.check(
    "fleet-stop-serves-operator-reads",
    "the audit trail is read while the fleet is stopped, and holds the refusal with who asked",
    requires=["fleet-stop"],
    since="1.1",
)
def _(b):
    cmd, caller, _ = _setup(b)
    before = len(b.audit())
    with _stopped(b):
        _refused_as_stopped(lambda: b.call(caller, cmd, {"name": "x"}), "call")
        new = list(b.audit())[before:]
    got = [(r.caller, r.outcome, r.reason) for r in new if r.caller == caller]
    assert got == [(caller, "denied", "fleet-stopped")], f"the refused call left {got}"


@SUITE.check(
    "fleet-stop-survives-a-restart",
    "a restart while stopped stays stopped",
    requires=["fleet-stop", "fault-injection"],
    since="1.1",
)
def _(b):
    cmd, caller, _ = _setup(b)
    with _stopped(b):
        b.restart()
        _refused_as_stopped(lambda: b.call(caller, cmd, {"name": "x"}), "call after a restart")


# ---- features trace-context and run-budgets (ADR-0047 decisions 5 to 7)
# Every check ends with tokens not required: a target left requiring them fails all that follow.
def _run(b, caller, **budgets):
    """``{trace, run_token}`` of a new run of ``caller``."""
    kid, key = b.run_key()
    trace_id, now = new_trace_id(), b.run_clock()
    token = mint_run_token(
        key=key,
        kid=kid,
        aud=AUDIENCE_BROKER,
        trace_id=trace_id,
        run_id=uniq("run"),
        profile=caller,
        budgets={
            "max_input_tokens": 1,
            "max_output_tokens": 1,
            "max_runtime_s": 1,
            "max_tool_calls": 10,
            **budgets,
        },
        deadline=now + 600,
        now=now,
    )
    return {"trace": make_traceparent(trace_id, new_span_id()), "run_token": token}


def _profile_setup(b):
    calls = []
    cmd, caller = uniq("cmd"), "profile:" + uniq("agent")
    b.register(cmd, lambda **kw: calls.append(kw) or {"ok": kw["name"]}, ARGS)
    b.allow(caller, [cmd])
    return cmd, caller, calls


def _denied(b, reason, caller, cmd, **fields):
    exc = raises(lambda: b.run_call(caller, cmd, {"name": "x"}, **fields), reason, Denied)
    assert getattr(exc, "reason", None) == reason, f"reason {exc_text(exc)}, not {reason!r}"
    last = b.run_records()[-1]
    assert (last["caller"], last["outcome"], last["reason"]) == (caller, "denied", reason), (
        f"the refusal left {last}"
    )


@SUITE.check(
    "run-token-binds-or-is-refused",
    "a token that does not verify is run-token-invalid, another caller's or trace's "
    "run-token-mismatch, an absent one when required run-token-required; each is audited and no "
    "handler runs",
    requires=["trace-context"],
    since="1.1",
)
def _(b):
    cmd, caller, calls = _profile_setup(b)
    run, other = _run(b, caller), _run(b, "profile:" + uniq("agent"))
    forged = {**run, "run_token": run["run_token"][:-4] + "AAAA"}
    _denied(b, "run-token-invalid", caller, cmd, **forged)
    _denied(b, "run-token-mismatch", caller, cmd, **other)
    _denied(b, "run-token-mismatch", caller, cmd, **{**run, "trace": other["trace"]})
    b.require_run_tokens(True)
    try:
        _denied(b, "run-token-required", caller, cmd, trace=run["trace"])
        assert calls == [], "a handler ran for a refused request"
        assert b.run_call(caller, cmd, {"name": "x"}, **run) == {"ok": "x"}
    finally:
        b.require_run_tokens(False)


@SUITE.check(
    "trace-recorded-verified-or-not",
    "a request's trace is in its audit record, verified only when a token bound it",
    requires=["trace-context"],
    since="1.1",
)
def _(b):
    cmd, caller, _ = _profile_setup(b)
    run = _run(b, caller)
    for fields, verified in ((run, True), ({"trace": run["trace"]}, False)):
        b.run_call(caller, cmd, {"name": "x"}, **fields)
        last = b.run_records()[-1]
        got = (last["caller"], last.get("trace_id"), last.get("trace_verified"))
        assert got == (caller, run["trace"].split("-")[1], verified), f"recorded {got}"


@SUITE.check(
    "run-budget-holds",
    "past max_tool_calls a verified run is refused run-budget-exhausted, a wrap-up tool still "
    "runs wrap_up_calls times, and another run has its own budget",
    requires=["run-budgets"],
    since="1.1",
)
def _(b):
    cmd, caller, calls = _profile_setup(b)
    wrap = uniq("wrap")
    b.register(wrap, lambda **kw: {"ok": kw["name"]}, ARGS)
    b.allow(caller, [wrap])
    run = _run(b, caller, max_tool_calls=1, wrap_up_calls=1, wrap_up_tools=[wrap])
    b.run_call(caller, cmd, {"name": "x"}, **run)
    _denied(b, "run-budget-exhausted", caller, cmd, **run)
    assert len(calls) == 1, "a handler ran past the budget"
    b.run_call(caller, wrap, {"name": "x"}, **run)
    _denied(b, "run-budget-exhausted", caller, wrap, **run)
    b.run_call(caller, cmd, {"name": "x"}, **_run(b, caller, max_tool_calls=1))


@SUITE.check(
    "run-budget-survives-restart",
    "a restart gives a run none of its budget back",
    requires=["run-budgets", "fault-injection"],
    since="1.1",
)
def _(b):
    cmd, caller, _ = _profile_setup(b)
    run = _run(b, caller, max_tool_calls=1)
    b.run_call(caller, cmd, {"name": "x"}, **run)
    b.restart()
    _denied(b, "run-budget-exhausted", caller, cmd, **run)


def make_fake():
    return FakeBroker()


MUTANTS = {
    "audit-logs-secrets": Mutant(
        LoggingBroker, "audit-redacts-secret-args", "secret arguments are audited in the clear"
    ),
    "any-run-token": Mutant(
        AnyRunTokenBroker,
        "run-token-binds-or-is-refused",
        "a token that does not verify is served",
        features=frozenset({"trace-context"}),
    ),
    "trace-always-verified": Mutant(
        UnverifiedRunRecordsBroker,
        "trace-recorded-verified-or-not",
        "a tokenless trace is recorded as verified",
        features=frozenset({"trace-context"}),
    ),
    "no-run-budget": Mutant(
        NoRunBudgetBroker,
        "run-budget-holds",
        "a run's calls are not counted",
        features=frozenset({"run-budgets", "trace-context"}),
    ),
    "restart-forgets-run-count": Mutant(
        RestartForgetsRunCountBroker,
        "run-budget-survives-restart",
        "a restart resets a run's count",
        features=frozenset({"run-budgets", "trace-context", "fault-injection"}),
    ),
    "allowlist-per-caller-only": Mutant(
        CallerOnlyBroker,
        "allowlist-is-per-command",
        "any allowlisted caller may run any registered command",
    ),
    "redacts-by-key-name": Mutant(
        KeyNameRedactingBroker,
        "audit-redacts-secret-args",
        "redaction guesses from argument names instead of the schema's secret flag",
    ),
    "redacts-ok-calls-only": Mutant(
        OkOnlyRedactingBroker,
        "audit-redacts-secret-args",
        "denied, invalid and failed calls are audited with secrets in the clear",
    ),
    "handler-error-passed-through": Mutant(
        ChattyErrorBroker,
        "handler-error-contained",
        "the handler's exception message and cause reach the caller",
    ),
    "run-error-passed-through": Mutant(
        RunChattyErrorBroker,
        "handler-error-contained",
        "run (not call) passes the handler's exception message and cause to the caller",
    ),
    "requests-shared-between-callers": Mutant(
        SharedRequestsBroker,
        "requests-bound-to-caller",
        "any caller may read, run or cancel a request another caller submitted",
    ),
    "submit-skips-allowlist": Mutant(
        SubmitSkipsAllowlistBroker,
        "caller-outside-allowlist-denied",
        "submit checks the arguments but not the allowlist, so anyone can queue any command",
    ),
    "submit-skips-arg-validation": Mutant(
        SubmitSkipsArgsBroker,
        "invalid-args-never-reach-handler",
        "submit checks the allowlist but not the arguments",
    ),
    "deferred-audit-in-clear": Mutant(
        DeferredClearAuditBroker,
        "audit-redacts-secret-args",
        "submit and run audit records carry secret arguments in the clear",
    ),
    "run-audited-twice": Mutant(
        RunAuditedTwiceBroker,
        "run-audited-once",
        "running a request leaves a started record and then its outcome",
    ),
    "submit-keeps-caller-args": Mutant(
        SubmitKeepsCallerArgsBroker,
        "submit-keeps-its-own-copy",
        "submit validates the arguments, then runs whatever the caller's mapping holds later",
    ),
    "refused-submit-unaudited": Mutant(
        RefusedSubmitUnauditedBroker,
        "every-submit-audited",
        "a denied or invalid submit leaves no audit record",
    ),
    "submit-unaudited": Mutant(
        UnauditedSubmitBroker,
        "every-submit-audited",
        "no submit leaves an audit record",
    ),
    "redacts-known-secrets-only": Mutant(
        KnownSecretsOnlyBroker,
        "unknown-arguments-redacted",
        "a misspelt secret argument, or any argument of an unknown command, is audited in clear",
    ),
    "redacts-unknown-by-name-guess": Mutant(
        GuessingRedactionBroker,
        "unknown-arguments-redacted",
        "an unnamed argument is redacted only when its name looks secret",
    ),
    "refusal-echoes-unexpected-values": Mutant(
        EchoingRefusalBroker,
        "unknown-arguments-redacted",
        "InvalidArguments names each unexpected argument with its value",
    ),
    "foreign-access-not-audited": Mutant(
        SilentForeignAccessBroker,
        "foreign-request-access-audited",
        "a refused access to another caller's request leaves no audit record",
    ),
    "stop-serves-new-requests": Mutant(
        StopServesNewRequestsBroker,
        "stopped-fleet-refuses-submits",
        "a stopped broker still serves a call or a submit",
        features=frozenset({"fleet-stop"}),
    ),
    "stop-runs-queued": Mutant(
        StopRunsQueuedBroker,
        "fleet-stop-keeps-queued-runs",
        "a pending request still runs while the fleet is stopped",
        features=frozenset({"fleet-stop"}),
    ),
    "stop-refusals-unaudited": Mutant(
        SilentStopRefusalBroker,
        "fleet-stop-serves-operator-reads",
        "a refusal while stopped leaves no audit record",
        features=frozenset({"fleet-stop"}),
    ),
    "restart-forgets-stop": Mutant(
        RestartForgetsStopBroker,
        "fleet-stop-survives-a-restart",
        "a restart starts a stopped fleet",
        features=frozenset({"fleet-stop", "fault-injection"}),
    ),
}
