# SPDX-License-Identifier: Apache-2.0
"""Suite format: named checks with a severity, run against any implementation of a contract.

A *suite* belongs to one capability and holds checks.  A check is a function of one argument,
the *subject* (an object implementing the capability's contract, built by the target's adapter
factory).  The same suite therefore proves the incumbent product and a replacement:

    suite = Suite("object-store", "S3-like blob storage")

    @suite.check("put-get-roundtrip", "bytes written are the bytes read back")
    def _(store):
        store.put("b", "k", b"x")
        assert store.get("b", "k") == b"x"

A check passes by returning (or returning ``None``), fails by raising ``AssertionError`` (the
message becomes the evidence) or by letting the subject raise anything unexpected, and is
skipped by requiring a product feature the target does not declare, or - only when the check is
declared ``skippable=True`` - by raising :class:`Skip` from the suite's own code.  A ``Skip``
raised by the subject (or from a check not declared skippable) is a failure: the subject does not
get to decide that it was not tested.

Features are of two kinds.  *Product* features (``streaming``, ``wildcards``, ...) describe what
the implementation offers; a check needing one is skipped when it is absent.  *Test hooks*
(:data:`TEST_HOOKS`: ``clock-control``, ``fault-injection``, ``approval-control``) only let the
suite reach a state; a ``must`` check that needs an undeclared hook is ``untested``, which fails
like a failure - not declaring a hook cannot be a way around a MUST.  The product decides first:
a check that also needs a product feature the target does not declare is skipped, hook or no
hook, because there is nothing to test (a target without ``admission`` has no capacity for a
fault to leak).

Severity follows RFC 2119 loosely: ``must`` is part of the contract (a failure fails the
capability and the exit code); ``should`` is expected behaviour whose absence is reported but
does not fail the capability unless ``--strict`` is given.  A ``must`` check cannot be waived.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Protocol

__all__ = [
    "SEVERITIES",
    "STATUSES",
    "TEST_HOOKS",
    "Capability",
    "CheckResult",
    "Mutant",
    "Skip",
    "Suite",
    "another_subject",
    "run_checks",
    "validate_selection",
]

SEVERITIES = ("must", "should")
STATUSES = ("pass", "fail", "skip", "waived", "untested")
#: features that are harness hooks rather than product abilities (see the module docstring)
TEST_HOOKS = frozenset({"clock-control", "fault-injection", "approval-control"})
_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


class Skip(Exception):
    """Raised by a ``skippable`` check that cannot be evaluated against this subject.

    Honoured only when raised from the module that defines the check (the suite), never when it
    comes out of the subject: an adapter that raises ``Skip`` fails the check.
    """


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one check.  ``check`` is the check id; ``ok`` is False only for a failure.

    ``status`` is ``pass``, ``fail``, ``skip`` (product feature not declared), ``waived`` (a
    ``should`` check the target waived, with a reason) or ``untested`` (a ``must`` check that
    needs a test hook the target does not declare; ``ok=False``).  Skipped and waived results
    have ``ok=True`` but never count as a pass of anything that matters.
    """

    check: str
    ok: bool
    evidence: str
    severity: str = "must"
    status: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")
        if not self.status:
            object.__setattr__(self, "status", "pass" if self.ok else "fail")
        if self.status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}, got {self.status!r}")

    @property
    def counts_as_pass(self) -> bool:
        return self.status == "pass"

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity,
            "status": self.status,
            "ok": self.ok,
            "evidence": self.evidence,
        }


class Capability(Protocol):
    """What the runner needs from a suite (matches ``docs/interfaces.md``)."""

    name: str

    def checks(self) -> Sequence[Callable[[Any], CheckResult]]: ...


@dataclass(frozen=True)
class CheckSpec:
    id: str
    summary: str
    severity: str
    requires: tuple[str, ...]
    fn: Callable[[Any], Any]
    skippable: bool = False
    #: the contract minor the check arrived in, and the one that removes it (ADR-0041)
    since: str = "1.0"
    until: str | None = None
    #: ``{"should": "1.0", "must": "1.3"}``: the severity each minor holds it at, when raised
    severity_since: Mapping[str, str] | None = None
    #: why the check binds every version of its major whatever its ``since`` (a security fix,
    #: ADR-0041 decision 11)
    retroactive: str | None = None

    def live_at(self, version: str) -> bool:
        """True when the check runs at contract ``version``: ``since`` is at most it, and
        ``until``, if any, is above it.  A ``retroactive`` check runs at every minor of the major
        of its ``since``."""
        from .versions import parse

        v = parse(version)
        since = parse(self.since)
        arrived = since <= v or (bool(self.retroactive) and since[0] == v[0])
        return arrived and (self.until is None or v < parse(self.until))

    def severity_at(self, version: str) -> str:
        """The severity the check has at contract ``version``: the entry of ``severity_since``
        with the highest ``since`` that is at most it (the lowest entry below all of them)."""
        if not self.severity_since:
            return self.severity
        from .versions import parse

        v = parse(version)
        ordered = sorted(self.severity_since.items(), key=lambda kv: parse(kv[1]))
        held = ordered[0][0]
        for sev, since in ordered:
            if parse(since) <= v:
                held = sev
        return held

    @property
    def can_skip(self) -> bool:
        """True when this check can end without executing (a mutant must not rely on it)."""
        return self.can_skip_with(())

    def can_skip_with(self, features: Iterable[str]) -> bool:
        """True when this check can end without executing against a subject that declares
        ``features``: it is skippable, or it requires something not among them."""
        return self.skippable or not set(self.requires) <= set(features)


@dataclass
class Suite:
    """A capability's checks plus the metadata the docs and the report need."""

    name: str
    summary: str
    protocol: str = ""  # dotted path of the Protocol the subject implements
    tier: str = "core"  # core: one of the eighteen capabilities; extended: additional suites
    #: MAJOR.MINOR.PATCH; MAJOR.MINOR is the contract version (ADR-0041 decision 1)
    version: str = "1.0.0"
    _specs: dict[str, CheckSpec] = field(default_factory=dict, init=False, repr=False)

    def check(
        self,
        id: str,
        summary: str,
        *,
        severity: str = "must",
        requires: Iterable[str] = (),
        skippable: bool = False,
        since: str = "1.0",
        until: str | None = None,
        severity_since: Mapping[str, str] | None = None,
        retroactive: str | None = None,
    ) -> Callable[[Callable[[Any], Any]], Callable[[Any], Any]]:
        from .versions import parse

        if not _ID.match(id):
            raise ValueError(f"check id {id!r} must be lower-case words joined by '-'")
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {severity!r}")
        if id in self._specs:
            raise ValueError(f"duplicate check id {id!r} in suite {self.name!r}")
        parse(since, contract=True)
        if retroactive is not None and not retroactive.strip():
            raise ValueError(f"check {id!r}: retroactive needs a reason")
        if until is not None and parse(until, contract=True) <= parse(since):
            raise ValueError(f"check {id!r}: until {until!r} must be above since {since!r}")
        if severity_since is not None:
            severity_since = dict(severity_since)
            bad = sorted(set(severity_since) - set(SEVERITIES))
            if bad or not severity_since:
                raise ValueError(f"severity_since keys must be among {SEVERITIES}, got {bad}")
            for v in severity_since.values():
                parse(v, contract=True)
            by_since = sorted(severity_since.items(), key=lambda kv: parse(kv[1]))
            first, final = by_since[0][0], by_since[-1][0]
            if final != severity:
                raise ValueError(
                    f"check {id!r}: severity {severity!r} is not the newest of severity_since "
                    f"({final!r}); a severity is only ever raised"
                )
            if SEVERITIES.index(final) > SEVERITIES.index(first):
                raise ValueError(f"check {id!r}: severity_since may only raise a severity")

        def deco(fn: Callable[[Any], Any]) -> Callable[[Any], Any]:
            self._specs[id] = CheckSpec(
                id,
                summary,
                severity,
                tuple(requires),
                fn,
                skippable,
                since,
                until,
                severity_since,
                retroactive,
            )
            return fn

        return deco

    # -- Capability protocol -------------------------------------------------------------
    @property
    def specs(self) -> list[CheckSpec]:
        return list(self._specs.values())

    def specs_at(self, version: str) -> list[CheckSpec]:
        """The checks that run at contract ``version``, in declaration order."""
        return [s for s in self._specs.values() if s.live_at(version)]

    def ids(self) -> list[str]:
        return list(self._specs)

    def checks(self) -> list[Callable[[Any], CheckResult]]:
        return [self.bind(s.id) for s in self._specs.values()]

    def bind(
        self,
        check_id: str,
        features: Iterable[str] | None = None,
        contract_version: str | None = None,
    ) -> Callable[[Any], Any]:
        """The check as a function ``subject -> CheckResult`` (never raises), at the severity it
        has at ``contract_version`` (its declared severity when None)."""
        spec = self._specs[check_id]
        sev = spec.severity if contract_version is None else spec.severity_at(contract_version)

        def run_one(subject: Any) -> CheckResult:
            have = set(getattr(subject, "features", ())) | set(features or ())
            missing = [r for r in spec.requires if r not in have]
            hooks = [r for r in missing if r in TEST_HOOKS]
            product = [r for r in missing if r not in TEST_HOOKS]
            if product:  # nothing to test: the hook question does not arise
                return CheckResult(
                    spec.id,
                    True,
                    f"skipped: target does not declare feature(s) {', '.join(product)}",
                    sev,
                    "skip",
                )
            if hooks and sev == "must":
                return CheckResult(
                    spec.id,
                    False,
                    f"untested: MUST check needs test hook(s) {', '.join(hooks)} that the target "
                    "does not declare",
                    sev,
                    "untested",
                )
            if missing:
                return CheckResult(
                    spec.id,
                    True,
                    f"skipped: target does not declare feature(s) {', '.join(missing)}",
                    sev,
                    "skip",
                )
            try:
                out = spec.fn(subject)
            except Skip as sk:
                why = _foreign_skip(spec, sk)
                if why:
                    return CheckResult(spec.id, False, why, sev)
                return CheckResult(spec.id, True, f"skipped: {sk}", sev, "skip")
            except AssertionError as exc:
                return CheckResult(spec.id, False, str(exc) or "assertion failed", sev)
            except Exception as exc:  # the subject misbehaved: that is a contract violation
                return CheckResult(spec.id, False, f"raised {type(exc).__name__}: {exc}", sev)
            if isinstance(out, CheckResult):
                return out
            return CheckResult(spec.id, True, out if isinstance(out, str) else "ok", sev)

        run_one.check_id = spec.id  # type: ignore[attr-defined]
        run_one.severity = sev  # type: ignore[attr-defined]
        run_one.summary = spec.summary  # type: ignore[attr-defined]
        return run_one


def _foreign_skip(spec: CheckSpec, sk: Skip) -> str | None:
    """Why a ``Skip`` must not be honoured, or None when the suite itself raised it."""
    if not spec.skippable:
        return f"raised Skip ({sk}) but the check is not skippable: only the suite may skip"
    tb = sk.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    origin = tb.tb_frame.f_code.co_filename if tb is not None else ""
    if origin != spec.fn.__code__.co_filename:
        return f"the subject raised Skip ({sk}): only the suite may skip a check"
    return None


@dataclass(frozen=True)
class Mutant:
    """A deliberately defective subject.  The suite MUST fail the check named in ``fails``.

    That check must be one that always executes against the mutant (not ``skippable``, and every
    feature it ``requires`` among ``features``): a mutant caught only by a check that can skip
    proves nothing about a target on which it skips.  ``features`` are what the mutant's factory
    supports (product features and test hooks alike); the mutant is run with them declared.
    """

    factory: Callable[[], Any]
    fails: str
    description: str
    features: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        object.__setattr__(self, "features", frozenset(self.features))


def _severity(spec: CheckSpec, contract_version: str | None) -> str:
    return spec.severity if contract_version is None else spec.severity_at(contract_version)


def validate_selection(
    suite: Suite,
    *,
    waive: Mapping[str, str] | None = None,
    only: Iterable[str] | None = None,
    contract_version: str | None = None,
) -> None:
    """Refuse a waiver, a ``--check`` selection or a contract version ``suite`` cannot honour
    (``ValueError``).

    Run before any subject is built, so a caller can tell a bad selection (misconfiguration)
    from a factory that raises (the run could not be measured).
    """
    if contract_version is not None:
        from .versions import validate

        validate(suite, contract_version)
    for cid, reason in dict(waive or {}).items():
        spec = suite._specs.get(cid)
        if spec is None:
            raise ValueError(f"waive: {suite.name} has no check {cid!r}")
        if _severity(spec, contract_version) == "must":
            raise ValueError(f"waive: {cid} is a MUST check and cannot be waived")
        if not str(reason).strip():
            raise ValueError(f"waive: {cid} needs a reason")
    if only is not None:
        unknown = sorted(set(only) - set(suite._specs))
        if unknown:
            raise ValueError(f"{suite.name} has no check(s) {', '.join(unknown)}")
        if contract_version is not None:
            live = {c.id for c in suite.specs_at(contract_version)}
            absent = sorted(set(only) - live)
            if absent:
                raise ValueError(
                    f"{suite.name} check(s) {', '.join(absent)} do not run at contract "
                    f"{contract_version}"
                )


#: The factory of the run in progress, for :func:`another_subject`.
_FACTORY: ContextVar[Callable[[], Any] | None] = ContextVar("hnx_conform_factory", default=None)


@contextlib.contextmanager
def another_subject(first: Any) -> Iterator[Any]:
    """A second subject from the factory that built ``first``, for a check about two of them;
    closed on exit.  None when the check was bound without a factory (only :func:`run_checks`
    has one).  A factory that hands out one object returns ``first`` again: the check must look."""
    make = _FACTORY.get()
    other = None if make is None else make()
    try:
        yield other
    finally:
        close = None if other is first else getattr(other, "close", None)
        if callable(close):
            close()


def run_checks(
    suite: Suite,
    make_subject: Callable[[], Any],
    *,
    features: Iterable[str] | None = None,
    waive: Mapping[str, str] | None = None,
    only: Iterable[str] | None = None,
    contract_version: str | None = None,
) -> list[CheckResult]:
    """Run every check of ``suite`` (at ``contract_version``: those live there, each at its
    severity there; every check at its declared severity when None), each against a *fresh* subject from ``make_subject``.

    A fresh subject per check keeps checks independent.  A real-service adapter should make each
    subject use its own namespace (prefix, bucket, topic) so the checks do not see each other.
    Subjects with a ``close()`` method are closed afterwards.  A factory that raises is not a
    check failure: the exception propagates (the run could not be measured).
    """
    waive = dict(waive or {})
    wanted = set(only) if only is not None else None
    validate_selection(suite, waive=waive, only=wanted, contract_version=contract_version)
    results: list[CheckResult] = []
    specs = suite.specs if contract_version is None else suite.specs_at(contract_version)
    for spec in specs:
        if wanted is not None and spec.id not in wanted:
            continue
        if spec.id in waive:
            sev = _severity(spec, contract_version)
            results.append(CheckResult(spec.id, True, f"waived: {waive[spec.id]}", sev, "waived"))
            continue
        subject = make_subject()
        token = _FACTORY.set(make_subject)
        try:
            results.append(suite.bind(spec.id, features, contract_version)(subject))
        finally:
            _FACTORY.reset(token)
            close = getattr(subject, "close", None)
            if callable(close):
                close()
    return results
