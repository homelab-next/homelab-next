# SPDX-License-Identifier: Apache-2.0
"""Run a capability's suite against a target and summarise the outcome."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .adapters._env import AdapterConfigError
from .core import CheckResult, Suite, run_checks, validate_selection
from .registry import ConformError, find_root, load_module, load_suite, module_name
from .surface import check_version, closure_digest, deprecated_in, live_versions
from .target import (
    Binding,
    Target,
    adapter_origin,
    binding_features,
    binding_from_mapping,
    load_target,
    make_factory,
)
from .versions import parse, suite_ceiling

__all__ = [
    "MIN_CHECKS",
    "VERDICTS",
    "CapabilityRun",
    "MutantRun",
    "claimed_checks",
    "claimed_versions",
    "git_dirty",
    "git_sha",
    "mutation_runs",
    "run",
    "run_capability",
    "run_claimed",
    "suite_digest",
    "suite_file_sha256",
    "tree_digest",
]

#: a suite with fewer executed checks than this is not a conformance test
MIN_CHECKS = 6

#: the four outcomes of a capability (docs/conformance.md "Exit codes"): a real failure is
#: never filed as an outage, and an outage is never a pass
VERDICTS = ("pass", "fail", "unmeasured", "misconfigured")


@dataclass
class CapabilityRun:
    capability: str
    target: str
    results: list[CheckResult] = field(default_factory=list)
    error: str | None = None  # the run could not be measured (factory failed, ...)
    #: what ``error`` is: "unmeasured" (the subject could not be built) or "misconfigured"
    #: (the adapter lacks an endpoint or credential it needs)
    error_kind: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    only: list[str] | None = None  # the --check selection, if any
    #: the contract version the run was made at, the suite's own version and the digest of its
    #: file (ADR-0041 decision 3); None when the run stopped before the suite was loaded
    contract_version: str | None = None
    deprecated: str | None = None  # the release that deprecated that version
    suite_version: str | None = None
    suite_digest: str | None = None

    @property
    def executed(self) -> list[CheckResult]:
        return [r for r in self.results if r.status in ("pass", "fail")]

    @property
    def too_few(self) -> str | None:
        """Why the run executed too little to mean anything, else None.

        A full run needs ``MIN_CHECKS`` executed checks; a ``--check`` selection needs at least
        one.  Skips do not count, so a subject that skips everything cannot pass.
        """
        if self.error is not None:
            return None
        need = MIN_CHECKS if self.only is None else 1
        n = len(self.executed)
        if n < need:
            return f"only {n} check(s) executed; at least {need} required"
        return None

    @property
    def failed_must(self) -> list[CheckResult]:
        return [r for r in self.results if r.severity == "must" and not r.ok]

    @property
    def failed_should(self) -> list[CheckResult]:
        return [r for r in self.results if r.severity == "should" and not r.ok]

    @property
    def ok(self) -> bool:
        return self.error is None and not self.failed_must and self.too_few is None

    def ok_strict(self) -> bool:
        return self.ok and not self.failed_should

    @property
    def passing(self) -> bool:
        """A *passing test*: measured, no MUST failure, and enough checks really executed."""
        return self.ok and len(self.executed) >= MIN_CHECKS

    @property
    def verdict(self) -> str:
        """One of :data:`VERDICTS` for this run."""
        if self.error is not None:
            return self.error_kind or "unmeasured"
        return "pass" if self.ok else "fail"

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "target": self.target,
            "verdict": self.verdict,
            "ok": self.ok,
            "passing": self.passing,
            "error": self.error,
            "error_kind": self.error_kind,
            "too_few": self.too_few,
            "contract_version": self.contract_version,
            **({"deprecated_in": self.deprecated} if self.deprecated else {}),
            "suite_version": self.suite_version,
            "suite_digest": self.suite_digest,
            "provenance": dict(self.meta),
            "counts": {
                "executed": len(self.executed),
                "passed": sum(r.counts_as_pass for r in self.results),
                "failed_must": len(self.failed_must),
                "failed_should": len(self.failed_should),
                "skipped": sum(r.status == "skip" for r in self.results),
                "waived": sum(r.status == "waived" for r in self.results),
                "untested": sum(r.status == "untested" for r in self.results),
            },
            "results": [r.to_dict() for r in self.results],
        }


def run_capability(
    capability: str,
    target: Target | str,
    root: str | Path | None = None,
    *,
    only: list[str] | None = None,
    contract_version: str | None = None,
) -> CapabilityRun:
    """Run ``capability`` against ``target`` at ``contract_version``: the newest contract version
    of the suite when None (a later step makes that the version the binding claims)."""
    tgt = load_target(target, root) if isinstance(target, str) else target
    run_obj = CapabilityRun(capability, tgt.name, only=list(only) if only is not None else None)
    try:
        suite = load_suite(capability, root)
        binding = tgt.binding(capability)
        version = contract_version if contract_version is not None else suite_ceiling(suite)
        try:  # a bad waiver, selection or version is misconfiguration, decided before any subject
            validate_selection(suite, waive=binding.waive, only=only, contract_version=version)
            check_version(capability, version, root)  # the lock holds it and it is not removed
        except ValueError as exc:
            raise ConformError(str(exc)) from exc
        run_obj.contract_version = version
        run_obj.deprecated = deprecated_in(capability, version, root)
        run_obj.suite_version = suite.version
        run_obj.suite_digest = suite_digest(capability, root)
        run_obj.meta = provenance(capability, binding, root)
        factory = make_factory(binding, suite, root)
        run_obj.results = run_checks(
            suite,
            factory,
            features=binding_features(binding, root),
            waive=binding.waive,
            only=only,
            contract_version=version,
        )
    except ConformError:
        raise
    except AdapterConfigError as exc:  # a missing endpoint or credential, for this run alone
        run_obj.error = f"adapter misconfigured: {exc}"
        run_obj.error_kind = "misconfigured"
    except Exception as exc:  # the subject could not even be built: could not measure
        # (a ValueError from a factory, such as a JSONDecodeError from a probe, lands here too)
        run_obj.error = f"could not build subject: {type(exc).__name__}: {exc}"
        run_obj.error_kind = "unmeasured"
    return run_obj


def claimed_versions(binding: Binding) -> list[str | None]:
    """The versions a run of ``binding`` is made at: each it claims, once, oldest first; for one
    that claims none (a built-in), the suite's newest (None)."""
    return sorted(set(binding.versions), key=parse) or [None]


def claimed_selection(
    suite: Suite, versions: Sequence[str | None], only: Sequence[str] | None
) -> list[tuple[str | None, list[str] | None]]:
    """(version, check ids) of each run of a selection over the claimed ``versions``.

    An id that no claimed version has is refused, one that only some have runs at those, and a
    selection that runs nothing is refused too (``ValueError``)."""
    runs: list[tuple[str | None, list[str] | None]] = [(v, None) for v in versions]
    if only is not None:
        live = {
            v: [s.id for s in (suite.specs if v is None else suite.specs_at(v))] for v in versions
        }
        unknown = sorted(set(only) - {i for ids in live.values() for i in ids})
        if unknown:
            raise ValueError(
                f"{suite.name} has no check(s) {', '.join(unknown)} at a claimed version"
            )
        runs = [(v, [i for i in ids if i in only]) for v, ids in live.items()]
        runs = [(v, ids) for v, ids in runs if ids]
    if not runs:
        raise ValueError(f"{suite.name}: no claimed version or no check selected, nothing to run")
    return runs


def run_claimed(
    capability: str,
    target: Target | str,
    root: str | Path | None = None,
    *,
    only: list[str] | None = None,
) -> list[CapabilityRun]:
    """:func:`run_capability` at every version the target's binding claims."""
    tgt = load_target(target, root) if isinstance(target, str) else target
    versions = claimed_versions(tgt.binding(capability))
    try:
        runs = (
            [(v, None) for v in versions]
            if only is None
            else claimed_selection(load_suite(capability, root), versions, only)
        )
    except ValueError as exc:
        raise ConformError(str(exc)) from exc
    return [run_capability(capability, tgt, root, only=ids, contract_version=v) for v, ids in runs]


def claimed_checks(
    target_file: str | Path,
    capability: str,
    make_subject: Callable[[], Any],
    *,
    only: list[str] | None = None,
) -> list[CheckResult]:
    """:func:`run_checks` of a subject the caller builds (a test with a stand-in server) at every
    version ``target_file`` claims for it; the results of all of them."""
    suite = load_suite(capability)
    binding = load_target(str(target_file)).binding(capability)
    out: list[CheckResult] = []
    for version, ids in claimed_selection(suite, claimed_versions(binding), only):
        out += run_checks(suite, make_subject, only=ids, contract_version=version)
    return out


def run(
    capability: str, target: Mapping[str, Any], root: str | Path | None = None
) -> list[CheckResult]:
    """The ``docs/interfaces.md`` entry point: run ``capability`` against a binding mapping.

    ``target`` is ``{"fake": True}`` or ``{"adapter": "pkg.mod:factory", "config": {...},
    "features": [...], "waive": {...}}``.  Raises on misconfiguration or when the subject cannot
    be built (that is not a pass and not a failure).
    """
    binding = binding_from_mapping(capability, target)
    suite = load_suite(capability, root)
    factory = make_factory(binding, suite, root)
    return run_checks(suite, factory, features=binding_features(binding, root), waive=binding.waive)


def suite_digest(capability: str, root: str | Path | None = None) -> str | None:
    """The digest of the suite's import closure, documentation stripped (ADR-0041 decision 2;
    :func:`homelabnext.conform.surface.closure_digest`); None without the suite module's file."""
    return closure_digest(module_name(capability), root)


def suite_file_sha256(capability: str, root: str | Path | None = None) -> str | None:
    """sha256 of the suite module file alone (see :func:`tree_digest` for the shared code)."""
    path = getattr(load_module(capability, root), "__file__", None)
    if not path:
        return None
    return _file_sha256(path)


def _file_sha256(path: str | Path) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


#: the harness code a suite's checks are made of: the suite imports shared check logic
#: (``_util``, ``_lake``), its Protocol and its fakes, so hashing the suite file alone does not
#: say which checks ran
TREE_DIRS = ("suites", "protocols", "fakes")


def tree_digest(root: str | Path | None = None) -> str | None:
    """sha256 over every ``.py`` file under ``conformance/{suites,protocols,fakes}``.

    Each file contributes its path relative to ``conformance/`` and the sha256 of its bytes, in
    sorted order, so a renamed, added or edited file changes the digest.  None without the tree.
    """
    conf = find_root(root) / "conformance"
    files = sorted(
        f for d in TREE_DIRS if (conf / d).is_dir() for f in (conf / d).rglob("*.py") if f.is_file()
    )
    if not files:
        return None
    h = hashlib.sha256()
    for f in files:
        h.update(f.relative_to(conf).as_posix().encode() + b"\0")
        h.update((_file_sha256(f) or "unreadable").encode() + b"\n")
    return h.hexdigest()


def git_sha(root: str | Path | None = None) -> str | None:
    """HEAD of the checkout holding the suites, or None (not a git tree, no git)."""
    try:
        p = subprocess.run(
            ["git", "-C", str(find_root(root)), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = p.stdout.strip()
    return out if p.returncode == 0 and out else None


def git_dirty(root: str | Path | None = None) -> bool | None:
    """Whether the checkout has uncommitted changes (``git status --porcelain`` is not empty),
    so a ``git_sha`` is not taken for the code that ran.  None: not a git tree, or no git."""
    try:
        p = subprocess.run(
            ["git", "-C", str(find_root(root)), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(p.stdout.strip()) if p.returncode == 0 else None


def provenance(capability: str, binding: Binding, root: str | Path | None = None) -> dict[str, Any]:
    """What a result was measured with: the suite file hash and the hash of the whole harness
    tree (suites, protocols, fakes), the checkout SHA and whether the tree was dirty, and the
    adapter with its file and that file's hash."""
    meta: dict[str, Any] = {
        "suite_sha256": suite_file_sha256(capability, root),
        "tree_sha256": tree_digest(root),
        "git_sha": git_sha(root),
        "dirty": git_dirty(root),
    }
    if binding.builtin:
        meta["adapter"] = f"builtin:{binding.builtin}"
    else:
        meta["adapter"] = binding.adapter
        origin = adapter_origin(binding.adapter or "", root)
        meta["adapter_file"] = origin
        meta["adapter_sha256"] = _file_sha256(origin) if origin else None
    return meta


@dataclass
class MutantRun:
    capability: str
    name: str
    description: str
    expected: str
    failed: list[str]
    detected: bool  # the suite failed the expected check, a MUST that cannot skip
    reason: str = ""  # why it does not count as detected, when it does not


def mutation_runs(capability: str, root: str | Path | None = None) -> list[MutantRun]:
    """Run every deliberately broken fake of ``capability`` through its suite."""
    mod = load_module(capability, root)
    suite: Suite = mod.SUITE
    out: list[MutantRun] = []
    specs = {s.id: s for s in suite.specs}
    newest = suite_ceiling(suite)
    major = parse(newest)[0]
    live = [v for v in live_versions(capability, root) if parse(v)[0] == major] or [newest]
    for name, m in mod.MUTANTS.items():
        spec = specs.get(m.fails)
        # at every live minor the check runs at: a check weakened at an older one is caught too
        at = [v for v in live if spec is None or spec.live_at(v)] or [newest]
        failed, caught_at = [], None
        for version in at:
            res = run_checks(suite, m.factory, features=m.features, contract_version=version)
            failed = [r.check for r in res if not r.ok]
            status = {r.check: r.status for r in res}
            if status.get(m.fails) != "fail":
                caught_at = version
                break
        reason = ""
        if spec is None:
            reason = f"no check {m.fails!r} in the suite"
        elif spec.severity != "must":
            reason = f"check {m.fails!r} is a SHOULD; only a MUST failure fails a capability"
        elif spec.can_skip_with(m.features):
            reason = f"check {m.fails!r} can skip (requires/skippable), so it proves nothing"
        elif lacking := _undeclared(m):
            reason = (
                f"the mutant declares {', '.join(lacking)} but its subject does not, so the "
                "check fails for a missing feature, not for the defect"
            )
        elif caught_at is not None:
            reason = f"check {m.fails!r} did not fail at {caught_at} (status {status.get(m.fails)})"
        out.append(MutantRun(capability, name, m.description, m.fails, failed, not reason, reason))
    return out


def _undeclared(m: Any) -> list[str]:
    """Features ``m`` declares that a subject from its factory does not declare itself."""
    if not m.features:
        return []
    subject = m.factory()
    try:
        have = set(getattr(subject, "features", ()))
    finally:
        close = getattr(subject, "close", None)
        if callable(close):
            close()
    return sorted(m.features - have)
