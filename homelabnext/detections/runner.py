# SPDX-License-Identifier: Apache-2.0
"""Fixture runner. The engine is an interface so any backend can be driven.

:func:`run_all` drives the reference evaluator (:class:`FakeGenericEngine`). A backend that can
evaluate its own artefact (an ``evaluate(artifact, event)`` method, as the Wazuh stub has) is
also driven through what it compiled, by :func:`run_compiled`: a must_fire or must_not_fire
fixture whose compiled result differs from the reference one is a failure, since a rule that
fires in the evaluator and not in the engine's form is coverage on paper only (ADR-0006).

A Windows rule's fixtures also go through it in the form the engine stores (see
:func:`stored_form`), compiled with the engine's own bindings where the tree has them: a rule that
matches only the text as written fails.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from homelabnext._yaml import safe_load as _yaml_safe_load

from .adapters import (
    Artifact,
    Binding,
    Target,
    UnsupportedConstruct,
    get_backend,
    load_bindings,
    registered,
    select_binding,
)
from .fixtures import Fixture, load_fixtures
from .sigma import Rule, _lookup, load_mapping, load_rules, rule_matches


class Engine(Protocol):
    def matches(self, rule: Rule, event: dict) -> bool: ...


class FakeGenericEngine:
    """In-process reference engine: the Sigma-subset evaluator plus a field map."""

    def __init__(self, mapping: dict[str, str] | None = None):
        self.mapping = mapping or {}

    def matches(self, rule: Rule, event: dict) -> bool:
        return rule_matches(rule, event, self.mapping)


@dataclass
class FixtureResult:
    fixture: Fixture
    fired: bool

    @property
    def ok(self) -> bool:
        if self.fixture.kind == "must_fire":
            return self.fired
        if self.fixture.kind == "must_not_fire":
            return not self.fired
        return True  # evasion never fails

    @property
    def label(self) -> str:
        k = self.fixture.kind
        if k == "evasion":
            return "caught" if self.fired else "EVADED"
        return "ok" if self.ok else ("MISSED" if k == "must_fire" else "FALSE-POSITIVE")


@dataclass
class RuleReport:
    det_id: str
    results: list[FixtureResult] = field(default_factory=list)

    def of(self, kind: str) -> list[FixtureResult]:
        return [r for r in self.results if r.fixture.kind == kind]

    @property
    def ok(self) -> bool:
        return (
            all(r.ok for r in self.results)
            and bool(self.of("must_fire"))
            and bool(self.of("must_not_fire"))
        )

    @property
    def evaded(self) -> list[FixtureResult]:
        return [r for r in self.of("evasion") if not r.fired]


@dataclass
class RunReport:
    rules: list[RuleReport]

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.rules)

    def render(self) -> str:
        lines = []
        for rr in self.rules:
            mf, mn, ev = rr.of("must_fire"), rr.of("must_not_fire"), rr.of("evasion")
            lines.append(
                f"{'PASS' if rr.ok else 'FAIL'} {rr.det_id}: "
                f"must_fire {sum(r.fired for r in mf)}/{len(mf)} fired, "
                f"must_not_fire {sum(not r.fired for r in mn)}/{len(mn)} silent, "
                f"evasion {sum(r.fired for r in ev)}/{len(ev)} caught"
            )
            for r in rr.results:
                if not r.ok or r.fixture.kind == "evasion":
                    lines.append(
                        f"    [{r.label}] {r.fixture.kind}/{r.fixture.path.name}"
                        + (f" - {r.fixture.note}" if r.fixture.note else "")
                    )
        lines.append("RESULT: " + ("ok" if self.ok else "FAILED"))
        return "\n".join(lines)


def run_rule(rule: Rule, root: Path, engine: Engine) -> RuleReport:
    rep = RuleReport(rule.det_id)
    for fx in load_fixtures(root, rule.slug):
        rep.results.append(FixtureResult(fx, engine.matches(rule, fx.event)))
    return rep


def _fixture_mapping(root: Path, mapping_path: Path | None) -> dict[str, str]:
    """The field map of the fixtures' event shape (``mappings/generic.yml``)."""
    mp = mapping_path if mapping_path is not None else root / "mappings" / "generic.yml"
    return load_mapping(mp if Path(mp).exists() else None)


def run_all(
    root: Path, mapping_path: Path | None = None, engine: Engine | None = None
) -> RunReport:
    root = Path(root)
    if engine is None:
        engine = FakeGenericEngine(_fixture_mapping(root, mapping_path))
    return RunReport([run_rule(r, root, engine) for r in load_rules(root)])


def stored_form(value):
    """``value`` as the engine's Windows event decoder stores it: every backslash doubled, every
    double quote escaped, and ``&``, ``<`` and ``>`` as the event's XML writes them, in each
    string."""
    if isinstance(value, str):
        value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return value.replace("\\", "\\\\").replace('"', '\\"')
    if isinstance(value, dict):
        return {k: stored_form(v) for k, v in value.items()}
    if isinstance(value, list):
        return [stored_form(v) for v in value]
    return value


class CompiledEngine:
    """A backend's compiled artefact as the engine: each rule is compiled once, with the
    fixtures' field map (so the artefact names the fields the fixture events carry) and a
    placeholder engine number (the artefact is evaluated here, never shipped)."""

    def __init__(self, backend, mapping: dict[str, str], bindings: tuple[Binding, ...] = ()):
        self.backend = backend
        self.mapping = mapping
        self.bindings = bindings
        self._arts: dict[str, Artifact] = {}

    def compile(self, rule: Rule) -> Artifact:
        if rule.det_id not in self._arts:
            tgt = Target(self.backend.name, self.mapping, {rule.det_id: 0})
            self._arts[rule.det_id] = self.backend.compile(rule, tgt)
        return self._arts[rule.det_id]

    def matches(self, rule: Rule, event: dict) -> bool:
        return self.backend.evaluate(self.compile(rule), event)

    def matches_stored(self, rule: Rule, event: dict) -> bool:
        """A Windows rule on the stored form of ``event``: what ships (compiled with the engine's
        binding, the event under the decoder's names) where the tree binds its logsource, else the
        generic compiled form on the event with every string escaped."""
        binding = select_binding(self.bindings, rule.logsource)
        if binding is not None:
            target = Target(
                self.backend.name, self.mapping, {rule.det_id: 0}, logsources=self.bindings
            )
            shaped = {}
            for sigma_name, engine_name in binding.fields.items():
                values = _lookup(event, self.mapping.get(sigma_name, sigma_name))
                if values:
                    stored = engine_name.startswith("win.eventdata.")
                    shaped[engine_name] = stored_form(values) if stored else values
            try:
                return self.backend.evaluate(self.backend.compile(rule, target), shaped)
            except UnsupportedConstruct:
                pass  # ``compile`` names what the binding cannot carry
        return self.backend.evaluate(self.compile(rule), stored_form(event))


@dataclass
class BackendRun:
    """The fixtures through one backend's compiled artefacts, beside the reference run."""

    backend: str
    report: RunReport
    #: det id -> why the backend cannot express it (left out of its bundle, never counted)
    not_expressible: dict[str, str] = field(default_factory=dict)
    #: fixtures whose compiled result is not the reference one
    divergent: list[str] = field(default_factory=list)
    #: det id -> why its compiled form is not the reference one on the stored form
    stored_failed: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.divergent

    def render(self) -> str:
        n = sum(len(rr.results) for rr in self.report.rules)
        lines = [
            f"{'PASS' if self.ok else 'FAIL'} {self.backend} (compiled): "
            f"{len(self.report.rules)} rule(s), {n} fixture(s), {len(self.divergent)} divergent"
        ]
        lines += [f"    [DIVERGES] {d}" for d in self.divergent]
        lines += [
            f"    [not expressible] {d}: {why}" for d, why in sorted(self.not_expressible.items())
        ]
        return "\n".join(lines)


def compiled_backends() -> list[str]:
    """The registered backends that can evaluate their own artefact."""
    get_backend("generic")  # registers the built-ins
    return sorted(n for n, be in registered().items() if callable(getattr(be, "evaluate", None)))


def run_compiled(
    root: Path, backend: str, reference: RunReport, mapping_path: Path | None = None
) -> BackendRun:
    """Every deployable rule's fixtures (and those of a rule awaiting its source, which ships the
    day the source is enrolled) through ``backend``'s compiled artefact, compared with
    ``reference`` (the :func:`run_all` report) fixture by fixture."""
    root = Path(root)
    own = root / "mappings" / f"{backend}.yml"
    doc = _yaml_safe_load(own.read_text(encoding="utf-8")) if own.exists() else None
    engine = CompiledEngine(
        get_backend(backend), _fixture_mapping(root, mapping_path), load_bindings(doc)
    )
    ref = {(rr.det_id, r.fixture.path): r.fired for rr in reference.rules for r in rr.results}
    out = BackendRun(backend, RunReport([]))
    for rule in load_rules(root):
        if not rule.deployable and not rule.awaiting_source:
            continue
        try:
            engine.compile(rule)
        except UnsupportedConstruct as exc:
            out.not_expressible[rule.det_id] = str(exc)
            continue
        rr = run_rule(rule, root, engine)
        out.report.rules.append(rr)
        windows = str(rule.logsource.get("product", "")).lower() == "windows"
        for r in rr.results:
            want = ref.get((rule.det_id, r.fixture.path))
            if r.fixture.kind != "evasion" and want is not None and want != r.fired:
                out.divergent.append(
                    f"{rule.det_id} {r.fixture.kind}/{r.fixture.path.name}: "
                    f"{'fires' if want else 'silent'} in the reference evaluator, "
                    f"{'fires' if r.fired else 'silent'} compiled"
                )
            if not windows or r.fixture.kind == "evasion" or want is None:
                continue
            if engine.matches_stored(rule, r.fixture.event) != want:
                why = (
                    f"{r.fixture.kind}/{r.fixture.path.name}: "
                    f"{'fires' if want else 'silent'} in the reference evaluator, "
                    f"{'silent' if want else 'fires'} on the stored (doubled-backslash) form"
                )
                out.divergent.append(f"{rule.det_id} {why}")
                out.stored_failed[rule.det_id] = why
    return out
