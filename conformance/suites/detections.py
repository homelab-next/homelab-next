# SPDX-License-Identifier: Apache-2.0
"""``detections``: a rule engine that fires on must-fire events and stays quiet otherwise."""

from __future__ import annotations

import copy
import json

from conformance.fakes.detection_target import (
    DEFAULT_ROOT,
    AlwaysFireDetectionTarget,
    DoublingDetectionTarget,
    FixturelessDetectionTarget,
    HalfDetectionTarget,
    KeepingDetectionTarget,
    LostDetectionTarget,
    MemoryDetectionTarget,
    PortableDetectionTarget,
    RenamingDetectionTarget,
    SlotlessDetectionTarget,
    held_files,
)
from homelabnext.conform.core import Mutant, Suite
from homelabnext.detections.fixtures import SCHEMA_ID, load_fixtures
from homelabnext.detections.sigma import load_rules

from . import _portable
from ._util import uniq

SUITE = Suite(
    "detections",
    "detection engine: shipped must-fire fixtures fire, must-not-fire fixtures stay silent",
    "conformance.protocols.detections:DetectionTarget",
    version="1.1.0",
)


def _cases(t, kind):
    rules = load_rules(t.root)
    out = []
    for rule in rules:
        out += [(rule, fx) for fx in load_fixtures(t.root, rule.slug) if fx.kind == kind]
    return out


@SUITE.check(
    "rules-have-both-fixture-kinds",
    "every rule ships at least one must-fire and one must-not-fire event",
)
def _(t):
    rules = load_rules(t.root)
    assert rules, f"no rules under {t.root}"
    for r in rules:
        kinds = {fx.kind for fx in load_fixtures(t.root, r.slug)}
        assert {"must_fire", "must_not_fire"} <= kinds, f"{r.det_id}: fixtures {sorted(kinds)}"


@SUITE.check("must-fire-fixtures-fire", "the engine fires on every must-fire fixture")
def _(t):
    cases = _cases(t, "must_fire")
    assert cases, "no must-fire fixtures"
    missed = [f"{r.det_id}/{fx.path.name}" for r, fx in cases if not t.engine.matches(r, fx.event)]
    assert not missed, f"missed: {missed}"


@SUITE.check(
    "must-not-fire-fixtures-silent", "the engine stays silent on every must-not-fire fixture"
)
def _(t):
    cases = _cases(t, "must_not_fire")
    assert cases, "no must-not-fire fixtures"
    noisy = [f"{r.det_id}/{fx.path.name}" for r, fx in cases if t.engine.matches(r, fx.event)]
    assert not noisy, f"false positives: {noisy}"


@SUITE.check("verdict-is-a-bool", "matches() returns a real boolean")
def _(t):
    (r, fx) = _cases(t, "must_fire")[0]
    assert type(t.engine.matches(r, fx.event)) is bool, "matches() did not return bool"


@SUITE.check("deterministic", "the same rule and event give the same verdict every time")
def _(t):
    for r, fx in _cases(t, "must_fire") + _cases(t, "must_not_fire"):
        verdicts = {t.engine.matches(r, fx.event) for _ in range(3)}
        assert len(verdicts) == 1, f"{r.det_id}/{fx.path.name} flip-flops"


@SUITE.check("event-not-mutated", "evaluating a rule leaves the event untouched")
def _(t):
    for r, fx in _cases(t, "must_fire"):
        before = copy.deepcopy(fx.event)
        t.engine.matches(r, fx.event)
        assert fx.event == before, f"{r.det_id}/{fx.path.name} was modified by the engine"


@SUITE.check("empty-event-is-no-match", "an empty event matches no rule and does not crash")
def _(t):
    for r in load_rules(t.root):
        assert t.engine.matches(r, {}) is False, f"{r.det_id} fired on an empty event"


@SUITE.check("unrelated-event-is-no-match", "an event with no relevant fields matches no rule")
def _(t):
    event = {"unrelated_field": "value", "n": 1, "nested": {"x": ["y"]}}
    for r in load_rules(t.root):
        assert t.engine.matches(r, event) is False, f"{r.det_id} fired on an unrelated event"


@SUITE.check(
    "extra-fields-do-not-break-a-match",
    "adding an unrelated field to a must-fire event still fires",
)
def _(t):
    for r, fx in _cases(t, "must_fire"):
        ev = {**copy.deepcopy(fx.event), "zz_extra_field": "noise"}
        assert t.engine.matches(r, ev), (
            f"{r.det_id}/{fx.path.name} stopped firing with an extra field"
        )


_RULE = """title: {title}
det: det:{slug}
logsource: {{category: process}}
detection:
  selection:
    HnxPortCheck|contains: {word}
  condition: selection
level: {level}
tags: [attack.execution]
"""


def _write_rule(t, slug, level="low"):
    rule = t.root / "sigma" / "zz-portable-check" / f"{slug}.yml"
    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text(_RULE.format(title=slug, slug=slug, word=slug, level=level), encoding="utf-8")
    for kind, line in (("must_fire", f"run {slug}"), ("must_not_fire", "run nothing")):
        fixture = t.root / "fixtures" / slug / kind / "one.json"
        fixture.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            "schema": SCHEMA_ID,
            "name": kind,
            "description": "portable check",
            "event": {"HnxPortCheck": line},
        }
        fixture.write_text(json.dumps(doc), encoding="utf-8")


def _seed(t):
    slug = uniq("port-check")
    _write_rule(t, slug)
    return slug


def _held(t):
    return held_files(t.root)


def _change(t, slug):
    _write_rule(t, slug, level="high")
    _write_rule(t, uniq("port-check"))


def _empty(t):
    """Nothing but what a checkout already has: an import over it loses nothing."""
    shipped = held_files(DEFAULT_ROOT)
    return all(shipped.get(rel) == body for rel, body in held_files(t.root).items())


def _probe(t, slug):
    (rule,) = [r for r in load_rules(t.root) if r.slug == slug]
    fired = [t.engine.matches(rule, fx.event) for fx in load_fixtures(t.root, slug)]
    assert fired == [True, False], f"the imported rule answers {fired}"


_portable.register(SUITE, _seed, _held, _change, _empty, probe=_probe)


def make_fake():
    return PortableDetectionTarget()


MUTANTS = {
    "fires-on-everything": Mutant(
        AlwaysFireDetectionTarget,
        "must-not-fire-fixtures-silent",
        "the engine matches every event",
    ),
    "export-loses-a-record": Mutant(
        LostDetectionTarget,
        "import-restores-every-record",
        "the export leaves a record out",
        features=_portable.FEATURE,
    ),
    "import-renames-rules": Mutant(
        RenamingDetectionTarget,
        "import-restores-every-record",
        "imported rules are filed under other names",
        features=_portable.FEATURE,
    ),
    "import-drops-fixtures": Mutant(
        FixturelessDetectionTarget,
        "import-restores-every-record",
        "imported rules lose their fixtures",
        features=_portable.FEATURE,
    ),
    "import-doubles": Mutant(
        DoublingDetectionTarget,
        "import-twice-adds-nothing",
        "an import adds copies of what it already holds",
        features=_portable.FEATURE,
    ),
    "import-from-memory": Mutant(
        MemoryDetectionTarget,
        "import-restores-into-a-second-store",
        "the export is never read back",
        features=_portable.FEATURE,
    ),
    "import-keeps-held-records": Mutant(
        KeepingDetectionTarget,
        "import-restores-every-record",
        "records already held win over the export's",
        features=_portable.FEATURE,
    ),
    "import-before-refusing": Mutant(
        HalfDetectionTarget,
        "import-refuses-a-changed-export",
        "data is written before the refusal",
        features=_portable.FEATURE,
    ),
    "import-ignores-the-slot": Mutant(
        SlotlessDetectionTarget,
        "import-refuses-another-slots-manifest",
        "another slot's export is taken",
        features=_portable.FEATURE,
    ),
}
