# SPDX-License-Identifier: Apache-2.0
"""ADR-0006 decision 3: every native severity scale maps to the OCSF ``severity_id``."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path

import pytest

from homelabnext.detections import severity
from homelabnext.detections.adapters import Target, get_backend
from homelabnext.detections.runner import compiled_backends
from homelabnext.detections.sigma import LEVELS, load_mapping, load_rules

ROOT = Path(__file__).resolve().parents[2]
RULES = load_rules(ROOT / "detections")
(STUB,) = compiled_backends()


def test_sigma_levels_map_in_order():
    assert [severity.from_sigma_level(x) for x in LEVELS] == [1, 2, 3, 4, 5]


def test_every_rule_has_a_legal_severity_id():
    assert RULES
    for r in RULES:
        assert r.severity_id in severity.OCSF_SEVERITY_IDS and r.severity_id != 99


@pytest.mark.parametrize(
    ("level", "sid"),
    [(0, 1), (4, 1), (5, 2), (7, 2), (8, 3), (11, 3), (12, 4), (14, 4), (15, 5)],
)
def test_engine_level_bands(level, sid):
    assert severity.from_engine_level(level) == sid


@pytest.mark.parametrize("bad", [-1, 16, "8", None, 3.5, True])
def test_engine_level_out_of_scale_is_other(bad):
    assert severity.from_engine_level(bad) == 99


def test_unknown_names_are_other():
    assert severity.from_sigma_level("catastrophic") == 99
    assert severity.from_sigma_level(None) == 99
    assert severity.from_event_severity("informational") == 99


def test_engine_backend_level_keeps_the_rules_severity_id():
    """The level the engine backend writes maps back to the id the rule carries."""
    mod = importlib.import_module(type(get_backend(STUB)).__module__)
    for name, lvl in mod._LEVEL.items():
        assert severity.from_engine_level(lvl) == severity.from_sigma_level(name)
    for r in RULES:
        assert severity.from_engine_level(mod._LEVEL[r.level]) == r.severity_id


def test_generic_backend_states_the_level_that_maps():
    rule = RULES[0]
    tgt = Target("generic", load_mapping(ROOT / "detections/mappings/generic.yml"), {})
    art = get_backend("generic").compile(rule, tgt)
    assert f"-- level: {rule.level}" in art.content
    assert severity.from_sigma_level(rule.level) == rule.severity_id


def test_alert_intake_table_matches_the_module():
    path = ROOT / "modules/alert-intake/roles/alert_intake/files/hnx_alert_intake.py"
    spec = importlib.util.spec_from_file_location("hnx_alert_intake_sev", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.SEVERITY_ID == severity.EVENT_SEVERITY


def test_siem_integration_sets_the_same_ids_for_every_level():
    (path,) = ROOT.glob("modules/*/roles/*/files/custom-hnx-alert.py")
    spec = importlib.util.spec_from_file_location("hnx_siem_alert_sev", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.SEVERITY_ID == severity.EVENT_SEVERITY
    for level in range(16):
        ev = mod.build({"id": "a1", "rule": {"id": "1", "level": level}}, {"source": "svc:siem"})
        assert ev["data"]["severity_id"] == severity.from_engine_level(level)
