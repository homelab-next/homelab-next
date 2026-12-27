# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.22 (additive): ``fleet_stop_dir``, where a row's fleet-stop file lies
(ADR-0047 decision 11)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.modules import registry_rows
from homelabnext.registry.model import RegistryError, loads

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_221 = json.loads((ROOT / "schemas/_frozen/2.21/platform/service.json").read_text())
FROZEN_222 = json.loads((ROOT / "schemas/_frozen/2.22/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())


def test_version_is_2_22_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.22")
    assert FROZEN_222 == CURRENT
    assert sc.is_additive(FROZEN_221, CURRENT) == []


def _with(row: str, value: str) -> dict:
    doc = copy.deepcopy(DOC)
    doc["services"][row]["fleet_stop_dir"] = value
    return doc


@pytest.mark.parametrize("value", ["/etc/hnx-fleet-stop", ""])
def test_a_row_says_where_its_stop_file_lies_or_that_its_stop_is_off(value):
    doc = _with("inference", value)
    assert sc.errors_for(CURRENT, doc, REG) == []
    assert sc.errors_for(FROZEN_221, doc, REG)
    assert loads(yaml.safe_dump(doc)).services["inference"].fleet_stop_dir == value


@pytest.mark.parametrize(
    ("row", "value"),
    [("inference", "etc/stop"), ("inference", "/etc/x/"), ("inference", "/etc/a b")],
)  # fmt: skip
def test_a_wrong_directory_or_row_is_refused(row, value):
    assert sc.errors_for(CURRENT, _with(row, value), REG)


def test_only_a_service_with_a_stop_has_the_field():
    doc = _with("secrets", "/etc/hnx-fleet-stop")
    with pytest.raises(RegistryError, match="fleet_stop_dir is for a service with a fleet stop"):
        loads(yaml.safe_dump(doc))


def test_the_field_is_the_site_s_to_add_to_a_module_s_row():
    assert "fleet_stop_dir" in registry_rows.SITE_FIELDS
