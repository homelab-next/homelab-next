# SPDX-License-Identifier: Apache-2.0
"""platform/guest 1.13 (additive): ``lifecycle.protection``, the hypervisor's removal protection
of a guest and its disks."""

import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/guest.schema.json").read_text())
FROZEN_112 = json.loads((ROOT / "schemas/_frozen/1.12/platform/guest.schema.json").read_text())
FROZEN_113 = json.loads((ROOT / "schemas/_frozen/1.13/platform/guest.schema.json").read_text())
FIXTURE = Path(__file__).parent / "fixtures" / "guest.1_13.protection.yml"


def test_version_is_1_13_and_frozen():
    assert CURRENT["$id"].endswith("/platform/guest/1.13")
    assert sc.same_version_problems(FROZEN_113, CURRENT) == []
    assert sc.is_additive(FROZEN_112, CURRENT) == []


@pytest.mark.static
def test_a_1_13_document_validates_against_1_13_only():
    doc = yaml.safe_load(FIXTURE.read_text())
    assert sc.errors_for(CURRENT, doc, REG) == []
    assert sc.errors_for(FROZEN_112, doc, REG) != []


@pytest.mark.parametrize("value", ["true", 1, None])
def test_only_a_boolean_is_taken(value):
    doc = yaml.safe_load(FIXTURE.read_text())
    doc["lifecycle"]["protection"] = value
    assert sc.errors_for(CURRENT, doc, REG) != []
