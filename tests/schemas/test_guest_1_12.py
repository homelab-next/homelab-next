# SPDX-License-Identifier: Apache-2.0
"""platform/guest 1.12 (additive): ``resources.disks[].backup``, false to leave a disk out of the
hypervisor's backup of its VM."""

import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/guest.schema.json").read_text())
FROZEN_111 = json.loads((ROOT / "schemas/_frozen/1.11/platform/guest.schema.json").read_text())
FROZEN_112 = json.loads((ROOT / "schemas/_frozen/1.12/platform/guest.schema.json").read_text())
FIXTURE = Path(__file__).parent / "fixtures" / "guest.1_12.disk-backup.yml"


def test_1_12_is_frozen_and_current_is_additive_over_it():
    assert FROZEN_112["$id"].endswith("/platform/guest/1.12")
    assert sc.is_additive(FROZEN_111, FROZEN_112) == []
    assert sc.is_additive(FROZEN_112, CURRENT) == []


@pytest.mark.static
def test_a_1_12_document_validates_against_1_12_only():
    doc = yaml.safe_load(FIXTURE.read_text())
    assert sc.errors_for(CURRENT, doc, REG) == []
    assert sc.errors_for(FROZEN_111, doc, REG) != []


@pytest.mark.parametrize("value", ["false", 0, None])
def test_only_a_boolean_is_taken(value):
    doc = yaml.safe_load(FIXTURE.read_text())
    doc["resources"]["disks"][1]["backup"] = value
    assert sc.errors_for(CURRENT, doc, REG) != []
