# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.18 (additive): the ``expected`` key of the backup-snapshot-age mapping."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from tools import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_217 = json.loads((ROOT / "schemas/_frozen/2.17/platform/service.json").read_text())
FROZEN_218 = json.loads((ROOT / "schemas/_frozen/2.18/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())


def _doc(expected):
    doc = copy.deepcopy(DOC)
    row = next(iter(doc["services"].values()))
    row["status_sources"] = [
        {
            "id": "backup-ages",
            "kind": "poll-http-json",
            "target": {"path": "/api2/json/admin/datastore/main/snapshots"},
            "what": "Newest snapshot of each backup group.",
            "interval_s": 900,
            "mapping": {"builtin": "backup-snapshot-age", "expected": expected},
        }
    ]
    return doc


def _errors(doc):
    return list(jsonschema.Draft202012Validator(CURRENT, registry=REG).iter_errors(doc))


def test_version_2_18_is_frozen_and_additive():
    assert FROZEN_218["$id"].endswith("/platform/service/2.18")
    assert sc.is_additive(FROZEN_217, FROZEN_218) == []
    assert sc.is_additive(FROZEN_218, CURRENT) == []


def test_a_list_of_backup_groups_is_accepted():
    assert _errors(_doc(["vm/100", "ct/101", "host/sensor-01"])) == []


@pytest.mark.parametrize("bad", ["vm/100", [100], ["100"], ["qemu/100"], ["vm/100", "vm/100"]])
def test_anything_but_a_list_of_groups_is_refused(bad):
    assert _errors(_doc(bad))
