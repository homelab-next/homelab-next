# SPDX-License-Identifier: Apache-2.0
"""platform/guest 1.11 (additive): ``backup.reason``, the sentence that says why a guest opts out
of backup (``policy: none``). The block stays optional in the schema; ``hnx guests validate``
asks for it (ADR-0042 decision 1)."""

import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/guest.schema.json").read_text())
FROZEN_110 = json.loads((ROOT / "schemas/_frozen/1.10/platform/guest.schema.json").read_text())
FROZEN_111 = json.loads((ROOT / "schemas/_frozen/1.11/platform/guest.schema.json").read_text())
FIXTURE = Path(__file__).parent / "fixtures" / "guest.1_11.backup-reason.yml"


def test_1_11_is_frozen_and_current_is_additive_over_it():
    assert FROZEN_111["$id"].endswith("/platform/guest/1.11")
    assert sc.is_additive(FROZEN_110, FROZEN_111) == []
    assert sc.is_additive(FROZEN_111, CURRENT) == []


@pytest.mark.static
def test_a_1_11_document_validates_against_1_11_only():
    doc = yaml.safe_load(FIXTURE.read_text())
    assert sc.errors_for(CURRENT, doc, REG) == []
    assert sc.errors_for(FROZEN_110, doc, REG) != []


def test_a_guest_without_a_backup_block_still_validates():
    doc = yaml.safe_load(FIXTURE.read_text())
    del doc["backup"]
    assert sc.errors_for(CURRENT, doc, REG) == []


@pytest.mark.parametrize("value", ["", "too short", "x" * 301, 7, None])
def test_a_bad_reason_is_refused(value):
    doc = yaml.safe_load(FIXTURE.read_text())
    doc["backup"]["reason"] = value
    assert sc.errors_for(CURRENT, doc, REG) != []
