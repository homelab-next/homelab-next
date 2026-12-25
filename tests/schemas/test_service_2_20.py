# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.20 (additive): ``recovery.<entry>.dump``, where an entry's dump lies, and the
shipped rows' declarations against the roles that write the manifests (ADR-0042 decision 2)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_219 = json.loads((ROOT / "schemas/_frozen/2.19/platform/service.json").read_text())
FROZEN_220 = json.loads((ROOT / "schemas/_frozen/2.20/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())
ROWS = sorted((ROOT / "modules").glob("*/registry/services.yml"))


def test_version_is_2_20_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.20")
    assert FROZEN_220 == CURRENT
    assert sc.is_additive(FROZEN_219, CURRENT) == []


def _errors(dump):
    doc = copy.deepcopy(DOC)
    doc["services"]["lake-catalog"]["recovery"]["catalog-db"]["dump"] = dump
    return sc.errors_for(CURRENT, doc, REG)


def test_a_declaration_names_app_and_job():
    assert _errors({"app": "a", "job": "db"}) == []
    assert _errors({"app": "a", "job": "db", "image": "web"}) == []


@pytest.mark.parametrize(
    "dump",
    [
        {},
        {"app": "a"},
        {"job": "db"},
        {"app": "a/b", "job": "db"},
        {"app": "a", "job": "db\n"},
        {"app": "a", "job": "db", "guest": "x"},
    ],
)
def test_anything_else_is_refused(dump):
    assert _errors(dump)


def test_every_shipped_recovery_entry_declares_a_job_its_role_writes():
    """The declaration is only worth something if the role really names the application and the
    service that way."""
    seen = 0
    for path in ROWS:
        for row in yaml.safe_load(path.read_text())["services"].values():
            for name, entry in (row.get("recovery") or {}).items():
                where = f"{path.parts[-3]}/{name}"
                text = "\n".join(
                    p.read_text() for p in path.parents[1].glob("roles/*/tasks/app.yml")
                )
                dump = entry["dump"]
                assert re.search(rf"compose_app_name: {re.escape(dump['app'])}\n", text), where
                for service in (dump["job"], dump.get("image", dump["job"])):
                    assert re.search(rf"\n {{10}}{re.escape(service)}:\n", text), (where, service)
                seen += 1
    assert seen >= 6
