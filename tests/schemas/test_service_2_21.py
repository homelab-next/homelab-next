# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.21 (additive): a row may declare the ``drill-records`` status source, and
``hnx status`` then shows a stateful row that was never drilled (ADR-0042 decision 4)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import schema_check as sc
import yaml

from homelabnext.registry.model import loads
from homelabnext.status import cli, sources_from_registry
from homelabnext.status.mapping import apply_mapping

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_220 = json.loads((ROOT / "schemas/_frozen/2.20/platform/service.json").read_text())
FROZEN_221 = json.loads((ROOT / "schemas/_frozen/2.21/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())


def test_version_is_2_21_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.21")
    assert FROZEN_221 == CURRENT
    assert sc.is_additive(FROZEN_220, CURRENT) == []


def test_the_hub_shows_a_never_drilled_row_of_a_declared_source():
    doc = copy.deepcopy(DOC)
    doc["services"]["lake-catalog"].setdefault("status_sources", []).append(
        {
            "id": "drills",
            "kind": "poll-file",
            "target": {"file": "drills.json"},
            "interval_s": 300,
            "mapping": {"builtin": "drill-records", "module": "drills"},
            "what": "The restore drills' records.",
        }
    )
    assert sc.errors_for(CURRENT, doc, REG) == []
    assert sc.errors_for(FROZEN_220, doc, REG)
    registry = loads(yaml.safe_dump(doc))
    specs = cli._drill_specs(registry, sources_from_registry(registry))
    (spec,) = [s for s in specs if s.id == "drills"]
    drafts = apply_mapping({"services": {}}, spec.mapping, now=0.0, fallback_item=spec.id)
    shown = {d.item: (d.state, d.summary) for d in drafts}
    assert shown["service:lake-catalog"] == ("warn", "never drilled as a service")
    assert "service:dns" not in shown


def test_the_status_command_gives_the_source_its_rows(tmp_path, capsys, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_drill_specs", lambda reg, specs: seen.append(reg) or specs)
    assert cli.main(["sources", "--registry", str(ROOT / "examples/services.yml")]) == 0
    assert seen
