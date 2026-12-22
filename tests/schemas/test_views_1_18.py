# SPDX-License-Identifier: Apache-2.0
"""status/views 1.18 (additive): who of the lab takes what is not OK, and what of a source waits
for the person."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.17", "1.18")
}
DOC = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())
WAITS = {
    "name": "store-log",
    "waits_for": "owner",
    "written": "2026-01-02",
    "step": "Switch it on.",
}


def _errors(*, seats=None, **said):
    doc = copy.deepcopy(DOC)
    doc["words"]["sources"]["some-source"] = {"title": "Some source", **said}
    if seats is not None:
        doc["words"]["seats"] = seats
    return sc.errors_for(CURRENT, doc, REG)


def test_1_18_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.17"], FROZEN["1.18"]) == []
    assert sc.is_additive(FROZEN["1.18"], CURRENT) == []


def test_a_seat_and_what_waits_for_the_person():
    assert _errors(seats={"seat": "The night shift"}, seat="seat", waits=[WAITS]) == []
    assert _errors(waits=[{k: v for k, v in WAITS.items() if k != "step"}]) == []  # a visible gap


@pytest.mark.parametrize(
    "said",
    [
        {"seat": "The night shift"},
        {"seats": {"seat": ""}},
        {"waits": []},
        {"waits": [{**WAITS, "waits_for": "somebody"}]},
        {"waits": [{**WAITS, "written": "yesterday"}]},
        {"waits": [{k: v for k, v in WAITS.items() if k != "written"}]},
        {"waits": [{**WAITS, "step": "<b>Go</b>"}]},
    ],
)
def test_anything_else_is_refused(said):
    assert _errors(**said)
