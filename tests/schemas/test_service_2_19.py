# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.19 (additive): ``mapping.details`` of a status source, the selectors for when,
where and how often an event happened (:func:`homelabnext.status.mapping.apply_declarative`)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.status.mapping import DETAIL_FACTS, DETAIL_TIMES

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_217 = json.loads((ROOT / "schemas/_frozen/2.17/platform/service.json").read_text())
FROZEN_219 = json.loads((ROOT / "schemas/_frozen/2.19/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())


def test_version_is_2_19_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.19")
    assert FROZEN_219 == CURRENT
    assert sc.is_additive(FROZEN_217, CURRENT) == []


def _errors(details):
    doc = copy.deepcopy(DOC)
    source = next(
        s
        for svc in doc["services"].values()
        for s in svc.get("status_sources") or ()
        if s["kind"] == "poll-http-json" and "builtin" not in s["mapping"]
    )
    source["mapping"]["details"] = details
    return sc.errors_for(CURRENT, doc, REG)


def test_the_schema_knows_exactly_the_names_the_mapper_knows():
    names = (*DETAIL_TIMES, "count", *DETAIL_FACTS)
    props = CURRENT["$defs"]["status_mapping"]["properties"]["details"]["properties"]
    assert set(props) == set(names)
    assert _errors(dict.fromkeys(names, "a.b")) == []
    assert _errors({"last": ["a.b", "c"]}) == []


@pytest.mark.parametrize(
    "details",
    [{}, {"no-such": "a"}, {"last": []}, {"last": "a b"}, {"last": 3}, {"last": ["a"] * 5}],
)
def test_anything_else_is_refused(details):
    assert _errors(details)
