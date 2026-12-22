# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.17 (additive): a row's ``recovery`` block and ``start_without`` (ADR-0042
decisions 2 and 7).  The shape is the schema's; the rules that read two fields together (a schedule
against its rpo, an edge against the row's own, a degraded mode against the row's kind) are
:func:`homelabnext.registry.model.recovery_problems`."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.registry.model import build_registry, semantic_problems

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_216 = json.loads((ROOT / "schemas/_frozen/2.16/platform/service.json").read_text())
FROZEN_217 = json.loads((ROOT / "schemas/_frozen/2.17/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())

ENTRY = {
    "engine": "sql",
    "method": "pg-dump",
    "schedule": "24h",
    "retain": 7,
    "rto": "4h",
    "rpo": "24h",
}
EDGE = {
    "capability": "secrets",
    "reason": "answers from what it holds",
    "degraded": "serves-static",
}


def test_version_2_17_is_frozen_and_additive():
    assert FROZEN_217["$id"].endswith("/platform/service/2.17")
    assert sc.is_additive(FROZEN_217, CURRENT) == []
    assert sc.is_additive(FROZEN_216, CURRENT) == []
    assert sc.is_additive(FROZEN_216, FROZEN_217) == []


def _row(doc, capability):
    return next(s for s in doc["services"].values() if s["capability"] == capability)


def _doc(capability="lake-catalog", **fields):
    doc = copy.deepcopy(DOC)
    row = _row(doc, capability)
    for key in ("recovery", "start_without"):
        row.pop(key, None)
    row.update(copy.deepcopy(fields))
    return doc


def _errors(doc):
    return sc.errors_for(CURRENT, doc, REG)


def _problems(doc):
    return semantic_problems(doc)


def test_the_examples_carry_both_and_pass():
    assert _errors(DOC) == []
    assert _problems(DOC) == []
    reg = build_registry(DOC)
    assert reg.services["lake-catalog"].recovery["catalog-db"]["method"] == "pg-dump"
    assert reg.services["dns"].start_without[0]["degraded"] == "serves-static"


def test_a_good_entry_for_every_method_validates():
    methods = [
        "pg-dump",
        "mysql-dump",
        "sqlite-backup",
        "search-snapshot",
        "kv-snapshot",
        "lake-snapshot",
        "record-tree",
    ]
    for method in methods:
        assert _errors(_doc(recovery={"d": {**ENTRY, "method": method}})) == [], method


@pytest.mark.parametrize(
    "entry",
    [
        {**ENTRY, "method": "rsync"},
        {**ENTRY, "method": "quiesced-files"},  # no reason
        {**ENTRY, "schedule": "daily"},
        {**ENTRY, "schedule": "0h"},
        {**ENTRY, "rto": "90m"},
        {**ENTRY, "rpo": "1w"},
        {**ENTRY, "retain": 0},
        {**ENTRY, "retain": "7"},
        {**ENTRY, "engine": "Postgres 16"},
        {**ENTRY, "extra": 1},
        {k: v for k, v in ENTRY.items() if k != "rto"},
        {k: v for k, v in ENTRY.items() if k != "rpo"},
    ],
)
def test_a_malformed_entry_is_refused_by_the_schema(entry):
    assert _errors(_doc(recovery={"d": entry})) != []


def test_quiesced_files_needs_its_reason_and_an_empty_block_is_refused():
    quiet = {**ENTRY, "method": "quiesced-files", "reason": "no online method for this engine"}
    assert _errors(_doc(recovery={"d": quiet})) == []
    assert _errors(_doc(recovery={})) != []
    assert _errors(_doc(recovery={"Bad Name": ENTRY})) != []


@pytest.mark.parametrize(
    "edge",
    [
        {**EDGE, "degraded": "limps"},
        {**EDGE, "reason": "short"},
        {k: v for k, v in EDGE.items() if k != "reason"},
        {**EDGE, "capability": "Not A Capability"},
        {**EDGE, "extra": 1},
    ],
)
def test_a_malformed_start_without_edge_is_refused_by_the_schema(edge):
    assert _errors(_doc("dns", start_without=[edge])) != []
    assert _errors(_doc("dns", start_without=[])) != []


def test_a_schedule_longer_than_its_rpo_is_refused():
    assert _problems(_doc(recovery={"d": {**ENTRY, "schedule": "12h", "rpo": "24h"}})) == []
    assert _problems(_doc(recovery={"d": {**ENTRY, "schedule": "24h", "rpo": "24h"}})) == []
    bad = _problems(_doc(recovery={"d": {**ENTRY, "schedule": "2d", "rpo": "24h"}}))
    assert any("recovery d: schedule 2d is longer than rpo 24h" in p for p in bad), bad


def test_an_edge_must_be_one_the_row_has():
    own = _doc("dns", start_without=[{**EDGE, "capability": "events"}])
    assert any("start_without 'events' is not an edge" in p for p in _problems(own))
    twice = _doc("dns", start_without=[EDGE, {**EDGE, "reason": "the same edge a second time"}])
    assert any("names 'secrets' twice" in p for p in _problems(twice))
    declared = _doc("lake-catalog", start_without=[{**EDGE, "capability": "object-store"}])
    assert not any("start_without" in p for p in _problems(declared))


def test_a_gated_row_may_only_refuse_until_ready():
    for how in ("serves-static", "queues"):
        # auth: idp row
        idp = _doc("metrics", start_without=[{**EDGE, "capability": "idp", "degraded": how}])
        assert _row(idp, "metrics")["auth"] == "idp"
        assert any("only refuses-until-ready" in p for p in _problems(idp)), how
        # the auth proxy itself
        proxy = _doc("auth-proxy", start_without=[{**EDGE, "capability": "idp", "degraded": how}])
        assert any("only refuses-until-ready" in p for p in _problems(proxy)), how
        # an edge to secrets from a row that is not a resolver
        lake = _doc("lake-catalog", start_without=[{**EDGE, "degraded": how}])
        assert any("only refuses-until-ready" in p for p in _problems(lake)), how
    ok = _doc(
        "metrics", start_without=[{**EDGE, "capability": "idp", "degraded": "refuses-until-ready"}]
    )
    assert _problems(ok) == []
    # the resolver serving its zone before it can read the secret store is the one exception
    assert _problems(_doc("dns", start_without=[EDGE])) == []
