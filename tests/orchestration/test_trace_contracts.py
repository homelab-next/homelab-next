# SPDX-License-Identifier: Apache-2.0
"""The records that carry a run's trace and budgets (ADR-0047 decisions 3, 4 and 6): the new
fields are optional, closed and hold no text, and a profile without them compiles as before.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from conformance.protocols.inference import TURN_FIELDS, turn_problems
from homelabnext.agent import BudgetError, PartsLibrary, compile_profile
from homelabnext.agent.compiler import BUDGET_KEYS, _ceiling_excess, check_budgets
from homelabnext.events.envelope import EventError, validate_event
from homelabnext.ids import MappingResolver
from tests.agent.agent_support import library, spec

ROOT = Path(__file__).resolve().parents[2]
SPECS = sorted((ROOT / "examples/modules").glob("*/agents/*.spec.yml"))
#: the fixture spec's digest as the compiler gave it before budgets grew (agent/profile 1.7)
FIXTURE_DIGEST = "sha256:d80f4d6173f0318552c4771cc244fa6e6641654e6e1ff25b08656fd298c0e836"
RUN_BUDGETS = {
    "max_cost_usd": 1.5,
    "wrap_up_tools": ["recall.ack", "finding.file"],
    "wrap_up_calls": 2,
}


def turn(**change) -> dict:
    return dict.fromkeys(TURN_FIELDS) | {
        "turn_id": "t1",
        "gateway_tag": "gw-run-1",
        "started_at": "2026-01-02T03:04:05Z",
        **change,
    }


TRACED = {
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "span_id": "00f067aa0ba902b7",
    "parent_span_id": None,
    "trace_verified": True,
    "tool_calls": 3,
}


def test_a_turn_record_holds_all_five_trace_fields_or_none():
    assert turn_problems(turn()) == []
    assert turn_problems(turn(**TRACED)) == []
    assert turn_problems(turn(**dict.fromkeys(TRACED))) == []
    for name in TRACED:
        short = turn(**TRACED)
        del short[name]
        assert turn_problems(short) == [f"missing fields: {name}"], name


@pytest.mark.parametrize(
    "change",
    [
        {"prompt": "what did the host do"},  # turn-carries-prompt
        {"trace_id": "0" * 32},
        {"trace_id": TRACED["trace_id"].upper()},
        {"trace_id": TRACED["trace_id"] + "\n"},
        {"span_id": "0" * 16},
        {"parent_span_id": "run the report"},
        {"trace_verified": "yes"},
        {"tool_calls": -1},
        {"tool_calls": ["lake.query"]},
    ],
    ids=lambda c: "-".join(c),
)
def test_a_turn_record_refuses_text_and_bad_ids(change):
    assert turn_problems(turn(**TRACED) | change)


def with_budgets(budgets: dict, cap: dict | None = None) -> dict:
    s = spec()
    s["budgets"] |= budgets
    s["ceiling"]["budgets"] |= cap or {}
    return compile_profile(s, library())


def test_a_profile_without_the_new_budgets_compiles_to_the_same_bytes():
    profile = compile_profile(spec(), library())
    assert profile["digest"] == FIXTURE_DIGEST
    assert list(profile["budgets"]) == list(BUDGET_KEYS)


@pytest.mark.parametrize("path", SPECS, ids=lambda p: p.name)
def test_a_shipped_spec_compiles_with_the_four_budgets_it_states(path):
    s = yaml.safe_load(path.read_text(encoding="utf-8"))
    ids = [s["persona"], *s.get("skills", []), *s.get("capabilities", [])]
    lib = PartsLibrary(MappingResolver("t", {i: i for i in ids}), str)
    s["ceiling"] = {k: s.get(k, []) for k in ("mcp", "capabilities")} | {"tier": s["tier"]}
    assert compile_profile(s, lib)["budgets"] == s["budgets"]


def test_the_shipped_specs_are_found():
    assert len(SPECS) >= 3


def test_the_new_budgets_compile_when_stated_and_tools_are_sorted():
    profile = with_budgets(RUN_BUDGETS, {"max_cost_usd": 1.5, "wrap_up_calls": 2})
    assert profile["budgets"]["max_cost_usd"] == 1.5
    assert profile["budgets"]["wrap_up_tools"] == ["finding.file", "recall.ack"]
    assert profile["budgets"]["wrap_up_calls"] == 2


@pytest.mark.parametrize(
    ("key", "value", "cap"),
    [
        ("max_cost_usd", 1.51, 1.5),
        ("wrap_up_calls", 3, 2),
        ("wrap_up_tools", ["finding.file", "host.restart"], ["finding.file", "recall.ack"]),
    ],
)
def test_the_compiler_refuses_a_new_budget_above_the_ceiling(key, value, cap):
    with pytest.raises(BudgetError, match=f"budgets.{key}=.* exceeds the ceiling"):
        with_budgets({key: value}, {key: cap})


@pytest.mark.parametrize("key", RUN_BUDGETS)
def test_a_budget_the_ceiling_caps_must_be_stated(key):
    with pytest.raises(BudgetError, match=f"budgets.{key} must be stated"):
        with_budgets({}, {key: RUN_BUDGETS[key]})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("max_cost_usd", -1),
        ("max_cost_usd", True),
        ("max_cost_usd", float("inf")),
        ("max_cost_usd", 0.0000001),
        ("wrap_up_calls", -1),
        ("wrap_up_calls", 1.5),
        ("wrap_up_tools", "finding.file"),
        ("wrap_up_tools", [""]),
    ],
)
def test_a_malformed_new_budget_is_refused(key, value):
    assert check_budgets(spec()["budgets"] | {key: value})
    with pytest.raises(BudgetError):
        with_budgets({key: value})


def test_a_spec_cannot_raise_a_new_cap_past_the_policy():
    outer = {"mcp": [], "capabilities": [], "tier": "read", "budgets": {"max_cost_usd": 1}}
    for budgets in ({"max_cost_usd": 2}, {}):
        inner = copy.deepcopy(outer) | {"budgets": budgets}
        assert any("budgets.max_cost_usd" in p for p in _ceiling_excess(inner, outer))


def test_a_new_budget_in_a_compiled_profile_is_checked_against_the_policy_cap():
    budgets = json.loads(json.dumps(with_budgets(RUN_BUDGETS)["budgets"]))
    assert check_budgets(budgets, {"max_cost_usd": 1})
    assert check_budgets(budgets, {"max_cost_usd": 2}) == []


def budget_event(**change) -> dict:
    path = ROOT / "schemas/events/examples/agent.job.finished.failed.json"
    event = json.loads(path.read_text(encoding="utf-8"))
    event["data"] |= {
        "outcome": "timeout",
        "failure_class": "budget",
        "trace_id": TRACED["trace_id"],
        "parent_trace_id": None,
        "budget": "tool_calls",
    } | change
    return event


def test_a_run_that_spent_its_budget_is_a_record_that_names_it():
    validate_event(budget_event())


@pytest.mark.parametrize(
    "change",
    [{"failure_class": "timeout"}, {"outcome": "failed"}, {"budget": "runtime_s"}],
    ids=str,
)
def test_a_budget_is_named_only_on_a_budget_failure(change):
    with pytest.raises(EventError):
        validate_event(budget_event(**change))


def test_an_export_line_takes_a_traced_turn_and_only_a_whole_one():
    path = ROOT / "schemas/status/orchestration_export.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    check = Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/turn"})
    assert check.is_valid(turn(**TRACED)) and check.is_valid(turn())
    half = turn(**TRACED)
    del half["span_id"]
    assert not check.is_valid(half)
