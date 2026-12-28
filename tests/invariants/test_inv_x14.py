# SPDX-License-Identifier: Apache-2.0
"""Checklist X-14: each stateful slot's export and import is there, waived or missing."""

from __future__ import annotations

import pathlib

import pytest
import yaml

from homelabnext.conform import portability
from homelabnext.invariants.api import Context
from homelabnext.invariants.plugins import pillar_x

REPO = pathlib.Path(__file__).resolve().parents[2]


def _tree(tmp_path, slots, listed=None):
    (tmp_path / "examples/modules").mkdir(parents=True)
    (tmp_path / portability.SLOTS).write_text(yaml.safe_dump({"slots": slots}))
    if listed is not None:
        (tmp_path / "tools").mkdir()
        (tmp_path / portability.WAIVERS).write_text(yaml.safe_dump({"slots": listed}))
    return tmp_path


def _slot(contract=None):
    return {"stateful": True, "contract": contract}


def test_every_slot_of_this_repository_is_there_or_waived():
    found = portability.judge(REPO)
    states = {row["state"] for row in found.values()}
    assert states == {"there", "waived"}, found
    assert found["dns"]["state"] == "there" and found["hot-index"]["state"] == "waived"
    r = pillar_x.x14(Context(REPO))
    assert r.status == "pass", r.evidence
    assert "there: cases, detections, dns" in r.evidence and "waived: " in r.evidence


def test_a_slot_with_neither_the_methods_nor_a_reason_is_missing(tmp_path):
    slots = {"a": _slot(), "b": _slot(), "c": _slot("backup.py"), "d": {"stateful": False}}
    listed = {"a": "reference: no contract yet", "b": "adapter: says so", "c": "reference:  "}
    found = portability.judge(_tree(tmp_path, slots, listed))
    assert {k: v["state"] for k, v in found.items()} == {
        "a": "waived",
        "b": "missing",
        "c": "missing",
    }


def test_a_missing_slot_fails_the_row(tmp_path):
    root = _tree(tmp_path, {"widgets": _slot()})
    (root / "conformance/suites").mkdir(parents=True)
    r = pillar_x.x14(Context(root))
    assert r.status == "fail" and r.evidence == "missing: widgets", r.evidence


def test_an_empty_tree_is_skipped_and_an_unreadable_one_is_an_error(tmp_path):
    assert pillar_x.x14(Context(tmp_path)).status == "skip"
    root = _tree(tmp_path, {"widgets": _slot()})
    assert pillar_x.x14(Context(root)).status == "skip"  # no suites
    (root / "conformance/suites").mkdir(parents=True)
    (root / portability.SLOTS).write_text("slots: [")
    assert pillar_x.x14(Context(root)).status == "error"


@pytest.mark.parametrize(
    ("break_", "said"),
    [
        ("severity", "no MUST check"),
        ("feature", "does not declare"),
        ("fake", "does not pass"),
    ],
)
def test_a_suite_that_no_longer_proves_it_is_broken(monkeypatch, break_, said):
    import dataclasses

    from conformance.fakes.dns_zone import FakeDnsZone, LostDnsZone

    suite = portability.load_suite("dns", REPO)
    module = portability.load_module("dns", REPO)
    if break_ == "severity":
        key = portability.ROUND_TRIP[1]
        spec = dataclasses.replace(suite._specs[key], severity="should")
        monkeypatch.setitem(suite._specs, key, spec)
    else:
        fake = FakeDnsZone if break_ == "feature" else LostDnsZone
        monkeypatch.setattr(module, "make_fake", fake)
        if break_ == "fake":
            monkeypatch.setattr(fake, "features", frozenset({"portable"}), raising=False)
    assert said in portability._proof("dns", REPO)


def test_a_broken_slot_fails_the_row(tmp_path, monkeypatch):
    root = _tree(tmp_path, {"widgets": _slot()})
    (root / "conformance/suites").mkdir(parents=True)
    line = '{"widgets": {"state": "broken", "why": "the fake fails"}}'
    ctx = Context(root)
    monkeypatch.setattr(ctx, "run", lambda argv, timeout: (0, line))
    r = pillar_x.x14(ctx)
    assert r.status == "fail" and r.evidence == "broken: widgets (the fake fails)"
