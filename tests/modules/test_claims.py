# SPDX-License-Identifier: Apache-2.0
"""Contract versions: what a selection requires and prefers against what is claimed
(homelabnext.modules.claims, ADR-0041 decision 7)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from homelabnext import paths
from homelabnext.modules import claims
from homelabnext.modules import loader as ld
from tests.modules.claim_reports import report_for

ROOT = Path(__file__).resolve().parents[2]
SITE = {"slots": {"object-store": [{"instance": "a", "provider": "store"}]}}


def _store(**slot) -> dict:
    slot = {"adapter": "x.y:make", "conformance": {"target": "t.yml"}, **slot}
    return {"id": "store", "provides": {"slots": {"object-store": slot}}}


def _asker(relation: str, version: str) -> dict:
    ask = {"cap": "cap:object-store", "version": version}
    if relation == "prefers":
        ask["fallback"] = {"behaviour": "keeps a file", "to": "cap:records"}
    return {"id": "asker", "requires": {}, relation: {"capabilities": [ask]}}


def _judge(store: dict, relation: str, version: str):
    sel = {"store": store, "asker": _asker(relation, version)}
    return claims.selection(SITE, sel, ROOT)


@pytest.mark.parametrize(
    ("claim", "wanted", "holds"),
    [(["1.0"], "1.0", True), (["1.2"], "1.1", True), (["1.0"], "1.1", False)],
)
def test_a_requirement_needs_the_same_major_at_an_equal_or_higher_minor(claim, wanted, holds):
    assert claims.meets(claim, wanted) is holds


def test_another_major_does_not_satisfy():
    assert not claims.meets(["2.0"], "1.1")


def test_a_requirement_naming_a_version_not_in_the_lock_is_refused():
    (problem,), warnings, absent = _judge(_store(contract_versions=["1.0"]), "requires", "1.99")
    assert "has no contract version 1.99" in problem and not warnings and not absent


PROVISIONAL = {"id": "store", "provides": {"slots": {"object-store": {"provisional": True}}}}


def test_a_provisional_provider_fails_this_repositorys_versioned_requirement():
    """ADR-0041 decision 7."""
    (problem,), warnings, _ = _judge(PROVISIONAL, "requires", "1.0")
    assert not warnings
    assert problem.startswith("asker: requires cap:object-store 1.0: store claims no contract")
    assert "remove the version from asker's module.yml" in problem


@pytest.mark.parametrize("own", [{"asker"}, {"store"}])
def test_a_provisional_provider_is_not_judged_where_the_site_is_involved(own):
    sel = {"store": PROVISIONAL, "asker": _asker("requires", "1.0")}
    problems, (line,), _ = claims.selection(SITE, sel, ROOT, own=own)
    assert not problems
    assert "not judged: store fills object-store provisionally" in line


def test_an_unmet_preference_is_treated_as_absent_and_reported():
    problems, (warning,), absent = _judge(_store(contract_versions=["1.0"]), "prefers", "1.1")
    assert not problems and absent == {"asker": {"object-store"}}
    assert "treat object-store as not served for asker" in warning and "cap:records" in warning


def test_a_provider_with_no_claim_is_read_as_1_0_and_warned_once():
    assert claims.claimed(_store(), "object-store") == ["1.0"]
    (line,) = claims.assumed_warnings(_store())
    assert line.startswith("store: no contract_versions for object-store") and "write" in line
    assert claims.assumed_warnings(_store(contract_versions=["1.0"])) == []


def test_features_that_differ_from_the_targets_are_named():
    def load(_):
        return {"capabilities": {"object-store": {"features": ["metadata"]}}}

    assert claims.feature_problems(_store(features=["metadata"]), ROOT, load) == []
    (problem,) = claims.feature_problems(_store(), ROOT, load)
    assert problem.startswith("provides.slots.object-store.features [] differ")


def test_a_claim_without_a_report_is_listed_at_selection():
    store = _store(contract_versions=["1.0"])
    sel = {"store": store, "asker": _asker("requires", "1.0")}
    (line,) = claims.unevidenced(SITE, sel, [], ROOT)
    assert line.endswith("no conformance report is given")
    assert claims.unevidenced(SITE, sel, [report_for(store, "object-store")], ROOT) == []


@pytest.mark.parametrize("origin", ["public", "overlay"])
def test_a_sites_own_module_is_warned_where_this_repositorys_is_refused(origin):
    """Differing features are a problem here and a warning for a site; a module with no claim
    gets its one line."""
    tree, _ = ld.discover(ROOT / "modules", None, None, ld.Budget())
    mid = next(  # the first in-tree provider of the slot, whichever product it is
        m
        for m in sorted(tree.mods)
        if "object-store" in tree.mods[m].get("provides", {}).get("slots", {})
    )
    entry = tree.mods[mid]["provides"]["slots"]["object-store"]
    entry.pop("contract_versions")
    entry["features"] = []
    tree.origin[mid] = origin
    slots = yaml.safe_load((ROOT / "examples/modules/slots.yml").read_text(encoding="utf-8"))
    report = ld.check(tree, slots=slots["slots"], roles={}, in_tree_roots=(ROOT / "modules",))
    mine = [w for w in report.warnings if w.startswith(f"{mid}: ")]
    differs = [p for p in report.problems if p.where == mid and "differ" in p.message]
    if origin == "overlay":
        assert not differs and len(mine) == 2
        assert any("no contract_versions for object-store" in w for w in mine)
    else:
        assert len(differs) == 1


@pytest.mark.parametrize(
    ("claim", "own", "refused"),
    [
        (["1.0"], set(), True),
        (["1.0"], {"asker"}, False),  # the site's module asks
        (None, {"store"}, False),  # the site's provider says nothing: read as 1.0
        (["1.0"], {"store"}, True),  # the site's provider says 1.0 itself
    ],
)
@pytest.mark.parametrize("wanted", ["1.1", "01.0"])
def test_a_sites_own_requirement_warns_and_says_what_to_write(claim, own, refused, wanted):
    store = _store(contract_versions=claim) if claim else _store()
    sel = {"store": store, "asker": _asker("requires", wanted)}
    problems, warnings, _ = claims.selection(SITE, sel, ROOT, own=own)
    assert (bool(problems), bool(warnings)) == (refused, not refused)
    (line,) = problems + warnings
    assert line.startswith(f"asker: requires cap:object-store {wanted}: ")
    assert "asker's module.yml" in line


@pytest.mark.parametrize(
    ("claim", "said"),
    [
        (["1.0", "1.7"], "1.7 is not in its lock"),
        (["1.0", "1.7"], "two minors of one major"),
        (["9.0"], "9.0 is not in its lock"),
        (["01.0"], "'01.0' is not MAJOR.MINOR"),
    ],
)
def test_wrong_claims_are_named_in_one_line(claim, said):
    (line,) = claims.claim_warnings(_store(contract_versions=claim), ROOT)
    assert line.startswith("store: contract_versions: ") and said in line
    assert claims.claim_warnings(_store(contract_versions=["1.0"]), ROOT) == []


@pytest.mark.parametrize("bad", ["01.0", "1", "one", 1.0, None])
def test_meets_never_raises_on_what_it_cannot_read(bad):
    assert claims.meets(["1.0"], bad) is False
    assert claims.meets([bad], "1.0") is False


def test_the_module_schema_refuses_a_claim_with_leading_zeros():
    schema = json.loads((ROOT / "schemas/platform/module.schema.json").read_text("utf-8"))
    pattern = schema["$defs"]["claimed_version"]["pattern"]
    assert re.match(pattern, "1.0") and not re.match(pattern, "01.0")


def test_without_a_checkout_the_wheels_lock_is_read(monkeypatch, tmp_path):
    data = tmp_path / "conformance" / "versions"
    data.mkdir(parents=True)
    (data / "object-store.json").write_text('{"versions": {"1.0": {}}}', encoding="utf-8")
    monkeypatch.setattr(paths, "_package_data_root", lambda: tmp_path)
    monkeypatch.setattr(paths, "checkout_root", lambda: None)
    assert claims.lock_of("object-store") == {"1.0": {}}
    assert claims.lock_of("no-such-capability") is None


def test_the_sites_wrong_claim_is_warned_by_the_loader():
    tree, _ = ld.discover(ROOT / "modules", None, None, ld.Budget())
    mid = next(
        m
        for m in sorted(tree.mods)
        if "object-store" in tree.mods[m].get("provides", {}).get("slots", {})
    )
    slots = yaml.safe_load((ROOT / "examples/modules/slots.yml").read_text(encoding="utf-8"))
    entry = tree.mods[mid]["provides"]["slots"]["object-store"]
    entry["contract_versions"] = ["1.0", "1.7"]
    tree.origin[mid] = "overlay"
    report = ld.check(tree, slots=slots["slots"], roles={}, in_tree_roots=(ROOT / "modules",))
    mine = [w for w in report.warnings if w.startswith(f"{mid}: contract_versions: ")]
    assert len(mine) == 1


def test_the_documented_switch_passes_its_reports():
    text = (ROOT / "docs/swap.md").read_text(encoding="utf-8")
    (call,) = [ln for ln in text.splitlines() if ln.startswith("site, text = apply_switch(")]
    assert "reports=reports" in call and "hnx conform report" in text


def test_a_report_of_two_versions_proves_the_one_the_requirement_asks_for():
    store = _store(contract_versions=["1.0"])
    sel = {"store": store, "asker": _asker("requires", "1.0")}
    report = report_for(store, "object-store")
    (entry,) = report["capabilities"].values()
    record = {k: entry[k] for k in ("contract_version", "suite_digest", "passing", "failed_must")}
    newer = {**record, "contract_version": "2.0", "suite_digest": "0" * 64}
    entry.update(newer, versions=[record, newer])
    assert claims.unevidenced(SITE, sel, [report], ROOT) == []
    entry["versions"] = [{**record, "passing": False}, newer]
    (line,) = claims.unevidenced(SITE, sel, [report], ROOT)
    assert line.endswith("its run did not pass every MUST check")


@pytest.mark.parametrize("status", ["live", "deprecated", "removed"])
def test_the_loader_warns_of_a_deprecated_version_and_refuses_a_removed_one(status, monkeypatch):
    real = claims.lock_of("object-store", ROOT)
    old = {**real["1.0"], "status": status, "deprecated_in": "0.2.0"}
    monkeypatch.setattr(
        claims,
        "lock_of",
        lambda cap, root=None: {"1.0": old} if cap == "object-store" else None,
    )
    tree, _ = ld.discover(ROOT / "modules", None, None, ld.Budget())
    slots = yaml.safe_load((ROOT / "examples/modules/slots.yml").read_text(encoding="utf-8"))
    report = ld.check(tree, slots=slots["slots"], roles={}, in_tree_roots=(ROOT / "modules",))
    warned = [w for w in report.warnings if "deprecated since release 0.2.0" in w]
    refused = [p for p in report.problems if "which is removed" in p.message]
    assert (bool(warned), bool(refused)) == (status == "deprecated", status == "removed")
