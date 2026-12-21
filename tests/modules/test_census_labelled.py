# SPDX-License-Identifier: Apache-2.0
"""The census of labelled kinds (ADR-0040 decision 3, plan step 10), on fakes: the objects a module
creates in another system (SSO clients, DNS records, firewall rules, secrets), read by name and
label only, and the loader judging each by its label.  The read adapters of real providers are a
later step; here a fake reader stands in for one."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from homelabnext.modules import census, labels
from homelabnext.modules import loader as ld
from tests.modules.test_census import EXAMPLES, SMALL_LAB, write_census

ROOT = Path(__file__).resolve().parents[2]
KINDS = ld.LABELLED_KINDS
#: a selected module of the small lab, and one the lab does not select
SELECTED = "external-collector"
UNSELECTED = "other-object-store"


class FakeLabelledReader:
    """The stand-in for a provider's read-only adapter: it holds objects per kind as
    ``(name, label)`` and lists names and labels only.  It has no method that writes, and none
    that returns a value (a secret's, a client's)."""

    def __init__(self, **held: list[tuple[str, str | None]]):
        self.held = held
        self.listed: list[str] = []

    def list_kind(self, kind: str) -> list[dict]:
        self.listed.append(kind)
        return [{"name": n, "label": lb} for n, lb in self.held.get(kind, [])]

    def answer(self) -> dict:
        """The ``labelled`` block of a host answer: every kind this reader holds."""
        return {k: self.list_kind(k) for k in KINDS if k in self.held}


def _with_labelled(d: Path, host: str, block: dict) -> None:
    doc = json.loads((d / f"{host}.json").read_text())
    doc["labelled"] = block
    (d / f"{host}.json").write_text(json.dumps(doc))


def _inventory(tmp_path: Path, reader: FakeLabelledReader) -> dict:
    d = write_census(tmp_path / "c", {"edge": []})
    _with_labelled(d, "edge", reader.answer())
    inventory, _ = census.gather(d)
    return inventory


def _problems(inventory: dict) -> list[str]:
    tree, _ = ld.discover(ROOT / "modules", EXAMPLES, None)
    slots = ld.load_yaml(EXAMPLES / "slots.yml")["slots"]
    roles = json.loads((ROOT / "examples" / "model_roles.json").read_text())["roles"]
    # the units are not what is under test: leave them out of the comparison
    inventory = {k: v for k, v in inventory.items() if k not in ("units", "listening")}
    inventory["not_gathered"] = [*inventory["not_gathered"], "units"]
    report = ld.check(
        tree,
        slots=slots,
        roles=roles,
        in_tree_roots=(ROOT / "modules", EXAMPLES),
        site=ld.load_yaml(SMALL_LAB),
        inventory=inventory,
    )
    _problems.notes = report.notes
    return [str(p) for p in report.problems if "label" in str(p)]


# ----------------------------------------------------------------------------- gather


def test_gather_reads_labelled_objects_by_name_and_label(tmp_path):
    reader = FakeLabelledReader(
        sso_clients=[("client-a", SELECTED), ("client-b", labels.RESERVED_SITE)],
        dns_records=[("a.example.test", "builtin"), ("b.example.test", None)],
        firewall_rules=[("chain-a", f"hnx:{SELECTED}")],
    )
    d = write_census(tmp_path / "c", {"edge": [], "core": []})
    _with_labelled(d, "edge", reader.answer())
    _with_labelled(d, "core", {"sso_clients": [{"name": "client-a", "label": SELECTED}]})
    inventory, notes = census.gather(d)
    assert inventory["labelled"] == {
        "sso_clients": [
            {"name": "client-a", "label": SELECTED},
            {"name": "client-b", "label": "hnx:site"},
        ],
        "dns_records": [{"name": "a.example.test", "label": "builtin"}, {"name": "b.example.test"}],
        "firewall_rules": [
            {"name": "chain-a", "label": SELECTED}
        ],  # a comment's hnx:<id> is the id
    }
    assert (
        inventory["not_gathered"][-1:] == ["secrets"]
        and "sso_clients" not in inventory["not_gathered"]
    )
    assert any("not gathered" in n and "secrets" in n for n in notes)
    assert ld._errors(ld._schema("platform", "module_inventory.schema.json"), inventory) == []
    assert reader.listed == ["sso_clients", "dns_records", "firewall_rules"]


def test_a_census_that_read_no_labelled_kind_leaves_them_all_not_gathered(tmp_path):
    inventory, _ = census.gather(write_census(tmp_path / "c", {"edge": []}))
    assert "labelled" not in inventory
    assert set(KINDS) <= set(inventory["not_gathered"])


@pytest.mark.parametrize(
    ("block", "why"),
    [
        ({}, "not a map of kind to a list"),
        ({"tables": []}, "not a map of kind to a list"),
        ({"secrets": "x"}, "not a list"),
        ({"secrets": [{"name": "a"}]}, "is not {name, label}"),
        ({"secrets": [{"name": "a b", "label": None}]}, "no valid name"),
        ({"secrets": [{"name": "a", "label": "Bad Label"}]}, "no owner"),
        ({"secrets": [{"name": "a", "label": 3}]}, "no owner"),
        ({"secrets": [{"name": "a", "label": None}] * 2}, "listed twice"),
        ({"secrets": [{"name": "a", "label": None, "value": "x"}]}, "is not {name, label}"),
    ],
)
def test_a_labelled_answer_off_the_shape_makes_the_census_unreadable(tmp_path, block, why):
    d = write_census(tmp_path / "c", {"edge": []})
    _with_labelled(d, "edge", block)
    with pytest.raises(census.CensusError, match=why.replace("{", r"\{").replace("}", r"\}")):
        census.gather(d)


def test_two_hosts_that_label_one_object_differently_make_the_census_unreadable(tmp_path):
    d = write_census(tmp_path / "c", {"a": [], "b": []})
    _with_labelled(d, "a", {"secrets": [{"name": "s", "label": SELECTED}]})
    _with_labelled(d, "b", {"secrets": [{"name": "s", "label": None}]})
    with pytest.raises(census.CensusError, match="labelled differently"):
        census.gather(d)


# ----------------------------------------------------------------------------- the check


def test_a_labelled_leftover_of_an_unselected_module_fails(tmp_path):
    inv = _inventory(tmp_path, FakeLabelledReader(sso_clients=[("client-x", UNSELECTED)]))
    assert _problems(inv) == [
        f"running: sso_clients client-x is labelled {UNSELECTED}, which the site does not select"
    ]


def test_an_unlabelled_object_fails(tmp_path):
    inv = _inventory(tmp_path, FakeLabelledReader(secrets=[("secret:x/y", None)]))
    assert _problems(inv) == [
        "running: secrets secret:x/y carries no module, reserved or builtin label"
    ]


def test_selected_reserved_and_builtin_objects_do_not_fail(tmp_path):
    reader = FakeLabelledReader(
        sso_clients=[("c1", SELECTED), ("c2", "hnx:core"), ("c3", "hnx:site"), ("c4", "builtin")],
        dns_records=[("a.example.test", "builtin")],
        firewall_rules=[("r1", f"hnx:{SELECTED}")],
        secrets=[("s1", SELECTED)],
    )
    assert _problems(_inventory(tmp_path, reader)) == []
    assert not any("not compared" in n and "sso_clients" in n for n in _problems.notes)


def test_an_unread_kind_is_not_gathered_and_never_clean(tmp_path):
    # a read that listed only the SSO clients: the three others are noted, none is judged
    inv = _inventory(tmp_path, FakeLabelledReader(sso_clients=[("c1", SELECTED)]))
    assert _problems(inv) == []
    assert any("dns_records, firewall_rules, secrets: not compared" in n for n in _problems.notes)
    # a kind the inventory names in not_gathered is skipped even when a list is there
    held = copy.deepcopy(inv)
    held["labelled"]["sso_clients"] = [{"name": "c9", "label": UNSELECTED}]
    held["not_gathered"].append("sso_clients")
    assert _problems(held) == []
    # an inventory made before the census read these kinds judges none of them
    old = {k: v for k, v in inv.items() if k != "labelled"}
    assert _problems(old) == []
    assert any("sso_clients, dns_records" in n for n in _problems.notes)


def test_the_unit_of_judgement_is_the_label_alone():
    sel = {SELECTED: {}}
    inv = {"labelled": {k: [{"name": "n"}] for k in KINDS}, "not_gathered": []}
    assert [str(p) for p in ld.labelled_problems(sel, inv)] == [
        f"running: {k} n carries no module, reserved or builtin label" for k in KINDS
    ]
