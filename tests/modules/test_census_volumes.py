# SPDX-License-Identifier: Apache-2.0
"""The census of what hosts persist (ADR-0040 plan step 4): ``hnx modules gather`` reads each
host's ``volumes`` strictly, and the check flags a mount or volume no selected module declares.  A
host that was not gathered is never taken for clean."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from homelabnext.modules import census, mounts
from homelabnext.modules import loader as ld
from tests.modules.test_census import EXAMPLES, SMALL_LAB, write_census

ROOT = Path(__file__).resolve().parents[2]
DATA = "/var/lib/hnx-modules"
#: a module the small lab selects, and one it does not
SELECTED = "external-collector"
UNSELECTED = "other-object-store"


def _volumes(found=(), unused=0, unread=()) -> dict:
    return {"found": list(found), "unused_anonymous": unused, "unread": list(unread)}


def _item(kind: str, name: str, **more: str) -> dict:
    return {"kind": kind, "name": name, **more}


def _anon(project: str | None, container: str) -> dict:
    owner = f"{project}/db" if project else "registry.example.com/db"
    more = {"project": project} if project else {}
    return _item(
        "anonymous",
        f"anonymous:{owner}:/data",
        container=container,
        image="registry.example.com/db:1",
        target="/data",
        **more,
    )


def _with(d: Path, host: str, volumes) -> None:
    doc = json.loads((d / f"{host}.json").read_text())
    doc["volumes"] = volumes
    (d / f"{host}.json").write_text(json.dumps(doc))


def _inventory(tmp_path: Path, **hosts) -> tuple[dict, list[str]]:
    d = write_census(tmp_path / "c", {h: [] for h in hosts})
    for host, volumes in hosts.items():
        if volumes is not None:
            _with(d, host, volumes)
    return census.gather(d)


def _check(inventory: dict, lab_volumes=None) -> ld.Report:
    tree, _ = ld.discover(ROOT / "modules", EXAMPLES, None)
    slots = ld.load_yaml(EXAMPLES / "slots.yml")["slots"]
    roles = json.loads((ROOT / "examples" / "model_roles.json").read_text())["roles"]
    inventory = {k: v for k, v in inventory.items() if k not in ("units", "listening")}
    inventory["not_gathered"] = [*inventory["not_gathered"], "units"]
    site = ld.load_yaml(SMALL_LAB)
    if lab_volumes is not None:
        site["lab_volumes"] = lab_volumes
    return ld.check(
        tree,
        slots=slots,
        roles=roles,
        in_tree_roots=(ROOT / "modules", EXAMPLES),
        site=site,
        inventory=inventory,
    )


def _strays(report: ld.Report) -> list[str]:
    return [p.message for p in report.problems if p.where == "running" and "volumes " in p.message]


def _manifest(module: str) -> dict:
    tree, _ = ld.discover(ROOT / "modules", EXAMPLES, None)
    return tree.mods[module]


def test_a_stray_volume_on_a_host_is_a_problem(tmp_path):
    inventory, _ = _inventory(tmp_path, edge=_volumes([_item("volume", "left_data")]))
    assert "volumes" not in inventory["not_gathered"]
    assert _strays(_check(inventory)) == [
        "volumes volume left_data on edge is declared by no selected module; to keep it, list it "
        "under lab_volumes in the selection with why"
    ]


def test_an_ungathered_host_is_not_gathered_never_clean(tmp_path):
    # no host's answer carries volumes (an older census role)
    inventory, notes = _inventory(tmp_path, edge=None)
    assert "volumes" in inventory["not_gathered"] and "volumes" not in inventory
    assert any("volumes not gathered" in n for n in notes)
    report = _check(inventory)
    assert any("volumes" in n and "not compared" in n for n in report.notes)


def test_an_inventory_made_before_the_kind_existed_is_noted(tmp_path):
    inventory, _ = _inventory(tmp_path, edge=None)
    inventory["not_gathered"].remove("volumes")
    assert any("volumes" in n and "not compared" in n for n in _check(inventory).notes)


def test_one_host_of_two_not_gathered_is_named_and_the_other_still_judged(tmp_path):
    inventory, notes = _inventory(tmp_path, edge=_volumes([_item("volume", "left")]), old=None)
    assert any(n.startswith("old: volumes not gathered:") for n in notes)
    report = _check(inventory)
    assert len(_strays(report)) == 1
    assert any(n.startswith("volumes on old not compared in whole:") for n in report.notes)


def test_what_a_host_could_not_ask_is_carried_to_the_check(tmp_path):
    why = "container volumes and binds: the connection user may not ask the container engine"
    inventory, _ = _inventory(tmp_path, edge=_volumes(unread=[why]))
    report = _check(inventory)
    assert f"volumes on edge not compared in whole: {why}" in report.notes


def test_declared_and_unselected_folders(tmp_path):
    found = [
        _item("folder", f"{DATA}/{SELECTED}"),
        _item("folder", f"{DATA}/{SELECTED.replace('-', '_')}"),
        _item("folder", f"{DATA}/{UNSELECTED}"),
        _item("folder", f"{DATA}/gone-module"),
        _item("mount", f"{DATA}/{SELECTED}"),  # the disk cap at a module's root
        _item("bind", f"{DATA}/{SELECTED}/export/a"),
        _item("bind", f"{DATA}/{SELECTED}/undeclared"),
    ]
    inventory, _ = _inventory(tmp_path, edge=_volumes(found))
    said = sorted(m.split(";")[0] for m in _strays(_check(inventory)))
    assert said == sorted(
        [
            f"volumes folder {DATA}/{UNSELECTED} on edge is {UNSELECTED}'s, which the site does "
            "not select",
            f"volumes folder {DATA}/gone-module on edge is declared by no selected module",
            f"volumes bind {DATA}/{SELECTED}/undeclared on edge is declared by no selected module",
        ]
    )


def _judge(sel: list[str], found: list[dict], unused: int = 0) -> tuple[list[str], list[str]]:
    """:func:`ld.volume_problems` with ``sel`` selected, over the real manifests."""
    tree, _ = ld.discover(ROOT / "modules", EXAMPLES, None)
    inventory = {"volumes": [{"host": "h", **_volumes(found, unused)}]}
    problems, notes = ld.volume_problems(tree, {}, {n: {} for n in sel}, inventory)
    return [p.message.split(";")[0] for p in problems], notes


def test_a_declared_path_and_volume_are_not_strays():
    assert "store" in mounts.declared(_manifest("orchestration"))
    base = f"{DATA}/orchestration/store"
    found = [
        _item("folder", f"{DATA}/orchestration"),
        _item("bind", base),
        _item("bind", f"{base}/sub"),
        _item("volume", "store"),
        _item("volume", "orchestration_store", project="orchestration", volume="store"),
        _item("volume", "a-view-of-it", device=base),
    ]
    assert _judge(["orchestration"], found)[0] == []
    # the same, with the module not selected: every one is a stray
    assert len(_judge([], found)[0]) == len(found)


def test_a_volume_of_another_modules_project_and_an_anonymous_one():
    found = [
        # a selected module's short name, in another module's project
        _item("volume", "research_store", project="research", volume="store"),
        _anon("orchestration", "orchestration-db-1"),
        _anon("research", "research-db-1"),
        _anon(None, "stray-1"),
    ]
    said, notes = _judge(["orchestration"], found, unused=3)
    assert said == [
        "volumes volume research_store on h is research's, which the site does not select",
        "volumes anonymous anonymous:research/db:/data (container research-db-1, image "
        "registry.example.com/db:1) on h is research's, which the site does not select",
        "volumes anonymous anonymous:registry.example.com/db:/data (container stray-1, image "
        "registry.example.com/db:1) on h is declared by no selected module",
    ]
    assert (
        "volumes on h: container orchestration-db-1 of orchestration writes into an unnamed "
        "volume at /data: name it or declare it" in notes
    )
    assert any(n.startswith("3 anonymous volume(s) that no container uses") for n in notes)


def test_the_site_lists_what_it_keeps(tmp_path):
    found = [_item("volume", "scratch"), _item("anonymous", "anonymous:x/y:/data")]
    inventory, _ = _inventory(tmp_path, edge=_volumes(found))
    listed = [{"name": i["name"], "why": "kept by hand"} for i in found]
    assert _strays(_check(inventory, listed)) == []


def test_a_known_gap_is_noted_and_not_reported(tmp_path):
    # tools/module_state.allow.yml lists this mount of a module the small lab selects, or the
    # test picks any module's and selects nothing else about it
    tree, _ = ld.discover(ROOT / "modules", EXAMPLES, None)
    site = ld.load_yaml(SMALL_LAB)
    debt = ld._StateDebt(tree)
    name, gap = next(
        (n, m)
        for n in sorted(tree.mods)
        for _, m in sorted(debt.excused(n)[3], key=str)
        if m.startswith(f"{DATA}/") and "{{" not in m
    )
    sel = {name: {}}
    inventory = {"volumes": [{"host": "h", **_volumes([_item("bind", gap)])}]}
    problems, notes = ld.volume_problems(tree, site, sel, inventory)
    assert problems == []
    assert any("known gaps" in n for n in notes)
    # with the module not selected, the gap excuses nothing
    assert ld.volume_problems(tree, site, {}, inventory)[0]


def test_an_unbound_projects_short_name_is_not_a_declared_word():
    assert "store" in mounts.declared(_manifest("orchestration"))
    found = [_item("volume", "oldapp_store", project="oldapp", volume="store")]
    assert _judge(["orchestration"], found)[0] == [
        "volumes volume oldapp_store on h is declared by no selected module"
    ]
    # a volume with no project is declared by the name it has
    assert _judge(["orchestration"], [_item("volume", "store")])[0] == []


def test_a_project_that_differs_from_a_module_id_in_hyphens_only_is_that_module():
    said, notes = _judge(["research-intake"], [_anon("researchintake", "box-1")])
    assert said == []
    assert any("of research-intake writes into an unnamed volume" in n for n in notes)


def _many(hosts: int, items: int, length: int = 40) -> dict:
    return {
        f"host-{h:02d}": _volumes(
            [_item("volume", f"{'v' * length}-{h}-{i}") for i in range(items)]
        )
        for h in range(hosts)
    }


@pytest.mark.parametrize(("items", "length", "whole"), [(30, 40, True), (500, 200, False)])
def test_sixty_hosts_inventory_stays_within_what_the_loader_reads(tmp_path, items, length, whole):
    hosts = _many(60, items, length)
    hosts["small"] = _volumes([_item("volume", "kept")])
    d = write_census(tmp_path / "c", {h: [] for h in hosts})
    for host, volumes in hosts.items():
        _with(d, host, volumes)
    inventory, notes = census.gather(d)
    out = tmp_path / "inventory.json"
    out.write_text(json.dumps(inventory, indent=2) + "\n")
    assert ld.load_input(out, ld.Budget()) == inventory
    by_host = {v["host"]: v for v in inventory["volumes"]}
    assert by_host["small"]["found"] and by_host["small"]["unread"] == []
    big = by_host["host-00"]
    assert (len(big["found"]) == items and not big["unread"]) is whole
    if not whole:
        assert big["found"] and "item(s) are not listed" in big["unread"][0]
        assert any(n.startswith("host-00: volumes not gathered:") for n in notes)


@pytest.mark.parametrize(
    "volumes",
    [
        [],
        {"found": [], "unread": []},
        _volumes([{"kind": "file", "name": "x"}]),
        _volumes([_item("volume", "a b")]),
        _volumes([_item("volume", "x" * 513)]),
        _volumes([{**_item("volume", "x"), "contents": "y"}]),
        _volumes([{"kind": "volume"}]),
        _volumes(unused=-1),
        _volumes(unused=True),
        _volumes(unread=["x\x1b"]),
        _volumes(unread=["x"] * 9),
        _volumes([_item("volume", "x")] * (census.MAX_VOLUMES + 1)),
    ],
)
def test_a_volumes_answer_off_the_shape_fails_the_census(tmp_path, volumes):
    with pytest.raises(census.CensusError):
        _inventory(tmp_path, edge=volumes)
