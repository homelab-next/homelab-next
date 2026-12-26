# SPDX-License-Identifier: Apache-2.0
"""The start order in the terraform-proxmox render (ADR-0042 decision 7, plan step 8)."""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.compute import cli, render
from homelabnext.compute.loader import (
    load_fleet,
    load_registry_for,
    registry_placement,
    registry_stateful,
    schema_problems,
)
from homelabnext.compute.render import ORDER_TARGET
from homelabnext.compute.zones import site_facts

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "examples" / "four-box-lab"
GOLDEN = Path(__file__).resolve().parent / "golden"
SELECTION = Path(__file__).resolve().parent / "no-modules.selection.yml"


def run(lab, out, *extra):
    return cli.main(
        [
            "render",
            str(lab / "guests"),
            "--site",
            str(lab / "site.yml"),
            "--target",
            ORDER_TARGET,
            "--out",
            str(out),
            *extra,
        ]
    )


def orders(out):
    found = {}
    for f in out.glob("*.tf"):
        m = re.search(r"startup \{\n\s+order\s+= (\d+)\n\s+up_delay\s+= (\d+)\n  \}", f.read_text())
        if m:
            assert m[2] == "30"
            found[f.stem.split("-", 1)[1]] = int(m[1])
    return found


#: the two flags that ask for a start order
ASKED = ["--selection", str(SELECTION), "--modules", str(ROOT / "modules")]


def ordered(lab, out, *extra):
    return run(lab, out, *ASKED, *extra)


def copy_lab(tmp_path):
    lab = tmp_path / "lab"
    shutil.copytree(LAB, lab)
    return lab


def test_the_example_labs_start_order_matches_its_golden(tmp_path):
    assert ordered(LAB, tmp_path / "out") == 0
    golden = json.loads((GOLDEN / "four-box-lab.start-order.json").read_text())
    assert orders(tmp_path / "out") == golden


def test_each_guest_gets_the_earliest_tier_of_its_rows(tmp_path):
    assert ordered(LAB, tmp_path / "out") == 0
    boot = json.loads((GOLDEN / "four-box-lab.boot-order.json").read_text())
    tier = {m["id"]: t["tier"] for t in boot["tiers"] for m in t["members"]}
    want = {}
    for e in boot["edges"]:
        if "host" in e["why"]:
            name = e["to"].removeprefix("host:")
            want[name] = min(tier[e["from"]], want.get(name, 10**6))
    got = orders(tmp_path / "out")
    assert got and got == {n: t for n, t in want.items() if n in got}
    rendered = {f.stem.split("-", 1)[1] for f in (tmp_path / "out").glob("[vc][mt]-*.tf")}
    assert set(got) == rendered & set(want)


def test_a_node_render_holds_the_orders_of_the_whole_lab(tmp_path):
    assert ordered(LAB, tmp_path / "all") == 0
    assert ordered(LAB, tmp_path / "one", "--node", "main-1") == 0
    one = orders(tmp_path / "one")
    assert one and one.items() <= orders(tmp_path / "all").items()


def test_a_guest_without_a_row_gets_no_block():
    facts = site_facts(LAB / "site.yml")
    fleet = load_fleet(LAB / "guests", facts["zones"], power=facts["power"])
    name = fleet.iac()[0].name
    out = render(dataclasses.replace(fleet, start_order={name: 2}), ORDER_TARGET)
    with_block = [f for f, text in out.items() if "startup {" in text]
    assert len(with_block) == 1 and with_block[0].endswith(f"-{name}.tf")


def test_a_manual_guest_with_a_row_gets_the_command_in_the_manual_steps():
    facts = site_facts(LAB / "site.yml")
    fleet = load_fleet(LAB / "guests", facts["zones"], power=facts["power"])
    g = fleet.iac()[0]
    by_hand = dataclasses.replace(g, raw={**g.raw, "provisioning": "manual"})
    fleet = dataclasses.replace(fleet, guests=(by_hand,), start_order={g.name: 4})
    tool = "qm" if g.kind == "vm" else "pct"
    text = render(fleet, ORDER_TARGET)["MANUAL.md"]
    assert f"`{tool} set {g.vmid} --startup order=4,up=30`" in text


def with_a_cycle(tmp_path):
    lab = copy_lab(tmp_path)
    reg = yaml.safe_load((lab / "services.yml").read_text())
    a, b = [n for n, r in reg["services"].items() if r["capability"] != "dns"][:2]
    reg["services"][a]["upstreams"] = [reg["services"][b]["capability"]]
    reg["services"][b]["upstreams"] = [reg["services"][a]["capability"]]
    (lab / "services.yml").write_text(yaml.safe_dump(reg, sort_keys=False))
    return lab


def with_no_registry(tmp_path):
    lab = copy_lab(tmp_path)
    (lab / "services.yml").unlink()
    return lab


def with_an_impossible_placement(tmp_path):
    lab = copy_lab(tmp_path)
    guest = lab / "guests" / "bus-1.yml"
    doc = yaml.safe_load(guest.read_text())
    doc["placement"]["node"] = "nowhere-1"
    guest.write_text(yaml.safe_dump(doc, sort_keys=False))
    return lab


@pytest.mark.parametrize(
    "broken,says",
    [
        (with_a_cycle, "cycle"),
        (with_no_registry, "no service registry"),
        (with_an_impossible_placement, "nowhere-1"),
    ],
)
def test_an_order_asked_for_and_not_possible_renders_nothing(tmp_path, capsys, broken, says):
    assert ordered(broken(tmp_path), tmp_path / "out") == 1
    assert not (tmp_path / "out").exists()
    assert says in capsys.readouterr().err


@pytest.mark.parametrize("lab", ["four-box-lab", "lab-topology", "minimal"])
def test_without_the_flags_a_site_with_a_registry_renders_as_before(tmp_path, capsys, lab):
    base = ROOT / "examples" / lab
    assert run(base, tmp_path / "out") == 0
    assert capsys.readouterr().err == ""
    # the path from before the order existed: guests loaded, rendered, no registry graph
    facts = site_facts(base / "site.yml")
    reg = load_registry_for(base / "site.yml")
    before = render(
        load_fleet(
            base / "guests",
            facts["zones"],
            domain=facts["domain"] or "example.internal",
            power=facts["power"],
            placement=registry_placement(reg),
            stateful=registry_stateful(reg),
        ),
        ORDER_TARGET,
    )
    got = {f.name: f.read_text() for f in (tmp_path / "out").iterdir()}
    assert got == before
    assert not any("startup" in text for text in got.values())


def test_a_guest_that_ignores_startup_gets_the_command_in_the_manual_steps():
    facts = site_facts(LAB / "site.yml")
    fleet = load_fleet(LAB / "guests", facts["zones"], power=facts["power"])
    g = fleet.iac()[0]
    ignoring = dataclasses.replace(g, raw={**g.raw, "lifecycle": {"ignore_changes": ["startup"]}})
    fleet = dataclasses.replace(fleet, guests=(ignoring,), start_order={g.name: 4})
    tool = "qm" if g.kind == "vm" else "pct"
    line = f"`{tool} set {g.vmid} --startup order=4,up=30`"
    out = render(fleet, ORDER_TARGET)
    assert line in out["MANUAL.md"]
    # no block either: ignore_changes does not cover the creation of a new guest
    assert not any("startup {" in text for text in out.values())
    unordered = dataclasses.replace(fleet, start_order={})
    assert "Start order" not in render(unordered, ORDER_TARGET)["MANUAL.md"]


def edit(path, change):
    doc = yaml.safe_load(path.read_text())
    change(doc)
    path.write_text(yaml.safe_dump(doc, sort_keys=False))


def elsewhere(host):
    """An address in the zone of the host that no host of the lab holds."""
    return str(ipaddress.ip_address(host["address"]) + 40)


def test_a_row_on_a_host_that_is_no_guest_is_not_silent(tmp_path, capsys):
    lab = copy_lab(tmp_path)

    def move(reg):
        reg["hosts"]["bus-box"] = {
            **reg["hosts"]["bus-1"],
            "address": elsewhere(reg["hosts"]["bus-1"]),
        }
        for row in reg["services"].values():
            if row["host"] == "bus-1":
                row["host"] = "bus-box"

    edit(lab / "services.yml", move)
    assert ordered(lab, tmp_path / "out") == 0
    err = capsys.readouterr().err
    assert "no registry row stands on these guests" in err and "bus-1" in err
    assert "which have no guest file: bus-box" in err


def test_a_capability_the_registry_places_elsewhere_changes_no_order(tmp_path, capsys):
    lab = copy_lab(tmp_path)
    assert ordered(lab, tmp_path / "before") == 0
    assert "capability declarations" not in capsys.readouterr().err
    edit(lab / "guests" / "bus-1.yml", lambda g: g.update(capability="cap:notify"))
    assert ordered(lab, tmp_path / "out") == 0
    assert "capability declarations of the guests disagree" in capsys.readouterr().err
    assert orders(tmp_path / "out") == orders(tmp_path / "before")


def test_a_guest_the_registry_disagrees_with_is_refused(tmp_path, capsys):
    lab = copy_lab(tmp_path)
    edit(
        lab / "services.yml",
        lambda r: r["hosts"]["bus-1"].update(address=elsewhere(r["hosts"]["bus-1"])),
    )
    assert ordered(lab, tmp_path / "out") == 1
    assert not (tmp_path / "out").exists()
    assert "bus-1" in capsys.readouterr().err


@pytest.mark.parametrize(
    "change",
    [lambda s: s.update(switches=None), lambda s: s["router"].pop("id")],
    ids=["switches-null", "router-without-id"],
)
def test_a_site_the_schema_refuses_exits_1_without_a_traceback(tmp_path, capsys, change):
    lab = copy_lab(tmp_path)
    edit(lab / "site.yml", change)
    assert ordered(lab, tmp_path / "out") == 1
    assert not (tmp_path / "out").exists()
    assert "site.yml" in capsys.readouterr().err


def test_a_needed_guest_that_does_not_start_on_boot_is_named(tmp_path, capsys):
    lab = copy_lab(tmp_path)
    assert ordered(lab, tmp_path / "before") == 0
    assert "on_boot: false" not in capsys.readouterr().err
    edit(
        lab / "guests" / "dns-1.yml", lambda g: g.setdefault("lifecycle", {}).update(on_boot=False)
    )
    assert ordered(lab, tmp_path / "out") == 0
    err = capsys.readouterr().err
    assert "on_boot: false, so they start without them: dns-1" in err


@pytest.mark.parametrize(
    "target,extra",
    [
        (ORDER_TARGET, ["--selection", "x.yml"]),
        (ORDER_TARGET, ["--modules", "x"]),
        ("libvirt", ["--modules", "x"]),
    ],
)
def test_selection_and_modules_are_refused_where_they_cannot_be_used(tmp_path, target, extra):
    args = ["render", str(LAB / "guests"), "--site", str(LAB / "site.yml"), "--target", target]
    assert cli.main([*args, *extra]) == 2


def test_an_unreadable_selection_exits_2(tmp_path):
    extra = ["--selection", str(tmp_path / "no.yml"), "--modules", str(ROOT / "modules")]
    assert run(LAB, tmp_path / "out", *extra) == 2


def test_a_guest_file_cannot_write_an_order():
    guest = yaml.safe_load(next(LAB.glob("guests/[!_]*.yml")).read_text())
    guest["lifecycle"] = {"startup": {"order": 1}}
    assert any("startup" in str(p) for p in schema_problems(guest, "guest"))
