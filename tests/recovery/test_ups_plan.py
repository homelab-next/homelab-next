# SPDX-License-Identifier: Apache-2.0
"""The UPS shutdown plan (ADR-0042 decision 9): who stops, in which order, and who never is."""

from __future__ import annotations

import copy
import json

import pytest
import yaml
from upslab import STOP, lab, make_plan, plan_args

from homelabnext.recovery import cli, order, ups_plan

EVERY = ("--monitor", "ups-a=main-1", "--monitor", "ups-b=sensor-1")
ONE = {"sensor-1": "ups-a", "detonation-1": "ups-a"}


def hosts(plan, ups):
    return [e["host"] for p in plan["ups"] if p["id"] == ups for e in p["hosts"]]


def entry(plan, host):
    return ups_plan.find(plan, host)[1]


def test_hosts_stop_in_reverse_start_order_and_the_monitor_last(tmp_path):
    plan = make_plan(lab(tmp_path, power=ONE), "--monitor", "ups-a=main-1")
    # detonation's row starts in tier 6, dns-2 and sensor-1 in 5, main-1 carries DNS (4)
    assert hosts(plan, "ups-a") == ["detonation-1", "dns-2", "sensor-1", "main-1"]
    assert [e["wave"] for p in plan["ups"][:1] for e in p["hosts"]] == [0, 1, 1, 2]
    assert entry(plan, "main-1")["role"] == "primary"


def test_the_monitor_is_last_even_when_it_would_stop_first(tmp_path):
    plan = make_plan(lab(tmp_path, power=ONE), "--monitor", "ups-a=detonation-1")
    assert hosts(plan, "ups-a")[-1] == "detonation-1"
    assert entry(plan, "detonation-1")["role"] == "primary"


def test_each_ups_plan_holds_only_what_it_feeds(tmp_path):
    plan = make_plan(lab(tmp_path), *EVERY, "--stop-point", f"bus-1={STOP}")
    assert hosts(plan, "ups-a") == ["dns-2", "main-1"]
    assert hosts(plan, "ups-b") == ["detonation-1", "sensor-1"]
    assert [p["stop_only"] for p in plan["ups"] if p["id"] == "ups-b"] == [[]]
    assert [s["host"] for p in plan["ups"] for s in p["stop_only"]] == ["bus-1"]


def test_stop_files_are_every_entry_s_first_step_and_only_local(tmp_path):
    plan = make_plan(
        lab(tmp_path), *EVERY, "--stop-point", f"main-1={STOP}", "--stop-point", f"bus-1={STOP}"
    )
    entries = [e for p in plan["ups"] for e in (*p["hosts"], *p["stop_only"])]
    assert all(e["steps"][0]["do"] == "stop-files" for e in entries)
    assert entry(plan, "main-1")["steps"][0]["paths"] == [STOP]
    assert entry(plan, "bus-1") == {
        "host": "bus-1",
        "on": "main-1",
        "role": "stop-only",
        "steps": [{"do": "stop-files", "paths": [STOP]}],
    }
    # main-1 gives its guest time to write its own stop file before stopping it
    wait = next(s for s in entry(plan, "main-1")["steps"] if s["do"] == "wait")
    assert wait["for_guest_stop_files"] is True


def test_the_controller_s_row_is_a_stop_point(tmp_path):
    d = lab(tmp_path)
    reg = (d / "services.yml").read_text()
    assert "capability: password-manager" in reg
    (d / "services.yml").write_text(
        reg.replace("capability: password-manager", "capability: orchestration")
    )
    plan = make_plan(d, *EVERY)
    assert entry(plan, "vault-1")["steps"][0]["paths"] == [STOP]


def test_a_gateway_or_broker_no_stop_point_names_is_named_with_the_option(tmp_path):
    d = lab(tmp_path)
    reg = yaml.safe_load((d / "services.yml").read_text())
    assert not [n for n in make_plan(d, *EVERY)["notes"] if "fleet stop is not" in n]
    row = next(s for s in reg["services"].values() if s["capability"] == "password-manager")
    for name, port, capability in (
        ("inference", 4100, "inference"),
        ("agent-broker", 4200, "broker"),
    ):
        reg["services"][name] = {**copy.deepcopy(row), "capability": capability, "port": port}
    (d / "services.yml").write_text(yaml.safe_dump(reg, sort_keys=False))

    said = [n for n in make_plan(d, *EVERY)["notes"] if "fleet stop is not" in n]
    machine = row["host"]
    assert [n.split(":")[0] for n in said] == [
        f"the broker service agent-broker on {machine}",
        f"the inference service inference on {machine}",
    ]
    assert all(n.endswith(f"add --stop-point {machine}={STOP}") for n in said)
    assert all("its registry row has no fleet_stop_dir" in n for n in said)
    named = make_plan(d, *EVERY, "--stop-point", f"{machine}={STOP}")["notes"]
    assert not [n for n in named if "fleet stop is not" in n]


def _rows(d, **rows):
    """Add rows to the lab's registry: name -> (capability, machine, fleet_stop_dir or None)."""
    reg = yaml.safe_load((d / "services.yml").read_text())
    like = next(s for s in reg["services"].values() if s["capability"] == "password-manager")
    for i, (name, (capability, machine, folder)) in enumerate(rows.items()):
        row = {**copy.deepcopy(like), "capability": capability, "port": 4100 + i}
        row["host"] = machine
        if folder is not None:
            row["fleet_stop_dir"] = folder
        reg["services"][name.replace("_", "-")] = row
    # a row's machine is one of the registry's hosts
    for i, (_, machine, _) in enumerate(rows.values()):
        reg["hosts"].setdefault(machine, {"address": f"192.0.2.{200 + i}", "zone": like_zone(reg)})
    (d / "services.yml").write_text(yaml.safe_dump(reg, sort_keys=False))


def like_zone(reg):
    return next(iter(reg["zones"]))


def stop_paths(plan, host):
    first = entry(plan, host)["steps"][0]
    return first["paths"] if first["do"] == "stop-files" else []


def test_the_controller_s_gateway_s_and_broker_s_stop_files_are_found(tmp_path):
    d = lab(tmp_path)
    _rows(
        d,
        controller=("orchestration", "main-1", None),
        gateway=("inference", "dns-2", "/etc/gw-stop"),
        broker=("broker", "vault-1", "/var/lib/broker-stop"),  # inside a VM
    )
    plan = make_plan(d, *EVERY)
    assert stop_paths(plan, "main-1") == [STOP]
    assert stop_paths(plan, "dns-2") == ["/etc/gw-stop/stop"]
    assert stop_paths(plan, "vault-1") == ["/var/lib/broker-stop/stop"]
    assert entry(plan, "vault-1")["role"] == "stop-only"
    assert not [n for n in plan["notes"] if "stop" in n and "service" in n]


def test_a_stop_that_is_off_is_said_and_gets_no_file(tmp_path):
    d = lab(tmp_path)
    _rows(d, controller=("orchestration", "main-1", ""), gateway=("llm-gateway", "dns-2", ""))
    plan = make_plan(d, *EVERY)
    assert not stop_paths(plan, "main-1") and not stop_paths(plan, "dns-2")
    said = [n for n in plan["notes"] if "fleet_stop_dir is empty" in n]
    assert [n.split(":")[0] for n in said] == [
        "the llm-gateway service gateway on dns-2",
        "the orchestration service controller on main-1",
    ]


@pytest.mark.parametrize("folder", ["relative/dir", "/etc/../x"])
def test_a_wrong_directory_is_refused(tmp_path, folder):
    d = lab(tmp_path)
    _rows(d, gateway=("inference", "dns-2", folder))
    with pytest.raises(order.Refused, match="fleet_stop_dir"):
        make_plan(d, *EVERY)


def test_a_stop_point_wins_over_what_the_registry_places(tmp_path):
    d = lab(tmp_path)
    _rows(d, gateway=("inference", "dns-2", "/etc/gw-stop"))
    plan = make_plan(d, *EVERY, "--stop-point", "dns-2=/etc/other/stop")
    assert stop_paths(plan, "dns-2") == ["/etc/other/stop"]
    [said] = [n for n in plan["notes"] if "--stop-point replaces" in n]
    assert "gateway on dns-2" in said and "/etc/gw-stop/stop" in said
    same = make_plan(d, *EVERY, "--stop-point", "dns-2=/etc/gw-stop/stop")
    assert not [n for n in same["notes"] if "--stop-point replaces" in n]


def test_no_step_uses_a_credential_or_reaches_another_host(tmp_path):
    plan = make_plan(lab(tmp_path), *EVERY, "--stop-point", f"bus-1={STOP}")
    allowed = {
        "stop-files": {"do", "paths"},
        "wait-secondaries": {"do"},
        "wait": {"do", "wave", "for_guest_stop_files"},
        "guests": {"do"},
        "self": {"do"},
    }
    for p in plan["ups"]:
        for e in (*p["hosts"], *p["stop_only"]):
            assert set(e) <= {"host", "on", "role", "wave", "steps"}
            for step in e["steps"]:
                assert set(step) == allowed[step["do"]]
    assert not any(w in json.dumps(plan) for w in ("secret:", "password", "token", "ssh", "https"))


def test_what_no_ups_feeds_is_named_and_never_planned(tmp_path):
    plan = make_plan(
        lab(tmp_path, power={"sensor-1": "none", "detonation-1": "ups-a+ups-b"}),
        "--monitor",
        "ups-a=main-1",
    )
    why = {n["machine"]: n["why"] for n in plan["not_planned"]}
    assert "no UPS feeds it" in why["sensor-1"]
    assert "ups-a and ups-b" in why["detonation-1"]
    assert "network device" in why["switch:core-sw"]
    planned = [h for p in plan["ups"] for h in hosts(plan, p["id"])]
    assert set(planned) == {"dns-2", "main-1"}


def test_a_ups_not_read_through_nut_is_not_planned(tmp_path):
    d = lab(tmp_path)
    site = d / "site.yml"
    text = site.read_text()
    head, sep, tail = text.partition("id: ups-b")
    site.write_text(head + sep + tail.replace("monitored_by: nut", "monitored_by: usb", 1))
    plan = make_plan(d, "--monitor", "ups-a=main-1")
    assert [p["id"] for p in plan["ups"]] == ["ups-a"]
    assert (
        "not read through NUT" in {n["machine"]: n["why"] for n in plan["not_planned"]}["sensor-1"]
    )


@pytest.mark.parametrize(
    ("args", "why"),
    [
        (["--monitor", "ups-a=main-1"], "name the host that runs its monitor"),
        ([*EVERY, "--monitor", "ups-c=main-1"], "names no UPS"),
        (["--monitor", "ups-a=bus-1", "--monitor", "ups-b=sensor-1"], "not a hypervisor"),
        ([*EVERY, "--stop-point", f"nowhere={STOP}"], "no live guest"),
        ([*EVERY, "--stop-point", "main-1=/etc/x/../stop"], "plain absolute path"),
    ],
)
def test_what_would_have_to_be_guessed_is_refused(tmp_path, args, why):
    with pytest.raises(order.Refused, match=why):
        make_plan(lab(tmp_path), *args)


def test_a_site_without_power_is_refused(tmp_path):
    d = lab(tmp_path)
    site = (d / "site.yml").read_text()
    start = site.index("\npower:")
    (d / "site.yml").write_text(site[:start] + site[site.index("\nrouter:", start) :])
    with pytest.raises(order.Refused, match="no power section"):
        make_plan(d, *EVERY)


def test_a_cycle_in_the_start_graph_is_refused(tmp_path):
    d = lab(tmp_path)
    reg = (d / "services.yml").read_text()
    head, sep, tail = reg.partition("capability: dns\n")
    (d / "services.yml").write_text(head + sep + "    upstreams: [idp]\n" + tail)
    with pytest.raises(order.Refused, match="cycle"):
        make_plan(d, *EVERY)


def test_the_command_prints_who_removes_the_stop_files_and_writes_nothing_on_check(
    tmp_path, capsys
):
    d = lab(tmp_path)
    out = tmp_path / "plan.json"
    args = ["ups", "plan", *plan_args(d, *EVERY, "--stop-point", f"main-1={STOP}")]
    assert cli.main([*args, "--out", str(out), "--check"]) == 1
    assert not out.exists()
    capsys.readouterr()
    assert cli.main([*args, "--out", str(out)]) == 0
    said = capsys.readouterr().out
    assert "the operator removes each stop file by hand" in said
    assert f"main-1: sudo rm {STOP}" in said
    assert said.index(f"1. create {STOP}") < said.index("5. itself")
    assert cli.main([*args, "--out", str(out), "--check"]) == 0
    assert cli.main(["ups", "plan", *plan_args(d)]) == 1
    assert cli.main(["ups", "plan"]) == 2
