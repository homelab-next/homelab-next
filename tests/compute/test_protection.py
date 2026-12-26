# SPDX-License-Identifier: Apache-2.0
"""The hypervisor's removal protection of a guest (``lifecycle.protection``, guest 1.13)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.compute import TARGETS, ComputeError, MappingZones, ZoneInfo, load_fleet, render

FLEET = Path(__file__).resolve().parent / "fleet"
TERRAFORM = next(t for t in TARGETS if t.startswith("terraform-"))
ZONES = MappingZones(
    [
        ZoneInfo("mgmt", "192.0.2.0/24", "192.0.2.1", None, 10, subnet6="2001:db8:0:10::/64"),
        ZoneInfo("data", "198.51.100.0/25", "198.51.100.1", None, 20),
        ZoneInfo("compute", "198.51.100.128/25", "198.51.100.129", None, 30),
        ZoneInfo("edge", "203.0.113.0/24", "203.0.113.1", None, 40),
    ]
)
# a VM and a container of the test fleet, with the file the Terraform target writes for each
GUESTS = [("lake-core", "vm-lake-core.tf"), ("idp-core", "ct-idp-core.tf")]


def _fleet(tmp_path: Path, name: str, guest: str, fn):
    d = tmp_path / name
    shutil.copytree(FLEET, d)
    p = d / f"{guest}.yml"
    doc = yaml.safe_load(p.read_text())
    fn(doc)
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    return load_fleet(d, ZONES)


def _protect(value):
    def fn(doc):
        if value is not None:
            doc.setdefault("lifecycle", {})["protection"] = value

    return fn


def _words(text: str) -> list[list[str]]:
    """Lines without their alignment: a longer attribute name moves its neighbours' ``=``."""
    return [line.split() for line in text.splitlines()]


@pytest.mark.parametrize("guest,tf", GUESTS)
@pytest.mark.parametrize("value", [True, False])
def test_a_said_value_adds_one_argument_and_nothing_else(tmp_path, guest, tf, value):
    plain = render(_fleet(tmp_path, "plain", guest, _protect(None)), TERRAFORM)
    said = render(_fleet(tmp_path, "said", guest, _protect(value)), TERRAFORM)
    line = ["protection", "=", "true" if value else "false"]
    got = _words(said[tf])
    assert got.count(line) == 1
    got.remove(line)
    assert got == _words(plain[tf])
    assert "protection" not in plain[tf]
    assert {k: v for k, v in said.items() if k != tf} == {k: v for k, v in plain.items() if k != tf}


@pytest.mark.parametrize("guest,tf", GUESTS)
def test_the_argument_is_one_of_the_resource_itself(tmp_path, guest, tf):
    said = render(_fleet(tmp_path, "said", guest, _protect(True)), TERRAFORM)[tf]
    # top level of the resource block: two spaces of indent, not inside a nested block
    line = next(x for x in said.splitlines() if x.split()[:1] == ["protection"])
    assert line.startswith("  protection")


def test_libvirt_has_no_such_setting_and_renders_the_same(tmp_path):
    def base(doc):
        doc["network"]["firewall"] = "disabled"
        doc["network"]["firewall_exemption"] = {"reason": "host nftables filters this guest"}
        doc["network"]["vlan_tag_mode"] = "per_vlan_bridge"
        doc.pop("firewall_rules", None)

    def protected(doc):
        base(doc)
        _protect(True)(doc)

    def only(fn, name):
        d = tmp_path / name
        d.mkdir()
        for shared in FLEET.glob("_*.yml"):  # the policies and baselines the guest names
            shutil.copy(shared, d)
        doc = yaml.safe_load((FLEET / "lake-core.yml").read_text())
        fn(doc)
        (d / "lake-core.yml").write_text(yaml.safe_dump(doc, sort_keys=False))
        return render(load_fleet(d, ZONES), "libvirt")

    assert only(protected, "on") == only(base, "off")


def _manual(doc):
    doc["provisioning"] = "manual"
    doc.setdefault("lifecycle", {})["requires_root_steps"] = ["create the guest"]
    _protect(True)(doc)


def test_true_is_refused_where_nothing_would_set_it(tmp_path):
    with pytest.raises(ComputeError) as exc:
        _fleet(tmp_path, "manual", "lake-core", _manual)
    assert any("lifecycle.protection" in str(p) for p in exc.value.problems)


def test_true_is_refused_on_a_physical_host(tmp_path):
    with pytest.raises(ComputeError) as exc:
        _fleet(tmp_path, "host", "hv-a", _protect(True))
    assert any("lifecycle.protection" in str(p) for p in exc.value.problems)
