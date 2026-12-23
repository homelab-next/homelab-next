# SPDX-License-Identifier: Apache-2.0
"""A disk left out of the hypervisor's backup (``resources.disks[].backup``, guest 1.12)."""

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


def _fleet(tmp_path: Path, name: str, fn=None):
    d = tmp_path / name
    shutil.copytree(FLEET, d)
    if fn:
        p = d / "lake-core.yml"
        doc = yaml.safe_load(p.read_text())
        fn(doc)
        p.write_text(yaml.safe_dump(doc, sort_keys=False))
    return load_fleet(d, ZONES)


def _data_disk(value):
    def fn(doc):
        doc["resources"]["disks"].append(
            {"name": "samples", "size_gb": 5, "pool": doc["resources"]["disks"][0]["pool"]}
            | ({} if value is None else {"backup": value})
        )

    return fn


def test_backup_false_is_said_on_that_disk_only(tmp_path):
    tf = "vm-lake-core.tf"
    plain = render(_fleet(tmp_path, "plain", _data_disk(None)), TERRAFORM)[tf]
    said = render(_fleet(tmp_path, "true", _data_disk(True)), TERRAFORM)[tf]
    off = render(_fleet(tmp_path, "off", _data_disk(False)), TERRAFORM)[tf]
    assert said == plain and "backup " not in plain
    lines = off.splitlines()
    (at,) = [i for i, line in enumerate(lines) if line.split() == ["backup", "=", "false"]]
    block = max(i for i in range(at) if lines[i].strip() == "disk {")
    assert lines[block:at] and any('= "scsi' in line for line in lines[block:at])
    assert [line for i, line in enumerate(lines) if i != at] == plain.splitlines()
    last = max(i for i, line in enumerate(lines) if line.strip() == "disk {")
    assert block == last


def _container(doc):
    doc["kind"] = "lxc"
    _data_disk(False)(doc)


def _manual(doc):
    doc["provisioning"] = "manual"
    doc.setdefault("lifecycle", {})["requires_root_steps"] = ["create the guest"]
    _data_disk(False)(doc)


def _first_disk(doc):
    doc["resources"]["disks"][0]["backup"] = False


@pytest.mark.parametrize(
    "fn,why",
    [
        (_container, "only for a vm"),
        (_manual, "only for a vm"),
        (_first_disk, "not for the first disk"),
    ],
)
def test_backup_false_is_refused_where_it_would_be_ignored_or_empty_the_backup(tmp_path, fn, why):
    with pytest.raises(ComputeError) as exc:
        _fleet(tmp_path, "refused", fn)
    assert any(why in str(p) for p in exc.value.problems)


def test_backup_false_is_refused_on_a_physical_host(tmp_path):
    d = tmp_path / "host"
    shutil.copytree(FLEET, d)
    p = d / "hv-a.yml"
    doc = yaml.safe_load(p.read_text())
    doc.setdefault("resources", {"cpu": {"cores": 4}, "memory": {"size_mb": 4096}})["disks"] = [
        {"name": "rootfs", "size_gb": 10, "pool": "fast"},
        {"name": "samples", "size_gb": 10, "pool": "fast", "backup": False},
    ]
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    with pytest.raises(ComputeError) as exc:
        load_fleet(d, ZONES)
    assert any("guest:hv-a" in str(x) and "only for a vm" in str(x) for x in exc.value.problems)
