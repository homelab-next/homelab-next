# SPDX-License-Identifier: Apache-2.0
"""Every guest and host says its backup policy out loud (ADR-0042 decision 1, checklist F-25):
a defined policy, or ``none`` with a reason; a retired guest is exempt, a planned one is not;
a hypervisor that holds a stateful registry row cannot opt out. ``backup_jobs`` lists the
reasoned opt-outs, so its file names the whole fleet."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.compute import ComputeError, MappingZones, ZoneInfo, load_fleet, render
from homelabnext.compute.loader import registry_stateful
from homelabnext.registry.model import STANDINGS
from homelabnext.registry.model import load as load_registry

ROOT = Path(__file__).resolve().parents[2]
FLEET = Path(__file__).resolve().parent / "fleet"
STUB = MappingZones(
    [
        ZoneInfo("mgmt", "192.0.2.0/24", "192.0.2.1", None, 10, subnet6="2001:db8:0:10::/64"),
        ZoneInfo("data", "198.51.100.0/25", "198.51.100.1", None, 20),
        ZoneInfo("compute", "198.51.100.128/25", "198.51.100.129", None, 30),
        ZoneInfo("edge", "203.0.113.0/24", "203.0.113.1", None, 40),
    ]
)


@pytest.fixture
def fleet_dir(tmp_path):
    d = tmp_path / "fleet"
    shutil.copytree(FLEET, d)
    return d


def _edit(d: Path, name: str, fn) -> None:
    p = d / f"{name}.yml"
    doc = yaml.safe_load(p.read_text())
    fn(doc)
    p.write_text(yaml.safe_dump(doc, sort_keys=False))


def _problems(d: Path, **kw) -> list[str]:
    try:
        load_fleet(d, STUB, **kw)
    except ComputeError as exc:
        return [str(p) for p in exc.problems]
    return []


def test_the_fixture_fleet_passes(fleet_dir):
    assert _problems(fleet_dir) == []


def test_a_missing_block_is_refused(fleet_dir):
    _edit(fleet_dir, "bus-core", lambda d: d.pop("backup"))
    msgs = _problems(fleet_dir)
    assert any("guest:bus-core" in m and "no backup block" in m for m in msgs)


def test_a_none_without_a_reason_is_refused(fleet_dir):
    _edit(fleet_dir, "bus-core", lambda d: d.update(backup={"policy": "none"}))
    msgs = _problems(fleet_dir)
    assert any("guest:bus-core" in m and "needs a backup.reason" in m for m in msgs)


def test_a_retired_guest_with_no_block_passes(fleet_dir):
    def retire(d):
        d.pop("backup")
        d["status"] = "retired"

    _edit(fleet_dir, "bus-core", retire)
    assert _problems(fleet_dir) == []


def test_a_planned_guest_with_no_block_is_refused(fleet_dir):
    def plan(d):
        d.pop("backup")
        d["status"] = "planned"

    _edit(fleet_dir, "bus-core", plan)
    assert any("no backup block" in m for m in _problems(fleet_dir))


def test_an_undefined_policy_is_still_refused(fleet_dir):
    _edit(fleet_dir, "bus-core", lambda d: d.update(backup={"policy": "hourly"}))
    assert any("'hourly' is not defined" in m for m in _problems(fleet_dir))


def test_a_hypervisor_none_is_refused_when_a_stateful_row_sits_on_it(fleet_dir):
    _edit(fleet_dir, "hv-a", lambda d: d.update(capability="cap:hypervisor"))
    assert _problems(fleet_dir, stateful={"hv-a": ("app-db",)}) != []
    msgs = _problems(fleet_dir, stateful={"hv-a": ("app-db",)})
    assert any("guest:hv-a" in m and "stateful service row(s) app-db" in m for m in msgs)
    # the same hypervisor with no stateful row, or a row on another host, is fine
    assert _problems(fleet_dir, stateful={"hv-b": ("app-db",)}) == []
    assert _problems(fleet_dir) == []


def test_a_hypervisor_with_a_policy_may_hold_stateful_rows(fleet_dir):
    _edit(
        fleet_dir,
        "hv-a",
        lambda d: d.update(capability="cap:hypervisor", backup={"policy": "daily"}),
    )
    assert _problems(fleet_dir, stateful={"hv-a": ("app-db",)}) == []


def test_the_registry_marks_a_row_with_a_backup_job_stateful(tmp_path):
    reg = load_registry(ROOT / "examples" / "lab-topology" / "services.yml")
    found = registry_stateful(reg)
    assert registry_stateful(None) == {}
    assert all(names == tuple(sorted(names)) for names in found.values())
    assert {r.name for r in reg.rows(*STANDINGS) if r.backup_job} == {
        n for v in found.values() for n in v
    }


def test_backup_jobs_lists_every_opt_out_with_its_reason(fleet_dir):
    fleet = load_fleet(fleet_dir, STUB)
    doc = yaml.safe_load(render(fleet, "backup-jobs")["backup-jobs.yml"])
    named = {g.id for g in fleet.guests if g.backup_policy != "none"}
    members = {m["guest"] for j in doc["jobs"] for m in j["members"]}
    opted = {o["guest"]: o["reason"] for o in doc["opt_outs"]}
    assert members == named
    assert set(opted) == {g.id for g in fleet.guests} - named
    assert all(len(r) >= 10 for r in opted.values())


def test_backup_jobs_leaves_a_retired_guest_out(fleet_dir):
    def retire(d):
        d.pop("backup")
        d["status"] = "retired"

    _edit(fleet_dir, "bus-core", retire)
    doc = yaml.safe_load(render(load_fleet(fleet_dir, STUB), "backup-jobs")["backup-jobs.yml"])
    assert "guest:bus-core" not in {o["guest"] for o in doc["opt_outs"]}
