# SPDX-License-Identifier: Apache-2.0
"""The snapshot exporter's parsing, fed recorded command output.  No host is contacted."""

from __future__ import annotations

import json

import pytest

from homelabnext.decommission import Adapters, MemTree, Status, Target, run
from homelabnext.decommission import export as ex
from homelabnext.decommission.cli import main

QM_LIST = """\
      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       141 inference-a          running    65536            100.00 1234
       150 web-core             stopped    4096              32.00 0
"""
PCT_LIST = """\
VMID       Status     Lock         Name
200        running                 dns-lxc
"""
CONFIGS = {
    "sudo -n qm config 141": "name: inference-a\nhostpci0: mapping=arc-b60,pcie=1\nhostpci1: mapping=gpu-x\ndelete: hostpci1\n",
    "sudo -n qm config 150": "name: web-core\nvirtiofs0: dirid=models\n",
    "sudo -n pct config 200": "hostname: dns-lxc\n",
}
PCI_CFG = """\
arc-b60
\tmap id=8086:e211,node=pm1,path=0000:03:00.0
\tdescription B60

gpu-old
\tmap id=10de:2081,iommugroup=133,node=pm1,path=0000:81:00.0
\tmap id=10de:2081,iommugroup=134,node=pm1,path=0000:82:00.0
\tdescription x4 for gpu-01
"""
JOBS = """\
vzdump: daily
\tschedule 02:00
\tvmid 141,150
\tcomment not gpu

vzdump: everything
\tall 1
\texclude 141
"""
PVESM_STATUS = """\
Name   Type  Status   Total Used Available %
vmdata zfspool active  1 1 1 1%
nas    cifs  inactive 1 1 1 1%
"""
PVESM_LIST = """\
Volid Format Type Size VMID
vmdata:vm-141-disk-0 raw images 1 141
"""
AGENTS = """\
Agent control. List of available agents:
   ID: 000, Name: siem (server), IP: 127.0.0.1, Active/Local
   ID: 009, Name: gpu-01, IP: any, Disconnected
"""


class Fake:
    def __init__(self, table, fail=()):
        self.table, self.fail, self.sent = table, set(fail), []

    def __call__(self, cmd):
        self.sent.append(cmd)
        if cmd in self.fail or cmd not in self.table:
            raise ex.ExportError(f"no recorded output for {cmd!r}")
        return self.table[cmd]


def pve_table():
    return {
        "sudo -n qm list": QM_LIST,
        "sudo -n pct list": PCT_LIST,
        **CONFIGS,
        "sudo -n ls /etc/pve/firewall": "141.fw\ncluster.fw\nhost.fw\n",
        "sudo -n zfs list -H -o name": "vmdata\nvmdata/vm-141-disk-0\nvmdata/retired-gpu-01-disk0\n",
        "sudo -n pvesm status": PVESM_STATUS,
        "sudo -n pvesm list vmdata": PVESM_LIST,
        "sudo -n ls /etc/pve": "jobs.cfg\nmapping\nfirewall\n",
        "sudo -n cat /etc/pve/jobs.cfg": JOBS,
        "sudo -n ha-manager config": "vm:141\n\tstate started\n",
        "sudo -n ls /etc/pve/mapping": "pci.cfg\n",
        "sudo -n cat /etc/pve/mapping/pci.cfg": PCI_CFG,
        "sudo -n ls /var/lib/vz": "snippets\ntemplate\n",
        "sudo -n ls /var/lib/vz/snippets": "gpu-01-user-data.yaml\n",
    }


def test_parsers_on_recorded_output():
    assert ex.parse_guest_list(QM_LIST) == {141: "inference-a", 150: "web-core"}
    assert ex.parse_ct_list(PCT_LIST) == {200: "dns-lxc"}
    assert ex.parse_ha("vm:141\n\tstate started\nct:7\n") == ["vm:141", "ct:7"]
    assert ex.parse_backup_jobs(JOBS) == [
        {"id": "daily", "vmids": [141, 150]},
        {"id": "everything", "vmids": [], "all": True, "exclude": [141]},
    ]
    assert ex.parse_pvesm_status(PVESM_STATUS) == (["vmdata"], ["nas"])
    assert ex.parse_pvesm_list(PVESM_LIST) == ["vmdata:vm-141-disk-0"]
    assert ex.parse_agent_list(AGENTS)[1] == {
        "id": "009",
        "name": "gpu-01",
        "ip": "any",
        "status": "Disconnected",
    }


def test_mapping_users_come_from_configs_and_ignore_delete_lines():
    maps = ex.parse_mappings("pci", PCI_CFG, {141: CONFIGS["sudo -n qm config 141"]})
    by = {m["id"]: m for m in maps}
    assert by["arc-b60"]["users"] == [141] and by["gpu-old"]["users"] == []
    assert by["gpu-old"]["description"] == "x4 for gpu-01" and len(by["gpu-old"]["map"]) == 2
    only_delete = ex.parse_mappings(
        "pci", PCI_CFG, {9: "delete: hostpci0\nhostpci0: mapping=gpu-old"}
    )
    assert {m["id"]: m["users"] for m in only_delete}["gpu-old"] == [9]
    gone = ex.parse_mappings("pci", PCI_CFG, {9: "delete: mapping=gpu-old"})
    assert {m["id"]: m["users"] for m in gone}["gpu-old"] == []


def test_dns_and_client_parsers():
    doc = {
        "response": {
            "records": [
                {"name": "a.z", "type": "A", "rData": {"ipAddress": "192.0.2.1"}},
                {"name": "c.z", "type": "CNAME", "rData": {"cname": "a.z"}},
                {"name": "z", "type": "SOA", "rData": {}},
            ]
        }
    }
    got = ex.parse_dns_records("z", doc)
    assert got[0] == {"zone": "z", "name": "a.z", "type": "A", "rdata": "192.0.2.1"}
    assert got[1]["rdata"] == "a.z"
    assert ex.parse_clients('[{"client_id": "C.1", "hostname": "h"}]') == [
        {"client_id": "C.1", "hostname": "h"}
    ]


def test_full_snapshot_feeds_the_adapters_and_audits_a_retired_guest():
    run_ = Fake(pve_table())
    doc = ex.build_snapshot(run_)
    assert doc["guests"] == ["dns-lxc", "inference-a", "web-core"]
    hv = doc["hypervisor"]
    assert "unmeasured" not in hv and hv["notes"] == ["inactive storages not listed: nas"]
    assert hv["firewall_files"] == ["141.fw", "cluster.fw", "host.fw"]
    rep = run(Target("gpu-01", vmid=140), Adapters.from_snapshot(doc, MemTree({})))
    got = {r.plane: r for r in rep.results}
    assert got["hv-volumes"].status is Status.REMNANT  # the renamed keep-copy
    assert got["hv-snippets"].status is Status.REMNANT
    assert got["hv-mapping"].status is Status.REMNANT  # description names it
    assert got["hv-backup"].items == [
        "everything"
    ]  # the all-guests job covers a vmid it never listed
    assert got["hv-config"].status is Status.CLEAN and got["hv-ha"].status is Status.CLEAN
    assert got["siem-roster"].status is Status.SKIP and got["edr-roster"].status is Status.SKIP


def test_a_failing_command_marks_only_its_key_unmeasured():
    doc = ex.build_snapshot(Fake(pve_table(), fail={"sudo -n ha-manager config"}))
    hv = doc["hypervisor"]
    assert "ha" not in hv and "ha-manager" in hv["unmeasured"]["ha"]
    assert "snippets" in hv
    rep = run(Target("x", vmid=1), Adapters.from_snapshot(doc, MemTree({})), ["hv-ha", "hv-config"])
    by = {r.plane: r.status for r in rep.results}
    assert by["hv-ha"] is Status.SKIP and by["hv-config"] is Status.CLEAN


def test_unlistable_guest_configs_make_mappings_unmeasured_too():
    doc = ex.build_snapshot(Fake(pve_table(), fail={"sudo -n qm list"}))
    assert {"guest_configs", "mappings"} <= set(doc["hypervisor"]["unmeasured"])


def test_siem_roster_section():
    ok = ex.collect_siem(
        Fake({"sudo -n docker exec wm /var/ossec/bin/agent_control -l": AGENTS}), "wm"
    )
    assert [a["id"] for a in ok["agents"]] == ["000", "009"]
    empty = ex.collect_siem(
        Fake({"sudo -n docker exec wm /var/ossec/bin/agent_control -l": ""}), "wm"
    )
    assert "unreachable" in empty  # an empty roster is not proof
    assert "unreachable" in ex.collect_siem(Fake({}), "wm")


def test_dns_collection_logs_in_with_post_and_logs_out():
    calls = []

    def fetch(url, form):
        calls.append((url, form))
        if url.endswith("/user/login"):
            return {"status": "ok", "token": "T0K"}
        if "zones/list" in url:
            return {"status": "ok", "response": {"zones": [{"name": "z"}]}}
        if "zones/records/get" in url:
            return {
                "status": "ok",
                "response": {
                    "records": [{"name": "a.z", "type": "A", "rData": {"ipAddress": "192.0.2.1"}}]
                },
            }
        return {"status": "ok"}

    out = ex.collect_dns("http://dns:5380/", "admin", "s3cret-pw", fetch)
    assert out == {"records": [{"zone": "z", "name": "a.z", "type": "A", "rdata": "192.0.2.1"}]}
    assert calls[0][1]["pass"] == "s3cret-pw" and "s3cret-pw" not in calls[0][0]
    assert calls[-1][0].endswith("/user/logout?token=T0K")
    assert "s3cret-pw" not in json.dumps(out)


def test_dns_failures_are_unreachable_never_empty():
    assert (
        "refused"
        in ex.collect_dns("http://d", "a", "p", lambda u, f: {"status": "error"})["unreachable"]
    )

    def boom(u, f):
        raise ex.ExportError("down")

    assert "unreachable" in ex.collect_dns("http://d", "a", "p", boom)


def test_edr_needs_an_api_config_and_a_non_empty_answer():
    assert "no EDR API client config" in ex.collect_edr(None, None, None)["unreachable"]
    cmd = (
        "sudo -n docker exec vr edrd --api_config /api.yaml query "
        "'SELECT client_id, os_info.hostname AS hostname FROM clients()' --format json"
    )
    ok = ex.collect_edr(
        Fake({cmd: '[{"client_id":"C.1","hostname":"h"}]'}), "vr", "/api.yaml", "edrd"
    )
    assert ok == {"clients": [{"client_id": "C.1", "hostname": "h"}]}
    assert "unreachable" in ex.collect_edr(Fake({cmd: "[]"}), "vr", "/api.yaml", "edrd")
    assert "unreachable" in ex.collect_edr(Fake({}), "vr", "/api.yaml", "edrd")


def test_ssh_runner_refuses_anything_outside_the_read_only_allowlist():
    r = ex.SshRunner("nobody@192.0.2.1")
    for cmd in (
        "sudo -n qm destroy 140",
        "sudo -n rm /etc/pve/firewall/140.fw",
        "sudo -n qm list; id",
    ):
        with pytest.raises(ex.ExportError, match="allowlist"):
            r(cmd)


def test_every_command_the_collectors_send_is_allowlisted():
    sent = Fake(pve_table())
    ex.build_snapshot(sent)
    assert sent.sent
    for cmd in sent.sent:
        assert any(p.fullmatch(cmd) for p in ex.READ_ONLY), cmd


def test_snapshot_cli_usage_errors(capsys):
    assert main(["snapshot"]) == 2
    assert main(["snapshot", "--pve-host", "h", "--siem", "s"]) == 2


@pytest.mark.static
def test_only_the_exporter_may_use_ssh_or_sockets():
    from pathlib import Path

    pkg = Path(ex.__file__).parent
    for f in pkg.glob("*.py"):
        if f.name == "export.py":
            continue
        text = f.read_text(encoding="utf-8")
        for bad in ("import subprocess", "import socket", "urllib.request", "import requests"):
            assert bad not in text, (f.name, bad)
