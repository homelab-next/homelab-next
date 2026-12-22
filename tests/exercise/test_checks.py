# SPDX-License-Identifier: Apache-2.0
"""Detection checks: who may be a target, and caught or missed from a recorded alert file."""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import shlex
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.exercise import checks, cli, guard

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
HOST = "range-a"
ADDR = "192.0.2.10"  # no-raw-endpoint: allow RFC 5737 address in a test


def site(tmp_path, targets=True, expect=None, tags="[staging]", status="live"):
    guests = tmp_path / "guests"
    guests.mkdir(exist_ok=True)
    (guests / f"{HOST}.yml").write_text(
        f"""id: guest:{HOST}
description: a test guest
kind: vm
provisioning: terraform
status: {status}
placement: {{node: node-a, vmid: 110, vmid_scheme: octet}}
resources:
  cpu: {{cores: 2, type: host}}
  memory: {{size_mb: 2048}}
  disks: [{{name: rootfs, size_gb: 16, pool: vmdata}}]
image: {{logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}}
network: {{zone: core, ip: {ADDR}, firewall: enabled}}
tags: {tags}
backup: {{policy: none}}
owners: {{primary: operator}}
capability: cap:test
""",
        encoding="utf-8",
    )
    doc = {
        "schema": checks.SCHEMA,
        "targets": [{"name": HOST, "address": ADDR}] if targets else [],
        "expect": expect or {"cron-file": ["100001"], "dns-reserved": []},
        "manager": {"ssh": "ansible@siem.example.com", "alerts_file": "/var/log/alerts.json"},
    }
    path = tmp_path / "checks.yml"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return checks.load_checks(path), guard.load_inventory(guests)


class Lab:
    """A recorded manager: after the action, ``alerts`` (rule, offset s, marked, agent) arrive."""

    def __init__(self, tmp_path, alerts=(), action=0, gone=0, readable=True):
        self.file = tmp_path / "alerts.json"
        self.file.write_text("", encoding="utf-8")
        self.alerts, self.action, self.gone, self.readable = alerts, action, gone, readable
        self.clock, self.commands, self.marker = T0, [], ""

    def now(self):
        return self.clock

    def sleep(self, seconds):
        self.clock += timedelta(seconds=seconds)
        self.write("999999", 0, False, "other-host")  # the manager is alive

    def write(self, rule, at, marked, agent):
        when = self.clock + timedelta(seconds=at)
        line = {
            "id": f"{when.timestamp()}-{rule}-{agent}",
            "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "rule": {"id": rule},  # no MITRE ids: the claim decides
            "agent": {"name": agent},
            "syscheck": {"path": f"/etc/cron.d/{self.marker}" if marked else "/etc/x"},
        }
        with self.file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")

    def remote(self, dest, command, text):
        self.commands.append((dest, command, text))
        if dest == "ansible@siem.example.com":
            if not self.readable:
                return 255, ""
            args = shlex.split(command)[4:]
            self.marker = args[4]
            args[0] = str(self.file)  # the real reader, on the recorded file
            p = subprocess.run(
                [sys.executable, "-", *args], input=text, capture_output=True, text=True, check=True
            )
            return 0, p.stdout
        if command == "sudo -n sh -s":
            for rule, at, marked, agent in self.alerts:
                self.write(rule, at, marked, agent)
            return self.action, ""
        return self.gone, ""


def test_a_rotated_alert_file_is_not_a_miss(tmp_path):
    lab = Lab(tmp_path, alerts=[("5715", 0, False, HOST)])
    heartbeat = lab.sleep

    def sleep(seconds):
        if lab.clock == T0 + timedelta(minutes=2):  # after two good reads
            lab.file.rename(tmp_path / "yesterday.json")
        heartbeat(seconds)

    lab.sleep = sleep
    assert run(tmp_path, lab)["verdict"] == "not_yet"


def test_a_manager_clock_behind_keeps_the_catch(tmp_path):
    lab = Lab(tmp_path, alerts=[("100001", -90, True, HOST)])
    got = run(tmp_path, lab)
    assert (got["verdict"], got["seconds_to_alert"]) == ("caught", 0.0)


def test_the_sites_own_protections_still_refuse(tmp_path):
    conf, inv = site(tmp_path, tags="[staging, keep-off]")
    protected = dataclasses.replace(inv, extra_protected=frozenset({"keep-off"}))
    with pytest.raises(checks.CheckError, match="keep-off"):
        checks.assert_listed(HOST, conf, protected)
    cidr = "192.0.2.0/24"  # no-raw-endpoint: allow RFC 5737 range in a test
    net = ipaddress.ip_network(cidr)
    excluded = dataclasses.replace(inv, exclusions=(net,))
    with pytest.raises(checks.CheckError, match=r"exclude\.offensive"):
        checks.assert_listed(HOST, conf, excluded)


def run(tmp_path, lab, name="cron-file", **site_args):
    conf, inv = site(tmp_path, **site_args)
    return checks.run_check(
        name, HOST, conf, inv, tmp_path / "state", started_by="tester", remote=lab.remote,
        now=lab.now, sleep=lab.sleep, window=timedelta(minutes=5),
    )  # fmt: skip


def test_the_claimed_rule_alerting_on_our_marker_is_caught(tmp_path):
    lab = Lab(tmp_path, alerts=[("100001", 2, True, HOST)])
    got = run(tmp_path, lab)
    assert (got["verdict"], got["cleanup"], got["seconds_to_alert"]) == ("caught", "clean", 2.0)
    assert lab.clock == T0 + timedelta(minutes=1)  # it did not wait out the window
    report = checks.report(tmp_path / "state")
    assert (report["caught"], report["scored"], report["gaps"]) == (1, 1, [])


def test_a_technique_without_a_rule_is_missed_and_is_a_gap(tmp_path):
    """The negative control: nothing claims the DNS lookup."""
    lab = Lab(tmp_path, alerts=[("100001", 2, False, HOST)])
    got = run(tmp_path, lab, name="dns-reserved")
    assert got["verdict"] == "missed"
    assert lab.clock >= T0 + timedelta(minutes=5)  # a miss waits the whole window
    (gap,) = checks.report(tmp_path / "state")["gaps"]
    assert (gap["technique"], gap["why"]) == ("T1071.004", "no rule claimed")


@pytest.mark.parametrize(
    "alert",
    [
        ("100001", 2, False, HOST),  # the rule, but not our file: a deploy on the same guest
        ("100001", 2, True, "other-host"),
        ("100001", 900, True, HOST),  # after the window
    ],
)
def test_another_alert_is_not_ours(tmp_path, alert):
    lab = Lab(tmp_path, alerts=[alert, ("5715", 0, False, HOST)])
    assert run(tmp_path, lab)["verdict"] == "missed"


def test_our_marker_through_an_unclaimed_rule_is_not_a_catch(tmp_path):
    got = run(tmp_path, Lab(tmp_path, alerts=[("554", 2, True, HOST)]))
    assert (got["verdict"], got["rules_seen"]) == ("seen_other", ["554"])


def test_a_silent_host_is_blind_not_missed(tmp_path):
    assert run(tmp_path, Lab(tmp_path))["verdict"] == "blind"


def test_a_manager_that_stops_writing_is_not_a_miss(tmp_path):
    lab = Lab(tmp_path, alerts=[("5715", 0, False, HOST)])
    lab.sleep = lambda s: setattr(lab, "clock", lab.clock + timedelta(seconds=s))  # no heartbeat
    got = run(tmp_path, lab)
    assert got["verdict"] == "not_yet"
    report = checks.report(tmp_path / "state")
    assert (report["caught"], report["scored"], report["gaps"]) == (0, 0, [])


def test_a_failed_action_is_not_a_miss_and_is_still_cleaned(tmp_path):
    lab = Lab(tmp_path, action=64, gone=1)
    got = run(tmp_path, lab)
    assert got["verdict"] == "not_run"
    assert got["cleanup"].startswith("NOT VERIFIED")
    assert any("rm -f" in c for _, c, _ in lab.commands)


def test_nothing_runs_when_the_alerts_cannot_be_read(tmp_path):
    lab = Lab(tmp_path, readable=False)
    with pytest.raises(checks.CheckError, match="nothing was run"):
        run(tmp_path, lab)
    assert [d for d, _, _ in lab.commands] == ["ansible@siem.example.com"]


@pytest.mark.parametrize(
    ("site_args", "match"),
    [
        ({"targets": False}, "not on the target list"),
        ({"tags": "[apps]"}, "no test tag"),
        ({"tags": "[staging, siem]"}, "protected tag"),
        ({"status": "planned"}, "not live"),
    ],
)
def test_refused_targets_are_never_touched(tmp_path, site_args, match):
    lab = Lab(tmp_path)
    with pytest.raises(checks.CheckError, match=match):
        run(tmp_path, lab, **site_args)
    assert lab.commands == []


def test_the_script_checks_the_host_and_removes_its_file(tmp_path):
    """The real shell text, with the file moved under tmp_path."""
    host = subprocess.run(["hostname", "-s"], capture_output=True, text=True).stdout.strip()
    text = checks.script("cron-file", "hnx-validation-x", host)
    text = text.replace("/etc/cron.d/", f"{tmp_path}/").replace("sleep 5", "ls " + str(tmp_path))
    got = subprocess.run(["sh", "-s"], input=text, capture_output=True, text=True)
    assert got.returncode == 0
    assert "hnx-validation-x" in got.stdout
    assert not (tmp_path / "hnx-validation-x").exists()
    other = checks.script("cron-file", "hnx-validation-x", "not-this-host")
    assert subprocess.run(["sh", "-s"], input=other, text=True).returncode == 64


def test_cli_refuses_with_an_empty_list(tmp_path, capsys):
    site(tmp_path, targets=False)
    code = cli.main(
        ["check", "--checks", str(tmp_path / "checks.yml"), "--guests", str(tmp_path / "guests"),
         "--state", str(tmp_path / "s"), "--check", "cron-file", "--target", HOST]
    )  # fmt: skip
    assert code == 2
    assert "not on the target list" in capsys.readouterr().err
