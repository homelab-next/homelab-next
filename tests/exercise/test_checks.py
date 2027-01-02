# SPDX-License-Identifier: Apache-2.0
"""Detection checks: who may be a target, and caught or missed from a recorded alert file."""

from __future__ import annotations

import base64
import dataclasses
import ipaddress
import json
import os
import shlex
import shutil
import socket
import struct
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.exercise import checks, cli, guard

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
HOST = "range-a"
ADDR = "192.0.2.10"  # no-raw-endpoint: allow RFC 5737 address in a test


def site(tmp_path, targets=True, expect=None, tags="[staging]", status="live", dns=None):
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
    if dns:
        doc["listed_dns"] = dns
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
        if command in (checks.RUN, checks.USER_RUN):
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
    assert any("rm -f" in t for _, c, t in lab.commands if c == checks.CLEANUP)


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


RESOLVER = ADDR  # any private address will do
DNS = {"name": "listed.test", "resolver": RESOLVER, "sensor": "sensor-a"}
FILE_CHECKS = sorted(n for n, c in checks.CHECKS.items() if c.path)


def this_host():
    return subprocess.run(["hostname", "-s"], capture_output=True, text=True).stdout.strip()


def moved(text, root):
    """The real shell text, with every folder it writes in moved under ``root``."""
    etc = ("cron.d", "systemd/system", "profile.d", "default", "udev/rules.d", "modules-load.d")
    for d in (*(f"/etc/{e}" for e in etc), "/home", "/dev/shm", "/var/log"):
        (root / d[1:]).mkdir(parents=True, exist_ok=True)
        text = text.replace(f"{d}/", f"{root}{d}/")
    return text


def files(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def stop_while_file_lives(text, step):
    if "sleep 5\n" in text:
        return text.replace("sleep 5\n", f"{step}\n", 1)
    assert "; rm -- " in text
    return text.replace("; rm -- ", f"; {step}; rm -- ", 1)


@pytest.mark.parametrize("signal", ["INT", "TERM", "HUP"])
@pytest.mark.parametrize("name", FILE_CHECKS)
def test_a_check_interrupted_in_the_middle_leaves_nothing(tmp_path, name, signal):
    text = moved(checks.script(name, "hnx-validation-x", this_host()), tmp_path)
    before = files(tmp_path)
    seen = tmp_path.parent / f"{tmp_path.name}.seen"
    text = stop_while_file_lives(text, f"find {tmp_path} -type f > {seen}; kill -{signal} $$")
    got = subprocess.run(["sh", "-s"], input=text, capture_output=True, text=True)
    assert got.returncode != 0
    assert "hnx-validation-x" in seen.read_text()  # the file was there when it was stopped
    assert files(tmp_path) == before


@pytest.mark.parametrize("name", FILE_CHECKS)
def test_the_runners_own_removal_clears_what_a_killed_script_left(tmp_path, name):
    text = moved(checks.script(name, "hnx-validation-x", this_host()), tmp_path)
    before = files(tmp_path)
    text = stop_while_file_lives(text, "kill -KILL $$")  # no trap can run
    subprocess.run(["sh", "-s"], input=text, text=True)
    assert files(tmp_path) != before
    clean = moved(checks.cleanup_script(name, "hnx-validation-x"), tmp_path)
    assert subprocess.run(["sh", "-eu", "-s"], input=clean, text=True).returncode == 0
    assert files(tmp_path) == before
    # nothing left to remove is also clean
    assert subprocess.run(["sh", "-eu", "-s"], input=clean, text=True).returncode == 0


@pytest.mark.parametrize("name", sorted(checks.CHECKS))
def test_a_runner_stopped_during_the_action_still_removes(tmp_path, name):
    lab = Lab(tmp_path)
    remote = lab.remote
    check = checks.CHECKS[name]
    expected_run = checks.RUN if check.sudo else checks.USER_RUN
    expected_clean = checks.CLEANUP if check.sudo else checks.USER_CLEANUP

    def stopped(dest, command, text):
        got = remote(dest, command, text)
        if command == expected_run:
            raise KeyboardInterrupt
        return got

    lab.remote = stopped
    with pytest.raises(KeyboardInterrupt):
        run(tmp_path, lab, name=name, expect={name: []}, dns=DNS)
    _, last, sent = lab.commands[-1]
    if check.path:
        assert last == expected_clean
        assert sent.startswith("rm -f -- ")
    else:  # it makes nothing, so there is nothing to send
        assert last == expected_run


@pytest.mark.parametrize("name", sorted(checks.CHECKS))
def test_no_command_line_on_the_target_holds_the_marker(tmp_path, name):
    """``sudo`` logs command lines; an alert on that log would pass for the SIEM's answer."""
    lab = Lab(tmp_path)
    got = run(tmp_path, lab, name=name, expect={name: []}, dns=DNS)
    sent = [c for d, c, _ in lab.commands if d == f"ansible@{ADDR}"]
    assert sent
    assert not [c for c in sent if got["marker"] in c or checks.ssh_source(got["marker"]) in c]


def stub(tmp_path, name, body):
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    (d / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    (d / name).chmod(0o755)
    return {"PATH": f"{d}:/usr/bin:/bin"}


def sign_in(tmp_path, ssh, user_exists=False):
    stub(tmp_path, "getent", "exit 0" if user_exists else "exit 2")
    env = stub(tmp_path, "ssh", f'echo "$@" >> {tmp_path}/argv\n{ssh}')
    text = checks.script("ssh-refused", "hnx-validation-x", this_host())
    return subprocess.run(["sh", "-s"], input=text, text=True, env=env).returncode


def test_the_sign_in_is_one_try_with_no_secret_from_its_own_loopback_address(tmp_path):
    assert sign_in(tmp_path, "echo 'x: Permission denied (publickey).' >&2; exit 255") == 0
    (argv,) = (tmp_path / "argv").read_text().splitlines()
    address = checks.ssh_source("hnx-validation-x")
    assert address.startswith("127.")
    assert address != checks.ssh_source("hnx-validation-y")
    assert f"-b {address} " in argv
    assert "PreferredAuthentications=none" in argv
    assert argv.endswith("-4 claude@localhost true")
    assert checks.token("ssh-refused", "hnx-validation-x") == f"from {address} port "


@pytest.mark.parametrize(
    ("ssh", "user_exists", "code"),
    [
        ("echo 'connect: Connection refused' >&2; exit 255", False, 66),
        ("exit 0", False, 66),  # it got in
        ("echo 'Permission denied' >&2; exit 255", True, 65),
    ],
)
def test_a_sign_in_that_was_not_refused_is_not_a_run(tmp_path, ssh, user_exists, code):
    assert sign_in(tmp_path, ssh, user_exists) == code
    assert (tmp_path / "argv").exists() is not user_exists


def test_the_lookup_has_recursion_desired_off():
    """The real program from the script, sent to a resolver of the test's own."""
    dns = checks.ListedDns("listed.test", "localhost", "sensor-a")  # loopback: only the test may
    text = checks.script("dns-listed-name", "hnx-validation-x", this_host(), dns)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("localhost", 0))
        server.settimeout(20)
        assert text.count(", 53\n") == 1
        text = text.replace(", 53\n", f", {server.getsockname()[1]}\n")
        with subprocess.Popen(
            ["sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        ) as p:
            p.stdin.write(text)
            p.stdin.close()
            query, peer = server.recvfrom(512)
            flags = struct.unpack(">H", query[2:4])[0]
            server.sendto(query[:2] + struct.pack(">5H", 0x8005, 1, 0, 0, 0) + query[12:], peer)
            out = p.stdout.read()
    assert flags == 0  # a standard query, and bit 0x0100 (recursion desired) is off
    assert struct.unpack(">4H", query[4:12]) == (1, 0, 0, 0)
    assert query[12:] == b"\x10hnx-validation-x\x06listed\x04test\x00\x00\x01\x00\x01"
    assert out.strip() == "rcode=5 answers=0"


def test_the_listed_name_counts_the_sensors_alerts(tmp_path):
    lab = Lab(tmp_path, alerts=[("900", 2, True, "sensor-a")])
    got = run(tmp_path, lab, name="dns-listed-name", expect={"dns-listed-name": ["900"]}, dns=DNS)
    assert (got["verdict"], got["observer"], got["target"]) == ("caught", "sensor-a", HOST)
    (action,) = [t for _, c, t in lab.commands if c == "sudo -n sh -s"]
    assert f"{got['marker']}.listed.test" in action
    assert RESOLVER in action


def test_the_listed_name_is_not_asked_twice_in_an_hour(tmp_path):
    lab = Lab(tmp_path, alerts=[("900", 2, True, "sensor-a")])
    args = {"name": "dns-listed-name", "expect": {"dns-listed-name": ["900"]}, "dns": DNS}
    run(tmp_path, lab, **args)
    lab.commands.clear()
    with pytest.raises(checks.CheckError, match="would read missed"):
        run(tmp_path, lab, **args)
    assert lab.commands == []
    lab.clock += timedelta(hours=1)
    assert run(tmp_path, lab, **args)["verdict"] == "caught"


def test_the_listed_name_needs_its_settings(tmp_path):
    lab = Lab(tmp_path)
    with pytest.raises(checks.CheckError, match="no listed_dns"):
        run(tmp_path, lab, name="dns-listed-name", expect={"dns-listed-name": []})
    assert lab.commands == []


@pytest.mark.parametrize(
    "change",
    [
        {"resolver": socket.gethostbyname("localhost")},  # a stub there asks on, with recursion
        # not a private address: the test's own one with every bit turned
        {"resolver": str(ipaddress.IPv4Address(int(ipaddress.IPv4Address(ADDR)) ^ 0xFFFFFFFF))},
        {"resolver": "resolver.test"},
        {"name": "listed.test; id"},
        {"sensor": "Sensor A"},
    ],
)
def test_a_question_that_could_leave_is_refused(tmp_path, change):
    with pytest.raises(checks.CheckError, match="listed_dns"):
        site(tmp_path, dns={**DNS, **change})


def entry(ident, name, rule, **more):
    return {**DNS, "id": ident, "name": name, "expect": [rule], **more}


TWO = [entry("first", "listed.test", "900"), entry("second", "other.test", "901")]
NO_CLAIM = {"cron-file": ["100001"]}  # a list's entries hold the claims


def listed(tmp_path, lab, dns=TWO, **kw):
    conf, inv = site(tmp_path, dns=dns, expect=kw.pop("expect", NO_CLAIM))
    return checks.run_check(
        "dns-listed-name", HOST, conf, inv, tmp_path / "state", started_by="tester",
        window=timedelta(minutes=10), remote=lab.remote, now=lab.now, sleep=lab.sleep, **kw,
    )  # fmt: skip


def test_one_entry_of_several_is_asked_and_scored_by_its_own_claim(tmp_path):
    lab = Lab(tmp_path, alerts=[("901", 2, True, "sensor-a")])
    got = listed(tmp_path, lab, entry="second")
    assert (got["entry"], got["claimed_rules"], got["verdict"]) == ("second", ["901"], "caught")
    (action,) = [t for _, c, t in lab.commands if c == "sudo -n sh -s"]
    assert f"{got['marker']}.other.test" in action
    assert "listed.test" not in action
    # the other entry claims another rule, so it need not wait; its result does not replace this one
    other = listed(tmp_path, lab, entry="first")
    assert other["verdict"] == "seen_other"
    out = checks.report(tmp_path / "state")
    assert [(r["entry"], r["verdict"]) for r in out["rows"]] == [
        ("first", "seen_other"),
        ("second", "caught"),
    ]
    assert [g["entry"] for g in out["gaps"]] == ["first"]
    with pytest.raises(checks.CheckError, match="would read missed"):
        listed(tmp_path, lab, entry="second")


def test_entries_that_claim_one_rule_wait_for_each_other(tmp_path):
    lab = Lab(tmp_path, alerts=[("900", 2, True, "sensor-a")])
    both = [entry("first", "listed.test", "900"), entry("second", "other.test", "900")]
    listed(tmp_path, lab, dns=both, entry="first")
    lab.commands.clear()
    with pytest.raises(checks.CheckError, match="would read missed"):
        listed(tmp_path, lab, dns=both, entry="second")
    assert lab.commands == []


def test_the_single_mappings_results_and_wait_go_on_under_a_list(tmp_path):
    """A result and a ``last-`` file of the old form, then the same name as a list entry."""
    lab = Lab(tmp_path, alerts=[("900", 2, True, "sensor-a")])
    old = run(tmp_path, lab, name="dns-listed-name", expect={"dns-listed-name": ["900"]}, dns=DNS)
    assert "entry" not in old
    kept = [entry("first", "listed.test", "900", single_results=True), TWO[1]]
    lab.commands.clear()
    with pytest.raises(checks.CheckError, match="would read missed"):
        listed(tmp_path, lab, dns=kept, entry="first")
    lab.clock += timedelta(hours=1)
    lab.alerts = [("5715", 0, False, "sensor-a")]  # the sensor lives, the rule is silent
    new = listed(tmp_path, lab, dns=kept, entry="first")
    assert "entry" not in new
    (row,) = checks.report(tmp_path / "state")["rows"]
    assert (row["run_id"], row["verdict"]) == (new["run_id"], "missed")


@pytest.mark.parametrize(
    ("asked", "match"),
    [(None, "say which: first, second"), ("third", "no listed_dns entry")],
)
def test_a_list_needs_an_entry_that_is_there(tmp_path, asked, match):
    lab = Lab(tmp_path)
    with pytest.raises(checks.CheckError, match=match):
        listed(tmp_path, lab, entry=asked)
    assert lab.commands == []


def test_only_the_listed_name_has_entries(tmp_path):
    conf, inv = site(tmp_path)
    with pytest.raises(checks.CheckError, match="has entries"):
        checks.run_check(
            "cron-file", HOST, conf, inv, tmp_path / "s", started_by="t", entry="first"
        )


@pytest.mark.parametrize(
    ("levels", "file_limit", "refused"),
    [
        ({"level": 12}, 11, True),
        ({"level": 12, "max_level": 12}, 11, False),  # the entry's own limit wins
        ({"level": 8, "max_level": 7}, None, True),
        ({"level": 11}, 11, False),
        ({}, None, False),  # no limit anywhere: no level is needed
        ({"level": 12}, None, False),
    ],
)
def test_a_level_above_the_limit_needs_the_word(tmp_path, levels, file_limit, refused):
    lab = Lab(tmp_path, alerts=[("900", 2, True, "sensor-a")])
    conf, inv = site(
        tmp_path, dns=[entry("first", "listed.test", "900", **levels)], expect=NO_CLAIM
    )
    if file_limit is not None:
        path = tmp_path / "checks.yml"
        doc = json.loads(path.read_text()) | {"max_level": file_limit}
        path.write_text(json.dumps(doc), encoding="utf-8")
        conf = checks.load_checks(path)
    args = ("dns-listed-name", HOST, conf, inv, tmp_path / "state")
    kw = {"started_by": "t", "remote": lab.remote, "now": lab.now, "sleep": lab.sleep}
    if refused:
        with pytest.raises(checks.CheckError, match="allow-high-level"):
            checks.run_check(*args, **kw)
        assert lab.commands == []
    assert checks.run_check(*args, **kw, allow_high_level=refused)["verdict"] == "caught"


@pytest.mark.parametrize(
    "dns",
    [[TWO[0]], DNS, [{**TWO[0], "max_level": 7}]],
    ids=["list", "single", "own-limit"],
)
def test_a_limit_without_a_stated_level_is_refused(tmp_path, dns):
    site(tmp_path)
    path = tmp_path / "checks.yml"
    limit = {} if isinstance(dns, list) and "max_level" in dns[0] else {"max_level": 11}
    claims = {"dns-listed-name": ["900"]} if dns is DNS else NO_CLAIM
    doc = json.loads(path.read_text()) | {"expect": claims, "listed_dns": dns} | limit
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(checks.CheckError, match="state its level"):
        checks.load_checks(path)


def test_the_cli_passes_the_entry_and_the_word_on(tmp_path, capsys, monkeypatch):
    site(tmp_path, dns=TWO, expect=NO_CLAIM)
    seen = {}

    def fake(*args, **kw):
        seen.update(kw)
        raise checks.CheckError("stop here")

    monkeypatch.setattr(checks, "run_check", fake)
    cli.main(
        ["check", "--checks", str(tmp_path / "checks.yml"), "--guests", str(tmp_path / "guests"),
         "--state", str(tmp_path / "s"), "--check", "dns-listed-name", "--target", HOST,
         "--entry", "second", "--allow-high-level"]
    )  # fmt: skip
    assert (seen["entry"], seen["allow_high_level"]) == ("second", True)


@pytest.mark.parametrize(
    "dns",
    [
        [{**TWO[0], "resolver": "resolver.test"}],  # the guard holds for every entry
        [TWO[0], {**TWO[1], "resolver": socket.gethostbyname("localhost")}],
        [TWO[0], {**TWO[1], "id": "first"}],
        [TWO[0], {**TWO[1], "name": "listed.test"}],
        [{**TWO[0], "id": "Not A Slug"}],
        [{**TWO[0], "expect": ["x"]}],
        [{**TWO[0], "expect": "900"}],
        [{**TWO[0], "levle": 12}],  # a misspelt limit is not ignored
        [{**TWO[0], "level": "12"}],
        [{**TWO[0], "max_level": True}],
        [DNS],  # no id, no claim
        [{**TWO[0], "single_results": True}, {**TWO[1], "single_results": True}],
        [],
        {**DNS, "levle": 12},
    ],
)
def test_a_bad_list_is_refused(tmp_path, dns):
    site(tmp_path)
    path = tmp_path / "checks.yml"
    doc = json.loads(path.read_text()) | {"expect": NO_CLAIM, "listed_dns": dns}
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(checks.CheckError, match="checks file"):
        checks.load_checks(path)


def test_a_list_and_a_claim_in_expect_together_are_refused(tmp_path):
    with pytest.raises(checks.CheckError, match="hold the claims"):
        site(tmp_path, dns=TWO, expect={"dns-listed-name": ["900"]})


COMMAND_CHECKS = (
    "inline-python",
    "download-to-shell",
    "interactive-shell",
    "decoded-to-shell",
    "staged-binary",
    "shadow-read",
    "log-removed",
)


def test_the_catalogue_lists_every_check_and_which_ones_use_sudo():
    assert set(checks.CHECKS) == {
        "authorized-key",
        "cron-file",
        "decoded-to-shell",
        "dns-listed-name",
        "dns-reserved",
        "download-to-shell",
        "inline-python",
        "interactive-shell",
        "kernel-module-list",
        "log-removed",
        "profile-script",
        "service-env-file",
        "shadow-read",
        "ssh-refused",
        "staged-binary",
        "systemd-unit",
        "udev-rule",
        "user-shell-start",
    }
    without_sudo = {n for n, c in checks.CHECKS.items() if not c.sudo}
    assert without_sudo == {
        "inline-python",
        "download-to-shell",
        "interactive-shell",
        "decoded-to-shell",
        "staged-binary",
        "shadow-read",
    }
    expected = {
        "inline-python": ("T1059.006", "execution", "", False),
        "download-to-shell": ("T1059.004", "execution", "", False),
        "interactive-shell": ("T1059.004", "execution", "", False),
        "decoded-to-shell": ("T1140", "defense-evasion", "", False),
        "staged-binary": ("T1105", "command-and-control", "/dev/shm/{m}", False),
        "shadow-read": ("T1003.008", "credential-access", "", False),
        "log-removed": ("T1070.002", "defense-evasion", "/var/log/{m}.log", True),
    }
    for name, want in expected.items():
        c = checks.CHECKS[name]
        assert (c.technique, c.tactic, c.path, c.sudo) == want
        # two header lines (set -eu and the hostname check), then one line for the check itself
        assert len(checks.script(name, "hnx-validation-x", HOST).splitlines()) == 3


def _traced_env(tmp_path, sudo_log, audit_log):
    """Put a fake ``sudo`` and exec tracers ahead of the system tools so real bash runs them."""
    bins = tmp_path / "trace"
    bins.mkdir(exist_ok=True)
    sudo = bins / "sudo"
    sudo.write_text(
        f'#!/bin/sh\n[ "$1" = "-n" ] && shift\necho "$*" >> {sudo_log}\nexec "$@"\n',
        encoding="utf-8",
    )
    sudo.chmod(0o755)
    for tool in ("python3", "sh", "bash", "curl", "base64", "cp", "rm", "grep"):
        real = shutil.which(tool, path="/usr/bin:/bin")
        assert real is not None
        wrapper = bins / tool
        wrapper.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"with open({str(audit_log)!r}, 'a', encoding='utf-8') as f:\n"
            f"    f.write(json.dumps([{tool!r}, *sys.argv[1:]]) + '\\n')\n"
            f"os.execv({real!r}, [{real!r}, *sys.argv[1:]])\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
    return {**os.environ, "PATH": f"{bins}:/usr/bin:/bin"}


def _observed_event(name, records, root, marker):
    """The command or path record the rule would match on, taken from what actually ran."""
    if name == "inline-python":
        (hit,) = [r for r in records if r[:2] == ["python3", "-c"]]
        return " ".join(hit)
    if name == "download-to-shell":
        (hit,) = [r for r in records if r[:2] == ["sh", "-c"]]
        assert hit[2] == f"curl -s file:///dev/null | sh # {marker}"
        assert ["curl", "-s", "file:///dev/null"] in records
        return " ".join(hit)
    if name == "interactive-shell":
        (hit,) = [r for r in records if r[:3] == ["bash", "-i", "-c"]]
        assert hit[3] == f"true # {marker}"
        return " ".join(hit)
    if name == "decoded-to-shell":
        (hit,) = [r for r in records if r[:2] == ["sh", "-c"]]
        b64 = base64.b64encode(f": {marker}".encode()).decode("ascii")
        assert hit[2] == f"echo {b64} | base64 -d | sh # {marker}"
        assert ["base64", "-d"] in records
        return " ".join(hit)
    if name == "staged-binary":
        staged = f"{root}/dev/shm/{marker}"
        assert ["cp", "--", "/usr/bin/true", staged] in records
        assert ["rm", "--", staged] in records
        return staged
    if name == "shadow-read":
        (hit,) = [r for r in records if r[0] == "grep"]
        assert hit == ["grep", "-c", marker, "/etc/shadow"]
        return " ".join(hit)
    assert name == "log-removed"
    log = f"{root}/var/log/{marker}.log"
    assert ["rm", "--", log] in records
    return log


@pytest.mark.parametrize("name", COMMAND_CHECKS)
def test_every_command_check_runs_in_bash_with_fake_sudo_and_marks_its_event(tmp_path, name):
    host = this_host()
    root = tmp_path / "fs"
    sudo_log = tmp_path / "sudo.log"
    audit_log = tmp_path / "audit.jsonl"
    env = _traced_env(tmp_path, sudo_log, audit_log)
    bash = shutil.which("bash", path="/usr/bin:/bin")
    assert bash is not None
    lab = Lab(tmp_path)
    base_remote = lab.remote
    outputs = []

    def real_bash_remote(dest, command, text):
        if dest == "ansible@siem.example.com":
            return base_remote(dest, command, text)
        lab.commands.append((dest, command, text))
        rewritten = moved(text.replace(shlex.quote(HOST), shlex.quote(host)), root)
        p = subprocess.run(
            [bash, "-c", command], input=rewritten, capture_output=True, text=True, env=env
        )
        outputs.append((command, p.returncode, p.stdout, p.stderr))
        if command in (checks.RUN, checks.USER_RUN) and p.returncode == 0:
            records = [json.loads(line) for line in audit_log.read_text().splitlines()]
            observed = _observed_event(name, records, root, lab.marker)
            entry = {
                "id": f"1-999998-{HOST}",
                "timestamp": lab.clock.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                "rule": {"id": "999998"},
                "agent": {"name": HOST},
                "data": {"audit": {"command": observed}},
            }
            with lab.file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        return p.returncode, p.stdout

    lab.remote = real_bash_remote
    before = files(root) if root.exists() else None
    got = run(tmp_path, lab, name=name, expect={name: ["999998"]})
    assert got["verdict"] == "caught"
    check = checks.CHECKS[name]
    assert got["cleanup"] == ("clean" if check.path else "none")
    if name == "inline-python":
        assert outputs[0][2].strip() == got["marker"]
    else:
        assert outputs[0][2] == ""
    assert all(err == "" for _, _, _, err in outputs)
    if check.sudo:
        assert sudo_log.read_text().splitlines() == ["sh -s", "sh -eu -s"]
    else:
        assert not sudo_log.exists()
    if before is None:
        before = ["dev", "dev/shm", "etc", "etc/cron.d", "etc/default", "etc/modules-load.d",
                  "etc/profile.d", "etc/systemd", "etc/systemd/system", "etc/udev",
                  "etc/udev/rules.d", "home", "var", "var/log"]  # fmt: skip
    assert files(root) == before


@pytest.mark.parametrize(
    ("name", "missing"),
    [
        ("inline-python", "python3"),
        ("download-to-shell", "curl"),
        ("interactive-shell", "bash"),
        ("decoded-to-shell", "base64"),
        ("shadow-read", "grep"),
    ],
)
def test_a_check_without_its_tool_fails_loudly_and_is_never_missed(tmp_path, name, missing):
    only = tmp_path / "only"
    only.mkdir()
    for tool in ("hostname", "sh", "id"):
        real = shutil.which(tool, path="/usr/bin:/bin")
        assert real is not None
        (only / tool).symlink_to(real)
    sh = shutil.which("sh", path="/usr/bin:/bin")
    assert sh is not None
    env = {"PATH": str(only)}
    host = this_host()
    text = checks.script(name, "hnx-validation-x", host)
    got = subprocess.run([sh, "-s"], input=text, capture_output=True, text=True, env=env)
    assert got.returncode == 67
    lab = Lab(tmp_path, alerts=[("5715", 0, False, HOST)], action=got.returncode)
    result = run(tmp_path, lab, name=name, expect={name: ["999998"]})
    assert result["verdict"] == "not_run"


def test_shadow_read_as_root_does_nothing_and_refuses_readable_shadow(tmp_path):
    bash = shutil.which("bash", path="/usr/bin:/bin")
    assert bash is not None
    stub(tmp_path, "id", "echo 0")
    env = stub(tmp_path, "grep", f"touch {tmp_path}/ran_grep; exit 2")
    text = checks.script("shadow-read", "hnx-validation-x", this_host())
    as_root = subprocess.run([bash, "-s"], input=text, capture_output=True, text=True, env=env)
    assert as_root.returncode == 65
    assert not (tmp_path / "ran_grep").exists()
    stub(tmp_path, "id", "echo 1000")
    env = stub(tmp_path, "grep", "echo 0; exit 1")  # readable, zero matches: not a kernel refusal
    readable = subprocess.run([bash, "-s"], input=text, capture_output=True, text=True, env=env)
    assert readable.returncode == 66


def test_nothing_but_file_urls_is_ever_fetched(tmp_path):
    host = this_host()
    dns = checks.ListedDns("listed.test", RESOLVER, "sensor-a")
    for name in checks.CHECKS:
        text = checks.script(name, "hnx-validation-x", host, dns if name == checks.LISTED else None)
        for scheme in ("http://", "https://", "ftp://", "scp://", "sftp://"):
            assert scheme not in text
    bash = shutil.which("bash", path="/usr/bin:/bin")
    assert bash is not None
    env = stub(tmp_path, "curl", f'printf "%s\\n" "$@" > {tmp_path}/curl_args')
    text = checks.script("download-to-shell", "hnx-validation-x", host)
    got = subprocess.run([bash, "-s"], input=text, capture_output=True, text=True, env=env)
    assert got.returncode == 0
    args = (tmp_path / "curl_args").read_text().splitlines()
    urls = [a for a in args if not a.startswith("-")]
    assert urls == ["file:///dev/null"]


@pytest.mark.parametrize("name", ["staged-binary", "log-removed"])
def test_cleanup_removes_only_its_exact_path_and_proves_it_is_gone(tmp_path, name):
    bash = shutil.which("bash", path="/usr/bin:/bin")
    assert bash is not None
    clean = moved(checks.cleanup_script(name, "hnx-validation-x"), tmp_path)
    rel = checks.CHECKS[name].path.format(m="hnx-validation-x").lstrip("/")
    target = tmp_path / rel
    neighbors = [
        target.parent / "keep",
        target.parent / f"{target.name}.1",
        target.parent / f"other-{target.name}",
    ]
    for p in (target, *neighbors):
        p.write_text("stay", encoding="utf-8")
    assert subprocess.run([bash, "-eu", "-s"], input=clean, text=True).returncode == 0
    assert not target.exists()
    assert all(p.read_text(encoding="utf-8") == "stay" for p in neighbors)
    # when the path is a non-empty folder that rm -f cannot remove, cleanup fails loudly
    target.mkdir()
    (target / "stuck").write_text("x", encoding="utf-8")
    failed = subprocess.run([bash, "-eu", "-s"], input=clean, capture_output=True, text=True)
    assert failed.returncode != 0


def test_markers_with_metacharacters_are_quoted_and_unsafe_markers_refused(tmp_path):
    host = this_host()
    for bad in ("hnx\nid", "../etc", "sub/file"):
        with pytest.raises(checks.CheckError, match="marker"):
            checks.script("staged-binary", bad, host)
        with pytest.raises(checks.CheckError, match="marker"):
            checks.cleanup_script("staged-binary", bad)
    bash = shutil.which("bash", path="/usr/bin:/bin")
    assert bash is not None
    tricky = "hnx-validation $(touch pwn); 'x'"
    for name in ("inline-python", "download-to-shell", "interactive-shell", "decoded-to-shell"):
        text = checks.script(name, tricky, host)
        got = subprocess.run([bash, "-s"], input=text, capture_output=True, text=True, cwd=tmp_path)
        assert got.returncode == 0
    for name in ("staged-binary", "log-removed"):
        text = moved(checks.script(name, tricky, host), tmp_path)
        clean = moved(checks.cleanup_script(name, tricky), tmp_path)
        got = subprocess.run([bash, "-s"], input=text, capture_output=True, text=True, cwd=tmp_path)
        assert got.returncode == 0
        got = subprocess.run([bash, "-eu", "-s"], input=clean, text=True, cwd=tmp_path)
        assert got.returncode == 0
    assert not (tmp_path / "pwn").exists()
