# SPDX-License-Identifier: Apache-2.0
"""The identity roster (modules/identity-roster): the probe's counts, the collector's refusal to total
what it did not measure, nothing but counts in any output, and off until a site sets the inputs.
Every host and key here is invented; nothing is contacted (the ssh command is a local fake)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import jinja2
import pytest
import yaml

from tests.roles.rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "identity-roster"
COLLECTOR = MODULE / "roles/identity_roster"
PROBE = MODULE / "roles/identity_roster_probe"
PUBKEY = "ssh-ed25519 " + "A" * 44
HOST = {"name": "app-01", "address": "app-01.example.test", "host_key": PUBKEY}


def _script(path: Path):
    loader = SourceFileLoader(path.name.replace("-", "_"), str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


probe = _script(PROBE / "files/hnx-identity-probe")
roster = _script(COLLECTOR / "files/hnx-identity-roster")


def _user(uid, gid=None):
    return SimpleNamespace(pw_uid=uid, pw_gid=gid or uid)


USERS = {"alice-x": _user(1000), "bob-x": _user(1001, 27), "carol-x": _user(1002)}


def _sudoers(tmp_path, monkeypatch, main: str, extra: dict | None = None):
    (tmp_path / "sudoers").write_text(main)
    drop = tmp_path / "sudoers.d"
    drop.mkdir()
    for name, text in (extra or {}).items():
        (drop / name).write_text(text)
    monkeypatch.setattr(probe, "SUDOERS", str(tmp_path / "sudoers"))
    monkeypatch.setattr(probe, "SUDOERS_DIR", str(drop))


def test_named_and_group_grants_are_counted_once_each(tmp_path, monkeypatch):
    _sudoers(
        tmp_path,
        monkeypatch,
        "# carol-x ALL=(ALL) ALL\n%wheel-x ALL=(ALL:ALL) ALL\nDefaults env_reset\n",
        {
            "a": "alice-x ALL=(ALL) NOPASSWD: ALL\n",
            "skipped.bak": "carol-x ALL=(ALL) ALL\n",
            "one-command": 'carol-x ALL=(root) NOPASSWD: /usr/bin/true ""\n',
        },
    )
    monkeypatch.setattr(
        probe.grp,
        "getgrnam",
        lambda name: SimpleNamespace(gr_mem=["alice-x", "carol-x"], gr_gid=27),
    )
    # alice-x holds both and is a named grant only; bob-x (primary group) and carol-x (member) by group
    assert probe.sudo_counts(USERS) == (1, 2)


def test_unreadable_sudoers_is_unknown_not_zero(tmp_path, monkeypatch):
    _sudoers(tmp_path, monkeypatch, "")
    (tmp_path / "sudoers.d" / "a-directory").mkdir()  # cannot be read as a file
    assert probe.sudo_counts(USERS) == (None, None)


def test_dormant_needs_no_login_record_and_no_process(tmp_path, monkeypatch):
    size = 296 if probe.platform.machine() == "aarch64" else 292
    lastlog = bytearray(size * 1002)  # uid 1002 is past the end: never
    lastlog[size * 1000] = 1  # alice-x logged in
    (tmp_path / "lastlog").write_bytes(bytes(lastlog))
    monkeypatch.setattr(probe, "LASTLOG", str(tmp_path / "lastlog"))
    monkeypatch.setattr(probe, "active_uids", lambda: {0, 1001})
    assert probe.dormant(USERS) == 1
    monkeypatch.setattr(probe, "active_uids", lambda: None)
    assert probe.dormant(USERS) is None
    monkeypatch.setattr(probe, "active_uids", lambda: {0})
    monkeypatch.setattr(probe, "LASTLOG", str(tmp_path / "absent"))
    assert probe.dormant(USERS) is None


def test_the_probe_prints_four_counts_and_no_name(tmp_path, monkeypatch, capsys):
    _sudoers(tmp_path, monkeypatch, "alice-x ALL=(ALL) ALL\n")
    monkeypatch.setattr(probe, "accounts", lambda: USERS)
    assert probe.main() == 0
    out = capsys.readouterr().out
    assert roster.parse(out)["accounts_total"] == 3
    assert not any(name in out for name in USERS) and str(tmp_path) not in out


COUNTS = dict(zip(roster.METRICS, (5, 2, 1, 0), strict=True))


def test_a_host_not_reached_leaves_every_total_null():
    doc = roster.aggregate({"app-01": COUNTS, "app-02": None})
    assert doc["not_measured"] == ["app-02"] and doc["hosts_measured"] == 1
    assert set(doc["totals"].values()) == {None}
    assert doc["lower_bounds"]["accounts_total"] == {"sum": 5, "hosts_covered": 1}
    assert "hnx_identity_roster_accounts_total" not in roster.textfile(doc, 1)


def test_one_unknown_count_nulls_only_that_total_and_zero_is_published():
    doc = roster.aggregate({"app-01": COUNTS, "app-02": {**COUNTS, "sudo_named_accounts": None}})
    assert doc["totals"]["sudo_named_accounts"] is None
    assert doc["metric_gaps"] == {"sudo_named_accounts": ["app-02"]}
    assert doc["totals"]["accounts_total"] == 10
    assert "hnx_identity_roster_sudo_group_accounts 0\n" in roster.textfile(doc, 1)
    assert set(roster.aggregate({})["totals"].values()) == {None}


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "[]",
        json.dumps({**COUNTS, "user": "alice-x"}),
        json.dumps({**COUNTS, "accounts_total": "alice-x"}),
        json.dumps({**COUNTS, "accounts_total": -1}),
        json.dumps({**COUNTS, "accounts_total": True}),
    ],
)
def test_an_answer_that_is_not_exactly_the_counts_is_no_answer(answer):
    assert roster.parse(answer) is None


def test_a_written_document_is_the_collectors_alone(tmp_path):
    path = tmp_path / "roster.json"
    roster.write(str(path), "{}")
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_run_writes_both_documents_and_pins_the_host_key(tmp_path, monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(argv)
        down = argv[-1].endswith("@app-02.example.test")
        return SimpleNamespace(
            returncode=255 if down else 0, stdout="" if down else json.dumps(COUNTS)
        )

    monkeypatch.setattr(roster.subprocess, "run", fake_run)
    config = {
        "hosts": [HOST, {**HOST, "name": "app-02", "address": "app-02.example.test"}],
        "user": "hnx-identity-probe",
        "identity_file": "/x/key",
        "known_hosts": "/x/known_hosts",
        "timeout": 5,
    }
    (tmp_path / "config.json").write_text(json.dumps(config))
    out, prom = tmp_path / "roster.json", tmp_path / "roster.prom"
    args = ["--config", str(tmp_path / "config.json"), "--out", str(out), "--prom", str(prom)]
    assert roster.main(args) == 0
    assert json.loads(out.read_text())["not_measured"] == ["app-02"]
    assert "hnx_identity_roster_hosts_measured 1\n" in prom.read_text()
    assert all("StrictHostKeyChecking=yes" in a and "BatchMode=yes" in a for a in seen)
    assert roster.main(["--config", "/nonexistent", "--out", str(out), "--prom", str(prom)]) == 2


def _render(path: Path, values: dict) -> str:
    env = jinja2.Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    return env.from_string(path.read_text()).render(values)


def test_the_only_grant_is_one_command_with_no_argument(tmp_path):
    names = yaml.safe_load((PROBE / "vars/main.yml").read_text())
    values = {
        "identity_roster_probe_user": "hnx-identity-probe",
        "identity_roster_probe_bin": names["identity_roster_probe_bin"],
        "identity_roster_probe_from": [],
    }
    env = jinja2.Environment(autoescape=jinja2.select_autoescape(default_for_string=False))
    line = env.from_string(names["identity_roster_probe_sudo_line"]).render(values)
    binary = "/usr/local/libexec/homelabnext/hnx-identity-probe"
    assert line == f'hnx-identity-probe ALL=(root) NOPASSWD: {binary} ""'
    options = env.from_string(names["identity_roster_probe_key_options"]).render(values)
    assert options == f'restrict,command="/usr/bin/sudo -n {binary}"'
    visudo = shutil.which("visudo") or "/usr/sbin/visudo"
    if Path(visudo).exists():
        (tmp_path / "line").write_text(line + "\n")
        subprocess.run([visudo, "-cf", str(tmp_path / "line")], check=True, capture_output=True)


@pytest.mark.parametrize("textfile_dir", ["/var/lib/x/textfile", ""])
def test_each_unit_directive_keeps_its_own_line(textfile_dir):
    defaults = yaml.safe_load((COLLECTOR / "defaults/main.yml").read_text())
    values = {
        **defaults,
        "identity_roster_logical_id": "identity-roster",
        "identity_roster_config_dir": "/etc/hnx/identity-roster",
        "identity_roster_results_dir": "/var/lib/x/results",
        "identity_roster_textfile_dir": textfile_dir,
        "identity_roster_bin": "/usr/local/libexec/homelabnext/hnx-identity-roster",
        "identity_roster_writer": "/usr/local/libexec/homelabnext/hnx-last-run",
    }
    text = _render(COLLECTOR / "templates/identity-roster.service.j2", values)
    body = [x for x in text.split("[Unit]")[1].splitlines() if x and not x.startswith(("#", "["))]
    assert all(x.split("=")[0].isalnum() and x.count("ExecStopPost=") <= 1 for x in body), body
    assert sum(x.startswith("ExecStartPost=") for x in body) == (3 if textfile_dir else 0)
    assert not textfile_dir or "iflag=nofollow" in text
    assert "TimeoutStartSec=1800" in body and "User=hnx-identity-roster" in body


def test_nothing_is_granted_or_collected_by_default():
    collector = yaml.safe_load((COLLECTOR / "defaults/main.yml").read_text())
    assert (
        collector["identity_roster_hosts"] == [] and collector["identity_roster_ssh_key_ref"] == ""
    )
    counted = yaml.safe_load((PROBE / "defaults/main.yml").read_text())
    assert counted["identity_roster_probe_public_key"] == ""


@pytest.mark.parametrize(
    "extra, ok",
    [
        ({}, False),
        ({"identity_roster_hosts": [HOST], "identity_roster_ssh_key_ref": "secret:x/key"}, True),
        (
            {
                "identity_roster_hosts": [{**HOST, "address": "-oProxyCommand=x"}],
                "identity_roster_ssh_key_ref": "secret:x/key",
            },
            False,
        ),
    ],
    ids=["defaults", "set", "option-as-address"],
)
def test_the_collector_role_refuses_without_hosts_and_key(tmp_path, extra, ok):
    extra = {"identity_roster_logical_id": "identity-roster", **extra}
    result = run_role(tmp_path, str(COLLECTOR), "readiness", extra)
    assert (result.returncode == 0) is ok, result.stdout + result.stderr


@pytest.mark.parametrize(
    "key, ok", [("", True), (PUBKEY, True), ('ssh-ed25519 x",command="sh', False)]
)
def test_the_probe_role_checks_the_public_key(tmp_path, key, ok):
    extra = {
        "identity_roster_probe_logical_id": "identity-roster",
        "identity_roster_probe_public_key": key,
    }
    result = run_role(tmp_path, str(PROBE), "readiness", extra)
    assert (result.returncode == 0) is ok, result.stdout + result.stderr


def test_spaced_runas_and_user_lists_are_grants(tmp_path, monkeypatch):
    _sudoers(
        tmp_path, monkeypatch, "alice-x ALL=(ALL : ALL) ALL\nbob-x, carol-x,dan-x ALL=(ALL) ALL\n"
    )
    assert probe.grantees() == {"alice-x", "bob-x", "carol-x", "dan-x"}
