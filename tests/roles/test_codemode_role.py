# SPDX-License-Identifier: Apache-2.0
"""Role ``codemode`` (modules/codemode/roles/codemode), run on localhost (CI is unprivileged): no
action list and bad inputs are refused before anything is written, the unit carries the listed
actions, the firewall table closes all four users and opens only the broker's SSH port to the two
link users, and the inbound key is restricted to the one command."""

from __future__ import annotations

import os
import pwd
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "codemode" / "roles" / "codemode")
USER = pwd.getpwuid(os.getuid()).pw_name
KEY = "ssh-ed25519 " + "A" * 68 + " broker-handler"
BROKER = "192.0.2.10"  # no-raw-endpoint: allow a documentation address, nothing connects


def role_vars(tmp_path: Path, **kw) -> dict:
    index = tmp_path / "index-src" / "operator"
    index.mkdir(parents=True, exist_ok=True)
    (index / "search.json").write_text("{}\n")
    v = {
        "codemode_logical_id": "codemode",
        "codemode_broker_address": BROKER,
        "codemode_broker_host_key": BROKER + " ssh-ed25519 " + "B" * 68,
        "codemode_index_src": str(tmp_path / "index-src"),
        "codemode_allow_actions": ["service.status"],
    }
    v.update(kw)
    return v


@pytest.mark.parametrize(
    "over",
    [{}, {"codemode_read_tier_only": True, "codemode_allow_actions": []}],
)
def test_validate_passes(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **over))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"codemode_allow_actions": []},  # neither list nor read tier
        {"codemode_allow_actions": ["codemode.execute"]},
        {"codemode_allow_actions": ["service.status --executor test-fake"]},
        {"codemode_allow_actions": "service.status"},
        {"codemode_broker_address": "broker.example.com"},
        {"codemode_broker_sandbox_login": "hnx-codemode"},
        {"codemode_sandbox_key_ref": "secret:codemode/runner-key"},
        {"codemode_sandbox_link_user": "hnx-cm-run"},
        {"codemode_user": "root"},
        {"codemode_inbound_keys": [KEY]},  # a key with no address it comes from
        {"codemode_inbound_keys": ["no-pty " + KEY], "codemode_inbound_from": [BROKER]},
        {"codemode_inbound_keys": [KEY], "codemode_inbound_from": ["0.0.0.0/0"]},
        {"codemode_run_dir": "/var/lib/x"},
    ],
)
def test_validate_refuses(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **over))
    assert r.returncode != 0, r.stdout


def test_the_rendered_unit_table_and_key(tmp_path):
    sshd = fake(tmp_path / "sshd", "pass\n")
    for d in ("etc", "units", "data"):
        (tmp_path / d).mkdir()
    v = role_vars(
        tmp_path,
        codemode_user=USER,
        codemode_inbound_user="root",
        codemode_config_dir=str(tmp_path / "etc"),
        codemode_unit_dir=str(tmp_path / "units"),
        codemode_data_root=str(tmp_path / "data"),
        codemode_root_owner=USER,
        codemode_sshd_cli=str(sshd),
        codemode_sshd_dropin=str(tmp_path / "sshd.conf"),
        codemode_systemd_manage=False,
        codemode_inbound_keys=[KEY],
        codemode_inbound_from=[BROKER],
    )
    for hook in ("firewall", "inbound"):
        r = run_role(tmp_path, ROLE, hook, v)
        assert r.returncode == 0, r.stdout + r.stderr
    v = {**v, "codemode_uid": "4001", "codemode_inbound_uid": "4002"}
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr

    unit = (tmp_path / "units" / "hnx-codemode.service").read_text()
    assert "--allow-uid 4002 --relay-uid 4001" in unit
    assert "--allow-action service.status" in unit and "--read-tier-only" not in unit
    assert "test-fake" not in unit and "--executor bubblewrap" in unit
    assert "BindReadOnlyPaths=/run/user/4001" in unit
    assert (tmp_path / "units" / "user-4001.slice.d" / "50-hnx-codemode.conf").is_file()
    assert (tmp_path / "etc" / "index" / "operator" / "search.json").is_file()
    assert (tmp_path / "etc" / "index").is_symlink()

    nft = (tmp_path / "etc" / "codemode.nft").read_text()
    rules = [ln.strip() for ln in nft.splitlines() if ln.strip().startswith("meta skuid")]
    accepts = [r for r in rules if " accept " in r]
    assert [r.split('"')[1] for r in accepts] == ["hnx-cm-run", "hnx-cm-box"]
    assert all("ip daddr " + BROKER + " tcp dport 22" in r for r in accepts)
    closed = [r.split('"')[1] for r in rules if " reject " in r]
    assert closed == [USER, "root", "hnx-cm-run", "hnx-cm-box"]
    assert rules[: len(accepts)] == accepts  # every accept stands before the rejects

    keys = (tmp_path / "data" / "inbound" / ".ssh" / "authorized_keys").read_text()
    assert keys.splitlines()[-1] == (
        f'restrict,from="{BROKER}",command="/usr/bin/socat -t 600 STDIO '
        f'UNIX-CONNECT:/run/hnx-codemode/runner.sock" {KEY}'
    )


def _config_vars(tmp_path: Path) -> dict:
    for d in ("etc", "units", "data"):
        (tmp_path / d).mkdir(exist_ok=True)
    return role_vars(
        tmp_path,
        codemode_config_dir=str(tmp_path / "etc"),
        codemode_unit_dir=str(tmp_path / "units"),
        codemode_data_root=str(tmp_path / "data"),
        codemode_root_owner=USER,
        codemode_uid="4001",
        codemode_inbound_uid="4002",
    )


def test_a_profile_taken_out_of_the_grants_keeps_no_file(tmp_path):
    v = _config_vars(tmp_path)
    gone = tmp_path / "index-src" / "triage"
    gone.mkdir(parents=True)
    (gone / "search.json").write_text("[1]\n")
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    index = tmp_path / "etc" / "index"
    assert sorted(p.name for p in index.iterdir()) == ["operator", "triage"]
    first = index.resolve()
    (gone / "search.json").unlink()
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert index.is_symlink() and [p.name for p in index.iterdir()] == ["operator"]
    assert not first.exists(), "the earlier index stays"
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout


def test_a_unit_written_by_a_run_that_failed_is_still_restarted_by_the_next(tmp_path):
    log = tmp_path / "systemctl.log"
    ctl = fake(
        tmp_path / "systemctl",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n",
    )
    v = {**_config_vars(tmp_path), "codemode_systemctl_cli": ctl}

    def converge(hook):
        r = run_role(tmp_path, ROLE, hook, v)
        assert r.returncode == 0, r.stdout + r.stderr
        return r

    def restarts():
        return log.read_text().count("restart hnx-codemode.service") if log.exists() else 0

    converge("config")
    converge("start")
    assert restarts() == 1
    converge("start")
    assert restarts() == 1, "nothing changed: nothing restarts"
    # a tighter list is written, and the run dies before it starts the service
    v["codemode_allow_actions"] = ["dns.lookup"]
    converge("config")
    converge("config")  # the rerun sees no change in the files
    converge("start")
    assert restarts() == 2, "the running service kept the older list"


def test_the_table_is_loaded_every_time_and_reported_only_when_it_differs(tmp_path):
    loaded, loads = tmp_path / "loaded", tmp_path / "loads"
    nft = fake(
        tmp_path / "nft",
        "import pathlib, sys\n"
        f"loaded, loads = pathlib.Path({str(loaded)!r}), pathlib.Path({str(loads)!r})\n"
        "if sys.argv[1] == '-f':\n"
        "    loaded.write_text(pathlib.Path(sys.argv[2]).read_text())\n"
        "    loads.open('a').write('x')\n"
        "elif loaded.exists():\n"
        "    print(loaded.read_text())\n"
        "else:\n"
        "    sys.exit(1)\n",
    )
    table = tmp_path / "codemode.nft"
    table.write_text("table inet t {}\n")
    v = {**role_vars(tmp_path), "codemode_nft_bin": nft, "codemode_config_dir": str(tmp_path)}
    for expected, before in (("changed=1", None), ("changed=0", None), ("changed=1", "flushed")):
        if before:
            loaded.unlink()
        r = run_role(tmp_path, ROLE, "table", v)
        assert r.returncode == 0 and expected in r.stdout, r.stdout + r.stderr
    assert loads.read_text() == "xxx"


def test_remove_takes_the_sites_instance_id():
    text = (ROOT / "modules" / "codemode" / "playbooks" / "remove.yml").read_text()
    assert "codemode_logical_id: codemode" not in text and "codemode_logical_id |" in text


@pytest.mark.parametrize("account, there", [(USER, True), ("no-such-account", False)])
def test_remove_asks_for_the_runners_account_with_a_yes_or_a_no(tmp_path, account, there):
    """The block's own condition on a real getent answer: a list for an account, null without one.
    A bare value as a condition is refused by ansible-core, and the module could not be removed."""
    text = (ROOT / "modules" / "codemode" / "playbooks" / "remove.yml").read_text()
    tasks = yaml.safe_load(
        text.replace("hnx-codemode'", f"{account}'").replace("key: hnx-codemode", f"key: {account}")
    )[0]["tasks"]
    i = next(n for n, t in enumerate(tasks) if "ansible.builtin.getent" in t)
    ask = {"ansible.builtin.copy": {"content": "", "dest": str(tmp_path / "ran"), "mode": "0600"}}
    role = tmp_path / "ask" / "tasks"
    role.mkdir(parents=True)
    (role / "main.yml").write_text(yaml.safe_dump([tasks[i], ask | {"when": tasks[i + 1]["when"]}]))
    r = run_role(tmp_path, str(role.parent), "main", {})
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "ran").exists() == there


@pytest.mark.parametrize("other, stays", [((), False), (("60-other.conf",), True)])
def test_remove_takes_the_empty_drop_in_folder_and_no_other(tmp_path, other, stays):
    text = (ROOT / "modules" / "codemode" / "playbooks" / "remove.yml").read_text()
    block = next(
        t["block"]
        for t in yaml.safe_load(text.replace("/etc/systemd/system", str(tmp_path)))[0]["tasks"]
        if "block" in t
    )
    folder = tmp_path / "user-991.slice.d"
    folder.mkdir()
    for name in ("50-hnx-codemode.conf", *other):
        (folder / name).write_text("")
    role = tmp_path / "ask" / "tasks"
    role.mkdir(parents=True)
    (role / "main.yml").write_text(yaml.safe_dump(block[:2]))
    found = {"ansible_facts": {"getent_passwd": {"hnx-codemode": ["x", "991"]}}}
    for _ in range(2):  # and again: nothing left to do is no failure
        r = run_role(tmp_path, str(role.parent), "main", {"codemode_passwd": found})
        assert r.returncode == 0, r.stdout + r.stderr
    assert folder.exists() == stays
    assert [p.name for p in tmp_path.glob("user-991.slice.d/*")] == list(other)
