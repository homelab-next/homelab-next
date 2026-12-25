# SPDX-License-Identifier: Apache-2.0
"""Role ``honeypot`` (modules/honeypot), run on localhost: a systemd older than 257 is refused."""

from __future__ import annotations

import getpass
import grp
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "honeypot" / "roles" / "honeypot"


@pytest.mark.parametrize(("version", "ok"), [(257, True), (256, False)])
def test_an_older_systemd_is_refused(tmp_path, version, ok):
    """It would ignore ``PrivatePIDs=`` with a warning only.  Through ``main``, before anything
    is read or written."""
    systemctl = fake(tmp_path / "systemctl", f'print("systemd {version} ({version}.1)")\n')
    v = {
        "honeypot_logical_id": "honeypot",
        "honeypot_lake_catalog": "cat",
        "honeypot_bind": str(ipaddress.IPv4Address(0xC0000232)),  # a documentation block
        "honeypot_systemctl_cli": systemctl,
        "honeypot_data_root": str(tmp_path / "data"),
        "honeypot_config_dir": str(tmp_path / "etc"),
    }
    r = run_role(tmp_path, str(ROLE), "systemd" if ok else "main", v)
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert ok or "systemd 257 or later" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "data").exists() and not (tmp_path / "etc").exists()


@pytest.mark.static
def test_readiness_asks_for_the_systemd_version_too():
    assert "include_tasks: systemd.yml" in (ROLE / "tasks" / "readiness.yml").read_text()


@pytest.mark.parametrize("hook", ["readiness", "upgrade"])
def test_a_runtime_release_without_the_password_reader_is_refused_before_the_converge(hook):
    """The script passes the lake client a reader for its login; an older client refuses that."""
    (block,) = yaml.safe_load((ROLE / "tasks" / f"{hook}.yml").read_text())
    (code,) = [
        t["ansible.builtin.command"]["argv"][3]
        for t in block["block"]
        if "make_clients" in str(t.get("ansible.builtin.command"))
    ]
    older = (
        "import sys, types; m = types.ModuleType('homelabnext.conform.adapters.lake'); "
        "m.make_clients = lambda *, domain, credential=None: None; sys.modules[m.__name__] = m; "
    )

    def probe(program):
        return subprocess.run([sys.executable, "-c", program], capture_output=True).returncode

    assert probe(code) == 0
    assert probe(older + code) != 0


#: a runtime interpreter that records what a hook gave the lake script
_RECORDER = """
import json, os, pathlib, stat, sys
if "-c" in sys.argv:
    sys.exit(0)  # the probe of the runtime release
held = pathlib.Path(os.environ["CREDENTIALS_DIRECTORY"]) / "lake-login"
pathlib.Path({log!r}).write_text(json.dumps({{
    "argv": sys.argv,
    "env": dict(os.environ),
    "file": str(held),
    "login": held.read_text(),
    "modes": [stat.S_IMODE(held.stat().st_mode), stat.S_IMODE(held.parent.stat().st_mode)],
}}))
sys.exit({rc})
"""


@pytest.mark.parametrize("rc", [0, 2], ids=["passes", "fails"])
def test_a_hook_gives_the_lake_script_its_login_in_a_file_that_is_gone_afterwards(tmp_path, rc):
    """In no environment, no command line and no output; removed also when the script fails."""
    login = "login-for-this-test-only"
    secrets = tmp_path / "secrets"
    (secrets / "honeypot").mkdir(parents=True)
    (secrets / "honeypot" / "lake-password").write_text(login)
    auth = tmp_path / "etc" / "credentials"
    auth.mkdir(parents=True, mode=0o700)
    (auth / "lake-login").write_text("the-units-own\n")
    log = tmp_path / "seen.json"
    python = fake(tmp_path / "python", _RECORDER.format(log=str(log), rc=rc))
    v = {
        "honeypot_logical_id": "honeypot",
        "honeypot_lake_catalog": "cat",
        "honeypot_bind": str(ipaddress.IPv4Address(0xC0000232)),
        "honeypot_lake_url": "https://lake.example.com",
        "honeypot_data_root": str(tmp_path / "data"),
        "honeypot_config_dir": str(tmp_path / "etc"),
        "honeypot_runtime_python": python,
        "honeypot_owner": getpass.getuser(),
        "honeypot_owner_group": grp.getgrgid(os.getgid()).gr_name,
        "hnx_secrets_dir": str(secrets),
    }
    r = run_role(tmp_path, str(ROLE), "upgrade", v, env={"BAO_ADDR": ""}, verbose=True)
    assert (r.returncode == 0) is (rc == 0), r.stdout + r.stderr
    seen = json.loads(log.read_text())
    assert seen["login"] == login + "\n" and seen["modes"] == [0o600, 0o700]
    assert login not in json.dumps([seen["argv"], seen["env"]])
    assert login not in r.stdout + r.stderr
    # the hook's own directory is gone; the unit's credential is as it was
    assert sorted(p.name for p in auth.iterdir()) == ["lake-login"]
    assert (auth / "lake-login").read_text() == "the-units-own\n"


@pytest.mark.static
def test_every_hook_that_runs_the_lake_script_places_the_login_and_removes_it():
    used = 0
    for path in sorted((ROLE / "tasks").glob("*.yml")):

        def walk(tasks, guarded):
            nonlocal used
            for task in tasks or []:
                if "block" in task:
                    first = str(task["block"][0]), str(task.get("always"))
                    walk(task["block"], "login_place" in first[0] and "login_remove" in first[1])
                elif "honeypot_script_env" in str(task.get("environment")):
                    assert guarded and task["no_log"] is True, task["name"]
                    used += 1

        walk(yaml.safe_load(path.read_text()), False)
    assert used == 4
    env = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())["honeypot_script_env"]
    assert "hnx_secret" not in str(env)
