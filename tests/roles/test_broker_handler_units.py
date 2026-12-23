# SPDX-License-Identifier: Apache-2.0
"""Exec handlers under their own users (broker role: broker_handler_units; docs/broker.md
"Handlers and their users"): what the role refuses before anything changes, and the files and
units it installs (idempotent, clean under --check, pruned).  Creating accounts and starting the
units need root and systemd: tests/roles/test_broker_handler_units_live.py does that on a real
host."""

import grp
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import ANSIBLE, run_cases, run_role
from test_control_plane_roles import (
    BROKER,
    ROLES,
    _directives,
    _here_registry,
    _manifest,
    _me,
)

pytestmark = pytest.mark.requires_tool("ansible-playbook")

STATUS, RESTART = BROKER["broker_handler_units"]


def _units(**change):
    """The two declarations, the second (service.restart) changed; a None value drops the key."""
    second = {k: v for k, v in {**RESTART, **change}.items() if v is not None}
    return {"broker_handler_units": [STATUS, second]}


def test_an_exec_handler_without_its_own_user_and_hardening_is_refused(tmp_path):
    good = {**BROKER, "hnx_registry_file": _here_registry(tmp_path)}
    spare = {**RESTART, "action": "dns.lookup", "user": "hnx-h-dns"}
    no_restart = [h for h in BROKER["broker_handlers"] if not h.endswith("restart.sh")]
    bad = {
        "no declaration at all": {"broker_handler_units": []},
        "one handler undeclared": {"broker_handler_units": [STATUS]},
        "a -proof manifest is no exemption": {
            "broker_handler_units": [],
            "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
        },
        "no user": _units(user=None),
        "no network": _units(network=None),
        "no writable paths": _units(read_write_paths=None),
        "root": _units(user="root"),
        "the broker's user": _units(user="hnx-broker"),
        "an existing kind of account": _units(user="www-data"),
        "a peer's account": {**_units(user="hnx-h-peer"), "broker_client_users": ["hnx-h-peer"]},
        "two handlers, one user": _units(user=STATUS["user"]),
        "network as text": _units(network="no"),
        "an unknown key": _units(capabilities=["CAP_SYS_ADMIN"]),
        "docker's group": _units(supplementary_groups=["docker"]),
        "the broker's group": _units(supplementary_groups=["hnx-broker"]),
        "the clients' group": _units(supplementary_groups=["hnx-broker-clients"]),
        "another handler's group": _units(supplementary_groups=[STATUS["user"]]),
        "writes the broker's state": _units(read_write_paths=["/var/lib/hnx-broker/state/audit"]),
        "writes the lanes": _units(read_write_paths=["/srv/agents"]),
        "writes above the state": _units(read_write_paths=["/var/lib"]),
        "writes /etc": _units(read_write_paths=["/etc/systemd/system"]),
        "writes by ..": _units(read_write_paths=["/srv/x/../agents"]),
        "writes two paths in one": _units(read_write_paths=["/srv/x /etc"]),
        "a unit for no action": {"broker_handler_units": [STATUS, RESTART, spare]},
        "no program": {"broker_handlers": no_restart},
        "no secret for it": {"broker_secret_refs": {}},
        "units under the broker's config": {"broker_handler_units_dir": "/etc/hnx-broker/units"},
        "sockets outside /run": {"broker_handler_socket_dir": "/tmp/sockets"},
    }
    allowed = [
        {},
        _units(network=True, read_write_paths=["/srv/restart"], supplementary_groups=["ssl-cert"]),
    ]
    results = run_cases(
        tmp_path, "broker", "validate", good, [*allowed, *bad.values()], parallel=True
    )
    assert [failed for failed, _ in results[: len(allowed)]] == [False] * len(allowed), results
    refused = zip(bad, results[len(allowed) :], strict=True)
    assert [name for name, (failed, _) in refused if not failed] == []
    undeclared = results[len(allowed) + 1][1]
    assert "service.restart" in undeclared and "hardening of their own" in undeclared


def _plan():
    group = grp.getgrgid(os.getgid()).gr_name
    return [
        {"action": "service.status", "user": group, "network": False, "read_write_paths": [],
         "groups": [], "doc": "service-status.handler.json", "program": "service-status.sh",
         "files": ["service-status.handler.json", "service-status.sh"], "timeout_s": 10,
         "secrets": []},
        {"action": "service.restart", "user": group, "network": True,
         "read_write_paths": ["/srv/restart"], "groups": [],
         "doc": "service-restart.handler.json", "program": "service-restart.sh",
         "files": ["service-restart.handler.json", "service-restart.sh"], "timeout_s": 30,
         "secrets": ["DEMO_API_TOKEN"]},
    ]  # fmt: skip


def test_the_handlers_files_and_units_install_idempotently_and_are_pruned(tmp_path):
    """The tasks after the accounts, run as this user (its own name and group standing in for
    root's and the handlers'): the modes, the unit's hardening, a second run and --check at
    changed=0, and a dropped handler removed."""
    user, _ = _me()
    conf, units, systemd = tmp_path / "etc", tmp_path / "handlers", tmp_path / "systemd"
    (conf / "staged/handlers").mkdir(parents=True)
    systemd.mkdir()
    for src in BROKER["broker_handlers"]:
        staged = conf / "staged/handlers" / src.rsplit("/", 1)[1]
        staged.write_text(Path(src).read_text())
    base = {
        "broker_config_dir": str(conf), "broker_config_owner": user,
        "broker_handler_units_dir": str(units), "broker_systemd_dir": str(systemd),
        "broker_start": False, "broker_handler_plan": _plan(),
        "broker_secret_refs": BROKER["broker_secret_refs"],
    }  # fmt: skip
    value = "-".join(["fake", "demo", "token", "7a"])
    env = {"HNX_SECRET_BROKER_DEMO_API_TOKEN": value}
    r = run_role(tmp_path, "broker", "handler_units", base, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert value not in r.stdout + r.stderr

    def mode(path):
        return oct(path.stat().st_mode & 0o7777)

    home = units / "service.restart"
    assert (mode(units), mode(home)) == ("0o755", "0o750")
    # the user (here: only the group) reads and runs its program and never writes it
    assert mode(home / "service-restart.sh") == "0o750"
    assert mode(home / "service-restart.handler.json") == "0o640"
    secrets = units / "service.restart_secrets.env"
    assert mode(secrets) == "0o600"
    assert f"HNX_BROKER_SECRET_DEMO_API_TOKEN='{value}'" in secrets.read_text()
    assert not (units / "service.status_secrets.env").exists()

    service = _directives((systemd / "hnx-broker-handler-service.restart@.service").read_text())
    assert service["User"] == service["Group"] == [_plan()[1]["user"]]
    assert service["StandardInput"] == service["StandardOutput"] == ["socket"]
    assert service["NoNewPrivileges"] == ["yes"] and service["ProtectSystem"] == ["strict"]
    assert service["CapabilityBoundingSet"] == service["AmbientCapabilities"] == [""]
    assert service["PrivateTmp"] == ["yes"] and service["ReadWritePaths"] == ["/srv/restart"]
    assert "-/var/lib/hnx-broker " in service["InaccessiblePaths"][0]
    assert service["EnvironmentFile"] == [str(secrets)]
    assert "PrivateNetwork" not in service
    assert service["ExecStart"][0].endswith("--broker-user hnx-broker")
    quiet = _directives((systemd / "hnx-broker-handler-service.status@.service").read_text())
    assert quiet["PrivateNetwork"] == ["yes"] and quiet["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert "ReadWritePaths" not in quiet and "EnvironmentFile" not in quiet
    socket = _directives((systemd / "hnx-broker-handler-service.restart.socket").read_text())
    assert socket["Accept"] == ["yes"] and socket["SocketUser"] == ["root"]
    assert socket["SocketGroup"] == ["hnx-broker"] and socket["SocketMode"] == ["0660"]
    assert socket["ListenStream"] == ["/run/hnx-broker-handlers/service.restart.sock"]

    for check in (False, True):
        again = run_role(tmp_path, "broker", "handler_units", base, env=env, check=check)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout + again.stderr

    keep = {"broker_systemd_dir": str(systemd), "broker_handler_units_dir": str(units),
            "broker_start": False, "broker_handler_units": [STATUS]}  # fmt: skip
    r = run_role(tmp_path, "broker", "prune_handler_units", keep)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in systemd.iterdir()) == [
        "hnx-broker-handler-service.status.socket",
        "hnx-broker-handler-service.status@.service",
    ]
    assert sorted(p.name for p in units.iterdir()) == ["service.status"]
    again = run_role(tmp_path, "broker", "prune_handler_units", keep)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_main_installs_the_handlers_before_the_broker_restarts_and_prunes_after():
    main = yaml.safe_load((ROLES / "broker/tasks/main.yml").read_text())
    names = [t.get("name", "") for t in main]

    def at(start):
        return names.index(next(n for n in names if n.startswith(start)))

    restart = at("Enable and start the broker,")
    assert at("Install the manifest") < at("Create the handlers' own users")
    assert at("Create the handlers' own users") < at("Install the handlers under") < restart
    assert at("Remove the handler units no longer declared") > restart


def test_the_brokers_secrets_file_leaves_out_what_a_handler_holds(tmp_path):
    """The template of ``secrets.env``: a handler's secret is in its own file only."""
    main = yaml.safe_load((ROLES / "broker/tasks/main.yml").read_text())
    task = next(t for t in main if t.get("name", "").startswith("Write the handlers' secrets"))
    copy = {"dest": str(tmp_path / "secrets.env"),
            "content": task["ansible.builtin.copy"]["content"]}  # fmt: skip
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "tasks": [{"ansible.builtin.copy": copy}]}]  # fmt: skip
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "vars.json").write_text(json.dumps({
        "ansible_python_interpreter": sys.executable,
        "broker_handler_plan": _plan(),
        "broker_secret_refs": {"DEMO_API_TOKEN": "secret:broker/demo", "OTHER": "secret:broker/o"},
        "broker_orchestrator_jobs_url": "",
        "broker_notify_topic": "",
    }))  # fmt: skip
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{tmp_path / 'vars.json'}",
         str(tmp_path / "play.yml")],
        capture_output=True, text=True, cwd=tmp_path,
        env={**os.environ, "ANSIBLE_CONFIG": str(ANSIBLE / "ansible.cfg"),
             "ANSIBLE_HOME": str(tmp_path / ".ansible"), "ANSIBLE_NOCOLOR": "1",
             "HNX_SECRET_BROKER_DEMO": "handlers-own", "HNX_SECRET_BROKER_O": "brokers"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "secrets.env").read_text()
    assert "HNX_BROKER_SECRET_OTHER='brokers'" in text and "DEMO_API_TOKEN" not in text


def test_the_ci_job_hands_every_variable_through_sudo_by_name():
    """The live test skips without them, and a runner's sudo may ignore ``-E``: the job was green
    having run nothing."""
    job = yaml.safe_load((ROLES.parents[1] / ".github/workflows/ci.yml").read_text())["jobs"][
        "handler-units"
    ]
    step = next(s for s in job["steps"] if "LIVE_UNIT_TESTS" in s.get("env", {}))
    assert "HNX_REQUIRE_TOOLS" in step["env"] and "sudo -E" not in step["run"]
    for name in step["env"]:
        if name.startswith("HNX_"):
            assert f'"{name}=${name}"' in step["run"], name
    # and should that ever fail again, the job reads the report: one test ran and none skipped
    assert '--junitxml="$report"' in step["run"] and 'skipped="0" tests="1"' in step["run"]
