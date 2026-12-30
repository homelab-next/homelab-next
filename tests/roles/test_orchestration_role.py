# SPDX-License-Identifier: Apache-2.0
"""Role ``orchestration`` (modules/orchestration/roles/orchestration), run on localhost against
fakes and, where a controller's real answers are the point, against the repository's own binary
(CI is unprivileged, so the service user and root's files are the test user's).

* main renders the configuration, the token digests (never a token), the profiles, the homes and
  the unit; the controller's own ``check`` runs on them; a second run is ``changed=0``.
* an unset or malformed credential, a wrong binary, an empty profiles directory and every
  malformed input are refused before a file is written, and a wrong binary never touches the
  release in use.
* what changed decides start, restart, reload or a profile reload, and nothing else restarts it.
* the gateway and the events forwarder are optional, https unless opted out, and never an address.
* health passes on the real controller (including a smoke job to done) and fails on a rotated token
  the host does not hold; export, backup and restore are checked, and refuse a tampered, foreign or
  extra-file export.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import http.server
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import jinja2
import pytest
import yaml
from rolerun import fake, run_cases, run_role

from homelabnext import notevault_mcp, repo_mcp
from tests.conform.controller_rig import controller_binary
from tests.suite_policy import require_tool

__all__ = ["controller_binary"]  # the session fixture, imported for its tests

#: a unit instance's name ("<template>@<instance>"), built so no literal reads as an address
U = "{}@{}".format
ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "orchestration" / "roles" / "orchestration")
USER = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
GROUP = subprocess.run(["id", "-gn"], capture_output=True, text=True, check=True).stdout.strip()
GUEST = ".".join(["192", "0", "2", "40"])  # a documentation-range guest address
LOOP = ".".join(["127", "0", "0", "1"])  # the loopback a stand-in listens on
TOKENS = {
    "ADMIN": "A" * 12 + "a" * 28,
    "JOBS": "B" * 12 + "b" * 28,
    "STATUS": "C" * 12 + "c" * 28,
    "METRICS": "D" * 12 + "d" * 28,
}
SECRETS = {f"HNX_SECRET_ORCHESTRATION_{k}_TOKEN": v for k, v in TOKENS.items()}
PROFILE = (
    "id: agent-a-v1\nagent_key: agent-a\ntoolsets: {real: agent-a, shadow: agent-a}\n"
    "local_only: true\ndefault_task_description: A job.\n"
)
SMOKE_ANSWER = "hnx-orchestration-ok"


def free_port() -> int:
    with contextlib.closing(socket.socket()) as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fake_binary(tmp: Path, name: str = "controller-src", keys: bool = True) -> Path:
    """A controller stand-in: ``check`` succeeds when the configuration it is given exists (and
    no ``check-fails`` file is beside it). With ``keys`` it answers ``token-keys``; without, it is
    a binary from before that command."""
    p = Path(
        fake(
            tmp / name,
            "import os, sys\n"
            f"if sys.argv[1:] == ['token-keys']:\n"
            f"    if not {keys}:\n"
            "        sys.exit('controller: unknown command')\n"
            "    print('names_actors'); print('resubmit_actors'); sys.exit(0)\n"
            f"if os.path.exists({str(tmp / 'check-fails')!r}):\n"
            "    sys.exit(1)\n"
            "if sys.argv[1:2] == ['check'] and os.path.isfile(sys.argv[3]):\n"
            f"    open({str(tmp / 'check.log')!r}, 'a').write(sys.argv[3] + '\\n')\n"
            "    sys.exit(0)\nsys.exit(1)\n",
        )
    )
    return p


def vars_for(tmp: Path, binary: Path, **kw) -> dict:
    prof = tmp / "profiles-src"
    prof.mkdir(exist_ok=True)
    if not any(prof.iterdir()):
        (prof / "agent-a.yaml").write_text(PROFILE)
    v = {
        "orchestration_logical_id": "orchestrator",
        "ansible_host": GUEST,
        "orchestration_binary": str(binary),
        "orchestration_binary_sha256": sha(binary),
        "orchestration_profiles_src": str(prof),
        "orchestration_install_dir": str(tmp / "opt" / "hnx-orchestration"),
        "orchestration_config_dir": str(tmp / "etc" / "orchestration"),
        "orchestration_data_root": str(tmp / "var" / "orchestration"),
        "orchestration_fleet_stop_dir": str(tmp / "etc" / "fleet-stop"),
        "orchestration_systemd_dir": str(tmp / "units"),
        "orchestration_manage_accounts": False,
        "orchestration_owner": USER,
        "orchestration_owner_group": GROUP,
        "orchestration_user": USER,
        "orchestration_group": GROUP,
        "orchestration_start": False,
    }
    v.update(kw)
    (tmp / "units").mkdir(exist_ok=True)
    return v


def tree_text(tmp: Path) -> str:
    out = []
    for p in tmp.rglob("*"):
        if (
            p.is_file()
            and not p.is_symlink()
            and ".ansible" not in p.parts
            and p.stat().st_size < 1 << 20
        ):
            with contextlib.suppress(OSError):
                out.append(p.read_bytes().decode("utf-8", "replace"))
    return "\n".join(out)


@pytest.fixture
def binary(tmp_path) -> Path:
    return fake_binary(tmp_path)


def main(tmp_path, binary, extra_env=None, **kw):
    v = vars_for(tmp_path, binary, **kw)
    return run_role(tmp_path, ROLE, "main", v, env={**SECRETS, **(extra_env or {})}), v


# ----------------------------------------------------------------------------- main


def test_main_renders_the_set_and_a_second_run_changes_nothing(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    etc, var = tmp_path / "etc" / "orchestration", tmp_path / "var" / "orchestration"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    assert cfg["db_path"] == str(var / "controller.db")
    assert cfg["http_addr"] == "127.0.0" + ".1:8088"  # loopback: the edge serves the TLS
    assert cfg["api_auth"] == {"enabled": True, "tokens_file": str(etc / "api-tokens.yaml")}
    assert "acceptance_dir" not in cfg  # empty by default: the key is not rendered
    assert "tree_root" not in cfg and "findings_check" not in cfg  # likewise
    assert cfg["runner"]["kind"] == "exec" and cfg["runner"]["env_allowlist"] == []
    assert cfg["runner"]["exec"]["argv"][0] == "/bin/sh"
    assert cfg["backends"]["local"]["name"] == "exec"
    assert cfg["backends"]["local"]["max_concurrent"] == 2 and cfg["concurrency"] == 2
    assert cfg["backends"]["local"]["home"] == str(etc / "homes" / "exec")
    assert "lock_path" not in cfg and cfg["lessons_disabled"] is True
    assert cfg["events"] == {"source": "svc:orchestrator", "gateway_tag_prefix": "hnx/"}
    # only digests of the tokens reach the host, in a file the service group reads
    doc = yaml.safe_load((etc / "api-tokens.yaml").read_text())
    by = {t["caller"]: t for t in doc["tokens"]}
    assert by["broker"]["sha256"] == hashlib.sha256(TOKENS["JOBS"].encode()).hexdigest()
    assert by["operator"]["scopes"] == ["admin"] and by["metrics"]["scopes"] == ["metrics"]
    assert oct((etc / "api-tokens.yaml").stat().st_mode & 0o777) == "0o640"
    for t in TOKENS.values():
        assert t not in tree_text(tmp_path) and t not in r.stdout
    # profiles: the site's, and the health check's one agent (the runner is the smoke session)
    assert sorted(p.name for p in (etc / "profiles").iterdir()) == [
        "agent-a.yaml",
        "hnx-health.yaml",
    ]
    assert oct((var).stat().st_mode & 0o777) == "0o750"
    assert oct((var / "export").stat().st_mode & 0o777) == "0o700"
    # the binary: one release by its pin, the link the unit runs, and the controller's own check ran
    rel = (
        tmp_path / "opt" / "hnx-orchestration" / "releases" / v["orchestration_binary_sha256"][:16]
    )
    assert sha(rel / "controller") == v["orchestration_binary_sha256"]
    assert (tmp_path / "opt" / "hnx-orchestration" / "bin" / "controller").resolve() == (
        rel / "controller"
    )
    # the check judged the copy beside the configuration, and the configuration is the same rendering
    assert (tmp_path / "check.log").read_text().splitlines() == [str(etc / "controller.check.yaml")]
    checked = cfg | {
        "api_auth": cfg["api_auth"] | {"tokens_file": str(etc / "api-tokens.check.yaml")}
    }
    assert yaml.safe_load((etc / "controller.check.yaml").read_text()) == checked
    assert (etc / "api-tokens.check.yaml").read_bytes() == (etc / "api-tokens.yaml").read_bytes()
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert (
        f"ExecStart={tmp_path}/opt/hnx-orchestration/bin/controller serve --config {etc}/controller.yaml"
        in unit
    )
    assert "ExecStartPre=" in unit and "check --config" in unit
    for hardening in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectProc=invisible",
                      "SystemCallFilter=@system-service", "CapabilityBoundingSet=", "KillMode=mixed",
                      "RestartPreventExitStatus=3", "ExecReload=/bin/kill -HUP $MAINPID",
                      "TasksMax=512", "MemoryMax=2G", "UMask=0077"):  # fmt: skip
        assert hardening in unit
    assert "EnvironmentFile" not in unit and "Slice=" not in unit
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


@pytest.mark.parametrize("on", [False, True])
def test_the_brokers_token_names_actors_unless_turned_off(tmp_path, binary, on):
    extra = {} if on else {"orchestration_broker_names_actors": False}
    r, _ = main(tmp_path, binary, **extra)
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "etc" / "orchestration" / "api-tokens.yaml").read_text())
    by = {t["caller"]: (t.get("names_actors"), t.get("resubmit_actors")) for t in doc["tokens"]}
    # off (a binary from before the keys): neither key is in the file at all
    assert by.pop("broker") == ((True, ["profile:workflow-agents"]) if on else (None, None))
    assert set(by.values()) == {(None, None)}
    pack = yaml.safe_load((ROOT / "workflows" / "packs" / "agent-job-retry.yml").read_text())
    assert pack["actor"] == "profile:workflow-agents"  # the default names the shipped pack's


def test_a_binary_from_before_the_keys_gets_a_tokens_file_without_them(tmp_path):
    r, _ = main(tmp_path, fake_binary(tmp_path, keys=False))
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    for name in ("api-tokens.yaml", "api-tokens.check.yaml"):
        doc = yaml.safe_load((etc / name).read_text())
        assert not any({"names_actors", "resubmit_actors"} & set(t) for t in doc["tokens"]), name
    assert "does not read names_actors" in r.stdout


def test_a_refused_tokens_file_never_replaces_the_live_one(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    live = (etc / "api-tokens.yaml").read_bytes()
    (tmp_path / "check-fails").write_text("")
    off = v | {"orchestration_broker_names_actors": False}
    r = run_role(tmp_path, ROLE, "main", off, env=SECRETS)
    assert r.returncode != 0
    assert (etc / "api-tokens.yaml").read_bytes() == live
    assert (etc / "api-tokens.check.yaml").read_bytes() != live


def test_a_second_run_leaves_a_stopped_fleet_stopped(tmp_path):
    """The switches by default, nothing stopped by default; a redeploy removes neither the stop file
    nor the database that holds the stop flag (ADR-0047 decision 11)."""
    # a stand-in whose check passes and whose db-status says the database is current
    binary = Path(fake(tmp_path / "controller-src", "import sys\nsys.exit(0)\n"))
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    etc, var = tmp_path / "etc", tmp_path / "var" / "orchestration"
    stops = etc / "fleet-stop"
    assert oct(stops.stat().st_mode & 0o777) == "0o755" and list(stops.iterdir()) == []
    cfg = yaml.safe_load((etc / "orchestration" / "controller.yaml").read_text())
    assert cfg["fleet_stop_file"] == str(stops / "stop")
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert f"ReadOnlyPaths=-{stops}\n" in unit and str(stops) not in re.sub(
        r"(?m)^(#|ReadOnlyPaths=).*$", "", unit
    )
    (stops / "stop").write_text("")
    with contextlib.closing(sqlite3.connect(var / "controller.db")) as db, db:
        db.execute("CREATE TABLE fleet_stop (id INTEGER PRIMARY KEY, since TEXT)")
        db.execute("INSERT INTO fleet_stop VALUES (1, 'then')")
    (var / "controller.db").chmod(0o600)
    before = sha(var / "controller.db")
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout + again.stderr
    assert (stops / "stop").is_file() and sha(var / "controller.db") == before


@pytest.mark.parametrize("to", ["", "elsewhere"])
def test_a_run_that_would_leave_a_stop_file_behind_is_refused(tmp_path, to):
    binary = Path(fake(tmp_path / "controller-src", "import sys\nsys.exit(0)\n"))
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = tmp_path / "etc" / "orchestration" / "controller.yaml"
    before = cfg.read_text()
    (tmp_path / "etc" / "fleet-stop" / "stop").write_text("")
    changed = {**v, "orchestration_fleet_stop_dir": to and str(tmp_path / "etc" / to)}
    again = run_role(tmp_path, ROLE, "main", changed, env=SECRETS)
    assert again.returncode != 0 and "starts the fleet again" in " ".join(again.stdout.split())
    assert cfg.read_text() == before
    (tmp_path / "etc" / "fleet-stop" / "stop").unlink()
    again = run_role(tmp_path, ROLE, "main", changed, env=SECRETS)
    assert again.returncode == 0, again.stdout + again.stderr


def test_a_missing_stop_directory_is_not_made_again(tmp_path):
    binary = Path(fake(tmp_path / "controller-src", "import sys\nsys.exit(0)\n"))
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    stops = tmp_path / "etc" / "fleet-stop"
    stops.rmdir()
    (tmp_path / "real").mkdir()
    stops.symlink_to(tmp_path / "real")  # a link to a directory is there
    linked = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert linked.returncode == 0, linked.stdout + linked.stderr
    stops.unlink()
    for changed in (v, {**v, "orchestration_fleet_stop_dir": ""}):
        again = run_role(tmp_path, ROLE, "main", changed, env=SECRETS)
        assert again.returncode != 0 and "holds the fleet stopped" in " ".join(again.stdout.split())
        assert not stops.exists()


def test_a_stop_directory_the_service_user_cannot_reach_is_refused(tmp_path, binary):
    v = vars_for(tmp_path, binary)
    # `test -x` as the service user says no, as under a parent another role closed
    (tmp_path / "shims").mkdir()
    shims = Path(fake(tmp_path / "shims" / "test", "import sys\nsys.exit(1)\n")).parent
    env = {**SECRETS, "PATH": f"{shims}:{os.environ['PATH']}"}
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    out = " ".join(r.stdout.split())
    assert r.returncode != 0 and "cannot reach" in out, r.stdout + r.stderr
    assert not (tmp_path / "etc" / "orchestration" / "controller.yaml").exists()


def test_only_an_install_makes_the_stop_directory():
    tasks = Path(ROLE) / "tasks"
    makes = [p.name for p in tasks.glob("*.yml") if "fleet_stop_dir.yml" in p.read_text()]
    assert makes == ["main.yml"]
    named = [
        p.name
        for p in tasks.glob("*.yml")
        if 'path: "{{ orchestration_fleet_stop_dir }}"' in p.read_text()
    ]
    assert named == ["fleet_stop_dir.yml"]


def test_the_role_takes_its_own_default_stop_directory(tmp_path, binary):
    v = vars_for(tmp_path, binary)
    del v["orchestration_fleet_stop_dir"]
    r = run_role(tmp_path, ROLE, "validate", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(
        tmp_path, ROLE, "validate", {**v, "orchestration_fleet_stop_dir": "/etc"}, env=SECRETS
    )
    assert r.returncode != 0, r.stdout


@pytest.mark.parametrize("inside", ["config_dir", "data_root", "install_dir"])
def test_a_stop_directory_a_deploy_rewrites_is_refused(tmp_path, binary, inside):
    v = vars_for(tmp_path, binary)
    v["orchestration_fleet_stop_dir"] = v[f"orchestration_{inside}"] + "/stop.d"
    r = run_role(tmp_path, ROLE, "validate", v, env=SECRETS)
    assert r.returncode != 0, r.stdout


def test_the_unit_joins_the_module_slice_when_the_play_sets_one(tmp_path, binary):
    r, _ = main(tmp_path, binary, hnx_module_slice="hnx-orchestration-server.slice")
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert "Slice=hnx-orchestration-server.slice" in unit


def test_sizing_variables_reach_the_configuration_and_the_unit(tmp_path, binary):
    r, _ = main(
        tmp_path, binary,
        orchestration_concurrency=5, orchestration_api_max_unfinished_per_caller=40,
        orchestration_runner_timeout_seconds=900, orchestration_runner_job_timeout_seconds=2400,
        orchestration_runner_stall_timeout_seconds=300, orchestration_orphan_grace_seconds=120,
        orchestration_tasks_max=64, orchestration_memory_max="6G",
        orchestration_interlock_wait_timeout_seconds=90,
        orchestration_backends=[
            {"name": "engine-a", "max_concurrent": 3, "max_context": 32768, "needs_interlock": True},
            {"name": "engine-b", "max_concurrent": 1, "weight": 2, "tags": ["long"]},
        ],
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["concurrency"] == 5 and cfg["api_max_unfinished_per_caller"] == 40
    assert cfg["runner"]["timeout_seconds"] == 900 and cfg["runner"]["job_timeout_seconds"] == 2400
    assert cfg["runner"]["stall_timeout_seconds"] == 300 and cfg["orphan_grace_seconds"] == 120
    assert cfg["backends"]["local"] | {"home": ""} == {
        "name": "engine-a", "home": "", "max_concurrent": 3, "max_context": 32768,
        "needs_interlock": True,
    }  # fmt: skip
    (extra,) = cfg["backends"]["additional"]
    assert extra["name"] == "engine-b" and extra["weight"] == 2 and extra["tags"] == ["long"]
    assert extra["needs_interlock"] is False
    assert cfg["lock_path"] == "/run/hnx-orchestrator/interlock.lock"
    assert cfg["interlock_wait_timeout_seconds"] == 90
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert "TasksMax=64" in unit and "MemoryMax=6G" in unit
    assert sorted(p.name for p in (tmp_path / "etc" / "orchestration" / "homes").iterdir()) == [
        "engine-a", "engine-b"]  # fmt: skip


@pytest.mark.parametrize("name", sorted(TOKENS))
def test_an_unset_credential_is_refused_naming_it_and_nothing_is_written(tmp_path, binary, name):
    env = {k: v for k, v in SECRETS.items() if k != f"HNX_SECRET_ORCHESTRATION_{name}_TOKEN"}
    v = vars_for(tmp_path, binary)
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode != 0
    assert f"orchestration/{name.lower()}-token" in r.stdout + r.stderr
    assert not (tmp_path / "etc").exists() and not (tmp_path / "opt").exists()
    assert not (tmp_path / "units" / "hnx-orchestrator.service").exists()


@pytest.mark.parametrize("beside", [[], ["read"]], ids=["alone", "beside-another"])
def test_a_caller_that_starts_memory_passes_has_that_one_scope(tmp_path, binary, beside):
    token = "-".join(["passes", "token", "x" * 32])
    row = {"name": "passes", "secret": "secret:orchestration/passes-token"}
    r, _ = main(
        tmp_path, binary, extra_env={"HNX_SECRET_ORCHESTRATION_PASSES_TOKEN": token},
        orchestration_extra_callers=[{**row, "scopes": ["consolidate", *beside]}],
    )  # fmt: skip
    if beside:
        assert r.returncode != 0 and "consolidate (alone in its entry)" in r.stdout + r.stderr
        return
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "etc" / "orchestration" / "api-tokens.yaml").read_text())
    (got,) = [t for t in doc["tokens"] if t["caller"] == "passes"]
    assert got["scopes"] == ["consolidate"], got
    assert got["sha256"] == hashlib.sha256(token.encode()).hexdigest()


def test_a_short_token_and_a_token_two_callers_share_are_refused(tmp_path, binary):
    short = dict(SECRETS, HNX_SECRET_ORCHESTRATION_JOBS_TOKEN="too-short")
    r = run_role(tmp_path, ROLE, "main", vars_for(tmp_path, binary), env=short)
    assert r.returncode != 0 and "32 to 256 characters" in r.stdout + r.stderr
    shared = dict(SECRETS, HNX_SECRET_ORCHESTRATION_STATUS_TOKEN=TOKENS["JOBS"])
    r = run_role(tmp_path, ROLE, "main", vars_for(tmp_path, binary), env=shared)
    assert r.returncode != 0 and "shared tokens: True" in r.stdout + r.stderr
    assert TOKENS["JOBS"] not in r.stdout + r.stderr
    assert not (tmp_path / "etc").exists()


def test_a_wrong_binary_is_refused_and_the_release_in_use_is_untouched(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    install = tmp_path / "opt" / "hnx-orchestration"
    old = install / "releases" / v["orchestration_binary_sha256"][:16]
    before = (old / "controller").read_bytes()
    # a new pin whose file is some other binary: refused, and nothing in use moves
    other = Path(fake(tmp_path / "other", "import sys\nsys.exit(0)\n"))
    pin = "ab" * 32
    bad = dict(v, orchestration_binary=str(other), orchestration_binary_sha256=pin)
    r = run_role(tmp_path, ROLE, "main", bad, env=SECRETS)
    assert r.returncode != 0 and "the pin is " + pin in r.stdout + r.stderr
    assert (old / "controller").read_bytes() == before
    assert (install / "current").resolve() == old
    assert not list(install.rglob(".controller.incoming"))
    assert (install / "bin" / "controller").resolve() == old / "controller"
    # the right file for a new pin installs beside the old one and switches to it; the old release
    # is kept (a rollback is the old pin again)
    new = Path(fake(tmp_path / "next", "import sys\nsys.exit(0)\n"))
    good = dict(v, orchestration_binary=str(new), orchestration_binary_sha256=sha(new))
    r = run_role(tmp_path, ROLE, "main", good, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (install / "current").resolve().name == sha(new)[:16]
    assert (old / "controller").read_bytes() == before
    # a release that already holds its pinned binary is never recopied: a wrong source file for the
    # old pin changes nothing
    r = run_role(tmp_path, ROLE, "main", dict(v, orchestration_binary=str(other)), env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (old / "controller").read_bytes() == before
    assert (install / "current").resolve() == old


def test_an_empty_profiles_directory_and_a_profile_that_shadows_the_health_check_are_refused(
    tmp_path, binary
):
    v = vars_for(tmp_path, binary)
    empty = tmp_path / "empty"
    empty.mkdir()
    r = run_role(
        tmp_path, ROLE, "main", dict(v, orchestration_profiles_src=str(empty)), env=SECRETS
    )
    assert r.returncode != 0 and "holds no *.yaml profile" in r.stdout + r.stderr
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    (shadow / "hnx-health.yaml").write_text(PROFILE)
    r = run_role(
        tmp_path, ROLE, "main", dict(v, orchestration_profiles_src=str(shadow)), env=SECRETS
    )
    assert r.returncode != 0 and "is the health check's" in r.stdout + r.stderr


def test_a_profile_the_site_dropped_is_removed_and_the_health_profile_follows_the_runner(
    tmp_path, binary
):
    src = tmp_path / "profiles-src"
    src.mkdir()
    (src / "agent-a.yaml").write_text(PROFILE)
    (src / "agent-b.yaml").write_text(PROFILE.replace("agent-a", "agent-b"))
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    prof = tmp_path / "etc" / "orchestration" / "profiles"
    assert sorted(p.name for p in prof.iterdir()) == [
        "agent-a.yaml",
        "agent-b.yaml",
        "hnx-health.yaml",
    ]
    (src / "agent-b.yaml").unlink()
    (prof / "notes.txt").write_text("not a profile")  # only *.yaml files are the role's
    again = dict(v, orchestration_runner_argv=["/usr/local/bin/real-agent", "--home", "{home}"])
    r = run_role(tmp_path, ROLE, "main", again, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in prof.iterdir()) == ["agent-a.yaml", "notes.txt"]
    # a real agent's command is never started by a health check
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["runner"]["exec"]["argv"] == ["/usr/local/bin/real-agent", "--home", "{home}"]


def test_registers_and_the_key_ring_render_when_asked_for(tmp_path, binary):
    r, _ = main(
        tmp_path,
        binary,
        orchestration_lessons_disabled=False,
        orchestration_lessons_path="/srv/registers/lessons",
        orchestration_runbooks_path="/srv/registers/runbooks",
        orchestration_lessons_unfixed_statuses=["open", "partial"],
        orchestration_runbooks_full=1,
        orchestration_profile_systems_file="/srv/registers/profile-systems.yml",
        orchestration_keyring_dir="/srv/orchestration/keyring",
        orchestration_acceptance_dir="/srv/orchestration/acceptance",
        orchestration_tree_root="/srv/tree",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert "lessons_disabled" not in cfg
    assert (
        cfg["lessons_path"] == "/srv/registers/lessons"
        and cfg["runbooks_path"] == "/srv/registers/runbooks"
    )
    assert cfg["lessons_unfixed_statuses"] == ["open", "partial"] and cfg["runbooks_full"] == 1
    assert cfg["profile_systems_file"] == "/srv/registers/profile-systems.yml"
    assert cfg["keyring_dir"] == "/srv/orchestration/keyring"
    assert cfg["acceptance_dir"] == "/srv/orchestration/acceptance"
    # a tree root alone records: nothing fails until the site says enforce
    assert cfg["tree_root"] == "/srv/tree" and cfg["findings_check"] == "record"
    assert not [k for k in cfg if k.startswith("reference_facts")]


@pytest.mark.parametrize("agents", [[], ["collector", "watcher"]])
def test_reference_facts_render_when_asked_for(tmp_path, binary, agents):
    r, _ = main(
        tmp_path,
        binary,
        orchestration_lessons_disabled=False,
        orchestration_lessons_path="/srv/registers/lessons",
        orchestration_profile_systems_file="/srv/registers/profile-systems.yml",
        orchestration_reference_facts_file="/srv/registers/facts.yml",
        orchestration_reference_facts_agents=agents,
        orchestration_reference_facts_max=8,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["reference_facts_file"] == "/srv/registers/facts.yml"
    assert cfg["reference_facts_max"] == 8 and cfg["reference_facts_max_chars"] == 2500
    assert cfg.get("reference_facts_agents", []) == agents


def test_the_key_ring_alone_leaves_the_registers_off(tmp_path, binary):
    r, _ = main(tmp_path, binary, orchestration_keyring_dir="/srv/orchestration/keyring")
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["lessons_disabled"] is True and cfg["keyring_dir"] == "/srv/orchestration/keyring"
    assert not {"lessons_path", "runbooks_path", "runbooks_full", "profile_systems_file"} & set(cfg)


FACTS = {
    "orchestration_lessons_disabled": False,
    "orchestration_lessons_path": "/srv/registers/lessons",
    "orchestration_profile_systems_file": "/srv/registers/ps.yml",
    "orchestration_reference_facts_file": "/srv/registers/facts.yml",
}
BAD = [
    ("bind_name", {"orchestration_bind": "orchestrator.example.internal"}),
    ("bind_all", {"orchestration_bind": "0.0.0.0"}),
    ("bind_lan", {"orchestration_bind": GUEST}),  # plain HTTP on a LAN address (F51)
    ("port", {"orchestration_port": 70000}),
    ("concurrency", {"orchestration_concurrency": 0}),
    ("root_user", {"orchestration_user": "root"}),
    ("shallow_path", {"orchestration_config_dir": "/etc"}),
    ("same_dirs", {"orchestration_config_dir": "{install}"}),
    ("relative_argv", {"orchestration_runner_argv": ["agent", "--run"]}),
    ("memory", {"orchestration_memory_max": "plenty"}),
    ("scope_missing_key", {"orchestration_scope": {"denied_roots": ["owner"]}}),
    ("lessons_on", {"orchestration_lessons_disabled": False}),
    ("lessons_path_while_disabled", {"orchestration_lessons_path": "/srv/registers/lessons"}),
    ("lessons_path_in_home", {"orchestration_lessons_disabled": False, "orchestration_lessons_path": "/" + "home/x/registers/lessons"}),
    ("lessons_path_relative", {"orchestration_lessons_disabled": False, "orchestration_lessons_path": "registers/lessons"}),
    ("runbooks_without_lessons_path", {"orchestration_lessons_disabled": False, "orchestration_runbooks_path": "/srv/registers/runbooks"}),
    ("statuses_while_disabled", {"orchestration_lessons_unfixed_statuses": ["open"]}),
    ("status_bad", {"orchestration_lessons_disabled": False, "orchestration_lessons_path": "/srv/registers/lessons", "orchestration_lessons_unfixed_statuses": ["Open"]}),
    ("status_repeated", {"orchestration_lessons_disabled": False, "orchestration_lessons_path": "/srv/registers/lessons", "orchestration_lessons_unfixed_statuses": ["open", "open"]}),
    ("runbooks_full_range", {"orchestration_runbooks_full": 9}),
    ("systems_file_while_disabled", {"orchestration_profile_systems_file": "/srv/registers/ps.yml"}),
    ("facts_without_systems_file", {"orchestration_reference_facts_file": "/srv/registers/facts.yml"}),
    ("facts_file_in_tmp", {**FACTS, "orchestration_reference_facts_file": "/tmp/facts.yml"}),
    ("facts_file_relative", {**FACTS, "orchestration_reference_facts_file": "facts.yml"}),
    ("facts_agents_without_file", {"orchestration_reference_facts_agents": ["collector"]}),
    ("facts_agent_twice", {**FACTS, "orchestration_reference_facts_agents": ["a", "a"]}),
    ("facts_agent_bad_key", {**FACTS, "orchestration_reference_facts_agents": ["A b"]}),
    ("facts_max_zero", {**FACTS, "orchestration_reference_facts_max": 0}),
    ("facts_max_chars_range", {**FACTS, "orchestration_reference_facts_max_chars": 10001}),
    ("keyring_dir_relative", {"orchestration_keyring_dir": "keyring"}),
    ("keyring_dir_in_tmp", {"orchestration_keyring_dir": "/tmp/keyring"}),
    ("acceptance_dir_relative", {"orchestration_acceptance_dir": "acceptance"}),
    ("acceptance_dir_in_tmp", {"orchestration_acceptance_dir": "/tmp/acceptance"}),
    ("tree_root_relative", {"orchestration_tree_root": "tree"}),
    ("tree_root_in_home", {"orchestration_tree_root": "/home/tree"}),
    ("findings_check_word", {"orchestration_findings_check": "off"}),
    ("health_job", {"orchestration_health_job": "maybe"}),
    ("no_backend", {"orchestration_backends": []}),
    ("dup_backend", {"orchestration_backends": [{"name": "a"}, {"name": "a"}]}),
    ("unknown_backend_key", {"orchestration_backends": [{"name": "a", "base_url": "https://x"}]}),
    ("string_interlock", {"orchestration_backends": [{"name": "a", "needs_interlock": "yes"}]}),
    ("role_without_gateway", {"orchestration_backends": [{"name": "a", "role": "main-reasoner"}]}),
    ("gateway_without_role", {"orchestration_gateway_id": "llm-gateway"}),
    ("private_address_in_a_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://" + ".".join(["10", "1", "2", "3"]) + ":8000/health"}]}),
    ("cgnat_tailnet_address", {"orchestration_backends": [{"name": "a", "health_url": "http://" + ".".join(["100", "100", "100", "100"]) + ":80/h"}]}),
    ("cgnat_low_edge", {"orchestration_backends": [{"name": "a", "endpoint": "http://" + ".".join(["100", "64", "0", "1"]) + ":80"}]}),
    ("localhost_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://local" + "host:8000/health"}]}),
    ("bare_mnt_drive", {"orchestration_runner_argv": ["/mnt" + "/c"]}),
    ("decimal_ipv4_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://" + "32" + "32235777/h"}]}),
    ("hex_ipv4_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://0x" + "7f000001/h"}]}),
    ("ipv6_literal_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://[" + "fd00" + "::1]:8000/h"}]}),
    ("ipv6_link_local_probe", {"orchestration_backends": [{"name": "a", "health_url": "http://[" + "fe80" + "::1%eth0]/h"}]}),
    ("decimal_forwarder_host", {"orchestration_events_forwarder_url": "https://" + "32" + "32235777/in"}),
    ("localhost_forwarder_host", {"orchestration_events_forwarder_url": "https://local" + "host/in"}),
    ("workstation_path", {"orchestration_runner_argv": ["/mnt" + "/c/Users/x/agent.exe"]}),
    ("wsl_in_argv", {"orchestration_runner_argv": ["/usr/bin/wsl", "agent"]}),
    ("plain_http_forwarder", {"orchestration_events_forwarder_url": "http://events.example.internal/in"}),
    ("events_source_not_a_service", {"orchestration_events_source": "orchestrator"}),
    ("events_source_with_a_newline", {"orchestration_events_source": "svc:orchestrator\nx: y"}),
    ("address_forwarder", {"orchestration_events_forwarder_url": "https://" + ".".join(["198", "51", "100", "9"]) + "/in"}),
    ("caller_scope", {"orchestration_extra_callers": [{"name": "x", "secret": "secret:orchestration/x", "scopes": ["root"]}]}),
    ("caller_reuses_ref", {"orchestration_extra_callers": [{"name": "x", "secret": "secret:orchestration/jobs-token", "scopes": ["jobs"]}]}),
]  # fmt: skip


@pytest.mark.parametrize("case,over", BAD, ids=[c for c, _ in BAD])
def test_malformed_inputs_are_refused_before_a_file_is_written(tmp_path, binary, case, over):
    v = vars_for(tmp_path, binary)
    over = {k: (v["orchestration_install_dir"] if x == "{install}" else x) for k, x in over.items()}
    r = run_role(tmp_path, ROLE, "main", {**v, **over}, env=SECRETS)
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "etc").exists() and not (tmp_path / "opt").exists()


# ----------------------------------------------------------------------------- gateway, events


def registry(tmp: Path, **rows) -> Path:
    doc = {
        "services": {
            k: dict(zip(("host", "port", "scheme"), v, strict=True)) for k, v in rows.items()
        }
    }
    p = tmp / "registry.yml"
    p.write_text(yaml.safe_dump(doc))
    return p


def test_a_gateway_is_found_in_the_registry_and_the_homes_name_its_url_and_a_role(tmp_path, binary):
    reg = registry(tmp_path, **{"llm-gateway": ("gateway-01.example.internal", 4000, "https")})
    key = "-".join(["gw", "key", "x" * 10])
    r, _ = main(
        tmp_path, binary, extra_env={"HNX_SECRET_ORCHESTRATION_GATEWAY_KEY": key},
        hnx_registry_file=str(reg), orchestration_gateway_id="llm-gateway",
        orchestration_backends=[
            {"name": "engine-a", "role": "main-reasoner-a", "context_length": 65536},
            {"name": "engine-b", "role": "main-reasoner-b"},
        ],
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    home = tmp_path / "etc" / "orchestration" / "homes" / "engine-a" / "config.yaml"
    cfg = yaml.safe_load(home.read_text())
    assert cfg["model"] == {
        "base_url": "https://gateway-01.example.internal" + ":4000/v1", "default": "main-reasoner-a",
        "context_length": 65536, "api_key": key,
    }  # fmt: skip
    assert oct(home.stat().st_mode & 0o777) == "0o640"
    assert key not in r.stdout
    # no gateway any more: the home is an empty directory again
    v = vars_for(tmp_path, binary)
    r = run_role(tmp_path, ROLE, "main", dict(v, hnx_registry_file=str(reg)), env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not home.parent.exists()  # engine-a is no backend any more: its home is pruned
    assert (home.parent.parent / "exec").is_dir()


def test_a_gateway_over_plain_http_or_an_address_is_refused_unless_opted_in(tmp_path, binary):
    env = {"HNX_SECRET_ORCHESTRATION_GATEWAY_KEY": "-".join(["gw", "key", "x" * 10])}
    base = {"orchestration_gateway_id": "llm-gateway",
            "orchestration_backends": [{"name": "engine-a", "role": "main-reasoner-a"}]}  # fmt: skip
    plain = registry(tmp_path, **{"llm-gateway": ("gateway-01.example.internal", 4000, "http")})
    r, _ = main(tmp_path, binary, extra_env=env, hnx_registry_file=str(plain), **base)
    assert (
        r.returncode != 0 and "https unless orchestration_allow_plain_http" in r.stdout + r.stderr
    )
    ok, _ = main(tmp_path, binary, extra_env=env, hnx_registry_file=str(plain),
                 orchestration_allow_plain_http=True, **base)  # fmt: skip
    assert ok.returncode == 0, ok.stdout + ok.stderr
    other = tmp_path / "ip"
    other.mkdir()
    addr = registry(other, **{"llm-gateway": (".".join(["198", "51", "100", "7"]), 4000, "https")})
    r, _ = main(other, binary, extra_env=env, hnx_registry_file=str(addr), **base)
    assert r.returncode != 0 and "never an address" in r.stdout + r.stderr


def test_the_unit_and_the_configuration_carry_no_secret_value_and_no_environment(tmp_path, binary):
    token = "E" * 12 + "e" * 28
    r, _ = main(
        tmp_path, binary, extra_env={"HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": token},
        orchestration_events_forwarder_url="https://events.example.internal/forward",
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert not [ln for ln in unit.splitlines() if ln.startswith(("Environment", "PassEnvironment"))]
    assert token not in unit
    assert token not in (tmp_path / "etc" / "orchestration" / "controller.yaml").read_text()


def test_the_events_source_is_the_one_consumers_pin_when_the_site_sets_it(tmp_path, binary):
    """A controller registered under another id (the lab's agent-jobs) writes the source StackStorm's
    A02 and the status hub pin (svc:orchestrator) once orchestration_events_source names it."""
    r, _ = main(
        tmp_path, binary, extra_env={"HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": "E" * 40},
        orchestration_events_forwarder_url="https://events.example.internal/v1/events",
        orchestration_events_source="svc:orchestrator", orchestration_logical_id="agent-jobs",
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["events"]["source"] == "svc:orchestrator"


def test_the_events_forwarder_token_is_in_a_root_only_file_and_never_in_the_configuration(
    tmp_path, binary
):
    token = "E" * 12 + "e" * 28
    r, _ = main(
        tmp_path, binary, extra_env={"HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": token},
        orchestration_events_forwarder_url="https://events.example.internal/forward",
        orchestration_events_queue_size=500,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    assert cfg["events"] == {
        "forwarder_url": "https://events.example.internal/forward", "source": "svc:orchestrator",
        "token_file": "/run/credentials/hnx-orchestrator.service/events-token", "gateway_tag_prefix": "hnx/", "queue_size": 500,
    }  # fmt: skip
    env_file = etc / "events.token"
    assert oct(env_file.stat().st_mode & 0o777) == "0o600"
    assert env_file.read_text().strip() == token
    assert token not in (etc / "controller.yaml").read_text() and token not in r.stdout
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    # the token is a systemd credential, never an environment variable of the controller
    assert f"LoadCredential=events-token:{env_file}" in unit and token not in unit
    assert "EnvironmentFile" not in unit and "Environment=" not in unit
    assert not (etc / "events.env").exists()
    # an unset events token is refused when a forwarder is set, and is not needed when it is not
    r = run_role(tmp_path, ROLE, "main", vars_for(
        tmp_path, binary, orchestration_events_forwarder_url="https://events.example.internal/forward"
    ), env=SECRETS)  # fmt: skip
    assert r.returncode != 0 and "orchestration/events-token" in r.stdout + r.stderr


def test_a_first_events_deploy_passes_the_real_check_before_the_unit_holds_the_credential(
    tmp_path, controller_binary
):
    """The events credential exists only inside the running unit (LoadCredential=), so the check the
    role runs before the unit is written cannot find it: it judges a copy that does not name it, and
    the configuration the unit runs names the credential path (the first events deploy failed here,
    after controller.yaml had already been written)."""
    token = "E" * 12 + "e" * 28
    cred = Path("/run/credentials/hnx-orchestrator.service/events-token")
    # the state of every first deploy, and of a host before the unit starts
    assert not cred.exists()
    r, _ = main(
        tmp_path, controller_binary, extra_env={"HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": token},
        ansible_host=LOOP, orchestration_bind=LOOP,
        orchestration_events_forwarder_url="https://events.example.internal/forward",
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr  # the real `controller check` accepted the set
    etc = tmp_path / "etc" / "orchestration"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    checked = yaml.safe_load((etc / "controller.check.yaml").read_text())
    assert cfg["events"]["token_file"] == str(cred)
    assert "token_file" not in checked["events"]
    checked["events"]["token_file"] = str(cred)
    # the real check read the copy of the tokens file; the rest differs in the credential alone
    assert checked["api_auth"].pop("tokens_file") == str(etc / "api-tokens.check.yaml")
    assert cfg["api_auth"].pop("tokens_file") == str(etc / "api-tokens.yaml")
    assert checked == cfg
    assert token not in (etc / "controller.check.yaml").read_text()
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    check = f"ExecStartPre={tmp_path}/opt/hnx-orchestration/bin/controller check --config"
    assert f"{check} {etc}/controller.yaml\n" in unit


CONTRACT = (
    "agent_key: {key}\nmode: shadow\nchecks:\n"
    '  - {{id: verdict-line, kind: answer_last_line, one_of: ["VERDICT: NO PAGE"]}}\n'
)


@pytest.mark.parametrize(
    "name,text,problem",
    [
        ("agent-a.yml", CONTRACT.format(key="agent-a") + "surprise: true\n", "surprise"),
        ("agent-z.yml", CONTRACT.format(key="agent-z"), "names no registered profile"),
    ],
    ids=["invalid", "no_such_profile"],
)
def test_the_real_check_refuses_a_bad_contract_before_the_configuration_changes(
    tmp_path, controller_binary, name, text, problem
):
    contracts = tmp_path / "acceptance"
    contracts.mkdir()
    (contracts / "agent-a.yml").write_text(CONTRACT.format(key="agent-a"))
    r, v = main(
        tmp_path,
        controller_binary,
        orchestration_acceptance_dir=str(contracts),
        # tmp_path is under /tmp, which the role refuses for a path the unit's sandbox hides
        orchestration_readable_path_pattern="^/",
    )
    assert r.returncode == 0, r.stdout + r.stderr  # a good contract passes the real check
    cfg = tmp_path / "etc" / "orchestration" / "controller.yaml"
    assert yaml.safe_load(cfg.read_text())["acceptance_dir"] == str(contracts)
    before = cfg.read_bytes()
    (contracts / name).write_text(text)
    v["orchestration_concurrency"] = 3  # a change that would otherwise be written
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode != 0 and problem in r.stdout, r.stdout + r.stderr
    assert cfg.read_bytes() == before


def refusing_binary(tmp: Path, marker: str) -> Path:
    """A controller stand-in whose ``check`` refuses a configuration that contains ``marker``."""
    return Path(
        fake(
            tmp / "controller-refusing",
            "import os, sys\n"
            "if sys.argv[1:2] == ['check'] and os.path.isfile(sys.argv[3]):\n"
            f"    open({str(tmp / 'check.log')!r}, 'a').write(sys.argv[3] + '\\n')\n"
            f"    sys.exit(1 if {marker!r} in open(sys.argv[3]).read() else 0)\n"
            "sys.exit(1)\n",
        )
    )


def test_a_refused_check_leaves_the_configuration_the_controller_restarts_on(tmp_path):
    """A configuration the controller refuses is never written over the one it runs on: a restart
    (or a reboot) after a failed apply starts the last accepted configuration, not the refused one."""
    binary = refusing_binary(tmp_path, "queue_size: 7")
    token_env = {"HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": "E" * 12 + "e" * 28}
    r, v = main(tmp_path, binary, extra_env=token_env)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    before = (etc / "controller.yaml").read_bytes()
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_bytes()
    v.update(
        orchestration_events_forwarder_url="https://events.example.internal/forward",
        orchestration_events_queue_size=7,
    )
    r = run_role(tmp_path, ROLE, "main", v, env={**SECRETS, **token_env})
    assert r.returncode != 0 and "The controller accepts the configuration" in r.stdout, r.stdout
    assert (etc / "controller.yaml").read_bytes() == before
    assert (tmp_path / "units" / "hnx-orchestrator.service").read_bytes() == unit
    assert "queue_size: 7" in (etc / "controller.check.yaml").read_text()


# ----------------------------------------------------------------------------- start, restart, reload


class Stand(http.server.ThreadingHTTPServer):
    """A controller stand-in: /healthz, and the profile reload (recorded)."""

    def __init__(self):
        self.reloads: list[str] = []
        self.refuse_reload = False
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code):
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                self._send(200 if self.path == "/healthz" else 404)

            def do_POST(self):
                if self.path == "/admin/reload-profiles":
                    if outer.refuse_reload:
                        return self._send(500)
                    outer.reloads.append(self.headers.get("Authorization", ""))
                    return self._send(200)
                self._send(404)

        super().__init__((LOOP, free_port()), H)
        threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()


@pytest.fixture
def stand():
    s = Stand()
    yield s
    s.shutdown()
    s.server_close()


def fake_systemctl(tmp: Path) -> str:
    """Logs each call; is-active is active once started (until a stop), is-enabled once enabled; start
    and restart fail while ``start.fails`` exists. list-units names the unit in ``job.running`` while
    that file exists (``job.asks``: only that many times), and fails while ``list-units.fails`` does."""
    state = tmp / "systemctl.state"
    return fake(
        tmp / "systemctl",
        "import os, sys\n"
        f"log, st = {str(tmp / 'calls.log')!r}, {str(state)!r}\n"
        "open(log, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "have = open(st).read().split() if os.path.exists(st) else []\n"
        "c = sys.argv[1]\n"
        f"job, asks = {str(tmp / 'job.running')!r}, {str(tmp / 'job.asks')!r}\n"
        f"if c == 'list-units' and os.path.exists({str(tmp / 'list-units.fails')!r}):\n"
        "    sys.stderr.write('no connection to the service manager\\n'); sys.exit(1)\n"
        "if c == 'list-units' and os.path.exists(job):\n"
        "    print(open(job).read().strip() + ' loaded activating start A job')\n"
        "    if os.path.exists(asks):\n"
        "        left = int(open(asks).read()) - 1\n"
        "        open(asks, 'w').write(str(left))\n"
        "        if left < 1:\n"
        "            os.unlink(job)\n"
        "if c == 'is-active':\n"
        "    print('active' if 'start' in have else 'inactive'); sys.exit(0 if 'start' in have else 3)\n"
        "if c == 'is-enabled':\n"
        "    print('enabled' if 'enable' in have else 'disabled'); sys.exit(0 if 'enable' in have else 1)\n"
        f"if c in ('start', 'restart') and os.path.exists({str(tmp / 'start.fails')!r}):\n"
        "    sys.stderr.write('the start was refused\\n'); sys.exit(1)\n"
        f"if c.endswith('reload') and os.path.exists({str(tmp)!r} + '/' + c + '.fails'):\n"
        "    sys.exit(1)\n"
        "if c == 'stop' and os.path.exists(st):\n"
        "    open(st, 'w').write(''.join(w + '\\n' for w in have if w != 'start'))\n"
        "if c in ('start', 'enable'):\n"
        "    open(st, 'a').write(c + '\\n')\n",
    )


def calls(tmp: Path) -> list[str]:
    p = tmp / "calls.log"
    return p.read_text().splitlines() if p.exists() else []


def test_what_changed_decides_start_restart_reload_and_a_profile_reload(tmp_path, binary, stand):
    ctl = fake_systemctl(tmp_path)
    v = vars_for(
        tmp_path, binary, orchestration_start=True, orchestration_systemctl_cli=ctl,
        ansible_host=LOOP, orchestration_bind=LOOP, orchestration_port=stand.server_port,
    )  # fmt: skip
    unit = "hnx-orchestrator.service"

    def run(**over):
        (tmp_path / "calls.log").unlink(missing_ok=True)
        r = run_role(tmp_path, ROLE, "main", {**v, **over}, env=SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
        return r, [
            c
            for c in calls(tmp_path)
            if c.split()[0] in ("start", "restart", "reload", "enable", "daemon-reload")
        ]

    r, c = run()  # first: reload systemd, enable, start
    assert c == ["daemon-reload", f"enable {unit}", f"start {unit}"] or c == [
        "daemon-reload",
        f"enable {unit}",
        f"start {unit}",
    ], c
    assert stand.reloads == []  # a start loads the profiles itself
    r, c = run()  # converged: nothing moves, and the second run is changed=0
    assert c == [] and "changed=0" in r.stdout, (c, r.stdout)
    r, c = run(orchestration_concurrency=3)  # configuration: restart
    assert c == ["daemon-reload", f"restart {unit}"], c
    assert stand.reloads == []
    secrets = dict(SECRETS, HNX_SECRET_ORCHESTRATION_STATUS_TOKEN="Z" * 40)
    (tmp_path / "calls.log").unlink()
    r = run_role(tmp_path, ROLE, "main", {**v, "orchestration_concurrency": 3}, env=secrets)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [c for c in calls(tmp_path) if c.split()[0] in ("restart", "reload")] == [
        f"reload {unit}"
    ]
    # a profile added: reloaded through the admin route with the admin token, never a restart
    (tmp_path / "profiles-src" / "agent-c.yaml").write_text(PROFILE.replace("agent-a", "agent-c"))
    (tmp_path / "calls.log").unlink()
    r = run_role(tmp_path, ROLE, "main", {**v, "orchestration_concurrency": 3}, env=secrets)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [c for c in calls(tmp_path) if c.split()[0] in ("restart", "reload", "start")] == []
    assert stand.reloads == [f"Bearer {TOKENS['ADMIN']}"]


@pytest.mark.parametrize("what", [{"orchestration_concurrency": 3}, {}], ids=["config", "home"])
def test_a_run_that_stops_before_the_restart_leaves_it_to_the_next_one(
    tmp_path, binary, stand, what
):
    ctl = fake_systemctl(tmp_path)
    v = vars_for(
        tmp_path, binary, orchestration_start=True, orchestration_systemctl_cli=ctl,
        ansible_host=LOOP, orchestration_bind=LOOP, orchestration_port=stand.server_port,
    )  # fmt: skip
    owed = tmp_path / "opt" / "hnx-orchestration" / "restart-pending"
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0 and not owed.exists(), r.stdout + r.stderr
    # the restart itself fails: what was written stays, and so does the mark
    if not what:  # a file the check never judges: the catalog, read at start only
        (tmp_path / "catalog.yaml").write_text("servers: {}\n")
        what = {"orchestration_grants_catalog_src": str(tmp_path / "catalog.yaml")}
    (tmp_path / "start.fails").touch()
    r = run_role(tmp_path, ROLE, "main", {**v, **what}, env=SECRETS)
    assert r.returncode != 0 and owed.is_file(), r.stdout + r.stderr
    (tmp_path / "start.fails").unlink()
    for restarts in (["restart hnx-orchestrator.service"], []):
        (tmp_path / "calls.log").unlink()
        r = run_role(tmp_path, ROLE, "main", {**v, **what}, env=SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
        assert [c for c in calls(tmp_path) if c.split()[0] == "restart"] == restarts
        assert not owed.exists()
    assert "changed=0" in r.stdout, r.stdout


def started(tmp_path, binary, stand, **kw):
    """A converged, running controller; returns a runner giving (result, what it was told to do)."""
    v = vars_for(
        tmp_path, binary, orchestration_start=True,
        orchestration_systemctl_cli=fake_systemctl(tmp_path), ansible_host=LOOP,
        orchestration_bind=LOOP, orchestration_port=stand.server_port, **kw,
    )  # fmt: skip

    def run(secrets=SECRETS, **over):
        (tmp_path / "calls.log").unlink(missing_ok=True)
        r = run_role(tmp_path, ROLE, "main", {**v, **over}, env=secrets)
        return r, [c.split()[0] for c in calls(tmp_path) if c.split()[0] in ("restart", "reload")]

    r, _ = run()
    assert r.returncode == 0, r.stdout + r.stderr
    return run


def owed(tmp_path) -> list[str]:
    return sorted(p.name for p in (tmp_path / "opt" / "hnx-orchestration").glob("*-pending"))


def test_a_changed_file_is_not_forgotten_when_the_profiles_step_fails(tmp_path, binary, stand):
    catalog = tmp_path / "catalog.yaml"
    catalog.write_text("servers: {}\n")
    run = started(tmp_path, binary, stand, orchestration_grants_catalog_src=str(catalog))
    catalog.write_text("servers: {}  # changed\n")
    shadow = tmp_path / "profiles-src" / "hnx-health.yaml"
    shadow.write_text(PROFILE)
    r, did = run()
    assert r.returncode != 0 and did == [] and owed(tmp_path) == ["restart-pending"], r.stdout
    shadow.unlink()
    for told in (["restart"], []):
        r, did = run()
        assert r.returncode == 0 and did == told and owed(tmp_path) == [], r.stdout + r.stderr
    assert "changed=0" in r.stdout, r.stdout


def test_a_key_written_before_a_later_write_fails_is_not_forgotten(tmp_path, binary, stand):
    """The next run finds the key as it should be: only the mark says the controller has the old one."""
    catalog = tmp_path / "catalog.yaml"
    catalog.write_text("servers: {}\n")
    secrets = dict(SECRETS, HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN="E" * 40)
    on = {
        "orchestration_grants_catalog_src": str(catalog),
        "orchestration_events_forwarder_url": "https://events.example.internal/forward",
    }
    run = started(tmp_path, binary, stand)
    r, _ = run(secrets, **on)
    assert r.returncode == 0 and owed(tmp_path) == [], r.stdout + r.stderr
    secrets["HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN"] = "F" * 40
    catalog.rename(tmp_path / "away.yaml")
    r, did = run(secrets, **on)
    assert r.returncode != 0 and did == [] and owed(tmp_path) == ["restart-pending"], r.stdout
    assert "F" * 40 not in r.stdout + r.stderr
    (tmp_path / "away.yaml").rename(catalog)
    for told in (["restart"], []):
        r, did = run(secrets, **on)
        assert r.returncode == 0 and did == told and owed(tmp_path) == [], r.stdout + r.stderr
    assert "changed=0" in r.stdout, r.stdout


@pytest.mark.parametrize("stop", ["the reload fails", "the run stops before it"])
def test_a_withdrawn_token_is_reloaded_by_the_next_run(tmp_path, binary, stand, stop):
    run = started(tmp_path, binary, stand)
    secrets = dict(SECRETS, HNX_SECRET_ORCHESTRATION_STATUS_TOKEN="Z" * 40)
    broken = tmp_path / (
        "reload.fails" if stop == "the reload fails" else "profiles-src/hnx-health.yaml"
    )
    broken.write_text(PROFILE)
    live = tmp_path / "etc" / "orchestration" / "api-tokens.yaml"
    before = live.read_bytes()
    r, _ = run(secrets)
    # the live digests are written only once the controller has accepted the whole set
    written = stop == "the reload fails"
    assert r.returncode != 0 and (live.read_bytes() != before) is written, r.stdout
    assert owed(tmp_path) == (["reload-pending"] if written else []), r.stdout
    broken.unlink()
    for told in (["reload"], []):
        r, did = run(secrets)
        assert r.returncode == 0 and did == told and owed(tmp_path) == [], r.stdout + r.stderr
    assert "changed=0" in r.stdout, r.stdout


def test_a_changed_unit_systemd_has_not_read_is_read_by_the_next_run(tmp_path, binary, stand):
    run = started(tmp_path, binary, stand)
    over = {"orchestration_memory_max": "3G"}
    (tmp_path / "daemon-reload.fails").touch()
    r, did = run(**over)
    assert r.returncode != 0 and did == [] and owed(tmp_path) == ["restart-pending"], r.stdout
    (tmp_path / "daemon-reload.fails").unlink()
    for told in (["daemon-reload", "restart"], []):
        r, _ = run(**over)
        did = [
            c.split()[0] for c in calls(tmp_path) if c.split()[0] in ("daemon-reload", "restart")
        ]
        assert r.returncode == 0 and did == told and owed(tmp_path) == [], r.stdout + r.stderr
    assert "changed=0" in r.stdout, r.stdout


def test_a_profile_reload_that_fails_is_done_by_the_next_run(tmp_path, binary, stand):
    run = started(tmp_path, binary, stand)
    (tmp_path / "profiles-src" / "agent-c.yaml").write_text(PROFILE.replace("agent-a", "agent-c"))
    stand.refuse_reload = True
    r, did = run()
    assert r.returncode != 0 and owed(tmp_path) == ["profiles-reload-pending"], r.stdout
    stand.refuse_reload = False
    for reloads in (1, 1):
        r, did = run()
        assert r.returncode == 0 and did == [] and owed(tmp_path) == [], r.stdout + r.stderr
        assert len(stand.reloads) == reloads
    assert "changed=0" in r.stdout, r.stdout


# ----------------------------------------------------------------------------- module job units

JOB_UNITS = [
    {"name": "cti", "jobs": {"cti-hourly": "fresh", "cti-hourly-b": "fresh", "cti-publish": "publish"}},
    {"name": "voice", "jobs": {"voice-check": "check"}, "lanes": ["shadow"], "overlap": "skip"},
]  # fmt: skip
MANAGE = "org.freedesktop.systemd1.manage-units"

# polkit's rule API, enough to run a rendered rule: each case is (action id, user, unit, verb)
POLKIT_HARNESS = r"""
const fs = require("fs");
const rules = [];
const polkit = {Result: {YES: "yes", NO: "no", NOT_HANDLED: "not-handled"}, addRule: f => rules.push(f)};
new Function("polkit", fs.readFileSync(process.argv[2], "utf8"))(polkit);
const out = JSON.parse(process.argv[3]).map(([id, user, unit, verb]) => {
  const details = {unit: unit, verb: verb};
  const action = {id: id, lookup: k => details[k]};
  for (const r of rules) { const v = r(action, {user: user}); if (v !== polkit.Result.NOT_HANDLED) return v; }
  return polkit.Result.NOT_HANDLED;
});
process.stdout.write(JSON.stringify(out));
"""


def polkit_verdicts(tmp: Path, rule: Path, cases: list) -> list[str]:
    """Run the rendered rule in node with polkit's addRule/lookup shape; one verdict per case."""
    node = require_tool("node")
    harness = tmp / "polkit-harness.js"
    harness.write_text(POLKIT_HARNESS)
    r = subprocess.run([node, str(harness), str(rule), json.dumps(cases)],
                       capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_module_job_units_get_a_narrow_polkit_rule_a_table_logs_and_the_dispatcher(
    tmp_path, binary
):
    rules = tmp_path / "polkit-rules"
    rules.mkdir()
    # a stale rule of a set the site dropped (this role's, by its first line) and another's rule
    (rules / "49-hnx-gone.rules").write_text(
        "// Managed by homelabnext (role orchestration, service orchestrator, job unit set gone); x\n"
    )
    (rules / "49-hnx-other.rules").write_text("// someone else's rule\n")
    # the marker on a later line is not the role's: only a FIRST-line marker is ever removed
    (rules / "49-hnx-late.rules").write_text(
        "// a site's own rule\n"
        "// Managed by homelabnext (role orchestration, service orchestrator, job unit set late); x\n"
    )
    systemctl = Path(fake(tmp_path / "systemctl", "import sys\nsys.exit(0)\n"))
    kw = {
        "orchestration_job_units": JOB_UNITS,
        "orchestration_runner_dispatch": True,
        "orchestration_polkit_rules_dir": str(rules),
        "orchestration_job_logs_dir": str(tmp_path / "log" / "hnx-jobs"),
        "orchestration_dispatch_systemctl": str(systemctl),
        "orchestration_dispatch_table_owner_uid": os.getuid(),
        "orchestration_dispatch_run_root": str(tmp_path / "var" / "hnx-dispatch"),
        "orchestration_job_run_group": GROUP,
    }
    r, v = main(tmp_path, binary, **kw)
    assert r.returncode == 0, r.stdout + r.stderr
    etc, var = tmp_path / "etc" / "orchestration", tmp_path / "var" / "orchestration"
    bin_ = tmp_path / "opt" / "hnx-orchestration" / "bin" / "hnx-session-dispatch"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    assert cfg["runner"]["exec"]["argv"] == [
        str(bin_), "--table", str(etc / "dispatch.json"), "--table-owner", str(os.getuid()),
        "--tail-bytes", "16384",
    ]  # fmt: skip
    # a unit found running is a wait (the controller asks again), keyed by the exit status
    assert cfg["runner"]["exec"]["exit_classes"] == {75: "concurrency-limited"}
    # the health check's agent has no job unit: no smoke round trip through the dispatcher
    assert sorted(p.name for p in (etc / "profiles").iterdir()) == ["agent-a.yaml"]
    assert oct(bin_.stat().st_mode & 0o777) == "0o755"
    table = json.loads((etc / "dispatch.json").read_text())
    assert oct((etc / "dispatch.json").stat().st_mode & 0o777) == "0o640"
    assert table["version"] == 2 and table["dispatch_dir"] == str(var / "dispatch")
    # namespaced by service: <run root>/<service>/<set>
    assert table["run_root"] == str(tmp_path / "var" / "hnx-dispatch" / "orchestrator")
    reader = bin_.parent / "hnx-dispatch-read"
    assert oct(reader.stat().st_mode & 0o777) == "0o755"
    # the run directories: the service user's, the set's group, setgid 2750 (the job reads its own
    # run file as the module's user; no root ever reads it); the controller may write them
    for s_ in ("cti", "voice"):
        d = tmp_path / "var" / "hnx-dispatch" / "orchestrator" / s_
        assert oct(d.stat().st_mode & 0o7777) == "0o2750"
    unit_text = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert f"ReadWritePaths={tmp_path}/var/hnx-dispatch/orchestrator\n" in unit_text
    assert "LoadCredential=hnx-dispatch" not in unit_text
    assert table["systemctl"] == str(systemctl)
    assert table["units"]["cti"] == {
        "jobs": JOB_UNITS[0]["jobs"], "lanes": ["real", "shadow"],
        "log_dir": str(tmp_path / "log" / "hnx-jobs" / "cti"), "overlap": "wait",
    }  # fmt: skip
    assert table["units"]["voice"]["lanes"] == ["shadow"]
    assert table["units"]["voice"]["overlap"] == "skip"
    for d in (var / "dispatch", var / "dispatch" / "cti", var / "dispatch" / "voice"):
        assert oct(d.stat().st_mode & 0o777) == "0o700"
    logs = tmp_path / "log" / "hnx-jobs"
    assert oct((logs / "cti").stat().st_mode & 0o777) == "0o750"
    assert sorted(p.name for p in (logs / "cti").iterdir()) == [
        "fresh-real.log", "fresh-shadow.log", "publish-real.log", "publish-shadow.log",
    ]  # fmt: skip
    assert sorted(p.name for p in (logs / "voice").iterdir()) == ["check-shadow.log"]
    assert oct((logs / "cti" / "fresh-real.log").stat().st_mode & 0o777) == "0o640"
    # one rule per set, named by the service; the dropped set's rule is gone, another's rule and
    # one whose marker is not on its first line are untouched
    assert sorted(p.name for p in rules.iterdir()) == [
        "49-hnx-late.rules", "49-hnx-orchestrator-cti.rules", "49-hnx-orchestrator-voice.rules",
        "49-hnx-other.rules",
    ]  # fmt: skip
    rule = (rules / "49-hnx-orchestrator-cti.rules").read_text()
    assert oct((rules / "49-hnx-orchestrator-cti.rules").stat().st_mode & 0o777) == "0o644"
    assert rule.startswith(
        "// Managed by homelabnext (role orchestration, service orchestrator, job unit set cti)"
    )
    code = rule.split("polkit.addRule", 1)[1]
    for never in (
        "manage-unit-files",
        "reload-daemon",
        "restart",
        "Result.YES;\n  }\n  return polkit.Result.YES",
    ):
        assert never not in code
    units = json.loads(code.split("var units = ", 1)[1].split(";", 1)[0])
    assert units == [
        f"hnx-cti@{j}-{lane}.service" for j in ("fresh", "publish") for lane in ("real", "shadow")
    ]
    assert json.loads(code.split("var verbs = ", 1)[1].split(";", 1)[0]) == [
        "start",
        "stop",
        "ref",
        "reset-failed",
    ]
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    # the rendered table is one the installed dispatcher accepts (an unknown agent is its refusal)
    d = subprocess.run(
        [sys.executable, "-I", str(bin_), "--table", str(etc / "dispatch.json"), "--table-owner", str(os.getuid())],
        input="", capture_output=True, text=True, timeout=60, check=False,
        env={"HNX_AGENT_KEY": "nobody", "HNX_LANE": "real", "HNX_RUN_ID": "r1"},
    )  # fmt: skip
    assert d.returncode == 2 and "no module job unit is declared for agent nobody" in d.stderr
    # what polkit decides on the rendered rule: only the controller's user, only manage-units,
    # only a declared unit (exactly; not a prefix, another suffix or another set), only the 3 verbs
    other = "someone"
    rule_user = json.loads(code.split("subject.user !== ", 1)[1].split(")", 1)[0])
    assert rule_user == v["orchestration_user"]
    user = rule_user
    cases = {
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), "start"): "yes",
        (MANAGE, user, U("hnx-cti", "fresh-shadow.service"), "stop"): "yes",
        (MANAGE, user, U("hnx-cti", "publish-real.service"), "reset-failed"): "yes",
        (MANAGE, user, U("hnx-cti", "publish-shadow.service"), "ref"): "yes",
        (MANAGE, user, U("hnx-cti", "other-real.service"), "ref"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), "set-property"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), "clean"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), "restart"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), "kill"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service"), None): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-prod.service"), "start"): "not-handled",
        (MANAGE, user, U("hnx-cti", "other-real.service"), "start"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.service.d"), "start"): "not-handled",
        (MANAGE, user, U("xhnx-cti", "fresh-real.service"), "start"): "not-handled",
        (MANAGE, user, U("hnx-cti", "fresh-real.socket"), "start"): "not-handled",
        (MANAGE, user, U("hnx-cti", ".service"), "start"): "not-handled",
        (MANAGE, user, U("hnx-voice", "check-shadow.service"), "start"): "yes",
        (MANAGE, user, U("hnx-voice", "check-real.service"), "start"): "not-handled",
        (MANAGE, user, "ssh.service", "start"): "not-handled",
        (MANAGE, user, None, "start"): "not-handled",
        (MANAGE, other, U("hnx-cti", "fresh-real.service"), "start"): "not-handled",
        ("org.freedesktop.systemd1.manage-unit-files", user, U("hnx-cti", "fresh-real.service"), "start"): "not-handled",
        ("org.freedesktop.systemd1.reload-daemon", user, None, None): "not-handled",
    }  # fmt: skip
    both = [rules / "49-hnx-orchestrator-cti.rules", rules / "49-hnx-orchestrator-voice.rules"]
    joined = tmp_path / "all.rules"
    joined.write_text("".join(p.read_text() for p in both))
    assert polkit_verdicts(tmp_path, joined, [list(k) for k in cases]) == list(cases.values())


def test_malformed_job_units_and_a_dispatcher_beside_another_command_are_refused(tmp_path, binary):
    v = vars_for(tmp_path, binary)
    good = [{"name": "cti", "jobs": {"cti-hourly": "fresh"}}]
    cases = [
        {"orchestration_job_units": good, "orchestration_runner_dispatch": True},  # the control
        {"orchestration_job_units": [{"name": "c" * 15, "jobs": {"a": "fresh"}}],
         "orchestration_runner_dispatch": True},  # hnx-orchestrator_ + 15 = 32: the longest group
        # no grant without the dispatcher: a runner of arbitrary agent code never holds it
        {"orchestration_job_units": good},
        {"orchestration_job_units": [{"name": "CTI", "jobs": {"a": "fresh"}}]},
        {"orchestration_job_units": [{"name": "cti_x", "jobs": {"a": "fresh"}}]},
        {"orchestration_job_units": [{"name": "c" * 25, "jobs": {"a": "fresh"}}]},
        {"orchestration_job_units": [{"name": "c" * 16, "jobs": {"a": "fresh"}}]},  # a 33-character group
        # the set's group hnx-<service>_<set> must fit 32 characters: a long service shortens the set
        {"orchestration_job_units": good, "orchestration_logical_id": "orchestration-controller-x"},
        {"orchestration_job_units": good, "orchestration_runner_dispatch": True,
         "orchestration_dispatch_run_root": "/var"},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "fresh@x"}}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "Fresh"}}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"A b": "fresh"}}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {}}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "fresh"}, "lanes": ["prod"]}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "fresh"}, "lanes": []}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "fresh"}, "unit": "ssh.service"}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "fresh"}, "overlap": "restart"}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "x"}}, {"name": "cti", "jobs": {"b": "y"}}]},
        {"orchestration_job_units": [{"name": "cti", "jobs": {"a": "x"}}, {"name": "tts", "jobs": {"a": "y"}}]},
        {"orchestration_job_units": good, "orchestration_polkit_rules_dir": "/etc"},
        {"orchestration_runner_dispatch": True},
        {"orchestration_job_units": good, "orchestration_runner_dispatch": True,
         "orchestration_runner_argv": ["/usr/bin/agent"]},
        {"orchestration_job_units": good, "orchestration_runner_dispatch": True,
         "orchestration_runner_usage_args": ["--usage", "{usage_path}"]},
        {"orchestration_job_units": good, "orchestration_runner_dispatch": True, "orchestration_health_job": "yes"},
    ]  # fmt: skip
    # every other malformed declaration is refused for its own reason, the dispatcher on
    cases = [
        c if i == 2 or "orchestration_runner_dispatch" in c
        else {**c, "orchestration_runner_dispatch": True}
        for i, c in enumerate(cases)
    ]  # fmt: skip
    got = run_cases(tmp_path, ROLE, "validate", v, cases)
    assert [failed for failed, _ in got] == [False, False] + [True] * (len(cases) - 2), got
    assert (
        "orchestration_runner_dispatch" in got[2][1]
        and "orchestration_runner_dispatch" in got[-1][1]
    )


def test_start_false_writes_files_and_asks_systemd_nothing(tmp_path, binary):
    r, _ = main(tmp_path, binary, orchestration_systemctl_cli=fake_systemctl(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == []


# ----------------------------------------------------------------------------- on the real controller


@pytest.fixture
def live(tmp_path, controller_binary):
    """The repository's controller on loopback, on the configuration the role rendered."""
    port = free_port()
    ctl = fake_systemctl(tmp_path)
    (tmp_path / "systemctl.state").write_text("start\nenable\n")  # active and enabled
    v = vars_for(
        tmp_path, controller_binary, ansible_host=LOOP, orchestration_bind=LOOP,
        orchestration_port=port, orchestration_systemctl_cli=ctl,
    )  # fmt: skip
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr  # the real `controller check` passed on the set
    cfg = tmp_path / "etc" / "orchestration" / "controller.yaml"
    log = (tmp_path / "controller.log").open("w")
    proc = subprocess.Popen(
        [str(controller_binary), "serve", "--config", str(cfg)], stdout=log, stderr=log
    )
    try:
        for _ in range(100):
            with contextlib.suppress(OSError):
                socket.create_connection((LOOP, port), timeout=0.2).close()
                break
            if proc.poll() is not None:
                pytest.fail((tmp_path / "controller.log").read_text())
            threading.Event().wait(0.1)
        yield v, proc
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        log.close()


def test_health_runs_a_smoke_job_to_done_on_the_real_controller(tmp_path, live):
    v, _ = live
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    for t in TOKENS.values():
        assert t not in r.stdout


def test_health_fails_on_a_rotated_token_the_host_does_not_hold(tmp_path, live):
    v, _ = live
    rotated = dict(SECRETS, HNX_SECRET_ORCHESTRATION_METRICS_TOKEN="R" * 40)
    r = run_role(tmp_path, ROLE, "health", v, env=rotated)
    assert r.returncode != 0  # the controller refuses the new token before the digest check


def test_health_fails_when_the_unit_is_not_active(tmp_path, live):
    v, _ = live
    (tmp_path / "systemctl.state").write_text("enable\n")
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode != 0 and "is-active" in r.stdout + r.stderr


def test_export_backup_and_restore_round_trip_on_the_real_controller(tmp_path, live):
    v, proc = live
    assert (
        run_role(tmp_path, ROLE, "health", v, env=SECRETS).returncode == 0
    )  # one job in the store
    var = tmp_path / "var" / "orchestration"
    for hook in ("export", "backup"):
        r = run_role(tmp_path, ROLE, hook, v, env=SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
    listing = [
        json.loads(line) for line in (var / "export" / "listing.jsonl").read_text().splitlines()
    ]
    by = {row["key"]: row for row in listing}
    assert by["controller.db"]["tables"]["jobs"] == 1 and by["jobs.jsonl"]["rows"] >= 1
    rows = [json.loads(x) for x in (var / "export" / "jobs.jsonl").read_text().splitlines()]
    (job,) = [x["row"] for x in rows if x["table"] == "jobs"]
    assert job["agent_key"] == "hnx-health" and job["state"] == "done"
    assert (var / "backup-manifest.json").is_file()
    assert sorted(p.name for p in (var / "export").iterdir()) == [
        "controller.db",
        "jobs.jsonl",
        "listing.jsonl",
    ]
    # lose the store, restore it from the export: the job is back, the controller reconciles on start
    proc.terminate()
    proc.wait(timeout=30)
    for p in var.glob("controller.db*"):
        p.unlink()
    r = run_role(
        tmp_path,
        ROLE,
        "restore",
        {**v, "orchestration_restore_source": str(var / "export")},
        env=SECRETS,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    con = sqlite3.connect(var / "controller.db")
    assert con.execute("SELECT COUNT(*) FROM jobs WHERE agent_key = 'hnx-health'").fetchone() == (
        1,
    )
    assert oct((var / "controller.db").stat().st_mode & 0o777) == "0o600"
    assert "stop hnx-orchestrator.service" in calls(tmp_path)


# ----------------------------------------------------------------------------- export, restore, upgrade (no controller)


def make_store(path: Path, jobs: int = 2, *, controller: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    if controller:
        con.execute("CREATE TABLE jobs (run_id TEXT PRIMARY KEY, agent_key TEXT, task BLOB)")
        con.execute("CREATE TABLE event_outbox (seq INTEGER PRIMARY KEY, body TEXT)")
        for i in range(jobs):
            con.execute(
                "INSERT INTO jobs VALUES (?, ?, ?)", (f"run-{i}", "agent-a", bytes([0, 255, i]))
            )
    else:
        con.execute("CREATE TABLE notes (x TEXT)")
    con.commit()
    con.close()


def exported(tmp_path, binary, jobs=2):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    var = tmp_path / "var" / "orchestration"
    make_store(var / "controller.db", jobs)
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    return v, var


def test_the_export_holds_every_row_as_jsonl_and_a_listing_with_counts(tmp_path, binary):
    _v, var = exported(tmp_path, binary)
    lines = [json.loads(x) for x in (var / "export" / "jobs.jsonl").read_text().splitlines()]
    assert [x["row"]["run_id"] for x in lines if x["table"] == "jobs"] == ["run-0", "run-1"]
    assert lines[0]["row"]["task"] == {"$b64": base64.b64encode(bytes([0, 255, 0])).decode()}
    listing = {
        json.loads(x)["key"]: json.loads(x)
        for x in (var / "export" / "listing.jsonl").read_text().splitlines()
    }
    assert listing["controller.db"]["tables"] == {"event_outbox": 0, "jobs": 2}
    assert listing["jobs.jsonl"]["rows"] == 2
    assert listing["jobs.jsonl"]["sha256"] == sha(var / "export" / "jobs.jsonl")
    for f in (var / "export").iterdir():
        assert oct(f.stat().st_mode & 0o777) == "0o600"


def test_an_export_of_a_database_that_is_not_a_controller_store_or_is_missing_is_refused(
    tmp_path, binary
):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0
    var = tmp_path / "var" / "orchestration"
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)  # no database yet: not an empty export
    assert r.returncode != 0 and "is missing" in r.stdout + r.stderr
    make_store(var / "controller.db", controller=False)
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)
    assert r.returncode != 0 and "not a controller database" in r.stdout + r.stderr
    assert not (var / "export" / "listing.jsonl").exists()


def test_an_export_of_a_damaged_store_is_refused_with_sqlites_own_finding(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0
    var = tmp_path / "var" / "orchestration"
    make_store(var / "controller.db", jobs=250)
    db = var / "controller.db"
    raw = bytearray(db.read_bytes())
    page = int.from_bytes(raw[16:18], "big")
    raw[page * 2 + 8 : page * 2 + 8 + 200] = b"\xff" * 200  # inside the table's leaf page
    db.write_bytes(raw)
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "integrity_check failed on the copy: " in out, out
    assert not (var / "export" / "listing.jsonl").exists()


def restore(tmp_path, v, src):
    v = {
        **v,
        "orchestration_restore_source": str(src),
        "orchestration_systemctl_cli": fake_systemctl(tmp_path),
    }
    return run_role(tmp_path, ROLE, "restore", v, env=SECRETS)


def test_restore_installs_the_database_and_refuses_what_the_listing_does_not_vouch_for(
    tmp_path, binary
):
    v, var = exported(tmp_path, binary)
    live = var / "controller.db"
    live.unlink()
    r = restore(tmp_path, v, var / "export")
    assert r.returncode == 0, r.stdout + r.stderr
    assert sqlite3.connect(live).execute("SELECT COUNT(*) FROM jobs").fetchone() == (2,)
    # a copy of the export, broken one way at a time: nothing is installed over the live store
    base = tmp_path / "exp"
    for i, break_it in enumerate([
        lambda d: (d / "jobs.jsonl").write_bytes((d / "jobs.jsonl").read_bytes() + b"x"),
        lambda d: (d / "controller.db").write_bytes(
            (d / "controller.db").read_bytes()[:-1]
            + bytes([(d / "controller.db").read_bytes()[-1] ^ 0xFF])
        ),
        lambda d: (d / "stray.txt").write_text("not listed"),
        lambda d: (d / "jobs.jsonl").unlink(),
        lambda d: (d / "listing.jsonl").write_text(
            "\n".join(json.dumps({**json.loads(x), "rows": 99}) if '"rows"' in x else x
                      for x in (d / "listing.jsonl").read_text().splitlines()) + "\n"),
        lambda d: (d / "listing.jsonl").write_text(
            (d / "listing.jsonl").read_text() + json.dumps({"key": "../escape", "size": 0, "sha256": ""}) + "\n"),
    ]):  # fmt: skip
        d = base / str(i)
        d.mkdir(parents=True)
        for f in (var / "export").iterdir():
            (d / f.name).write_bytes(f.read_bytes())
            (d / f.name).chmod(0o600)
        d.chmod(0o700)
        break_it(d)
        before = sha(live)
        r = restore(tmp_path, v, d)
        assert r.returncode != 0 and "restore refused" in r.stdout + r.stderr, (i, r.stdout)
        assert sha(live) == before
    # the live data directory itself is never a source
    r = restore(tmp_path, v, var)
    assert r.returncode != 0 and "restore refused" in r.stdout + r.stderr


def relisted(d):
    """The listing of a copy of the export made to agree with what the files now are (size and
    sha256), so only the checks after the listing's own can refuse it."""
    rows = [json.loads(x) for x in (d / "listing.jsonl").read_text().splitlines()]
    for row in rows:
        row["size"] = (d / row["key"]).stat().st_size
        row["sha256"] = sha(d / row["key"])
    (d / "listing.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_restore_refuses_a_corrupt_database_whose_listing_agrees_with_it(tmp_path, binary):
    v, var = exported(tmp_path, binary)
    d = tmp_path / "corrupt"
    d.mkdir(mode=0o700)
    for f in (var / "export").iterdir():
        (d / f.name).write_bytes(f.read_bytes())
        (d / f.name).chmod(0o600)
    raw = bytearray((d / "controller.db").read_bytes())
    assert len(raw) >= 8192
    raw[4096:] = b"\xff" * (
        len(raw) - 4096
    )  # every page after the schema page: the tables' b-trees
    (d / "controller.db").write_bytes(bytes(raw))
    relisted(d)  # sha256 and size agree: only integrity_check can refuse it
    live = var / "controller.db"
    before = sha(live)
    r = restore(tmp_path, v, d)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "not a sound controller database" in out, out
    assert sha(live) == before
    assert not (var / ".controller.db.restore").exists()  # no staged copy is left behind


# ------------------------------------------- a computed index another SQLite release wrote
# A time ending in 00.99975 s is 00.999 s for SQLite 3.49.0 and later, 01.000 s for 3.46.1. Whichever this
# machine has, a store below holds the other one's value for one row: its index is built with a CASE that
# gives it, and then takes the definition the controller writes.

BY_TIME = "CREATE INDEX by_time ON jobs(COALESCE(submitted_by, ''), julianday(created_at))"
OTHER_RELEASE = (
    BY_TIME,
    BY_TIME.replace("created_at", "CASE run_id WHEN 'run-7' THEN '{other}' ELSE created_at END"),
)
NOT_RUN_7 = "run_id != 'run-7'"
JOBS = 150


def indexed_store(path: Path, definition: str, built: str) -> Path:
    """A store in WAL mode, as the controller's is, with one index: ``definition``, ``built`` otherwise."""
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE jobs (run_id TEXT PRIMARY KEY, submitted_by TEXT, created_at TEXT)")
    con.execute("CREATE TABLE notes (body TEXT)")
    con.execute("INSERT INTO notes VALUES ('one')")
    day = "2026-01-01T00:"
    con.executemany(
        "INSERT INTO jobs VALUES (?, 'agent-a', ?)",
        [(f"run-{i}", f"{day}{i // 60:02d}:{i % 60:02d}.999750234Z") for i in range(JOBS)],
    )
    values = (f"{day}00:07.999750234Z", f"{day}00:07.999Z", f"{day}00:08.000Z")
    here, early, late = con.execute(
        "SELECT julianday(?), julianday(?), julianday(?)", values
    ).fetchone()
    assert here in (early, late) and early != late
    con.execute(built.format(other=values[2] if here == early else values[1]))
    con.execute("PRAGMA writable_schema=1")
    con.execute("UPDATE sqlite_master SET sql = ? WHERE sql LIKE 'CREATE%INDEX%'", (definition,))
    con.commit()
    con.close()
    return path


def findings(db: Path) -> list[str]:
    with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)) as con:
        return [row[0] for row in con.execute("PRAGMA integrity_check")]


def export_of(db: Path, d: Path) -> Path:
    """An export of ``db`` whose listing vouches for its bytes, whatever they hold."""
    d.mkdir(mode=0o700)
    (d / "controller.db").write_bytes(db.read_bytes())
    (d / "jobs.jsonl").write_text("")
    rows = [
        {"key": "controller.db", "tables": {"jobs": JOBS}},
        {"key": "jobs.jsonl", "rows": 0},
    ]
    (d / "listing.jsonl").write_text("".join(json.dumps(x) + "\n" for x in rows))
    relisted(d)
    for f in d.iterdir():
        f.chmod(0o600)
    return d


LET_THROUGH = "let through: 1 row(s) missing from the computed index(es) by_time, as when another SQLite version"


def test_the_export_takes_a_row_another_sqlite_release_indexed(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    var = tmp_path / "var" / "orchestration"
    indexed_store(var / "controller.db", *OTHER_RELEASE)
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "export: controller.db: " + LET_THROUGH in r.stdout, r.stdout
    # the copy holds the entry as the controller wrote it, not one this library made
    assert findings(var / "export" / "controller.db") == ["row 8 missing from index by_time"]
    assert sorted(p.name for p in (var / "export").iterdir()) == [
        "controller.db", "jobs.jsonl", "listing.jsonl"]  # fmt: skip


def test_the_restore_takes_a_row_another_sqlite_release_indexed_and_keeps_every_byte(
    tmp_path, binary
):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0, r.stdout + r.stderr
    var = tmp_path / "var" / "orchestration"
    d = export_of(indexed_store(tmp_path / "s.db", *OTHER_RELEASE), tmp_path / "exp")
    assert findings(d / "controller.db") == ["row 8 missing from index by_time"]
    r = restore(tmp_path, v, d)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "restore: controller.db: " + LET_THROUGH in r.stdout, r.stdout
    assert (var / "controller.db").read_bytes() == (d / "controller.db").read_bytes()
    assert not list(var.glob("controller.db-*")) and not list(var.glob(".controller.db.*"))


ROLE_VARS = Path(ROLE) / "vars" / "main.yml"


def role_script(name: str, scratch: Path, *args) -> subprocess.CompletedProcess:
    """One of the role's inline scripts, rendered from its variables and run as the role runs it, with
    ``scratch`` for its temporary files: it leaves none."""
    vars_ = yaml.safe_load(ROLE_VARS.read_text())
    # A Python script, not a page: escaping would change its quotes and comparisons.
    env = jinja2.Environment(autoescape=jinja2.select_autoescape(default_for_string=False))
    text = env.from_string(vars_[name]).render(vars_)
    r = subprocess.run(
        ["python3", "-I", "-c", text, *map(str, args)],
        env={**os.environ, "TMPDIR": str(scratch)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert not list(scratch.iterdir())
    return r


def export_and_restore(tmp_path: Path, db: Path):
    """The export of ``db``, and the restore of a listed copy of it, each into an empty directory:
    (the finished run, a file it makes only when it takes the database)."""
    out, live, scratch = (tmp_path / name for name in ("out", "live", "scratch"))
    for made in (out, live, scratch):
        made.mkdir(mode=0o700)
    d = export_of(db, tmp_path / "exp")
    ids = (os.getuid(), os.getgid())
    r = role_script("orchestration_export_script", scratch, db, out)
    yield r, out / "listing.jsonl"
    r = role_script("orchestration_restore_script", scratch, "apply", d, live, *ids)
    yield r, live / "controller.db"


@pytest.mark.parametrize(
    "index, says", [((BY_TIME, BY_TIME), ""), (OTHER_RELEASE, LET_THROUGH)], ids=["same", "other"]
)
def test_only_a_row_let_through_is_worth_a_line(tmp_path, index, says):
    for r, made in export_and_restore(tmp_path, indexed_store(tmp_path / "s.db", *index)):
        assert r.returncode == 0 and made.is_file(), r.stderr
        assert says in r.stderr and len(r.stderr.splitlines()) == bool(says), r.stderr


ONE_EACH = "CREATE UNIQUE INDEX one_each ON jobs(CASE WHEN run_id IN ({}) THEN 'x' ELSE run_id END)"


@pytest.mark.parametrize(
    "definition, built, finding",
    [
        (BY_TIME, f"{BY_TIME} WHERE {NOT_RUN_7}", "wrong # of entries in index by_time"),
        # some releases count no entries of a partial index: the row is their only finding
        (f"{BY_TIME} WHERE submitted_by != ''", f"{BY_TIME} WHERE submitted_by != '' AND {NOT_RUN_7}",
         "row 8 missing from index by_time"),
        ("CREATE INDEX who ON jobs(submitted_by)", f"CREATE INDEX who ON jobs(submitted_by) WHERE {NOT_RUN_7}",
         "wrong # of entries in index who"),
        ("CREATE INDEX who ON jobs(submitted_by)",
         "CREATE INDEX who ON jobs(CASE run_id WHEN 'run-7' THEN 'agent-b' ELSE submitted_by END)",
         "row 8 missing from index who"),
        # two rows of one value under a unique index: it cannot be built anew
        (ONE_EACH.format("'run-7', 'run-8'"), ONE_EACH.format("'run-8'"), "UNIQUE constraint failed"),
    ],
    ids=["computed lacks a row", "partial computed lacks a row", "plain lacks a row", "plain wrong value",
         "computed not unique"],
)  # fmt: skip
def test_an_index_that_is_really_wrong_is_refused_by_export_and_restore(
    tmp_path, definition, built, finding
):
    db = indexed_store(tmp_path / "s.db", definition, built)
    assert findings(db) != ["ok"]
    for r, made in export_and_restore(tmp_path, db):
        assert r.returncode != 0 and " refused: " in r.stderr and finding in r.stderr, r.stderr
        assert not made.exists() and "let through" not in r.stderr


def test_lost_entries_are_seen_where_the_entry_count_is_reported_after_the_rows(tmp_path):
    """Some SQLite releases say "wrong # of entries" after the rows, past the default limit of 100 lines."""

    class CountLast:
        def __init__(self, con):
            self.con, self.backup = con, con.backup

        def execute(self, sql):
            asked = re.fullmatch(r"PRAGMA integrity_check(?:\((\d+)\))?", sql)
            if not asked:
                return self.con.execute(sql)
            lines = [row[0] for row in self.con.execute("PRAGMA integrity_check(1000000)")]
            lines.sort(key=lambda line: line.startswith("wrong # of entries"))
            return [(line,) for line in lines[: int(asked[1] or 100)]]

    db = indexed_store(tmp_path / "s.db", BY_TIME, f"{BY_TIME} WHERE run_id = 'run-7'")
    shared: dict = {}
    exec(yaml.safe_load(ROLE_VARS.read_text())["orchestration_integrity_py"], shared)
    with contextlib.closing(sqlite3.connect(db)) as con:
        found, note = shared["integrity"](CountLast(con))
    assert found != ["ok"] and note == ""


def test_a_damaged_page_beside_another_release_s_row_is_refused_by_export_and_restore(tmp_path):
    db = indexed_store(tmp_path / "s.db", *OTHER_RELEASE)
    with contextlib.closing(sqlite3.connect(db)) as con:
        ((page,),) = con.execute("PRAGMA page_size")
        ((root,),) = con.execute("SELECT rootpage FROM sqlite_master WHERE name = 'notes'")
    raw = bytearray(db.read_bytes())
    at = (root - 1) * page + 3  # the leaf page's number of cells: one more than it holds
    raw[at : at + 2] = (2).to_bytes(2, "big")
    db.write_bytes(raw)
    for r, made in export_and_restore(tmp_path, db):
        assert r.returncode != 0 and "let through" not in r.stderr, r.stderr
        assert not made.exists()


def test_restore_keeps_the_replaced_store_and_refuses_when_one_is_kept(tmp_path, binary):
    v, var = exported(tmp_path, binary)
    live = var / "controller.db"
    old = sha(live)
    (var / "controller.db-wal").write_bytes(b"wal-bytes")
    r = restore(tmp_path, v, var / "export")
    assert r.returncode == 0, r.stdout + r.stderr
    # the role names the kept store by the day it ran; read it back instead of guessing the day, which
    # fails when the run crosses midnight UTC (seen 2026-12-21 in CI)
    found = sorted(var.glob("controller.db.*.before-restore"))
    assert len(found) == 1, found
    kept = found[0]
    assert sha(kept) == old
    assert Path(str(kept) + "-wal").read_bytes() == b"wal-bytes"  # moved aside, not deleted
    assert not (var / "controller.db-wal").exists()
    # a second restore the same day refuses (the kept store is never overwritten) and touches nothing;
    # if the day turned since the first restore, give the kept store today's name so it is still "the same day"
    today = var / ("controller.db." + time.strftime("%Y%m%d") + ".before-restore")
    if kept != today:
        kept.rename(today)
        Path(str(kept) + "-wal").rename(str(today) + "-wal")
        kept = today
    (var / "controller.db-wal").write_bytes(b"newer-wal")
    now = sha(live)
    r = restore(tmp_path, v, var / "export")
    assert r.returncode != 0 and "already exists" in r.stdout + r.stderr
    assert sha(live) == now and sha(kept) == old
    assert (var / "controller.db-wal").read_bytes() == b"newer-wal"  # the wal survives a refusal


def test_the_backup_manifest_lists_the_data_root_and_not_the_configuration(tmp_path, binary):
    v, var = exported(tmp_path, binary)
    r = run_role(tmp_path, ROLE, "backup", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    manifest = json.loads((var / "backup-manifest.json").read_text())
    assert manifest["paths"] == [str(var)]
    assert str(tmp_path / "etc" / "orchestration") not in json.dumps(manifest)
    assert "secrets" in manifest["note"]


def test_restore_refuses_a_foreign_database_even_with_a_matching_listing(tmp_path, binary):
    v, var = exported(tmp_path, binary)
    d = tmp_path / "foreign"
    d.mkdir(mode=0o700)
    make_store(d / "controller.db", controller=False)
    (d / "jobs.jsonl").write_text("")
    rows = [
        {"key": "controller.db", "size": (d / "controller.db").stat().st_size,
         "sha256": sha(d / "controller.db"), "tables": {"jobs": 0}},
        {"key": "jobs.jsonl", "size": 0, "sha256": sha(d / "jobs.jsonl"), "rows": 0},
    ]  # fmt: skip
    (d / "listing.jsonl").write_text("".join(json.dumps(x) + "\n" for x in rows))
    for f in d.iterdir():
        f.chmod(0o600)
    before = sha(var / "controller.db")
    r = restore(tmp_path, v, d)
    assert r.returncode != 0 and "not a sound controller database" in r.stdout + r.stderr
    assert sha(var / "controller.db") == before
    assert not list(var.glob(".*.restore"))


def test_restore_starts_the_unit_again_whatever_happened_when_asked(tmp_path, binary):
    ctl = fake_systemctl(tmp_path)
    r, v = main(tmp_path, binary, orchestration_systemctl_cli=ctl, orchestration_start=False)
    assert r.returncode == 0
    var = tmp_path / "var" / "orchestration"
    bad = tmp_path / "missing"
    bad.mkdir(mode=0o700)
    v = dict(v, orchestration_start=True)
    r = restore(tmp_path, v, bad)  # refused at the check, before the unit is touched
    assert r.returncode != 0
    assert not any(c.startswith("stop") for c in calls(tmp_path))
    make_store(var / "controller.db")
    assert run_role(tmp_path, ROLE, "export", v, env=SECRETS).returncode == 0
    (var / "export" / "jobs.jsonl").write_text("tampered\n")  # sha256 differs: refused at the check
    r = restore(tmp_path, v, var / "export")
    assert r.returncode != 0 and not any(c.startswith("stop") for c in calls(tmp_path))


def test_upgrade_records_a_bump_to_a_different_binary_and_refuses_the_rest(tmp_path, binary):
    r, v = main(tmp_path, binary)
    assert r.returncode == 0
    new = Path(fake(tmp_path / "next", "import sys\nsys.exit(0)\n"))
    ok = dict(v, orchestration_binary=str(new), orchestration_target_binary_sha256=sha(new))
    r = run_role(tmp_path, ROLE, "upgrade", ok, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    pending = json.loads(
        (tmp_path / "opt" / "hnx-orchestration" / "pending-upgrade.json").read_text()
    )
    assert pending == {"from": v["orchestration_binary_sha256"], "to": sha(new)}
    for over in (
        {"orchestration_target_binary_sha256": v["orchestration_binary_sha256"]},  # not a bump
        {"orchestration_target_binary_sha256": "x" * 64},  # not hex
        {"orchestration_target_binary_sha256": "0" * 64},  # the file does not hash to it
    ):
        r = run_role(tmp_path, ROLE, "upgrade", {**ok, **over}, env=SECRETS)
        assert r.returncode != 0, over


# ----------------------------------------------------------------------------- readiness


def test_readiness_refuses_a_binary_that_is_not_the_pin_and_passes_a_good_set(tmp_path, binary):
    v = vars_for(tmp_path, binary)
    r = run_role(tmp_path, ROLE, "readiness", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    bad = dict(v, orchestration_binary_sha256="0" * 64)
    r = run_role(tmp_path, ROLE, "readiness", bad, env=SECRETS)
    assert r.returncode != 0 and "does not hash" in r.stdout + r.stderr
    gone = dict(v, orchestration_binary=str(tmp_path / "nowhere"))
    r = run_role(tmp_path, ROLE, "readiness", gone, env=SECRETS)
    assert r.returncode != 0
    r = run_role(tmp_path, ROLE, "readiness", v, env={})  # no secrets at all
    assert r.returncode != 0
    assert not (tmp_path / "etc").exists()


# ------------------------------------------- the deploy's own proofs (LL-705 and LL-707)
MCP_UNIT = """[Service]
User=hnx-agent-triage
Group=hnx-agent-triage
IPAddressDeny=any
IPAddressAllow={allow}
SystemCallFilter=@system-service
NoNewPrivileges=yes
MemoryMax=4G
"""
LOCALHOST = "local" + "host"


class McpStand(http.server.ThreadingHTTPServer):
    """A network MCP server stand-in (streamable HTTP, JSON answers): one tool, `ping`, whose
    answer is an error when ``mode`` says so. Every call it gets is recorded."""

    def __init__(self, mode: str = "ok"):
        self.mode = mode
        self.seen: list[dict] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.seen.append(msg)
                m, i = msg.get("method"), msg.get("id")
                if m == "initialize":
                    res = {"protocolVersion": "2025-03-26", "capabilities": {}}
                elif m == "tools/list":
                    hint = {"unmarked-tool": None, "writing-tool": {"readOnlyHint": False}}.get(
                        outer.mode, {"readOnlyHint": True}
                    )
                    tool = {"name": "ping", "inputSchema": {"type": "object"}}
                    res = {"tools": [tool | ({"annotations": hint} if hint else {})]}
                elif m == "tools/call" and outer.mode == "iserror":
                    res = {
                        "isError": True,
                        "content": [{"type": "text", "text": "store unreachable"}],
                    }
                elif m == "tools/call" and outer.mode == "jsonrpc-error":
                    body = json.dumps(
                        {"jsonrpc": "2.0", "id": i, "error": {"code": -32000, "message": "no"}}
                    )
                    return self._reply(body)
                elif m == "tools/call":
                    res = {"content": [{"type": "text", "text": "pong"}]}
                else:  # a notification
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._reply(json.dumps({"jsonrpc": "2.0", "id": i, "result": res}))

            def _reply(self, body):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "s1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())

        super().__init__((LOOP, free_port()), H)
        threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def calls(self) -> list[str]:
        return [m["method"] for m in self.seen]


@pytest.fixture
def mcp_stand(request):
    s = McpStand(getattr(request, "param", "ok"))
    yield s
    s.shutdown()
    s.server_close()


def mcp_site(tmp: Path, servers: dict) -> dict:
    """An agent-units tree for the profile `triage` (template with its address filter, grants file)
    and the vars that probe it with a stand-in systemd-run that runs the command it is given."""
    base = tmp / "units"
    (base / "etc" / "systemd" / "system").mkdir(parents=True)
    allow = f"{GUEST} {GUEST}"
    (base / "etc/systemd/system/hnx-agent-triage@.service").write_text(MCP_UNIT.format(allow=allow))
    g = base / "etc" / "hnx" / "agents" / "triage"
    g.mkdir(parents=True)
    (g / "grants.json").write_text(json.dumps({"grants_version": "1.0", "servers": servers}))
    log = tmp / "run.log"
    run = fake(
        tmp / "systemd-run",
        "import json, subprocess, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "user = [a.split('=', 2)[2] for a in sys.argv[1:] if a.startswith('--property=User=')]\n"
        f"open({str(tmp / 'run.user')!r}, 'w').write(user[0] if user else 'root')\n"
        "rest = [a for a in sys.argv[1:] if not a.startswith('--')]\n"
        "sys.exit(subprocess.run(rest).returncode)\n",
    )
    return {
        "orchestration_agent_units_base": str(base),
        "orchestration_agent_probe_systemd_run": run,
        "orchestration_agent_probe_python": sys.executable,
        "orchestration_mcp_key": "triage",
    }


def http_server(url: str, kind: str = "metrics") -> dict:
    return {"kind": kind, "transport": "http", "locality": "non-local", "url": url}


def test_the_probe_makes_one_tools_call_per_granted_network_server_under_the_units_filter(
    tmp_path, mcp_stand
):
    other = McpStand()
    try:
        url = f"http://{LOCALHOST}:{mcp_stand.server_port}/mcp"
        v = mcp_site(
            tmp_path,
            {
                "metrics": http_server(url),
                "files": http_server(f"http://{LOCALHOST}:{other.server_port}/mcp", "files"),
                "local-tool": {"kind": "x", "transport": "stdio", "command": "/opt/x"},
            },
        )
        r = run_role(tmp_path, ROLE, "agent_mcp_probe", v)
        assert r.returncode == 0, r.stdout + r.stderr
        for s in (mcp_stand, other):  # one tools/call each, after tools/list picked the tool
            assert s.calls().count("tools/call") == 1, s.calls()
            assert [m["params"]["name"] for m in s.seen if m.get("method") == "tools/call"] == [
                "ping"
            ]
        argv = json.loads((tmp_path / "run.log").read_text().splitlines()[0])
        # the transient unit carries the installed template's own address and syscall properties
        assert f"--property=IPAddressAllow={GUEST} {GUEST}" in argv
        assert "--property=IPAddressDeny=any" in argv
        assert "--property=SystemCallFilter=@system-service" in argv
        assert "--property=User=hnx-agent-triage" in argv
        assert "--property=Group=hnx-agent-triage" in argv
        assert not any("MemoryMax" in a for a in argv)
        assert len((tmp_path / "run.log").read_text().splitlines()) == 1  # one unit for the profile
    finally:
        other.shutdown()
        other.server_close()


@pytest.mark.parametrize("mcp_stand", ["iserror", "jsonrpc-error"], indirect=True)
def test_an_error_answer_to_the_tools_call_fails_the_probe_naming_the_server(tmp_path, mcp_stand):
    url = f"http://{LOCALHOST}:{mcp_stand.server_port}/mcp"
    v = mcp_site(tmp_path, {"metrics": http_server(url)})
    r = run_role(tmp_path, ROLE, "agent_mcp_probe", v)
    out = r.stdout + r.stderr
    assert r.returncode != 0
    assert "metrics:" in out and "tools/call" in out and "granted network server" in out


@contextlib.contextmanager
def serving(server):
    """``server`` answering on its own thread; yields its URL's host and port."""
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    try:
        yield f"{LOCALHOST}:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def identity_servers(tmp: Path, user: str):
    """The real `hnx repo mcp` and `hnx vault mcp`, each listing only ``user``. The test cannot
    switch users, so "the owner of the connecting socket" is the user the stand-in systemd-run was
    told to run the request as (root when it was told none)."""
    repo = tmp / "mirror"
    repo.mkdir()
    git = ["/usr/bin/git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    for args in (
        ["init", "-q", "--initial-branch=master"],
        ["commit", "-q", "--allow-empty", "-m", "first"],
    ):
        subprocess.run([*git, *args], check=True)
    notes_root = tmp / "vault"
    (notes_root / "snapshot").mkdir(parents=True)
    (notes_root / "outbox").mkdir()

    def user_of(_uid):
        return (tmp / "run.user").read_text()

    def settings(module, doc):
        p = tmp / f"{module.__name__}.json"
        p.write_text(json.dumps({"listen_host": LOOP, "listen_port": 9999, **doc}))
        return dataclasses.replace(module.load_settings(p), listen_port=0)

    rs = settings(
        repo_mcp,
        {"repo": str(repo), "callers": [{"user": user, "agent": "triage", "files": ["a.md"]}]},
    )
    lane = {"findings_prefix": "agents/findings/t/", "writable": ["agents/findings/t/"]}
    vs = settings(
        notevault_mcp,
        {"root": str(notes_root), "callers": [{"user": user, "agent": "triage", "lanes": {"real": lane}}]},
    )  # fmt: skip
    with (
        serving(repo_mcp.make_server(rs, repo_mcp.RepoReader(rs, user_of=user_of))) as r,
        serving(notevault_mcp.make_server(vs, notevault_mcp.Vault(vs, user_of=user_of))) as v,
    ):
        yield {
            "repo-read": http_server(f"http://{r}/mcp", "repo-read"),
            "vault": http_server(f"http://{v}/mcp", "vault"),
        }


@pytest.mark.parametrize("mcp_stand", ["unmarked-tool", "writing-tool"], indirect=True)
def test_the_probe_never_calls_a_tool_that_is_not_marked_read_only(tmp_path, mcp_stand):
    url = f"http://{LOCALHOST}:{mcp_stand.server_port}/mcp"
    r = run_role(tmp_path, ROLE, "agent_mcp_probe", mcp_site(tmp_path, {"x": http_server(url)}))
    assert r.returncode != 0 and "no read tool" in r.stdout + r.stderr
    assert "tools/call" not in mcp_stand.calls()


def test_servers_that_know_their_callers_by_user_answer_the_probe_as_the_profiles_user(tmp_path):
    with identity_servers(tmp_path, "hnx-agent-triage") as servers:
        r = run_role(tmp_path, ROLE, "agent_mcp_probe", mcp_site(tmp_path, servers))
    out = r.stdout + r.stderr
    assert r.returncode == 0, out


def test_a_server_that_does_not_list_the_profiles_user_fails_the_probe_with_403(tmp_path):
    with identity_servers(tmp_path, "someone-else") as servers:
        r = run_role(tmp_path, ROLE, "agent_mcp_probe", mcp_site(tmp_path, servers))
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "repo-read: RuntimeError: HTTP 403" in out, out


def test_a_template_without_a_user_is_refused_rather_than_asked_as_root(tmp_path):
    v = mcp_site(tmp_path, {"metrics": http_server(f"http://{LOCALHOST}:{free_port()}/mcp")})
    unit = tmp_path / "units/etc/systemd/system/hnx-agent-triage@.service"
    unit.write_text(unit.read_text().replace("User=hnx-agent-triage\n", ""))
    r = run_role(tmp_path, ROLE, "agent_mcp_probe", v)
    assert r.returncode != 0 and "no single User= line" in r.stdout + r.stderr
    assert not (tmp_path / "run.log").exists()


def test_a_server_the_unit_cannot_reach_fails_the_probe(tmp_path):
    v = mcp_site(tmp_path, {"metrics": http_server(f"http://{LOCALHOST}:{free_port()}/mcp")})
    r = run_role(tmp_path, ROLE, "agent_mcp_probe", v)
    assert r.returncode != 0 and "metrics:" in r.stdout + r.stderr


def test_the_probe_waits_a_minute_for_a_slow_tool_server():
    """A server that asks a busy backup server answered after 22 s: three rollouts failed on 15."""
    script = yaml.safe_load((Path(ROLE) / "vars/main.yml").read_text())[
        "orchestration_agent_probe_mcp_script"
    ]
    assert [int(n) for n in re.findall(r"timeout=(\d+)", script)] == [60]


def test_a_configured_call_is_made_with_its_arguments_and_a_profile_without_network_servers_is_not_probed(
    tmp_path, mcp_stand
):
    url = f"http://{LOCALHOST}:{mcp_stand.server_port}/mcp"
    v = mcp_site(tmp_path, {"metrics": http_server(url)})
    v["orchestration_agent_probe_mcp_calls"] = {
        "metrics": {"name": "query", "arguments": {"q": "up"}}
    }
    r = run_role(tmp_path, ROLE, "agent_mcp_probe", v)
    assert r.returncode == 0, r.stdout + r.stderr
    calls_ = [m for m in mcp_stand.seen if m.get("method") == "tools/call"]
    assert [(c["params"]["name"], c["params"]["arguments"]) for c in calls_] == [
        ("query", {"q": "up"})
    ]
    assert "tools/list" not in mcp_stand.calls()
    none = tmp_path / "none"
    none.mkdir()
    v = mcp_site(none, {"local-tool": {"kind": "x", "transport": "stdio", "command": "/opt/x"}})
    r = run_role(none, ROLE, "agent_mcp_probe", v)
    assert r.returncode == 0 and not (none / "run.log").exists(), r.stdout + r.stderr


def test_the_health_probe_asks_each_profiles_servers_after_the_gateway(tmp_path):
    """agent_network_probe includes the per-profile ask: with a grants file listing a network
    server, a second transient unit follows the gateway's, carrying that server's request."""
    url = f"http://{LOCALHOST}:4100/mcp"
    v = mcp_site(tmp_path, {"metrics": http_server(url)})
    v.pop("orchestration_mcp_key")
    run = fake(
        tmp_path / "recorder",
        "import json, sys\n"
        f"open({str(tmp_path / 'rec.log')!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n",
    )
    v.update(
        {
            "orchestration_agent_probe_systemd_run": run,
            "orchestration_agent_profiles": [{"key": "triage", "gateway_key": "secret:x/y"}],
            "hnx_registry_file": str(
                registry(tmp_path, **{"llm-gateway": ("gw.example.test", 4100, "http")})
            ),
            "orchestration_gateway_id": "llm-gateway",
        }
    )
    r = run_role(tmp_path, ROLE, "agent_network_probe", v)
    assert r.returncode == 0, r.stdout + r.stderr
    rec = [json.loads(line) for line in (tmp_path / "rec.log").read_text().splitlines()]
    assert len(rec) == 2 and "/healthz" in rec[0][-4]
    assert json.loads(rec[1][-1]) == [{"id": "metrics", "url": url}]


# the notifier's timer (LL-707): enabled only once the newest finished run's answer parses
def notifier_site(tmp: Path, lines: list[str], rc: int = 0) -> dict:
    """Stand-ins for runuser (runs the command after `--`), the notifier (prints ``lines`` and
    logs whether it was asked not to notify) and a systemctl that tracks which units are enabled."""
    hnx = fake(
        tmp / "hnx",
        "import sys\n"
        f"open({str(tmp / 'hnx.log')!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        + "".join(f"print({ln!r})\n" for ln in lines)
        + f"sys.exit({rc})\n",
    )
    runuser = fake(
        tmp / "runuser",
        "import subprocess, sys\n"
        "a = sys.argv[1:]\n"
        "sys.exit(subprocess.run(a[a.index('--') + 1:]).returncode)\n",
    )
    ctl = fake(
        tmp / "systemctl",
        "import os, sys\n"
        f"log, st = {str(tmp / 'calls.log')!r}, {str(tmp / 'enabled.state')!r}\n"
        "open(log, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "on = open(st).read().split() if os.path.exists(st) else []\n"
        "c, unit = sys.argv[1], sys.argv[-1]\n"
        "if c == 'is-enabled':\n"
        "    sys.exit(0 if unit in on else 1)\n"
        "if c == 'enable':\n"
        "    open(st, 'a').write(unit + '\\n')\n",
    )
    return {
        "orchestration_verdict_notify_timer": "hnx-verdict-notify.timer",
        "orchestration_verdict_notify_hnx": hnx,
        "orchestration_verdict_notify_runuser": runuser,
        "orchestration_systemctl_cli": ctl,
    }


VERDICT_OK = ["power-health-monitor: ok (NO PAGE) run r1: NO PAGE"]


def test_the_notifiers_timer_is_enabled_after_a_verdict_parses(tmp_path):
    v = notifier_site(
        tmp_path, [*VERDICT_OK, "alert-triage: unmeasured (COULD NOT MEASURE) run r2"]
    )
    r = run_role(tmp_path, ROLE, "verdict_notify_gate", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--no-notify" in (tmp_path / "hnx.log").read_text()  # the dry pass, paging nobody
    assert "enable --now hnx-verdict-notify.timer" in calls(tmp_path)
    (tmp_path / "calls.log").unlink()
    r = run_role(tmp_path, ROLE, "verdict_notify_gate", v)  # converged: nothing more is enabled
    assert r.returncode == 0 and not any(c.startswith("enable") for c in calls(tmp_path)), r.stdout


@pytest.mark.parametrize(
    "lines,rc",
    [
        (["power-health-monitor: unmeasured (no verdict) run r1 ended done but its answer has no `VERDICT:` line"], 0),
        ([*VERDICT_OK, "alert-triage: unmeasured (no run) no finished run of this agent is held"], 0),
        (VERDICT_OK, 100),  # the controller could not be read
    ],
)  # fmt: skip
def test_the_notifiers_timer_is_not_enabled_when_the_newest_runs_answer_does_not_parse(
    tmp_path, lines, rc
):
    v = notifier_site(tmp_path, lines, rc)
    r = run_role(tmp_path, ROLE, "verdict_notify_gate", v)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "is not enabled" in out and "run this play again" in out
    assert not any(c.startswith("enable") for c in calls(tmp_path)), calls(tmp_path)


def test_units_yml_gates_the_timer_behind_the_dry_pass_and_a_site_without_one_is_untouched(
    tmp_path, binary, stand
):
    ctl_args = {
        "orchestration_start": True,
        "ansible_host": LOOP,
        "orchestration_bind": LOOP,
        "orchestration_port": stand.server_port,
    }
    # no timer named: the role asks systemd about the controller's unit only
    site = notifier_site(tmp_path, ["a: unmeasured (no verdict) x"])
    plain = {k: v for k, v in site.items() if k == "orchestration_systemctl_cli"}
    r = run_role(
        tmp_path, ROLE, "main", vars_for(tmp_path, binary, **ctl_args, **plain), env=SECRETS
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "hnx.log").exists()
    # a timer named and an unparseable answer: the play fails, the controller's unit is up, the timer is not enabled
    r = run_role(
        tmp_path, ROLE, "main", vars_for(tmp_path, binary, **ctl_args, **site), env=SECRETS
    )
    assert r.returncode != 0 and "hnx-verdict-notify.timer is not enabled" in r.stdout + r.stderr
    assert not any(
        "hnx-verdict-notify.timer" in c for c in calls(tmp_path) if c.startswith("enable")
    )
    assert "start hnx-orchestrator.service" in calls(tmp_path)


# ----------------------------------------------------------------------------- the migration gate
STEP = "add column jobs.acceptance"


def gated_binary(tmp: Path, version: str) -> Path:
    """A controller stand-in for the gate's tests: ``check`` succeeds on an existing configuration
    unless ``check.fails`` exists; ``db-status --db PATH`` answers with what ``status.rc`` holds (0
    current, 3 a pending step on stdout, ``unknown`` as a binary from before db-status does, anything
    else cannot tell, with a reason on stderr); ``serve --migrate-only`` fails while ``migrate.fails``
    exists and otherwise leaves the database current, unless ``migrate.noop`` exists. Every call is
    logged, with its arguments, to calls.log, and with its release to releases.log."""
    p = tmp / f"controller-{version}"
    fake(
        p,
        f"# release {version}\n"
        "import os, sys\n"
        f"tmp = {str(tmp)!r}\n"
        "a = sys.argv[1:]\n"
        "open(tmp + '/calls.log', 'a').write('controller ' + ' '.join(a) + '\\n')\n"
        f"open(tmp + '/releases.log', 'a').write({version!r} + ' ' + a[0] + '\\n')\n"
        "if a[0] == 'check':\n"
        "    if os.path.exists(tmp + '/check.fails'):\n"
        "        print('profile agent-a: the check refused it'); sys.exit(1)\n"
        "    sys.exit(0 if os.path.isfile(a[2]) else 1)\n"
        "if a[0] == 'db-status':\n"
        "    said = open(tmp + '/status.rc').read() if os.path.exists(tmp + '/status.rc') else '0'\n"
        "    if said == 'unknown':\n"
        "        sys.stderr.write('controller: unknown command \"db-status\"\\n'); sys.exit(2)\n"
        "    rc = int(said)\n"
        f"    print({STEP!r} if rc == 3 else 'current')\n"
        "    if rc not in (0, 3):\n"
        "        sys.stderr.write('the database is not one this binary can judge\\n')\n"
        "    sys.exit(rc)\n"
        "if a[0] == 'serve' and '--migrate-only' in a:\n"
        "    if os.path.exists(tmp + '/migrate.fails'):\n"
        "        sys.stderr.write('the migration was refused\\n'); sys.exit(1)\n"
        "    if not os.path.exists(tmp + '/migrate.noop'):\n"
        "        open(tmp + '/status.rc', 'w').write('0')\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n",
    )
    return p


class Gate:
    """A site that has run release A and holds a database, about to be given release B."""

    def __init__(self, tmp: Path, **kw):
        self.tmp = tmp
        self.a = gated_binary(tmp, "a")
        self.b = gated_binary(tmp, "b")
        self.kw = kw
        self.v = vars_for(tmp, self.a, orchestration_systemctl_cli=fake_systemctl(tmp), **kw)

    def run(self, binary: Path, check: bool = False, **over):
        v = {
            **self.v,
            "orchestration_binary": str(binary),
            "orchestration_binary_sha256": sha(binary),
            **over,
        }
        return run_role(self.tmp, ROLE, "main", v, env=SECRETS, check=check)

    def deployed(self, **over):
        r = self.run(self.a, **over)
        assert r.returncode == 0, r.stdout + r.stderr
        (self.tmp / "var" / "orchestration" / "controller.db").write_bytes(b"db")
        (self.tmp / "calls.log").unlink(missing_ok=True)

    def release(self) -> str:
        return os.path.realpath(self.tmp / "opt" / "hnx-orchestration" / "current").rsplit("/", 1)[
            -1
        ]

    def controller_calls(self, word: str | None = None) -> list[str]:
        return [
            c
            for c in calls(self.tmp)
            if c.startswith("controller ") and (word is None or c.split()[1] == word)
        ]

    def state(self) -> dict:
        """What the running controller would restart with: the link, the unit, every file of the
        configuration directory with its mode, and whether a copy or a swap was left behind."""
        etc = self.tmp / "etc"
        files = {
            str(p.relative_to(etc)): (
                p.stat().st_mode & 0o7777,
                p.read_bytes() if p.is_file() else b"",
            )
            for p in etc.rglob("*")
        }
        unit = self.tmp / "units" / "hnx-orchestrator.service"
        return {
            "release": self.release(),
            "files": files,
            "unit": unit.read_text(),
            "copy left": (self.tmp / "opt" / "hnx-orchestration" / "pre-migration-config").exists(),
        }

    def releases(self) -> set[str]:
        return {p.name for p in (self.tmp / "opt" / "hnx-orchestration" / "releases").iterdir()}

    def moves(self) -> list[str]:
        return [
            c.split()[0] for c in calls(self.tmp) if c.split()[0] in ("stop", "start", "restart")
        ]


def test_the_gate_leaves_a_run_alone_when_no_migration_is_needed(tmp_path):
    g = Gate(tmp_path)
    g.deployed()
    r = g.run(g.b)
    assert r.returncode == 0, r.stdout + r.stderr
    assert g.release() == sha(g.b)[:16]
    asked = g.controller_calls("db-status")
    assert len(asked) == 1 and asked[0].endswith(
        f"db-status --db {tmp_path}/var/orchestration/controller.db"
    ), asked
    assert g.controller_calls("serve") == []
    r = g.run(g.b)  # converged: asks again, changes nothing
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr


def test_the_first_deploy_has_no_database_to_ask_about(tmp_path):
    g = Gate(tmp_path)
    r = g.run(g.a)
    assert r.returncode == 0, r.stdout + r.stderr
    assert g.controller_calls("db-status") == []


def test_a_needed_migration_with_the_flag_off_changes_nothing(tmp_path, stand):
    g = Gate(tmp_path, orchestration_start=True, ansible_host=LOOP, orchestration_bind=LOOP, orchestration_port=stand.server_port)  # fmt: skip
    g.deployed()
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    (tmp_path / "status.rc").write_text("3")
    r = g.run(g.b)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and STEP in out and "orchestration_migrate=true" in out, out
    assert g.release() == sha(g.a)[:16]  # the link was not switched
    assert (tmp_path / "units" / "hnx-orchestrator.service").read_text() == unit
    assert [c for c in calls(tmp_path) if c.split()[0] in ("stop", "restart", "start")] == []
    assert g.controller_calls("serve") == []
    # the same with the flag spelled as a string, as -e passes it
    r = g.run(g.b, orchestration_migrate="false")
    assert r.returncode != 0 and g.release() == sha(g.a)[:16]


def test_a_needed_migration_with_the_flag_on_stops_migrates_and_starts_on_the_new_release(
    tmp_path, stand
):
    g = Gate(tmp_path, orchestration_start=True, ansible_host=LOOP, orchestration_bind=LOOP, orchestration_port=stand.server_port)  # fmt: skip
    g.deployed()
    (tmp_path / "status.rc").write_text("3")
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert g.release() == sha(g.b)[:16]
    unit = "hnx-orchestrator.service"
    seen = [c for c in calls(tmp_path) if c.split()[0] in ("stop", "start", "restart") or c.startswith("controller serve")]  # fmt: skip
    assert seen[0] == f"stop {unit}" and seen[1].startswith("controller serve --config"), seen
    assert seen[-1] == f"start {unit}" and not any(c.startswith("restart") for c in seen), seen
    serve = g.controller_calls("serve")[0].split()
    assert serve[4:6] == ["--migrate-only", "--migrate-backup"], serve
    backup = serve[6]
    assert backup.startswith(f"{tmp_path}/var/orchestration/export/migrate-") and backup.endswith(".bak"), backup  # fmt: skip
    assert serve[3] == f"{tmp_path}/etc/orchestration/controller.yaml", (
        serve
    )  # the accepted configuration, as the unit runs it
    # a run after it is converged and asks nothing it must act on
    (tmp_path / "status.rc").write_text("0")
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout


def test_a_failed_migration_leaves_the_old_release_and_fails_the_play(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    before = g.state()
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "migrate.fails").write_text("")
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "the migration failed" in out and "the migration was refused" in out, out  # fmt: skip
    assert "The controller is up" in out and "configuration is back" in out, out
    assert (
        g.state() == before
    )  # the link never moved; the configuration and the unit are the old ones
    assert g.moves() == ["stop", "start"], g.moves()


def running_gate(tmp_path: Path, stand, **kw) -> Gate:
    """A Gate whose release A runs under the fake service manager and answers /healthz."""
    g = Gate(
        tmp_path, orchestration_start=True, ansible_host=LOOP, orchestration_bind=LOOP,
        orchestration_port=stand.server_port, **kw,
    )  # fmt: skip
    g.deployed()
    return g


def test_a_refused_check_with_a_migration_pending_changes_nothing_that_is_left(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    before = g.state()
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "check.fails").write_text("")
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "failed before the migration" in out, out
    assert "the check refused it" in out and "No migration was run" in out, out
    assert g.state() == before
    assert "stop" not in g.moves() and g.controller_calls("serve") == []
    # what checked was the incoming release's own binary, while current still named the old one
    assert "b check" in (tmp_path / "releases.log").read_text().splitlines()


def test_a_start_that_fails_after_a_failed_migration_is_told_with_both_reasons(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    before = g.state()
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "migrate.fails").write_text("")
    (tmp_path / "start.fails").write_text("")
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "the migration was refused" in out, out
    assert "Starting the controller failed" in out and "the start was refused" in out, out
    assert "The controller is up" not in out
    assert g.state() == before


def test_a_migration_that_does_not_leave_the_database_current_does_not_move_the_link(
    tmp_path, stand
):
    g = running_gate(tmp_path, stand)
    before = g.state()
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "migrate.noop").write_text("")
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "does not report the database current" in out, out
    assert "unchanged by design" not in out
    assert g.state() == before


def test_a_failure_after_the_migration_starts_the_new_release_and_keeps_its_configuration(
    tmp_path, stand
):
    g = running_gate(tmp_path, stand)
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "start.fails").write_text("")
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "failed after the database was migrated" in out, out
    assert "the start was refused" in out, out
    assert g.release() == sha(g.b)[:16] and not g.state()["copy left"]
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["concurrency"] == 3


def half_finished(g: Gate) -> None:
    """current names release B over a database that B has yet to migrate (an older role left this)."""
    (g.tmp / "status.rc").write_text("3")
    assert g.run(g.b).returncode != 0  # the copy lands, the gate refuses
    link = g.tmp / "opt" / "hnx-orchestration" / "current"
    link.unlink()
    link.symlink_to(link.parent / "releases" / sha(g.b)[:16])


def test_a_half_finished_site_is_told_so_and_a_failed_rerun_does_not_start_it(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    half_finished(g)
    before = g.state()
    r = g.run(g.b)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "already names this release" in out, out
    assert "Nothing was changed" not in out
    assert g.state() == before
    (tmp_path / "migrate.fails").write_text("")
    (tmp_path / "calls.log").unlink()
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "already names the incoming release" in out, out
    assert "Nothing was changed" not in out and "No start was tried" in out, out
    assert g.moves() == ["stop"], g.moves()
    assert g.state() == before
    # and once the migration works, the rerun finishes the site
    (tmp_path / "migrate.fails").unlink()
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert g.release() == sha(g.b)[:16] and g.moves()[-1] == "start"


def test_a_rerun_after_an_interrupted_migration_puts_back_the_copy_it_left(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    before = g.state()
    etc = tmp_path / "etc" / "orchestration"
    copy = tmp_path / "opt" / "hnx-orchestration" / "pre-migration-config"
    subprocess.run(["cp", "-a", str(etc), str(copy)], check=True)
    copy.chmod(0o700)
    (etc / "controller.yaml").write_text("half written by the interrupted run\n")
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "migrate.fails").write_text("")
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode != 0, r.stdout + r.stderr
    assert g.state() == before


def test_a_copy_an_interrupted_run_left_is_dropped_by_a_run_without_a_migration(tmp_path):
    g = Gate(tmp_path)
    g.deployed()
    copy = tmp_path / "opt" / "hnx-orchestration" / "pre-migration-config"
    copy.mkdir(mode=0o700)
    r = g.run(g.a)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not copy.exists()


def refused_releases(g: Gate, *names: str) -> list[str]:
    """Each is copied to the host and refused at the gate: a release newer than A on disk."""
    (g.tmp / "status.rc").write_text("3")
    out = []
    for n in names:
        binary = gated_binary(g.tmp, n)
        assert g.run(binary).returncode != 0
        out.append(sha(binary)[:16])
    return out


@pytest.mark.parametrize("keep", [0, 2])
def test_pruning_never_removes_the_release_that_was_current(tmp_path, stand, keep):
    g = running_gate(tmp_path, stand, orchestration_keep_releases=keep)
    a, b = sha(g.a)[:16], sha(g.b)[:16]
    refused = refused_releases(g, "c", "d", "e")
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode == 0, r.stdout + r.stderr
    kept = {a, b} | set(refused[len(refused) - max(keep - 1, 0) :])
    assert g.releases() == kept, (g.releases(), a, b, refused)
    r = g.run(g.b)  # the next run, where current named B from the start
    assert r.returncode == 0, r.stdout + r.stderr
    if keep:  # converged: the release to roll back to is still there
        assert "changed=0" in r.stdout and a in g.releases(), (r.stdout, g.releases())
    else:  # none kept besides the current one
        assert g.releases() == {b}


def test_nothing_is_pruned_until_the_unit_is_up_on_the_new_release(tmp_path, stand):
    g = running_gate(tmp_path, stand, orchestration_keep_releases=0)
    refused = refused_releases(g, "c", "d")
    (tmp_path / "status.rc").write_text("0")
    (tmp_path / "start.fails").write_text("")
    r = g.run(g.b)
    assert r.returncode != 0, r.stdout + r.stderr
    assert g.releases() == {sha(g.a)[:16], sha(g.b)[:16], *refused}


def test_a_binary_without_db_status_is_deployed_only_when_the_site_says_so(tmp_path, stand):
    g = running_gate(tmp_path, stand)
    before = g.state()
    (tmp_path / "status.rc").write_text("unknown")
    r = g.run(g.b, orchestration_migrate=True)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "orchestration_accept_no_db_status=true" in out, out
    assert g.state() == before
    r = g.run(g.b, orchestration_accept_no_db_status=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "was NOT asked" in r.stdout and g.release() == sha(g.b)[:16]
    assert g.controller_calls("serve") == []


@pytest.mark.parametrize("said", ["1", "2"])
def test_the_opt_out_accepts_no_other_failure_to_tell(tmp_path, said):
    g = Gate(tmp_path)
    g.deployed()
    (tmp_path / "status.rc").write_text(said)
    r = g.run(g.b, orchestration_accept_no_db_status=True)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "could not tell" in out, out
    assert "orchestration_accept_no_db_status" not in out
    assert g.release() == sha(g.a)[:16]


def test_a_binary_that_cannot_be_executed_is_refused_with_why(tmp_path):
    g = Gate(tmp_path)
    g.deployed()
    broken = tmp_path / "controller-broken"
    broken.write_text("#!" + str(tmp_path / "no-such-interpreter") + "\n")
    r = g.run(broken, orchestration_accept_no_db_status=True)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "could not tell" in out, out
    why = out.split("could not tell")[1]  # the module's own message: nothing reached stderr
    assert "Error executing command" in why or "No such file" in why, out
    assert g.release() == sha(g.a)[:16]


def test_a_database_the_binary_cannot_judge_is_never_taken_for_current(tmp_path):
    g = Gate(tmp_path)
    g.deployed()
    for rc in ("1", "2", "7"):
        (tmp_path / "status.rc").write_text(rc)
        r = g.run(g.b, orchestration_migrate=True)
        out = r.stdout + r.stderr
        assert r.returncode != 0 and "could not tell" in out and f"db-status exited {rc}" in out, (
            out
        )
        assert g.release() == sha(g.a)[:16]
    assert g.controller_calls("serve") == []


def test_check_mode_reports_a_pending_migration_and_changes_nothing(tmp_path):
    g = Gate(tmp_path)
    g.deployed()
    # the incoming binary is not on the host yet: said honestly, nothing asked
    r = g.run(g.b, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "cannot be told" in r.stdout and g.controller_calls("db-status") == []
    assert not (tmp_path / "opt" / "hnx-orchestration" / "releases" / sha(g.b)[:16] / "controller").exists()  # fmt: skip
    # once it is there (an earlier run copied it, the migration refused), check mode asks
    (tmp_path / "status.rc").write_text("3")
    assert g.run(g.b).returncode != 0  # the copy lands, the gate refuses
    assert g.release() == sha(g.a)[:16]
    (tmp_path / "calls.log").unlink(missing_ok=True)
    before = g.state()
    r = g.run(g.b, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "needs a migration" in r.stdout and STEP in r.stdout and "refuses until orchestration_migrate" in r.stdout  # fmt: skip
    r = g.run(g.b, check=True, orchestration_migrate=True, orchestration_concurrency=3)
    assert r.returncode == 0 and "migrates it behind a new backup" in r.stdout, r.stdout
    assert g.state() == before
    assert g.release() == sha(g.a)[:16] and g.controller_calls("serve") == []


def test_upgrade_accepts_the_pinned_binary_only_to_migrate_and_only_when_a_migration_is_pending(
    tmp_path,
):
    g = Gate(tmp_path)
    g.deployed()
    same = {
        **g.v,
        "orchestration_target_binary_sha256": sha(g.a),
        "orchestration_binary": str(g.a),
    }

    def up(**over):
        return run_role(tmp_path, ROLE, "upgrade", {**same, **over}, env=SECRETS)

    record = tmp_path / "opt" / "hnx-orchestration" / "pending-upgrade.json"
    (tmp_path / "status.rc").write_text("3")
    r = up()  # the flag is off: the target is still refused as not a bump
    assert r.returncode != 0 and not record.exists(), r.stdout + r.stderr
    r = up(
        orchestration_migrate=True
    )  # pending and allowed: recorded, as a bump to the same binary
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(record.read_text()) == {"from": sha(g.a), "to": sha(g.a)}
    record.unlink()
    (tmp_path / "status.rc").write_text("0")  # nothing pending: refused, whatever the flag
    r = up(orchestration_migrate=True)
    assert r.returncode != 0 and "nothing to upgrade" in r.stdout + r.stderr and not record.exists()
    (tmp_path / "status.rc").write_text("1")  # cannot tell: refused too
    r = up(orchestration_migrate=True)
    assert r.returncode != 0 and not record.exists()


def stop_flag(db: Path) -> None:
    with contextlib.closing(sqlite3.connect(db)) as con, con:
        con.execute("CREATE TABLE fleet_stop (id INTEGER PRIMARY KEY, since TEXT)")
        con.execute("INSERT INTO fleet_stop VALUES (1, 'then')")


def test_a_restore_does_not_start_a_fleet_stopped_by_its_flag(tmp_path, binary):
    v, var = exported(tmp_path, binary)
    live = var / "controller.db"
    stop_flag(live)
    before = sha(live)
    r = restore(tmp_path, v, var / "export")  # taken before the stop
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "this restore would start it" in out, out
    assert sha(live) == before and not list(var.glob(".*.restore"))
    assert not list(var.glob("controller.db.*"))
    stop = tmp_path / "etc" / "fleet-stop" / "stop"
    stop.write_text("")  # it holds through the restore
    r = restore(tmp_path, v, var / "export")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "the stop file alone holds the fleet now" in r.stdout and stop.is_file()


@pytest.mark.parametrize(
    ("declared", "setting", "refused"),
    [
        (None, "/etc/hnx-fleet-stop", False),
        (None, "/etc/other-stop", True),  # the UPS plan would take the default
        (None, "", False),  # the stop is off, and nothing says otherwise
        ("/etc/hnx-fleet-stop", "", True),  # the row counts on a stop that is off
        ("/etc/other-stop", "/etc/other-stop", False),
        ("/etc/other-stop", "/etc/hnx-fleet-stop", True),
        ("", "", False),
    ],
)
def test_the_registry_row_names_the_same_stop_directory(
    tmp_path, binary, declared, setting, refused
):
    row = {"capability": "orchestration", "host": "runtime-core"}
    if declared is not None:
        row["fleet_stop_dir"] = declared
    registry = tmp_path / "stop-registry.yml"
    registry.write_text(yaml.safe_dump({"services": {"orchestrator": row}}))
    v = {**vars_for(tmp_path, binary), "orchestration_fleet_stop_dir": setting}
    v["hnx_registry_file"] = str(registry)
    r = run_role(tmp_path, ROLE, "validate", v, env=SECRETS)
    assert (r.returncode != 0) is refused, r.stdout + r.stderr
    assert ("do not name the same stop directory" in " ".join(r.stdout.split())) is refused


# ----------------------------------------------------------------------------- running jobs are waited for
JOB = "example-job-one.service"
ASK = "list-units --no-legend --plain --state=running,activating example-job*.service other.service"
# the pause between two questions is the role's own 10 s; a test does not sit through it
WAIT = {
    "orchestration_job_wait_units": ["example-job*.service", "other.service"],
    "orchestration_job_wait_pause_s": 0,
}


def asked(tmp_path) -> list[str]:
    """What was asked about the jobs and what was done to a unit, in order."""
    return [
        c for c in calls(tmp_path) if c.split()[0] in ("list-units", "stop", "start", "restart")
    ]


def test_a_restart_asks_first_and_a_first_start_or_a_reload_does_not(tmp_path, binary, stand):
    (tmp_path / "job.running").write_text(JOB)
    run = started(tmp_path, binary, stand, **WAIT)  # a first start beside a running job
    assert not any(c.startswith("list-units") for c in calls(tmp_path))
    token = dict(SECRETS, HNX_SECRET_ORCHESTRATION_STATUS_TOKEN="Z" * 40)
    r, moved = run(secrets=token)  # a reload ends no job
    assert r.returncode == 0 and moved == ["reload"], r.stdout + r.stderr
    assert not any(c.startswith("list-units") for c in calls(tmp_path))
    (tmp_path / "job.running").unlink()
    r, _ = run(secrets=token, orchestration_concurrency=3)
    assert r.returncode == 0, r.stdout + r.stderr
    assert asked(tmp_path) == [ASK, "restart hnx-orchestrator.service"]


def test_no_unit_named_means_nobody_is_asked(tmp_path, binary, stand):
    run = started(tmp_path, binary, stand)
    (tmp_path / "job.running").write_text(JOB)
    r, moved = run(orchestration_concurrency=3)
    assert r.returncode == 0 and moved == ["restart"], r.stdout + r.stderr
    assert not any(c.startswith("list-units") for c in calls(tmp_path))


def test_a_job_that_ends_during_the_wait_is_followed_by_the_restart(tmp_path, binary, stand):
    run = started(tmp_path, binary, stand, **WAIT)
    (tmp_path / "job.running").write_text(JOB)
    (tmp_path / "job.asks").write_text("2")
    r, _ = run(orchestration_concurrency=3)
    assert r.returncode == 0, r.stdout + r.stderr
    assert asked(tmp_path) == [ASK, ASK, ASK, "restart hnx-orchestrator.service"]


@pytest.mark.parametrize("wait,asks", [(0, 1), (20, 3)])
def test_a_job_that_stays_fails_the_run_and_the_restart_stays_owed(
    tmp_path, binary, stand, wait, asks
):
    run = started(tmp_path, binary, stand, orchestration_job_wait_s=wait, **WAIT)
    (tmp_path / "job.running").write_text(JOB)
    r, _ = run(orchestration_concurrency=3)
    out = " ".join(r.stdout.split())
    assert r.returncode != 0 and f"still running after waiting {wait} s: {JOB}." in out, out
    assert "Nothing was stopped; the next run does what is owed." in out, out
    assert asked(tmp_path) == [ASK] * asks
    assert owed(tmp_path) == ["restart-pending"]
    (tmp_path / "job.running").unlink()
    r, moved = run(orchestration_concurrency=3)
    assert r.returncode == 0 and moved == ["restart"], r.stdout + r.stderr
    assert owed(tmp_path) == []


def test_a_systemctl_error_is_not_read_as_no_job(tmp_path, binary, stand):
    run = started(tmp_path, binary, stand, **WAIT)
    (tmp_path / "list-units.fails").touch()
    r, moved = run(orchestration_concurrency=3)
    out = " ".join(r.stdout.split())
    assert r.returncode != 0 and moved == [], out
    assert "could not say whether a job runs (no connection to the service manager)" in out, out
    assert "Nothing was stopped" in out and asked(tmp_path) == [ASK]
    assert owed(tmp_path) == ["restart-pending"]


def test_a_dry_run_asks_once_and_a_running_job_does_not_fail_it(tmp_path, binary, stand):
    v = vars_for(
        tmp_path, binary, orchestration_start=True,
        orchestration_systemctl_cli=fake_systemctl(tmp_path), ansible_host=LOOP,
        orchestration_bind=LOOP, orchestration_port=stand.server_port, **WAIT,
    )  # fmt: skip
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "opt" / "hnx-orchestration" / "restart-pending").touch()
    (tmp_path / "job.running").write_text(JOB)
    (tmp_path / "calls.log").unlink()
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert asked(tmp_path) == [ASK]


def test_a_job_that_stays_stops_a_migration_before_anything_is_stopped(tmp_path, stand):
    g = running_gate(tmp_path, stand, orchestration_job_wait_s=0, **WAIT)
    before = g.state()
    (tmp_path / "status.rc").write_text("3")
    (tmp_path / "job.running").write_text(JOB)
    r = g.run(g.b, orchestration_migrate=True, orchestration_concurrency=3)
    out = " ".join(r.stdout.split())
    assert r.returncode != 0 and JOB in out and "Nothing was stopped" in out, out
    assert "No migration was run" in out and "The controller is up" in out, out
    assert "stop" not in g.moves() and g.controller_calls("serve") == []
    assert g.state() == before
    (tmp_path / "job.running").unlink()
    (tmp_path / "calls.log").unlink()
    r = g.run(g.b, orchestration_migrate=True)
    assert r.returncode == 0, r.stdout + r.stderr
    seen = [c.split()[0] for c in asked(tmp_path)]
    assert seen[:2] == ["list-units", "stop"] and g.release() == sha(g.b)[:16], seen


def test_a_unit_pattern_systemctl_could_read_otherwise_is_refused(tmp_path, binary):
    good = [["example-job@*.service"], ["*.job", "a_b-c.timer", "name"]]
    bad = [["--all"], ["-x.service"], ["a b"], ["a;b"], ["job."], ["job@"], [""], ["a\nb"],
           "example.service", [7]]  # fmt: skip
    cases = [{"orchestration_job_wait_units": u} for u in good + bad]
    cases.append({"orchestration_job_wait_s": -1})
    got = run_cases(tmp_path, ROLE, "validate", vars_for(tmp_path, binary), cases)
    assert [failed for failed, _ in got] == [False] * len(good) + [True] * (len(bad) + 1), got
