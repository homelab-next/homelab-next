# SPDX-License-Identifier: Apache-2.0
"""Role ``agent_ops`` (modules/agent-ops), run on localhost against fakes (CI is unprivileged): main
installs the settings, the secrets (one owner-only file), the schema, the profiles and the units,
and a second run is ``changed=0``; a missing setting is refused by name; health and readiness pass
and fail on their conditions; remove takes what was placed and leaves the lake alone; a site that
selects no host gets nothing."""

from __future__ import annotations

import grp
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import ANSIBLE, fake, run_role

from homelabnext.agent_ops.settings import load_env, load_settings

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "agent-ops"
ROLE = str(MODULE / "roles" / "agent_ops")
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
SECRETS = {
    "HNX_SECRET_AGENT_OPS_LAKE_PASSWORD": "lake" * 4,
    "HNX_SECRET_AGENT_OPS_TELEMETRY_KEY": "tele" * 4,
    "HNX_SECRET_AGENT_OPS_READ_TOKEN": "read" * 4,
    "HNX_SECRET_AGENT_OPS_EVENTS_PASSWORD": "even" * 4,
}


def at(scheme: str, host: str, port: int | str | None = None) -> str:
    """An address made of its parts (rendered and judged, never dialled)."""
    return f"{scheme}://{host}" + ("" if port is None else f":{port}")


HOST = "bus.example.com"
BUS = at("tls", HOST, 4222)
PLAIN = ".".join(["192", "0", "2", "7"])  # documentation range
REQUIRED = [
    "logical_id", "lake_domain", "lake_warehouse", "lake_catalog", "gateway_url",
    "controller_url", "events_stream", "events_subject_prefix", "events_url", "measure_from",
    "profiles_src",
]  # fmt: skip


def role_vars(tmp: Path, **kw) -> dict:
    out = {
        "logical_id": "agent-ops",
        "lake_domain": "lab.example.com",
        "lake_warehouse": "wh",
        "lake_catalog": "cat",
        "gateway_url": "https://gateway.example.com",
        "controller_url": "https://jobs.example.com",
        "events_stream": "events",
        "events_subject_prefix": "homelabnext",
        "events_url": BUS,
        "measure_from": "2026-01-01",
        "profiles_src": str(tmp / "profiles"),
        "user": USER,
        "group": GROUP,
        "root_owner": USER,
        "config_dir": str(tmp / "etc" / "modules" / "ops"),
        "broker_state_root": str(tmp / "broker"),
        "hnx_bin": str(tmp / "bin" / "hnx"),
        "as_service_user": [],
        "systemctl_cli": str(tmp / "bin" / "systemctl"),
        "unit_dir": str(tmp / "units"),
        "last_run_dir": str(tmp / "last-run"),
        "last_run_group": GROUP,
        "last_run_writer": str(tmp / "libexec" / "hnx-last-run"),
        **kw,
    }
    return {f"agent_ops_{k}": v for k, v in out.items() if v is not None}


def systemctl(tmp: Path, active: bool = True) -> None:
    fake(
        tmp / "bin" / "systemctl",
        'import sys\nif "--version" in sys.argv:\n    print("systemd 257 (257.1)")\n'
        f'elif "is-active" in sys.argv:\n    sys.exit({0 if active else 3})\n',
    )


@pytest.fixture
def host(tmp_path: Path) -> Path:
    """The broker's audit folder, the controller's profiles, and an ``hnx`` that is this
    checkout's but for ``ensure-tables``, which it only notes (there is no lake)."""
    (tmp_path / "broker" / "state" / "audit").mkdir(parents=True)
    for name in ("profiles", "bin", "units"):
        (tmp_path / name).mkdir()
    (tmp_path / "profiles" / "triage.yaml").write_text("agent_key: triage\n")
    hnx = tmp_path / "bin" / "hnx"
    hnx.write_text(
        f'#!/bin/sh\n[ "$2" = ensure-tables ] && echo "$@" >> "{tmp_path}/ensured" && exit 0\n'
        f'export PYTHONPATH="{ROOT}"\nexec "{sys.executable}" -m homelabnext.cli "$@"\n'
    )
    hnx.chmod(0o755)
    systemctl(tmp_path)
    return tmp_path


def run(tmp: Path, hook: str, verbose: bool = False, **over):
    return run_role(tmp, ROLE, hook, role_vars(tmp, **over), env=SECRETS, verbose=verbose)


def installed(tmp: Path, **over):
    r = run(tmp, "main", **over)
    assert r.returncode == 0, r.stdout + r.stderr
    return r


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_main_installs_and_a_second_run_changes_nothing(host):
    installed(host)
    etc = host / "etc" / "modules" / "ops"
    cfg = load_settings(etc / "agent-ops.yml")  # the command's own loader
    assert cfg.profiles_dir == etc / "profiles" and cfg.env_file == etc / "secrets.env"
    assert cfg.broker_audit == host / "broker" / "state" / "audit"
    assert cfg.limits.binding_from is None and cfg.tlp == "red"
    assert (cfg.schema_dir / "spans.v1.json").is_file()
    assert (etc / "profiles" / "triage.yaml").is_file()
    for path, want in (
        (etc, 0o750),
        (etc / "profiles", 0o750),
        (etc / "agent-ops.yml", 0o640),
        (etc / "profiles" / "triage.yaml", 0o640),
        (etc / "secrets.env", 0o400),
    ):
        assert mode(path) == want, path
        assert (path.owner(), path.group()) == (USER, GROUP), path
    assert mode(etc.parent) == 0o755, "other modules' too"
    assert (host / "ensured").read_text().startswith("agent-ops ensure-tables --config ")
    again = installed(host)
    assert "changed=0" in again.stdout, again.stdout


def test_the_secrets_are_in_one_owner_only_file_and_in_no_log(host):
    r = installed(host)
    loud = run(host, "main", verbose=True)
    assert loud.returncode == 0
    env: dict[str, str] = {}
    load_env(host / "etc" / "modules" / "ops" / "secrets.env", env)
    assert env == SECRETS | {"HNX_ENDPOINT_EVENTS": BUS}
    for value in SECRETS.values():
        assert value not in r.stdout + r.stderr + loud.stdout + loud.stderr
        holding = [
            p.name
            for root in (host / "etc", host / "units", host / "libexec")
            for p in root.rglob("*")
            if p.is_file() and value in p.read_text(errors="replace")
        ]
        assert holding == ["secrets.env"]


def test_the_secrets_belong_to_the_user_the_checks_run_as():
    """A module's checks never run as root: with a file of root's they could measure nothing."""
    tasks = yaml.safe_load((Path(ROLE) / "tasks" / "config.yml").read_text())
    args = tasks[0]["ansible.builtin.template"]
    assert (args["owner"], args["mode"]) == ("{{ agent_ops_user }}", "0400")


def test_the_unit_is_hardened(host):
    installed(host)
    unit = (host / "units" / "hnx-agent-ops.service").read_text().splitlines()
    for line in (
        f"User={USER}",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivatePIDs=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "SystemCallFilter=@system-service",
        f"TemporaryFileSystem={host / 'broker'}:ro",
        f"BindReadOnlyPaths={host / 'broker' / 'state' / 'audit'}",
    ):
        assert line in unit, line
    hidden = next(x for x in unit if x.startswith("InaccessiblePaths="))
    assert "-/etc/hnx-broker " in hidden and "-/run/hnx-broker " in hidden
    assert not any(x.startswith(("ReadWritePaths=", "EnvironmentFile=")) for x in unit)
    assert f"ExecStart={host}/bin/hnx agent-ops collect --config {host}/etc/modules/ops/agent-ops.yml" in unit  # fmt: skip
    timer = (host / "units" / "hnx-agent-ops.timer").read_text()
    assert "OnCalendar=*-*-* *:0/10:00 UTC" in timer and "OnUnitActiveSec" not in timer


@pytest.mark.parametrize("name", REQUIRED)
def test_validate_refuses_each_missing_setting_by_name(host, name):
    assert run(host, "validate").returncode == 0
    r = run(host, "validate", **{name: None})
    assert r.returncode != 0 and f"agent_ops_{name} is required" in r.stdout, r.stdout


@pytest.mark.parametrize(
    "over",
    [{"user": "root"}, {"tlp": "clear"}, {"measure_from": "soon"}, {"oncalendar": "daily"}],
)
def test_validate_refuses_what_cannot_be_honoured(host, over):
    assert run(host, "validate", **over).returncode != 0


def test_a_secret_that_is_not_one_line_is_refused_before_a_file(host):
    env = SECRETS | {"HNX_SECRET_AGENT_OPS_READ_TOKEN": "two words here"}
    r = run_role(host, ROLE, "main", role_vars(host), env=env)
    assert r.returncode != 0 and "two words" not in r.stdout + r.stderr
    assert not (host / "etc").exists()


def test_health(host):
    installed(host)
    assert run(host, "health").returncode == 0
    systemctl(host, active=False)
    assert run(host, "health").returncode != 0
    systemctl(host)
    (host / "etc" / "modules" / "ops" / "agent-ops.yml").write_text("surplus: 1\n")
    assert run(host, "health").returncode != 0


def test_readiness(host):
    r = run(host, "readiness")
    assert r.returncode == 0, r.stdout + r.stderr
    (host / "broker" / "state" / "audit").rmdir()
    r = run(host, "readiness")
    assert r.returncode != 0 and "broker's own guest" in r.stdout


def rendered(tmp: Path) -> str:
    return (tmp / "etc" / "modules" / "ops" / "agent-ops.yml").read_text()


def test_the_settings_of_a_site_that_names_no_new_one_are_as_before(host):
    installed(host)
    etc = host / "etc" / "modules" / "ops"
    assert (
        rendered(host)
        == f"""# Managed by homelabnext (module agent-ops, role agent_ops); local changes are overwritten.
# No secret here: secrets.env holds them.
lake:
  domain: "lab.example.com"
  warehouse: "wh"
  catalog: "cat"
  user: "agent-ops"
  password_secret: "secret:agent-ops/lake-password"
gateway:
  url: "https://gateway.example.com"
  key: "secret:agent-ops/telemetry-key"
controller:
  url: "https://jobs.example.com"
  token: "secret:agent-ops/read-token"
events:
  stream: "events"
  subject_prefix: "homelabnext"
  user: "agent-ops"
  password_secret: "secret:agent-ops/events-password"
broker_audit: "{host}/broker/state/audit"
profiles_dir: "{etc}/profiles"
schema_dir: "{etc}/schemas"
env_file: "{etc}/secrets.env"
measure_from: "2026-01-01"
gateway_tag_prefix: ""
settle_s: 3600
window_s: 86400
tlp: "red"
"""
    )


def test_the_connections_of_a_site_with_its_own_roles_are_rendered(host):
    installed(
        host,
        events_url=at("nats", PLAIN, 4222),
        events_api_prefix="JS.HNX.API",
        events_allow_plaintext=True,
        gateway_url=at("http", PLAIN, 8080),
        gateway_allow_plaintext=True,
        controller_url=at("http", PLAIN, 8081),
        controller_allow_plaintext=True,
    )
    etc = host / "etc" / "modules" / "ops"
    cfg = load_settings(etc / "agent-ops.yml")
    assert cfg.events["api_prefix"] == "JS.HNX.API" and cfg.events["allow_plaintext"] is True
    assert cfg.gateway["allow_plaintext"] is True and cfg.controller["allow_plaintext"] is True
    env: dict[str, str] = {}
    load_env(etc / "secrets.env", env)
    assert env["HNX_ENDPOINT_EVENTS"] == at("nats", PLAIN, 4222)


@pytest.mark.parametrize("who", ["gateway", "controller", "events"])
def test_a_plain_address_is_refused_before_anything_is_installed(host, who):
    url = at("nats", PLAIN, 4222) if who == "events" else at("HTTP", PLAIN, 8080)
    others = {f"{w}_allow_plaintext": True for w in ("gateway", "controller", "events") if w != who}
    r = run(host, "main", **{f"{who}_url": url}, **others)
    assert r.returncode != 0 and f"set agent_ops_{who}_allow_plaintext to true" in " ".join(
        r.stdout.split()
    ), r.stdout
    assert not (host / "etc").exists()
    assert (
        run(host, "validate", **{f"{who}_url": url, f"{who}_allow_plaintext": True}).returncode == 0
    )


LOCAL = ".".join(["127", "0", "0", "1"])


@pytest.mark.parametrize("who", ["gateway", "controller", "events"])
def test_a_plain_address_on_this_host_itself_needs_no_setting(host, who):
    scheme = "nats" if who == "events" else "http"
    assert run(host, "validate", **{f"{who}_url": at(scheme, LOCAL, 4222)}).returncode == 0
    # the host is what a program reads, not what stands first
    for url in (at(scheme, f"{LOCAL}:4222@{HOST}"), at(scheme, f"{LOCAL}.{HOST}", 4222)):
        assert run(host, "validate", **{f"{who}_url": url}).returncode != 0, url


def test_the_lake_addresses_are_the_sites_or_found_by_its_records(host):
    installed(host)
    env: dict[str, str] = {}
    load_env(host / "etc" / "modules" / "ops" / "secrets.env", env)
    assert not [k for k in env if k.startswith("HNX_ENDPOINT_LAKE")]


@pytest.mark.parametrize("engine_only", [False, True])
def test_a_given_lake_address_reaches_the_command(host, engine_only):
    query, catalog = at("https", HOST, 8443), at("https", HOST, 8181)
    more = {"lake_engine_only": True, "lake_warehouse": None} if engine_only else {}
    installed(host, lake_query_url=query, lake_catalog_url=catalog, **more)
    env: dict[str, str] = {}
    load_env(host / "etc" / "modules" / "ops" / "secrets.env", env)
    assert env["HNX_ENDPOINT_LAKE_QUERY"] == query
    # the catalog is never named to a collector that must not reach it
    assert env.get("HNX_ENDPOINT_LAKE_CATALOG") == (None if engine_only else catalog)


@pytest.mark.parametrize("url", [at("http", PLAIN, 8080), at("https", f"a@{HOST}"), HOST])
def test_a_lake_address_in_clear_or_with_a_user_is_refused(host, url):
    r = run(host, "validate", lake_query_url=url)
    assert r.returncode != 0 and "agent_ops_lake_query_url" in r.stdout, r.stdout


@pytest.mark.parametrize(
    "url",
    [
        f"{HOST}:4222",
        at("https", HOST, 4222),
        at("tls", HOST),
        at("tls", HOST, 70000),
        at("tls", HOST, 0),
        at("tls", f"name@{HOST}", 4222),
        at("tls", HOST, "4222/x"),
    ],
)
def test_a_bus_address_that_is_not_a_host_and_a_port_is_refused(host, url):
    r = run(host, "validate", events_url=url)
    assert r.returncode != 0 and "with no user" in r.stdout, r.stdout


@pytest.mark.parametrize("prefix", ["JS.*.API", "JS..API", "$JS.>", "a b"])
def test_an_api_prefix_with_a_wildcard_is_refused(host, prefix):
    assert run(host, "validate", events_api_prefix=prefix).returncode != 0


def test_with_the_engine_alone_no_warehouse_is_asked_and_no_table_made(host):
    installed(host, lake_engine_only=True, lake_warehouse=None)
    cfg = load_settings(host / "etc" / "modules" / "ops" / "agent-ops.yml")
    assert cfg.lake["engine_only"] is True and "warehouse" not in cfg.lake
    assert not (host / "ensured").exists()


def playbook(tmp: Path, path: Path):
    env = dict(
        os.environ,
        ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"),
        ANSIBLE_HOME=str(tmp / ".ansible"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_ROLES_PATH=str(MODULE / "roles"),
        PATH=f"{tmp / 'bin'}:{os.environ['PATH']}",
    )
    argv = ["ansible-playbook", "-i", "localhost,", str(path)]
    return subprocess.run(argv, capture_output=True, text=True, env=env, cwd=tmp)


def test_remove_takes_what_was_placed_and_leaves_the_table(host):
    installed(host)
    (host / "ensured").unlink()
    # the playbook as it is, with its fixed folders moved under this host's
    text = (MODULE / "playbooks" / "remove.yml").read_text()
    text = text.replace("/etc/systemd/system/", f"{host}/units/")
    text = text.replace("/etc/hnx-modules/agent-ops/", f"{host}/etc/modules/ops/")
    kept = host / "runs.json"
    kept.write_text("{}")
    play = yaml.safe_load(text)
    play[0].update(hosts="localhost", connection="local", become=False, gather_facts=False)
    play[0]["vars"] = {"agent_ops_runs_file": str(kept)}
    moved = host / "remove.yml"
    moved.write_text(yaml.safe_dump(play))
    r = playbook(host, moved)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list((host / "units").iterdir())
    assert not list((host / "etc" / "modules" / "ops").iterdir())
    assert not (host / "ensured").exists(), "nothing was asked of the lake"
    assert not kept.exists()
    assert [t for t in play[0]["tasks"] if "ansible.builtin.command" in t] == [play[0]["tasks"][-1]]


def test_a_site_that_selects_no_host_gets_nothing(host):
    before = sorted(host.rglob("*"))
    r = playbook(host, MODULE / "playbooks" / "install.yml")
    assert r.returncode == 0 and "no hosts matched" in r.stdout + r.stderr, r.stdout + r.stderr
    assert sorted(p for p in host.rglob("*") if ".ansible" not in p.parts) == before


def runs_vars(tmp: Path, **kw) -> dict:
    """The runs file under this host's stand-in for /var/lib."""
    return {
        "runs_file": str(tmp / "lib" / "agent-runs" / "runs.json"),
        "runs_file_under": str(tmp),
        "runs_file_group": GROUP,
        **kw,
    }


def test_the_runs_file_gets_a_folder_and_the_unit_that_one_path(host):
    folder = host / "lib" / "agent-runs"
    installed(host, **runs_vars(host, runs_file_days=7))
    assert mode(folder) == 0o2750 and (folder.owner(), folder.group()) == (USER, GROUP)
    assert mode(folder.parent) == 0o755
    unit = (host / "units" / "hnx-agent-ops.service").read_text()
    assert [x for x in unit.splitlines() if x.startswith("ReadWritePaths=")] == [
        f"ReadWritePaths={folder}"
    ]
    assert "It writes to one file alone, the runs file." in unit
    cfg = load_settings(host / "etc" / "modules" / "ops" / "agent-ops.yml")
    assert cfg.runs_file == {"path": folder / "runs.json", "days": 7}
    assert "changed=0" in installed(host, **runs_vars(host, runs_file_days=7)).stdout


def test_unset_again_the_unit_loses_the_path_and_the_file_stays(host):
    installed(host, **runs_vars(host))
    kept = host / "lib" / "agent-runs" / "runs.json"
    kept.write_text("{}")
    installed(host)
    unit = (host / "units" / "hnx-agent-ops.service").read_text()
    assert "ReadWritePaths" not in unit and "It writes to no file." in unit
    assert "runs_file" not in rendered(host) and kept.read_text() == "{}"


def test_the_runs_file_stays_under_var_lib_by_default():
    assert (
        yaml.safe_load((Path(ROLE) / "vars" / "main.yml").read_text())["agent_ops_runs_file_under"]
        == "/var/lib"
    )


@pytest.mark.parametrize(
    "where",
    [
        "/srv/agent-runs/runs.json",  # outside
        "{tmp}/runs.json",  # in no folder of its own
        "{tmp}/broker/out/runs.json",  # the broker's state root
        "{tmp}/last-run/runs.json",  # the folder of other records
        "{tmp}/lib/../x/runs.json",
    ],
)
def test_a_runs_file_in_a_wrong_place_is_refused(host, where):
    assert run(host, "validate", **runs_vars(host)).returncode == 0
    r = run(host, "validate", **runs_vars(host, runs_file=where.format(tmp=host)))
    assert r.returncode != 0 and "folder of its own" in r.stdout, r.stdout


@pytest.mark.parametrize("over", [{"runs_file_days": 15}, {"runs_file_group": "a b"}])
def test_the_runs_files_days_and_group_are_checked(host, over):
    assert run(host, "validate", **runs_vars(host, **over)).returncode != 0
