# SPDX-License-Identifier: Apache-2.0
"""Role ``orchestration``: the runner chosen per profile (ADR-0051 decision 18, plan step 10).

* a controller configured as before (the exec runner, with or without module job units) renders
  the configuration it rendered before this setting existed, byte for byte (the golden files
  were written from the template as it was).
* ``orchestration_runner_kind: profile`` renders both runners: the declared job units' agents on
  the exec runner behind the dispatcher, the listed agent profiles on the agent runner's unit
  launcher; ``controller agent-units`` writes their templates, grants files and polkit rule; each
  profile's gateway key is sealed on the host and appears in no file, log or diff; a second run
  is ``changed=0``.
* validation refuses a configuration that would leave a declared job unit's profile without its
  dispatcher, naming the agents (the agent runner alone, a profile on both runners, the selection
  without the dispatcher).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_cases, run_role
from test_orchestration_role import (
    GROUP,
    JOB_UNITS,
    ROLE,
    ROOT,
    SECRETS,
    USER,
    fake_binary,
    registry,
    sha,
    tree_text,
    vars_for,
)

from tests.conform.controller_rig import controller_binary

__all__ = ["controller_binary"]  # the session fixture, imported for its test

GOLDEN = Path(__file__).parent / "golden"
GATEWAY_KEY = "-".join(["gw", "key", "x" * 10])
EVENTS_TOKEN = "E" * 12 + "e" * 28
PROFILE = (
    "id: {key}-v1\nagent_key: {key}\ntoolsets: {{real: {key}, shadow: {key}}}\n"
    "local_only: true\ndefault_task_description: A job.\n"
)
JOB_AGENTS = ["cti-hourly", "cti-hourly-b", "cti-publish", "voice-check"]
ENV = {
    **SECRETS,
    "HNX_SECRET_ORCHESTRATION_GATEWAY_KEY": GATEWAY_KEY,
    "HNX_SECRET_ORCHESTRATION_EVENTS_TOKEN": EVENTS_TOKEN,
}


def dispatch_vars(tmp: Path) -> dict:
    """A controller with module job units behind the dispatcher, a gateway and events: the shape
    of a deployed site."""
    rules = tmp / "polkit-rules"
    rules.mkdir(exist_ok=True)
    systemctl = fake(tmp / "systemctl", "import sys\nsys.exit(0)\n")
    reg = registry(tmp, **{"llm-gateway": ("gateway-01.example.internal", 4000, "https")})
    return {
        "orchestration_job_units": JOB_UNITS,
        "orchestration_runner_dispatch": True,
        "orchestration_polkit_rules_dir": str(rules),
        "orchestration_job_logs_dir": str(tmp / "log" / "hnx-jobs"),
        "orchestration_dispatch_systemctl": str(systemctl),
        "orchestration_dispatch_table_owner_uid": os.getuid(),
        "orchestration_dispatch_run_root": str(tmp / "var" / "hnx-dispatch"),
        "orchestration_job_run_group": GROUP,
        "hnx_registry_file": str(reg),
        "orchestration_gateway_id": "llm-gateway",
        "orchestration_backends": [
            {"name": "engine-a", "role": "main-reasoner-a", "max_concurrent": 2, "needs_interlock": True},
            {"name": "engine-b", "role": "main-reasoner-b", "tags": ["fast"]},
        ],
        "orchestration_concurrency": 3,
        "orchestration_runner_timeout_seconds": 900,
        "orchestration_runner_job_timeout_seconds": 2400,
        "orchestration_runner_stall_timeout_seconds": 300,
        "orchestration_runner_max_turns": 40,
        "orchestration_runner_env_allowlist": ["LANG"],
        "orchestration_events_forwarder_url": "https://events-01.example.internal/v1/events",
    }  # fmt: skip


def site_profiles(tmp: Path, keys: list[str]) -> None:
    src = tmp / "profiles-src"
    src.mkdir(exist_ok=True)
    for key in keys:
        (src / f"{key}.yaml").write_text(PROFILE.format(key=key))


def normalised(tmp: Path, path: Path) -> str:
    """A rendered file with the test's own directory, user and dispatch-table owner taken out."""
    text = path.read_text().replace(str(tmp), "/T").replace(f'"{os.getuid()}"', '"0"')
    return re.sub(r"(?m)^(User|Group)=.*$", r"\1=hnx-orchestrator", text)


# ------------------------------------------------------- unchanged behaviour (the exec runner)
@pytest.mark.parametrize("case", ["exec-smoke", "exec-dispatch"])
def test_a_controller_configured_as_before_renders_the_same_configuration(tmp_path, case):
    """The golden files are the template's output before ``orchestration_runner_kind`` existed
    (the exec runner alone: the smoke session, and job units behind the dispatcher with a gateway
    and events). Neither case sets a new variable but the fleet stop's directory, the one setting
    since then that is on by default: without it each must still match byte for byte, and with it
    only the lines about it are new. (The check copy names the tokens file's own check copy.)"""
    binary = fake_binary(tmp_path)
    kw = {"orchestration_fleet_stop_dir": ""}
    if case == "exec-dispatch":
        kw |= dispatch_vars(tmp_path)
        site_profiles(tmp_path, JOB_AGENTS)
    v = vars_for(tmp_path, binary, **kw)
    r = run_role(tmp_path, ROLE, "main", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    unit = tmp_path / "units" / "hnx-orchestrator.service"
    for name, path in (
        ("controller.yaml", etc / "controller.yaml"),
        ("controller.check.yaml", etc / "controller.check.yaml"),
        ("service", unit),
    ):
        golden = GOLDEN / f"orchestration.{case}.{name}"
        got = normalised(tmp_path, path)
        if os.environ.get("HNX_WRITE_GOLDEN") == "orchestration":
            golden.write_text(got)
        assert got == golden.read_text(), f"{name} differs from {golden.name}"
    stop_dir = tmp_path / "etc" / "fleet-stop"
    r = run_role(
        tmp_path, ROLE, "main", v | {"orchestration_fleet_stop_dir": str(stop_dir)}, env=ENV
    )
    assert r.returncode == 0, r.stdout + r.stderr
    old = (GOLDEN / f"orchestration.{case}.controller.yaml").read_text().splitlines()
    new = normalised(tmp_path, etc / "controller.yaml").splitlines()
    assert [line for line in new if line not in old] == [
        'fleet_stop_file: "/T/etc/fleet-stop/stop"'
    ]
    assert [line for line in new if line in old] == old


# ------------------------------------------------------------- the runner chosen per profile
#: each agent profile's own gateway key (never the key in the exec runner's homes)
AGENT_KEYS = {"triage": "triage-key-" + "t" * 12, "collect": "collect-key-" + "c" * 12}
BODY = ["/opt/hnx/agent-runtime/venv/bin/python", "-I", "/opt/hnx/agent-runtime/tree/body.py"]

#: A controller stand-in. ``check`` accepts a configuration that exists. ``agent-units`` writes,
#: under --out, one template and one grants file per profile of runner.profiles.agent and the
#: polkit rule that names them, as the real render lays them out; --check exits 1 on a difference.
FAKE_CONTROLLER = r"""
import json, os, sys, yaml
LOG = %(log)r
args = sys.argv[1:]
open(LOG, "a").write(" ".join(args) + "\n")
if args[:1] == ["check"] and os.path.isfile(args[2]):
    sys.exit(0)
if args[:1] != ["agent-units"]:
    sys.exit(1)
cfg = yaml.safe_load(open(args[args.index("--config") + 1]))
out = args[args.index("--out") + 1]
runner = cfg["runner"]
agent, unit = runner["agent"], runner["agent"]["unit"]
keys = runner["profiles"]["agent"]
files = {"etc/polkit-1/rules.d/50-hnx-agent-runs.rules": "// profiles: " + " ".join(keys) + "\n"}
for k in keys:
    files["etc/systemd/system/hnx-agent-%%s@.service" %% k] = (
        "[Service]\nUser=hnx-agent-%%s\nExecStart=%%s\n" %% (k, " ".join(agent["body"])))
    files[os.path.join(unit["config_root"].lstrip("/"), k, "grants.json")] = json.dumps({"profile": k})
drift = [p for p, text in sorted(files.items())
         if not os.path.isfile(os.path.join(out, p)) or open(os.path.join(out, p)).read() != text]
if "--check" in args:
    sys.exit(1 if drift else 0)
for p, text in files.items():
    os.makedirs(os.path.dirname(os.path.join(out, p)), exist_ok=True)
    open(os.path.join(out, p), "w").write(text)
"""

#: systemd-creds, enough of it: ``encrypt`` reads the secret on standard input and writes a sealed
#: form that differs every time and never holds the secret's bytes; ``decrypt`` opens it.
FAKE_CREDS = r"""
import os, sys
LOG = %(log)r
args = sys.argv[1:]
open(LOG, "a").write(" ".join(args) + "\n")
name = [a for a in args if a.startswith("--name=")][0]
if args[0] == "encrypt" and "--with-key=host" in args and args[-2:] == ["-", "-"]:
    secret = sys.stdin.buffer.read()
    print("sealed %%s %%s %%s" %% (name, os.urandom(8).hex(), secret[::-1].hex()))
    sys.exit(0)
if args[0] == "decrypt" and args[-1] == "-":
    kind, sealed_name, _, body = open(args[-2]).read().split()
    if kind != "sealed" or sealed_name != name:
        sys.exit(1)
    sys.stdout.write(bytes.fromhex(body)[::-1].decode())
    sys.exit(0)
sys.exit(2)
"""


def key_ref(key: str) -> str:
    """The reference of an agent profile's own gateway key."""
    return "secret:orchestration/agents/name-gateway-key".replace("name", key)


def agent_env(keys: dict | None = None) -> dict:
    keys = AGENT_KEYS if keys is None else keys
    return {
        **ENV,
        **{f"HNX_SECRET_ORCHESTRATION_AGENTS_{k.upper()}_GATEWAY_KEY": v for k, v in keys.items()},
    }


def profile_vars(tmp: Path, binary: Path | None = None, **kw) -> dict:
    """A site whose job units stay on the exec runner and whose two agent profiles, triage and
    collect, run on the agent runner."""
    if binary is None:
        binary = Path(fake(tmp / "controller-src", FAKE_CONTROLLER % {"log": str(tmp / "ctl.log")}))
    creds = fake(tmp / "systemd-creds", FAKE_CREDS % {"log": str(tmp / "creds.log")})
    site_profiles(tmp, [*JOB_AGENTS, *AGENT_KEYS])
    over = {
        **dispatch_vars(tmp),
        "orchestration_runner_kind": "profile",
        "orchestration_agent_profiles": [{"key": k, "gateway_key": key_ref(k)} for k in AGENT_KEYS],
        "orchestration_agent_body": BODY,
        "orchestration_agent_exit_classes": {"75": "concurrency-limited", "69": "backend-fault"},
        "orchestration_agent_output_root": str(tmp / "var" / "hnx-agent"),
        "orchestration_agent_config_root": str(tmp / "etc" / "hnx-agent"),
        "orchestration_agent_credstore": str(tmp / "etc" / "credstore.encrypted"),
        "orchestration_agent_units_base": str(tmp / "out"),
        "orchestration_agent_systemd_creds": creds,
        **kw,
    }
    return vars_for(tmp, binary, **over)


def recap(stdout: str) -> str:
    return next(line for line in stdout.splitlines() if "changed=" in line and "ok=" in line)


def opened(tmp: Path, key: str) -> str:
    """The key a profile's sealed file holds, read as the stand-in systemd-creds seals it."""
    path = tmp / "etc" / "credstore.encrypted" / f"hnx-agent-{key}.gateway-key"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    return bytes.fromhex(path.read_text().split()[3])[::-1].decode()


def test_the_selection_renders_both_runners_seals_each_key_and_a_second_run_changes_nothing(
    tmp_path,
):
    v = profile_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env(), verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    etc, var = tmp_path / "etc" / "orchestration", tmp_path / "var" / "orchestration"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    runner = cfg["runner"]
    # the job units' agents on the exec runner, the agent profiles on the agent runner, no default
    assert runner["kind"] == "profile"
    assert runner["profiles"] == {"exec": JOB_AGENTS, "agent": ["triage", "collect"]}
    # the exec runner is the dispatcher, as it is alone
    assert runner["exec"]["argv"][0].endswith("/bin/hnx-session-dispatch")
    assert runner["exec"]["exit_classes"] == {75: "concurrency-limited"}
    assert runner["agent"] == {
        "launcher": "unit",
        "body": BODY,
        "exit_classes": {69: "backend-fault", 75: "concurrency-limited"},
        "gateway_url": "https://gateway-01.example.internal" + ":4000",
        "model_roles": {"engine-a": "main-reasoner-a", "engine-b": "main-reasoner-b"},
        "unit": {
            "controller_user": v["orchestration_user"],
            "input_root": str(var / "agent-runs"),
            "output_root": str(tmp_path / "var" / "hnx-agent"),
            "config_root": str(tmp_path / "etc" / "hnx-agent"),
            "credstore": str(tmp_path / "etc" / "credstore.encrypted"),
            "memory_max": "4G",
            "tasks_max": 512,
            "cpu_quota": "200%",
        },
    }
    # a backend's home stays the exec runner's; the limits are both runners'
    assert cfg["backends"]["local"]["home"] == str(etc / "homes" / "engine-a")
    assert runner["timeout_seconds"] == 900 and cfg["concurrency"] == 3
    # the launcher's input root is the controller's alone, and not the exec runner's runs/
    assert oct((var / "agent-runs").stat().st_mode & 0o777) == "0o700"
    assert runner["run_dir_base"] == str(var / "runs")
    # the unit: the controller writes under the output root and may set a run directory setgid
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert f"ReadWritePaths={tmp_path}/var/hnx-agent\n" in unit
    assert "\nRestrictSUIDSGID=yes" not in unit
    # controller agent-units rendered the agent runner's profiles, and none of the job units'
    out = tmp_path / "out"
    units = sorted(p.name for p in (out / "etc" / "systemd" / "system").iterdir())
    assert units == ["hnx-agent-collect@.service", "hnx-agent-triage@.service"]
    # (the grants files go under the units root at the configuration root's own path)
    grants = out / str(tmp_path / "etc" / "hnx-agent").lstrip("/")
    assert sorted(p.name for p in grants.iterdir()) == ["collect", "triage"]
    rule = (out / "etc" / "polkit-1" / "rules.d" / "50-hnx-agent-runs.rules").read_text()
    assert rule == "// profiles: triage collect\n"
    check_yaml = str(etc / "controller.check.yaml")
    calls = (tmp_path / "ctl.log").read_text().splitlines()
    render = f"agent-units --config {check_yaml} --out {out}"
    # asked, rendered, and only then checked
    assert calls == ["token-keys", f"{render} --check", render, f"check --config {check_yaml}"]
    # each key is sealed with the host's key under the name the template loads, and is nowhere else
    for key, secret in AGENT_KEYS.items():
        assert opened(tmp_path, key) == secret
    seals = (tmp_path / "creds.log").read_text().splitlines()
    assert seals == ["encrypt --with-key=host --name=gateway-key - -"] * 2
    for secret in AGENT_KEYS.values():
        assert secret not in tree_text(tmp_path) and secret not in r.stdout + r.stderr
    assert oct((tmp_path / "etc" / "credstore.encrypted").stat().st_mode & 0o777) == "0o700"

    # a second run: nothing changes, nothing is sealed again, nothing is rendered again
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env(), verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "changed=0" in recap(r.stdout), recap(r.stdout)
    seals = (tmp_path / "creds.log").read_text().splitlines()[2:]
    assert sorted(seals) == sorted(
        f"decrypt --name=gateway-key {tmp_path}/etc/credstore.encrypted/hnx-agent-{k}.gateway-key -"
        for k in AGENT_KEYS
    )
    assert (tmp_path / "ctl.log").read_text().splitlines()[4:] == [
        "token-keys",
        f"{render} --check",
        f"check --config {check_yaml}",
    ]
    for secret in AGENT_KEYS.values():
        assert secret not in r.stdout + r.stderr

    # a rotated key is sealed again, and only that profile's
    before = {k: (tmp_path / "etc" / "credstore.encrypted" / f"hnx-agent-{k}.gateway-key").read_text() for k in AGENT_KEYS}  # fmt: skip
    rotated = {**AGENT_KEYS, "triage": "triage-key-" + "r" * 12}
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env(rotated))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "changed=1" in recap(r.stdout), recap(r.stdout)
    assert opened(tmp_path, "triage") == rotated["triage"]
    after = (tmp_path / "etc" / "credstore.encrypted" / "hnx-agent-collect.gateway-key").read_text()
    assert after == before["collect"]
    assert rotated["triage"] not in tree_text(tmp_path) and rotated["triage"] not in r.stdout


def test_an_agent_profile_whose_key_is_unset_or_malformed_is_refused_before_a_file_is_written(
    tmp_path,
):
    v = profile_vars(tmp_path)
    env = {k: val for k, val in agent_env().items() if "TRIAGE" not in k}
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode != 0
    assert "orchestration/agents/triage-gateway-key" in r.stdout + r.stderr
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env({**AGENT_KEYS, "collect": "short"}))
    assert r.returncode != 0 and "'collect': False" in r.stdout + r.stderr
    assert "short" not in r.stdout.replace("shortly", "")
    assert not (tmp_path / "etc" / "orchestration").exists()
    assert not (tmp_path / "etc" / "credstore.encrypted").exists()
    assert not (tmp_path / "creds.log").exists() and not (tmp_path / "out").exists()


def test_validation_refuses_what_would_leave_a_job_units_profile_without_its_dispatcher(tmp_path):
    """LL-700's control: no setting takes the dispatcher from a declared job unit's agent. The
    agent runner alone is refused naming those agents; so is a profile on both runners; and the
    selection is refused unless the exec runner's command is the dispatcher."""
    v = profile_vars(tmp_path)
    ref = key_ref
    one = [{"key": "triage", "gateway_key": ref("triage")}]
    cases = [
        {},  # the control: the selection as profile_vars builds it
        {"orchestration_runner_kind": "exec", "orchestration_agent_profiles": []},  # as before
        # the agent runner alone, job units declared: every one of their agents is named
        {"orchestration_runner_kind": "agent"},
        # a job unit's agent also listed as an agent profile: named
        {"orchestration_agent_profiles": [*one, {"key": "cti-publish", "gateway_key": ref("x")}]},
        # the selection without the dispatcher, without job units, without the gateway
        {"orchestration_runner_dispatch": False},
        {"orchestration_job_units": [], "orchestration_runner_dispatch": False},
        {"orchestration_gateway_id": "", "orchestration_backends": [{"name": "exec"}]},
        # the agent runner alone with no job units: not offered by this role
        {"orchestration_runner_kind": "agent", "orchestration_job_units": [],
         "orchestration_runner_dispatch": False},
        # agent profiles under the exec runner alone would never run
        {"orchestration_runner_kind": "exec"},
        {"orchestration_agent_profiles": []},
        {"orchestration_agent_profiles": [{"key": "Triage", "gateway_key": ref("triage")}]},
        {"orchestration_agent_profiles": [{"key": "t" * 23, "gateway_key": ref("triage")}]},
        {"orchestration_agent_profiles": [*one, {"key": "triage", "gateway_key": ref("b")}]},
        {"orchestration_agent_profiles": [*one, {"key": "collect", "gateway_key": ref("triage")}]},
        {"orchestration_agent_profiles": [{"key": "triage", "gateway_key": "plain"}]},
        {"orchestration_agent_profiles": [{"key": "triage", "gateway_key": "secret:orchestration/gateway-key"}]},
        {"orchestration_agent_profiles": [{"key": "triage", "gateway_key": "secret:orchestration/admin-token"}]},
        {"orchestration_agent_profiles": [{"key": "triage", "gateway_key": ref("triage"), "user": "root"}]},
        {"orchestration_agent_profiles": [{"key": "hnx-health", "gateway_key": ref("triage")}]},
        {"orchestration_agent_body": []},
        {"orchestration_agent_body": ["python3", "body.py"]},
        {"orchestration_agent_body": ["/mnt/c/runtime/python", "body.py"]},
        {"orchestration_agent_exit_classes": {"75": "timeout-ceiling"}},
        {"orchestration_agent_exit_classes": {"0": "turn-failed"}},
        {"orchestration_agent_output_root": "/var"},
        {"orchestration_agent_credstore": v["orchestration_agent_config_root"]},
        {"orchestration_agent_units_base": "relative"},
        {"orchestration_agent_cpu_quota": "2"},
        {"orchestration_agent_memory_max": "lots"},
    ]  # fmt: skip
    got = run_cases(tmp_path, ROLE, "validate", v, cases, parallel=True)
    assert [failed for failed, _ in got] == [False, False] + [True] * (len(cases) - 2), got
    alone, both = got[2][1], got[3][1]
    assert "orchestration_runner_kind: agent would leave" in alone
    assert "cti-hourly, cti-hourly-b, cti-publish, voice-check" in alone
    assert "a profile has one runner" in both and "cti-publish" in both
    assert "triage" not in both.split("orchestration_agent_profiles:")[1]
    for i in (4, 5, 6):
        assert "orchestration_runner_dispatch: true" in got[i][1], got[i]
    assert "the agent runner alone is not offered" in got[7][1]
    assert "under exec\n" in got[8][1] or "under exec" in got[8][1]


#: stands for ``hnx``: it logs how it was run; with a ``refuse`` file beside it, it refuses
FAKE_HNX = """import os, sys
open("%(tmp)s/hnx.log", "a").write(" ".join(sys.argv[1:]) + "\\n")
if os.path.exists("%(tmp)s/refuse"):
    sys.exit("memory init: only one of the two files exists")
"""


def run_pack_vars(tmp: Path) -> dict:
    hnx = fake(tmp / "hnx", FAKE_HNX % {"tmp": str(tmp)})
    return {
        "orchestration_run_pack_records_dir": "/var/lib/hnx/run-records",
        "orchestration_run_pack_command": [
            *[hnx, "agent", "run", "pack"],
            *[
                "--state",
                str(tmp / "memory" / "state.json"),
                "--deny",
                str(tmp / "memory" / "deny"),
            ],
        ],
        "orchestration_run_pack_report_command": [
            *[hnx, "agent", "run", "report"],
            *[
                "--state",
                str(tmp / "memory" / "state.json"),
                "--deny",
                str(tmp / "memory" / "deny"),
            ],
        ],
        "orchestration_run_pack_user": "hnx-memory",
        "orchestration_run_pack_records_owner": USER,
    }


@pytest.mark.parametrize("on", [False, True])
def test_the_run_pack_block_is_rendered_only_for_a_records_directory(tmp_path, on):
    records = tmp_path / "var" / "run-records"
    over = {**run_pack_vars(tmp_path), "orchestration_run_pack_records_dir": str(records)}
    r = run_role(
        tmp_path, ROLE, "main", profile_vars(tmp_path, **(over if on else {})), env=agent_env()
    )
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert records.is_dir() is on
    log = tmp_path / "hnx.log"
    memory = tmp_path / "memory"
    init = f"agent memory init --state {memory / 'state.json'} --deny {memory / 'deny'}"
    assert (log.read_text().splitlines() if log.exists() else []) == ([init] if on else [])
    if not on:
        assert "run_pack" not in cfg
        return
    assert oct(records.stat().st_mode & 0o7777) == "0o2750"
    assert cfg["run_pack"] == {
        "records_dir": str(records),
        "pack_timeout_s": 20,
        "keep_days": 30,
        "command": over["orchestration_run_pack_command"],
        "report_command": over["orchestration_run_pack_report_command"],
        "report_timeout_s": 30,
        "user": "hnx-memory",
    }


@pytest.mark.parametrize(
    "over",
    [
        {"orchestration_run_pack_command": []},
        {"orchestration_run_pack_command": ["/usr/bin/hnx", "agent", "run", "pack"]},
        {"orchestration_run_pack_command": ["hnx"]},
        {"orchestration_run_pack_user": ""},
        {"orchestration_run_pack_user": "root"},
        {"orchestration_runner_kind": "exec", "orchestration_agent_profiles": []},
        {"orchestration_run_pack_timeout_seconds": 0},
        {"orchestration_run_pack_report_command": []},
        {"orchestration_run_pack_report_command": ["/usr/bin/hnx", "agent", "run", "report"]},
        {
            "orchestration_run_pack_report_command": [
                *["/usr/bin/hnx", "agent", "run", "report"],
                *["--state", "/var/lib/other.json", "--deny", "/var/lib/other-deny.json"],
            ]
        },
        {"orchestration_run_pack_report_timeout_seconds": 0},
    ],
)
def test_a_half_set_run_pack_is_refused_before_a_file_is_written(tmp_path, over):
    v = profile_vars(tmp_path, **{**run_pack_vars(tmp_path), **over})
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env())
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "etc" / "orchestration").exists()


def test_memory_inits_refusal_stops_the_role_with_its_message_before_any_unit(tmp_path):
    (tmp_path / "refuse").touch()
    v = profile_vars(tmp_path, **run_pack_vars(tmp_path))
    v["orchestration_run_pack_records_dir"] = str(tmp_path / "var" / "run-records")
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env())
    assert r.returncode != 0 and "only one of the two files exists" in r.stdout, r.stdout
    assert "agent-units --config" not in (tmp_path / "ctl.log").read_text()
    assert not (tmp_path / "etc" / "orchestration" / "controller.yaml").exists()
    # the role never makes either file itself
    assert not (tmp_path / "memory").exists()


@pytest.mark.parametrize("open_one", ["the program", "its directory", "a directory above"])
def test_a_program_others_can_change_is_not_run_as_root(tmp_path, open_one):
    v = profile_vars(tmp_path, **run_pack_vars(tmp_path))
    v["orchestration_run_pack_records_dir"] = str(tmp_path / "var" / "run-records")
    program = tmp_path / "venv" / "bin" / "python"
    program.parent.mkdir(parents=True)
    program.symlink_to(tmp_path / "hnx")  # as a virtual environment's: the link is what is judged
    for key in ("orchestration_run_pack_command", "orchestration_run_pack_report_command"):
        v[key] = [str(program), *v[key][1:]]
    if open_one == "the program":
        program.unlink()
        shutil.copy2(tmp_path / "hnx", program)
        program.chmod(0o775)
    else:
        (program.parent if open_one == "its directory" else tmp_path / "venv").chmod(0o775)
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env())
    assert r.returncode != 0 and "writable by its group or others" in r.stdout, r.stdout
    assert not (tmp_path / "hnx.log").exists()


def test_the_real_controller_accepts_the_rendered_selection_and_refuses_a_profile_with_no_runner(
    tmp_path, controller_binary
):
    """The role's rendering is read by the repository's own controller. Its ``check`` finds no
    problem in the configuration (on a host whose service manager is older than the unit launcher
    needs, or with no system bus, that one host finding is all it reports). With a profile file
    the site placed on neither runner, it names the profile (the role writes controller.yaml only
    once that check accepts the set)."""
    v = profile_vars(
        tmp_path,
        orchestration_bind="127.0.0" + ".1",
        ansible_host="127.0.0" + ".1",
        # no interlock: its lock directory is the running unit's (RuntimeDirectory=)
        orchestration_backends=[{"name": "engine-a", "role": "main-reasoner-a"}],
    )
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env())
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    # the grants files and the keys are the stand-in's: the real check reads the configuration,
    # the profiles and the selection
    done = subprocess.run(
        [str(controller_binary), "check", "--config", str(etc / "controller.check.yaml")],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode in (0, 1), done.stdout + done.stderr
    if done.returncode == 1:  # one line per problem on standard output: the host's alone
        problems = [line for line in done.stdout.splitlines() if line.strip()]
        assert problems and all(p.startswith("runner.agent.launcher unit:") for p in problems), (
            done.stdout + done.stderr
        )
    # a profile nobody placed
    site_profiles(tmp_path, ["stray"])
    (etc / "profiles" / "stray.yaml").write_text(PROFILE.format(key="stray"))
    done = subprocess.run(
        [str(controller_binary), "check", "--config", str(etc / "controller.check.yaml")],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode == 1 and "stray" in done.stdout + done.stderr
    assert "no runner" in done.stdout + done.stderr, done.stdout + done.stderr


def _host(last):
    """An address built from its last octet, so no literal sits in the test."""
    return str(ipaddress.IPv4Address((10 << 24) | (231 << 16) | (79 << 8) | last))


# ------------------------------------------------------------ the post-deploy network probe (LL-703)
PROBE_TEMPLATE = """[Unit]
Description=Agent session %i
[Service]
User=hnx-agent-triage
ExecStart="/opt/hnx/body"
{filter}SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
NoNewPrivileges=yes
MemoryMax=4G
"""


def _probe(tmp_path, *, fail=False, filt=True, scheme="http", port=4100):
    units = tmp_path / "units"
    d = units / "etc" / "systemd" / "system"
    d.mkdir(parents=True)
    allow = f"{_host(2)} {_host(9)}"
    filter_lines = f"IPAddressDeny=any\nIPAddressAllow={allow}\n" if filt else ""
    (d / "hnx-agent-triage@.service").write_text(PROBE_TEMPLATE.format(filter=filter_lines))
    log = tmp_path / "run.log"
    run = fake(
        tmp_path / "systemd-run",
        f"import sys, json\nopen({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"sys.stderr.write('Connection refused')\nsys.exit({3 if fail else 0})\n",
    )
    v = {
        "orchestration_agent_units_base": str(units),
        "orchestration_agent_profiles": [{"key": "triage", "gateway_key": key_ref("triage")}],
        # NOT orchestration_gateway_base_url: that fact is config.yml's, and a health run on its own
        # (--tags health) never has it; the probe derives it from the registry
        "hnx_registry_file": str(
            registry(tmp_path, **{"llm-gateway": ("gateway-01.example.internal", port, scheme)})
        ),
        "orchestration_gateway_id": "llm-gateway",
        "orchestration_agent_probe_systemd_run": run,
    }
    return run_role(tmp_path, ROLE, "agent_network_probe", v), log, allow


def test_the_probe_runs_a_unit_under_the_installed_templates_own_filter_and_asks_the_gateway(
    tmp_path,
):
    r, log, allow = _probe(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    argv = json.loads(log.read_text().splitlines()[0])
    props = [a for a in argv if a.startswith("--property=")]
    assert props == [
        "--property=IPAddressDeny=any",
        f"--property=IPAddressAllow={allow}",
        "--property=SystemCallFilter=@system-service",
        "--property=SystemCallFilter=~@privileged @resources @mount",
        "--property=SystemCallErrorNumber=EPERM",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "--property=CapabilityBoundingSet=",
        "--property=NoNewPrivileges=yes",
    ]  # nothing of the user, the command or the limits: only what filters a connection
    assert argv[-3:] == ["http", "gateway-01.example.internal", "4100"]
    assert "/healthz" in argv[-4]


def test_the_probe_defaults_the_port_of_an_https_gateway(tmp_path):
    r, log, _ = _probe(tmp_path, scheme="https", port=443)
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(log.read_text().splitlines()[0])[-3:] == [
        "https",
        "gateway-01.example.internal",
        "443",
    ]


def test_the_health_probe_resolves_the_gateway_url_without_config_yml_having_run(tmp_path):
    """No orchestration_gateway_base_url is passed (see _probe): a standalone ``--tags health`` run
    derives it from the registry the way config.yml does, instead of failing as undefined."""
    r, log, _ = _probe(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "undefined" not in r.stdout + r.stderr
    assert json.loads(log.read_text().splitlines()[0])[-3:] == [
        "http",
        "gateway-01.example.internal",
        "4100",
    ]


def test_a_unit_that_cannot_reach_the_gateway_fails_the_probe_and_names_the_fix(tmp_path):
    r, _, _allow = _probe(tmp_path, fail=True)
    out = r.stdout + r.stderr
    assert r.returncode != 0
    assert "orchestration_agent_gateway_container_addresses" in out and "exit 3" in out
    assert "Connection refused" in out


def test_a_template_without_the_address_filter_is_not_probed(tmp_path):
    r, log, _ = _probe(tmp_path, filt=False)
    assert r.returncode != 0 and "not the controller's render" in r.stdout + r.stderr
    assert not log.exists()


def test_the_gateway_containers_address_joins_the_units_allowed_addresses_once(tmp_path):
    """LL-703: docker rewrites a run's connection to the gateway's published port to the container's
    address before the unit's IPAddressAllow= sees it, so the container's fixed address is allowed
    beside the resolvers, once, and nothing wider."""
    v = profile_vars(
        tmp_path,
        orchestration_agent_resolver_addresses=[_host(5)],
        orchestration_agent_gateway_container_addresses=[_host(2), _host(5)],
    )
    r = run_role(tmp_path, ROLE, "main", v, env=agent_env(), verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["runner"]["agent"]["unit"]["resolver_addresses"] == [_host(5), _host(2)]


def test_the_gateway_container_addresses_are_plain_ipv4_addresses_or_refused(tmp_path):
    v = profile_vars(tmp_path)
    bad = [
        [_host(2) + "/32"],  # a range, however narrow
        [_host(0).rsplit(".", 1)[0] + ".0/24"],
        ["gateway.example.internal"],  # a name is resolved by nothing here
        ["0::1"],
        [7],
    ]
    cases = [{}] + [{"orchestration_agent_gateway_container_addresses": b} for b in bad]
    got = run_cases(tmp_path, ROLE, "validate", v, cases, parallel=True)
    assert [failed for failed, _ in got] == [False] + [True] * len(bad), got


ACTIVITY_REF = "secret:orchestration/agents/activity-token"
ACTIVITY_TOKEN = "dummy-" + "t" * 16  # obviously not a token


def test_the_status_hubs_token_is_sealed_for_every_profile_and_every_unit_loads_it(tmp_path):
    """The live view of agent runs: with orchestration_activity_token_ref the controller is told
    to load the sealed credential in every run unit, and the role seals one for every profile
    (a unit whose credential file is missing does not start); without it nothing changes."""
    v = profile_vars(tmp_path, orchestration_activity_token_ref=ACTIVITY_REF)
    env = {**agent_env(), "HNX_SECRET_ORCHESTRATION_AGENTS_ACTIVITY_TOKEN": ACTIVITY_TOKEN}
    r = run_role(tmp_path, ROLE, "main", v, env=env, verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert cfg["runner"]["agent"]["unit"]["activity_token"] is True
    store = tmp_path / "etc" / "credstore.encrypted"
    assert sorted(p.name for p in store.iterdir()) == sorted(
        [f"hnx-agent-{k}.{n}" for k in AGENT_KEYS for n in ("gateway-key", "activity-token")]
    )
    seals = (tmp_path / "creds.log").read_text().splitlines()
    assert sorted(seals) == sorted(
        ["encrypt --with-key=host --name=gateway-key - -"] * 2
        + ["encrypt --with-key=host --name=activity-token - -"] * 2
    )
    for k in AGENT_KEYS:
        mode = (store / f"hnx-agent-{k}.activity-token").stat().st_mode & 0o777
        assert oct(mode) == "0o600"
    assert ACTIVITY_TOKEN not in tree_text(tmp_path) and ACTIVITY_TOKEN not in r.stdout + r.stderr
    r = run_role(tmp_path, ROLE, "main", v, env=env, verbose=True)
    assert r.returncode == 0 and "changed=0" in recap(r.stdout), recap(r.stdout)


def test_without_the_status_hubs_token_no_unit_asks_for_one(tmp_path):
    r = run_role(tmp_path, ROLE, "main", profile_vars(tmp_path), env=agent_env())
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "etc" / "orchestration" / "controller.yaml").read_text())
    assert "activity_token" not in cfg["runner"]["agent"]["unit"]
    assert not [p for p in (tmp_path / "etc" / "credstore.encrypted").iterdir() if "activity" in p.name]  # fmt: skip


def test_the_status_hubs_token_is_its_own_secret(tmp_path):
    v = profile_vars(tmp_path)
    cases = [
        {"orchestration_activity_token_ref": ACTIVITY_REF},
        {"orchestration_activity_token_ref": "plain"},
        {"orchestration_activity_token_ref": key_ref("triage")},
        {"orchestration_activity_token_ref": "secret:orchestration/gateway-key"},
    ]
    got = run_cases(tmp_path, ROLE, "validate", v, cases, parallel=True)
    assert [failed for failed, _ in got] == [False, True, True, True], got


# ------------------------------------------------------- run tokens and the budget backstop
RUN_KEYS = {"K1": "run-key-one-" + "1" * 30, "K2": "run-key-two-" + "2" * 30}
USAGE_KEY = "usage-reader-" + "u" * 30


def run_ref(name: str) -> str:
    return "secret:orchestration/run/name".replace("name", name)


def run_key_vars(*kids: str, usage: bool = True) -> dict:
    over = {
        "orchestration_run_token_keys": [{"kid": k, "secret": run_ref(k.lower())} for k in kids]
    }
    if usage:
        over |= {
            "orchestration_run_usage_gateway_url": "https://llm.example.internal",
            "orchestration_run_usage_key_ref": run_ref("usage"),
        }
    return over


def run_key_env() -> dict:
    keys = {**RUN_KEYS, "USAGE": USAGE_KEY}
    return {**agent_env(), **{f"HNX_SECRET_ORCHESTRATION_RUN_{k}": v for k, v in keys.items()}}


def test_run_tokens_and_the_backstop_render_their_keys_as_the_units_credentials(tmp_path):
    v = profile_vars(tmp_path, **run_key_vars("K1", "K2"))
    r = run_role(tmp_path, ROLE, "main", v, env=run_key_env(), verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    creds = "/run/credentials/hnx-orchestrator.service/"
    assert cfg["run_tokens"] == {
        "gateway": {
            "signing_kid": "K1",
            "keys": {k: {"file": f"{creds}run-token-{k}"} for k in ("K1", "K2")},
        }
    }
    assert cfg["run_usage"] == {
        "gateway_url": "https://llm.example.internal",
        "key": {"file": creds + "run-usage-key"},
    }
    # the check outside the unit has no credential to read
    check = yaml.safe_load((etc / "controller.check.yaml").read_text())
    assert "run_tokens" not in check and "run_usage" not in check
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    files = {"run-token-K1": "K1", "run-token-K2": "K2"}
    for name, kid in files.items():
        path = etc / f"{name}.key"
        assert f"LoadCredential={name}:{path}" in unit
        assert path.read_text() == RUN_KEYS[kid] + "\n"
        assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert f"LoadCredential=run-usage-key:{etc}/run-usage.key" in unit
    assert (etc / "run-usage.key").read_text() == USAGE_KEY + "\n"
    for secret in (*RUN_KEYS.values(), USAGE_KEY):
        assert secret not in r.stdout + r.stderr + unit + (etc / "controller.yaml").read_text()
    again = run_role(tmp_path, ROLE, "main", v, env=run_key_env())
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    # the rotation's end and the backstop off: their files go with their settings
    after = {**v, **run_key_vars("K2", usage=False)}
    after |= {"orchestration_run_usage_gateway_url": "", "orchestration_run_usage_key_ref": ""}
    r = run_role(tmp_path, ROLE, "main", after, env=run_key_env())
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in etc.glob("run-*")) == ["run-token-K2.key"]
    assert "run-token-K1" not in (tmp_path / "units" / "hnx-orchestrator.service").read_text()


def test_a_rotated_out_run_key_stays_until_the_unit_is_up_without_it(tmp_path):
    v = profile_vars(tmp_path, **run_key_vars("K1", "K2"))
    r = run_role(tmp_path, ROLE, "main", v, env=run_key_env())
    assert r.returncode == 0, r.stdout + r.stderr
    refuses = Path(fake(tmp_path / "refuses-src", "import sys\nsys.exit(1)\n"))
    broken = {
        **v,
        **run_key_vars("K2"),
        "orchestration_binary": str(refuses),
        "orchestration_binary_sha256": sha(refuses),
    }
    r = run_role(tmp_path, ROLE, "main", broken, env=run_key_env())
    assert r.returncode != 0, r.stdout
    # it got past the configuration: the incoming controller is what refused it
    assert "Have the controller check" in r.stdout or "agents.yml" in r.stdout, r.stdout
    # the unit and the configuration still name K1, so the next restart needs its file
    etc = tmp_path / "etc" / "orchestration"
    assert "run-token-K1" in (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    assert (etc / "run-token-K1.key").read_text() == RUN_KEYS["K1"] + "\n"


def broker_key_vars(*kids: str) -> dict:
    keys = [{"kid": k, "secret": run_ref("broker_" + k.lower())} for k in kids]
    return {"orchestration_broker_run_token_keys": keys}


def test_the_brokers_keys_render_apart_from_the_gateways(tmp_path):
    value = "broker-run-" + "b" * 30
    env = {**run_key_env(), f"HNX_SECRET_ORCHESTRATION_RUN_{'BROKER_B1'}": value}
    v = profile_vars(tmp_path, **run_key_vars("K1", usage=False), **broker_key_vars("B1"))
    r = run_role(tmp_path, ROLE, "main", v, env=env, verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc" / "orchestration"
    creds = "/run/credentials/hnx-orchestrator.service/"
    cfg = yaml.safe_load((etc / "controller.yaml").read_text())
    assert cfg["run_tokens"]["broker"] == {
        "signing_kid": "B1",
        "keys": {"B1": {"file": creds + "broker-run-token-B1"}},
    }
    assert list(cfg["run_tokens"]) == ["gateway", "broker"]
    unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
    key = etc / "broker-run-token-B1.key"
    assert f"LoadCredential=broker-run-token-B1:{key}" in unit
    assert key.read_text() == value + "\n"
    assert value not in r.stdout + r.stderr + unit
    again = run_role(tmp_path, ROLE, "main", v, env=env)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    off = {**v, "orchestration_broker_run_token_keys": []}
    r = run_role(tmp_path, ROLE, "main", off, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in etc.glob("*run-token*")) == ["run-token-K1.key"]
    assert "broker" not in yaml.safe_load((etc / "controller.yaml").read_text())["run_tokens"]


BAD_RUN = [
    ("three_keys", run_key_vars("K1", "K2", "K3")),
    ("one_ref_twice", {"orchestration_run_token_keys": [{"kid": k, "secret": run_ref("k1")} for k in ("a", "b")]}),
    ("a_callers_token", {"orchestration_run_token_keys": [{"kid": "a", "secret": "secret:orchestration/jobs-token"}]}),
    ("a_kid_with_a_slash", {"orchestration_run_token_keys": [{"kid": "a/b", "secret": run_ref("k1")}]}),
    ("the_brokers_key_is_the_gateways", {**run_key_vars("K1", usage=False),
                                         "orchestration_broker_run_token_keys": [{"kid": "b", "secret": run_ref("k1")}]}),
    ("usage_without_a_key", {"orchestration_run_usage_gateway_url": "https://llm.example.internal"}),
    ("a_key_without_a_url", {"orchestration_run_usage_key_ref": run_ref("usage")}),
    ("usage_over_plain_http", {**run_key_vars(), "orchestration_run_usage_gateway_url": "http://llm.example.internal"}),
    ("tokens_on_the_exec_runner", {**run_key_vars("K1"), "orchestration_runner_kind": "exec",
                                   "orchestration_agent_profiles": []}),
]  # fmt: skip


@pytest.mark.parametrize("case,over", BAD_RUN, ids=[c for c, _ in BAD_RUN])
def test_malformed_run_token_settings_are_refused_before_a_file_is_written(tmp_path, case, over):
    v = profile_vars(tmp_path, **over)
    r = run_role(tmp_path, ROLE, "main", v, env=run_key_env())
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "etc" / "orchestration").exists()


def test_a_brokers_key_reference_used_for_anything_else_is_refused(tmp_path):
    v = profile_vars(tmp_path, **run_key_vars("K1", usage=False))
    refs = {
        "events": v.get("orchestration_events_ref", "secret:orchestration/events-token"),
        "gateway": v.get("orchestration_gateway_key_ref", "secret:orchestration/gateway-key"),
        "gateway_usage": run_ref("gu"),
        "backstop": run_ref("usage"),
        "gateway_run": run_ref("k1"),
        "caller": "secret:orchestration/jobs-token",
        "profile": key_ref(next(iter(AGENT_KEYS))),
    }
    others = {
        "gateway_usage": {"orchestration_gateway_usage_key_ref": refs["gateway_usage"]},
        "backstop": {
            "orchestration_run_usage_gateway_url": "https://llm.example.internal",
            "orchestration_run_usage_key_ref": refs["backstop"],
        },
    }
    cases = [
        {
            "orchestration_broker_run_token_keys": [{"kid": "b", "secret": ref}],
            **others.get(name, {}),
        }
        for name, ref in {**refs, "its_own": run_ref("own")}.items()
    ]
    *got, own = run_cases(tmp_path, ROLE, "validate", v, cases, parallel=True)
    assert own == (False, ""), own
    for name, (failed, message) in zip(refs, got, strict=True):
        assert failed and "orchestration_broker_run_token_keys is" in message, (name, message)


def test_readiness_reads_the_brokers_keys_and_refuses_a_gateway_keys_value(tmp_path):
    v = profile_vars(tmp_path, **run_key_vars("K1", usage=False), **broker_key_vars("B1"))
    name = f"HNX_SECRET_ORCHESTRATION_RUN_{'BROKER_B1'}"
    for value, said in (
        ("broker-run-" + "b" * 30, ""),
        ("short", "Forms by reference"),
        (RUN_KEYS["K1"], "holds the value of one of"),
    ):
        r = run_role(tmp_path, ROLE, "readiness", v, env={**run_key_env(), name: value})
        assert (r.returncode == 0) is not said and said in r.stdout, (said, r.stdout)
        assert RUN_KEYS["K1"] not in r.stdout + r.stderr


def _role_tasks(name: str) -> list[dict]:
    """The tasks of one file, those inside a block too (never the block itself)."""
    path = ROOT / "modules" / "orchestration" / "roles" / "orchestration" / "tasks" / name

    def flat(tasks: list[dict]) -> list[dict]:
        parts = ("block", "rescue", "always")
        return [
            f
            for t in tasks
            for f in (flat([s for k in parts for s in t.get(k, [])]) if "block" in t else [t])
        ]

    return flat(yaml.safe_load(path.read_text(encoding="utf-8")))


def test_every_task_that_writes_a_secret_hides_it():
    reading = [t for t in _role_tasks("config.yml") if "lookup('hnx_secret'" in str(t)]
    assert len(reading) >= 3 and all(t.get("no_log") is True for t in reading), reading


def test_a_changed_broker_key_leaves_a_restart_owed():
    (write,) = [t for t in _role_tasks("config.yml") if "broker-run-token-" in str(t)]
    (mark,) = [t for t in _role_tasks("config.yml") if t["name"] == "Mark a restart as owed"]
    assert f"or {write['register']} | default({{}}) is changed" in mark["when"]


def test_the_recall_setting_is_off_until_the_site_names_the_brokers_socket(tmp_path):
    v = profile_vars(tmp_path)
    etc = tmp_path / "etc" / "orchestration"
    on = {**v, "orchestration_recall_broker_socket": "/run/hnx-broker/broker.sock"}
    for over, want, group in (
        (on, {"broker_socket": "/run/hnx-broker/broker.sock", "tick_seconds": 10}, True),
        (v, None, False),  # the default: off, and off again takes it out
    ):
        r = run_role(tmp_path, ROLE, "main", over, env=agent_env())
        assert r.returncode == 0, r.stdout + r.stderr
        assert yaml.safe_load((etc / "controller.yaml").read_text()).get("recall") == want
        unit = (tmp_path / "units" / "hnx-orchestrator.service").read_text()
        assert ("SupplementaryGroups=hnx-broker-clients" in unit) is group


def test_a_malformed_recall_setting_is_refused(tmp_path):
    good = {"orchestration_recall_broker_socket": "/run/hnx-broker/broker.sock"}
    cases = [
        {"orchestration_recall_broker_socket": "broker.sock"},
        {"orchestration_recall_broker_socket": "/run/../etc/x"},
        {**good, "orchestration_recall_tick_seconds": 61},
        {**good, "orchestration_recall_tick_seconds": 0},
        {**good, "orchestration_recall_broker_group": "a b"},
        good,
    ]
    *got, fine = run_cases(tmp_path, ROLE, "validate", profile_vars(tmp_path), cases, parallel=True)
    assert fine == (False, ""), fine
    for case, (failed, message) in zip(cases, got, strict=False):
        assert failed and "orchestration_recall" in message, (case, message)


@pytest.mark.parametrize("claim", ["1.0", "1.1", "1.2"])
def test_the_contract_version_is_written_only_when_the_site_claims_more_than_1_0(tmp_path, claim):
    over = {"orchestration_agent_contract_version": claim}
    r = run_role(tmp_path, ROLE, "main", profile_vars(tmp_path, **over), env=agent_env())
    config = tmp_path / "etc" / "orchestration" / "controller.yaml"
    if claim == "1.2":
        assert r.returncode != 0 and not config.exists()
        return
    assert r.returncode == 0, r.stdout + r.stderr
    written = yaml.safe_load(config.read_text())["runner"]["agent"].get("contract_version")
    assert written == (None if claim == "1.0" else claim)
