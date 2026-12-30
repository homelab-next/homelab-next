# SPDX-License-Identifier: Apache-2.0
"""Role ``orchestration``: the timer that starts due memory passes (ADR-0050 plan step 6c).

* off (the default) the role writes no unit and no file, and calls systemd for none.
* on, the service, the timer, the settings and the token files; the timer is started only after the
  controller answers its token, is stopped first when the controller is restarted, restored or
  migrated, and a second run is ``changed=0``; switched off again, all of it goes.
* every refusal, with its message, before a file is written.

The role writes the sources file under ``/etc``, as root's, and refuses files under ``/tmp``, so the
tests that run the whole role run a copy of it with those spelled for the test's folder and user.
"""

from __future__ import annotations

import grp
import http.server
import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_cases, run_role
from test_orchestration_role import (
    LOOP,
    ROLE,
    ROOT,
    SECRETS,
    TOKENS,
    USER,
    exported,
    fake_binary,
    free_port,
    registry,
    tree_text,
    vars_for,
)
from test_orchestration_runner_kinds import agent_env, profile_vars, run_pack_vars

from tests.conform.controller_rig import controller_binary

__all__ = ["controller_binary"]  # the session fixture, imported for its test

pytestmark = pytest.mark.requires_tool("ansible-playbook")

GROUP = grp.getgrgid(os.getgid()).gr_name
UNIT = "hnx-memory-consolidate"
CONTROLLER = "hnx-orchestrator.service"
TOKEN = "M" * 12 + "m" * 28
NOTIFY = "-".join(["tk", "n" * 20])
REF = "secret:orchestration/memory-token"
NOTIFY_REF = "secret:orchestration/memory-notify-token"
CALLER = {"name": "memory-consolidate", "secret": REF, "scopes": ["consolidate"]}
MEMORY_ENV = {
    "HNX_SECRET_ORCHESTRATION_MEMORY_TOKEN": TOKEN,
    "HNX_SECRET_ORCHESTRATION_MEMORY_NOTIFY_TOKEN": NOTIFY,
}


class Stand(http.server.ThreadingHTTPServer):
    """A controller that answers /healthz, and /jobs to the memory passes' token alone."""

    def __init__(self, log: Path):
        outer = self
        self.refuse = False

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                code = 200
                if self.path.startswith("/jobs"):
                    good = self.headers.get("Authorization") == f"Bearer {TOKEN}"
                    code = 403 if outer.refuse or not good else 200
                    with log.open("a") as fh:
                        fh.write(f"GET {self.path} {code}\n")
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        super().__init__((LOOP, free_port()), H)
        threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()


@pytest.fixture
def stand(tmp_path):
    s = Stand(tmp_path / "calls.log")
    yield s
    s.shutdown()
    s.server_close()


def systemctl(tmp: Path) -> str:
    """Logs each call and keeps, per unit, whether it is enabled and active."""
    state = str(tmp / "units.json")
    return fake(
        tmp / "systemctl-units",
        "import json, os, sys\n"
        f"log, st = {str(tmp / 'calls.log')!r}, {state!r}\n"
        "open(log, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "have = json.load(open(st)) if os.path.exists(st) else {'enabled': [], 'active': [], 'failed': []}\n"
        "c, units = sys.argv[1], sys.argv[2:]\n"
        "if c in ('is-active', 'is-enabled', 'is-failed'):\n"
        "    on = units[0] in have[c[3:]]\n"
        "    print(c[3:] if on else 'no')\n"
        "    sys.exit(0 if on else 1)\n"
        "for u in units:\n"
        "    for verb, key, on in (('enable', 'enabled', 1), ('disable', 'enabled', 0),\n"
        "                          ('start', 'active', 1), ('restart', 'active', 1),\n"
        "                          ('stop', 'active', 0), ('reset-failed', 'failed', 0)):\n"
        "        if c == verb:\n"
        "            have[key] = sorted(set(have[key]) - {u} | ({u} if on else set()))\n"
        "json.dump(have, open(st, 'w'))\n",
    )


def calls(tmp: Path) -> list[str]:
    log = tmp / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


def moves(tmp: Path) -> list[str]:
    """What was done to the timer and the controller, and the controller's answers, in order."""
    words = ("enable", "disable", "start", "restart", "stop", "reset-failed", "GET")
    return [c for c in calls(tmp) if c.split()[0] in words]


def copied_role(tmp: Path) -> str:
    """The role, with the sources file under the test's folder and /tmp a readable place."""
    dest = tmp / "role-copy" / "orchestration"
    shutil.copytree(ROLE, dest)
    for p in dest.rglob("*.yml"):
        text = p.read_text()
        text = text.replace("/etc/hnx-run-pack", str(tmp / "etc" / "hnx-run-pack"))
        text = text.replace("(?!/(home|root|tmp|run/user)", "(?!/(home|root|run/user)")
        # the sources file is root's on a host; here the test's user stands for root
        text = text.replace(
            "owner: root\n    group: root\n", f"owner: {USER}\n    group: {GROUP}\n"
        )
        p.write_text(text)
    return str(dest)


def profiles(tmp: Path, **docs: dict) -> None:
    site = tmp / "site"
    site.mkdir(exist_ok=True)
    for key, doc in docs.items():
        (site / f"{key}.json").write_text(json.dumps({"id": f"profile:{key}", **doc}))


def pack_vars(tmp: Path) -> dict:
    """The run pack of two agents, the memory's two files already started."""
    v = run_pack_vars(tmp)
    site = tmp / "site"
    named = []
    for key in ("triage", "collect"):
        named += ["--profile", str(site / f"{key}.json")]
    named += ["--policy", str(site / "policy.yml"), "--lock", str(site / "profiles.lock")]
    command = v["orchestration_run_pack_command"]
    v["orchestration_run_pack_command"] = [
        *command,
        *named,
        "--agents",
        str(site / "agents.yml"),
        "--sources",
        str(tmp / "etc" / "hnx-run-pack" / "sources.json"),
    ]
    memory = tmp / "memory"
    memory.mkdir(exist_ok=True)
    (memory / "state.json").write_text("{}")
    (memory / "deny").write_text("{}")
    v.update(
        orchestration_run_pack_records_dir=str(tmp / "var" / "run-records"),
        orchestration_run_pack_sources={"profile:triage": "spool-a", "profile:collect": ""},
        orchestration_memory_index_dir=str(tmp / "memory-index"),
    )
    return v


def on_vars(tmp: Path) -> dict:
    return {
        "orchestration_memory_consolidate_ref": REF,
        "orchestration_extra_callers": [CALLER],
        "orchestration_memory_consolidate_notify": {
            "topic": "lab-topic",
            "token_ref": NOTIFY_REF,
            "ceiling": "red",
        },
        "orchestration_memory_last_run_dir": str(tmp / "last-run"),
        "orchestration_memory_last_run_group": GROUP,
        "orchestration_memory_last_run_writer": str(tmp / "libexec" / "hnx-last-run"),
    }


def site(tmp: Path, port: int = 8088, **kw) -> dict:
    """A site whose triage agent is opted into memory consolidation; the other compiled profile the
    pack names is opted in too and is no agent of the role."""
    opted = {"memory_consolidation": {"every": "24h"}}
    profiles(tmp, triage=opted, collect={"id": "profile:outsider", **opted})
    v = profile_vars(
        tmp,
        **{
            **pack_vars(tmp),
            **on_vars(tmp),
            "ansible_host": LOOP,
            "orchestration_bind": LOOP,
            "orchestration_port": port,
            "orchestration_start": True,
            "orchestration_systemctl_cli": systemctl(tmp),
            "orchestration_agent_probe": False,
            **kw,
        },
    )
    # written after profile_vars, which writes a registry of its own at the same path
    registry(
        tmp,
        **{
            "llm-gateway": ("gateway-01.example.internal", 4000, "https"),
            "notify": ("notify-01.example.internal", 443, "https"),
        },
    )
    return v


def env() -> dict:
    return {**agent_env(), **MEMORY_ENV}


def files(tmp: Path) -> dict[str, Path]:
    etc, units = tmp / "etc" / "orchestration", tmp / "units"
    return {
        "service": units / f"{UNIT}.service",
        "timer": units / f"{UNIT}.timer",
        "settings": etc / "memory-consolidate.yml",
        "token": etc / "memory-consolidate.token",
        "notify": etc / "memory-consolidate-notify.token",
    }


def mode(p: Path) -> str:
    return oct(p.stat().st_mode & 0o777)


def ran(tmp: Path, role: str, v: dict, tasks_from: str = "main", **kw):
    (tmp / "calls.log").unlink(missing_ok=True)
    r = run_role(tmp, role, tasks_from, v, env=env(), **kw)
    assert r.returncode == 0, r.stdout + r.stderr
    return r


def last_run_record(service: str) -> Path:
    """The record that the unit's own ``hnx-last-run start`` line writes, with the real writer."""
    line = next(x for x in service.splitlines() if "hnx-last-run start" in x)
    argv = shlex.split(line.split("=", 1)[1])[1:]
    writer = ROOT / "ansible" / "roles" / "last_run" / "files" / "hnx-last-run.py"
    subprocess.run([sys.executable, str(writer), *argv], check=True)
    (record,) = Path(argv[argv.index("--dir") + 1]).glob("*.json")
    return record


def failed_run(tmp: Path) -> None:
    """The last run of the service ended failed, as the fake systemctl holds it."""
    state = tmp / "units.json"
    have = json.loads(state.read_text())
    state.write_text(json.dumps({**have, "failed": [f"{UNIT}.service"]}))


# ------------------------------------------------------------------------------- off


def test_off_by_default_there_is_no_unit_no_file_and_no_call_for_the_timer(tmp_path):
    v = vars_for(tmp_path, fake_binary(tmp_path), orchestration_systemctl_cli=systemctl(tmp_path))
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not any(p.exists() for p in files(tmp_path).values())
    assert not any(UNIT in c for c in calls(tmp_path))
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


# ------------------------------------------------------------------------------- on, then off


def test_the_timer_is_installed_followed_through_a_restart_and_taken_away_again(tmp_path, stand):
    role, v = copied_role(tmp_path), site(tmp_path, stand.server_port)
    r = ran(tmp_path, role, v)
    f = files(tmp_path)
    for name in ("token", "notify", "settings"):
        assert mode(f[name]) == "0o600" and f[name].owner() == USER, name
    assert mode(f["service"]) == mode(f["timer"]) == "0o644"
    assert f["token"].read_text() == TOKEN + "\n" and f["notify"].read_text() == NOTIFY + "\n"
    for secret in (TOKEN, NOTIFY):
        assert secret not in r.stdout
        assert tree_text(tmp_path / "units").count(secret) == 0
        assert secret not in f["settings"].read_text()

    unit = f["service"].read_text()
    hnx = str(tmp_path / "hnx")
    site_dir, memory = tmp_path / "site", tmp_path / "memory"
    sources = "/etc/hnx-run-pack/sources.json"  # as the pack command names it on a host
    assert (
        f"ExecStart={hnx} agent memory consolidate --due {site_dir}/triage.json"
        f" --policy {site_dir}/policy.yml --lock {site_dir}/profiles.lock"
        f" --state {memory}/state.json --deny {memory}/deny --sources {sources}"
        " --config %d/settings\n"
    ) in unit
    assert "collect.json" not in unit  # not one of the role's agents
    for line in (
        "Type=oneshot",
        "User=hnx-memory",
        f"LoadCredential=token:{f['token']}",
        f"LoadCredential=notify-token:{f['notify']}",
        f"LoadCredential=settings:{f['settings']}",
        f"RuntimeDirectory={UNIT}",
        "RuntimeDirectoryMode=0700",
        f"ExecStartPre=/usr/bin/install -m 0400 %d/token %d/notify-token %t/{UNIT}/",
        "Environment=HNX_ENDPOINT_NOTIFY=https://notify-01.example.internal" + ":443",
        f"StateDirectory={UNIT}",
        f"ReadWritePaths={memory}",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
        "SystemCallFilter=@system-service",
    ):
        assert f"\n{line}\n" in unit, line
    timer = f["timer"].read_text()
    assert "\nOnCalendar=*-*-* 01..03:00/20:00 UTC\n" in timer
    assert "\nRandomizedDelaySec=300\n" in timer and "\nPersistent=false\n" in timer
    settings = yaml.safe_load(f["settings"].read_text())
    assert settings == {
        "controller_url": f"http://{LOOP}:{stand.server_port}",
        "token_file": f"/run/{UNIT}/token",
        "allow_plaintext": False,
        "notify_state": f"/var/lib/{UNIT}/notify.json",
        "notify": {
            "topic": "lab-topic",
            "token_file": f"/run/{UNIT}/notify-token",
            "ceiling": "red",
            "allow_plaintext": False,
        },
    }
    assert (tmp_path / "libexec" / "hnx-last-run").exists()

    # the controller first, then its answer to the token, then the timer
    done = moves(tmp_path)
    start = done.index(f"start {CONTROLLER}")
    answered = done.index("GET /jobs?limit=1 200")
    assert start < answered < done.index(f"restart {UNIT}.timer"), done
    assert f"enable {UNIT}.timer" in done

    again = ran(tmp_path, role, v)
    assert "changed=0" in again.stdout, again.stdout
    assert [c for c in moves(tmp_path) if not c.startswith("GET")] == []

    # a restart of the controller: the timer is stopped first and started after the answer
    waits = {"orchestration_job_wait_units": ["example-job@*.service"]}
    ran(tmp_path, role, {**v, "orchestration_concurrency": 4, **waits})
    # the running jobs are asked about while the timer is still there
    words = [c.split()[0] for c in calls(tmp_path)]
    assert words.index("list-units") < words.index("stop"), calls(tmp_path)
    done = moves(tmp_path)
    stopped = done.index(f"stop {UNIT}.timer {UNIT}.service")
    restarted = done.index(f"restart {CONTROLLER}")
    assert stopped < restarted < done.index(f"restart {UNIT}.timer"), done

    # switched off: stopped, disabled and removed, with its files and its last-run record
    record = last_run_record(f["service"].read_text())
    failed_run(tmp_path)
    off = {**v, "orchestration_concurrency": 4, "orchestration_memory_consolidate_ref": ""}
    off["orchestration_extra_callers"] = []
    ran(tmp_path, role, off)
    assert not any(p.exists() for p in f.values()) and not record.exists()
    done = moves(tmp_path)
    assert done[:3] == [
        f"stop {UNIT}.timer {UNIT}.service",
        f"reset-failed {UNIT}.service",
        f"disable {UNIT}.timer",
    ], done
    assert "daemon-reload" in calls(tmp_path)
    assert not any(c.startswith(("start " + UNIT, "restart " + UNIT)) for c in done)
    again = ran(tmp_path, role, off)
    assert "changed=0" in again.stdout, again.stdout
    assert not any(UNIT in c for c in calls(tmp_path))


def test_the_timer_is_not_started_while_the_controller_refuses_its_token(tmp_path, stand):
    role, v = copied_role(tmp_path), site(tmp_path, stand.server_port)
    stand.refuse = True
    r = run_role(tmp_path, role, "main", v, env=env())
    assert r.returncode != 0 and TOKEN not in r.stdout
    said = " ".join(r.stdout.split())
    assert "answered HTTP 403 to the memory passes' token" in said, r.stdout
    assert "then run the role again" in said
    assert f"restart {UNIT}.timer" not in calls(tmp_path)


def test_a_restore_stops_the_timer_first_and_starts_it_again(tmp_path, stand):
    role, v = copied_role(tmp_path), site(tmp_path, stand.server_port)
    ran(tmp_path, role, v)
    other = tmp_path / "other"
    other.mkdir()
    _, var = exported(other, fake_binary(other))
    ran(tmp_path, role, {**v, "orchestration_restore_source": str(var / "export")}, "restore")
    done = moves(tmp_path)
    stopped = done.index(f"stop {UNIT}.timer {UNIT}.service")
    down = done.index(f"stop {CONTROLLER}")
    up = done.index(f"start {CONTROLLER}")
    assert stopped < down < up < done.index(f"restart {UNIT}.timer"), done


def test_a_migration_stops_the_timer_before_the_controller():
    tasks = yaml.safe_load((Path(ROLE) / "tasks" / "migrate.yml").read_text())
    assert tasks[0]["ansible.builtin.include_tasks"] == "jobs_wait.yml"  # before any stop
    assert tasks[1]["ansible.builtin.include_tasks"] == "memory_timer_stop.yml"
    assert tasks[2]["name"].startswith("Stop the controller")


def test_removing_the_module_takes_the_timer_away_before_the_controller():
    plays = yaml.safe_load((Path(ROLE).parents[1] / "playbooks" / "remove.yml").read_text())
    tasks = [t for play in plays for t in play.get("tasks", [])]
    at = [
        i
        for i, t in enumerate(tasks)
        if t.get("ansible.builtin.include_role", {}).get("tasks_from") == "memory_timer_absent"
    ]
    stops = [i for i, t in enumerate(tasks) if t.get("name") == "Stop and disable the unit"]
    assert len(at) == 1 and len(stops) == 1 and at[0] < stops[0], tasks


def test_the_command_and_its_settings_take_what_the_role_rendered(tmp_path, stand, monkeypatch):
    """The unit's own command line, parsed by the command, and its settings, by its loader."""
    from homelabnext.agent import consolidate, consolidate_due
    from homelabnext.orchestration.verdict import _build_notifier

    role, v = copied_role(tmp_path), site(tmp_path, stand.server_port)
    ran(tmp_path, role, v)
    f = files(tmp_path)
    (line,) = [x for x in f["service"].read_text().splitlines() if x.startswith("ExecStart=")]
    argv = shlex.split(line.removeprefix("ExecStart="))
    seen = {}
    monkeypatch.setattr(consolidate_due, "run", lambda p, **kw: seen.update(kw, profiles=p) or 0)
    assert consolidate.main(argv[argv.index("consolidate") + 1 :]) == 0
    assert seen["due"] and seen["profiles"] == [str(tmp_path / "site" / "triage.json")]

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    for name, src in (("token", f["token"]), ("notify-token", f["notify"])):
        (run_dir / name).write_bytes(src.read_bytes())
        (run_dir / name).chmod(0o400)
    text = f["settings"].read_text().replace(f"/run/{UNIT}", str(run_dir))
    (run_dir / "settings").write_text(text.replace(f"/var/lib/{UNIT}", str(run_dir)))
    s = consolidate_due.load_settings(run_dir / "settings")
    (url,) = [x for x in f["service"].read_text().splitlines() if x.startswith("Environment=")]
    monkeypatch.setenv(*url.removeprefix("Environment=").split("=", 1))
    from types import SimpleNamespace

    built = _build_notifier(SimpleNamespace(notify=s.notify, state=s.notify_state))
    assert built is not None and consolidate_due.Jobs(s) is not None


def test_a_dry_run_of_an_empty_machine_passes_and_writes_nothing(tmp_path):
    role, v = copied_role(tmp_path), site(tmp_path, free_port())
    shutil.rmtree(tmp_path / "site")
    r = run_role(tmp_path, role, "main", v, env=env(), check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not any(p.exists() for p in files(tmp_path).values())
    assert not (tmp_path / "libexec").exists()
    assert not any(c.split()[0] in ("enable", "start", "restart") for c in calls(tmp_path))


def test_the_real_controller_answers_a_consolidate_token(tmp_path, controller_binary):
    port = free_port()
    v = vars_for(
        tmp_path, controller_binary, ansible_host=LOOP, orchestration_bind=LOOP,
        orchestration_port=port, orchestration_extra_callers=[CALLER],
    )  # fmt: skip
    extra = {**v, "orchestration_systemctl_cli": systemctl(tmp_path)}
    r = run_role(tmp_path, ROLE, "main", v, env={**SECRETS, **MEMORY_ENV})
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = tmp_path / "etc" / "orchestration" / "controller.yaml"
    log = (tmp_path / "controller.log").open("w")
    proc = subprocess.Popen(
        [str(controller_binary), "serve", "--config", str(cfg)], stdout=log, stderr=log
    )
    try:
        extra["orchestration_memory_consolidate_ref"] = REF
        r = run_role(tmp_path, ROLE, "memory_timer_start", extra, env=MEMORY_ENV)
        assert r.returncode == 0, r.stdout + r.stderr
        assert f"restart {UNIT}.timer" in calls(tmp_path)
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        log.close()
    assert TOKENS["ADMIN"] not in r.stdout


def test_a_failed_run_is_cleared_when_the_controller_is_restarted(tmp_path, stand):
    role, v = copied_role(tmp_path), site(tmp_path, stand.server_port)
    ran(tmp_path, role, v)
    failed_run(tmp_path)
    ran(tmp_path, role, {**v, "orchestration_concurrency": 4})
    assert f"reset-failed {UNIT}.service" in moves(tmp_path)


# ------------------------------------------------------------------------------- refusals


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("{not: [yaml", "not a compiled profile"),
        ("[a, list]", "not a compiled profile"),
        ("#" * (1024 * 1024 + 1), "is over 1048576 bytes"),
    ],
    ids=["not-yaml", "not-a-mapping", "too-large"],
)
def test_a_compiled_profile_that_cannot_be_read_is_refused_by_its_path(tmp_path, text, said):
    role, v = copied_role(tmp_path), site(tmp_path)
    broken = tmp_path / "site" / "collect.json"
    broken.write_text(text)
    r = run_role(tmp_path, role, "main", v, env=env())
    out = " ".join(r.stdout.split())
    assert r.returncode != 0 and said in out and str(broken) in out, r.stdout
    assert not (tmp_path / "etc" / "orchestration").exists()


def test_each_setting_that_cannot_work_is_refused_by_name(tmp_path):
    base = {**site(tmp_path), "orchestration_run_pack_command": pack_vars(tmp_path)[
        "orchestration_run_pack_command"]}  # fmt: skip
    command = [
        "/opt/hnx/bin/hnx", "agent", "run", "pack", "--state", "/srv/memory/state.json",
        "--deny", "/srv/memory/deny", "--profile", "/srv/site/triage.json", "--policy",
        "/srv/site/policy.yml", "--lock", "/srv/site/profiles.lock", "--agents",
        "/srv/site/agents.yml", "--sources", "/etc/hnx-run-pack/sources.json",
    ]  # fmt: skip
    wrapped = ["/usr/bin/env", "A=b c", *command]
    report = ["/opt/hnx/bin/hnx", "agent", "run", "report", *command[4:8]]
    base.update(
        orchestration_run_pack_command=command,
        orchestration_run_pack_report_command=report,
        orchestration_run_pack_records_dir="/srv/hnx/records",
        orchestration_memory_index_dir="/srv/index",
    )

    def without(word: str) -> list[str]:
        i = command.index(word)
        return command[:i] + command[i + 2 :]

    def moved(word: str, to: str) -> list[str]:
        i = command.index(word)
        return [*command[: i + 1], to, *command[i + 2 :]]

    notify = base["orchestration_memory_consolidate_notify"]
    token = "one entry of the tokens list with the"
    need = "without them no pass can be built"
    two = "each as two words"
    page = "pages a stuck window"
    cases = [
        ({}, None),
        ({"orchestration_memory_consolidate_ref": "plain"}, token),
        ({"orchestration_extra_callers": []}, token),
        ({"orchestration_extra_callers": [{**CALLER, "scopes": ["read"]}]}, token),
        ({"orchestration_memory_index_dir": ""}, need),
        ({"orchestration_run_pack_sources": {}, "orchestration_run_pack_command":
          without("--sources")}, need),
        ({"orchestration_run_pack_command": without("--profile")}, two),
        ({"orchestration_run_pack_command": without("--lock")}, two),
        ({"orchestration_run_pack_command": [*command, "--profile=/srv/x.json"]}, two),
        ({"orchestration_run_pack_command": moved("--profile", "/home/a/triage.json")}, two),
        ({"orchestration_run_pack_command": moved("--policy", "/srv/a b.yml")}, two),
        ({"orchestration_run_pack_command": wrapped}, two),
        ({"orchestration_memory_consolidate_calendar": "daily"}, "OnCalendar value ending"),
        ({"orchestration_memory_consolidate_calendar": "daily UTC\nPersistent=true UTC"},
         "OnCalendar value ending"),
        ({"orchestration_memory_consolidate_notify": {}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "ceiling": "black"}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "token_ref": REF}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "url": "x"}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "topic": "a topic"}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "token_ref": "plain"}}, page),
        ({"orchestration_memory_consolidate_notify": {**notify, "id": "No Slug"}}, page),
    ]  # fmt: skip
    got = run_cases(tmp_path, ROLE, "validate", base, [c for c, _ in cases], parallel=True)
    for (over, said), (failed, message) in zip(cases, got, strict=True):
        assert failed is (said is not None), (over, message)
        assert said is None or said in " ".join(message.split()), (over, message)


@pytest.mark.parametrize(
    "case", ["nobody", "no-source", "not-an-agent", "missing", "notify-http", "notify-token"]
)
def test_what_leaves_the_timer_without_work_or_a_page_is_refused_before_a_file_is_written(
    tmp_path, case
):
    role, v = copied_role(tmp_path), site(tmp_path)
    secrets = env()
    opted = {"memory_consolidation": {"every": "24h"}}
    said = "would have nothing to start"
    if case == "nobody":
        profiles(tmp_path, triage={})
    elif case == "no-source":
        v["orchestration_run_pack_sources"] = {"profile:collect": ""}
    elif case == "not-an-agent":
        profiles(tmp_path, triage={})
        (tmp_path / "site" / "collect.json").write_text(json.dumps({"id": "profile:x", **opted}))
        # the sources file names it: only the role's own list of agents leaves it out
        v["orchestration_run_pack_sources"] = {"profile:triage": "spool-a", "profile:x": ""}
    elif case == "missing":
        (tmp_path / "site" / "collect.json").unlink()
        said = "not on the host:"
    elif case == "notify-http":
        v["hnx_registry_file"] = str(
            registry(
                tmp_path,
                **{
                    "llm-gateway": ("gateway-01.example.internal", 4000, "https"),
                    "notify": ("notify-01.example.internal", 8080, "http"),
                },
            )
        )
        said = "its token needs https"
    else:
        secrets["HNX_SECRET_ORCHESTRATION_MEMORY_NOTIFY_TOKEN"] = "a b " * 4
        said = "must be 8 characters or more"
    r = run_role(tmp_path, role, "main", v, env=secrets)
    assert r.returncode != 0 and said in " ".join(r.stdout.split()), r.stdout
    assert not (tmp_path / "etc" / "orchestration").exists()
    assert TOKEN not in r.stdout and NOTIFY not in r.stdout
