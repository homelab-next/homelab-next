# SPDX-License-Identifier: Apache-2.0
"""The flow-monitor network-sensor role (found by slot, see network_monitor_module), run on localhost
against fake commands (CI is unprivileged): main builds the local image from the pinned base and
packages only when it is missing, writes one hardened capture unit per interface, restarts a capture
only when something changed, and a second run is ``changed=0``; a failed build stops before any unit is
written; bad inputs are refused first; health fails a stopped capture, a silent heartbeat, no packets
and drops over the bound; readiness refuses an address on a capture NIC."""

from __future__ import annotations

import grp
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import fake, first_run, host_writes_into_mounts, run_role

from tests.modules.network_monitor_module import MID, ROLE_DIR, P
from tests.suite_policy import require_tool

ROLE = str(ROLE_DIR)
CAPTURES = [
    {"slug": "mirror", "interface": "mirror0"},
    {"slug": "guests", "interface": "gre-guests"},
]
DOCKER = r"""
import os, sys
a = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write("engine " + " ".join(a) + "\n")
built = os.environ["FAKE_BUILT"]
if a[:2] == ["image", "inspect"]:
    sys.exit(0 if os.path.exists(built) else 1)
if a[:1] == ["build"]:
    if os.path.exists(os.environ["FAKE_BUILD_FAILS"]):
        sys.stderr.write("package did not install\n")
        sys.exit(1)
    open(built, "w").write("x")
"""


def setup_fakes(tmp: Path, active: bool = True) -> dict:
    bindir = tmp / "bin"
    bindir.mkdir(exist_ok=True)
    fake(bindir / "engine", DOCKER)
    fake(
        bindir / "systemctl",
        "import os, sys\nopen(os.environ['FAKE_LOG'], 'a').write('systemctl ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        f"sys.exit({0 if active else 3} if 'is-active' in sys.argv else 0)\n",
    )
    fake(
        bindir / "ip",
        'import sys\nsys.stdout.write(\'[{"ifname":"x","addr_info":[{"family":"inet6"}]}]\')\n',
    )
    return {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "FAKE_LOG": str(tmp / "calls.log"),
        "FAKE_BUILT": str(tmp / "built"),
        "FAKE_BUILD_FAILS": str(tmp / "build.fails"),
    }


def sv(tmp: Path, **kw) -> dict:
    v = {
        "logical_id": "monitor",
        "capture_interfaces": CAPTURES,
        "build_dir": str(tmp / "build"),
        "log_root": str(tmp / "logs"),
        "unit_dir": str(tmp / "units"),
        "logrotate_dir": str(tmp / "logrotate"),
        "criteria_config_dir": str(tmp / "modcfg"),
        "criteria_manage_account": False,  # an account needs root; its group stands for it
        "criteria_user": grp.getgrgid(os.getgid()).gr_name,
        "docker_cli": str(tmp / "bin" / "engine"),
        "systemctl_cli": str(tmp / "bin" / "systemctl"),
        "siem_agent_conf": str(tmp / "ossec.conf"),  # not the one of the machine the tests run on
        "service_manage": False,
        "engine_check": False,
    }
    v.update(kw)
    return {P + k: x for k, x in v.items()}


def prepare(tmp: Path) -> None:
    for d in ("units", "logrotate"):
        (tmp / d).mkdir(parents=True, exist_ok=True)


def case(tmp: Path, hook: str = "main", **kw) -> dict:
    prepare(tmp)
    return {"role": ROLE, "tasks_from": hook, "extra_vars": sv(tmp, **kw), "env": setup_fakes(tmp)}


def defaults() -> dict:
    return yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())


def _first_main_builds_once_writes_hardened_units_and_a_second_run_changes_nothing(tmp_path):
    return case(tmp_path)


@first_run(_first_main_builds_once_writes_hardened_units_and_a_second_run_changes_nothing)
def test_main_builds_once_writes_hardened_units_and_a_second_run_changes_nothing(first):
    r, tmp = first
    assert r.returncode == 0, r.stdout + r.stderr
    d = defaults()
    dockerfile = (tmp / "build" / "Dockerfile").read_text()
    assert f"FROM {d[P + 'base_image']}" in dockerfile
    for p in d[P + "script_packages"]:
        assert f"{p['name']} --version {p['version']}" in dockerfile
    assert (tmp / "build" / f"self-signed.{MID}").is_file()
    assert "Stats::report_interval = 60sec" in (tmp / "build" / f"hnx-local.{MID}").read_text()
    log = (tmp / "calls.log").read_text()
    assert log.count("engine build -t ") == 1
    for c in CAPTURES:
        unit = (tmp / "units" / f"hnx-{MID}-{c['slug']}.service").read_text()
        assert f"-i {c['interface']} -C local" in unit and "--network host" in unit
        assert "--cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN" in unit
        assert "no-new-privileges:true" in unit and "--read-only" in unit and "--memory 2g" in unit
        assert f"{tmp}/logs/{c['slug']}:/" in unit
        assert unit.rstrip().count("ExecStart=") == 1 and "packages" in unit
        assert (tmp / "logs" / c["slug"]).is_dir()
    rot = (tmp / "logrotate" / f"hnx-{MID}").read_text()
    assert f"{tmp}/logs/*/*.log" in rot and "copytruncate" in rot and "maxsize 2G" in rot
    again = run_role(tmp, ROLE, "main", sv(tmp), env=setup_fakes(tmp))
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert (tmp / "calls.log").read_text().count("engine build -t ") == 1  # not rebuilt


def test_the_image_tag_follows_its_inputs(tmp_path):
    prepare(tmp_path)
    one = run_role(tmp_path, ROLE, "main", sv(tmp_path), env=setup_fakes(tmp_path))
    assert one.returncode == 0, one.stdout
    tag1 = next(
        ln
        for ln in (tmp_path / "calls.log").read_text().splitlines()
        if ln.startswith("engine build")
    )
    pk = defaults()[P + "script_packages"]
    changed = [{**pk[0], "version": "9" * 40}, *pk[1:]]
    (tmp_path / "built").unlink()
    two = run_role(
        tmp_path, ROLE, "main", sv(tmp_path, script_packages=changed), env=setup_fakes(tmp_path)
    )
    assert two.returncode == 0, two.stdout
    tag2 = [
        ln
        for ln in (tmp_path / "calls.log").read_text().splitlines()
        if ln.startswith("engine build")
    ][-1]
    assert tag1 != tag2


def test_a_failed_build_stops_before_any_unit_is_written(tmp_path):
    prepare(tmp_path)
    (tmp_path / "build.fails").write_text("")
    r = run_role(tmp_path, ROLE, "main", sv(tmp_path), env=setup_fakes(tmp_path))
    assert r.returncode != 0
    assert not list((tmp_path / "units").iterdir())


@pytest.mark.static
def test_a_capture_restarts_only_when_a_unit_the_script_or_the_image_changed():
    # the systemd module needs a real systemd, so CI reads the task: the restart is conditioned on
    # exactly the four things that change what a capture runs, and nothing else
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    restart = next(t for t in tasks if t.get("name", "").startswith("Restart the captures"))
    cond = " ".join(str(restart["when"]).split())
    for reg in ("units", "context", "script", "built"):
        assert f"{P}{reg} is changed" in cond
    assert f"{P}service_manage" in cond


@pytest.mark.parametrize(
    "bad",
    [
        {"capture_interfaces": []},
        {"capture_interfaces": [CAPTURES[0], {**CAPTURES[1], "slug": "mirror"}]},
        {"capture_interfaces": [{"slug": "a", "interface": "a-name-that-is-longer-than-fifteen"}]},
        {"capture_interfaces": [{"slug": "Bad Slug", "interface": "x0"}]},
        {"base_image": "docker.io/example/" + MID + ":8.0.8"},
        {
            "script_packages": [
                {"name": "owner/repo/pkg", "version": "master"},
                {"name": "x", "version": "v1"},
            ]
        },
        {"stats_interval": 5},
        {"stats_max_age_seconds": 30, "stats_interval": 60},
        {"max_drop_ratio": 0},
        {"criteria_stopped_minutes": 4},
        {"criteria_drop_minutes": 5, "stats_interval": 200, "stats_max_age_seconds": 600},
        {"criteria_min_packets": -1},
        {"criteria_user": "Bad User"},
        {"criteria_config_dir": "relative"},
        {"container_memory": "lots"},
        {"log_root": "relative"},
    ],
)
def test_main_refuses_bad_inputs_before_anything_is_written(tmp_path, bad):
    prepare(tmp_path)
    r = run_role(tmp_path, ROLE, "main", sv(tmp_path, **bad), env=setup_fakes(tmp_path))
    assert r.returncode != 0 and f"{MID}:" in r.stdout
    assert not (tmp_path / "build").exists() and not list((tmp_path / "units").iterdir())


# ----------------------------------------------------------------------------- health


def _health(tmp: Path, rows=None, active=True, age=0, **kw):
    prepare(tmp)
    rows = rows if rows is not None else [{"pkts_proc": 100, "pkts_dropped": 1}] * 3
    for c in CAPTURES:
        d = tmp / "logs" / c["slug"]
        d.mkdir(parents=True, exist_ok=True)
        f = d / "stats.log"
        f.write_text("".join(json.dumps(r) + "\n" for r in rows))
        t = f.stat().st_mtime - age
        os.utime(f, (t, t))
    return run_role(tmp, ROLE, "health", sv(tmp, **kw), env=setup_fakes(tmp, active))


def test_health_passes_with_running_captures_a_fresh_heartbeat_and_low_drops(tmp_path):
    r = _health(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr


def test_health_fails_a_stopped_capture(tmp_path):
    r = _health(tmp_path, active=False)
    assert r.returncode != 0 and "is-active" in r.stdout + r.stderr


def test_health_fails_a_silent_heartbeat(tmp_path):
    r = _health(tmp_path, age=3600)
    assert r.returncode != 0 and "stats.log was not written" in r.stdout


def test_health_fails_when_no_packets_were_processed(tmp_path):
    r = _health(tmp_path, rows=[{"pkts_proc": 0, "pkts_dropped": 0}] * 3)
    assert r.returncode != 0 and "0 packet(s) processed" in r.stdout


def test_health_fails_drops_over_the_bound(tmp_path):
    rows = [{"pkts_proc": 100, "pkts_dropped": 40}] * 3
    r = _health(tmp_path, rows=rows)
    assert r.returncode != 0 and "120 dropped" in r.stdout
    assert _health(tmp_path, rows=rows, max_drop_ratio=0.5).returncode == 0


# ----------------------------------------------------------------------------- readiness, upgrade


def test_readiness_refuses_an_ipv4_address_on_a_capture_interface(tmp_path):
    prepare(tmp_path)
    env = setup_fakes(tmp_path)
    fake(
        tmp_path / "bin" / "ip",
        'import sys\nsys.stdout.write(\'[{"ifname":"x","addr_info":[{"family":"inet"}]}]\')\n',
    )
    r = run_role(tmp_path, ROLE, "readiness", sv(tmp_path), env=env)
    assert r.returncode != 0 and "holds an IPv4 address" in r.stdout


def test_readiness_passes_with_addressless_capture_interfaces(tmp_path):
    prepare(tmp_path)
    r = run_role(tmp_path, ROLE, "readiness", sv(tmp_path), env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


def test_upgrade_refuses_another_repository_and_an_unpinned_target(tmp_path):
    prepare(tmp_path)
    repo = defaults()[P + "base_image"].split("@")[0].rsplit(":", 1)[0]
    for bad in (repo + ":9.0.0", "docker.io/other/x:1@sha256:" + "a" * 64):
        r = run_role(
            tmp_path, ROLE, "upgrade", sv(tmp_path, target_image=bad), env=setup_fakes(tmp_path)
        )
        assert r.returncode != 0 and "the target must be" in r.stdout
    ok = run_role(
        tmp_path,
        ROLE,
        "upgrade",
        sv(tmp_path, target_image=repo + ":9.0.0@sha256:" + "a" * 64),
        env=setup_fakes(tmp_path),
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr


# ----------------------------------------------------------------------------- the predecessor

ENGINE_STATE = r"""
import json, os, sys
a = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write("engine " + " ".join(a) + "\n")
path = os.environ["FAKE_CTRS"]
ctrs = json.load(open(path))
if a[:1] == ["inspect"]:
    c = ctrs.get(a[-1])
    if c is None:
        sys.exit(1)
    print(("true" if c["running"] else "false") + " " + c["restart"])
elif a[:1] == ["update"]:
    ctrs[a[-1]]["restart"] = "no"
elif a[:1] == ["stop"]:
    ctrs[a[-1]]["running"] = False
json.dump(ctrs, open(path, "w"))
"""
UNIT_STATE = r"""
import json, os, sys
a = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write("systemctl " + " ".join(a) + "\n")
path = os.environ["FAKE_UNITS"]
units = json.load(open(path))
u = units.get(a[-1], {"enabled": False, "active": False})
if a[0] == "is-enabled":
    print("enabled" if u["enabled"] else "disabled")
    sys.exit(0 if u["enabled"] else 1)
if a[0] == "is-active":
    sys.exit(0 if u["active"] else 3)
if a[:2] == ["disable", "--now"]:
    units[a[-1]] = {"enabled": False, "active": False}
    json.dump(units, open(path, "w"))
"""


def _retire_env(tmp: Path) -> dict:
    env = setup_fakes(tmp)
    fake(tmp / "bin" / "engine", ENGINE_STATE)
    fake(tmp / "bin" / "systemctl", UNIT_STATE)
    (tmp / "ctrs.json").write_text(
        json.dumps(
            {
                "old-mirror": {"running": True, "restart": "unless-stopped"},
                "old-guests": {"running": False, "restart": "unless-stopped"},
            }
        )
    )
    (tmp / "units.json").write_text(
        json.dumps({"old-watchdog.timer": {"enabled": True, "active": True}})
    )
    return {**env, "FAKE_CTRS": str(tmp / "ctrs.json"), "FAKE_UNITS": str(tmp / "units.json")}


def test_the_predecessor_is_retired_units_first_and_a_second_run_changes_nothing(tmp_path):
    """Once the module owns the captures, the predecessor's watchdog is disabled before its
    containers are touched (it would revive them), each container is kept from restarting and
    stopped, a container already gone is no error, and a second run changes nothing."""
    prepare(tmp_path)
    env = _retire_env(tmp_path)
    v = sv(
        tmp_path,
        service_manage=True,
        retired_units=["old-watchdog.timer"],
        retired_containers=["old-mirror", "old-guests", "old-gone"],
    )
    r = run_role(tmp_path, ROLE, "retire", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    ctrs = json.loads((tmp_path / "ctrs.json").read_text())
    assert ctrs == {
        "old-mirror": {"running": False, "restart": "no"},
        "old-guests": {"running": False, "restart": "no"},
    }
    log = (tmp_path / "calls.log").read_text().splitlines()
    disable = log.index("systemctl disable --now old-watchdog.timer")
    assert disable < log.index("engine update --restart=no old-mirror")
    assert "engine stop old-guests" not in log  # already stopped: only its restart policy changes
    again = run_role(tmp_path, ROLE, "retire", v, env=env)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_the_predecessors_agent_blocks_are_removed_and_the_modules_own_stays(tmp_path):
    """Each event is read once: the predecessor's localfile block (by its marker) is removed from the
    agent's configuration beside this module's own block, and other blocks are left alone."""
    prepare(tmp_path)
    conf = tmp_path / "ossec" / "ossec.conf"
    conf.parent.mkdir()
    conf.write_text(
        "<ossec_config/>\n"
        "<!-- BEGIN OLD BLOCK: flow logs -->\n<localfile>/opt/old/conn.log</localfile>\n"
        "<!-- END OLD BLOCK: flow logs -->\n"
        "<!-- BEGIN OLD BLOCK: something else -->\nkeep\n<!-- END OLD BLOCK: something else -->\n"
    )
    v = sv(
        tmp_path,
        service_manage=True,
        siem_agent_conf=str(conf),
        siem_agent_unit="",
        retired_siem_markers=["OLD BLOCK: flow logs"],
    )
    r = run_role(tmp_path, ROLE, "siem", v, env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    text = conf.read_text()
    assert "/opt/old/conn.log" not in text and "flow logs" not in text
    assert "keep" in text and f"{tmp_path}/logs/mirror/conn.log" in text
    again = run_role(tmp_path, ROLE, "siem", v, env=setup_fakes(tmp_path))
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


@pytest.mark.parametrize(
    "units,containers,runs",
    [(["old.timer"], [], True), ([], ["old-ctr"], True), ([], [], False)],
)
def test_the_retire_condition_is_a_boolean_ansible_accepts(tmp_path, units, containers, runs):
    """main's condition is evaluated as Ansible does (a list is not a boolean there: the run
    stops), with the module owning the captures and each list set or not."""
    import subprocess

    from rolerun import _invocation

    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    retire = next(t for t in tasks if t.get("name", "").startswith("Retire the predecessor"))
    cmd, env = _invocation(
        tmp_path,
        ROLE,
        "validate",
        {
            P + "service_manage": True,
            P + "retired_units": units,
            P + "retired_containers": containers,
        },
    )
    play = yaml.safe_load((tmp_path / "play.yml").read_text())
    play[0]["tasks"] = [{"ansible.builtin.debug": {"msg": "RETIRE-RUNS"}, "when": retire["when"]}]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ("RETIRE-RUNS" in r.stdout) is runs


@pytest.mark.static
def test_nothing_is_retired_before_the_module_owns_the_captures():
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    retire = next(t for t in tasks if t.get("name", "").startswith("Retire the predecessor"))
    assert f"{P}service_manage" in " ".join(str(retire["when"]).split())
    siem = yaml.safe_load((ROLE_DIR / "tasks" / "siem.yml").read_text())
    drop = next(t for t in siem if t.get("name", "").startswith("Remove the predecessor"))
    assert f"{P}service_manage" in str(drop["when"])


def test_check_mode_goes_through_on_an_install_without_the_criteria_group(tmp_path):
    """An installed 0.1.0 has the logs and not the group: --check only reports what would be made."""
    prepare(tmp_path)
    first = run_role(tmp_path, ROLE, "main", sv(tmp_path), env=setup_fakes(tmp_path))
    assert first.returncode == 0, first.stdout + first.stderr
    (tmp_path / "logs" / CAPTURES[0]["slug"] / "stats.log").write_text("{}\n")
    wanted = sv(tmp_path, criteria_manage_account=True, criteria_user="hnx-no-such-group")
    shutil.rmtree(wanted[P + "criteria_config_dir"])  # nor the settings folder
    r = run_role(tmp_path, ROLE, "main", wanted, env=setup_fakes(tmp_path), check=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_no_unit_has_the_host_write_where_its_container_can_plant_a_link(tmp_path):
    r = run_role(tmp_path, ROLE, "main", case(tmp_path)["extra_vars"], env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    units = sorted((tmp_path / "units").glob("*.service"))
    assert len(units) == len(CAPTURES)
    for unit in units:
        mounted, offending = host_writes_into_mounts(
            unit.read_text(), str(tmp_path / "bin" / "engine")
        )
        assert mounted and offending == []
    # the helper does see one
    mounted, _ = host_writes_into_mounts(units[0].read_text(), str(tmp_path / "bin" / "engine"))
    planted = units[0].read_text().replace("cd %S/", f"cd {mounted[0]} && cd %S/")
    assert host_writes_into_mounts(planted, str(tmp_path / "bin" / "engine"))[1]


def test_the_old_heartbeats_are_given_to_the_criteria_without_following_a_link(tmp_path):
    """Root's find and chgrp run in folders a running container writes."""
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    (find,) = [t for t in tasks if "ansible.builtin.find" in t]
    assert not find["ansible.builtin.find"].get("recurse")
    assert not find["ansible.builtin.find"].get("follow")
    (give,) = [t for t in tasks if f"{P}old_heartbeats" in str(t.get("loop", ""))]
    assert give["ansible.builtin.file"]["follow"] is False
    others = [g for g in os.getgroups() if g != os.getgid()]
    if not others:
        pytest.skip("needs a second group to see a change of group")
    prepare(tmp_path)
    slug_dir = tmp_path / "logs" / CAPTURES[0]["slug"]
    outside = tmp_path / "outside"
    slug_dir.mkdir(parents=True)
    outside.mkdir()
    for f in (outside / "stats.log", outside / "secret"):
        f.write_text("x")
        os.chown(f, -1, others[0])
    (slug_dir / "stats.log").symlink_to(outside / "secret")
    (slug_dir / "sub").symlink_to(outside)
    (slug_dir / "deeper").mkdir()
    (slug_dir / "deeper" / "stats.log").write_text("x")
    os.chown(slug_dir / "deeper" / "stats.log", -1, others[0])
    r = run_role(tmp_path, ROLE, "main", sv(tmp_path), env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    for f in (outside / "stats.log", outside / "secret", slug_dir / "deeper" / "stats.log"):
        assert f.stat().st_gid == others[0], f


def test_the_rotation_rule_does_not_follow_a_link_a_capture_planted(tmp_path):
    logrotate = require_tool("logrotate", search_path="/usr/sbin:/usr/bin")
    r = run_role(tmp_path, ROLE, "main", case(tmp_path)["extra_vars"], env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    logs = tmp_path / "logs" / CAPTURES[0]["slug"]
    victims = [tmp_path / "victim-live", tmp_path / "victim-rotated"]
    for v in victims:
        v.write_text("keep\n")
    (logs / "evil.log").symlink_to(victims[0])
    (logs / "conn.log.1").symlink_to(victims[1])
    (logs / "conn.log").write_text("row\n")
    command = [logrotate, "-f", "-s", str(tmp_path / "state")]
    for _ in range(2):  # the second run compresses what the first one rotated
        subprocess.run([*command, str(tmp_path / "logrotate" / f"hnx-{MID}")], capture_output=True)
        (logs / "conn.log").write_text("row\n")
    assert [v.read_text() for v in victims] == ["keep\n", "keep\n"]
    assert list(logs.glob("conn.log.*")), "the rule did rotate"


def test_every_start_of_a_capture_is_kept_for_the_criteria_and_the_file_stays_bounded(tmp_path):
    """The unit's own line, as the shell gets it from systemd; the bound holds a whole window of starts."""
    wanted = sv(tmp_path, criteria_stopped_minutes=120)
    prepare(tmp_path)
    r = run_role(tmp_path, ROLE, "main", wanted, env=setup_fakes(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    slug = CAPTURES[0]["slug"]
    unit = (tmp_path / "units" / f"hnx-{MID}-{slug}.service").read_text()
    (line,) = [x for x in unit.splitlines() if "starts" in x and x.startswith("ExecStartPre")]
    state = tmp_path / "var" / f"hnx-{MID}"  # what StateDirectory= makes
    state.mkdir(parents=True)
    assert f"StateDirectory=hnx-{MID}\n" in unit
    shell = (
        line.split("/bin/sh -c '", 1)[1]
        .rstrip("'")
        .replace("%%", "%")
        .replace("%S", str(tmp_path / "var"))
    )
    starts = state / f"{slug}.starts"
    for _ in range(2):
        subprocess.run(["/bin/sh", "-c", shell], check=True)
    assert len(starts.read_text().split()) == 2
    starts.write_text("1\n" * 900)
    subprocess.run(["/bin/sh", "-c", shell], check=True)
    assert len(starts.read_text().split()) == 120 * 6 + 10
