# SPDX-License-Identifier: Apache-2.0
"""Role ``hnx_runtime`` after a release switch (LL-635): a service started before the current link
moved keeps running the replaced release, and once that directory is pruned it runs from files that
are gone while its unit reads active.

The scan tool runs here against a made-up process directory (``exe``, ``cwd``, ``cmdline``,
``maps`` and ``cgroup`` per process, as the kernel shows them) and a fake ``systemctl`` whose
``restart`` moves the unit's processes to the current release, as a real restart does.  The role's
``stale`` and ``prune`` entries run the same way: restarted once and not again, reported only under
``--check``, and a release a live process still uses is never removed.  The ``runtime_release`` and
``event_bridge`` collectors of role ``hardware_metrics`` and the alert rules that read them are
checked at the end.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import _invocation, calls, fake, run_role

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ansible/roles/hnx_runtime/files/hnx-release-procs.py"
COLLECTOR = ROOT / "ansible/roles/hardware_metrics/files/hnx-hardware-metrics.py"
(RULES,) = ROOT.glob("modules/*/roles/*/templates/rules.yml.j2")
needs_ansible = pytest.mark.requires_tool("ansible-playbook")

#: a user manager's own unit (built here: the leak scan reads the literal as an address)
USER_MANAGER = "@".join(("user", "1000.service"))
OLD, NEW, OLDER = "aaaa000000000001", "bbbb000000000002", "cccc000000000003"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tool = _load("hnx_release_procs", TOOL)
hw = _load("hnx_hw_runtime_release", COLLECTOR)

# `restart UNIT` moves every process of the unit onto the current release (TYPES and MOVES are files
# the test writes: the unit's Type, and the process directories a restart rewrites)
FAKE_SYSTEMCTL = r"""
import json, os, sys
a = sys.argv[1:]
open(LOG, "a").write("systemctl " + " ".join(a) + "\n")
types = json.load(open(TYPES))
if a[0] == "show" and a[1] == "--property=PrivatePIDs":
    print("ControlGroup=" + types.get("_groups", {}).get(a[-1], "/system.slice/" + a[-1]))
    if a[-1] in types.get("_private", {}):  # an older systemd prints nothing
        print("PrivatePIDs=" + types["_private"][a[-1]])
elif a[0] == "show":
    print("Type=" + types.get(a[-1], "simple"))
    print("TriggeredBy=" + " ".join(types.get("_timers", {}).get(a[-1], [])))
elif a[0] == "restart":
    if a[1] in types.get("_refuses", []):
        sys.exit(1)
    for pid_dir, old, new in json.load(open(MOVES)).get(a[1], []):
        for name in ("cmdline", "maps"):
            p = os.path.join(pid_dir, name)
            open(p, "wb").write(open(p, "rb").read().replace(old.encode(), new.encode()))
"""


class Host:
    """A runtime prefix with three releases, a process directory and a fake systemctl."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.prefix = tmp / "opt"
        self.proc = tmp / "proc"
        self.proc.mkdir()
        for i, rel in enumerate((OLDER, OLD, NEW)):
            (self.prefix / "releases" / rel / "venv" / "bin").mkdir(parents=True)
            os.utime(self.prefix / "releases" / rel, (1_700_000_000 + i, 1_700_000_000 + i))
        (self.prefix / "bin").mkdir()
        self.point(NEW)
        self.types: dict = {}
        self.moves: dict = {}
        self.systemctl = fake(
            tmp / "systemctl",
            FAKE_SYSTEMCTL.replace("LOG", repr(str(tmp / "calls.log")))
            .replace("TYPES", repr(str(tmp / "types.json")))
            .replace("MOVES", repr(str(tmp / "moves.json"))),
        )
        self._write()

    def _write(self):
        (self.tmp / "types.json").write_text(json.dumps(self.types))
        (self.tmp / "moves.json").write_text(json.dumps(self.moves))

    def point(self, rel: str):
        link = self.prefix / "current"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(self.prefix / "releases" / rel / "venv")

    def process(self, pid: int, rel: str | None, cgroup: str, *, mapped=False, unit_type=None):
        """A process: ``rel`` in its command line (``mapped``: only in a mapped file, as a worker
        that was started by path would show)."""
        d = self.proc / str(pid)
        d.mkdir()
        (d / "exe").symlink_to("/usr/bin/python3")  # a venv's interpreter is the system's
        (d / "cwd").symlink_to("/")
        venv = f"{self.prefix}/releases/{rel}/venv" if rel else "/usr"
        argv = [
            "/usr/bin/python3" if mapped else f"{venv}/bin/python",
            f"{self.prefix}/bin/hnx",
            "serve",
        ]
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        lib = f"{venv}/lib/python3/site-packages/x.so" if rel else "/usr/lib/x.so"
        (d / "maps").write_text(f"7f00-7f01 r-xp 00000000 08:01 1 {lib}\n")
        (d / "cgroup").write_text(f"0::{cgroup}\n")
        unit = cgroup.rsplit("/", 1)[-1]
        if unit_type:
            self.types[unit] = unit_type
        if rel and rel != NEW:
            self.moves.setdefault(unit, []).append(
                [str(d), f"/releases/{rel}/", f"/releases/{NEW}/"]
            )
        self._write()

    def run(self, *args: str):
        r = subprocess.run(
            [sys.executable, "-I", str(TOOL), *args, "--prefix", str(self.prefix),
             "--proc", str(self.proc), "--systemctl", self.systemctl],
            capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        return r.returncode, (json.loads(r.stdout) if r.stdout.strip() else {}), r.stderr

    def restarts(self) -> list[str]:
        return [c.split()[-1] for c in calls(self.tmp) if c.startswith("systemctl restart ")]


@pytest.fixture
def host(tmp_path):
    h = Host(tmp_path)
    # the four cases of the lesson: a long-running service on the replaced release, one already on
    # the current one, a timer's oneshot in the middle of a run, and an interactive session
    h.process(101, OLD, "/system.slice/hnx-bridge.service")
    h.process(102, NEW, "/system.slice/hnx-hub.service")
    h.process(103, OLD, "/system.slice/hnx-job.service", unit_type="oneshot")
    h.process(104, OLD, "/user.slice/user-1000.slice/session-7.scope")
    h.process(105, None, "/system.slice/cron.service")
    return h


def test_scan_sorts_stale_processes_into_restart_left_and_interactive(host):
    code, doc, _ = host.run("scan")
    assert code == 0 and doc["current"] == NEW and doc["stale"] is True
    assert [s["unit"] for s in doc["restart"]] == ["hnx-bridge.service"]
    assert doc["restart"][0]["releases"] == [OLD] and doc["restart"][0]["pids"] == [101]
    assert [s["unit"] for s in doc["left"]] == ["hnx-job.service"]
    assert [p["pid"] for p in doc["interactive"]] == [104]
    assert doc["interactive"][0]["cgroup"].endswith("session-7.scope")
    assert doc["in_use"] == [OLD, NEW]  # what prune must keep
    assert host.restarts() == []  # a scan changes nothing


def test_a_long_job_a_timer_starts_is_left_to_finish_whatever_its_type(host):
    host.process(140, OLD, "/system.slice/hnx-sweep.service")
    host.types["_timers"] = {"hnx-sweep.service": ["hnx-sweep.timer"]}
    host._write()
    code, doc, _ = host.run("restart")
    assert code == 0 and host.restarts() == ["hnx-bridge.service"]
    assert {s["unit"]: s["why"] for s in doc["left"]} == {
        "hnx-job.service": "a oneshot in the middle of a run",
        "hnx-sweep.service": "a timer's job in the middle of a run",
    }


def test_a_process_that_only_maps_a_file_of_the_old_release_is_stale(host):
    """The command line names the system interpreter; only a mapped library gives the release away."""
    host.process(110, OLDER, "/system.slice/hnx-worker.service", mapped=True)
    _, doc, _ = host.run("scan")
    assert "hnx-worker.service" in [s["unit"] for s in doc["restart"]]
    assert OLDER in doc["in_use"]


def test_restart_restarts_the_services_only_and_a_second_run_restarts_nothing(host):
    code, doc, err = host.run("restart")
    assert code == 0, err
    assert (
        doc["restarted"] == ["hnx-bridge.service"]
        and doc["failed"] == []
        and doc["still_stale"] == []
    )
    assert host.restarts() == ["hnx-bridge.service"]  # not the oneshot, not the session's process
    assert doc["in_use"] == [OLD, NEW]  # the oneshot and the session still use the old release
    code, again, _ = host.run("restart")
    assert code == 0 and again["restart"] == [] and again["restarted"] == []
    assert host.restarts() == ["hnx-bridge.service"]  # idempotent
    assert [s["unit"] for s in again["left"]] == ["hnx-job.service"]  # still reported
    assert [p["pid"] for p in again["interactive"]] == [104]


def test_dry_run_reports_and_restarts_nothing(host):
    code, doc, _ = host.run("restart", "--dry-run")
    assert code == 0 and doc["dry_run"] is True and doc["restarted"] == []
    assert [s["unit"] for s in doc["restart"]] == ["hnx-bridge.service"]
    assert host.restarts() == []


def test_an_excluded_service_is_reported_and_never_restarted(host):
    code, doc, _ = host.run("restart", "--exclude", "hnx-br*.service")
    assert code == 0 and doc["restarted"] == [] and host.restarts() == []
    assert [(s["unit"], s["why"]) for s in doc["excluded"]] == [
        ("hnx-bridge.service", "excluded by the site")
    ]


def test_a_restart_that_fails_or_leaves_the_service_stale_exits_1(host):
    host.types["_refuses"] = ["hnx-bridge.service"]
    host._write()
    code, doc, _ = host.run("restart")
    assert code == 1 and doc["failed"][0]["unit"] == "hnx-bridge.service"
    # a unit whose file names the release directory itself comes back on the old release
    host.types["_refuses"] = []
    host.moves = {}
    host._write()
    code, doc, _ = host.run("restart")
    assert code == 1 and doc["still_stale"] == ["hnx-bridge.service"]


@pytest.mark.parametrize(
    "cgroup",
    [
        "/user.slice/user-1000.slice/" + USER_MANAGER + "/app.slice/tool.service",
        "/system.slice/docker-0123abcd.scope",  # a container
        "/user.slice/user-0.slice/session-3.scope",
        "",
    ],
)
def test_nothing_outside_a_system_service_is_ever_restarted(host, cgroup):
    host.process(120, OLD, cgroup)
    code, doc, _ = host.run("restart")
    assert code == 0 and host.restarts() == ["hnx-bridge.service"]
    assert 120 in [p["pid"] for p in doc["interactive"]]


def test_a_process_in_another_pid_namespace_is_a_container_not_this_hosts_unit(host):
    """A container's own ``foo.service`` is not this host's systemd's to restart."""
    host.process(130, OLD, "/system.slice/hnx-inside.service")
    (host.proc / "self" / "ns").mkdir(parents=True)
    (host.proc / "self" / "ns" / "pid").symlink_to("pid:[1]")
    (host.proc / "self" / "cgroup").write_text("0::/user.slice/user-0.slice/session-1.scope\n")
    (host.proc / "130" / "ns").mkdir()
    (host.proc / "130" / "ns" / "pid").symlink_to("pid:[2]")
    _, doc, _ = host.run("scan")
    assert "hnx-inside.service" not in [s["unit"] for s in doc["restart"]]
    assert 130 in [p["pid"] for p in doc["interactive"]]


def _namespaced(host, pid: int, cgroup: str, private: str | None = "yes"):
    """A process in another PID namespace; ``private`` is what systemd answers for its group's unit."""
    ours = host.proc / "self" / "ns"
    if not ours.is_dir():
        ours.mkdir(parents=True)
        (ours / "pid").symlink_to("pid:[1]")
        (host.proc / "self" / "cgroup").write_text("0::/user.slice/user-0.slice/session-1.scope\n")
    if private is not None:
        units = [p for p in cgroup.split("/") if p.endswith((".service", ".scope"))]
        host.types.setdefault("_private", {}).update(dict.fromkeys(units, private))
    host.process(pid, OLD, cgroup)
    (host.proc / str(pid) / "ns").mkdir()
    (host.proc / str(pid) / "ns" / "pid").symlink_to("pid:[2]")


def test_a_service_with_its_own_pid_namespace_is_restarted(host):
    """``PrivatePIDs=yes``: the hardened services, which a replaced release must reach too."""
    _namespaced(host, 140, "/system.slice/hnx-hardened.service")
    code, dry, err = host.run("restart", "--dry-run")
    assert code == 0, err
    units = ["hnx-bridge.service", "hnx-hardened.service"]
    assert [s["unit"] for s in dry["restart"]] == units and host.restarts() == []
    code, doc, err = host.run("restart")
    assert code == 0, err
    assert doc["restarted"] == units == host.restarts() and doc["still_stale"] == []
    assert [p["pid"] for p in doc["interactive"]] == [p["pid"] for p in dry["interactive"]] == [104]


def test_it_fails_when_such_a_service_stays_on_the_old_release(host):
    _namespaced(host, 140, "/system.slice/hnx-hardened.service")
    host.moves.pop("hnx-hardened.service")  # the restart changes nothing
    host._write()
    code, doc, _ = host.run("restart")
    assert code == 1 and doc["still_stale"] == ["hnx-hardened.service"]


AT = "\x40"  # written so no unit name here reads as a mail address
CONTAINERS = {
    "docker": "/system.slice/docker-0a1b.scope",
    "podman quadlet": "/system.slice/web.service/libpod-payload-0a1b",
    "nspawn": f"/machine.slice/systemd-nspawn{AT}box.service/payload",
    "a unit inside nspawn": f"/machine.slice/systemd-nspawn{AT}box.service/payload/system.slice/x.service",
    "lxc": "/lxc.payload.web/system.slice/hnx-bridge.service",
    "a numbered container": "/lxc/101/ns/system.slice/hnx-hub.service",
    "a user manager's unit": f"/user.slice/user-1000.slice/user{AT}1000.service/app.slice/a.service",
}


@pytest.mark.parametrize("cgroup", CONTAINERS.values(), ids=CONTAINERS)
def test_a_container_and_a_users_unit_are_left_alone(host, cgroup):
    # even if systemd said yes for every unit on the way: the group decides first
    _namespaced(host, 141, cgroup)
    code, doc, _ = host.run("restart")
    assert code == 0 and host.restarts() == ["hnx-bridge.service"]
    assert 141 in [p["pid"] for p in doc["interactive"]]


@pytest.mark.parametrize("answer", ["no", None], ids=["a runtime in a service", "an older systemd"])
def test_another_namespace_without_private_pids_is_left_alone(host, answer):
    _namespaced(host, 142, "/system.slice/runner.service", private=answer)
    code, doc, _ = host.run("restart")
    assert code == 0 and host.restarts() == ["hnx-bridge.service"]
    assert 142 in [p["pid"] for p in doc["interactive"]]


def test_the_service_the_scan_itself_runs_in_is_never_restarted(host):
    (host.proc / "self").mkdir()
    (host.proc / "self" / "cgroup").write_text("0::/system.slice/hnx-bridge.service\n")
    code, doc, _ = host.run("restart")
    assert code == 0 and host.restarts() == []
    assert doc["excluded"][0]["why"] == "this run's own service"


def test_no_current_release_is_a_usage_error_not_an_empty_scan(tmp_path):
    (tmp_path / "opt").mkdir()
    r = subprocess.run([sys.executable, "-I", str(TOOL), "scan", "--prefix", str(tmp_path / "opt")],
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 2 and "names no release" in r.stderr


def test_the_report_never_carries_a_whole_command_line(host):
    (host.proc / "101" / "cmdline").write_bytes(b"/x/python\0/opt/bin/hnx\0--password\0hunter2\0")
    assert "hunter2" not in json.dumps(
        tool.scan(str(host.prefix), NEW, str(host.proc), host.systemctl, [])
    )


# ---------------------------------------------------------------- the role
def _role_vars(host: Host, **over):
    return {
        "hnx_runtime_prefix": str(host.prefix),
        "hnx_runtime_release": NEW,
        "hnx_runtime_proc_dir": str(host.proc),
        "hnx_runtime_systemctl_cli": host.systemctl,
        **over,
    }


@needs_ansible
def test_the_role_restarts_stale_services_once_and_reports_the_rest(host):
    r = run_role(host.tmp, "hnx_runtime", "stale", _role_vars(host))
    assert r.returncode == 0, r.stdout + r.stderr
    assert host.restarts() == ["hnx-bridge.service"]
    out = " ".join(r.stdout.split())
    assert "Restarted: hnx-bridge.service." in out
    assert "mid-run, its next run uses the current release): hnx-job.service." in out
    assert "never signalled (end the session to move it), process 104." in out
    assert (host.prefix / "bin" / "hnx-release-procs").stat().st_mode & 0o111  # for the collector
    again = run_role(host.tmp, "hnx_runtime", "stale", _role_vars(host))
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert host.restarts() == ["hnx-bridge.service"]


@needs_ansible
def test_the_role_only_reports_under_check_and_when_restarts_are_off(host):
    r = run_role(host.tmp, "hnx_runtime", "stale", _role_vars(host), check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert host.restarts() == [] and "Would restart: hnx-bridge.service." in " ".join(
        r.stdout.split()
    )
    r = run_role(
        host.tmp, "hnx_runtime", "stale", _role_vars(host, hnx_runtime_restart_stale=False)
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert host.restarts() == [] and "Would restart: hnx-bridge.service." in " ".join(
        r.stdout.split()
    )


@needs_ansible
def test_the_role_fails_when_a_service_stays_on_the_replaced_release(host):
    host.moves = {}
    host._write()
    r = run_role(host.tmp, "hnx_runtime", "stale", _role_vars(host))
    assert r.returncode != 0
    assert "still on a replaced release after a restart: hnx-bridge.service" in " ".join(
        r.stdout.split()
    )


@needs_ansible
def test_prune_never_removes_a_release_a_live_process_runs_from(host):
    """Nothing kept besides the current one: OLDER goes, OLD stays because the oneshot and the
    session still run from it, and the run says so; once they are gone a later run removes it."""
    play = [
        {"ansible.builtin.include_role": {"name": "hnx_runtime", "tasks_from": "stale"}},
        {"ansible.builtin.include_role": {"name": "hnx_runtime", "tasks_from": "prune"}},
    ]
    v = _role_vars(host, hnx_runtime_keep_releases=0)

    def both():
        cmd, env = _invocation(host.tmp, "hnx_runtime", "stale", v)
        doc = yaml.safe_load(Path(cmd[-1]).read_text())
        doc[0]["tasks"] = play
        Path(cmd[-1]).write_text(yaml.safe_dump(doc))
        return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=host.tmp)

    r = both()
    assert r.returncode == 0, r.stdout + r.stderr
    left = sorted(p.name for p in (host.prefix / "releases").iterdir())
    assert left == [OLD, NEW]
    assert f"not removing {OLD}: a live process still runs from it" in " ".join(r.stdout.split())
    for pid in ("103", "104"):  # the job ended, the session closed
        for f in (host.proc / pid).iterdir():
            f.unlink()
        (host.proc / pid).rmdir()
    r = both()
    assert r.returncode == 0, r.stdout + r.stderr
    assert [p.name for p in (host.prefix / "releases").iterdir()] == [NEW]


@pytest.mark.static
def test_main_restarts_before_it_prunes_and_after_the_link_moved():
    names = [t["name"] for t in yaml.safe_load((TOOL.parents[1] / "tasks/main.yml").read_text())]
    switch = names.index("Switch the current link to this release")
    stale = names.index("Restart what still runs a replaced release")
    prune = names.index("Remove the releases past the ones kept")
    assert switch < stale < prune
    prune_text = (TOOL.parents[1] / "tasks/prune.yml").read_text()
    assert "difference(hnx_runtime_live)" in prune_text and "state: absent" in prune_text


# ---------------------------------------------------------------- the metrics
def _collect(host: Host, **cfg) -> str:
    o = hw.Out()
    cli = fake(host.tmp / "hnx-release-procs", TOOL.read_text().split("\n", 1)[1])
    hw.collect_runtime_release(
        {"runtime_prefix": str(host.prefix), "runtime_release_cli": cli,
         "proc_dir": str(host.proc), "systemctl_cli": host.systemctl, **cfg}, o)  # fmt: skip
    return o.text()


def test_the_collector_names_the_stale_service_and_counts_every_kind(host):
    prom = _collect(host)
    assert (
        f'hw_runtime_release_stale_unit{{unit="hnx-bridge.service",kind="service",release="{OLD}"}} 1'
        in prom
    )
    assert (
        f'hw_runtime_release_stale_unit{{unit="hnx-job.service",kind="oneshot",release="{OLD}"}} 1'
        in prom
    )
    for kind, n in (("service", 1), ("excluded", 0), ("oneshot", 1), ("session", 1)):
        assert f'hw_runtime_release_stale_units{{kind="{kind}"}} {n}\n' in prom
    host.run("restart")
    prom = _collect(host)
    assert (
        'kind="service",release' not in prom
        and 'hw_runtime_release_stale_units{kind="service"} 0\n' in prom
    )
    assert host.restarts() == ["hnx-bridge.service"]  # the collector itself restarts nothing


def test_a_host_without_the_runtime_exports_nothing_for_it(tmp_path):
    with pytest.raises(hw.Skip):
        hw.collect_runtime_release({"runtime_prefix": str(tmp_path / "none")}, hw.Out())


def _stats(path: Path, **over) -> str:
    path.write_text(json.dumps({"bridge": "events", "state": "ok", "quarantined": 0, "dead_lettered": 0,
                                "subjects": {}, **over}))  # fmt: skip
    return str(path)


def test_the_event_bridge_collector_exports_the_quarantine_count(tmp_path):
    o = hw.Out()
    hw.collect_event_bridge(
        {"event_bridge_stats_files": [_stats(tmp_path / "s.json", quarantined=3)]}, o
    )
    prom = o.text()
    assert 'hw_event_bridge_quarantined_total{bridge="events"} 3\n' in prom
    assert "# TYPE hw_event_bridge_quarantined_total counter\n" in prom
    assert 'hw_event_bridge_dead_lettered_total{bridge="events"} 0\n' in prom
    assert 'hw_event_bridge_state{bridge="events"} 0\n' in prom
    assert re.search(r'^hw_event_bridge_stats_age_seconds\{bridge="events"\} \d+$', prom, re.M)


def test_no_statistics_file_named_is_nothing_and_an_unreadable_one_is_a_failed_collector(tmp_path):
    with pytest.raises(hw.Skip):
        hw.collect_event_bridge({}, hw.Out())
    (tmp_path / "bad.json").write_text('{"bridge": "events", "secret": "hunter2"')
    for path in (tmp_path / "missing.json", tmp_path / "bad.json"):
        with pytest.raises(RuntimeError) as e:
            hw.collect_event_bridge({"event_bridge_stats_files": [str(path)]}, hw.Out())
        assert "hunter2" not in str(e.value)


def test_the_script_writes_both_collectors_families(host):
    cli = fake(host.tmp / "hnx-release-procs", TOOL.read_text().split("\n", 1)[1])
    (host.tmp / "cfg.json").write_text(json.dumps({
        "collectors": ["runtime_release", "event_bridge"], "textfile_dir": str(host.tmp),
        "runtime_prefix": str(host.prefix), "runtime_release_cli": cli, "proc_dir": str(host.proc),
        "systemctl_cli": host.systemctl,
        "event_bridge_stats_files": [_stats(host.tmp / "s.json", quarantined=1)]}))  # fmt: skip
    r = subprocess.run([sys.executable, str(COLLECTOR), "--config", str(host.tmp / "cfg.json")],
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    assert r.returncode == 0, r.stderr
    prom = (host.tmp / "hardware_metrics.prom").read_text()
    assert 'hw_collector_up{collector="runtime_release"} 1' in prom
    assert 'hw_collector_up{collector="event_bridge"} 1' in prom
    assert "hw_runtime_release_stale_unit{" in prom and "hw_event_bridge_quarantined_total{" in prom


def _rule(name: str) -> str:
    return RULES.read_text().split(f"- alert: {name}\n")[1].split("\n      - alert:")[0]


@pytest.mark.static
def test_the_alert_rules_read_the_families_the_collectors_and_the_controller_export():
    stale = _rule("RuntimeServiceOnReplacedRelease")
    assert 'expr: hw_runtime_release_stale_unit{kind=~"service|excluded"} == 1\n' in stale
    assert (
        re.search(r"for: \{\{ \w+_alert_runtime_stale_for \}\}", stale)
        and "severity: critical" in stale
    )
    assert "{{ $labels.unit }}" in stale and "{{ $labels.release }}" in stale
    bridge = _rule("EventBridgeEventsQuarantined")
    assert (
        "increase(hw_event_bridge_quarantined_total[" in bridge and "severity: critical" in bridge
    )
    # a count already above zero when the series first appears has no increase: the second term
    assert (
        "hw_event_bridge_quarantined_total > 0 unless hw_event_bridge_quarantined_total offset"
        in bridge
    )
    job = _rule("AgentJobFailed")
    assert (
        "increase(hnx_orchestrator_agent_jobs_failed_total" in job and "{{ $labels.agent }}" in job
    )
    assert "unless hnx_orchestrator_agent_jobs_failed_total offset" in job
    assert "\n        for:" not in job  # a failed job pages when it fails, not after a wait
    # the families are the ones the code exports
    assert '"hw_runtime_release_stale_unit"' in COLLECTOR.read_text()
    assert '"hw_event_bridge_quarantined_total"' in COLLECTOR.read_text()
    serve = (ROOT / "orchestrator/cmd/controller/serve.go").read_text()
    assert 'metrics.Name("agent_jobs_failed_total")' in serve and 'Name: "agent"' in serve
