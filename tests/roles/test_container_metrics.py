# SPDX-License-Identifier: Apache-2.0
"""The ``containers`` collector of the role ``hardware_metrics`` and the container alert rules.

Why it exists: on 2026-12-02 the lake host's query engine container restarted six times in five hours
(``java.lang.OutOfMemoryError: Metaspace``, Docker restart count 10) and nothing alerted: Docker
restarts a crashed container silently, so no systemd unit failed, and no kernel OOM kill happened.

* The collector is run as a subprocess against a fake ``docker`` that replays a real, trimmed
  ``docker inspect`` of that container (``fixtures/hardware_metrics/``) with an environment, a command
  and mounts added: the metrics are right and none of those fields (secrets) reaches the output.
* A host without the container command writes no container metric and no ``hw_collector_up`` for it.
* The unit's capabilities are tied to what the script does (the lake-writer health unit once chowned
  its file with an empty capability set and never published a metric): the script is run with every
  chown and chmod refused, and a static test names each privileged operation and the directive that
  permits it.
* The alert conditions are replayed over the real restart times of the incident (see the replay test).
Nothing here touches a real container runtime.
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rolerun import fake

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/hardware_metrics/files/hnx-hardware-metrics.py"
SERVICE = ROOT / "ansible/roles/hardware_metrics/templates/hnx-hardware-metrics.service.j2"
RULES = next((ROOT / "modules").glob("*/roles/*/templates/rules.yml.j2"))
FIXTURE = (
    ROOT / "tests/roles/fixtures/hardware_metrics/docker-inspect-metaspace-loop-2026-12-03.json"
)

# built from parts so the repo leak scan does not read these canaries as real credentials
CANARY_ENV = "POSTGRES_" + "PASSWORD=" + "hunter2-not-for-metrics"
CANARY_CMD = "--api-" + "key=" + "sekrit-command-line"
CANARY_MOUNT = "/srv/secrets-do-not-leak"

# The incident (UTC): the container's restarts (Docker's RestartCount went 4 -> 10 over these six)
INCIDENT = [(2, 19, 20), (2, 20, 10), (2, 21, 32), (2, 22, 38), (2, 23, 33), (3, 0, 15)]


def _load():
    spec = importlib.util.spec_from_file_location("hnx_hw_metrics", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _incident_record() -> dict:
    """The real inspect record plus the fields a real `docker inspect` also carries (secrets)."""
    rec = json.loads(FIXTURE.read_text())[0]
    rec["Config"]["Env"] = [CANARY_ENV]
    rec["Config"]["Cmd"] = [CANARY_CMD]
    rec["Mounts"] = [{"Source": CANARY_MOUNT, "Destination": "/data"}]
    return rec


FAKE_DOCKER = r"""
import json, os, sys
HERE = {here!r}
open(os.path.join(HERE, "docker.log"), "a").write(" ".join(sys.argv[1:]) + "\n")
if sys.argv[1] == "ps":
    print("\n".join(str(i) for i in range(len(json.load(open(os.path.join(HERE, "inspect.json")))))))
elif sys.argv[1] == "inspect":
    for rec in json.load(open(os.path.join(HERE, "inspect.json"))):
        print(json.dumps(rec))
else:
    sys.exit(3)
"""


def _setup(tmp_path: Path, records: list[dict]) -> dict:
    (tmp_path / "inspect.json").write_text(json.dumps(records))
    out = tmp_path / "textfile"
    out.mkdir(exist_ok=True)
    docker = fake(tmp_path / "docker", FAKE_DOCKER.format(here=str(tmp_path)))
    cfg = {"collectors": ["containers"], "textfile_dir": str(out), "docker_cli": docker}
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    return cfg


def _run(tmp_path: Path):
    r = subprocess.run([sys.executable, str(SCRIPT), "--config", str(tmp_path / "cfg.json")],
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    prom = tmp_path / "textfile/hardware_metrics.prom"
    return r, prom.read_text() if prom.exists() else ""


def test_the_metaspace_incident_inspect_gives_the_restart_count_state_and_health(tmp_path):
    mod = _load()
    o = mod.Out()
    mod.container_metrics(
        json.loads(FIXTURE.read_text()), 1_764_723_903 + 600, o
    )  # 10 min after 00:15:03
    prom = o.text()
    rec = json.loads(FIXTURE.read_text())[0]
    labels = rec["Config"]["Labels"]
    name, project, service = (
        rec["Name"].lstrip("/"),
        labels["com.docker.compose.project"],
        labels["com.docker.compose.service"],
    )
    lb = f'container="{name}",project="{project}",service="{service}"'
    assert f"hw_container_restarts_total{{{lb}}} 10" in prom
    assert f"hw_container_running{{{lb}}} 1" in prom
    assert f"hw_container_restarting{{{lb}}} 0" in prom
    assert (
        f"hw_container_oom_killed{{{lb}}} 0" in prom
    )  # the kernel did not kill it: the JVM did (Metaspace)
    assert f"hw_container_exit_code{{{lb}}} 0" in prom
    assert f"hw_container_should_run{{{lb}}} 1" in prom  # unless-stopped
    assert f"hw_container_healthy{{{lb}}} 1" in prom
    assert f"hw_container_uptime_seconds{{{lb}}} " in prom
    assert "# TYPE hw_container_restarts_total counter" in prom


def test_the_collector_never_exports_a_containers_environment_command_or_mounts(tmp_path):
    _setup(tmp_path, [_incident_record()])
    r, prom = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert (
        f'hw_container_restarts_total{{container="{json.loads(FIXTURE.read_text())[0]["Name"].lstrip("/")}"'
        in prom
    )
    for secret in (CANARY_ENV, CANARY_CMD, CANARY_MOUNT, "hunter2", "sekrit", "POSTGRES"):
        assert secret not in prom and secret not in r.stderr
    # the labels are the container name and the compose project and service, nothing else
    labels = set(re.findall(r"[{,](\w+)=", prom)) - {"collector"}
    assert labels == {"container", "project", "service"}
    # ... and the runtime is asked for a fixed set of fields, never a whole inspect
    log = (tmp_path / "docker.log").read_text()
    assert "--format" in log and "Env" not in log and "Cmd" not in log and "Mounts" not in log
    assert 'hw_collector_up{collector="containers"} 1' in prom


def test_should_run_only_for_always_and_unless_stopped_not_on_failure():
    mod = _load()

    def should_run(policy, running, exit_code):
        o = mod.Out()
        row = {"Name": "/c", "RestartCount": 0, "State": {"Running": running, "ExitCode": exit_code,
               "StartedAt": "2026-12-03T00:00:00Z"}, "HostConfig": {"RestartPolicy": {"Name": policy}}}  # fmt: skip
        mod.container_metrics([row], 1_764_720_000, o)
        prom = o.text()
        return next(ln for ln in prom.splitlines() if ln.startswith("hw_container_should_run"))[-1]

    # a one-shot job that exited 0 and stays stopped must not page ContainerNotRunning
    assert should_run("on-failure", False, 0) == "0"
    assert should_run("always", False, 0) == "1"
    assert should_run("unless-stopped", False, 0) == "1"
    assert should_run("no", False, 0) == "0"
    assert should_run("", False, 0) == "0"


def test_health_is_absent_without_a_healthcheck_and_a_policy_of_no_is_not_should_run():
    mod = _load()
    o = mod.Out()
    rows = [
        {"Name": "/job", "RestartCount": 0, "State": {"Running": False, "ExitCode": 1,
         "StartedAt": "0001-01-01T00:00:00Z"}, "HostConfig": {"RestartPolicy": {"Name": "no"}}},
        {"Name": "/sick", "RestartCount": 2, "State": {"Running": True, "OOMKilled": True,
         "StartedAt": "2026-12-03T00:00:00Z", "Health": {"Status": "unhealthy"}},
         "HostConfig": {"RestartPolicy": {"Name": "always"}}},
        {"Name": "/booting", "RestartCount": 0, "State": {"Running": True,
         "StartedAt": "2026-12-03T00:00:00Z", "Health": {"Status": "starting"}},
         "HostConfig": {"RestartPolicy": {"Name": "always"}}},
    ]  # fmt: skip
    mod.container_metrics(rows, 1_764_720_000, o)
    prom = o.text()
    assert 'hw_container_should_run{container="job"} 0' in prom
    assert 'hw_container_exit_code{container="job"} 1' in prom
    assert 'hw_container_uptime_seconds{container="job"}' not in prom  # never started
    assert 'hw_container_healthy{container="sick"} 0' in prom
    assert 'hw_container_oom_killed{container="sick"} 1' in prom
    assert 'hw_container_healthy{container="job"}' not in prom
    assert 'hw_container_healthy{container="booting"}' not in prom  # starting is not a verdict


def test_a_host_without_the_container_command_exports_nothing_and_does_not_fail(tmp_path):
    out = tmp_path / "textfile"
    out.mkdir()
    cfg = {
        "collectors": ["containers"],
        "textfile_dir": str(out),
        "docker_cli": str(tmp_path / "no-docker"),
    }
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    r, prom = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert "hw_container_" not in prom and 'collector="containers"' not in prom
    assert "hw_collector_last_run_timestamp_seconds" in prom


def test_a_container_runtime_that_does_not_answer_is_a_collector_down_not_silence(tmp_path):
    cfg = _setup(tmp_path, [])
    fake(tmp_path / "docker", "import sys\nsys.exit(1)\n")  # installed, daemon dead
    assert cfg
    r, prom = _run(tmp_path)
    assert r.returncode == 0 and 'hw_collector_up{collector="containers"} 0' in prom


def test_the_collector_works_when_every_chown_and_chmod_is_refused(tmp_path, monkeypatch):
    """The lake-writer health unit chowned its metrics file under an empty capability set and every run
    failed with EPERM: here the same refusal is injected, and the collector must not notice."""
    import os
    import shutil

    mod = _load()
    _setup(tmp_path, [_incident_record()])

    def refuse(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    for target, names in ((os, ("chown", "lchown", "fchown", "chmod", "fchmod", "setuid", "setgid")),
                          (shutil, ("chown",))):  # fmt: skip
        for n in names:
            if hasattr(target, n):
                monkeypatch.setattr(target, n, refuse)
    assert mod.main(["--config", str(tmp_path / "cfg.json")]) == 0
    assert (
        "hw_container_restarts_total" in (tmp_path / "textfile/hardware_metrics.prom").read_text()
    )


@pytest.mark.static
def test_each_privileged_operation_of_the_collector_is_tied_to_the_unit_directive_that_permits_it():
    """Every privileged operation the script performs, and what lets it work in the unit:

    1. talk to the container runtime: the `docker` command over its unix socket. Root owns the socket
       (mode 0660), so owner permission is enough: no capability. The unit must not forbid AF_UNIX
       (RestrictAddressFamilies) or the network namespace, and must run as root (no User=).
    2. write the metrics file into the textfile directory: ProtectSystem=strict makes everything
       read-only, so the directory must be in ReadWritePaths.
    3. hand the file to the exporter: NOT done. The script never chowns or chmods (it sets umask 022,
       so the exporter reads a 0644 file), hence no CAP_CHOWN is needed. If a chown is ever added
       this test fails until the unit's CapabilityBoundingSet holds CAP_CHOWN.
    The unit keeps the default capability set on purpose: the pool, board and hypervisor collectors
    of the same script need it (zpool ioctls, the board device, the hypervisor's API).
    """
    tree = ast.parse(SCRIPT.read_text())
    called = {
        f"{n.func.value.id}.{n.func.attr}"
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
    }
    chowns = {
        c
        for c in called
        if c.split(".")[1] in ("chown", "lchown", "fchown", "chmod", "fchmod", "setuid", "setgid")
    }
    unit = SERVICE.read_text()
    caps = re.search(r"^CapabilityBoundingSet=(.*)$", unit, re.M)
    if chowns:  # a privileged operation on a file: the unit must name the capability
        assert caps and "CAP_CHOWN" in caps.group(1), chowns
    assert not chowns, (
        f"the script now changes ownership or mode ({chowns}): hold CAP_CHOWN in the unit"
    )
    # 1: the runtime's socket
    assert "docker" in SCRIPT.read_text() and "docker.sock" not in SCRIPT.read_text()
    assert not re.search(r"^(RestrictAddressFamilies|PrivateNetwork|User)=", unit, re.M)
    # 2: the one file it writes
    assert "ProtectSystem=strict" in unit
    assert re.search(r"^ReadWritePaths=\{\{ hardware_metrics_textfile_dir \}\}", unit, re.M)
    assert "os.replace(tmp, out)" in SCRIPT.read_text() and "os.umask(0o022)" in SCRIPT.read_text()
    # a bounding set, if one is ever added, may not drop what the other collectors need
    assert caps is None, (
        "the unit's set is the default one: the zfs, ipmi and hypervisor collectors need it"
    )


# ----------------------------------------------------------------------------- the alert conditions


def _series(restart_times, start_count=4, step=60):
    """(epoch_seconds, RestartCount) samples every minute from 18:00 on 12-02 to 04:00 on 12-03 UTC,
    the counter stepping at each restart time (the exporter's samples, as the metrics service would hold them)."""
    from calendar import timegm

    t0, t1 = timegm((2026, 12, 2, 18, 0, 0)), timegm((2026, 12, 3, 4, 0, 0))
    events = sorted(timegm((2026, 12, d, h, m, 0)) for d, h, m in restart_times)
    out, n = [], start_count
    for t in range(t0, t1 + 1, step):
        n = start_count + sum(1 for e in events if e <= t)
        out.append((t, n))
    return out


def increase(samples, now, window_s):
    """The counter's rise over the window (now - window, now]: the sum of rises between consecutive
    samples, a drop being a reset (what the rate functions do, without its edge extrapolation)."""
    pts = [s for s in samples if now - window_s < s[0] <= now]
    total = 0
    for (_, a), (_, b) in itertools.pairwise(pts):
        total += b - a if b >= a else b
    return total


def first_firing(samples, window_s, threshold):
    for t, _ in samples:
        if increase(samples, t, window_s) >= threshold:
            return t
    return None


def spread_minutes(samples, now, window_s):
    """The rules' `count_over_time((increase(..[10m]) > 0)[window:1m])`."""
    return sum(increase(samples, t, 600) > 0 for t, _ in samples if now - window_s < t <= now)


def repeatedly(samples, window_s=3 * 3600):
    """The instants at which ContainerRestartingRepeatedly's expression holds."""
    return [
        t
        for t, _ in samples
        if increase(samples, t, window_s) >= 3 and spread_minutes(samples, t, window_s) > 15
    ]


def crash_looping(samples, uptime, healthy=lambda t: None):
    """The instants at which ContainerCrashLooping fires: its expression held for the whole 8 minutes."""
    held, out = 0, []
    for t, _ in samples:
        unsettled = uptime(t) < 300 or healthy(t) == 0
        true = increase(samples, t, 1800) >= 3 and (
            unsettled or spread_minutes(samples, t, 1800) > 15
        )
        held = held + 1 if true else 0
        if held > 8:
            out.append(t)
    return out


def _hhmm(t):
    return __import__("time").strftime("%d %H:%M", __import__("time").gmtime(t))


def _rule_expr(name):
    m = re.search(rf"- alert: {name}\n\s+expr: (>-\n(?: {{10}}.+\n)+|.+)", RULES.read_text())
    assert m, name
    return " ".join(m.group(1).removeprefix(">-").split())


def test_replay_a_three_in_thirty_minutes_rule_would_not_have_caught_the_metaspace_loop_but_three_in_three_hours_does():
    """The honest finding. Restarts at 19:20, 20:10, 21:32, 22:38, 23:33 and 00:15 UTC are 50, 82, 66,
    55 and 42 minutes apart: no 30-minute window ever holds more than ONE of them. So
    `ContainerCrashLooping` (>= 3 in 30 minutes, built for a tight loop) would have stayed silent for the
    whole incident. The closest three consecutive restarts (22:38, 23:33, 00:15) span 1h37m, so even
    three in two hours fires only at 00:15, five hours into the loop. What catches it sooner:

    * `ContainerRestartingRepeatedly`, `increase(...[3h]) >= 3`: fires at the third restart in 3 hours,
      21:32 (2h12m after the first restart; two alone are not a loop), and stays up while the loop
      continues, clearing when the third-newest restart is three hours old (01:36).
    * (not shipped) two in one hour would have fired at 20:10, 50 minutes in, but it pages on every
      deploy that restarts a container twice; the shipped warning trades that speed for quiet.
    """
    s = _series(INCIDENT)
    assert s[-1][1] == 10  # the fixture's RestartCount
    # the shipped rules' own windows and thresholds are what is replayed
    assert _rule_expr("ContainerCrashLooping") == (
        "increase(hw_container_restarts_total[30m]) >= 3 and on (instance, container) "
        "(hw_container_uptime_seconds < 300 or hw_container_healthy == 0 or hw_container_running == 0 "
        "or count_over_time((increase(hw_container_restarts_total[10m]) > 0)[30m:1m]) > 15)"
    )
    assert _rule_expr("ContainerRestartingRepeatedly") == (
        "increase(hw_container_restarts_total[3h]) >= 3 and on (instance, container) "
        "count_over_time((increase(hw_container_restarts_total[10m]) > 0)[3h:1m]) > 15"
    )
    assert first_firing(s, 30 * 60, 3) is None, (
        "a 3-in-30-minutes rule does NOT fire on this incident"
    )
    assert max(increase(s, t, 30 * 60) for t, _ in s) == 1
    assert _hhmm(first_firing(s, 2 * 3600, 3)) == "03 00:15", (
        "3 in 2 hours fires only at the sixth restart"
    )
    fired = repeatedly(s)  # restarts far apart: the spread condition takes nothing away
    assert _hhmm(fired[0]) == "02 21:32"
    assert (
        _hhmm(fired[-1]) == "03 01:36"
    )  # firing until the 22:38 restart leaves the window (to the minute: the sample edge)
    assert first_firing(s, 3600, 2) is not None and _hhmm(first_firing(s, 3600, 2)) == "02 20:10"


def test_replay_a_tight_crash_loop_fires_the_thirty_minute_rule_and_a_single_restart_fires_nothing():
    tight = _series([(2, 19, 0), (2, 19, 8), (2, 19, 16), (2, 19, 24)])  # every 8 minutes
    assert _hhmm(first_firing(tight, 30 * 60, 3)) == "02 19:16"
    # more than 5 minutes between tries: critical once the spread has held for the `for`
    assert _hhmm(crash_looping(tight, uptime=lambda t: 400)[0]) == "02 19:24"
    one = _series([(2, 19, 0)])
    assert first_firing(one, 30 * 60, 3) is None and first_firing(one, 3 * 3600, 3) is None
    # a recreated container (counter back to 0) is a reset, not three restarts
    recreated = [(t, n) for t, n in _series([(2, 19, 0)], start_count=40)] + []
    recreated = [(t, 0 if t > recreated[300][0] else n) for t, n in recreated]
    assert first_firing(recreated, 3 * 3600, 3) is None


def test_replay_a_burst_of_restarts_that_ended_fires_neither_rule():
    """A guest restarted by itself: the service was up before its database, the runtime restarted it
    8 times within 30 seconds, and it was healthy a minute later."""
    night = _series([(2, 19, 0)] * 8, start_count=0)
    started = night[60][0]  # 19:00, the sample at which the counter reads 8
    assert night[59][1] == 0 and night[60][1] == 8

    def uptime(t):
        return max(0, t - started - 60) if t >= started else 33000

    assert first_firing(night, 30 * 60, 3) == started  # what the count alone did
    assert crash_looping(night, uptime) == [] and repeatedly(night) == []
    # it came up and stays unhealthy: that still rings
    assert crash_looping(night, uptime, healthy=lambda t: 0)[0] == started + 480
    # a minute between tries and never up: critical 8 minutes after the third restart
    fast = _series([(2, 19, m) for m in range(30)], start_count=0)
    third = fast[62][0]
    assert crash_looping(fast, uptime=lambda t: 30)[0] == third + 480


@pytest.mark.static
def test_the_container_rules_are_declared_with_their_severities_and_variable_durations():
    text = RULES.read_text()
    for name, sev in (("ContainerCrashLooping", "critical"), ("ContainerRestartingRepeatedly", "warning"),
                      ("ContainerNotRunning", "critical"), ("ContainerUnhealthy", "warning")):  # fmt: skip
        block = (
            text.split(f"- alert: {name}\n")[1].split("\n      - alert:")[0].split("\n      #")[0]
        )
        assert f"severity: {sev}" in block, name
        assert (
            "{% raw %}" in block and "{% endraw %}" in block and "{{ $labels.instance }}" in block
        )
    assert re.search(r"for: \{\{ \w+_alert_container_down_for \}\}", text)
    assert re.search(r"for: \{\{ \w+_alert_container_unhealthy_for \}\}", text)
    assert _rule_expr("ContainerNotRunning") == (
        '(hw_container_should_run{project!=""} unless on (instance, container)'
        ' hw_container_should_run{app="assemblyline", privilege="service"}) == 1'
        " and on (instance, container) hw_container_running == 0"
    )
    assert _rule_expr("ContainerUnhealthy") == (
        'hw_container_healthy{project!=""} == 0 unless on (instance, container)'
        ' hw_container_should_run{app="assemblyline", privilege="service"}'
        " unless on (instance, container) hw_container_running == 0"
    )
    crash = text.split("- alert: ContainerCrashLooping\n")[1].split("- alert:")[0]
    assert "OOMKilled" in crash and "log" in crash
    # the vector rule is left alone
    assert "expr: delta(vector_pipeline_container_restarts[15m]) >= 3" in text


def test_the_collector_labels_a_scaler_started_container_with_app_and_privilege_but_no_project():
    """LL-770: AssemblyLine's scaler starts cape and badlist outside Compose (labels app=assemblyline,
    privilege=service, no compose project); the rules tell those apart from a Compose service."""
    mod = _load()
    o = mod.Out()
    scaler_made = {"Name": "/al_cape_1", "RestartCount": 0, "State": {"Running": False, "ExitCode": 0,
                   "StartedAt": "2026-12-19T00:00:00Z"}, "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
                   "Config": {"Labels": {"app": "assemblyline", "privilege": "service", "component": "CAPE"}}}  # fmt: skip
    mod.container_metrics([scaler_made], 1_766_400_000, o)
    prom = o.text()
    assert (
        'hw_container_running{container="al_cape_1",app="assemblyline",privilege="service"} 0'
        in prom
    )
    assert "project=" not in prom and "component" not in prom  # only the short, fixed vocabulary
