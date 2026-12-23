# SPDX-License-Identifier: Apache-2.0
"""The role ``thermal_guard`` (control thermal-guard) and its guard script.

The script is run one cycle at a time as a subprocess, against a fake sysfs tree and fake commands
(GPU tool, board tool, guest tool, fan command, shutdown), with a local HTTP listener as the notify
endpoint.  Nothing here reads real hardware or stops a real guest.

* normal, rising, spike, sensor dead, flapping, GPU absent: the ladder, its hysteresis and the
  dead-sensor fail-safe;
* dry-run (the default) acts on nothing but still audits and notifies; enforcement runs the
  configured commands, and only those;
* a guest is only ever stopped gracefully (never rebooted or reset), and no guest is stopped
  unless the configuration names it;
* the role refuses values that could add a line, and installs idempotently.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar

import pytest
from rolerun import calls, fake, last_run_vars, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/thermal_guard/files/hnx-thermal-guard.py"

QM_LIST = (
    "      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID\n"
    "       101 batch-01             running    1024       10.00        11\n"
    "       102 gpu-01               running    1024       10.00        12\n"
    "       103 alert-01             running    1024       10.00        13\n"
    "       104 idle-01              stopped    1024       10.00        0\n"
)

SOURCES = [
    {
        "name": "cpu",
        "kind": "cpu",
        "required": True,
        "thresholds": {"warn": 85, "cool": 88, "shed": 92, "halt": 96},
    },
    {
        "name": "nvme",
        "kind": "nvme",
        "required": False,
        "thresholds": {"warn": 70, "cool": 75, "shed": 80, "halt": None},
    },
    {
        "name": "gpu",
        "kind": "gpu",
        "required": False,
        "expected_count": 2,
        "thresholds": {"warn": 80, "cool": 83, "shed": 88, "halt": 93},
    },
    {
        "name": "bmc",
        "kind": "bmc",
        "required": False,
        "match": [r"CPU\d_TEMP", r"DIMM.*_TEMP"],
        "thresholds": {"warn": 80, "cool": 85, "shed": 90, "halt": 95},
    },
]


class Sink(BaseHTTPRequestHandler):
    posts: ClassVar[list] = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        Sink.posts.append((json.loads(self.rfile.read(n)), self.headers.get("Authorization")))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class Lab:
    """A fake host: sensors you can set, commands that log, a notify listener, and `cycle()`."""

    def __init__(self, tmp: Path, **over):
        self.tmp = tmp
        self.hw = tmp / "hwmon"
        self.hw.mkdir()
        self.state = tmp / "state"
        self.text = tmp / "textfile"
        self.text.mkdir()
        self.set_cpu(40)
        self.set_nvme(40)
        self.gpu = tmp / "gpu.txt"
        self.gpu.write_text("0, 40\n1, 40\n")
        self.bmc = tmp / "bmc.txt"
        self.bmc.write_text(
            "CPU0_TEMP | 01h | ok | 65.1 | 40 degrees C\nPSU1_HOTSPOT | 30h | ns | 10.3 | No Reading\n"
        )
        (tmp / "qm.txt").write_text(QM_LIST)
        b = tmp / "bin"
        b.mkdir()
        log = repr(str(tmp / "calls.log"))
        fake(
            b / "nvidia-smi",
            f"import sys\nif '-pl' in sys.argv:\n    open({log},'a').write('nvidia-smi '+' '.join(sys.argv[1:])+'\\n'); sys.exit(0)\n"
            f"t=open({str(self.gpu)!r}).read()\nif t.strip()=='FAIL': sys.exit(9)\nsys.stdout.write(t)\n",
        )
        fake(
            b / "ipmitool",
            f"import sys\nt=open({str(self.bmc)!r}).read()\nif t.strip()=='FAIL': sys.exit(1)\nsys.stdout.write(t)\n",
        )
        fake(
            b / "qm",
            f"import sys\nif sys.argv[1]=='list': sys.stdout.write(open({str(tmp / 'qm.txt')!r}).read())\n"
            f"else: open({log},'a').write('qm '+' '.join(sys.argv[1:])+'\\n')\n",
        )
        fake(
            b / "shutdown",
            f"import sys\nopen({log},'a').write('shutdown '+' '.join(sys.argv[1:])+'\\n')\n",
        )
        fake(b / "fan", f"import sys\nopen({log},'a').write('fan '+' '.join(sys.argv[1:])+'\\n')\n")
        Sink.posts = []
        self.srv = HTTPServer(("localhost", 0), Sink)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.cfg = {
            "enforce": False,
            "sources": SOURCES,
            "consecutive": 3,
            "clear_cycles": 4,
            "clear_margin": 3.0,
            "dead_cycles": 3,
            "dead_treated_after_cycles": 6,
            "dead_treated_as": "cool",
            "cool": {
                "fan_boost_cmd": [str(b / "fan"), "boost"],
                "fan_restore_cmd": [str(b / "fan"), "auto"],
                "gpu_power_cap_watts": 150,
                "gpu_power_cap_restore_watts": 200,
            },
            "shed_guests": [],
            "shed_per_cycle": 1,
            "halt_guests": [],
            "halt_host": False,
            "guest_stop_timeout": 5,
            "halt_guest_timeout": 5,
            "notify": {
                "mode": "notify",
                "url": f"http://localhost:{self.srv.server_port}/",
                "topic": "t",
                "priority": 4,
                "token_file": "",
            },
            "hwmon_dir": str(self.hw),
            "ipmitool_cli": str(b / "ipmitool"),
            "nvidia_smi_cli": str(b / "nvidia-smi"),
            "qm_cli": str(b / "qm"),
            "shutdown_cli": str(b / "shutdown"),
            "state_dir": str(self.state),
            "textfile_dir": str(self.text),
        }
        self.cfg.update(over)

    def _chip(self, n, name, label, millic):
        d = self.hw / f"hwmon{n}"
        d.mkdir(exist_ok=True)
        (d / "name").write_text(name + "\n")
        (d / "temp1_label").write_text(label + "\n")
        (d / "temp1_input").write_text(f"{millic}\n")

    def set_cpu(self, c):
        self._chip(0, "k10temp", "Tctl", int(c * 1000))
        # a NIC PHY that legitimately runs hot must never count
        self._chip(9, "bnxt_en", "PHY", 99000)

    def set_nvme(self, c):
        self._chip(1, "nvme", "Composite", int(c * 1000))

    def set_gpu(self, *temps):
        self.gpu.write_text("".join(f"{i}, {t}\n" for i, t in enumerate(temps)))

    def cycle(self, n=1):
        cfgp = self.tmp / "cfg.json"
        cfgp.write_text(json.dumps(self.cfg))
        r = None
        for _ in range(n):
            r = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfgp)], capture_output=True, text=True
            )
            assert r.returncode == 0, r.stderr
        return r

    def st(self):
        return json.loads((self.state / "state.json").read_text())

    def audit(self, event=None):
        rows = [json.loads(line) for line in (self.state / "audit.jsonl").read_text().splitlines()]
        return [r for r in rows if event is None or r["event"] == event]

    def titles(self):
        return [p[0]["title"] for p in Sink.posts]

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def lab(tmp_path):
    lb = Lab(tmp_path)
    yield lb
    lb.close()


def level(lb):
    return lb.st()["level"]


# ---------------------------------------------------------------------------- the scenarios


def test_normal_temperatures_do_nothing_and_say_nothing(lab):
    lab.cycle(5)
    assert level(lab) == 0
    assert Sink.posts == [] and calls(lab.tmp) == []
    prom = (lab.text / "thermal_guard.prom").read_text()
    assert "hnx_thermal_guard_level 0" in prom and "hnx_thermal_guard_enforcing 0" in prom
    # the hot NIC PHY (99 C) is not a source
    assert 'source="cpu"} 40' in prom


def test_rising_temperature_walks_the_ladder_in_order(lab):
    lab.set_cpu(86)
    lab.cycle(3)
    assert level(lab) == 1 and lab.titles() == ["[THERMAL] warning"]
    lab.set_cpu(89)
    lab.cycle(3)
    assert level(lab) == 2
    assert lab.titles()[-1] == "[THERMAL] cooling"
    lab.set_cpu(93)
    lab.cycle(3)
    assert level(lab) == 3 and lab.titles()[-1] == "[THERMAL] shedding load"
    lab.set_cpu(97)
    lab.cycle(3)
    assert level(lab) == 4 and lab.titles()[-1] == "[THERMAL] halt"


def test_a_single_spike_never_acts(lab):
    lab.set_cpu(99)
    lab.cycle(2)  # two of three
    lab.set_cpu(50)
    lab.cycle(3)
    assert level(lab) == 0 and Sink.posts == []


def test_dry_run_is_the_default_it_audits_and_notifies_but_changes_nothing(lab):
    lab.cfg["shed_guests"] = [101, 102]
    lab.cfg["halt_guests"] = [101]
    lab.cfg["halt_host"] = True
    lab.set_cpu(97)
    lab.cycle(8)
    assert level(lab) == 4
    assert calls(lab.tmp) == []  # no fan, no cap, no guest stop, no power-off
    acts = lab.audit("action")
    assert acts and all(a["dry_run"] is True for a in acts if "dry_run" in a)
    assert {"fan-boost", "gpu-power-cap", "guest-shutdown", "host-poweroff"} <= {
        a["action"] for a in acts
    }
    assert all(r["enforce"] is False for r in lab.audit())


def test_enforcing_cool_runs_the_fan_and_cap_commands_and_recovery_restores_them(lab):
    lab.cfg["enforce"] = True
    lab.set_cpu(89)
    lab.cycle(3)
    log = calls(lab.tmp)
    assert any(c.startswith("fan boost") for c in log)
    assert "nvidia-smi -pl 150" in log
    lab.set_cpu(60)
    lab.cycle(4)
    log = calls(lab.tmp)
    assert any(c.startswith("fan auto") for c in log) and "nvidia-smi -pl 200" in log
    assert level(lab) == 0 and lab.titles()[-1] == "[THERMAL] recovered"
    sent = {p[0]["title"]: p[0]["priority"] for p in Sink.posts}
    assert sent["[THERMAL] recovered"] == 2
    assert min(v for k, v in sent.items() if k != "[THERMAL] recovered") >= 4


def test_shedding_stops_only_configured_running_guests_gracefully_one_per_cycle(lab):
    lab.cfg.update(enforce=True, shed_guests=[104, 101, 102])  # 104 is not running
    lab.set_cpu(93)
    lab.cycle(3)
    shed = [c for c in calls(lab.tmp) if c.startswith("qm")]
    assert shed == ["qm shutdown 101 --timeout 5"]
    lab.cycle(1)
    shed = [c for c in calls(lab.tmp) if c.startswith("qm")]
    assert shed[-1].startswith("qm shutdown ") and all(
        "reboot" not in c and "reset" not in c for c in shed
    )
    # the alerting guest 103 was never named, so it is never touched
    assert not any(" 103 " in c for c in shed)


def test_nothing_is_stopped_unless_the_configuration_names_it(lab):
    lab.cfg["enforce"] = True
    lab.set_cpu(97)
    lab.cycle(8)
    assert [c for c in calls(lab.tmp) if c.startswith(("qm", "shutdown"))] == []
    skipped = [a for a in lab.audit("action") if a.get("skipped")]
    assert any(a["action"] == "host-poweroff" for a in skipped)


def test_halt_powers_the_host_off_only_when_explicitly_enabled(lab):
    lab.cfg.update(enforce=True, halt_guests=[101], halt_host=True)
    lab.set_cpu(97)
    lab.cycle(3)
    log = calls(lab.tmp)
    assert "qm shutdown 101 --timeout 5" in log
    assert log[-1] == "shutdown -h now thermal emergency"


def test_a_dead_sensor_is_alerted_then_treated_hot_after_the_limit(lab):
    lab.bmc.write_text("FAIL")
    lab.cycle(2)
    assert Sink.posts == []
    lab.cycle(1)  # dead_cycles = 3
    assert lab.titles() == ["[THERMAL] sensor dead"] and level(lab) == 0
    lab.cycle(3)  # cycle 6 = dead_treated_after_cycles: counts as cool
    assert level(lab) == 0  # ... but a stage still needs its consecutive cycles
    lab.cycle(2)  # cycles 7 and 8: three in a row at cool
    assert level(lab) == 2
    lab.bmc.write_text("CPU0_TEMP | 01h | ok | 65.1 | 40 degrees C\n")
    lab.cycle(1)
    assert "[THERMAL] sensor back" in lab.titles()
    assert lab.st()["dead"] == {}


def test_a_required_source_that_is_missing_counts_as_dead_an_optional_one_is_absent(lab):
    # no GPU tool and no board tool on the host: both optional sources are absent, not dead
    lab.cfg["nvidia_smi_cli"] = str(lab.tmp / "no-such-tool")
    lab.cfg["ipmitool_cli"] = str(lab.tmp / "no-such-tool")
    lab.cycle(10)
    assert lab.st()["dead"] == {} and level(lab) == 0 and Sink.posts == []
    assert lab.st()["readings"]["gpu"]["status"] == "absent"
    # the same GPU source marked required is a dead sensor
    lab.cfg["sources"] = [dict(s, required=True) if s["name"] == "gpu" else s for s in SOURCES]
    lab.cycle(3)
    assert "gpu" in lab.st()["dead"] and "[THERMAL] sensor dead" in lab.titles()


def test_flapping_around_a_line_does_not_flap_the_stage_or_the_alerts(lab):
    for t in (86, 86, 86, 82.5, 86, 82.5, 86, 82.5, 86, 82.5, 86, 82.5):
        lab.set_cpu(t)
        lab.cycle(1)
    # 82.5 is inside the 3 degree margin under the 85 line: the warn stage is held throughout
    assert level(lab) == 1 and lab.titles() == ["[THERMAL] warning"]
    lab.set_cpu(70)
    lab.cycle(4)
    assert level(lab) == 0 and lab.titles() == ["[THERMAL] warning", "[THERMAL] recovered"]


def test_the_gpu_source_reads_the_hottest_card_and_reports_a_missing_card(lab):
    lab.set_gpu(90, 50)
    lab.cycle(3)
    assert level(lab) == 3  # 90 >= the gpu shed line of 88
    lab.set_gpu(50)
    lab.cycle(1)
    assert "1 of 2 expected" in lab.st()["readings"]["gpu"]["detail"]


def test_each_source_is_judged_by_its_own_lines(lab):
    lab.set_nvme(76)  # nvme cool line is 75, never halts
    lab.cycle(3)
    assert level(lab) == 2
    lab.set_nvme(120)
    lab.cycle(5)
    assert level(lab) == 3  # nvme has no halt line


def test_a_failing_notify_endpoint_is_recorded_not_fatal(lab):
    port = lab.srv.server_port
    lab.srv.shutdown()
    lab.srv.server_close()  # nothing listens on that port now
    lab.cfg["notify"]["url"] = f"http://localhost:{port}/"
    lab.set_cpu(86)
    lab.cycle(3)
    assert level(lab) == 1
    send = json.loads((lab.state / "send-status.json").read_text())
    assert send["ok"] is False and send["error"]


def test_the_notify_token_is_sent_as_a_bearer_and_the_test_flag_sends_one_message(lab, tmp_path):
    tok = tmp_path / "tok"
    tok.write_text("s3cret\n")
    lab.cfg["notify"]["token_file"] = str(tok)
    cfgp = tmp_path / "cfg.json"
    cfgp.write_text(json.dumps(lab.cfg))
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(cfgp), "--test"],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0
    assert Sink.posts[-1][1] == "Bearer s3cret" and lab.titles()[-1] == "[THERMAL] test"
    assert "s3cret" not in r.stdout + r.stderr


def test_alert_titles_are_constant_with_the_temperature_in_the_body(lab):
    lab.set_cpu(86.5)
    lab.cycle(3)
    doc = Sink.posts[0][0]
    assert not any(ch.isdigit() for ch in doc["title"]) and "86.5C" in doc["message"]


def test_the_script_never_contains_a_guest_reboot_or_reset_command():
    text = SCRIPT.read_text()
    assert '"reboot"' not in text.replace(
        '("reboot", "reset")', ""
    ) and '"reset"' not in text.replace('("reboot", "reset")', "")
    assert '"shutdown", str(vmid)' in text


def test_a_run_takes_cycles_per_run_cycles_apart(lab):
    lab.cfg.update(cycles_per_run=3, cycle_seconds=0)
    lab.set_cpu(86)
    cfgp = lab.tmp / "cfg.json"
    cfgp.write_text(json.dumps(lab.cfg))
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(cfgp)], capture_output=True, text=True
    )
    assert r.returncode == 0
    assert (
        len(lab.audit("cycle")) == 3 and level(lab) == 1
    )  # one run, three cycles: the warn stage confirmed


def test_a_bad_configuration_exits_2(tmp_path):
    (tmp_path / "c.json").write_text("{}")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(tmp_path / "c.json")],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 2


# ---------------------------------------------------------------------------- the role

ROLE = pytest.mark.requires_tool("ansible-playbook")


def _vars(tmp_path: Path, **kw) -> dict:
    base = {
        "ansible_facts": {"os_family": "Debian"},
        "thermal_guard_notify": "none",
        "thermal_guard_conf_dir": str(tmp_path / "etc"),
        "thermal_guard_libexec_dir": str(tmp_path / "libexec"),
        "thermal_guard_state_dir": str(tmp_path / "state"),
        "thermal_guard_textfile_dir": str(tmp_path / "text"),
        "thermal_guard_systemd_dir": str(tmp_path / "units"),
        "thermal_guard_systemctl_cli": fake(tmp_path / "systemctl", "import sys\nsys.exit(0)\n"),
        "thermal_guard_hwmon_dir": str(tmp_path / "hw"),
        **last_run_vars(tmp_path, "thermal_guard"),
    }
    (tmp_path / "units").mkdir(exist_ok=True)
    (tmp_path / "hw").mkdir(exist_ok=True)
    return {**base, **kw}


@ROLE
def test_config_installs_the_guard_in_dry_run_and_is_idempotent(tmp_path):
    v = _vars(tmp_path)
    r = run_role(tmp_path, "thermal_guard", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/thermal-guard.json").read_text())
    assert cfg["enforce"] is False and cfg["shed_guests"] == [] and cfg["halt_host"] is False
    assert (tmp_path / "libexec/hnx-thermal-guard").exists()
    assert "OnCalendar=*-*-* *:*:00 UTC" in (tmp_path / "units/hnx-thermal-guard.timer").read_text()
    r2 = run_role(tmp_path, "thermal_guard", "config", v)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert json.loads((tmp_path / "etc/thermal-guard.json").read_text()) == cfg


@ROLE
@pytest.mark.parametrize(
    "bad",
    [
        {"thermal_guard_enforce": "yes please"},
        {"thermal_guard_shed_guests": ["101; reboot"]},
        {"thermal_guard_shed_guests": [12]},
        {"thermal_guard_fan_boost_cmd": ["ipmitool raw 1 2"]},
        {"thermal_guard_dead_treated_as": "panic"},
        {"thermal_guard_notify": "notify", "thermal_guard_notify_url": "ftp://x"},
        {
            "thermal_guard_notify": "notify",
            "thermal_guard_notify_url": "http://x",
            "thermal_guard_notify_auth_ref": "secret:t",
        },
        {
            "thermal_guard_sources": [
                {"name": "cpu", "kind": "cpu", "thresholds": {"warn": 90, "cool": 80}}
            ]
        },
        {"thermal_guard_sources": [{"name": "x", "kind": "fridge", "thresholds": {"warn": 50}}]},
        {"thermal_guard_interval": "*:*:0/15\nExecStart=/bin/false"},
    ],
)
def test_validate_refuses_values_that_could_add_a_line_or_a_bad_ladder(tmp_path, bad):
    r = run_role(tmp_path, "thermal_guard", "config", _vars(tmp_path, **bad))
    assert r.returncode != 0
    assert not (tmp_path / "etc/thermal-guard.json").exists()


def test_validate_accepts_a_correct_ladder_whatever_the_key_order(tmp_path):
    """Regression (first real apply, 2026-11-30): inventory/JSON render mapping keys alphabetically
    (cool, halt, shed, warn). The monotonic check read dict order, so every correct ladder was refused."""
    srcs = [
        {
            "name": "cpu",
            "kind": "cpu",
            "thresholds": {"cool": 88, "halt": 96, "shed": 92, "warn": 85},
        },
        {
            "name": "nvme",
            "kind": "nvme",
            "thresholds": {"cool": 75, "halt": None, "shed": 80, "warn": 70},
        },
    ]
    r = run_role(tmp_path, "thermal_guard", "config", _vars(tmp_path, thermal_guard_sources=srcs))
    assert r.returncode == 0, r.stdout[-600:] + r.stderr[-600:]


def test_conf_dir_mode_is_not_managed_by_this_role():
    """The conf dir is shared (needrestart keeps it 0700 for its token file); setting its mode here made two roles flip it on
    every run, so a second apply changed 2 tasks instead of 0 (found on the first real node-a apply, 2026-11-30)."""
    import yaml

    tasks = yaml.safe_load(
        (
            Path(__file__).resolve().parents[2] / "ansible/roles/thermal_guard/tasks/config.yml"
        ).read_text()
    )
    loop = next(
        t for t in tasks if t.get("name", "").startswith("Ensure the configuration, libexec")
    )["loop"]
    conf = next(i for i in loop if "thermal_guard_conf_dir" in i["path"])
    assert "mode" not in conf


def test_every_notify_names_its_host_in_title_and_message(lab):
    """Operator 2026-12-04: an alert that says "gpu 80C" without the host is useless."""
    lab.cfg["host"] = "pm999"
    lab.set_cpu(86)
    lab.cycle(3)
    assert Sink.posts, "expected a notify"
    body = Sink.posts[-1][0]
    assert body["title"].startswith("[THERMAL]"), f"title: {body['title']}"
    assert body["message"].startswith("pm999: "), f"message: {body['message']}"


def test_a_gpu_page_names_the_card_bus_serial_and_memory_temperature(lab):
    """Operator 2026-12-04: "what card.. ideally" - the hottest card, not just "gpu"."""
    lab.gpu.write_text(
        "0, 81, 87, 00000000:A1:00.0, 1322421041338\n1, 50, 52, 00000000:41:00.0, 1322421041970\n"
    )
    lab.cycle(3)
    msg = Sink.posts[-1][0]["message"]
    assert "gpu 81C (card 0 A1:00.0 sn ...1338 mem 87C)" in msg
