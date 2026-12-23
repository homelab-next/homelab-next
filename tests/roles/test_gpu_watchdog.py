# SPDX-License-Identifier: Apache-2.0
"""The role ``gpu_watchdog`` (control gpu-watchdog) and its watchdog script.

The script is run one tick at a time as a subprocess, against a fake ``systemctl``, GPU tool and kernel
log, a fake /proc and a local HTTP server standing in for the notify server and for each unit's health
address.  Nothing here touches a real unit, card or host.

* the paging path (LL-669): a transport failure retries the server's address with the right Host header,
  a failed page is recorded until one gets through, the read-only check goes red and green correctly;
* a unit stopped on request (inactive, Result=success, run in this boot) is never restarted and gets one
  reminder page (LL-666); a crash is restarted, a unit that never started this boot is a fault;
* the pause file, the restart cap and dry_run are honoured;
* the textfile says whether the host can page, when it last ran and which units carry the start check;
* the role refuses values that could add a line, and installs idempotently.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import ClassVar

import pytest
from rolerun import calls, fake, last_run_vars, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/gpu_watchdog/files/hnx-gpu-watchdog.py"

_spec = importlib.util.spec_from_file_location("hnx_gpu_watchdog", SCRIPT)
wd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wd)


class _Notify(http.server.BaseHTTPRequestHandler):
    """A notify server (publish and /v1/health) and, on /health, a unit's health address."""

    seen: ClassVar[list] = []
    health_code: ClassVar[int] = 200

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode()
        _Notify.seen.append(
            {
                "path": self.path,
                "host": self.headers.get("Host"),
                "title": self.headers.get("Title"),
                "priority": self.headers.get("Priority"),
                "auth": self.headers.get("Authorization"),
                "body": body,
            }
        )
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def do_GET(self):
        code = {"/v1/health": 200, "/health": _Notify.health_code}.get(self.path, 404)
        self.send_response(code)
        self.end_headers()
        self.wfile.write(b'{"healthy":true}')

    def log_message(self, *a):
        pass


@pytest.fixture
def notify():
    _Notify.seen = []
    _Notify.health_code = 200
    srv = http.server.ThreadingHTTPServer(("localhost", 0), _Notify)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"localhost:{srv.server_address[1]}"
    srv.shutdown()


# ---------------------------------------------------------------------------- the paging path (LL-669)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(wd, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(wd, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(wd, "NOTIFY_LOG", [])
    tok = tmp_path / "notify.token"
    tok.write_text("tk_test_not_a_secret\n")
    return tmp_path, str(tok)


def _cfg(url, tok, fallback=""):
    return {
        **wd.DEFAULTS,
        "notify_url": url,
        "notify_topics": ["gpu-critical", "ops-alerts"],
        "notify_token_file": tok,
        "notify_fallback_addr": fallback,
    }


def _closed_port_url():
    """A loopback address nothing listens on: the transport failure a host with no route to its notify server sees
    (the tests may not resolve names, so the failure is a refused connection, not an unresolvable name)."""
    import socket

    # The socket stays bound (never listening, never closed) for the life of the process: a port that was
    # only bound and released is handed to another xdist worker's test server, and the "dead" address then
    # answers HTTP 404 (main run 50804476045, shard 23 of the key-order rerun).  Connecting to a bound
    # socket that does not listen is refused, as to a closed port.
    sock = socket.socket()
    sock.bind(("localhost", 0))
    _HELD.append(sock)
    return f"http://localhost:{sock.getsockname()[1]}"


_HELD: list = []
DEAD = _closed_port_url()


def test_primary_path_delivers_without_fallback(notify, env):
    _, tok = env
    out = wd.notify(_cfg(f"http://{notify}", tok), "t", "b", False)
    assert out == "gpu-critical:200,ops-alerts:200"
    assert [s["path"] for s in _Notify.seen] == ["/gpu-critical", "/ops-alerts"]
    assert wd.NOTIFY_LOG[-1]["ok"] is True


def test_unreachable_name_falls_back_to_address_with_host_header(notify, env):
    _, tok = env
    out = wd.notify(_cfg(DEAD, tok, fallback=notify), "GPU ESCALATION", "body", False)
    assert "gpu-critical:URLError->via-" in out and out.endswith(":200")
    assert len(_Notify.seen) == 2
    assert all(s["host"] == DEAD.removeprefix("http://") for s in _Notify.seen)
    assert all(s["auth"] == "Bearer tk_test_not_a_secret" for s in _Notify.seen)
    assert wd.NOTIFY_LOG[-1]["ok"] is True


def test_failure_is_recorded_and_never_prints_the_token(env, capsys):
    _, tok = env
    wd.notify(_cfg(DEAD, tok), "GPU ESCALATION", "b", False)
    out = capsys.readouterr().out
    assert "URLError" in out and "tk_test_not_a_secret" not in out
    rec = wd.notify_state({})
    assert rec["failures_total"] == 1 and rec["failed_since"]
    assert "tk_test_not_a_secret" not in json.dumps(rec)


def test_failed_since_holds_until_a_page_gets_through(notify, env):
    _, tok = env
    wd.notify(_cfg(DEAD, tok), "a", "b", False)
    rec = wd.notify_state({})
    first = rec["failed_since"]
    wd.NOTIFY_LOG.clear()
    wd.notify(_cfg(DEAD, tok), "a2", "b", False)
    rec = wd.notify_state(rec)
    assert rec["failed_since"] == first and rec["failures_total"] == 2
    wd.NOTIFY_LOG.clear()
    wd.notify(_cfg(f"http://{notify}", tok), "ok", "b", False)
    rec = wd.notify_state(rec)
    assert "failed_since" not in rec and rec["failures_total"] == 2 and rec["last_ok_at"]


def test_check_notify_red_when_no_path_reaches_notify(env):
    _, tok = env
    assert wd.check_notify(_cfg(DEAD, tok, fallback=DEAD.removeprefix("http://"))) == 1
    assert wd.check_notify(_cfg(DEAD, tok)) == 1


def test_check_notify_green_but_degraded_via_fallback(notify, env, capsys):
    _, tok = env
    assert wd.check_notify(_cfg(DEAD, tok, fallback=notify)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fallback_health"] == 200 and out["degraded"]


def test_check_notify_red_on_unrecovered_failure_then_green(notify, env, capsys):
    tmp, tok = env
    cfg = _cfg(f"http://{notify}", tok)
    (tmp / "state.json").write_text(
        json.dumps(
            {
                "notify": {
                    "failed_since": 1,
                    "failures_total": 3,
                    "last_failure": {"title": "x", "results": ["t:URLError"]},
                }
            }
        )
    )
    assert wd.check_notify(cfg) == 1
    assert "none has got through" in capsys.readouterr().out
    (tmp / "state.json").write_text(json.dumps({"notify": {"failures_total": 3, "last_ok_at": 2}}))
    assert wd.check_notify(cfg) == 0


def test_check_notify_red_on_missing_token_but_an_open_topic_needs_none(notify, env):
    tmp, _ = env
    assert wd.check_notify(_cfg(f"http://{notify}", str(tmp / "absent.token"))) == 1
    assert wd.check_notify(_cfg(f"http://{notify}", "")) == 0


def test_test_notify_is_labelled_low_priority_and_recorded(notify, env, monkeypatch):
    tmp, tok = env
    cfgf = tmp / "config.json"
    cfgf.write_text(
        json.dumps(
            {
                "notify_url": f"http://{notify}",
                "notify_topics": ["gpu-critical"],
                "notify_token_file": tok,
            }
        )
    )
    (tmp / "state.json").write_text(
        json.dumps({"mode": "act", "notify": {"failed_since": 1, "failures_total": 9}})
    )
    assert wd.main(["--config", str(cfgf), "--test-notify", "why"]) == 0
    assert _Notify.seen[0]["title"].startswith("TEST ") and _Notify.seen[0]["priority"] == "2"
    state = json.loads((tmp / "state.json").read_text())
    assert state["mode"] == "act" and "failed_since" not in state["notify"]


# ---------------------------------------------------------------------------- the ticks

UP = 100000  # uptime in seconds: well past boot settle
HOUR = 3600
GPU0 = "SN-TEST-0001"
UNIT = "serve-a.service"
GUARD = "serve-a-prep.service"


class Lab:
    """A fake host: units with a state you set, cards, a kernel log, commands that log, a notify server."""

    def __init__(self, tmp: Path, notify_addr: str, **over):
        self.tmp = tmp
        self.addr = notify_addr
        self.state = tmp / "state"
        self.text = tmp / "textfile"
        self.text.mkdir()
        self.pause = tmp / "pause"
        proc = tmp / "proc"
        (proc / "sys/kernel/random").mkdir(parents=True)
        (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
        self.proc = proc
        self.set_uptime(UP)
        self.gpu = tmp / "gpu.txt"
        self.gpu.write_text(f"{GPU0}, 00000000:01:00.0\n")
        self.units_file = tmp / "units.json"
        self.xids = tmp / "xids.txt"
        self.xids.write_text("")
        self.log = tmp / "calls.log"
        b = tmp / "bin"
        b.mkdir()
        log = repr(str(self.log))
        fake(
            b / "systemctl",
            "import json, sys\n"
            f"units = json.load(open({str(self.units_file)!r}))\n"
            "a = sys.argv[1:]\n"
            "if a[0] == 'show':\n"
            "    u = units.get(a[1], {})\n"
            "    want = a[3].split(',')\n"
            "    for k in want:\n"
            "        if k in u:\n"
            "            print(k + '=' + str(u[k]))\n"
            "else:\n"
            f"    open({log}, 'a').write('systemctl ' + ' '.join(a) + '\\n')\n",
        )
        fake(
            b / "nvidia-smi",
            f"import sys\nt = open({str(self.gpu)!r}).read()\n"
            "if t.strip() == 'FAIL':\n    sys.exit(9)\nsys.stdout.write(t)\n",
        )
        fake(
            b / "journalctl",
            f"import sys\nif '--after-cursor' not in sys.argv:\n    sys.stdout.write(open({str(self.xids)!r}).read())\n",
        )
        self.cfg = {
            "expected_cards": [{"serial": GPU0, "bus": "01:00.0"}],
            "units": [{"unit": UNIT, "health": f"http://{notify_addr}/health"}],
            "max_restarts": 2,
            "notify_url": f"http://{notify_addr}",
            "notify_topics": ["gpu-critical"],
            "notify_token_file": "",
            "pause_file": str(self.pause),
            "state_dir": str(self.state),
            "textfile_dir": str(self.text),
            "systemctl_cli": str(b / "systemctl"),
            "nvidia_smi_cli": str(b / "nvidia-smi"),
            "journalctl_cli": str(b / "journalctl"),
            "proc_dir": str(proc),
        }
        self.cfg.update(over)
        self.units: dict = {}
        self.set_unit(UNIT)

    def set_uptime(self, s):
        (self.proc / "uptime").write_text(f"{s} 0.0\n")
        self.uptime = s

    def set_unit(self, unit, *, active="active", sub="running", enabled="enabled", result="success",
                 up_for=7200, down_for=None, ran=True, **extra):  # fmt: skip
        """`up_for`: seconds since it last went active (None or `ran` false: never in this boot);
        `down_for`: seconds since it last went inactive."""
        d = {
            "ActiveState": active,
            "SubState": sub,
            "UnitFileState": enabled,
            "Result": result,
            "NRestarts": 0,
            "LoadState": "loaded",
            "ActiveEnterTimestampMonotonic": int((self.uptime - up_for) * 1e6)
            if ran and up_for is not None
            else 0,
            "InactiveEnterTimestampMonotonic": int((self.uptime - down_for) * 1e6)
            if down_for is not None
            else 0,
            **extra,
        }
        self.units[unit] = d
        self.units_file.write_text(json.dumps(self.units))

    def tick(self, *flags, n=1):
        cfgp = self.tmp / "cfg.json"
        cfgp.write_text(json.dumps(self.cfg))
        r = None
        for _ in range(n):
            r = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfgp), *flags],
                capture_output=True,
                text=True,
            )
            assert r.returncode == 0, r.stderr + r.stdout
        return r

    def st(self):
        return json.loads((self.state / "state.json").read_text())

    def prom(self):
        return (self.text / "gpu_watchdog.prom").read_text()

    def titles(self):
        return [s["title"] for s in _Notify.seen if s["path"] == "/gpu-critical"]

    def systemctl_calls(self):
        return [c for c in calls(self.tmp) if c.startswith("systemctl")]


@pytest.fixture
def lab(tmp_path, notify):
    return Lab(tmp_path, notify)


def verdict(lb, unit=UNIT):
    return lb.st()["units"][unit]["verdict"]


def test_a_healthy_host_does_nothing_and_says_so_in_the_textfile(lab):
    lab.tick()
    assert verdict(lab) == "ok" and lab.st()["mode"] == "act"
    assert _Notify.seen == [] and lab.systemctl_calls() == []
    prom = lab.prom()
    assert "hnx_gpu_watchdog_can_page 1" in prom
    assert "hnx_gpu_watchdog_last_tick_timestamp_seconds " in prom
    assert "hnx_gpu_watchdog_dry_run 0" in prom and "hnx_gpu_watchdog_paused 0" in prom
    # no start check asked: no series for it
    assert "unit_start_check" not in prom


def test_a_clean_stop_is_not_restarted_and_gets_one_reminder_page(lab):
    lab.cfg["stopped_reminder_seconds"] = 3 * HOUR
    lab.set_unit(UNIT, active="inactive", sub="dead", result="success", down_for=2 * HOUR)
    lab.tick(n=3)
    assert verdict(lab) == "stopped-on-request"
    assert (
        lab.systemctl_calls() == [] and _Notify.seen == []
    )  # not yet stopped long enough to remind
    assert f'hnx_gpu_watchdog_unit_stopped_on_request{{unit="{UNIT}"}} 1' in lab.prom()
    lab.cfg["stopped_reminder_seconds"] = (
        HOUR  # the stop has now lasted longer than the reminder time
    )
    lab.tick(n=3)
    assert lab.systemctl_calls() == []  # still never restarted
    assert len(lab.titles()) == 1 and "has been stopped" in lab.titles()[0]
    assert _Notify.seen[0]["priority"] == "3" and UNIT in _Notify.seen[0]["body"]
    assert lab.st()["stopped"][UNIT]["reminded_at"]


def test_a_stop_that_ends_starts_a_new_reminder_clock(lab):
    lab.set_unit(UNIT, active="inactive", sub="dead", down_for=2 * HOUR)
    lab.tick()
    assert len(lab.titles()) == 1
    lab.set_unit(UNIT)  # started again
    lab.tick()
    assert lab.st()["stopped"] == {} and verdict(lab) == "ok"
    lab.set_unit(UNIT, active="inactive", sub="dead", down_for=2 * HOUR)
    lab.tick()
    assert len(lab.titles()) == 2  # a new stop, a new reminder
    assert lab.systemctl_calls() == []


def test_a_stop_is_remembered_when_systemd_has_forgotten_the_unit(lab):
    """An unloaded inactive unit loses its timestamps; the watchdog saw it active this boot."""
    lab.tick()
    lab.set_unit(UNIT, active="inactive", sub="dead", ran=False)
    lab.tick()
    assert verdict(lab) == "stopped-on-request" and lab.systemctl_calls() == []


def test_a_crash_is_restarted_and_paged(lab):
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code", down_for=30)
    lab.tick()
    assert verdict(lab) == "down"
    assert lab.systemctl_calls() == [f"systemctl restart --no-block {UNIT}"]
    assert lab.titles() == [f"{lab.st()['host']}: {UNIT} unhealthy -> restarting"]


def test_an_unhealthy_active_unit_past_grace_is_restarted(lab):
    _Notify.health_code = 503
    lab.tick()
    assert verdict(lab) == "unhealthy"
    assert lab.systemctl_calls() == [f"systemctl restart --no-block {UNIT}"]


def test_a_loading_unit_is_left_alone(lab):
    _Notify.health_code = 503
    lab.set_unit(UNIT, up_for=60)
    lab.tick()
    assert verdict(lab) == "loading" and lab.systemctl_calls() == []


def test_an_enabled_unit_that_never_started_this_boot_is_a_fault(lab):
    lab.set_unit(UNIT, active="inactive", sub="dead", result="success", ran=False)
    lab.tick()
    assert verdict(lab) == "down"
    assert lab.systemctl_calls() == [f"systemctl restart --no-block {UNIT}"]


def test_a_unit_being_stopped_is_not_fought(lab):
    lab.set_unit(UNIT, active="deactivating", sub="stop-sigterm")
    lab.tick()
    assert verdict(lab) == "stopping" and lab.systemctl_calls() == []


def test_a_disabled_unit_is_ignored(lab):
    lab.set_unit(UNIT, active="inactive", sub="dead", enabled="disabled", ran=False)
    lab.tick()
    assert verdict(lab) == "disabled-ignored" and lab.systemctl_calls() == [] and _Notify.seen == []


def test_the_pause_file_is_honoured(lab):
    lab.pause.write_text("")
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code")
    lab.gpu.write_text("")  # and a card is missing
    lab.tick()
    assert lab.st()["mode"] == "paused" and lab.systemctl_calls() == [] and _Notify.seen == []
    assert "hnx_gpu_watchdog_paused 1" in lab.prom()
    lab.pause.unlink()
    lab.cfg["gpu_fault_action"] = "escalate"
    lab.tick()
    assert lab.st()["mode"] == "act" and lab.st()["escalate"] is True


def test_boot_settle_only_observes(lab):
    lab.set_uptime(100)
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code", up_for=50)
    lab.tick()
    assert lab.st()["mode"] == "boot-settle" and lab.systemctl_calls() == []


def test_the_restart_cap_is_honoured_then_it_escalates_once(lab):
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code")
    lab.tick(n=5)
    restarts = [c for c in lab.systemctl_calls() if "restart" in c]
    assert len(restarts) == 2  # max_restarts
    assert lab.st()["escalate"] is True
    assert (
        sum("ESCALATION" in t for t in lab.titles()) == 1
    )  # a standing escalation is not re-paged every tick
    assert any("still down after 2 restarts" in r for r in lab.st()["escalate_reasons"])


def test_a_prerequisite_that_is_not_active_is_started_then_the_unit_it_guards_restarted(lab):
    lab.cfg["prereq_units"] = [{"unit": GUARD, "before": UNIT}]
    lab.set_unit(GUARD, active="inactive", sub="dead")
    lab.tick()
    assert lab.systemctl_calls() == [
        f"systemctl start {GUARD}",
        f"systemctl restart --no-block {UNIT}",
    ]


def test_a_missing_card_reboots_the_host_within_the_cap(lab):
    lab.cfg.update({"gpu_fault_action": "reboot", "max_reboots": 1, "boot_settle_seconds": 0})
    lab.gpu.write_text("")
    lab.tick()
    assert lab.systemctl_calls() == ["systemctl reboot"]
    assert any("rebooting host" in t for t in lab.titles())
    lab.tick()  # the cap is used: escalate, no second reboot
    assert lab.systemctl_calls() == ["systemctl reboot"] and lab.st()["escalate"] is True


def test_the_escalate_action_pages_and_never_reboots(lab):
    lab.cfg["gpu_fault_action"] = "escalate"
    lab.gpu.write_text("")
    lab.tick(n=2)
    assert lab.systemctl_calls() == []
    assert sum("ESCALATION" in t for t in lab.titles()) == 1
    assert f"card missing: {GPU0}" in lab.st()["gpu_fault"][0]


def test_an_escalation_that_clears_is_told_without_a_sound(lab):
    lab.cfg["gpu_fault_action"] = "escalate"
    cards = lab.gpu.read_text()
    lab.gpu.write_text("")
    lab.tick(n=2)
    lab.gpu.write_text(cards)
    lab.tick()
    sent = {p["title"].split(": ", 1)[1]: p["priority"] for p in _Notify.seen}
    assert sent["GPU escalation cleared"] == "2"
    assert [v for k, v in sent.items() if "ESCALATION" in k] == ["5"]


def test_dry_run_never_acts_and_never_pages_but_keeps_its_own_state_and_metrics(lab):
    lab.cfg["dry_run"] = True
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code")
    lab.gpu.write_text("")
    lab.cfg["gpu_fault_action"] = "reboot"
    r = lab.tick(n=3)
    assert lab.systemctl_calls() == [] and _Notify.seen == []
    assert "[dry-run] WOULD notify" in r.stdout
    st = lab.st()
    assert st["dry_run"] is True and st["reboots"] == [] and st["restarts"] == {}
    assert st["actions_this_tick"][0]["dry_run"] is True
    prom = lab.prom()
    assert (
        "hnx_gpu_watchdog_dry_run 1" in prom
        and "hnx_gpu_watchdog_last_tick_timestamp_seconds" in prom
    )


def test_the_dry_run_flag_is_a_one_off_look_that_writes_nothing(lab):
    lab.set_unit(UNIT, active="failed", sub="failed", result="exit-code")
    r = lab.tick("--dry-run")
    assert "WOULD" in r.stdout
    assert lab.systemctl_calls() == [] and not (lab.state / "state.json").exists()
    assert not (lab.text / "gpu_watchdog.prom").exists()


def test_the_textfile_says_the_host_cannot_page_when_notify_is_unreachable(lab):
    lab.cfg["notify_url"] = DEAD
    lab.tick()
    assert "hnx_gpu_watchdog_can_page 0" in lab.prom()


def test_the_start_check_metric_says_which_units_carry_the_required_start_post(lab):
    lab.cfg["require_start_post"] = "splitcheck"
    other = "serve-b.service"
    lab.cfg["units"].append({"unit": other, "health": f"http://{lab.addr}/health"})
    lab.set_unit(
        UNIT,
        ExecStartPost="{ path=/usr/local/sbin/splitcheck ; argv[]=/usr/local/sbin/splitcheck ; }",
    )
    lab.set_unit(other, ExecStartPost="")
    lab.tick()
    prom = lab.prom()
    assert f'hnx_gpu_watchdog_unit_start_check{{unit="{UNIT}"}} 1' in prom
    assert f'hnx_gpu_watchdog_unit_start_check{{unit="{other}"}} 0' in prom


def test_a_fatal_xid_in_the_kernel_log_is_a_gpu_fault(lab):
    lab.cfg["gpu_fault_action"] = "escalate"
    lab.xids.write_text(
        "2026-01-01T00:00:00+0000 host kernel: NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.\n"
        "-- cursor: s=abc\n"
    )
    lab.tick()
    assert lab.st()["gpu_fault"] == ["xid 79@01:00"] and lab.st()["journal_cursor"] == "s=abc"
    assert any("Xid" in t for t in lab.titles())


def test_a_bad_configuration_exits_1(tmp_path):
    (tmp_path / "c.json").write_text("{not json")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(tmp_path / "c.json")],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1


# ---------------------------------------------------------------------------- the role

ROLE = pytest.mark.requires_tool("ansible-playbook")


def _vars(tmp_path: Path, addr: str, **kw) -> dict:
    base = {
        "ansible_facts": {"os_family": "Debian"},
        "gpu_watchdog_notify_url": f"http://{addr}",
        "gpu_watchdog_expected_cards": [{"serial": GPU0, "bus": "01:00.0"}],
        "gpu_watchdog_units": [{"unit": UNIT, "health": "http://example.test/health"}],
        "gpu_watchdog_conf_dir": str(tmp_path / "etc"),
        "gpu_watchdog_libexec_dir": str(tmp_path / "libexec"),
        "gpu_watchdog_state_dir": str(tmp_path / "state"),
        "gpu_watchdog_textfile_dir": str(tmp_path / "text"),
        "gpu_watchdog_systemd_dir": str(tmp_path / "units"),
        "gpu_watchdog_pause_file": str(tmp_path / "etc/pause"),
        "gpu_watchdog_systemctl_cli": fake(tmp_path / "systemctl", "import sys\nsys.exit(0)\n"),
        **last_run_vars(tmp_path, "gpu_watchdog"),
    }
    (tmp_path / "units").mkdir(exist_ok=True)
    return {**base, **kw}


@ROLE
def test_config_installs_the_watchdog_proves_paging_and_is_idempotent(tmp_path, notify):
    v = _vars(
        tmp_path,
        notify,
        gpu_watchdog_gpu_fault_action="escalate",
        gpu_watchdog_require_start_post="splitcheck",
    )
    r = run_role(tmp_path, "gpu_watchdog", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/gpu-watchdog.json").read_text())
    assert cfg["dry_run"] is False and cfg["gpu_fault_action"] == "escalate"
    assert cfg["notify_topics"] == ["gpu-critical"] and cfg["notify_token_file"] == ""
    assert cfg["require_start_post"] == "splitcheck" and cfg["stopped_reminder_seconds"] == 3600
    assert (tmp_path / "libexec/hnx-gpu-watchdog").exists()
    timer = (tmp_path / "units/hnx-gpu-watchdog.timer").read_text()
    assert "OnCalendar=*-*-* *:*:00 UTC" in timer
    service = (tmp_path / "units/hnx-gpu-watchdog.service").read_text()
    assert "--job timer:gpu_watchdog/hnx-gpu-watchdog" in service
    # one labelled TEST page on the first apply, none on the second
    tests = [s for s in _Notify.seen if s["title"].startswith("TEST ")]
    assert len(tests) == 1 and tests[0]["priority"] == "2"
    r2 = run_role(tmp_path, "gpu_watchdog", "config", v)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert json.loads((tmp_path / "etc/gpu-watchdog.json").read_text()) == cfg
    assert len([s for s in _Notify.seen if s["title"].startswith("TEST ")]) == 1


@ROLE
def test_config_fails_when_the_host_cannot_page(tmp_path, notify):
    v = _vars(tmp_path, DEAD.removeprefix("http://"))
    r = run_role(tmp_path, "gpu_watchdog", "config", v)
    assert r.returncode != 0 and "cannot page" in r.stdout


@ROLE
def test_a_shadow_install_has_its_own_unit_state_and_dry_run(tmp_path, notify):
    v = _vars(
        tmp_path, notify, gpu_watchdog_unit="hnx-gpu-watchdog-shadow", gpu_watchdog_dry_run=True
    )
    r = run_role(tmp_path, "gpu_watchdog", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "units/hnx-gpu-watchdog-shadow.timer").exists()
    assert not (tmp_path / "units/hnx-gpu-watchdog.timer").exists()
    assert json.loads((tmp_path / "etc/gpu-watchdog.json").read_text())["dry_run"] is True


@ROLE
@pytest.mark.parametrize(
    "bad",
    [
        {"gpu_watchdog_dry_run": "yes please"},
        {"gpu_watchdog_gpu_fault_action": "panic"},
        {"gpu_watchdog_notify_url": ""},
        {"gpu_watchdog_notify_url": "ftp://x"},
        {"gpu_watchdog_notify_topics": []},
        {"gpu_watchdog_notify_topics": ["a b"]},
        {"gpu_watchdog_notify_fallback_addr": "x y"},
        {"gpu_watchdog_notify_auth_ref": "secret:t", "gpu_watchdog_notify_url": "http://x"},
        {
            "gpu_watchdog_notify_auth_ref": "secret:t",
            "gpu_watchdog_notify_url": "https://x",
            "gpu_watchdog_notify_fallback_addr": "fallback.example.test",
        },
        {"gpu_watchdog_notify_auth_ref": "token-literal"},
        {"gpu_watchdog_units": [{"unit": "a.service; reboot", "health": "http://x/health"}]},
        {"gpu_watchdog_units": [{"unit": "a.timer", "health": "http://x/health"}]},
        {"gpu_watchdog_units": [{"unit": "a.service", "health": "file:///etc/passwd"}]},
        {"gpu_watchdog_expected_cards": [{"serial": "x y", "bus": "01:00.0"}]},
        {"gpu_watchdog_expected_cards": [{"serial": "ok", "bus": "nope"}]},
        {"gpu_watchdog_prereq_units": [{"unit": "a.service"}]},
        {"gpu_watchdog_reboot_xids": ["79; reboot"]},
        {"gpu_watchdog_require_start_post": "a b; c"},
        {"gpu_watchdog_interval": "*:*:0/15\nExecStart=/bin/false"},
        {"gpu_watchdog_unit": "a b"},
        {"gpu_watchdog_stopped_reminder_seconds": 5},
    ],
    ids=lambda o: ",".join(o),
)
def test_validate_refuses_values_that_could_add_a_line(tmp_path, notify, bad):
    r = run_role(tmp_path, "gpu_watchdog", "config", _vars(tmp_path, notify, **bad))
    assert r.returncode != 0
    assert not (tmp_path / "etc/gpu-watchdog.json").exists()


@ROLE
def test_readiness_refuses_a_host_without_the_commands(tmp_path, notify):
    ok = _vars(tmp_path, notify)
    ok.update(
        gpu_watchdog_journalctl_cli=fake(tmp_path / "journalctl", "pass\n"),
        gpu_watchdog_nvidia_smi_cli=fake(tmp_path / "nvidia-smi", "pass\n"),
    )
    assert run_role(tmp_path, "gpu_watchdog", "readiness", ok).returncode == 0
    gone = {**ok, "gpu_watchdog_nvidia_smi_cli": str(tmp_path / "absent-smi")}
    r = run_role(tmp_path, "gpu_watchdog", "readiness", gone)
    assert r.returncode != 0 and "absent-smi" in r.stdout


@ROLE
def test_health_wants_a_recent_state_and_no_unrecovered_failed_page(tmp_path, notify):
    v = _vars(tmp_path, notify)
    state = tmp_path / "state"
    state.mkdir()
    assert run_role(tmp_path, "gpu_watchdog", "health", v).returncode != 0  # no state: never ran
    (state / "state.json").write_text(json.dumps({"notify": {"failures_total": 0}}))
    assert run_role(tmp_path, "gpu_watchdog", "health", v).returncode == 0
    (state / "state.json").write_text(
        json.dumps({"notify": {"failed_since": 1, "failures_total": 2}})
    )
    r = run_role(tmp_path, "gpu_watchdog", "health", v)
    assert r.returncode != 0 and "page failed" in r.stdout


def test_conf_dir_mode_is_not_managed_by_this_role():
    """The conf dir is shared (needrestart keeps it 0700 for its token file); setting its mode here would make
    two roles flip it on every run."""
    import yaml

    tasks = yaml.safe_load((ROOT / "ansible/roles/gpu_watchdog/tasks/config.yml").read_text())
    loop = next(
        t for t in tasks if t.get("name", "").startswith("Ensure the configuration, libexec")
    )["loop"]
    conf = next(i for i in loop if "gpu_watchdog_conf_dir" in i["path"])
    assert "mode" not in conf
