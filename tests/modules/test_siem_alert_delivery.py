# SPDX-License-Identifier: Apache-2.0
"""The SIEM's alert delivery is observable, so a stall cannot be silent again.

Why it exists: for four days every level 12+ alert was held in the alert webhook's outbox (its Python
had no CA store, so each https post failed the handshake), 229 were evicted, and every component's
health stayed green.

* The liveness writer exports the held count, the oldest held alert's age and the last delivery's age
  from a fake outbox; what it cannot measure it does not export at all;
* the webhook touches its delivery marker on a delivery and on nothing else;
* the ``SiemAlertDeliveryStalled`` condition is replayed over those exported values (the product's own
  rule evaluation is in tests/roles/test_prometheus_role.py);
* the lab criterion in module lab-checks' README is a valid register row and, run against a fake
  metrics service, fails on a stall and on anything unmeasured.
Nothing here leaves the machine.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import ClassVar

import pytest
import yaml

from homelabnext.registers.schema import validate_invariants

ROOT = Path(__file__).resolve().parents[2]
FILES = next((ROOT / "modules").glob("*/roles/*/files/hnx_*_liveness.py")).parent
ROLE = FILES.parent
RULES = next((ROOT / "modules").glob("*/roles/*/templates/rules.yml.j2"))
PROBE = ROOT / "modules/lab-checks/roles/lab_checks/files/hnx-lab-probe"
NAMES = (
    "siem_alert_outbox_files",
    "siem_alert_outbox_oldest_age_seconds",
    "siem_alert_last_delivery_age_seconds",
)
NOW = 2_000_000_000.0


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


live = _load(next(FILES.glob("hnx_*_liveness.py")), "siem_liveness_delivery")
hook = _load(FILES / "custom-hnx-alert.py", "siem_alert_delivery")


def _file(path: Path, age: float, now: float = NOW) -> Path:
    path.write_text("{}")
    os.utime(path, (now - age, now - age))
    return path


def _metrics(delivery) -> dict[str, float]:
    text = live.render({"d": True}, 1.0, NOW, delivery)
    rows = (ln.split() for ln in text.splitlines() if ln.startswith("siem_alert_"))
    return {name: float(value) for name, value in rows if name in NAMES}


def _outbox(tmp_path: Path) -> Path:
    box = tmp_path / "logs" / "hnx-alert-outbox"
    box.mkdir(parents=True)
    return box


# ----------------------------------------------------------------------------- the export


def test_the_held_count_the_oldest_age_and_the_last_delivery_age_are_exported(tmp_path):
    box = _outbox(tmp_path)
    _file(box / "evt-bbb.json", 90)
    _file(box / "evt-aaa.json", 4000)  # the oldest is by mtime, not by name
    _file(box / "evt-ccc.json", 10)
    _file(box / "evt-ddd.json.tmp", 999_999)  # a half-written file is not a held alert
    _file(box.parent / "hnx-alert-outbox.delivered", 7200)
    assert _metrics(live.delivery_state(box, NOW)) == dict(zip(NAMES, (3, 4000, 7200), strict=True))


def test_an_outbox_never_made_is_empty_and_never_delivering_is_ten_years(tmp_path):
    (tmp_path / "logs").mkdir()
    got = _metrics(live.delivery_state(tmp_path / "logs" / "hnx-alert-outbox", NOW))
    assert got == dict(zip(NAMES, (0, 0, live.ABSENT_AGE), strict=True))


def test_what_cannot_be_measured_is_absent_never_zero(tmp_path):
    # the log directory itself is not there (a wrong path, a lost mount)
    assert live.delivery_state(tmp_path / "gone" / "hnx-alert-outbox", NOW) is None
    # the outbox is not a directory: listing it fails
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "hnx-alert-outbox").write_text("")
    assert live.delivery_state(tmp_path / "logs" / "hnx-alert-outbox", NOW) is None
    assert _metrics(None) == {}
    text = live.render({"d": True}, 1.0, NOW, None)
    assert "siem_manager_check_timestamp_seconds" in text and "siem_alert_outbox" not in text


def test_the_writer_puts_the_delivery_series_in_the_textfile(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "daemon_up", lambda *a, **k: True)
    monkeypatch.setattr(live.time, "time", lambda: NOW)
    box = _outbox(tmp_path)
    _file(box / "evt-a.json", 3600)
    out = tmp_path / "textfile" / "siem_manager.prom"
    out.parent.mkdir()
    base = ["--compose-file", "c.yml", "--alerts-file", str(tmp_path / "a.json"), "--out", str(out)]
    assert live.main([*base, "--outbox-dir", str(box)]) == 0
    assert "siem_alert_outbox_files 1\n" in out.read_text()
    age = re.search(r"^siem_alert_outbox_oldest_age_seconds (\d+)$", out.read_text(), re.M)
    assert int(age.group(1)) == 3600
    assert live.main(base) == 0 and "siem_alert_outbox" not in out.read_text()


def test_the_timer_reads_the_outbox_the_webhook_writes():
    unit = next((ROLE / "templates").glob("*-liveness.service.j2")).read_text()
    app = (ROLE / "tasks" / "app.yml").read_text()
    inside = "/var/ossec/logs/hnx-alert-outbox"
    assert f'"{inside}"' in (FILES / "custom-hnx-alert.py").read_text()
    host = re.search(r'"(\{\{ \w+_data_root \}\}/manager/logs):/var/ossec/logs"', app).group(1)
    assert f"--outbox-dir {host}/hnx-alert-outbox" in unit


def test_the_webhooks_entry_script_gives_its_python_a_ca_bundle_and_keeps_a_sites_own():
    entry = (FILES / "custom-hnx-alert").read_text()
    line = 'export SSL_CERT_FILE="${SSL_CERT_FILE:-/etc/pki/tls/cert.pem}"'
    assert line in entry and entry.index(line) < entry.index("\nexec ")


# ----------------------------------------------------------------------------- the marker


class _Intake(http.server.BaseHTTPRequestHandler):
    status = 202

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(type(self).status)
        self.end_headers()

    def log_message(self, *a):
        return None


@pytest.mark.parametrize("status,marked", [(202, True), (200, True), (503, False), (409, False)])
def test_only_a_delivery_touches_the_marker_and_the_liveness_writer_reads_it(
    tmp_path, monkeypatch, status, marked
):
    box = _outbox(tmp_path)
    monkeypatch.setattr(hook, "OUTBOX", str(box))
    marker = _file(box.parent / "hnx-alert-outbox.delivered", 10_000)  # an older delivery
    _Intake.status = status
    host = socket.gethostbyname("localhost")
    srv = http.server.HTTPServer((host, 0), _Intake)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        url = f"http://{host}:{srv.server_address[1]}/v1"
        outcome = hook.post(url, "Bearer x", {"id": "evt-1"})
    finally:
        srv.shutdown()
        srv.server_close()
    assert (outcome == "sent") is marked
    touched = marker.stat().st_mtime
    assert (touched != NOW - 10_000) is marked
    assert live.delivery_state(box, touched + 5)[2] == pytest.approx(5)
    assert os.listdir(box) == []  # the marker is beside the outbox, never inside it


def test_the_marker_is_created_owner_only(tmp_path, monkeypatch):
    monkeypatch.setattr(hook, "OUTBOX", str(tmp_path / "outbox"))
    hook._mark_delivered()
    assert (tmp_path / "outbox.delivered").stat().st_mode & 0o077 == 0


def test_a_marker_that_cannot_be_written_never_turns_a_delivery_into_a_failure(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(hook, "OUTBOX", str(tmp_path / "gone" / "outbox"))
    hook._mark_delivered()
    assert "cannot mark the delivery" in capsys.readouterr().err


# ----------------------------------------------------------------------------- the rule, replayed


def _first_firing(values: list[float | None], bad, for_minutes: int) -> int | None:
    """The first minute the alert fires: the condition has held at every evaluation for ``for``."""
    since = None
    for minute, value in enumerate(values):
        since = (minute if since is None else since) if bad(value) else None
        if since is not None and minute - since >= for_minutes:
            return minute
    return None


def _stall_rules() -> list[dict]:
    blocks = RULES.read_text().split("- alert: SiemAlertDeliveryStalled\n")[1:]
    return [
        {
            "expr": re.search(r"expr: (.+)", b).group(1),
            "for": re.search(r"for: (\w+)", b).group(1),
            "severity": re.search(r"severity: (\w+)", b).group(1),
        }
        for b in blocks
    ]


def _replay(box: Path, minutes: int, arrive: set[int], deliver_from: int | None) -> list:
    """Minute by minute over a real outbox: an alert arriving before delivery works is held; from
    ``deliver_from`` an arriving alert flushes them all."""
    ages = []
    for minute in range(minutes):
        now = NOW + minute * 60
        if minute in arrive:
            if deliver_from is not None and minute >= deliver_from:
                for held in box.iterdir():
                    held.unlink()
            else:
                _file(box / f"evt-{minute}.json", 0, now=now)
        ages.append(float(live.delivery_state(box, now)[1]))
    return ages


def test_replay_the_stall_fires_forty_minutes_in_and_a_quiet_or_briefly_held_siem_does_not(
    tmp_path,
):
    old, absent = _stall_rules()
    assert old == {
        "expr": "siem_alert_outbox_oldest_age_seconds > 1800",
        "for": "10m",
        "severity": "critical",
    }
    assert absent["for"] == "15m" and absent["severity"] == "critical"
    bad = lambda age: age > 1800  # noqa: E731 (the asserted expression)
    stall = _outbox(tmp_path / "stall")
    # the incident's shape: alerts keep arriving and none is ever delivered
    assert _first_firing(_replay(stall, 120, set(range(0, 120, 7)), None), bad, 10) == 41
    # a transient refusal: held at minute 0, flushed by the alert at minute 20
    brief = _outbox(tmp_path / "brief")
    assert _first_firing(_replay(brief, 120, {0, 20}, 20), bad, 10) is None
    # a quiet SIEM: nothing to send for hours is not a stall
    quiet = _outbox(tmp_path / "quiet")
    assert _first_firing(_replay(quiet, 600, set(), None), bad, 10) is None


def test_replay_silence_is_red_after_fifteen_minutes_and_a_short_gap_is_not():
    missing = lambda value: value is None  # noqa: E731
    assert _first_firing([0.0] * 5 + [None] * 30, missing, 15) == 20
    assert _first_firing([0.0] * 5 + [None] * 10 + [0.0] * 5, missing, 15) is None


# ----------------------------------------------------------------------------- the lab criterion


def _criterion() -> dict:
    text = (ROOT / "modules/lab-checks/README.md").read_text()
    block = text.split("<!-- criterion: siem-alert-delivery -->\n```yaml\n")[1].split("```")[0]
    (row,) = yaml.safe_load(block)
    return row


def test_the_readmes_criterion_is_a_valid_register_row():
    row = _criterion()
    reg = validate_invariants(
        {"pillars": [{"letter": "N", "title": "Lab"}], "criteria": [dict(row)]}
    )
    assert [c["id"] for c in reg["criteria"]] == [row["id"]]
    assert "30 minutes" in row["statement"] and "unmeasured" in row["statement"]


class _Metrics(http.server.BaseHTTPRequestHandler):
    values: ClassVar[dict] = {}

    def do_GET(self):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["query"][0]
        hit = [v for k, v in type(self).values.items() if k in query]
        result = [{"metric": {}, "value": [0, str(hit[0])]}] if hit else []
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"status": "success", "data": {"result": result}}).encode())

    def log_message(self, *a):
        return None


CHECK, AGE = "siem_manager_check_timestamp_seconds", "siem_alert_outbox_oldest_age_seconds"


@pytest.mark.parametrize(
    "values,code",
    [
        ({CHECK: 30, AGE: 0}, 0),
        ({CHECK: 30, AGE: 1800}, 0),
        ({CHECK: 30, AGE: 1801}, 1),  # an alert has waited over 30 minutes
        ({CHECK: 30}, 1),  # the delivery series is absent: unmeasured is a fail
        ({CHECK: 3000, AGE: 0}, 1),  # the writer stopped: its frozen ages are not a measurement
        ({}, 1),
    ],
)
def test_the_criterion_fails_on_a_stall_and_on_anything_unmeasured(tmp_path, values, code):
    host = socket.gethostbyname("localhost")
    _Metrics.values = values
    srv = http.server.HTTPServer((host, 0), _Metrics)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    probe = tmp_path / "hnx-lab-probe"
    probe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{PROBE}" "$@"\n')
    probe.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{tmp_path}:{os.environ['PATH']}",
        METRICS_URL=f"http://{host}:{srv.server_address[1]}",
        no_proxy="*",
    )
    try:
        r = subprocess.run(
            ["sh", "-c", _criterion()["observable"]], env=env, capture_output=True, text=True,
            check=False, timeout=60,
        )  # fmt: skip
    finally:
        srv.shutdown()
        srv.server_close()
    assert r.returncode == code, r.stdout + r.stderr
