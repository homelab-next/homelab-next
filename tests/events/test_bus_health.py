# SPDX-License-Identifier: Apache-2.0
"""ADR-0009 decision 5: the bus's dead-letter depth, consumer lag and forwarder liveness are
measured, and three lab criteria fail on each (and on anything unmeasured).

The criteria's own observables run against a loopback metrics server that answers from the
textfile ``hnx events health`` renders, over the fake bus.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import socket
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest
import yaml

from conformance.fakes.event_bus import FakeEventBus
from homelabnext.events import health
from homelabnext.registers.schema import validate_invariants

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "modules/lab-checks/roles/lab_checks/files/hnx-lab-probe"
README = ROOT / "modules/lab-checks/README.md"
NOW = 1_000_000.0
IDS = {"dead": "bus-dead-letters", "lag": "bus-consumer-lag", "forwarder": "bus-forwarder-liveness"}


def _criterion(name: str) -> dict:
    block = README.read_text().split(f"<!-- criterion: {name} -->\n```yaml\n")[1].split("```")[0]
    (row,) = yaml.safe_load(block)
    return row


def _bus(*, dead: int = 0, backlog: int = 0) -> FakeEventBus:
    bus = FakeEventBus()
    c = bus.consumer("rules", "alert.>", max_deliver=1)
    for i in range(dead + backlog):
        bus.publish("alert.x", b"{}", msg_id=f"e{i}")
    for d in c.fetch(dead):
        d.nack()  # max_deliver 1: the first failure is a dead letter
    return bus


def _measure(bus, *, up=True, now=NOW):
    return health.measure(
        bus,
        {"rules": "alert.>"},
        forwarder_up=None if up is None else (lambda: up),
        now=lambda: now,
    )


def test_measure_counts_dead_letters_and_lag_and_the_forwarder():
    m = _measure(_bus(dead=2, backlog=3))
    assert m["dead"] == {"rules": 2} and m["lag"] == {"rules": 3} and m["forwarder"] == 1
    assert _measure(_bus(), up=False)["forwarder"] == 0
    assert "forwarder" not in _measure(_bus(), up=None)


def test_a_bus_fault_leaves_the_series_out_never_zero():
    class Broken:
        def consumer(self, *_a, **_k):
            raise RuntimeError("bus down")

    m = health.measure(Broken(), {"rules": "alert.>"}, now=lambda: NOW)
    assert m["dead"] == {} and m["lag"] == {}
    text = health.render(m)
    assert "events_dead_letter_depth{" not in text and "events_health_check_timestamp" in text


def test_render_is_metrics_text():
    text = health.render(_measure(_bus(dead=1, backlog=2)))
    assert 'events_dead_letter_depth{consumer="rules"} 1' in text
    assert 'events_consumer_lag{consumer="rules"} 2' in text
    assert (
        "events_forwarder_up 1" in text and "events_health_check_timestamp_seconds 1000000" in text
    )


def test_probe_forwarder_reads_the_health_answer():
    answers = {"ok": 200, "down": 200, "bad": 503}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            key = self.path.strip("/")
            self.send_response(answers[key])
            self.end_headers()
            bus = "down" if key == "down" else "ok"
            self.wfile.write(json.dumps({"status": "ok", "bus": bus}).encode())

        def log_message(self, *a):
            return None

    host = socket.gethostbyname("localhost")
    srv = http.server.HTTPServer((host, 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    base = f"http://{host}:{srv.server_address[1]}"
    try:
        assert health.probe_forwarder(f"{base}/ok") is True
        assert health.probe_forwarder(f"{base}/down") is False  # its bus is down
        assert health.probe_forwarder(f"{base}/bad") is False
    finally:
        srv.shutdown()
        srv.server_close()
    assert health.probe_forwarder(f"{base}/ok", timeout=1) is False  # nothing listens now


def test_parse_consumers():
    assert health.parse_consumers(["a=x.>", "b=y.*"]) == {"a": "x.>", "b": "y.*"}
    with pytest.raises(ValueError):
        health.parse_consumers(["nope"])


def test_the_three_criteria_are_valid_register_rows():
    rows = [_criterion(n) for n in IDS.values()]
    reg = validate_invariants(
        {"pillars": [{"letter": "N", "title": "Lab"}], "criteria": [dict(r) for r in rows]}
    )
    assert [c["id"] for c in reg["criteria"]] == ["N-46", "N-47", "N-48"]
    assert all("unmeasured" in r["statement"] or "answers" in r["statement"] for r in rows)


class _Prom(http.server.BaseHTTPRequestHandler):
    text = ""
    now = NOW

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["query"][0]
        series = {}
        for line in type(self).text.splitlines():
            m = re.match(r"^(\w+)(?:\{[^}]*\})? (\S+)$", line)
            if m:
                series.setdefault(m[1], []).append(float(m[2]))
        name = re.search(r"events_\w+", q)[0]
        vals = series.get(name, [])
        if "time() -" in q:
            vals = [type(self).now - v for v in vals]
        pick = min if q.startswith("min(") else max
        result = [{"metric": {}, "value": [0, str(pick(vals))]}] if vals else []
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"status": "success", "data": {"result": result}}).encode())

    def log_message(self, *a):
        return None


def _run(tmp_path, which: str, text: str, *, now=NOW, env_extra=None) -> int:
    host = socket.gethostbyname("localhost")
    _Prom.text, _Prom.now = text, now
    srv = http.server.HTTPServer((host, 0), _Prom)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    probe = tmp_path / "hnx-lab-probe"
    probe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{PROBE}" "$@"\n')
    probe.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{tmp_path}:{os.environ['PATH']}",
        METRICS_URL=f"http://{host}:{srv.server_address[1]}",
        no_proxy="*",
        **(env_extra or {}),
    )
    try:
        r = subprocess.run(
            ["sh", "-c", _criterion(IDS[which])["observable"]], env=env, capture_output=True,
            text=True, check=False, timeout=60,
        )  # fmt: skip
    finally:
        srv.shutdown()
        srv.server_close()
    return r.returncode


def _text(**kw) -> str:
    return health.render(
        _measure(_bus(**{k: v for k, v in kw.items() if k != "up"}), up=kw.get("up", True))
    )


def test_a_healthy_bus_passes_all_three(tmp_path):
    for which in IDS:
        assert _run(tmp_path, which, _text()) == 0, which


def test_a_dead_letter_fails_only_the_dead_letter_criterion(tmp_path):
    t = _text(dead=1)
    assert _run(tmp_path, "dead", t) == 1
    assert _run(tmp_path, "lag", t) == 0 and _run(tmp_path, "forwarder", t) == 0


def test_lag_over_the_bound_fails_and_the_bound_is_a_setting(tmp_path):
    t = _text(backlog=5)
    assert _run(tmp_path, "lag", t) == 0  # under the default bound
    assert _run(tmp_path, "lag", t, env_extra={"EVENTS_LAG_MAX": "4"}) == 1
    assert _run(tmp_path, "dead", t) == 0


def test_a_silent_forwarder_fails(tmp_path):
    assert _run(tmp_path, "forwarder", _text(up=False)) == 1
    no_probe = health.render(_measure(_bus(), up=None))  # no liveness series at all
    assert _run(tmp_path, "forwarder", no_probe) == 1


def test_a_stopped_writer_fails_every_criterion(tmp_path):
    t = _text()  # healthy, but written long ago
    for which in IDS:
        assert _run(tmp_path, which, t, now=NOW + 3000) == 1, which
    assert (
        _run(tmp_path, "dead", t, now=NOW + 3000, env_extra={"EVENTS_METRICS_MAX_AGE_S": "9000"})
        == 0
    )
