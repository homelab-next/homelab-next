# SPDX-License-Identifier: Apache-2.0
"""The incident sender of the metrics provider (modules/prometheus/roles/prometheus/templates/
incident-notify.py.j2) and what the alert forwarder leaves to it, rendered with test values (plain
Jinja2) and run in this process against loopback stand-ins, with a clock the test moves.

* One incident per host, however many rules fire; at most three messages, one sequence id, one ring.
* "Back" only with proof: fresh samples above 0 for every expression, in two runs in a row.
* Every way an alert could reach nobody: the sender failing, its state gone, broken or in the future,
  an alert it has not taken, one that returns, a mute's end, a stopped metrics service.  In each the
  incident rings or the forwarder posts the alert.
"""

from __future__ import annotations

import ast
import http.server
import json
import os
import re
import socket
import socketserver
import threading
import time as real_time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

jinja2 = pytest.importorskip("jinja2")

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "modules/prometheus/roles/prometheus/templates"
LOOPBACK = socket.gethostbyname("localhost")  # the loopback address, by name
TOKEN = "tk_fakefakefakefakefakefakefake0"
T0 = 1_767_225_600  # 2026-01-01T00:00:00Z, a Thursday
MINUTE = 60
WATCHDOG = {
    "labels": {"alertname": "Watchdog"},
    "state": "firing",
    "activeAt": "2026-01-01T00:00:00Z",
}


class Clock:
    """Stands in for the `time` module of a loaded script: only `now` moves it."""

    gmtime, strftime, strptime = (
        staticmethod(real_time.gmtime),
        staticmethod(real_time.strftime),
        staticmethod(real_time.strptime),
    )

    def __init__(self):
        self.now = float(T0)

    def time(self):
        return self.now

    def sleep(self, seconds):
        raise AssertionError(f"the script sleeps {seconds} s")


class _Quick(http.server.HTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Lab:
    """The metrics service and the notify service in one loopback server.

    ``alerts``: what fires, or None (a 503).  ``samples``: {expression: values}, a missing one has no
    sample, "bad" is a 400, "down" a 503.  ``refuse``: the status of a POST to a topic."""

    def __init__(self):
        self.alerts, self.samples, self.refuse = [], {}, {}
        self.posts, self.queries = [], []
        lab = self

        class H(http.server.BaseHTTPRequestHandler):
            def answer(self, status, doc=None):
                body = json.dumps(doc).encode() if doc is not None else b""
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                url = urlsplit(self.path)
                if lab.alerts is None:
                    return self.answer(503)
                if url.path == "/api/v1/alerts":
                    return self.answer(
                        200, {"status": "success", "data": {"alerts": [WATCHDOG, *lab.alerts]}}
                    )
                asked = {k: v[0] for k, v in parse_qs(url.query).items()}
                lab.queries.append(asked)
                values = lab.samples.get(asked["query"], [])
                if values in ("bad", "down"):
                    return self.answer(400 if values == "bad" else 503)
                result = [{"metric": {}, "value": [0, str(v)]} for v in values]
                data = {"resultType": "vector", "result": result}
                return self.answer(200, {"status": "success", "data": data})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                topic = self.path.lstrip("/")
                status = lab.refuse.get(topic, 200)
                if status == 200:
                    # header names in one spelling: urllib sends its own
                    headers = {k.title(): v for k, v in self.headers.items()}
                    lab.posts.append((topic, headers, body))
                self.answer(status)

            def log_message(self, *a):
                pass

        self.srv = _Quick((LOOPBACK, 0), H)
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def alert(name, host="gpu-a", severity="critical", at=None, **labels):
    out = {"alertname": name, "severity": severity, "host": host, "instance": f"{host}:9100"}
    out.update(labels)
    out = {k: v for k, v in out.items() if v is not None}
    stamp = real_time.strftime("%Y-%m-%dT%H:%M:%SZ", real_time.gmtime(T0 if at is None else at))
    return {
        "labels": out,
        "annotations": {"summary": f"{name} on {host}"},
        "state": "firing",
        "activeAt": stamp,
    }


def five(host="gpu-a"):
    return [
        alert(n, host) for n in ("GpuLost", "GpuCountDropped", "GpuDriverError", "GpuNotComputing")
    ] + [
        alert(
            "ProbeDown", None, instance="http://model.example.com/health", service=f"model-{host}"
        )
    ]


HOSTS = [
    {
        "name": "gpu-a",
        "instance_regex": "gpu-a:9100",
        "service_regex": "model-gpu-a",
        "self_repair": True,
        "recovered_when": ["cards_a", "health_a"],
    },
    {
        "name": "gpu-b",
        "instance_regex": "gpu-b:9100",
        "service_regex": "model-gpu-b",
        "self_repair": False,
        "note": "It runs the classifier; nothing else does its work.",
        "recovered_when": ["cards_b"],
    },
]
ROUTE = {
    "name": "cards",
    "topic": "cards-topic",
    "match": {
        "alertname_in": ["GpuLost", "GpuCountDropped", "GpuDriverError", "GpuNotComputing"],
        "label_regex": {"severity": "critical$", "service": "model-gpu-[ab]$"},
    },
    "lingers": ["GpuDriverError"],
    "subjects": [
        {
            "name": "Graphics card",
            "alertname_in": ["GpuLost", "GpuCountDropped", "GpuDriverError", "GpuNotComputing"],
        },
        {"name": "Model server"},
    ],
    "hosts": HOSTS,
}
GOOD = {"cards_a": [1], "health_a": [1, 1], "cards_b": [1]}


class Site:
    """Both senders, installed on one state directory."""

    def __init__(self, tmp_path, lab, monkeypatch, capsys):
        self.dir, self.lab, self.clock = tmp_path / "state", lab, Clock()
        self.monkeypatch, self.capsys, self.tmp_path = monkeypatch, capsys, tmp_path
        self.err = ""
        self.install([ROUTE])

    def install(self, routes, **over):
        token = self.tmp_path / "token"
        token.write_text(TOKEN + "\n")
        values = {
            "prometheus_state_dir": str(self.dir),
            "prometheus_bind": LOOPBACK,
            "prometheus_port": self.lab.srv.server_port,
            "prometheus_notify_url": f"http://{LOOPBACK}:{self.lab.srv.server_port}",
            "prometheus_notify_topic": "general",
            "prometheus_notify_priority": 3,
            "prometheus_notify_auth_file": str(token),
            "prometheus_logical_id": "metrics",
            "prometheus_unreachable_after_minutes": 3,
            "prometheus_alert_interval_seconds": 60,
            "prometheus_heartbeat_topic": "",
            "prometheus_heartbeat_every_minutes": 5,
            "prometheus_alert_body_max_bytes": 4000,
            "prometheus_alert_routes": [],
            "prometheus_alert_hold": [],
            "prometheus_alert_hold_textfile_dir": "",
            "prometheus_alert_seat_only": [],
            "prometheus_notify_quiet_topic": "",
            "prometheus_alert_quiet": [],
            "prometheus_route_auth_dir": str(self.tmp_path / "routes"),
            "prometheus_event_intake_url": "",
            "prometheus_event_auth_file": str(self.tmp_path / "event-token"),
            "prometheus_event_source": "svc:metrics",
            "prometheus_event_ignore_alertnames": [],
            "prometheus_event_max_per_run": 10,
            "prometheus_incident_routes": routes,
            "prometheus_incident_timezone": "UTC",
            "prometheus_incident_history": [],
            **over,
        }
        env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        env.filters["to_json"] = json.dumps
        self.scripts = {}
        for name in ("incident-notify", "alert-notify"):
            text = env.from_string((TEMPLATES / f"{name}.py.j2").read_text()).render(**values)
            module = {"__name__": name}
            exec(compile(text, name, "exec"), module)
            module["time"] = self.clock
            self.scripts[name] = module

    def call(self, name, *args):
        self.monkeypatch.setattr("sys.argv", [name, *args])
        rc = self.scripts[name]["main"]()
        out = self.capsys.readouterr()
        self.err, self.out = out.err, out.out
        assert TOKEN not in out.err + out.out
        return rc

    def incidents(self, minutes=1, forward=False):
        """Run the incident sender once a minute (and the forwarder after it); the last exit code."""
        for _ in range(minutes):
            self.clock.now += MINUTE
            rc = self.call("incident-notify")
            if forward:
                self.forward()
        return rc

    def forward(self):
        return self.call("alert-notify")

    @property
    def state(self):
        return json.loads((self.dir / "incident-state.json").read_text())

    def told(self, topic="cards-topic"):
        """[(title, priority)] of what a topic got."""
        return [(h["Title"], int(h["Priority"])) for t, h, _b in self.lab.posts if t == topic]

    def bodies(self, topic="cards-topic"):
        return [b for t, _h, b in self.lab.posts if t == topic]

    @property
    def log(self):
        path = self.dir / "incidents.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def site(tmp_path, monkeypatch, capsys):
    lab = Lab()
    yield Site(tmp_path, lab, monkeypatch, capsys)
    lab.close()


DROPPED = ("Graphics card on gpu-a: dropped out", 2)
STILL = ("Graphics card on gpu-a: still down", 5)
BACK = ("Graphics card on gpu-a: back", 2)


# ── one incident, three messages ──


def test_five_rules_for_one_host_are_one_message(site):
    for n in range(1, 6):  # they start one after the other, a minute apart
        site.lab.alerts = five()[:n]
        assert site.incidents() == 0, site.err
    assert site.told() == [DROPPED]
    (incident,) = site.state["open"].values()
    assert len(incident["alerts"]) == 5
    assert (
        "The machine restarts itself." in site.bodies()[0]
        and "First time in 7 days." in site.bodies()[0]
    )


def test_back_within_ten_minutes_never_rings(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents(20)
    assert site.told() == [DROPPED, BACK]
    ids = {h["X-Sequence-Id"] for _t, h, _b in site.lab.posts}
    assert len(ids) == 1 and re.fullmatch(r"[-_A-Za-z0-9]{1,64}", ids.pop())
    assert site.state["open"] == {} and site.state["owed"] == []
    (line,) = site.log
    assert line == {
        "host": "gpu-a", "route": "cards", "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:08:00Z",
        "alerts": ["GpuCountDropped", "GpuDriverError", "GpuLost", "GpuNotComputing", "ProbeDown"],
        "rang": False, "proven": True,
    }  # fmt: skip


def test_still_down_after_a_quarter_of_an_hour_rings_once(site):
    site.lab.alerts = five()
    site.incidents(15)
    assert site.told() == [DROPPED]
    site.incidents()
    assert site.told() == [DROPPED, STILL]
    site.incidents(120)
    assert site.told() == [DROPPED, STILL]
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents(5)
    assert site.told() == [DROPPED, STILL, BACK] and site.log[0]["rang"] is True


def test_a_host_nothing_restarts_rings_at_first_sight_and_only_then(site):
    site.lab.alerts = [alert("GpuLost", "gpu-b")]
    site.incidents(30)
    assert site.told() == [("Graphics card on gpu-b: dropped out", 5)]
    body = site.bodies()[0]
    assert "Nothing restarts it by itself." in body and "It runs the classifier" in body


def test_a_host_that_reboots_and_goes_silent_is_not_back(site):
    site.lab.alerts = five()
    site.incidents(3)
    site.lab.alerts = []  # its series are gone, so every alert of it resolves
    site.incidents(20)
    assert site.told() == [DROPPED, STILL]


@pytest.mark.parametrize("values", [[], [0], [1, 0], ["NaN"], ["+Inf"], [-1]])
def test_a_proof_needs_every_sample_above_zero(site, values):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], {**GOOD, "health_a": values}
    site.incidents(20)
    assert site.told() == [DROPPED, STILL]


def test_one_good_run_is_no_proof(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts = []
    for n in range(8):
        site.lab.samples = GOOD if n % 2 else {}
        site.incidents()
    assert site.told() == [DROPPED]
    site.lab.samples = GOOD
    site.incidents(2)
    assert site.told() == [DROPPED, BACK]


def test_the_samples_from_before_the_failure_prove_nothing(site):
    site.lab.alerts, site.lab.samples = (
        [alert("GpuDriverError")],
        GOOD,
    )  # it lingers: it does not block "back"
    site.incidents(5)
    assert site.told() == [DROPPED]
    assert not site.lab.queries  # nothing was even asked
    site.incidents(3)
    assert site.told() == [DROPPED, BACK]
    assert {q["lookback_delta"] for q in site.lab.queries} == {"180s"}


def test_an_alert_that_still_fires_is_never_back(site):
    site.lab.alerts, site.lab.samples = [alert("GpuNotComputing")], GOOD
    site.incidents(20)
    assert site.told() == [DROPPED, STILL]


def test_a_flapping_alert_is_no_second_message(site):
    for n in range(14):
        site.lab.alerts = five() if n % 2 else []
        site.incidents()
    assert site.told() == [DROPPED]


def test_two_hosts_at_once_are_two_incidents(site):
    site.lab.alerts = five("gpu-a") + five("gpu-b")
    site.incidents(2)
    assert site.told() == [DROPPED, ("Graphics card on gpu-b: dropped out", 5)]
    assert len({h["X-Sequence-Id"] for _t, h, _b in site.lab.posts}) == 2


def test_an_alert_that_fits_no_host_is_an_unknown_host_and_rings(site):
    site.lab.alerts = [alert("GpuLost", "gpu-x"), alert("GpuLost", 'gpu"y\n')]
    site.incidents(3)
    assert sorted(site.told()) == [
        ("Graphics card on unknown host gpu-x: dropped out", 5),
        ("Graphics card on unknown host: dropped out", 5),
    ]
    assert "No entry names this machine" in site.bodies()[0]
    site.lab.alerts = []
    site.incidents(10)
    assert sorted(site.told()[2:]) == [
        ("Graphics card on unknown host gpu-x: no longer reported", 3),
        ("Graphics card on unknown host: no longer reported", 3),
    ]


def test_without_a_card_alert_the_title_names_the_model_server(site):
    site.lab.alerts = five()[4:]
    site.incidents()
    assert site.told() == [("Model server on gpu-a: dropped out", 2)]


def test_nothing_of_an_alert_but_its_name_is_shown(site):
    site.lab.alerts = [
        alert("GpuLost", serial="SERIAL-77", uuid="GPU-1234"),
        alert("ProbeDown", None, service="model-gpu-a", instance="https://secret.example.com/x"),
        alert("Bad name; rm -rf", None, service="model-gpu-a"),
    ]
    site.incidents()
    text = site.bodies()[0] + site.told()[0][0]
    assert "Alerts: GpuLost, ProbeDown" in text
    for hidden in ("SERIAL", "GPU-1234", "secret", "Bad name", " on gpu-a\n"):
        assert hidden not in text


# ── the modes ──


def test_mode_quiet_never_rings(site):
    site.install([{**ROUTE, "mode": "quiet"}])
    site.lab.alerts = five("gpu-b")
    site.incidents(20)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents(5)
    assert [p for _t, p in site.told()] == [2, 2, 2]


def test_mode_at_once_rings_with_the_first_message(site):
    site.install([{**ROUTE, "mode": "at_once"}])
    site.lab.alerts = five()
    site.incidents(30)
    assert site.told() == [("Graphics card on gpu-a: dropped out", 5)]


@pytest.mark.parametrize("off", ["off", False])
def test_mode_off_leaves_everything_to_the_forwarder(site, off):
    site.install([{**ROUTE, "mode": off}])
    site.lab.alerts = five()
    site.incidents(2, forward=True)
    assert site.told() == [] and site.told("general")[0][0].startswith("5 alert(s) firing")


# ── how often ──


def test_the_seven_day_count_reads_the_log_and_the_history(site):
    day = 86400
    stamp = lambda ago: real_time.strftime("%Y-%m-%dT%H:%M:%SZ", real_time.gmtime(T0 - ago))  # noqa: E731
    site.dir.mkdir()
    logged = [{"host": "gpu-a", "start": stamp(ago)} for ago in (8 * day, 2 * day)]
    logged += [{"host": "gpu-b", "start": stamp(day)}]
    (site.dir / "incidents.jsonl").write_text(
        "".join(json.dumps(x) + "\n" for x in logged) + "not json\n"
    )
    history = [
        {"host": "gpu-a", "start": stamp(2 * day + 120)},  # the logged one, noted by hand
        {"host": "gpu-a", "start": stamp(3 * day)},
        {"host": "gpu-a", "start": stamp(9 * day)},
    ]
    site.install([ROUTE], prometheus_incident_history=history)
    site.lab.alerts = five()
    site.incidents()
    assert "Third time in 7 days." in site.bodies()[0]


def test_the_log_forgets_after_four_hundred_days(site):
    site.dir.mkdir()
    old = json.dumps({"host": "gpu-a", "start": "2024-01-01T00:00:00Z"})
    kept = json.dumps({"host": "gpu-a", "start": "2025-02-01T00:00:00Z"})
    (site.dir / "incidents.jsonl").write_text(f"{old}\n{kept}\nnot json\n")
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents(5)
    lines = (site.dir / "incidents.jsonl").read_text().splitlines()
    assert lines[:2] == [kept, "not json"] and len(lines) == 3
    assert (site.dir / "incidents.jsonl").stat().st_mode & 0o777 == 0o600


def test_the_times_are_in_the_owners_timezone(site):
    pytest.importorskip("zoneinfo").ZoneInfo("Asia/Tokyo")
    site.install([ROUTE], prometheus_incident_timezone="Asia/Tokyo")
    site.lab.alerts = five()
    site.incidents()
    assert "Since Thu 09:00 JST." in site.bodies()[0]


# ── what must never be lost ──


def test_a_ring_that_is_due_goes_out_while_the_metrics_service_is_down(site):
    site.lab.alerts = five()
    site.incidents(5)
    site.lab.alerts = None
    assert site.incidents(12) == 1
    assert site.told() == [DROPPED, STILL]
    assert "the last known state" in site.bodies()[1]


def test_a_metrics_service_that_stops_half_way_decides_nothing(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], {**GOOD, "health_a": "down"}
    assert site.incidents(4) == 1
    assert site.told() == [DROPPED]


def test_a_refused_expression_is_said_and_proves_nothing(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], {**GOOD, "cards_a": "bad"}
    assert site.incidents(12) == 2 and "recovered_when cards_a" in site.err
    assert site.told() == [DROPPED, STILL]


def test_a_post_that_fails_stays_owed(site):
    site.lab.alerts, site.lab.refuse = five(), {"cards-topic": 503}
    assert site.incidents(3) == 2 and site.told() == []
    site.lab.refuse = {}
    assert site.incidents() == 0 and site.told() == [DROPPED]
    site.lab.refuse = {"cards-topic": 503}
    site.incidents(14)
    site.lab.alerts, site.lab.samples = [], GOOD  # back before the ring got through
    site.incidents(5)
    site.lab.refuse = {}
    site.incidents()
    assert site.told() == [DROPPED, BACK]


def test_a_broken_state_file_is_said_and_rings(site):
    site.lab.alerts = five()
    site.incidents(3)
    (site.dir / "incident-state.json").write_text('{"open": 3')
    site.incidents()
    assert "cannot be used" in site.err and (site.dir / "incident-state.json.broken").exists()
    assert site.told() == [
        DROPPED,
        ("Graphics card on gpu-a: dropped out", 5),
        ("Graphics card on gpu-b: still down", 5),
    ]
    assert "could not be read" in site.bodies()[1]
    site.lab.samples = GOOD
    site.lab.alerts = []
    site.incidents(8)
    assert BACK in site.told()


def test_a_broken_state_file_with_every_host_proven_fine_rings_nobody(site):
    site.dir.mkdir()
    (site.dir / "incident-state.json").write_text("[]")
    site.lab.samples = GOOD
    site.incidents()
    assert site.told() == [] and "cannot be used" in site.err


def test_a_broken_state_file_is_judged_when_the_metrics_service_answers_again(site):
    site.dir.mkdir()
    (site.dir / "incident-state.json").write_text("[]")
    site.lab.alerts = None
    site.incidents(3)
    site.lab.alerts = []
    site.incidents()
    assert STILL in site.told()


def test_a_state_that_cannot_be_written_posts_nothing_and_leaves_it_to_the_forwarder(site):
    site.lab.alerts = five()
    (site.dir / "incident-state.json.tmp").mkdir(parents=True)  # the write fails, for any user
    assert site.incidents(4, forward=True) == 2
    assert site.told() == [] and site.told("general")


def test_a_clock_that_stepped_back_rings_now(site):
    site.lab.alerts = five()
    site.incidents(2)
    site.clock.now -= 86400
    site.incidents()
    assert site.told() == [DROPPED, STILL]


def test_a_second_failure_inside_an_incident_nobody_proved_over_is_told_again(site):
    site.lab.alerts = five()
    site.incidents(20)
    site.lab.alerts = []  # quiet, and no expression ever proves it back
    site.incidents(45)
    site.lab.alerts = five()
    site.incidents()
    assert site.told() == [DROPPED, STILL, DROPPED]
    assert "Second time in 7 days." in site.bodies()[2]
    assert [x["proven"] for x in site.log] == [False]
    site.incidents(20)
    assert site.told()[3:] == [STILL]


def test_a_lingering_alert_does_not_hide_the_next_failure(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [alert("GpuDriverError")], GOOD
    site.incidents(10)
    assert site.told() == [DROPPED, BACK]
    assert "GpuDriverError" in " ".join(site.state["taken"])
    site.lab.samples = {}  # the same alert fires on, and the card is gone again
    site.incidents(2)
    assert site.told() == [DROPPED, BACK, DROPPED]


def test_an_alert_that_outlives_its_incident_for_over_an_hour_is_news(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [alert("GpuDriverError")], GOOD
    site.incidents(59)
    assert site.told() == [DROPPED, BACK]
    site.incidents(5)
    assert site.told()[:3] == [DROPPED, BACK, DROPPED]


def test_a_ring_waits_one_run_for_a_host_that_just_proved_itself(site):
    site.lab.alerts = five()
    site.incidents(14)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents(1)
    site.incidents(1)  # the ring is due in this run, and it is the second proof
    assert site.told() == [DROPPED, BACK]


def test_a_ring_is_put_off_for_one_run_at_most(site):
    site.lab.alerts = five()
    site.incidents(15)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.incidents()  # due now, but proven once
    assert site.told() == [DROPPED]
    site.lab.samples = {}
    site.incidents()
    assert site.told() == [DROPPED, STILL]


def test_a_long_silence_of_the_metrics_service_is_no_new_failure(site):
    site.lab.alerts = five()
    site.incidents(20)
    site.lab.alerts = None
    site.incidents(60)
    site.lab.alerts = five()
    site.incidents(10)
    assert site.told() == [DROPPED, STILL]


def test_a_host_taken_out_of_the_route_ends_as_an_unknown_one(site):
    site.lab.alerts = five()
    site.incidents(2)
    site.install([{**ROUTE, "hosts": HOSTS[1:]}])
    site.lab.alerts = []
    site.incidents(10)
    assert (
        site.told()[-1] == ("Graphics card on gpu-a: no longer reported", 3)
        and site.state["open"] == {}
    )


def test_a_route_that_is_gone_leaves_nothing_behind(site):
    site.lab.alerts = five()
    site.incidents(2, forward=True)
    site.install([{**ROUTE, "name": "new", "match": {"alertname_in": ["SomethingElse"]}}])
    site.incidents(1, forward=True)
    assert site.state["open"] == {} and site.state["taken"] == []
    assert site.told("general")[0][0].startswith("5 alert(s) firing")


# ── mutes ──


def mute(site, target, minutes=30):
    at = lambda s: real_time.strftime("%Y-%m-%dT%H:%M:%SZ", real_time.gmtime(s))  # noqa: E731
    entry = {
        "target": target, "reason": "card swap", "who": "someone",
        "since": at(site.clock.now), "until": at(site.clock.now + minutes * 60),
    }  # fmt: skip
    site.dir.mkdir(exist_ok=True)
    (site.dir / "mutes.json").write_text(json.dumps({"mutes": [entry]}))


def test_a_muted_host_opens_nothing_and_is_told_after_the_mute(site):
    mute(site, "gpu-a", 30)
    site.lab.alerts = [alert("GpuLost")]
    site.incidents(29)
    assert site.told() == [] and site.state["open"] == {}
    site.incidents(2)
    assert site.told() == [DROPPED]


def test_a_mute_during_an_incident_delays_the_ring_and_never_drops_it(site):
    site.lab.alerts = [alert("GpuLost")]
    site.incidents(5)
    mute(site, "gpu-a", 30)
    site.incidents(29)
    assert site.told() == [DROPPED]
    site.incidents(2)
    assert site.told() == [DROPPED, STILL]


def test_a_mute_of_one_alert_does_not_silence_the_incident(site):
    site.lab.alerts = five()
    mute(site, "service:model-gpu-a", 30)
    site.incidents(17)
    assert site.told() == [DROPPED, STILL]


def test_a_mute_of_a_service_covers_the_gateways_alert_about_it(site):
    """The gateway names the service as its backend and no machine: the only label the mute can meet."""
    down = alert(
        "GpuLost", host=None, instance=None, backend="model-gpu-a", deployment="reasoner-1"
    )
    site.lab.alerts = [down]
    mute(site, "service:model-gpu-a", 30)
    site.incidents(29)
    assert site.told() == [] and site.state["open"] == {}
    site.incidents(2)
    assert len(site.told()) == 1 and site.state["open"]


def test_a_broken_mute_file_mutes_nothing(site):
    mute(site, "gpu-a", 30)
    path = site.dir / "mutes.json"
    path.write_text(path.read_text().replace("gpu-a", "*"))
    site.lab.alerts = [alert("GpuLost")]
    assert site.incidents() == 2 and "NOTHING is muted" in site.err
    assert site.told() == [DROPPED]


# ── the forwarder: no double message while this sender works, every message when it does not ──


def test_the_forwarder_leaves_taken_alerts_to_a_working_sender(site):
    site.lab.alerts = [*five(), alert("DiskAlmostFull")]
    site.incidents(12, forward=True)
    assert [t for t, _p in site.told("general")] == ["1 alert(s) firing on metrics: DiskAlmostFull"]
    assert site.told() == [DROPPED]
    site.lab.alerts = five()
    site.incidents(1, forward=True)
    assert "5 alert(s) of a running incident still firing" in site.bodies("general")[-1]


def test_no_state_means_the_forwarder_posts(site):
    site.lab.alerts = five()
    site.forward()
    assert site.told("general")[0][0].startswith("5 alert(s) firing")
    assert "cannot be read" in site.bodies("general")[0]


@pytest.mark.parametrize(
    "text",
    ["", "[]", "{}", '{"ok_at": "x", "taken": []}', '{"ok_at": 1e99, "taken": 3}', "\\u0000"],
)
def test_a_state_the_forwarder_cannot_use_means_it_posts(site, text):
    site.lab.alerts = five()
    site.incidents()
    (site.dir / "incident-state.json").write_text(text)
    site.forward()
    assert site.told("general")


def test_a_sender_that_stopped_is_replaced_after_ten_minutes(site):
    site.lab.alerts = five()
    site.incidents(2, forward=True)
    for _ in range(10):
        site.clock.now += MINUTE
        site.forward()
    assert site.told("general") == []
    site.clock.now += MINUTE
    site.forward()
    assert site.told("general")[0][0].startswith("5 alert(s) firing")
    assert "no good run in 10 minutes" in site.bodies("general")[0]


def test_a_held_alert_of_a_stopped_sender_is_posted_when_its_hold_ends(site):
    """The fallback is the forwarder as it was: with its hold, and no longer than that."""
    site.install(
        [ROUTE],
        prometheus_alert_hold=[{"match": {"alertname_in": ["GpuLost"]}, "for_seconds": 1800}],
    )
    site.lab.alerts = [alert("GpuLost")]
    site.incidents(2, forward=True)
    for _ in range(40):
        site.clock.now += MINUTE
        site.forward()
    assert [t for t, _p in site.told("general")] == ["1 alert(s) firing on metrics: GpuLost"]


def test_a_last_good_run_in_the_future_is_no_good_run(site):
    site.lab.alerts = five()
    site.incidents()
    site.clock.now -= 3600
    site.forward()
    assert site.told("general")


def test_a_topic_that_refuses_leaves_the_alert_to_the_forwarder(site):
    site.incidents(2, forward=True)
    good = site.state["ok_at"]
    site.lab.alerts, site.lab.refuse = five(), {"cards-topic": 403}
    site.incidents(4, forward=True)
    assert site.told("general")[0][0].startswith("5 alert(s) firing")
    assert site.state["ok_at"] == good and site.state["taken"] == []


def test_a_ring_that_does_not_get_through_leaves_the_alert_to_the_forwarder(site):
    site.lab.alerts = five()
    site.incidents(14, forward=True)
    assert site.told() == [DROPPED] and site.told("general") == []
    site.lab.refuse = {"cards-topic": 503}
    site.incidents(6, forward=True)
    assert site.told("general")[0][0].startswith("5 alert(s) firing")


def test_an_undelivered_incident_is_not_a_good_run_when_nothing_is_due(site):
    """A proof that flaps puts the ring off for a run; that run must not hide that nobody was told."""
    site.lab.alerts, site.lab.refuse = five(), {"cards-topic": 503}
    site.incidents(16)
    site.lab.alerts = [alert("GpuDriverError")]  # it lingers, so the proof is asked
    for n in range(12):
        site.lab.samples = {} if n % 2 else GOOD
        site.incidents(1, forward=True)
    assert site.told() == [] and "GpuDriverError" in site.told("general")[0][0]


def test_an_alert_the_sender_does_not_take_is_posted_after_three_minutes(site):
    site.incidents()
    state = site.state
    site.lab.alerts = five()
    for n in range(4):
        site.clock.now += MINUTE
        (site.dir / "incident-state.json").write_text(
            json.dumps({**state, "ok_at": site.clock.now})
        )
        site.forward()
        assert bool(site.told("general")) == (n == 3)


def test_a_wait_that_cannot_be_recorded_is_no_wait(site):
    site.incidents()
    site.lab.alerts = five()
    (site.dir / "incident-wait.json.tmp").mkdir()
    site.forward()
    assert site.told("general")


def test_a_card_lost_in_the_middle_of_another_incident_rings(site):
    """A stopped model server keeps an incident open for hours; what fails then is a new failure."""
    server = alert(
        "ProbeDown", None, service="model-gpu-b", instance="http://model.example.com/health"
    )
    site.lab.alerts = [server]
    site.incidents(180, forward=True)
    assert site.told() == [("Model server on gpu-b: dropped out", 5)]
    site.lab.alerts = [server, alert("GpuLost", "gpu-b", at=site.clock.now + MINUTE)]
    site.incidents(20, forward=True)
    assert site.told()[1:] == [("Graphics card on gpu-b: dropped out", 5)]
    assert (
        "Since Thu 03:01 UTC." in site.bodies()[1] and "Second time in 7 days." in site.bodies()[1]
    )
    assert site.told("general") == []


def test_an_alert_that_returns_after_half_an_hour_is_a_new_failure(site):
    both = [alert("GpuLost", "gpu-b"), alert("GpuNotComputing", "gpu-b")]
    site.lab.alerts = both
    site.incidents(5, forward=True)
    site.lab.alerts = both[:1]
    site.incidents(28, forward=True)
    site.lab.alerts = both
    site.incidents(2, forward=True)
    assert len(site.told()) == 1  # gone for less: the same failure
    site.lab.alerts = both[:1]
    site.incidents(31, forward=True)
    site.lab.alerts = both
    site.incidents(2, forward=True)
    assert [p for _t, p in site.told()] == [5, 5] and site.told("general") == []


def test_a_back_that_was_not_delivered_is_dropped_when_the_host_fails_again(site):
    site.lab.alerts = five()
    site.incidents(6)
    site.lab.alerts, site.lab.samples = [], GOOD
    site.lab.refuse = {"cards-topic": 503}
    site.incidents(4)
    assert site.state["open"] == {} and site.state["owed"]
    site.lab.alerts, site.lab.samples = five(), {}
    site.incidents()
    site.lab.refuse = {}
    site.incidents(3)
    assert site.told() == [DROPPED, DROPPED]  # never "back" of a host that is down
    assert len(site.log) == 1 and site.state["owed"] == []


def test_a_route_that_gives_up_an_alert_does_not_call_it_resolved(site):
    """Taking the card alerts over from an alert route, while a card is gone."""
    old = {
        "name": "gpu",
        "topic": "cards-topic",
        "priority": 5,
        "match": {"alertname_in": ["GpuLost", "GpuHot"]},
    }
    site.install([], prometheus_alert_routes=[old])
    site.lab.alerts = [alert("GpuLost", "gpu-b")]
    site.forward()
    assert site.told() == [("gpu alerts firing on metrics", 5)]
    new = {**old, "match": {"alertname_in": ["GpuHot"]}}
    site.install([ROUTE], prometheus_alert_routes=[new])
    site.incidents(3, forward=True)
    assert site.told()[1:] == [("Graphics card on gpu-b: dropped out", 5)]
    site.lab.alerts = [alert("GpuLost", "gpu-b"), alert("GpuHot", "gpu-b")]
    site.forward()
    site.lab.alerts = [alert("GpuLost", "gpu-b")]
    site.forward()
    assert [t for t, _p in site.told()][-2:] == [
        "gpu alerts firing on metrics",
        "gpu alerts cleared on metrics",
    ]


def test_an_alert_already_on_the_alert_topic_is_resolved_there(site):
    site.lab.alerts = five()
    site.forward()  # before the first run of the incident sender
    site.incidents(3, forward=True)
    assert len(site.told("general")) == 1  # never "cleared" while they fire
    site.lab.alerts = []
    site.forward()
    titles = [t for t, _p in site.told("general")]
    assert len(titles) == 2 and "cleared" in titles[1]


def test_a_security_alert_is_never_left_to_the_incident_sender(site):
    route = {**ROUTE, "match": {"label_regex": {"severity": "critical"}}}
    site.install([route])
    names = ("HoneypotTouched", "SiemDeliveryStopped", "WazuhAgentDown", "SecurityEvent")
    loaded = site.scripts["alert-notify"]["is_security"]
    security = [n for n in names if loaded({"alertname": n})]
    assert security  # the forwarder's own list decides
    site.lab.alerts = [alert(security[0]), alert("GpuLost")]
    site.incidents(3, forward=True)
    assert security[0] in site.told("general")[0][0] and "GpuLost" not in site.told("general")[0][0]


def test_a_pattern_that_does_not_compile_leaves_everything_to_the_forwarder(site):
    site.install([{**ROUTE, "match": {"label_regex": {"service": "model-("}}}])
    site.lab.alerts = five()
    assert site.incidents(1) == 2
    site.forward()
    assert site.told("general") and "does not compile" in site.bodies("general")[0]


def test_a_host_pattern_that_does_not_compile_leaves_it_to_the_forwarder(site):
    site.install([{**ROUTE, "hosts": [{**HOSTS[0], "instance_regex": "gpu-("}]}])
    site.lab.alerts = five()
    assert site.incidents(1, forward=True) == 2
    assert site.told("general")


def test_general_topic_too_posts_both(site):
    site.install([{**ROUTE, "general_topic_too": True}])
    site.lab.alerts = five()
    site.incidents(2, forward=True)
    assert site.told() == [DROPPED] and site.told("general")[0][0].startswith("5 alert(s) firing")


def test_no_route_changes_nothing_for_the_forwarder(site):
    site.install([])
    site.lab.alerts = five()
    site.forward()
    assert site.told("general")[0][0].startswith("5 alert(s) firing")
    assert not (site.dir / "incident-wait.json").exists()


def test_a_mute_keeps_the_forwarder_quiet_too(site):
    site.lab.alerts = [alert("GpuLost")]
    mute(site, "gpu-a", 30)
    site.incidents(5, forward=True)
    assert site.told() == [] and all("firing" not in t for t, _p in site.told("general"))


# ── the other commands, and the copies ──


def test_the_channel_test_posts_quietly_without_a_sequence(site):
    site.install([ROUTE, {**ROUTE, "name": "other", "topic": "off-topic", "mode": "off"}])
    assert site.call("incident-notify", "--test") == 0
    ((topic, headers, _body),) = site.lab.posts
    assert (topic, headers["Priority"]) == ("cards-topic", "1") and "X-Sequence-Id" not in headers
    assert headers["Authorization"] == "Bearer " + TOKEN
    site.lab.refuse = {"cards-topic": 403}
    assert site.call("incident-notify", "--test") == 1 and "403" in site.err


def test_check_says_what_each_expression_proves_and_posts_nothing(site):
    site.lab.samples = {"cards_a": [1], "health_a": [0]}
    assert site.call("incident-notify", "--check") == 1
    assert "gpu-a: ok: cards_a" in site.out and "NOT PROVEN ([0.0]): health_a" in site.out
    assert "no fresh sample" in site.out
    site.lab.samples = GOOD
    assert site.call("incident-notify", "--check") == 0
    assert site.lab.posts == [] and not site.dir.exists()


def test_a_second_run_at_the_same_time_does_nothing(site):
    import fcntl

    site.dir.mkdir()
    site.lab.alerts = five()
    with open(site.dir / "incident-state.json.lock", "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert site.incidents() == 2
    assert site.told() == []
    assert site.incidents() == 0 and site.told() == [DROPPED]


def test_the_state_is_the_owners_only(site):
    site.lab.alerts = five()
    site.incidents()
    assert os.stat(site.dir / "incident-state.json").st_mode & 0o777 == 0o600
    assert TOKEN not in (site.dir / "incident-state.json").read_text()


SHARED = (
    "_NoRedirect", "describe", "clean", "write_private", "read_token", "start_of", "mute_time", "mute_target",
    "mute_line", "check_mute", "read_mutes", "mute_names", "route_matcher",
)  # fmt: skip


def test_the_copied_functions_are_the_forwarders_own():
    """Two senders, two copies, so that a fault in one never stops the other: they may not drift."""

    def parts(name):
        text = (TEMPLATES / f"{name}.py.j2").read_text()
        text = re.sub(r"{%.*?%}", "", re.sub(r"{{.*?}}", "0", text))
        return {n.name: ast.dump(n) for n in ast.parse(text).body if hasattr(n, "name")}

    ours, theirs = parts("incident-notify"), parts("alert-notify")
    for name in SHARED:
        assert ours[name] == theirs[name], name
