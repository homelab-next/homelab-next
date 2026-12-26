# SPDX-License-Identifier: Apache-2.0
"""The wazuh role's alert sender: what follows the alert stream when the manager starts no webhook.

A loopback server stands in for the intake; what it takes is judged by the alert-intake module's own
check. The sender object is thrown away and made anew where a test says restart.
"""

from __future__ import annotations

import errno
import http.server
import importlib.util
import json
import os
import re
import socket
import threading
from pathlib import Path
from typing import ClassVar

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules/wazuh/roles/wazuh"
BUILDER = ROLE / "files/custom-hnx-alert.py"
LOOPBACK = socket.gethostbyname("localhost")
AUTH = "Bearer " + "x" * 24


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


snd = _load(ROLE / "files/hnx_wazuh_alert_sender.py", "wazuh_alert_sender")
intake = _load(
    ROOT / "modules/alert-intake/roles/alert_intake/files/hnx_alert_intake.py", "intake_check"
)


class _Intake(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    answer: ClassVar[dict] = {}  # alert id: status; "": everybody's

    def do_POST(self):
        event = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        intake.validate(event, "svc:siem")
        name = event["data"]["alert_id"]
        code = self.answer.get(name, self.answer.get("", 202))
        if code == 202:
            self.seen.append((name, event))
        self.send_response(code)
        self.end_headers()

    def log_message(self, *a):
        return None


@pytest.fixture
def site(tmp_path):
    _Intake.seen, _Intake.answer = [], {}
    srv = http.server.HTTPServer((LOOPBACK, 0), _Intake)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    (tmp_path / "alerts").mkdir()
    (tmp_path / "state").mkdir()
    yield Site(tmp_path, f"http://{LOOPBACK}:{srv.server_address[1]}/v1/alerts")
    srv.shutdown()


class Site:
    def __init__(self, tmp: Path, url: str):
        self.tmp, self.stream, self.state = tmp, tmp / "alerts/alerts.json", tmp / "state"
        self.stream.touch()
        self.cfg = {
            "url": url, "level": 12, "rule_ids": ["900011"], "source": "svc:siem", "tlp": "red",
            "detections": {"900010": "det:example-one"},
        }  # fmt: skip
        self.start()

    def start(self):
        """A new process, as far as the sender can tell."""
        hook = snd.load_builder(BUILDER, self.state / "outbox")
        self.s = snd.Sender(self.cfg, AUTH, snd.Stream(self.stream), self.state, hook)
        return self.s

    def write(self, *names, level=12, rule="900010", end="\n"):
        with self.stream.open("a") as f:
            for name in names:
                line = {
                    "id": name, "timestamp": "2026-01-02T03:04:05.000+0000", "agent": {"name": "host-a"},
                    "rule": {"id": rule, "level": level, "description": "an example"},
                }  # fmt: skip
                f.write(json.dumps(line) + end)

    def half(self, name):
        """A line of which the writer has written the first half; the rest of it is returned."""
        self.write(name)
        text = self.stream.read_text()
        cut = len(text.splitlines()[-1]) // 2
        self.stream.write_text(text[:-cut])
        return text[-cut:]

    def roll(self, stamp):
        self.stream.rename(self.stream.with_name(f"alerts-{stamp}.json"))

    @property
    def sent(self):
        """What the intake took, repeats included; sorted, for two of one clock tick have no order."""
        return sorted(name for name, _ in _Intake.seen)

    def metric(self, name):
        text = self.s.metrics(2e9)
        return float(re.search(rf"^siem_alert_sender_{name} (\S+)$", text, re.M)[1])


def test_the_level_or_the_list_decides_and_the_intake_takes_the_event(site):
    site.write("a1")
    site.write("a2", level=11)
    site.write("a3", level=8, rule="900011")
    site.write("a4", level=None)  # nobody knows how serious: sent as a serious one, and counted
    site.s.once()
    got = {name: event["data"] for name, event in _Intake.seen}
    assert {n: d["severity"] for n, d in got.items()} == {
        "a1": "high",
        "a3": "medium",
        "a4": "high",
    }
    assert got["a1"]["detection"] == "det:example-one"
    assert got["a1"]["entities"] == [{"kind": "host", "value": "host-a"}]
    assert site.metric("sent_total") == 3 and site.metric("without_level_total") == 1
    assert site.metric("lines_total") == 4 and site.metric("last_sent_timestamp_seconds") > 0


def test_a_restart_goes_on_where_it_was_and_a_repeated_line_is_not_sent_again(site):
    site.write("a1")
    site.s.once()
    site.start()
    site.write("a2", "a1")
    site.s.once()
    assert site.sent == ["a1", "a2"] and site.metric("repeated_total") == 1


def test_half_a_line_waits_for_its_end(site):
    site.write("a1", end="")
    site.s.once()
    assert site.sent == []
    with site.stream.open("a") as f:
        f.write("\n")
    site.s.once()
    assert site.sent == ["a1"]


def test_while_the_intake_is_away_everything_is_kept_and_then_sent_once(site, monkeypatch):
    monkeypatch.setattr(snd, "MAX_WAITING", 4)
    names = [f"a{i}" for i in range(7)]
    site.write(*names)
    _Intake.answer = {"": 503}
    site.s.once()
    assert site.sent == [] and site.metric("waiting") == 4  # full: the rest stays in the stream
    assert site.metric("unread_bytes") > 0 and site.metric("oldest_waiting_age_seconds") > 0
    site.start()
    site.s.once()
    assert site.metric("waiting") == 4
    _Intake.answer = {}
    site.s.once()
    site.s.once()
    assert site.sent == names and site.metric("waiting") == 0 and site.metric("unread_bytes") == 0


def test_killed_after_the_answer_it_repeats_the_same_event(site):
    site.write("a1")
    while site.s.read():
        pass
    held = next(site.s.outbox.glob("*.json"))
    body = held.read_text()
    site.s.deliver()
    held.write_text(body)  # as if neither the note nor the removal had happened
    (site.state / "sent.json").unlink()
    site.start().once()
    first, second = (event for _, event in _Intake.seen)
    assert first == second  # the intake answers a duplicate


def test_a_noted_event_whose_file_is_still_there_is_not_sent_again(site):
    site.write("a1")
    while site.s.read():
        pass
    held = next(site.s.outbox.glob("*.json"))
    body = held.read_text()
    site.s.deliver()
    held.write_text(body)
    site.start().once()
    assert site.sent == ["a1"] and not held.exists()


def test_rolled_files_are_read_to_their_end_in_order(site):
    site.write("a1")
    site.s.once()
    for stamp, names in (("20260102", ["a2"]), ("20260103", ["a3", "a4"])):
        site.write(*names)
        site.roll(stamp)
    site.stream.touch()  # the new one has no line yet
    site.start().once()
    assert site.sent == ["a1", "a2", "a3", "a4"]
    site.write("a5")
    site.s.once()
    assert site.sent == ["a1", "a2", "a3", "a4", "a5"] and site.metric("gaps_total") == 0


def test_a_file_renamed_during_the_look_is_not_skipped(site, monkeypatch):
    site.write("a1")
    site.s.once()
    site.write("a2")
    site.roll("20260102")
    site.write("a3")
    real, turn = snd.Stream.opened, []

    def opened(self, path):
        if not turn:  # between the listing and the first open: a3's file is rolled, a4's begins
            turn.append(site.roll("20260103"))
            site.write("a4")
        return real(self, path)

    monkeypatch.setattr(snd.Stream, "opened", opened)
    site.start().once()
    assert site.sent == ["a1", "a2", "a3", "a4"] and site.metric("gaps_total") == 0


@pytest.mark.parametrize("before", [["a1"], []], ids=["after-a-line", "the-only-line"])
@pytest.mark.parametrize("finished", [True, False])
def test_a_renamed_file_is_not_left_inside_a_line(site, monkeypatch, capfd, before, finished):
    if not before:
        site.write("a1")
        site.roll("20260101")
    site.write(*before)
    site.s.once()
    rest = site.half("a2")
    site.roll("20260102")
    site.write("a3")
    site.start().once()
    site.s.once()
    assert site.sent == ["a1"] and site.metric("unreadable_total") == 0  # the writer may go on
    if finished:
        with site.stream.with_name("alerts-20260102.json").open("a") as f:
            f.write(rest)
    else:
        monkeypatch.setattr(snd, "UNFINISHED", 0)
    site.s.once()
    site.start().once()
    assert site.sent == (["a1", "a2", "a3"] if finished else ["a1", "a3"])
    assert site.metric("unreadable_total") == (0 if finished else 1)
    assert capfd.readouterr().err.count("makes no event") == (0 if finished else 1)
    assert site.metric("gaps_total") == 0


@pytest.mark.parametrize("how", ["gone", "shorter"])
def test_a_lost_place_is_counted_and_what_there_is_is_read(site, how):
    site.write("a1", "a2")
    site.s.once()
    if how == "gone":
        site.stream.unlink()
        site.write("b1")
    else:
        site.stream.write_text(site.stream.read_text().splitlines(keepends=True)[0])
    site.start().once()
    assert site.metric("gaps_total") == 1
    assert site.sent == (["a1", "a2", "b1"] if how == "gone" else ["a1", "a2"])


def test_a_refused_event_is_kept_and_holds_up_no_other(site):
    _Intake.answer = {"a1": 400, "a2": 503}
    site.write("a1", "a2", "a3")
    site.s.once()
    assert site.sent == ["a3"] and site.metric("refused") == 1 and site.metric("waiting") == 1
    site.write("a1")  # refused is refused
    site.s.once()
    assert site.metric("refused") == 1 and site.metric("repeated_total") == 1


def test_a_line_that_is_no_alert_is_counted_and_never_shown(site, capfd):
    with site.stream.open("a") as f:
        f.write("not json marker-in-the-line\n[1]\n")
    site.write("a1")
    site.s.once()
    assert site.sent == ["a1"] and site.metric("unreadable_total") == 2
    err = capfd.readouterr().err
    assert "marker-in-the-line" not in err and "makes no event" in err


def test_a_stream_that_cannot_be_read_does_not_look_checked(site, tmp_path):
    site.write("a1")
    site.stream.parent.rename(tmp_path / "elsewhere")
    site.s.once()
    assert site.metric("checked_timestamp_seconds") == 0
    assert "unread_bytes" not in site.s.metrics(2e9)  # not measured is not zero
    (tmp_path / "elsewhere").rename(site.stream.parent)
    site.s.once()
    assert site.metric("checked_timestamp_seconds") > 0 and site.sent == ["a1"]


class _Disk:
    """An open file of which nothing from byte ``bad`` on can be read."""

    bad = 1 << 40

    def __init__(self, f):
        self.f = f

    def __getattr__(self, name):
        return getattr(self.f, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.f.close()

    def _checked(self, name, *a):
        got = getattr(self.f, name)(*a)
        if self.f.tell() > self.bad:
            raise OSError(errno.EIO, "Input/output error")  # as the kernel gives it: no file name
        return got

    def readline(self):
        return self._checked("readline")

    def read(self, n):
        return self._checked("read", n)


@pytest.fixture
def disk(site, monkeypatch):
    real = Path.open
    monkeypatch.setattr(
        Path,
        "open",
        lambda self, *a, **k: (
            _Disk(real(self, *a, **k))
            if a == ("rb",) and self == site.stream
            else real(self, *a, **k)
        ),
    )
    monkeypatch.setattr(_Disk, "bad", _Disk.bad)
    return _Disk


def test_a_disk_error_inside_the_stream_does_not_look_checked(site, disk, capfd):
    _Intake.answer = {"": 503}
    site.write("a1", "a2")
    site.s.once()
    disk.bad = site.stream.stat().st_size
    site.write("a3")
    _Intake.answer = {}
    site.start()
    for _ in range(2):
        site.s.once()
    assert site.metric("checked_timestamp_seconds") == 0
    assert site.sent == ["a1", "a2"]  # what waits is delivered all the same
    assert capfd.readouterr().err.count("cannot be read") == 1
    site.write("a4")
    disk.bad += (site.stream.stat().st_size - disk.bad) // 2
    site.s.once()
    assert site.sent == ["a1", "a2", "a3"] and site.metric("checked_timestamp_seconds") == 0
    disk.bad = 1 << 40
    site.s.once()
    assert site.sent == ["a1", "a2", "a3", "a4"]
    assert site.metric("checked_timestamp_seconds") > 0 and site.metric("gaps_total") == 0


def test_a_disk_error_at_the_first_look_for_the_end_does_not_look_checked(site, disk):
    site.cfg["from_end"] = True
    site.write("old1")
    disk.bad = site.stream.stat().st_size
    site.write("old2")
    site.start().once()
    assert site.metric("checked_timestamp_seconds") == 0
    disk.bad = 1 << 40
    site.s.once()
    site.write("a1")
    site.s.once()
    assert site.sent == ["a1"] and site.metric("checked_timestamp_seconds") > 0


def _main(site, monkeypatch, *more, auth=AUTH, **cfg):
    creds = site.tmp / "creds"
    creds.mkdir(exist_ok=True)
    (creds / "intake-auth").write_text(auth + "\n")
    (creds / "config.json").write_text(json.dumps({**site.cfg, **cfg}))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(creds))
    metrics = site.tmp / "m.prom"
    metrics.touch()
    return snd.main([
        "--config", str(creds / "config.json"), "--alerts-file", str(site.stream), "--state-dir",
        str(site.state), "--builder", str(BUILDER), "--metrics-file", str(metrics), *more,
    ])  # fmt: skip


def test_the_very_first_start_can_begin_at_the_end_and_no_later_one_does(site, monkeypatch):
    site.write("test-alert")
    for name in ("a1", "a2"):
        assert _main(site, monkeypatch, "--once", from_end=True) == 0
        site.write(name)
    assert site.sent == ["a1"]  # the second start had a place: it went on there
    assert _main(site, monkeypatch, "--once", from_end=True) == 0
    assert site.sent == ["a1", "a2"]
    assert "siem_alert_sender_sent_total 2\n" in (site.tmp / "m.prom").read_text()


def test_from_the_end_of_an_empty_stream_is_from_its_first_line(site, monkeypatch):
    for _ in range(2):
        assert _main(site, monkeypatch, "--once", from_end=True) == 0
        site.write("a1")
    assert site.sent == ["a1"]


def test_without_a_stream_at_the_first_start_nothing_is_left_out_later(site, monkeypatch):
    site.stream.unlink()
    for _ in range(2):
        assert _main(site, monkeypatch, "--once", from_end=True) == 0
        site.write("a1")
    assert site.sent == ["a1"]


def test_a_slow_intake_does_not_keep_new_alerts_from_being_read(site, monkeypatch):
    monkeypatch.setattr(snd, "PASS", -1)
    site.write("a1", "a2")
    site.s.once()
    assert site.sent == [] and site.metric("waiting") == 2
    monkeypatch.setattr(snd, "PASS", 30)
    site.s.once()
    assert sorted(site.sent) == ["a1", "a2"]


@pytest.mark.parametrize(
    "over",
    [
        {"auth": "Bearer short"},
        {"auth": AUTH + "\n" + "second-line"},
        {"url": "http://intake.example.test/v1/alerts"},
        {"level": 0},
        {"rule_ids": "900011"},
    ],
)
def test_a_start_with_a_bad_input_is_refused_and_says_no_secret(site, monkeypatch, capfd, over):
    site.write("a1")
    assert _main(site, monkeypatch, "--once", **over) == 2
    err = capfd.readouterr().err
    assert "stopped" in err and "xxxx" not in err and "short" not in err
    assert site.sent == []


def test_a_damaged_place_stops_the_start(site, monkeypatch):
    (site.state / "place.json").write_text("{")
    assert _main(site, monkeypatch, "--once") == 2
    assert (site.state / "place.json").read_text() == "{"


def _unit(name: str, **over) -> str:
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["bool"] = bool
    vals = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    vals |= yaml.safe_load((ROLE / "vars/main.yml").read_text()) | over
    return env.from_string((ROLE / "templates" / name).read_text()).render(**vals)


def test_the_unit_has_its_own_user_and_its_secret_only_as_a_credential():
    unit = _unit("hnx-wazuh-alert-sender.service.j2")
    lines = unit.splitlines()
    assert "User=hnx-alert-sender" in lines and "ProtectSystem=strict" in lines
    assert "LoadCredential=intake-auth:/etc/hnx-wazuh-alert-sender/intake-auth" in lines
    assert "Environment" not in unit and "alert-forwarder-auth" not in unit
    # the group number may be the journal's or the container engine's on the host: neither is reachable
    assert "InaccessiblePaths=-/var/log -/run/log" in lines
    assert "RestrictAddressFamilies=AF_INET AF_INET6" in lines


def test_the_liveness_timer_reads_the_senders_outbox_beside_the_webhooks():
    name = "hnx-wazuh-liveness.service.j2"
    off = "--outbox-dir /var/lib/hnx-modules/wazuh/manager/logs/hnx-alert-outbox\n"
    assert off in _unit(name)
    on = _unit(name, wazuh_alert_sender_enabled=True)
    assert off[:-1] + " --outbox-dir /var/lib/hnx-wazuh-alert-sender/outbox\n" in on
    unit = _unit("hnx-wazuh-alert-sender.service.j2")
    assert "StateDirectory=hnx-wazuh-alert-sender\n" in unit  # the directory the timer reads


def test_two_outboxes_are_one_state_and_an_unmeasured_one_is_not_hidden():
    together = _load(ROLE / "files/hnx_wazuh_liveness.py", "wazuh_liveness").together
    assert together([(2, 50.0, 9.0), (1, 700.0, None)]) == (3, 700.0, 9.0)
    assert together([(0, 0, None), (0, 0, None)]) == (0, 0, None)
    assert together([(0, 0, 5.0), None]) is None and together([]) is None


def test_the_sender_is_off_by_default_and_removed_when_off():
    assert (
        yaml.safe_load((ROLE / "defaults/main.yml").read_text())["wazuh_alert_sender_enabled"]
        is False
    )
    install, remove = yaml.safe_load((ROLE / "tasks/alert_sender.yml").read_text())
    assert install["when"] == "wazuh_alert_sender_enabled | bool"
    assert remove["when"] == "not (wazuh_alert_sender_enabled | bool)"
    refuse = next(t for t in remove["block"] if "ansible.builtin.assert" in t)
    stop = next(t for t in remove["block"] if "Stop and disable" in t["name"])
    assert remove["block"].index(refuse) < remove["block"].index(stop)  # held alerts: not off
    # a sender that never came up: the monitoring rules read this as stopped, not as nothing to watch
    seed = next(t for t in install["block"] if t["name"].startswith("Make the metrics file"))
    assert "checked_timestamp_seconds 0\n" in seed["ansible.builtin.copy"]["content"]
    assert seed["ansible.builtin.copy"]["force"] is False
    gone = remove["block"][-1]["loop"]
    for what in (
        "hnx-wazuh-alert-sender.service",
        "wazuh_alert_sender_dir",
        "siem_alert_sender.prom",
    ):
        assert what in gone
    secret = next(t for t in install["block"] if "hnx_secret" in str(t))
    assert secret["no_log"] is True and secret["ansible.builtin.copy"]["mode"] == "0600"
    assert os.path.basename(BUILDER) in str(install["block"])  # one builder, not a second copy
