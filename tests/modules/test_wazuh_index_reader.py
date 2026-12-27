# SPDX-License-Identifier: Apache-2.0
"""The wazuh role's index reader: what writes alerts.json and archives.json again for a manager that writes neither,
and the helper that makes its indexer account.

A stub indexer keeps the three properties the reader leans on: a write number per shard, a checkpoint that waits for the
disk, and documents a search shows only after a refresh. `TestRows` takes the lines on through the log pipeline's own
sidecar and the lake writer's row check.
"""

from __future__ import annotations

import contextlib
import errno
import http.client
import importlib.machinery
import importlib.util
import io
import json
import os
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "modules/vector/roles/vector/files"))

from hnx_modules.vector import become_env, sidecar

from homelabnext.lake import rows as lake_rows
from homelabnext.lake import tables, validate

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules/wazuh/roles/wazuh"


def load(name, file):
    loader = importlib.machinery.SourceFileLoader(name, str(file))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


feed = load("wazuh_index_reader", ROLE / "files/hnx_wazuh_index_reader.py")
account = load("wazuh_index_reader_account", ROLE / "files/hnx_wazuh_index_reader_account.py")
#: the documentation ranges (RFC 5737), joined at run time: no test writes an address literal
DOC1, DOC2 = "192.0.2", "198.51.100"
LOOPBACK = socket.gethostbyname("localhost")
EV, FI = (
    ".ds-wazuh-events-v5-system-activity-000001",
    ".ds-wazuh-findings-v5-system-activity-000001",
)
SECRET = "Planted-Example-9931"  # invented; no row may hold it


def event(
    n,
    line="Dec 23 12:00:00 web1 inventedapp[7]: hello",
    ts="2026-12-23T12:00:00.123456789Z",
    decoder="syslog",
    **more,
):
    doc = {
        "@timestamp": ts,
        "event": {"original": line, "kind": "event"},
        "wazuh": {
            "event": {"id": f"ev-{n}"},
            "protocol": {"location": "/var/log/app.log"},
            "cluster": {"node": "manager"},
            "agent": {"id": "001", "name": "alpha", "version": "v5.0.0"},
            "integration": {
                "category": "system-activity",
                "decoders": ["decoder/core-wazuh-message/0", f"decoder/{decoder}/0"],
            },
        },
    }
    for key, value in more.items():
        doc[key] = {**doc.get(key, {}), **value} if isinstance(value, dict) else value
    return doc


def finding(n, **more):
    doc = event(
        n,
        ("Dec 23 12:00:00 web1 sshd[7]: Failed password for root from " + DOC2 + ".7 port 5 ssh2"),
        decoder="system-auth",
        **more,
    )
    doc["event"].update(doc_id=f"doc-{n}", index=EV)
    doc["wazuh"]["rule"] = {
        "id": f"made-anew-{n}",
        "sigma_id": "0d1f8e7a-1111-4222-8333-444455556666",
        "level": "high",
        "title": "Failed password",
        "tags": ["attack.t1110", "authentication"],
        "mitre": {"technique": {"id": ["T1110"]}, "subtechnique": {"id": ["T1110.001"]}},
    }
    return doc


def monitor(n, name="900101 many failed logins", at=1_800_000_000_123, **more):
    return {
        "id": f"al-{n}",
        "monitor_name": name,
        "state": "ACTIVE",
        "severity": "1",
        "start_time": at,
        "finding_ids": [],
        "agg_alert_content": {
            "bucket": {
                "key": {
                    "wazuh_agent_name": "alpha",
                    "source_ip": (DOC2 + ".7"),
                    "service_name": "app",
                }
            }
        },
        **more,
    }


class StubIndexer:
    def __init__(self):
        self.shard, self.fail, self.after_shards, self.monitors, self.asked = (
            {},
            set(),
            lambda: None,
            [],
            [],
        )

    def alerts(self, after):
        if "alerts" in self.fail:
            raise feed.Unavailable("HTTP 403")
        self.asked.append(after)
        return sorted(
            (a for a in self.monitors if a["start_time"] >= after or a["state"] == "ACTIVE"),
            key=lambda a: -a["start_time"],
        )

    def add(self, index, *docs, uuid="u1"):
        s = self.shard.setdefault(
            index, {"uuid": uuid, "kept": [], "visible": 0, "next": 0, "unsynced": 0}
        )
        for d in docs:
            s["kept"].append(
                {
                    "_index": index,
                    "_id": f"{index[-6:]}-{s['next']}",
                    "_seq_no": s["next"],
                    "_source": d,
                }
            )
            s["next"] += 1

    def lose(self, index, last):
        s = self.shard[index]
        s["kept"], s["next"] = s["kept"][:-last], s["next"] - last

    def addresses(self):
        return {"001": (DOC1 + ".10")}

    def shards(self):
        if "shards" in self.fail:
            raise feed.Unavailable("down")
        got = [
            {"index": i, "shard": "0", "uuid": s["uuid"], "upto": s["next"] - 1 - s["unsynced"]}
            for i, s in sorted(self.shard.items())
        ]
        self.after_shards()
        return got

    def refresh(self, index):
        if index not in self.shard:
            raise feed.Unavailable("HTTP 404")
        self.shard[index]["visible"] = self.shard[index]["next"]

    def exists(self, index):
        if f"exists {index}" in self.fail:
            raise feed.Unavailable("down")
        return index in self.shard

    def page(self, index, shard, after, upto, size):
        if index in self.fail:
            raise feed.Unavailable("a partial answer")
        s = self.shard[index]
        return [
            d for d in s["kept"] if after < d["_seq_no"] <= upto and d["_seq_no"] < s["visible"]
        ][:size]


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.ix = Path(tmp.name), StubIndexer()

    def reader(self, **kw):
        return feed.Feed(self.ix, self.dir / "out", self.dir / "position.json", **kw)

    def ids(self, name="archives"):
        path = self.dir / f"out/{name}/{name}.json"
        return (
            [json.loads(line).get("id") for line in path.read_bytes().splitlines()]
            if path.exists()
            else []
        )


class TestPosition(Case):
    def test_events_of_one_instant_across_a_page_border_all_arrive(self):
        self.ix.add(EV, *(event(n) for n in range(7)))  # one timestamp for all
        assert self.reader(page=3).poll() == 7
        assert self.ids() == [f"ev-{n}" for n in range(7)]

    def test_an_event_stored_late_with_an_older_time_arrives(self):
        self.ix.add(EV, event(0, ts="2026-12-23T12:00:05.0Z"))
        r = self.reader()
        r.poll()
        self.ix.add(EV, event(1, ts="2026-12-23T11:00:00.0Z"))
        r.poll()
        assert self.ids() == ["ev-0", "ev-1"]

    def test_a_restart_goes_on_where_the_last_one_stopped(self):
        self.ix.add(EV, *(event(n) for n in range(4)))
        self.reader().poll()
        self.ix.add(EV, *(event(n) for n in range(4, 9)))
        assert self.reader().poll() == 5
        assert self.ids() == [f"ev-{n}" for n in range(9)]
        assert self.reader().poll() == 0

    def test_killed_between_the_lines_and_the_position_repeats_and_drops_nothing(self):
        self.ix.add(EV, *(event(n) for n in range(6)))
        r = self.reader(page=2)
        saved, n = r._save, 0

        def dies():
            nonlocal n
            n += 1
            if n == 3:  # the first save is the look before reading
                raise KeyboardInterrupt
            saved()

        r._save = dies
        with pytest.raises(KeyboardInterrupt):
            r.poll()
        with (self.dir / "out/archives/archives.json").open("ab") as f:
            f.write(b'{"id":"ev-4","full_l')  # and the third page was cut inside a line
        self.reader(page=2).poll()
        lines = (self.dir / "out/archives/archives.json").read_bytes().splitlines()
        got = []
        for line in lines:
            try:
                got.append(json.loads(line)["id"])
            except ValueError:
                assert line == b'{"id":"ev-4","full_l'
        assert sorted(set(got)) == [f"ev-{n}" for n in range(6)]
        assert got == ["ev-0", "ev-1", "ev-2", "ev-3", "ev-2", "ev-3", "ev-4", "ev-5"]

    def test_a_checkpoint_below_the_position_reads_the_index_again(self):
        self.ix.add(EV, *(event(n) for n in range(5)))
        r = self.reader()
        r.poll()
        self.ix.lose(EV, 3)
        self.ix.add(EV, event("new0"))  # number 2 again, another event
        r.poll()
        assert self.ids()[5:] == ["ev-0", "ev-1", "ev-new0"]
        assert r.counts["read_again"] == 1

    def test_what_is_not_on_the_indexers_disk_yet_waits(self):
        self.ix.add(EV, event(0), event(1))
        self.ix.shard[EV]["unsynced"] = 1
        r = self.reader()
        assert r.poll() == 1
        self.ix.shard[EV]["unsynced"] = 0
        assert r.poll() == 1
        assert self.ids() == ["ev-0", "ev-1"]

    def test_a_partial_answer_moves_nothing_and_holds_up_no_other_shard(self):
        self.ix.add(EV, event(0))
        self.ix.add(FI, finding(1))
        self.ix.fail = {EV}
        r = self.reader()
        r.poll()
        assert (self.ids(), len(self.ids("alerts"))) == ([], 1)
        self.ix.fail = set()
        r.poll()
        assert self.ids() == ["ev-0"]

    def test_an_event_written_while_a_pass_runs_waits_for_the_next(self):
        self.ix.add(EV, event(0))
        self.ix.after_shards = lambda: (
            self.ix.add(EV, event("later")) if self.ix.shard[EV]["next"] == 1 else None
        )
        r = self.reader()
        assert (r.poll(), r.poll(), r.poll()) == (1, 1, 0)
        assert self.ids() == ["ev-0", "ev-later"]

    def test_an_index_deleted_before_its_turn_is_counted(self):
        self.ix.add(EV, event(0), event(1))
        self.ix.add(FI, finding(1))
        self.ix.after_shards = lambda: self.ix.shard.pop(EV, None)
        r = self.reader()
        r.poll()
        r.poll()
        assert (r.counts["lost"], r.counts["lost_unknown"]) == (2, 0)

    def test_a_reader_that_was_away_too_long_says_it_does_not_know(self):
        self.ix.add(EV, event(0))
        r = self.reader()
        r.poll()
        r.position[f"{EV}/0"]["looked"] -= feed.RETENTION + 1
        r._save()
        del self.ix.shard[EV]
        self.ix.add(FI, finding(1))
        r = self.reader()
        r.poll()
        assert (r.counts["lost"], r.counts["lost_unknown"]) == (0, 1)

    def test_an_index_deleted_with_unread_events_is_counted_and_said(self):
        self.ix.add(EV, *(event(n) for n in range(3)))
        r = self.reader()
        r.poll()
        self.ix.add(EV, event(3), event(4))
        self.ix.fail = {EV}
        r.poll()  # saw checkpoint 4, read nothing
        del self.ix.shard[EV]
        self.ix.add(FI, finding(1))
        self.ix.fail = {f"exists {EV}"}
        r.poll()  # not known whether it is gone: nothing is written off
        assert (r.counts["lost"], r.counts["unavailable"]) == (0, 2)
        assert f"{EV}/0" in r.position
        self.ix.fail = set()
        r.poll()
        assert r.counts["lost"] == 2
        assert f"{EV}/0" not in r.position

    def test_unread_events_are_counted_after_a_restart_too(self):
        def killed(*_):
            raise KeyboardInterrupt

        for how in ("the page failed", "killed in the first page"):
            with self.subTest(how):
                self.setUp()
                self.ix.add(EV, *(event(n) for n in range(3)))
                r = self.reader()
                r.poll()
                self.ix.add(EV, event(3), event(4))
                if how == "the page failed":
                    self.ix.fail = {EV}
                    r.poll()
                else:
                    self.ix.page = killed
                    with pytest.raises(KeyboardInterrupt):
                        r.poll()
                del self.ix.shard[EV]
                r = self.reader()
                r.poll()
                assert (r.counts["lost"], r.counts["lost_unknown"]) == (2, 0)

    def test_a_reader_with_nothing_to_do_seldom_writes_but_keeps_its_last_look_fresh(self):
        self.ix.add(EV, event(0))
        with (
            mock.patch.object(feed.time, "time") as clock,
            mock.patch.object(feed, "save", wraps=feed.save) as saves,
        ):
            clock.return_value = 1e9
            r = self.reader()
            r.poll()
            before = saves.call_count
            for _ in range(3600):  # two hours of passes
                clock.return_value += 2
                r.poll()
            assert saves.call_count - before == 7200 // feed.LOOK_AGE
            del self.ix.shard[EV]
            r = self.reader()
            r.poll()
        assert (r.counts["lost"], r.counts["lost_unknown"]) == (0, 0)

    def test_one_index_that_does_not_answer_holds_up_no_other(self):
        other = EV.replace("000001", "000002")
        self.ix.add(EV, event(0))
        self.ix.add(other, event(1))
        r = self.reader()
        r.poll()
        self.ix.shard.clear()
        self.ix.fail = {f"exists {EV}"}
        r.poll()
        assert (list(r.position), r.counts["unavailable"]) == ([f"{EV}/0"], 1)

    def test_an_index_made_again_under_its_old_name_is_read_from_the_start(self):
        self.ix.add(EV, event(0), event(1))
        r = self.reader()
        r.poll()
        del self.ix.shard[EV]
        self.ix.add(EV, event(2), event(3), uuid="u2")
        self.ix.fail = {EV}
        r.poll()  # saw two, read none
        del self.ix.shard[EV]
        self.ix.fail = set()
        self.ix.add(EV, event(4), event(5), event(6), uuid="u3")
        assert r.poll() == 3
        assert r.counts["lost"] == 2

    def test_a_broken_position_file_stops_the_start(self):
        (self.dir / "position.json").write_text('{"schema": "other"}')
        with pytest.raises(SystemExit):
            self.reader()

    def test_rotation_keeps_every_line(self):
        r = self.reader(page=2, limit=600)
        for n in range(6):
            self.ix.add(EV, event(n))
            r.poll()
        files = sorted((self.dir / "out/archives").glob("archives-*.json"))
        assert len(files) > 1
        got = [
            json.loads(x)["id"]
            for f in [*files, self.dir / "out/archives/archives.json"]
            for x in f.read_bytes().splitlines()
        ]
        assert got == [f"ev-{n}" for n in range(6)]

    def test_a_name_comes_from_one_reading_of_the_clock(self):
        """Second and fraction read apart: ...07 with a fraction of ...08 sorts before the file of a moment earlier."""
        r = self.reader(page=2, limit=1)
        ticks = iter([7 * 10**9 + 999_999_990, 8 * 10**9 + 5])
        with mock.patch.object(time, "time_ns", side_effect=lambda: next(ticks)):
            for n in range(2):
                self.ix.add(EV, event(n))
                r.poll()
        files = sorted((self.dir / "out/archives").glob("archives-*.json"))
        assert [f.name for f in files] == [
            "archives-19700101T000007-999999990.json",
            "archives-19700101T000008-000000005.json",
        ]


class TestMonitors(Case):
    """A 4.x rule that counts is a monitor in 5.0. Its alerts are no findings: without this they would reach neither the intake nor the lake."""

    def setUp(self):
        super().setUp()
        self.ix.add(EV)

    def poll(self, reader):
        reader._alerts_at = -feed.ALERT_AGE  # as if the pause between two looks were over
        with contextlib.redirect_stderr(io.StringIO()) as said:
            reader.poll()
        return said.getvalue()

    def test_each_alert_is_written_once_also_after_a_restart_and_when_it_is_read_late(self):
        self.ix.monitors = [monitor(1), monitor(2, at=1_800_000_060_000)]
        self.poll(self.reader())
        self.ix.monitors.append(
            monitor(3, at=1_800_000_000_500)
        )  # begun before the newest one, readable after it
        self.ix.monitors[0]["state"] = "COMPLETED"
        reader = self.reader()
        self.poll(reader)
        self.poll(reader)
        assert self.ids("alerts") == ["al-1", "al-2", "al-3"]
        assert reader.counts["monitor_alerts"] == 3
        self.poll(reader)
        assert (
            self.ix.asked[-1] == 1800000060000 - feed.ALERT_LATE
        )  # not everything again each time

    def test_what_was_seen_is_forgotten_after_the_window_unless_it_is_still_active(self):
        reader = self.reader()
        for n in range(4):
            self.ix.monitors.append(monitor(n, at=1_800_000_000_000 + n * 2 * feed.ALERT_LATE))
            self.poll(reader)
            if n:
                self.ix.monitors[n]["state"] = "COMPLETED"
        self.poll(reader)
        assert (list(reader.alerts["seen"]), self.ids("alerts")) == (
            ["al-0", "al-3"],
            ["al-0", "al-1", "al-2", "al-3"],
        )

    def test_an_alert_that_becomes_active_long_after_its_start_is_written(self):
        late = monitor(1, state="ERROR")
        self.ix.monitors = [late, monitor(2, at=late["start_time"] + 3 * feed.ALERT_LATE)]
        reader = self.reader()
        self.poll(reader)
        late["state"] = "ACTIVE"
        self.poll(reader)
        self.poll(reader)
        assert self.ids("alerts") == ["al-2", "al-1"]

    def test_a_monitor_on_single_findings_is_left_out_and_one_in_error_is_said(self):
        failing = monitor(2, state="ERROR")
        self.ix.monitors = [monitor(1, finding_ids=["f"]), failing]
        reader = self.reader()
        said = self.poll(reader) + self.poll(reader)
        assert (self.ids("alerts"), reader.counts["monitor_errors"], said.count("in error")) == (
            [],
            1,
            1,
        )
        failing["state"] = (
            "ACTIVE"  # it works again and what it counts is there: the plugin goes on under the same id
        )
        self.poll(reader)
        assert self.ids("alerts") == ["al-2"]

    def test_alerts_that_cannot_be_read_hold_up_nothing_and_are_counted(self):
        self.ix.fail.add("alerts")
        self.ix.add(EV, event(1))
        reader = self.reader()
        said = self.poll(reader) + self.poll(reader)
        assert (self.ids(), reader.counts["alerts_unavailable"], said.count("HTTP 403")) == (
            ["ev-1"],
            2,
            1,
        )


class TestHttp(unittest.TestCase):
    """`Indexer.call`: what does not count as an answer."""

    def setUp(self):
        case = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                case.asked.append(
                    (self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                )
                status, body = case.answer
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST

            def log_message(self, *a):
                pass

        self.asked, self.server = [], HTTPServer((LOOPBACK, 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.ix = feed.Indexer.__new__(feed.Indexer)
        self.ix._headers, self.ix._conn = {"Authorization": "Basic eA=="}, None
        self.ix._make = lambda: http.client.HTTPConnection(
            LOOPBACK, self.server.server_port, timeout=5
        )

    def test_partial_and_failed_answers_raise(self):
        for answer in (
            (200, b'{"timed_out":true,"hits":{"hits":[]}}'),
            (200, b'{"_shards":{"failed":1},"hits":{"hits":[]}}'),
            (503, b"{}"),
            (200, b"oops"),
        ):
            self.answer = answer
            with pytest.raises(feed.Unavailable):
                self.ix.page("i", "0", -1, 5, 10)
        self.answer = (200, b"{}")
        with pytest.raises(feed.Unavailable):  # no index at all in the answer is no answer
            self.ix.shards()

    def test_a_page_asks_for_one_shard_in_the_order_of_the_numbers(self):
        self.answer = (200, b'{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}')
        self.ix.page("i", "0", 4, 9, 10)
        path, body = self.asked[0]
        body = json.loads(body)
        assert path == "/i/_search?preference=_shards:0"
        assert (body["size"], body["sort"], body["query"]) == (
            10,
            [{"_seq_no": "asc"}],
            {"range": {"_seq_no": {"gt": 4, "lte": 9}}},
        )
        assert body["seq_no_primary_term"]  # without it a hit has no number

    def test_the_monitors_alerts_are_asked_for_newest_first_and_page_by_page(self):
        with mock.patch.object(feed, "ALERT_PAGE", 2):
            self.answer = (200, json.dumps({"alerts": [monitor(1), monitor(2, at=5)]}).encode())
            assert [a["id"] for a in self.ix._alerts(10)] == [
                "al-1",
                "al-2",
            ]  # the page went past `after`: no second one
            assert [p.split("?")[1] for p, _ in self.asked] == [
                "size=2&startIndex=0&sortString=start_time&sortOrder=desc"
            ]
        assert [a["id"] for a in self.ix.alerts(10)] == [
            "al-1",
            "al-2",
        ]  # the second one began before, but it is active
        assert "alertState=ACTIVE" in self.asked[-1][0]
        for odd in (b'{"error":"x"}', b'{"alerts":[{"id":"a"}]}', b'{"alerts":[5]}'):
            self.answer = (200, odd)
            with pytest.raises(feed.Unavailable):  # counted and said, and the reader goes on
                self.ix.alerts(0)

    def test_an_answer_past_the_page_limit_is_not_taken(self):
        self.answer = (200, b'{"hits":{"hits":[]}}' + b" " * 100)
        with mock.patch.object(feed, "PAGE_BYTES", 50):
            with pytest.raises(feed.TooLarge):
                self.ix.page("i", "0", -1, 5, 10)
            assert self.ix.page("i", "0", -1, 5, 1) == []  # one event is read whatever its size

    def test_deleted_is_404_only(self):
        self.answer = (404, b"{}")
        assert not self.ix.exists("i")
        self.answer = (503, b"{}")
        with pytest.raises(feed.Unavailable):
            self.ix.exists("i")

    def test_the_primarys_checkpoint_is_the_limit(self):
        primary = {
            "routing": {"primary": True},
            "seq_no": {"local_checkpoint": 8, "global_checkpoint": 7},
            "commit": {"user_data": {"history_uuid": "h"}},
        }
        replica = {
            "routing": {"primary": False},
            "seq_no": {"local_checkpoint": 7, "global_checkpoint": 6},
        }
        for copies, upto in (
            ([replica, primary], 7),
            ([primary], 8),
        ):  # with a replica, only what every copy has outlives the primary
            self.answer = (
                200,
                json.dumps({"indices": {EV: {"uuid": "u", "shards": {"0": copies}}}}).encode(),
            )
            assert self.ix.shards() == [{"index": EV, "shard": "0", "uuid": "u/h", "upto": upto}]

    def test_a_password_file_others_can_read_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "auth"
            p.write_text("u:p")
            p.chmod(0o644)
            with pytest.raises(SystemExit):
                feed.Indexer(("https://indexer.example.test" + ":9200"), p, p)


AUDIT = (
    "type=SYSCALL msg=audit(1800000000.123:77): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 ppid=10 pid=11 auid=1000 uid=0 tty=pts0 ses=3 "
    'comm="mysql" exe="/usr/bin/mysql" key="exec" type=EXECVE msg=audit(1800000000.123:77): argc=3 a0="mysql" a1="-u" a2="-p'
    + SECRET
    + '" '
    'type=CWD msg=audit(1800000000.123:77): cwd="/root" type=PATH msg=audit(1800000000.123:77): item=0 name="/usr/bin/mysql" inode=5 mode=0100755 nametype=NORMAL'
)
WINDOWS = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{1}"/>'
    '<EventID>1</EventID><TimeCreated SystemTime="2026-12-23T12:00:00.1Z"/><Execution ProcessID="4" ThreadID="8"/><Channel>Microsoft-Windows-Sysmon/Operational'
    '</Channel><Computer>win.example.test</Computer></System><EventData><Data Name="Image">C:\\Windows\\net.exe</Data>'
    '<Data Name="CommandLine">tool.exe --password '
    + SECRET
    + '</Data><Data Name="ProcessId">99</Data><Data Name="User">EX\\bob</Data></EventData></Event>'
)


def fim(diff=f"password={SECRET}"):
    """A 5.0 agent's own message, in the fields the vendor's decoder wazuh-fim reads."""
    return event(
        1,
        json.dumps(
            {
                "collector": "file",
                "module": "fim",
                "data": {
                    "event": {"type": "modified", "changed_fields": ["file.size"]},
                    "file": {
                        "path": "/etc/app.conf",
                        "size": 5,
                        "owner": "root",
                        "hash": {"sha256": "ab" * 32},
                        "content_changes": diff,
                    },
                },
            }
        ),
        decoder="wazuh-fim",
    )


def registry(diff):
    return event(
        1,
        json.dumps(
            {
                "collector": "registry_value",
                "module": "fim",
                "data": {
                    "event": {"type": "modified"},
                    "registry": {
                        "path": "HKEY_LOCAL_MACHINE\\\\Software\\\\App",
                        "value": "Login",
                        "data": {"type": "REG_SZ", "hash": {"sha256": "cd" * 32}},
                        "content_changes": diff,
                    },
                },
            }
        ),
        decoder="wazuh-fim",
    )


def fim4(diff):
    """A 4.x agent's message, in the fields of wazuh-fim-legacy."""
    return event(
        1,
        json.dumps(
            {
                "type": "event",
                "data": {
                    "path": "/etc/app.conf",
                    "version": "3.0",
                    "type": "modified",
                    "timestamp": 1800000000,
                    "attributes": {"size": 5, "user_name": "root", "hash_sha256": "ab" * 32},
                    "content_changes": diff,
                },
            }
        ),
        decoder="wazuh-fim-legacy",
    )


class TestConvert(unittest.TestCase):
    def test_the_fields_every_row_needs(self):
        r = feed.convert(event(1), {"001": (DOC1 + ".10")})
        assert {
            k: r[k] for k in ("timestamp", "id", "location", "full_log", "agent", "manager")
        } == {
            "timestamp": "2026-12-23T12:00:00.123456Z",
            "id": "ev-1",
            "location": "/var/log/app.log",
            "full_log": "Dec 23 12:00:00 web1 inventedapp[7]: hello",
            "agent": {"id": "001", "name": "alpha", "ip": (DOC1 + ".10"), "version": "v5.0.0"},
            "manager": {"name": "manager"},
        }
        assert (
            "decoder" not in r
        )  # nothing but the syslog header was understood: 4.x has no decoder either
        assert "rule" not in r

    def test_a_finding_carries_its_rule(self):
        r = feed.convert(finding(1))
        assert r["rule"] == {
            "id": "0d1f8e7a-1111-4222-8333-444455556666",
            "level": 12,
            "description": "Failed password",
            "groups": ["authentication"],
            "mitre": {"id": ["T1110", "T1110.001"]},
        }

    def test_our_own_rules_keep_their_4x_number_and_level(self):
        """5.0 says `high` for our level 10 too. Back as 12, a rule that is only recorded today would ring the phone."""
        rules = {"levels": {"900101": 10}, "numbers": {"a-sigma-rule": "900123"}}
        native, sigma, stock = finding(1), finding(2), finding(3)
        native["wazuh"]["rule"].update(tags=["wazuh4.rule.900101"])
        sigma["wazuh"]["rule"].update(sigma_id="a-sigma-rule", level="medium")
        got = [feed.convert(d, {}, "x", rules)["rule"] for d in (native, sigma, stock)]
        assert [(g["id"], g["level"]) for g in got] == [
            ("900101", 10),
            ("900123", 8),
            ("0d1f8e7a-1111-4222-8333-444455556666", 12),
        ]
        assert (
            feed._pointer({"_index": FI, "_id": "x", "_source": native}, True, rules)["rule"][
                "level"
            ]
            == 10
        )
        for odd in (
            "text",
            None,
            {"level": "weird"},
            {"tags": 5},
        ):  # nothing says how serious: no level, never the lowest
            assert (
                "level"
                not in feed._pointer(
                    {"_index": FI, "_id": "x", "_source": {"wazuh": {"rule": odd}}}, True, rules
                )["rule"]
            )

    def test_a_monitors_alert(self):
        rules = {"levels": {"900101": 10}, "numbers": {}}
        assert feed.monitor_line(monitor(1), rules) == {
            "timestamp": "2027-01-15T08:00:00.123000Z",
            "id": "al-1",
            "location": "wazuh-monitor",
            "agent": {"name": "alpha"},
            "decoder": {"name": "wazuh-monitor"},
            "full_log": ("900101 many failed logins: service_name=app, source_ip=" + DOC2 + ".7"),
            "data": {"srcip": (DOC2 + ".7"), "service_name": "app"},
            "rule": {
                "id": "900101",
                "level": 10,
                "description": "many failed logins",
                "groups": ["monitor"],
            },
        }
        other = feed.monitor_line(
            monitor(1, name="made by hand", severity="2", agg_alert_content=None), rules
        )["rule"]
        assert (other["id"], other["level"]) == ("made by hand", 12)

    def test_two_findings_of_one_event_have_their_own_ids(self):
        assert [feed.convert(finding(1), {}, d)["id"] for d in ("doc-a", "doc-b")] == [
            "doc-a",
            "doc-b",
        ]
        assert feed.convert(finding(1), {}, "doc-a")["finding_of"]["event_id"] == "ev-1"
        assert feed.convert(event(1), {}, "doc-a")["id"] == "ev-1"

    def test_a_case_edit_does_not_change_the_line(self):
        a, b = finding(1), finding(1)
        b["wazuh"]["case"] = {"status": "closed", "comment": "looked at"}
        assert feed.convert(a) == feed.convert(b)

    def test_sign_ins(self):
        def groups(**ev):
            return (
                feed.convert(event(1, decoder="system-auth", process={"name": "sshd"}, event=ev))
                .get("rule", {})
                .get("groups")
            )

        assert groups(category=["authentication"], outcome="success", action="logged-in") == [
            "authentication_success"
        ]
        assert groups(category=["authentication"], outcome="failure") == ["authentication_failed"]
        assert groups(category=["session"], outcome="success", type=["end"]) is None
        assert groups(category=["authentication"], outcome="success", action="sudo") is None

    def test_audit(self):
        r = feed.convert(event(1, AUDIT, decoder="auditd-syscall"))
        a = r["data"]["audit"]
        assert (
            r["decoder"]["name"],
            a["type"],
            a["id"],
            a["command"],
            a["exe"],
            a["session"],
            a["cwd"],
            a["file"]["name"],
        ) == ("auditd", "SYSCALL", "77", "mysql", "/usr/bin/mysql", "3", "/root", "/usr/bin/mysql")
        assert a["execve"] == {"a0": "mysql", "a1": "-u", "a2": "-p" + SECRET}
        two = AUDIT.replace(' a2="-p', ' type=EXECVE msg=audit(1800000000.123:77): a2="-p')
        assert feed.convert(event(1, two))["data"]["audit"]["execve"] == a["execve"]

    def test_a_login_name_that_looks_like_an_audit_record_is_none(self):
        line = (
            "Dec 23 12:00:00 web1 sshd[7]: Failed password for invalid user type=EXECVE msg=audit(1.1:1): a0=forged from "
            + DOC2
            + ".7 port 5 ssh2"
        )
        r = feed.convert(
            event(1, line, decoder="system-auth", process={"name": "sshd"}, user={"name": "x"})
        )
        assert (r["decoder"]["name"], "audit" in r["data"]) == ("sshd", False)
        assert "audit" in feed.convert(event(1, "node=web1 " + AUDIT))["data"]

    def test_windows(self):
        r = feed.convert(event(1, WINDOWS, decoder="windows-event"))
        assert r["decoder"]["name"] == "windows_eventchannel"
        assert r["data"]["win"]["system"]["eventID"] == "1"
        assert r["data"]["win"]["system"]["channel"] == "Microsoft-Windows-Sysmon/Operational"
        assert r["data"]["win"]["eventdata"]["image"] == "C:\\\\Windows\\\\net.exe"
        assert json.loads(r["full_log"]) == {"win": r["data"]["win"]}

    def test_windows_oddities(self):
        odd = WINDOWS.replace("tool.exe", "to\x1bol&#x1b;&#27;.exe").replace(
            "</EventData>", "<Data>one</Data><Data>two</Data></EventData>"
        )
        data = feed.convert(event(1, odd))["data"]["win"]["eventdata"]
        assert (data["commandLine"], data["data"]) == (f"tool.exe --password {SECRET}", "one, two")
        wrapped = json.dumps({"Message": "Process Create", "Event": WINDOWS})  # a 4.x agent's form
        assert feed.convert(event(1, wrapped))["data"] == feed.convert(event(1, WINDOWS))["data"]

    def test_windows_xml_with_a_document_type_is_not_parsed(self):
        bomb = '<Event><!DOCTYPE x [<!ENTITY a "b">]><System/></Event>'
        with pytest.raises(ValueError):
            feed.convert(event(1, bomb))

    def test_a_json_line_keeps_the_4x_form(self):
        r = feed.convert(
            event(
                1,
                ('{"id.orig_h":"' + DOC1 + '.1","duration":0.5,"local_orig":true,"n":3}'),
                decoder="zeek-conn",
                source={"ip": (DOC1 + ".1")},
            )
        )
        assert (r["decoder"]["name"], r["data"]) == (
            "zeek-conn",
            {"id": {"orig_h": (DOC1 + ".1")}, "duration": "0.5", "local_orig": "true", "n": "3"},
        )

    def test_a_file_change_keeps_the_changed_lines_in_the_diff_only(self):
        for doc in (fim("+ the changed line"), fim4("+ the changed line")):
            r = feed.convert(doc)
            assert (r["full_log"], r["decoder"]["name"]) == (
                "File '/etc/app.conf' modified",
                "syscheck_integrity_changed",
            )
            assert {
                k: r["syscheck"][k] for k in ("diff", "sha256_after", "size_after", "uname_after")
            } == {
                "diff": "+ the changed line",
                "sha256_after": "ab" * 32,
                "size_after": 5,
                "uname_after": "root",
            }
            assert json.dumps(r).count("the changed line") == 1
        r = feed.convert(registry("+ the changed line"))
        assert (
            r["decoder"]["name"],
            r["syscheck"]["value_name"],
            r["syscheck"]["sha256_after"],
        ) == ("syscheck_registry_value_modified", "Login", "cd" * 32)
        assert json.dumps(r).count("the changed line") == 1

        unnamed = registry("+")  # the key's default value has an empty name
        unnamed["event"]["original"] = unnamed["event"]["original"].replace('"Login"', '""')
        assert feed.convert(unnamed)["decoder"]["name"] == "syscheck_registry_value_modified"

    def test_a_title_carries_no_command(self):
        def title(text, **process):
            doc = finding(1, process=process)
            doc["wazuh"]["rule"]["title"] = text
            return feed.convert(doc)["rule"]["description"]

        assert (
            title(
                "Reg used - reg add x /d y",
                command_line="reg add x /d y",
                args=["add", "x", "/d", "y"],
            )
            == "Reg used - [command]"
        )
        assert (
            title("Run: -u root -pX", name="mysql", args=["-u", "root", "-pX"]) == "Run: [command]"
        )
        assert title("Tools listed - ls", command_line="ls") == "Tools listed - [command]"
        assert (
            title("Child of sh -c 'x y'", parent={"command_line": "sh -c 'x y'"})
            == "Child of [command]"
        )

    def test_a_document_that_does_not_convert_still_makes_a_row(self):
        with tempfile.TemporaryDirectory() as d:
            ix = StubIndexer()
            ix.add(EV, event(1, "<Event><broken" + SECRET), event(2))
            r = feed.Feed(ix, Path(d) / "out", Path(d) / "p.json")
            assert r.poll() == 2
            first = json.loads(
                (Path(d) / "out/archives/archives.json").read_bytes().splitlines()[0]
            )
            assert (first["id"], first["full_log"], r.counts["not_converted"]) == (
                "ev-1",
                f"[not converted: {EV}/000001-0]",
                1,
            )


#: the SIEM routes of modules/vector's enrich.json.j2 with the role's default names
ROUTES = {
    "vector/siem-alerts": {"kind": "siem", "observe": "agent", "only": ["detection_finding"]},
    "vector/siem-archives": {"kind": "siem", "observe": "agent", "except": ["detection_finding"]},
}


NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


class Pipeline:
    """The sidecar's `process_envelope`, then the lake writer's row check: up to the insert."""

    def __init__(self):
        self.cfg = sidecar.load_config({"schema": sidecar.CONFIG_SCHEMA, "routes": ROUTES})
        self.schemas = {
            **tables.load_schemas(),
            **tables.load_schemas(ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"),
        }
        self.marked, self.counters, self.refused = (
            become_env.Marked(),
            sidecar.Counters(),
            Counter(),
        )

    def line(self, route, line):
        out = []
        for table, row in sidecar.process_envelope(
            {"route": route, "line": line},
            self.cfg,
            sidecar.RuntimeTable(),
            sidecar.SourceTable(),
            NOW,
            self.counters,
            self.marked,
        ):
            try:
                schema = self.schemas[table]
                out.append(
                    (
                        table,
                        validate.normalize_rows(schema, [lake_rows.row_from_event(row, schema)])[0],
                    )
                )
            except Exception as exc:
                self.refused[f"{table}: {type(exc).__name__}: {str(exc)[:160]}"] += 1
        return out


class TestRows(unittest.TestCase):
    """The converted lines through the log pipeline's sidecar (labels, mask, OCSF remap) and the row check."""

    def setUp(self):
        self.stub = Pipeline()

    def rows(self, doc, route="vector/siem-archives"):
        self.stub.refused.clear()
        out = self.stub.line(route, json.dumps(feed.convert(doc, {"001": (DOC1 + ".10")})))
        assert self.stub.refused == {}
        return out

    def test_one_finding(self):
        rows = self.rows(finding(1), "vector/siem-alerts")
        assert [t for t, _ in rows] == ["detection_finding"]
        row = rows[0][1]
        assert (row["finding_title"], row["attack_techniques"], row["host_name"]) == (
            "Failed password",
            ["T1110", "T1110.001"],
            "alpha",
        )
        assert row["severity_id"] >= 4
        edited = finding(1)
        edited["wazuh"]["case"] = {"status": "closed"}
        assert self.rows(edited, "vector/siem-alerts")[0][1]["uid"] == row["uid"]

    def test_one_event(self):
        rows = self.rows(event(1))
        assert [t for t, _ in rows] == ["raw_archive"]
        assert (rows[0][1]["agent_ip"], rows[0][1]["rule_id"], rows[0][1]["decoder_name"]) == (
            (DOC1 + ".10"),
            None,
            None,
        )

    def test_a_sign_in_reaches_the_authentication_table(self):
        doc = event(
            1,
            (
                "Dec 23 12:00:00 web1 sshd[7]: Failed password for root from "
                + DOC2
                + ".7 port 5 ssh2"
            ),
            decoder="system-auth",
            process={"name": "sshd"},
            event={"category": ["authentication"], "outcome": "failure"},
            source={"ip": (DOC2 + ".7"), "port": 5},
            user={"name": "root"},
        )
        auth = dict(self.rows(doc))["authentication"]
        assert (auth["status_id"], auth["user_name"], auth["src_endpoint"]["ip"]) == (
            2,
            "root",
            (DOC2 + ".7"),
        )

    def test_each_kind_reaches_the_table_it_reaches_today(self):
        conn = {
            "ts": 1800000000.5,
            "uid": "Cabc",
            "id.orig_h": (DOC1 + ".1"),
            "id.orig_p": 4000,
            "id.resp_h": (DOC2 + ".2"),
            "id.resp_p": 443,
            "proto": "tcp",
            "conn_state": "SF",
        }
        dns = {
            **conn,
            "id.resp_p": 53,
            "proto": "udp",
            "query": "www.example.test",
            "qtype_name": "A",
        }
        web = DOC1 + '.7 - - [23/Dec/2026:12:00:00 +0000] "GET /a HTTP/1.1" 404 5 "-" "curl"'
        for table, doc in {
            "process_activity": event(1, AUDIT, decoder="auditd-syscall"),
            "file_activity": fim(),
            "compliance_finding": event(
                1,
                "{}",
                decoder="wazuh-sca",
                check={"id": "1", "name": "Ensure x", "result": "failed"},
                policy={"name": "CIS"},
            ),
            "vulnerability_finding": event(
                1,
                "{}",
                vulnerability={"id": "CVE-2099-0001", "severity": "High"},
                package={"name": "p", "version": "1"},
            ),
            "http_activity": event(
                1,
                web,
                decoder="apache-access",
                http={"request": {"method": "GET"}, "response": {"status_code": 404}},
                url={"original": "/a"},
                source={"ip": (DOC1 + ".7")},
            ),
            "network_activity": event(1, json.dumps(conn), decoder="zeek-conn"),
            "dns_activity": event(1, json.dumps(dns), decoder="zeek-dns"),
        }.items():
            with self.subTest(table):
                assert {t for t, _ in self.rows(doc)} == {"raw_archive", table}
        assert "file_activity" in dict(self.rows(registry("+x")))
        assert (
            dict(self.rows(event(1, WINDOWS)))["process_activity"]["process_path"]
            == "C:\\\\Windows\\\\net.exe"
        )  # doubled, as today

    def test_a_finding_makes_todays_alert(self):
        """The 4.x alert builder (modules/wazuh) reads the converted line, and alert intake's own check takes what it makes: no new input form."""
        hook = load(
            "custom_hnx_alert", ROOT / "modules/wazuh/roles/wazuh/files/custom-hnx-alert.py"
        )
        intake = load(
            "hnx_alert_intake",
            ROOT / "modules/alert-intake/roles/alert_intake/files/hnx_alert_intake.py",
        )
        doc = finding(1, source={"ip": (DOC2 + ".7")}, user={"name": "root"})
        made = [
            hook.build(
                feed.convert(doc, {"001": (DOC1 + ".10")}, d), {"source": "siem.example.test"}
            )
            for d in ("doc-a", "doc-b")
        ]
        for m in made:
            intake.validate(m, "siem.example.test")
        data = made[0]["data"]
        assert (data["alert_id"], data["title"], data["severity"], data["observed_at"]) == (
            "doc-a",
            "Failed password",
            "high",
            "2026-12-23T12:00:00.123456Z",
        )
        assert {"kind": "host", "value": "alpha"} in data["entities"]
        assert {"kind": "ip", "value": (DOC2 + ".7")} in data["entities"]
        assert made[0]["id"] != made[1]["id"]

    def test_a_monitors_alert_makes_a_row_and_an_alert(self):
        line = feed.monitor_line(monitor(1), {"levels": {"900101": 12}, "numbers": {}})
        rows = self.stub.line("vector/siem-alerts", json.dumps(line))
        assert [(t, r["finding_title"], r["host_name"], r["severity_id"]) for t, r in rows] == [
            ("detection_finding", "many failed logins", "alpha", 4)
        ]
        hook = load(
            "custom_hnx_alert", ROOT / "modules/wazuh/roles/wazuh/files/custom-hnx-alert.py"
        )
        intake = load(
            "hnx_alert_intake",
            ROOT / "modules/alert-intake/roles/alert_intake/files/hnx_alert_intake.py",
        )
        made = hook.build(
            line, {"source": "svc:siem", "detections": {"900101": "det:many-failed-logins"}}
        )
        intake.validate(made, "svc:siem")
        assert (made["data"]["detection"], made["data"]["severity"], made["data"]["origin"]) == (
            "det:many-failed-logins",
            "high",
            {"rule": "900101", "level": 12},
        )
        assert made["data"]["entities"] == [
            {"kind": "host", "value": "alpha"},
            {"kind": "ip", "value": (DOC2 + ".7")},
        ]

    def test_a_finding_that_does_not_convert_still_makes_a_row(self):
        broken, bare = finding(1), finding(2)
        broken["event"]["original"] = f"<Event><broken {SECRET}"
        broken["wazuh"]["rule"]["title"] = f"Started x {SECRET}"
        del bare["wazuh"]["rule"]
        with tempfile.TemporaryDirectory() as d:
            ix = StubIndexer()
            ix.add(FI, broken, bare)
            r = feed.Feed(ix, Path(d) / "out", Path(d) / "p.json")
            with contextlib.redirect_stderr(io.StringIO()) as said:
                r.poll()
            text = (Path(d) / "out/alerts/alerts.json").read_text()
        assert r.counts["not_converted"] == 2
        assert SECRET not in text + said.getvalue()
        rows = [
            row for line in text.splitlines() for row in self.stub.line("vector/siem-alerts", line)
        ]
        assert [(t, x["severity_id"]) for t, x in rows] == [
            ("detection_finding", 4),
            ("detection_finding", 0),
        ]  # 0: unknown, never the lowest

    def test_no_planted_password_reaches_a_row(self):
        """In forms the mask knows on the 4.x road too (`mysql -pVALUE`, `--password VALUE`, `password=VALUE`); a bare word it never knew."""
        inventory5 = json.dumps(
            {
                "collector": "dbsync_processes",
                "module": "inventory",
                "data": {
                    "process": {
                        "name": "mysql",
                        "args": ["-p" + SECRET],
                        "command_line": f"mysql -p{SECRET}",
                    }
                },
            }
        )
        inventory4 = json.dumps(
            {
                "type": "dbsync_processes",
                "data": {"name": "mysql", "cmd": "/usr/bin/mysql", "argvs": f"-p{SECRET}"},
            }
        )
        command = {
            "command_line": f"mysql -p{SECRET}",
            "args": ["mysql", f"-p{SECRET}"],
            "title": f"mysql -p{SECRET}",
        }
        docs = {
            "audit": event(1, AUDIT, decoder="auditd-syscall", process=command),
            "audit, undecoded": event(1, AUDIT),
            "windows": event(
                1,
                WINDOWS,
                decoder="windows-event",
                process=command,
                message=f"tool.exe --password {SECRET}",
            ),
            "windows, undecoded": event(1, WINDOWS),
            "file change": fim(),
            "registry change": registry(f"password={SECRET}"),
            "file change of a 4.x agent": fim4(f"password={SECRET}"),
            "file change, undecoded": {**fim(), "wazuh": event(1)["wazuh"]},
            "windows event of a 4.x agent, undecoded": event(
                1, json.dumps({"Message": f"tool.exe --password {SECRET}", "Event": WINDOWS})
            ),
            "process list, undecoded": event(1, inventory5),
            "sudo": event(
                1,
                f"Dec 23 12:00:00 web1 sudo[7]:     bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -p{SECRET}",
                decoder="system-auth",
                process={"name": "sudo", "command_line": f"/usr/bin/mysql -p{SECRET}"},
                user={"name": "bob", "effective": {"name": "root"}},
            ),
            "process list of a 5.0 agent": event(
                1, inventory5, decoder="wazuh-it-hygiene", process=command
            ),
            "process list of a 4.x agent": event(
                1, inventory4, decoder="wazuh-it-hygiene-legacy", process=command
            ),
        }
        for name, doc in docs.items():
            with self.subTest(name):
                rows = self.rows(doc)
                assert rows
                assert SECRET not in json.dumps(rows, default=str)
        hit = finding(1, process=command)
        hit["event"]["original"], hit["wazuh"]["rule"]["title"] = AUDIT, f"Started mysql -p{SECRET}"
        assert SECRET not in json.dumps(self.rows(hit, "vector/siem-alerts"), default=str)


class FullDisk:
    """An output file whose next write takes a part of the line and then fails, as a full disk does."""

    def __init__(self, real, after: int):
        self.real, self.after = real, after

    def write(self, data):
        if self.after:
            self.after -= 1
            return self.real.write(data)
        self.real.write(bytes(data[: len(data) // 2]))
        raise OSError(errno.ENOSPC, "No space left on device")

    def __getattr__(self, name):
        return getattr(self.real, name)


class TestDiskFull(Case):
    """Nothing is moved past, nothing stays half, nothing is there twice."""

    def lines(self, name="archives"):
        data = (self.dir / f"out/{name}/{name}.json").read_bytes()
        assert data.endswith(b"\n") or not data
        return [json.loads(x)["id"] for x in data.splitlines()]

    def test_a_write_that_fails_inside_a_page_leaves_no_half_line_and_no_repeat(self):
        self.ix.add(EV, *(event(n) for n in range(7)))
        r = self.reader(page=3)
        out = r.files["wazuh-events-v5-"]
        real = out.f
        out.f = FullDisk(real, after=4)  # the second line of the second page
        with pytest.raises(OSError, match="No space"):
            r.poll()
        assert self.lines() == ["ev-0", "ev-1", "ev-2"]
        assert (r.position[f"{EV}/0"]["seq"], r.counts["archives.json"]) == (2, 3)
        out.f = real
        r.poll()
        assert self.lines() == [f"ev-{n}" for n in range(7)]
        assert r.counts["archives.json"] == 7

    def test_a_position_that_cannot_be_saved_takes_the_page_back_also_over_a_restart(self):
        self.ix.add(EV, *(event(n) for n in range(5)))
        r = self.reader(page=2)
        real, calls = feed.save, []

        def full(path, doc):
            calls.append(1)
            if len(calls) == 3:  # the look, the first page, then this
                raise OSError(errno.ENOSPC, "No space left on device")
            real(path, doc)

        with mock.patch.object(feed, "save", full), pytest.raises(OSError, match="No space"):
            r.poll()
        assert self.lines() == ["ev-0", "ev-1"]
        self.reader(page=2).poll()
        assert self.lines() == [f"ev-{n}" for n in range(5)]

    def test_a_save_that_failed_after_the_file_was_replaced_keeps_its_lines(self):
        self.ix.add(EV, *(event(n) for n in range(4)))
        r = self.reader(page=2)
        real, calls = feed.save, []

        def late(path, doc):
            real(path, doc)
            calls.append(1)
            if len(calls) == 2:  # the first page's: on disk, then the directory's fsync fails
                raise OSError(errno.EIO, "I/O error")

        with mock.patch.object(feed, "save", late), pytest.raises(OSError, match="I/O"):
            r.poll()
        self.reader(page=2).poll()
        assert self.lines() == [f"ev-{n}" for n in range(4)]

    def test_a_monitors_alert_is_written_once_when_its_save_failed(self):
        self.ix.add(EV)
        self.ix.monitors = [monitor(1), monitor(2, state="ERROR")]
        r = self.reader()
        full = OSError(errno.ENOSPC, "No space left on device")
        real = feed.save
        with (
            mock.patch.object(
                feed,
                "save",
                lambda p, d: real(p, d) if not d["alerts"]["seen"] else (_ for _ in ()).throw(full),
            ),
            pytest.raises(OSError, match="No space"),
        ):
            r.poll()
        assert (self.lines("alerts"), r.counts["monitor_alerts"], r.counts["monitor_errors"]) == (
            [],
            0,
            0,
        )
        with redirect_stderr(io.StringIO()):
            r.poll()
        assert self.lines("alerts") == ["al-1"]
        assert r.counts["monitor_errors"] == 1

    def test_the_loop_waits_longer_each_time_counts_it_and_recovers(self):
        self.ix.add(EV, *(event(n) for n in range(4)))
        r = self.reader(page=2)
        out, metrics_file = r.files["wazuh-events-v5-"], self.dir / "r.prom"
        real = out.f
        out.f = FullDisk(real, after=0)
        waits, seen = [], []

        def wait(seconds):
            waits.append(seconds)
            seen.append(metrics(metrics_file))
            if len(waits) < 10:
                out.f = FullDisk(real, after=0)
            else:
                out.f = real
            if len(waits) == 11:
                r.stop.set()

        r.stop.wait = wait
        with redirect_stderr(io.StringIO()) as said:
            r.run(2.0, metrics_file)
        assert waits == [4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 2.0]
        assert seen[-1]["siem_index_reader_write_errors_total"] == 10
        assert seen[0]["siem_index_reader_checked_timestamp_seconds"] == 0
        assert "errno 28" in said.getvalue()
        assert self.lines() == [f"ev-{n}" for n in range(4)]


class TestLongPass(Case):
    def test_the_metrics_are_written_while_a_pass_runs(self):
        self.ix.add(EV, *(event(n) for n in range(6)))
        r = self.reader(page=2)
        r.metrics_path, seen = self.dir / "r.prom", []
        real = r.publish
        r.publish = lambda path: (real(path), seen.append(metrics(path)))
        with mock.patch.object(feed, "PUBLISH", 0):
            r.poll()
        assert len(seen) == 3
        assert seen[0]["siem_index_reader_checked_timestamp_seconds"] > 0
        assert seen[0]["siem_index_reader_complete_pass_timestamp_seconds"] == 0
        assert r.complete > 0

    def test_they_are_written_at_most_every_fifteen_seconds(self):
        self.ix.add(EV, *(event(n) for n in range(6)))
        r = self.reader(page=1)
        r.metrics_path, seen = self.dir / "r.prom", []
        r.publish = lambda path: (seen.append(1), setattr(r, "_published", time.monotonic()))
        r.poll()
        assert len(seen) == 1

    def test_a_page_too_large_to_hold_is_asked_for_smaller_and_nothing_is_skipped(self):
        self.ix.add(EV, *(event(n) for n in range(9)))
        real, asked = self.ix.page, []

        def page(index, shard, after, upto, size):
            asked.append(size)
            if size > 2:
                raise feed.TooLarge
            return real(index, shard, after, upto, size)

        self.ix.page = page
        r = self.reader(page=8)
        assert r.poll() == 9
        assert self.ids() == [f"ev-{n}" for n in range(9)]
        assert asked == [8, 4, 2, 2, 2, 2, 2]


def _openssl(folder: Path, *args: str) -> None:
    subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True)


@pytest.mark.requires_tool("openssl")
def test_the_certificates_the_role_makes_are_accepted_and_the_name_is_still_checked(tmp_path):
    """The role's own openssl calls (tasks/certs.yml, cert_one.yml): a CA with no key usage, which Python 3.13's
    strict default refuses."""
    _openssl(tmp_path, "genrsa", "-out", "ca.key", "2048")
    _openssl(
        tmp_path,
        "req",
        "-x509",
        "-new",
        "-nodes",
        "-key",
        "ca.key",
        "-sha256",
        "-days",
        "3650",
        "-subj",
        "/O=Example/CN=hnx-siem-ca",
        "-out",
        "ca.pem",
    )
    _openssl(
        tmp_path,
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        "k.pem",
    )
    (tmp_path / "e.ext").write_text(
        f"subjectAltName=IP:{LOOPBACK}\nextendedKeyUsage=serverAuth,clientAuth\n"
    )
    _openssl(
        tmp_path,
        "req",
        "-new",
        "-key",
        "k.pem",
        "-subj",
        "/O=Example/CN=wazuh.indexer",
        "-out",
        "r.csr",
    )
    _openssl(
        tmp_path,
        "x509",
        "-req",
        "-in",
        "r.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-sha256",
        "-days",
        "3650",
        "-extfile",
        "e.ext",
        "-out",
        "c.pem",
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    server = HTTPServer((LOOPBACK, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    auth = tmp_path / "auth"
    auth.write_text("u:p")
    auth.chmod(0o600)
    try:
        port = server.server_port
        ix = feed.Indexer(
            f"https://{LOOPBACK}:{port}", auth, tmp_path / "ca.pem", LOOPBACK, timeout=5
        )
        assert ix.call("GET", "/") == {}
        other = feed.Indexer(
            f"https://other.example.test:{port}", auth, tmp_path / "ca.pem", LOOPBACK, timeout=5
        )
        with pytest.raises(feed.Unavailable, match="SSLCertVerificationError"):
            other.call("GET", "/")
    finally:
        server.shutdown()
        server.server_close()


def metrics(path):
    out = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            key, value = line.rsplit(" ", 1)
            out[key] = float(value)
    return out


class TestFigures(Case):
    def test_the_file_says_what_was_read_and_what_was_lost(self):
        self.ix.add(EV, event(0), event(1))
        r = self.reader()
        r.poll()
        out = self.dir / "r.prom"
        r.publish(out)
        got = metrics(out)
        assert got["siem_index_reader_checked_timestamp_seconds"] > 0
        assert got["siem_index_reader_last_event_timestamp_seconds"] > 0
        assert got['siem_index_reader_lines_total{stream="archives"}'] == 2
        assert got['siem_index_reader_lines_total{stream="alerts"}'] == 0
        for name in (
            "lost",
            "lost_unknown",
            "alerts_unavailable",
            "not_converted",
            "read_again",
            "monitor_errors",
            "unavailable",
        ):
            assert got[f"siem_index_reader_{name}_total"] == 0, name
        assert stat.S_IMODE(out.stat().st_mode) == 420
        assert [p.name for p in self.dir.glob("*.tmp")] + [
            p.name for p in self.dir.glob(".r.prom*")
        ] == []

    def test_the_mode_does_not_follow_the_umask(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        r = self.reader()
        r.publish(self.dir / "r.prom")
        assert stat.S_IMODE((self.dir / "r.prom").stat().st_mode) == 420

    def test_the_time_of_the_last_new_event_survives_a_restart(self):
        self.ix.add(EV, event(0))
        first = self.reader()
        first.poll()
        again = self.reader()
        assert again.last_event == first.last_event
        again.poll()  # nothing new
        assert again.last_event == first.last_event

    def test_a_monitors_alert_is_a_new_event_too(self):
        self.ix.add(EV)
        self.ix.monitors = [monitor(1)]
        r = self.reader()
        r.poll()
        assert r.last_event > 0

    def test_an_indexer_that_is_away_is_counted_and_the_last_look_stays_old(self):
        self.ix.add(EV, event(0))
        r = self.reader()
        out = self.dir / "r.prom"
        self.ix.fail.add("shards")
        looks = []

        def wait(_):
            looks.append(metrics(out))
            r.stop.set()

        r.stop.wait = wait
        with redirect_stderr(io.StringIO()):
            r.run(0.0, out)
        assert looks[0]["siem_index_reader_unavailable_total"] == 1
        assert looks[0]["siem_index_reader_checked_timestamp_seconds"] == 0

    def test_a_metrics_file_that_cannot_be_written_ends_nothing(self):
        self.ix.add(EV, event(0))
        r = self.reader()
        r.stop.wait = lambda _: r.stop.set()
        said = io.StringIO()
        with redirect_stderr(said):
            r.run(0.0, self.dir / "no/such/r.prom")
        assert "metrics file not written" in said.getvalue()
        assert self.ids() == ["ev-0"]


class TestSize(Case):
    """Output files must not fill the disk; the alert sender follows a renamed file `alerts-<time>.json`, sorted by name."""

    def test_the_files_of_a_stream_stay_under_the_limit(self):
        limit, keep, page = 2000, 3, 2
        r = self.reader(page=page, limit=limit, keep=keep)
        line = 0
        for n in range(200):
            self.ix.add(EV, event(n))
            r.poll()
            path = self.dir / "out/archives"
            line = line or (path / "archives.json").stat().st_size
            files = list(path.iterdir())
            assert len(files) <= keep + 1
            assert sum(f.stat().st_size for f in files) <= (keep + 1) * (limit + page * 2 * line)
        names = sorted(f.name for f in path.glob("archives-*.json"))
        assert len(names) == keep
        got = [
            json.loads(x)["id"]
            for f in [*(path / n for n in names), path / "archives.json"]
            for x in f.read_bytes().splitlines()
        ]
        assert got == [
            f"ev-{n}" for n in range(200 - len(got), 200)
        ]  # the newest, in order, no hole

    def test_limit_and_keep_are_settings_of_the_program(self):
        seen = {}

        class Fake:
            def __init__(self, *a, **kw):
                seen.update(kw)
                self.stop = None

            def poll(self):
                raise feed.Unavailable("x")

            def publish(self, path):
                seen["metrics"] = path

        auth = self.dir / "auth"
        auth.write_text("u:p")
        auth.chmod(0o600)
        real, real_ix = feed.Feed, feed.Indexer
        feed.Feed, feed.Indexer = Fake, lambda *a, **k: None
        self.addCleanup(lambda: (setattr(feed, "Feed", real), setattr(feed, "Indexer", real_ix)))
        old = [signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)]
        self.addCleanup(
            lambda: [
                signal.signal(s, h)
                for s, h in zip((signal.SIGTERM, signal.SIGINT), old, strict=False)
            ]
        )
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            feed.Feed.stop = None
            Fake.stop = type("S", (), {"set": lambda self: None})()
            rc = feed.main(
                [
                    "--url",
                    ("https://indexer.example.test" + ":9200"),
                    "--auth-file",
                    str(auth),
                    "--ca-file",
                    str(auth),
                    "--out",
                    str(self.dir / "o"),
                    "--state",
                    str(self.dir / "s.json"),
                    "--limit-mb",
                    "3",
                    "--keep",
                    "2",
                    "--metrics-file",
                    str(self.dir / "m.prom"),
                    "--once",
                ]
            )
        assert rc == 1
        assert (seen["limit"], seen["keep"], seen["metrics"]) == (3 << 20, 2, self.dir / "m.prom")


class TestCredential(Case):
    """systemd hands a credential over as root:root 0440 with an ACL for the unit's user: the group bits are the ACL's mask."""

    def open_with(self, mode, gid):
        real = Path.stat

        def fake(path, *a, **kw):
            got = list(real(path, *a, **kw))
            if path.name == "auth":
                got[0], got[5] = stat.S_IFREG | mode, gid
            return os.stat_result(got)

        (self.dir / "auth").write_text("u:p")
        with mock.patch.object(Path, "stat", fake), mock.patch.object(feed, "tls"):
            feed.Indexer(
                ("https://indexer.example.test" + ":9200"), self.dir / "auth", self.dir / "auth"
            )

    def test_a_credential_of_systemd_is_taken(self):
        self.open_with(0o440, 0)

    def test_a_file_another_group_or_everybody_can_read_is_refused(self):
        for mode, gid in ((0o440, 1000), (0o444, 0), (0o640, 33), (0o404, 0), (0o460, 0)):
            with self.subTest(mode=oct(mode), gid=gid), pytest.raises(SystemExit):
                self.open_with(mode, gid)


class Security:
    """The security plugin's REST API, as far as the helper uses it."""

    def __init__(self):
        self.doc = {"roles": {}, "rolesmapping": {}, "internalusers": {}}
        self.passwords, self.writes = {}, []

    def call(self, method, path, body=None):
        kind, name = path.rsplit("/", 2)[-2:]
        if method == "GET":
            return (200, {name: self.doc[kind][name]}) if name in self.doc[kind] else (404, {})
        self.writes.append((method, kind, name))
        body = json.loads(json.dumps(body))  # over the wire: nothing is shared with the caller
        if method == "DELETE":
            return (200, {}) if self.doc[kind].pop(name, None) is not None else (404, {})
        if kind == "internalusers":
            self.passwords[name] = body["password"]
            body = {"description": body["description"]}
        elif kind == "roles":
            body = {
                **body,
                "index_permissions": [
                    {"fls": [], "masked_fields": [], **p} for p in body["index_permissions"]
                ],
            }
        else:
            body = {"backend_roles": [], "hosts": [], **body}
        self.doc[kind][name] = body
        return 200, {}

    def login(self, user, password):
        return self.passwords.get(user) == password and user in self.doc["internalusers"]


class TestAccount(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.auth = Path(tmp.name) / "conf/indexer-auth"
        self.auth.parent.mkdir()
        self.mod, self.api = account, Security()

    def ensure(self, **kw):
        return self.mod.ensure(self.api, self.api.login, self.auth, **kw)

    def test_the_role_holds_exactly_the_documents_rights(self):
        self.ensure()
        role = self.api.doc["roles"]["hnx_index_reader"]
        assert role["cluster_permissions"] == ["cluster:admin/opendistro/alerting/alerts/get"]
        got = {
            (p, a)
            for perm in role["index_permissions"]
            for p in perm["index_patterns"]
            for a in perm["allowed_actions"]
        }
        streams = [
            "wazuh-events-v5-*",
            "wazuh-findings-v5-*",
            ".ds-wazuh-events-v5-*",
            ".ds-wazuh-findings-v5-*",
        ]
        want = {
            (p, a)
            for p in streams
            for a in ("indices:data/read/search", "indices:monitor/stats", "indices:admin/refresh*")
        }
        want |= {
            (p, "indices:data/read/search")
            for p in ("wazuh-metrics-agents*", ".ds-wazuh-metrics-agents-*")
        }
        assert got == want
        assert self.api.doc["rolesmapping"]["hnx_index_reader"]["users"] == ["hnx-index-reader"]

    def test_the_password_is_in_a_private_file_and_nowhere_else(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            assert self.ensure()
        user, password = self.auth.read_text().strip().split(":", 1)
        assert (user, stat.S_IMODE(self.auth.stat().st_mode)) == ("hnx-index-reader", 384)
        assert len(password) >= 32
        assert password not in out.getvalue()

    def test_a_second_run_changes_nothing(self):
        self.ensure()
        self.api.writes.clear()
        assert (self.ensure(), self.api.writes) == ([], [])

    def test_a_widened_role_is_put_back_and_the_password_stays(self):
        self.ensure()
        before = self.auth.read_text()
        self.api.doc["roles"]["hnx_index_reader"]["cluster_permissions"].append(
            "cluster:monitor/health"
        )
        assert self.ensure() == ["role"]
        assert self.auth.read_text() == before

    def test_a_password_that_no_longer_opens_is_made_anew(self):
        self.ensure()
        before = self.auth.read_text()
        self.api.passwords["hnx-index-reader"] = "other"
        assert self.ensure() == ["user"]
        assert self.auth.read_text() != before

    def test_check_writes_nothing(self):
        assert self.ensure(check=True) == ["role", "mapping", "user"]
        assert (self.api.writes, self.auth.exists()) == ([], False)

    def test_remove_takes_the_account_and_the_file_back_and_no_other(self):
        self.api.doc["internalusers"]["somebody"] = {}
        self.ensure()
        assert self.mod.remove(self.api, self.auth) == ["mapping", "user", "role", "password file"]
        assert list(self.api.doc["internalusers"]) == ["somebody"]
        assert not self.auth.exists()
        assert self.mod.remove(self.api, self.auth) == []

    def test_an_answer_that_is_neither_yes_nor_no_stops(self):
        self.api.call = lambda *a: (403, {})
        with pytest.raises(SystemExit):
            self.ensure()

    def test_the_helper_takes_the_administrators_password_on_standard_input_only(self):
        seen = []

        def api(reader, url, address, ca, user, password):
            seen.append((url, address, user, password))
            return self.api

        argv = [
            "remove",
            "--reader",
            str(ROLE / "files/hnx_wazuh_index_reader.py"),
            "--url",
            ("https://" + DOC1 + ".5:9200"),
            "--connect",
            (DOC1 + ".5"),
            "--ca-file",
            str(self.auth),
            "--auth-file",
            str(self.auth),
        ]
        with (
            mock.patch.object(account, "Api", api),
            mock.patch.object(sys, "stdin", io.StringIO("Admin-pass-example\n")),
            redirect_stdout(io.StringIO()) as said,
        ):
            assert account.main(argv) == 0
        assert seen == [
            (("https://" + DOC1 + ".5:9200"), (DOC1 + ".5"), "admin", "Admin-pass-example")
        ]
        assert said.getvalue().strip() == "unchanged"
        with mock.patch.object(sys, "stdin", io.StringIO("")), pytest.raises(SystemExit):
            account.main(argv)
