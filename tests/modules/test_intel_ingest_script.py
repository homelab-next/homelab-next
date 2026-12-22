# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the intel-ingest script (modules/intel-ingest/roles/intel_ingest/files), and its
TLS rules: a CA file, hostname checking, never unverified.

``Platform`` stands behind ``urllib.request.urlopen``, so the script builds each request and parses
each reply itself.  It answers as the platform does: the event index in pages, and an attribute
search narrowed to one event and one type, in ascending id order.  The graph store is a fake of
``cortex_storm_ingest``.  Nothing touches the network.
"""

from __future__ import annotations

import fcntl
import importlib.util
import io
import json
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "intel_ingest"
SCRIPT = (
    ROOT / "modules" / "intel-ingest" / "roles" / "intel_ingest" / "files" / "hnx_intel_ingest.py"
)
SPEC = importlib.util.spec_from_file_location("hnx_intel_ingest", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)  # type: ignore[union-attr]
STORM = mod.cortex_storm_ingest  # the real one, for its own test


# ---------------------------------------------------------------------------
# Fakes.
# ---------------------------------------------------------------------------
class Platform:
    def __init__(self):
        self.events: dict[int, dict] = {}
        self.searches: list[tuple[int, str]] = []
        self.pages: list[int] = []
        self.broken: dict[int, str] = {}  # event id -> "500", "json", "timeout"
        self.dropped_from_index: set[int] = set()  # cut after the limit, like protected ones
        self.ignore_page = False
        self.wrong_event = False
        self.on_search = None  # called with (event id, type) before the answer is built
        self.down = False
        self.next_id = 1

    def event(self, event_id: int, ts: int, **by_type) -> None:
        """An event stamped ``ts`` with ``type=[ids]`` attributes from just before it."""
        self.events[event_id] = {"ts": ts, "published": True, "attrs": {}}
        for misp_type, ids in by_type.items():
            for i in ids:
                self.put(event_id, misp_type.replace("_", "-"), i, ts - 1)

    def put(self, event_id: int, misp_type: str, attr_id: int, ts: int) -> None:
        self.events[event_id]["attrs"][attr_id] = (misp_type, ts)

    def add(self, event_id: int, misp_type: str, attr_id: int, ts: int) -> None:
        """A change the platform notices: the row, and the event's timestamp with it."""
        self.put(event_id, misp_type, attr_id, ts)
        self.events[event_id]["ts"] = ts

    def urlopen(self, req, context=None, timeout=None):
        if self.down:
            raise urllib.error.URLError(ConnectionRefusedError("refused"))
        if req.full_url.endswith("/api/v1/active"):
            return io.BytesIO(b'{"status": "ok"}')
        body = json.loads(req.data)
        if req.full_url.endswith("/events/index"):
            return self._index(body)
        assert req.full_url.endswith("/attributes/restSearch")
        return self._search(req, body)

    def _index(self, body):
        limit, page = body["limit"], 1 if self.ignore_page else body["page"]
        self.pages.append(body["page"])
        rows = sorted(self.events)[(page - 1) * limit : page * limit]
        return io.BytesIO(
            json.dumps(
                [
                    {
                        "id": str(i),
                        "timestamp": str(self.events[i]["ts"]),
                        "attribute_count": str(len(self.events[i]["attrs"])),
                        "published": self.events[i]["published"],
                    }
                    for i in rows
                    if i not in self.dropped_from_index
                ]
            ).encode()
        )

    def _search(self, req, body):
        assert not {"limit", "page", "order", "sort", "direction"} & set(body), body
        event_id, misp_type = int(body["eventid"]), body["type"]
        self.searches.append((event_id, misp_type))
        if self.on_search:
            self.on_search(event_id, misp_type)
        how = self.broken.get(event_id)
        if how == "500":
            raise urllib.error.HTTPError(req.full_url, 500, "boom", {}, None)
        if how == "timeout":
            raise TimeoutError("timed out")
        if how == "json":
            return io.BytesIO(b'{"response": {"Attribute": [')
        rows = [
            {
                "id": str(i),
                "event_id": str(event_id + self.wrong_event),
                "type": t,
                "timestamp": str(ts),
                "value": f"d{i}.example.com",
                "Event": {"id": str(event_id), "org_id": "1"},
            }
            for i, (t, ts) in sorted(self.events[event_id]["attrs"].items())
            if t == misp_type
        ]
        return io.BytesIO(json.dumps({"response": {"Attribute": rows}}).encode())


class FakeCortex:
    """Records every Storm query that would have been sent."""

    def __init__(self):
        self.queries: list[str] = []
        self.after = None  # called after each write

    def ingest(self, cortex_url, user, password, query: str):
        self.queries.append(query)
        if self.after:
            self.after()

    def take(self) -> list[int]:
        """The attribute ids written since the last call."""
        ids = [
            int(line.split('="d', 1)[1].split(".")[0])
            for q in self.queries
            for line in q.split("\n")
        ]
        self.queries.clear()
        return sorted(ids)


class Job:
    def __init__(self, tmp_path, monkeypatch):
        self.dir, self.patch = tmp_path, monkeypatch
        self.platform, self.cortex = Platform(), FakeCortex()
        monkeypatch.setattr(mod, "STATE_DIR", tmp_path)
        monkeypatch.setattr(mod, "RETRY_BACKOFF_BASE_S", 0)
        monkeypatch.setattr(mod, "_exit_requested", False)
        monkeypatch.setattr(mod, "_deadline_t", None)
        monkeypatch.setattr(mod.signal, "signal", lambda *a: None)
        monkeypatch.setattr(mod, "_pinned_ctx_for", lambda url: None)
        monkeypatch.setattr(mod.urllib.request, "urlopen", self.platform.urlopen)
        monkeypatch.setattr(mod, "cortex_storm_ingest", self.cortex.ingest)
        for name in ("SOURCE_URL", "SOURCE_KEY", "GRAPH_URL", "GRAPH_USER", "GRAPH_PASSWORD"):
            monkeypatch.setenv(f"INGEST_{name}", "https://x.example")
        monkeypatch.delenv("INGEST_REREAD_SECONDS", raising=False)
        monkeypatch.delenv("INGEST_METRICS_FILE", raising=False)
        monkeypatch.delenv("INGEST_FIRST_PASS_MAX_RUNTIME_SECONDS", raising=False)
        monkeypatch.setenv("INGEST_MIN_FREE_GB", "0")  # the test host's disk is its own business
        monkeypatch.delenv("INGEST_MAX_RUNTIME_SECONDS", raising=False)

    def run(self, *args) -> int:
        self.patch.setattr(mod, "_exit_requested", False)
        return mod.main(list(args))

    def state(self) -> dict:
        return json.loads((self.dir / "events.json").read_text())

    def metrics(self) -> dict:
        lines = (self.dir / "metrics.prom").read_text().splitlines()
        return {
            n.removeprefix("hnx_intel_ingest_"): int(v)
            for n, v in (ln.split(" ") for ln in lines if not ln.startswith("#"))
        }


@pytest.fixture
def job(tmp_path, monkeypatch):
    return Job(tmp_path, monkeypatch)


# ---------------------------------------------------------------------------
# The state.
# ---------------------------------------------------------------------------
def test_the_earlier_jobs_state_is_neither_read_nor_written(job):
    """Its offset walk could pass a row by, so nothing below its watermark is taken as written."""
    text = '{"domain": {"watermark_id": 12, "in_progress": null}, "sha256": "anything"}'
    (job.dir / "state.json").write_text(text)
    job.platform.event(1, 1000, domain=[7, 12, 13])
    assert job.run() == 0
    assert job.cortex.take() == [7, 12, 13]
    assert (job.dir / "state.json").read_text() == text


GOOD = {
    "version": 1,
    "events": {"1": {"sig": [1000, 1, True], "max": {"domain": 1}, "read": 5}},
    "pending": {"2": {"since": 5, "runs": 0}},
    "failed": ["2"],
    "first_pass_done": True,
    "last_finished": 5,
    "last_recorded": 5,
}

REFUSED = [
    "{",
    "{}",
    "[]",
    '{"version": 2}',
    *(
        json.dumps({**GOOD, key: value})
        for key, value in (
            ("version", 2),
            ("floors", {}),
            ("events", {"1": {"sig": [1000], "max": {}, "read": 5}}),
            ("events", {"1": {"sig": [1000, 1, True], "max": {"domain": "1"}, "read": 5}}),
            ("pending", {"2": {"runs": 0}}),
            ("failed", [2]),
            ("last_recorded", None),
        )
    ),
]


@pytest.mark.parametrize("text", REFUSED)
def test_event_records_not_understood_are_refused_and_left_alone(job, text):
    (job.dir / "events.json").write_text(text)
    with pytest.raises(mod.StateError):
        job.run()
    with pytest.raises(mod.StateError):
        mod.main(["--check-events", str(job.dir / "events.json")])
    assert (job.dir / "events.json").read_text() == text and job.platform.pages == []


def test_the_check_accepts_a_good_file_and_asks_nobody(job):
    (job.dir / "copy.json").write_text(json.dumps(GOOD))
    assert mod.main(["--check-events", str(job.dir / "copy.json")]) == 0
    assert job.platform.pages == [] and not (job.dir / "lock").exists()


def test_full_resync_writes_everything_again(job):
    job.platform.event(1, 1000, domain=[4, 6])
    job.run()
    assert job.cortex.take() == [4, 6]
    job.run("--full-resync")
    assert job.cortex.take() == [4, 6]


def test_a_second_run_does_nothing_while_the_first_holds_the_lock(job, capsys):
    job.platform.event(1, 1000, domain=[1])
    with (job.dir / "lock").open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert job.run() == 0
    assert job.platform.pages == [] and "holds the lock" in capsys.readouterr().err
    assert job.run() == 0 and job.cortex.take() == [1]


def test_the_event_in_hand_of_a_killed_run_goes_to_the_end(job, capsys):
    job.platform.event(2, 2000, domain=[2])
    job.platform.event(1, 1000, domain=[1])
    seen = []
    job.platform.on_search = lambda e, t: seen.append((e, (job.dir / "in_hand").read_text()))
    (job.dir / "in_hand").write_text("2")  # what a killed process leaves
    assert job.run() == 0
    assert list(dict.fromkeys(e for e, _ in seen)) == [1, 2]
    assert all(str(e) == held for e, held in seen) and not (job.dir / "in_hand").exists()
    assert job.metrics()["events_failed"] == 1 and "was killed" in capsys.readouterr().err


def test_a_kill_leaves_the_event_in_hand_and_the_failure_is_kept(job):
    job.platform.event(1, 1000, domain=[1])

    def kill(event_id, misp_type):
        raise KeyboardInterrupt  # not an Exception: nothing in the job handles it

    job.platform.on_search = kill
    with pytest.raises(KeyboardInterrupt):
        job.run()
    assert job.state()["events"] == {}


# ---------------------------------------------------------------------------
# What is read and written.
# ---------------------------------------------------------------------------
def test_two_runs_without_a_change_write_nothing_the_second_time(job, monkeypatch):
    job.platform.event(1, 1000, ip_dst=[1, 2], hostname=[3])
    job.platform.event(2, 1001, sha1=[4])
    job.platform.event(3, 1002)  # holds nothing: recorded, not searched
    assert job.run() == 0
    assert job.cortex.take() == [1, 2, 3, 4]
    assert {e for e, _t in job.platform.searches} == {1, 2}
    assert job.run() == 0  # the safety net reads again and finds nothing
    assert job.cortex.take() == [] and job.metrics()["reread_rows_last_run"] == 0
    job.platform.searches.clear()
    monkeypatch.setenv("INGEST_REREAD_SECONDS", "0")
    assert job.run() == 0
    assert job.platform.searches == [] and job.cortex.take() == []
    assert job.metrics()["rows_written_last_run"] == 0 and job.metrics()["events_pending"] == 0


def test_each_type_has_a_request_of_its_own(job):
    job.platform.event(1, 1000, url=[1], md5=[2])
    job.run()
    assert job.platform.searches == [(1, t) for t in mod.TYPE_MAP]


def test_new_rows_in_an_event_read_before(job):
    job.platform.event(1, 1000, domain=[10, 11])
    job.run()
    job.cortex.take()
    job.platform.add(1, "domain", 12, 2000)
    job.platform.put(1, "ip-dst", 9, 500)  # a type the event did not have, with an old stamp
    job.run()
    assert job.cortex.take() == [9, 12]


def test_a_row_flagged_later_is_written(job):
    job.platform.event(1, 1000, domain=[10, 20])
    job.run()
    job.cortex.take()
    job.platform.add(1, "domain", 15, 2000)  # an old id, now actionable, with a new stamp
    job.run()
    assert job.cortex.take() == [15]


def test_a_changed_event_rewrites_the_rows_stamped_at_its_recorded_time(job):
    job.platform.event(1, 1000, domain=[10])
    job.platform.put(1, "domain", 11, 1000)
    job.run()
    job.cortex.take()
    job.platform.add(1, "domain", 12, 2000)
    job.run()
    assert job.cortex.take() == [11, 12]  # "at or past": writing a node twice changes nothing


def test_the_safety_net_finds_a_change_the_signature_does_not_show(job):
    job.platform.event(1, 1000, domain=[10, 20])
    job.run()
    job.cortex.take()
    del job.platform.events[1]["attrs"][10]
    job.platform.put(1, "domain", 30, 900)
    job.run()
    assert job.cortex.take() == [30] and job.metrics()["reread_rows_last_run"] == 1


def test_a_deletion_while_an_event_is_read_skips_no_surviving_row(job):
    job.platform.event(1, 1000, ip_src=[1, 2], domain=[3, 4, 5], sha256=[6, 7])

    def delete(event_id, misp_type):
        if misp_type == "domain":
            for gone in (1, 3, 6):
                job.platform.events[1]["attrs"].pop(gone, None)

    job.platform.on_search = delete
    job.run()
    assert job.cortex.take() == [1, 2, 4, 5, 7]


def test_a_stop_in_the_middle_of_an_event_repeats_that_event(job, monkeypatch):
    monkeypatch.setattr(mod, "BATCH_SIZE", 2)
    job.platform.event(2, 2000, domain=[1, 2])
    job.platform.event(1, 1000, domain=[3, 4, 5, 6])

    def signal_after_the_second_write():
        if len(job.cortex.queries) == 2:
            monkeypatch.setattr(mod, "_exit_requested", True)

    job.cortex.after = signal_after_the_second_write
    assert job.run() == 2
    assert job.cortex.take() == [1, 2, 3, 4]
    assert list(job.state()["events"]) == ["2"] and job.metrics()["events_pending"] == 1
    assert "last_finished_timestamp_seconds" not in job.metrics()
    job.cortex.after = None
    assert job.run() == 0
    assert job.cortex.take() == [3, 4, 5, 6]


def test_the_deadline_stops_between_events(job, monkeypatch):
    job.platform.event(2, 2000, domain=[1])
    job.platform.event(1, 1000, domain=[2])
    job.cortex.after = lambda: monkeypatch.setattr(mod, "_deadline_t", 0.0)
    assert job.run() == 2
    assert job.cortex.take() == [1] and job.metrics()["events_pending"] == 1
    assert job.metrics()["last_finished_timestamp_seconds"] > 0


@pytest.mark.parametrize("how", ["500", "json", "timeout"])
def test_a_failing_event_is_counted_and_retried_and_stops_no_other(job, how, capsys):
    for i in (1, 2, 3):
        job.platform.event(i, 1000 + i, domain=[i])
    job.platform.broken[2] = how
    assert job.run() == 0
    assert job.cortex.take() == [1, 3] and "event 2:" in capsys.readouterr().err
    m = job.metrics()
    assert (m["events_failed"], m["events_pending"], m["first_pass_done"]) == (1, 1, 1)
    job.platform.broken.clear()
    assert job.run() == 0
    assert job.cortex.take() == [2] and job.metrics()["events_pending"] == 0


def test_events_that_failed_before_are_tried_last_and_do_not_end_the_run(job, capsys):
    for i in range(1, 9):
        job.platform.event(i, 1000 + i, domain=[i])
    job.platform.broken = dict.fromkeys((4, 5, 6, 7, 8), "json")  # the newest five
    with pytest.raises(RuntimeError, match="5 events failed in a row"):
        job.run()
    assert job.cortex.take() == [] and job.metrics()["events_failed"] == 5
    assert "last_finished_timestamp_seconds" not in job.metrics()
    capsys.readouterr()
    job.platform.searches.clear()
    assert job.run() == 0
    assert job.cortex.take() == [1, 2, 3]
    assert [e for e, t in job.platform.searches if t == "ip-src"][:3] == [3, 2, 1]
    assert job.metrics()["events_failed"] == 5
    assert job.metrics()["last_finished_timestamp_seconds"] > 0
    err = capsys.readouterr().err
    assert err.count("failed again") == 1 and "event 8:" not in err


def test_a_run_that_reads_nothing_while_something_waits_is_not_finished(job, monkeypatch):
    monkeypatch.setenv("INGEST_REREAD_SECONDS", "0")
    job.platform.event(1, 1000, domain=[1])
    job.platform.broken[1] = "json"
    assert job.run() == 0  # a first failure, and nothing read
    assert "last_finished_timestamp_seconds" not in job.metrics()
    assert job.run() == 0  # all that waits is known to fail, and was tried
    assert job.metrics()["last_finished_timestamp_seconds"] > 0


def test_the_first_pass_shows_when_no_event_is_recorded(job, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    job.platform.event(1, 900, domain=[1])
    job.platform.broken[1] = "json"
    job.run()
    now[0] = 500_000.0
    job.run()
    assert job.metrics()["last_recorded_timestamp_seconds"] == 1000
    job.platform.broken.clear()
    job.run()
    assert job.metrics()["last_recorded_timestamp_seconds"] == 500_000


def test_changed_events_are_read_longest_pending_first(job, monkeypatch):
    monkeypatch.setenv("INGEST_REREAD_SECONDS", "0")
    now = [1000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    for i in (1, 2):
        job.platform.event(i, 100 + i, domain=[i])
    job.run()
    now[0] = 2000.0
    job.platform.add(1, "domain", 11, 1500)
    monkeypatch.setenv("INGEST_MAX_RUNTIME_SECONDS", "0")
    assert job.run() == 2  # no time at all: event 1 is booked as waiting
    now[0] = 3000.0
    job.platform.add(2, "domain", 12, 2500)  # newer than event 1, waiting for less
    monkeypatch.delenv("INGEST_MAX_RUNTIME_SECONDS")
    job.platform.searches.clear()
    job.run()
    assert list(dict.fromkeys(e for e, _ in job.platform.searches)) == [1, 2]


@pytest.mark.parametrize("answer", ["wrong event", "no list"])
def test_an_answer_that_is_not_the_events_rows_records_nothing(job, answer, monkeypatch):
    job.platform.event(1, 1000, domain=[1])
    if answer == "wrong event":
        job.platform.wrong_event = True
    else:
        real = job.platform.urlopen
        monkeypatch.setattr(
            mod.urllib.request,
            "urlopen",
            lambda req, **kw: (
                io.BytesIO(b"{}") if "restSearch" in req.full_url else real(req, **kw)
            ),
        )
    job.run()
    assert job.cortex.take() == [] and job.state()["events"] == {}
    assert job.metrics()["events_failed"] == 1


def test_6400_events_over_a_page_boundary(job, monkeypatch):
    monkeypatch.setenv("INGEST_REREAD_SECONDS", "0")
    for i in range(1, 6401):
        job.platform.event(i, 1000 + i, ip_dst=[i])
    job.platform.dropped_from_index = {17}  # a full page that looks short
    assert job.run() == 0
    assert job.platform.pages == [1, 2, 3]
    assert job.cortex.take() == [i for i in range(1, 6401) if i != 17]
    job.platform.searches.clear()
    assert job.run() == 0 and job.platform.searches == []


def test_an_index_that_repeats_a_page_fails_the_run(job, monkeypatch):
    monkeypatch.setattr(mod, "LIST_PAGE", 2)
    for i in (1, 2, 3):
        job.platform.event(i, 1000, domain=[i])
    job.platform.ignore_page = True
    with pytest.raises(RuntimeError, match="repeats events"):
        job.run()
    assert job.platform.searches == []


def test_an_empty_index_after_events_were_ingested_fails_the_run(job):
    job.platform.event(1, 1000, domain=[1])
    job.run()
    job.platform.events.clear()
    with pytest.raises(RuntimeError, match="listed no event"):
        job.run()


def test_events_that_change_every_time_do_not_starve_those_never_read(job, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock[0])
    big, waiting = range(101, 131), range(1, 31)
    for i in big:
        job.platform.event(i, 5000, domain=[i])
    assert job.run() == 0
    job.cortex.take()
    for i in waiting:
        job.platform.event(i, 1000, domain=[i])
    for i in big:
        job.platform.add(i, "domain", 1000 + i, 6000)

    def cost(event_id, misp_type):
        if misp_type == "domain":
            clock[0] += 10 if event_id in big else 1

    job.platform.on_search = cost
    monkeypatch.setenv("INGEST_MAX_RUNTIME_SECONDS", "80")
    assert job.run() == 2
    read = {int(e) for e in job.state()["events"]}
    assert set(waiting) <= read  # newest first alone would have spent the run on the big ones
    assert sum(i > 1000 for i in job.cortex.take()) >= 3


# ---------------------------------------------------------------------------
# A service away, low disk, the first pass's limit, the position.
# ---------------------------------------------------------------------------
class Clock:
    """time.time, time.monotonic and time.sleep as one clock that only sleeping moves."""

    def __init__(self, monkeypatch, at=1_000_000.0):
        self.now, self.on_sleep = at, None
        monkeypatch.setattr(mod.time, "time", lambda: self.now)
        monkeypatch.setattr(mod.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(mod.time, "sleep", self.sleep)

    def sleep(self, seconds):
        self.now += seconds
        if self.on_sleep:
            self.on_sleep()


def _away_in_the_middle_of_event_2(job, monkeypatch, who):
    """Two events; the named service goes away while event 2 (read first) is being written."""
    monkeypatch.setattr(mod, "BATCH_SIZE", 2)
    job.platform.event(2, 2000, domain=[1, 2, 3, 4])
    job.platform.event(1, 1000, domain=[5])
    real, graph_down = job.cortex.ingest, []

    def ingest(url, user, password, query):
        if graph_down:
            raise urllib.error.URLError(ConnectionRefusedError("refused"))
        real(url, user, password, query)

    monkeypatch.setattr(mod, "cortex_storm_ingest", ingest)

    def go():
        if len(job.cortex.queries) == 1 and not gone:
            gone.append(1)
            if who == "platform":
                job.platform.down = True
            else:
                graph_down.append(1)
                job.platform.down = True  # both run on one guest and restart together

    gone: list = []
    job.cortex.after = go

    def back():
        job.platform.down = False
        graph_down.clear()

    return back


@pytest.mark.parametrize("who", ["platform", "both"])
def test_a_service_that_comes_back_costs_no_event(job, monkeypatch, who):
    clock = Clock(monkeypatch)
    back = _away_in_the_middle_of_event_2(job, monkeypatch, who)
    start = clock.now

    def later():
        if clock.now - start >= 120:
            back()

    clock.on_sleep = later
    assert job.run() == 0
    assert sorted(set(job.cortex.take())) == [1, 2, 3, 4, 5]
    assert sorted(job.state()["events"]) == ["1", "2"] and job.state()["failed"] == []


def test_a_service_that_stays_away_pauses_the_run_and_marks_nothing(job, monkeypatch, capsys):
    clock = Clock(monkeypatch)
    back = _away_in_the_middle_of_event_2(job, monkeypatch, "both")
    start = clock.now
    assert job.run() == 2
    assert 600 <= clock.now - start < 900
    assert job.state()["events"] == {} and job.state()["failed"] == []
    assert not (job.dir / "in_hand").exists() and job.metrics()["events_failed"] == 0
    assert "last_finished_timestamp_seconds" not in job.metrics()
    assert "stayed away" in capsys.readouterr().err
    back()
    job.cortex.after = None
    job.cortex.take()
    assert job.run() == 0 and job.cortex.take() == [1, 2, 3, 4, 5]


def test_one_event_that_answers_500_while_the_services_are_up_is_a_failure_of_it(job):
    job.platform.event(1, 1000, domain=[1])
    job.platform.broken[1] = "500"
    assert job.run() == 0
    assert job.state()["failed"] == ["1"]


def test_a_graph_answer_that_stops_short_is_not_a_write(monkeypatch):
    monkeypatch.setattr(mod, "_pinned_ctx_for", lambda url: None)
    monkeypatch.setattr(mod, "RETRY_BACKOFF_BASE_S", 0)
    answer = [b'["init", {}]\n']
    monkeypatch.setattr(mod.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(answer[0]))
    with pytest.raises(ConnectionError):
        STORM("https://g.example", "u", "p", "[inet:fqdn=a.example]")
    answer[0] += b'["fini", {}]\n'
    STORM("https://g.example", "u", "p", "[inet:fqdn=a.example]")


def test_the_limit_ends_the_run_inside_an_event(job, monkeypatch, capsys):
    clock = Clock(monkeypatch)
    monkeypatch.setattr(mod, "BATCH_SIZE", 2)
    monkeypatch.setenv("INGEST_MAX_RUNTIME_SECONDS", "100")
    job.platform.event(1, 1000, domain=[1, 2, 3, 4, 5, 6])
    job.cortex.after = lambda: clock.sleep(60)
    assert job.run() == 2
    assert job.cortex.take() == [1, 2, 3, 4]  # the third batch is past the limit
    assert job.state()["events"] == {} and job.state()["failed"] == []
    assert job.metrics()["events_pending"] == 1
    assert "no run this short can finish it" in capsys.readouterr().err
    job.cortex.after = None
    assert job.run() == 0 and job.cortex.take() == [1, 2, 3, 4, 5, 6]


def test_little_free_space_ends_the_run_with_an_error(job, monkeypatch):
    monkeypatch.setenv("INGEST_MIN_FREE_GB", "60")
    monkeypatch.setattr(mod.shutil, "disk_usage", lambda p: type("U", (), {"free": 59 * 10**9}))
    job.platform.event(1, 1000, domain=[1])
    with pytest.raises(RuntimeError, match=r"59\.0 GB free"):
        job.run()
    assert job.platform.searches == [] and "last_finished_timestamp_seconds" not in job.metrics()


def test_the_first_pass_has_its_own_limit_and_it_ends_by_itself(job, monkeypatch):
    monkeypatch.setenv("INGEST_MAX_RUNTIME_SECONDS", "0")
    monkeypatch.setenv("INGEST_FIRST_PASS_MAX_RUNTIME_SECONDS", "3600")
    monkeypatch.setenv("INGEST_REREAD_SECONDS", "0")
    job.platform.event(1, 1000, domain=[1])
    assert job.run() == 0 and job.cortex.take() == [1]
    job.platform.add(1, "domain", 2, 2000)
    assert job.run() == 2 and job.cortex.take() == []  # the ordinary limit now


def test_the_position_is_shown_while_the_run_goes(job, monkeypatch, capsys):
    clock = Clock(monkeypatch)
    for i in (1, 2, 3):
        job.platform.event(i, 1000 + i, domain=[i])
    seen = []

    def slow(event_id, misp_type):
        if misp_type == "domain":
            clock.now += 400
        if misp_type == "ip-src" and (job.dir / "metrics.prom").exists():
            seen.append(job.metrics()["events_done"])

    job.platform.on_search = slow
    job.run()
    assert seen == [0, 0, 2]  # written at the start, and again after ten minutes
    assert "of 3 events done" in capsys.readouterr().err


# ---------------------------------------------------------------------------
def test_events_still_pending_after_two_finished_runs_past_the_first_pass_are_stale(job):
    job.platform.event(1, 1000, domain=[1])
    job.platform.event(2, 1001, domain=[2])
    job.platform.broken[1] = "json"
    seen = []
    for _ in range(4):
        job.run()
        seen.append(job.metrics()["events_stale"])
    assert seen == [0, 0, 0, 1]
    assert job.metrics()["oldest_pending_age_seconds"] >= 0
    job.platform.broken.clear()
    job.run()
    assert job.metrics()["events_stale"] == 0 and job.state()["pending"] == {}


def test_the_metrics_are_written_in_place_and_a_failure_to_write_ends_nothing(job, capsys):
    out = job.dir / "textfile.prom"
    out.write_text("")
    inode = out.stat().st_ino
    job.patch.setenv("INGEST_METRICS_FILE", str(out))
    job.platform.event(1, 1000, domain=[1])
    assert job.run() == 0
    assert "hnx_intel_ingest_events_done 1\n" in out.read_text() and out.stat().st_ino == inode
    job.patch.setenv("INGEST_METRICS_FILE", str(job.dir / "no" / "such.prom"))
    assert job.run() == 0 and "could not be written" in capsys.readouterr().err


def test_the_search_is_lean(job):
    bodies = []
    job.platform.event(1, 1000, domain=[1])
    real = job.platform.urlopen

    def keep(req, **kw):
        bodies.append(json.loads(req.data))
        return real(req, **kw)

    job.patch.setattr(mod.urllib.request, "urlopen", keep)
    job.run()
    search = next(b for b in bodies if "eventid" in b)
    assert {k: search[k] for k in mod.MISP_LEAN_PARAMS} == dict.fromkeys(mod.MISP_LEAN_PARAMS, 0)
    assert search["to_ids"] == 1


def test_storm_quote_escapes_double_quotes_and_backslashes():
    assert mod.storm_quote(r'a\b"c') == r'"a\\b\"c"'


@pytest.mark.static
def test_attribute_to_storm_line_v4_vs_v6_vs_cidr():
    """ip-src and ip-dst values from the platform's feeds are a mixed bag: bare v4, bare v6 and CIDR
    ranges all show up. The v4 form rejects anything non-dotted-quad, and a reject inside a chained
    batch poisons the whole batch (LL-504), so attribute_to_storm_line routes each shape to its form."""
    cases = yaml.safe_load((FIXTURES / "ip_forms.yml").read_text())["cases"]
    for c in cases:
        assert mod.attribute_to_storm_line(c["type"], c["value"]).startswith(f"[{c['form']}="), c
    # Non-ip types untouched -- domain stays inet:fqdn even with weird input, hash stays hash:md5
    assert mod.attribute_to_storm_line("domain", "example.com").startswith("[inet:fqdn=")
    assert mod.attribute_to_storm_line("md5", "d41d8cd98f00b204e9800998ecf8427e").startswith(
        "[hash:md5="
    )


def test_storm_quote_escapes_newlines_too():
    """A raw \\n in a value would split a chained [stmt1][stmt2] batch across lines
    and corrupt it; collapse CR/LF to a space so the batch stays one Storm pipeline."""
    assert "\n" not in mod.storm_quote("a\nb")
    assert "\r" not in mod.storm_quote("a\rb")


# ---------------------------------------------------------------------------
# TLS: ordinary verification against a CA file, hostname checking on, never unverified.
# ---------------------------------------------------------------------------
sys.path.insert(0, str(ROOT / "tests" / "roles"))
from forge_front import LOOPBACK, make_pki


def _selfsigned(directory, name):
    """A self-signed certificate (no CA flag) for ``name`` and its key: what a service that makes its own has."""
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
         "-addext", f"subjectAltName=DNS:{name}", "-keyout", "ss.key", "-out", "ss.pem"],
        check=True, capture_output=True, cwd=directory,
    )  # fmt: skip
    return (directory / "ss.pem").read_text(), (directory / "ss.key").read_text()


def _serve(tmp_path, chain, key):
    (tmp_path / "chain.pem").write_text(chain)
    (tmp_path / "key.pem").write_text(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "chain.pem"), str(tmp_path / "key.pem"))
    srv = socket.socket()
    srv.bind((LOOPBACK, 0))
    srv.listen(5)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return srv, stop


def _handshake(ctx, port, name):
    with (
        socket.create_connection((LOOPBACK, port), timeout=5) as sock,
        ctx.wrap_socket(sock, server_hostname=name),
    ):
        return True


@pytest.fixture(autouse=True)
def _fresh_tls_cache(monkeypatch):
    monkeypatch.setattr(mod, "_PINNED_CTX_CACHE", {})
    monkeypatch.delenv("INGEST_CA_FILE", raising=False)


def test_a_host_with_no_ca_file_is_refused():
    with pytest.raises(RuntimeError, match="without verifying"):
        mod._pinned_ctx_for("https://graph.example.internal")


def test_the_context_verifies_the_certificate_and_the_host_name(monkeypatch, tmp_path):
    chain, key, ca = make_pki(tmp_path, "svc.example.internal")
    (tmp_path / "ca.pem").write_text(ca)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "ca.pem"))
    ctx = mod._pinned_ctx_for("https://svc.example.internal")
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    srv, stop = _serve(tmp_path, chain, key)
    try:
        port = srv.getsockname()[1]
        assert _handshake(ctx, port, "svc.example.internal")
        with pytest.raises(ssl.SSLCertVerificationError):  # right certificate, wrong name
            _handshake(ctx, port, "other.example.internal")
    finally:
        stop.set()
        srv.close()


def test_a_certificate_from_another_ca_is_rejected(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    chain, key, _ca = make_pki(tmp_path / "a", "svc.example.internal")
    _c, _k, other_ca = make_pki(tmp_path / "b", "svc.example.internal")
    (tmp_path / "other-ca.pem").write_text(other_ca)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "other-ca.pem"))
    ctx = mod._pinned_ctx_for("https://svc.example.internal")
    srv, stop = _serve(tmp_path, chain, key)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(ctx, srv.getsockname()[1], "svc.example.internal")
    finally:
        stop.set()
        srv.close()


def test_a_self_signed_certificate_is_trusted_only_as_that_exact_certificate(monkeypatch, tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "y").mkdir()
    cert, key = _selfsigned(tmp_path / "x", "graph")
    other_cert, _ = _selfsigned(tmp_path / "y", "graph")  # same name, a different certificate
    (tmp_path / "trust.pem").write_text(cert)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "trust.pem"))
    ctx = mod._pinned_ctx_for("https://graph")
    srv, stop = _serve(tmp_path, cert, key)
    try:
        assert _handshake(ctx, srv.getsockname()[1], "graph")
    finally:
        stop.set()
        srv.close()
    # the service now presents another certificate with the same name: rejected
    other_key = (tmp_path / "y" / "ss.key").read_text()
    srv, stop = _serve(tmp_path, other_cert, other_key)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(ctx, srv.getsockname()[1], "graph")
    finally:
        stop.set()
        srv.close()


def test_a_value_that_cannot_be_a_node_is_skipped_not_batched():
    """F50: a NUL byte, an inet:url with no scheme or an inet:email with no @ made the whole chained
    batch fail, and the walk never reached its checkpoint again."""
    assert mod.attribute_to_storm_line("domain", "a\x00b.example") is None
    assert mod.attribute_to_storm_line("url", "not a url") is None
    assert mod.attribute_to_storm_line("email-src", "nobody") is None
    assert mod.attribute_to_storm_line("url", "https://x.example/p").startswith("[inet:url=")
    assert mod.attribute_to_storm_line("email-src", "a@x.example").startswith("[inet:email=")


def test_a_value_the_store_refuses_fails_only_itself_and_the_event_is_recorded(job, monkeypatch):
    job.platform.event(1, 1000, domain=[1, 2, 3])
    real = job.cortex.ingest

    def picky(url, user, password, query):
        if re.search(r"\bd2\.", query):
            raise mod.BadValue("BadTypeValu")
        real(url, user, password, query)

    monkeypatch.setattr(mod, "cortex_storm_ingest", picky)
    assert job.run() == 0
    assert job.cortex.take() == [1, 3] and list(job.state()["events"]) == ["1"]


@pytest.mark.parametrize("name", ["IsReadOnly", "AuthDeny", "NoSuchForm"])
def test_a_store_that_refuses_every_write_leaves_the_event_to_be_read_again(job, monkeypatch, name):
    """Each of these refuses every row; taken for one bad value each, the event counted as done."""
    job.platform.event(1, 1000, domain=[1, 2])
    real, refusing = job.cortex.ingest, [True]

    def ingest(url, user, password, query):
        if refusing:
            raise RuntimeError(f"the graph store refused a write: {name}")
        real(url, user, password, query)

    monkeypatch.setattr(mod, "cortex_storm_ingest", ingest)
    job.run()
    assert job.state()["events"] == {} and job.state()["failed"] == ["1"]
    assert job.metrics()["events_failed"] == 1 and job.metrics()["events_pending"] == 1
    refusing.clear()
    assert job.run() == 0
    assert job.cortex.take() == [1, 2] and job.state()["failed"] == []


@pytest.mark.parametrize(
    ("name", "one_value"), [("BadTypeValu", True), ("IsReadOnly", False), ("AuthDeny", False)]
)
def test_only_a_value_that_does_not_fit_is_the_value_s_fault(monkeypatch, name, one_value):
    """The names are the store's own, read from a real one (2.247.0)."""
    lines = [["init", {}], ["err", [name, {"mesg": "m"}]], ["fini", {}]]
    reply = b"".join(json.dumps(m).encode() + b"\n" for m in lines)
    monkeypatch.setattr(mod, "_pinned_ctx_for", lambda url: None)
    monkeypatch.setattr(mod.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(reply))
    with pytest.raises(RuntimeError) as caught:
        mod.cortex_storm_ingest("https://graph.example", "u", "p", "[inet:fqdn=x]")
    assert isinstance(caught.value, mod.BadValue) is one_value


def test_a_service_that_keeps_going_away_pauses_the_run_and_blames_no_event(job, monkeypatch):
    """It is back each time the run looks again, and away again at the next write."""
    clock = Clock(monkeypatch)
    job.platform.event(1, 1000, domain=[1])

    def ingest(url, user, password, query):
        job.platform.down = True
        raise urllib.error.URLError(ConnectionRefusedError("refused"))

    def back():
        job.platform.down = False

    monkeypatch.setattr(mod, "cortex_storm_ingest", ingest)
    clock.on_sleep = back
    assert job.run() == 2
    assert job.state()["failed"] == [] and job.state()["events"] == {}
