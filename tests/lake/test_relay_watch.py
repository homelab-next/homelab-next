# SPDX-License-Identifier: Apache-2.0
"""``hnx lake relay-watch`` on invented rows.  The job's own SQL runs here, on SQLite, after a
small rewrite of the three things SQLite spells differently, so its predicates are what is
tested; the engine itself is not (run it there with ``--dry-run``)."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext._http import ResponseTooLarge
from homelabnext.lake import cli
from homelabnext.lake import relay_watch as rw

NOW = datetime(2026, 1, 10, 15, 0, tzinfo=UTC)
A = yaml.safe_load((Path(__file__).parent / "fixtures" / "relay_watch.yml").read_text())
RELAY, RELAY6 = A["relay"], A["relay6"]
UNLISTED, LISTED, RESOLVER = A["unlisted"], A["listed"], A["resolver"]
MAP = {"Regions": {"1": {"Nodes": [{"IPv4": RELAY, "IPv6": RELAY6}, {"IPv4": A["relay_other"]}]}}}


class Lake:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("ATTACH ':memory:' AS soc")
        self.db.execute(
            "CREATE TABLE soc.network_activity "
            "(time, src_ip, dst_ip, dst_port, protocol_name, connection_uid)"
        )
        self.db.execute("CREATE TABLE soc.dns_activity (time, src_ip, query_hostname)")
        self.db.create_function("strpos", 2, lambda a, b: (a or "").find(b) + 1)

        class CountIf:
            def __init__(self):
                self.n = 0

            def step(self, x):
                self.n += bool(x)

            def finalize(self):
                return self.n

        self.db.create_aggregate("count_if", 1, CountIf)
        self.sql: list[str] = []

    def flow(self, src, dst, port=443, proto="tcp", at=NOW - timedelta(hours=1), uid="C1"):
        row = (f"{at:%Y-%m-%d %H:%M:%S}", src, dst, port, proto, uid)
        self.db.execute("INSERT INTO soc.network_activity VALUES (?,?,?,?,?,?)", row)

    def background(self, at):
        """The rows a measuring run needs: a sensed segment and some DNS."""
        self.flow(A["background"], A["web_server"], at=at - timedelta(minutes=30))
        self.lookup(A["background"], "other.example.test", at=at - timedelta(minutes=30))

    def lookup(self, src, name, at=NOW - timedelta(hours=1)):
        row = (f"{at:%Y-%m-%d %H:%M:%S}", src, name)
        self.db.execute("INSERT INTO soc.dns_activity VALUES (?,?,?)", row)

    def __call__(self, sql):
        self.sql.append(sql)
        text = sql.replace("CAST(date(time AT TIME ZONE 'UTC') AS varchar)", "date(time)")
        text = re.sub(r"TIMESTAMP '([^']*) UTC'", r"'\1'", text)
        text = re.sub(r"(src|dst)_endpoint\.", r"\1_", text)
        cur = self.db.execute(text)
        names = [c[0] for c in cur.description]
        return [dict(zip(names, r, strict=True)) for r in cur.fetchall()]


@pytest.fixture
def lake():
    lk = Lake()
    lk.background(NOW)
    return lk


@pytest.fixture
def site(tmp_path):
    (tmp_path / "known.yml").write_text(
        yaml.safe_dump({"devices": [{"name": "edge", "address": LISTED, "reason": "a router"}]})
    )
    (tmp_path / "state").mkdir()
    doc = {
        "lake_url": A["lake"],
        "map_url": "https://relays.example.test/map.json",
        "control_names": ["control.example.test"],
        "known_file": str(tmp_path / "known.yml"),
        "resolvers": [RESOLVER],
        "inside": A["inside"],
        "segments": [A["segment"]],
        "state_dir": str(tmp_path / "state"),
        "findings_file": str(tmp_path / "findings.jsonl"),
    }
    return doc


def go(site, lake, *, now=NOW, fetch=lambda url: MAP, **kw):
    return rw.run(rw.settings_from(site), lake, fetch, now, **kw)


def lines(site):
    path = Path(site["findings_file"])
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


@pytest.mark.parametrize(
    "dst,port,proto",
    [(RELAY, 443, "tcp"), (RELAY, 3478, "udp"), (RELAY6, 3478, "udp")],
)
def test_an_unlisted_device_at_a_relay_is_one_finding(site, lake, dst, port, proto):
    for _ in range(3):
        lake.flow(UNLISTED, dst, port, proto)
    assert go(site, lake)["new"] == 1
    (got,) = lines(site)
    assert got["hnx_relay_finding"] is True and got["srcip"] == UNLISTED
    assert got["sign"] == "relay" and got["day"] == "2026-01-10"
    assert got["https_flows"] + got["stun_flows"] == 3


def test_a_listed_device_and_an_outside_source_are_no_finding(site, lake):
    lake.flow(LISTED, RELAY, 3478, "udp")
    lake.flow(A["outside"], RELAY)
    assert go(site, lake)["new"] == 0 and lines(site) == []


@pytest.mark.parametrize(
    "dst,port,proto",
    [
        (A["call_server"], 3478, "udp"),  # STUN to a call or a game
        (RELAY, 80, "tcp"),
        (RELAY, 443, "udp"),
        (RELAY, 3478, "tcp"),
    ],
)
def test_other_traffic_is_no_finding(site, lake, dst, port, proto):
    lake.flow(UNLISTED, dst, port, proto)
    assert go(site, lake)["new"] == 0


def test_the_lookup_sign_and_that_a_resolver_is_left_out(site, lake):
    lake.lookup(UNLISTED, "Control.Example.Test.")
    lake.lookup(RESOLVER, "control.example.test")
    lake.lookup(LISTED, "control.example.test")
    lake.lookup(A["quiet"], "other.example.test")
    go(site, lake)
    (got,) = lines(site)
    assert (got["srcip"], got["sign"], got["lookups"]) == (UNLISTED, "lookup", 1)


def test_two_runs_on_one_day_are_one_finding_and_the_next_day_is_another(site, lake):
    lake.flow(UNLISTED, RELAY)
    go(site, lake)
    lake.lookup(UNLISTED, "control.example.test")
    lake.flow(UNLISTED, RELAY, 3478, "udp")
    assert go(site, lake, now=NOW + timedelta(hours=4))["new"] == 0
    assert len(lines(site)) == 1
    tomorrow = NOW + timedelta(days=1)
    lake.flow(UNLISTED, RELAY, at=tomorrow - timedelta(minutes=5))
    lake.background(tomorrow)
    assert go(site, lake, now=tomorrow)["new"] == 1
    assert [x["day"] for x in lines(site)] == ["2026-01-10", "2026-01-11"]


def test_a_crash_between_writing_and_remembering_does_not_write_again(site, lake, monkeypatch):
    lake.flow(UNLISTED, RELAY)
    real = rw._write

    def dies(path, text):
        if path.name == "reported.json":
            raise KeyboardInterrupt
        real(path, text)

    monkeypatch.setattr(rw, "_write", dies)
    with pytest.raises(KeyboardInterrupt):
        go(site, lake)
    monkeypatch.undo()
    assert len(lines(site)) == 1
    assert go(site, lake)["new"] == 0 and len(lines(site)) == 1


def test_a_line_cut_by_a_crash_does_not_swallow_the_next_one(site, lake):
    Path(site["findings_file"]).write_text('{"hnx_relay')
    lake.flow(UNLISTED, RELAY)
    go(site, lake)
    assert json.loads(Path(site["findings_file"]).read_text().splitlines()[1])["srcip"] == UNLISTED


def test_more_sources_than_the_daily_limit_are_held_and_said(site, lake):
    site["max_per_day"] = 2
    for i in range(5):
        lake.flow(A["numbered"].format(i), RELAY)
    r = go(site, lake)
    assert r["new"] == 2 and "3 source(s) over max_per_day=2" in r["problems"][0]
    assert go(site, lake)["new"] == 0 and len(lines(site)) == 2


def test_a_dry_run_writes_no_finding(site, lake):
    lake.flow(UNLISTED, RELAY)
    assert go(site, lake, dry_run=True)["new"] == 1 and lines(site) == []


@pytest.mark.parametrize(
    "bad",
    [
        {"Regions": {}},
        {"Regions": {"1": {"Nodes": []}}},
        {"nothing": 1},
        {"Regions": {"1": {"Nodes": [{"IPv4": "x') OR 1=1 --"}]}}},
        {"Regions": {"1": {"Nodes": [{"IPv4": RELAY}]}}},  # 1 of 3 kept: under half
    ],
)
def test_an_empty_or_shrunk_map_fails_and_keeps_the_old_copy(site, lake, bad):
    go(site, lake)
    lake.flow(UNLISTED, RELAY6, at=NOW + timedelta(hours=24))
    lake.background(NOW + timedelta(hours=25))
    later = NOW + timedelta(hours=25)
    r = go(site, lake, now=later, fetch=lambda url: bad)
    assert "refused" in r["problems"][0]
    assert r["map_addresses"] == 3 and r["new"] == 1  # the kept copy still finds
    kept = json.loads(Path(site["state_dir"], "relay-map.json").read_text())
    assert len(kept["addresses"]) == 3


def test_no_map_at_all_cannot_measure(site, lake):
    with pytest.raises(rw.CouldNotMeasure, match="refused"):
        go(site, lake, fetch=lambda url: {"Regions": {}})

    def down(url):
        raise OSError("down")

    with pytest.raises(rw.CouldNotMeasure, match="no relay map"):
        go(site, lake, fetch=down)


def test_a_failed_fetch_uses_the_kept_copy_says_its_age_and_fails_when_old(site, lake):
    def down(url):
        raise OSError("down")

    go(site, lake)
    for days, problems in ((2, []), (9, ["9 days old"])):
        at = NOW + timedelta(days=days)
        lake.background(at)
        r = go(site, lake, now=at, fetch=down)
        assert r["map_age_hours"] == days * 24
        assert [p[-10:] for p in r["problems"]] == [p[-10:] for p in problems]


def test_the_map_is_fetched_once_a_day(site, lake):
    calls = []

    def fetch(url):
        calls.append(url)
        return MAP

    for h in (0, 4, 8):
        lake.background(NOW + timedelta(hours=h))
        go(site, lake, now=NOW + timedelta(hours=h), fetch=fetch)
    assert len(calls) == 1


def test_only_parsed_outside_addresses_reach_the_query(site, lake):
    nodes = [
        {"IPv4": RELAY, "IPv6": RELAY6},
        {"IPv4": A["inside_other"], "IPv6": A["zoned"]},  # the site's own; a zone string
        {"IPv4": A["loopback"], "IPv6": 7},
        {"IPv4": "' OR '1'='1"},
    ]
    go(site, lake, fetch=lambda url: {"Regions": {"1": {"Nodes": nodes}}})
    sql = next(s for s in lake.sql if "dst_endpoint.ip" in s)
    listed = sql.partition("IN (")[2].partition(")")[0]
    assert sorted(listed.split(", ")) == sorted(f"'{a}'" for a in (RELAY, RELAY6, A["relay6_long"]))


def test_no_flow_row_cannot_measure_and_one_empty_segment_is_said(site):
    empty = Lake()
    with pytest.raises(rw.CouldNotMeasure, match="no flow row from any segment"):
        go(site, empty)
    site["segments"] = [A["segment"], A["segment_other"]]
    empty.background(NOW)
    empty.flow(UNLISTED, RELAY)
    r = go(site, empty)
    assert r["new"] == 1 and A["segment_prefix"] in r["problems"][0]


@pytest.mark.parametrize("text", ["devices: []\n", "devices: [{address: nonsense}]\n", "{", ""])
def test_an_unreadable_or_empty_known_list_reports_nobody(site, lake, text):
    Path(site["known_file"]).write_text(text)
    lake.flow(UNLISTED, RELAY)
    with pytest.raises(rw.CouldNotMeasure, match="known devices"):
        go(site, lake)
    assert lines(site) == []


def test_the_command_says_could_not_measure_apart_from_clean(site, lake, tmp_path, capsys):
    cfg = tmp_path / "cfg.yml"
    cfg.write_text(yaml.safe_dump(site))
    args = cli._parser().parse_args(["relay-watch", "--config", str(cfg), "--now", NOW.isoformat()])
    marker = tmp_path / "state" / "checked"

    assert rw.command(args, query=Lake(), fetch=lambda url: MAP) == 100
    out = capsys.readouterr()
    assert "COULD NOT MEASURE" in out.err and "0 unlisted" not in out.out
    assert not marker.exists()

    lake.flow(UNLISTED, RELAY)
    assert rw.command(args, query=lake, fetch=lambda url: MAP) == 0
    out = capsys.readouterr()
    assert "1 unlisted source(s), 1 new" in out.out and UNLISTED not in out.out + out.err
    assert marker.exists()

    cfg.write_text("lake_url: x\n")
    assert rw.command(args, query=lake, fetch=lambda url: MAP) == 2


@pytest.mark.parametrize(
    "answer",
    [
        {"isError": True, "content": [{"text": "no such table"}]},
        {"content": [{"text": json.dumps({"columns": [], "rows": [], "truncated": True})}]},
        {"content": []},
    ],
)
def test_a_refused_cut_or_odd_lake_answer_cannot_measure(monkeypatch, answer):
    import io

    body = json.dumps({"result": answer}).encode()
    monkeypatch.setattr(rw, "no_redirect_urlopen", lambda req, timeout: io.BytesIO(body))
    with pytest.raises(rw.CouldNotMeasure):
        rw.mcp_query(A["lake"])("SELECT 1")


def test_a_routers_log_lines_do_not_stand_in_for_the_flow_sensor(site):
    lake = Lake()
    lake.flow(A["background"], A["web_server"], uid=None)
    lake.lookup(A["background"], "other.example.test")
    with pytest.raises(rw.CouldNotMeasure, match="no flow row from any segment"):
        go(site, lake)


def test_no_dns_row_at_all_is_could_not_measure(site):
    lake = Lake()
    lake.flow(UNLISTED, RELAY)
    r = go(site, lake)
    assert r["new"] == 1 and r["problems"] == ["no DNS row in the last 24 hours"]
    assert not Path(site["state_dir"], "examined").exists()


def test_the_window_starts_yesterday_and_ends_now(site, lake):
    lake.flow(UNLISTED, RELAY, at=datetime(2026, 1, 9, 0, 0, tzinfo=UTC))
    lake.flow(A["quiet"], RELAY, at=datetime(2026, 1, 8, 23, 59, tzinfo=UTC))
    lake.flow(A["inside_other"], RELAY, at=NOW + timedelta(minutes=1))
    go(site, lake)
    assert [(x["srcip"], x["day"]) for x in lines(site)] == [(UNLISTED, "2026-01-09")]


def test_the_segments_are_judged_on_the_last_24_hours(site):
    lake = Lake()
    lake.background(NOW - timedelta(hours=30))
    with pytest.raises(rw.CouldNotMeasure, match="no flow row"):
        go(site, lake)


def test_days_without_a_run_are_looked_at_and_older_ones_are_said(site, lake):
    examined = Path(site["state_dir"], "examined")
    go(site, lake)
    assert examined.read_text() == "2026-01-10\n"
    later = NOW + timedelta(days=4)
    lake.flow(UNLISTED, RELAY, at=NOW + timedelta(hours=2))
    lake.background(later)
    r = go(site, lake, now=later)
    assert r["new"] == 1 and r["problems"] == [] and lines(site)[0]["day"] == "2026-01-10"

    much_later = later + timedelta(days=12)
    lake.flow(A["quiet"], RELAY, at=much_later - timedelta(days=7, hours=14))
    lake.background(much_later)
    r = go(site, lake, now=much_later)
    assert r["problems"] == ["not examined: 2026-01-14 to 2026-01-18"] and r["new"] == 1
    assert go(site, lake, now=much_later)["problems"] == []  # said once


def test_an_examined_day_ahead_of_the_clock_looks_back_and_says_so(site, lake):
    Path(site["state_dir"], "examined").write_text("2026-03-01\n")
    lake.flow(UNLISTED, RELAY, at=NOW - timedelta(days=5))
    r = go(site, lake)
    assert r["new"] == 1 and "ahead of the clock" in r["problems"][0]


def test_what_was_reported_is_remembered_when_the_findings_file_is_gone(site, lake):
    lake.flow(UNLISTED, RELAY)
    go(site, lake)
    Path(site["findings_file"]).unlink()
    assert go(site, lake)["new"] == 0 and lines(site) == []


def test_a_lookup_then_a_relay_flow_is_two_lines_and_never_a_third(site, lake):
    lake.lookup(UNLISTED, "control.example.test")
    go(site, lake)
    assert go(site, lake)["new"] == 0
    lake.flow(UNLISTED, RELAY)
    assert go(site, lake)["new"] == 1
    assert go(site, lake)["new"] == 0
    assert [x["sign"] for x in lines(site)] == ["lookup", "relay+lookup"]


def test_a_relay_flow_leaves_nothing_for_a_later_lookup(site, lake):
    lake.flow(UNLISTED, RELAY)
    go(site, lake)
    lake.db.execute("DELETE FROM soc.network_activity WHERE src_ip = ?", (UNLISTED,))
    lake.lookup(UNLISTED, "control.example.test")
    assert go(site, lake)["new"] == 0


def test_the_stronger_line_is_not_held_by_the_limit_its_own_source_filled(site, lake):
    site["max_per_day"] = 1
    lake.lookup(UNLISTED, "control.example.test")
    go(site, lake)
    lake.flow(UNLISTED, RELAY)
    r = go(site, lake)
    assert r["new"] == 1 and r["problems"] == []


def test_https_and_stun_flows_are_counted_apart(site, lake):
    for port, proto, n in ((443, "tcp", 2), (3478, "udp", 5)):
        for _ in range(n):
            lake.flow(UNLISTED, RELAY, port, proto)
    go(site, lake)
    (got,) = lines(site)
    assert (got["https_flows"], got["stun_flows"]) == (2, 5)


def test_a_map_kept_while_the_clock_was_ahead_is_fetched_again(site, lake):
    lake.background(NOW + timedelta(days=30))
    go(site, lake, now=NOW + timedelta(days=30), dry_run=True)
    calls = []

    def fetch(url):
        calls.append(url)
        return MAP

    r = go(site, lake, fetch=fetch)
    assert calls and r["map_age_hours"] == 0

    def down(url):
        raise OSError("down")

    Path(site["state_dir"], "relay-map.json").unlink()
    go(site, lake, now=NOW + timedelta(days=30), dry_run=True)
    r = go(site, lake, fetch=down)
    assert "ahead of the clock" in r["problems"][0] and r["notes"]


def test_the_map_url_must_be_https(site):
    site["map_url"] = site["map_url"].replace("https", "http", 1)
    with pytest.raises(rw.BadSettings, match="https"):
        rw.settings_from(site)


def test_the_map_is_bounded_in_bytes_and_in_addresses(monkeypatch):
    import io

    body = json.dumps(MAP).encode()
    monkeypatch.setattr(rw, "no_redirect_urlopen", lambda req, timeout: io.BytesIO(body))
    assert rw.fetch_map("https://relays.example.test/map.json") == MAP
    monkeypatch.setattr(rw, "MAP_MAX_BYTES", len(body) - 1)
    with pytest.raises(ResponseTooLarge):
        rw.fetch_map("https://relays.example.test/map.json")
    monkeypatch.setattr(rw, "MAP_MAX_ADDRESSES", 2)
    with pytest.raises(rw.CouldNotMeasure, match="too many"):
        rw.map_addresses(MAP, ())
