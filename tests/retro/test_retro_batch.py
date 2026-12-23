# SPDX-License-Identifier: Apache-2.0
"""The batch sweep: the join, the bounds, the noisy rule, sighting rows, the deadline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from retro_rig import NOW, SHA, Clock, FakeEngine, FakeIntel, addr, write_settings

from homelabnext.lake.errors import LakeError
from homelabnext.retro import cli as rcli
from homelabnext.retro.batch import summary_sql, worst_case
from homelabnext.retro.engine import ENGINE_MAX_ROWS, Engine
from homelabnext.retro.model import RetroError, TooManyRows
from homelabnext.retro.run import State, run_once
from homelabnext.retro.settings import CEILINGS, DEFAULTS, load_settings
from homelabnext.retro.sweep import HUNTS


def job(tmp_path, adds=(), **retro):
    """A job whose first install is done; ``adds`` are (type, value) read by the next run."""
    s = load_settings(write_settings(tmp_path, retro=retro))
    eng, intel = FakeEngine(), FakeIntel()
    for t in ("domain", "hostname", "ip-src", "ip-dst", "sha256", "url"):
        intel.add(t, 1, "seed.example.com")
    run_once(s, engine=eng, intel=intel, clock=Clock())
    for i, (t, v) in enumerate(adds, start=2):
        intel.add(t, i, v)
    return s, eng, intel


def go(s, eng, intel, **kw):
    return run_once(s, engine=eng, intel=intel, clock=kw.pop("clock", None) or Clock(), **kw)


def reads(eng):
    return [(q, p) for q, p in eng.statements if q.startswith("SELECT") and "FROM" in q]


def test_a_batch_statement_joins_one_event_table_to_one_batch_over_whole_utc_days(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    go(s, eng, intel)
    joins = [(q, p) for q, p in reads(eng) if "JOIN" in q and "dns_activity" in q]
    assert joins
    for q, p in joins:
        assert q.count("JOIN") == 1 and 'FROM "readcat"."soc"."dns_activity" e' in q
        assert 'JOIN "writecat"."retro"."indicator" i' in q
        assert "i.batch_id = :batch" in q and "i.status = 'search'" in q
        for k in ("since", "until"):
            t = p[k]
            assert (t.hour, t.minute, t.second, t.microsecond) == (0, 0, 0, 0)
        assert p["until"] - p["since"] <= timedelta(days=7)
        assert "bad.example.com" not in q  # no value in the text: it is joined, not listed
    assert len(joins) == 5  # 30 days in spans of 7


def test_the_indicator_table_is_read_by_its_day_partition_too(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    go(s, eng, intel)
    for q, p in [x for x in reads(eng) if "JOIN" in x[0] and "self_test" not in x[0]]:
        assert "i.seen_at >= :seen_lo AND i.seen_at < :seen_hi" in q
        assert p["seen_lo"] == datetime(2026, 12, 18, tzinfo=UTC)
        assert p["seen_hi"] == datetime(2026, 12, 19, tzinfo=UTC)


def test_a_stored_indicator_is_found_with_window_lag_and_the_retro_labels(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "Bad.Example.com")])
    eng.dns(NOW - timedelta(days=3), "BAD.example.com.", src=addr(192, 0, 2, 50))
    out = go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert out.sweep["sightings"] == 1 and out.sweep["batches_done"] == 1
    assert (
        r["value"] == "bad.example.com" and r["entity"] == addr(192, 0, 2, 50) and r["events"] == 1
    )
    assert r["found_how"] == "retro" and r["caught_at_the_time"] is False and r["tlp"] == "red"
    assert r["source"] == "retro" and r["noisy"] is False and r["entities"] == 1
    assert r["lag_s"] == 3 * 86400 and r["intel_at"] == NOW
    assert r["window_from"] == datetime(2026, 11, 19, tzinfo=UTC)
    assert r["window_to"] == datetime(2026, 12, 19, tzinfo=UTC)
    assert r["event_table"] == "dns_activity" and r["event_column"] == "query_hostname"


def test_every_kind_is_found_in_its_tables(tmp_path):
    ip, url = addr(93, 184, 216, 34), "https://bad.example.com/x"
    s, eng, intel = job(
        tmp_path, [("ip-dst", ip), ("sha256", SHA), ("url", url), ("hostname", "bad.example.com")]
    )
    when = NOW - timedelta(days=2)
    eng.net(when, addr(192, 0, 2, 10), ip)
    eng.file(when, SHA)
    eng.http(when, url, "bad.example.com")
    go(s, eng, intel)
    got = {(r["kind"], r["event_table"], r["event_column"]) for r in eng.rows("sighting")}
    assert got >= {
        ("ip", "network_activity", "dst_endpoint.ip"),
        ("sha256", "file_activity", "file_hash_sha256"),
        ("url", "http_activity", "url"),
        ("domain", "http_activity", "host_name"),
    }


def test_a_url_is_found_in_a_row_that_holds_only_the_path(tmp_path):
    both = ["http://bad.example.com/x?a=1", "https://bad.example.com/x?a=1"]
    s, eng, intel = job(tmp_path, [("url", u) for u in both])
    when = NOW - timedelta(days=2)
    eng.http(when, "/x?a=1", "bad.example.com")
    eng.http(when, "/x?a=1", "good.example.com")  # the same path on another host is not a hit
    eng.http(when, "/x", "bad.example.com")
    go(s, eng, intel)
    rows = eng.rows("sighting")
    assert sorted(r["value"] for r in rows) == both  # the sensor's row carries no scheme
    assert {r["events"] for r in rows} == {1}
    assert len({r["sighting_id"] for r in rows}) == 2


def test_events_in_two_spans_are_one_sighting(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    eng.dns(NOW - timedelta(days=1), "bad.example.com")
    eng.dns(NOW - timedelta(days=20), "bad.example.com")
    go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert r["events"] == 2 and r["first_event"] < r["last_event"]
    assert r["lag_s"] == int((NOW - r["first_event"]).total_seconds())


def test_an_indicator_on_more_entities_than_the_bound_is_one_noisy_row(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")], max_entities=3)
    for i in range(5):
        eng.dns(NOW - timedelta(days=2, minutes=i), "bad.example.com", src=addr(192, 0, 2, 10 + i))
    out = go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert r["noisy"] is True and r["entity"] == "*" and r["entities"] == 5 and r["events"] == 5
    assert out.sweep["noisy"] == 1
    # the detail statement was not needed for it
    assert not [
        q
        for q, _ in reads(eng)
        if "GROUP BY" in q and "coalesce" in q and ":v0" in q and "dns_activity" in q
    ]


def test_a_noisy_indicator_does_not_hide_another_indicators_sighting(tmp_path):
    s, eng, intel = job(
        tmp_path, [("domain", "loud.example.com"), ("domain", "quiet.example.com")], max_entities=3
    )
    for i in range(5):
        eng.dns(NOW - timedelta(days=2), "loud.example.com", src=addr(192, 0, 2, 10 + i))
    eng.dns(NOW - timedelta(days=2), "quiet.example.com", src=addr(192, 0, 2, 99))
    go(s, eng, intel)
    by = {r["value"]: r for r in eng.rows("sighting")}
    assert by["loud.example.com"]["noisy"] is True
    assert by["quiet.example.com"]["noisy"] is False and by["quiet.example.com"]["entity"] == addr(
        192, 0, 2, 99
    )


def test_entities_spread_over_spans_pass_the_bound_together(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")], max_entities=3)
    for i in range(4):  # two entities per span, so no span is noisy alone
        eng.dns(
            NOW - timedelta(days=2 + 10 * (i // 2)), "bad.example.com", src=addr(192, 0, 2, i + 1)
        )
    go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert r["noisy"] is True and r["entities"] == 4 and r["events"] == 4


def test_the_lag_is_negative_when_the_event_came_after_the_indicator(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    eng.dns(NOW + timedelta(hours=2), "bad.example.com")
    go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert r["lag_s"] == -7200


def test_a_table_that_holds_less_than_the_window_is_named_on_the_sighting_and_in_the_summary(
    tmp_path,
):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    eng.dns(NOW - timedelta(days=3), "bad.example.com")
    out = go(s, eng, intel)
    [r] = eng.rows("sighting")
    assert r["table_oldest"] == NOW - timedelta(days=3) and r["table_oldest"] > r["window_from"]
    assert "dns_activity" in out.tables_short


def test_a_row_limit_reached_is_an_error_and_nothing_is_written(tmp_path):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")], batch_size=2)
    too_many = [
        {
            "value": f"v{i}.example.com",
            "entities": 1,
            "events": 1,
            "first_event": NOW,
            "last_event": NOW,
        }
        for i in range(3)
    ]
    eng.override = lambda sql: (
        too_many if "GROUP BY i.value" in sql and "dns_activity" in sql else None
    )
    with pytest.raises(TooManyRows):
        go(s, eng, intel)
    assert eng.rows("sighting") == []
    assert len(State(s.state_dir).doc["queue"]) == 1  # still waiting


def test_a_detail_row_limit_reached_is_an_error_and_nothing_is_written(tmp_path):
    s, eng, intel = job(
        tmp_path, [("domain", "bad.example.com")], max_entities=1, chunk_size=1, batch_size=2
    )
    eng.dns(NOW - timedelta(days=2), "bad.example.com")
    row = {
        "value": "bad.example.com",
        "entity": "x",
        "events": 1,
        "first_event": NOW,
        "last_event": NOW,
    }
    eng.override = lambda sql: (
        [row, {**row, "entity": "y"}] if "IN (" in sql and "dns_activity" in sql else None
    )
    with pytest.raises(TooManyRows):
        go(s, eng, intel)
    assert eng.rows("sighting") == []


class _Client:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def execute(self, sql, args=(), **kw):
        self.calls.append(kw)
        if self.fail:
            raise LakeError("the query ran past its deadline and was cancelled")
        return SimpleNamespace(rows=[])


def test_every_statement_is_sent_with_the_deadline():
    client = _Client()
    eng = Engine(client, deadline_s=300)
    eng.query("SELECT 1 AS n", {})
    eng.query("SELECT :a AS n", {"a": 1})
    assert [c["deadline"] for c in client.calls] == [300.0, 300.0]
    assert all(c["max_rows"] == ENGINE_MAX_ROWS for c in client.calls)
    with pytest.raises(RetroError):
        Engine(client, deadline_s=0)
    import inspect

    assert "deadline" not in inspect.signature(eng.query).parameters  # no way to leave it off


def test_a_statement_past_its_deadline_fails_the_run_and_leaves_the_batch_waiting(tmp_path, capsys):
    s, eng, intel = job(tmp_path, [("domain", "bad.example.com")])
    cfg = write_settings(tmp_path, retro={"max_entities": 3})
    eng.fail_on = '"readcat"."soc"'
    code = rcli.main(
        ["run", "--config", cfg],
        open_engine=lambda live, d: eng,
        open_intel=lambda st: intel,
        clock=Clock(),
    )
    assert code == 100 and "could not read" in capsys.readouterr().err
    q = State(s.state_dir).doc["queue"]
    assert len(q) == 1 and eng.rows("sighting") == []
    eng.fail_on = None
    assert go(s, eng, intel).sweep["batches_done"] == 1  # the next run does it


@pytest.mark.parametrize("key", sorted(CEILINGS))
def test_a_setting_above_its_ceiling_is_refused(tmp_path, key):
    ok = write_settings(tmp_path, retro={key: CEILINGS[key]})
    try:
        load_settings(ok)
    except RetroError as exc:  # a legal ceiling may still fail the budget check
        said = str(exc)
    else:
        said = ""
    assert "most it may be" not in said  # never the ceiling itself
    bad = write_settings(tmp_path, retro={key: CEILINGS[key] + 1})
    with pytest.raises(RetroError, match=f"retro.{key} is {CEILINGS[key] + 1}.*{CEILINGS[key]}"):
        load_settings(bad)
    least = 0 if key == "first_days" else 1  # no days back is the default of a first run
    for v in (least - 1, -1, "5", 1.5, True):
        with pytest.raises(RetroError):
            load_settings(write_settings(tmp_path, retro={key: v}))


def test_a_budget_smaller_than_one_batch_is_refused_at_load(tmp_path):
    need = max(
        worst_case(k, spans=5, batch_size=DEFAULTS["batch_size"], chunk_size=DEFAULTS["chunk_size"])
        for k in ("domain", "ip", "sha256", "url")
    )
    load_settings(write_settings(tmp_path, retro={"max_statements_per_run": need}))
    with pytest.raises(RetroError, match=rf"{need - 1}.*up to {need}"):
        load_settings(write_settings(tmp_path, retro={"max_statements_per_run": need - 1}))
    with pytest.raises(RetroError, match="below one batch"):
        load_settings(write_settings(tmp_path, retro={"max_indicators_per_day": 10}))


def test_the_unknown_keys_are_named_at_every_level(tmp_path):
    for over, word in (
        ({"retro": {"surprise": 1}}, "retro"),
        ({"surprise": 1}, "surprise"),
        (
            {
                "lake": {
                    "domain": "d",
                    "warehouse": "w",
                    "catalog": "c",
                    "credential_file": "f",
                    "x": 1,
                }
            },
            "lake",
        ),
    ):
        with pytest.raises(RetroError, match=word):
            load_settings(write_settings(tmp_path, **over))
    for bad in ("http://intel.example.com", "ftp://x"):
        with pytest.raises(RetroError, match="https"):
            load_settings(
                write_settings(
                    tmp_path,
                    intel={"url": bad, "key_file": "k", "ca_file": "c", "types": ["domain"]},
                )
            )


def test_the_summary_statement_is_one_select_per_hunt_and_never_holds_a_value():
    class L:
        sql_dialect = "json-text"

    for h in HUNTS:
        sql = summary_sql(h, lake=L(), event_catalog="r", indicator_catalog="w", batch_size=10)
        assert sql.startswith("SELECT") and "LIMIT 11" in sql and ":batch" in sql
    with pytest.raises(RetroError):
        summary_sql(HUNTS[0], lake=L(), event_catalog="r", indicator_catalog="w", batch_size=0)
