# SPDX-License-Identifier: Apache-2.0
"""The risk ledger: a replaced span, one transaction, a cursor that only moves with its rows."""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.risk.ledger import Ledger, LedgerError
from homelabnext.risk.model import Coverage, Observation, Score, Sight

T0 = datetime(2026, 3, 1, 0, tzinfo=UTC)
H = timedelta(hours=1)
SRC = "lake:detection_finding"


def ob(entity="host-a", rule="p:r1", hour=0, count=1, severity=2, techniques=(), title="t"):
    h = T0 + hour * H
    return Observation(
        entity, rule, h, count, severity, h + timedelta(minutes=5), h + timedelta(minutes=9),
        tuple(techniques), title,
    )  # fmt: skip


@pytest.fixture
def ledger(tmp_path):
    return Ledger(tmp_path / "ledger.db")


def store(ledger, obs, start=0, end=6, cursor=None, source=SRC):
    return ledger.store_span(
        source, T0 + start * H, T0 + end * H, obs, T0 + (cursor or end) * H, at=T0 + 10 * H
    )


def rows(ledger, **kw):
    return ledger.observations(since=T0, until=T0 + 100 * H, **kw)


def test_same_span_stored_twice_leaves_the_same_rows(ledger):
    obs = [ob(hour=1, count=3, techniques=("T1059", "T1003")), ob("host-b", hour=2)]
    store(ledger, obs)
    first = rows(ledger)
    store(ledger, obs)
    assert rows(ledger) == first
    assert len(first) == 2
    assert first[0].techniques == ("T1003", "T1059")


def test_a_bucket_that_vanished_on_reread_is_gone(ledger):
    store(ledger, [ob(hour=1), ob("host-b", hour=2)])
    store(ledger, [ob(hour=1)])
    assert [o.entity for o in rows(ledger)] == ["host-a"]


def test_a_reread_replaces_the_values(ledger):
    store(ledger, [ob(hour=1, count=1)])
    store(ledger, [ob(hour=1, count=7, severity=4)])
    (o,) = rows(ledger)
    assert (o.count, o.severity) == (7, 4)


def test_other_spans_and_other_sources_are_left_alone(ledger):
    store(ledger, [ob(hour=1)], 0, 6)
    store(ledger, [ob(hour=7)], 6, 12)
    store(ledger, [ob("host-c", hour=2)], 0, 6, source="other")
    store(ledger, [], 0, 6)  # this source's first span is now empty
    assert sorted((o.entity, (o.hour - T0) // H) for o in rows(ledger)) == [
        ("host-a", 7),
        ("host-c", 2),
    ]


def test_an_error_in_the_middle_keeps_old_rows_and_old_cursor(ledger):
    store(ledger, [ob(hour=1), ob(hour=2)], cursor=6)
    before, cur = rows(ledger), ledger.cursor(SRC)

    def half():
        yield ob("host-z", hour=3)
        raise RuntimeError("the read broke")

    with pytest.raises(RuntimeError):
        store(ledger, half(), cursor=12, end=12)
    assert rows(ledger) == before
    assert ledger.cursor(SRC) == cur


def test_a_duplicate_bucket_in_one_batch_rolls_everything_back(ledger):
    store(ledger, [ob(hour=1)])
    with pytest.raises(Exception, match="UNIQUE"):
        store(ledger, [ob(hour=3), ob(hour=3)])
    assert [(o.hour - T0) // H for o in rows(ledger)] == [1]


def test_an_observation_outside_the_span_is_refused_and_nothing_changes(ledger):
    store(ledger, [ob(hour=1)])
    with pytest.raises(ValueError, match="outside the span"):
        store(ledger, [ob(hour=9)], 0, 6)
    assert len(rows(ledger)) == 1


def test_survives_close_and_reopen(tmp_path):
    path = tmp_path / "l.db"
    a = Ledger(path)
    store(a, [ob(hour=1, title="a title")], cursor=5)
    a.add_run(T0, T0 + H, {"k": 1})
    del a
    b = Ledger(path)
    (o,) = rows(b)
    assert o.title == "a title"
    assert b.cursor(SRC).position == T0 + 5 * H
    assert b.runs()[0][3] == {"k": 1}


def test_a_zoneless_time_is_refused(ledger):
    naive = datetime(2026, 3, 1, 0)
    with pytest.raises(ValueError, match="without a zone"):
        ledger.store_span(SRC, naive, T0 + 6 * H, [], T0, at=T0)
    with pytest.raises(ValueError, match="without a zone"):
        ledger.store_span(SRC, T0, T0 + 6 * H, [], naive, at=T0)
    with pytest.raises(ValueError, match="without a zone"):
        ledger.observations(since=naive, until=T0)
    with pytest.raises(ValueError, match="without a zone"):
        ledger.prune(naive)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_the_file_is_mode_0600(tmp_path):
    path = tmp_path / "sub" / "l.db"
    led = Ledger(path)
    store(led, [ob()])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with led.lock():
        assert stat.S_IMODE(path.with_name("l.db.lock").stat().st_mode) == 0o600


def test_an_existing_loose_file_is_tightened(tmp_path):
    path = tmp_path / "l.db"
    path.touch()
    path.chmod(0o644)
    Ledger(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_second_lock_holder_is_refused_without_waiting(ledger, tmp_path):
    other = Ledger(ledger.path)
    with ledger.lock() as got:
        assert got is True
        with other.lock() as second:
            assert second is False
    with other.lock() as again:  # released
        assert again is True


def test_the_cursor_moves_with_the_rows_and_a_failure_leaves_it(ledger):
    assert ledger.cursor(SRC).position is None
    ledger.record_failure(SRC, "boom " * 400)
    c = ledger.cursor(SRC)
    assert (c.position, c.failures, len(c.last_error)) == (None, 1, 500)
    store(ledger, [ob(hour=1)], cursor=6)
    c = ledger.cursor(SRC)
    assert (c.position, c.failures, c.last_error) == (T0 + 6 * H, 0, "")
    assert c.last_success == T0 + 10 * H
    ledger.record_failure(SRC, "x")
    ledger.record_failure(SRC, "y")
    c = ledger.cursor(SRC)
    assert (c.position, c.failures, c.last_error) == (T0 + 6 * H, 2, "y")


def test_entities_and_filters(ledger):
    store(ledger, [ob("host-b", hour=1), ob("host-a", hour=2), ob("host-a", "p:r2", hour=3)])
    assert ledger.entities(since=T0, until=T0 + 100 * H) == ["host-a", "host-b"]
    assert ledger.entities(since=T0 + 2 * H, until=T0 + 3 * H) == ["host-a"]
    assert len(rows(ledger, entity="host-a")) == 2
    assert len(ledger.observations("host-a", since=T0 + 3 * H, until=T0 + 4 * H)) == 1


def test_snapshots_keep_the_newest_and_never_a_non_number(ledger):
    def score(entity, at, value, breadth=1):
        return Score(entity, 168, T0 + at * H, value, breadth, 1.0, ())

    ledger.add_snapshots(
        [score("host-a", 1, 10), score("host-a", 2, 30, 2), score("host-b", 2, 50)]
    )
    assert [(s.entity, s.value, s.breadth) for s in ledger.latest_snapshots()] == [
        ("host-b", 50.0, 1),
        ("host-a", 30.0, 2),
    ]
    assert ledger.latest_snapshots(window_hours=24) == []
    with pytest.raises(ValueError, match="finite"):
        ledger.add_snapshots([score("host-c", 3, float("nan"))])
    assert "host-c" not in {s.entity for s in ledger.latest_snapshots()}


def test_coverage_of_the_newest_run(ledger):
    r1 = ledger.add_run(T0, T0 + H, {})
    ledger.add_coverage(r1, [Coverage("host-a", Sight.SEEN, T0, "")])
    r2 = ledger.add_run(T0 + H, T0 + 2 * H, {})
    ledger.add_coverage(
        r2,
        [
            Coverage("host-b", Sight.DARK, None, "no row for 3 days"),
            Coverage("host-a", Sight.SEEN, T0 + H),
        ],
    )
    got = ledger.latest_coverage()
    assert [(c.entity, c.sight, c.newest) for c in got] == [
        ("host-a", Sight.SEEN, T0 + H),
        ("host-b", Sight.DARK, None),
    ]
    assert not got[1].scored


def test_prune_keeps_35_days_of_observations_and_90_of_the_rest(ledger):
    now = T0 + timedelta(days=100)

    def at(days_ago):
        return now - timedelta(days=days_ago)

    def o(days_ago, entity):
        h = at(days_ago).replace(minute=0)
        return Observation(entity, "p:r", h, 1, 2, h, h)

    ledger.store_span(SRC, at(200), now, [o(36, "old"), o(34, "new")], now, at=now)
    ledger.add_snapshots(
        [Score("old", 168, at(91), 1.0, 1, 1.0, ()), Score("new", 168, at(89), 1.0, 1, 1.0, ())]
    )
    old_run = ledger.add_run(at(92), at(92), {})
    ledger.add_coverage(old_run, [Coverage("old", Sight.SEEN, None)])
    new_run = ledger.add_run(at(1), at(1), {})
    ledger.add_coverage(new_run, [Coverage("new", Sight.SEEN, None)])
    assert ledger.prune(now) == {"observations": 1, "snapshots": 1, "runs": 1}
    assert [o.entity for o in ledger.observations(since=at(300), until=now)] == ["new"]
    assert [s.entity for s in ledger.latest_snapshots()] == ["new"]
    assert [r[0] for r in ledger.runs()] == [new_run]
    assert [c.entity for c in ledger.latest_coverage()] == ["new"]


def test_a_ledger_of_another_version_is_refused(tmp_path):
    path = tmp_path / "l.db"
    Ledger(path)
    import sqlite3

    db = sqlite3.connect(path)
    db.execute("UPDATE schema_version SET version = 99")
    db.commit()
    db.close()
    with pytest.raises(LedgerError, match="99"):
        Ledger(path)
