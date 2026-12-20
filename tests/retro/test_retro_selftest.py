# SPDX-License-Identifier: Apache-2.0
"""The negative control: a planted indicator in the test table must be found, a value that was not
planted must not be, and a run whose control fails stops before it reads the platform."""

from __future__ import annotations

import inspect
import json
from datetime import timedelta

import pytest
from retro_rig import NOW, READ, WRITE, Clock, FakeEngine, FakeIntel, write_settings

from homelabnext.retro import cli as rcli
from homelabnext.retro import selftest as st
from homelabnext.retro.batch import summary_sql
from homelabnext.retro.indicators import Ignore
from homelabnext.retro.model import Indicator, RetroError
from homelabnext.retro.run import State, run_once
from homelabnext.retro.settings import load_settings
from homelabnext.retro.sweep import _params, plan_spans, sweep_sql
from homelabnext.retro.tables import Store

RUN = "20261218T120000Z"


def _go(eng=None, run=None, ignore=None):
    eng = eng or FakeEngine()
    store = Store(eng.query, write=WRITE, read=READ)
    res = st.self_test(store, run or eng.query, eng, now=NOW, run_id=RUN, ignore=ignore)
    return eng, res


def test_a_planted_indicator_in_the_test_table_is_found():
    _eng, res = _go()
    plant, _ = st.plant_values(RUN)
    assert res.ok and res.planted == plant and res.found == 1 and res.control_found == 0


def test_a_value_that_was_not_planted_is_not_found():
    eng, res = _go()
    _plant, control = st.plant_values(RUN)
    asked = [p for q, p in eng.statements if q.startswith("SELECT") and "GROUP BY" in q]
    assert any(control in map(str, p.values()) for p in asked)  # it was asked for
    assert res.control_found == 0 and res.found == 1  # and the table does not hold it


def test_a_sweep_that_finds_nothing_fails_the_self_test():
    eng = FakeEngine()
    _, res = _go(eng, run=lambda sql, params=None: [])
    assert not res.ok and res.found == 0 and "0 row" in res.detail


def test_a_sweep_that_matches_everything_fails_the_self_test():
    eng = FakeEngine()
    _plant, control = st.plant_values(RUN)

    def everything(sql, params=None):
        rows = eng.query(sql, params)
        if "GROUP BY i.value" in sql:  # the summary: the control is "found" too
            return [*rows, {**rows[0], "value": control}]
        return rows

    _, res = _go(eng, run=everything)
    assert not res.ok and res.control_found == 1


def test_the_self_test_uses_the_same_statement_builders_as_the_real_sweep():
    eng, _res = _go()
    plant, control = st.plant_values(RUN)
    reads = [(q, p) for q, p in eng.statements if q.startswith("SELECT")]
    assert len(reads) == 2
    since, until = plan_spans(NOW, 2, 2)[0]
    want_summary = summary_sql(
        st.HUNT, lake=eng, event_catalog=WRITE, indicator_catalog=WRITE, batch_size=2,
        namespace="retro",
    )  # fmt: skip
    want_detail = sweep_sql(st.HUNT, 2, lake=eng, catalog=WRITE, max_rows=2, namespace="retro")
    assert reads[0][0] == want_summary and reads[1][0] == want_detail
    assert reads[1][1] == _params(
        st.HUNT, [Indicator("domain", plant), Indicator("domain", control)], since, until
    )


def test_the_plant_is_upper_case_with_a_trailing_dot_and_is_still_found():
    eng = FakeEngine()
    seen = {}
    real = eng.query

    def spy(sql, params=None):
        if sql.startswith("INSERT") and "self_test" in sql:
            seen.update(params)
        return real(sql, params)

    store = Store(spy, write=WRITE, read=READ)
    res = st.self_test(store, eng.query, eng, now=NOW, run_id=RUN)
    plant, _ = st.plant_values(RUN)
    assert plant.upper() + "." in seen.values() and res.ok
    assert plant.upper() + "." != plant


def test_the_plant_and_its_indicator_rows_are_removed_afterwards():
    eng, res = _go()
    assert res.ok and eng.rows("self_test") == [] and eng.rows("indicator") == []
    _, bad = _go(FakeEngine(), run=lambda sql, params=None: [])
    eng2 = FakeEngine()
    _go(eng2, run=lambda sql, params=None: [])
    assert eng2.rows("self_test") == [] and eng2.rows("indicator") == []
    assert not bad.ok


def test_a_cleanup_failure_is_reported_and_does_not_turn_a_pass_into_a_fail():
    eng = FakeEngine()

    def flaky(sql, params=None):
        if sql.startswith("DELETE") and "run_id" in sql:
            raise RuntimeError("no")
        return eng.query(sql, params)

    store = Store(flaky, write=WRITE, read=READ)
    res = st.self_test(store, eng.query, eng, now=NOW, run_id=RUN)
    assert res.ok and "clean-up of the event failed" in res.detail


def test_the_plant_never_reaches_the_sighting_table(tmp_path):
    from homelabnext.retro.sweep import HUNTS

    eng, intel = FakeEngine(), FakeIntel()
    s = load_settings(write_settings(tmp_path))
    run_once(s, engine=eng, intel=intel, clock=Clock())
    assert eng.rows("sighting") == []
    assert not [q for q, _ in eng.statements if q.startswith("INSERT") and '"sighting"' in q]
    assert "self_test" not in {h.table for h in HUNTS}


def test_an_ignore_list_that_swallows_the_plant_is_a_settings_error_not_a_pass(tmp_path, capsys):
    with pytest.raises(RetroError, match="swallows"):
        _go(ignore=Ignore(domains=["retro-self-test.invalid"]))
    cfg = write_settings(tmp_path, retro={"ignore_domains": ["retro-self-test.invalid"]})
    code = rcli.main(
        ["self-test", "--config", cfg], open_engine=lambda live, d: FakeEngine(), clock=Clock()
    )
    assert code == 2 and "swallows" in capsys.readouterr().err


def test_run_stops_before_the_platform_when_the_self_test_fails(tmp_path, capsys):
    eng, intel = FakeEngine(), FakeIntel()
    intel.add("domain", 5, "a.example.com")
    eng.override = lambda sql: [] if "GROUP BY" in sql else None  # the sweep is broken
    cfg = write_settings(tmp_path)
    code = rcli.main(
        ["run", "--config", cfg, "--json"],
        open_engine=lambda live, d: eng,
        open_intel=lambda s: intel,
        clock=Clock(),
    )
    out = json.loads(capsys.readouterr().out)
    assert code == 3 and out["status"] == "self_test_failed" and out["self_test"]["ok"] is False
    assert intel.calls == []
    assert not (tmp_path / "state" / "state.json").exists()
    assert eng.rows("indicator") == [] and eng.rows("sighting") == []


def test_self_test_command_exit_codes(tmp_path, capsys):
    cfg = write_settings(tmp_path)
    eng = FakeEngine()
    ok = rcli.main(
        ["self-test", "--config", cfg, "--json"], open_engine=lambda live, d: eng, clock=Clock()
    )
    assert ok == 0 and json.loads(capsys.readouterr().out)["ok"] is True
    eng2 = FakeEngine()
    eng2.override = lambda sql: [] if "GROUP BY" in sql else None
    bad = rcli.main(["self-test", "--config", cfg], open_engine=lambda live, d: eng2, clock=Clock())
    assert bad == 3


def test_run_has_no_option_to_skip_the_self_test():
    sub = rcli._parser()._subparsers._group_actions[0].choices
    for name in ("run", "self-test"):
        opts = " ".join(sub[name]._option_string_actions)
        assert not any(w in opts for w in ("skip", "no-self", "force", "fast"))
    assert "skip" not in inspect.signature(run_once).parameters
    assert "skip" not in inspect.signature(rcli._job).parameters


def test_a_failed_run_leaves_the_state_untouched(tmp_path):
    eng, intel = FakeEngine(), FakeIntel()
    s = load_settings(write_settings(tmp_path))
    run_once(s, engine=eng, intel=intel, clock=Clock())  # first install
    before = (tmp_path / "state" / "state.json").read_text()
    intel.add("domain", 99, "late.example.com")
    eng.override = lambda sql: [] if "GROUP BY" in sql else None
    out = run_once(s, engine=eng, intel=intel, clock=Clock(NOW + timedelta(days=1)))
    assert out.status == "self_test_failed" and out.exit_code == 3
    assert (tmp_path / "state" / "state.json").read_text() == before
    assert State(s.state_dir).doc["queue"] == []
