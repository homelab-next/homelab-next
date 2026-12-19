# SPDX-License-Identifier: Apache-2.0
"""The HUD's words (``homelabnext.status.hud_words``): every figure is written with its name, its
unit, a state word with a shape, and what it means against its limit."""

from __future__ import annotations

import pytest
from status_helpers import T0, spec

from homelabnext.status import hud_words as W
from homelabnext.status import mapping
from homelabnext.status.model import STATES, iso


def _age_spec(**m):
    return spec("lake-a", kind="poll-http-json", mapping={"builtin": "table-snapshot-age", **m})


def _row(state="ok", value=1800, **kw):
    t = iso(T0)
    row = {"source": "lake-a", "module": "lake", "item": "alpha", "state": state, "summary": "s",
           "observed_at": t, "expires_at": iso(T0 + 600), "value": value, "reported_state": state,
           "history": [[t, state]]}  # fmt: skip
    row.update(kw)
    return row


def test_every_state_has_a_word_and_a_shape_and_unknown_is_never_ok():
    assert set(W.WORD) == set(W.SHAPE) == set(STATES)
    assert W.WORD["unknown"] == W.WORD["stale"] == "UNKNOWN" != W.WORD["ok"]
    assert W.SHAPE["unknown"] == W.SHAPE["stale"] == "?"
    assert len({W.SHAPE[s] for s in ("ok", "warn", "fail", "unknown")}) == 4
    assert W.state_html("not-a-state") == '<span class="s unknown">? UNKNOWN</span>'
    assert W.state_html('ok" onclick="x') == '<span class="s unknown">? UNKNOWN</span>'


@pytest.mark.parametrize(
    "state, value, phrase",
    [
        ("ok", 1800, "well under the 6h 0m warning line (fails at 1d 0h)"),
        ("ok", 15000, "under the 6h 0m warning line (fails at 1d 0h)"),
        ("ok", 20000, "close to the 6h 0m warning line (fails at 1d 0h)"),
        ("warn", 25000, "over the 6h 0m warning line; fails at 1d 0h"),
        ("fail", 90000, "over the 1d 0h limit"),
    ],
)
def test_an_age_reading_is_written_with_its_unit_and_its_limit(state, value, phrase):
    s = _age_spec(warn_after_s=21600, fail_after_s=86400)
    limit = W.limit_of(s, {})
    r = W.reading(_row(state, value), s, limit, None, now=T0)
    assert r.meaning == phrase
    assert r.value_text == mapping.age_text(value)
    assert r.sentence == f"{r.value_text}, {phrase}"
    assert r.name == "newest data in alpha"


def test_only_a_warning_bound_and_only_a_fail_bound_are_worded():
    only_warn = W.limit_of(_age_spec(warn_after_s=3600), {})
    assert W.meaning("warn", 4000, only_warn) == "over the 1h 0m warning line"
    only_fail = W.limit_of(_age_spec(fail_after_s=3600), {})
    assert W.meaning("ok", 100, only_fail) == "inside the 1h 0m limit"


def test_a_below_direction_threshold_mirrors_the_words():
    s = spec("space", kind="poll-prometheus", mapping={"query": "q", "thresholds": {
        "warn": 20, "fail": 10, "direction": "below"}})  # fmt: skip
    limit = W.limit_of(s, {"space": "percent"})
    assert limit.below and (limit.warn, limit.fail) == (20, 10)
    assert W.meaning("ok", 50, limit) == "above the 20 % warning floor (fails at or below 10 %)"
    assert (
        W.meaning("warn", 15, limit) == "at or below the 20 % warning floor; fails at or below 10 %"
    )
    assert W.meaning("fail", 5, limit) == "at or below the 10 % floor"
    assert "over" not in W.limit_text(limit) and "at or below" in W.limit_text(limit)


def test_a_value_with_no_declared_unit_shows_no_figure():
    s = spec("space", kind="poll-prometheus", mapping={"query": "q", "thresholds": {"warn": 20}})
    limit = W.limit_of(s, {})
    assert limit.unit is None
    row = _row("warn", 31415, summary="space=31415", source="space")
    r = W.reading(row, s, limit, None, now=T0)
    assert r.value_text == "" and r.ratio is None
    assert r.sentence == "space=31415 (unit not declared)"
    assert "unit not declared" in r.meaning


@pytest.mark.parametrize(
    "unit, value, text",
    [
        ("seconds", 3900, "1h 5m"),
        ("count", 3, "3 items"),
        ("count", 1, "1 item"),
        ("percent", 41.5, "41.5 %"),
        ("celsius", 40, "40 °C"),
        ("watts", 93, "93 W"),
        ("bytes", 1_500_000_000, "1.5 GB"),
    ],
)
def test_a_declared_unit_formats_the_value(unit, value, text):
    assert W.value_text(value, unit) == text
    s = spec("g", kind="poll-prometheus", mapping={"query": "q", "thresholds": {"warn": value * 2}})
    assert W.limit_of(s, {"g": unit}).unit == unit
    assert W.value_text(value, None) == "" and W.value_text(None, unit) == ""
    assert W.value_text(float("nan"), unit) == "" and W.value_text(True, unit) == ""


@pytest.mark.parametrize("mapper", ["invariants-results", "prometheus-alerts", "job-last-run"])
def test_a_mapper_with_no_limit_says_nothing_about_limits(mapper):
    s = spec("rule", mapping={"builtin": mapper})
    limit = W.limit_of(s, {})
    assert limit.rule == "" and W.meaning("ok", None, limit) == "" and W.limit_text(limit) == ""
    r = W.reading(_row("ok", None, source="rule", summary="all pass"), s, limit, None, now=T0)
    assert r.sentence == "all pass" and "limit" not in r.sentence


def test_a_queue_says_what_makes_it_warn():
    s = spec("q", mapping={"builtin": "orchestrator-queue", "warn_after_s": 3600})
    limit = W.limit_of(s, {})
    r = W.reading(_row("ok", 4, source="q"), s, limit, None, now=T0)
    assert r.sentence == "4 items, warns when the oldest has waited over 1h 0m"


def test_no_limit_means_nothing_is_said_about_limits():
    assert W.meaning("ok", 3, W.Limit("count")) == "" and W.limit_text(W.Limit(None)) == ""
    r = W.reading(
        _row("ok", 3, source="x", summary="3 here"), None, W.limit_of(None, {}), None, now=T0
    )
    assert r.meaning == "" and r.value_text == "" and r.sentence == "3 here"
    seen = W.reading(_row("ok", 3, source="x"), _age_spec(), W.Limit("count"), None, now=T0)
    assert seen.sentence == "3 items" and "limit" not in seen.short.replace("reads", "")


def test_a_silent_reading_never_shows_its_last_value_and_says_since_when():
    s = _age_spec(warn_after_s=21600)
    stale = _row("stale", 1800, reported_state="ok", expires_at=iso(T0 - 3 * 3600 - 600))
    r = W.reading(stale, s, W.limit_of(s, {}), None, now=T0)
    assert r.value_text == "" and "1800" not in r.sentence
    assert r.sentence.startswith("The hub has not been able to read this since ")
    assert "3h 10m ago" in r.sentence and r.sentence.count("Z") == 1
    never = W.reading(
        _row("unknown", None, summary="never read"), s, W.limit_of(s, {}), None, now=T0
    )
    assert never.sentence == "never read" and never.value_text == ""


def test_since_is_the_last_change_into_the_current_state():
    row = _row("warn", history=[["2026-09-21T01:00:00Z", "ok"], ["2026-09-21T05:00:00Z", "warn"]],
               reported_state="warn", observed_at="2026-09-21T13:00:00Z")  # fmt: skip
    assert W.since(row) == "2026-09-21T05:00:00Z"
    assert W.since({**row, "history": []}) == "2026-09-21T13:00:00Z"
    stale = {**row, "state": "stale", "expires_at": "2026-09-21T12:00:00Z"}
    assert W.since(stale) == "2026-09-21T12:00:00Z"
    assert W.since_text(T0, "2026-09-21T12:03:20Z") == "since 12:03Z (2h 10m ago)"


def test_drill_defaults_come_from_the_mapper_constants():
    s = spec("drill", mapping={"builtin": "drill-records"})
    limit = W.limit_of(s, {})
    assert (limit.warn, limit.fail) == (mapping.DRILL_WARN_AFTER_S, mapping.DRILL_FAIL_AFTER_S)
    own = W.limit_of(spec("drill", mapping={"builtin": "drill-records", "warn_after_s": 5}), {})
    assert (own.warn, own.fail) == (5, mapping.DRILL_FAIL_AFTER_S)


@pytest.mark.parametrize(
    "kind, name",
    [
        ("table-snapshot-age", "newest data in alpha"),
        ("backup-snapshot-age", "newest backup of alpha"),
        ("drill-records", "last proven restore of alpha"),
        ("job-last-run", "scheduled job alpha"),
        ("invariants-results", "check alpha"),
        ("something-else", "lake / alpha"),
    ],
)
def test_a_name_is_a_fixed_phrase_per_mapper_kind(kind, name):
    assert W.name_of(_row(), spec("lake-a", mapping={"builtin": kind})) == name


def test_group_sentences_follow_the_table():
    def r(name, state, value="", ratio=None, sentence=""):
        return W.Reading("k", "s", "i", state, name, value, "", sentence or name, "short", ratio,
                         "", "", "", "")  # fmt: skip

    ok = r("alpha", "ok", ratio=0.5, sentence="30m, under the limit")
    bad = r("beta", "warn", sentence="late")
    kw = {"n_sources": 2, "noun": "tables", "missing": (), "now": T0}
    assert W.group_words([], [], **kw) == ("No reading yet.", "no reading yet")
    assert W.group_words([ok], [], **kw)[0] == "alpha: 30m, under the limit."
    assert W.group_words([ok, ok], [], **kw)[0] == (
        "All 2 tables are OK. Closest to its limit: alpha: 30m, under the limit."
    )
    assert W.group_words([r("a", "ok"), r("b", "ok")], [], **kw)[0] == "All 2 tables are OK."
    assert W.group_words([ok, bad], [], **kw) == (
        "1 of 2 tables need attention. Worst: beta: late.", "1 of 2 need attention"
    )  # fmt: skip
    s, short = W.group_words([ok], [("src", iso(T0 - 7200))], **kw)
    assert s == "The hub cannot read 1 of 2 sources here; the oldest silence began 2h 0m ago."
    assert short == "cannot read 1 of 2"
    kw["missing"] = ("open cases",)
    assert W.group_words([ok, ok], [], **kw)[0].endswith("; open cases: no source yet.")
    assert W.unmapped_words() == ("no source yet", "no source yet")
