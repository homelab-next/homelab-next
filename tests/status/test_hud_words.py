# SPDX-License-Identifier: Apache-2.0
"""The HUD's words (``homelabnext.status.hud_words``): every figure is written with its name, its
unit, a state word with a shape, and what it means against its limit."""

from __future__ import annotations

import pytest
from status_helpers import T0, spec

from homelabnext.status import hud_words as W
from homelabnext.status import mapping
from homelabnext.status.model import STATES, iso
from homelabnext.status.products import threshold_state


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


@pytest.mark.parametrize("state", ["ok", "warn", "fail"])
def test_a_reading_without_a_value_is_never_compared_with_its_limit(state):
    s = _age_spec(warn_after_s=3600, fail_after_s=86400)
    limit = W.limit_of(s, {})
    row = {**_row(state, None), "summary": "kept on purpose, no backup policy"}
    r = W.reading(row, s, limit, None, now=T0)
    assert (r.meaning, r.sentence) == ("", "kept on purpose, no backup policy")
    assert W.meaning(state, 0, limit)  # a measured zero is a value


def test_only_a_warning_bound_and_only_a_fail_bound_are_worded():
    only_warn = W.limit_of(_age_spec(warn_after_s=3600), {})
    assert W.meaning("warn", 4000, only_warn) == "over the 1h 0m warning line"
    only_fail = W.limit_of(_age_spec(fail_after_s=3600), {})
    assert W.meaning("ok", 100, only_fail) == "inside the 1h 0m limit"


def test_a_below_direction_threshold_mirrors_the_words():
    s = spec("space", kind="poll-http-json", mapping={"query": "q", "thresholds": {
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
    s = spec("space", kind="poll-http-json", mapping={"query": "q", "thresholds": {"warn": 20}})
    limit = W.limit_of(s, {})
    assert limit.unit is None
    row = _row("warn", 31415, summary="space=31415", source="space")
    r = W.reading(row, s, limit, None, now=T0)
    assert r.value_text == "" and r.ratio is None
    assert r.sentence == r.meaning == "at or over its warning limit"
    for state, value, summary, said in (
        ("ok", 3, "space=3", "under its warning limit"),
        ("fail", 40, "", "at or over its limit"),
        ("ok", 3, "3 of them are old", "3 of them are old"),
        (
            "warn",
            30,
            "30 old job(s), 1 new job(s), 2 proxy(s)",
            "30 old jobs, 1 new job, 2 proxy(s) (at or over its warning limit)",
        ),
        ("fail", None, "no answer", "no answer"),  # nothing was measured: no comparison
        ("fail", None, "", "ACT"),
    ):
        row = _row(state, value, summary=summary, source="space")
        assert W.reading(row, s, limit, None, now=T0).sentence == said
    floor = W.Limit(None, warn=20.0, fail=10.0, below=True)
    assert [W._against(x, floor) for x in ("ok", "warn", "fail")] == [
        "above its warning limit", "at or below its warning limit", "at or below its limit"
    ]  # fmt: skip


@pytest.mark.parametrize(
    "item, words",
    [
        ("timer:disk_scan/run@host-a", "Disk scan run on host-a"),
        ("timer:restore_drill/drill@host-a", "Restore drill on host-a"),
        ("timer:risk_score/risk-score-run@host-a", "Risk score run on host-a"),
        ("timer:shop/hnx-shop-sweep.timer@host-a", "Shop sweep on host-a"),
        ("timer:status_hub/hub-pull@host-a", "Status hub pull on host-a"),
        ("timer:lake_writer/lake-writer@host-a@0a1b2c3d", "Lake writer on host-a"),
        ("timer:disk_scan/run@0a1b2c3d", "Disk scan run on 0a1b2c3d"),  # a host, not a digest
        ("shadow:close-old-cases", "Close old cases"),
        ("shadow:cti-schedule-cve", "CTI schedule CVE"),
        ("hnx-report-fresh.timer", "Report fresh"),
        ("web.example/health@0a1b2c3d", "web.example/health"),
        ("vm/12", "vm/12"),
        ("host-a/dev/sda", "host-a/dev/sda"),
    ],
)
def test_an_id_the_projects_own_tools_make_is_written_as_words(item, words):
    assert W.item_words(item) == words
    row = {"source": "s", "module": "m", "item": item, "summary": "x"}
    assert W.name_of(row, spec("s"), None, "Things") == f"Things: {words}"
    assert W.name_of(row, spec("s"), "Plain name", "Things") == "Things: Plain name"


@pytest.mark.parametrize("value, said", [("3", "under its warning limit"),
    ("20", "at or over its warning limit"), ("31", "at or over its limit")])  # fmt: skip
def test_a_querys_text_shows_neither_its_figure_nor_its_limit_twice(value, said):
    m = {"query": "q", "item": "node", "thresholds": {"warn": 20, "fail": 30}}
    s = spec("space", kind="poll-http-json", mapping=m)
    state, note = threshold_state(float(value), m["thresholds"])
    row = _row(state, float(value), summary=f"node=node-a: {value}{note}", source="space")
    assert W.reading(row, s, W.limit_of(s, {}), None, now=T0).sentence == said


def test_a_source_of_one_reading_is_called_by_its_title():
    s = spec("bill", kind="poll-http-json", mapping={"query": "q"})
    row = _row("ok", 1, summary="ok", source="bill", item="bill")
    r = W.reading(row, s, W.limit_of(s, {}), None, now=T0, title="The bill")
    assert r.name == "The bill"
    kw = {"n_sources": 1, "noun": "bills", "missing": (), "now": T0}
    assert W.group_words([r], [], **kw)[0] == "The bill: OK."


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
    s = spec("g", kind="poll-http-json", mapping={"query": "q", "thresholds": {"warn": value * 2}})
    assert W.limit_of(s, {"g": unit}).unit == unit
    assert W.value_text(value, None) == "" and W.value_text(None, unit) == ""
    assert W.value_text(float("nan"), unit) == "" and W.value_text(True, unit) == ""


@pytest.mark.parametrize("mapper", ["invariants-results", "job-last-run"])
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
    assert W.since_text(T0, iso(T0 - 3 * 86400)).startswith(f"since {iso(T0 - 3 * 86400)[:10]} ")
    assert W.since_text(T0, "") == "since an unknown time"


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


@pytest.mark.parametrize("kind", [*W._NAMES, "something-else", "metrics-alerts"])
def test_a_plain_name_for_the_item_is_never_dropped(kind):
    said = W.name_of(_row(), spec("lake-a", mapping={"builtin": kind}), "The first one")
    assert "The first one" in said


def test_group_sentences_follow_the_table():
    def r(name, state, value="", ratio=None, sentence=""):
        return W.Reading("k", "s", "i", state, name, value, "", sentence or name, "short", ratio,
                         "", "", "", "")  # fmt: skip

    ok = r("alpha", "ok", ratio=0.5, sentence="30m, under the limit")
    bad = r("beta", "warn", sentence="late")
    kw = {"n_sources": 2, "noun": "tables", "missing": (), "now": T0}
    assert W.group_words([], [], **kw) == ("Connected, but no data yet.", "no data yet")
    assert W.group_words([], [], **kw, empty="Nothing is wrong") == (
        "Nothing is wrong.", "nothing listed"
    )  # fmt: skip
    assert W.group_words([ok], [], **kw)[0] == "alpha: 30m, under the limit."
    assert W.group_words([ok, ok], [], **kw)[0] == (
        "Both tables are OK. Closest to its limit: alpha: 30m, under the limit."
    )
    assert W.group_words([r("a", "ok"), r("b", "ok")], [], **kw)[0] == "Both tables are OK."
    assert W.group_words([r("a", "ok")] * 3, [], **kw)[0] == "All 3 tables are OK."
    assert W.group_words([bad], [], **kw) == ("beta: late.", "1 of 1 needs attention")
    assert W.group_words([ok, bad, bad], [], **kw)[1] == "2 of 3 need attention"
    assert W.group_words([ok, bad], [], **kw) == (
        "1 of 2 tables needs attention. Worst: beta: late.", "1 of 2 needs attention"
    )  # fmt: skip
    s, short = W.group_words([ok], [("src", iso(T0 - 7200))], **kw)
    at = W.clock_text(iso(T0 - 7200))
    assert s == f"No fresh data from src since {at} (2h 0m ago). The other reading is OK."
    assert short == "cannot read 1 of 2"
    # never read is a different fact from gone quiet
    s, short = W.group_words([ok, bad], [("src", "")], **kw)
    assert s == "Not connected yet: src. 1 of 2 tables needs attention."
    assert short == "1 of 2 not connected"
    assert W.group_words([], [("a", ""), ("b", "")], **kw) == (
        "Not connected yet: a, b.", "not connected yet"
    )  # fmt: skip
    kw["missing"] = ("open cases",)
    assert W.group_words([ok, ok], [], **kw)[0].endswith(". Not counted here yet: open cases.")
    assert W.unmapped_words() == ("Not connected yet.", "not connected yet")
    assert W.unmapped_words("a feed.")[0] == "Not connected yet: a feed."


# ---------------------------------------------------------------- trend, normal range, spark
def _pts(values, step=300):
    return [(1_000_000 + i * step, float(v)) for i, v in enumerate(values)]


@pytest.mark.parametrize(
    "values, word",
    [
        ([1800] * 12, "steady"),
        ([1800, 1800, 1900, 1800, 1850, 1800, 1900, 1800], "steady"),
        ([1800, 1800, 6000, 12000, 20000, 30000, 38000, 40000], "rising"),
        ([40000, 38000, 30000, 20000, 12000, 6000, 1800, 1800], "falling"),
    ],
)
def test_trend_words_say_steady_rising_or_falling(values, word):
    limit = W.limit_of(_age_spec(warn_after_s=21600, fail_after_s=86400), {})
    text = W.trend_text(_pts(values), limit)
    assert text.startswith(f"{word} over the last ")
    assert (
        f"from {W.value_text(values[0], 'seconds')} to {W.value_text(values[-1], 'seconds')}, highest"
        in text
    )
    assert W.trend_text(_pts(values[:1]), limit) == ""  # one point is no trend
    assert W.trend_text(_pts(values), W.Limit(None)) == ""  # no unit, no figure


def test_a_trend_with_no_limit_is_judged_against_its_own_range():
    limit = W.Limit("count")
    assert W.trend_text(_pts([5] * 8), limit).startswith("steady")
    assert W.trend_text(_pts([1, 1, 2, 3, 5, 8, 9, 10]), limit).startswith("rising")


def test_the_spark_is_attributes_only_and_has_a_text_alternative():
    svg = W.spark(_pts([1, 3, 2, 5, 4]), 3.5, "warn", 'a "title" <b>')
    assert svg.startswith(
        '<svg class="sp warn" width="124" height="30" viewBox="0 0 124 30" role="img">'
    )
    assert "<title>a &quot;title&quot; &lt;b&gt;</title>" in svg
    assert svg.count("<polyline") == 1 and svg.count("<circle") == 1 and svg.count("<line") == 1
    assert "style=" not in svg and "<script" not in svg and "on" + "error" not in svg
    # a limit out of range draws no line; a hostile state is forced through the table
    assert "<line" not in W.spark(_pts([1, 3, 2]), 500.0, "ok")
    assert W.spark(_pts([1, 3]), None, 'x" onload="y').startswith('<svg class="sp unknown"')
    assert W.spark(_pts([1]), None, "ok") == ""
    assert "nan" not in W.spark(_pts([4, 4, 4]), 4.0, "ok")  # a flat series still draws


def test_an_ok_reading_past_its_warning_line_says_so_and_never_close_to():
    limit = W.Limit("count", 10000, 100000)
    said = W.meaning("ok", 18000, limit)
    assert (
        said
        == "over the 10000 items warning line, but its source reports it as OK (fails at 100000 items)"
    )
    assert "close to" not in said
    assert W.meaning("ok", 9000, limit).startswith("close to the 10000 items warning line")


# ---------------------------------------------------------------- a check that does not hold
TITLE = "Every disk has a spare"
COUNTED = "fail at 2026-01-01T00:00:00Z: [exit 1] count(x == 0) = {} (want eq 0)"


def _failed(summary, broken="{n} disk(s) without a spare", state="fail", item="X-01"):
    s = spec("checks", kind="poll-http-json", mapping={"builtin": "invariants-results"})
    row = _row(state, None, source="checks", item=item, summary=summary)
    return W.reading(row, s, W.Limit(None), None, now=T0, label=TITLE, broken=broken)


@pytest.mark.parametrize("n, words", [("3", "3 disks without"), ("1", "1 disk without")])
def test_a_failed_check_leads_with_what_is_wrong_and_its_name_stands_behind(n, words):
    r = _failed(COUNTED.format(n))
    assert (r.name, r.sentence) == (f"{words} a spare", f"Check: {TITLE} (X-01)")
    assert W.line_of(r) == f"{words} a spare. Check: {TITLE} (X-01)"


@pytest.mark.parametrize(
    "summary",
    [
        "fail: time() - max(exported) = 9000 (want max 7200)",  # its data is old: nothing counted
        "fail: count(seen) = 0 (want min 1)",
        "fail: rate(x) = 0.5 (want eq 0)",
        "fail: count(x) = 3 (want eq 1)",
        "fail: the disk list cannot be read",
    ],
)
def test_the_number_of_another_part_of_the_check_never_fills_the_words(summary):
    r = _failed(summary)
    assert r.name == f"Check failed: {TITLE} (X-01)" and "spare (X-01): " in W.line_of(r)
    assert "disks without" not in r.name + r.sentence


def test_a_check_with_no_words_of_its_own_says_that_it_failed():
    r = _failed(COUNTED.format(3), broken="")
    assert W.line_of(r) == f"Check failed: {TITLE} (X-01): 3 found, none expected"


def test_the_verdict_a_checks_own_tool_wrote_comes_first():
    r = _failed("fail: [exit 1] FAIL  m/feeds  2 of 9 feeds are silent: a, b", "", item="m/feeds")
    assert (r.name, r.sentence) == ("2 of 9 feeds are silent: a, b", f"Check: {TITLE} (m/feeds)")


@pytest.mark.parametrize("state", ["ok", "unknown", "stale"])
def test_only_a_failed_check_is_turned_round(state):
    assert _failed(COUNTED.format(3), state=state).name == f"{TITLE} (X-01)"


def test_a_missing_backup_says_where_it_is_missing():
    s = spec("copies", kind="poll-http-json", mapping={"builtin": "backup-snapshot-age"})
    row = _row("fail", None, source="copies", item="vm/101", summary=mapping.NO_COPY)
    said = {"now": T0, "label": "web-01", "place": "on the second store"}
    r = W.reading(row, s, W.Limit(None), None, **said)
    assert W.line_of(r) == (
        "newest backup of web-01 (vm/101): no backup copy exists yet on the second store"
    )
    old = W.reading({**row, "summary": "too old"}, s, W.Limit(None), None, **said)
    assert "second store" not in old.sentence
