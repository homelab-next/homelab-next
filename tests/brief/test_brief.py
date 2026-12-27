# SPDX-License-Identifier: Apache-2.0
"""``hnx brief``: what the daily document says, and what it refuses to say."""

from __future__ import annotations

import json

import pytest
from brief_rig import CAT, END, NOW, D, H, Lake, quiet_week, settings

from homelabnext import grounding
from homelabnext.brief import build, cli, store
from homelabnext.brief.settings import FiredConfig, SettingsError, settings_from
from homelabnext.brief.sources import FiredRow, FiredWindow, windows


def doc_of(lake, tmp_path, **extra):
    return cli.make_document(lake, settings(tmp_path, **extra), END, NOW)


def test_windows_are_eight_whole_days_newest_first():
    spans = windows(END)
    assert (
        len(spans) == 8 and spans[0] == (END - D, END) and spans[-1] == (END - 8 * D, END - 7 * D)
    )


def test_every_statement_is_bounded_in_time_and_binds_its_values(tmp_path):
    lake = quiet_week()
    doc_of(lake, tmp_path)
    assert len(lake.statements) == 25  # and one for the alerts
    for sql, params in lake.statements:
        assert ">= :since" in sql and "< :until" in sql and {"since", "until"} <= set(params)
        assert "SELECT *" not in sql
    assert all("LIMIT" in sql for sql, _ in lake.statements if "GROUP BY" in sql)


def test_one_rule_on_two_hosts_is_one_chronic_row(tmp_path):
    doc = doc_of(quiet_week(), tmp_path)
    fired = doc["sections"]["fired"]
    assert fired["status"] == "ok" and fired["history_days"] == 7
    [row] = fired["rows"]
    assert (row["hosts"], row["host"], row["count_24h"], row["count_8d"]) == (2, "", 2, 16)
    assert (row["reading"], row["trend"], row["days_seen"]) == ("chronic", "steady", 8)
    assert doc["needs_you"] == []
    assert not store.validate(doc)


@pytest.mark.parametrize(
    ("earlier_days", "today", "per_day", "reading", "trend"),
    [
        (0, 1, 0, "new", ""),
        (2, 1, 1, "recurring", "rising"),
        (7, 9, 1, "chronic", "rising"),
        (7, 1, 4, "chronic", "falling"),
    ],
)
def test_reading_and_trend(earlier_days, today, per_day, reading, trend):
    def window(rows):
        return FiredWindow(tuple(rows), 1, END)  # one finding below the bar: the day holds data

    def row(n):
        return FiredRow("host-a", "siem", "r", n, 3, END - H, END - H, ("T1110",), "t")

    per = [window([row(today)])]
    per += [window([row(per_day)] if i < earlier_days else []) for i in range(7)]
    [out] = build.fired_section(per, END, FiredConfig())["rows"]
    assert (out["reading"], out["trend"]) == (reading, trend)


def test_without_an_earlier_day_of_data_nothing_is_called_new(tmp_path):
    lake = Lake()
    lake.finding("host-a", END - H, sev=4)
    lake.sent("host-a", END - H)
    doc = doc_of(lake, tmp_path)
    [row] = doc["sections"]["fired"]["rows"]
    assert row["reading"] == "unknown"
    assert [i["kind"] for i in doc["needs_you"]] == []


def test_a_new_high_alert_needs_a_person(tmp_path):
    lake = quiet_week()
    lake.finding("host-a", END - H, rule="rule-new", sev=4)
    doc = doc_of(lake, tmp_path)
    assert doc["sections"]["fired"]["rows"][0]["reading"] == "new"
    assert [i["kind"] for i in doc["needs_you"]] == ["new-high"]


def test_an_empty_lake_is_said_as_empty_never_as_quiet(tmp_path):
    doc = doc_of(Lake(), tmp_path)
    assert doc["sections"]["fired"]["status"] == "empty"
    assert doc["sections"]["blind_spots"]["status"] == "empty"
    assert "not the same as a quiet day" in doc["summary"]["text"]
    assert [i["kind"] for i in doc["needs_you"]] == ["section-empty", "section-empty"]


def test_findings_that_stopped_hours_ago_are_stale(tmp_path):
    lake = Lake()
    lake.finding("host-a", END - 20 * H)
    doc = doc_of(lake, tmp_path)
    assert doc["sections"]["fired"]["status"] == "stale"
    assert doc["sections"]["fired"]["newest"] == "2026-03-09T16:00:00Z"
    assert "newest finding in the lake is from 2026-03-09 16:00 UTC" in doc["summary"]["text"]


def test_findings_below_the_bar_are_counted_not_shown(tmp_path):
    lake = quiet_week()
    lake.finding("host-a", END - H, rule="low", sev=1, n=3)
    fired = doc_of(lake, tmp_path)["sections"]["fired"]
    assert fired["left_out"] == 3 and len(fired["rows"]) == 1


def test_a_sender_seen_this_week_and_not_today_is_silent(tmp_path):
    lake = quiet_week()
    lake.sent("host-gone", END - 3 * D)
    doc = doc_of(lake, tmp_path)
    blind = doc["sections"]["blind_spots"]
    assert blind["silent"] == [{"name": "host-gone", "last_seen": "2026-03-07T12:00:00Z"}]
    assert (blind["seen_24h"], blind["seen_week"]) == (2, 3)
    assert [i["kind"] for i in doc["needs_you"]] == ["silent-hosts"]


def test_a_failed_read_fails_its_section_only_and_says_no_address(tmp_path):
    lake = quiet_week()
    lake.fail = "raw_archive"
    doc = doc_of(lake, tmp_path)
    blind = doc["sections"]["blind_spots"]
    assert blind["status"] == "failed" and "engine.example.com" not in json.dumps(doc)
    assert doc["sections"]["fired"]["status"] == "ok"
    assert doc["needs_you"][0]["kind"] == "section-failed"
    assert not store.validate(doc)


def test_hitting_the_row_limit_is_an_error_never_a_short_answer(tmp_path):
    lake = quiet_week()
    lake.finding("host-c", END - H, rule="rule-2")
    doc = doc_of(lake, tmp_path, fired={"max_rows": 2})
    assert doc["sections"]["fired"]["status"] == "failed"


def test_sections_with_no_source_say_so_and_carry_nothing(tmp_path):
    sections = doc_of(quiet_week(), tmp_path)["sections"]
    for name in ("wild", "cases", "honeypot", "agents"):
        assert sections[name] == {"status": "no_source"}


def test_every_text_block_says_who_wrote_it(tmp_path):
    doc = doc_of(quiet_week(), tmp_path, blind_spots={"not_covered": ["Router logs are plain."]})
    assert doc["summary"]["written_by"] == {"source": "code", "producer": "hnx.brief", "why": []}
    [line] = doc["sections"]["blind_spots"]["not_covered"]
    assert line["written_by"]["source"] == "human"
    # a model-written block that does not name its model is refused by the schema
    doc["summary"]["written_by"] = {"source": "model", "producer": "x", "why": []}
    assert store.validate(doc)


def test_the_generated_text_cites_no_indicator_that_is_not_in_the_data(tmp_path):
    lake = quiet_week()
    lake.sent("host-gone", END - 3 * D)
    doc = doc_of(lake, tmp_path)
    words = " ".join([doc["summary"]["text"], *(i["text"] for i in doc["needs_you"])])
    assert grounding.check(words, json.dumps(doc["sections"])).outcome in ("grounded", "no-claims")


def cfg_file(tmp_path, **extra):
    path = tmp_path / "brief.json"
    path.write_text(
        json.dumps(
            {
                "lake": {"domain": "lake.example.com", "warehouse": "house", "catalog": CAT,
                         "credential_file": str(tmp_path / "password")},
                "state_dir": str(tmp_path / "state"),
                **extra,
            }
        )
    )  # fmt: skip
    return str(path)


def run(tmp_path, lake, *args):
    return cli.main(
        [*args, "--config", cfg_file(tmp_path)], open_lake=lambda _s: lake, clock=lambda: NOW
    )


def test_write_show_and_a_second_write_changes_nothing(tmp_path, capsys):
    lake = quiet_week()
    assert run(tmp_path, lake, "write") == 0
    path = tmp_path / "state/briefs/2026-03-10.json"
    first = path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o640
    lake.finding("host-a", END - H, rule="late", sev=5)
    assert run(tmp_path, lake, "write") == 0 and path.read_bytes() == first
    assert run(tmp_path, lake, "write", "--replace") == 0 and path.read_bytes() != first
    assert run(tmp_path, lake, "show") == 0
    assert "Daily brief 2026-03-10" in capsys.readouterr().out
    assert [p.name for p in path.parent.iterdir()] == ["2026-03-10.json"]


def test_the_exit_codes(tmp_path, capsys):
    lake = quiet_week()
    lake.fail = "detection_finding"
    assert run(tmp_path, lake, "write") == 1  # written, and it says what failed
    assert store.dates(tmp_path / "state/briefs") == ["2026-03-10"]
    assert run(tmp_path, lake, "write", "--date", "2026-04-01") == 2  # not ended yet
    assert cli.main(["check", "--config", str(tmp_path / "missing.yml")]) == 2
    capsys.readouterr()


def test_before_the_window_ends_the_brief_is_the_day_before():
    assert cli.window_end(END - H, 12) == END - D
    assert cli.window_end(END, 12) == END


def test_a_missing_or_broken_file_is_a_brief_error(tmp_path):
    with pytest.raises(store.BriefError):
        store.read(tmp_path, "2026-01-01")
    (tmp_path / "2026-01-01.json").write_text("{")
    with pytest.raises(store.BriefError):
        store.read(tmp_path, "2026-01-01")
    with pytest.raises(store.BriefError):
        store.read(tmp_path, "../etc")


@pytest.mark.parametrize(
    "change",
    [{"nope": 1}, {"fired": {"bar": 9}}, {"blind_spots": {"not_covered": [1]}},
     {"state_dir": "relative"}],
)  # fmt: skip
def test_settings_are_strict(tmp_path, change):
    with pytest.raises(SettingsError):
        settings_from(
            {
                "lake": {"domain": "d", "warehouse": "w", "catalog": "c", "credential_file": "/p"},
                "state_dir": str(tmp_path),
                **change,
            }
        )


def test_no_title_of_a_private_host_reaches_the_brief(tmp_path):
    lake = quiet_week()
    lake.finding("Host-P", END - H, rule="mine", title="a path on my own machine")
    lake.finding("host-a", END - H, rule="shared", title="shared title")
    lake.finding("host-p", END - H, rule="shared", title="a private title")
    doc = doc_of(lake, tmp_path, fired={"private_hosts": ["host-p"]})
    titles = {r["rule"]: r["title"] for r in doc["sections"]["fired"]["rows"]}
    assert titles["siem:mine"] == "Title withheld by the setting fired.private_hosts"
    assert titles["siem:shared"] == "shared title"
    assert "my own machine" not in json.dumps(doc) and "private title" not in json.dumps(doc)


def test_a_new_high_alert_cut_from_the_list_still_needs_a_person(tmp_path):
    lake = quiet_week()
    for i in range(8):
        lake.finding("host-a", END - i * D - H, rule="always-critical", sev=5)
    lake.finding("host-a", END - H, rule="new-high", sev=4)
    doc = doc_of(lake, tmp_path, fired={"show": 1})
    assert [r["rule"] for r in doc["sections"]["fired"]["rows"]] == ["siem:always-critical"]
    assert [i["kind"] for i in doc["needs_you"]] == ["new-high"]


def test_a_raw_archive_that_stopped_is_stale_never_all_reporting(tmp_path):
    lake = Lake()
    for i in range(8):
        lake.sent("host-a", END - i * D - 23 * H)
    doc = doc_of(lake, tmp_path)
    assert doc["sections"]["blind_spots"]["status"] == "stale"
    assert "Nothing has arrived from any sender since 2026-03-09 13:00" in doc["summary"]["text"]
    assert not store.validate(doc)


def test_a_brief_with_a_failed_source_is_written_again(tmp_path, capsys):
    lake = quiet_week()
    lake.fail = "raw_archive"
    assert run(tmp_path, lake, "write") == 1
    assert run(tmp_path, lake, "write") == 1  # still failing: never a quiet success
    lake.fail = ""
    assert run(tmp_path, lake, "write") == 0
    doc = store.read(tmp_path / "state/briefs", "2026-03-10")
    assert doc["sections"]["blind_spots"]["status"] == "ok"
    capsys.readouterr()


def test_the_namespace_setting_names_the_tables_read(tmp_path):
    lake = quiet_week()
    conf = settings(tmp_path)
    object.__setattr__(conf, "lake", {**conf.lake, "namespace": "other"})
    cli.make_document(lake, conf, END, NOW)
    assert all(f'"{CAT}"."other".' in sql for sql, _ in lake.statements)
