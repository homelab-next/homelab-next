# SPDX-License-Identifier: Apache-2.0
"""The What changed page: one card per run, and every gap in the record said in words."""

from __future__ import annotations

import datetime as dt
import json
import os

import pytest

from homelabnext.status import changes
from homelabnext.status.changes import ChangesSite

NOW = dt.datetime(2026, 3, 2, 12, 0, tzinfo=dt.UTC)
DOC = {"menu": [], "title": "Status", "generated_at": "x", "summary": {"ok": 0, "total": 0}}
REV = "ab" * 20
CHANGED, SAME = (name for name, _ in changes.FILES)


def line(ident="r1", host="alpha", ago=1.0, **over):
    end = NOW - dt.timedelta(hours=ago)
    doc = {
        "id": ident,
        "host": host,
        "playbooks": ["site.yml"],
        "tags": ["mod_status_hub"],
        "skip_tags": [],
        "start_at": None,
        "failed": False,
        "hnx_rev": REV,
        "overlay_rev": "cd" * 20,
        "approver": "seat",
        "started": (end - dt.timedelta(minutes=5)).isoformat(),
        "finished": end.isoformat(),
    }
    doc.update(over)
    return json.dumps({k: v for k, v in doc.items() if v is not ...})


def write(tmp_path, name, *lines, age=dt.timedelta(minutes=5)):
    path = tmp_path / name
    path.write_text("".join(x + "\n" for x in lines))
    at = (NOW - age).timestamp()
    os.utime(path, (at, at))
    return path


def record(tmp_path, *lines, same=None):
    write(tmp_path, CHANGED, *lines)
    write(tmp_path, SAME, *(same or [line("old", ago=30)]))


def page(tmp_path, query=""):
    code, ctype, body, _ = ChangesSite(tmp_path, clock=NOW.timestamp).handle("/changes", query, DOC)
    assert code == 200 and ctype.startswith("text/html")
    return body.decode().split("<main>")[1]


def test_one_card_per_run_over_both_files_newest_first(tmp_path):
    record(
        tmp_path,
        line("r1", "alpha", ago=3),
        line("r2", "alpha", ago=1, tags=["all"], playbooks=["core-base.yml"]),
        same=[line("r1", "beta", ago=3), line("r3", "gamma", ago=2, failed=True)],
    )
    text = page(tmp_path)
    assert "3 deployments on 3 machines, 1 failed." in text
    assert text.count('class="hcard') == 3
    assert text.index("core base: everything") < text.index("\u25a0 FAILED")
    assert "site: status hub" in text and "<p>changed: alpha; no change: beta</p>" in text
    assert "<p>the run failed: cannot tell what it changed on gamma</p>" in text
    assert f'href="{changes.COMMIT_URL}{REV}"' in text and ">abababab</a>" in text
    assert "overlay cdcdcdcd" in text and "started by a Claude session or by hand" in text
    assert "Record delivered 2 Mar 11:55 UTC." in text
    assert "CHECK" not in text


def test_nothing_failed_is_said_only_over_a_complete_record(tmp_path):
    record(tmp_path, line())
    assert "1 deployment on 1 machine, none of the recorded runs failed." in page(tmp_path)


def test_runs_older_than_a_day_are_left_out(tmp_path):
    record(tmp_path, line("r1", ago=23.9), line("r2", "beta", ago=24.1))
    assert "1 deployment on 1 machine" in page(tmp_path)


def test_a_quiet_day_is_said_only_over_a_complete_record(tmp_path):
    record(tmp_path, line(ago=30))
    assert "No deployment is recorded in the last 24 hours." in page(tmp_path)


def test_no_file_is_not_a_quiet_day(tmp_path):
    text = page(tmp_path)
    assert "This page cannot say what changed." in text
    assert text.count("The record of deployments has not arrived.") == 1
    assert f"<small class=muted>{CHANGED}, {SAME}</small>" in text
    assert "No deployment" not in text and "0 " not in text and "none failed" not in text


@pytest.mark.parametrize("missing", [CHANGED, SAME])
def test_one_missing_file_makes_every_count_a_lower_bound(tmp_path, missing):
    record(tmp_path, line(), same=[line("r2", "beta")])
    (tmp_path / missing).unlink()
    text = page(tmp_path)
    lacking = dict(changes.FILES)[missing]
    assert f"Part of the record has not arrived: {lacking} are not listed." in text
    assert f"<small class=muted>{missing}</small>" in text
    assert "At least 1 deployment on 1 machine, none of the recorded runs failed." in text


def test_an_old_file_is_said_and_is_not_a_quiet_day(tmp_path):
    write(tmp_path, CHANGED, line(ago=30), age=dt.timedelta(hours=3))
    write(tmp_path, SAME, line("r2", ago=30))
    text = page(tmp_path)
    assert "Part of the record stopped arriving: last delivered 2 Mar 09:00 UTC." in text
    assert "this does not mean nothing changed" in text
    assert "No deployment is recorded" not in text


def test_an_unreadable_file_is_said(tmp_path):
    record(tmp_path, line())
    (tmp_path / SAME).unlink()
    (tmp_path / SAME).mkdir()
    text = page(tmp_path)
    assert "Part of the record cannot be read" in text and "At least 1 deployment" in text


@pytest.mark.parametrize("target", ["a record elsewhere", "nothing"])
def test_a_link_is_not_followed_and_is_said(tmp_path, target):
    folder = tmp_path / "delivered"
    folder.mkdir()
    record(folder, line())
    (folder / SAME).unlink()
    elsewhere = tmp_path / "elsewhere"
    if target != "nothing":
        write(tmp_path, "elsewhere", line("r2", "outside"))
    (folder / SAME).symlink_to(elsewhere)
    text = page(folder)
    assert "Part of the record cannot be read" in text and "At least 1 deployment" in text
    assert "outside" not in text


def test_a_pipe_is_said_and_does_not_hold_the_page(tmp_path):
    record(tmp_path, line())
    (tmp_path / SAME).unlink()
    os.mkfifo(tmp_path / SAME)
    assert "Part of the record cannot be read" in page(tmp_path)


def test_a_file_the_account_may_not_open_is_said(tmp_path, monkeypatch):
    record(tmp_path, line())
    real = os.open

    def refuse(path, *a, **k):
        if str(path).startswith(str(tmp_path)):
            raise PermissionError(path)
        return real(path, *a, **k)

    monkeypatch.setattr(os, "open", refuse)
    text = page(tmp_path)
    assert "The record of deployments cannot be read." in text
    assert "cannot say what changed" in text


def test_lines_that_cannot_be_read_are_counted(tmp_path):
    record(
        tmp_path,
        line(),
        "{half a li",
        "[1]",
        line("r9", id=...),
        line("r8", finished="yesterday", started=None),
        "[" * 30_000,
    )
    text = page(tmp_path)
    assert "5 lines of the record could not be read." in text
    assert "At least 1 deployment" in text


def test_an_empty_file_is_said(tmp_path):
    record(tmp_path)
    assert "Part of the record holds no line" in page(tmp_path)


def test_a_file_that_does_not_reach_back_a_day_is_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(changes, "SENT_LINES", 2)
    record(tmp_path, line("r1", ago=2), line("r2", ago=1))
    assert "Part of the record does not reach back 24 hours" in page(tmp_path)
    record(tmp_path, line("r0", ago=25), line("r2", ago=1))
    assert "reach back" not in page(tmp_path)


def test_a_file_larger_than_is_read_is_cut(tmp_path, monkeypatch):
    record(tmp_path, *(line(f"r{i}", ago=1) for i in range(5)))
    monkeypatch.setattr(changes, "MAX_FILE_BYTES", len(line("r0")) * 2 + 10)
    text = page(tmp_path)
    assert "does not reach back 24 hours" in text and "could not be read" not in text


def test_a_run_with_no_end_did_not_finish(tmp_path):
    record(tmp_path, line(finished=...))
    text = page(tmp_path)
    assert "DID NOT FINISH" in text and "1 did not finish" in text
    assert "started 2 Mar 10:55 UTC" in text
    assert "\u25cf OK" not in text and "none failed" not in text


def test_only_a_run_that_says_it_did_not_fail_is_ok(tmp_path):
    record(tmp_path, line("r1", failed=...), line("r2", failed="no"))
    text = page(tmp_path)
    assert "2 with no recorded result" in text
    assert "\u25cf OK" not in text and "none failed" not in text


def test_what_is_not_recorded_is_said(tmp_path):
    record(tmp_path, line(hnx_rev=..., overlay_rev=None, approver=None, tags=None))
    text = page(tmp_path)
    assert "version not recorded" in text and "who started it: not said" in text
    assert "site: parts not recorded" in text and 'href="https' not in text


def test_parts_left_out_and_a_start_task_are_said(tmp_path):
    record(tmp_path, line(tags=["all"], skip_tags=["mod_x"], start_at="Copy the file"))
    assert "everything (without mod x), from the task \u201cCopy the file\u201d on" in page(
        tmp_path
    )


def test_a_hostile_line_is_text_and_never_markup(tmp_path):
    bad = '"><script>alert(1)</script>\u202e\x1b[31m'
    record(
        tmp_path,
        line(
            ident=bad,
            host=bad,
            playbooks=[bad],
            tags=[bad] * 50,
            skip_tags=[bad],
            start_at=bad * 100,
            hnx_rev='"><img src=x>',
            overlay_rev=bad,
            approver="Some Person",
            failed=bad,
        ),
        line("r2", playbooks=["\ud800.yml"]),
    )
    text = page(tmp_path)
    assert "<script" not in text and "<img" not in text and "&lt;script&gt;" in text
    assert "\u202e" not in text and "\x1b" not in text
    assert "Some Person" not in text and "and 30 more" in text
    assert "RESULT NOT RECORDED" in text and len(text) < 20_000


def test_the_filter_keeps_the_runs_that_touched_the_machine(tmp_path):
    record(tmp_path, line("r1", "alpha"), line("r2", "beta", failed=True))
    text = page(tmp_path, "host=beta")
    assert "Runs that touched beta: 1 deployment on 1 machine, 1 failed." in text
    assert text.count('class="hcard') == 1
    assert '<a href="/changes?host=alpha">alpha</a>' in text and "<b>beta</b>" in text


def test_a_filter_for_no_listed_machine_is_escaped_and_not_a_quiet_day(tmp_path):
    record(tmp_path, line())
    text = page(tmp_path, "host=%3Cb%3Ex")
    assert "No deployment on &lt;b&gt;x is listed" in text
    (tmp_path / SAME).unlink()
    assert "this does not mean nothing changed" in page(tmp_path, "host=zeta")


def test_the_page_needs_no_script_no_table_and_no_form(tmp_path):
    record(tmp_path, line())
    _, _, body, _ = ChangesSite(tmp_path, clock=NOW.timestamp).handle("/changes", "", DOC)
    text = body.decode()
    assert 'name="viewport"' in text
    assert "<script" not in text and "<table" not in text and "<form" not in text


def test_other_routes_are_not_taken(tmp_path):
    assert ChangesSite(tmp_path, clock=NOW.timestamp).handle("/brief", "", DOC) is None


def test_two_old_files_are_one_sentence_unless_they_stopped_apart(tmp_path):
    write(tmp_path, CHANGED, line(ago=20), age=dt.timedelta(hours=3))
    write(tmp_path, SAME, line("r2", ago=20), age=dt.timedelta(hours=3, minutes=2))
    text = page(tmp_path)
    assert text.count("stopped arriving") == 1 and text.count("CHECK") == 1
    assert (
        "The record of deployments stopped arriving: last delivered 2 Mar 08:58 UTC. "
        "Nothing after that is listed." in text
    )
    # the earlier time, the same one as beside the headline
    assert "Record delivered 2 Mar 08:58 UTC." in text
    write(tmp_path, SAME, line("r2", ago=20), age=dt.timedelta(hours=9))
    text = page(tmp_path)
    assert text.count("Part of the record stopped arriving") == 2
    assert "Record delivered 2 Mar 03:00 UTC." in text  # the older of the two


def test_the_stale_limit_is_one_hour(tmp_path):
    for age, old in ((55, False), (70, True)):
        write(tmp_path, CHANGED, line(), age=dt.timedelta(minutes=age))
        write(tmp_path, SAME, line("r2"), age=dt.timedelta(minutes=age))
        assert ("stopped arriving" in page(tmp_path)) is old, age


def test_a_commit_id_with_anything_behind_it_is_no_commit(tmp_path):
    record(tmp_path, line(hnx_rev=REV + '"><img src=x>', overlay_rev="cd" * 20 + "<i>"))
    text = page(tmp_path)
    assert "<img" not in text and "version not recorded" in text and "overlay " not in text


def test_a_time_is_read_with_its_offset_and_not_without_one(tmp_path):
    record(
        tmp_path,
        line("r1", started=..., finished="2026-03-02T16:00:00+05:00"),
        line("r2", started=..., finished="2026-03-02T11:30:00"),
    )
    text = page(tmp_path)
    assert "<span>2 Mar 11:00 UTC</span>" in text
    assert "11:30" not in text and "1 line of the record could not be read." in text


def test_one_line_of_a_run_without_an_end_means_it_did_not_finish(tmp_path):
    record(tmp_path, line("r1"), line("r1", "beta", finished=...))
    assert "DID NOT FINISH" in page(tmp_path)


@pytest.mark.parametrize("flags", [(False, True), (True, False)])
def test_any_line_that_failed_fails_the_run(tmp_path, flags):
    record(tmp_path, line(failed=flags[0]), line(host="beta", failed=flags[1]))
    text = page(tmp_path)
    assert "1 deployment on 2 machines, 1 failed." in text
    assert "The result is the whole run\u2019s" in text


def test_the_whole_run_sentence_is_only_on_a_failed_run_of_several_machines(tmp_path):
    record(tmp_path, line(failed=True), line("r2"), line("r2", "beta"))
    assert "whole run" not in page(tmp_path)


def test_two_playbooks_of_one_command_are_one_run(tmp_path):
    record(
        tmp_path,
        line(ago=2),
        line(ago=1),
        same=[line(ago=2), line(host="beta", ago=1, failed=True)],
    )
    text = page(tmp_path)
    assert "1 deployment on 2 machines, 1 failed." in text
    assert "changed: alpha; the run failed: cannot tell what it changed on beta" in text
    assert "<span>2 Mar 11:00 UTC</span>" in text


def test_no_change_is_said_only_when_the_changed_file_is_whole(tmp_path):
    record(tmp_path, line(ago=30), same=[line("r2", "beta")])
    assert "<p>no change: beta</p>" in page(tmp_path)
    (tmp_path / CHANGED).unlink()
    text = page(tmp_path)
    assert "no change:" not in text and "beta: what it changed is not known yet" in text


def test_no_change_is_said_only_for_a_run_that_ended_before_the_delivery(tmp_path):
    age = dt.timedelta(minutes=40)
    write(tmp_path, CHANGED, line(ago=30), age=age)
    write(
        tmp_path,
        SAME,
        line("r2", "beta", ago=1),
        line("r3", "gamma", ago=0.5),
        line("r4", "delta", ago=0.5),
    )
    write(tmp_path, CHANGED, line("r4", "alpha", ago=0.5), age=age)
    text = page(tmp_path)
    assert "<p>no change: beta</p>" in text
    assert "<p>gamma: what it changed is not known yet</p>" in text
    assert "<p>changed: alpha; delta: what it changed is not known yet</p>" in text


def test_an_old_changed_file_is_right_about_the_runs_before_it(tmp_path):
    write(tmp_path, CHANGED, line(ago=30), age=dt.timedelta(hours=3))
    write(tmp_path, SAME, line("r2", "beta", ago=5))
    assert "<p>no change: beta</p>" in page(tmp_path)


def both(ident, ago, host="alpha", **over):
    return line(ident, host, ago, playbooks=["a.yml", "b.yml"], **over)


def test_a_command_that_stopped_in_its_second_playbook_is_not_ok(tmp_path):
    record(tmp_path, both("r1", 1), same=[both("r1", 1, "beta")])
    text = page(tmp_path)
    assert "RESULT NOT RECORDED" in text and "\u25cf OK" not in text
    assert "1 with no recorded result" in text and "none of the recorded" not in text


def test_a_command_that_got_through_both_playbooks_is_ok(tmp_path):
    # beta is first seen in the second playbook: one line for it is all there is
    record(tmp_path, both("r1", 2), both("r1", 1), same=[both("r1", 1, "beta")])
    assert "\u25cf OK" in page(tmp_path)


@pytest.mark.parametrize("failed", [False, True])
def test_a_command_that_stopped_in_its_second_playbook_is_never_no_change(tmp_path, failed):
    # only the first playbook's line arrived: the second may still change the machine
    write(tmp_path, CHANGED, line("old", ago=30))
    write(tmp_path, SAME, both("r1", 1, failed=failed))
    text = page(tmp_path)
    said = (
        "the run failed: cannot tell what it changed on alpha"
        if failed
        else "alpha: what it changed is not known yet"
    )
    assert "no change:" not in text and f"<p>{said}</p>" in text


def untimed(ident, ago, **over):
    """A run of two lines, one with no end and one with no start."""
    return line(ident, ago=ago, started=..., **over), line(ident, "beta", ago, finished=..., **over)


def test_a_left_out_run_that_failed_is_said(tmp_path):
    record(tmp_path, line(), *untimed("r2", 2, failed=True))
    text = page(tmp_path)
    assert "At least 1 deployment on 1 machine, 1 run left out of the list failed." in text
    assert "none of the recorded runs failed" not in text
    assert "1 run left out of the list failed" in page(tmp_path, "host=beta")
    record(tmp_path, *untimed("r2", 2, failed=True))
    assert "nothing changed. 1 run left out of the list failed." in page(tmp_path)


def test_a_left_out_run_older_than_the_window_is_nothing_to_the_page(tmp_path):
    record(tmp_path, line(), *untimed("r2", 30, failed=True))
    text = page(tmp_path)
    assert "1 deployment on 1 machine, none of the recorded runs failed." in text
    assert "CHECK" not in text and "At least" not in text


@pytest.mark.parametrize("who", ["seat", "req-0123456789abcdef"])
def test_who_with_anything_behind_it_is_nobody_and_never_a_link(tmp_path, who):
    record(tmp_path, line(approver=who + '"><img src=x>'))
    entry = {"panel": "approvals", "available": True, "kind": "page", "id": "a", "title": "A"}
    doc = {**DOC, "menu": [entry]}
    body = ChangesSite(tmp_path, clock=NOW.timestamp).handle("/changes", "", doc)[2].decode()
    assert "<img" not in body and "/approvals?request=" not in body
    assert "who started it: not said" in body


def test_lines_that_disagree_claim_no_version_and_nobody(tmp_path):
    record(
        tmp_path,
        line(),
        line(host="beta", hnx_rev="ef" * 20, approver="req-0123456789abcdef"),
    )
    text = page(tmp_path)
    assert "version not recorded" in text and "who started it: not said" in text


def test_a_run_with_no_time_to_place_it_is_dropped_and_said(tmp_path):
    record(tmp_path, line(), line("r2", started=...), line("r2", "beta", finished=...))
    text = page(tmp_path)
    assert "1 run with no usable time left out." in text
    assert "At least 1 deployment" in text and "could not be made" not in text


@pytest.mark.parametrize("mark", ["\u061c", "\u00ad", "\u3164", "\u115f", "\U000e0041"])
def test_characters_nobody_sees_are_dropped(tmp_path, mark):
    record(tmp_path, line(host=f"al{mark}pha"))
    text = page(tmp_path)
    assert mark not in text and "changed: al pha" in text


@pytest.mark.parametrize(
    "over",
    [
        {"tags": ["\u200b"]},
        {"skip_tags": "mod_x"},
        {"skip_tags": ["\u3164"]},
        {"start_at": 7},
        {"start_at": "\u202e"},
    ],
)
def test_parts_that_cannot_be_read_are_never_everything(tmp_path, over):
    record(tmp_path, line(**{"tags": ["all"], **over}))
    text = page(tmp_path)
    assert "site: parts not recorded" in text and "everything" not in text


def test_a_request_links_to_approvals_only_where_the_hub_serves_it(tmp_path):
    record(tmp_path, line(approver="req-0123456789abcdef"))
    assert "after request req-0123456789abcdef" in page(tmp_path)
    assert "/approvals?request=" not in page(tmp_path)
    entry = {"panel": "approvals", "available": True, "kind": "page", "id": "a", "title": "A"}
    doc = {**DOC, "menu": [entry]}
    body = ChangesSite(tmp_path, clock=NOW.timestamp).handle("/changes", "", doc)[2].decode()
    assert '<a href="/approvals?request=req-0123456789abcdef">' in body


def test_anything_that_goes_wrong_is_said_and_is_no_500(tmp_path, monkeypatch, capsys):
    def broken(*a, **k):
        raise ZeroDivisionError("words of a record")

    monkeypatch.setattr(changes, "_runs", broken)
    assert "it cannot say what changed" in page(tmp_path)
    # not the whole of stderr: a server of an earlier test may still write its last words there
    err = capsys.readouterr().err
    assert "words of a record" not in err
    assert [x for x in err.splitlines() if "/changes" in x] == [
        "hnx status serve: /changes: ZeroDivisionError"
    ]


def test_the_warnings_stand_apart_and_the_end_says_what_is_not_listed(tmp_path):
    record(tmp_path, line())
    (tmp_path / SAME).unlink()
    text = page(tmp_path)
    assert '<div class="raw"><div class="pane private">' in text
    assert (
        "Newest entry in the record: 2 Mar 11:00 UTC. Not listed: a run that crashed or was "
        "stopped halfway, a run started without the recorder, and changes made by hand." in text
    )


@pytest.mark.parametrize("ago", [1, 30])
def test_the_page_says_whose_runs_the_record_covers(tmp_path, ago):
    record(tmp_path, line(ago=ago))  # 30: the empty state
    assert (
        "Only runs from the recording deploy machine against the machines its record covers "
        "are listed." in page(tmp_path)
    )


def test_one_commit_without_the_other_says_which_is_not_recorded(tmp_path):
    record(tmp_path, line(hnx_rev=None))
    assert "homelab-next version not recorded \u00b7 overlay cdcdcdcd" in page(tmp_path)
    record(tmp_path, line(overlay_rev=None))
    assert ">abababab</a> \u00b7 overlay version not recorded" in page(tmp_path)


def test_a_changed_file_with_a_bad_line_says_no_change_of_nothing(tmp_path):
    record(tmp_path, line(), same=[line("r2", "beta")])
    with (tmp_path / CHANGED).open("a") as fh:
        fh.write("not a record\n")
    text = page(tmp_path)
    assert "no change:" not in text and "beta: what it changed is not known yet" in text


@pytest.mark.parametrize("over", [{"failed": True}, {"failed": ...}, {"finished": ...}])
def test_a_run_that_is_not_ok_never_reads_no_change(tmp_path, over):
    # one playbook: a task that wrote and then failed is counted as no change by the recorder
    record(tmp_path, line(ago=30), same=[line("r2", "beta", **over)])
    text = page(tmp_path)
    assert "no change" not in text and "beta" in text
    assert ("cannot tell what it changed on beta" in text) is (over.get("failed") is True)
