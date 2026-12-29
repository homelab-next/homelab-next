# SPDX-License-Identifier: Apache-2.0
"""``hnx prompt-check refused``: what a record file says was refused and not released since."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext import cli
from homelabnext import prompt_egress as pe

NOW = datetime(2026, 1, 2, 12, 0, 0, tzinfo=UTC)
A, B = "a" * 64, "b" * 64


def _line(sha=A, verdict="refused", ago=1.0, caller="job-a", release_id=None, classes=("token",)):
    return json.dumps(
        {
            "time": (NOW - timedelta(hours=ago)).isoformat(timespec="seconds"),
            "caller": caller,
            "sha256": sha,
            "verdict": verdict,
            "classes": {c: {"count": 1, "lines": [1]} for c in classes},
            "release_id": release_id,
        }
    )


def _read(tmp_path, *lines, hours=24):
    path = tmp_path / "records.jsonl"
    path.write_text("".join(x + "\n" for x in lines))
    return pe.refused_records(str(path), hours, NOW)


def test_one_entry_per_digest_with_times_callers_and_classes(tmp_path):
    entries, bad, there = _read(
        tmp_path,
        _line(ago=3),
        _line(B, ago=2),
        _line(ago=1, caller="job-b", classes=("private-address", "made-up")),
        _line("c" * 64, "allowed"),
        _line("d" * 64, "observed"),
    )
    assert (bad, there) == ([], True)
    assert [e.sha256 for e in entries] == [A, B]
    first = entries[0]
    assert (first.times, first.callers) == (2, ["job-a", "job-b"])
    assert (first.first, first.last) == ("2026-01-02T09:00:00+00:00", "2026-01-02T11:00:00+00:00")
    assert first.classes == ["token", "private-address"]


def test_only_the_window_before_the_given_time_counts(tmp_path):
    lines = [_line(ago=25), _line(B, ago=23)]
    assert [e.sha256 for e in _read(tmp_path, *lines)[0]] == [B]
    assert [e.sha256 for e in _read(tmp_path, *lines, hours=26)[0]] == [A, B]


def test_a_later_release_takes_a_digest_off_the_list(tmp_path):
    released = _line(verdict="allowed", ago=1, release_id="f" * 32)
    assert _read(tmp_path, _line(ago=2), released)[0] == []
    # allowed without a release is not a release
    assert [e.sha256 for e in _read(tmp_path, _line(ago=2), _line(verdict="allowed"))[0]] == [A]
    # a release before the refusal does not cover it: it is used up
    again = _read(tmp_path, _line(ago=3), released, _line(ago=0.5))[0]
    assert [(e.sha256, e.times) for e in again] == [(A, 1)]


def test_a_line_that_is_not_a_record_is_named_and_the_rest_is_read(tmp_path):
    entries, bad, _ = _read(
        tmp_path,
        "not json",
        _line(),
        "[1]",
        '{"verdict": "refused"}',
        _line("some text of a prompt"),
        _line().replace("+00:00", ""),
        "",
    )
    assert bad == [1, 3, 4, 5, 6]
    assert [e.sha256 for e in entries] == [A]


def test_a_missing_file_in_a_folder_that_is_there_is_no_call_yet(tmp_path):
    assert pe.refused_records(str(tmp_path / "none.jsonl"), 24, NOW) == ([], [], False)


@pytest.mark.parametrize("name", ["no-folder/records.jsonl", "a-folder", "a-link"])
def test_what_cannot_be_read_is_not_no_refusals(tmp_path, name):
    (tmp_path / "a-folder").mkdir()
    (tmp_path / "real").write_text("")
    (tmp_path / "a-link").symlink_to(tmp_path / "real")
    with pytest.raises(pe.RecordFileError):
        pe.refused_records(str(tmp_path / name), 24, NOW)


def _cli(capfd, path, *more):
    code = cli.main(["prompt-check", "refused", "--record-file", str(path), *more])
    return code, capfd.readouterr()


def _fresh(**kw):
    """A record of just now: the command reads the real clock."""
    record = json.loads(_line(**kw))
    stamp = datetime.now(UTC)  # hermetic: allow the command under test reads the real clock
    record["time"] = stamp.isoformat(timespec="seconds")
    return json.dumps(record) + "\n"


def test_the_command_exits_0_for_none_1_for_some_and_2_when_it_cannot_measure(tmp_path, capfd):
    path = tmp_path / "records.jsonl"
    code, out = _cli(capfd, path)
    assert (code, out.out) == (0, "") and "no call recorded yet" in out.err
    path.write_text(_fresh(verdict="allowed"))
    code, out = _cli(capfd, path)
    assert (code, out.out) == (0, "") and "0 refused" in out.err
    path.write_text(_fresh())
    code, out = _cli(capfd, path)
    assert code == 1 and "1 refused" in out.err
    assert set(json.loads(out.out)) == {"sha256", "first", "last", "times", "callers", "classes"}
    path.write_text(_fresh() + "half a li")
    code, out = _cli(capfd, path)
    assert code == 2 and "line 2" in out.err and "half" not in out.err and A in out.out
    code, out = _cli(capfd, tmp_path / "no-folder" / "records.jsonl")
    assert code == 2 and "does not exist" in out.err


@pytest.mark.parametrize("hours", ["0", "-1", "soon", "100000000"])
def test_a_window_that_is_not_one_is_a_usage_error(tmp_path, capfd, hours):
    code, out = _cli(capfd, tmp_path / "records.jsonl", "--hours", hours)
    assert code == 2 and out.out == "" and "--hours" in out.err


def test_what_the_guard_writes_is_what_the_command_reads(tmp_path):
    path = tmp_path / "records.jsonl"
    # put together so the source holds no token
    prompt = ("ghp" + "_" + "Ab1Cd2Ef3Gh4" + "Ij5Kl6Mn7Op8" + "Qr9St0Uv1Wx2").encode()
    pe.guard(
        "claude", ["-p"], prompt, pe.Settings(), caller="job-a", record_file=str(path), now=NOW
    )
    entries, bad, _ = pe.refused_records(str(path), 1, NOW)
    assert bad == [] and [(e.callers, e.classes, e.times) for e in entries] == [
        (["job-a"], ["token"], 1)
    ]
