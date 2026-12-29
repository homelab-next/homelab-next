# SPDX-License-Identifier: Apache-2.0
"""The page "Files handed in": an untrusted file, checked line by line."""

from __future__ import annotations

import copy
import json
import os

import pytest
import yaml
from status_helpers import ROOT, Clock

from homelabnext.status.file_results_page import FILE, LIMITS, FileResultsSite, verdict_of
from homelabnext.status.model import parse_iso

NORMAL = json.loads((ROOT / "schemas/status/examples/file_results.normal-day.json").read_text())
NOW = parse_iso("2027-01-15T08:05:00Z")
LINE = NORMAL["lines"][1]


def body(tmp_path, doc=NORMAL, *, now=NOW, raw=None, delivered=NOW - 60):
    path = tmp_path / FILE
    path.write_text(json.dumps(doc) if raw is None else raw)
    os.utime(path, (delivered, delivered))
    return FileResultsSite(tmp_path, clock=Clock(now))._body()


def of(*lines):
    return {**NORMAL, "lines": list(lines)}


def test_the_limits_are_the_modules_defaults():
    role = ROOT / "modules/assemblyline/roles/assemblyline/defaults/main.yml"
    module = yaml.safe_load(role.read_text())
    for word, limit in (("malicious", "malicious"), ("highly suspicious", "highly_suspicious"),
                        ("suspicious", "suspicious")):  # fmt: skip
        assert {w: n for n, w in LIMITS}[word] == module[f"assemblyline_verdict_{limit}"]
    assert [verdict_of(s) for s in (1000, 999, 100, 0, -1)] == [
        "malicious", "highly suspicious", "suspicious", "informative", "safe"]  # fmt: skip


def test_newest_first_the_verdict_from_the_score_and_no_alarm(tmp_path):
    lie = {**LINE, "verdict": "safe"}
    html = body(tmp_path, of(NORMAL["lines"][3], lie))
    assert html.index("score 1500") < html.index("score -50")
    assert '<span class="s warn">malicious</span>' in html
    assert "hcard fail" not in html and 's fail"' not in html
    assert "took 11m" in html and "last delivered 08:04Z" in html
    assert "may never be seen as running" in html and "not the present" not in html


def test_running_is_replaced_by_finished(tmp_path):
    running = {**LINE, "running": True, "completed_utc": None, "score": 0}
    assert "no finish recorded" in body(tmp_path, of(running))
    html = body(tmp_path, of(LINE, running))
    assert html.count('class="hcard') == 1 and "no finish recorded" not in html


def test_at_most_fifty(tmp_path):
    html = body(tmp_path, of(*({**LINE, "sid": f"{n:022d}"} for n in range(60))))
    assert html.count('class="hcard') == 50 and "and 10 more, older." in html


@pytest.mark.parametrize(
    "patch",
    [
        {"sha12": "<script>x()</"},
        {"sid": "HOSTILE<b>000000000000"},
        {"sid": "HOSTILE" * 40},
        {"account": "hostile\n"},
        {"account": "Hostile Name"},
        {"score": "HOSTILE"},
        {"score": 1500.0},
        {"score": True},
        {"score": 10**30},
        {"submitted_utc": "2027-02-30T00:00:00Z"},
        {"completed_utc": "HOSTILE"},
        {"completed_utc": None},
        {"completed_utc": "2999-01-01T00:00:00Z"},
        {"submitted_utc": "2027-01-15T08:11:00Z"},
        {"running": "HOSTILE"},
        {"verdict": "HOSTILE"},
        {"name": "HOSTILE.exe"},
    ],
)
def test_a_bad_line_is_dropped_counted_and_never_shown(tmp_path, patch):
    good = {**LINE, "sid": "G" * 22}
    html = body(tmp_path, of(good, {**copy.deepcopy(LINE), **patch}))
    assert "1 line was dropped" in html and "G" * 22 in html
    assert html.count('class="hcard') == 1
    assert "2999" not in html and "<script" not in html and "hostile" not in html.lower()


def test_lines_that_are_no_object(tmp_path):
    html = body(tmp_path, of("HOSTILE", 3, None, []))
    assert "4 lines were dropped" in html and "HOSTILE" not in html
    assert "holds no submission" in html


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ("x" * (1100 * 1024), "larger than this page reads"),
        ("{not json", "cannot be read, or is not JSON"),
        ('{"schema": "other/1"}', "does not have the form"),
        (json.dumps({**NORMAL, "HOSTILE": 1}), "does not have the form"),
        (json.dumps(of(*[LINE] * 1001)), "does not have the form"),
    ],
    ids=["large", "json", "schema", "key", "many"],
)
def test_each_bad_file_has_its_own_sentence(tmp_path, raw, said):
    html = body(tmp_path, raw=raw)
    assert said in html and "cannot say what was handed in" in html and "HOSTILE" not in html


def test_missing_linked_old_and_future(tmp_path):
    site = FileResultsSite(tmp_path, clock=Clock(NOW))
    assert "No file has arrived." in site._body()
    real = tmp_path / "real.json"
    real.write_text(json.dumps(NORMAL))
    os.symlink(real, tmp_path / FILE)
    assert "not a plain file" in site._body()
    (tmp_path / FILE).unlink()
    old = body(tmp_path, now=NOW + 7200)
    assert "not the present" in old and "score 1500" in old
    assert "not the present" in body(tmp_path, delivered=NOW - 7200)
    assert "still to come" in body(tmp_path, now=NOW - 3600)


# ---------------------------------------------------------------- what the sandbox did
def box(**kw):
    counts = dict.fromkeys(("ran", "not_run", "no_program", "not_taken", "not_sent"), 0)
    return {**counts, "missing": [], **kw}


WORD = box(not_run=1, no_program=1, missing=["word"])
PDF = box(ran=2, not_run=1, no_program=1, missing=["pdf-reader"])


def sub(n, score=0, sandbox=None, **kw):
    line = {**LINE, "sid": f"{n:022d}", "sha12": f"{n:012d}", "score": score, **kw}
    return line if sandbox is None else {**line, "sandbox": sandbox}


def test_a_file_without_word_says_not_run_and_nothing_calm(tmp_path):
    html = body(tmp_path, of(sub(1, 0, WORD)))
    assert '<div class="hcard warn"><span class="k"><span class="s warn">not run</span>' in html
    assert "<span>score 0, from the other checks only</span>" in html
    assert (
        "<p>1 file was not opened: the sandbox has no Word. "
        "What it does when opened is not known.</p>" in html
    )
    assert "The sandbox could not open 1 of the files below: it has no Word." in html
    assert "informative" not in html and "safe" not in html


def test_a_low_score_with_files_that_ran(tmp_path):
    html = body(tmp_path, of(sub(1, 18, PDF)))
    assert "<span>score 18, without what did not run</span>" in html
    assert (
        "<p>1 file was not opened: the sandbox has no PDF reader. "
        "What it does when opened is not known.</p>" in html
    )
    assert '<p class="meta">2 files ran in the sandbox.</p>' in html
    assert "informative" not in html and "safe" not in html


@pytest.mark.parametrize(("score", "word"), [(100, "suspicious"), (600, "highly suspicious")])
def test_a_bad_score_keeps_its_word_beside_not_run(tmp_path, score, word):
    html = body(tmp_path, of(sub(1, score, WORD)))
    assert f'<span class="s warn">not run</span> <span class="s warn">{word}</span>' in html


@pytest.mark.parametrize("score", [-5, 99])
def test_below_suspicious_no_verdict_word_stands(tmp_path, score):
    html = body(tmp_path, of(sub(1, score, WORD)))
    assert html.count('<span class="s ') == 2  # "not run" and the line at the top
    assert "informative" not in html and "safe" not in html


def test_both_programs_other_and_a_file_without_a_missing_program(tmp_path):
    both = box(not_run=4, no_program=2, missing=["pdf-reader", "word"], not_taken=1, not_sent=3)
    html = body(tmp_path, of(sub(1, 0, both)))
    assert (
        "2 files were not opened: the sandbox has no Word and no PDF reader. What they do when "
        "opened is not known. 2 other files did not run in the sandbox; the reason is not known here."
    ) in html
    assert (
        "1 file is of a kind the sandbox does not take; 3 files were not sent to it "
        "(for example because they came out of a run)."
    ) in html
    other = box(not_run=1, no_program=1, missing=["other"])
    html = body(tmp_path, of(sub(1, 0, other)))
    assert "the sandbox does not have the program for it. What it does" in html
    mixed = box(not_run=2, no_program=2, missing=["excel", "other", "word"])
    html = body(tmp_path, of(sub(1, 0, mixed)))
    assert "has no Word, no Excel and not the program for it." in html
    html = body(tmp_path, of(sub(1, 0, box(not_run=1))))
    assert "<p>1 file did not run in the sandbox; the reason is not known here.</p>" in html
    assert "could not open" not in html


def test_nothing_ran_keeps_the_verdict_word(tmp_path):
    html = body(tmp_path, of(sub(1, 0, box(not_sent=1))))
    assert '<span class="s unknown">informative</span>' in html and "not run" not in html
    assert (
        '<p class="meta">Nothing of it ran in the sandbox. 1 file was not sent to the sandbox '
        "(for example because it came out of a run).</p>"
    ) in html
    html = body(tmp_path, of(sub(1, 0, box())))
    assert '<p class="meta">Nothing of it ran in the sandbox.</p>' in html
    html = body(tmp_path, of(sub(1, 0, box(ran=1, not_sent=2))))
    assert "1 file ran in the sandbox; 2 files were not sent to it" in html
    assert "Nothing of it" not in html


def test_without_a_block_the_card_is_as_before(tmp_path):
    html = body(tmp_path, of(sub(1)))
    assert "sandbox" not in html.split("</p>", 2)[2] and "not run" not in html


def test_a_block_that_cannot_be_told_is_said_so(tmp_path):
    html = body(tmp_path, of({**sub(1), "sandbox": None}, sub(2, 0, WORD)))
    assert html.count("<p>What the sandbox did with it is not known.</p>") == 1
    assert "dropped" not in html and "could not open 1 of" in html


def test_the_top_line_counts_files_and_names_each_program_once(tmp_path):
    html = body(tmp_path, of(sub(1, 0, WORD), sub(2, 18, PDF), sub(3, 0, WORD)))
    assert html.count("could not open") == 1
    assert "could not open 3 of the files below: it has no Word and no PDF reader." in html
    assert html.index("could not open") < html.index('class="hcard')


def test_the_same_file_that_ran_later_leaves_the_top_line(tmp_path):
    old = sub(
        1, 0, WORD, completed_utc="2027-01-15T07:00:00Z", submitted_utc="2027-01-15T06:59:00Z"
    )
    new = sub(2, 0, box(ran=1), sha12=old["sha12"])
    html = body(tmp_path, of(old, new))
    assert "What it does when opened is not known. The same file ran later.</p>" in html
    assert "not run</span>" in html and "could not open" not in html
    # an earlier run, or one where nothing ran, is no answer
    for again in (
        sub(2, 0, box(ran=1), sha12=old["sha12"], completed_utc="2027-01-15T06:00:00Z",
            submitted_utc="2027-01-15T05:59:00Z"),
        sub(2, 0, box(), sha12=old["sha12"]),
        sub(2, 0, box(ran=1)),
    ):  # fmt: skip
        html = body(tmp_path, of(old, again))
        assert "ran later" not in html and "could not open 1 of" in html


def test_the_later_line_of_a_submission_wins(tmp_path):
    html = body(tmp_path, of(sub(1), sub(1, 0, WORD)))
    assert html.count('class="hcard') == 1 and "not run</span>" in html


@pytest.mark.parametrize(
    "bad",
    [
        {**WORD, "ran": 1.0},
        {**WORD, "not_run": True},
        {**WORD, "ran": 10**30},
        {**WORD, "ran": -1},
        {**WORD, "no_program": 2},
        {**WORD, "no_program": 0},
        {**WORD, "missing": []},
        {**WORD, "missing": ["HOSTILE"]},
        {**WORD, "missing": ["<script>x()</script>"]},
        {**WORD, "name": "HOSTILE.exe"},
        "<script>HOSTILE</script>",
    ],
)
def test_a_hostile_block_drops_the_line(tmp_path, bad):
    html = body(tmp_path, of(sub(1), {**sub(2), "sandbox": bad}))
    assert "1 line was dropped" in html and html.count('class="hcard') == 1
    assert "<script" not in html and "hostile" not in html.lower()


def test_a_running_line_may_not_carry_a_block(tmp_path):
    running = sub(1, 0, WORD, running=True, completed_utc=None)
    assert "1 line was dropped" in body(tmp_path, of(running))


# ---------------------------------------------------------------- opened, not monitored
OPENED = box(not_run=1, opened=1)


@pytest.mark.parametrize("score", [-50, 0, 99])
def test_an_opened_file_says_so_and_nothing_calm(tmp_path, score):
    html = body(tmp_path, of(sub(1, score, OPENED)))
    assert (
        '<div class="hcard warn"><span class="k"><span class="s warn">opened, not monitored</span>'
        in html
    )
    assert (
        "<p>1 file was opened in the sandbox, but what it did there was not recorded, "
        "so this is no all-clear.</p>"
    ) in html
    assert html.count('<span class="s ') == 1 and "not run" not in html


def test_an_opened_file_with_a_bad_score_keeps_its_word(tmp_path):
    html = body(tmp_path, of(sub(1, 1500, box(ran=1, not_run=2, opened=2))))
    assert (
        '<span class="s warn">opened, not monitored</span> <span class="s warn">malicious</span>'
        in html
    )
    assert "score 1500, without what was not recorded" in html
    assert "2 files were opened in the sandbox, but what they did there" in html


def test_opened_beside_a_file_that_did_not_run_stays_not_run(tmp_path):
    some = box(not_run=3, no_program=1, missing=["word"], opened=1)
    html = body(tmp_path, of(sub(1, 0, some)))
    assert '<span class="s warn">not run</span>' in html
    assert (
        "1 file was not opened: the sandbox has no Word. What it does when opened is not known. "
        "1 other file did not run in the sandbox; the reason is not known here. 1 other file was "
        "opened in the sandbox, but"
    ) in html


@pytest.mark.parametrize(
    "bad",
    [
        {**OPENED, "opened": 2},
        {**OPENED, "opened": True},
        {**OPENED, "opened": "HOSTILE"},
        {**WORD, "opened": 1},
    ],
)
def test_a_bad_opened_count_drops_the_line(tmp_path, bad):
    html = body(tmp_path, of(sub(1), sub(2, 0, bad)))
    assert "1 line was dropped" in html and "HOSTILE" not in html


def test_the_page_says_what_an_office_score_is_worth(tmp_path):
    assert "Word, Excel or PowerPoint file often scores up to about 500" in body(tmp_path)
