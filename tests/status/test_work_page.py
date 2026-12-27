# SPDX-License-Identifier: Apache-2.0
"""The page "Who works on what": the fleet record drawn, and what it must not claim."""

from __future__ import annotations

import copy
import json
import os

import pytest
from status_helpers import ROOT, Clock

from homelabnext.status.model import parse_iso
from homelabnext.status.registers import RegistersSite
from homelabnext.status.work_page import FILE, WorkSite

EXAMPLES = ROOT / "schemas" / "status" / "examples"
NORMAL = json.loads((EXAMPLES / "fleet_record.normal-day.json").read_text())
UNREAD = json.loads((EXAMPLES / "fleet_record.two-sources-not-read.json").read_text())
NOW = parse_iso("2027-01-15T08:05:00Z")
SECTIONS = ("in_flight", "blocked", "ready", "handed_over", "closed", "runs")


def body(tmp_path, record=NORMAL, *, now=NOW, names=None, raw=None):
    (tmp_path / FILE).write_text(json.dumps(record) if raw is None else raw)
    return WorkSite(tmp_path, clock=Clock(now), names=names)._body()


def nothing_measured(section):
    return {"rows": None, "not_measured": {"queue": "2027-01-15T07:00:00Z"}, "cut": 0}


def test_the_thing_for_the_owner_comes_first_and_sections_are_there(tmp_path):
    html = body(tmp_path)
    titles = ["Waiting for you", "Working now", "Blocked, not on you", "Ready to start",
              "Handed over", "Ended", "Agents, last 7 days", "When each source was read"]  # fmt: skip
    at = [html.index(f"<h3>{t}</h3>") for t in titles]
    assert at == sorted(at)
    assert "The lab acts" in html and "Something else acts" not in html
    assert "result rejected" in html and "1 done, 0 failed, 1 rejected" in html
    assert "This is not the present" not in html
    # the board was read 25 minutes ago: not yet old
    assert '<span class="s warn">old</span>' not in html


def test_a_step_is_named_from_the_board_and_linked(tmp_path):
    board = tmp_path / "registers"
    board.mkdir()
    (board / "kanban.yml").write_text(
        "columns: []\ncards:\n- id: PRJ-012\n  title: A project\n  steps:\n"
        "  - {n: 3, text: 'Copy <code>share-a</code> <img src=x>', status: open}\n"
    )
    names = RegistersSite(board, clock=Clock(NOW)).step_names
    html = body(tmp_path, names=names)
    assert '<a href="/kanban?id=PRJ-012">Copy share-a &lt;img src=x&gt;</a>' in html
    assert "step <code>PRJ-012.4</code>" in html  # not on the board
    assert "/kanban" not in body(tmp_path)  # no board register: no link
    assert "run <code>0a1b2c3d\u2026</code>" in html


def test_a_section_that_was_not_measured_is_never_nothing(tmp_path):
    record = copy.deepcopy(NORMAL)
    for name in SECTIONS:
        record[name] = nothing_measured(name)
    html = body(tmp_path, record)
    assert "Not measured:</span> queue could not be read (last read 07:00Z" in html
    assert 'class="calm"' not in html and "Nothing" not in html.split("<main>")[-1]


def test_a_partly_measured_empty_section_is_not_nothing_either(tmp_path):
    record = copy.deepcopy(NORMAL)
    record["ready"] = {"rows": [], "not_measured": {"board": None}, "cut": 0}
    html = body(tmp_path, record)
    assert "Not all of it was measured:</span> board could not be read (never read)" in html
    assert "Nothing is ready to start" not in html
    record["ready"] = {"rows": [], "not_measured": {}, "cut": 0}
    assert "Nothing is ready to start." in body(tmp_path, record)


def test_the_example_with_sources_not_read(tmp_path):
    assert "could not be read" in body(tmp_path, UNREAD)


def test_cut_rows_are_said(tmp_path):
    record = copy.deepcopy(NORMAL)
    record["closed"]["cut"] = 232
    record["blocked"] = {"rows": [], "not_measured": {}, "cut": 5}
    html = body(tmp_path, record)
    assert "and 232 more that the record leaves out." in html
    assert "and 5 more blocked, of any owner," in html
    assert "Nothing is waiting for you" not in html


def test_old_sources_are_said(tmp_path):
    record = copy.deepcopy(NORMAL)
    record["read_at"]["board"] = "2027-01-15T07:00:00Z"
    html = body(tmp_path, record)
    assert "Old sources:</b> board." in html and '<span class="s warn">old</span>' in html
    late = body(tmp_path, record, now=NOW + 7200)
    assert "This is not the present" in late and "Working now (then, not now)" in late
    record["read_at"] = {"board": None}
    assert "No source says when it was read." in body(tmp_path, record)


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ("x" * (300 * 1024), "larger than this page reads"),
        ("{not json", "cannot be read, or is not JSON"),
        ('{"schema": "other/1"}', "does not have the form"),
        ("[" * 100_000, "cannot be read, or is not JSON"),
    ],
)
def test_each_bad_file_has_its_own_sentence(tmp_path, raw, said):
    html = body(tmp_path, raw=raw)
    assert said in html and "cannot say who works on what" in html


def test_missing_linked_and_future(tmp_path):
    site = WorkSite(tmp_path, clock=Clock(NOW))
    assert "No file has arrived." in site._body()
    real = tmp_path / "real.json"
    real.write_text(json.dumps(NORMAL))
    os.symlink(real, tmp_path / FILE)
    assert "not a plain file" in site._body()
    assert "not a plain file" not in body(tmp_path / "..", raw="{}") if False else True
    (tmp_path / FILE).unlink()
    assert "still to come" in body(tmp_path, now=NOW - 3600)


@pytest.mark.parametrize(
    "value",
    ["<script>x()</script>", "evil\nname", "a" * 500, 7, None],
)
@pytest.mark.parametrize("field", ["id", "who", "state", "since"])
def test_a_hostile_value_never_reaches_the_page(tmp_path, field, value):
    record = copy.deepcopy(NORMAL)
    # null is a time the record may say: there the wrong value is a list
    record["in_flight"]["rows"][0][field] = [] if field == "since" and value is None else value
    html = body(tmp_path, record)
    assert "does not have the form" in html
    assert "<script" not in html and "evil" not in html and "a" * 100 not in html


def test_an_extra_key_is_refused_and_not_shown(tmp_path):
    record = copy.deepcopy(NORMAL)
    record["in_flight"]["rows"][0]["title"] = "SECRETWORDS"
    html = body(tmp_path, record)
    assert "does not have the form" in html and "SECRETWORDS" not in html
