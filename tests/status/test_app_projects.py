# SPDX-License-Identifier: Apache-2.0
"""``/app/projects.json``: the open cards of the kanban register, as the page ``/kanban`` counts them
(docs/status.md, "The hub's data for the phone app").  On the example lab's board."""

from __future__ import annotations

import html
import re

import pytest
import yaml
from test_app import APPROVER, AUTHORIZED, BOTH, ROOT, Rig

from homelabnext.status.app import PROJECTS
from homelabnext.status.registers import AGE_WATCH_DAYS

BOARD = yaml.safe_load((ROOT / "examples/registers/kanban.yml").read_text(encoding="utf-8"))


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    yield r
    r.close()


def board(r, *cards, columns=None):
    doc = {"columns": columns or BOARD["columns"], "cards": list(cards)}
    (r.registers_dir / "kanban.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")


def project(*steps, **kw):
    card = {"id": "PRJ-009", "title": "A project of the test", "column": "partial"}
    return {**card, "date": "2026-09-01", "steps": list(steps), **kw}


def step(n, status="open", **kw):
    done = {"date": "2026-09-10", "result": "done"} if status == "done" else {}
    return {"n": n, "text": f"The text of step {n}", "status": status, **done, **kw}


def test_the_example_board_as_the_phone_gets_it(rig):
    doc = rig.get(PROJECTS)
    assert (doc["why"], doc["stale"], doc["commit"]) == (None, None, "0f1e2d3c4b5a")
    # what waits for the operator first, else the newest card first; a done card is not here
    assert [p["id"] for p in doc["projects"]] == ["PRJ-001", "PRJ-003", "PRJ-002"]
    first = doc["projects"][0]
    assert (first["short"], first["waits_on"]) == ("Move the file share to new disks", "operator")
    assert (first["done"], first["total"], first["next"], first["idle_days"]) == (1, 3, 2, 28)
    assert first["not_moving"] is True and first["href"] == "/kanban?id=PRJ-001"
    assert first["title"].startswith("Move the file share of the example lab")
    assert first["steps"][0] == {
        "n": 1, "short": "Copy the settings of share-a and list its folders", "done": True,
        "date": "2026-08-24"}  # fmt: skip
    trial = doc["projects"][1]
    assert (trial["waits_on"], trial["waits_for"]) == ("other", "The test machine is free")
    assert (trial["title"], trial["not_moving"]) == (None, False)
    assert [(t["id"], t["waits_on"], t["priority"]) for t in doc["tasks"]] == [
        ("C-001", "operator", "high"),
        ("C-002", None, None),
    ]
    # nobody wrote a short name or whose turn it is: the whole title, and no guess
    assert doc["tasks"][1]["short"] == "Write down which shelf holds the spare fans"
    assert doc["tasks"][0]["href"] == "/kanban?q=C-001"


def test_the_app_and_the_page_count_the_same(rig):
    doc = rig.get(PROJECTS)
    page = rig.raw("/kanban")[2].decode()
    counts = dict(re.findall(r">(partial|todo)\W+(\d+)", page))  # the page's filter
    assert int(counts["partial"]) == len(doc["projects"]) == 3
    assert int(counts["todo"]) == len(doc["tasks"]) == 2
    still = sum(p["not_moving"] for p in doc["projects"])
    assert f"3 open; {still} with no step closed in {AGE_WATCH_DAYS} days" in page
    for row in doc["projects"] + doc["tasks"]:
        code, _, shown = rig.raw(row["href"])
        cards = html.unescape(shown.decode()).split('<div class="kc ')[1:]
        assert code == 200 and len(cards) == 1, row["href"]  # one card, and it is this one
        assert (row["title"] or row["short"]) in cards[0]


@pytest.mark.parametrize(
    ("days", "still"), [(AGE_WATCH_DAYS - 1, False), (AGE_WATCH_DAYS, True), (None, True)]
)
def test_not_moving_is_the_boards_own_count(rig, days, still):
    import datetime as dt

    now = dt.datetime.fromtimestamp(rig.lab.clock.t, dt.UTC).date()
    date = None if days is None else (now - dt.timedelta(days=days)).isoformat()
    # a date on an open step is not the day it was done
    board(rig, project(step(1, "done", date=date), step(2, date="2026-09-01"), date=None))
    (one,) = rig.get(PROJECTS)["projects"]
    assert one["steps"][1]["date"] is None
    assert (one["idle_days"], one["not_moving"]) == (days, still)
    assert one["steps"][0]["date"] == date


def test_whose_turn_it_is_comes_from_the_next_open_step_only(rig):
    cards = [
        project(step(1, "done", waits_on="lab"), step(2, waits_on="operator"), step(3), id="A"),
        project(step(1), step(2, waits_on="operator"), id="B", waits_on="operator"),
        project(step(1, waits_on="alex"), id="C"),
        project(step(1, "done"), id="D", waits_on="lab"),
    ]
    board(rig, *cards)
    got = {p["id"]: (p["next"], p["waits_on"]) for p in rig.get(PROJECTS)["projects"]}
    assert got == {"A": (2, "operator"), "B": (1, None), "C": (1, None), "D": (None, None)}


def test_markup_is_taken_out_and_a_text_stays_a_text(rig):
    title = (
        'Move <code>share-a</code> &amp; <a href="https://x.example">its</a> <b>data</b>\n<script>'
    )
    board(rig, project(step(1, text="Say <em>why</em> 1 &lt; 2"), title=title))
    (one,) = rig.get(PROJECTS)["projects"]
    assert one["short"] == "Move share-a & its data <script>"
    assert one["steps"][0]["short"] == "Say why 1 < 2"


def test_a_notice_the_generated_column_and_a_done_card_are_not_work(rig):
    columns = [{"id": "rfi", "title": "Requests"}, *BOARD["columns"]]
    board(
        rig,
        {"kind": "notice", "column": "todo", "html": "<b>Read this</b>"},
        {"title": "Written by hand into the generated column", "column": "rfi"},
        {"title": "Finished", "column": "done"},
        {"title": "Blocked one", "column": "blocked"},
        columns=columns,
    )
    doc = rig.get(PROJECTS)
    assert doc["projects"] == []
    (one,) = doc["tasks"]
    assert (one["short"], one["held"], one["id"]) == ("Blocked one", "blocked", "card 1")
    # its place is no name the website knows: the board, not a search that finds nothing
    assert one["href"] == "/kanban" and "Blocked one" in rig.raw(one["href"])[2].decode()


def test_a_parked_card_is_last_and_a_blocked_one_says_so(rig):
    mine = step(1, waits_on="operator")
    board(
        rig,
        project(mine, id="A", parked=True),
        project(mine, id="B", column="blocked"),
        project(step(1, waits_on="lab"), id="C"),
        {"id": "D", "title": "Later", "column": "todo", "waits_on": "operator", "parked": True},
        {"id": "E", "title": "Now", "column": "todo"},
    )
    doc = rig.get(PROJECTS)
    assert [(p["id"], p["held"]) for p in doc["projects"]] == [
        ("B", "blocked"),
        ("C", None),
        ("A", "parked"),
    ]
    assert [(t["id"], t["held"]) for t in doc["tasks"]] == [("E", None), ("D", "parked")]


def test_a_project_without_an_id_is_counted_by_the_page_and_the_app(rig):
    # `partial` asks for an id; the other columns do not
    old = {"date": "2026-01-01", "column": "todo", "id": None}
    board(rig, project(step(1), **old, ref="C-9"), project(step(1), **old, title="No name"))
    rows = rig.get(PROJECTS)["projects"]
    assert [p["not_moving"] for p in rows] == [True, True]
    page = rig.raw("/kanban")[2].decode()
    assert f"2 open; 2 with no step closed in {AGE_WATCH_DAYS} days" in page
    assert "/kanban?id=&" not in page and 'href="/kanban?id="' not in page


def test_a_step_dated_ahead_of_the_clock_has_no_age(rig):
    board(rig, project(step(1, "done", date="2099-01-01"), step(2)))
    (one,) = rig.get(PROJECTS)["projects"]
    assert (one["idle_days"], one["not_moving"]) == (None, False)


def test_an_old_copy_says_so_and_so_does_one_of_unknown_age(rig):
    rig.copied(ago=3 * 3600)
    doc = rig.get(PROJECTS)
    assert doc["stale"].startswith("This snapshot was fetched 3h 0m ago (limit 2 hours)")
    assert len(doc["projects"]) == 3
    (rig.registers_dir / "meta.json").unlink()
    doc = rig.get(PROJECTS)
    assert "the age of this snapshot is unknown" in doc["stale"].lower()
    assert (doc["last_read"], doc["commit"]) == (None, None)
    page = rig.raw("/kanban")[2].decode()
    assert '<b class="s fail">STALE?</b> the age of this snapshot is unknown' in page


@pytest.mark.parametrize("broken", ["cards: [", "cards: 7", None])
def test_a_register_that_cannot_be_read_shows_no_list_and_no_old_one(rig, broken):
    assert rig.get(PROJECTS)["projects"]
    path = rig.registers_dir / "kanban.yml"
    path.unlink() if broken is None else path.write_text(broken, encoding="utf-8")
    doc = rig.get(PROJECTS)
    assert doc["why"].startswith("This register cannot be shown: kanban.yml")
    assert (doc["projects"], doc["tasks"]) == (None, None)


def test_who_the_operator_is_and_who_gets_nothing(rig):
    assert rig.get(PROJECTS, BOTH)["can_decide"] is True
    assert rig.get(PROJECTS, AUTHORIZED)["can_decide"] is False
    for headers in ({}, APPROVER):  # who may not open the page gets no projects either
        assert rig.raw("/kanban", headers)[0] == rig.raw(PROJECTS, headers)[0] == 403
