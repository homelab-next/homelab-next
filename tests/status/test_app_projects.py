# SPDX-License-Identifier: Apache-2.0
"""``/app/projects.json``: the open cards of the kanban register, as the page ``/kanban`` counts them
(docs/status.md, "The hub's data for the phone app").  On the example lab's board."""

from __future__ import annotations

import html
import itertools
import json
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


def test_when_it_was_copied_is_said_in_one_zone(rig):
    meta = rig.registers_dir / "meta.json"
    given = json.loads(meta.read_text(encoding="utf-8"))
    for said, at in (("2026-09-21T10:00:00", "2026-09-21T10:00:00Z"),
                     ("2026-09-21T10:00:00+02:00", "2026-09-21T08:00:00Z")):  # fmt: skip
        meta.write_text(json.dumps({**given, "fetched_at": said}), encoding="utf-8")
        assert rig.get(PROJECTS)["last_read"] == at


def test_a_step_that_is_only_a_text_is_still_to_do(rig):
    board(rig, project("Ask for the key", step(2, "done")), project("Only a text", id="PRJ-010"))
    first, second = rig.get(PROJECTS)["projects"]
    assert (first["done"], first["total"], first["next"]) == (1, 2, 1)
    assert first["steps"][0]["short"] == "Ask for the key" and second["total"] == 1
    page = rig.raw("/kanban")[2].decode()
    assert "1/2 steps" in page and "0/1 steps" in page


def test_two_cards_with_one_reference_are_two_cards(rig):
    a, b = ({"ref": "R1", "title": t, "column": "todo", "date": "2026-09-01"} for t in ("a", "b"))
    board(rig, a, b, project(step(1), id=None, ref="R1"))
    doc = rig.get(PROJECTS)
    rows = doc["projects"] + doc["tasks"]
    assert sorted(r["id"] for r in rows) == ["R1", "R1 (2)", "R1 (3)"]
    assert {r["href"] for r in rows} == {"/kanban?q=R1"}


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


# ---------------------------------------------------------------- the design decisions
LIST = json.loads((ROOT / "examples/registers/adr.json").read_text(encoding="utf-8"))


def deliver(r, doc):
    text = doc if isinstance(doc, str) else json.dumps(doc)
    (r.registers_dir / "adr.json").write_text(text, encoding="utf-8")


def test_the_example_labs_decisions_the_open_ones_first(rig):
    doc = rig.get(PROJECTS)
    said = [(d["id"], d["status"], d["build"], d["open"]) for d in doc["decisions"]]
    assert said == [
        ("4-12", "proposed", None, True),
        ("1", "accepted", "partly", True),
        ("2", "accepted", None, True),
        ("3", "accepted", "built", False),
    ]
    review, first = doc["decisions"][:2]
    assert review["href"] == "https://code.example.com/example-lab/reviews/12"
    assert first["href"].endswith("/decisions/0001-every-machine-has-a-second-backup.md")
    assert (first["build_done"], first["build_total"]) == (2, 3)
    assert {p["id"]: p["decisions"] for p in doc["projects"]}["PRJ-002"] == [1]
    # the list holds every page of the file: nothing is left out silently
    assert len(doc["decisions"]) == len(LIST["decisions"]) and doc["decisions_why"] is None


def test_a_project_names_a_decision_wherever_its_card_does(rig):
    card = project(step(1), step(2, text="after \u201cADR-0003\u201d\u2014ADR-0004"))
    card |= {
        "why": "see\nADR-0001\tADR-0002",
        "deep": [{"x": ["ADR-0005."]}],
        "no": "XADR-0006 ADR-00071",
    }
    board(rig, card)
    assert rig.get(PROJECTS)["projects"][0]["decisions"] == [1, 2, 3, 4, 5]


def test_two_pages_with_one_number_are_two_decisions(rig):
    page = LIST["decisions"][0]
    rows = [{**page, "file": f"0001-{name}.md", "pull_request": pull}
            for name, pull in (("a", None), ("b", None), ("a", 7), ("b", 7), ("a", 8))]  # fmt: skip
    deliver(rig, {**LIST, "decisions": rows})
    ids = sorted(d["id"] for d in rig.get(PROJECTS)["decisions"])
    assert ids == ["0001-a", "0001-a.7", "0001-b", "0001-b.7", "1-8"]


def test_only_what_its_page_calls_built_is_finished(rig):
    states = ("proposed", "accepted", "superseded", "rejected", None)
    builds = ("none", "partly", "built", "not_needed", None)
    rows = [
        {**LIST["decisions"][1], "number": n, "status": s, "build": b}
        for n, (s, b) in enumerate(itertools.product(states, builds), 1)
    ]
    deliver(rig, {**LIST, "decisions": rows})
    finished = {(d["status"], d["build"]) for d in rig.get(PROJECTS)["decisions"] if not d["open"]}
    replaced = set(itertools.product(("superseded", "rejected"), builds))
    assert finished == {("accepted", "built"), ("accepted", "not_needed")} | replaced


@pytest.mark.parametrize(
    ("given", "why"),
    [
        ("{", "adr.json is not valid JSON"),
        ("[" * 100_000, "adr.json is not valid JSON"),
        (
            {"schema": LIST["schema"], "error": "git could not be read"},
            "the list was not made: git",
        ),
        ({**LIST, "decisions": []}, "adr.json does not follow its schema"),
        ({**LIST, "pages": {"main": "http://a.example/"}}, "adr.json does not follow its schema"),
    ],
)
def test_a_list_that_cannot_be_read_is_not_an_empty_one(rig, given, why):
    deliver(rig, given)
    doc = rig.get(PROJECTS)
    assert doc["decisions"] is None and doc["decisions_why"].startswith(why)
    assert len(doc["projects"]) == 3  # the board is another file


def test_a_link_to_a_list_that_is_gone_is_not_a_hub_without_one(rig):
    path = rig.registers_dir / "adr.json"
    path.unlink()
    path.symlink_to(rig.registers_dir / "gone.json")
    assert rig.get(PROJECTS)["decisions_why"].startswith("adr.json not found")


def test_a_hub_without_the_list_says_nothing_of_it_and_a_broken_board_keeps_it(rig):
    (rig.registers_dir / "adr.json").unlink()
    doc = rig.get(PROJECTS)
    assert (doc["decisions"], doc["decisions_why"]) == (None, None) and doc["projects"]
    deliver(rig, {k: v for k, v in LIST.items() if k != "pages"})
    (rig.registers_dir / "kanban.yml").write_text("cards: [", encoding="utf-8")
    doc = rig.get(PROJECTS)
    assert doc["projects"] is None and [d["href"] for d in doc["decisions"]] == [None] * 4
