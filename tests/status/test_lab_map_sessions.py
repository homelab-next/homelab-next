# SPDX-License-Identifier: Apache-2.0
"""The session cards of the lab map (``homelabnext.status.lab_map_sessions``).  Every session and
machine here is invented."""

from __future__ import annotations

import re

import pytest
from agent_helpers import front_door
from test_lab_map import LAYOUT, NET, Lab, d, words
from test_lab_map_agents import CARDS, TOOLS, Fleet, _registry

from homelabnext.status import lab_map as L
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.model import iso

SESSION_CARDS = [
    {"id": "session", "title": "Build session", "colour": "blue", "icon": "terminal",
     "host": "core-a"},
    {"id": "helpers", "title": "Its helpers", "colour": "violet", "icon": "people",
     "host": "core-a", "helpers": True, "places": 3},
]  # fmt: skip
WITH_SESSIONS = {
    "schema": None,
    "agent_cards": CARDS,
    "agent_tools": TOOLS,
    "agent_tool_words": {"Bash": "Running a command", "Read": "Reading a file"},
    "session_cards": SESSION_CARDS,
}


class Desk(Fleet):
    def __init__(self, tmp_path, registry, cards=SESSION_CARDS):
        layout = {**LAYOUT, **WITH_SESSIONS, "schema": LAYOUT["schema"], "session_cards": cards}
        Lab.__init__(self, tmp_path, registry, layout)
        self.store = ActivityStore(
            tmp_path / "activity.db", clock=self.clock, map_only=["push:seat"]
        )
        self.agents = AgentSite(self.store, front_door=front_door(tmp_path), clock=self.clock)
        self.site = L.LabMapSite(
            tmp_path / "layout.yml", self.hud, registry, guests={101: "app-01"}, agents=self.agents
        )
        self.n = 0

    def page(self, query=""):
        code, _ctype, body, headers = self.site.handle(L.ROUTE, query, self.doc())
        assert code == 200, body
        assert headers["Content-Security-Policy"] == L.CSP_SESSIONS
        return body.decode("utf-8")

    def step(self, session, kind="tool_start", tool="Bash", ago=30, words=None, **extra):
        self.n += 1
        event = {
            "event_id": f"{session}-{self.n}",
            "session_id": session,
            "runtime": "claude-code",
            "host": "core-a",
            "agent": "build-session",
            "kind": kind,
            "time": iso(self.clock() - ago),
            **({"tool": tool} if tool else {}),
            **extra,
        }
        event = {k: v for k, v in event.items() if v is not None}
        detail = []
        if words:
            detail = [{k: event[k] for k in ("event_id", "session_id", "time")} | {"doing": words}]
        self.store.add([event], detail, via="push:seat")


@pytest.fixture
def desk(tmp_path):
    out = Desk(tmp_path, _registry())
    out.healthy()
    return out


def card(page, cid):
    hit = re.search(rf'<article class="card [^"]*" data-card="{cid}">.*?</article>', page, re.S)
    assert hit, cid
    return hit[0]


def lines(page, cid):
    return re.findall(r'class="doing" title="[^"]*">([^<]*)<', card(page, cid))


def where(page, cid):
    return re.findall(r'class="place"><b>([^<]*)</b>', card(page, cid))


def state(page, cid):
    return re.search(r'class="state">([^<]*)<', card(page, cid))[1]


def test_a_session_stands_with_its_own_words_at_the_machine_its_command_names(desk):
    desk.step("s1", words="Looking at the data host", target="data-b")
    page = desk.page()
    assert lines(page, "session") == ["Looking at the data host"]
    assert where(page, "session") == ["data-b"]
    assert state(page, "session") == "1 working"
    assert ("session", "data-b") in re.findall(r'data-badge="([^"]*)" data-at="([^"]*)"', page)
    assert 'class="thread left small c-blue"' in page


def test_a_command_with_no_machine_stays_at_home_and_says_so(desk):
    desk.step("s1")
    desk.step("s2", tool="Read", parent_session_id="s1", agent="explorer")
    desk.step("s3", target="not-on-the-map", parent_session_id="s1", agent="builder", ago=20)
    page = desk.page()
    assert where(page, "session") == ["core-a \u00b7 machine not read"]
    assert lines(page, "session") == ["Running a command"]
    # a file tool runs no command: nothing was there to read
    assert sorted(where(page, "helpers")) == ["core-a", "core-a \u00b7 machine not read"]


def test_helpers_and_codex_share_a_card_and_the_rest_are_counted(desk):
    for i in range(4):
        desk.step(f"h{i}", parent_session_id="s1", agent="explorer", ago=30 + i)
    desk.step("cx", runtime="codex", agent="codex", tool="exec", ago=10, engine="local")
    desk.step("x", host="node-c")
    page = desk.page()
    assert state(page, "helpers") == "5 working, 2 not shown"
    assert card(page, "helpers").count("data-session=") == 3
    assert "Codex, local model" in card(page, "helpers")
    assert state(page, "session") == "resting"
    assert "1 more session not on a card." in page


def test_a_resting_session_shows_its_last_step(desk):
    desk.step("s1", ago=100, words="Counting rows")
    desk.step("s1", "stop", tool=None, ago=90)
    desk.step("h1", parent_session_id="s1", ago=80, words="Searching")
    desk.step("h1", "tool_end", ago=70, parent_session_id="s1", outcome="error")
    desk.step("h1", "session_end", tool=None, ago=60, parent_session_id="s1", outcome="info")
    desk.step("h2", "stop", tool=None, ago=60, parent_session_id="s1")
    page = desk.page()
    assert lines(page, "session") == ["Last: Counting rows"]
    assert sorted(lines(page, "helpers")) == [
        "Last: Searching",
        "What it\u2019s doing isn\u2019t recorded",
    ]
    assert "data-badge=" not in page


def test_a_session_older_than_a_day_and_one_gone_quiet(desk):
    desk.step("old", ago=90000, words="Long ago")
    desk.step("quiet", ago=2000, words="Waiting long")
    page = desk.page()
    assert lines(page, "session") == ["Last: Waiting long"]
    assert "Long ago" not in page


def alert(desk, machine):
    page = desk.page()
    hit = re.search(rf'<li><a class="light alert" href="[^"]*{machine}".*?</a></li>', page, re.S)
    assert hit, machine
    return words(hit[0])


def test_an_alert_names_a_session_only_where_its_command_named_the_machine(desk):
    desk.rec("named-alerts", d(f"GpuLost:{NET}40:9100", "fail", "a card is gone"))
    desk.step("s1")  # at home, no machine read
    assert "No agent on record there" in alert(desk, "data-b")
    desk.step("s2", target="data-b", words="Looking at the store", ago=20)
    said = alert(desk, "data-b")
    assert "Here for other work: Build session" in said and "Looking at the store" in said
    desk.step("s2", target="data-b", words="Why did GpuLost fire", ago=10)
    assert "On this alert: Build session" in alert(desk, "data-b")


def test_the_scheduled_agents_do_not_see_sessions_and_sessions_not_the_agents(desk):
    desk.run("probe-a")
    desk.step("s1", words="Only on the session card")
    page = desk.page()
    assert "Only on the session card" not in card(page, "health")
    assert "probe-a" not in card(page, "session")
    assert "1 more agent" not in page
    assert desk.store.events(limit=None, map_only=False)[0]["session_id"] == "s-probe-a"


def test_no_session_can_be_seen_on_the_agent_pages(desk):
    desk.step("s1", words="Private words")
    assert desk.store.sessions() == [] and desk.agents.public.sessions("agents") == []


def test_reports_that_cannot_be_read_leave_the_rest(desk, monkeypatch):
    def broken(*a, **kw):
        raise OSError("no")

    monkeypatch.setattr(desk.store, "events", broken)
    page = desk.page()
    assert "The sessions\u2019 reports cannot be read." in page and 'data-light="fine"' in page


@pytest.mark.parametrize(
    "change, said",
    [
        ({"host": "nowhere"}, "not on the map"),
        ({"id": "helpers"}, "used more than once"),
        ({"helpers": True}, "same sessions"),
    ],
)
def test_session_cards_that_cannot_be_used_are_said(tmp_path, change, said):
    cards = [{**SESSION_CARDS[0], **change}, SESSION_CARDS[1]]
    desk = Desk(tmp_path, _registry(), cards)
    assert said in desk.site.error
