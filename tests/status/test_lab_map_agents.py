# SPDX-License-Identifier: Apache-2.0
"""The scheduled agents on the lab map (``homelabnext.status.lab_map_agents``).  Every agent,
machine and tool here is invented."""

from __future__ import annotations

import copy
import html
import json
import math
import re
import threading

import pytest
from agent_helpers import AUTHORIZED, front_door, request
from test_lab_map import LAYOUT, NET, FakeSender, Lab, _registry, d, words

from homelabnext.status import lab_map as L
from homelabnext.status import lab_map_agents as AG
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.model import iso
from homelabnext.status.send_site import Sent
from homelabnext.status.serve import LOOPBACK, make_server

CARDS = [
    {
        "id": "health",
        "title": "Health watch",
        "colour": "teal",
        "icon": "pulse",
        "agents": [
            {"name": "probe-a", "job": "Are the machines well?"},
            {"name": "probe-b", "job": "Do the backups restore?"},
            {"name": "probe-c", "job": "Is the power good?"},
            {"name": "never-ran", "job": "Waits for its first run"},
        ],
    },
    {
        "id": "intel",
        "title": "Threat reports",
        "colour": "purple",
        "icon": "globe",
        "agents": [{"name": "reader", "job": "Read the new reports"}],
    },
]
TOOLS = {
    "metrics-read": {"program": "Meter", "machine": "core-a"},
    "lake-read": {"program": "Query", "machine": "data-b"},
    "lake-read/explain": {"program": "Planner", "machine": "node-c"},
}
WITH_AGENTS = {**LAYOUT, "agent_cards": CARDS, "agent_tools": TOOLS}
TOOL_WORDS = {
    "metrics-read": "Looking at the meters",
    "metrics_read/query": "Reading the <meters>",
    "look_around": "Looking around",
}
WITH_WORDS = {**WITH_AGENTS, "agent_tool_words": TOOL_WORDS}
METRICS = "mcp__metrics_read__query"


@pytest.fixture(scope="module")
def registry():
    return _registry()


class Fleet(Lab):
    def __init__(self, tmp_path, registry, layout=WITH_AGENTS):
        super().__init__(tmp_path, registry, layout)
        self.store = ActivityStore(tmp_path / "activity.db", clock=self.clock)
        self.agents = AgentSite(self.store, front_door=front_door(tmp_path), clock=self.clock)
        self.site = L.LabMapSite(
            tmp_path / "layout.yml", self.hud, registry, guests={101: "app-01"}, agents=self.agents
        )
        self.n = 0

    def page(self, query=""):
        code, ctype, body, headers = self.site.handle(L.ROUTE, query, self.doc())
        assert (code, ctype) == (200, L.HTML)
        cards = self.site.layout is not None and bool(self.site.layout.cards)
        assert headers["Content-Security-Policy"] == (L.CSP_AGENTS if cards else L.CSP)
        return body.decode("utf-8")

    def ev(self, session, agent, kind, tool=None, ago=0, **extra):
        self.n += 1
        event = {
            "event_id": f"{session}:{self.n}",
            "session_id": session,
            "agent": agent,
            "runtime": "hermes",
            "kind": kind,
            "time": iso(self.clock() - ago),
        }
        if tool:
            event["tool"] = tool
        self.store.add([{**event, **extra}], via="test")
        return event["event_id"]

    def run(self, agent, tool=METRICS, ago=30, session=None):
        session = session or f"s-{agent}"
        self.ev(session, agent, "session_start", ago=ago + 10)
        return self.ev(session, agent, "tool_start", tool, ago=ago) if tool else None

    def done(self, agent, session=None):
        self.ev(session or f"s-{agent}", agent, "session_end")

    def says(self, **lines):
        """The store's read of the agents' own lines, as ``store.doing`` gives it."""
        self.store.doing = lambda sessions: {k.replace("_", ":"): v for k, v in lines.items()}


@pytest.fixture
def fleet(tmp_path, registry):
    out = Fleet(tmp_path, registry)
    out.healthy()
    return out


def card(page, cid):
    hit = re.search(rf'<article class="card [^"]*" data-card="{cid}">.*?</article>', page, re.S)
    assert hit, cid
    return hit[0]


def places(page, cid):
    return re.findall(r'data-agent="([^"]*)"', card(page, cid))


def badges(page):
    return re.findall(r'data-badge="([^"]*)" data-at="([^"]*)"', page)


def state(page, cid):
    return re.search(r'class="state">([^<]*)<', card(page, cid))[1]


def test_without_agent_cards_the_page_is_the_one_of_the_lights(tmp_path, registry):
    plain = Fleet(tmp_path, registry, LAYOUT)
    plain.healthy()
    plain.run("probe-a")
    before = Lab(tmp_path, registry)
    before.hub = plain.hub
    assert plain.page() == before.page()
    assert 'class="cards"' not in plain.page() and "working" not in words(plain.page())


def test_a_card_has_two_places_working_agents_first_and_counts_the_rest(fleet):
    fleet.run("probe-a", ago=300)
    fleet.done("probe-a")
    page = fleet.page()
    assert state(page, "health") == "resting" and state(page, "intel") == "resting"
    assert places(page, "health") == ["probe-a", "probe-b"]
    assert "Finished just now" in words(page) and "Using Meter" not in page
    fleet.run("probe-b", "mcp__lake_read__query", ago=60)
    fleet.run("probe-c", ago=20)
    page = fleet.page()
    assert state(page, "health") == "2 working"
    assert places(page, "health") == ["probe-c", "probe-b"]  # the newest first
    assert "data-b \u00b7 Query" in words(page)
    fleet.run("never-ran", ago=10)
    assert state(fleet.page(), "health") == "3 working, 1 not shown"
    assert "3</text>" in fleet.page() and "of 5 working" in words(fleet.page())


def test_an_agent_that_never_reported_is_resting_and_never_failed(fleet):
    page = card(fleet.page(), "health")
    assert places(fleet.page(), "health") == ["probe-a", "probe-b"]
    assert html.escape(AG.NOT_RECORDED) not in page and "last run" not in page
    assert "working" not in page and "failed" not in page.lower() and "Last" not in page
    assert "Finished" not in page


def test_a_tool_not_in_the_table_has_no_machine_and_no_badge(fleet):
    fleet.run("probe-a", "mcp__new_server__look")
    page = words(card(fleet.page(), "health"))
    assert "machine not known" in page and "Using new_server, reason not recorded" in page
    assert badges(fleet.page()) == []


def test_one_tool_of_a_server_may_stand_elsewhere(fleet):
    fleet.run("probe-a", "mcp__lake_read__explain")
    assert badges(fleet.page()) == [("health", "node-c")]


def test_one_badge_for_each_card_at_a_machine_with_a_line_to_it(fleet):
    fleet.run("probe-a")
    fleet.run("probe-b")
    fleet.run("reader")
    fleet.run("probe-c", "mcp__lake_read__query")
    page = fleet.page()
    assert sorted(badges(page)) == [("health", "core-a"), ("health", "data-b"), ("intel", "core-a")]
    assert page.count('class="thread small ') == page.count('class="thread large ') == 3
    assert re.search(r'class="countn" x="[-\d.]+" y="[-\d.]+">2<', page)
    # the lines are drawn under the machines, the badges over them
    assert page.index('class="thread ') < page.index('data-machine="core-a"')
    assert page.index('data-badge="') > page.rindex('data-machine="')
    fleet.done("probe-a")
    fleet.done("probe-b")
    assert sorted(badges(fleet.page())) == [("health", "data-b"), ("intel", "core-a")]


def test_an_agent_on_no_card_is_counted_and_named(fleet):
    fleet.run("stranger")
    page = words(fleet.page())
    assert "1 more agent not on a card: stranger (working)." in page
    assert "of 5 working" in page and badges(fleet.page()) == []


def test_the_page_and_the_hubs_agent_list_show_the_same_agents(fleet):
    fleet.run("probe-a", ago=1000)  # silent longer than a session may be
    fleet.run("probe-b", ago=30)
    fleet.run("reader", ago=30)
    fleet.done("reader")
    fleet.run("stranger", ago=30)

    def both():
        listed = fleet.agents.summary(fleet.clock())["sessions"]
        fleet.page()
        roster = fleet.site.board(fleet.doc()).roster
        return (
            {s["agent"] for s in listed},
            {s["agent"] for s in listed if s["state"] == "working"},
            {a.name for a in (*roster.agents.values(), *roster.extra) if a.reported},
            {a.name for a in roster.working},
        )

    listed, working, shown, at_work = both()
    assert listed == shown and working == at_work == {"probe-b", "stranger"}
    assert "Last, stuck: Using Meter" in words(fleet.page())
    fleet.clock.advance(1000)
    listed, working, shown, at_work = both()
    assert listed == shown and working == at_work == set()


def test_the_doing_line_is_of_exactly_the_call_it_came_with(fleet):
    first = fleet.run("probe-a", ago=60)
    fleet.says(**{first.replace(":", "_"): "Counting <b>restarts</b>\nof the app"})
    page = fleet.page()
    assert "Counting &lt;b&gt;restarts&lt;/b&gt; of the app" in page and "<b>restarts" not in page
    fleet.ev("s-probe-a", "probe-a", "tool_end", METRICS, ago=50)
    assert "Counting" in fleet.page()  # its end is the same call
    fleet.ev("s-probe-a", "probe-a", "tool_start", "mcp__lake_read__query", ago=5)
    page = words(fleet.page())
    assert "Counting" not in page and "Using Query, reason not recorded" in page


def test_a_line_is_cut_and_a_store_that_fails_changes_nothing_else(fleet):
    first = fleet.run("probe-a")
    fleet.says(**{first.replace(":", "_"): "x" * 200})
    assert "x" * AG.MAX_DOING in fleet.page() and "x" * (AG.MAX_DOING + 1) not in fleet.page()

    def broken(sessions):
        raise OSError("unreadable")

    fleet.store.doing = broken
    assert "Using Meter, reason not recorded" in words(fleet.page())


def test_no_command_and_no_tool_argument_is_shown(fleet):
    fleet.ev("s", "probe-a", "session_start", ago=20)
    eid = fleet.ev("s", "probe-a", "tool_start", METRICS, ago=10)
    detail = {
        "event_id": eid,
        "session_id": "s",
        "time": iso(fleet.clock() - 10),
        "command": "word-of-the-command",
        "tool_input": "word-of-the-input",
    }
    assert fleet.store.add([], [detail], via="test").details == 1
    assert "word-of" not in fleet.page()


def test_a_reports_store_that_cannot_be_read_leaves_the_lights(fleet):
    fleet.rec("jobs", d("b@data-b", "fail", "broke"))
    fleet.store.events = None
    page = fleet.page()
    assert html.escape(AG.UNREADABLE) in page
    assert re.search(r'data-machine="data-b".*?data-light="alert"', page, re.S)


def test_no_badge_covers_another_or_the_words_in_the_middle():
    cards = tuple(AG.Card(f"c{i}", f"Card {i}", "teal", "pulse", ()) for i in range(4))
    roster = AG.Roster(cards)
    machines = [f"m{i}" for i in range(40)]
    angles = {m: (i * 0.15, i * 0.15 + 0.14) for i, m in enumerate(machines)}
    for i, m in enumerate(["m0", "m1", "m2", "m20"]):  # three neighbours, every card at each
        for c in cards:
            for n in range(1 + (i == 0)):
                name = f"{m}-{c.id}-{n}"
                tool = AG.Tool("Program", m)
                roster.agents[name] = AG.Agent(name, card=c, working=True, tool=tool, used="x")
    _lines, badges = AG.badges_svg(roster, angles, 640)
    spots = [(float(x), float(y)) for x, y in re.findall(r"translate\((\S+) ([-\d.]+)\)\"", badges)]
    assert len(spots) == 16
    assert min(math.dist(a, b) for i, a in enumerate(spots) for b in spots[:i]) >= 36
    for left, top, right, bottom in ((-26, -118, 26, -70), (-112, -80, 112, 115)):
        gaps = [
            math.dist((x, y), (max(left, min(right, x)), max(top, min(bottom, y))))
            for x, y in spots
        ]
        assert min(gaps) >= 16.9
    assert max(math.hypot(x, y) for x, y in spots) <= 172


def test_an_alerts_words_are_given_whole_only_with_agent_cards(fleet, tmp_path, registry):
    fleet.rec("jobs", d("b@data-b", "fail", "a very long story"))
    assert re.search(r'class="say" title="[^"]*a very long story"', fleet.page())
    plain = Fleet(tmp_path, registry, LAYOUT)
    plain.hub = fleet.hub
    assert 'class="say">' in plain.page() and 'class="say" title=' not in plain.page()


# ---------------------------------------------------------------- the tools in plain words
@pytest.fixture
def worded(tmp_path, registry):
    out = Fleet(tmp_path, registry, WITH_WORDS)
    out.healthy()
    return out


def doing(page, agent):
    hit = re.search(rf'data-agent="{agent}">.*?class="doing" title="([^"]*)"', page, re.S)
    assert hit, agent
    return html.unescape(hit[1])


@pytest.mark.parametrize(
    "tool, said",
    [
        (METRICS, "Reading the <meters>"),  # the tool's own line wins over its server's
        ("mcp__metrics-read__list", "Looking at the meters"),  # the server's, either spelling
        ("look-around", "Looking around"),  # a tool of the runtime itself
        ("mcp__lake_read__query", "Using Query, reason not recorded"),  # not in the table
        ("mcp__new_server__look", "Using new_server, reason not recorded"),
    ],
)
def test_a_working_agents_line_says_what_its_tool_does(worded, tool, said):
    worded.run("probe-a", tool)
    page = worded.page()
    assert doing(page, "probe-a") == said and "<meters>" not in page


def test_an_agents_own_words_win_over_the_tools(worded):
    eid = worded.run("probe-a")
    worded.says(**{eid.replace(":", "_"): "Counting restarts"})
    assert doing(worded.page(), "probe-a") == "Counting restarts"


@pytest.mark.parametrize(
    "ago, said",
    [
        (5, "just now"),
        (59, "just now"),
        (60, "1 min ago"),
        (12 * 60, "12 min ago"),
        (3 * 3600, "3 h ago"),
        (47 * 3600, "47 h ago"),
        (2 * 86400, "2 days ago"),
    ],
)
def test_a_resting_agent_says_when_it_finished_or_failed(worded, ago, said):
    for agent in ("probe-a", "probe-b"):
        eid = worded.run(agent, ago=ago + 5)
        worded.says(**{eid.replace(":", "_"): "Counting restarts"})
    worded.ev("s-probe-a", "probe-a", "session_end", ago=ago)
    worded.ev("s-probe-b", "probe-b", "error", ago=ago)
    page = worded.page()
    assert doing(page, "probe-a") == f"Finished {said}"
    assert doing(page, "probe-b") == f"Failed {said}"
    assert "Counting" not in page and "meters" not in page
    assert "data-b" not in card(page, "health") and "core-a \u00b7 Meter" in words(page)


def test_a_stuck_or_waiting_agent_keeps_its_step(worded):
    worded.run("probe-a", ago=1000)
    worded.run("probe-b")
    worded.ev("s-probe-b", "probe-b", "stop", ago=5)
    page = worded.page()
    assert doing(page, "probe-a") == "Last, stuck: Reading the <meters>"
    assert doing(page, "probe-b") == "Last, waiting: Reading the <meters>"


def test_the_alerts_agent_line_takes_the_same_words(worded):
    lost(worded)
    worded.run("probe-b")
    key = next(r.key for r in worded.site.board(worded.doc()).rows if "GpuLost" in r.key)
    worded.hud.sender = FakeSender({key: (Sent("working", "probe-b"), worded.clock() - 300)})
    line = alert_line(worded.page(), "data-b")
    assert 'class="their" title="Reading the &lt;meters&gt;"' in line


# ---------------------------------------------------------------- the alert cards
def alert_line(page, machine):
    hit = re.search(rf"<li><a [^>]*machine={machine}\".*?</li>", page, re.S)
    assert hit, machine
    return hit[0]


def lost(fleet):
    fleet.rec("named-alerts", d(f"GpuLost:{NET}40:9100", "fail", "a card is gone"))


def test_on_this_alert_only_when_the_agent_names_it(fleet):
    lost(fleet)
    assert "No agent on record there" in words(alert_line(fleet.page(), "data-b"))
    eid = fleet.run("probe-a")  # it works with a program of another machine
    fleet.says(**{eid.replace(":", "_"): "Checking gpulost on the data machine"})
    line = alert_line(fleet.page(), "data-b")
    assert "On this alert: probe-a" in words(line) and 'class="here on"' in line
    assert "Checking gpulost on the data machine" in words(line)
    fleet.says(**{eid.replace(":", "_"): "Checking GpuLostAgain"})  # not the whole word
    assert "On this alert" not in fleet.page()
    fleet.says(**{eid.replace(":", "_"): "Checking GpuLost"})
    fleet.done("probe-a")
    assert "On this alert" not in fleet.page()  # not its current call: it is not working


def test_any_other_agent_at_the_machine_is_there_for_other_work(fleet):
    lost(fleet)
    fleet.run("probe-a", "mcp__lake_read__query")
    line = alert_line(fleet.page(), "data-b")
    assert "Here for other work: probe-a" in words(line)
    assert 'class="here"' in line and "Using Query, reason not recorded" in words(line)
    assert "On this alert" not in line


def test_the_word_of_a_reading_that_is_no_alert_rule_is_not_an_alert(fleet):
    fleet.rec("jobs", d("backup@data-b", "fail", "broke"))
    eid = fleet.run("probe-a")
    fleet.says(**{eid.replace(":", "_"): "Reading the backup times"})
    assert "On this alert" not in fleet.page()


def test_on_this_alert_when_it_was_sent_to_it(fleet):
    lost(fleet)
    key = next(r.key for r in fleet.site.board(fleet.doc()).rows if "GpuLost" in r.key)
    fleet.hud.sender = FakeSender({key: (Sent("working", "probe-b"), fleet.clock() - 300)})
    assert "On this alert: probe-b, sent 5 min ago" in words(fleet.page())
    fleet.hud.sender = FakeSender({key: (Sent("solved", "probe-b"), fleet.clock() - 300)})
    page = words(fleet.page())
    assert "probe-b was sent, 5 min ago" in page and "On this alert" not in page


# ---------------------------------------------------------------- the layout
@pytest.mark.parametrize(
    "change, said",
    [
        (lambda x: x["agent_cards"][0].update(colour="red"), "colour"),
        (lambda x: x["agent_cards"][0]["agents"][0].update(job="x" * 71), "job"),
        (lambda x: x["agent_cards"][1]["agents"].append({"name": "probe-a", "job": "j"}), "once"),
        (lambda x: x["agent_cards"][1].update(id="health"), "more than once"),
        (lambda x: x["agent_tools"]["lake-read"].update(machine="nobody"), "not on the map"),
        (
            lambda x: x["agent_tools"].update(lake_read=x["agent_tools"]["lake-read"]),
            "two spellings",
        ),
        (lambda x: x.pop("agent_cards"), "agent_cards"),
        (lambda x: x["agent_tool_words"].update({"lake-read": "x" * 71}), "agent_tool_words"),
        (lambda x: x["agent_tool_words"].update({"lake-read": "two\nlines"}), "agent_tool_words"),
        (lambda x: x["agent_tool_words"].update({"lake-read": ""}), "agent_tool_words"),
        (
            lambda x: x["agent_tool_words"].update({"metrics-read/query": "Twice"}),
            "two spellings",
        ),
        (lambda x: (x.pop("agent_cards"), x.pop("agent_tools")), "agent_cards"),
    ],
)
def test_agent_cards_that_cannot_be_used_are_said(tmp_path, registry, change, said):
    layout = copy.deepcopy(WITH_WORDS)
    change(layout)
    lab = Lab(tmp_path, registry, json.loads(json.dumps(layout)))
    assert lab.site.layout is None and said in lab.site.error


# ---------------------------------------------------------------- who may see it
def test_a_visitor_who_is_not_signed_in_gets_no_job_machine_or_reason(fleet):
    eid = fleet.run("probe-a")
    fleet.says(**{eid.replace(":", "_"): "Secret-reason"})
    srv = make_server(
        fleet.doc,
        agents=fleet.agents,
        hud=fleet.hud,
        lab_map=fleet.site,
        allow_remote=True,
        host=LOOPBACK,
        allowed_hosts=["status.lab.example"],
    )
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    base = "http://{}:{}".format(*srv.server_address[:2])
    secrets = (b"Secret-reason", b"Are the machines well?", b"Meter", b"never-ran")
    try:
        code, headers, body = request(base, "/lab-map", headers=AUTHORIZED)
        assert code == 200 and all(s in body for s in secrets[:3])
        assert headers["Content-Security-Policy"].startswith(L.CSP_AGENTS)
        assert not re.search(rb"<(script|form|button)\b| style=", body)
        for path in ("/lab-map", "/status.json", "/", "/agents", "/activity", "/activity.jsonl"):
            code, _headers, body = request(base, path)
            assert not [s for s in secrets if s in body], (path, code)
        assert request(base, "/lab-map")[0] in (401, 403, 404)
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_resting_place_says_when_it_last_ran_and_not_that_nothing_is_recorded():
    card = AG.Card("c", "Card", "teal", "pulse", (("probe", "Is it well?"),))
    resting = AG.Agent("probe", "Is it well?", card, reported=True, state="idle")
    resting.last = "last run 12:10Z"
    place = AG._place(resting)
    assert "last run 12:10Z" in place and html.escape(AG.NOT_RECORDED) not in place
    resting.working = True
    assert html.escape(AG.NOT_RECORDED) in AG._place(resting)
    assert 'class="doing"' not in AG._place(AG.Agent("probe", "Is it well?", card))
