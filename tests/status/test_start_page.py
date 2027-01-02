# SPDX-License-Identifier: Apache-2.0
"""The hub's start page (``homelabnext.status.start_page``).  Every machine, agent and alert here
is invented."""

from __future__ import annotations

import html
import json
import re
import socket
import threading
import types
import urllib.parse
from dataclasses import replace

import pytest
from agent_helpers import AUTHORIZED, front_door, request
from test_app import BOTH as APPROVER
from test_approvals import KEY, SETTINGS, FakeBroker
from test_case_alerts import alert, record
from test_lab_map import LAYOUT, NET, SPECS, _registry, d, words
from test_lab_map_agents import METRICS, WITH_AGENTS, Fleet
from test_lab_map_sessions import SESSION_CARDS, Desk

from homelabnext.status import Draft, cli, dismiss, mapping, products
from homelabnext.status import hud as H
from homelabnext.status import hud_words as W
from homelabnext.status import lab_map as L
from homelabnext.status.agent_runs import AgentRunsSite
from homelabnext.status.agents import ActivityStore
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.clocktime import LocalClock
from homelabnext.status.close_site import PAGE, CloseSite
from homelabnext.status.dismiss import DismissSite
from homelabnext.status.hud_store import HudStore
from homelabnext.status.model import iso
from homelabnext.status.send_site import Sent
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.start_page import _CSS, PAGES, ROWS, StartPage, _full, _unreadable, steps_of

ME = "operator"
FORM = "application/x-www-form-urlencoded"
COUNTING = {
    **WITH_AGENTS,
    "session_cards": SESSION_CARDS,
    "counting_checks": [{"check": "jobs/no-alarm-fires", "counts": "named-alerts"}],
}


class Sender:
    max_per_hour = 3

    def __init__(self):
        self.said: dict[str, Sent] = {}
        self.up = True

    def ready(self):
        return self.up

    def look(self, now, viewer=""):
        def of(key):
            source = key.split("/", 1)[0]
            if key in self.said:
                return self.said[key]
            if self.up and source in ("jobs", "named-alerts"):
                return Sent("offer", "probe-a", occurrence="1", offer=True)
            return None

        return of

    def last_sent(self):
        return {}


class World(Fleet):
    def __init__(self, tmp_path, registry, layout=COUNTING, *, start=True):
        super().__init__(tmp_path, registry, layout)
        # as a hub with session reporters: their rows are for the map's cards alone
        self.store = self.agents.store = ActivityStore(
            tmp_path / "sessions.db", clock=self.clock, map_only=["push:seat"]
        )
        self.hud.waiting = lambda: 3
        self.approvals = ApprovalsSite(
            FakeBroker(), SETTINGS, front_door(tmp_path), clock=self.clock, key=KEY
        )
        self.store_of_items = HudStore(tmp_path / "person.sqlite", clock=self.clock)
        self.hud.dismissals = DismissSite(self.approvals, self.store_of_items, self.hud, self.views)
        self.sender = Sender()
        self.hud.sender = self.sender
        if start:
            self.hud.start = StartPage(self.site)

    step = Desk.step

    def root(self, query="", *, actor=ME, may_send=True):
        code, ctype, body, headers = self.hud.root(
            query, self.doc(), ME, actor=actor, may_send=may_send
        )
        assert (code, ctype) == (200, H.HTML)
        self.headers = headers
        return body.decode("utf-8")


@pytest.fixture(scope="module")
def registry():
    return _registry()


@pytest.fixture
def world(tmp_path, registry):
    out = World(tmp_path, registry)
    out.healthy()
    return out


def cards(page):
    """``[(level, the card's markup)]`` in the page's order."""
    return re.findall(r'<li class="it (\w+)" id="p-[0-9a-f]+">(.*?)</div></li>', page, re.S)


def card_with(page, needle):
    (hit,) = [c for _level, c in cards(page) if needle in c]
    return hit


def link(card, label):
    hit = re.search(rf'<a class="btn" href="([^"]*)"[^>]*>{label}</a>', card)
    return html.unescape(hit[1]) if hit else None


def broken(world):
    world.rec("jobs", d("clean-up@node-c", "warn", "the clean-up failed"))
    world.rec("named-alerts", d(f"DiskWearing:{NET}40:9100", "fail", "a disk is wearing out"))


# ---------------------------------------------------------------- off and on
def test_without_the_setting_the_home_page_is_as_before(tmp_path, registry):
    world = World(tmp_path, registry, start=False)
    world.healthy()
    broken(world)
    page = world.root()
    assert 'id="items"' not in page and "Needs you now" in page
    assert world.hud.handle(H.CLASSIC, "", world.doc(), user=ME) is None
    assert world.hud.handle(H.ALL_PAGES, "", world.doc(), user=ME) is None


def test_what_is_wrong_is_a_card_red_first_and_the_map_is_under_it(world):
    broken(world)
    page = world.root()
    assert [level for level, _ in cards(page)] == ["alert", "warning"]
    red, yellow = (words(c) for _level, c in cards(page))
    assert "data-b" in red and "a disk is wearing out" in red
    assert "node-c" in yellow and "the clean-up failed" in yellow and "No agent on it" in yellow
    assert "1 alert" in words(page) and "1 warning" in words(page)
    assert 'class="map"' in page and "<script" not in page and " style=" not in page
    assert "form-action 'self'" in world.headers["Content-Security-Policy"]
    assert world.headers["Referrer-Policy"] == "same-origin"
    assert 'class="pages"' in page and 'href="/approvals">Approvals (3)</a>' in page


def test_what_has_no_reading_is_no_card_only_a_count_with_a_list(world):
    world.rec("up", d("core-a"), d("node-c"), d("app-01"))
    page = world.root()
    assert cards(page) == [] and "Nothing is wrong right now." in page
    assert '<a class="gray" href="/lab-map?readings=silent">1 without a reading</a>' in page


def test_the_words_of_an_alert_are_text(world):
    world.rec("jobs", d("<b>x@data-b", "fail", '<script>alert(1)</script>" onclick="x'))
    page = world.root()
    assert "<script" not in page and "<b>x" not in page and '" onclick="x' not in page


def test_a_check_that_only_counts_the_alarms_gets_no_card_of_its_own(world):
    broken(world)
    world.rec("jobs", d("no-alarm-fires", "fail", "1 alarm firing"))
    page = world.root()
    assert len(cards(page)) == 1 and "1 alarm firing" not in words(cards(page)[0][1])
    world.rec("named-alerts", d("named-alerts-ok"))  # the alarm is gone, the check still red
    assert "1 alarm firing" in words(world.root())


# ---------------------------------------------------------------- Send an agent
def test_send_an_agent_leads_to_the_confirm_step_and_says_when_one_went(world):
    broken(world)
    card = card_with(world.root(), "the clean-up failed")
    assert "send=1" in link(card, "Send an agent")
    assert link(card_with(world.root(may_send=False), "clean-up"), "Send an agent") is None
    key = next(r.key for r in world.site.board(world.doc()).rows if "clean-up" in r.key)
    world.sender.said[key] = Sent("working", "probe-a", "probe-a is on it.")
    card = card_with(world.root(), "the clean-up failed")
    assert '<span class="btn off" aria-disabled="true">Agent sent</span>' in card
    assert "probe-a is on it." in words(card) and link(card, "Send an agent") is None
    world.sender.said.clear()
    world.sender.up = False
    assert "Send an agent" not in world.root() and "Agent sent" not in world.root()


# ---------------------------------------------------------------- Dismiss
def test_dismiss_asks_why_in_the_same_card(world):
    broken(world)
    href = link(card_with(world.root(), "the clean-up failed"), "Dismiss")
    assert href.startswith("/?why=") and "#p-" in href
    query = href[2:].partition("#")[0]
    page = world.root(query)
    card = card_with(page, "the clean-up failed")
    assert f'action="{dismiss.DISMISS}"' in card and "Why?" in card
    for why, (label, _how) in dismiss.REASONS.items():
        assert f'name="why" value="{why}"' in card and f">{label}</button>" in card
    assert f'content="30;url=/?{html.escape(query)}"' in page  # a reload keeps it open
    assert page.count("<form") == 1


def test_a_viewer_who_cannot_dismiss_gets_no_button(world):
    broken(world)
    page = world.root(actor=None, may_send=False)
    assert "Dismiss" not in page and len(cards(page)) == 2


def test_a_security_alert_has_no_dismiss_and_a_way_to_where_it_is_closed(world):
    broken(world)
    card = card_with(world.root(), "a disk is wearing out")
    assert link(card, "Dismiss") is None and "/hud/list?source=named-alerts" in card
    world.hud.opens = {"named-alerts": ("https://cases.example.com/x", "Open the case manager")}
    card = card_with(world.root(), "a disk is wearing out")
    assert link(card, "Open the case manager") == "https://cases.example.com/x"


def case_alert(world, tmp_path, sock_dir, request, *, closer_on=True, **over):
    """One case-store alert under the security source, and the hub's closer as ``serve`` sets it."""
    spec = next(s for s in SPECS if s.id == "named-alerts")
    spec = replace(spec, mapping={"builtin": "case-alerts", "module": "alerts"})
    built = record([alert(7, alert_title="an invented sign-in", **over)])
    now = world.clock()
    built.update(generated_at=mapping.iso(now), valid_until=mapping.iso(now + 900))
    world.rec("named-alerts", *mapping.case_alerts(built, spec.mapping, now))
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(sock_dir / "c.sock"))
    listener.listen()
    request.addfinalizer(listener.close)
    if closer_on:
        world.hud.closer = CloseSite(
            world.approvals, [spec], socket=sock_dir / "c.sock", state=tmp_path / "state.json"
        )
    world.hud.opens = {"named-alerts": ("https://cases.example.com/a?id={id}", "Open the case")}
    return card_with(world.root(), "an invented sign-in")


def test_an_open_security_alert_has_its_close_button(world, tmp_path, short_sock_dir, request):
    card = case_alert(world, tmp_path, short_sock_dir, request)
    there = link(card, "Close this alert")
    assert there == f"{PAGE}?item=named-alerts%2Fmetrics%2F7"
    assert link(card, "Open the case") is None and link(card, "Dismiss") is None
    # the list and the reading's own page carry it too
    for query in ("source=named-alerts", "source=named-alerts&item=7"):
        _code, _type, body, _head = world.hud.handle(H.LIST, query, world.doc(), user=ME)
        assert "Close this alert</a>" in body.decode("utf-8"), query


def test_an_alert_in_a_case_leads_to_the_case_manager(world, tmp_path, short_sock_dir, request):
    card = case_alert(world, tmp_path, short_sock_dir, request, cases=[{"case_id": 1}])
    assert link(card, "Open the case") == "https://cases.example.com/a?id=7"
    assert link(card, "Close this alert") is None


def test_with_the_closer_off_no_card_offers_to_close(world, tmp_path, short_sock_dir, request):
    card = case_alert(world, tmp_path, short_sock_dir, request, closer_on=False)
    assert link(card, "Close this alert") is None
    assert link(card, "Open the case") == "https://cases.example.com/a?id=7"


# ---------------------------------------------------------------- the working agents
def steps(world):
    world.ev("s1", "probe-a", "session_start", ago=100)
    world.ev("s1", "probe-a", "prompt", ago=90)
    world.ev("s1", "probe-a", "usage", ago=80)
    world.ev("s1", "probe-a", "tool_start", METRICS, ago=70)
    world.ev("s1", "probe-a", "tool_end", METRICS, ago=69, outcome="error")
    world.ev("s1", "probe-a", "prompt", ago=68)
    world.ev("s1", "probe-a", "tool_start", "mcp__broker__broker_call", ago=60)
    world.ev("s1", "probe-a", "tool_end", "mcp__broker__broker_call", ago=59, outcome="denied")
    world.ev("s1", "probe-a", "tool_start", METRICS, ago=50)
    world.ev("s1", "probe-a", "tool_end", METRICS, ago=48, outcome="success")
    world.ev("s1", "probe-a", "prompt", ago=12)


def test_the_steps_are_the_run_pages_newest_first(world):
    steps(world)
    events = world.store.events(limit=None)
    got = steps_of(events, {}, {"metrics_read/query": "Reading the meters"}, world.clock())
    assert [(s["kind"], s["status"], s["running"]) for s in got] == [
        ("model-call", "ok", True),
        ("tool-call", "ok", False),
        ("broker-request", "refused", False),
        ("model-call", "ok", False),
        ("tool-call", "error", False),
        ("model-call", "ok", False),
    ]
    assert got[1]["words"] == "Reading the meters" and got[1]["duration_ms"] == 2000


def run_card(page):
    (hit,) = re.findall(r'<article class="run [^>]*id="r-s1".*?</article>', page, re.S)
    return hit


def test_a_working_agent_shows_four_steps_and_the_rest_on_asking(world, tmp_path):
    steps(world)
    card = run_card(world.root())
    assert card.count("<li") == ROWS and "Show all 6 steps" in card
    assert "Thinking" in card and "Model thinks" not in card and "12 s so far" in card
    assert "<em>not allowed</em>" in card and "Open the full page" not in card
    opened = world.root("open=s1")
    card = run_card(opened)
    assert card.count("<li") == 6 and "<em>did not work</em>" in card and "Show fewer" in card
    assert "Its full page is there once it has finished." in card
    assert 'content="30;url=/?open=s1"' in opened

    runs = tmp_path / "runs.json"
    run = {
        "run_id": "s1", "agent": "probe-a", "started_at": iso(world.clock() - 100),
        "duration_ms": None, "status": "ok", "code": None, "input_tokens": None,
        "output_tokens": None, "token_budget": None, "cloud_fallback": None,
        "steps_left_out": 0, "steps": [],
    }  # fmt: skip
    doc = {
        "schema": "homelabnext.agent_ops.runs/1",
        "written_at": iso(world.clock()),
        "days": 1,
        "left_out": 0,
        "runs": [run],
    }
    runs.write_text(json.dumps(doc))
    world.site.runs = AgentRunsSite(runs, clock=world.clock)
    card = run_card(world.root("open=s1"))
    assert 'href="/agent-runs/run?id=s1">Open the full page</a>' in card


def test_a_working_session_is_one_line_with_no_page(world):
    world.step("w1", ago=5, target="data-b")
    page = world.root()
    working = page.split('aria-label="Working now"')[1].split("</section>")[0]
    assert "1 session" in working and "data-b" in working
    assert "<li" not in working and "agent-runs" not in working and 'class="btn"' not in working


def test_nothing_working_says_so(world):
    assert "Nothing is working right now." in world.root()


# ---------------------------------------------------------------- over the wire
def serve(world):
    srv = make_server(
        world.doc, host=LOOPBACK, agents=world.agents, hud=world.hud,
        approvals=world.approvals,
    )  # fmt: skip
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    host, port = srv.server_address[:2]
    return srv, f"http://{host}:{port}"


def test_dismiss_undo_and_the_pages_over_the_wire(world, tmp_path):
    broken(world)
    srv, base = serve(world)

    def get(path, headers=APPROVER):
        code, _head, body = request(base, path, headers=headers)
        return code, body.decode()

    def post(path, fields):
        head = {**APPROVER, "Content-Type": FORM, "Origin": base}
        body = urllib.parse.urlencode(fields).encode()
        code, out, _raw = request(base, path, method="POST", headers=head, body=body)
        return code, out

    try:
        assert 'id="items"' not in get("/", {})[1]  # signed out: the public page, as ever
        assert get(H.CLASSIC, {})[0] == 403 and get(H.ALL_PAGES, {})[0] == 403
        assert "Needs you now" in get(H.CLASSIC, AUTHORIZED)[1]
        assert f'href="{H.CLASSIC}"' in get(H.ALL_PAGES, AUTHORIZED)[1]
        href = link(card_with(get("/")[1], "the clean-up failed"), "Dismiss")
        card = card_with(get(href.partition("#")[0])[1], "the clean-up failed")
        fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', card))
        assert post(dismiss.DISMISS, fields)[0] == 400  # neither a choice nor a reason
        assert post(dismiss.DISMISS, {**fields, "why": "other"})[0] == 400
        assert post(dismiss.DISMISS, {**fields, "why": "fixed", "how": "1d"})[0] == 400
        code, head = post(dismiss.DISMISS, {**fields, "why": "fixed"})
        assert code == 303 and head["Location"] == f"/?dismissed={fields['item']}"
        after = get(head["Location"])[1]
        assert len(cards(after)) == 1 and "1 dismissed" in words(after)
        assert f'content="30;url={head["Location"]}"' in after
        (undo,) = re.findall(rf'action="{dismiss.UNDO}">(.*?)</form>', after, re.S)
        listed = get("/?open=dismissed")[1]
        assert "Still yellow. Dismissed by operator" in listed
        log = (tmp_path / "access.jsonl").read_text()
        assert '"reason":"fixed"' in log.replace(" ", "")
        fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', undo))
        assert post(dismiss.UNDO, fields)[0] == 303
        assert len(cards(get("/")[1])) == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_start_page_that_cannot_be_built_leaves_the_old_one(world):
    def no(*a, **kw):
        raise RuntimeError("x")

    world.hud.start.page = no
    page = world.root()
    assert "The start page could not be built (RuntimeError)." in page and "Needs you now" in page


def test_the_setting_turns_it_on(tmp_path, registry):
    world = World(tmp_path, registry, LAYOUT, start=False)
    args = types.SimpleNamespace(lab_map=tmp_path / "layout.yml", guests=None, agent_runs=None)
    cli._lab_map_site(args, world.hud, registry)
    assert world.hud.start is None
    args.lab_map_start = True
    cli._lab_map_site(args, world.hud, registry)
    assert isinstance(world.hud.start, StartPage)


# ---------------------------------------------------------------- what a card says
def said(title, sentence, *, kind="status", value_text=""):
    item = types.SimpleNamespace(title=title, sentence=sentence, kind=kind, key="k")
    reading = types.SimpleNamespace(value_text=value_text)
    reading.source = "s"
    ctx = types.SimpleNamespace(
        names=types.SimpleNamespace(text=str), readings={"k": reading}, specs={}
    )
    return _full(item, ctx)


def check(title, raw, sentence, broken=""):
    """A failed check as the home page names it."""
    return said(*W.wrong_first(title, "C-1", raw, sentence, broken))


def test_a_check_is_said_by_what_is_wrong_never_by_what_should_be_true():
    broken = "{n} machine(s) without a fresh copy"
    raw = "count(stale) = 2 (want eq 0)"
    got = check("Every machine has a fresh copy", raw, "2 found, none expected", broken)
    assert got == "2 machines without a fresh copy"
    got = check("The name server answers", "fail C-1 no answer came", "no answer came")
    assert got == "No answer came"
    got = check("The notice service works", "x", "the answer was HTTP 500")
    assert got == "Check failed: The notice service works: the answer was HTTP 500"
    named = check("The notice service works (k)", "x", "no word of why")
    assert named == "Check failed: The notice service works: no word of why"


def test_an_alert_is_said_by_its_summary_alone_and_by_its_name_without_one():
    name = f"Clock not synced ({NET}40:9100)"
    summary = "The clock of data-b is not being synchronised to a time server, for 30 minutes"
    assert said(name, summary) == summary
    assert said(name, "firing") == name and said(name, "ACT") == name and said(name, "") == name


def test_a_figure_keeps_the_name_it_is_of():
    got = said("Disk space: /data", "93 %, over the limit", value_text="93 %")
    assert got == "Disk space: /data: 93 %, over the limit"
    assert said("Lost jobs", "3 found, none expected") == "Lost jobs: 3 found, none expected"
    assert said("Jobs: 6 failing", "The first 5: a; b.", kind="group") == "Jobs: 6 failing"


def test_the_card_drops_the_technical_prefix_and_keeps_it_as_the_accessible_name(world):
    broken(world)
    card = card_with(world.root(), "the clean-up failed")
    assert re.search(
        r'class="t" title="the clean-up failed"><span class="sr">\w+: </span>the', card
    )
    name = 'aria-label="node-c: status-hub / clean-up@node-c"'
    assert name in card and 'aria-label="Dismiss: status-hub / clean-up@node-c"' in card
    assert "status-hub / clean-up" not in words(card)


def test_a_tool_is_said_in_the_maps_words(tmp_path, registry):
    layout = {**COUNTING, "agent_tool_words": {"metrics-read": "Read the meters"}}
    world = World(tmp_path, registry, layout)
    world.healthy()
    steps(world)
    card = run_card(world.root("open=s1"))
    assert "Read the meters" in card and "metrics_read" not in card
    assert "broker / broker_call" in card  # no words for it: its name, as before


# ---------------------------------------------------------------- the quiet, and the styles
def test_a_quiet_source_has_no_card_and_stands_in_the_list_with_why(world):
    world.rec("sensor", d("capture-loss"))  # on node-c
    world.rec("guests", d("odd"))  # on no machine
    world.clock.t += 7 * 86400  # those two go quiet, the others report
    world.rec("up", *[d(n) for n in ("core-a", "data-b", "node-c", "app-01")])
    for source in ("catalog", "alerts", "named-alerts", "ups"):
        world.rec(source, d(f"{source}-ok"))
    world.rec("jobs", d("clean-up@node-c", "warn", "the clean-up failed"))
    page = world.root()
    assert [level for level, _ in cards(page)] == ["warning"]
    assert "capture-loss" not in cards(page)[0][1]
    _code, _ctype, body, _headers = world.site.handle(L.ROUTE, "readings=silent", world.doc())
    listed = words(body.decode())
    assert "node-c" in listed and "capture-loss" in listed and "odd" in listed
    assert "not been able to read" in listed


def test_the_page_styles_nothing_of_the_agent_cards_by_their_state_classes():
    """A place of an agent card has the class ``working``: a rule of that name crushed it."""
    own = _CSS[len(L._CSS + L.AG.CSS) :]
    assert not re.search(r"\.(working|rest|slot|card|quiet|empty)\b", own)


# ---------------------------------------------------------------- one endpoint, one card
ENDPOINTS = {
    **COUNTING,
    "same_endpoint": {"alarms": ["named-alerts"], "targets": ["up", "jobs"]},
    "counting_checks": [
        {"check": "catalog/points-down", "counts": "up"},
        {"check": "catalog/units-failed", "counts": "named-alerts/UnitFailed"},
        {"check": "jobs/all-points", "counts": "up"},
    ],
}
AT = f"{NET}40:8013"


@pytest.fixture
def pointed(tmp_path, registry):
    out = World(tmp_path, registry, ENDPOINTS)
    out.healthy()
    return out


def server_off(world):
    world.rec("up", d("core-a"), d("data-b"), d("node-c"), d("app-01"), d(AT, "fail", "down"))
    world.rec("jobs", d(f"http://{AT}/health@0123abcd", "fail", "the probe answers nothing"))
    world.rec("named-alerts", d(f"TargetDown:{AT}", "fail", "the model server is unreachable"))
    world.clock.t += 60
    world.rec(
        "named-alerts",
        d(f"TargetDown:{AT}", "fail", "the model server is unreachable"),
        d(f"ProbeDown:http://{AT}/health", "fail", "the probe has failed"),
    )


def test_the_signs_of_one_endpoint_are_one_card_led_by_the_oldest_alarm(pointed):
    server_off(pointed)
    page = pointed.root()
    (only,) = [c for _level, c in cards(page)]
    assert "1 alert" in words(page) and "and 3 more signs of the same" in only
    assert re.search(r'class="t" title="the model server is unreachable"', only)
    assert "probe has failed" not in only
    opened = link_of_signs(only)
    (only,) = [c for _level, c in cards(pointed.root(opened))]
    assert "the probe has failed" in only and "the probe answers nothing" in only
    assert only.count("<li>") == 3 and "\u25b4</a>" in only


def link_of_signs(card):
    href = re.search(r'<p class="signs"><a href="/\?([^"#]*)#', card)[1]
    return html.unescape(href)


def test_without_an_alarm_the_target_leads_and_two_alarms_alone_stay_two(pointed):
    pointed.rec("up", d("core-a"), d("data-b"), d("node-c"), d("app-01"), d(AT, "fail", "down"))
    pointed.rec("jobs", d(f"http://{AT}/health", "fail", "no answer"))
    (only,) = [c for _level, c in cards(pointed.root())]
    assert "and 1 more sign of the same" in only and f'aria-label="data-b: up / {AT}"' not in only
    pointed.healthy()
    exporter = f"{NET}40:9100"
    pointed.rec(
        "named-alerts",
        d(f"BackupFailed:{exporter}@0123abcd", "warn", "the sync job failed"),
        d(f"BackupFailed:{exporter}@4567cdef", "warn", "the other job failed"),
    )
    page = pointed.root()
    assert len(cards(page)) == 2 and "of the same" not in page


def test_an_alarm_about_another_machine_is_not_folded(pointed):
    exporter = f"{NET}40:9100"
    pointed.rec("up", d("core-a"), d("data-b"), d("node-c"), d("app-01"), d(exporter, "fail"))
    pointed.rec(
        "named-alerts",
        Draft(f"BackupFailed:{exporter}", "warn", "the job failed", details={"host": "node-c"}),
    )
    assert len(cards(pointed.root())) == 2


def why_fields(world):
    """The hidden fields of the first card's question, as the hub drew them."""
    href = link(cards(world.root())[0][1], "Dismiss")
    card = cards(world.root(href[2:].partition("#")[0]))[0][1]
    return dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', card))


def press(world, fields):
    """One POST of the Dismiss form, over the wire; the status."""
    srv, base = serve(world)
    try:
        head = {**APPROVER, "Content-Type": FORM, "Origin": base}
        body = urllib.parse.urlencode({**fields, "why": "known"}).encode()
        return request(base, dismiss.DISMISS, method="POST", headers=head, body=body)[0]
    finally:
        srv.shutdown()
        srv.server_close()


def dismissable(world):
    world.views["sources"] = {"named-alerts": {"category": "alarms", "security": False}}


def test_dismiss_takes_the_whole_folded_card_and_a_later_sign_leads_a_new_one(pointed, tmp_path):
    dismissable(pointed)
    server_off(pointed)
    fields = why_fields(pointed)
    assert [k for k in fields if k.startswith("also")] == ["also1", "also2", "also3"]
    assert press(pointed, fields) == 303
    page = pointed.root()
    assert cards(page) == [] and "4 dismissed" in words(page)
    log = [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]
    done = [x for x in log if x.get("outcome") == "ok" and x.get("reason") == "known"]
    assert len(done) == 4 and len({x["item"] for x in done}) == 4
    pointed.rec(
        "jobs",
        d(f"http://{AT}/health@0123abcd", "fail", "the probe answers nothing"),
        d(f"http://{AT}/ready", "fail", "it is not ready"),
    )
    (only,) = [c for _level, c in cards(pointed.root())]
    assert "it is not ready" in only and "of the same" not in only


def test_each_reading_of_the_one_press_is_checked_as_on_its_own(pointed):
    dismissable(pointed)
    server_off(pointed)
    fields = why_fields(pointed)
    forged = {
        **fields,
        "also2": fields["also2"][:-1] + ("0" if fields["also2"][-1] != "0" else "1"),
    }
    assert press(pointed, forged) == 403
    assert press(pointed, {**fields, "also13": fields["also1"]}) == 400
    assert press(pointed, {**fields, "also1": "x|y|z"}) == 400
    assert "and 3 more" in pointed.root() and "dismissed" not in words(pointed.root())
    # one that changed since the person saw it stays; the others go
    pointed.rec("jobs", d(f"http://{AT}/health@0123abcd", "warn", "the probe is slow"))
    assert press(pointed, fields) == 303
    (only,) = [c for _level, c in cards(pointed.root())]
    assert "the probe is slow" in only and "of the same" not in only


def test_the_question_says_how_many_readings_it_takes(pointed):
    dismissable(pointed)
    server_off(pointed)

    def question():
        href = link(cards(pointed.root())[0][1], "Dismiss")
        return words(cards(pointed.root(href[2:].partition("#")[0]))[0][1])

    assert "All 4 readings of this card." in question()
    pointed.views["sources"]["jobs"] = {"category": "checks", "security": True}  # its probe stays
    assert "3 of the 4 readings of this card; the others stay." in question()


def test_a_reading_that_may_not_be_dismissed_is_not_taken_by_naming_it(pointed):
    dismissable(pointed)
    server_off(pointed)
    fields = why_fields(pointed)
    pointed.views["sources"] = {"jobs": {"category": "checks", "security": True}}
    pointed.views["sources"]["named-alerts"] = {"category": "alarms", "security": False}
    assert press(pointed, fields) == 303  # the alarms and the target go
    (only,) = [c for _level, c in cards(pointed.root())]
    assert "the probe answers nothing" in only and link(only, "Dismiss") is None


def test_a_check_is_counted_once_only_where_what_it_counts_has_a_card(pointed):
    server_off(pointed)
    pointed.rec(
        "catalog",
        d("points-down", "fail", "1 point not answering"),
        d("units-failed", "fail", "1 unit failed"),
    )
    said = words(" ".join(c for _level, c in cards(pointed.root())))
    assert "1 point not answering" not in said and "1 unit failed" in said
    pointed.rec("named-alerts", d(f"UnitFailed:{NET}40:9100", "fail", "a unit has failed"))
    said = words(" ".join(c for _level, c in cards(pointed.root())))
    assert "1 unit failed" not in said


def test_a_red_check_of_one_alarm_rule_goes_behind_its_yellow_card_and_no_other(pointed):
    pointed.rec("catalog", d("units-failed", "fail", "1 unit failed"))
    pointed.rec("jobs", d("all-points", "fail", "1 point not answering"))
    pointed.rec("up", d(AT, "warn", "slow to answer"))
    pointed.rec("named-alerts", d(f"OtherRule:{NET}40:9100", "warn", "something else"))
    said = words(" ".join(c for _level, c in cards(pointed.root())))
    assert "1 unit failed" in said
    pointed.rec("named-alerts", d(f"UnitFailed:{NET}40:9100", "warn", "a unit has failed"))
    said = words(" ".join(c for _level, c in cards(pointed.root())))
    assert "a unit has failed" in said and "1 unit failed" not in said
    assert "1 point not answering" in said  # it counts a whole source: red stays beside yellow


# ---------------------------------------------------------------- alarms that cannot be read
def test_alarms_that_cannot_be_read_are_a_yellow_card(world):
    world.views["sources"]["named-alerts"] = {"category": "alarms", "security": False}
    broken(world)
    world.rec("named-alerts", error="no answer")
    world.clock.t += 7 * 86400
    page = world.root()
    said = [(level, c) for level, c in cards(page) if "The alarms cannot be read since" in c]
    assert [level for level, _ in said] == ["warning"]
    assert "a disk is wearing out" not in page


# ---------------------------------------------------------------- a rule in trial
def test_a_rule_in_trial_that_failed_is_a_sentence():
    said = products.shadow_failures
    text = "0 would-act, 0 quiet, 1 failed, 333 other in the last 7d 0h; first A, latest B"
    assert said(text) == "1 of 334 runs failed in the last 7 days"
    capped = "1 would-act, 0 quiet, 2 failed in the last 6h 0m; first A, latest B"
    more = " (the newest pages only: narrow the window)"
    assert said(capped + more) == "2 of the newest 3 runs failed in the last 6h 0m"
    assert said("0 would-act, 1 quiet, 0 failed in the last 1d 0h; first A, latest B") == ""
    assert said("any other words") == ""


def test_the_middle_of_the_map_counts_the_same_cards_as_the_top_line(pointed):
    server_off(pointed)
    pointed.rec(
        "jobs",
        d("all-points", "fail", "1 point not answering"),  # on no machine, counted: no card
        d("clean-up@node-c", "warn", "the clean-up failed"),
    )

    def middle(page):
        hit = re.search(r'<a class="whole".*?</a>', page, re.S)[0]
        return re.findall(r'<text class="sub"[^>]*>([^<]*)<', hit)

    page = pointed.root()
    assert middle(page) == ["1 alert", "1 warning"]
    assert [level for level, _ in cards(page)] == ["alert", "warning"]
    # the Lab map page says of the whole lab what stands on no machine, as before
    _code, _ctype, body, _headers = pointed.site.handle(L.ROUTE, "", pointed.doc())
    assert middle(body.decode()) == ["1 alert"]


def test_a_lab_wide_reading_that_went_quiet_never_looks_well_in_the_middle(world):
    world.rec("guests", d("odd"))  # on no machine
    world.clock.t += 7 * 86400
    world.rec("up", *[d(n) for n in ("core-a", "data-b", "node-c", "app-01")])
    for source in ("catalog", "alerts", "named-alerts", "ups"):
        world.rec(source, d(f"{source}-ok"))
    world.rec("sensor", d("capture-loss"))
    page = world.root()
    assert cards(page) == []
    middle = re.search(r'<a class="whole".*?</a>', page, re.S)[0]
    assert 'class="lamp silent"' in middle and "without a reading" in middle


# ---------------------------------------------------------------- which one leads, and what folds
def target_down(world, *more):
    world.rec("up", d("core-a"), d("data-b"), d("node-c"), d("app-01"), d(AT, "fail", "down"))
    if more:
        world.rec("named-alerts", *more)


def only_card(world):
    (card,) = cards(world.root())
    return card


def test_the_worst_reading_leads_the_card_not_an_older_warning_alarm(pointed):
    pointed.rec("named-alerts", d(f"BackupFailed:{AT}", "warn", "the backup failed"))
    pointed.clock.t += 600
    target_down(pointed, d(f"BackupFailed:{AT}", "warn", "the backup failed"))
    level, card = only_card(pointed)
    assert level == "alert" and re.search(r'class="t" title="[^"]*down"', card)


def test_two_paths_of_one_port_are_two_services(pointed):
    pointed.rec(
        "jobs",
        d(f"http://{AT}/shop", "fail", "the shop does not answer"),
        d(f"http://{AT}/docs", "warn", "the docs are slow"),
    )
    assert len(cards(pointed.root())) == 2
    target_down(pointed)  # the port joins the worst of them
    red, yellow = cards(pointed.root())
    assert "the shop does not answer" in red[1] and "1 more sign" in red[1]
    assert "the docs are slow" in yellow[1] and "of the same" not in yellow[1]


def test_an_ipv6_address_is_one_endpoint_in_a_url_and_in_an_alarm(pointed):
    at = "[2001:db8::7]:8013"
    pointed.rec("jobs", d(f"http://{at}/health", "fail", "no answer"))
    pointed.rec("named-alerts", d(f"ProbeDown:http://{at}/health", "fail", "the probe failed"))
    pointed.rec("up", d("core-a"), d(at, "fail", "down"))
    assert "and 2 more signs" in only_card(pointed)[1]


# ---------------------------------------------------------------- a check that counts
def check_cards(world):
    return words(" ".join(c for _level, c in cards(world.root())))


def test_a_check_worse_than_what_it_counts_keeps_its_card(pointed):
    pointed.rec("up", d(AT, "warn", "slow"))
    pointed.rec("catalog", d("points-down", "fail", "1 point not answering"))
    assert "1 point not answering" in check_cards(pointed)


def test_a_check_keeps_its_card_while_an_agent_is_on_it_or_it_waits_for_a_person(pointed):
    target_down(pointed)
    pointed.rec("catalog", d("points-down", "fail", "1 point not answering"))
    assert "1 point not answering" not in check_cards(pointed)
    key = next(r.key for r in pointed.site.board(pointed.doc()).rows if "points-down" in r.key)
    pointed.sender.said[key] = Sent("working", "probe-a", "probe-a is on it.")
    assert "1 point not answering" in check_cards(pointed)
    pointed.sender.said.clear()
    sources = pointed.views["words"]["sources"]
    sources.setdefault("catalog", {})["waits"] = [
        {"name": "points-down", "waits_for": "owner", "step": "Look at the cable."}
    ]
    assert "1 point not answering" in check_cards(pointed)


# ---------------------------------------------------------------- alarms that cannot be read
def alarms(world, *sources):
    world.views["sources"] = {s: {"category": "alarms", "security": False} for s in sources}


def test_alarms_never_read_are_a_yellow_card_and_counted(tmp_path, registry):
    world = World(tmp_path, registry)
    alarms(world, "named-alerts")
    for source in ("jobs", "guests", "catalog", "alerts", "ups", "sensor"):
        world.rec(source, d(f"{source}-ok"))
    world.rec("up", *[d(n) for n in ("core-a", "data-b", "node-c", "app-01")])
    level, card = only_card(world)
    assert level == "warning" and "The alarms have never been read (" in card
    assert "1 warning" in words(world.root())


def test_a_red_card_of_a_source_of_alarms_stays_red():
    """A liveness probe's source is read as failing, not as silent (``on_error: fail``)."""
    row = {"id": "probe", "state": "fail", "last_ok": "", "on_error": "fail", "error": "no answer"}
    ctx = types.SimpleNamespace(sources=[row], specs={}, source_title=str, now=0.0)
    views = {"sources": {"probe": {"category": "alarms"}}}
    item = H.Item(
        id="0" * 16, kind="source", key="probe/_source", state="fail", lane="now", title="probe",
        sentence="No answer yet from probe.", since="", observed_at="", what="", of=("probe",),
    )  # fmt: skip
    got = _unreadable(item, ctx, views)
    assert got.state == "fail" and got.sentence == "The alarms have never been read (probe)."


def test_a_card_of_alarms_and_other_sources_keeps_its_words_and_names_what_it_hides(world):
    alarms(world, "named-alerts")
    silent = ("jobs", "guests", "catalog", "alerts", "named-alerts", "ups")
    world.clock.t += 7 * 86400
    world.rec("up", *[d(n) for n in ("core-a", "data-b", "node-c", "app-01")])
    world.rec("sensor", d("sensor-ok"))
    (card,) = [c for _level, c in cards(world.root()) if "The alarms cannot be read" in c]
    sentence = re.search(r'class="t" title="([^"]*)"', card)[1]
    assert sentence.startswith("The alarms cannot be read since") and "(named-alerts)" in sentence
    assert f"and {len(silent) - H.GROUP_AT} more" in sentence
    assert link(card, "Dismiss") is None


# ---------------------------------------------------------------- what is borrowed from a sign
def test_from_a_sign_under_the_leader_only_the_words_and_no_button_are_taken(pointed):
    target_down(pointed, d(f"TargetDown:{AT}", "fail", "the model server is unreachable"))
    key = next(r.key for r in pointed.site.board(pointed.doc()).rows if r.source == "up")
    assert "Send an agent" in only_card(pointed)[1]
    pointed.sender.said[key] = Sent(
        "failed", "probe-b", "probe-b could not.", offer=True, run_id="r-9"
    )
    card = only_card(pointed)[1]
    assert "probe-b could not." in card and "Agent sent" in card
    assert "Send an agent" not in card and "send=1" not in card and "r-9" not in card
    pointed.sender.said[key] = Sent("asks-approval", "probe-b", "probe-b asks for approval.")
    card = only_card(pointed)[1]
    assert "probe-b asks for approval." in card
    assert '<a href="/approvals">Read its request</a>' in card


def test_in_a_zone_the_pages_show_no_utc_time(tmp_path, registry):
    world = World(tmp_path, registry)
    world.healthy()
    broken(world)
    world.site.clock = LocalClock("America/Chicago")
    page = world.root()
    assert re.search(r"As of \d{1,2}:\d\d [AP]M C[SD]T<", page)
    assert not re.search(r"\d\d:\d\dZ\b| UTC<", page)
    for query in ("", "readings=all", "readings=silent"):
        body = world.site.handle("/lab-map", query, world.doc())[2].decode("utf-8")
        assert re.search(r"As of \d{1,2}:\d\d [AP]M C[SD]T<", body) and " UTC<" not in body


# ---------------------------------------------------------------- the top row and All pages fold
MENU = [
    {
        "id": "overview",
        "title": "Overview",
        "kind": "panel",
        "panel": "exceptions",
        "available": True,
    },
    {"id": "modules", "title": "All modules", "kind": "panel", "panel": "grid", "available": True},
    {"id": "governance", "title": "Proposals", "kind": "panel", "panel": "grid", "available": True},
    {"id": "sources", "title": "Sources", "kind": "panel", "panel": "sources", "available": True},
    {
        "id": "dash",
        "title": "Dashboards",
        "kind": "external",
        "href": "https://dash.example.test",
        "available": True,
    },
    {"id": "missing", "title": "Optional tool", "kind": "external", "available": False},
    {
        "id": "topo",
        "title": "Topology",
        "kind": "page",
        "panel": "topology",
        "href": "/topology",
        "group": "maps",
        "available": True,
    },
    {
        "id": "approvals",
        "title": "Approvals",
        "kind": "page",
        "panel": "approvals",
        "href": "/approvals",
        "group": "private",
        "available": True,
    },
    {
        "id": "off-priv",
        "title": "Hidden private",
        "kind": "page",
        "panel": "baselines",
        "href": "/baselines",
        "group": "private",
        "available": False,
    },
]


def header_of(page):
    return re.search(r"<header>(.*?)</header>", page, re.S)[1]


def fold_of(page):
    return re.search(r'<details class="pages"[^>]*>(.*?)</details>', page, re.S)[1]


def render_doc(world, doc, query=""):
    code, ctype, body, _head = world.hud.root(query, doc, ME, actor=ME, may_send=True)
    assert (code, ctype) == (200, H.HTML)
    return body.decode("utf-8")


def test_top_row_links_and_all_pages_fold_cover_the_menu(world):
    doc = {**world.doc(), "menu": MENU, "main": "overview"}
    world.views["menu"] = [
        {"id": "overview", "panel": "exceptions"},
        {"id": "modules", "panel": "grid"},
        {"id": "governance", "panel": "grid", "select": {"sources": ["jobs"]}},
    ]
    page = render_doc(world, doc)
    top = header_of(page)
    before_fold = top.split("<details")[0]
    assert f'<a class="home" href="{H.PANELS}#view-overview">Overview</a>' in before_fold
    assert f'<a class="home" href="{H.PANELS}#view-modules">All modules</a>' in before_fold
    assert "Proposals" not in before_fold
    assert f'href="/?open={PAGES}"' in top and '<details class="pages">' in top
    fold = fold_of(page)
    for href, label in (
        (f"{H.PANELS}#view-overview", "Overview"),
        (f"{H.PANELS}#view-modules", "All modules"),
        (f"{H.PANELS}#view-governance", "Proposals"),
        (f"{H.PANELS}#view-sources", "Sources"),
        ("https://dash.example.test", "Dashboards"),
        ("/topology", "Topology"),
        ("/approvals", "Approvals"),
        (H.CLASSIC, "The old start page"),
    ):
        assert f'href="{href}"' in fold and f">{label}</a>" in fold
    assert "<h4>maps</h4>" in fold and "<h4>private</h4>" in fold
    assert '<span class="off" title="not registered">Optional tool</span>' in fold
    assert "Hidden private" not in fold

    opened = render_doc(world, doc, f"open={PAGES}")
    assert '<details class="pages" open>' in opened
    assert f'content="30;url=/?open={PAGES}"' in opened
    assert '<summary><a class="home" href="/">All pages \u25b4</a></summary>' in opened


def test_missing_modules_or_alert_source_shows_no_such_link(world):
    base = world.doc()
    world.views["menu"] = [
        {"id": "overview", "panel": "exceptions"},
        {"id": "governance", "panel": "grid", "select": {"sources": ["jobs"]}},
    ]
    world.views["sources"] = {
        sid: {"category": "alarms", "security": False} for sid in world.hud.specs
    }
    no_modules = [m for m in MENU if m["id"] != "modules"]
    page = render_doc(world, {**base, "menu": no_modules, "main": "overview"})
    before_fold = header_of(page).split("<details")[0]
    assert f'href="{H.PANELS}#view-overview"' in before_fold
    assert "All modules" not in before_fold and "Proposals" not in before_fold
    assert "Open alerts" not in before_fold

    no_overview = [m for m in no_modules if m["id"] != "overview"]
    page = render_doc(world, {**base, "menu": no_overview, "main": ""})
    assert f"{H.PANELS}#view-" not in header_of(page).split("<details")[0]


def test_open_alerts_link_counts_present_readings_of_security_source(world):
    world.views["sources"] = {
        sid: {"category": "alarms", "security": sid == "named-alerts"} for sid in world.hud.specs
    }
    world.rec(
        "named-alerts",
        d("a-high", "fail", "suspicious login"),
        d("a-low", "ok", "informational sighting"),
    )
    page = world.root()
    before_fold = header_of(page).split("<details")[0]
    assert f'<a class="home" href="{H.LIST}?source=named-alerts">Open alerts (2)</a>' in before_fold

    world.rec("named-alerts", d("a-high", "fail", "suspicious login"))
    before_fold = header_of(world.root()).split("<details")[0]
    assert f'<a class="home" href="{H.LIST}?source=named-alerts">Open alerts (1)</a>' in before_fold

    base = world.doc()
    doc = {
        **base,
        "observations": [o for o in base["observations"] if o.get("source") != "named-alerts"],
    }
    before_fold = header_of(render_doc(world, doc)).split("<details")[0]
    assert f'<a class="home" href="{H.LIST}?source=named-alerts">Open alerts (0)</a>' in before_fold


def test_hostile_menu_titles_are_escaped_everywhere(world):
    evil = '<script>alert(1)</script>" onclick="x'
    hostile_menu = [
        {
            "id": "overview",
            "title": evil,
            "kind": "panel",
            "panel": "exceptions",
            "available": True,
        },
        {
            "id": "modules",
            "title": "<b>Mods</b>",
            "kind": "panel",
            "panel": "grid",
            "available": True,
        },
        {
            "id": "topo",
            "title": evil,
            "kind": "page",
            "panel": "topology",
            "href": "/topology",
            "group": "<img>grp",
            "available": True,
        },
    ]
    doc = {**world.doc(), "menu": hostile_menu, "main": "overview"}
    page = render_doc(world, doc)
    for text in (page, world.hud.handle(H.ALL_PAGES, "", doc, user=ME)[2].decode("utf-8")):
        assert "<script>" not in text and '" onclick="x' not in text
        assert "<b>Mods</b>" not in text and "<img>grp" not in text
        assert html.escape(evil, quote=True) in text
        assert "&lt;b&gt;Mods&lt;/b&gt;" in text
        assert "&lt;img&gt;grp" in text


def test_all_pages_route_lists_the_menu_in_its_middle(world):
    doc = {**world.doc(), "menu": MENU, "main": "overview"}
    code, ctype, body, _head = world.hud.handle(H.ALL_PAGES, "", doc, user=ME)
    assert (code, ctype) == (200, H.HTML)
    text = body.decode("utf-8")
    main = re.search(r"<main>(.*?)</main>", text, re.S)[1]
    assert "Every other page is in the menu." not in main
    assert f'href="{H.CLASSIC}"' in main and 'href="/">The start page</a>' in main
    for href, label in (
        (f"{H.PANELS}#view-overview", "Overview"),
        (f"{H.PANELS}#view-modules", "All modules"),
        (f"{H.PANELS}#view-governance", "Proposals"),
        (f"{H.PANELS}#view-sources", "Sources"),
        ("https://dash.example.test", "Dashboards"),
        ("/topology", "Topology"),
        ("/approvals", "Approvals"),
    ):
        assert f'href="{href}"' in main and f">{label}</a>" in main
    assert "<h4>maps</h4>" in main and "<h4>private</h4>" in main
    assert "Hidden private" not in main


def test_signed_out_visitor_sees_none_of_the_start_page_menu(world):
    broken(world)
    srv, base = serve(world)
    try:
        code, _head, raw = request(base, "/", headers={})
        assert code == 200
        pub = raw.decode("utf-8")
        assert 'class="pages"' not in pub and "Open alerts" not in pub
        assert f"{H.PANELS}#view-" not in pub and "Approvals (" not in pub
        assert request(base, H.ALL_PAGES, headers={})[0] == 403
        code, _head, raw = request(base, "/", headers=AUTHORIZED)
        assert code == 200 and 'class="pages"' in raw.decode("utf-8")
    finally:
        srv.shutdown()
        srv.server_close()
