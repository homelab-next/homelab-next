# SPDX-License-Identifier: Apache-2.0
"""The hub's data for the phone app (``/app/*.json``): the pages' own words and figures, who may
have them, what never leaves, and what an unreadable source looks like (docs/status.md, "The hub's
data for the phone app")."""

from __future__ import annotations

import html
import json
import re
import shutil
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "brief"))

from agent_helpers import AUTHORIZED, HOSTILE, front_door, request
from status_helpers import ROOT, T0
from test_approvals import (
    APPROVER,
    DIGEST,
    KEY,
    OTHER_DIGEST,
    RID,
    SETTINGS,
    FakeBroker,
    _post,
)
from test_approvals_grounding import PROPOSAL, _content
from test_hud import FORGED, NOT_VIEWER, WRONG_SECRET, Lab, d, text_of

from homelabnext.agent.schemas import schema_errors
from homelabnext.brief import store
from homelabnext.status import app as app_module
from homelabnext.status import approvals as A
from homelabnext.status import cli, mdsafe
from homelabnext.status import hud as H
from homelabnext.status import hud_words as W
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.app import BRIEF, HOME, READING, REQUEST, REQUESTS, ROUTES, AppSite
from homelabnext.status.approvals import ApprovalsSite, grounding_note
from homelabnext.status.brief import BriefSite
from homelabnext.status.dismiss import DismissSite
from homelabnext.status.hud_store import HudStore
from homelabnext.status.model import iso, parse_iso
from homelabnext.status.names import Names
from homelabnext.status.registers import RegistersSite
from homelabnext.status.serve import make_server

#: in both groups: sees every page and may decide
BOTH = {**AUTHORIZED, "X-Auth-Request-Groups": "hub-private-viewers,hub-approvers"}
VIEWER = dict(AUTHORIZED)
#: line and paragraph separators, a control character, quotes and markup
NASTY = HOSTILE + " \u2028\u2029\x07 \"'&amp;</script>"
FLOW = "source=dataflow-status&item=flow-a"
EXAMPLES = ROOT / "schemas" / "status" / "examples"
BUSY = json.loads((EXAMPLES / "brief.busy.json").read_text())


def path_of(route: str) -> str:
    return route + {READING: f"?{FLOW}", REQUEST: f"?request={RID}"}.get(route, "")


def proposal_row(**kw):
    content = _content("Checked CVE-2026-0001 and CVE-2026-9999.")
    row = {**FakeBroker().rows[0], "action": "vault.gate", "actor": "profile:vault"}
    return {**row, "params": {"name": "a.md", "content": content}, **kw}


class Rig:
    """The hub with every page the app repeats, over HTTP."""

    def __init__(
        self, tmp_path, *, agents=True, app=True, door=True, names=None, without=(), items=False
    ):
        self.lab = Lab(tmp_path, history=True)
        self.log_path = tmp_path / "access.jsonl"
        self.broker = FakeBroker()
        self.asked = 0  # of the broker
        self.built = 0  # documents
        self.serves = {}  # further pages of the website this hub has
        pending = self.broker.pending

        def counting():
            self.asked += 1
            return pending()

        self.broker.pending = counting
        clock = self.lab.clock
        self.approvals = ApprovalsSite(
            self.broker, SETTINGS, front_door(tmp_path), clock=clock, key=KEY
        )
        self.lab.site.waiting = self.approvals.waiting
        self.lab.site.apart = self.approvals.waiting_apart
        self.briefs = tmp_path / "briefs"
        self.brief = BriefSite(self.briefs, clock=clock)
        self.registers_dir = tmp_path / "registers"
        self.registers_dir.mkdir(exist_ok=True)
        for name in ("kanban.yml", "adr.json"):
            shutil.copy(ROOT / "examples" / "registers" / name, self.registers_dir)
        self.copied()
        self.registers = RegistersSite(self.registers_dir, clock=clock)
        parts = {"approvals": self.approvals, "brief": self.brief, "registers": self.registers}
        parts = {k: v for k, v in parts.items() if k not in without}
        self.app = AppSite(self.lab.site, **parts, names=names)
        self.items = None
        if items:
            self.items = HudStore(tmp_path / "person.sqlite", clock=clock)
            self.lab.site.dismissals = DismissSite(
                self.approvals, self.items, self.lab.site, self.lab.views
            )
        site = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path) if door else None,
            clock=clock,
        )
        self.srv = make_server(
            self.document,
            agents=site if agents else None,
            hud=self.lab.site,
            **parts,
            app=self.app if app else None,
            app_names=names,
        )
        threading.Thread(target=self.srv.serve_forever, args=(0.005,), daemon=True).start()
        host, port = self.srv.server_address[:2]
        self.base = f"http://{host}:{port}"

    def document(self):
        self.built += 1
        return self.lab.doc(**self.serves)

    def copied(self, ago=600, commit="0f1e2d3c4b5a"):
        """The hub got its copy of the registers ``ago`` seconds ago."""
        meta = {"commit": commit, "fetched_at": iso(self.lab.clock.t - ago)}
        (self.registers_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    def fill(self):
        """A usual day: values with a history, a failure, running work, a silent source."""
        for n, v in enumerate((3000, 4000, 9000, 16000, 31000)):
            self.lab.clock.t = T0 - 1200 + 300 * n
            self.lab.rec(
                "dataflow-status",
                d("flow-a", "warn", "31000 items wait", value=v),
                d("flow-b", "ok", "fine", value=3),
            )
            self.lab.history.record(self.lab.hub.snapshot(self.lab.clock())["observations"])
        self.lab.clock.t = T0
        self.lab.rec("orchestrator-runs", d("run-1", "ok", "triage, 4 min", value=1, work=True))
        self.lab.rec("invariants", d("INV-001", "fail", "one host has no backup"))
        self.lab.rec("metrics-alerts", error="timeout")

    def raw(self, path, headers=BOTH, method="GET"):
        return request(self.base, path, headers=headers, method=method)

    def get(self, route, headers=BOTH, *, query=None, code=200):
        """The answer of a route, with the headers and the schema every answer keeps."""
        path = path_of(route) if query is None else f"{route}?{query}"
        got, head, body = self.raw(path, headers)
        assert got == code, (got, body[:300])
        assert head["Content-Type"] == "application/json"
        assert head["Cache-Control"] == "no-store"
        assert head["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'none'" in head["Content-Security-Policy"]
        assert body.isascii()  # no raw separator or control character on the wire
        doc = json.loads(body)
        name = route.removeprefix("/app/").removesuffix(".json")
        assert schema_errors("status", f"app_{name}", doc) == []
        assert "age" not in keys(doc)
        return doc

    def log(self):
        if not self.log_path.exists():
            return []
        return [json.loads(x) for x in self.log_path.read_text().splitlines()]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def keys(value):
    if isinstance(value, dict):
        return set(value).union(*(keys(v) for v in value.values()))
    return set().union(*(keys(v) for v in value)) if isinstance(value, list) else set()


def texts(value, name=""):
    """Every ``(field, string)`` of an answer."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in texts(v, k)]
    if isinstance(value, list):
        return [t for v in value for t in texts(v, name)]
    return [(name, value)] if isinstance(value, str) else []


@pytest.fixture
def rig(tmp_path):
    rigs = []

    def start(**kw):
        rigs.append(Rig(tmp_path, **kw))
        return rigs[-1]

    yield start
    for r in rigs:
        r.close()


# ---------------------------------------------------------------- the door
@pytest.mark.parametrize("route", ROUTES)
def test_without_the_front_door_nothing_is_done_and_nothing_is_said(rig, route):
    r = rig()
    for headers in ({}, FORGED, WRONG_SECRET, NOT_VIEWER, {**FORGED, "X-Hnx-Front-Door": ""}):
        code, head, body = r.raw(path_of(route), headers)
        assert (code, body) == (403, b"forbidden: private view\n"), headers
        assert head["Cache-Control"] == "no-store"
    assert (r.built, r.asked, r.log()) == (0, 0, [])


@pytest.mark.parametrize("agents", [True, False])
def test_the_requests_follow_the_approvals_own_rule(rig, agents):
    """An approver outside the viewer group sees the Approvals page, and so its data; no more."""
    r = rig(agents=agents)
    assert r.get(REQUESTS, APPROVER)["can_decide"] is True
    assert r.get(REQUEST, APPROVER)["request"]["token"]
    for route in (HOME, READING, BRIEF):
        assert r.raw(path_of(route), APPROVER)[0] == 403
    assert r.raw("/app", APPROVER)[0] == r.raw("/app/other.json", APPROVER)[0] == 403


def test_a_hub_without_the_app_or_without_a_front_door_has_no_such_route(rig):
    r = rig(app=False)
    for route in ROUTES:
        assert r.raw(path_of(route), {})[0] == 403
        assert r.raw(path_of(route))[0] == 404
    r = rig(door=False)
    for route in (HOME, READING, BRIEF):
        assert r.raw(path_of(route))[0] == 403


def test_only_these_routes_answer_with_data(rig):
    r = rig()
    for path in ("/app/", "/app/home", "/app/home.json/", "/app/index.html", "/app/other.json"):
        assert r.raw(path, {})[0] == 403 and r.raw(path)[0] == 404, path
        assert r.raw(path)[1]["Content-Type"] != "application/json"


@pytest.mark.parametrize("route", ROUTES)
def test_head_has_no_body_and_nothing_can_be_posted(rig, route):
    r = rig()
    r.fill()
    code, head, body = r.raw(path_of(route), method="HEAD")
    assert (code, body) == (200, b"") and int(head["Content-Length"]) > 50
    assert head["Content-Type"] == "application/json"
    r.log_path.unlink()
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        for headers in (BOTH, {}):
            assert r.raw(path_of(route), headers, method=method)[0] == 405
    assert r.broker.calls == [] and r.log() == []


# ---------------------------------------------------------------- the same words as the pages
def on_page(page, *words):
    page = " ".join(text_of(page).split())
    for w in words:
        assert " ".join(w.split()) in page, w


def test_home_says_what_the_home_page_says(rig):
    r = rig()
    words = r.lab.views["words"]
    words["seats"] = {**(words.get("seats") or {}), "night": "The night team"}
    words["sources"]["invariants"] = {"seat": "night"}  # taken: the card says who
    r.fill()
    r.lab.rec("job-runs", d("job-1", "fail", "it did not run"))  # not taken: what to do
    doc, page = r.get(HOME), r.raw("/")[2].decode()
    assert doc["requests"] == 1 and doc["requests_last_read"] == iso(T0)
    assert doc["user"] == "operator" and f">{doc['title']}<" in page
    assert [s["id"] for s in doc["sections"]] == list(H.HUD_SECTIONS)
    for s in doc["sections"]:
        on_page(page, s["tag"], s["title"], s["sentence"])
        assert f'href="{html.escape(s["href"])}"' in page
    lanes = {lane["id"]: lane for lane in doc["lanes"]}
    assert list(lanes) == list(H.LANES)
    for lane in lanes.values():
        assert lane["count"] == len(lane["items"])
        for i in lane["items"]:
            on_page(page, i["tag"], i["title"], i["sentence"], i["when"], i["trend_said"] or "")
            on_page(page, i["who"] or "", i["do"] or "")
            assert i["when"]
            for link in i["links"]:
                assert f'<a href="{html.escape(link["href"])}">{link["said"]}</a>' in page
    said = [i for lane in lanes.values() for i in lane["items"]]
    assert [k for k in ("who", "do", "trend_said", "links") if not any(i[k] for i in said)] == []
    assert lanes["now"]["count"] and f"{H.LANES['now']} ({lanes['now']['count']})" in page
    for line in doc["lines"]:
        on_page(page, line["title"], line["note"])
        for st in line["stations"]:
            on_page(page, st["title"], st["short"])
    assert [x["item"] for x in doc["running"]] == ["run-1"]
    assert (doc["running_count"], doc["running_said"]) == (1, None)
    on_page(page, doc["running"][0]["summary"])
    pin, silent = doc["pins"]
    on_page(page, pin["name"], pin["value"], pin["said"], pin["trend"]["said"], pin["normal"])
    assert pin["value"].startswith("31000") and pin["limit"] in text_of(page)
    assert [v for _at, v in pin["trend"]["points"]] == [3000, 4000, 9000, 16000, 31000]
    assert (silent["state"], silent["value"], silent["last_read"]) == ("unknown", None, None)
    on_page(page, silent["said"])


def test_home_names_the_websites_wide_pages_that_this_hub_has(rig):
    r = rig()
    assert r.get(HOME)["website"] == []
    r.serves = {"registers": True, "maps": ("topology", "dataflow", "architecture", "links")}
    names = ("Kanban", "Lessons", "Runbooks", "Invariants", "Topology", "Dataflow")
    assert r.get(HOME)["website"] == [{"title": n, "href": f"/{n.lower()}"} for n in names]
    r.serves = {"changes": True, "approved": True}
    assert {w["href"] for w in r.get(HOME)["website"]} == {"/changes", "/approved"}


def test_a_long_list_is_cut_like_the_pages_and_says_how_many_there_are(rig, monkeypatch):
    monkeypatch.setattr(H, "NOW_CAP", 2)
    r = rig()
    for source in ("invariants", "metrics-alerts", "job-runs"):
        r.lab.rec(source, d("one", "fail", "a fault"))
    runs = (d(f"run-{n}", "ok", "x", value=1, work=True) for n in range(25))
    r.lab.rec("orchestrator-runs", *runs)
    doc, page = r.get(HOME), r.raw("/")[2].decode()
    now = doc["lanes"][0]
    assert now["count"] == 3 and len(now["items"]) == 2
    shown = sum(len(lane["items"]) for lane in doc["lanes"])
    assert shown == page.count("about this reading")
    assert doc["running_count"] == 25 and len(doc["running"]) == H.RUNNING_CAP


def test_a_reading_says_what_its_page_says(rig):
    r = rig()
    r.fill()
    doc = r.get(READING)
    page = r.raw(f"{H.LIST}?{FLOW}")[2].decode()
    (one,) = doc["readings"]
    on_page(page, one["tag"], one["name"], one["sentence"] or "", one["technical"])
    on_page(page, one["trend"]["said"], one["id"], one["what"])
    assert one["sentence"] and one["what"]
    words = re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>", page)
    assert [w for w, _ in words if w != "Last read"] == [f["word"] for f in one["facts"]]
    for f in one["facts"]:
        on_page(page, f["text"])
        assert f["href"] is None or f'href="{html.escape(f["href"])}"' in page
    assert one["last_read"] == iso(T0) and "last-read" not in [f["id"] for f in one["facts"]]
    assert (doc["source"]["id"], doc["source"]["last_read"]) == ("dataflow-status", iso(T0))


def test_the_ways_on_from_a_reading_are_links(rig, monkeypatch):
    r = rig()
    menu = H.HudSite._menu  # a hub that serves every page of its menu
    monkeypatch.setattr(
        H.HudSite,
        "_menu",
        lambda self, doc: {k: {**m, "available": True} for k, m in menu(self, doc).items()},
    )
    site = r.lab.site
    site.opens = {"metrics-alerts": ("https://alerts.example.com/a?id={id}", "Alerts")}
    site.names = Names(criteria=lambda: {"INV-001": "Every host has a backup"})
    r.lab.views["words"]["sources"]["metrics-alerts"]["runbook"] = "RB-7"
    r.lab.rec("metrics-alerts", d("alert 1", "fail", "too hot"))
    r.lab.rec("invariants", d("INV-001", "fail", "one host has no backup"))
    site.details = lambda: {
        o["source"] + "/" + o["module"] + "/" + o["item"]: {"id": "a/7&x"}
        for o in r.lab.hub.snapshot()["observations"]
    }

    def ways(query):
        (one,) = r.get(READING, query=query)["readings"]
        page = r.raw(f"{H.LIST}?{query}")[2].decode()
        hrefs = {f["id"]: f["href"] for f in one["facts"] if f["href"]}
        for href in hrefs.values():
            assert f'<a href="{html.escape(href)}">' in page
        return hrefs

    assert ways("source=metrics-alerts&item=alert%201") == {
        "runbook": "/runbooks?id=RB-7#RB-7",
        "open": "https://alerts.example.com/a?id=a%2F7%26x",
    }
    assert ways("source=invariants&item=INV-001") == {"check": "/invariants?id=INV-001#INV-001"}


def test_the_requests_say_what_their_cards_say(rig):
    r = rig()
    r.broker.rows.append(proposal_row(request_id="req-two", digest=OTHER_DIGEST))
    doc, page = r.get(REQUESTS), r.raw("/approvals")[2].decode()
    assert (doc["waiting"], doc["last_read"], doc["can_decide"]) == (2, iso(T0), True)
    plain, vault = sorted(doc["requests"], key=lambda x: x["id"] != RID)
    assert (plain["id"], plain["digest"]) == (RID, DIGEST)
    assert plain["grounding"]["outcome"] == "none" and plain["grounding"]["cited"] is None
    on_page(page, plain["title"], plain["agent"], plain["verdict"]["said"])
    on_page(page, vault["title"], vault["verdict"]["said"], vault["grounding"]["said"])
    g = vault["grounding"]
    assert (g["outcome"], g["cited"], g["grounded"]) == ("review", 2, 1)
    assert g["absent"] == [{"kind": "cve", "count": 1}] and "CVE-2026-9999" not in json.dumps(doc)


def test_the_brief_is_the_stored_one_in_the_pages_words(rig):
    r = rig()
    store.write(r.briefs, BUSY)
    r.lab.clock.t = parse_iso(BUSY["generated_at"])
    doc, page = r.get(BRIEF), r.raw("/brief")[2].decode()
    assert doc["brief"] == BUSY and doc["last_read"] == BUSY["generated_at"]
    said = doc["page"]
    on_page(page, said["title"], said["covers"], said["summary"], said["written_by"])
    on_page(page, *(n["said"] for n in said["needs"]))
    for s in said["sections"]:
        on_page(page, s["title"], s["tag"], *s["said"])
        for c in s["cards"]:
            on_page(page, c["tag"], c["title"], c["said"], c["meta"])


# ---------------------------------------------------------------- unknown is never zero
def test_an_empty_hub_is_valid_and_counts_nothing_it_did_not_read(rig):
    r = rig()
    r.broker.rows = []
    doc = r.get(HOME)
    assert doc["requests"] == 0  # the broker answered: a real zero
    for s in doc["sections"]:
        if s["id"] != "decisions":
            assert s["with_you"] is None and s["with_lab"] is None and s["sentence"], s
    assert all(s["last_read"] is None and s["last_try"] is None for s in doc["sources"])
    assert doc["sources"]
    assert r.get(REQUESTS)["requests"] == []
    assert r.get(REQUEST, code=404)["request"] is None
    assert r.get(READING)["readings"] == []
    brief = r.get(BRIEF)
    assert brief["brief"] is None and brief["why"] == "No brief has been written yet."


def test_a_section_says_none_only_when_everything_behind_it_was_read(rig):
    r = rig()
    r.lab.rec("invariants", d("INV-001", "ok", "fine"))

    def safety():
        return next(s for s in r.get(HOME)["sections"] if s["id"] == "safety")

    assert safety()["with_you"] is None  # its other source, job-runs, was never read
    r.lab.rec("job-runs", d("job-1", "ok", "fine"))
    assert (safety()["with_you"], safety()["with_lab"]) == (0, 0)
    assert (safety()["state"], safety()["look"]) == ("ok", "unknown")  # a part nobody reads yet
    assert safety()["tag"] == W.PARTLY_TAG and safety()["short"].endswith(", partly connected")
    r.lab.rec("invariants", d("INV-001", "fail", "one host has no backup"))
    assert safety()["with_you"] == 1


def test_a_source_that_failed_has_its_last_reading_not_its_last_try(rig):
    r = rig()
    r.lab.rec("invariants", d("INV-001", "ok", "fine"))
    r.lab.clock.advance(10 * 86400)
    r.lab.rec("invariants", error="timeout")
    r.lab.rec("metrics-alerts", error="timeout")
    doc = r.get(HOME)
    by = {s["id"]: s for s in doc["sources"]}
    assert (by["invariants"]["last_read"], by["invariants"]["last_try"]) == (
        iso(T0),
        iso(T0 + 10 * 86400),
    )
    assert by["metrics-alerts"]["last_read"] is None and by["metrics-alerts"]["last_try"]
    silent = {i["title"]: i for x in doc["lanes"] for i in x["items"] if i["kind"] == "source"}
    assert silent
    never = [i for i in silent.values() if i["last_read"] is None]
    assert never and all(i["when"].startswith("never read") for i in never)
    old = r.get(READING, query="source=invariants&item=INV-001")
    assert old["source"]["last_read"] == iso(T0)
    assert all(x["value"] is None and x["last_read"] == iso(T0) for x in old["readings"])


@pytest.mark.parametrize("many", [False, True])
def test_the_card_of_a_silent_source_never_calls_a_try_a_read(rig, many):
    """The page and the phone's data agree on when a silent source was last read."""
    r = rig()
    for spec in r.lab.specs:
        r.lab.rec(spec.id, d("a", "ok", "fine", value=1))
    r.lab.clock.advance(10 * 86400)
    silent = [s.id for s in r.lab.specs][: 3 if many else 1]
    for spec in r.lab.specs:  # tried again just now: the silent ones give no answer
        failed = {"error": "timeout"} if spec.id in silent else {}
        r.lab.rec(spec.id, *([] if failed else [d("a", "ok", "fine", value=1)]), **failed)
    r.lab.clock.advance(60)
    cards = re.findall(r'<div class="hcard [a-z]+">.*?</details></div>', r.lab.root(), re.S)
    items = [i for x in r.get(HOME)["lanes"] for i in x["items"]]
    assert [i["kind"] for i in items] == ["source"] and len(cards) == 1
    assert items[0]["last_read"] == iso(T0) and "10d" in items[0]["when"]
    assert "last read" not in cards[0]
    assert f"{items[0]['when']} &middot; last tried 1m" in cards[0]


def test_with_the_broker_down_no_count_is_a_zero(rig):
    r = rig()
    r.fill()
    r.broker.down = True
    home = r.get(HOME)
    assert home["requests"] is None and home["requests_last_read"] is None
    assert home["requests_said"] == W.waiting_words(None)[1]
    down = "The broker did not answer (transport-error)."
    for headers in (BOTH, VIEWER):
        doc = r.get(REQUESTS, headers, code=502)
        assert (doc["requests"], doc["waiting"], doc["why"]) == (None, None, down)
        doc = r.get(REQUEST, headers, code=502)
        assert (doc["request"], doc["became"], doc["why"]) == (None, None, down)
    assert r.raw("/approvals")[0] == 502 and down.encode() in r.raw("/approvals")[2]


def test_a_broker_that_fell_silent_keeps_the_time_of_its_last_answer(rig):
    r = rig()
    r.get(REQUESTS)
    r.broker.down = True
    r.lab.clock.advance(600)
    r.asked = 0
    assert r.get(REQUESTS, code=502)["last_read"] == iso(T0)
    assert r.asked == 1  # a silent broker is waited for once, not twice
    assert r.get(HOME)["requests"] is None


def test_the_section_of_the_requests_has_no_card_count(rig):
    """Its number is in the sentence; a 0 beside "3 requests are waiting" would be a lie."""
    r = rig()
    # as a site declares it: the section opens the Approvals page and selects no source
    r.lab.views["hud"]["sections"]["decisions"] = {"page": "approvals"}
    doc = r.get(HOME)
    (s,) = (s for s in doc["sections"] if s["id"] == "decisions")
    assert doc["requests"] == 1 and s["sentence"].startswith("1 request")
    assert (s["with_you"], s["with_lab"]) == (None, None)


def test_running_work_is_counted_only_when_everything_that_reports_it_was_read(rig):
    r = rig()

    def work():
        doc = r.get(HOME)
        return [x["item"] for x in doc["running"]], doc["running_count"], doc["running_said"]

    assert work() == ([], None, app_module.NO_WORK_READ)
    r.lab.rec("orchestrator-queues", d("running", "ok", "0 running jobs", value=0, work=True))
    assert work() == ([], 0, None)  # it was asked and said none: a real zero
    r.lab.rec("orchestrator-runs", d("run-1", "ok", "triage", value=1, work=True))
    assert work() == (["run-1"], 1, None)
    r.lab.clock.advance(10 * 86400)
    assert work() == ([], None, app_module.WORK_SILENT)
    r.lab.rec("orchestrator-queues", d("running", "ok", "2 running jobs", value=2, work=True))
    assert work() == (["running"], None, app_module.WORK_SILENT)  # what is known, and no total


def test_a_viewer_of_an_approved_request_reads_one_state_as_on_the_page(rig):
    r = rig()
    r.broker.rows[0].update(approval_state="valid")
    one = r.get(REQUEST, VIEWER)["request"]
    page = r.raw(f"/approvals?request={RID}", VIEWER)[2].decode()
    on_page(page, one["approval"]["said"])
    readonly = "".join(ApprovalsSite.state_words("readonly", None, T0))
    assert one["note"] is None and readonly not in " ".join(text_of(page).split())
    # who approved it: the fake broker has no such record, and that is said
    assert (one["approval"]["by"], one["approval"]["why"]) == (None, app_module.NOT_KNOWN_WHO)
    r.broker.rows[0].update(approval_state="none")
    assert r.get(REQUEST, VIEWER)["request"]["note"] == readonly


def test_a_page_this_hub_lacks_is_said_to_be_missing(rig):
    r = rig()
    r.app.approvals = r.app.brief = None
    r.lab.site.waiting = None
    doc = r.get(HOME)
    assert doc["requests"] is None and doc["requests_said"] == "Not connected yet."
    for route in (REQUESTS, REQUEST, BRIEF):
        assert r.get(route, code=404)["why"] == "Not connected yet."
    r.app.hud = None
    for route in (HOME, READING):
        assert r.get(route, code=404)["why"] == "Not connected yet."


@pytest.mark.parametrize("route", ROUTES)
def test_an_answer_that_cannot_be_built_is_said_and_holds_no_figure(rig, route, monkeypatch):
    r = rig()

    def broken(*_a, **_kw):
        raise ZeroDivisionError("a secret detail")

    for cls, name in ((H.HudSite, "_context"), (BriefSite, "newest")):
        monkeypatch.setattr(cls, name, broken)
    monkeypatch.setattr(app_module, "_request_row", broken)
    monkeypatch.setattr(AppSite, "_site", broken)
    monkeypatch.setattr(app_module, "open_work", broken)
    doc = r.get(route, code=500)
    assert doc["why"] == "This page could not be built (ZeroDivisionError)."
    held = {k: v for k, v in doc.items() if k not in ("schema", "why", "can_decide")}
    assert not doc.get("can_decide") and set(held.values()) == {None}


@pytest.mark.parametrize("figure", [float("nan"), float("inf")])
def test_a_figure_json_cannot_carry_is_never_sent(rig, figure):
    r = rig()
    r.fill()
    homepage = r.lab.site.homepage

    def with_figure(doc):
        got = homepage(doc)
        got.pins[0] = H.Pin("s", "i", "n", "w", "", trend=H.Trend("x", ((1, figure), (2, 1.0))))
        return got

    r.lab.site.homepage = with_figure
    assert r.get(HOME, code=500)["pins"] is None


# ---------------------------------------------------------------- the brief's states
def test_a_brief_that_is_old_or_unreadable_says_so(rig):
    r = rig()
    path = Path(store.write(r.briefs, BUSY))
    r.lab.clock.t = T0 + 400 * 86400
    doc = r.get(BRIEF)
    assert doc["stale"].startswith("No brief since ") and doc["brief"] == BUSY
    path.write_text("{")
    doc = r.get(BRIEF)
    assert doc["brief"] is None and doc["last_read"] is None and doc["why"]
    assert doc["stale"]
    on_page(r.raw("/brief")[2].decode(), doc["why"])


def test_an_empty_brief_is_valid(rig):
    r = rig()
    store.write(r.briefs, json.loads((EXAMPLES / "brief.empty.json").read_text()))
    doc, page = r.get(BRIEF), r.raw("/brief")[2].decode()
    for s in doc["page"]["sections"]:
        on_page(page, s["tag"], *s["said"])


# ---------------------------------------------------------------- what is asked for
BAD_IDS = ["", "request=", "request=..%2Fx", "request=%3Cscript%3E", f"request={RID}%0A",
           f"request={RID}&request={RID}", f"request={RID}&request=req-two", "request=" + "a" * 500,
           f"Request={RID}", f"request[]={RID}", "request=req-unknown0000"]  # fmt: skip


@pytest.mark.parametrize("query", BAD_IDS)
def test_an_id_that_is_not_one_request_is_404_and_never_repeated(rig, query):
    r = rig()
    doc = r.get(REQUEST, query=query, code=404)
    assert doc["request"] is None and doc["became"] is None
    assert doc["why"].startswith("This request is not waiting for a decision.")
    body = json.dumps(doc)
    for value in urllib.parse.parse_qs(query).get("request", []):
        assert value not in body and html.escape(value) not in body


BAD_READINGS = ["", "source=dataflow-status", "item=x", "source=nowhere-1&item=x", "source=&item=",
                "source=dataflow-status&item=", "source=%3Cscript%3E&item=x",
                "source=dataflow-status&source=invariants&item=flow-a",
                "source=dataflow-status&item=flow-a&item=b"]  # fmt: skip


@pytest.mark.parametrize("query", BAD_READINGS)
def test_an_address_that_names_no_reading_is_404_and_never_repeated(rig, query):
    r = rig()
    r.fill()
    doc = r.get(READING, query=query, code=404)
    assert (doc["source"], doc["readings"], doc["why"]) == (None, None, app_module.NO_READING)
    assert r.built == 0


def test_an_item_nobody_reports_any_more_says_so_without_repeating_it(rig):
    r = rig()
    r.fill()
    doc = r.get(READING, query="source=invariants&item=%3Cb%3Egone")
    assert (doc["readings"], doc["why"]) == ([], H.NOT_REPORTED) and "gone" not in json.dumps(doc)
    on_page(r.raw(f"{H.LIST}?source=invariants&item=gone")[2].decode(), doc["why"])


# ---------------------------------------------------------------- what must not leave
def test_the_list_carries_no_proposal_text_and_a_token_only_for_an_approver(rig):
    r = rig()
    r.broker.rows = [proposal_row(), proposal_row(request_id="req-two", digest=OTHER_DIGEST)]
    body = json.dumps(r.get(REQUESTS))
    assert "Rotate the keys on" not in body and "Checked CVE" not in body
    assert "_html" not in body and "proposal_text" not in body
    for row in r.get(REQUESTS, APPROVER)["requests"]:
        assert row["token"] and (row["not_shown"], row["more"]) == ([], True)
        assert (row["action"], row["target"]) == ("vault.gate", r.broker.rows[0].get("target"))
    seen = r.get(REQUESTS, VIEWER)
    assert not re.search(r"\d+\.[0-9a-f]{64}", json.dumps(seen))
    assert [(x["can_decide"], x["token"]) for x in seen["requests"]] == [(False, None)] * 2


def test_the_list_judges_a_text_once_and_again_when_it_changes(rig, monkeypatch):
    r = rig()
    r.broker.rows = [proposal_row()]
    judged = []
    real = A.request_content
    monkeypatch.setattr(A, "request_content", lambda *a: judged.append(1) or real(*a))
    first = r.get(REQUESTS)["requests"]
    assert r.get(REQUESTS)["requests"][0]["not_shown"] == first[0]["not_shown"]
    assert len(judged) == 1
    r.broker.rows = [proposal_row(digest=OTHER_DIGEST)]
    r.get(REQUESTS)
    assert len(judged) == 2


def test_one_request_carries_its_own_text_and_no_other(rig):
    r = rig()
    other = proposal_row(request_id="req-two", digest=OTHER_DIGEST)
    other["params"] = {"content": "secret of the other\nrequest"}
    r.broker.rows = [proposal_row(), other]
    one = r.get(REQUEST)["request"]
    assert one["proposal_text"].strip() == PROPOSAL.strip()
    assert one["proposal_html"] == mdsafe.literal(one["proposal_text"])
    assert "CVE-2026-9999" in one["review_html"] and one["modified_param"] == "content"
    assert (one["file"], one["params_text"]) == ("2026-12-01-j7-lead-rotate.md", None)
    assert "secret of the other" not in json.dumps(one) and "req-two" not in json.dumps(one)
    page = r.raw(f"/approvals?request={RID}")[2].decode()
    assert one["proposal_html"] in page and one["review_html"] in page


def test_a_request_without_a_text_shows_every_parameter(rig):
    one = rig().get(REQUEST)["request"]
    assert json.loads(one["params_text"]) == {"grace_s": 30, "why": HOSTILE}
    assert one["proposal_text"] is one["proposal_html"] is one["modified_param"] is None


# ---------------------------------------------------------------- hostile text
def test_hostile_text_stays_text_in_every_field_of_the_readings(rig):
    r = rig()
    item = f"x {NASTY}"
    r.lab.rec("metrics-alerts", d(item, "fail", NASTY), d("b", "ok", NASTY, work=True))
    r.lab.rec("dataflow-status", d("flow-a", "fail", NASTY, value=5))
    home = r.get(HOME)
    got = r.get(READING, query=urllib.parse.urlencode({"source": "metrics-alerts", "item": item}))
    (stored,) = [o for o in r.lab.doc()["observations"] if o["item"].startswith("x ")]
    assert got["readings"][0]["technical"] == stored["summary"] and "<script>" in stored["summary"]
    assert not any(name.endswith("_html") for name, _ in texts([home, got]))
    said = [t for _, t in texts([home, got])]
    assert any("<script>" in t for t in said) and not any("&lt;" in t for t in said)
    for name, text in texts([home, got]):
        assert name != "href" or not re.search(r"""[<>"'\s]""", text), text


def test_hostile_text_stays_text_in_every_field_of_a_request(rig):
    r = rig()
    text = (
        f"---\ntitle: {HOSTILE}\nagent: {HOSTILE}\nsummary: {HOSTILE}\ntype: <b>x\n---\n{NASTY}\n"
    )
    row = {"action": NASTY, "actor": NASTY, "target": NASTY, "created": NASTY, "digest": NASTY,
           "approval_state": NASTY, "params": {"content": text, NASTY: f"{NASTY}\nline"}}  # fmt: skip
    r.broker.rows[0].update(row)
    for doc in (r.get(REQUESTS), r.get(REQUEST)):
        row = doc.get("request") or doc["requests"][0]
        assert row["digest"] == NASTY and row["title"] == HOSTILE and row["summary"] == HOSTILE
        assert row["approval_state"] is None
        for name, t in texts(doc):
            if name.endswith("_html"):
                assert not re.search(r"(?i)<(script|img|svg|iframe|a [^>]*javascript)", t), t
            else:
                assert "&lt;" not in t.replace("&amp;", ""), (name, t)
    assert (row["action"], row["actor"], row["target"]) == (NASTY, NASTY, NASTY)
    assert row["proposal_text"] == text and row["modified_param"] is None  # a control character
    assert [(o["name"], o["text"]) for o in row["others"]] == [(NASTY, f"{NASTY}\nline")]


@pytest.mark.parametrize("params", [None, "text", ["a"], 7, {"content": 5}, {"content": ""}])
def test_a_request_with_broken_params_is_still_an_answer(rig, params):
    r = rig()
    r.broker.rows[0].update(params=params, target=None, action=None, actor=None)
    r.broker.rows[0].pop("created")
    assert r.get(REQUESTS)["requests"][0]["created"] is None
    one = r.get(REQUEST)["request"]
    # an empty "content" is still the text param: nothing else takes its place
    assert one["params_text"] or params == {"content": ""}


def test_hostile_text_stays_text_in_the_brief(rig):
    r = rig()
    doc = json.loads(json.dumps(BUSY))
    doc["sections"]["fired"]["rows"][0].update(title=NASTY[:200], host="<b>host")
    doc["summary"]["text"] = NASTY
    r.briefs.mkdir()
    (r.briefs / f"{doc['date']}.json").write_text(json.dumps(doc))
    got = r.get(BRIEF)
    assert got["brief"] == doc and got["page"]["summary"] == NASTY
    fired = next(s for s in got["page"]["sections"] if s["id"] == "fired")
    assert fired["cards"][0]["title"] == NASTY[:200] and "<b>host" in fired["cards"][0]["meta"]


# ---------------------------------------------------------------- deciding
def test_a_viewer_who_may_not_decide_gets_no_token(rig):
    r = rig()
    r.broker.rows = [proposal_row()]
    doc = r.get(REQUESTS, VIEWER)
    assert doc["can_decide"] is False and doc["requests"][0]["can_decide"] is False
    one = r.get(REQUEST, VIEWER)["request"]
    assert (one["can_decide"], one["token"], one["modified_param"]) == (False, None, None)
    assert "token=" not in json.dumps(one) and not re.search(r"\d+\.[0-9a-f]{64}", json.dumps(one))
    on_page(r.raw(f"/approvals?request={RID}", VIEWER)[2].decode(), one["note"])
    mixed_case = {**BOTH, "X-Auth-Request-Preferred-Username": "Operator"}
    assert r.get(REQUEST, mixed_case)["request"]["token"] is None  # no subject the broker takes


def _decide(r, token, rid=RID, digest=DIGEST, headers=BOTH, decision="approve"):
    form = {"request_id": rid, "digest": digest, "decision": decision, "token": token}
    return _post(r.base, urllib.parse.urlencode(form).encode(), headers)


def test_the_token_decides_this_request_for_this_person_and_nothing_else(rig):
    r = rig()
    r.broker.rows.append({**r.broker.rows[0], "request_id": "req-two"})
    token = r.get(REQUEST)["request"]["token"]
    other = {**BOTH, "X-Auth-Request-Preferred-Username": "someone-else"}
    assert _decide(r, token, rid="req-two")[0] == 403
    assert _decide(r, token, digest=OTHER_DIGEST)[0] == 403
    assert _decide(r, token, headers=other)[0] == 403
    assert _decide(r, token, headers=VIEWER)[0] == 403
    assert r.broker.calls == []
    assert _decide(r, token)[0] == 303
    assert [(c[0], c[1], c[3]) for c in r.broker.calls] == [("approve", RID, "operator")]


def test_an_approval_that_ended_unused_asks_again_and_names_who_gave_it(rig):
    r = rig()
    r.broker.rows[0].update(approved=True, approval_state="expired")
    r.broker.audit_rows = [{"at": iso(T0 - 7200), "operation": "approve", "outcome": "ok",
                            "caller": "sso:operator", "request_id": RID}]  # fmt: skip
    row = r.get(REQUESTS)["requests"][0]
    assert (row["approval_state"], row["can_decide"]) == ("expired", True)
    one = r.get(REQUEST)["request"]
    assert one["token"] and one["approval"]["kind"] == "lapsed"
    assert (one["approval"]["by"], one["approval"]["at"]) == ("sso:operator", iso(T0 - 7200))
    on_page(r.raw(f"/approvals?request={RID}")[2].decode(), one["approval"]["said"])


def test_an_approved_request_waits_to_be_applied_and_has_no_token(rig):
    r = rig()
    r.broker.rows[0].update(approved=True, approval_state="valid")
    doc = r.get(REQUESTS)
    assert doc["waiting"] == 0 and doc["requests"][0]["approval_state"] == "valid"
    one = r.get(REQUEST)["request"]  # the audit names nobody: null, never a guess
    assert (one["can_decide"], one["token"], one["approval"]["by"]) == (False, None, None)


def test_a_decided_request_says_what_became_of_it(rig):
    r = rig()
    token = r.get(REQUEST)["request"]["token"]
    assert _decide(r, token, decision="deny")[0] == 303
    doc = r.get(REQUEST, code=404)
    assert (doc["became"]["kind"], doc["became"]["by"]) == ("denied", "sso:operator")
    on_page(r.raw(f"/approvals?request={RID}")[2].decode(), doc["became"]["said"])

    def silent(**_kw):
        raise RuntimeError("gone")

    r.broker.audit = silent
    doc = r.get(REQUEST, code=404)
    assert doc["became"] is None and doc["why"].endswith("could not be read.")


# ---------------------------------------------------------------- the access log
def test_polling_is_logged_once_an_hour_and_an_opened_request_every_time(rig):
    r = rig()
    r.fill()
    for _ in range(3):
        for route in ROUTES:
            r.raw(path_of(route))
    r.get(REQUEST, query="request=%3Cscript%3E", code=404)
    seen = [(x["view"], x.get("request")) for x in r.log()]
    for route in (HOME, READING, REQUESTS, BRIEF):
        assert seen.count((route.lstrip("/"), None)) == 1
    assert seen.count(("app/request.json", RID)) == 3
    assert "script" not in r.log_path.read_text()
    assert {x["user"] for x in r.log()} == {"operator"}


@pytest.mark.parametrize("kw", [{"agents": False}, {"door": False}])
def test_an_opened_request_is_logged_without_the_viewers_own_log(rig, kw):
    r = rig(**kw)
    r.get(REQUEST)
    r.get(REQUESTS)
    assert [(x["view"], x.get("request")) for x in r.log()] == [
        ("app/request.json", RID),
        ("app/requests.json", None),
    ]


# ---------------------------------------------------------------- the words' own functions
@pytest.mark.parametrize("verdict", ["validated", "NOT_URGENT", "", "<b>odd", "x" * 60])
@pytest.mark.parametrize("actor", ["profile:vault", "profile:triage"])
def test_a_verdict_is_one_word_for_the_badge_and_the_app(rig, verdict, actor):
    r = rig()
    row = proposal_row(actor=actor)
    row["params"]["content"] = _content("no claim", verdict=verdict)
    r.broker.rows = [row]
    said = r.get(REQUESTS)["requests"][0]["verdict"]
    page = r.raw("/approvals")[2].decode()
    badge = re.search(
        r'<span class="(?:bd (?:vd-(\w+))|unval)" title="[^"]*(?:verdict|validator)[^"]*">([^<]*)<',
        page,
    )
    assert html.unescape(badge[2]) == said["said"]
    assert said["look"] == (badge[1] or "none")


@pytest.mark.parametrize("review", ["Checked CVE-2026-0001.", "T9999 and CVE-2026-9999", "fine"])
def test_the_grounding_is_one_sentence_for_the_badge_and_the_app(rig, review):
    r = rig()
    row = proposal_row()
    row["params"]["content"] = _content(review)
    r.broker.rows = [row]
    said = r.get(REQUESTS)["requests"][0]["grounding"]["said"]
    assert f">{html.escape(said)}</span>" in grounding_note(review, PROPOSAL)


def test_a_grounding_check_that_failed_has_no_count(rig, monkeypatch):
    from homelabnext.status import approvals

    monkeypatch.setattr(approvals, "GROUNDING_MAX_CHARS", 1)
    r = rig()
    r.broker.rows = [proposal_row()]
    g = r.get(REQUESTS)["requests"][0]["grounding"]
    assert (g["outcome"], g["cited"], g["absent"]) == ("error", None, None)
    assert g["said"] == "grounding not measured: too large to check on this page"


def test_the_cli_builds_the_app_only_for_a_hub_with_the_signed_in_home_page(tmp_path):
    lab = Lab(tmp_path)
    assert cli._app_site(None, object(), object(), {}) is None
    site = cli._app_site(lab.site, None, None, {"app": {"name": "Orchard hub"}})
    assert isinstance(site, AppSite) and site.hud is lab.site
    assert site.names.name == "Orchard hub" and site.features == ()


def test_the_notes_that_wait_are_said_beside_the_requests(rig):
    hub = rig()
    pending = hub.broker.pending
    hub.broker.waiting_counts = lambda: (pending(), 3)
    home, listed = hub.get(HOME), hub.get(REQUESTS)
    assert home["requests"] == listed["waiting"] == 1
    assert home["notes"] == listed["notes"] == 3
    assert home["notes_said"] == listed["notes_said"] == "1 request, 3 notes on the website"
