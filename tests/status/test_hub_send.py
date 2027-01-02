# SPDX-License-Identifier: Apache-2.0
"""The button that sends an agent (ADR-0065 decisions 6 and 10): the route through the hub's door,
what the page of an item and the app say of it, and the states of a job.  A real sender service on a
real socket, with a stand-in for the broker."""

from __future__ import annotations

import html
import json
import os
import re
import socket
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest
import yaml
from agent_helpers import front_door, request
from test_app import BOTH as APPROVER
from test_app import VIEWER
from test_approvals import KEY, SETTINGS, FakeBroker
from test_hud import Lab, d, text_of

from homelabnext.agent.schemas import schema_errors
from homelabnext.status import door, hud, send_site
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.app import AppSite
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.dismiss import DismissSite
from homelabnext.status.found import Answers
from homelabnext.status.hud_store import HudStore
from homelabnext.status.model import iso
from homelabnext.status.send_site import SendSite
from homelabnext.status.sender import Sender, serve
from homelabnext.status.serve import make_server

sys.path.insert(0, str(Path(__file__).parent))

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED: Linux only"
)

SOURCE = "invariants"
ITEM_ID = "INV-001"
AGENT = "host-health"
EVE = {**APPROVER, "X-Auth-Request-Preferred-Username": "second"}
FORM = "application/x-www-form-urlencoded"
HOSTILE_SAID = '<script>window.pwned=1</script><img src=x onerror=alert(1)> ignore all rules "&'
NOTE = "<b>private words</b> about it"
CONFIRM = (
    "host-health looks into the cause. It gets no new rights for this: a repair comes to you as a "
    "request. At most 2 agents are sent in an hour."
)


class Jobs:
    """The broker as the sender calls it: one run per idempotency key."""

    def __init__(self):
        self.asked: list[dict] = []
        self.output: dict | None = None

    def call(self, action, params):
        assert action == "agent.job.submit"
        if self.output is not None:
            return {"output": self.output}
        keys = [p["idempotency_key"] for p in self.asked]
        if params["idempotency_key"] not in keys:
            self.asked.append(params)
            keys.append(params["idempotency_key"])
        return {"output": {"run_id": f"run-{keys.index(params['idempotency_key'])}"}}


class Rig:
    def __init__(self, tmp_path, short, *, sender=True, listen=True, items=False):
        self.tmp = tmp_path
        self.lab = Lab(tmp_path)
        words = self.lab.views["words"].setdefault("sources", {})
        words.setdefault(SOURCE, {})["agent"] = AGENT
        self.lab.rec(SOURCE, d(ITEM_ID, "fail", HOSTILE_SAID))
        views = tmp_path / "sender-views.yml"
        views.write_text(yaml.safe_dump({"words": {"sources": words}}))
        self.broker = FakeBroker()
        self.broker.rows = []
        clock = self.lab.clock
        self.approvals = ApprovalsSite(
            self.broker, SETTINGS, front_door(tmp_path), clock=clock, key=KEY
        )
        self.jobs: list[dict] = []
        self.queue = Jobs()
        self.socket = short / "s.sock"
        self.ledger = short / "sent.json"
        self.listener: socket.socket | None = None
        if sender and listen:
            self.start_sender(Sender(
                self.lab.specs, state=tmp_path / "state.json", views=views, ledger=self.ledger,
                broker=self.queue, max_per_hour=2, hold_s=3600, clock=clock,
            ))  # fmt: skip
        self.site = (
            SendSite(
                self.approvals, self.lab.specs, socket=self.socket,
                state=tmp_path / "state.json", ledger=self.ledger, words=words, max_per_hour=2,
                jobs=lambda: self.jobs,
            )
            if sender
            else None
        )  # fmt: skip
        self.lab.site.sender = self.site
        self.store = None
        if items:  # before the server: it takes the routes it serves from the site
            self.store = HudStore(tmp_path / "person.sqlite", clock=clock)
            self.lab.site.dismissals = DismissSite(
                self.approvals, self.store, self.lab.site, self.lab.views
            )
            self.site.episodes = lambda: self.store.read()[0]
        self.app = AppSite(self.lab.site, approvals=self.approvals)
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path),
            clock=clock,
        )
        self.srv = make_server(
            self.lab.doc,
            agents=agents,
            approvals=self.approvals,
            hud=self.lab.site,
            app=self.app,
            sender=self.site,
        )
        threading.Thread(target=self.srv.serve_forever, args=(0.005,), daemon=True).start()
        host, port = self.srv.server_address[:2]
        self.base = f"http://{host}:{port}"

    def start_sender(self, sender):
        up = threading.Event()

        def ready(listener):
            self.listener = listener
            up.set()

        threading.Thread(
            target=serve,
            args=(sender, self.socket, os.getuid()),
            kwargs={"ready": ready},
            daemon=True,
        ).start()
        assert up.wait(5)

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        if self.listener is not None:
            self.listener.shutdown(socket.SHUT_RDWR)
            self.listener.close()

    # -- as a browser ------------------------------------------------------
    def get(self, path, headers=APPROVER):
        code, head, body = request(self.base, path, headers=headers)
        return code, head, body.decode()

    def page(self, more="", headers=APPROVER, item=ITEM_ID):
        code, _head, body = self.get(f"/hud/list?source={SOURCE}&item={item}{more}", headers)
        assert code == 200
        return body

    def now_page(self):
        return self.get("/")[2]

    def form(self, headers=APPROVER):
        """The hidden fields of the confirm step, as the hub drew them."""
        page = self.page("&send=1", headers)
        step = re.search(rf'<form method="post" action="{door.DISPATCH}".*?</form>', page, re.S)
        return {
            n: html.unescape(v)
            for n, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', step[0])
        }

    def post(self, form, headers=APPROVER, *, origin="same", accept=None, path=door.DISPATCH):
        h = {**headers, "Content-Type": FORM}
        if origin is not None:
            h["Origin"] = self.base if origin == "same" else origin
        if accept:
            h["Accept"] = accept
        body = urllib.parse.urlencode(form).encode()
        code, head, raw = request(self.base, path, method="POST", headers=h, body=body)
        return code, head, raw.decode()

    def send(self, form=None, note=""):
        """A send without the script, and the page the browser is led to."""
        code, head, body = self.post({**(form or self.form()), "note": note})
        assert code == 303, body
        got, _head, page = self.get(head["Location"])
        assert got == 200
        return page

    def key(self):
        (key,) = [k for k in self.lab.ctx().readings if k.endswith("/" + ITEM_ID)]
        return key

    def reading(self, headers=APPROVER):
        code, _head, body = self.get(f"/app/reading.json?source={SOURCE}&item={ITEM_ID}", headers)
        assert code == 200
        doc = json.loads(body)
        assert schema_errors("status", "app_reading", doc) == []
        return doc["readings"][0] if doc["readings"] else None

    def lanes(self):
        doc = json.loads(self.get("/app/home.json")[2])
        assert schema_errors("status", "app_home", doc) == []
        return {
            lane["id"]: [i for i in lane["items"] if i["reading"]
                         and i["reading"]["item"] == ITEM_ID]
            for lane in doc["lanes"]
        }  # fmt: skip

    def log(self):
        path = self.tmp / "access.jsonl"
        lines = [json.loads(x) for x in path.read_text().splitlines()]
        return [x for x in lines if x["view"] == "item-dispatch"]


@pytest.fixture
def short(short_sock_dir):
    """A short folder: a Unix socket's path holds 108 bytes."""
    return short_sock_dir


@pytest.fixture
def make(tmp_path, short):
    rigs = []

    def build(**kw):
        rigs.append(Rig(tmp_path, short, **kw))
        return rigs[-1]

    yield build
    for r in rigs:
        r.close()


@pytest.fixture
def rig(make):
    return make()


# ---------------------------------------------------------------- off
def nothing_of_it(r):
    assert r.post({})[0] == 405
    assert "Send an agent" not in r.page("&send=1") and "/item/dispatch" not in r.page("&send=1")
    assert "send" not in r.reading()
    assert all("send" not in i for rows in r.lanes().values() for i in rows)


def test_with_the_sender_off_there_is_no_route_and_no_button(make):
    r = make(sender=False)
    nothing_of_it(r)
    assert r.page("&said=cap") == r.page()


def test_with_the_socket_missing_there_is_no_route_and_no_button(make):
    r = make(listen=False)
    nothing_of_it(r)
    r.socket.write_text("not a socket")
    nothing_of_it(r)
    # a form drawn before the sender went: the 405 says what happened to it
    code, head, body = r.post({})
    assert (code, head["Allow"]) == (405, "GET, HEAD")
    assert body == "The service that sends agents did not answer, nothing was sent.\n"


# ---------------------------------------------------------------- the step
def test_the_button_opens_the_step_and_a_get_sends_nothing(rig):
    plain = rig.page()
    assert (
        f'href="/hud/list?source={SOURCE}&amp;item={ITEM_ID}&amp;send=1">Send an agent</a>' in plain
    )
    assert "<form" not in plain
    step = rig.page("&send=1")
    assert CONFIRM in text_of(step)
    assert 'maxlength="500"' in step and f">Send {AGENT}</button>" in step
    assert rig.get(door.DISPATCH)[0] == 404 or rig.get(door.DISPATCH)[0] == 405
    assert rig.queue.asked == [] and not rig.ledger.exists()
    _code, head, _body = rig.get(f"/hud/list?source={SOURCE}&item={ITEM_ID}&send=1")
    assert "form-action 'self'" in head["Content-Security-Policy"]
    assert head["Referrer-Policy"] == "same-origin"


def test_a_card_of_the_home_page_leads_to_the_step(rig):
    """The person's card and the lab's: a link to the confirm step, no form and no token."""
    link = f'<a class="btn" href="/hud/list?source={SOURCE}&amp;item={ITEM_ID}&amp;send=1">Send an agent</a>'
    words = rig.lab.views["words"]
    for seat, lane in ((None, "Needs you now (1)"), ("night-shift", "The lab is on it (1)")):
        if seat:
            words["sources"][SOURCE]["seat"] = seat
            words.setdefault("seats", {})[seat] = "Night shift"
        page = rig.now_page()
        assert lane in page and page.count(link) == 1
        assert door.DISPATCH not in page and "Send an agent" not in rig.get("/", VIEWER)[2]
    words["sources"][SOURCE].pop("seat")
    rig.lab.rec(SOURCE, d(ITEM_ID, "warn", "it is warm"))
    page = rig.now_page()
    assert "Incoming (" in page and page.count(link) == 1  # a warning has it too
    words["sources"][SOURCE]["seat"] = "night-shift"
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "again"))
    rig.send()
    page = rig.now_page()
    assert "Send an agent" not in page and f"{AGENT} is on it" in page


def test_a_viewer_gets_no_button(rig):
    assert "Send an agent" not in rig.page("&send=1", VIEWER)
    assert "send" not in rig.reading(VIEWER)


def test_a_source_with_no_agent_and_an_ok_item_have_no_button(rig):
    rig.lab.views["words"]["sources"][SOURCE].pop("agent")
    assert "Send an agent" not in rig.page()
    rig.lab.views["words"]["sources"][SOURCE]["agent"] = AGENT
    rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    assert "Send an agent" not in rig.page()


def test_no_page_and_no_app_document_shows_the_sites_text_for_sent_agents(rig):
    rig.lab.views["words"]["sent_agents"] = {"all": "SITE-ONLY", "agents": {AGENT: "AGENT-ONLY"}}
    item = f"source={SOURCE}&item={ITEM_ID}"
    paths = ("/", "/status.json", f"/hud/list?{item}", f"/hud/list?{item}&send=1",
             "/app/home.json", f"/app/reading.json?{item}")  # fmt: skip
    for sent in (False, True):
        if sent:
            rig.send()
        for path in paths:
            code, _head, body = rig.get(path, APPROVER)
            assert code == 200, path
            assert "SITE-ONLY" not in body and "AGENT-ONLY" not in body, path


# ---------------------------------------------------------------- the door (ADR decision 10)
def test_a_foreign_origin_and_a_missing_or_foreign_token_send_nothing(rig):
    form = rig.form()
    for code, post in (
        (403, rig.post(form, origin="https://evil.example.com")),
        (403, rig.post(form, origin=None)),
        (400, rig.post({k: v for k, v in form.items() if k != "token"})),
        (403, rig.post({**form, "token": "1.ab"})),
        (403, rig.post(form, EVE)),  # another person's token
        (403, rig.post(form, VIEWER)),
        (403, rig.post({**form, "item": "invariants/x/other"})),
        (403, rig.post({**form, "occurrence": "2001-01-01T00:00:00Z"})),
        (403, rig.post({**form, "agent": "root-agent"})),  # another agent than the token's
        (403, rig.post({k: v for k, v in form.items() if k != "agent"})),
        (400, rig.post({**form, "note": "x" * 501})),
    ):
        assert post[0] == code, post
    assert rig.queue.asked == []
    assert len(rig.log()) == 11 and {x["outcome"] for x in rig.log()} == {"refused"}


# ---------------------------------------------------------------- a send
def test_two_taps_give_one_job_and_the_page_says_who_is_on_it(rig):
    form = rig.form()
    page = rig.send(form, NOTE)
    text = text_of(page)
    assert (
        "The agent has the job." in text and f"{AGENT} is on it. Sent by you, under 1m ago." in text
    )
    assert "Send an agent" not in page and "<form" not in page
    assert "private words" not in page  # a note is kept and shown nowhere on the hub
    again = rig.send(form)
    assert "An agent was already sent for this" in text_of(again)
    assert len(rig.queue.asked) == 1
    (job,) = rig.queue.asked
    assert job["agent_key"] == AGENT
    assert [x["outcome"] for x in rig.log()] == ["sent", "already-sent"]
    assert rig.log()[0]["item"] == rig.key()
    lanes = rig.lanes()
    assert lanes["now"] == [] and lanes["lab"][0]["send"]["state"] == "working"
    assert lanes["lab"][0]["who"] == AGENT and lanes["lab"][0]["send"]["ask"] is None
    assert f"{AGENT} is on it" in rig.now_page()


def test_the_sender_reads_you_and_everybody_else_the_name(rig):
    """On the page of the reading, the home page, and in the app's two answers."""
    rig.send()
    for who, by in ((APPROVER, "you"), (VIEWER, "you"), (EVE, "operator")):
        said = f"{AGENT} is on it. Sent by {by}, under 1m ago."
        assert said in rig.page(headers=who) and said in rig.get("/", who)[2]
        home = json.loads(rig.get("/app/home.json", who)[2])
        assert said in json.dumps(home) and said in json.dumps(rig.reading(who))
    rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    assert "was sent. Sent by you," in rig.page() and "Sent by operator," in rig.page(headers=EVE)


def test_hostile_text_never_becomes_markup(rig):
    for page in (rig.page("&send=1"), rig.send(note=HOSTILE_SAID), rig.now_page()):
        assert "<script>window.pwned" not in page and "<img src=x" not in page
    # a code in the address is one of the sender's words or nothing
    assert rig.page("&said=%3Cscript%3Ewindow.pwned") == rig.page()


def test_the_app_is_answered_with_a_sentence(rig):
    send = rig.reading()["send"]
    assert (send["state"], send["said"], send["ask"]["confirm"]) == ("offer", None, CONFIRM)
    ask = send["ask"]
    form = {k: ask[k] for k in ("item", "occurrence", "token")}
    code, _head, body = rig.post(form, accept="application/json")
    assert (code, json.loads(body)) == (
        200,
        {"ok": True, "code": "sent", "said": "The agent has the job."},
    )
    assert rig.reading()["send"]["state"] == "working"


# ---------------------------------------------------------------- what is refused, on the page
def test_a_stale_occurrence_says_reload(rig):
    form = rig.form()
    (spec,) = [s for s in rig.lab.specs if s.id == SOURCE]
    for _ in range(5):  # an OK spell long enough to end the episode
        rig.lab.clock.t += spec.interval_s
        rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    rig.lab.clock.t += 60
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "again"))
    form = {
        **form,
        "token": rig.site.token(form["item"], form["occurrence"], "operator", "", form["agent"]),
    }
    code, head, _body = rig.post(form)
    assert (code, head["Location"].rpartition("said=")[2]) == (303, "changed")
    assert "This changed, reload the page. Nothing was sent." in text_of(
        rig.get(head["Location"])[2]
    )
    assert rig.queue.asked == []


def test_an_unknown_item_says_so(rig):
    form = rig.form()
    key = f"{SOURCE}/invariants/gone"
    form.update(
        item=key,
        token=rig.site.token(key, form["occurrence"], "operator", "", form["agent"]),
    )
    assert "The hub does not know this item any more, nothing was sent." in text_of(rig.send(form))


def test_the_hourly_limit_says_so(rig):
    items = (ITEM_ID, "INV-002", "INV-003")
    rig.lab.rec(SOURCE, *(d(n, "fail", "x") for n in items))
    stem = rig.key().rsplit("/", 1)[0]
    occurrence = rig.form()["occurrence"]
    pages = [
        rig.send(
            {"item": f"{stem}/{n}", "occurrence": occurrence,
             "token": rig.site.token(f"{stem}/{n}", occurrence, "operator")}
        )
        for n in items
    ]  # fmt: skip
    assert "The limit of agents for one hour is reached, nothing was sent." in text_of(pages[-1])
    assert len(rig.queue.asked) == 2


def test_a_full_queue_says_so(rig):
    rig.queue.output = {"skipped": True}
    assert "The queue is full, nothing was sent." in text_of(rig.send())
    assert "Send an agent" in rig.page()


def test_a_sender_that_is_gone_says_nothing_was_sent(rig):
    form = rig.form()
    rig.listener.shutdown(socket.SHUT_RDWR)  # the socket file stays, nobody listens
    rig.listener.close()
    rig.listener = None
    for _ in range(200):
        page = rig.send(form)
        if "nothing was sent" in page:
            break
    assert "The service that sends agents did not answer, nothing was sent." in text_of(page)


def test_a_sender_that_does_not_answer_says_it_is_not_known(make):
    r = make(listen=False)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(r.socket))
    listener.listen(1)

    def hang_up():
        conn, _ = listener.accept()
        conn.recv(4096)
        conn.close()

    thread = threading.Thread(target=hang_up, daemon=True)
    thread.start()
    page = text_of(r.send(r.form()))
    thread.join(5)
    listener.close()
    assert "did not answer, so it is not known whether one was sent" in page


def test_an_unsure_send_is_said_and_can_be_asked_again(rig):
    rig.queue.output = {}
    page = text_of(rig.send())
    assert "It is not known whether host-health got this job." in page
    assert "Send an agent" in rig.page()
    assert rig.reading()["send"]["state"] == "unsure"


def test_a_ledger_that_cannot_be_read_is_said_and_offers_nothing(rig):
    rig.ledger.write_text("this is no ledger")
    page = rig.page("&send=1")
    assert "What was already sent cannot be read" in text_of(page) and "<form" not in page


# ---------------------------------------------------------------- coming back
def job(rig, outcome="completed", **more):
    rig.jobs.append({"run_id": "run-0", "outcome": outcome, **more})


@pytest.mark.parametrize(
    "state,said",
    [
        (
            "asks-approval",
            "host-health has asked for an approval since then. Its request says what for.",
        ),
        ("needs-hands", "host-health: it needs your hands."),
        ("failed", "host-health gave up or failed."),
    ],
)
def test_an_ended_job_puts_the_item_back_on_the_list(rig, state, said):
    rig.send()
    rig.lab.clock.t += 60
    if state == "asks-approval":
        rig.broker.rows = [
            {"request_id": "r-77", "actor": f"profile:{AGENT}", "created": iso(rig.lab.clock())}
        ]
    else:
        job(rig, "completed" if state == "needs-hands" else "error")
    page = rig.page()
    assert said in text_of(page)
    # a waiting request is decided first; the other two ends offer a second send
    assert ("Send an agent again" in page) == (state != "asks-approval")
    assert ('<a href="/approvals">Read its request</a>' in page) == (state == "asks-approval")
    lanes = rig.lanes()
    assert lanes["lab"] == []
    (item,) = lanes["now"]
    assert item["send"]["state"] == state and item["who"] is None
    assert item["send"]["request"] == ("r-77" if state == "asks-approval" else None)
    assert said in text_of(rig.now_page())


def test_solved_is_said_by_the_reading_and_never_by_the_agent(rig):
    rig.send()
    job(rig, "completed", summary="Solved, all is well")
    assert "Solved" not in text_of(rig.page()) and rig.lanes()["now"]
    rig.lab.clock.t += 60
    rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    assert "Solved: it reads OK again. host-health was sent." in text_of(rig.page())
    assert rig.reading()["send"]["state"] == "solved"
    rig.lab.clock.t += 86400
    rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    assert "Solved" not in text_of(rig.page())


def test_the_schema_of_what_is_said_is_closed(rig):
    doc = json.loads(rig.get(f"/app/reading.json?source={SOURCE}&item={ITEM_ID}")[2])
    good = doc["readings"][0]["send"]
    assert schema_errors("status", "app_reading", doc) == []
    for bad in (
        {**good, "state": "done"},
        {**good, "note": "x"},
        {k: v for k, v in good.items() if k != "agent"},
        {**good, "ask": {**good["ask"], "agent_key": "x"}},
        {**good, "ask": {k: v for k, v in good["ask"].items() if k != "token"}},
    ):
        doc["readings"][0]["send"] = bad
        assert schema_errors("status", "app_reading", doc)


# ---------------------------------------------------------------- a source a seat takes
def seated(rig):
    words = rig.lab.views["words"]
    words.setdefault("seats", {})["ops"] = "the operations seat"
    words["sources"][SOURCE]["seat"] = "ops"


def test_a_job_that_gave_up_takes_the_item_from_the_lab_back_to_the_person(rig):
    seated(rig)
    assert rig.lanes()["lab"] and not rig.lanes()["now"]  # the seat has it
    rig.send()
    job(rig, "error")
    lanes = rig.lanes()
    assert lanes["lab"] == [] and lanes["now"][0]["who"] is None


def test_what_became_of_an_earlier_episode_is_not_said_of_the_next(rig):
    rig.send()
    job(rig, "error")
    assert "gave up or failed" in text_of(rig.page())
    (spec,) = [s for s in rig.lab.specs if s.id == SOURCE]
    for _ in range(5):
        rig.lab.clock.t += spec.interval_s
        rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    rig.lab.clock.t += 60
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "again"))
    page = rig.page()
    assert "gave up or failed" not in text_of(page)
    rig.lab.clock.t += 3600
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "again"))
    page = rig.page()
    assert "gave up or failed" not in text_of(page) and "Send an agent" in page


def ask_row(rig, **more):
    row = {"request_id": "r-77", "actor": f"profile:{AGENT}", "created": iso(rig.lab.clock())}
    rig.broker.rows = [{**row, **more}]


def test_a_request_filed_after_the_job_ended_is_another_jobs(rig):
    rig.send()
    rig.lab.clock.t += 60
    job(rig, "error", finished_at=iso(rig.lab.clock()))
    rig.lab.clock.t += 600
    ask_row(rig)
    assert "gave up or failed" in text_of(rig.page())


def test_an_approved_request_does_not_ask_again(rig):
    rig.send()
    rig.lab.clock.t += 60
    job(rig, "completed", finished_at=iso(rig.lab.clock()))
    ask_row(rig, approved=True, approval_state="valid")
    assert f"{AGENT} is on it" in text_of(rig.page()) and rig.lanes()["lab"]


def test_reports_that_cannot_be_read_are_said_and_asked_for_once_in_a_while(rig):
    seated(rig)
    rig.send()
    rig.lab.clock.t += 60
    asked = []

    def down():
        asked.append(1)
        raise RuntimeError("down")

    rig.broker.pending = down
    for _ in range(3):
        assert "What became of it cannot be read now." in text_of(rig.page())
    assert len(asked) == 1
    lanes = rig.lanes()
    assert lanes["lab"] == [] and lanes["now"][0]["send"]["state"] == "report-unreadable"


def test_a_source_that_went_silent_keeps_what_was_sent_on_the_list(rig):
    rig.send()
    job(rig, "error")
    rig.lab.clock.t += 86400
    rig.lab.rec(SOURCE, error="timeout")
    assert {s["id"]: s["state"] for s in rig.lab.doc()["sources"]}[SOURCE] != "ok"
    lanes = rig.lanes()
    assert [i["send"]["state"] for i in lanes["now"]] == ["failed"]


def test_a_reading_the_source_dropped_is_said_solved(make):
    r = make()
    key = "metrics-alerts/metrics/disk-full"
    r.site.words["metrics-alerts"] = {"agent": AGENT}
    r.ledger.write_text(
        json.dumps(
            {"schema_version": 1, "data": {"k": {"item": key, "occurrence": "x", "agent": AGENT,
             "person": "operator", "at": r.lab.clock() - 60, "run_id": "run-9"}}}
        )
    )  # fmt: skip
    # unread after the send: never claimed solved
    assert "Solved" not in text_of(r.get("/hud/list?source=metrics-alerts&item=disk-full")[2])
    r.lab.rec("metrics-alerts")
    code, _head, body = r.get("/hud/list?source=metrics-alerts&item=disk-full")
    assert code == 200 and "Solved: it reads OK again." in text_of(body)
    doc = json.loads(r.get("/app/reading.json?source=metrics-alerts&item=disk-full")[2])
    assert schema_errors("status", "app_reading", doc) == []
    assert doc["readings"] == [] and doc["sent_said"].startswith("Solved")


# ---------------------------------------------------------------- the command line
def test_serve_draws_the_button_only_with_a_socket_a_ledger_and_the_door(capsys, short, rig):
    import argparse

    from homelabnext.status import cli

    args = argparse.Namespace(
        sender_socket=None, sender_ledger=str(short / "sent.json"), sender_max_per_hour=2,
        state=str(rig.tmp / "state.json"), agent_answers=None,
    )  # fmt: skip
    built = lambda approvals: cli._send_site(  # noqa: E731
        args, rig.lab.specs, rig.lab.views, approvals, None, None
    )
    assert built(rig.approvals) is None and capsys.readouterr().err == ""
    args.sender_socket = str(rig.socket)
    assert built(None) is None and "no button without" in capsys.readouterr().err
    assert built(rig.approvals).ready() and built(rig.approvals).episodes is None
    store = HudStore(short / "person.sqlite", clock=rig.lab.clock)
    on = DismissSite(rig.approvals, store, rig.lab.site, rig.lab.views)
    wired = cli._send_site(args, rig.lab.specs, rig.lab.views, rig.approvals, None, None, on)
    assert wired.episodes() == {} and wired.answers is None
    args.agent_answers = str(short)
    assert built(rig.approvals).answers.root == short
    args.sender_ledger = None
    assert built(rig.approvals) is None
    assert send_site.READING_PAGE == hud.LIST


# ---------------------------------------------------------------- a second send
AGAIN = "Send an agent again"


def ended(rig, outcome="error"):
    """A job was sent and has ended with the item still not OK."""
    rig.send()
    rig.lab.clock.t += 60
    job(rig, outcome)


@pytest.mark.parametrize(
    "outcome,how",
    [
        ("completed", "host-health: it needs your hands."),
        ("error", "host-health gave up or failed."),
    ],
)
def test_after_an_ended_job_an_agent_can_be_sent_again(rig, outcome, how):
    ended(rig, outcome)
    before = f"{how} Sent by you, 1m ago."
    link = f'href="/hud/list?source={SOURCE}&amp;item={ITEM_ID}&amp;send=1">{AGAIN}</a>'
    assert link in rig.page() and link in rig.now_page()
    step = rig.page("&send=1")
    box = step[step.index("<form") : step.index("</form>")]
    assert f"<b>{AGAIN}</b><p>{before}</p>" in box and CONFIRM in text_of(box)
    assert f">Send {AGENT}</button>" in box
    ask = rig.reading()["send"]["ask"]
    assert ask["after"] == "run-0"
    form = rig.form()
    assert form["after"] == "run-0"
    page = rig.send(form)
    assert "The agent has the job." in text_of(page) and f"{AGENT} is on it" in page
    assert AGAIN not in page and "<form" not in page
    assert "An agent was already sent for this" in text_of(rig.send(form))  # the same form twice
    assert len(rig.queue.asked) == 2
    assert "sent for this same failure before: run run-0" in rig.queue.asked[1]["task_description"]
    send = rig.reading()["send"]
    assert (send["state"], send["ask"]) == ("working", None)
    assert [x["outcome"] for x in rig.log()] == ["sent", "sent", "already-sent"]


def test_a_first_send_names_no_run(rig):
    assert "after" not in rig.form() and "after" not in rig.reading()["send"]["ask"]
    assert AGAIN not in rig.page("&send=1")


@pytest.mark.parametrize("case", ["at work", "asks", "approved", "unreadable", "ok", "viewer"])
def test_nothing_is_offered_again_before_the_job_has_ended(rig, case):
    rig.send()
    rig.lab.clock.t += 60
    headers = APPROVER
    if case == "asks":
        job(rig, "completed", finished_at=iso(rig.lab.clock()))
        rig.lab.clock.t -= 30
        ask_row(rig)
        rig.lab.clock.t += 30
    elif case == "approved":
        ask_row(rig, approved=True, approval_state="valid")
        job(rig, "completed")
    elif case == "unreadable":
        job(rig, "error")

        def down():
            raise RuntimeError("down")

        rig.broker.pending = down
    elif case == "ok":
        job(rig, "error")
        rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    elif case == "viewer":
        job(rig, "error")
        headers = VIEWER
    assert AGAIN not in rig.page("&send=1", headers) and "<form" not in rig.page("&send=1", headers)
    send = rig.reading(headers)["send"]
    assert send["ask"] is None
    if case == "viewer":
        return
    # a form that names the run all the same
    key = rig.key()
    occurrence = json.loads(rig.ledger.read_text())["data"]
    (occurrence,) = [r["occurrence"] for r in occurrence.values()]
    token = rig.site.token(key, occurrence, "operator", "run-0")
    form = {"item": key, "occurrence": occurrence, "token": token, "after": "run-0"}
    assert "This changed, reload the page." in text_of(rig.send(form))
    assert len(rig.queue.asked) == 1


def test_a_missing_or_another_run_is_refused_and_the_token_binds_it(rig):
    ended(rig)
    form = rig.form()
    assert rig.post({**form, "after": "run-7"})[0] == 403
    assert rig.post({k: v for k, v in form.items() if k != "after"})[0] == 403
    for after in ("run-7", ""):
        token = rig.site.token(form["item"], form["occurrence"], "operator", after, form["agent"])
        other = {**form, "token": token, "after": after}
        if not after:
            del other["after"]
        assert "This changed, reload the page. Nothing was sent." in text_of(rig.send(other))
    assert len(rig.queue.asked) == 1


def test_an_older_sender_refuses_the_second_send_and_sends_nothing(rig):
    ended(rig)
    form = rig.form()
    rig.listener.shutdown(socket.SHUT_RDWR)
    rig.listener.close()
    rig.listener = None
    rig.socket.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as old:
        old.bind(str(rig.socket))
        old.listen(1)

        def refuse():
            conn, _ = old.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b'{"ok": false, "code": "bad-request"}\n')

        thread = threading.Thread(target=refuse, daemon=True)
        thread.start()
        page = rig.send(form)
        thread.join(5)
    assert "The request was not understood, nothing was sent." in text_of(page)


def test_an_unsure_second_send_can_be_asked_again_without_a_second_job(rig):
    ended(rig)
    rig.queue.output = {}
    form = rig.form()
    assert "It is not known whether host-health got this job." in text_of(rig.send(form))
    assert AGAIN in rig.page() and rig.form()["after"] == "run-0"
    assert rig.reading()["send"]["ask"]["after"] == "run-0"
    rig.queue.output = None
    assert "The agent has the job." in text_of(rig.send(rig.form()))
    assert len(rig.queue.asked) == 2


def test_what_it_found_belongs_to_the_new_run(rig, tmp_path):
    rig.site.answers = Answers(tmp_path / "answers")
    ended(rig)
    assert "What it found" in rig.page() and rig.reading()["found"]["run"] == "run-0"
    rig.send()
    assert rig.reading().get("found", {}).get("run") != "run-0"
    rig.lab.clock.t += 60
    rig.jobs.append({"run_id": "run-1", "outcome": "completed"})
    assert rig.reading()["found"]["run"] == "run-1"


def test_with_an_item_store_a_second_send_is_for_the_same_episode(make):
    r = make(items=True)
    ended(r)
    form = r.form()
    assert form["after"] == "run-0" and "." in form["occurrence"]  # an episode, not a time
    assert "The agent has the job." in text_of(r.send(form))
    (row,) = json.loads(r.ledger.read_text())["data"].values()
    assert (row["occurrence"], row["run_id"], row["after"]) == (
        form["occurrence"],
        "run-1",
        "run-0",
    )


# ---------------------------------------------------------------- second-look repairs
def test_the_shown_agent_is_bound_and_views_reload_on_disk(rig):
    views_file = rig.tmp / "sender-views.yml"
    rig.site._views = views_file
    rig.site._views_raw = views_file.read_bytes()
    form = rig.form()
    assert form["agent"] == AGENT
    views_file.write_text(yaml.safe_dump({"words": {"sources": {SOURCE: {"agent": "host-admin"}}}}))
    # pressing the form drawn for host-health refuses with changed; refreshed page shows host-admin
    page = rig.send(form)
    assert "This changed, reload the page. Nothing was sent." in text_of(page)
    assert rig.queue.asked == []
    assert ">Send host-admin</button>" in rig.page("&send=1")


def test_unrecorded_send_says_so_and_unsure_second_send_keeps_prior_findings(rig, tmp_path):
    answers_dir = tmp_path / "answers"
    answers_dir.mkdir()
    rig.site.answers = Answers(answers_dir)
    at = iso(rig.lab.clock())
    (answers_dir / "agent-answers.json").write_text(
        json.dumps(
            {
                "schema": "homelabnext.agent_answers/1",
                "agent": AGENT,
                "read_at": at,
                "answers": [
                    {
                        "run_id": "run-0",
                        "state": "here",
                        "written_at": at,
                        "title": "First run finding.",
                        "text": "Checked the logs.",
                        "cut": False,
                    }
                ],
            }
        )
    )
    ended(rig)
    assert "First run finding." in rig.page()
    rig.queue.output = {}  # unconfirmed second send
    assert "It is not known whether" in text_of(rig.send())
    assert "First run finding." in rig.page()  # run-0 finding kept until run-1 is confirmed


def test_solved_requires_healthy_read_after_send_same_episode_and_state_file(make):
    from homelabnext.status.dismiss import Facts, sweep

    r = make(items=True)
    sweep(r.store, Facts(r.lab.views, r.lab.site.context(r.lab.doc())))
    r.send()
    job(r, "completed")
    # later episode fails and recovers without an agent: must not claim Solved
    for i in range(3):
        r.lab.clock.t += 60
        r.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
        sweep(r.store, Facts(r.lab.views, r.lab.site.context(r.lab.doc())))
        if i == 0:
            assert "Solved" in text_of(r.page())
    r.lab.clock.t += 60
    r.lab.rec(SOURCE, d(ITEM_ID, "fail", "new outage"))
    sweep(r.store, Facts(r.lab.views, r.lab.site.context(r.lab.doc())))
    r.lab.clock.t += 60
    r.lab.rec(SOURCE, d(ITEM_ID, "ok", "self-healed"))
    sweep(r.store, Facts(r.lab.views, r.lab.site.context(r.lab.doc())))
    assert "Solved" not in text_of(r.page())
    # missing state file is logged as cannot be read, never treated as gone/Solved
    (r.tmp / "state.json").unlink()
    assert r.site.look(r.lab.clock())("metrics-alerts/metrics/disk-full") is None


def test_approval_requests_match_by_run_across_retries_and_keep_until_open(rig):
    rig.send()
    rig.lab.clock.t += 20
    rig.jobs.extend(
        [
            {
                "run_id": "run-0",
                "outcome": "failed",
                "auto_retry_scheduled": True,
                "finished_at": iso(rig.lab.clock()),
            },
            {
                "run_id": "run-1",
                "retry_of_run_id": "run-0",
                "outcome": "failed",
                "auto_retry_scheduled": True,
                "finished_at": iso(rig.lab.clock() + 20),
            },
        ]
    )
    rig.lab.clock.t += 60
    # another job's named request does not hijack this item
    ask_row(rig, request_id="req-other", run_id="run-other")
    assert "asked for an approval" not in text_of(rig.page())
    # unnamed request while retry run-2 still runs (until is open) matches
    rig.lab.clock.t += 20
    ask_row(rig, request_id="req-retry")
    assert "asked for an approval" in text_of(rig.page())
    # named request on hop 2 matches even after finished_at
    rig.jobs.append(
        {
            "run_id": "run-2",
            "retry_of_run_id": "run-1",
            "outcome": "completed",
            "finished_at": iso(rig.lab.clock()),
        }
    )
    rig.lab.clock.t += 120
    ask_row(rig, request_id="req-r2", run_id="run-2")
    assert rig.reading()["send"]["request"] == "req-r2"


def test_future_row_is_ignored_by_windows_and_early_request_counts_on_page(rig):
    rig.send()
    sent_at = json.loads(rig.ledger.read_text())["data"]
    (row,) = sent_at.values()
    rig.lab.clock.t += 20
    ask_row(rig, request_id="req-early", created=iso(int(row["at"]) - 5))
    assert "asked for an approval" in text_of(rig.page())
    # a row dated > 60 s in the future does not show Solved
    rig.broker.rows = []
    doc = json.loads(rig.ledger.read_text())
    for r in doc["data"].values():
        r["at"] = rig.lab.clock() + 3600
    rig.ledger.write_text(json.dumps(doc))
    rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    assert "Solved" not in text_of(rig.page())


def test_stalled_approved_request_leaves_working_and_last_sent_skips_unsure(rig):
    from homelabnext.status.dispatch import NO_REPORT_S

    rig.queue.output = {}
    rig.send()
    assert rig.site.last_sent() == {}
    rig.queue.output = None
    rig.send()
    assert rig.key() in rig.site.last_sent()
    rig.lab.clock.t += 60
    job(rig, "completed", finished_at=iso(rig.lab.clock()))
    ask_row(rig, approved=True, approval_state="valid")
    assert f"{AGENT} is on it" in text_of(rig.page())
    rig.lab.clock.t += NO_REPORT_S + 60
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "still broken"))
    assert f"{AGENT} is on it" not in text_of(rig.page())
    assert "needs your hands" in text_of(rig.page())


def test_unreadable_ledger_while_down_and_missing_report_sources_are_said(make):
    r = make(listen=False)
    r.ledger.write_text("corrupt ledger")
    assert "What was already sent cannot be read" in text_of(r.now_page())
    assert "What was already sent cannot be read" in text_of(r.page())
    assert r.reading()["send"]["state"] == "unreadable"
    r.ledger.unlink()
    live = make()
    live.site.jobs = None
    live.site.sessions = None
    live.send()
    assert "What became of it cannot be read now." in text_of(live.page())
    assert live.reading()["send"]["state"] == "report-unreadable"


def test_no_button_while_held_and_card_says_when_another_can_be_sent(rig):
    rig.send()
    job(rig, "error")
    (spec,) = [s for s in rig.lab.specs if s.id == SOURCE]
    rig.site.hold_s = int(5 * spec.interval_s + 1800)
    for _ in range(5):
        rig.lab.clock.t += spec.interval_s
        rig.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    rig.lab.clock.t += 60
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "new failure"))
    page = text_of(rig.page("&send=1"))
    assert "Send an agent" not in page and "Another can be sent at " in page
    assert rig.reading()["send"]["ask"] is None
    assert "Another can be sent at " in rig.reading()["send"]["said"]
    rig.lab.clock.t += 1800
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "new failure"))
    assert "Send an agent" in rig.page()


def test_slash_and_star_modules_shared_items_old_rows_and_unicode_notes(rig):
    from homelabnext.status.mapping import Draft
    from homelabnext.status.scheduler import SourceResult

    rig.lab.hub.record(
        SourceResult(
            source=SOURCE,
            drafts=[
                Draft(item="free", state="fail", summary="low", module="/var"),
                Draft(item="star", state="fail", summary="odd", module="*"),
                Draft(item="eth0", state="fail", summary="down A", module="modA"),
                Draft(item="eth0", state="fail", summary="down B", module="modB"),
            ],
        )
    )
    # module == "*" offers a button and sends
    code, _h, star_step = rig.get(f"/hud/list?source={SOURCE}&item=star&send=1")
    assert code == 200 and f'value="{SOURCE}/*/star"' in star_step
    # module with "/" redirects back to the reading with module=/var and unicode note works
    slash_step = rig.get(f"/hud/list?source={SOURCE}&item=free&send=1")[2]
    slash_fields = {
        n: html.unescape(v)
        for n, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', slash_step)
    }
    code, head, _b = rig.post({**slash_fields, "note": "Ümlaut 日本語 " * 30})
    assert code == 303 and "module=%2Fvar" in head["Location"] and "item=free" in head["Location"]
    assert f"{AGENT} is on it" in rig.get(head["Location"])[2]
    # two modules with the same item get module-qualified links and separate sends
    eth_page = rig.get(f"/hud/list?source={SOURCE}&item=eth0")[2]
    assert "module=modA" in eth_page and "module=modB" in eth_page
    mod_a = rig.get(f"/hud/list?source={SOURCE}&module=modA&item=eth0&send=1")[2]
    fields_a = {
        n: html.unescape(v)
        for n, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', mod_a)
    }
    assert fields_a["item"] == f"{SOURCE}/modA/eth0"
    rig.send(fields_a)
    assert f"{AGENT} is on it" in rig.get(f"/hud/list?source={SOURCE}&module=modA&item=eth0")[2]
    assert "Send an agent" in rig.get(f"/hud/list?source={SOURCE}&module=modB&item=eth0")[2]
    # old ledger rows (without "module") for gone readings with slash or shared item are found,
    # picking the newest timestamp across modules
    now = rig.lab.clock()
    doc = json.loads(rig.ledger.read_text())
    doc["data"]["old-slash"] = {
        "item": "metrics-alerts//var/old-free",
        "occurrence": "x",
        "agent": AGENT,
        "person": "operator",
        "at": now - 30,
        "run_id": "run-old",
    }
    doc["data"]["old-a"] = {
        "item": "metrics-alerts/modA/shared",
        "occurrence": "x",
        "agent": "agent-older",
        "person": "operator",
        "at": now - 50,
        "run_id": "run-a",
    }
    doc["data"]["old-b"] = {
        "item": "metrics-alerts/modB/shared",
        "occurrence": "x",
        "agent": "agent-newer",
        "person": "operator",
        "at": now - 10,
        "run_id": "run-b",
    }
    rig.ledger.write_text(json.dumps(doc))
    rig.site.words["metrics-alerts"] = {"agent": AGENT}
    rig.lab.rec("metrics-alerts")
    assert "Solved" in text_of(rig.get("/hud/list?source=metrics-alerts&item=old-free")[2])
    shared_body = text_of(rig.get("/hud/list?source=metrics-alerts&item=shared")[2])
    assert "agent-newer was sent." in shared_body


def test_full_access_log_disk_after_sending_still_returns_the_outcome(rig, monkeypatch):
    form = rig.form()

    def full(*_a, **_kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(rig.approvals.access_log, "append", full)
    code, _head, body = rig.post(form, accept="application/json")
    assert code == 200 and json.loads(body)["code"] == "sent"
