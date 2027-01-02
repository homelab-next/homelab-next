# SPDX-License-Identifier: Apache-2.0
"""Closing one security alert (ADR-0072 decisions 9, 10, 12, 14 and 15): the closer service on a
real socket with a stand-in for the broker, the hub's page and route through the one door, and the
message of each close.  Every alert here is invented."""

from __future__ import annotations

import html
import json
import os
import re
import socket
import threading
import urllib.parse
from argparse import Namespace
from email.message import Message

import pytest
from agent_helpers import front_door, request
from test_app import BOTH as APPROVER
from test_app import VIEWER
from test_approvals import KEY, SETTINGS, FakeBroker
from test_case_alerts import alert, record
from test_hub_messages import collect_args
from test_hud import Lab

from conformance.protocols.broker import BrokerError, Denied
from homelabnext.state import StateStore
from homelabnext.status import cli, closer, door, mapping
from homelabnext.status import hud as H
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.app import AppSite
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.close_site import PAGE, CloseSite
from homelabnext.status.hub import StatusHub
from homelabnext.status.model import SourceSpec
from homelabnext.status.sender import serve
from homelabnext.status.serve import make_server

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED: Linux only"
)

SID = "open-alerts"
SPEC = SourceSpec(
    SID, "poll-file", "case-management", "cases", 600, "open alerts",
    file="alerts.json", mapping={"builtin": "case-alerts", "module": "alerts"},
)  # fmt: skip
ITEM = f"{SID}/alerts/7"
FORM = "application/x-www-form-urlencoded"
HOSTILE = '<script>x()</script> $(reboot) `id` "&'
NOTE = "<b>private words</b> ${x}\nsecond line"


class Broker:
    """As the closer calls it: one answer, or what it is told to raise."""

    def __init__(self):
        self.asked: list[dict] = []
        self.output: dict = {"closed": True}
        self.error: BaseException | None = None

    def call(self, action, params):
        assert action == "alert.close"
        self.asked.append(dict(params))
        if self.error is not None:
            raise self.error
        return {"output": self.output}


class Rig:
    def __init__(self, tmp_path, short, *, listen=True, max_per_hour=30):
        self.tmp = tmp_path
        self.lab = Lab(tmp_path)
        self.lab.specs = [*self.lab.specs, SPEC]
        self.lab.hub = StatusHub(
            self.lab.specs,
            StateStore(tmp_path / "state.json", clock=self.lab.clock),
            clock=self.lab.clock,
        )
        self.alerts(alert(7, alert_title=HOSTILE), alert(8, cases=[{"case_id": 1}]))
        self.approvals = ApprovalsSite(
            FakeBroker(), SETTINGS, front_door(tmp_path), clock=self.lab.clock, key=KEY
        )
        self.queue = Broker()
        self.socket = short / "c.sock"
        self.ledger = short / "closed.json"
        self.listener: socket.socket | None = None
        self.closer = closer.Closer(
            [SPEC], state=tmp_path / "state.json", ledger=self.ledger, broker=self.queue,
            max_per_hour=max_per_hour, clock=self.lab.clock,
        )  # fmt: skip
        if listen:
            self.start()
        self.site = CloseSite(
            self.approvals,
            [SPEC],
            socket=self.socket,
            state=tmp_path / "state.json",
            ledger=self.ledger,
        )
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=self.lab.clock),
            front_door=front_door(tmp_path),
            clock=self.lab.clock,
        )
        self.hud = H.HudSite(self.lab.views, self.lab.specs, clock=self.lab.clock)
        self.hud.details = self.lab.hub.details
        self.app = AppSite(self.hud, approvals=self.approvals)
        self.srv = make_server(
            self.lab.doc,
            agents=agents,
            approvals=self.approvals,
            closer=self.site,
            hud=self.hud,
            app=self.app,
        )
        threading.Thread(target=self.srv.serve_forever, args=(0.005,), daemon=True).start()
        host, port = self.srv.server_address[:2]
        self.base = f"http://{host}:{port}"

    def alerts(self, *docs):
        now = self.lab.clock()
        built = record(list(docs))
        for key, at in (("generated_at", now), ("valid_until", now + 900)):
            built[key] = mapping.iso(at)
        self.lab.rec(SID, *mapping.case_alerts(built, SPEC.mapping, now))

    def start(self):
        up = threading.Event()

        def ready(listener):
            self.listener = listener
            up.set()

        threading.Thread(
            target=serve,
            args=(self.closer, self.socket, os.getuid()),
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

    def get(self, path, headers=APPROVER):
        code, head, body = request(self.base, path, headers=headers)
        return code, head, body.decode()

    def page(self, key=ITEM, headers=APPROVER):
        code, _head, body = self.get(f"{PAGE}?" + urllib.parse.urlencode({"item": key}), headers)
        assert code == 200
        return body

    def form(self, headers=APPROVER, key=ITEM):
        """The hidden fields of the confirm page, as the hub drew them, and a reason."""
        step = re.search(r'<form method="post".*?</form>', self.page(key, headers), re.S)
        hidden = re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', step[0])
        return {**{n: html.unescape(v) for n, v in hidden}, "reason": "harmless"}

    def post(self, form, headers=APPROVER, *, origin="same", accept="application/json"):
        h = {**headers, "Content-Type": FORM}
        if origin is not None:
            h["Origin"] = self.base if origin == "same" else origin
        if accept:
            h["Accept"] = accept
        body = urllib.parse.urlencode(form).encode()
        code, head, raw = request(self.base, door.CLOSE, method="POST", headers=h, body=body)
        return code, head, raw.decode()

    def said(self, form):
        code, _head, body = self.post(form)
        assert code == 200, body
        return json.loads(body)["code"]

    def rows(self):
        return list(StateStore(self.ledger, read_only=True).items().values())


@pytest.fixture
def rig(tmp_path, short_sock_dir):
    r = Rig(tmp_path, short_sock_dir)
    yield r
    r.close()


# -- one press, one alert -----------------------------------------------------------------------


def test_the_confirm_page_shows_the_alert_as_text_and_a_get_closes_nothing(rig):
    page = rig.page()
    assert "<script>x()" not in page and html.escape(HOSTILE) in page
    for word in ("Harmless", "Our own test", "Repaired", 'maxlength="500"', "Close this alert"):
        assert word in page
    assert rig.get(door.CLOSE)[0] == 405
    assert rig.queue.asked == [] and rig.rows() == []


def test_a_press_asks_for_that_one_alert_with_the_person_and_the_reason(rig):
    form = {**rig.form(), "reason": "own-test", "note": NOTE.replace("\n", "\r\n")}
    code, head, body = rig.post(form, accept=None)
    assert code == 303, body
    assert head["Location"].startswith(f"{PAGE}?") and "said=closed" in head["Location"]
    assert "The alert is closed." in rig.get(head["Location"])[2]
    (asked,) = rig.queue.asked
    assert asked == {
        "alert_id": 7,
        "digest": form["occurrence"],
        "reason": "own-test",
        "person": "operator",
        "note": NOTE,  # as typed, a string all the way
    }
    (row,) = rig.rows()
    assert (row["outcome"], row["person"], row["alert_id"]) == ("closed", "operator", "7")
    assert rig.ledger.stat().st_mode & 0o777 == 0o640
    log = (rig.tmp / "access.jsonl").read_text()
    assert "alert-close" in log and "private words" not in log
    assert rig.said(form) == "already-closed" and len(rig.queue.asked) == 1


@pytest.mark.parametrize(
    "change, headers, origin, code",
    [
        ({}, APPROVER, "https://evil.example", 403),
        ({}, APPROVER, None, 403),
        ({"token": ""}, APPROVER, "same", 403),
        ({"token": "0.x"}, APPROVER, "same", 403),
        ({}, {**APPROVER, "X-Auth-Request-Preferred-Username": "second"}, "same", 403),
        ({}, VIEWER, "same", 403),
        ({"item": f"{SID}/alerts/8"}, APPROVER, "same", 403),
        ({"reason": "false-positive"}, APPROVER, "same", 400),
        ({"note": "x" * 501}, APPROVER, "same", 400),
        ({"note": "a\x00b"}, APPROVER, "same", 400),
        ({"occurrence": "x"}, APPROVER, "same", 400),
        ({"alert_id": "8"}, APPROVER, "same", 400),
    ],
)
def test_the_door_refuses(rig, change, headers, origin, code):
    form = {**rig.form(), **change}
    assert rig.post(form, headers, origin=origin)[0] == code
    assert rig.queue.asked == [] and rig.rows() == []


def test_a_viewer_reads_the_page_and_has_no_form(rig):
    page = rig.page(headers=VIEWER)
    assert "<form" not in page and "Only an approver" in page


def test_an_alert_in_a_case_has_no_button_and_the_service_refuses_it(rig):
    key = f"{SID}/alerts/8"
    page = rig.page(key)
    assert "<form" not in page and "in a case" in page
    assert rig.site.link(key) == "" and rig.site.offer(key, "operator") is None
    digest = rig.lab.hub.details()[key]["digest"]
    token = rig.site.token(key, digest, "operator")
    form = {"token": token, "item": key, "occurrence": digest, "reason": "harmless"}
    assert rig.said(form) == "in-case" and rig.queue.asked == []


def test_an_alert_that_changed_after_the_page_is_not_closed(rig):
    form = rig.form()
    rig.alerts(alert(7, "In progress", alert_title=HOSTILE))
    assert rig.said(form) == "changed" and rig.queue.asked == [] and rig.rows() == []


def test_an_alert_the_hub_no_longer_lists_is_not_closed(rig):
    form = rig.form()
    rig.alerts(alert(9))
    assert rig.said(form) == "unknown-item" and rig.queue.asked == []


def test_the_cap_refuses_the_next_one(tmp_path, short_sock_dir):
    r = Rig(tmp_path, short_sock_dir, max_per_hour=2)
    try:
        r.alerts(alert(1), alert(2), alert(3))
        forms = [r.form(key=f"{SID}/alerts/{i}") for i in (1, 2, 3)]
        assert [r.said(f) for f in forms] == ["closed", "closed", "cap"]
        assert len(r.queue.asked) == 2
        r.lab.clock.t += 3601
        r.alerts(alert(3))
        assert r.said(r.form(key=f"{SID}/alerts/3")) == "closed"
    finally:
        r.close()


@pytest.mark.parametrize(
    "output, error, code",
    [
        ({"refused": "changed"}, None, "changed"),
        ({"refused": "already-closed"}, None, "already-closed"),
        ({"refused": "not-listed"}, None, "not-listed"),
        ({}, Denied("no", reason="not-granted"), "refused"),
        ({}, Denied("wait", reason="approval-required"), "held"),
    ],
)
def test_where_nothing_was_closed_no_row_stays(rig, output, error, code):
    rig.queue.output, rig.queue.error = output, error
    assert rig.said(rig.form()) == code and rig.rows() == []


def test_a_broker_that_is_not_there_closed_nothing(rig):
    error = BrokerError("down")
    error.__context__ = ConnectionRefusedError()
    rig.queue.error = error
    assert rig.said(rig.form()) == "broker-down" and rig.rows() == []


@pytest.mark.parametrize("output, error", [({}, None), ({}, BrokerError("timed out"))])
def test_an_unsure_close_stays_on_record(rig, output, error):
    rig.queue.output, rig.queue.error = output, error
    form = rig.form()
    assert rig.said(form) == "unconfirmed" and rig.rows()[0]["outcome"] == "unsure"
    # a later refusal where the alert was not closed leaves the unsure row on record
    rig.queue.output, rig.queue.error = {"refused": "not-read"}, None
    assert rig.said(form) == "not-read"
    (row,) = rig.rows()
    assert row["outcome"] == "unsure" and len(row["tries"]) == 1


def test_already_closed_after_unsure_settles_closed_with_the_earlier_press(rig):
    rig.queue.output = {}
    first = {**rig.form(), "reason": "own-test"}
    assert rig.said(first) == "unconfirmed" and rig.rows()[0]["outcome"] == "unsure"
    rig.queue.output = {"refused": "already-closed"}
    reply = rig.closer.handle(
        json.dumps(
            {
                "item": ITEM,
                "occurrence": first["occurrence"],
                "person": "second",
                "reason": "harmless",
                "note": "",
            }
        ).encode()
    )
    assert reply["ok"] is True and reply["code"] == "closed-earlier"
    assert "earlier press" in reply["message"]
    (row,) = rig.rows()
    assert (row["outcome"], row["person"], row["reason"]) == ("closed", "operator", "own-test")
    sent = Sent()
    assert told(rig, sent) == 1
    assert sent[0].body == "Alert 7 (high) was closed as Our own test, by operator."


def test_without_the_service_there_is_no_button_and_the_post_is_405(tmp_path, short_sock_dir):
    r = Rig(tmp_path, short_sock_dir, listen=False)
    try:
        assert "<form" not in r.page() and r.site.link(ITEM) == ""
        assert r.post({"token": "x"})[0] == 405
    finally:
        r.close()


def test_the_link_of_a_list_leads_to_the_page_and_acts_on_nothing(rig):
    link = rig.site.link(ITEM)
    assert 'href="/hud/alert?item=open-alerts%2Falerts%2F7"' in link and "Close this alert" in link
    assert rig.site.link("invariants/x/y") == ""


def test_the_service_takes_exactly_its_request(rig):
    good = {"item": ITEM, "occurrence": "0" * 32, "person": "operator", "reason": "harmless",
            "note": ""}  # fmt: skip
    for bad in (
        {**good, "alert_id": "9"},
        {**good, "reason": "x"},
        {**good, "person": "a\nb"},
        {**good, "note": 1},
        {k: v for k, v in good.items() if k != "note"},
    ):
        assert rig.closer.handle(json.dumps(bad).encode())["code"] == "bad-request"
    assert rig.closer.handle(b"{")["code"] == "bad-request"
    assert rig.queue.asked == []


# -- one message for each close -----------------------------------------------------------------

VIEWS_SAID = {
    "messages": {"categories": {"security": {}, "data": {}}, "change_category": "data"},
    "sources": {SID: {"category": "security"}},
}


class Sent(list):
    send = list.append


def told(rig, sender, now=None):
    now = rig.lab.clock() if now is None else now
    return closer.announce(rig.ledger, rig.tmp / "told.json", VIEWS_SAID, sender, now)


def test_each_close_sends_one_loud_message_without_the_alerts_words(rig):
    assert rig.said({**rig.form(), "note": NOTE}) == "closed"
    sent = Sent()
    assert told(rig, sent) == 1 and told(rig, sent) == 0
    (m,) = sent
    assert m.body == "Alert 7 (high) was closed as Harmless, by operator."
    assert (m.topic, m.title) == ("hub-security", "An alert closed from the hub")
    assert "private" not in m.body + m.title and "script" not in m.body


def test_a_message_above_the_ceiling_is_not_marked_told(rig):
    assert rig.said(rig.form()) == "closed"
    held = Sent()
    held.admits = lambda message: False
    assert told(rig, held) == 0 and held == []
    assert told(rig, Sent()) == 1


def test_a_close_that_never_said_what_became_of_it_is_told_as_perhaps(rig):
    rig.queue.output = {}
    assert rig.said(rig.form()) == "unconfirmed"
    sent = Sent()
    assert told(rig, sent) == 1 and "may have been closed" in sent[0].body


def test_a_row_still_asking_is_told_only_after_a_while(rig):
    rig.queue.error = KeyboardInterrupt()
    said = {"item": ITEM, "occurrence": rig.form()["occurrence"], "person": "operator"}
    request_of = json.dumps({**said, "reason": "repaired", "note": ""}).encode()
    with pytest.raises(KeyboardInterrupt):
        rig.closer.handle(request_of)
    sent = Sent()
    assert told(rig, sent) == 0
    assert told(rig, sent, rig.lab.clock() + closer.ASKING_S) == 1
    assert "may have been closed as Repaired" in sent[0].body


def test_the_collector_tells_a_close_only_where_messages_are_on(
    rig, registry, specs, make_hub, monkeypatch
):
    assert rig.said(rig.form()) == "closed"
    hub = make_hub(specs)
    more = {"close_ledger": str(rig.ledger), "state": str(rig.tmp / "state.json")}
    args = collect_args(rig.tmp, registry, specs, **more)
    assert cli._messages(args, registry, specs, hub, rig.lab.clock) == 0
    assert not (rig.tmp / "alerts-told.json").exists()
    sent: list = []
    monkeypatch.setattr(cli, "_topic_sender", lambda reg, topic: Namespace(send=sent.append))
    args = collect_args(rig.tmp, registry, specs, messages="on", notify_topic="t", **more)
    assert cli._messages(args, registry, specs, hub, rig.lab.clock) == 0
    assert [m.title for m in sent].count("An alert closed from the hub") == 1
    assert (rig.tmp / "alerts-told.json").exists()


def test_a_ledger_that_cannot_be_written_after_the_answer_still_says_what_happened(
    rig, monkeypatch, caplog
):
    form = rig.form()

    def full(*_args):
        raise OSError("no space left")

    with monkeypatch.context() as broken:
        broken.setattr(rig.closer, "_settle", full)
        assert rig.said(form) == "closed"
    assert "alert 7" in caplog.text and "could not be written" in caplog.text
    assert [r["outcome"] for r in rig.rows()] == ["asking"]
    # the next press is never a second close reported as new
    rig.queue.output = {"closed": False, "refused": "already-closed"}
    assert rig.said(form) == "already-closed"
    assert [r["outcome"] for r in rig.rows()] == ["asking"]
    rig.queue.output = {"closed": False, "refused": "changed"}
    assert rig.said(form) == "changed"
    # and the owner is still told of the close
    sent = Sent()
    assert told(rig, sent, rig.lab.clock() + closer.ASKING_S + 1) == 1
    assert "may have been closed" in sent[0].body


def test_a_ledger_that_cannot_be_read_stops_the_press_and_is_left_where_it_is(rig):
    form = rig.form()
    rig.ledger.write_text("{half", encoding="utf-8")
    code, _head, body = rig.post(form)
    assert code == 200
    assert json.loads(body)["code"] == "state-unreadable"
    assert "nothing was closed" in json.loads(body)["said"]
    assert rig.queue.asked == []
    assert rig.ledger.read_text(encoding="utf-8") == "{half"
    assert [p.name for p in rig.ledger.parent.glob("closed.json*corrupt*")] == []


def test_a_list_reads_the_state_once_until_it_changes(rig, monkeypatch):
    from homelabnext.status import close_site

    reads = []
    real = close_site.StateStore
    monkeypatch.setattr(
        close_site, "StateStore", lambda *a, **kw: reads.append(1) or real(*a, **kw)
    )
    for _ in range(3):
        assert rig.site.link(ITEM)
    assert len(reads) == 1
    os.utime(rig.site.state, ns=(0, 0))
    assert rig.site.link(ITEM) and len(reads) == 2


def test_announce_sends_once_per_outcome_and_keeps_legacy_told_entries(rig):
    rig.queue.output = {}
    form = rig.form()
    assert rig.said(form) == "unconfirmed"
    sent = Sent()
    assert told(rig, sent) == 1 and "may have been closed" in sent[0].body
    assert told(rig, sent) == 0
    rig.queue.output = {"closed": True}
    assert rig.said(form) == "closed"
    assert told(rig, sent) == 1 and "was closed" in sent[1].body
    assert told(rig, sent) == 0
    # an entry written before outcomes were recorded still counts as told after an update
    legacy = rig.tmp / "legacy-told.json"
    (key,) = StateStore(rig.ledger, read_only=True).items().keys()
    StateStore(legacy).put(key, {"at": rig.lab.clock()})
    assert closer.announce(rig.ledger, legacy, VIEWS_SAID, sent, rig.lab.clock()) == 0


def test_a_clock_that_stepped_back_neither_locks_the_cap_nor_silences_asking(
    tmp_path, short_sock_dir
):
    r = Rig(tmp_path, short_sock_dir, max_per_hour=1)
    try:
        r.alerts(alert(1), alert(2), alert(3))
        assert r.said(r.form(key=f"{SID}/alerts/1")) == "closed"
        r.lab.clock.t -= 7200
        r.alerts(alert(2))
        assert r.said(r.form(key=f"{SID}/alerts/2")) == "closed"
        assert told(r, Sent()) == 2
        r.lab.clock.t += 3601
        r.alerts(alert(3))
        r.queue.error = KeyboardInterrupt()
        occurrence = r.form(key=f"{SID}/alerts/3")["occurrence"]
        raw = json.dumps(
            {
                "item": f"{SID}/alerts/3",
                "occurrence": occurrence,
                "person": "operator",
                "reason": "repaired",
                "note": "",
            }
        ).encode()
        with pytest.raises(KeyboardInterrupt):
            r.closer.handle(raw)
        sent = Sent()
        assert told(r, sent, r.lab.clock() - 60) == 1
        assert "Alert 3" in sent[0].body and "may have been closed" in sent[0].body
    finally:
        r.close()


@pytest.mark.parametrize("code", ["changed", "already-closed", "in-case"])
def test_after_a_refusal_of_an_outdated_reading_no_form_is_offered_until_read_again(rig, code):
    rig.queue.output = {"refused": code}
    status, head, _ = rig.post(rig.form(), accept=None)
    assert status == 303
    after = rig.get(head["Location"])[2]
    assert "<form" not in after and "10m" in after
    assert "<form" not in rig.page()
    rig.alerts(alert(7, "Assigned"), alert(8, cases=[{"case_id": 1}]))
    assert "<form" in rig.page()
    # the address keeps the old answer: it offers the form each time once the list was read again
    assert "<form" in rig.get(head["Location"])[2]
    assert "<form" in rig.get(head["Location"])[2]


def test_the_ledger_governs_said_closed_and_hides_button_and_form_until_next_read(rig):
    spoof = f"{PAGE}?" + urllib.parse.urlencode({"item": ITEM, "said": "closed"})
    assert "The alert is closed." not in rig.get(spoof)[2]
    assert rig.said(rig.form()) == "closed"
    assert "The alert is closed." in rig.get(spoof)[2]
    page = rig.page()
    assert "<form" not in page and "Closed just now" in page
    assert rig.site.link(ITEM) == ""
    assert rig.site.closable_readings() == set()
    assert rig.site.offer(ITEM, "operator") is None
    without = CloseSite(rig.approvals, [SPEC], socket=rig.socket, state=rig.tmp / "state.json")
    _, _, _, _ = without.handle(
        PAGE, f"item={ITEM}&said=closed", rig.lab.doc(), user="operator", may=True
    )
    no_ledger_html = without.handle(
        PAGE, f"item={ITEM}&said=closed", rig.lab.doc(), user="operator", may=True
    )[2].decode()
    assert "The alert is closed." not in no_ledger_html and "<form" in no_ledger_html
    wired = cli._close_site(
        Namespace(
            closer_socket=str(rig.socket),
            state=str(rig.tmp / "state.json"),
            close_ledger=str(rig.ledger),
        ),
        [SPEC],
        rig.approvals,
    )
    assert wired.ledger == rig.ledger and wired.closable(ITEM) is None


def test_one_malformed_state_record_breaks_neither_the_list_nor_the_closer(rig, caplog, capsys):
    store = StateStore(rig.tmp / "state.json", clock=rig.lab.clock)
    store.put("status/obs/open-alerts/alerts/bad", {"details": "not-a-mapping"})
    store.put("status/obs/broken", {})
    assert rig.site.closable_readings() == {(SID, "7")}
    assert len(capsys.readouterr().err.strip().splitlines()) == 1
    bad_req = json.dumps(
        {
            "item": f"{SID}/alerts/bad",
            "occurrence": "0" * 32,
            "person": "operator",
            "reason": "harmless",
            "note": "",
        }
    ).encode()
    caplog.clear()
    assert rig.closer.handle(bad_req)["code"] == "state-unreadable"
    assert len(caplog.records) == 1
    assert rig.said(rig.form()) == "closed"


def test_c1_line_and_bidi_controls_are_refused_or_escaped_in_logs(rig, caplog):
    form = rig.form()
    good = {
        "item": ITEM,
        "occurrence": form["occurrence"],
        "person": "operator",
        "reason": "harmless",
        "note": "",
    }
    for ch in ("\x85", "\x9b", "\u2028", "\u2029", "\u202e", "\u2066", "\u061c"):
        assert rig.closer.handle(json.dumps({**good, "person": f"op{ch}x"}).encode())["code"] == (
            "bad-request"
        )
        assert rig.closer.handle(json.dumps({**good, "item": f"{ITEM}{ch}"}).encode())["code"] == (
            "bad-request"
        )
        assert ch not in caplog.text
        assert rig.post({**form, "item": f"{ITEM}{ch}"})[0] == 400
        if ord(ch) < 256:  # HTTP/1.1 header values are latin-1 on the wire
            bad_http = {**APPROVER, "X-Auth-Request-Preferred-Username": f"op{ch}x"}
            assert rig.post(form, headers=bad_http)[0] == 403
        client = rig.srv.server_address[0]
        bad_headers = Message()  # what the listener hands over
        for name, value in {
            **APPROVER,
            "Host": client,
            "Origin": rig.base,
            "Content-Type": FORM,
            "Content-Length": "0",
            "X-Auth-Request-Preferred-Username": f"op{ch}x",
        }.items():
            bad_headers[name] = value
        assert rig.site.write(client, bad_headers, lambda _n: b"")[0] == 403
        access = (rig.tmp / "access.jsonl").read_text(encoding="utf-8")
        assert ch not in access
