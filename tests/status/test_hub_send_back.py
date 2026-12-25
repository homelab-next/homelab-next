# SPDX-License-Identifier: Apache-2.0
"""A dismissed item comes back when the agent sent to it needs the person (ADR-0065 decision 3): the
page judges it as it is drawn, the collector writes it once, each turn of the agent counts once."""

from __future__ import annotations

import json
import sqlite3

import pytest
from status_helpers import REGISTRY, VIEWS
from test_app import BOTH
from test_hub_send import (
    AGENT,
    ITEM_ID,
    SOURCE,
    ask_row,
    job,
    make,  # noqa: F401
    pytestmark,  # noqa: F401
    short,  # noqa: F401
    text_of,
)
from test_hub_send_dismiss import ME, press_dismiss, rig  # noqa: F401
from test_hud import d

from homelabnext.broker.client import BrokerClient
from homelabnext.status import cli, dismiss
from homelabnext.status import hud as H
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.model import iso
from homelabnext.status.dismiss import Facts, muted, sweep
from homelabnext.status.hud_store import HudStore, hands_over, item_id
from homelabnext.status.send_site import SendReader

ASKS = f"Back on your list: {AGENT} asks for an approval."
HANDS = f"Back on your list: {AGENT} is done and it is still wrong. It needs your hands."
GAVE_UP = f"Back on your list: {AGENT} gave up or failed."
LINK = '<a href="/approvals">Read its request</a>'
UNDO = 'action="/item/undo"'
OTHER = "INV-002"


def collector(r):
    """What a pass of the collector reads: cards that know of no send, and what was sent."""
    site, r.lab.site.sender = r.lab.site.sender, None
    ctx = r.lab.site.context(r.lab.doc())
    r.lab.site.sender = site
    sent = SendReader(
        r.lab.specs, state=r.tmp / "state.json", ledger=r.ledger, words=r.site.words,
        pending=r.broker.pending, jobs=lambda: r.jobs, episodes=lambda: r.store.read()[0],
        log="hnx status collect",
    )  # fmt: skip
    return Facts(r.lab.views, ctx, sent.look(r.lab.clock()))


def later(r, state="fail", *more, collect=True):
    """A minute later the source is read, and the collector runs."""
    r.lab.clock.t += 60
    r.lab.rec(SOURCE, d(ITEM_ID, state, "a check"), *more)
    return sweep(r.store, collector(r)) if collect else None


def on_the_list(r, item=ITEM_ID):
    """The item's cards on the lists of the signed-in person, as the app gets them."""
    lanes = json.loads(r.get("/app/home.json")[2])["lanes"]
    rows = [i for lane in lanes for i in lane["items"]]
    return [i for i in rows if (i["reading"] or {}).get("item") == item]


def events(r, action="dismissal-returned"):
    with sqlite3.connect(r.store.path) as db:
        sql = "SELECT item_id, note FROM item_events WHERE action = ? ORDER BY seq"
        return list(db.execute(sql, (action,)))


def sent_and_dismissed(r):
    r.send()
    press_dismiss(r)
    assert on_the_list(r) == [] and f"{AGENT} is on it" in text_of(r.page())


def decided(r):
    """The person approves what waits; it did not run yet."""
    r.broker.rows = [{**x, "approved": True, "approval_state": "valid"} for x in r.broker.rows]


# ---------------------------------------------------------------- the rule
def test_an_agent_that_asks_brings_the_item_back_and_the_collector_writes_it_once(rig):  # noqa: F811
    sent_and_dismissed(rig)
    assert later(rig) == 0
    ask_row(rig, request_id="req-a")
    later(rig, collect=False)
    for written in (1, 0):  # by the page's own reading, then with the end written
        home, page = rig.now_page(), rig.page()
        assert ASKS in text_of(home) and LINK in home and "Dismissed (" not in home
        assert ASKS in text_of(page) and LINK in page and UNDO not in page
        assert later(rig) == written
    assert [why for _, why in events(rig)] == ["its agent asks for an approval"]


def test_an_approved_request_does_not_take_the_item_off_the_list_again(rig):  # noqa: F811
    sent_and_dismissed(rig)
    ask_row(rig, request_id="req-a")
    assert later(rig) == 1
    decided(rig)
    for _ in range(3):
        assert later(rig) == 0
        (card,) = on_the_list(rig)
        assert card["send"]["state"] == "working"
        assert card["send"]["said"].startswith(f"{AGENT} is on it.")
    press_dismiss(rig)
    assert on_the_list(rig) == []


def test_a_request_the_person_had_seen_does_not_count_and_a_new_one_does(rig):  # noqa: F811
    rig.send()
    rig.lab.clock.t += 60
    ask_row(rig, request_id="req-a")
    press_dismiss(rig)
    for _ in range(3):
        assert later(rig) == 0 and on_the_list(rig) == []
    assert "has asked for an approval since then" in text_of(rig.page())
    decided(rig)
    assert later(rig) == 0 and on_the_list(rig) == []
    ask_row(rig, request_id="req-b")
    assert later(rig) == 1
    assert ASKS in text_of(rig.page()) and on_the_list(rig)


@pytest.mark.parametrize("outcome, said", [("completed", HANDS), ("error", GAVE_UP)])
def test_an_agent_that_is_done_or_gave_up_brings_the_item_back_once(rig, outcome, said):  # noqa: F811
    sent_and_dismissed(rig)
    job(rig, outcome)
    assert later(rig) == 1
    assert said in text_of(rig.now_page()) and said in text_of(rig.page())
    press_dismiss(rig)
    for _ in range(3):
        assert later(rig) == 0 and on_the_list(rig) == []
    assert said not in text_of(rig.page()), "it is not on the list: it is not said to be"


def test_what_is_not_known_brings_nothing_back(rig, capsys):  # noqa: F811
    sent_and_dismissed(rig)
    # the broker is silent
    rig.broker.down = True
    capsys.readouterr()
    assert later(rig) == 0
    log = [x for x in capsys.readouterr().err.splitlines() if x.startswith("hnx status collect")]
    assert log == [
        "hnx status collect: send an agent: the waiting requests cannot be read (RuntimeError)"
    ]
    assert on_the_list(rig) == [] and "What became of it cannot be read now." in text_of(rig.page())
    # the ledger cannot be read
    rig.broker.down = False
    ledger = rig.ledger.read_text()
    rig.ledger.write_text("this is no ledger")
    job(rig, "error")
    assert later(rig) == 0 and on_the_list(rig) == []
    assert "What was already sent cannot be read" in text_of(rig.page())
    # it is not known whether a job was queued
    doc = json.loads(ledger)
    for row in doc["data"].values():
        row["run_id"] = None
    rig.ledger.write_text(json.dumps(doc))
    assert later(rig) == 0 and on_the_list(rig) == []
    assert "It is not known whether" in text_of(rig.page()) and UNDO in rig.page()
    rig.ledger.write_text(ledger)
    assert later(rig) == 1 and on_the_list(rig)


def test_an_item_that_reads_ok_does_not_come_back(rig):  # noqa: F811
    sent_and_dismissed(rig)
    ask_row(rig)
    for _ in range(2):
        assert later(rig, "ok") == 0 and on_the_list(rig) == [] and events(rig) == []


def dismiss_card(r, card):
    now = Facts(r.lab.views, r.lab.site.context(r.lab.doc()))
    handle = dismiss.Shown(episodes=r.store.read()[0]).handle(now, card.id, dismiss.members(card))
    fields = r.lab.site.dismissals.fields(dismiss.DISMISS, handle, ME)
    code, _head, body = r.post({**fields, "how": "worse", "back": "home"}, path=dismiss.DISMISS)
    assert code == 303, body


def folded(r, monkeypatch):
    """Two failed checks that are one card, dismissed as that; then an agent is sent to one."""
    monkeypatch.setattr(H, "GROUP_AT", 1)
    r.lab.rec(SOURCE, d(ITEM_ID, "fail", "a check"), d(OTHER, "fail", "a check"))
    (card,) = [c for c in collector(r).cards if len(dismiss.members(c)) == 2]
    dismiss_card(r, card)
    page = r.page("&send=1")
    assert "/item/dispatch" in page
    r.send()
    assert on_the_list(r) == [] and on_the_list(r, OTHER) == []


def test_only_the_item_with_the_agent_leaves_a_folded_card(rig, monkeypatch):  # noqa: F811
    folded(rig, monkeypatch)
    other = d(OTHER, "fail", "a check")
    ask_row(rig, request_id="req-a")
    later(rig, "fail", other, collect=False)
    assert on_the_list(rig) and on_the_list(rig, OTHER) == []
    assert later(rig, "fail", other) == 1
    assert [i for i, _ in events(rig)] == [item_id(rig.key())]
    for _ in range(3):
        assert later(rig, "fail", other) == 0
        assert on_the_list(rig) and on_the_list(rig, OTHER) == []
    # dismissed anew by itself and back again: the other one still stays away
    press_dismiss(rig)
    assert later(rig, "fail", other) == 0 and on_the_list(rig) == []
    ask_row(rig, request_id="req-b")
    assert later(rig, "fail", other) == 1
    for _ in range(3):
        assert later(rig, "fail", other) == 0
        assert on_the_list(rig) and on_the_list(rig, OTHER) == []


def without_the_column(path):
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE dismissals DROP COLUMN turn")


def test_a_store_from_before_the_column_opens_gets_it_and_keeps_its_rows(rig):  # noqa: F811
    rig.send()
    job(rig, "error")
    press_dismiss(rig)
    without_the_column(rig.store.path)
    (old,) = rig.store.read()[1]  # a reader reads it as it is
    assert old.member == rig.key() and old.turn == ""
    # what the agent needs now is not known to have been seen: back, once
    assert GAVE_UP in text_of(rig.page())
    assert later(rig) == 1
    with sqlite3.connect(rig.store.path) as db:
        columns = [r[1] for r in db.execute("PRAGMA table_info(dismissals)")]
        rows = list(db.execute("SELECT actor, member FROM dismissals WHERE beside = 0"))
    assert columns.count("turn") == 1 and rows == [(ME, rig.key())]
    press_dismiss(rig)
    assert later(rig) == 0 and on_the_list(rig) == []


def test_a_copy_of_the_store_keeps_what_was_seen(rig, tmp_path):  # noqa: F811
    """The export copies the file through SQLite's backup, and a restore puts it back."""
    rig.send()
    job(rig, "error")
    press_dismiss(rig)
    copy = tmp_path / "copy.sqlite"
    with sqlite3.connect(rig.store.path) as db, sqlite3.connect(copy) as to:
        db.backup(to)
    (row,) = HudStore(copy, clock=rig.lab.clock).read()[1]
    assert row.turn == "failed:run-0"


def test_without_a_sender_nothing_changes(make):  # noqa: F811
    r = make(items=True)
    r.lab.site.sender = None
    r.send = None
    press_dismiss(r)
    facts = Facts(r.lab.views, r.lab.site.context(r.lab.doc()))
    assert facts.sent is None and facts.turn(r.key()) == ""
    r.lab.clock.t += 60
    r.lab.rec(SOURCE, d(ITEM_ID, "fail", "a check"))
    assert sweep(r.store, facts) == 0 and on_the_list(r) == []
    (row,) = r.store.read()[1]
    assert row.turn == ""
    assert "Back on your list" not in r.now_page() + r.page()


@pytest.mark.parametrize("state, said", [("asks", ASKS), ("completed", HANDS), ("error", GAVE_UP)])
def test_the_app_says_the_same_sentence(rig, state, said):  # noqa: F811
    sent_and_dismissed(rig)
    if state == "asks":
        ask_row(rig, request_id="req-a")
    else:
        job(rig, state)
    later(rig, collect=False)
    for _ in range(2):  # before the collector wrote the end, and after
        (card,) = on_the_list(rig)
        send = rig.reading()["send"]
        assert card["send"]["said"] == send["said"] and send["said"].startswith(said)
        assert send["said"] in text_of(rig.page()) and send["said"] in text_of(rig.now_page())
        assert send["request"] == ("req-a" if state == "asks" else None)
        later(rig)


# ---------------------------------------------------------------- what else could hide or flap
def test_who_never_dismissed_it_reads_what_they_read_before(rig):  # noqa: F811
    rig.send()
    job(rig, "error")
    for _ in range(2):
        assert "Back on your list" not in rig.now_page() + rig.page()
        later(rig)
    other = {**BOTH, "X-Auth-Request-Preferred-Username": "second"}
    press_dismiss(rig)
    assert f"{AGENT} gave up or failed." in text_of(rig.page(headers=other))


def test_a_dismiss_pressed_before_the_agent_asked_is_refused(rig):  # noqa: F811
    """The page showed that the agent works: what it asked since then was not seen."""
    rig.send()
    card = on_the_list(rig)[0]
    rig.lab.clock.t += 60
    ask_row(rig)
    code, _head, body = rig.post(
        {**card["dismiss"], "how": "worse", "back": "home"}, path=dismiss.DISMISS
    )
    assert code == 409 and "this changed, reload" in body
    assert on_the_list(rig)


def test_of_several_requests_a_new_one_counts_and_a_decided_one_does_not(rig):  # noqa: F811
    rig.send()
    rig.lab.clock.t += 60
    ask_row(rig, request_id="req-b")
    first = rig.broker.rows
    ask_row(rig, request_id="req-a")
    rig.broker.rows += first
    press_dismiss(rig)
    rig.broker.rows.reverse()  # in whatever order the broker lists them
    assert later(rig) == 0 and on_the_list(rig) == []
    rig.broker.rows.pop()
    assert later(rig) == 0 and on_the_list(rig) == []
    rig.broker.rows += [{**rig.broker.rows[0], "request_id": "req-c"}]
    assert later(rig) == 1 and on_the_list(rig)


@pytest.mark.parametrize("now, seen, news", [
    ("", "", False),
    ("", "failed:run-1", False),
    ("failed:run-1", "", True),
    ("failed:run-1", "failed:run-1", False),
    ("failed:run-2", "failed:run-1", True),
    ("needs-hands:run-1", "failed:run-1", True),
    ("needs-hands:run-1", "asks-approval:a needs-hands:run-1", False),
    ("asks-approval:b", "asks-approval:a asks-approval:b", False),
    ("asks-approval:b asks-approval:c", "asks-approval:a asks-approval:b", True),
])  # fmt: skip
def test_what_is_news(now, seen, news):
    assert hands_over(now, seen) is news


def test_what_was_seen_stays_seen_when_a_later_request_is_decided(rig):  # noqa: F811
    """Gave up (seen), then asks (seen), then the request is decided: nothing is new."""
    sent_and_dismissed(rig)
    job(rig, "error")
    assert later(rig) == 1
    press_dismiss(rig)
    rig.jobs.clear()  # the report is not there any more, so the request counts again
    ask_row(rig, request_id="req-a")
    assert later(rig) == 1
    press_dismiss(rig)
    rig.broker.rows = []
    job(rig, "error")
    for _ in range(3):
        assert later(rig) == 0 and on_the_list(rig) == []


@pytest.mark.parametrize("state, back", [("done", False), ("errored", True), ("working", True)])
def test_a_request_filed_after_the_session_ended_is_another_jobs(rig, monkeypatch, state, back):  # noqa: F811
    """A hub without job reports has only the agent's session to say when its job ended."""
    rig.send()
    end = iso(rig.lab.clock())
    row = {"session_id": "run-0", "state": state, "last_seen": end}
    monkeypatch.setattr(rig.site, "sessions", lambda now: [row])
    press_dismiss(rig)
    later(rig, collect=False)
    ask_row(rig, request_id="req-of-another-job")
    later(rig, collect=False)
    assert bool(on_the_list(rig)) is back
    assert ("asks for an approval" in text_of(rig.page())) is back


def test_a_day_that_is_over_is_asked_first(rig):  # noqa: F811
    sent_and_dismissed(rig)
    job(rig, "error")
    rig.lab.clock.t += dismiss.LONGEST_S
    assert later(rig) == 1
    assert [why for _, why in events(rig)] == ["its time is over"]
    assert "Back on your list" not in text_of(rig.page())


def test_an_item_is_not_said_to_be_back_after_the_dismissal_would_have_ended(rig):  # noqa: F811
    sent_and_dismissed(rig)
    job(rig, "error")
    assert later(rig) == 1 and GAVE_UP in text_of(rig.page())
    rig.lab.clock.t += dismiss.LONGEST_S
    later(rig, collect=False)
    assert "Back on your list" not in text_of(rig.page())
    assert f"{AGENT} gave up or failed." in text_of(rig.page())


def test_the_row_an_ended_dismissal_leaves_goes_with_the_item(rig):  # noqa: F811
    sent_and_dismissed(rig)
    job(rig, "error")
    assert later(rig) == 1
    assert [x.beside for x in rig.store.read()[1]] == [True]
    for _ in range(4):
        later(rig, "ok")
    assert rig.store.read()[1] == []
    assert len(events(rig)) == 1, "it returned nothing a second time"


def test_an_item_that_is_back_sends_its_message(rig):  # noqa: F811
    sent_and_dismissed(rig)
    later(rig)
    assert muted(rig.store, collector(rig)) == {rig.key()}
    job(rig, "error")
    later(rig)
    assert muted(rig.store, collector(rig)) == set()


# ---------------------------------------------------------------- the command
@pytest.fixture
def run(rig, monkeypatch):  # noqa: F811
    """``hnx status collect`` over the rig's files, with a stand-in for the broker."""
    asked = []

    def pending(client):
        asked.append(client.socket_path)
        return rig.broker.pending()

    monkeypatch.setattr(BrokerClient, "pending", pending)
    agents = rig.tmp / "agents.yml"
    # as the hub's own file: the collector has none of the secrets it names
    agents.write_text(json.dumps({
        "agents_version": 1, "store": "activity.db",
        "private": {"service": "status-hub", "access_log": "access.jsonl"},
        "approvals": {"socket": "/run/b.sock", "issuer": "sso",
                      "public_origin": "https://hub.example.com"},
    }))  # fmt: skip
    monkeypatch.chdir(rig.tmp)

    def run(*more):
        asked.clear()
        rig.lab.clock.t += 60
        argv = [
            "collect", "--state", str(rig.tmp / "state.json"), "--root", str(rig.tmp),
            "--registry", str(REGISTRY), "--source", "job-runs", "--views", str(VIEWS),
            "--item-store", "--person-store", str(rig.store.path), *more,
        ]  # fmt: skip
        return cli.main(argv, clock=rig.lab.clock), list(asked)

    run.sends = ("--sender-ledger", str(rig.ledger), "--broker-socket", "/run/b.sock",
                 "--agent-reports", str(agents))  # fmt: skip
    return run


def test_the_command_ends_it_with_the_ledger_and_the_broker(rig, run, capsys):  # noqa: F811
    sent_and_dismissed(rig)
    ask_row(rig)
    assert run() == (0, []), "without the ledger it asks nobody"
    assert events(rig) == []
    assert run(*run.sends) == (0, ["/run/b.sock"]), "once in a pass"
    assert "dismissals returned: 1" in capsys.readouterr().out
    assert [why for _, why in events(rig)] == ["its agent asks for an approval"]
    assert run(*run.sends) == (0, []), "nothing dismissed is left to ask for"


def test_the_command_reads_the_agents_sessions(rig, run):  # noqa: F811
    sent_and_dismissed(rig)
    seen = []
    rows = [{"session_id": "run-0", "state": "errored"}]
    run_sessions = lambda self, now=None, **kw: seen.append(now) or rows  # noqa: E731
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ActivityStore, "sessions", run_sessions)
        assert run(*run.sends)[0] == 0
    assert seen and [why for _, why in events(rig)] == ["its agent gave up or failed"]


def test_the_command_goes_on_when_the_broker_is_silent(rig, run, capsys):  # noqa: F811
    sent_and_dismissed(rig)
    rig.broker.down = True
    capsys.readouterr()
    assert run(*run.sends)[0] == 0
    err = capsys.readouterr().err
    assert err.count("send an agent") == 1 and "waiting requests cannot be read" in err
    assert events(rig) == []


def test_the_command_goes_on_when_the_agent_reports_cannot_be_read(rig, run, capsys):  # noqa: F811
    sent_and_dismissed(rig)
    ask_row(rig)
    (rig.tmp / "activity.db").write_text(
        "this is no database, and long enough to be read as one\n" * 40
    )
    capsys.readouterr()
    assert run(*run.sends)[0] == 0
    out = capsys.readouterr()
    assert "collected 1 source(s)" in out.out and events(rig) == []
    said = "send an agent: the agent sessions cannot be read (DatabaseError)"
    assert out.err.count("send an agent") == 1 and said in out.err


@pytest.mark.parametrize("left_out", ["--broker-socket", "--agent-reports"])
def test_the_command_wants_all_it_needs_to_judge(rig, run, capsys, left_out):  # noqa: F811
    at = run.sends.index(left_out)
    assert run(*run.sends[:at], *run.sends[at + 2 :])[0] == 2
    assert "--sender-ledger needs" in capsys.readouterr().err
