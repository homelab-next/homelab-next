# SPDX-License-Identifier: Apache-2.0
"""The records on the Approvals page (ADR-0044 decisions 5 to 8): notes, holds and calls, over a
real broker service behind the relay's own requests, through the hub's one POST."""

from __future__ import annotations

import contextlib
import html.parser
import json
import os
import re
import subprocess
import threading
import time
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path

import approvals_page_before
import pytest
from agent_helpers import front_door, request
from test_approvals import (
    APPROVER,
    KEY,
    ROOT,
    SETTINGS,
    VIEWER,
    _doc,
)
from test_approvals_inplace import _jsdom_dir

from conformance.protocols.broker import BrokerError
from homelabnext.broker.client import BrokerClient
from homelabnext.status import hud_words as W
from homelabnext.status.app import AppSite
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.serve import make_server
from tests.broker.test_broker_preconditions import (
    ACT,
    AGENT,
    OTHER,
    approved,
    file,
    service,
    submit,
    tree,
)
from tests.broker.test_broker_records_relay import completion, do, people, placed, served

ME = "sso:operator"
T = datetime(2026, 1, 15, 11, 0, tzinfo=UTC).timestamp()
HIDDEN = chr(0x202E)
THIRD = "profile:scribe"


def manifest(*approvers):
    """The relay tests' manifest, with two agents a call addresses."""
    doc = people(*approvers)
    doc["callers"] = [
        {"uid": 1001, "profile": AGENT, "recall": True},
        {"uid": 1002, "profile": OTHER},
        {"uid": 1003, "profile": THIRD, "recall": True},
    ]
    actions = ["proposal.file", "hold.place", "recall.ack", ACT]
    doc["grants"] = [{"profile": AGENT, "actions": actions, "max_tier": "execute"}]
    return doc


class Relay(BrokerClient):
    """A ``BrokerClient`` on the broker's socket that notes what is asked and can lose answers."""

    def __init__(self, svc, path):
        super().__init__(path)
        self.svc, self.ops = svc, []
        self.lose = set()  # operations whose answer is lost after the broker acted

    def _exchange(self, op, bearer, fields):
        self.ops.append(op)
        if op in self.lose:
            with contextlib.suppress(BrokerError):
                super()._exchange(op, bearer, fields)
            err = RuntimeError("no answer")
            err.reason = "transport-error"
            raise err
        return super()._exchange(op, bearer, fields)


def lab(tmp_path, *approvers):
    listed = [{"issuer": "sso", "subject": s} for s in approvers or ("operator",)]
    return service(tmp_path, manifest(*listed))


def inbox_note(svc, slug, front):
    (tree(svc) / "inbox").mkdir(exist_ok=True)
    return placed(svc, slug, front)


@pytest.fixture
def hub(tmp_path, registry, short_sock_dir):
    """``start(svc=None, **site) -> (base, site, svc, relay)``."""
    servers, brokers = [], []

    def start(svc=None, **kw):
        svc = svc or lab(tmp_path)
        brokers.append(served(svc, short_sock_dir / f"{len(brokers)}.sock"))
        relay = Relay(svc, brokers[-1].path)
        kw.setdefault("clock", lambda: T)
        site = ApprovalsSite(relay, SETTINGS, front_door(tmp_path), key=KEY, **kw)
        srv = make_server(lambda: _doc(registry, approvals=True), approvals=site)
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}", site, svc, relay

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()
    for broker in brokers:
        broker.close()


class Forms(html.parser.HTMLParser):
    """The forms of a page: their fields as a browser would send them, and their buttons."""

    def __init__(self):
        super().__init__()
        self.forms, self.form, self.inside = [], None, 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "details":
            self.inside += 1
        if tag == "form":
            self.form = {"fields": {}, "buttons": [], "folded": self.inside > 0}
            self.forms.append(self.form)
        elif self.form is not None and tag == "button":
            self.form["buttons"].append(a.get("value"))
        elif (
            self.form is not None
            and tag == "input"
            and a.get("name")
            and (a.get("type") != "checkbox" or "checked" in a)
        ):
            self.form["fields"][a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "details":
            self.inside -= 1
        if tag == "form":
            self.form = None


def forms(page: str) -> list[dict]:
    parser = Forms()
    parser.feed(re.sub(r"<(style|script)\b.*?</\1>", "", page, flags=re.S))
    return parser.forms


def form_of(page: str, button: str, name: str | None = None) -> dict:
    for f in forms(page):
        if button in f["buttons"] and (name is None or f["fields"]["request_id"] == name):
            return f["fields"]
    raise AssertionError(f"no {button} form")


def get(base, path="/approvals", headers=APPROVER):
    status, _, body = request(base, path, headers=headers)
    assert status == 200
    return body.decode()


def post(base, fields, headers=APPROVER, *, script=True, origin=True):
    h = {**headers, "Content-Type": "application/x-www-form-urlencoded"}
    if script:
        h["Accept"] = "application/json"
    if origin:
        h["Origin"] = base if origin is True else origin
    body = urllib.parse.urlencode(fields).encode()
    status, got, out = request(base, "/approvals/decide", method="POST", headers=h, body=body)
    return status, got, out.decode()


def press(base, page, button, name=None, **typed):
    return post(base, {**form_of(page, button, name), "decision": button, **typed})


def said(out: str) -> str:
    return json.loads(out)["message"] if out.startswith("{") else out


def waiting(svc):
    return sorted(p.name for p in (tree(svc) / "inbox").glob("*.md"))


# ---------------------------------------------------------------- without records
def test_without_records_the_page_is_the_one_of_before_records(tmp_path):
    stored = (Path(__file__).parent / "fixtures" / "approvals_before_records.html").read_text()
    assert approvals_page_before.page(tmp_path) == stored


# ---------------------------------------------------------------- the page
def test_the_three_blocks_stand_under_todays_with_their_buttons_on_the_closed_card(hub):
    base, _, svc, relay = hub()
    record = approved(svc)
    proposal = file(svc, "proposal", slug="next", title=f"Raise it{HIDDEN}<b>")
    done = completion(svc, record)
    do(svc, "hold-place", ME, target=ACT, title="t", reason="Backup is running")
    do(svc, "recall-raise", ME, title="Practice", parts={"all": "look"}, drill=True)
    page = get(base)
    order = [
        page.index(f"<b>{t}</b>")
        for t in ("Needs your approval", "Notes waiting for your decision", "On hold",
                  "Call everyone in")
    ]  # fmt: skip
    assert order == sorted(order)
    assert HIDDEN not in page and "[U+202E]" in page and "<b>&lt;b&gt;" not in page
    assert "Complete closes 1 approved item." in page and "approved 59m ago" in page
    assert form_of(page, "approve", proposal) and form_of(page, "complete", done)
    assert not any(f["folded"] for f in forms(page))  # every button is on the closed card
    for words in ("Backup is running", "every use of this action", "by you", "until released",
                  "Practice", "drill", "Answered: nobody yet", "Not yet: triage, scribe"):  # fmt: skip
        assert words in page, words
    assert relay.ops.count("records-pending") == 3 and relay.ops.count("records-open") == 1


def test_a_viewer_reads_the_notes_and_gets_no_button_and_no_holds(hub):
    base, _, svc, _ = hub()
    file(svc, "proposal")
    page = get(base, headers=VIEWER)
    assert "Restart it" in page and "Waiting for an approver." in page and forms(page) == []
    assert "Call everyone in" not in page and "On hold" not in page


# ---------------------------------------------------------------- deciding
def test_a_note_is_approved_and_denied_in_place_and_without_the_script(hub):
    base, _, svc, _ = hub()
    one, two = file(svc, "proposal", slug="one"), file(svc, "proposal", slug="two")
    page = get(base)
    status, _, out = press(base, page, "approve", one)
    got = json.loads(out)
    assert status == 200 and got["request_id"] == one and "Approved." in got["state_html"]
    status, headers, _ = post(
        base, {**form_of(page, "deny", two), "decision": "deny", "note": "no"}, script=False
    )
    assert status == 303 and headers["Location"] == f"/approvals?flash=denied.{two}"
    assert "The note is denied." in get(base, headers["Location"])
    assert waiting(svc) == []
    # sent once: the same press again is "already", and files nothing
    status, _, out = press(base, page, "approve", one)
    assert status == 200 and said(out).startswith("Approved already.")


def test_a_note_goes_with_deny_only(hub):
    base, _, svc, _ = hub()
    name = file(svc, "proposal")
    status, _, out = press(base, get(base), "approve", name, note="why")
    assert status == 400 and "nothing was sent" in out and waiting(svc) == [name]


def test_a_completion_closes_its_items_or_nothing(hub):
    base, _, svc, _ = hub()
    record, other = approved(svc, slug="one"), approved(svc, slug="two")
    name = completion(svc, record, other)
    page = get(base)
    (tree(svc) / "decided" / "approved" / other).unlink()
    status, _, out = press(base, page, "complete", name)
    assert status == 409 and "related item 2" in said(out)
    assert (tree(svc) / "decided" / "approved" / record).exists() and name in waiting(svc)


@pytest.mark.parametrize(
    "case, approvers, subject, why",
    [
        ("unlisted", ("someone",), "operator", "may not decide"),
        ("own name", ("triage",), "triage", "no agent decides"),
        ("agent", ({"issuer": "sso", "subject": "operator", "kind": "agent"},), "operator",
         "no agent decides"),
    ],
)  # fmt: skip
def test_the_broker_judges_the_person(hub, tmp_path, case, approvers, subject, why):
    listed = [a if isinstance(a, dict) else {"issuer": "sso", "subject": a} for a in approvers]
    svc = service(tmp_path, manifest(*listed))
    base, site, _, _ = hub(svc)
    name = file(svc, "proposal")
    sha = (
        "sha256:"
        + __import__("hashlib").sha256((tree(svc) / "inbox" / name).read_bytes()).hexdigest()
    )
    fields = {"request_id": name, "digest": sha, "decision": "approve",
              "token": site.token(name, sha, subject)}  # fmt: skip
    headers = {**APPROVER, "X-Auth-Request-Preferred-Username": subject}
    status, _, out = post(base, fields, headers)
    assert status == 403 and why in said(out), out
    assert waiting(svc) == [name]


def test_the_door_and_the_token_are_those_of_a_request(hub):
    base, _, svc, relay = hub()
    name = file(svc, "proposal")
    fields = {**form_of(get(base), "approve", name), "decision": "approve"}
    del relay.ops[:]
    assert post(base, fields, VIEWER)[0] == 403
    assert post(base, fields, origin="https://elsewhere.example")[0] == 403
    assert post(base, fields, origin=False)[0] == 403
    assert post(base, {**fields, "token": "1." + "0" * 64})[0] == 403
    assert post(base, {**fields, "digest": "sha256:" + "0" * 64})[0] == 403
    assert post(base, {**fields, "request_id": "2026-01-15-triage-other.md"})[0] == 403
    assert post(base, {**fields, "surprise": "1"})[0] == 400
    assert relay.ops == [] and waiting(svc) == [name]


def test_a_note_changed_after_it_was_shown_is_409(hub):
    base, _, svc, _ = hub()
    name = file(svc, "proposal")
    page = get(base)
    with (tree(svc) / "inbox" / name).open("a") as f:
        f.write("and also this\n")
    status, _, out = press(base, page, "approve", name)
    assert status == 409 and "not what was shown" in said(out) and waiting(svc) == [name]


def test_a_note_above_the_ceiling_shows_nothing_and_is_not_decided(hub):
    base, site, svc, _ = hub(ceiling="amber")
    name = file(svc, "proposal", slug="secret-host", title="secret-title")
    page = get(base)
    assert "secret" not in page and "You can neither read nor decide it" in page
    assert "marked RED" in page and forms(page)[0]["fields"]["request_id"] != name
    sha = (
        "sha256:"
        + __import__("hashlib").sha256((tree(svc) / "inbox" / name).read_bytes()).hexdigest()
    )
    status, _, out = post(base, {"request_id": name, "digest": sha, "decision": "approve",
                                 "token": site.token(name, sha, "operator")})  # fmt: skip
    assert status == 403 and "ceiling" in said(out) and waiting(svc) == [name]


def test_a_lost_answer_is_unknown_never_refused(hub):
    base, _, svc, relay = hub()
    name = file(svc, "proposal")
    page = get(base)
    relay.lose.add("records-decide")
    status, _, out = press(base, page, "approve", name)
    got = json.loads(out)
    assert status == 502 and got["outcome"] == "unknown" and "not known" in got["message"]


def test_another_tools_kind_can_only_be_denied(hub):
    base, _, svc, _ = hub()
    (tree(svc) / "inbox").mkdir(exist_ok=True)
    name = "2026-01-15-example-checker-retire.md"
    example = ROOT / "schemas/records/examples/note.register-transition.md"
    (tree(svc) / "inbox" / name).write_bytes(example.read_bytes())
    page = get(base)
    buttons = [f["buttons"] for f in forms(page) if f["fields"]["request_id"] == name]
    assert buttons == [["deny"]] and "here you can deny it" in page


def test_nobody_decides_what_they_wrote(hub):
    base, _, svc, _ = hub()
    (tree(svc) / "inbox").mkdir(exist_ok=True)
    name = placed(svc, "mine", "type: proposal\ntitle: Mine\nrisk: low\nrollback: none\n")
    path = tree(svc) / "inbox" / name
    path.write_text(path.read_text().replace(AGENT, "profile:operator"))
    status, _, out = press(base, get(base), "approve", name)
    assert status == 403 and "may not decide" in said(out) and waiting(svc) == [name]


# ---------------------------------------------------------------- holds
def test_a_hold_is_placed_said_back_and_released(hub):
    base, _, svc, _ = hub()
    record = approved(svc)
    rid = submit(svc, record)
    page = get(base)
    for value in (ACT, rid, record):
        assert f'<option value="{value}"' in page
    status, _, out = press(base, page, "hold", target=ACT, reason="backup", until="2h")
    assert status == 200 and said(out).startswith("On hold until today 13:00 UTC."), out
    (held,) = do(svc, "records-open", ME, ceiling="red")["holds"]
    assert held["target"]["value"] == ACT and held["reason"] == "backup"
    # the same form sent again places no second hold
    status, _, out = press(base, page, "hold", target=ACT, reason="backup", until="2h")
    assert status == 200 and "already" in said(out)
    assert len(do(svc, "records-open", ME, ceiling="red")["holds"]) == 1
    status, _, out = press(base, get(base), "release", held["name"], note="done")
    assert status == 200 and "Released." in said(out)
    assert do(svc, "records-open", ME, ceiling="red")["holds"] == []


@pytest.mark.parametrize(
    "until, at, words",
    [
        ("", "", "until released"),
        ("2h", "", "until today 13:00 UTC"),
        ("8h", "", "until today 19:00 UTC"),
        ("24h", "", "until tomorrow 11:00 UTC"),
        ("at", "2026-01-16T09:30", "until tomorrow 09:30 UTC"),
    ],
)
def test_the_ready_choices_of_until(hub, until, at, words):
    base = hub()[0]
    typed = {"decision": "hold", "target": ACT, "reason": "r", "until": until, "until_at": at}
    status, headers, _ = post(base, {**form_of(get(base), "hold"), **typed}, script=False)
    assert status == 303 and words in get(base, headers["Location"]).split('id="records"')[0]


@pytest.mark.parametrize(
    "typed, why",
    [
        ({"target": "fleet.stop", "reason": "r"}, "a hold would not stop fleet.stop"),
        ({"target": "no.such", "reason": "r"}, "there is no record, request or action"),
        ({"target": "", "reason": "r"}, "Choose what to hold"),
        ({"target": ACT, "reason": " "}, "Say why"),
        ({"target": ACT, "reason": "r", "until": "", "until_at": "2026-01-16T09:30"},
         "until the time below"),
        ({"target": ACT, "reason": "r", "until": "2h", "until_at": "2026-01-16T09:30"},
         "until the time below"),
        ({"target": ACT, "reason": "r", "until": "today18"}, "after now"),
        ({"target": ACT, "reason": "r", "until": "at", "until_at": "2026-01-01T00:00"},
         "after now"),
    ],
)  # fmt: skip
def test_a_hold_that_is_refused_says_why_beside_the_field(hub, typed, why):
    base, _, svc, _ = hub()
    fields = {**form_of(get(base), "hold"), "decision": "hold", **typed}
    status, _, out = post(base, fields)
    assert status == 400 and why in said(out), out
    status, _, out = post(base, fields, script=False)
    assert status == 400 and why in out
    block = out.split("Put something on hold")[1].split("</form>")[1]
    assert 'class="fb bad"' in block.split("</div>")[0]
    assert do(svc, "records-open", ME, ceiling="red")["holds"] == []


# ---------------------------------------------------------------- calls
def test_a_drill_is_sent_at_once_and_a_real_call_asks_once_more(hub):
    base, _, svc, _ = hub()
    page = get(base)
    fields = {**form_of(page, "call"), "decision": "call", "title": "Practice"}
    assert fields["drill"] == "on" and fields["role_0"] == "triage" and fields["role_2"] == "all"
    status, _, out = post(base, fields)
    assert status == 200 and "Called in." in said(out), out
    fields = {**form_of(get(base), "call"), "decision": "call", "title": "Real one"}
    del fields["drill"]
    status, _, out = post(base, fields)
    got = json.loads(out)
    assert (status, got["outcome"], got["sure"]) == (409, "confirm", 2)
    assert "reaches 2 agents" in got["message"] and got["button"] == "Yes, call 2 agents in"
    assert len(do(svc, "records-open", ME, ceiling="red")["recalls"]) == 1
    status, _, out = post(base, fields, script=False)
    assert status == 409 and "This is a real call" in out and "Yes, call 2 agents in" in out
    assert 'id="records"' not in out and len(forms(out)) == 1  # a page of its own
    status, headers, out = post(base, {**forms(out)[0]["fields"], "decision": "call"}, script=False)
    assert status == 303 and headers["Location"].startswith("/approvals?flash=called."), out
    calls = do(svc, "records-open", ME, ceiling="red")["recalls"]
    assert sorted(c["drill"] for c in calls) == [False, True]
    name = next(c["name"] for c in calls if not c["drill"])
    assert svc.call(AGENT, "recall.ack", {"recall": name})
    page = get(base)
    assert "Answered: triage. Not yet: scribe." in page
    status, _, out = press(base, page, "end", name)
    assert status == 200 and "Call ended." in said(out), out
    assert [c["drill"] for c in do(svc, "records-open", ME, ceiling="red")["recalls"]] == [True]


def test_a_call_names_what_happened_and_one_part(hub):
    base, _, _, _ = hub()
    fields = {**form_of(get(base), "call"), "decision": "call"}
    assert "Say what happened" in said(post(base, {**fields, "title": " "})[2])
    fields |= {"title": "x", "part_0": "", "part_1": "", "part_2": ""}
    assert "at least one" in said(post(base, fields)[2])


# ---------------------------------------------------------------- counts and time
def test_the_one_count_has_the_notes_and_the_requests(hub):
    _, site, svc, _ = hub()
    submit(svc, approved(svc))
    file(svc, "proposal", slug="one")
    file(svc, "proposal", slug="two")
    assert site.waiting() == 3


def test_200_notes_and_50_holds_stay_in_the_pages_time(hub, tmp_path):
    base, _, svc, relay = hub()
    for n in range(200):
        inbox_note(svc, f"n{n:03}", "type: proposal\ntitle: T\nrisk: low\nrollback: none\n")
    for n in range(50):
        do(svc, "hold-place", ME, target=ACT, title="t", reason=f"r{n}")
    del relay.ops[:]
    began = time.monotonic()
    page = get(base)
    assert time.monotonic() - began < 15
    assert page.count('value="approve"') == 200 and page.count('value="release"') == 50
    assert relay.ops.count("records-open") == 1
    assert relay.ops.count("records-pending") == 201  # the list, then each new text once
    del relay.ops[:]
    get(base)
    assert relay.ops.count("records-pending") == 1


# ---------------------------------------------------------------- long texts and hidden items
def long_note(svc, slug, chars):
    name = inbox_note(svc, slug, f"type: proposal\ntitle: {slug}\nrisk: low\nrollback: none\n")
    with (tree(svc) / "inbox" / name).open("a") as f:
        f.write("x" * chars + "\nTHE-END\n")
    return name


def card_of(page, name):
    return page.split(f'id="{name}"')[1].split('<div class="pane"')[0]


def test_an_ordinary_long_note_is_whole_on_its_card(hub):
    base, _, svc, _ = hub()
    name = long_note(svc, "plan", 9000)
    card = card_of(get(base), name)
    assert "THE-END" in card and "disabled data-cut" not in card


def test_a_cut_card_says_so_beside_its_buttons_and_cannot_approve(hub):
    base, _, svc, _ = hub()
    name = long_note(svc, "long", 100_000)
    page = get(base)
    card = card_of(page, name)
    assert len(page) < 150_000 and "THE-END" not in page
    before_fold = card.split('<div class="aptext">')[0]
    assert "Only the first 20,000 of 100," in before_fold and "Show all of it" in before_fold
    assert f'href="/approvals?note={name}"' in before_fold
    assert 'value="approve" disabled data-cut>' in card
    assert 'value="deny">' in card and form_of(page, "deny", name)
    whole = get(base, f"/approvals?note={name}")
    assert "THE-END" in whole and "disabled data-cut" not in whole
    assert form_of(whole, "approve", name) and "Call everyone in" not in whole
    # a poll that says what it holds is not sent it again
    sha = re.search(r'class="body" data-sha="([0-9a-f]{16}-20000)"', page)[1]
    again = get(base, headers={**APPROVER, "X-Have-Notes": sha})
    assert f'data-sha="{sha}" data-kept></div>' in again and "x" * 100 not in again


def test_after_the_pages_budget_the_cards_are_cut_shorter(hub):
    base, _, svc, _ = hub()
    names = [long_note(svc, f"n{i:02}", 30_000) for i in range(22)]
    page = get(base)
    assert "Only the first 20,000 of" in card_of(page, names[0])
    assert "Only the first 2,000 of" in card_of(page, names[-1])
    assert len(page) < 1_000_000


def test_a_text_is_asked_for_once_and_again_when_it_changes(hub):
    base, _, svc, relay = hub()
    name = long_note(svc, "one", 100)
    get(base)
    del relay.ops[:]
    get(base)
    assert relay.ops.count("records-pending") == 1
    with (tree(svc) / "inbox" / name).open("a") as f:
        f.write("MORE-TEXT\n")
    del relay.ops[:]
    assert "MORE-TEXT" in get(base) and relay.ops.count("records-pending") == 2


def test_what_is_above_the_ceiling_is_counted_and_blocks_completing(hub):
    base, _, svc, _ = hub(ceiling="amber")
    record = approved(svc)
    name = inbox_note(
        svc,
        "done",
        "type: completion-request\ntitle: Done\ntlp: amber\n"
        f"related:\n- decided/approved/{record}\n",
    )
    page = get(base)
    assert "1 more is above what your account may see." in page
    assert "it cannot be completed with this account" in page
    buttons = [f["buttons"] for f in forms(page) if f["fields"]["request_id"] == name]
    assert buttons == [["deny"]]


# ---------------------------------------------------------------- the counts, told apart
def test_the_count_and_its_notes_are_of_one_answer(hub):
    moment = [T]

    def clock():
        moment[0] += 100  # every look at the clock is past the count's life
        return moment[0]

    _, site, svc, _ = hub(clock=clock)
    submit(svc, approved(svc))
    file(svc, "proposal", slug="one")
    assert site.waiting_apart() == (2, 1)


def test_requests_and_notes_are_told_apart(hub):
    _, site, svc, _ = hub()
    submit(svc, approved(svc))
    file(svc, "proposal", slug="one")
    file(svc, "proposal", slug="two")
    assert site.waiting_apart() == (3, 2)
    assert W.waiting_words(3, 2) == (
        "warn",
        "1 request and 2 notes are waiting for a decision.",
        "1 request, 2 notes",
    )
    assert W.waiting_words(1, 1)[1:] == ("1 note is waiting for a decision.", "1 waiting")
    assert W.waiting_words(2)[1:] == ("2 requests are waiting for a decision.", "2 waiting")
    said = AppSite(None, approvals=site)._requests(True, "alice")[1]
    assert (said["waiting"], said["notes"], len(said["requests"])) == (1, 2, 1)


# ---------------------------------------------------------------- the script, in jsdom
@pytest.mark.skipif(
    _jsdom_dir() is None,
    reason="jsdom is not installed (set HNX_JSDOM_DIR to a node_modules that has it)",
)
def test_the_script_decides_holds_and_calls_in_place(hub):
    base, _, svc, _ = hub()
    names = [
        inbox_note(svc, slug, f"type: proposal\ntitle: {slug}\nrisk: low\nrollback: none\n")
        for slug in ("a-first", "b-typed", "c-changes")
    ]
    run = subprocess.run(
        ["node", str(ROOT / "tests/status/fixtures/approvals_records_smoke.js"), base,
         json.dumps(APPROVER), str(tree(svc) / "inbox"), *names],
        env={**os.environ, "NODE_PATH": _jsdom_dir()}, capture_output=True, text=True, timeout=90,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    out = json.loads(run.stdout)
    assert "Approved." in out["note_state"] and out["note_count"] == "2"
    assert out["held_count"] == "1" and "On hold until released" in out["held_said"]
    # what was typed elsewhere and the focus stay; the form is new
    assert out["typed_after_hold"] == "keep me" and out["focus_after_hold"] == "SUMMARY"
    assert out["form_after_hold"] == ["", ""]
    # a note that changed keeps its place and takes no press; a new one goes to the end
    assert out["changed_said"].startswith("This note changed") and out["changed_dead"]
    assert out["changed_digest_kept"] and out["order"] == [*names[1:], out["new"]]
    assert "reaches 2 agents" in out["confirm"] and out["confirm_button"] == "Yes, call 2 agents in"
    assert out["confirm_dead"] and out["first_button_gone"]
    assert out["calls_before_yes"] == 0 and out["calls_after_yes"] == "1"
    assert out["typed_after_call"] == "keep me" and out["navigations"] == 1
    assert [c["drill"] for c in do(svc, "records-open", ME, ceiling="red")["recalls"]] == [False]
