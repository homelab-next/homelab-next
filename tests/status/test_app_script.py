# SPDX-License-Identifier: Apache-2.0
"""The phone app's script (``static/app/app.js``) in jsdom, on answers the hub gave over HTTP: what
every view says, what it says when there is no answer, that no value is ever markup, when it asks,
and what it keeps.  Its service worker in Node.  Synthetic data only (docs/status.md, "The phone
app").  A real browser's part is ``tests/browser/test_app_browser.py``."""

from __future__ import annotations

import copy
import json
import re
import subprocess
from email.utils import formatdate
from urllib.parse import parse_qs, quote

import app_driver
import code_reader
import pytest
from status_helpers import T0
from test_app import BOTH, BUSY, NASTY, Rig, d, proposal_row
from test_approvals import DIGEST, OTHER_DIGEST, RID, VIEWER
from test_approvals_inplace import _jsdom_dir

from homelabnext.brief import store
from homelabnext.status import appshell
from homelabnext.status.model import iso, parse_iso
from homelabnext.status.webapp import AppNames
from tests.suite_policy import require_tool

HOME, REQUESTS, BRIEF = "/app/home.json", "/app/requests.json", "/app/brief.json"
PROJECTS = "/app/projects.json"
FLOW = "/app/reading.json?source=dataflow-status&item=flow-a"
REQUEST = f"/app/request.json?request={RID}"
AT_FLOW = "/app/reading?source=dataflow-status&item=flow-a"
AT_REQUEST = f"/app/requests?request={RID}"
AT_PROJECT = "/app/projects?project=PRJ-001"
AT_DECISION = "/app/projects?decision=1"
ORIGIN = "https://hub.example.com"
VIEWS = [
    "/app",
    "/app/requests",
    AT_REQUEST,
    "/app/lab",
    AT_FLOW,
    "/app/more",
    "/app/brief",
    "/app/projects",
    AT_PROJECT,
    AT_DECISION,
    "/app/hubs",
]

in_jsdom = pytest.mark.skipif(
    _jsdom_dir() is None,
    reason="jsdom is not installed (set HNX_JSDOM_DIR to a node_modules that has it)",
)


def usual_day(tmp_path):
    """The hub on a usual day: a request with a validator's answer, a failure, a silent source."""
    r = Rig(tmp_path)
    r.fill()
    r.broker.rows = [proposal_row()]
    r.lab.clock.t = parse_iso(BUSY["generated_at"]) + 60
    store.write(r.briefs, copy.deepcopy(BUSY))
    r.lab.clock.t = T0
    return r


@pytest.fixture
def lab(tmp_path):
    r = usual_day(tmp_path)
    yield r
    r.close()


def told(r, *paths, headers=BOTH):
    """The hub's answers, as the driver takes them: the status and the document."""
    out = {}
    for path in paths or (HOME, REQUESTS, REQUEST, FLOW, BRIEF, PROJECTS):
        code, _head, body = r.raw(path, headers)
        out[path] = {"status": code, "doc": json.loads(body)}
    return out


def scenario(answers, *steps, url="/app", **more):
    """What the driver is given: the built shell and script, the hub's answers and the steps."""
    return {
        "shell": appshell.page().decode(),
        "script": appshell.cached("app.js").decode(),
        "url": ORIGIN + url,
        "answers": answers,
        "now": iso(T0),
        "steps": [s if isinstance(s, (list, tuple)) else [s] for s in steps],
        **more,
    }


def drive(answers, *steps, url="/app", ok=True, **more):
    got = json.loads(app_driver.SHARED.ask(scenario(answers, *steps, url=url, **more)))
    if ok:
        assert got["errors"] == []
    return got["seen"]


def one(answers, *steps, **kw):
    return drive(answers, *steps, "look", **kw)[-1]


def tour(answers, urls, *steps, **more):
    """What each address shows, the app started anew at every one."""
    seen = drive(answers, *(x for url in urls for x in (["at", url], *steps, "look")), **more)
    assert [x["path"] for x in seen] == list(urls)
    return seen


def edit(answers, path, **fields):
    out = copy.deepcopy(answers)
    out[path]["doc"].update(fields)
    return out


def squeeze(text):
    return " ".join(str(text).split())


# ---------------------------------------------------------------- the views
@in_jsdom
def test_now_says_the_homes_words_and_leads_to_the_readings(lab):
    answers = told(lab)
    doc = answers[HOME]["doc"]
    seen = one(answers)
    assert seen["title"] == "Now \u00b7 Lab hub" and seen["h1"] == ["Now"] == seen["current"]
    assert seen["asked"] == [HOME]
    # of many sources only the newest: "last read" would hide the silent one
    assert seen["head"] == "Nownewest reading " + iso(T0)[11:16] + "Z"
    odd = [{**doc["sources"][0], "last_read": when} for when in (iso(T0 - 60), "soon", None)]
    for sources in (odd, odd[::-1]):  # what is no time is not the newest
        read = one(edit(answers, HOME, sources=sources))["head"]
        assert read == "Nownewest reading " + iso(T0 - 60)[11:16] + "Z"
    assert seen["view"].startswith("1 request") and seen["badge"] == "1 waiting"
    for lane in doc["lanes"]:
        assert lane["count"] == 0 or f"{lane['title']}{lane['count']}" in seen["headings"]
        for item in lane["items"]:
            assert squeeze(item["title"]) in seen["view"]
            assert squeeze(item["tag"]) in seen["view"]
    now = doc["lanes"][0]["items"]
    assert now and all(squeeze(i["sentence"]) in seen["view"] for i in now)
    links = {text: href for href, text in seen["links"]}
    assert "/app/requests" in links.values()
    for item in now:
        if item["reading"]:
            assert any("/app/reading?source=" in href for href in links.values())
    assert seen["bar"] is None and seen["how"][0]["redirect"] == "manual"
    assert seen["how"][0]["cache"] == "no-store" and "method" not in seen["how"][0]


@in_jsdom
def test_lab_says_the_lines_the_jobs_and_every_section(lab):
    answers = told(lab)
    doc = answers[HOME]["doc"]
    seen = one(answers, url="/app/lab")
    for s in doc["sections"]:
        assert squeeze(s["title"]) in seen["view"] and squeeze(s["sentence"]) in seen["view"]
        assert s["href"] in [h for h, _ in seen["links"]]
    for line in doc["lines"]:
        assert line["title"] in seen["view"]
        assert all(st["title"] in seen["view"] for st in line["stations"])
    assert "Running jobs1" in seen["headings"] and "orchestrator / run-1" in seen["view"]
    pin, silent = doc["pins"]
    assert pin["value"] in seen["view"] and seen["svg"] == 1
    # a pin without a value says so, in words
    (card,) = [c for c in seen["cards"] if c.startswith(silent["name"])]
    assert "?" in card and "Could not measure" in card and " 0" not in card


@in_jsdom
def test_running_work_that_was_not_counted_is_not_nothing_and_not_zero(lab):
    why = "Running work could not be measured: a source that reports it is silent."
    known = told(lab)
    for jobs in ([], known[HOME]["doc"]["running"]):
        answers = edit(known, HOME, running_count=None, running_said=why, running=jobs)
        seen = one(answers, url="/app/lab")
        assert "Running jobs?" in seen["headings"] and f"Could not measure{why}" in seen["cards"]
        assert "Nothing is running" not in seen["view"] and "Running jobs0" not in seen["headings"]
        assert ("orchestrator / run-1" in seen["view"]) == bool(jobs)  # a known job still shows
    quiet = edit(known, HOME, running_count=0, running_said=None, running=[])
    assert "Nothing is running right now." in one(quiet, url="/app/lab")["view"]


@in_jsdom
def test_the_hubs_own_answer_when_a_source_of_running_work_is_silent(lab):
    lab.lab.clock.advance(10 * 86400)
    answers = told(lab, HOME)
    assert answers[HOME]["doc"]["running_count"] is None
    seen = one(answers, url="/app/lab")
    assert answers[HOME]["doc"]["running_said"] in seen["view"]


@in_jsdom
def test_a_section_without_a_count_of_cards_is_no_failure(lab):
    """The section that repeats the waiting requests has no card count; its sentence says all."""
    lab.lab.views["hud"]["sections"]["decisions"] = {"page": "approvals"}
    answers = told(lab)
    (s,) = [x for x in answers[HOME]["doc"]["sections"] if x["id"] == "decisions"]
    assert s["with_you"] is None and s["with_lab"] is None and s["sentence"].startswith("1 request")
    (row,) = [r for r in one(answers, url="/app/lab")["rows"] if r.startswith(s["title"])]
    assert "Could not measure" not in row and "null" not in row and s["sentence"] in row


@in_jsdom
def test_more_has_the_brief_the_websites_pages_and_who_is_signed_in(lab):
    answers = told(lab)
    answers[HOME]["doc"]["website"] = [{"title": "Kanban", "href": "/kanban"}]
    seen = one(answers, url="/app/more")
    links = [h for h, _ in seen["links"]]
    assert "/app/brief" in links and "/kanban" in links and "/" in links
    assert "Asoperator" in seen["view"] and "read and approve requests" in seen["view"]
    viewer = one({**answers, **told(lab, REQUESTS, headers=VIEWER)}, url="/app/more")
    assert "read requests, not approve them" in viewer["view"]
    for word in ("Notification", "Try a situation", "What comes when", "Control plane"):
        assert word not in seen["view"]
    # an error of the hub is no rule about this person
    failed = {"status": 500, "doc": {**answers[REQUESTS]["doc"], "can_decide": False,
              "requests": None, "waiting": None, "why": "It could not be built."}}  # fmt: skip
    unknown = one({**answers, REQUESTS: failed}, url="/app/more")
    assert "Asoperator" in unknown["view"] and "read requests" not in unknown["view"]


@in_jsdom
def test_the_code_for_another_phone_holds_the_address_and_the_name(lab):
    answers = told(lab)
    assert "/app/hubs" in [h for h, _ in one(answers, url="/app/more")["links"]]
    sizes = set()
    # names of several lengths, so that several sizes of code are drawn; then one that does not fit
    for name in [
        "Lab hub",
        *("Orchard & hub #1 +"[:n].strip() for n in (1, 9)),
        "x" * 24,
        "%" * 14,
        "#" * 20,
        "\u4e2d" * 40,
    ]:
        shell = appshell.page(AppNames(name, "Hub", "Turn it on.")).decode()
        seen = one(answers, url="/app/hubs", shell=shell)
        assert (
            seen["h1"] == ["Hubs"] and name in seen["view"] and "Signed inoperator" in seen["view"]
        )
        ((path, box, role),) = seen["code"]
        lines = code_reader.grid(path)
        # a camera needs four light squares on every side, and a screen reader a picture
        assert box == f"0 0 {len(lines) + 8} {len(lines) + 8}" and role == "img"
        sizes.add(len(lines))
        address, _, rest = code_reader.read(lines).partition("#")
        assert address == f"{ORIGIN}/app"
        # what anybody may read and nothing else: no person, no sign-in
        want = {} if name[0] == "\u4e2d" else {"v": ["1"], "name": [name]}
        assert parse_qs(rest, strict_parsing=bool(rest)) == want
        assert ("address and name" in seen["view"]) == bool(want)
    # dark on light, also on the dark page
    css = (appshell.STATIC / "app.css").read_text()
    assert ".code { background: #fff;" in css and "fill: #000;" in css.split(".code svg {")[1][:200]
    assert sizes == {29, 33, 37, 41}  # never larger than it must be


@in_jsdom
def test_the_brief_says_its_page(lab):
    answers = told(lab)
    page = answers[BRIEF]["doc"]["page"]
    seen = one(answers, url="/app/brief")
    for text in (page["title"], page["covers"], page["summary"], page["written_by"]):
        assert squeeze(text) in seen["view"]
    for s in page["sections"]:
        assert s["title"] in seen["view"] and all(squeeze(x) in seen["view"] for x in s["said"])
        assert all(squeeze(c["title"]) in seen["view"] for c in s["cards"])
    assert all(squeeze(n["said"]) in seen["view"] for n in page["needs"])
    none = edit(answers, BRIEF, page=None, brief=None, why="No brief has been written yet.")
    assert "No brief has been written yet." in one(none, url="/app/brief")["view"]


@in_jsdom
def test_a_card_of_the_brief_opens_to_its_alerts(lab):
    answers = told(lab)
    (fired,) = [s for s in answers[BRIEF]["doc"]["page"]["sections"] if s["id"] == "fired"]
    seen = one(answers, url="/app/brief")
    for card in fired["cards"]:
        for alert in card["opens"]["alerts"]:
            assert alert["where"] in seen["view"] and alert["title"] in seen["view"]
        assert card["opens"]["rule"] in seen["view"] and card.get("also", "") in seen["view"]


@in_jsdom
def test_a_reading_has_its_facts_what_to_do_and_its_trend(lab):
    answers = told(lab)
    (r,) = answers[FLOW]["doc"]["readings"]
    seen = one(answers, url=AT_FLOW)
    assert seen["title"] == "Reading \u00b7 Lab hub" and seen["svg"] == 1
    for text in (r["name"], r["sentence"], r["value"], r["trend"]["said"], r["what"], r["normal"]):
        assert squeeze(text) in seen["view"]
    for f in r["facts"]:
        assert squeeze(f["text"]) in seen["view"]
        assert f["href"] is None or f["href"] in [h for h, _ in seen["links"]]
    gone = edit(answers, FLOW, readings=None, why="It is no longer reported.")
    gone[FLOW]["status"] = 404
    seen = one(gone, url=AT_FLOW)
    assert "It is no longer reported." in seen["view"] and seen["h1"] == ["Reading"]


@in_jsdom
def test_a_reading_without_a_value_says_so(lab):
    answers = told(lab)
    r = answers[FLOW]["doc"]["readings"][0]
    r.update(state="unknown", tag="? UNKNOWN", value=None, trend=None, last_read=None)
    seen = one(answers, url=AT_FLOW)
    assert "Could not measure" in seen["view"] and "never, or not known" in seen["view"]


# ---------------------------------------------------------------- the requests
@in_jsdom
def test_the_list_filters_by_risk_and_leads_to_a_request(lab):
    answers = told(lab)
    row = answers[REQUESTS]["doc"]["requests"][0]
    high = {**row, "id": "req-high", "title": "Open a port", "risk": "high"}
    low = {**row, "id": "req-low", "title": "Rename a page", "risk": "low"}
    answers = edit(answers, REQUESTS, waiting=2, requests=[high, low])
    first, second = drive(answers, "look", ["click", "=high 1"], "look", url="/app/requests")
    assert first["buttons"][:3] == ["All 2", "high 1", "low 1"] and len(first["cards"]) == 2
    assert first["badge"] == "2 waiting"
    assert len(second["cards"]) == 1 and "Open a port" in second["cards"][0]
    assert second["history"] == first["history"] and second["asked"] == first["asked"]
    assert "/app/requests?request=req-high" in [href for href, _said in second["links"]]


@in_jsdom
def test_nothing_waiting_is_said_and_shows_no_badge(lab):
    lab.broker.rows = []
    seen = one(told(lab, HOME, REQUESTS), url="/app/requests")
    assert "Nothing waits for a decision" in seen["view"] and seen["badge"] is None
    assert one(told(lab, HOME))["badge"] is None


@in_jsdom
def test_a_request_shows_its_whole_text_its_buttons_and_the_full_page(lab):
    answers = told(lab)
    r = answers[REQUEST]["doc"]["request"]
    seen = one(answers, url=AT_REQUEST)
    assert r["title"] in seen["view"] and squeeze(r["verdict"]["said"]) in seen["view"]
    assert "Rotate the keys on sensor-1.example.com after CVE-2026-0001." in seen["view"]
    assert "Checked CVE-2026-0001 and CVE-2026-9999." in seen["view"]
    assert r["grounding"]["said"] in seen["view"] and r["digest"] in seen["view"]
    # the buttons of a decision, and no tab that could be hit instead; the website is a small link
    assert seen["buttons"] == ["Deny", "Edit", "Hold to approve"] and seen["tabs"] is None
    assert [f"/approvals?request={RID}", "Full page"] in seen["links"]
    assert r["token"] and r["token"] not in json.dumps(seen)  # the decision's key is not drawn


@in_jsdom
def test_the_first_lines_of_a_text_stand_as_they_were_written(lab):
    seen = one(told(lab), url=AT_REQUEST)
    assert "--- type: proposal agent: j7-lead title: Rotate keys ---" in seen["view"]


@in_jsdom
def test_a_proposals_filing_is_technical_and_a_programs_action_is_in_sight(lab):
    answers = told(lab)
    r = answers[REQUEST]["doc"]["request"]

    def seen(**fields):
        doc = {**r, "target": "svc:queue", **fields}
        got = one(edit(answers, REQUEST, request=doc), url=AT_REQUEST)
        ((name, fold),) = got["folds"]
        assert name == "Technical text" and got["open"] == 0
        assert f"File{r['file']}" in fold and f"Text id{r['digest']}" in fold
        (card,) = [c for c in got["cards"] if c.startswith("Asked by")]
        assert card.startswith("Asked byj7-leadSent byprofile:vault") and "Last read14:13Z" in card
        assert r["file"] not in card and r["digest"] not in card
        return card, fold

    card, fold = seen()
    assert "Actionvault.gateTargetsvc:queue" in fold and "Action" not in card
    # a program's request, whatever kind its own text says it is and however its action is called
    card, fold = seen(action="service.restart", kind="proposal", files_a_text=False)
    assert "Actionservice.restartTargetsvc:queue" in card and "Action" not in fold
    # what a person unfolded stays so through the next round
    again = one(answers, ["open", "Technical text"], ["tick", 65000], url=AT_REQUEST)
    assert again["open"] == 1 and len(again["asked"]) > 2


@in_jsdom
def test_who_may_only_read_is_not_told_to_decide(lab):
    answers = {**told(lab), **told(lab, REQUESTS, REQUEST, headers=VIEWER)}
    r = answers[REQUEST]["doc"]["request"]
    seen = one(answers, url=AT_REQUEST)
    assert seen["bar"] is None and seen["buttons"] == [] and squeeze(r["note"]) in seen["view"]
    assert [f"/approvals?request={RID}", "Full page"] in seen["links"] and seen["tabs"]
    assert r["token"] is None


@in_jsdom
def test_approved_and_not_run_yet_is_a_state_to_read(lab):
    lab.broker.approve(RID, "sso", "operator")
    lab.broker.rows[0]["approval_state"] = "valid"
    answers = told(lab)
    r = answers[REQUEST]["doc"]["request"]
    assert r["approval"]["kind"] == "approved" and r["note"] is None
    seen = one(answers, url=AT_REQUEST)
    # one of the two sentences only: who and when stay the hub's words
    tail = " - waiting for the bridge to apply it."
    assert r["approval"]["said"].endswith(tail)
    assert squeeze(r["approval"]["said"].removesuffix(tail) + ".") in seen["view"]
    assert seen["view"].count("apply it") == 1 and "bridge" not in seen["view"]
    assert "Waiting for the lab to apply it" in seen["view"]
    assert seen["buttons"] == []
    seen = one(answers, url="/app/requests")
    assert "Approved, waiting to run1" in seen["headings"]
    assert "Nothing waits for a decision" in seen["view"]


@in_jsdom
def test_a_decision_nobody_could_read_says_why(lab):
    answers = told(lab)
    why = "Who decided this, and when, could not be read."
    decision = {"kind": "approved", "said": "Approved. It waits to be applied.", "by": None,
                "at": None, "with_changes": None, "why": why}  # fmt: skip
    r = answers[REQUEST]["doc"]["request"]
    waiting = edit(answers, REQUEST, request={**r, "approval": decision, "approval_state": "valid"})
    assert f"{decision['said']} {why}" in one(waiting, url=AT_REQUEST)["view"]
    gone = edit(answers, REQUEST, request=None, became=decision, why="It is not waiting.")
    gone[REQUEST]["status"] = 404
    seen = one(edit(gone, REQUESTS, requests=[], waiting=0), url=AT_REQUEST)
    assert f"{decision['said']} {why}" in seen["view"] and "It is not waiting." in seen["view"]
    assert seen["bar"] is None and "null" not in seen["view"]


@in_jsdom
def test_what_became_of_a_request_is_asked_again_when_it_could_not_be_read(lab):
    answers = told(lab)
    listed = edit(answers, REQUESTS, requests=[], waiting=0)
    not_told = edit(listed, REQUEST, request=None, became=None, why="It could not be read.")
    not_told[REQUEST]["status"] = 404
    made = {"kind": "applied", "said": "It ran.", "by": None, "at": None, "with_changes": None,
            "why": None}  # fmt: skip
    told_now = edit(not_told, REQUEST, became=made, why="It is not waiting.")
    first, then = drive(
        not_told, "look", ["answers", told_now], ["tick", 61000], "look", url=AT_REQUEST
    )
    assert "It could not be read." in first["view"] and "It ran." not in first["view"]
    assert "It ran." in then["view"] and "It could not be read." not in then["view"]


@in_jsdom
@pytest.mark.parametrize("kind,green", [("applied", True), ("lapsed", False), ("denied", False)])
def test_only_a_standing_approval_looks_good(lab, kind, green):
    made = {"kind": kind, "said": "The hub's sentence.", "by": None, "at": None,
            "with_changes": None, "why": None}  # fmt: skip
    answers = edit(told(lab), REQUEST, request=None, became=made, why="It is not waiting.")
    answers[REQUEST]["status"] = 404
    seen = one(edit(answers, REQUESTS, requests=[], waiting=0), url=AT_REQUEST)
    assert "The hub's sentence." in seen["view"] and ("g" in seen["classes"]) == green


@in_jsdom
def test_a_request_is_opened_once_until_the_list_says_it_changed(lab):
    """For one who may only read: a text that can be decided is read again (test_app_decide)."""
    answers = {**told(lab), **told(lab, REQUESTS, REQUEST, headers=VIEWER)}
    row = answers[REQUESTS]["doc"]["requests"][0]
    other = {
        REQUESTS: edit(answers, REQUESTS, requests=[{**row, "digest": OTHER_DIGEST}])[REQUESTS]
    }
    r = answers[REQUEST]["doc"]["request"]
    assert r["digest"] == DIGEST
    changed = edit(answers, REQUEST, request={**r, "digest": OTHER_DIGEST, "title": "A new text"})
    first, still, after = drive(
        answers, "look", "forget", ["tick", 60000], "look", "forget",
        ["answers", {**other, REQUEST: changed[REQUEST]}], ["tick", 30000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert sorted(first["asked"]) == [REQUEST, REQUESTS]
    assert still["asked"] == [REQUESTS, REQUESTS]  # each opening is a line in the access log
    assert after["asked"] == [REQUESTS, REQUEST] and "A new text" in after["view"]


# ---------------------------------------------------------------- unknown is never zero
@in_jsdom
def test_a_silent_approvals_service_is_not_no_requests(lab):
    lab.broker.down = True
    answers = told(lab)
    assert answers[REQUESTS]["status"] == 502 and answers[HOME]["doc"]["requests"] is None
    for url in VIEWS[:3]:
        seen = one(answers, url=url)
        assert "Could not measure" in seen["view"], url
        assert seen["badge"] == "? not known how many wait" or seen["bar"], url
        assert not re.search(r"\b0\b|Nothing waits", seen["view"].split("Watch")[0][:60]), url
    assert answers[REQUESTS]["doc"]["why"] in one(answers, url="/app/requests")["view"]


# ---------------------------------------------------------------- the unfinished work
@in_jsdom
def test_projects_says_whose_turn_it_is_and_what_comes_next(lab):
    answers = told(lab)
    seen = one(answers, url="/app/projects")
    assert seen["h1"] == ["Projects"] == seen["current"] and seen["asked"] == [PROJECTS, HOME]
    first, trial, backup = seen["cards"][:3]
    assert first.startswith("\u25b2 With you") and "last moved 28 days ago" in first
    assert "Move the file share to new disks" in first and "1 of 3 steps done" in first
    assert "Next: Pick a day when the share may be off" in first
    assert "Waiting" in trial and "no step done yet" in trial
    assert "With the lab" in backup and "moved yesterday" in backup
    high, plain = seen["rows"][:2]
    assert "Renew the proxy's certificateWith you \u00b7 high priority" in high
    # nobody wrote it down: said so, and never the lab's turn
    assert "Nobody wrote down whose turn it is" in plain and "With the lab" not in plain
    assert seen["buttons"][:4] == ["All 8", "With you 3", "Not moving 1", "Decisions 3"]
    assert ["/kanban?status=done", "Finished work, on the website"] in seen["links"]
    # only a person who may decide is the operator
    other = one({**answers, **told(lab, PROJECTS, headers=VIEWER)}, url="/app/projects")
    assert "With you" not in other["view"] and "With the operator" in other["cards"][0]


@in_jsdom
def test_the_chips_show_a_part_and_the_choice_stays(lab):
    answers = told(lab)
    yours, still, back = drive(
        answers, ["click", "=With you 3"], "look", ["click", "=Not moving 1"], "look",
        ["click", "=Lab"], ["click", "=Projects"], "look", url="/app/projects",
    )  # fmt: skip
    assert "Projects1" in yours["headings"] and "Single tasks1" in yours["headings"]
    assert "With the lab" not in yours["view"]
    assert "Projects1" in still["headings"] and "Single tasks" not in "".join(still["headings"])
    assert back["headings"] == still["headings"]
    # a card on which nobody wrote whose turn it is may be the reader's too: said beside the number
    assert "1 other card does not say whose turn it is" in yours["view"]
    assert "not say whose turn" not in still["view"]
    for row in answers[PROJECTS]["doc"]["projects"] + answers[PROJECTS]["doc"]["tasks"]:
        row["waits_on"] = None
    steps = (["click", "=With you 1"], "look")  # the decision that waits for a yes
    assert "5 other cards do not say" in drive(answers, *steps, url="/app/projects")[0]["view"]


@in_jsdom
def test_a_project_shows_its_steps_and_a_way_to_the_whole_card(lab):
    answers = told(lab)
    seen = one(answers, url=AT_PROJECT)
    assert seen["h1"] == ["Project"] and "Projects" in seen["current"]
    assert "Move the file share of the example lab" in seen["view"]
    assert "Pick a day when the share may be offNext" in seen["view"]
    assert "Copy the data twice and compare itLater" in seen["view"]
    assert "Copy the settings of share-a and list its foldersDone 2026-08-24" in seen["view"]
    assert "/kanban?id=PRJ-001" in [h for h, _ in seen["links"]]
    waits = one(answers, url="/app/projects?project=PRJ-003")
    assert "Waits for: The test machine is free" in waits["view"]
    gone = one(answers, url="/app/projects?project=PRJ-999")
    assert "Not on the list of unfinished projects" in gone["view"]


@in_jsdom
def test_parked_blocked_and_ended_projects_are_nobodys_turn_or_say_why(lab):
    answers = told(lab)
    parked, blocked, ended = answers[PROJECTS]["doc"]["projects"]
    parked["held"], blocked["held"], blocked["waits_on"] = "parked", "blocked", "operator"
    ended.update(next=None, waits_on=None, idle_days=None)
    seen = one(answers, url="/app/projects")
    assert "Parked" in seen["cards"][0] and "With you" not in seen["cards"][0]
    assert "With you" in seen["cards"][1] and "blocked \u00b7 no step done yet" in seen["cards"][1]
    assert "Every step is done; the card is still open" in seen["cards"][2]
    assert "not known when it last moved" in seen["cards"][2]
    assert "Nobody" not in "".join(seen["cards"][:3]) and "With you 3" in seen["buttons"]


@in_jsdom
def test_an_old_copy_is_loud_and_one_that_cannot_be_read_shows_no_list(lab):
    answers = told(lab)
    said = "This snapshot was fetched 3h 0m ago (limit 2 hours): the register may have changed."
    late = edit(answers, PROJECTS, stale=said)
    why = "This register cannot be shown: kanban.yml is not valid YAML"
    lost = edit(answers, PROJECTS, why=why, projects=None, tasks=None)
    none = edit(answers, PROJECTS, projects=[], tasks=[], decisions=None)
    for url in ("/app/projects", AT_PROJECT):
        assert said in one(late, url=url)["view"]
        seen = one(lost, url=url)
        assert f"Could not measure{why}" in squeeze(seen["view"]).replace("measure ", "measure")
        assert seen["cards"] == [] and "PRJ" not in seen["view"].replace(why, "")
        assert "0" not in seen["view"].replace(why, "")
    assert "No unfinished work on the board" in one(none, url="/app/projects")["view"]


@in_jsdom
def test_the_decisions_that_wait_or_are_not_built(lab):
    answers = told(lab)
    (seen,) = drive(answers, ["click", "=Decisions 3"], "look", url="/app/projects")
    assert seen["headings"] == ["Decisions3"] and seen["cards"] == []
    undo, backup, guests = seen["rows"][:3]
    assert undo.startswith("An undo for a dayWaits for your yes \u00b7 in review")
    assert "Accepted, built in part \u00b7 2 of 3 parts" in backup
    # nobody wrote it down: said so, and never called built
    assert "Accepted; nobody wrote down if it is built" in guests
    assert "One sign-in for every page" not in seen["view"] and "1 other is built" in seen["view"]
    yours = drive(answers, ["click", "=With you 3"], "look", url="/app/projects")[0]
    assert "Decisions1" in yours["headings"] and "An undo for a day" in yours["view"]
    viewer = one({**answers, **told(lab, PROJECTS, headers=VIEWER)}, url="/app/projects")
    assert "Waits for the operator's yes" in viewer["view"] and "your yes" not in viewer["view"]


@in_jsdom
def test_one_decision_and_the_projects_that_name_it(lab):
    answers = told(lab)
    seen = one(answers, url=AT_DECISION)
    assert seen["h1"] == ["Decision"] and "Projects" in seen["current"]
    assert "Every machine has a second backup" in seen["view"]
    assert "Decision 1 \u00b7 accepted 2026-08-01" in seen["view"]
    assert "2 of 3 parts built" in seen["view"] and "counted 2026-09-20" in seen["view"]
    assert "Second backup copy for every machineWith the lab" in seen["view"]
    page = (
        "https://code.example.com/example-lab/decisions/0001-every-machine-has-a-second-backup.md"
    )
    assert page in [h for h, _ in seen["links"]]
    review = one(answers, url="/app/projects?decision=4-12")
    assert "in review, not in the lab's files yet" in review["view"]
    built = one(answers, url="/app/projects?decision=3")
    assert "\u25cf Built" in built["view"] and "parts" not in built["view"]
    assert "Not on the list" in one(answers, url="/app/projects?decision=99")["view"]
    project = one(answers, url="/app/projects?project=PRJ-002")
    assert "Decisions it names1" in project["headings"]
    assert "/app/projects?decision=1" in [h for h, _ in project["links"]]


@in_jsdom
def test_a_list_of_decisions_that_cannot_be_read_is_no_number(lab):
    answers = told(lab)
    why = "the list was not made: git could not be read"
    lost = edit(answers, PROJECTS, decisions=None, decisions_why=why)
    steps = [
        s
        for k in ("Decisions ?", "With you 2+", "Not moving 1")
        for s in (["click", f"={k}"], "look")
    ]
    seen, alone, yours, rest = drive(lost, "look", *steps, url="/app/projects")
    assert why in seen["view"] and len(seen["cards"]) >= 3 and "All 5+" in seen["buttons"]
    assert why in alone["view"] and "Nothing here" not in alone["view"]
    # one of them may wait for the operator: said there too, and not where none could be
    assert why in yours["view"] and why not in rest["view"]
    assert f"Could not measure{why}" in squeeze(one(lost, url=AT_DECISION)["view"]).replace(
        "measure ", "measure"
    )
    # a project that names one says that it could not be read, and the other way round
    named = one(lost, url="/app/projects?project=PRJ-002")
    assert "Decisions it names1" in named["headings"] and why in named["view"]
    assert why not in one(lost, url="/app/projects?project=PRJ-003")["view"]
    board = edit(answers, PROJECTS, why="the board is lost", projects=None, tasks=None)
    seen = one(board, url=AT_DECISION)
    assert "Projects that name it" in seen["headings"] and "the board is lost" in seen["view"]
    none = edit(answers, PROJECTS, decisions=None)
    seen = one(none, url="/app/projects")
    assert "ecision" not in seen["view"] and seen["buttons"][:3][-1] == "Not moving 1"
    assert "This hub is given no list of decisions" in one(none, url=AT_DECISION)["view"]


# ---------------------------------------------------------------- whose hub it is, and what it has
@in_jsdom
def test_the_app_says_the_hubs_own_words(lab):
    names = AppNames("Orchard hub", "Orchard", "Turn on the orchard's VPN.")
    shell = appshell.page(names).decode()
    answers = told(lab)
    now, away = drive(
        answers, "look", ["answers", all_say({"fail": True})], ["tick", 32000], "look", shell=shell
    )
    assert now["title"] == "Now \u00b7 Orchard hub"
    assert away["title"] == "Out of reach \u00b7 Orchard hub"
    assert "Turn on the orchard's VPN" in away["view"] and "The app shows no old" in away["view"]
    assert AppNames().reach_hint not in away["view"]


@in_jsdom
@pytest.mark.parametrize("part", appshell.FEATURES)
def test_no_way_leads_to_a_part_this_hub_does_not_have(lab, part):
    answers = told(lab)
    shell = appshell.page(None, [f for f in appshell.FEATURES if f != part]).decode()
    seen = {k: tour(answers, ["/app", "/app/more"], shell=s) for k, s in
            (("whole", appshell.page().decode()), ("less", shell))}  # fmt: skip

    def ways(views):
        return {to for v in views for to, _ in v["links"] if to.startswith("/app/" + part)}

    assert ways(seen["whole"]) and not ways(seen["less"])
    assert ("Approvals" in str(seen["less"][0]["tabs"])) is (part != "requests")
    # and nothing is asked for that nobody will show
    assert (REQUESTS in seen["less"][1]["asked"]) is (part != "requests")
    old = [f"/app/{part}"] + ([AT_REQUEST] if part == "requests" else [])
    for seen in tour(answers, old, shell=shell):
        assert seen["h1"] == ["No such page"] and seen["asked"][-1:] == [HOME]


# ---------------------------------------------------------------- no answer: four screens
STOPS = {
    "Out of reach": ({"fail": True}, "The phone can't reach the lab"),
    "Signed out": ({"status": 401, "text": ""}, "Your sign-in has ended"),
    "No access": ({"status": 403, "text": "forbidden"}, "This account may not read the hub"),
    "No answer": ({"status": 502, "text": "<h1>Bad gateway</h1>"}, "The hub gives no answer"),
    "No app": ({"status": 404, "text": "not found"}, "This hub has no phone app"),
    "Old app": ({"doc": {"schema": "homelabnext.app_%s/2"}}, "This app is older than the hub"),
}


def all_say(answer):
    out = {}
    for path in (HOME, REQUESTS, REQUEST, FLOW, BRIEF, PROJECTS):
        a = copy.deepcopy(answer)
        if "doc" in a:
            name = path.removeprefix("/app/").split(".")[0]
            a["doc"]["schema"] = a["doc"]["schema"] % name
        out[path] = a
    return out


@in_jsdom
@pytest.mark.parametrize("title", STOPS)
def test_no_answer_is_a_whole_screen_and_leaves_no_old_figure(lab, title):
    answer, words = STOPS[title]
    answers = told(lab)
    before, after, back = drive(
        answers, "look", ["answers", all_say(answer)], ["tick", 32000], "look",
        ["answers", answers], ["tick", 32000], "look",
    )  # fmt: skip
    assert before["badge"] == "1 waiting"
    assert after["title"] == f"{title} \u00b7 Lab hub" and after["h1"] == [words]
    assert after["focus"] == f"H1 {words}" and after["badge"] is None
    assert after["cards"] == [] and "31000" not in after["view"] and after["head"] is None
    for other in STOPS.values():
        assert other[1] == words or other[1] not in after["view"]
    assert back["cards"] == before["cards"] and back["badge"] == "1 waiting"  # by itself


@in_jsdom
@pytest.mark.parametrize("answer", [{"status": 401, "text": ""}, {"redirect": True}])
def test_signed_out_leads_to_the_sign_in_and_back_to_this_address(answer):
    for url, seen in zip(VIEWS, tour(all_say(answer), VIEWS), strict=True):
        assert seen["h1"] == ["Your sign-in has ended"]
        # how a person signs in is not the app's to say
        assert "Sign in. You come back to the page you were on." in seen["view"]
        way = "/oauth2/sign_in?rd=" + quote(ORIGIN + url, safe="")
        assert [way, "Sign in"] in seen["links"], url


@in_jsdom
def test_every_view_without_an_answer_says_the_lab_is_out_of_reach():
    for seen in tour(all_say({"fail": True}), VIEWS, ["tick", 2000]):
        assert seen["h1"] == ["The phone can't reach the lab"] and "Try again" in seen["buttons"]
        assert "oauth2" not in json.dumps(seen["links"])


@in_jsdom
def test_one_lost_request_is_asked_again_before_the_app_says_so(lab):
    answers = told(lab)
    seen = one({**answers, HOME: {**answers[HOME], "fail": 1}}, ["tick", 1500])
    assert seen["asked"] == [HOME, HOME] and seen["h1"] == ["Now"]


@in_jsdom
def test_a_request_that_hangs_is_no_answer_after_a_while(lab):
    seen = drive({HOME: {"hang": True}}, "look", ["tick", 16000], "look")
    assert "Asking the lab" in seen[0]["view"] and seen[0]["badge"] is None
    assert seen[1]["h1"] == ["The phone can't reach the lab"]


@in_jsdom
def test_try_again_asks_at_once(lab):
    seen = drive(all_say({"fail": True}), ["tick", 2000], "forget", ["answers", told(lab)],
                 ["click", "Try again"], "look")  # fmt: skip
    assert seen[0]["asked"] == [HOME] and seen[0]["h1"] == ["Now"]


@in_jsdom
def test_an_app_older_than_the_hub_loads_the_new_one():
    answer = all_say(STOPS["Old app"][0])
    seen = drive(answer, "look", ["click", "Load the new app"], "look", ok=False)
    assert [s["unregistered"] for s in seen] == [False, True]  # then the page is asked for again
    assert [s["dropped"] for s in seen] == [[], ["hubapp-shell-0123456789abcdef"]]


@in_jsdom
def test_a_hub_that_has_the_app_no_more_offers_the_website():
    gone, broken = (one(all_say({"status": code, "text": "not found"})) for code in (404, 502))
    assert "The hub answers, but it no longer has the phone app." in gone["view"]
    assert gone["view"].endswith("HTTP 404") and ["/", "The website"] in gone["links"]
    assert "not the hub's answer" not in gone["view"]
    assert gone["buttons"] == ["Try again", "Load the new app"]
    assert "what came back was not the hub's answer (HTTP 502)." in broken["view"] and broken[
        "buttons"
    ] == ["Try again"]


@in_jsdom
def test_two_things_with_one_id_are_still_two(lab):
    answers = told(lab)
    row = answers[REQUESTS]["doc"]["requests"][0]
    twins = [{**row, "title": "The first"}, {**row, "title": "The second"}]
    seen = one(
        edit(answers, REQUESTS, requests=twins, waiting=2), ["tick", 30000], url="/app/requests"
    )
    assert [t for t in ("The first", "The second") if t in seen["view"]] == [
        "The first",
        "The second",
    ]


@in_jsdom
def test_the_hubs_own_error_shows_the_hubs_words(lab):
    doc = dict.fromkeys(told(lab, HOME)[HOME]["doc"])
    doc.update(schema="homelabnext.app_home/1", why="The hub could not build this answer.")
    seen = one({HOME: {"status": 500, "doc": doc}})
    assert seen["h1"] == ["Now"] and "Could not measure" in seen["view"]
    assert doc["why"] in seen["view"] and seen["badge"] == "? not known how many wait"


# ---------------------------------------------------------------- when it asks, and how old it is
@in_jsdom
def test_it_asks_every_thirty_seconds_and_not_while_hidden(lab):
    first, hidden, back = drive(
        told(lab), ["tick", 90000], "look", "hide", "forget", ["tick", 600000], "look",
        "show", "look",
    )  # fmt: skip
    assert first["asked"] == [HOME] * 4
    assert hidden["asked"] == [] and hidden["timers"] == 0
    assert back["asked"] == [HOME]  # at once


@in_jsdom
def test_an_old_answer_says_so_and_its_count_does_not_outlive_it(lab):
    answers = told(lab)
    fresh, old, new = drive(
        answers, ["tick", 1000], "look", "hide", ["sleep", 61000], ["answers", {HOME: {"hang": True}}],
        "show", "look", ["answers", answers], "hide", "show", "look",
    )  # fmt: skip
    assert fresh["status"] == [] and fresh["badge"] == "1 waiting"
    (said,) = old["status"]
    assert said.startswith("Last answer from the lab: 14:13Z.") and "may have changed" in said
    assert old["badge"] == "? not known how many wait"
    assert new["status"] == [] and new["badge"] == "1 waiting"
    for seen in (fresh, old, new):  # a title can stand in a list of apps for days
        assert seen["title"] == "Now \u00b7 Lab hub"


@in_jsdom
@pytest.mark.parametrize(
    "jump", [{"wall": 61000}, {"mono": 61000}, {"wall": -3600000, "mono": 61000}]
)
def test_either_clock_of_the_phone_tells_that_an_answer_is_old(lab, jump):
    """One clock may stand still while the phone sleeps, the other may be set back."""
    answers = told(lab)
    seen = one(answers, "hide", ["jump", jump], ["answers", {HOME: {"hang": True}}], "show")
    assert len(seen["status"]) == 1 and seen["badge"] == "? not known how many wait"


@in_jsdom
def test_an_answer_grows_old_on_the_screen_without_a_new_round(lab):
    """Also where a request neither ends nor can be given up: no round comes to say it."""
    answers = told(lab)
    fresh, old = drive(answers, ["answers", {HOME: {"deaf": True}}], ["tick", 59000], "look",
                       ["tick", 2000], "look")  # fmt: skip
    assert fresh["status"] == [] and fresh["badge"] == "1 waiting"
    assert len(old["status"]) == 1 and old["badge"] == "? not known how many wait"


@in_jsdom
@pytest.mark.parametrize("skew", [-3 * 86400000, 3 * 86400000])
def test_times_are_the_hubs_even_when_the_phones_date_is_wrong(lab, skew):
    fresh, old = drive(told(lab), "look", "hide", ["sleep", 61000], ["answers", {HOME: {"hang": True}}],
                       "show", "look", skew=skew)  # fmt: skip
    assert fresh["head"] == old["head"] == "Nownewest reading 14:13Z" and fresh["status"] == []
    assert old["status"][0].startswith("Last answer from the lab: 14:13Z.")
    assert "2026" not in fresh["view"]


@in_jsdom
def test_a_reading_of_another_day_shows_its_date(lab):
    answers = told(lab)  # the readings are of 14:13Z, the answer of ten hours later
    answers[HOME]["date"] = formatdate(T0 + 10 * 3600, usegmt=True)
    seen = one(answers)
    assert seen["head"] == "Nownewest reading 2026-09-21 14:13Z"
    assert "last read 2026-09-21 14:13Z" in seen["view"]
    answers[HOME]["date"] = formatdate(T0 + 9 * 3600, usegmt=True)
    assert one(answers)["head"] == "Nownewest reading 14:13Z"


@in_jsdom
def test_an_older_answer_that_comes_late_changes_nothing(lab):
    answers = told(lab)
    old = {**edit(answers, HOME, requests=7)[HOME], "late": 5000}
    seen = drive({**answers, HOME: old}, ["answers", answers], ["click", "=Lab"], "look",
                 ["tick", 6000], "look")  # fmt: skip
    assert [s["badge"] for s in seen] == ["1 waiting"] * 2 and seen[1]["h1"] == ["Lab"]


@in_jsdom
def test_a_lost_round_does_not_lose_the_readers_place(lab):
    answers = told(lab)
    fold = "When the hub last read each source"
    to_fold = [["click", "=Lab"], ["open", fold], ["focus", fold], ["scroll", 240]]
    # on the screen, and in a pocket
    for lose in ([["tick", 32000]], [["tick", 30000], "hide", ["tick", 16000], "show"]):
        answer = {"fail": True} if len(lose) == 1 else {"hang": True}
        lost, back = drive(answers, *to_fold, ["answers", all_say(answer)], *lose, "look",
                           ["answers", edit(answers, HOME, requests=3)], ["tick", 47000], "look")  # fmt: skip
        assert lost["cards"] == [] and "31000" not in lost["view"] and lost["open"] == 0
        assert back["badge"] == "3 waiting" and back["cards"] and back["open"] == 1
        assert back["scroll"] == 240 and back["focus"].startswith("SUMMARY " + fold)


@in_jsdom
@pytest.mark.parametrize("status", [401, 403])
def test_a_reader_who_is_signed_out_or_refused_leaves_nothing_aside(lab, status):
    """Seen by what comes back after the next sign-in: the view from its start, nothing kept."""
    answers = told(lab)
    fold = "When the hub last read each source"
    to_fold = [["click", "=Lab"], ["open", fold], ["scroll", 240]]
    refused = ["answers", all_say({"status": status})]
    lost = [["answers", all_say({"fail": True})], ["tick", 32000]]
    for before in ([], lost):  # at once, and after a round that was lost and kept the place
        stop, back = drive(answers, *to_fold, *before, refused, ["tick", 47000], "look",
                           ["answers", answers], ["tick", 47000], "look")  # fmt: skip
        assert stop["h1"] != ["Lab"] and "reach the lab" not in stop["h1"][0]
        assert back["h1"] == ["Lab"] and back["open"] == 0 and back["scroll"] == 0


@in_jsdom
def test_a_reader_who_moved_on_starts_the_new_view_at_its_top(lab):
    answers = told(lab)
    seen = one(answers, ["click", "=Lab"], ["scroll", 240], ["answers", all_say({"fail": True})],
               ["tick", 32000], ["answers", answers], "back")  # fmt: skip
    assert seen["h1"] == ["Now"] and seen["scroll"] == 0 and seen["focus"] == "H1 Now"
    # also when that is the one they had left while the lab was away
    again = one(answers, ["click", "=Lab"], ["open", "When the hub last read each source"],
                ["answers", all_say({"fail": True})], ["tick", 32000], ["click", "=Now"],
                ["answers", answers], ["click", "=Lab"])  # fmt: skip
    assert again["h1"] == ["Lab"] and again["open"] == 0 and again["focus"] == "H1 Lab"


@in_jsdom
def test_a_failure_in_a_pocket_does_not_greet_the_person(lab):
    answers = told(lab)
    seen = drive({HOME: {"hang": True}}, "hide", ["tick", 20000], "look", ["answers", answers],
                 "show", "look")  # fmt: skip
    assert seen[0]["h1"] == ["Now"] and "reach the lab" not in seen[0]["view"]
    assert seen[1]["badge"] == "1 waiting"


@in_jsdom
def test_a_failure_in_a_pocket_leaves_no_old_figure_for_the_return(lab):
    hang = {HOME: {"hang": True}}
    before, after = drive(
        told(lab), "look", ["answers", hang], ["tick", 30000], "hide", ["tick", 16000],
        "show", "look",
    )  # fmt: skip
    assert before["cards"] and after["cards"] == [] and after["badge"] is None
    assert "Asking the lab" in after["view"]


@in_jsdom
def test_a_round_of_asking_moves_nothing_under_the_finger(lab):
    answers = told(lab)
    fold = "When the hub last read each source"
    later = edit(answers, HOME, requests=3)
    unmarked, seen = drive(
        answers, ["click", "=Lab"], ["open", fold], ["focus", fold], ["scroll", 240], "mark",
        ["answers", later], ["tick", 30000], "marked", "look",
    )  # fmt: skip
    assert unmarked == [] and seen["badge"] == "3 waiting"
    assert seen["open"] == 1 and seen["focus"].startswith("SUMMARY " + fold)
    assert seen["scroll"] == 240


# ---------------------------------------------------------------- addresses
@in_jsdom
def test_back_forward_and_reload_stay_on_the_view(lab):
    s = drive(
        told(lab), "look", ["click", "=Lab"], "look", ["click", "flow-a"], "look",
        "back", "look", "forward", "look", "reload", "look",
    )  # fmt: skip
    now, lab_, reading, back, forward, reloaded = s
    assert [x["path"] for x in s] == ["/app", "/app/lab", AT_FLOW, "/app/lab", AT_FLOW, AT_FLOW]
    assert lab_["focus"] == "H1 Lab" and reading["focus"] == "H1 Reading"
    assert reloaded["view"] == reading["view"] and forward["view"] == reading["view"]
    assert back["h1"] == ["Lab"] and back["cards"] == lab_["cards"]
    assert now["focus"] == ""  # a start does not take the focus


@in_jsdom
def test_the_way_back_is_the_browsers_way_back(lab):
    seen = drive(told(lab), ["click", "=Lab"], ["click", "flow-a"], "look", ["click", "=Back"],
                 "back", "look")  # fmt: skip
    assert seen[1]["path"] == "/app" and seen[1]["history"] == seen[0]["history"]


@in_jsdom
def test_a_tab_returns_to_where_its_reader_was(lab):
    seen = drive(told(lab), ["scroll", 300], ["click", "=Lab"], "look", ["click", "=Now"], "look")
    assert (seen[0]["scroll"], seen[1]["scroll"]) == (0, 300)


@in_jsdom
def test_an_unknown_address_says_so_and_offers_now(lab):
    urls = ["/app/nothing", "/app/lab/x", "/app/", "/app/constructor"]
    for seen in tour(told(lab), urls):
        assert seen["h1"] == ["No such page"] and seen["current"] == []
    then = one(told(lab), ["click", "Go to Now"], url=urls[0])
    assert then["path"] == "/app" and then["h1"] == ["Now"]


@in_jsdom
@pytest.mark.parametrize(
    "url", ["/app/reading", AT_FLOW + "&item=flow-b", "/app/requests?request="]
)
def test_an_address_that_names_nothing_asks_and_shows_the_hubs_words(lab, url):
    name = "request" if "request" in url else "reading"
    query = "request=" if name == "request" else (
        "source=&item=" if url == "/app/reading" else "source=dataflow-status&item=")  # fmt: skip
    path = f"/app/{name}.json?{query}"
    answers = {**told(lab), **told(lab, path)}
    assert answers[path]["status"] == 404
    seen = one(answers, url=url)
    assert path in seen["asked"] and answers[path]["doc"]["why"] in seen["view"]


@in_jsdom
def test_only_the_apps_own_links_stay_in_the_app(lab):
    seen = drive(told(lab), ["modified", "=Lab"], "look", ["click", "=More"],
                 ["leaves", "The website's home page"])  # fmt: skip
    assert seen[0] == {"prevented": False} and seen[1]["path"] == "/app"
    assert seen[2] == {"prevented": False, "href": ORIGIN + "/"}


# ---------------------------------------------------------------- no value is ever markup
#: every element, attribute and class the app may make
TAGS = set(
    re.findall(
        r"\w+",
        """a article b button circle code dd details div dl dt em h1 h2 h3 header li line main nav ol p
        path polyline pre rect section small span strong summary svg u""",
    )
)
MARKUP = {"blockquote", "br", "hr", "table", "tbody", "td", "th", "thead", "tr", "ul"}
NAMES = set(
    re.findall(
        r"\S+",
        """aria-current aria-hidden aria-label aria-pressed class cx cy d height hidden href id open
        points preserveaspectratio r rel role rx tabindex type viewbox width x x1 x2 y y1 y2""",
    )
)


def hostile(value, more="", more_html="", name=""):
    """The same document with every text of it hostile: names of states and times too."""
    if isinstance(value, dict):
        return {k: v if k == "schema" else hostile(v, more, more_html, k) for k, v in value.items()}
    if isinstance(value, list):
        return [hostile(v, more, more_html, name) for v in value]
    if not isinstance(value, str):
        return value
    if name.endswith("_html"):
        return EVIL_HTML + more_html
    return "javascript:window.pwned=1" if name == "href" else f"{NASTY}<b>{name}</b>{more}"


EVIL_HTML = (
    "<h2 onclick='window.pwned=1' style='position:fixed' id='bar' class='btn'>Head</h2>"
    "<script>window.pwned=1</script><img src=x onerror='window.pwned=1'>"
    "<iframe srcdoc='x'></iframe><svg onload='window.pwned=1'><a href='/x'>s</a></svg>"
    "<form action='/approvals/decide'><input name=token><button>Approve now</button></form>"
    "<a href='javascript:window.pwned=1'>one</a><a href='//evil.example.com'>two</a>"
    "<a href='data:text/html,x'>three</a><a href='https://docs.example.com/a'>four</a>"
    "<p>kept <strong style='position:fixed' onclick='window.pwned=1'>strong</strong></p>"
    "<style>*{display:none}</style>"
)


@in_jsdom
@pytest.mark.parametrize("url", VIEWS)
def test_hostile_strings_in_every_field_are_text(lab, url):
    lab.lab.rec("job-runs", d("job-1", "fail", "it did not run"))
    answers = {k: {**v, "doc": hostile(v["doc"])} for k, v in told(lab).items()}
    for r in answers[REQUESTS]["doc"]["requests"]:
        r["id"] = RID
    answers[PROJECTS]["doc"]["projects"][0]["id"] = "PRJ-001"
    answers[PROJECTS]["doc"]["decisions"][0]["id"] = "1"
    seen = one(answers, url=url)
    assert squeeze(NASTY.replace("\x07", "")).split(" ")[0] in seen["view"].replace("\x07", "")
    assert "<script>" in seen["view"] and seen["pwned"] is None
    # the <i> of a button to hold, on a request and on a card of the list
    held = {"i"} if url == "/app/requests" else set()
    assert set(seen["tags"]) <= TAGS | held | (MARKUP if url == AT_REQUEST else set())
    assert {n.lower() for n in seen["names"]} <= NAMES | (
        {"aria-describedby", "id"} if url == "/app/requests" else set()
    )
    for c in seen["classes"]:
        assert re.fullmatch(r"[a-z][a-z0-9]*", c), c
    for href, _text in seen["links"]:
        assert re.match(r"/(?!/)|https://docs\.example\.com/a$", href), href
    assert "Approve now" not in seen["buttons"]


@in_jsdom
def test_only_a_field_the_hub_rendered_becomes_markup(lab):
    answers = told(lab)
    r = answers[REQUEST]["doc"]["request"]
    html = "<p>one <strong>two</strong></p>"
    texts = {**r, "summary": html, "params_text": html, "proposal_html": EVIL_HTML}
    seen = one(edit(answers, REQUEST, request=texts), url=AT_REQUEST)
    assert seen["view"].count(html) == 2
    assert "Head" in seen["view"] and "kept strong" in seen["view"]
    assert ["https://docs.example.com/a", "four"] in seen["links"]
    assert not {"form", "input", "img", "iframe", "script", "style"} & set(seen["tags"])
    assert not [h for h, t in seen["links"] if t in ("one", "two", "three")]


# ---------------------------------------------------------------- pins, and what the phone keeps
@in_jsdom
def test_a_pin_keeps_two_ids_and_no_reading(lab):
    path = "/app/reading.json?source=invariants&item=INV-001"
    answers = {**told(lab), **told(lab, path)}
    url = "/app/reading?source=invariants&item=INV-001"
    pinned, lab_, gone = drive(
        answers, ["click", "Pin to Lab"], "look", ["click", "=Lab"], ["tick", 1000], "look",
        ["click", "INV-001"], ["click", "Unpin from Lab"], "look", url=url,
    )  # fmt: skip
    assert pinned["kept"] == {"hubapp-pins": '[["invariants","INV-001"]]'}
    assert path in lab_["asked"] and any("one host has no backup" in c for c in lab_["cards"])
    assert gone["kept"] == {"hubapp-pins": "[]"}


@in_jsdom
def test_nothing_the_hub_said_is_kept_on_the_phone(lab):
    for seen in tour(told(lab), VIEWS, ["tick", 60000]):
        assert seen["kept"] == {} and seen["registered"] == [
            ["/app/sw.js", {"scope": "/app", "updateViaCache": "none"}]
        ]


@in_jsdom
def test_a_pin_whose_reading_is_under_way_is_there_and_says_so(lab):
    seen = one({**told(lab), "/app/reading.json?source=invariants&item=INV-001": {"hang": True}},
               ["click", "=Lab"], stored={"hubapp-pins": '[["invariants","INV-001"]]'})  # fmt: skip
    assert "INV-001Asking the lab\u2026" in seen["cards"]
    assert ["/app/reading?source=invariants&item=INV-001", "INV-001Asking the lab\u2026"] in seen[
        "links"
    ]


@in_jsdom
@pytest.mark.parametrize("kept", ["{", "null", '{"a":1}', '[["a"],[1,2],["a","b","c"],["",""]]'])
def test_a_spoiled_store_is_no_pin(lab, kept):
    seen = one(told(lab), url="/app/lab", stored={"hubapp-pins": kept})
    assert seen["asked"] == [HOME] and seen["h1"] == ["Lab"]


@in_jsdom
def test_it_works_without_storage_and_without_a_worker(lab):
    seen = one(told(lab), ["click", "=Lab"], noStorage=True, worker=False)
    assert seen["h1"] == ["Lab"]


@in_jsdom
def test_a_pin_of_the_hub_cannot_be_unpinned_here(lab):
    seen = one(told(lab), url=AT_FLOW)
    assert "Pinned for everybody on this hub." in seen["view"] and seen["buttons"] == []


# ---------------------------------------------------------------- the service worker, in Node
WORKER_RUN = r"""
const vm = require("vm"), input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const stores = new Map(Object.entries(input.stores).map(([n, e]) => [n, new Map(Object.entries(e))]));
const on = {}, asked = [], log = {};
const key = (r) => (typeof r === "string" ? r : new URL(r.url).pathname);
const caches = {
  open: async (n) => { if (input.broken === "open") throw new Error("storage failed"); if (!stores.has(n)) stores.set(n, new Map()); const s = stores.get(n);
    return { put: async (k, v) => { s.set(key(k), v); }, match: async (k) => {
      if (input.broken === "match") throw new Error("storage failed"); return s.get(key(k)); } }; },
  keys: async () => [...stores.keys()], delete: async (n) => stores.delete(n),
};
const self = { location: new URL("https://hub.example.com/app/sw.js"), addEventListener: (n, f) => { on[n] = f; },
  skipWaiting: async () => { log.skipped = true; }, clients: { claim: async () => { log.claimed = true; } },
  registration: { unregister: async () => { log.unregistered = true; } } };
const fetch = async (what, how) => { asked.push([key(what), how || null, typeof what]);
  if (input.fail === key(what)) return { status: 403 };
  return { status: 200, from: "hub", path: key(what) }; };
vm.runInNewContext(input.worker, { self, caches, fetch, URL, Object, Promise, Error });
(async () => {
  for (const n of input.events) { let p; on[n]({ waitUntil: (x) => { p = x; } }); await Promise.resolve(p).catch((e) => { log.failed = e.message; }); }
  const got = [];
  for (const [url, mode, method] of input.requests) {
    let p = null; const request = { url: "https://hub.example.com" + url, mode, method: method || "GET" };
    if (url.startsWith("https:")) request.url = url;
    if (on.fetch) on.fetch({ request, respondWith: (x) => { p = x; } });
    got.push(p ? (await p).path : null);
  }
  console.log(JSON.stringify({ log, asked, listens: Object.keys(on).sort(), got, stores: Object.fromEntries([...stores].map(([n, s]) => [n, [...s.keys()].sort()])) }));
})();
"""


def worker(requests=(), *, events=("install", "activate"), stores=None, code=None, **how):
    given = {"worker": code or appshell.worker().decode(), "requests": list(requests),
             "events": events, "stores": stores or {}, **how}  # fmt: skip
    run = subprocess.run(
        [require_tool("node"), "-e", WORKER_RUN], input=json.dumps(given),
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


SHELL = ["/app", "/app/static/app.css", "/app/static/app.js", "/static/icon-192.png"]


def test_the_worker_keeps_the_shell_and_answers_nothing_else():
    data = [HOME, REQUESTS, REQUEST, FLOW, BRIEF, PROJECTS]
    ask = [(p, "cors") for p in data] + [(p, "navigate") for p in data]
    ask += [("/approvals", "navigate"), ("/", "navigate"), ("/oauth2/sign_in", "navigate"),
            ("/app", "cors"), ("/app/static/app.js?x=1", "no-cors"), ("/app", "navigate", "POST"),
            ("https://other.example.com/app", "navigate"), ("/app/sw.js", "same-origin")]  # fmt: skip
    got = worker(ask)
    assert got["got"] == [None] * len(ask)  # the browser asks the hub itself: signed out stays seen
    ((name, kept),) = got["stores"].items()
    assert re.fullmatch(r"hubapp-shell-[0-9a-f]{16}", name) and kept == SHELL
    assert got["log"] == {"skipped": True, "claimed": True}
    for path, how, _ in got["asked"]:
        assert path in SHELL and how["integrity"].startswith("sha256-")
        assert (how["cache"], how["redirect"]) == ("no-store", "error")


def test_the_worker_answers_every_page_of_the_app_with_the_shell():
    pages = ["/app", "/app/lab", AT_REQUEST, "/app/nothing"]
    got = worker([(p, "navigate") for p in pages] + [("/app/static/app.js", "no-cors")])
    assert got["got"] == ["/app"] * len(pages) + ["/app/static/app.js"]


def test_a_new_version_removes_the_old_shell_and_no_other_store():
    got = worker(stores={"hubapp-shell-0123456789abcdef": {"/app": 1}, "another": {"/x": 1}})
    assert len(got["stores"]) == 2 and "another" in got["stores"]
    assert "hubapp-shell-0123456789abcdef" not in got["stores"]


def test_a_shell_that_was_not_given_whole_is_not_kept():
    old = {"hubapp-shell-0123456789abcdef": {"/app": 1}}
    got = worker(events=["install"], stores=old, fail="/app/static/app.js")
    assert list(got["stores"]) == list(old) and "failed" in got["log"]
    assert "skipped" not in got["log"]


def test_an_emptied_store_asks_the_hub_with_the_request_as_it_came():
    got = worker([("/app/lab", "navigate")], events=[])
    assert got["got"] == ["/app/lab"] and got["asked"] == [["/app/lab", None, "object"]]


@pytest.mark.parametrize("broken", ["open", "match"])
def test_the_app_opens_from_the_hub_when_the_phones_storage_fails(broken):
    ask = [("/app/lab", "navigate"), ("/app/static/app.js", "no-cors")]
    got = worker(ask, events=[], broken=broken)
    assert got["got"] == [path for path, _mode in ask]
    assert got["asked"] == [[path, None, "object"] for path, _mode in ask]


def test_the_farewell_worker_removes_the_stores_and_itself_and_answers_nothing():
    name = "hubapp-shell-0123456789abcdef"
    gone = appshell.gone(appshell.WORKER)[2].decode()
    got = worker(
        [("/app", "navigate")], code=gone, stores={name: {"/app": 1}, "another": {"/x": 1}}
    )
    assert got["stores"] == {"another": ["/x"]}
    assert got["log"] == {"skipped": True, "unregistered": True}
    assert got["listens"] == ["activate", "install"] and (got["got"], got["asked"]) == ([None], [])


@in_jsdom
def test_now_and_approvals_say_the_notes_and_lead_to_the_website(lab):
    lab.broker.rows = []
    line = "3 notes on the website"
    answers = told(lab, HOME, REQUESTS)
    answers = edit(
        edit(answers, HOME, notes=3, notes_said=line), REQUESTS, notes=3, notes_said=line
    )
    for url in ("/app", "/app/requests"):
        seen = one(answers, url=url)
        assert line in seen["view"] and ["/approvals", line] in seen["links"], seen
    assert "Nothing waits for a decision" not in seen["view"]
    assert "No request waits for a decision" in seen["view"]
