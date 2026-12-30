# SPDX-License-Identifier: Apache-2.0
"""Picking entries on ``/memory`` (ADR-0070 decision 14) over a stand-in reader: the tick boxes,
``POST /memory/pick`` through the hub's door, every answer of the reader and the script in the
browser.  All notes here are made up."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import threading
import urllib.parse

import jsonschema
import pytest
from agent_helpers import front_door, request
from test_approvals import APPROVER, KEY, ROOT, SETTINGS, VIEWER, FakeBroker, _doc
from test_approvals_inplace import _jsdom_dir
from test_hub_writes import every_route
from test_memory_page import (
    NOBODY,
    PLANTED,
    SCHEMA,
    Reader,
    entry,
    get,
    good,
    line,
    made_up,
    place,
)

from homelabnext.status import cli, door, memory_page
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.memory_page import SAID, MemorySite
from homelabnext.status.serve import make_server

FORM = "application/x-www-form-urlencoded"
NOTE = "2026-01-02-memory-take-out.md"
ONE, TWO = "0000000000000002", "0000000000000003"
TARGETS = [
    {"source": "office", "always_loaded": True, "from": ["photos"]},
    {"source": "agents", "always_loaded": False, "from": ["photos", "office", "gardening"]},
]


def picking_page():
    return {**made_up(), "targets": TARGETS}


class PickReader(Reader):
    """Answers a page to a page's question and ``filed`` (bytes) to a ``propose``."""

    def __init__(self):
        self.filed = line({"ok": True, "name": NOTE})
        self.page = line(good(picking_page()))
        super().__init__()

    @property
    def reply(self):
        return self.filed if self.asked and b'"propose"' in self.asked[-1] else self.page

    @reply.setter
    def reply(self, value):
        pass

    def proposals(self):
        return [json.loads(x) for x in self.asked if b'"propose"' in x]


@pytest.fixture
def reader():
    r = PickReader()
    yield r
    r.close()


@pytest.fixture
def hub(tmp_path, clock, registry):
    """``start(path, pick=True) -> (base, approvals)``."""
    servers = []
    doc = _doc(registry, approvals=True)

    def start(path, *, pick=True):
        approvals = ApprovalsSite(
            FakeBroker(), SETTINGS, front_door(tmp_path), clock=clock, key=KEY
        )
        memory = MemorySite(approvals, path, timeout_s=5.0, pick=pick)
        srv = make_server(lambda: doc, approvals=approvals, memory=memory)
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}", approvals

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def fields(body, **change):
    """The form of the page ``body`` as the script fills it."""
    out = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', body))
    out.update(action="take-out", entries=f"{ONE} {TWO}")
    out.update(change)
    return out


def post(base, form, headers=APPROVER, *, origin="same", ctype=FORM):
    h = {**headers, "Content-Type": ctype}
    if origin is not None:
        h["Origin"] = base if origin == "same" else origin
    body = form if isinstance(form, bytes) else urllib.parse.urlencode(form).encode()
    return request(base, "/memory/pick", method="POST", headers=h, body=body)


def log_of(tmp_path):
    return [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]


def test_the_targets_are_part_of_the_answers_schema():
    jsonschema.validate(picking_page(), SCHEMA)
    wrong = {**picking_page(), "targets": [{**TARGETS[0], "file": "x"}]}
    assert not jsonschema.Draft202012Validator(SCHEMA).is_valid(wrong)


# ---------------------------------------------------------------- off and on
def test_switched_off_there_is_no_box_no_form_and_no_route(hub, reader):
    base, _ = hub(reader.path, pick=False)
    for tab in ("", "?tab=all", "?tab=taken-out", "?said=made&n=2"):
        head, body = get(base, "/memory" + tab)
        assert not re.search(r"<(button|form|input type=\"(checkbox|hidden))|mem-pick|role=", body)
        assert "form-action 'none'" in head["Content-Security-Policy"]
        assert head["Referrer-Policy"] == "no-referrer"
    assert "nothing on it changes a note" in get(base)[1]
    assert post(base, b"")[0] == 405 and reader.proposals() == []


def test_every_post_but_a_listed_and_served_one_is_405(hub, reader):
    base, _ = hub(reader.path)
    served = {door.DECIDE, door.PICK}
    for route in every_route():
        for path in (route, f"{route}?x=1"):
            status = request(base, path, method="POST", headers=APPROVER, body=b"")[0]
            assert (status != 405) is (route in served), (path, status)


def test_a_tick_box_for_every_entry_but_one_only_a_deploy_writes(hub, reader):
    page = picking_page()
    deployed = place("gardening", "rules.md", 1, managed_by="its repository")
    page["entries"].append(entry(8, "instruction", "Water at dawn.", [deployed]))
    page["entries"].append(
        entry(9, None, "name: hose", [place("office", "h.md", 1)], kind="frontmatter")
    )
    reader.page = line(good(page))
    base, _ = hub(reader.path)
    for path, boxes in (("/memory", 4), ("/memory?tab=all", 7)):
        _, body = get(base, path)
        assert body.count('class="mpick"') == boxes
        assert body.count("Only a deploy writes this") == 1
        assert 'data-id="0000000000000008"' not in body
        assert "Pressing a button makes one proposal. Nothing changes until" in body
        assert "nothing on it changes" not in body and 'id="mem-bar" hidden' in body
        assert body.count("Loaded at every start there.") == 1
        for gone in ("runbook or a lesson", "Only some models"):
            assert gone not in body
    assert 'data-id="0000000000000009" data-from=""' in body  # front matter cannot be sent


def test_only_an_approver_gets_boxes_and_the_taken_out_tab_has_none(hub, reader):
    base, _ = hub(reader.path)
    for headers in NOBODY:
        assert get(base, headers=headers, code=403)[1] == "forbidden: memory\n"
    reader.page = line(good({**made_up(), "want": "taken-out", "entries": []}))
    assert not re.search(r"<(button|form)|mpick\b", get(base, "/memory?tab=taken-out")[1])


def test_the_policy_posts_to_the_hub_only_and_allows_these_scripts(hub, reader):
    base, _ = hub(reader.path)
    head, body = get(base, "/memory?tab=all")
    policy = head["Content-Security-Policy"]
    for tag in ("style", "script"):
        for text in re.findall(f"<{tag}>(.*?)</{tag}>", body, re.S):
            digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
            assert f"'sha256-{digest}'" in policy, tag
    assert "form-action 'self'" in policy and "default-src 'none'" in policy
    assert "connect-src" not in policy and "unsafe" not in policy and " style=" not in body
    # under no-referrer a browser would post "Origin: null", which the door refuses
    assert head["Referrer-Policy"] == "same-origin"


# ---------------------------------------------------------------- a press
def test_one_press_asks_once_and_redirects(hub, reader, tmp_path):
    base, _ = hub(reader.path)
    form = fields(get(base)[1])
    status, head, _ = post(base, form)
    assert status == 303 and head["Location"] == "/memory?said=made&n=2"
    assert reader.proposals() == [{"want": "propose", "action": "take-out", "entries": [ONE, TWO]}]
    for _ in range(2):  # a reload of where it led asks for nothing
        _, body = get(base, head["Location"])
        assert "One proposal was made for 2 notes." in body
        assert '<a href="/approvals">Approve or deny it on Approvals.</a>' in body
    assert len(reader.proposals()) == 1
    pick = log_of(tmp_path)
    (row,) = [r for r in pick if r["view"] == "memory-pick"]
    assert {k: row[k] for k in ("user", "outcome", "action", "count", "note")} == {
        "user": "operator", "outcome": "made", "action": "take-out", "count": "2", "note": NOTE,
    }  # fmt: skip
    assert ONE not in json.dumps(pick) and TWO not in json.dumps(pick)


def test_a_send_names_its_target(hub, reader):
    base, _ = hub(reader.path)
    form = fields(get(base)[1], action="send", to="agents", entries=ONE)
    status, head, _ = post(base, form)
    assert status == 303 and head["Location"] == "/memory?said=made&n=1"
    assert reader.proposals() == [
        {"want": "propose", "action": "send", "to": "agents", "entries": [ONE]}
    ]
    assert "made for 1 note." in get(base, head["Location"])[1]


@pytest.mark.parametrize("code", sorted(set(SAID) - {"away", "unconfirmed"}))
def test_each_code_has_its_sentence(hub, reader, code):
    base, _ = hub(reader.path)
    reader.filed = line({"ok": False, "code": code})
    status, head, _ = post(base, fields(get(base)[1]))
    assert status == 303 and head["Location"] == f"/memory?said={code}&n=2"
    _, body = get(base, head["Location"])
    assert SAID[code] in body and "proposal was made" not in body


def test_the_sentences_differ_and_cover_the_refusals():
    assert len(set(SAID.values())) == len(SAID)
    refusals = {"changed", "at_source", "not_received", "front_matter", "already_there", "other"}
    assert refusals | {"off", "too_many", "denied", "unconfirmed"} <= set(SAID)
    assert set(memory_page.WORDS) <= set(SAID)


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"not JSON\n",
        b"[1]\n",
        line({"ok": True, "name": "../x"}),
        line({"ok": True, "name": 7}),
        line({"ok": False, "code": "no_such_code"}),
        line({"ok": False, "code": ["off"]}),
        line({"ok": True, "name": NOTE})[:-1],
    ],
)
def test_an_answer_that_says_nothing_sure_is_unconfirmed(hub, reader, reply):
    base, _ = hub(reader.path)
    form = fields(get(base)[1])
    reader.filed = reply
    assert post(base, form)[1]["Location"] == "/memory?said=unconfirmed&n=2"


def test_a_reader_that_is_not_there_or_silent(reader, tmp_path):
    ask = memory_page.propose
    assert ask(str(tmp_path / "none"), "take-out", "", [ONE]) == ("away", "")
    reader.silent = True
    assert ask(reader.path, "take-out", "", [ONE], timeout_s=0.3) == ("unconfirmed", "")


@pytest.mark.parametrize(
    "query",
    ["said=nonsense", "said=made", "said=made&n=0", "said=made&n=51", "said=made&n=2x",
     f"said={PLANTED}", f"said=made&n={PLANTED}"],
)  # fmt: skip
def test_the_address_cannot_put_words_on_the_page(hub, reader, query):
    base, _ = hub(reader.path)
    _, body = get(base, "/memory?" + query)
    assert 'class="lead"' not in body and PLANTED not in body


# ---------------------------------------------------------------- the door
@pytest.mark.parametrize(
    "headers, origin, ctype, code, reason",
    [
        (VIEWER, "same", FORM, 403, "not an approver through the front door"),
        ({}, "same", FORM, 403, "not an approver through the front door"),
        ({**APPROVER, "X-Auth-Request-Preferred-Username": "Operator"}, "same", FORM, 403,
         "username is not a canonical approver subject"),
        (APPROVER, None, FORM, 403, "no Origin or Referer"),
        (APPROVER, "null", FORM, 403, "host not allowed"),
        (APPROVER, "https://evil.example", FORM, 403, "host not allowed"),
        ({**APPROVER, "Sec-Fetch-Site": "cross-site"}, "same", FORM, 403, "cross-site request"),
        (APPROVER, "same", "text/plain", 415, "not a form"),
    ],
)  # fmt: skip
def test_the_door_refuses(hub, reader, tmp_path, headers, origin, ctype, code, reason):
    base, _ = hub(reader.path)
    form = fields(get(base)[1])
    status, _, body = post(base, form, headers, origin=origin, ctype=ctype)
    assert status == code and reason in body.decode()
    assert reader.proposals() == []
    last = log_of(tmp_path)[-1]
    assert (last["view"], last["outcome"], last["reason"]) == ("memory-pick", "refused", reason)


@pytest.mark.parametrize(
    "change, code",
    [
        ({"extra": PLANTED}, 400),
        ({"token": "1.fake0deadbeef"}, 403),
        ({"token": ""}, 403),
        ({"seen": "2026-01-02T03:04:06+00:00"}, 403),
        ({"seen": PLANTED}, 403),
        ({"tab": "taken-out"}, 400),
        ({"tab": PLANTED}, 400),
        ({"action": PLANTED}, 400),
        ({"action": "send"}, 400),
        ({"action": "send", "to": f"../{PLANTED}"}, 400),
        ({"to": "agents"}, 400),
        ({"entries": ""}, 400),
        ({"entries": PLANTED}, 400),
        ({"entries": f"{ONE} {ONE}"}, 400),
        ({"entries": f"{ONE}  {TWO}"}, 400),
        ({"entries": f"{ONE}\n"}, 400),
        ({"entries": " ".join(f"{n:016x}" for n in range(51))}, 400),
        ({"entries": "a" * 5000}, 413),
    ],
)
def test_a_bad_form_is_refused_and_quotes_nothing(hub, reader, tmp_path, capsys, change, code):
    base, _ = hub(reader.path)
    form = fields(get(base)[1], **change)
    status, head, body = post(base, form)
    assert status == code and reader.proposals() == []
    out = capsys.readouterr()
    for said in (body.decode(), json.dumps(head), json.dumps(log_of(tmp_path)), out.out + out.err):
        assert PLANTED not in said


def test_fifty_is_the_most(hub, reader):
    base, _ = hub(reader.path)
    form = fields(get(base)[1], entries=" ".join(f"{n:016x}" for n in range(50)))
    assert post(base, form)[1]["Location"] == "/memory?said=made&n=50"


def test_a_missing_or_repeated_field(hub, reader):
    base, _ = hub(reader.path)
    form = fields(get(base)[1])
    assert post(base, urllib.parse.urlencode([*form.items(), ("to", "")]).encode())[0] == 400
    for name in form:
        assert post(base, {k: v for k, v in form.items() if k != name})[0] == 400, name
    assert reader.proposals() == []


def test_the_token_is_bound_to_route_person_and_time_and_ages(hub, reader, clock):
    base, approvals = hub(reader.path)
    form = fields(get(base)[1])
    gate = approvals.door()
    for route, user in ((door.DISPATCH, "operator"), (door.PICK, "second")):
        token = gate.item_token(route, "memory-pick", form["seen"], user)
        assert post(base, {**form, "token": token})[0] == 403
    clock.advance(door.TOKEN_TTL_S + 1)
    status, _, body = post(base, form)
    assert status == 403 and "reload the page" in body.decode()
    assert reader.proposals() == []


def test_the_note_text_of_a_page_goes_into_no_log_redirect_or_error(hub, reader, tmp_path, capsys):
    base, _ = hub(reader.path)
    _, page = get(base, "/memory?tab=all")
    assert PLANTED in page
    said = []
    for filed in (line({"ok": True, "name": NOTE}), line({"ok": False, "code": PLANTED})):
        reader.filed = filed
        _, head, body = post(base, fields(page))
        said += [json.dumps(head), body.decode()]
    out = capsys.readouterr()
    said += [(tmp_path / "access.jsonl").read_text(), out.out + out.err]
    assert not any(PLANTED in s for s in said)


# ---------------------------------------------------------------- the command
def test_serve_takes_the_switch_and_says_when_it_cannot(capsys):
    class Args:
        memory_reader_socket = None
        memory_pick = True

    assert cli._memory_site(Args, object()) is None
    assert "no picking without --memory-reader-socket" in capsys.readouterr().err
    Args.memory_reader_socket = "/run/x.sock"
    assert cli._memory_site(Args, object()).pick is True
    Args.memory_pick = False
    assert cli._memory_site(Args, object()).pick is False


# ---------------------------------------------------------------- the script
def test_a_press_leads_back_to_its_tab(hub, reader):
    base, _ = hub(reader.path)
    form = fields(get(base, "/memory?tab=all")[1])
    assert form["tab"] == "all"
    assert post(base, form)[1]["Location"] == "/memory?tab=all&said=made&n=2"


@pytest.mark.skipif(
    _jsdom_dir() is None,
    reason="jsdom is not installed (set HNX_JSDOM_DIR to a node_modules that has it)",
)
def test_ticking_in_the_browser(hub, reader):
    base, _ = hub(reader.path)
    run = subprocess.run(
        ["node", str(ROOT / "tests/status/fixtures/memory_pick_smoke.js"), base,
         json.dumps(APPROVER)],
        env={**os.environ, "NODE_PATH": _jsdom_dir()}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    seen = made_up()["indexed_at"]
    assert json.loads(run.stdout) == {
        "boxes": 6,
        "start": True,
        "one": [True, "1 note picked", ["office", "agents"]],
        "two": [True, "2 notes picked", ["agents"]],
        "none_said": False,
        "searched": [True, "2 notes picked, 1 of them hidden by the search", ["agents"]],
        "open": True,
        "cleared": [True, 0],
        "send": [{"seen": seen, "tab": "all", "action": "send", "to": "office", "entries": ONE}],
        "take": [
            {"seen": seen, "tab": "all", "action": "take-out", "to": "", "entries": f"{ONE} {TWO}"}
        ],
        "asked": 0,
        "after": {"busy": [ONE, TWO], "made": [], "": []},
    }
    assert reader.proposals() == []
