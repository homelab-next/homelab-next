# SPDX-License-Identifier: Apache-2.0
"""The phone app in a real browser (docs/status.md, "The phone app"): the hub behind a stand-in for
the edge, driven by ``app_smoke.mjs`` in headless Chromium.  No view is wider than a phone, also
with text of twice the size and with hostile words; the policy blocks nothing the app needs; the
service worker keeps the shell and no data, and a new release is there at the next start; signed out
and out of reach say so; back, forward, reload and the keyboard work; a hidden app does not ask.

Skips (with a registered reason) when Node, its Playwright package or a Chromium build is not
installed.  ``HNX_APP_SHOTS=DIR`` also saves a picture of every view there.  The stand-in itself is
tested without a browser."""

from __future__ import annotations

import copy
import hashlib
import http.client
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.utils import formatdate
from pathlib import Path

import pytest
from test_maps_browser import _node

STATUS = Path(__file__).resolve().parents[1] / "status"
sys.path[:0] = [str(STATUS), str(STATUS.parent / "brief")]

from test_app import BOTH, FakeBroker, Rig, d, proposal_row
from test_app_script import hostile, usual_day
from test_approvals import DIGEST, RID, VIEWER
from test_approvals_grounding import _content

from homelabnext.status import appshell
from homelabnext.status.approvals import TOKEN_TTL_S

SMOKE = Path(__file__).with_name("app_smoke.mjs")
LONG = "https://node-a.example/" + "a-long-path-without-a-blank/" * 6
WIDE = f"<table><tr>{'<td>' + LONG + '</td>'}{'<td>cell</td>' * 9}</tr></table><pre>{LONG}</pre>"
#: words of the synthetic lab: none of them may be found in what the browser keeps
PERSON = "robin-example"  # who is signed in
LAB_WORDS = (
    "flow-a",
    "INV-001",
    "31000",
    "sensor-1.example.com",
    PERSON,
    "PRJ-001",
    "file share",
    "second backup",
    RID,
    DIGEST,
)
SIGNED = {**BOTH, "X-Auth-Request-Preferred-Username": PERSON}


#: a day of the deciding steps: the risk of the request, and how long its text is
DAYS = {"low": ("low", 40), "high": ("high", 40), "short": ("high", 1), "changed": ("low", 41),
        "unrated": (None, 40)}  # fmt: skip
#: the title of those days: three lines and more on a phone
LONG_TITLE = (
    "Rotate the keys on every sensor, one after the other, and tell the owner when it is done"
)


def request_of(risk: str | None, lines: int) -> dict:
    """The one request of those days: its digest is that of its text."""
    body = f"---\ntype: proposal\ntitle: {LONG_TITLE}\n---\n\n" + "\n\n".join(
        f"Step {n}: rotate the keys on sensor-1.example.com." for n in range(1, lines + 1)
    )
    content = _content("Checked CVE-2026-0001 and CVE-2026-9999.", body=body)
    digest = "sha256:" + hashlib.sha256(content.encode()).hexdigest()
    params = {"name": "a.md", "content": content, **({"risk": risk} if risk else {})}
    return proposal_row(digest=digest, params=params)


class Edge(http.server.ThreadingHTTPServer):
    """What stands in front of the hub: it signs every request in, or does not."""

    daemon_threads = True

    def __init__(self, rig, bare, spare: Path) -> None:
        super().__init__(("localhost", 0), Handler)
        self.rig, self.bare, self.spare, self.mode, self.asked = rig, bare, spare, "busy", 0
        #: what becomes of a decision ("" : the hub's answer), and how many were sent
        self.post, self.posted = "", 0
        self.rows = [
            proposal_row(),
            {**FakeBroker().rows[0], "request_id": "req-" + "1" * 16, "digest": "1" * 64,
             "params": {"title": "Open the metrics port on node-a", "risk": "high"}},
            {**FakeBroker().rows[0], "request_id": "req-" + "2" * 16, "digest": "2" * 64,
             "params": {"title": "Rename two dashboards", "risk": "low"}},
        ]  # fmt: skip
        self.day("busy")

    @property
    def base(self) -> str:
        return f"http://localhost:{self.server_address[1]}"

    def day(self, name: str) -> None:
        """A state of the lab, or a way of not answering (``Handler.do_GET``)."""
        lab, broker = self.rig.lab, self.rig.broker
        self.mode = name
        self.rig.approvals._count = None  # the hub keeps the number of requests for a while
        broker.down = name == "silent"
        broker.rows = [] if name == "quiet" else copy.deepcopy(self.rows)
        if name in DAYS:
            broker.calls, broker.audit_rows = [], []
            broker.rows[0] = request_of(*DAYS[name])
        if name == "lapsed":
            broker.approve(RID, "sso", "operator")
            broker.rows[0].update(approved=False, approval_state="expired")
        if name == "approved":
            broker.approve(RID, "sso", "operator")
            broker.rows[0]["approval_state"] = "valid"
        lab.rec("orchestrator-runs", d("run-1", "ok", "triage, 4 min", value=1, work=True))
        if name == "release":
            old = (self.spare / "app.js").read_text(encoding="utf-8")
            (self.spare / "app.js").write_text("window.released = true;\n" + old, encoding="utf-8")
            appshell.cached.cache_clear()


class Handler(http.server.BaseHTTPRequestHandler):
    server: Edge
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        pass

    def reply(self, code: int, headers: dict[str, str], body: bytes = b"") -> None:
        self.send_response_only(code)
        for name, value in headers.items():
            self.send_header(name, value.replace("\r", "").replace("\n", ""))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        """A decision, passed on as the browser sent it, or lost on the way there or back."""
        edge = self.server
        edge.posted += 1
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        how = edge.post
        if how == "401":
            return self.reply(401, {})
        if how == "502":  # the way in front of the hub gives up: nothing reaches it
            return self.reply(502, {"Content-Type": "text/plain"}, b"bad gateway\n")
        if how == "lost-before":
            self.close_connection = True
            return self.connection.close()
        if how == "slow":
            time.sleep(2)
        passed = ("Host", "Origin", "Referer", "Sec-Fetch-Site", "Content-Type", "Accept")
        headers = {**SIGNED, **{k: self.headers[k] for k in passed if self.headers.get(k)}}
        conn = http.client.HTTPConnection(*edge.rig.srv.server_address[:2], timeout=20)
        conn.request("POST", self.path, body=body, headers=headers)
        answer = conn.getresponse()
        said = answer.read()
        conn.close()
        if how == "lost-after":
            self.close_connection = True
            return self.connection.close()
        kept = {k: v for k, v in answer.getheaders() if k.lower() not in ("content-length", "date")}
        self.reply(answer.status, kept, said)

    def do_GET(self) -> None:
        edge = self.server
        if self.path.startswith("/__edge"):
            if "?set=" in self.path:
                name = self.path.split("?set=", 1)[1]
                if name == "half-an-hour-later":  # the lab goes on as it is, only later
                    edge.rig.lab.clock.advance(TOKEN_TTL_S + 100)
                else:
                    edge.day(name)
            if "?post=" in self.path:
                edge.post = self.path.split("?post=", 1)[1]
            said = {"mode": edge.mode, "asked": edge.asked, "posted": edge.posted,
                    "filed": len(edge.rig.broker.calls)}  # fmt: skip
            return self.reply(200, {"Content-Type": "application/json"}, json.dumps(said).encode())
        if self.path.startswith("/oauth2/sign_in"):  # signs in, and sends the person back
            back = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["rd"][0]
            return self.reply(302, {"Location": back})
        data = ".json" in self.path
        edge.asked += data
        if edge.mode == "gone":
            self.close_connection = True
            return self.connection.close()
        if edge.mode == "older-hub" and self.path.startswith("/app"):  # one from before the app
            return self.reply(404, {"Content-Type": "text/plain"}, b"not found\n")
        if data and edge.mode in ("401", "redirect"):
            code = 401 if edge.mode == "401" else 302
            return self.reply(code, {} if code == 401 else {"Location": "/oauth2/sign_in"})
        headers = {**SIGNED, "X-Auth-Request-Groups": ""} if data and edge.mode == "403" else SIGNED
        if edge.mode == "viewer":
            headers = {**SIGNED, **{k: v for k, v in VIEWER.items() if k.endswith("-Groups")}}
        hub = edge.bare if edge.mode == "app-taken-off" else edge.rig
        conn = http.client.HTTPConnection(*hub.srv.server_address[:2], timeout=20)
        conn.request("GET", self.path, headers=headers)
        answer = conn.getresponse()
        body = answer.read()
        if data and edge.mode == "hostile":
            body = json.dumps(hostile(json.loads(body), " " + LONG, WIDE)).encode()
        elif data and edge.mode == "unread-work" and "home" in self.path:
            why = "Running work could not be measured: a source that reports it is silent."
            body = json.dumps({**json.loads(body), "running_count": None, "running_said": why})
            body = body.encode()
        kept = {k: v for k, v in answer.getheaders() if k.lower() not in ("content-length", "date")}
        # the synthetic lab has a day of its own: its answers carry that day, or the one after it
        now = edge.rig.lab.clock() + (86400 if edge.mode == "next-day" else 0)
        self.reply(answer.status, {**kept, "Date": formatdate(now, usegmt=True)}, body)
        conn.close()


@pytest.fixture
def edge(tmp_path, monkeypatch):
    spare = tmp_path / "static"
    shutil.copytree(appshell.STATIC, spare)
    monkeypatch.setattr(appshell, "STATIC", spare)  # so that a new release can be made
    appshell.cached.cache_clear()
    rig = usual_day(tmp_path)
    (tmp_path / "bare").mkdir()
    bare = Rig(tmp_path / "bare", app=False)  # a hub without the phone app
    srv = Edge(rig, bare, spare)
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()
    rig.close()
    bare.close()
    appshell.cached.cache_clear()


def test_the_stand_in_gives_every_day_and_every_silence(edge):
    """Without a browser: what the smoke test below asks of the edge is there."""

    def get(path):
        try:
            with urllib.request.urlopen(edge.base + path, timeout=20) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as err:
            return err.code, err.read(), err.headers

    def home(day):
        assert json.loads(get(f"/__edge?set={day}")[1])["mode"] == day
        return json.loads(get("/app/home.json")[1])

    assert get("/app")[1] == appshell.page() and home("busy")["requests"] == 3
    assert get("/app/home.json")[2]["Date"] == "Mon, 21 Sep 2026 14:13:20 GMT"
    assert home("quiet")["requests"] == 0 and home("silent")["requests"] is None
    assert home("unread-work")["running_count"] is None
    assert LONG in home("hostile")["title"]
    home("approved")
    (row,) = [r for r in json.loads(get("/app/requests.json")[1])["requests"] if r["id"] == RID]
    assert row["approval_state"] == "valid"
    for day, code in (("401", 401), ("403", 403)):
        get(f"/__edge?set={day}")
        assert get("/app/home.json")[0] == code and get("/app")[0] == 200
    # the pinned reading is as fresh on the last day as on the first
    pin = home("next-day")["pins"][0]
    assert (pin["state"], pin["last_read"]) == ("warn", "2026-09-21T14:13:20Z")
    assert get("/app/home.json")[2]["Date"] == "Tue, 22 Sep 2026 14:13:20 GMT"
    get("/__edge?set=app-taken-off")
    assert get("/app/sw.js")[:2] == (200, appshell.cached("sw-gone.js"))
    assert [get(p)[0] for p in ("/app", "/app/home.json", "/")] == [404, 404, 200]
    get("/__edge?set=older-hub")
    assert [get(p)[0] for p in ("/app", "/app/sw.js", "/")] == [404, 404, 200]
    get("/__edge?set=busy")
    before = get("/app/sw.js")[1]
    get("/__edge?set=release")
    assert get("/app/static/app.js")[1].startswith(b"window.released")
    assert get("/app/sw.js")[1] != before  # another version
    # a decision goes through to the hub and its broker, or is lost on the way there or back
    state = lambda: json.loads(get("/__edge")[1])  # noqa: E731
    for how, filed, answered in (
        ("", 1, True),
        ("lost-before", 0, False),
        ("lost-after", 1, False),
    ):
        get("/__edge?set=low")
        get(f"/__edge?post={how}")
        r = json.loads(get(f"/app/request.json?request={RID}")[1])["request"]
        form = {
            "request_id": RID,
            "digest": r["digest"],
            "decision": "approve",
            "token": r["token"],
        }
        sent = urllib.request.Request(
            edge.base + "/approvals/decide", urllib.parse.urlencode(form).encode(),
            {"Origin": edge.base, "Content-Type": "application/x-www-form-urlencoded",
             "Accept": "application/json"},
        )  # fmt: skip
        if answered:
            with urllib.request.urlopen(sent, timeout=20) as reply:
                assert json.loads(reply.read())["ok"] is True
        else:
            with pytest.raises((urllib.error.URLError, ConnectionError, http.client.HTTPException)):
                urllib.request.urlopen(sent, timeout=20)
        assert state()["filed"] == filed, how
    # with changes: not filed where the way in front gives up, then filed
    get("/__edge?set=low")
    for how, filed in (("502", 0), ("", 1)):
        get(f"/__edge?post={how}")
        r = json.loads(get(f"/app/request.json?request={RID}")[1])["request"]
        form = {"request_id": RID, "digest": r["digest"], "decision": "modify", "token": r["token"],
                "modified_param": r["modified_param"], "modified_text": "Another text."}  # fmt: skip
        sent = urllib.request.Request(
            edge.base + "/approvals/decide", urllib.parse.urlencode(form).encode(),
            {"Origin": edge.base, "Content-Type": "application/x-www-form-urlencoded",
             "Accept": "application/json"},
        )  # fmt: skip
        if filed:
            with urllib.request.urlopen(sent, timeout=20) as reply:
                assert json.loads(reply.read())["ok"] is True
        else:
            with pytest.raises(urllib.error.HTTPError, match="502"):
                urllib.request.urlopen(sent, timeout=20)
        assert state()["filed"] == filed, how
    assert edge.rig.broker.changes[-1] == (RID, "content", "Another text.")
    get("/__edge?post=")
    for day, risk in (("high", "high"), ("lapsed", "unrated")):
        get(f"/__edge?set={day}")
        r = json.loads(get(f"/app/request.json?request={RID}")[1])["request"]
        assert r["risk"] == risk and r["token"] and r["digest"].startswith("sha256:")
    get("/__edge?set=viewer")
    assert json.loads(get(f"/app/request.json?request={RID}")[1])["request"]["token"] is None
    get("/__edge?set=gone")
    with pytest.raises((urllib.error.URLError, ConnectionError, http.client.HTTPException)):
        get("/app")


# ---------------------------------------------------------------- in the browser
#: what a browser may say while the hostile text of a request is read into a document of its own
#: (``rendered`` in app.js).  Which of the inline styles and handlers it blocks there it reports, and
#: in which words, is its own business and changes with its version.  That nothing of them reaches the
#: page is measured (``foreign``, ``pwned``)
BLOCKED = re.compile(
    r"inline (style|event handler) .*violates the following Content Security Policy"
)
BLOCKED_KINDS = {"style-src-attr inline", "style-src-elem inline", "script-src-attr inline"}
VIEWS = 12
DECIDE_VIEWS = 7  # at each width; four more are pictured by the deciding steps at 400
LAB, READING = "/app/lab", "/app/reading"


def hostile_request(name: str) -> bool:
    return name.startswith("hostile") and name.endswith(" request")


def no_errors(got):
    # a hub from before the app has no worker to give, and the browser says so by itself
    said = [
        (where, text)
        for where, text in got["errors"]
        if not (hostile_request(where) and BLOCKED.search(text))
        and not (where == "older-hub" and "404" in text)
    ]
    assert said == []


def views(got):
    """Every view fits a phone, blocks nothing, and has targets a finger can hit."""
    assert len(got["views"]) == 3 * 2 * VIEWS + 2 * DECIDE_VIEWS + 5
    for name, v in {**got["views"], **got["states"]}.items():
        assert v["wide"] == [] and v["small"] == [], name
        assert v["page"] <= 400 and v.get("pageLarge", 0) <= 400, name
        assert set(v["csp"]) <= (BLOCKED_KINDS if hostile_request(name) else set()), name
        assert v["foreign"] == [] and v["pwned"] is None and v["title"], name
        assert v["texts"] or not hostile_request(name), name  # there was a hostile text to look at
        # a time in the head is whole and a word of the title unbroken, at 200 percent too; only
        # what is no time ends after two lines
        assert v["cut"] == [] or name.startswith("hostile"), name


def brief_card(got):
    """A card of the brief opens by the keyboard, stays open, and its long path wraps."""
    assert sorted(got["cards"]) == ["360", "400"]
    for width, v in got["cards"].items():
        assert v["open"] and "very-long-name-of-a-file-with-no-space.tar" in v["text"], width
        fits = v["fits"]
        assert fits["wide"] == [] and fits["small"] == [] and fits["page"] <= int(width), width
        assert fits["csp"] == [], width


def list_cards(got):
    """Under a finger: a scroll that starts on a button approves nothing, a hold approves one, and
    no card moves up under the finger."""
    v = got["listCards"]
    assert (v["cards"], v["buttons"]) == (3, 3)
    assert v["scrolled"] > 50 and v["byScroll"] == 0 and v["byHold"] == 1
    assert all(move >= 0 for move in v["moved"]), v["moved"]
    assert v["fits"]["wide"] == [] and v["fits"]["small"] == [] and v["fits"]["page"] <= 390
    assert v["fits"]["csp"] == []


def drawing(got):
    assert got["tags"] and all(abs(off) <= 1 for off in got["tags"]), got["tags"]
    text, room = got["text"]
    assert text <= room + 1  # a request's text wraps: nothing of it goes off sideways


def states(got):
    of = got["states"]
    assert of["signed-out"]["title"] == of["signed-out-by-redirect"]["title"]
    assert "reach the lab" not in of["signed-out"]["text"]
    assert of["no-access"]["title"] == "This account may not read the hub"
    for name in ("could-not-measure", "could-not-measure-now"):
        assert "Could not measure" in of[name]["text"]


def service_worker(got):
    """The browser keeps the shell under one name, and no word of the lab."""
    kept = got["kept"]
    ((store, files),) = kept["stores"].items()
    assert store.startswith("hubapp-shell-") and got["controlled"]
    assert sorted(files) == [
        "/app", "/app/static/app.css", "/app/static/app.js", "/static/icon-192.png"]  # fmt: skip
    assert (kept["local"], kept["session"], kept["databases"]) == ({}, {}, [])
    assert [w for w in LAB_WORDS if w in json.dumps(kept)] == []
    assert len(got["away"]) == VIEWS - 1
    for name, text in got["away"].items():
        assert "can't reach the lab" in text, name
        assert [w for w in LAB_WORDS if w in text] == [], name
    release = got["release"]
    assert len(release["after"]) == 1 and release["after"] != release["before"]
    assert release["started"]


def cache_storage_fails(got):
    """The app opens although the phone's cache storage fails."""
    s = got["cache-storage-fails"]
    assert s["failed"] >= 2 and s["controlled"]  # the worker was asked, and had nothing to give
    assert s["titles"] == ["Lab", "Lab"]


def app_taken_off(got):
    """The app is taken off the hub, and the phone gives the old version up."""
    s = got["app-taken-off"]
    assert (s["before"]["workers"], len(s["before"]["stores"])) == (1, 1)
    assert s["title"] == "This hub has no phone app" and "HTTP 404" in s["screen"]
    assert "The hub answers, but it no longer has the phone app." in s["screen"]
    assert ["/", "The website"] in s["links"]
    assert s["after"] == {"workers": 0, "stores": []}
    # the next start is the hub's own page, which leads to the website as well
    assert s["next"] == [404, "This hub has no phone app", "/"]


def older_hub(got):
    """The same with a hub from before the app: there the button on the screen does it."""
    s = got["older-hub"]
    assert (s["before"]["workers"], len(s["before"]["stores"])) == (1, 1)
    assert ["/", "The website"] in s["links"] and "not found" in s["next"]
    assert s["after"] == {"workers": 0, "stores": []}


def lost_round(got):
    s = got["lost-round"]
    assert "can't reach the lab" in s["lost"] and "31000" not in s["lost"]
    top, focus, unfolded = s["before"]
    assert top > 200 and focus.startswith("When the hub last read") and unfolded == 1
    assert s["after"] == s["before"]


def moving_about(got):
    assert [m[0] for m in got["moves"]] == [LAB, READING, READING, LAB, READING]
    assert [m[1] for m in got["moves"]] == ["Lab", "Reading", "Reading", "Lab", "Reading"]
    assert [m[2] for m in got["moves"]] == ["H1", "H1", "BODY", "H1", "H1"]
    stops = got["stops"]
    assert stops[-1][1] == "More" and not [t for _id, t, outline in stops if not outline]
    assert "view" in [i for i, _t, _o in stops] and got["scrolled"] > 0  # scrolls by keyboard


def asking(got):
    assert got["asked"] == [0, 1, 2, 2, 3]


def from_the_top(got):
    """As a request opens, nothing scrolled: Deny and Approve are on the screen and can be used."""
    said = {"high": "High risk.", "unrated": "Risk not rated."}
    assert len(got["top"]) == 4
    for name, v in got["top"].items():
        width, _, day = name.split()
        assert v["scrolled"] == 0 and v["below"] > 1000, name  # a long text, seen from its start
        assert v["about"] == said[day] + " There is more text below." and v["aboutLines"] == 1, name
        for button, box in v["boxes"].items():
            assert box["on"] and not box["off"], (name, button)
            assert box["left"] >= 0 and box["right"] <= int(width), (name, button)
    assert got["short"] == {"360": "High risk.", "400": "High risk."}
    assert got["pressedAtTop"] == {"high": [1, 1], "unrated": [1, 1]}  # sent, and filed


def website(got):
    """The Approvals page: the buttons of a card above its text, which shows while it is open."""
    for width, v in got["website"].items():
        assert v["sets"] == 1 and v["shut"] is False and v["open"] is True, width
        assert v["title"] <= v["approve"] < v["text"], width  # px from the top of the page
        assert v["approve"] - v["title"] < 400 < v["height"], width
        assert v["wide"] is False, width


def deciding(got):
    for width in (360, 400):
        assert got[f"viewer {width}"]["buttons"] == 0
        assert "not decide it" in got[f"viewer {width}"]["text"]
        assert "nothing used that approval" in got[f"lapsed {width}"]
    d = got["deciding"]
    for name in ("tap", "click", "short", "left", "fingerSlips", "secondFinger", "pageHidden",
                 "keysTooLate", "filedOnChanged", "lost-before filed"):  # fmt: skip
        assert d[name] == 0, name
    for name in ("fingerStays", "keysTwice", "changedPosts", "lost-before posts",
                 "lost-after posts", "lost-after filed", "double", "doubleFiled", "expired",
                 "renewed", "changes refused posts", "changes posts", "changes filed"):  # fmt: skip
        assert d[name] == 1, name
    # Chromium repeats a request, a POST too, when the line closes without a byte of answer
    assert d["lost-before at the edge"] >= 1 and d["lost-after at the edge"] >= 1
    assert "Nothing was approved" in d["changed"] and "Step 41" in d["changed"]
    assert d["changes refused filed"] == 0 and "No answer came back" in d["changes refused"]
    assert d["changes kept"] == "Rotate the keys on sensor-2.example.com instead."
    assert "no decision on this request is recorded" in d["lost-before"]
    assert "This is what is recorded" in d["lost-after"] and "Approved by" in d["lost-after"]
    assert "Waiting for the lab to apply it" in d["waiting"]
    assert "Rotate" not in d["signedOut"] and "What you typed is kept" in d["signedOut"]
    assert d["back"] == [f"?request={RID}", "not tonight", 0]
    assert [w for w in LAB_WORDS if w in json.dumps(d["kept"])] == []
    assert d["kept"] == {"local": {}, "session": {}, "stores": [], "databases": []}


JUDGES = {
    "from-the-top": from_the_top,
    "website": website,
    "deciding": deciding,
    "errors": no_errors,
    "views": views,
    "brief-card": brief_card,
    "list-cards": list_cards,
    "drawing": drawing,
    "states": states,
    "service-worker": service_worker,
    "cache-storage-fails": cache_storage_fails,
    "app-taken-off": app_taken_off,
    "older-hub": older_hub,
    "lost-round": lost_round,
    "moving-about": moving_about,
    "asking": asking,
}


def test_the_phone_app_in_a_browser(edge):
    """One browser, one line per step (``-s`` shows them): a step that fails hides no other."""
    node, env = _node()
    probe = subprocess.run(
        [node, "-e", "require.resolve('playwright')"], env=env, capture_output=True, timeout=60
    )
    if probe.returncode:
        pytest.skip("playwright for node not installed")
    shots = os.environ.get("HNX_APP_SHOTS")
    cmd = [node, str(SMOKE), edge.base, RID, *([shots] if shots else [])]
    run = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout.strip().splitlines()[-1])
    if "skip" in got:
        pytest.skip(got["skip"])
    wrong = {f"{step} (in the browser)": why for step, why in got["failed"].items()}
    for step, judge in JUDGES.items():
        try:
            judge(got)
        except (AssertionError, KeyError, ValueError) as err:
            wrong[step] = repr(err)
        print("WRONG" if step in wrong else "ok   ", step)
    assert wrong == {}, json.dumps(wrong, indent=1)
    if shots:
        assert {"now.png", "signed-out.png", "out-of-reach.png"} <= set(got["pictures"])
