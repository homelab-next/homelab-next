# SPDX-License-Identifier: Apache-2.0
"""The phone app's page (``/app``) and its files as the hub serves them: who gets them, under which
policy, that nothing of the lab is in them, and what the script may not do
(``homelabnext.status.appshell``; docs/status.md, "The phone app").  What the script draws is in
``test_app_script.py``; what only a real browser shows is in ``tests/browser/test_app_browser.py``."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess

import pytest
from agent_helpers import AUTHORIZED
from test_app import BOTH, Rig
from test_approvals import APPROVER
from test_hud import FORGED, NOT_VIEWER, WRONG_SECRET

from homelabnext.status import appshell, webapp
from homelabnext.status.maps import assets

PAGES = (
    "/app",
    "/app/requests",
    "/app/reading",
    "/app/lab",
    "/app/more",
    "/app/brief",
    "/app/projects",
    "/app/hubs",
)
WORKER = "/app/sw.js"
FILES = {
    "/app/static/app.js": "text/javascript; charset=utf-8",
    "/app/static/app.css": "text/css; charset=utf-8",
    WORKER: "text/javascript; charset=utf-8",
}
LOST = ("/app/nothing", "/app/requests/req-1", "/app/home", "/app/%3Cscript%3E")
#: spelled out, from section 2 of the app's spec: the test must not take it from the code it judges
POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


@pytest.fixture
def rig(tmp_path):
    rigs = []

    def start(**kw):
        rigs.append(Rig(tmp_path, **kw))
        return rigs[-1]

    yield start
    for r in rigs:
        r.close()


def source(name: str) -> str:
    return (appshell.STATIC / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- the door
@pytest.mark.parametrize("path", [*PAGES, *FILES, *LOST])
def test_without_the_front_door_no_address_and_no_file_is_given(rig, path):
    r = rig()
    refusals = set()
    for headers in ({}, FORGED, WRONG_SECRET, NOT_VIEWER, APPROVER):
        code, _, body = r.raw(path, headers)
        assert code == 403, headers
        refusals.add(body)
    (said,) = refusals  # the same words, whatever was wrong
    assert b"<script" not in said and b"/app/static" not in said
    assert (r.built, r.asked, r.log()) == (0, 0, [])
    for headers in ({}, BOTH):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            assert r.raw(path, headers, method=method)[0] == 405


@pytest.mark.parametrize("path", PAGES)
def test_a_person_who_may_not_read_the_hub_is_told_so_on_a_page(rig, path):
    """The app's own screen for a 403 needs the app; whoever never got it reads this one."""
    code, head, body = rig().raw(path, NOT_VIEWER)
    page = body.decode()
    assert code == 403 and head["Content-Type"] == "text/html; charset=utf-8"
    assert "<h1>This account may not read the hub</h1>" in page and 'href="/"' in page
    for other in ("sign-in has ended", "reach the lab"):
        assert other not in page
    style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    pin = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"'sha256-{pin}'" in head["Content-Security-Policy"]  # so the browser does apply it
    assert " style=" not in page


def test_a_file_is_refused_in_plain_text_like_every_withheld_route(rig):
    r = rig()
    for path in (*FILES, assets.SCRIPT_ROUTE):
        assert r.raw(path, {})[2] == b"forbidden: private view\n"


def test_a_hub_without_the_app_has_no_such_page_and_starts_the_icon_at_its_home_page(rig):
    r = rig(app=False)
    for path in (*PAGES, *FILES, *LOST):
        assert r.raw(path)[0] == (200 if path == WORKER else 404), path
        assert r.raw(path, {})[0] == 403, path
    # an icon from an earlier day opens a page with a way on, and no script
    for path in (*PAGES, *LOST):
        _, head, body = r.raw(path)
        assert head["Content-Type"] == "text/html; charset=utf-8" and b"<script" not in body
        assert b"<h1>This hub has no phone app</h1>" in body and b'<a href="/">' in body
    doc = json.loads(r.raw(webapp.MANIFEST_ROUTE)[2])
    assert (doc["id"], doc["start_url"], doc["scope"]) == ("/app", "/", "/")


def test_a_hub_without_the_app_gives_a_worker_that_removes_the_old_one(rig):
    """With a 404 a browser keeps the worker it has, and the old app with it, for good."""
    code, head, body = rig(app=False).raw(WORKER)
    assert (code, head["Content-Type"]) == (200, FILES[WORKER])
    assert head["Service-Worker-Allowed"] == "/app" and head["Cache-Control"] == "no-store"
    assert body.decode() == source("sw-gone.js") and body != rig().raw(WORKER)[2]
    prefix = 'const PREFIX = "hubapp-shell-";'
    assert prefix in source("sw-gone.js") and prefix in source("sw.js")


def test_the_icon_opens_the_app(rig):
    doc = json.loads(rig().raw(webapp.MANIFEST_ROUTE)[2])
    assert (doc["id"], doc["start_url"], doc["scope"]) == ("/app", "/app", "/")


# ---------------------------------------------------------------- the page and its files
@pytest.mark.parametrize("path", [*PAGES, *LOST])
def test_every_address_is_the_same_page_and_an_unknown_one_is_404(rig, path):
    r = rig()
    code, head, body = r.raw(path)
    assert code == (200 if path in PAGES else 404)
    assert head["Content-Type"] == "text/html; charset=utf-8"
    assert body == r.raw("/app")[2] == appshell.page()
    code, head, body = r.raw(path, method="HEAD")
    assert body == b"" and int(head["Content-Length"]) > 500


def test_an_address_with_a_dot_is_a_file_and_not_a_page(rig):
    r = rig()
    for path in ("/app/index.html", "/app/other.json", "/app/static/other.js", "/app/static/",
                 "/app/static/../app.js", "/app/static/app.html"):  # fmt: skip
        code, _, body = r.raw(path)
        assert (code, body) == (404, b"not found\n"), path


@pytest.mark.parametrize("path", [*PAGES, *FILES, *LOST])
def test_the_policy_is_exactly_the_one_of_the_spec(rig, path):
    """The worker's own answer needs it as well: a worker fetches under the policy it came with."""
    _, head, _ = rig().raw(path)
    assert head["Content-Security-Policy"] == POLICY
    assert head["Referrer-Policy"] == "same-origin"
    assert head["Cache-Control"] == "no-store" and head["X-Content-Type-Options"] == "nosniff"
    assert head["X-Frame-Options"] == "DENY"


def test_no_other_page_gets_the_apps_policy(rig):
    r = rig()
    for path in ("/", "/approvals", "/brief", "/app/home.json", "/hud/list"):
        got = r.raw(path)[1]["Content-Security-Policy"]
        assert got != POLICY and "worker-src" not in got, path
        assert got.count("manifest-src") <= 1


@pytest.mark.parametrize("path, ctype", FILES.items())
def test_a_file_has_its_type(rig, path, ctype):
    code, head, body = rig().raw(path)
    assert (code, head["Content-Type"]) == (200, ctype) and len(body) > 500
    assert head.get("Service-Worker-Allowed") == ("/app" if path == WORKER else None)


def test_the_page_holds_nothing_of_the_lab(rig):
    """The same bytes with a lab full of trouble, for another person, and without a site's names."""
    r = rig()
    before = {p: r.raw(p)[2] for p in ("/app", *FILES)}
    r.fill()
    other = {**AUTHORIZED, "X-Auth-Request-Preferred-Username": "someone-else"}
    for path, body in before.items():
        assert r.raw(path)[2] == r.raw(path, other)[2] == body
    assert r.built == 0 and r.asked == 0  # and nothing was looked up for them
    page = before["/app"].decode()
    assert "operator" not in page and "Northwind" not in page
    assert webapp.HEAD in page
    assert not re.search(r"\son\w+=|\sstyle=|<style|javascript:", page)
    assert '<main id="view" tabindex="0">' in page  # what scrolls can be reached by keyboard
    assert re.findall(r"<script[^>]*>", page, re.IGNORECASE) == [
        '<script src="/app/static/app.js" defer>'
    ]
    assert set(re.findall(r'(?:src|href)="([^"]+)"', page)) <= {
        "/", webapp.MANIFEST_ROUTE, "/static/icon-192.png", "/static/apple-touch-icon.png",
        "/app/static/app.js", "/app/static/app.css"}  # fmt: skip


def test_opening_the_app_is_one_line_an_hour_and_an_unknown_address_is_not_repeated(rig):
    r = rig()
    for _ in range(3):
        for path in ("/app", "/app/lab", *LOST, WORKER):
            r.raw(path)
    views = [x["view"] for x in r.log()]
    assert sorted(views) == ["app", "app/lab", "app/sw.js"]


# ---------------------------------------------------------------- the service worker
def test_the_worker_names_its_store_after_what_is_in_it(rig, monkeypatch, tmp_path):
    r = rig()
    first = r.raw(WORKER)[2].decode()
    version, files = re.match(
        r'const VERSION = "([0-9a-f]{16})";\nconst FILES = (.*);\n', first
    ).groups()
    kept = json.loads(files)
    assert set(kept) == {
        "/app",
        "/app/static/app.js",
        "/app/static/app.css",
        "/static/icon-192.png",
    }
    for path, pin in kept.items():
        digest = base64.b64encode(hashlib.sha256(r.raw(path)[2]).digest()).decode()
        assert pin == f"sha256-{digest}", path
    assert first.endswith(source("sw.js"))
    assert r.raw(WORKER)[2].decode() == first
    # one changed file: another name, so that the phone takes the new shell
    for name in ("app.html", "app.js", "app.css", "sw.js"):
        copy = tmp_path / f"static-{name}"
        shutil.copytree(appshell.STATIC, copy)
        (copy / name).write_text(source(name) + "\n", encoding="utf-8")
        monkeypatch.setattr(appshell, "STATIC", copy)
        appshell.cached.cache_clear()
        assert f'"{version}"' not in r.raw(WORKER)[2].decode(), name
        monkeypatch.undo()
        appshell.cached.cache_clear()


# ---------------------------------------------------------------- what the script may not do
SCRIPTS = ["app.js", "sw.js", "sw-gone.js"]
CODE = re.compile(r"/\*.*?\*/|(?<![:\"'])//[^\n]*", re.S)


@pytest.mark.parametrize("name", SCRIPTS)
def test_the_script_has_no_way_to_run_text_or_draw_it_as_html(name):
    code = CODE.sub("", source(name))
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
                "importScripts", "import(", "srcdoc", "createContextualFragment", ".style", "http://",
                "https://", "sendBeacon", "XMLHttpRequest", "WebSocket", "EventSource",
                "indexedDB", "document.cookie", "postMessage", "SyncManager", ".sync"):  # fmt: skip
        assert bad not in code.replace('"http://www.w3.org/2000/svg"', ""), bad
    # one place that writes, in one POST, to the five addresses of the hub's closed list; the tab's
    # store is for the drafts of the sign-in trip
    app = name == "app.js"
    assert code.count('"POST"') == code.count("POST") == (1 if app else 0)
    addresses = (
        "/alert/close",
        "/approvals/decide",
        "/item/dispatch",
        "/item/dismiss",
        "/item/undo",
        "/question/answer",
    )
    for address in addresses:
        assert code.count(f'"{address}"') == (1 if app else 0), address
    named = re.findall(r'"(/(?:alert/|approvals/|item/|settings/|question/)[^"]*)"', code)
    assert sorted(named) == (sorted(addresses) if app else [])
    # every caller of the write names its address: all six, and no other call of it
    callers = re.findall(r"\bwrite\((\w+),", code)
    assert sorted(callers) == (
        ["ANSWER", "CLOSE", "DECIDE", "DISMISS", "DISPATCH", "UNDO"] if app else []
    )
    assert ("sessionStorage" in code) == app
    if app:
        kept = re.findall(r"sessionStorage\.(\w+)", code)
        assert sorted(set(kept)) == ["getItem", "key", "length", "removeItem", "setItem"]
        assert "sessionStorage.setItem(DRAFT + key" in code and kept.count("setItem") == 1
    assert not re.search(r"set(?:Timeout|Interval)\(\s*[\"'`]", code)
    # HTML becomes nodes at one place, and only there
    assert code.count("DOMParser") == (1 if name == "app.js" else 0)
    assert code.count('"_html"') == (1 if name == "app.js" else 0)
    assert code.count("setAttribute") == (1 if name == "app.js" else 0)
    # only the worker fills a store; the app and the farewell worker can no more than remove one
    if name != "sw.js":
        assert set(re.findall(r"caches\.(\w+)", code)) == {"keys", "delete"}
        assert ".put(" not in code and code.count("caches") == 2


def test_the_app_shows_nothing_that_does_not_work_yet():
    code = CODE.sub("", source("app.js"))
    words = " ".join(re.findall(r'"([^"\\]*)"', code))
    for bad in ("Notification", "situation",
                "What comes when", "Prototype", "Control plane"):  # fmt: skip
        assert not re.search(rf"\b{bad}\b", words), bad


@pytest.mark.parametrize("name", ["app.css"])
def test_the_stylesheet_loads_nothing(name):
    css = re.sub(r"/\*.*?\*/", "", source(name), flags=re.S)
    assert "url(" not in css and "@import" not in css and "expression" not in css
    # text sizes follow the size a person set in the phone's browser
    assert not re.search(r"font(?:-size)?:[^;}]*\dpx", css)


@pytest.mark.parametrize("name", SCRIPTS)
def test_node_reads_the_script(name):
    from tests.suite_policy import require_tool

    node = require_tool("node")
    run = subprocess.run(
        [node, "--check", str(appshell.STATIC / name)], capture_output=True, text=True
    )
    assert run.returncode == 0, run.stderr
