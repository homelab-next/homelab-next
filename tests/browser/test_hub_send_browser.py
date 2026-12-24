# SPDX-License-Identifier: Apache-2.0
"""Sending an agent in a real browser (docs/status.md, "Send an agent"): the hub behind a stand-in
for the edge, a real sender service, driven by ``send_smoke.mjs`` in headless Chromium: in the app
from a card, and on the website with scripts off.  The browser's own Origin and the pages' policy let
the two sends through.

Skips (with a registered reason) when Node, its Playwright package or a Chromium build is not
installed.  The stand-in itself is tested without a browser."""

from __future__ import annotations

import http.client
import http.server
import json
import subprocess
import sys
import threading
import urllib.request
from email.utils import formatdate
from pathlib import Path

import pytest
from test_maps_browser import _node

STATUS = Path(__file__).resolve().parents[1] / "status"
sys.path[:0] = [str(STATUS), str(STATUS.parent / "brief")]

from test_hub_send import AGENT, APPROVER, ITEM_ID, SOURCE, make, rig, short  # noqa: F401
from test_hud import d

SMOKE = Path(__file__).with_name("send_smoke.mjs")
#: the headers a browser sends that the hub judges
PASSED = ("Host", "Origin", "Referer", "Sec-Fetch-Site", "Content-Type", "Accept")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        pass

    def pass_on(self) -> None:
        hub = self.server.rig
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
        headers = {**APPROVER, **{k: self.headers[k] for k in PASSED if self.headers.get(k)}}
        conn = http.client.HTTPConnection(*hub.srv.server_address[:2], timeout=30)
        conn.request(self.command, self.path, body=body, headers=headers)
        answer = conn.getresponse()
        said = answer.read()
        conn.close()
        self.send_response_only(answer.status)
        for name, value in answer.getheaders():
            if name.lower() not in ("content-length", "date"):
                self.send_header(name, value.replace("\r", "").replace("\n", ""))
        self.send_header("Date", formatdate(hub.lab.clock(), usegmt=True))  # the lab's day
        self.send_header("Content-Length", str(len(said)))
        self.end_headers()
        self.wfile.write(said)

    do_GET = pass_on
    do_POST = pass_on


@pytest.fixture
def edge(rig):  # noqa: F811
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "one host has no backup"), d("INV-002", "fail", "x"))
    srv = http.server.ThreadingHTTPServer(("localhost", 0), Handler)
    srv.rig = rig
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    yield f"http://localhost:{srv.server_address[1]}", rig
    srv.shutdown()
    srv.server_close()


def test_the_stand_in_signs_in_and_passes_a_send_on(edge):
    """Without a browser: what the smoke test below asks of the edge is there."""
    base, hub = edge
    with urllib.request.urlopen(f"{base}/app/home.json", timeout=20) as reply:
        assert json.loads(reply.read())["user"] == "operator"
    form = hub.form()
    sent = urllib.request.Request(
        f"{base}/item/dispatch",
        "&".join(f"{k}={v}" for k, v in form.items()).replace("/", "%2F").encode(),
        {"Origin": base, "Content-Type": "application/x-www-form-urlencoded",
         "Accept": "application/json"},
    )  # fmt: skip
    with urllib.request.urlopen(sent, timeout=20) as reply:
        assert json.loads(reply.read())["code"] == "sent"


def test_a_send_from_the_app_and_one_without_scripts(edge):
    base, hub = edge
    node, env = _node()
    run = subprocess.run(
        [node, str(SMOKE), base, AGENT], env=env, capture_output=True, text=True, timeout=180
    )
    assert run.returncode == 0, run.stderr[-3000:]
    got = json.loads(run.stdout)
    if "skip" in got:
        pytest.skip(got["skip"])
    assert got["errors"] == []
    for name in ("step", "app", "form", "page"):
        assert got[name]["wide"] <= 400, name
    assert got["step"]["path"] == "/app/reading" and "What it may do" in got["step"]["text"]
    assert f"{AGENT} is on it" in got["app"]["text"]
    assert "The agent has the job." in got["page"]["text"]
    assert len(hub.queue.asked) == 2
