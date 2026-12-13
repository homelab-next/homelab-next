# SPDX-License-Identifier: Apache-2.0
"""The loopback page: a typed question in, a plain answer out (ADR-0059 decision 3, the typed
fallback; no audio in this step).

* It binds one loopback address (the settings refuse any other): there is no sign-on of its own
  here, the edge's is a later step's.
* ``GET /`` serves a fixed page, ``/page.js`` and ``/page.css`` its two assets; ``POST /ask`` takes
  ``{"question": "..."}`` (``Content-Type: application/json``, at most 4 KiB, a question of at most
  ``question_chars`` printable characters) and answers ``{"answer": "...", "notes": [...]}``.
* A request whose ``Host`` is not this listener's own address is refused (a name that resolves to
  loopback from another site must not reach it), and so is one whose ``Origin`` is not the page's
  own origin; every answer carries ``Cache-Control: no-store``, ``nosniff`` and a content security
  policy that allows scripts and styles from the page's own origin only (no inline code, no
  image, no frame, no outbound connection).
* Every string the page shows, the model's included, is set as a text node, never as markup. The
  answer is what was said (the speech gate's text, the case read-back first); the detail panel is
  the turn's tool results rendered by code (ADR-0059 decision 11), only when the gate said they are
  on the screen.
* An error answers a fixed phrase and never echoes the request or any server's words. One question
  runs at a time.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext.parley.agent import Parley, plain
from homelabnext.parley.settings import Settings

__all__ = ["MAX_BODY", "make_server"]

MAX_BODY = 4096
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_HTML = b"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>PARLEY</title>
<link rel="stylesheet" href="/page.css"></head>
<body><h1>PARLEY</h1>
<p id="notes"></p>
<form id="ask"><label for="q">Ask about the lab (read only)</label>
<input id="q" type="text" autocomplete="off" maxlength="1000">
<button id="go" type="submit">Ask</button></form>
<p id="status" role="status"></p>
<pre id="answer"></pre>
<h2 id="dh" hidden>Details</h2>
<pre id="details"></pre>
<script src="/page.js"></script></body></html>
"""
_JS = b"""'use strict';
var form = document.getElementById('ask'), box = document.getElementById('q');
var out = document.getElementById('answer'), status = document.getElementById('status');
var notes = document.getElementById('notes');
var details = document.getElementById('details'), dh = document.getElementById('dh');
function show(el, text) { el.textContent = String(text); }
form.addEventListener('submit', function (ev) {
  ev.preventDefault();
  var q = box.value;
  if (!q.trim()) { return; }
  show(status, 'Thinking...'); show(out, ''); show(details, ''); dh.hidden = true;
  fetch('/ask', {method: 'POST', headers: {'Content-Type': 'application/json'},
                 body: JSON.stringify({question: q}), credentials: 'same-origin'})
    .then(function (r) { return r.json(); })
    .then(function (d) {
      show(out, d.answer || d.error || ''); show(status, '');
      show(notes, (d.notes || []).join(' '));
      show(details, d.details || ''); dh.hidden = !d.details;
    })
    .catch(function () { show(status, 'The page could not be reached.'); });
});
"""
_CSS = b"body{font-family:sans-serif;max-width:40em;margin:2em auto;padding:0 1em}#q{width:70%}pre{white-space:pre-wrap}"
_ASSETS = {
    "/": (_HTML, "text/html; charset=utf-8"),
    "/page.js": (_JS, "text/javascript; charset=utf-8"),
    "/page.css": (_CSS, "text/css; charset=utf-8"),
}


def make_server(settings: Settings, parley: Parley) -> ThreadingHTTPServer:
    """The page's listener (not started). ``listen_port`` 0 picks a free port (a test)."""
    lock = threading.Lock()
    limit = settings.limits.question_chars
    holder: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "parley"

        def log_message(self, fmt: str, *args: Any) -> None:  # the request line only, no body
            pass

        def _own_host(self) -> str | None:
            host = self.headers.get("Host", "")
            ip = (
                f"[{settings.listen_host}]" if ":" in settings.listen_host else settings.listen_host
            )
            port = holder["port"]
            return host if host in (f"{ip}:{port}", f"localhost:{port}") else None

        def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, status: int, error: str) -> None:
            self._send(status, json.dumps({"error": error}).encode())

        def do_GET(self) -> None:
            if not self._own_host():
                return self._refuse(403, "refused")
            asset = _ASSETS.get(self.path)
            if asset is None:
                return self._refuse(404, "not found")
            self._send(200, asset[0], asset[1])

        def do_POST(self) -> None:
            host = self._own_host()
            origin = self.headers.get("Origin")
            if not host or (origin is not None and origin != f"http://{host}"):
                return self._refuse(403, "refused")
            if self.path != "/ask":
                return self._refuse(404, "not found")
            if (
                self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                return self._refuse(415, "send JSON")
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._refuse(411, "send a length")
            if not 0 < n <= MAX_BODY:
                return self._refuse(413, "too large")
            try:
                doc = json.loads(self.rfile.read(n))
            except (ValueError, RecursionError):
                return self._refuse(400, "not understood")
            question = (
                doc.get("question") if isinstance(doc, dict) and set(doc) == {"question"} else None
            )
            if not isinstance(question, str) or not question.strip():
                return self._refuse(400, "not understood")
            question = plain(question, limit + 1)
            if len(question) > limit:
                return self._refuse(400, f"a question is at most {limit} characters")
            with lock:
                answer = parley.ask(question)
            doc = {"answer": answer.text, "notes": list(answer.notes)}
            if answer.details:  # what the gate said is on the screen: text only, set as a text node
                doc["details"] = answer.details
            body = json.dumps(doc).encode()
            self._send(200, body)

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = lambda self: self._refuse(
            405, "refused"
        )

    server = ThreadingHTTPServer((settings.listen_host, settings.listen_port), Handler)
    server.daemon_threads = True
    holder["port"] = server.server_address[1]
    return server
