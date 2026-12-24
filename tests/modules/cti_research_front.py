# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the research service's API as the cti-research driver uses it (and, on
``/notify``, for a notify service): the CSRF token, the sign-in form, start, status, report and
terminate. It keeps what it was asked (queries, logins, terminations, alerts), never a credential
value. Beside ``research_front.py``, which holds the account and health surface only."""

from __future__ import annotations

import html
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "csrf-token-for-the-stand-in"


class Front:
    """``users`` name -> password; ``login_status`` answers every sign-in with it (429, 401);
    ``report`` the report payload ``/api/report/<id>`` returns; ``statuses`` the sequence of
    status words the status path walks through (the last one repeats); ``notify_status`` what
    ``/notify`` answers."""

    def __init__(self, users=None, login_status=None, report=None, statuses=("completed",),
                 start_status=200, notify_status=204, library=None, collections=(),
                 resources=None, members=None):  # fmt: skip
        outer = self
        # library: {document id: (text, {collection name: [chunk text, ...]})}
        self.library, self.collections = dict(library or {}), list(collections)
        self.reads: list[str] = []
        # resources: the research's rows (None: no such route); members: {document id: [names]} where
        # a document is in more collections than its chunk page shows
        self.resources, self.members = resources, dict(members or {})
        self.users = dict(users or {"cti": "pw"})
        self.login_status, self.report = login_status, report
        self.statuses, self.start_status, self.notify_status = (
            list(statuses),
            start_status,
            notify_status,
        )
        self.logins = 0
        self.queries: list[str] = []
        self.start_bodies: list[dict] = []
        self.terminated: list[str] = []
        self.alerts: list[dict] = []
        self.polls = 0

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body="", ctype="application/json", cookie=None, location=None):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                if cookie:
                    self.send_header("Set-Cookie", f"session={cookie}; HttpOnly; Path=/")
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(data)

            def _body(self):
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def _session(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "session":
                        return v
                return ""

            def _authed(self):
                if not self._session().startswith("in:"):
                    self._send(401, "{}")
                    return False
                return True

            def do_GET(self):
                if self.path == "/auth/csrf-token":
                    self._send(
                        200, json.dumps({"csrf_token": TOKEN}), cookie=self._session() or "anon"
                    )
                elif self.path.startswith("/api/research/") and self.path.endswith("/status"):
                    if self._authed():
                        i = min(outer.polls, len(outer.statuses) - 1)
                        outer.polls += 1
                        self._send(200, json.dumps({"status": outer.statuses[i], "progress": 10}))
                elif self.path == "/library/api/collections":
                    if self._authed():
                        rows = [
                            {"id": f"c{i}", "name": n, "is_public": p}
                            for i, (n, p) in enumerate(outer.collections)
                        ]
                        self._send(200, json.dumps({"success": True, "collections": rows}))
                elif self.path.startswith("/research/api/resources/"):
                    if self._authed():
                        if outer.resources is None:
                            self._send(404, "{}")
                        else:
                            self._send(200, json.dumps({"resources": outer.resources}))
                elif self.path.startswith(("/library/api/document/", "/library/document/")):
                    if self._authed():
                        self._library()
                elif self.path.startswith("/api/report/"):
                    if self._authed():
                        self._send(200, json.dumps(outer.report))
                else:
                    self.send_error(404)

            def _library(self):
                outer.reads.append(self.path)
                parts = self.path.strip("/").split("/")
                details = len(parts) == 3  # /library/document/<id>
                found = outer.library.get(parts[-1] if details else parts[-2])
                if not found:
                    self._send(404, "{}")
                elif details:
                    ids = {n: f"c{i}" for i, (n, _p) in enumerate(outer.collections)}
                    names = outer.members.get(parts[-1], list(found[1]))
                    links = "".join(
                        f'<a href="/library/collections/{ids.get(n, "gone")}">{html.escape(n)}</a>'
                        for n in names
                    )
                    self._send(200, f"<html>{links}</html>", "text/html")
                elif parts[-1] == "text":
                    self._send(200, json.dumps({"text_content": found[0]}))
                else:
                    page = "<html><h2>Chunks</h2>" + "".join(
                        '<div class="ldr-collection-section"><div class="ldr-collection-header">'
                        f"<h2>{html.escape(name)}</h2><div>n</div></div>"
                        + "".join(
                            f'<div class="ldr-chunk" id="chunk-{i}"><div>meta</div>'
                            f'<div class="ldr-chunk-text">{html.escape(c)}</div><div>e</div></div>'
                            for i, c in enumerate(chunks)
                        )
                        + "</div>"
                        for name, chunks in found[1].items()
                    )
                    self._send(200, page + "</html>", "text/html")

            def do_POST(self):
                raw = self._body()
                if self.path == "/notify":
                    outer.alerts.append(
                        {"body": raw.decode(), "auth": self.headers.get("Authorization", "")}
                    )
                    self._send(outer.notify_status, "")
                elif self.path == "/auth/login":
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
                    outer.logins += 1
                    if form.get("csrf_token") != TOKEN:
                        self._send(400, "bad csrf", "text/plain")
                    elif outer.login_status:
                        self._send(outer.login_status, "refused", "text/html")
                    elif outer.users.get(form.get("username")) == form.get("password"):
                        self._send(
                            302, "", "text/html", cookie="in:" + form["username"], location="/"
                        )
                    else:
                        self._send(401, "wrong", "text/html")
                elif self.path == "/api/start_research":
                    if self._authed():
                        if self.headers.get("X-CSRF-Token") != TOKEN:
                            self._send(400, "bad csrf", "text/plain")
                            return
                        doc = json.loads(raw)
                        outer.start_bodies.append(doc)
                        outer.queries.append(doc["query"])
                        self._send(outer.start_status, json.dumps({"research_id": "r-1"}))
                elif self.path.startswith("/api/terminate/"):
                    if self._authed():
                        outer.terminated.append(self.path.rsplit("/", 1)[1])
                        self._send(200, "{}")
                else:
                    self.send_error(404)

        self._httpd = ThreadingHTTPServer(("localhost", 0), H)

    def __enter__(self):
        threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        return self

    def __exit__(self, *a):
        self._httpd.shutdown()
        self._httpd.server_close()

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"
