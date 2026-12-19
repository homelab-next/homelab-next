# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the research service's API as the cti-research driver uses it (and, on
``/notify``, for a notify service): the CSRF token, the sign-in form, start, status, report and
terminate. It keeps what it was asked (queries, logins, terminations, alerts), never a credential
value. Beside ``research_front.py``, which holds the account and health surface only."""

from __future__ import annotations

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
                 start_status=200, notify_status=204):  # fmt: skip
        outer = self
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
                elif self.path.startswith("/api/report/"):
                    if self._authed():
                        self._send(200, json.dumps(outer.report))
                else:
                    self.send_error(404)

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
