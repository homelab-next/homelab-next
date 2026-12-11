# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the research service's HTTP surface (shared by the research tests): the health
path, the CSRF token, the sign-in form (a 302 and a session cookie for a known account, 401 for a
wrong one), the session check, and sign-up (which creates an account only while it is open). It
keeps what it was asked, never a credential value, in ``paths``."""

from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "csrf-token-for-the-stand-in"


class Server:
    """``users`` the accounts that exist (name -> password); ``health_status`` and ``health_body`` the
    health path's answer; ``login_status`` a status to answer every sign-in with (429: locked);
    ``open_signup`` whether ``/auth/register`` creates an account (closed, it redirects and creates
    nothing, as the product does); ``session_ok`` whether the session check accepts a signed-in
    session."""

    def __init__(
        self,
        users=None,
        health_status=200,
        health_body=None,
        login_status=None,
        open_signup=False,
        session_ok=True,
    ):
        outer = self
        self.users = dict(users or {})
        self.health_status, self.health_body = health_status, health_body
        self.login_status, self.open_signup, self.session_ok = login_status, open_signup, session_ok
        self.paths: list[str] = []
        self.logins = 0
        self.registered: list[str] = []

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

            def _form(self):
                n = int(self.headers.get("Content-Length") or 0)
                return {
                    k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()
                }

            def _session(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "session":
                        return v
                return ""

            def do_GET(self):
                outer.paths.append(self.path)
                if self.path == "/api/v1/health":
                    body = outer.health_body
                    if body is None:
                        body = {"message": "API is running", "status": "ok"}
                    self._send(
                        outer.health_status, body if isinstance(body, str) else json.dumps(body)
                    )
                elif self.path == "/auth/csrf-token":
                    self._send(200, json.dumps({"csrf_token": TOKEN}), cookie="anon")
                elif self.path == "/auth/check":
                    if self._session().startswith("in:") and outer.session_ok:
                        self._send(200, json.dumps({"authenticated": True, "username": "x"}))
                    else:
                        self._send(401, json.dumps({"authenticated": False}))
                else:
                    self.send_error(404)

            def do_POST(self):
                outer.paths.append(self.path)
                form = self._form()
                if self._session() != "anon" or form.get("csrf_token") != TOKEN:
                    self._send(400, "bad csrf", "text/plain")
                elif self.path == "/auth/login":
                    outer.logins += 1
                    if outer.login_status:
                        self._send(outer.login_status, "refused", "text/html")
                    elif outer.users.get(form.get("username")) == form.get("password"):
                        self._send(
                            302, "", "text/html", cookie="in:" + form["username"], location="/"
                        )
                    else:
                        self._send(401, "wrong", "text/html")
                elif self.path == "/auth/register":
                    if (
                        outer.open_signup
                        and form.get("password") == form.get("confirm_password")
                        and form.get("acknowledge") == "true"
                    ):
                        outer.users[form["username"]] = form["password"]
                        outer.registered.append(form["username"])
                    self._send(302, "", "text/html", location="/auth/login")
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
    def addr(self):
        return self._httpd.server_address[:2]
