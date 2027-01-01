# SPDX-License-Identifier: Apache-2.0
"""A loopback HTTPS stand-in for the case-management service's API, with the behaviours the role's
health hook depends on: it refuses a caller with no key, answers the ping and the version to the
key, and can be made to misbehave (an open API, a refused key, another version, an error)."""

from __future__ import annotations

import base64
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from forge_front import LOOPBACK


class Front:
    def __init__(self, chain: str, key: str, workdir: Path, *, api_key: str, version: str,
                 open_api=False, refuse_key=False, ping_status=200, module_listed=True, settings=(), human_name="", reader_keys=None, reader_writes=False, closer_keys=None, users=None, groups=None):  # fmt: skip
        outer = self
        self.api_key, self.version = api_key, version
        self.open_api, self.refuse_key, self.ping_status = open_api, refuse_key, ping_status
        self.requests: list[tuple[str, str | None]] = []
        self.posts: list[tuple[str, str]] = []  # (path, body) of the keyed POSTs
        # the product's module registry (one bundled module, as the real list shows it): settings
        # by name; a mandatory one with no value leaves the module unconfigured, and so disabled
        self.mandatory = list(settings)
        self.module_listed = module_listed
        self.human_name = human_name
        self.module_id = 7
        self.module_active = False
        self.settings: dict = {}
        # the administration model the read-only accounts need: groups by id, users by login
        # ({id, svc, active, groups}), the keys that belong to a reader (key -> login), and the
        # case-access calls seen
        self.groups: dict[int, dict] = dict(groups or {})
        self.users: dict[str, dict] = dict(users or {})
        self.reader_keys = dict(reader_keys or {})
        self.reader_writes = reader_writes
        # a closer's key (key -> login), and how its empty alert and its delete are answered: the
        # product's 400 (may write, the empty alert is rejected) and 403 (may not delete)
        self.closer_keys = dict(closer_keys or {})
        self.closer_add, self.closer_delete = 400, 403
        self.case_access: list[tuple[int, dict]] = []
        # how many alerts the alert list reports to the administrator, and to a reader (None = as many)
        self.alerts, self.reader_alerts = 4, None

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                auth = self.headers.get("Authorization")
                outer.requests.append((self.path, auth))
                if self.path == "/login":
                    return self._send(200, {})
                keyed = auth == f"Bearer {outer.api_key}" and not outer.refuse_key
                reader = outer.reader_keys.get((auth or "").removeprefix("Bearer "))
                if reader and not outer.open_api:
                    if self.path == "/api/versions":
                        return self._send(
                            200, {"status": "success", "data": {"iris_current": outer.version}}
                        )
                    if self.path.startswith("/alerts/filter?"):
                        seen = outer.alerts if outer.reader_alerts is None else outer.reader_alerts
                        return self._send(*outer._ok({"total": seen, "alerts": []}))
                    return self._send(403, {"status": "error", "message": "Permission denied"})
                if (auth or "").removeprefix("Bearer ") in outer.closer_keys:
                    if self.path == "/api/versions":
                        return self._send(
                            200, {"status": "success", "data": {"iris_current": outer.version}}
                        )
                    return self._send(403, {"status": "error", "message": "Permission denied"})
                if not (keyed or outer.open_api):
                    return self._send(401, {"status": "error"})
                admin = outer.admin_get(self.path)
                if admin is not None:
                    return self._send(*admin)
                if self.path == "/manage/modules/list":
                    return self._send(200, {"status": "success", "data": outer.module_list()})
                if self.path == "/manage/users/lookup/login/administrator":
                    return self._send(200, {"status": "success", "data": {"user_id": 1}})
                if self.path == "/api/ping":
                    return self._send(outer.ping_status, {"status": "success", "message": "pong"})
                if self.path == "/api/versions":
                    data = {"iris_current": outer.version}
                    return self._send(200, {"status": "success", "data": data})
                return self._send(404, {})

        def do_POST(handler):
            auth = handler.headers.get("Authorization")
            body = handler.rfile.read(int(handler.headers.get("Content-Length", 0))).decode()
            outer.requests.append((handler.path, auth))
            reader = outer.reader_keys.get((auth or "").removeprefix("Bearer "))
            if reader:
                outer.posts.append((handler.path, body))
                if outer.reader_writes and handler.path == "/alerts/add":
                    return handler._send(400, {"status": "error", "message": "Data error"})
                return handler._send(403, {"status": "error", "message": "Permission denied"})
            if (auth or "").removeprefix("Bearer ") in outer.closer_keys:
                outer.posts.append((handler.path, body))
                code = {"/alerts/add": outer.closer_add, "/alerts/delete/0": outer.closer_delete}
                return handler._send(code.get(handler.path, 403), {"status": "error"})
            if auth != f"Bearer {outer.api_key}":
                return handler._send(401, {"status": "error"})
            outer.posts.append((handler.path, body))
            admin = outer.admin_post(handler.path, body)
            if admin is not None:
                return handler._send(*admin)
            if handler.path == "/manage/modules/add":
                outer.module_listed = True
            elif handler.path.startswith("/manage/modules/set-parameter/"):
                ident = base64.b64decode(handler.path.rsplit("/", 1)[1]).decode()
                mod, name = ident.split("##")
                if int(mod) != outer.module_id or name not in outer.mandatory:
                    return handler._send(400, {"status": "error"})
                outer.settings[name] = json.loads(body)["parameter_value"]
                outer.module_active = outer.module_active and outer.configured()
            elif handler.path == f"/manage/modules/enable/{outer.module_id}":
                outer.module_active = True
            return handler._send(200, {"status": "success", "message": "User updated"})

        H.do_POST = do_POST
        self.httpd = ThreadingHTTPServer((LOOPBACK, 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        (workdir / "front-chain.pem").write_text(chain)
        (workdir / "front.key").write_text(key)
        ctx.load_cert_chain(str(workdir / "front-chain.pem"), str(workdir / "front.key"))
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]

    def _ok(self, data):
        return 200, {"status": "success", "data": data}

    def admin_get(self, path: str):
        """The product's read calls the readers' reconcile makes; None for any other path."""
        if path.startswith("/alerts/filter?"):
            return self._ok({"total": self.alerts, "alerts": []})
        if path == "/manage/groups/list":
            return self._ok([{"group_id": i, **g} for i, g in self.groups.items()])
        if path.startswith("/manage/users/lookup/login/"):
            login = path.rsplit("/", 1)[1]
            if login == "administrator":
                return None  # the one the password step looks up
            u = self.users.get(login)
            return (
                self._ok({"user_id": u["id"]})
                if u
                else (400, {"status": "error", "message": "Invalid login"})
            )
        if path.startswith("/manage/users/") and path.rsplit("/", 1)[1].isdigit():
            for login, u in self.users.items():
                if u["id"] == int(path.rsplit("/", 1)[1]):
                    groups = [
                        {"group_id": g, "group_name": self.groups[g]["group_name"]}
                        for g in u["groups"]
                    ]
                    return self._ok({"user_id": u["id"], "user_login": login, "user_is_service_account": u["svc"],
                                     "user_active": u["active"], "user_groups": groups})  # fmt: skip
        return None

    def admin_post(self, path: str, body: str):
        """The product's write calls the readers' reconcile makes; None for any other path."""
        data = json.loads(body) if body else {}
        if path == "/manage/groups/add":
            gid = max([*self.groups, 4]) + 1
            self.groups[gid] = {
                "group_name": data["group_name"],
                "group_permissions": data["group_permissions"],
            }
            return self._ok({"group_id": gid})
        if path.startswith("/manage/groups/update/"):
            self.groups[int(path.rsplit("/", 1)[1])]["group_permissions"] = data[
                "group_permissions"
            ]
            return self._ok({})
        if path.startswith("/manage/groups/") and path.endswith("/cases-access/update"):
            self.case_access.append((int(path.split("/")[3]), data))
            return self._ok({})
        if path == "/manage/users/add":
            # the product: User() requires password (TypeError, HTTP 500)
            if "user_password" not in data:
                return None
            uid = max([u["id"] for u in self.users.values()] + [1]) + 1
            self.users[data["user_login"]] = {
                "id": uid,
                "svc": data["user_is_service_account"],
                "active": True,
                "groups": [],
            }
            # not user_id, which only the lookup says (UserSchema, 2.4.29)
            return self._ok({"id": uid})
        if path.startswith("/manage/users/") and path.endswith("/groups/update"):
            uid = int(path.split("/")[3])
            for u in self.users.values():
                if u["id"] == uid:
                    u["groups"] = list(data["groups_membership"])
            return self._ok({})
        return None

    def configured(self) -> bool:
        return all(n in self.settings for n in self.mandatory)

    def module_list(self) -> list:
        """The list as the product gives it: an unconfigured module is listed as disabled."""
        if not self.module_listed:
            return []
        if not self.configured():
            self.module_active = False
        config = [{"param_name": n, "mandatory": True} for n in self.mandatory]
        for c in config:
            if c["param_name"] in self.settings:
                c["value"] = self.settings[c["param_name"]]
        return [{"id": self.module_id, "module_human_name": self.human_name, "is_active": self.module_active,
                 "configured": self.configured(), "module_config": config}]  # fmt: skip

    def __enter__(self):
        threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
