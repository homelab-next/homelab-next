# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the dataflow service's REST API (shared by the dataflow role tests).

It implements what the role's API script calls, with the behaviours the script depends on: every
route but the sign-in answers 401 without a bearer; the sign-in is a form post; the parameter
provider is fetched and applied through a request that completes on its second look; a context
filled by the provider holds provided parameters with the sensitivity the request gave; the flow
registry client is created, updated and deleted; a flow definition is uploaded as multipart and its
processors start only when the group is set RUNNING; a definition downloads back, with the ids,
positions, bundle versions and default values the service adds by itself; a group's contents are
replaced through a replace request that completes on its second look.  ``https=`` serves
it over TLS with a throwaway certificate that is also its own CA.
"""

from __future__ import annotations

import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def make_pki(directory: Path) -> tuple[Path, Path]:
    """A self-signed certificate for localhost that can also be the trust anchor, and its key."""
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert),
         "-addext", "subjectAltName=DNS:localhost",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
         "-addext", "subjectKeyIdentifier=hash"],
        check=True, capture_output=True,
    )  # fmt: skip
    return cert, key


class Controller:
    def __init__(self, *, user="admin", password="p" * 14, bearer=None, version="2.13.0",
                 https=None, root_id="root-0", allow_anonymous=False):  # fmt: skip
        self.user, self.password, self.bearer = user, password, bearer
        self.version, self.root_id, self.allow_anonymous = version, root_id, allow_anonymous
        self.cluster = {"clustered": False, "connectedToCluster": False}
        self.status = {
            "invalidCount": 0,
            "syncFailureCount": 0,
            "flowFilesQueued": 0,
            "stoppedCount": 0,
        }
        self.providers: dict[str, dict] = {}
        self.contexts: dict[str, dict] = {}
        self.clients: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.requests: dict[str, int] = {}
        self.calls: list[tuple[str, str]] = []
        self.replaces: dict[str, dict] = {}  # open replace requests
        self.replaced: list[dict] = []  # every replace request body received
        self.replace_failure = ""  # set: the next replace requests fail with it, changing nothing
        self.token = "jwt-" + "0123456789abcdef" * 2
        self._n = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, status, doc=None, raw=None):
                body = (
                    raw
                    if raw is not None
                    else (json.dumps(doc).encode() if doc is not None else b"")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _go(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                url = urlsplit(self.path)
                outer.calls.append((method, url.path))
                status, doc = outer.route(method, url.path, parse_qs(url.query), body,
                                          self.headers.get("Authorization"),
                                          self.headers.get("Content-Type", ""))  # fmt: skip
                if isinstance(doc, bytes):
                    self._reply(status, raw=doc)
                elif isinstance(doc, str):
                    self._reply(status, raw=doc.encode())
                else:
                    self._reply(status, doc)

            def do_GET(self):
                self._go("GET")

            def do_POST(self):
                self._go("POST")

            def do_PUT(self):
                self._go("PUT")

            def do_DELETE(self):
                self._go("DELETE")

        self._httpd = ThreadingHTTPServer(("localhost", 0), H)
        self._tmp = None
        if https:
            cert, key = https
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(cert), str(key))
            self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.scheme = "https" if https else "http"

    # -- the routes ---------------------------------------------------------------------------

    def nid(self, prefix="id") -> str:
        self._n += 1
        return f"{prefix}-{self._n}"

    def route(self, method, path, query, body, auth, ctype):
        p = "/" + path.lstrip("/").split("/", 1)[1]  # the first segment is the service's API root
        if p == "/access/token" and method == "POST":
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            if form.get("username") == self.user and form.get("password") == self.password:
                return 201, self.token
            return 401, "Unauthorized"
        valid = [f"Bearer {self.token}"] + ([f"Bearer {self.bearer}"] if self.bearer else [])
        ok = auth in valid
        if not ok and not self.allow_anonymous:
            return 401, "Unauthorized"
        if p == "/flow/about":
            return 200, {"about": {"version": self.version}}
        if p == "/flow/cluster/summary":
            return 200, {"clusterSummary": self.cluster}
        if p == "/flow/status":
            return 200, {"controllerStatus": self.status}
        if p == "/flow/bulletin-board":
            return 200, {"bulletinBoard": {"bulletins": []}}
        doc = json.loads(body) if body and "json" in ctype else None
        # parameter providers
        if p == "/flow/parameter-providers":
            return 200, {"parameterProviders": [self._provider(i) for i in self.providers]}
        if p == "/controller/parameter-providers" and method == "POST":
            i = self.nid("pp")
            self.providers[i] = {"version": 1, "name": doc["component"]["name"],
                                 "properties": dict(doc["component"].get("properties", {}))}  # fmt: skip
            return 201, self._provider(i)
        m = p.removeprefix("/parameter-providers/")
        if p.startswith("/parameter-providers/"):
            i, _, rest = m.partition("/")
            if method == "PUT" and not rest:
                self.providers[i]["properties"].update(doc["component"]["properties"])
                self.providers[i]["version"] += 1
                return 200, self._provider(i)
            if rest == "parameters/fetch-requests":
                return 200, self._provider(i)
            if rest == "apply-parameters-requests" and method == "POST":
                for g in doc["parameterGroupConfigurations"]:
                    self.contexts[g["parameterContextName"]] = {
                        n: {"sensitive": s == "SENSITIVE", "provided": True}
                        for n, s in g["parameterSensitivities"].items()
                    }
                self.requests["r1"] = 0
                return 202, {"request": {"requestId": "r1", "complete": False}}
            if rest.startswith("apply-parameters-requests/"):
                if method == "DELETE":
                    return 200, {}
                self.requests["r1"] += 1
                return 200, {"request": {"requestId": "r1", "complete": self.requests["r1"] > 1}}
        if p == "/flow/parameter-contexts":
            return 200, {"parameterContexts": [
                {"id": "ctx-" + n, "component": {"name": n, "parameters": [
                    {"parameter": {"name": k, **v}} for k, v in params.items()]}}
                for n, params in self.contexts.items()]}  # fmt: skip
        # registry clients
        if p == "/controller/registry-clients":
            if method == "GET":
                return 200, {"registries": [self._client(i) for i in self.clients]}
            i = self.nid("rc")
            self.clients[i] = {"version": 1, "name": doc["component"]["name"],
                               "properties": dict(doc["component"]["properties"])}  # fmt: skip
            return 201, self._client(i)
        if p.startswith("/controller/registry-clients/"):
            i = p.rsplit("/", 1)[1]
            if method == "PUT":
                self.clients[i]["properties"] = dict(doc["component"]["properties"])
                self.clients[i]["version"] += 1
                return 200, self._client(i)
            if method == "DELETE":
                del self.clients[i]
                return 200, {}
        # process groups
        if p == "/flow/process-groups/root":
            return 200, {"processGroupFlow": {"id": self.root_id}}
        if p.startswith("/flow/process-groups/") and p.endswith("/controller-services"):
            g = self.groups[p.split("/")[3]]
            if method == "PUT":
                g["svc_calls"] = g.get("svc_calls", 0) + 1
                for sv in g["services"]:
                    if not sv.get("invalid"):
                        sv["state"] = "ENABLING" if sv.get("slow") else doc["state"]
                return 200, {}
            for sv in g["services"]:  # a slow one is ENABLED on the poll after it was asked
                if sv["state"] == "ENABLING":
                    sv["state"] = "ENABLED"
            return 200, {"controllerServices": [
                {"id": sv["id"], "component": {"name": sv["name"], "state": sv["state"]}}
                for sv in g["services"]]}  # fmt: skip
        if p.startswith("/flow/process-groups/"):
            gid = p.rsplit("/", 1)[1]
            if method == "PUT":
                for pr in self.groups[gid]["processors"]:
                    if pr["state"] != "DISABLED":
                        pr["state"] = "RUNNING" if self._can_run(gid, doc["state"]) else "STOPPED"
                return 200, {}
            if gid == self.root_id:
                return 200, {
                    "processGroupFlow": {
                        "flow": {
                            "processGroups": [
                                {"id": i, "component": {"name": g["name"]}}
                                for i, g in self.groups.items()
                            ]
                        }
                    }
                }
            return 200, {
                "processGroupFlow": {
                    "flow": {
                        "processors": [
                            {"component": {"state": pr["state"]}}
                            for pr in self.groups[gid]["processors"]
                        ]
                    }
                }
            }
        if p == f"/process-groups/{self.root_id}/process-groups/upload":
            fields = _multipart(body, ctype)
            flow = json.loads(fields["file"])
            gid = self.nid("pg")
            self.groups[gid] = {"name": fields["groupName"], "definition": fields["file"].encode(),
                                "context": None, "version": 0,
                                "services": [dict(sv, id=self.nid("cs"), state="DISABLED") for sv in
                                             flow["flowContents"].get("controllerServices", [])],
                                "processors": [{"state": "STOPPED"} for _ in
                                               flow["flowContents"]["processors"]]}  # fmt: skip
            return 201, {"id": gid}
        if p.startswith("/process-groups/replace-requests/"):
            rid = p.rsplit("/", 1)[1]
            if method == "DELETE":
                del self.replaces[rid]
                return 200, {}
            return 200, self._replace_status(rid)
        if p.startswith("/process-groups/") and p.endswith("/replace-requests"):
            gid = p.split("/")[2]
            if doc["processGroupRevision"]["version"] != self.groups[gid]["version"]:
                return 409, "stale revision"
            self.replaced.append(doc)
            rid = self.nid("rr")
            self.replaces[rid] = {"group": gid, "doc": doc["versionedFlowSnapshot"], "polls": 0}
            return 200, {"request": {"requestId": rid, "complete": False}}
        if p.startswith("/process-groups/") and p.count("/") == 2:
            gid = p.rsplit("/", 1)[1]
            g = self.groups[gid]
            if method == "PUT":
                if doc["revision"]["version"] != g["version"]:
                    return 409, "stale revision"
                if any(pr["state"] == "RUNNING" for pr in g["processors"]):
                    return 409, "group is running"
                cid = doc["component"]["parameterContext"]["id"]
                g["context"] = cid.removeprefix("ctx-")
                g["version"] += 1
            ctx = (
                {"id": "ctx-" + g["context"], "component": {"name": g["context"]}}
                if g["context"]
                else None
            )
            states = [pr["state"] for pr in g["processors"]]
            queued = {"aggregateSnapshot": {"flowFilesQueued": g.get("queued", 0)}}
            return 200, {"revision": {"version": g["version"]}, "status": queued,
                         "runningCount": states.count("RUNNING"),
                         "stoppedCount": states.count("STOPPED"), "invalidCount": 0,
                         "component": {"id": gid, "parameterContext": ctx,
                                       "position": {"x": 40.0, "y": 8.0}}}  # fmt: skip
        if p.startswith("/process-groups/") and p.endswith("/download"):
            return 200, _as_downloaded(self.groups[p.split("/")[2]])
        return 404, "not found"

    def _replace_status(self, rid):
        req = self.replaces[rid]
        req["polls"] += 1
        out = {"requestId": rid, "complete": req["polls"] > 1}
        if out["complete"] and self.replace_failure:
            out["failureReason"] = self.replace_failure
        elif out["complete"]:
            g, root = self.groups[req["group"]], req["doc"]["flowContents"]
            old = [pr["state"] for pr in g["processors"]]
            g["definition"] = json.dumps(req["doc"]).encode()
            g["name"] = root["name"]  # the service takes the name and the context from the snapshot
            g["context"] = root.get("parameterContextName")
            g["version"] += 1
            g["processors"] = [{"state": old[i] if i < len(old) else "STOPPED"}
                               for i in range(len(root["processors"]))]  # fmt: skip
        return {"request": out}

    def _can_run(self, gid, state):
        """A group starts only when it is bound to a context and every controller service is ENABLED
        (the service's own refusal otherwise: the processors stay stopped)."""
        g = self.groups[gid]
        needs = json.loads(g["definition"])["flowContents"].get("requiresContext", False)
        return (state == "RUNNING" and (g.get("context") is not None or not needs)
                and all(sv["state"] == "ENABLED" for sv in g.get("services", [])))  # fmt: skip

    def _provider(self, i):
        v = self.providers[i]
        return {"id": i, "revision": {"version": v["version"]},
                "component": {"name": v["name"], "properties": v["properties"]}}  # fmt: skip

    def _client(self, i):
        v = self.clients[i]
        return {"id": i, "revision": {"version": v["version"]},
                "component": {"name": v["name"], "properties": v["properties"]}}  # fmt: skip

    # -- life ---------------------------------------------------------------------------------

    def __enter__(self):
        threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        return self

    def __exit__(self, *a):
        self._httpd.shutdown()
        self._httpd.server_close()

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"{self.scheme}://localhost:{self.port}"


def _multipart(body: bytes, ctype: str) -> dict[str, str]:
    boundary = ctype.split("boundary=", 1)[1].encode()
    out = {}
    for part in body.split(b"--" + boundary):
        if b"Content-Disposition" not in part:
            continue
        head, _, value = part.partition(b"\r\n\r\n")
        name = head.split(b'name="', 1)[1].split(b'"', 1)[0].decode()
        out[name] = value.removesuffix(b"\r\n").decode()
    return out


def _as_downloaded(group) -> bytes:
    """The definition as the service gives it back: the same flow, dressed in what it adds."""
    doc = json.loads(group["definition"])
    root = doc.get("flowContents")
    if root is None:
        return group["definition"]
    root["position"] = {"x": 40.0, "y": 8.0}
    root["instanceIdentifier"] = "instance-of-" + group["name"]
    if group.get("context"):
        root["parameterContextName"] = group["context"]
    for kind in ("processors", "controllerServices"):
        for i, part in enumerate(root.get(kind, [])):
            part["instanceIdentifier"] = f"instance-{kind}-{i}"
            part["position"] = {"x": 1.0 + i, "y": 2.0}
            if "bundle" in part:
                part["bundle"]["version"] = "9.9.9"
            if "properties" in part:
                part["properties"]["Filled By The Service"] = "default"
            if kind == "controllerServices":
                part["scheduledState"] = "ENABLED"
            if "controllerServiceApis" in part:
                part["controllerServiceApis"] = [{"type": "org.example.Pool"}]
        root.get(kind, []).reverse()  # the order of components is not kept
    for part in root.get("funnels", []):  # a funnel has no name, and a connection calls it "Funnel"
        part.pop("name", None)
        for conn in root.get("connections", []):
            for end in (conn["source"], conn["destination"]):
                if end["id"] == part["identifier"]:
                    end["name"] = "Funnel"
    return json.dumps(doc, sort_keys=True).encode()


def smoke_definition(processors=3) -> str:
    return json.dumps({"flowContents": {"name": "hnx-smoke", "processors": [{}] * processors}})


def flow_definition(name="feed", *, services=(), requires_context=True, processors=2) -> str:
    """A flow that needs its parameter context bound and its controller services enabled to run."""
    return json.dumps({"flowContents": {
        "name": name, "processors": [{}] * processors, "requiresContext": requires_context,
        "controllerServices": [dict(sv) for sv in services]}})  # fmt: skip
