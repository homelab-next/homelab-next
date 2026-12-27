# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the provider's API the ``cti-graph`` adapter uses.

Made by hand from the product's public API documentation (the query call, its ``readonly``,
``limit`` and ``repr`` options and its stream of ``init``, ``node``, ``err`` and ``fini``
messages), with synthetic values; nothing was recorded from an instance.

It obeys every field of a request: the path and method, the sign-in, ``query``, each of the three
options, and ``stream`` (without ``jsonlines`` the messages have no line breaks).  Without
``repr`` an address is given as its number, as the product stores it.  Its query language is a few
forms of the product's: ``<form>`` lifts the nodes of a form, ``[<form>=<value>]`` adds one, and
``<lift> | delnode`` deletes; anything else is a syntax error.  With ``enforces`` False it ignores
``readonly``, as a release without the option would.  :class:`RecordedGraph` is the adapter on it
with the suite's seeding hooks.
"""

from __future__ import annotations

import base64
import http.server
import ipaddress
import json
import re
import time
from collections.abc import Sequence
from typing import Any

from homelabnext.conform.adapters.cti_graph import PlatformGraph

from ._loopback import LoopbackAPI

__all__ = ["PASSWORD", "USER", "RecordedGraph", "StandInGraph"]

USER, PASSWORD = "reader", "stand-in" * 3
#: indicator type -> the form that holds it
FORMS = {
    "domain": "inet:fqdn",
    "hostname": "inet:fqdn",
    "ip": "inet:ipv4",
    "url": "inet:url",
    "email": "inet:email",
    "md5": "hash:md5",
    "sha1": "hash:sha1",
    "sha256": "hash:sha256",
}
_LIFT = re.compile(r"[a-z][a-z0-9:]*|syn:tag=[a-z0-9._]+")
_ADD = re.compile(r"\[\s*([a-z][a-z0-9:]*)=([^\[\]\s]+)\s*\]")


class StandInGraph(LoopbackAPI):
    """Serves ``POST /api/v1/storm`` on loopback between :meth:`start` and :meth:`stop`."""

    def __init__(self) -> None:
        super().__init__()
        self.nodes: list[tuple[str, str, dict[str, Any]]] = []  # form, value, info
        self.bodies: list[dict[str, Any]] = []
        self.enforces = True
        self.pause = 0.0  # seconds before each node message
        self.other_error = False  # a delete fails for a reason that is not read-only
        self.doubles = False  # give each node twice
        self.break_after: int | None = None  # end a reply after this many nodes, with no fini
        graph = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"null")
                if self.path != "/api/v1/storm" or not graph.signed_in(self.headers):
                    self.send_response(401 if self.path == "/api/v1/storm" else 404)
                    self.end_headers()
                    return
                graph.bodies.append(body)
                self.send_response(200)
                self.end_headers()  # HTTP/1.0: the body ends when the connection closes
                end = b"\n" if body.get("stream") == "jsonlines" else b""
                nodes = 0
                try:
                    for message in graph.run(body["query"], body.get("opts") or {}):
                        if message[0] == "node":
                            if nodes == graph.break_after:
                                return
                            nodes += 1
                            time.sleep(graph.pause)
                        self.wfile.write(json.dumps(message).encode() + end)
                        self.wfile.flush()
                except OSError:  # the reader left
                    pass

            def log_message(self, *a):
                pass

        # the reply is a stream of messages, so the JSON answer of the base class does not do
        self.server.RequestHandlerClass = Handler

    def signed_in(self, headers: Any) -> bool:
        want = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        return headers.get("Authorization") == f"Basic {want}"

    def put(self, form: str, value: str, *, tags: Sequence[str] = ()) -> str:
        iden = f"{len(self.nodes) + 1:064x}"
        info = {"iden": iden, "props": {".created": 1_800_000_000_000 + len(self.nodes)}}
        self.nodes.append((form, value, info))
        self.tag(iden, tags)
        return iden

    def tag(self, iden: str, tags: Sequence[str]) -> None:
        """Replace a node's tags; a tag brings its parents with it, as in the product."""
        chain = {".".join(t.split(".")[:n]) for t in tags for n in range(1, t.count(".") + 2)}
        for _, _, info in self.nodes:
            if info["iden"] == iden:
                info["tags"] = {t: [None, None] for t in sorted(chain)}

    def _packed(self, form: str, value: str, info: dict[str, Any], opts: dict[str, Any]):
        if form != "inet:ipv4":
            return ["node", [[form, value], info]]
        number = int(ipaddress.IPv4Address(value))
        shown = {**info, "repr": value} if opts.get("repr") else info
        return ["node", [[form, number], shown]]

    def run(self, text: str, opts: dict[str, Any]):
        yield ["init", {"text": text}]
        head, _, command = (part.strip() for part in text.partition("|"))
        readonly = bool(opts.get("readonly")) and self.enforces
        add = _ADD.fullmatch(head)
        if not (add or _LIFT.fullmatch(head)) or command not in ("", "delnode"):
            yield ["err", ["BadSyntax", {"mesg": f"cannot read {text}"}]]
            return
        if readonly and (add or command):
            yield ["err", ["IsReadOnly", {"mesg": "not safe for readonly use"}]]
            return
        if add:
            self.put(add.group(1), add.group(2))
            form, value = add.group(1), add.group(2)
        else:
            form, _, value = head.partition("=")
        found = [n for n in self.nodes if n[0] == form and (not value or n[1] == value)]
        if command == "delnode" and self.other_error:
            yield ["err", ["StormRuntimeError", {"mesg": "something else"}]]
            return
        if command == "delnode":
            self.nodes = [n for n in self.nodes if n not in found]
            found = []
        if self.doubles:
            found = [n for n in found for _ in range(2)]
        found = found[: opts.get("limit")]
        for node in found:
            yield self._packed(*node, opts)
        yield ["fini", {"count": len(found)}]


class RecordedGraph(PlatformGraph):
    """The adapter on a stand-in of its own, with the seeding hooks of the in-memory fake."""

    def __init__(self, **settings: Any) -> None:
        self.api = StandInGraph().start()
        super().__init__(self.api.url, user=USER, password=lambda: PASSWORD, **settings)

    def close(self) -> None:
        self.api.stop()

    @staticmethod
    def _tags(labels: Sequence[str], sighted: bool) -> list[str]:
        tags = [t.replace("tlp:", "tlp.").replace("+", ".").replace("-", "_") for t in labels]
        return [*tags, "sighted"] if sighted else tags

    def add(
        self, kind: str, value: str, *, labels: Sequence[str] = (), sighted: bool = False
    ) -> str:
        return self.api.put(FORMS.get(kind, "meta:note"), value, tags=self._tags(labels, sighted))

    def retag(self, ident: str, *, labels: Sequence[str] = (), sighted: bool = False) -> None:
        self.api.tag(ident, self._tags(labels, sighted))

    def declare(self, label: str, *, honour_item_labels: bool = False) -> None:
        self._declare(label, honour_item_labels)

    def select(self, kind: str) -> str:
        return FORMS.get(kind, "meta:note")

    def write_query(self, value: str) -> str:
        return f"[inet:fqdn={value}]"

    def count(self) -> int:
        return len(self.api.nodes)

    def sent(self) -> int:
        return sum(1 for b in self.api.bodies if "readonly.probe" not in b["query"])

    def ignore_readonly(self) -> None:
        self.api.enforces = False

    def limit_bytes(self, limit: int) -> None:
        self._max_bytes = limit

    def slow(self) -> None:
        self.api.pause = 0.3

    def break_midway(self) -> None:
        self.api.break_after = 1

    def errs_otherwise(self) -> None:
        self.api.enforces, self.api.other_error = False, True

    def twice(self) -> None:
        self.api.doubles = True
