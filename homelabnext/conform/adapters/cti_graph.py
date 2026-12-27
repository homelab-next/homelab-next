# SPDX-License-Identifier: Apache-2.0
"""The ``cti-graph`` contract on the product of modules/synapse-cortex, stdlib HTTP, read-only.

``make(**config)`` returns a :class:`PlatformGraph`, a
:class:`conformance.protocols.cti_graph.CtiGraph` over the product's query call, the one path it
posts to.  Built from the product's public API documentation;
``conformance/fakes/cti_graph_api.py`` is the hand-made stand-in of it.

**Read-only.**  Every query is sent with the product's ``readonly`` option.  A reply does not say
that the option was kept, so in every call the adapter first sends a query that writes, with the
same option, and sends the caller's query only when that one is refused as read-only.  The probe
deletes the nodes of a tag nobody makes, so a product that ignored the option would delete
nothing.  Give the adapter an account with no write rule all the same.

**Bounds.**  The row bound goes to the product as ``limit``, one higher than asked, so a longer
answer is known to be cut.  Bytes and time are counted as the reply arrives, over the query (the
probe has its share of the time); leaving the connection ends the query.  Time is checked between
reads, so a platform that falls silent can take up to twice ``seconds``.

Mapping: a node of the forms ``inet:fqdn``, ``inet:ipv4``, ``inet:ipv6``, ``inet:url``,
``inet:email`` and ``hash:{md5,sha1,sha256}`` is an indicator.  Its labels are its ``tlp.`` tags
(``tlp.amber.strict`` is ``amber+strict``); a tag with a ``sighted`` or ``sighting`` part makes it
``red``.  Nothing is kept between calls.

Settings: ``base_url`` (else ``HNX_ENDPOINT_GRAPH_STORE``, the module's one row; never a
default), ``user``, ``credential`` (``secret:<name>``, the password, read from
``HNX_SECRET_<NAME>`` at every request), ``ca_file`` and ``server_name`` (the service's own
certificate and the name it carries), ``declared_tlp`` (``red``), ``honour_item_labels`` (false),
``max_bytes``.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

from conformance.protocols.cti_graph import (
    MAX_BYTES,
    Answer,
    CtiGraphError,
    GraphExport,
    Node,
    QueryRefused,
    ReadOnlyUnconfirmed,
    check_bounds,
    export_of,
)
from conformance.protocols.threat_intel import normalise
from homelabnext import tlp
from homelabnext._http import check_plaintext
from homelabnext.conform.adapters._env import optional_credential, resolve

__all__ = ["PlatformGraph", "make", "make_recorded"]

QUERY_PATH = "/api/v1/storm"
#: a write that changes nothing where it is not refused: no node has this tag
PROBE = "syn:tag=hnx.readonly.probe | delnode"
FORM_TYPES = {
    "inet:fqdn": "domain",
    "inet:ipv4": "ip",
    "inet:ipv6": "ip",
    "inet:url": "url",
    "inet:email": "email",
    "hash:md5": "md5",
    "hash:sha1": "sha1",
    "hash:sha256": "sha256",
}
_SIGHTED = frozenset({"sighted", "sighting"})
_FORM = re.compile(r"[a-z][a-z0-9_:.-]{0,127}")
_IDEN = re.compile(r"[0-9a-f]{32,64}")
_SECRET_REF = re.compile(r"secret:[a-z0-9][a-z0-9/_.-]{0,127}")
_MAX_VALUE = 2048
_MAX_TAGS = 1000


class _Cut(Exception):
    """A bound of this call was reached while the reply was read."""


class PlatformGraph:
    """A read-only ``CtiGraph`` on one instance of the platform."""

    features = frozenset()

    def __init__(
        self,
        base_url: str,
        *,
        user: str | None = None,
        password: Callable[[], str] | None = None,
        ca_file: str | None = None,
        server_name: str | None = None,
        declared_tlp: str = "red",
        honour_item_labels: bool = False,
        max_bytes: int = MAX_BYTES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES:
            raise ValueError(f"max_bytes is 1 to {MAX_BYTES}")
        check_plaintext(base_url, credentials=password is not None, allow_plaintext=False)
        self._scheme, self._host = parts.scheme, parts.hostname
        self._port = parts.port or (443 if parts.scheme == "https" else 80)
        self._prefix = parts.path.rstrip("/")
        self._user, self._password = user, password
        self._ctx = None
        if parts.scheme == "https":
            self._ctx = ssl.create_default_context(cafile=ca_file)
            # the service's own certificate is a leaf: a partial chain is the whole check
            self._ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
        self._server_name = server_name or parts.hostname
        self._declare(declared_tlp, honour_item_labels)
        self._max_bytes = max_bytes
        self._clock = clock

    def _declare(self, label: str, honour_item_labels: bool) -> None:
        if type(honour_item_labels) is not bool:
            raise ValueError("honour_item_labels is true or false")
        self._declared, self._honour = tlp.parse(label), honour_item_labels

    def __repr__(self) -> str:
        return f"PlatformGraph({self._scheme}://{self._host}:{self._port})"

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None

    # -- transport -----------------------------------------------------------------------------
    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        if self._ctx is None:
            return http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        ctx, name = self._ctx, self._server_name

        class Named(http.client.HTTPSConnection):
            def connect(self) -> None:  # the name checked is the certificate's, not the address
                sock = socket.create_connection((self.host, self.port), self.timeout)
                self.sock = ctx.wrap_socket(sock, server_hostname=name)

        return Named(self._host, self._port, timeout=timeout)

    def _headers(self) -> dict[str, str]:
        if not self._user or self._password is None:
            raise CtiGraphError("reading the graph needs an account (user and secret:<name>)")
        word = self._password()
        if not word:
            raise CtiGraphError("no password for the account")
        basic = base64.b64encode(f"{self._user}:{word}".encode()).decode()
        return {"Authorization": f"Basic {basic}", "Content-Type": "application/json"}

    def _messages(self, text: str, opts: dict[str, Any], deadline: float, most: int):
        """The ``(kind, data)`` messages of one query, as they arrive; :class:`_Cut` at the byte
        or the time bound."""
        body = json.dumps({"query": text, "opts": opts, "stream": "jsonlines"}).encode()
        left = deadline - self._clock()
        if left <= 0:
            raise _Cut("time")
        conn = self._connection(left)
        try:
            conn.request("POST", self._prefix + QUERY_PATH, body=body, headers=self._headers())
            reply = conn.getresponse()
            if reply.status != 200:
                raise CtiGraphError(f"the platform answered HTTP {int(reply.status)}")
            buffer, used = b"", 0
            while True:
                if self._clock() >= deadline:
                    raise _Cut("time")
                chunk = reply.read1(65536)
                if not chunk:
                    break
                *lines, buffer = (buffer + chunk).split(b"\n")
                for line in lines:
                    used += len(line) + 1
                    if used > most:
                        raise _Cut("bytes")
                    if line.strip():
                        yield _message(line)
                if used + len(buffer) > most:
                    raise _Cut("bytes")
            if buffer.strip():
                yield _message(buffer)
        except TimeoutError:
            raise _Cut("time") from None
        except (OSError, http.client.HTTPException):
            raise CtiGraphError("the platform could not be read") from None
        finally:
            conn.close()

    def _confirm(self, deadline: float) -> None:
        """Show that the platform refuses a write under ``readonly``, now."""
        try:
            for kind, data in self._messages(PROBE, {"readonly": True}, deadline, MAX_BYTES):
                if kind == "err":
                    if _error_name(data) == "IsReadOnly":
                        return
                    break
                if kind == "fini":
                    break
        except _Cut:
            pass
        raise ReadOnlyUnconfirmed("the platform did not refuse a write under readonly")

    # -- records -------------------------------------------------------------------------------
    def _label(self, tags: dict[str, Any]) -> str:
        if len(tags) > _MAX_TAGS:
            return tlp.Label.RED.value
        split = [t.split(".") for t in tags]
        if any(_SIGHTED & set(parts) for parts in split):
            return tlp.Label.RED.value
        carried = []
        for parts in split:
            # a tag implies its parents: only the longest of a chain says the label
            if "tlp" not in parts or any(o != parts and o[: len(parts)] == parts for o in split):
                continue
            carried.append(tlp.read("+".join(parts[parts.index("tlp") + 1 :])))
        item = {"item": max(carried)} if carried else {}
        return tlp.item_label(self._declared, honour_item_labels=self._honour, **item).value

    def _node(self, data: Any) -> Node:
        bad = CtiGraphError("a node of the reply is of an unknown shape")
        try:
            (form, raw), info = data
            iden, tags = info["iden"], info["tags"]
            made = info.get("props", {}).get(".created", 0)
            shown = info.get("repr", raw)
        except (TypeError, ValueError, KeyError, AttributeError):
            raise bad from None
        if not (
            isinstance(form, str)
            and _FORM.fullmatch(form)
            and isinstance(iden, str)
            and _IDEN.fullmatch(iden)
            and isinstance(tags, dict)
            and all(isinstance(t, str) for t in tags)
            and type(made) is int
            and 0 <= made < 10**14
        ):
            raise bad
        value = shown if isinstance(shown, str) else json.dumps(shown)
        if len(value) > _MAX_VALUE:
            raise bad
        type_ = FORM_TYPES.get(form)
        if type_ is not None:
            try:
                value = normalise(type_, value)
            except ValueError:
                type_ = None
        return Node(iden, form, value, type_, made // 1000, self._label(tags))

    # -- the contract --------------------------------------------------------------------------
    def query(self, text: str, *, rows: int = 100, seconds: int = 30) -> Answer:
        check_bounds(text, rows, seconds)
        deadline = self._clock() + seconds
        self._confirm(deadline)
        nodes: list[Node] = []
        opts = {"readonly": True, "limit": rows + 1, "repr": True}
        try:
            for kind, data in self._messages(text, opts, deadline, self._max_bytes):
                if kind == "node":
                    if len(nodes) == rows:
                        return Answer(tuple(nodes), "rows")
                    nodes.append(self._node(data))
                elif kind == "err":
                    name = _error_name(data)
                    if name == "IsReadOnly":
                        raise QueryRefused("the query writes")
                    if name == "BadSyntax":
                        raise QueryRefused("the platform could not read the query")
                    raise CtiGraphError("the platform reported an error while it ran the query")
                elif kind == "fini":
                    return Answer(tuple(nodes))
        except _Cut as cut:
            return Answer(tuple(nodes), str(cut))
        raise CtiGraphError("the platform's reply ended before the query did")

    def export_stix(self, text: str, *, rows: int = 100, seconds: int = 30) -> GraphExport:
        return export_of(self.query(text, rows=rows, seconds=seconds))


def _message(line: bytes) -> tuple[str, Any]:
    try:
        kind, data = json.loads(line)
        if not isinstance(kind, str):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise CtiGraphError("the platform's reply is not a stream of messages") from None
    return kind, data


def _error_name(data: Any) -> str:
    name = data[0] if isinstance(data, list) and data else None
    return name if isinstance(name, str) else ""


def make(
    config: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    domain: str | None = None,
    **settings: Any,
) -> PlatformGraph:
    """A :class:`PlatformGraph` from the settings in the module doc (``recorded_fake: true``: on a
    fresh loopback stand-in, for the target file and the tests)."""
    cfg = {**(config or {}), **settings}
    if cfg.pop("recorded_fake", False):
        return make_recorded(**cfg)
    known = {"base_url", "user", "credential", "ca_file", "server_name", "declared_tlp",
             "honour_item_labels", "max_bytes"}  # fmt: skip
    unknown = sorted(set(cfg) - known)
    if unknown:
        raise ValueError(f"cti-graph adapter: unknown setting(s) {', '.join(unknown)}")
    base = cfg.pop("base_url", None)
    if not base:
        base = resolve(
            "graph-store",
            resolver=resolver,
            domain=domain,
            env_only=resolver is None and domain is None,
            schemes=("https",),
        ).url
    password = optional_credential(cfg.pop("credential", None), _SECRET_REF)
    return PlatformGraph(base, password=password, **cfg)


def make_recorded(**settings: Any) -> PlatformGraph:
    """The adapter on a fresh loopback instance of the hand-made API
    (``conformance.fakes.cti_graph_api``), with that stand-in's seeding hooks, stopped when the
    harness closes the subject."""
    try:
        from conformance.fakes.cti_graph_api import RecordedGraph
    except ImportError as exc:  # checkout-only: conformance/fakes is not in the wheel
        raise ValueError("the recorded cti-graph fake needs a source checkout") from exc
    return RecordedGraph(**settings)
