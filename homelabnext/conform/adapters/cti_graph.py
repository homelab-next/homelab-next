# SPDX-License-Identifier: Apache-2.0
"""The ``cti-graph`` contract on the product of modules/synapse-cortex, stdlib HTTP, read-only.

``make(**config)`` returns a :class:`PlatformGraph`, a
:class:`conformance.protocols.cti_graph.CtiGraph` over the product's query call, the one path it
posts to.  Built from the product's public API documentation and run against a real Synapse Cortex
v2.247.0 (2026-12-29); ``conformance/fakes/cti_graph_api.py`` is its stand-in.

**Read-only.**  Every query is sent with the product's ``readonly`` option.  A reply does not say
that the option was kept, so in every call the adapter first sends a query that writes, with the
same option, and sends the caller's query only when that one is refused as read-only.  The probe
deletes the nodes of a tag nobody makes, so a product that ignored the option would delete
nothing.  Give the adapter an account with no write rule all the same.

**Bounds.**  The row bound goes to the product as ``limit``, one higher than asked, so a longer
answer is known to be cut.  Bytes are counted as the query's reply arrives.  The probe and the
query share one deadline: at it the connection is shut down, whatever it was reading, and leaving
the connection ends the query.

Mapping: a node of the forms ``inet:fqdn``, ``inet:ipv4``, ``inet:ipv6``, ``inet:url``,
``inet:email`` and ``hash:{md5,sha1,sha256}`` is an indicator.  Its labels are every tag that
names TLP in any spelling (:func:`homelabnext.tlp.tag_label`; ``tlp.amber.strict`` is
``amber+strict``), the strictest of them; one that names it and cannot be read is ``red``, and so
is a tag with a ``sighted`` or ``sighting`` part.  A tag property or a node property (``_tlp``)
whose name holds ``tlp`` is a label too.  An indicator's value is the stored one (a domain in its
``xn--`` form), not the product's display form, which is Unicode.  Nothing is kept between calls.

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
import time
from collections.abc import Callable
from typing import Any

from conformance.protocols.cti_graph import (
    MAX_BYTES,
    MAX_VALUE,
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
from homelabnext.conform.adapters._env import optional_credential, resolve
from homelabnext.conform.adapters._pinned import connector, deadline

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
#: the product spells ``amber+strict`` with a dot or an underscore, which is no marker
_STRICT = re.compile(r"amber[._]strict", re.IGNORECASE | re.ASCII)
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
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES:
            raise ValueError(f"max_bytes is 1 to {MAX_BYTES}")
        self._connection, self._prefix, self._shown = connector(
            base_url, credentials=password is not None, ca_file=ca_file, server_name=server_name
        )
        self._user, self._password = user, password
        self._declare(declared_tlp, honour_item_labels)
        self._max_bytes = max_bytes
        self._clock = clock

    def _declare(self, label: str, honour_item_labels: bool) -> None:
        if type(honour_item_labels) is not bool:
            raise ValueError("honour_item_labels is true or false")
        self._declared, self._honour = tlp.parse(label), honour_item_labels

    def __repr__(self) -> str:
        return f"PlatformGraph({self._shown})"

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None

    # -- transport -----------------------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        if not self._user or self._password is None:
            raise CtiGraphError("reading the graph needs an account (user and secret:<name>)")
        word = self._password()
        if not word:
            raise CtiGraphError("no password for the account")
        basic = base64.b64encode(f"{self._user}:{word}".encode()).decode()
        return {"Authorization": f"Basic {basic}", "Content-Type": "application/json"}

    def _messages(self, text: str, opts: dict[str, Any], until: float, most: int):
        """The ``(kind, data)`` messages of one query, as they arrive; :class:`_Cut` at the byte
        or the time bound."""
        body = json.dumps({"query": text, "opts": opts, "stream": "jsonlines"}).encode()
        left = until - self._clock()
        if left <= 0:
            raise _Cut("time")
        headers = self._headers()
        conn = self._connection(left)
        over = None
        try:
            with deadline(conn, left) as over:
                conn.request("POST", self._prefix + QUERY_PATH, body=body, headers=headers)
                reply = conn.getresponse()
                if over.is_set():
                    raise _Cut("time")
                if reply.status != 200:
                    raise CtiGraphError(f"the platform answered HTTP {int(reply.status)}")
                buffer, used = b"", 0
                while True:
                    if self._clock() >= until:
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
                if over.is_set():
                    raise _Cut("time")
                if buffer.strip():
                    yield _message(buffer)
        except TimeoutError:
            raise _Cut("time") from None
        except (OSError, http.client.HTTPException):
            if over is not None and over.is_set():
                raise _Cut("time") from None
            raise CtiGraphError("the platform could not be read") from None

    def _confirm(self, until: float) -> None:
        """Show that the platform refuses a write under ``readonly``, now."""
        try:
            for kind, data in self._messages(PROBE, {"readonly": True}, until, MAX_BYTES):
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
    def _label(self, tags: dict[str, Any], marks: list[Any]) -> str:
        """``marks`` are the values of the node's ``tlp`` properties."""
        if len(tags) + len(marks) > _MAX_TAGS:
            return tlp.Label.RED.value
        split = {t: t.lower().split(".") for t in tags}
        if any(_SIGHTED & set(parts) for parts in split.values()):
            return tlp.Label.RED.value
        carried = []
        for tag, parts in split.items():
            # a tag implies its parents: only the longest of a chain says the label
            longer = any(o != parts and o[: len(parts)] == parts for o in split.values())
            if "tlp" not in tag.lower() or longer:
                continue
            plain = _STRICT.sub("amber+strict", tag)
            found = [tlp.tag_label(plain)]
            spelled = plain.lower().split(".")
            if "tlp" in spelled:
                found.append(tlp.read("+".join(spelled[spelled.index("tlp") + 1 :])))
            carried += [f for f in found if f is not None] or [tlp.Label.RED]
        carried += [
            tlp.read(_STRICT.sub("amber+strict", m) if isinstance(m, str) else m) for m in marks
        ]
        item = {"item": max(carried)} if carried else {}
        return tlp.item_label(self._declared, honour_item_labels=self._honour, **item).value

    def _node(self, data: Any) -> Node | None:
        """The node of one message; None for a value too long to hold."""
        bad = CtiGraphError("a node of the reply is of an unknown shape")
        try:
            (form, raw), info = data
            iden, tags = info["iden"], info["tags"]
            props = info.get("props", {})
            made = props.get(".created", 0)
            marks = [
                value
                for held in (props, *info.get("tagprops", {}).values())
                for name, value in held.items()
                if "tlp" in name.lower()
            ]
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
        type_ = FORM_TYPES.get(form)
        # repr is for reading: a domain's is Unicode, and encoding it again can name another one
        if type_ is not None and isinstance(raw, str):
            shown = raw
        value = shown if isinstance(shown, str) else json.dumps(shown)
        if len(value) > MAX_VALUE:
            return None
        if type_ is not None:
            try:
                value = normalise(type_, value)
            except ValueError:
                type_ = None
        return Node(iden, form, value, type_, made // 1000, self._label(tags, marks))

    # -- the contract --------------------------------------------------------------------------
    def query(self, text: str, *, rows: int = 100, seconds: int = 30) -> Answer:
        check_bounds(text, rows, seconds)
        until = self._clock() + seconds
        self._confirm(until)
        nodes: dict[str, Node] = {}
        got = left_out = 0
        opts = {"readonly": True, "limit": rows + 1, "repr": True}
        try:
            for kind, data in self._messages(text, opts, until, self._max_bytes):
                if kind == "node":
                    got += 1
                    node = self._node(data)
                    if node is None:
                        left_out += 1
                    elif node.id not in nodes:
                        if len(nodes) == rows:
                            return Answer(tuple(nodes.values()), "rows", left_out)
                        nodes[node.id] = node
                elif kind == "err":
                    name = _error_name(data)
                    if name == "IsReadOnly":
                        raise QueryRefused("the query writes")
                    if name == "BadSyntax":
                        raise QueryRefused("the platform could not read the query")
                    raise CtiGraphError("the platform reported an error while it ran the query")
                elif kind == "fini":
                    # the platform stopped at its own limit: there may be more
                    return Answer(tuple(nodes.values()), "rows" if got > rows else None, left_out)
        except _Cut as cut:
            return Answer(tuple(nodes.values()), str(cut), left_out)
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
    """The adapter on a fresh loopback instance of the stand-in API
    (``conformance.fakes.cti_graph_api``), with that stand-in's seeding hooks, stopped when the
    harness closes the subject."""
    try:
        from conformance.fakes.cti_graph_api import RecordedGraph
    except ImportError as exc:  # checkout-only: conformance/fakes is not in the wheel
        raise ValueError("the recorded cti-graph fake needs a source checkout") from exc
    return RecordedGraph(**settings)
