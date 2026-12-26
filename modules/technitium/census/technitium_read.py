# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: dns-zone-read
#   kind: tool
#   purpose: List the dns provider's records by name and owner marker for the module census, through a read-only scoped identity (never a write, never a setting).
#   owner: platform
#   trigger: [manual]
#   inputs: "settings as one JSON document on stdin (address, the API's URL, and secret, the reader's token); or the address as the one argument and the token in the environment variable HNX_DNS_READ_TOKEN"
#   outputs: 'one JSON document on stdout, {"dns_records": [{"name": ..., "label": ...}]}'
#   exit:
#     "0": the records were listed
#     "1": refused input or an error from the server (the reason on stderr)
#     "2": usage error
"""The DNS half of the census of labelled kinds (ADR-0040 decision 3, plan step 10).

    python3 -I technitium_read.py < settings.json
    HNX_DNS_READ_TOKEN=... python3 -I technitium_read.py <api-address>

The census asks which records exist and whose each one is.  The answer is the ``dns_records``
list of a host's ``labelled`` block (``homelabnext.modules.census.parse_labelled``): one entry per
record set, named ``<name>/<TYPE>``, with the owner the record's comment marker names
(``hnx-module=<label>``, the managed-record ownership marker the provider keeps).

**The identity is read-only and scoped.**  The token belongs to a user whose only permission is
to view zones; it is on stdin or in the environment, never an argument, and never in a URL.  Whatever the
token could do, :class:`ReadOnly` asks for two endpoints only, ``zones/list`` and
``zones/records/get``: no settings, no export, no write.

**No value leaves.**  Of each record only its name, type and comment are read; the record's data
(an address, a text) is never kept.  A zone's own SOA and NS records with no marker are
``builtin``, as is every unmarked record of a zone the server says is its own (``internal``); any
other record with none is listed with a null label.  When one name and type holds
several records that disagree about their owner, the record set is listed unowned.

A zone the reader's user may not view is left out of the server's list without a word: give the
user view on every zone.  No zones, or an answer with no list in it, is an error.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TOKEN_ENV = "HNX_DNS_READ_TOKEN"
MAX_BYTES = 64 * 1024 * 1024
#: the longest module id a label may name (the census refuses a longer one)
ID_MAX = 64
ENDPOINTS = frozenset({"zones/list", "zones/records/get"})
#: the ownership marker in a record's comment, with whatever word follows it, and what that word
#: may be (a module id or a reserved label)
MARKER_RE = re.compile(r"(?<![\w-])hnx-module=([^\s;,]*)")
OWNER_RE = re.compile(r"(?:hnx:)?[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
NAME_RE = re.compile(r"[A-Za-z0-9*_][A-Za-z0-9._:/@*+=-]{0,252}")
TYPE_RE = re.compile(r"[A-Z][A-Z0-9]{0,15}")
ZONE_RE = re.compile(r"[A-Za-z0-9._-]{1,253}")
OWN_TYPES = frozenset({"SOA", "NS"})


class Refused(Exception):
    """The listing cannot go on: the reason is printed, the exit status is 1."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # type: ignore[override]
        return None


class ReadOnly:
    """The two requests this reader may make.  ``transport`` is ``post(endpoint, form) ->
    parsed body``; the real one is :func:`http_transport`, a test's is a fake."""

    def __init__(self, transport: Any):
        self._post = transport

    def _call(self, endpoint: str, **form: str) -> dict[str, Any]:
        if endpoint not in ENDPOINTS:
            raise Refused(f"{endpoint}: not an endpoint this reader may call")
        doc = self._post(endpoint, form)
        if not isinstance(doc, dict) or doc.get("status") != "ok":
            raise Refused(f"{endpoint}: the server refused it")
        response = doc.get("response")
        if not isinstance(response, dict):
            raise Refused(f"{endpoint}: the answer has no response")
        return response

    def zones(self) -> list[dict[str, Any]]:
        return _listed(self._call("zones/list"), "zones")

    def records(self, zone: str) -> list[dict[str, Any]]:
        answer = self._call("zones/records/get", domain=zone, zone=zone, listZone="true")
        return _listed(answer, "records")


def _listed(response: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """``response[key]``, a list of objects: a missing list is an error, never an empty one."""
    found = response.get(key)
    if not isinstance(found, list) or not all(isinstance(x, dict) for x in found):
        raise Refused(f"the answer has no list of {key}")
    return found


def read_records(reader: ReadOnly) -> list[dict[str, str | None]]:
    """Every record set of every zone as ``{name, label}``."""
    out: dict[str, str | None] = {}
    zones = reader.zones()
    if not zones:
        raise Refused("the server has no zones: nothing to list is an error, never a pass")
    for z in zones:
        zone = str(z.get("name", "")).lower().rstrip(".")
        if not ZONE_RE.fullmatch(zone):
            raise Refused("a zone has no name of the shape this reader lists")
        for rec in reader.records(zone):
            name = str(rec.get("name", "")).lower().rstrip(".")
            rtype = str(rec.get("type", ""))
            key = f"{name}/{rtype}"
            if not NAME_RE.fullmatch(key) or not TYPE_RE.fullmatch(rtype):
                raise Refused(f"zone {zone}: a record has no name and type of the listed shape")
            own = z.get("internal") is True or (name == zone and rtype in OWN_TYPES)
            label = _label(rec.get("comments"), own)
            out[key] = label if out.get(key, label) == label else None
    return [{"name": n, "label": out[n]} for n in sorted(out)]


def _label(comments: Any, zone_own: bool) -> str | None:
    found = set(MARKER_RE.findall(comments)) if isinstance(comments, str) else set()
    if not found:
        return "builtin" if zone_own else None
    if len(found) != 1:
        return None  # two owners: none
    value = found.pop()
    bare = value.removeprefix("hnx:")
    # "builtin" is this reader's word, never a record's: written in a comment it is no owner
    ok = OWNER_RE.fullmatch(value) and len(bare) <= ID_MAX and bare != "builtin"
    return value if ok else None


def _token_may_go_to(base: str) -> bool:
    """https to a named host, or http to a loopback IP literal: the token is in the request."""
    try:
        parts = urllib.parse.urlsplit(base)
        if parts.scheme == "https":
            return bool(parts.hostname)
        return parts.scheme == "http" and ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        return False


def http_transport(base: str, token: str, timeout: float = 30.0) -> Any:
    """``post(endpoint, form)``: a POST with the token in the form, never in the URL; no redirect
    followed; the answer parsed, at most :data:`MAX_BYTES`."""
    if not _token_may_go_to(base):
        raise Refused("the API address must be https, or http to a loopback address")
    # no proxy from the environment: the token goes to the address named alone
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def post(endpoint: str, form: dict[str, str]) -> Any:
        data = urllib.parse.urlencode({**form, "token": token}).encode()
        req = urllib.request.Request(
            f"{base.rstrip('/')}/api/{endpoint}",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise Refused(f"{endpoint}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise Refused(f"{endpoint}: {type(exc).__name__}") from None
        if len(raw) > MAX_BYTES:
            raise Refused(f"{endpoint}: the answer is larger than {MAX_BYTES} bytes")
        try:
            return json.loads(raw)
        except ValueError:
            raise Refused(f"{endpoint}: the answer is not JSON") from None

    return post


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print("usage: technitium_read.py [<api-address>]", file=sys.stderr)
        return 2
    try:
        if len(argv) == 2:
            address, token = argv[1], os.environ.get(TOKEN_ENV, "")
        else:
            cfg = json.loads(sys.stdin.read(1 << 20))
            if not isinstance(cfg, dict):
                raise Refused("settings: not a JSON object")
            address, token = str(cfg.get("address", "")), cfg.get("secret")
        if not isinstance(token, str) or not token:
            raise Refused(f"the reader's token (secret, or {TOKEN_ENV}) is not set")
        result = {"dns_records": read_records(ReadOnly(http_transport(address, token)))}
    except ValueError as exc:
        print(f"dns-zone-read: settings are not JSON ({type(exc).__name__})", file=sys.stderr)
        return 1
    except Refused as exc:
        print(f"dns-zone-read: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
