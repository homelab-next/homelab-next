# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: dns-zone-read
#   kind: tool
#   purpose: List the dns provider's records by name and owner marker for the module census, through a read-only scoped identity (never a write, never a setting).
#   owner: platform
#   trigger: [manual]
#   inputs: "the API address as the one argument; the reader's session token in the environment variable HNX_DNS_READ_TOKEN"
#   outputs: 'one JSON document on stdout, {"dns_records": [{"name": ..., "label": ...}]}'
#   exit:
#     "0": the records were listed
#     "1": refused input or an error from the server (the reason on stderr)
#     "2": usage error
"""The DNS half of the census of labelled kinds (ADR-0040 decision 3, plan step 10).

    HNX_DNS_READ_TOKEN=... python3 -I technitium_read.py <api-address>

The census asks which records exist and whose each one is.  The answer is the ``dns_records``
list of a host's ``labelled`` block (``homelabnext.modules.census.parse_labelled``): one entry per
record set, named ``<name>/<TYPE>``, with the owner the record's comment marker names
(``hnx-module=<label>``, the managed-record ownership marker the provider keeps).

**The identity is read-only and scoped.**  The token belongs to a user whose only permission is
to view zones; it is in the environment, never an argument, and never in a URL.  Whatever the
token could do, :class:`ReadOnly` asks for two endpoints only, ``zones/list`` and
``zones/records/get``: no settings, no export, no write.

**No value leaves.**  Of each record only its name, type and comment are read; the record's data
(an address, a text) is never kept.  A zone's own SOA and NS records with no marker are
``builtin``; any other record with none is listed with a null label.  When one name and type holds
several records that disagree about their owner, the record set is listed unowned.
"""

from __future__ import annotations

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
ENDPOINTS = frozenset({"zones/list", "zones/records/get"})
#: the ownership marker in a record's comment, and what it may hold (a module id or a reserved label)
MARKER_RE = re.compile(r"(?<![\w-])hnx-module=((?:hnx:)?[a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?![\w:-])")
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
        return list(self._call("zones/list").get("zones", []))

    def records(self, zone: str) -> list[dict[str, Any]]:
        return list(
            self._call("zones/records/get", domain=zone, zone=zone, listZone="true").get(
                "records", []
            )
        )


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
            label = _label(rec.get("comments"), name == zone and rtype in OWN_TYPES)
            out[key] = label if out.get(key, label) == label else None
    return [{"name": n, "label": out[n]} for n in sorted(out)]


def _label(comments: Any, zone_own: bool) -> str | None:
    m = MARKER_RE.search(comments) if isinstance(comments, str) else None
    if m:
        return m.group(1)
    return "builtin" if zone_own else None


def http_transport(base: str, token: str, timeout: float = 30.0) -> Any:
    """``post(endpoint, form)``: a POST with the token in the form, never in the URL; no redirect
    followed; the answer parsed, at most :data:`MAX_BYTES`."""
    if not base.startswith(("http://", "https://")):
        raise Refused("the API address must be an http(s) URL")
    opener = urllib.request.build_opener(_NoRedirect)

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
    if len(argv) != 2:
        print("usage: technitium_read.py <api-address>", file=sys.stderr)
        return 2
    try:
        token = os.environ.get(TOKEN_ENV, "")
        if not token:
            raise Refused(f"{TOKEN_ENV} (the reader's token) is not set")
        result = {"dns_records": read_records(ReadOnly(http_transport(argv[1], token)))}
    except Refused as exc:
        print(f"dns-zone-read: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
