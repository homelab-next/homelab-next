# SPDX-License-Identifier: Apache-2.0
"""Version probes for the defence graph: what a service says it is running, where that is one
cheap unauthenticated GET.

A probe is site data (``version_probes`` of the defence-graph inputs): ``{asset_id, service, url,
json | regex | header}``.  ``json`` is a dotted path into a JSON reply, ``regex`` a pattern with one
group over the reply text, ``header`` a response header's name.  No credential is ever sent, a
redirect is not followed, the reply is read up to a bound, and a probe that fails in any way
yields no version: the build then falls back to the declared version and says so in
``version_source``.  The address comes from the site's inputs, never from this code.

``software_inventory`` in the inputs adds rows instead of one version: ``{asset_id, item, url,
product, version, key}``, where ``url`` answers a Prometheus instant query and ``product``,
``version`` and ``key`` name series labels.  Each series is one installed thing of the asset
(a program, a browser extension); the rows stand where the item's version-less row stood.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

__all__ = [
    "check_inventory",
    "check_probes",
    "extract",
    "inventory_rows",
    "run_inventory",
    "run_probes",
]

MAX_BYTES = 256 * 1024
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_-]{0,63}\Z")
# a package manager's version may carry an epoch or a tilde
_PACKAGE_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_~:-]{0,63}\Z")
MAX_INVENTORY = 1000


def check_probes(probes: Any) -> list[str]:
    bad: list[str] = []
    if probes is None:
        return bad
    if not isinstance(probes, Sequence) or isinstance(probes, str):
        return ["version_probes is a list"]
    for i, p in enumerate(probes):
        who = f"version_probes[{i}]"
        if not isinstance(p, Mapping) or not all(p.get(k) for k in ("asset_id", "service", "url")):
            bad.append(f"{who}: asset_id, service and url are required")
            continue
        if not str(p["url"]).startswith(("http://", "https://")):
            bad.append(f"{who}: url is http(s)")
        how = [k for k in ("json", "regex", "header") if p.get(k)]
        if len(how) != 1:
            bad.append(f"{who}: exactly one of json, regex, header")
        if p.get("regex"):
            try:
                if re.compile(str(p["regex"])).groups != 1:
                    bad.append(f"{who}: regex has exactly one group")
            except re.error as exc:
                bad.append(f"{who}: regex: {exc}")
    return bad


def _clean(value: Any) -> str:
    text = str(value).strip().lstrip("vV") if isinstance(value, str | int | float) else ""
    return text if _VERSION.match(text) else ""


def extract(probe: Mapping[str, Any], body: str, headers: Mapping[str, str]) -> str:
    """The version a reply carries, or ``""`` (anything that does not look like a version)."""
    if probe.get("header"):
        want = str(probe["header"]).lower()
        return _clean(next((v for k, v in headers.items() if k.lower() == want), ""))
    if probe.get("regex"):
        m = re.search(str(probe["regex"]), body)
        return _clean(m.group(1)) if m else ""
    try:
        node: Any = json.loads(body)
    except ValueError:
        return ""
    for part in str(probe["json"]).split("."):
        if isinstance(node, Mapping) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return ""
    return _clean(node)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a: Any, **_k: Any) -> None:
        return None


def _fetch(url: str, timeout: float, ca_file: str | None) -> tuple[str, dict[str, str]]:
    handlers: list[Any] = [_NoRedirect(), urllib.request.ProxyHandler({})]
    if url.startswith("https://"):
        ctx = ssl.create_default_context(cafile=ca_file)
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"Accept": "application/json, */*"}, method="GET")
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", "replace"), dict(resp.headers.items())


def run_probes(
    probes: Sequence[Mapping[str, Any]],
    *,
    now: datetime,
    timeout: float = 5.0,
    ca_file: str | None = None,
    fetch: Callable[[str, float, str | None], tuple[str, Mapping[str, str]]] = _fetch,
) -> tuple[dict[tuple[str, str], dict[str, Any]], list[str]]:
    """Every probe's outcome by ``(asset_id, service)`` and one line per probe that failed."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    failed: list[str] = []
    for p in probes:
        key = (str(p["asset_id"]), str(p["service"]))
        try:
            body, headers = fetch(str(p["url"]), timeout, ca_file)
            version = extract(p, body, headers)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            version = ""
            failed.append(f"{key[1]}@{key[0]}: {type(exc).__name__}")
        else:
            if not version:
                failed.append(f"{key[1]}@{key[0]}: the reply carries no version")
        out[key] = {"version": version, "how": str(p.get("how") or "http"), "checked_at": now}
    return out, failed


def check_inventory(specs: Any, exposure: Any) -> list[str]:
    """Every problem of the ``software_inventory`` entries: each extends a declared exposure row."""
    if specs is None:
        return []
    if not isinstance(specs, Sequence) or isinstance(specs, str):
        return ["software_inventory is a list"]
    declared = [
        (str(e.get("asset_id")), str(e.get("item") or e.get("product")))
        for e in exposure or []
        if isinstance(e, Mapping)
    ]
    bad: list[str] = []
    for i, p in enumerate(specs):
        who = f"software_inventory[{i}]"
        need = ("asset_id", "item", "url", "product", "version")
        if not isinstance(p, Mapping) or not all(p.get(k) for k in need):
            bad.append(f"{who}: {', '.join(need)} are required")
            continue
        url = str(p["url"])
        if not url.startswith(("http://", "https://")) or any(c <= " " for c in url):
            bad.append(f"{who}: url is http(s), percent-encoded")
        key = p.get("key", [])
        if not isinstance(key, Sequence) or isinstance(key, str):
            bad.append(f"{who}: key is a list of label names")
        rows = declared.count((str(p["asset_id"]), str(p["item"])))
        if rows != 1:  # the inventory takes reach and login from that one row
            bad.append(
                f"{who}: item {p['item']} on {p['asset_id']} has {rows} exposure rows, not 1"
            )
    return bad


def _label(value: Any) -> str:
    return "".join(c for c in str(value or "") if c.isprintable()).strip()[:160]


def inventory_rows(spec: Mapping[str, Any], body: str) -> list[dict[str, str]]:
    """``{name, product, version}`` per series of a Prometheus instant query reply; ``ValueError``
    when the reply is not one.  A version that does not look like a version is left empty."""
    doc = json.loads(body)
    if not isinstance(doc, Mapping):
        raise ValueError("not a query reply")
    data = doc.get("data")
    result = data.get("result") if isinstance(data, Mapping) else None
    if doc.get("status") != "success" or not isinstance(result, list):
        raise ValueError("not a query reply")
    if len(result) > MAX_INVENTORY:
        raise ValueError("more series than an inventory has")
    keys = [str(k) for k in spec.get("key") or [spec["product"]]]
    out: list[dict[str, str]] = []
    for series in result:
        labels = series.get("metric") if isinstance(series, Mapping) else None
        if not isinstance(labels, Mapping):
            raise ValueError("a series carries no labels")
        product = _label(labels.get(spec["product"]))
        name = "/".join(_label(labels.get(k)) for k in keys)
        if not product or not name.strip("/"):
            continue
        # "7.1.0 (41345)": the build in brackets is not part of the version
        version = (_label(labels.get(spec["version"])).split() or [""])[0].lstrip("vV")
        out.append(
            {
                "name": name,
                "product": product,
                "version": version if _PACKAGE_VERSION.match(version) else "",
            }
        )
    return out


def run_inventory(
    specs: Sequence[Mapping[str, Any]],
    *,
    now: datetime,
    timeout: float = 5.0,
    ca_file: str | None = None,
    fetch: Callable[[str, float, str | None], tuple[str, Mapping[str, str]]] = _fetch,
) -> tuple[list[dict[str, Any]], list[str]]:
    """The installed things every entry's query answers, and one line per entry that gave none
    (its item keeps the declared row, so the graph says ``unknown``, never an empty inventory)."""
    out: list[dict[str, Any]] = []
    failed: list[str] = []
    for p in specs:
        who = f"inventory {p['item']}@{p['asset_id']}"
        try:
            body, _headers = fetch(str(p["url"]), timeout, ca_file)
            rows = inventory_rows(p, body)
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException) as exc:
            failed.append(f"{who}: {type(exc).__name__}")
            continue
        if not rows:
            failed.append(f"{who}: the query answers no series")
        for r in rows:
            out.append(
                {**r, "asset_id": str(p["asset_id"]), "item": str(p["item"]), "checked_at": now}
            )
    return out, failed
