# SPDX-License-Identifier: Apache-2.0
"""Version probes for the defence graph: what a service says it is running, where that is one
cheap unauthenticated GET.

A probe is site data (``version_probes`` of the defence-graph inputs): ``{asset_id, service, url,
json | regex | header}``.  ``json`` is a dotted path into a JSON reply, ``regex`` a pattern with one
group over the reply text, ``header`` a response header's name.  No credential is ever sent, a
redirect is not followed, the reply is read up to a bound, and a probe that fails in any way
yields no version: the build then falls back to the declared version and says so in
``version_source``.  The address comes from the site's inputs, never from this code.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

__all__ = ["check_probes", "extract", "run_probes"]

MAX_BYTES = 256 * 1024
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_-]{0,63}\Z")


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
