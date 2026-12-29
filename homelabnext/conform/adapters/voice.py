# SPDX-License-Identifier: Apache-2.0
"""A probe for the provisional ``voice`` slot (the shared adapter of modules/parley).

The slot has no contract or conformance suite yet, so this is not one: it asks the page's
listener the one thing the role's health hook asks (``GET /health`` answers ``{"status": "ok"}``),
from the endpoint the registry resolver gives (``HNX_ENDPOINT_VOICE``; no default, no credential,
nothing is written, no sign-on is involved: the probe never reaches the page or the socket).
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from homelabnext._http import no_redirect_urlopen, read_bounded
from homelabnext.conform.adapters._env import resolve, settings_of

__all__ = ["VoiceProbe", "make"]


class VoiceProbe:
    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def health(self) -> bool:
        req = urllib.request.Request(self._base + "/health", headers={"Accept": "application/json"})
        with no_redirect_urlopen(req, timeout=self._timeout) as resp:
            doc = json.loads(read_bounded(resp))
        return isinstance(doc, dict) and doc.get("status") == "ok"

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None


def make(
    config: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    domain: str | None = None,
    **settings: Any,
) -> VoiceProbe:
    cfg = settings_of("voice", config, settings, "timeout")
    ep = resolve(
        "voice",
        resolver=resolver,
        domain=domain,
        env_only=resolver is None and domain is None,
        schemes=("http", "https"),
    )
    return VoiceProbe(ep.url, float(cfg.get("timeout", 10.0)))
