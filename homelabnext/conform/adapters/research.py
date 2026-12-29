# SPDX-License-Identifier: Apache-2.0
"""A read-only probe for the provisional ``research`` slot (the shared adapter of modules/research).

The slot has no contract or conformance suite yet, so this is not one: it asks the service the two
things that need no account (the health path answers and says it is running, and the session check
refuses a caller that has not signed in), from the endpoint the registry resolver gives
(``HNX_ENDPOINT_RESEARCH``; no default, no credential, nothing is written). Signing in as the account
is the role's health hook, which holds the secrets; this probe holds none.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from homelabnext.conform.adapters._env import resolve, settings_of

__all__ = ["ResearchProbe", "make"]


class ResearchProbe:
    def __init__(self, base_url: str, timeout: float = 20.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def _get(self, path: str) -> tuple[int, bytes]:
        """The status and body (at most 1 MiB) of a GET; an HTTP error is its status, no body."""
        try:
            resp = urllib.request.urlopen(self._base + path, timeout=self._timeout)
        except urllib.error.HTTPError as err:
            return int(err.code), b""
        with resp:
            return int(resp.status), resp.read(1 << 20)

    def health(self) -> bool:
        """True when ``/api/v1/health`` answers 200 with ``{"status": "ok"}``."""
        status, raw = self._get("/api/v1/health")
        if status != 200:
            return False
        try:
            return json.loads(raw).get("status") == "ok"
        except (ValueError, AttributeError):
            return False

    def refuses_anonymous(self) -> bool:
        """True when ``/auth/check`` answers 401 to a caller with no session (the service is not open)."""
        return self._get("/auth/check")[0] == 401

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None


def make(
    config: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    domain: str | None = None,
    **settings: Any,
) -> ResearchProbe:
    cfg = settings_of("research", config, settings, "timeout")
    ep = resolve(
        "research",
        resolver=resolver,
        domain=domain,
        env_only=resolver is None and domain is None,
        schemes=("http", "https"),
    )
    return ResearchProbe(ep.url, float(cfg.get("timeout", 20.0)))
