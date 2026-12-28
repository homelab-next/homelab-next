#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-server-secrets
#   kind: tool
#   purpose: Initialise and unseal the lab's secret store in server mode with throw-away shares.
#   owner: lab-in-a-box
#   trigger: [script:lab-smoke]
#   inputs: LAB_BIND, LAB_PORT_SECRETS and LAB_SECRETS_DEV_TOKEN; the running store (server-secrets.yml)
#   outputs: one line; no share or token
#   exit:
#     "0": unsealed, with KV v2 at secret/ and the lab's token
#     "1": it could not be unsealed or set up
"""The unseal gate of the lab's server-mode secret store (ADR-0042 decision 6).

On a new store :class:`Gate` initialises it, unseals it (one share short of the threshold first,
which must leave it sealed), mounts KV v2 at ``secret/``, makes the lab's placeholder token, writes
a marker and revokes the initial root token.  Called again after a restart, it requires the store
to have come back sealed, unseals it and reads the marker back.  The shares live in this process's
memory only: they are never written, printed or passed on a command line.  Run by itself it does
the first half, and after a restart of that store nothing can unseal it: remove its volume.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

SHARES, THRESHOLD = 3, 2
MARKER = "secret/data/cold-start"
WAIT_S = 60.0


class GateError(Exception):
    """What went wrong, with no share, token or answer body in it."""


class Gate:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not token:
            raise GateError("LAB_SECRETS_DEV_TOKEN is not set")
        self.url, self.token = url.rstrip("/"), token
        self.clock, self.sleep = clock, sleep
        self.unsealed = 0
        self._keys: list[str] = []
        self._marker = secrets.token_hex(8)
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def _call(
        self, method: str, path: str, body: Any = None, token: str | None = None
    ) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            f"{self.url}/v1/{path}", data=data, headers=headers, method=method
        )
        try:
            with self._open(request, timeout=30) as answer:
                raw = answer.read()
                return answer.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            return exc.code, {}
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise GateError(f"{method} {path}: {type(exc).__name__}") from None

    def _ok(self, method: str, path: str, body: Any = None, token: str | None = None) -> dict:
        status, answer = self._call(method, path, body, token)
        if status not in (200, 204):
            raise GateError(f"{method} {path}: HTTP {status}")
        return answer

    def _until_ok(self, path: str, token: str | None = None) -> None:
        deadline = self.clock() + WAIT_S
        while (status := self._call("GET", path, token=token)[0]) != 200:
            if self.clock() >= deadline:
                raise GateError(f"{path}: still HTTP {status} after {WAIT_S:g} s")
            self.sleep(0.2)

    def _sealed(self) -> bool:
        return self._ok("GET", "sys/seal-status").get("sealed") is not False

    def _unseal(self) -> None:
        for key in self._keys[: THRESHOLD - 1]:
            self._ok("PUT", "sys/unseal", {"key": key})
        if not self._sealed():
            raise GateError(f"unsealed with fewer than {THRESHOLD} shares")
        self._ok("PUT", "sys/unseal", {"key": self._keys[THRESHOLD - 1]})
        if self._sealed():
            raise GateError(f"still sealed after {THRESHOLD} shares")
        self._until_ok("sys/health")

    def __call__(self) -> None:
        status = self._ok("GET", "sys/seal-status")
        if not status.get("initialized"):
            self._first()
        elif not self._keys:
            raise GateError(
                "the store was initialised by an earlier run, whose shares are gone: remove its "
                "volume (make lab-down, or in compose/lab-in-a-box: docker compose --env-file "
                ".env.example -f docker-compose.yml -f server-secrets.yml down --volumes)"
            )
        elif not self._sealed():
            raise GateError("the store did not come back sealed: nothing was tested")
        else:
            self._unseal()
            got = self._ok("GET", MARKER, token=self.token)
            if got.get("data", {}).get("data") != {"marker": self._marker}:
                raise GateError("the marker written before the restart did not read back")
        self.unsealed += 1

    def _first(self) -> None:
        made = self._ok("PUT", "sys/init", {"secret_shares": SHARES, "secret_threshold": THRESHOLD})
        self._keys, root = list(made["keys_base64"]), made["root_token"]
        self._unseal()
        self._ok("POST", "sys/mounts/secret", {"type": "kv", "options": {"version": "2"}}, root)
        self._until_ok("secret/config", root)
        # the lab's clients and its conformance target keep the token they have in dev mode
        self._ok(
            "POST",
            "auth/token/create-orphan",
            {"id": self.token, "policies": ["root"], "no_default_policy": True},
            root,
        )
        self._ok("POST", MARKER, {"data": {"marker": self._marker}}, self.token)
        self._ok("POST", "auth/token/revoke-self", token=root)


def from_environment(environ: Any = os.environ) -> Gate:
    url = f"http://{environ.get('LAB_BIND', '')}:{environ.get('LAB_PORT_SECRETS', '')}"
    return Gate(url, environ.get("LAB_SECRETS_DEV_TOKEN", ""))


def main(argv: list[str] | None = None) -> int:
    if argv if argv is not None else sys.argv[1:]:
        print("usage: server_secrets.py (settings from the environment)", file=sys.stderr)
        return 2
    try:
        from_environment()()
    except GateError as exc:
        print(f"server_secrets: {exc}", file=sys.stderr)
        return 1
    print("server_secrets: initialised and unsealed at the threshold; the root token is revoked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
