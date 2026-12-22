# SPDX-License-Identifier: Apache-2.0
"""A deny-all front for the loopback ntfy stand-in (``conformance.fakes.ntfy_api.FakeNtfy``), the
way the ``ntfy`` module configures the server: a request without the publisher's bearer token is
refused (403 on a topic, as ntfy answers an anonymous publish under deny-all; 401 for a bad
token), ``/v1/health`` is open, and ``GET /v1/account`` answers the admin's basic-auth sign-in.
The token may read back only the scratch topics (``hnxconf-``, as the module's access list
``publisher:*:wo,publisher:hnxconf-*:rw`` does); it publishes anywhere.  The publish and poll
themselves are the stand-in's, unchanged, so the notify suite runs exactly
as it does against the open stand-in.  With ``subscriber`` it also answers that
account's basic-auth sign-in (role ``user``), lets it read and refuses its publishing.  Shared by
tests/modules/test_ntfy_module.py and
tests/roles/test_ntfy_role.py."""

from __future__ import annotations

import base64
import hmac
import json
from typing import Any

from conformance.fakes.ntfy_api import FakeNtfy

__all__ = ["DenyAllNtfy"]


class DenyAllNtfy(FakeNtfy):
    def __init__(
        self,
        *,
        token: str,
        admin: tuple[str, str],
        subscriber: tuple[str, str] | None = None,
        next_token: str | None = None,
        **kw: Any,
    ):
        # the read-only account the module provisions: it signs in, reads, and may not publish
        self.subscriber = subscriber
        self.subscriber_can_write = False
        self.subscriber_reads: list[str] = []
        self.token = token
        self.next_token = next_token
        self.admin = admin
        self.refused = 0
        self.scratch = "hnxconf-"
        super().__init__(**kw)

    def _handler(self):
        base = super()._handler()
        front = self

        class Handler(base):  # type: ignore[misc, valid-type]
            def _bearer_ok(self) -> bool | None:
                auth = self.headers.get("Authorization") or ""
                if not auth:
                    return None
                return any(
                    hmac.compare_digest(auth, "Bearer " + t)
                    for t in (front.token, front.next_token)
                    if t
                )

            def _refuse(self, ok: bool | None) -> None:
                front.refused += 1
                if ok is None:
                    self._send(403, b'{"code":40301,"error":"forbidden"}')
                else:
                    self._send(401, b'{"code":40101,"error":"unauthorized"}')

            def _signed_in(self, who: tuple[str, str] | None) -> bool:
                if who is None:
                    return False
                want = "Basic " + base64.b64encode(":".join(who).encode()).decode()
                return hmac.compare_digest(self.headers.get("Authorization") or "", want)

            def do_POST(self) -> None:
                if self._signed_in(front.subscriber):
                    if front.subscriber_can_write:
                        super().do_POST()
                        return
                    self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    front.refused += 1
                    self._send(403, b'{"code":40301,"error":"forbidden"}')
                    return
                ok = self._bearer_ok()
                if not ok:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                    self._refuse(ok)
                    return
                super().do_POST()

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/v1/health":
                    super().do_GET()
                    return
                if path == "/v1/account":
                    for who, role in ((front.admin, "admin"), (front.subscriber, "user")):
                        if self._signed_in(who):
                            doc = {"username": who[0], "role": role}
                            self._send(200, json.dumps(doc).encode())
                            return
                    self._send(401, b'{"code":40101,"error":"unauthorized"}')
                    return
                if self._signed_in(front.subscriber):
                    front.subscriber_reads.append(path)
                    super().do_GET()
                    return
                ok = self._bearer_ok()
                if not ok:
                    self._refuse(ok)
                    return
                if not path.lstrip("/").startswith(front.scratch):
                    front.refused += 1  # write-only outside the scratch topics
                    self._send(403, b'{"code":40301,"error":"forbidden"}')
                    return
                super().do_GET()

        return Handler
