# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: keycloak-read
#   kind: tool
#   purpose: List the realm's SSO clients by name and owner label for the module census, through a read-only scoped identity (never a secret, never a write).
#   owner: platform
#   trigger: [manual]
#   inputs: "settings as one JSON document on stdin (address, port, server_name, cafile, realm, client_id and the client's secret; or no client_id and a bearer token in the environment variable HNX_IDP_READ_TOKEN)"
#   outputs: 'one JSON document on stdout, {"sso_clients": [{"name": ..., "label": ...}]}'
#   exit:
#     "0": the clients were listed
#     "1": refused input or an error from the IdP (the reason on stderr)
#     "2": usage error
"""The IdP half of the census of labelled kinds (ADR-0040 decision 3, plan step 10).

    python3 -I keycloak_read.py < settings.json

The census asks which SSO clients exist and whose each one is.  The answer is the ``sso_clients``
list of a host's ``labelled`` block (``homelabnext.modules.census.parse_labelled``): per client its
``clientId`` and its ``hnx.module`` attribute, which the realm generator stamps.

**The identity is read-only and scoped.**  The token is a service account's whose only role is the
realm's ``view-clients``: never realm admin, never ``manage-clients``.  The census role sends the
service account's client id and secret on stdin and the reader takes a token for this one run
(``client_credentials``); a token may instead be in the environment.  Neither is ever an argument.  Whatever the token could do, this script asks for one thing:
:class:`ReadOnly` refuses every request but ``GET .../clients`` (a page of the listing), so the
client secret endpoint, a write and any other realm resource are out of its reach by construction.

**An empty listing is an error.**  Every realm ships with clients, so none listed means the
identity may not view them, which is never read as "there are none".

**No value leaves.**  Of each client representation only the ``clientId`` and the one attribute
are kept; a ``secret`` field the IdP might include in a listing is dropped where it is read.
A client with no ``hnx.module`` attribute is listed with a null label, unless it is one of the
IdP's own default clients (:data:`BUILTIN_CLIENTS`), which are ``builtin``: a provider default is
no standing red (ADR-0040).
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import sys
import urllib.parse
from typing import Any

LABEL_KEY = "hnx.module"
TOKEN_ENV = "HNX_IDP_READ_TOKEN"
#: the clients every realm of the IdP ships with
BUILTIN_CLIENTS = frozenset(
    {
        "account",
        "account-console",
        "admin-cli",
        "broker",
        "realm-management",
        "security-admin-console",
    }
)
#: a client id as the census holds a name (``homelabnext.modules.census.OBJECT_NAME_RE``)
NAME_RE = re.compile(r"[A-Za-z0-9*_][A-Za-z0-9._:/@*+=-]{0,252}")
#: a label value: a module id, or a reserved label (``hnx:core``, ``hnx:site``)
LABEL_RE = re.compile(r"(?:hnx:)?[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
REALM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
PAGE = 100
#: the longest one request may take
TIMEOUT = 30.0
#: the most pages one listing may take (a runaway listing is an error, never a short answer)
MAX_PAGES = 1000
MAX_BYTES = 16 * 1024 * 1024
#: the longest module id a label may name (the census refuses a longer one)
ID_MAX = 64


class Refused(Exception):
    """The listing cannot go on: the reason is printed, the exit status is 1."""


class ReadOnly:
    """The one request this reader may make: ``GET /admin/realms/<realm>/clients`` with a page.

    ``transport`` is ``get(path) -> parsed body``; the real one is the admin API's connection
    (:func:`connect`), a test's is a fake."""

    def __init__(self, transport: Any, realm: str):
        if not REALM_RE.fullmatch(realm):
            raise Refused("settings: realm is not a realm name")
        self._get = transport
        self._root = f"/admin/realms/{realm}/clients"

    def clients(self, first: int, count: int) -> Any:
        return self._get(f"{self._root}?first={int(first)}&max={int(count)}")


def read_clients(reader: ReadOnly) -> list[dict[str, str | None]]:
    """Every client of the realm as ``{name, label}``, pages of :data:`PAGE` until a short one."""
    out: dict[str, str | None] = {}
    first = 0
    for _ in range(MAX_PAGES):
        page = reader.clients(first, PAGE)
        if not isinstance(page, list) or not all(isinstance(c, dict) for c in page):
            raise Refused("the client listing is not a list of clients")
        for client in page:
            name = client.get("clientId")
            if not isinstance(name, str) or not NAME_RE.fullmatch(name):
                raise Refused("a client has no client id of the shape the census holds")
            if name in out:
                raise Refused("the client listing names one client twice")
            out[name] = _label(name, client.get("attributes"))
        if len(page) < PAGE:
            if not out:
                raise Refused("the listing has no client: the reader may not view them")
            return [{"name": n, "label": out[n]} for n in sorted(out)]
        first += PAGE
    raise Refused("the client listing never ended")


def _label(name: str, attributes: Any) -> str | None:
    value = attributes.get(LABEL_KEY) if isinstance(attributes, dict) else None
    # "builtin" is what this reader says of the IdP's own clients, never what a client says of
    # itself: stored on a client it is no owner
    if (
        isinstance(value, str)
        and LABEL_RE.fullmatch(value)
        and len(value.removeprefix("hnx:")) <= ID_MAX
        and value.removeprefix("hnx:") != "builtin"
    ):
        return value
    # a label that is no owner is no label: the loader names the object as unowned
    return "builtin" if value is None and name in BUILTIN_CLIENTS else None


class _Pinned(http.client.HTTPSConnection):
    """An HTTPS connection to ``address`` whose certificate is verified for ``name``."""

    def __init__(self, address: str, name: str, port: int, context: ssl.SSLContext):
        super().__init__(name, port, timeout=TIMEOUT, context=context)
        self._address = address
        self._ctx = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


def _call(conn: Any, method: str, path: str, headers: dict[str, str], data: Any = None) -> Any:
    """The parsed body of one request; anything but 200 is an error naming the path alone (no
    redirect is followed)."""
    shown = path.split("?", 1)[0]
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        status, raw = resp.status, resp.read(MAX_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise Refused(f"{method} {shown}: {type(exc).__name__}") from None
    finally:
        conn.close()
    if status != 200:
        raise Refused(f"{method} {shown}: HTTP {status}")
    if len(raw) > MAX_BYTES:
        raise Refused(f"{method} {shown}: the answer is over {MAX_BYTES} bytes")
    try:
        return json.loads(raw)
    except ValueError:
        raise Refused(f"{method} {shown}: the answer is not JSON") from None


def connect(cfg: dict[str, Any], token: str) -> ReadOnly:
    """The reader over an HTTPS connection to the admin API, its certificate verified by name,
    signed in with ``token``, or with a token taken for ``client_id`` and ``secret``."""
    for key in ("address", "server_name", "cafile"):
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            raise Refused(f"settings: {key} is required")
    ctx = ssl.create_default_context(cafile=cfg["cafile"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    port = int(cfg.get("port", 8443))
    realm = str(cfg.get("realm", ""))
    if not REALM_RE.fullmatch(realm):
        raise Refused("settings: realm is not a realm name")

    def request(method: str, path: str, headers: dict[str, str], data: Any = None) -> Any:
        conn = _Pinned(cfg["address"], cfg["server_name"], port, ctx)
        return _call(conn, method, path, {"Accept": "application/json", **headers}, data)

    if not token:
        form = {
            "grant_type": "client_credentials",
            "client_id": str(cfg["client_id"]),
            "client_secret": str(cfg["secret"]),
        }
        body = request(
            "POST",
            f"/realms/{realm}/protocol/openid-connect/token",
            {"Content-Type": "application/x-www-form-urlencoded"},
            urllib.parse.urlencode(form),
        )
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise Refused("the sign-in returned no token")

    def get(path: str) -> Any:
        return request("GET", path, {"Authorization": f"Bearer {token}"})

    return ReadOnly(get, realm)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: keycloak_read.py < settings.json", file=sys.stderr)
        return 2
    try:
        cfg = json.loads(sys.stdin.read(1 << 20))
        token = os.environ.get(TOKEN_ENV, "")
        if not isinstance(cfg, dict):
            raise Refused("settings: not a JSON object")
        if cfg.get("client_id"):
            token = ""
            if not isinstance(cfg.get("secret"), str) or not cfg["secret"]:
                raise Refused("settings: client_id is set and secret is not")
        elif not token:
            raise Refused(f"settings: no client_id, and {TOKEN_ENV} is not set")
        result = {"sso_clients": read_clients(connect(cfg, token))}
    except Refused as exc:
        print(f"keycloak-read: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"keycloak-read: failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
