# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: keycloak-read
#   kind: tool
#   purpose: List the realm's SSO clients by name and owner label for the module census, through a read-only scoped identity (never a secret, never a write).
#   owner: platform
#   trigger: [manual]
#   inputs: "settings as one JSON document on stdin (address, server_name, cafile, realm); the reader's bearer token in the environment variable HNX_IDP_READ_TOKEN"
#   outputs: 'one JSON document on stdout, {"sso_clients": [{"name": ..., "label": ...}]}'
#   exit:
#     "0": the clients were listed
#     "1": refused input or an error from the IdP (the reason on stderr)
#     "2": usage error
"""The IdP half of the census of labelled kinds (ADR-0040 decision 3, plan step 10).

    HNX_IDP_READ_TOKEN=... python3 -I keycloak_read.py < settings.json

The census asks which SSO clients exist and whose each one is.  The answer is the ``sso_clients``
list of a host's ``labelled`` block (``homelabnext.modules.census.parse_labelled``): per client its
``clientId`` and its ``hnx.module`` attribute, which the realm generator stamps.

**The identity is read-only and scoped.**  The token is a service account's whose only role is the
realm's ``view-clients``: never realm admin, never ``manage-clients``.  It arrives in the
environment, never as an argument.  Whatever the token could do, this script asks for one thing:
:class:`ReadOnly` refuses every request but ``GET .../clients`` (a page of the listing), so the
client secret endpoint, a write and any other realm resource are out of its reach by construction.

**No value leaves.**  Of each client representation only the ``clientId`` and the one attribute
are kept; a ``secret`` field the IdP might include in a listing is dropped where it is read.
A client with no ``hnx.module`` attribute is listed with a null label, unless it is one of the
IdP's own default clients (:data:`BUILTIN_CLIENTS`), which are ``builtin``: a provider default is
no standing red (ADR-0040).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path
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
#: the most pages one listing may take (a runaway listing is an error, never a short answer)
MAX_PAGES = 1000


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
            return [{"name": n, "label": out[n]} for n in sorted(out)]
        first += PAGE
    raise Refused("the client listing never ended")


def _label(name: str, attributes: Any) -> str | None:
    value = attributes.get(LABEL_KEY) if isinstance(attributes, dict) else None
    if isinstance(value, str) and LABEL_RE.fullmatch(value):
        return value
    # a label that is no owner is no label: the loader names the object as unowned
    return "builtin" if value is None and name in BUILTIN_CLIENTS else None


def connect(cfg: dict[str, Any], token: str) -> ReadOnly:
    """The reader over the role's admin API connection (certificate verified by name, see
    ``keycloak_api.Api``), signed in with the scoped token."""
    here = Path(__file__).resolve().parents[1] / "roles" / "keycloak" / "files" / "keycloak_api.py"
    spec = importlib.util.spec_from_file_location("keycloak_api", here)
    if spec is None or spec.loader is None:
        raise Refused("keycloak_api.py cannot be loaded")
    api_mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("keycloak_api", api_mod)
    spec.loader.exec_module(api_mod)
    try:
        api = api_mod.Api(cfg)
    except api_mod.Refused as exc:
        raise Refused(str(exc)) from None
    api.token = token

    def get(path: str) -> Any:
        try:
            return api.call("GET", path)[1]
        except api_mod.Refused as exc:
            raise Refused(str(exc)) from None

    return ReadOnly(get, str(cfg.get("realm", "")))


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: keycloak_read.py < settings.json", file=sys.stderr)
        return 2
    try:
        cfg = json.loads(sys.stdin.read(1 << 20))
        token = os.environ.get(TOKEN_ENV, "")
        if not isinstance(cfg, dict) or not token:
            raise Refused(f"settings: not a JSON object, or {TOKEN_ENV} is not set")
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
