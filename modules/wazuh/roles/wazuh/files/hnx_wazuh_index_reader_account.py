#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: wazuh-index-reader-account
#   kind: tool
#   purpose: Make, put back or remove the read-only indexer account of the index reader (a user, a role and their mapping in the security plugin).
#   owner: platform
#   trigger: [role:wazuh]
#   installs_to: /usr/local/libexec/homelabnext/hnx-wazuh-index-reader-account
#   inputs: "ensure|remove --reader PROGRAM --url URL --connect ADDRESS --ca-file FILE --auth-file FILE [--admin-user NAME] [--check]; the administrator's password on standard input; runs under the hnx runtime release's python"
#   outputs: "the reader's password in --auth-file (0600); the last line says what changed, or that nothing did; no password is printed"
#   exit:
#     "0": done
#     "1": the indexer gave an answer that is neither yes nor no
"""The index reader's indexer account (modules/wazuh/README.md, "The index reader").

A user, a role and their mapping in the indexer's security plugin, read only. The reader's password is made here, on the host,
and written to --auth-file (root, 0600). The administrator's comes on standard input. Neither is an argument, a variable of the
environment or printed.
"""

from __future__ import annotations

import argparse
import base64
import importlib.machinery
import importlib.util
import json
import os
import secrets
import string
import sys
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

USER, ROLE = "hnx-index-reader", "hnx_index_reader"
STREAMS = [
    "wazuh-events-v5-*",
    "wazuh-findings-v5-*",
    ".ds-wazuh-events-v5-*",
    ".ds-wazuh-findings-v5-*",
]
WANTED = {
    "cluster_permissions": ["cluster:admin/opendistro/alerting/alerts/get"],
    "index_permissions": [
        {
            "index_patterns": STREAMS,
            "allowed_actions": [
                "indices:data/read/search",
                "indices:monitor/stats",
                "indices:admin/refresh*",
            ],
        },
        {
            "index_patterns": ["wazuh-metrics-agents*", ".ds-wazuh-metrics-agents-*"],
            "allowed_actions": ["indices:data/read/search"],
        },
    ],
    "tenant_permissions": [],
}
API = "/_plugins/_security/api"


def _ask(api: Any, method: str, kind: str, name: str, body: Any = None) -> dict[str, Any] | None:
    """The object, or None when there is none. Any other answer stops: nothing is concluded from it."""
    status, doc = api.call(method, f"{API}/{kind}/{name}", body)
    if status == 404 and method in ("GET", "DELETE"):
        return None
    if status not in (200, 201):
        raise SystemExit(f"{method} {kind}/{name}: HTTP {status}")
    return doc.get(name, {}) if method == "GET" else doc


def _rights(role: dict[str, Any]) -> tuple[Any, ...]:
    return (
        sorted(role.get("cluster_permissions") or []),
        sorted(role.get("tenant_permissions") or [], key=json.dumps),
        sorted(
            (
                sorted(p.get("index_patterns") or []),
                sorted(p.get("allowed_actions") or []),
                p.get("dls") or "",
                p.get("fls") or [],
                p.get("masked_fields") or [],
            )
            for p in role.get("index_permissions") or []
        ),
    )


def _password() -> str:
    groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "-_.+")
    chars = [secrets.choice(g) for g in groups] + [
        secrets.choice("".join(groups)) for _ in range(36)
    ]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _read_password(auth: Path) -> str | None:
    try:
        user, _, password = auth.read_text(encoding="ascii").strip().partition(":")
    except FileNotFoundError:
        return None
    return password if user == USER and password else None


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        os.fchmod(fd, 0o600)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def ensure(
    api: Any, login: Callable[[str, str], bool], auth: Path, check: bool = False
) -> list[str]:
    """What had to be made or put back (with `check`: what would be)."""
    changed = []
    role = _ask(api, "GET", "roles", ROLE)
    if role is None or _rights(role) != _rights(WANTED):
        changed.append("role")
        if not check:
            _ask(api, "PUT", "roles", ROLE, WANTED)
    mapping = _ask(api, "GET", "rolesmapping", ROLE)
    if (
        mapping is None
        or mapping.get("users") != [USER]
        or any(mapping.get(k) for k in ("backend_roles", "hosts", "and_backend_roles"))
    ):
        changed.append("mapping")
        if not check:
            _ask(api, "PUT", "rolesmapping", ROLE, {"users": [USER]})
    password = _read_password(auth)
    if (
        password is None
        or _ask(api, "GET", "internalusers", USER) is None
        or not login(USER, password)
    ):
        changed.append("user")
        if not check:
            password = _password()
            _write_private(
                auth, f"{USER}:{password}\n"
            )  # first: a run cut here is repaired by the next one
            _ask(
                api,
                "PUT",
                "internalusers",
                USER,
                {
                    "password": password,
                    "description": "the index reader of the wazuh module, read only",
                },
            )
    return changed


def remove(api: Any, auth: Path, check: bool = False) -> list[str]:
    changed = []
    for kind, name, what in (
        ("rolesmapping", ROLE, "mapping"),
        ("internalusers", USER, "user"),
        ("roles", ROLE, "role"),
    ):
        if _ask(api, "GET", kind, name) is not None:
            changed.append(what)
            if not check:
                _ask(api, "DELETE", kind, name)
    if auth.exists():
        changed.append("password file")
        if not check:
            auth.unlink()
    return changed


class Api:
    """The indexer over the reader's own TLS connection, dialled at the container's address."""

    def __init__(
        self, reader: Any, url: str, address: str, ca_file: Path, user: str, password: str
    ):
        parts = urllib.parse.urlsplit(url)
        self._make = lambda: reader._Connection(
            parts.hostname,
            parts.port or 9200,
            address,
            reader.tls(ca_file),
            60,
        )
        self._headers = {
            "Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode(),
            "Content-Type": "application/json",
        }

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        conn = self._make()
        try:
            conn.request(
                method, path, json.dumps(body) if body is not None else None, self._headers
            )
            answer = conn.getresponse()
            raw = answer.read()
        finally:
            conn.close()
        try:
            return answer.status, json.loads(raw)
        except ValueError:
            return answer.status, {}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=["ensure", "remove"])
    ap.add_argument("--reader", type=Path, required=True)
    ap.add_argument("--url", required=True, help="the indexer, by its certificate's name")
    ap.add_argument("--connect", required=True, help="the address to dial")
    ap.add_argument("--admin-user", default="admin")
    ap.add_argument("--ca-file", type=Path, required=True)
    ap.add_argument("--auth-file", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    loader = importlib.machinery.SourceFileLoader("hnx_wazuh_index_reader", str(a.reader))
    reader = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(reader)
    admin_password = sys.stdin.readline().rstrip("\r\n")
    if not admin_password:
        raise SystemExit("no administrator password on standard input")

    def login(user: str, password: str) -> bool:
        status, _ = Api(reader, a.url, a.connect, a.ca_file, user, password).call(
            "GET", "/_plugins/_security/authinfo"
        )
        if status not in (200, 401):
            raise SystemExit(f"authinfo: HTTP {status}")
        return status == 200

    admin = Api(reader, a.url, a.connect, a.ca_file, a.admin_user, admin_password)
    changed = (
        ensure(admin, login, a.auth_file, a.check)
        if a.action == "ensure"
        else remove(admin, a.auth_file, a.check)
    )
    print(f"changed: {', '.join(changed)}" if changed else "unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
