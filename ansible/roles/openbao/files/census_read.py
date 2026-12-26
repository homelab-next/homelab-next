# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: secret-names-read
#   kind: tool
#   purpose: List the secret store's entries by name and owner for the module census, through an identity that can read metadata only (never a value, never a write).
#   owner: platform
#   trigger: [manual]
#   inputs: "settings as one JSON document on stdin (address, an https URL; cafile; mount; role_id and secret, the reader's AppRole; namespaces)"
#   outputs: 'one JSON document on stdout, {"secrets": [{"name": ..., "label": ...}]}'
#   exit:
#     "0": the entries were listed
#     "1": refused input or an error from the secret store (the reason on stderr)
#     "2": usage error
"""The secret-store half of the census of labelled kinds (ADR-0040 decision 3, plan step 10).

    python3 -I census_read.py < settings.json

The census asks which secrets exist and whose each one is.  The answer is the ``secrets`` list of
a host's ``labelled`` block (``homelabnext.modules.census.parse_labelled``): per entry of the KV
version 2 mount ``secret:<path>`` and its owner.

**The identity reads metadata only** (``census-policy.hcl`` beside this role: ``list`` and
``read`` on ``<mount>/metadata/*``, nothing on ``data``).  :class:`ReadOnly` asks for the
metadata paths alone, so a value is out of reach whatever the token could do.

**The owner** is the metadata key ``hnx_module`` (the entry's ``custom_metadata``).  Where that
key is not set, the namespace carries it: ``secret:<id>/...`` is ``<id>``'s.  A namespace that is
no module's is mapped by the settings' ``namespaces`` to ``hnx:core`` or ``hnx:site``.  An entry
directly under the mount with no key has no owner.

**"May not" is never "none".**  Any answer but 200 is an error, and so is an empty mount (a wrong
mount name reads the same).  The listing is asked for whole (no ``limit``); a name the census
cannot hold, or more entries than it takes, fails the listing rather than shortening it.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import ssl
import sys
import urllib.parse
from typing import Any

LABEL_KEY = "hnx_module"
#: a secret's name as the census holds one (``homelabnext.modules.census.OBJECT_NAME_RE``)
NAME_RE = re.compile(r"[A-Za-z0-9*_][A-Za-z0-9._:/@*+=-]{0,252}")
ID_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
ID_MAX = 64
MOUNT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
RESERVED = frozenset({"hnx:core", "hnx:site"})
MAX_ENTRIES = 65536
MAX_DEPTH = 16
MAX_BYTES = 8 * 1024 * 1024
TIMEOUT = 15.0


class Refused(Exception):
    """The listing cannot go on: the reason is printed, the exit status is 1."""


class ReadOnly:
    """The two requests this reader may make of the mount: list a metadata folder, read one
    entry's metadata.  ``transport`` is ``get(path) -> (status, parsed body)``."""

    def __init__(self, transport: Any, mount: str):
        if not MOUNT_RE.fullmatch(mount):
            raise Refused("settings: mount is not a mount name")
        self._get = transport
        self._root = f"/v1/{mount}/metadata/"

    def _data(self, path: str, query: str, shown: str) -> dict[str, Any] | None:
        quoted = urllib.parse.quote(path, safe="/")
        status, body = self._get(f"{self._root}{quoted}{query}")
        if status == 404:
            return None
        if status != 200:
            raise Refused(f"{shown}: the secret store answered HTTP {status}")
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise Refused(f"{shown}: the answer has no data")
        return data

    def keys(self, folder: str) -> list[str] | None:
        data = self._data(folder, "?list=true", f"list {folder!a}")
        if data is None:
            return None
        keys = data.get("keys")
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
            raise Refused(f"list {folder!a}: the answer has no list of keys")
        return keys

    def metadata(self, path: str) -> dict[str, Any] | None:
        return self._data(path, "", f"read the metadata of {path!a}")


def _names(reader: ReadOnly) -> list[str]:
    """Every entry's path below the mount."""
    found: list[str] = []
    folders = [""]
    seen = 0
    while folders:
        folder = folders.pop()
        keys = reader.keys(folder)
        if keys is None:
            # a folder listed a moment ago may be gone; the mount itself may not be empty
            if not folder:
                raise Refused("the mount lists nothing: a wrong mount or an empty store")
            continue
        for key in keys:
            seen += 1
            if seen > MAX_ENTRIES:
                raise Refused(f"the mount holds over {MAX_ENTRIES} entries and folders")
            path = folder + key
            bare = path.removesuffix("/")
            if (
                not NAME_RE.fullmatch(f"secret:{bare}")
                or any(part in ("", ".", "..") for part in bare.split("/"))
                or "/" in key.removesuffix("/")
                or bare.count("/") >= MAX_DEPTH
            ):
                raise Refused(f"{path!a:.120}: not a name the census can hold")
            (folders if key.endswith("/") else found).append(path)
    return found


def _label(path: str, custom: Any, namespaces: dict[str, str]) -> str | None:
    if isinstance(custom, dict) and LABEL_KEY in custom:
        value = custom[LABEL_KEY]
        if value in RESERVED:
            return value
        # a key that names no owner is no owner: the namespace does not answer for it
        ok = isinstance(value, str) and len(value) <= ID_MAX and ID_RE.fullmatch(value)
        return value if ok and value != "builtin" else None
    namespace, sep, _ = path.partition("/")
    if not sep:
        return None
    if namespace in namespaces:
        return namespaces[namespace]
    ok = len(namespace) <= ID_MAX and ID_RE.fullmatch(namespace)
    return namespace if ok and namespace != "builtin" else None


def read_secrets(reader: ReadOnly, namespaces: Any = None) -> list[dict[str, str | None]]:
    """Every entry of the mount as ``{name, label}``."""
    namespaces = {} if namespaces is None else namespaces
    if not isinstance(namespaces, dict) or not all(v in RESERVED for v in namespaces.values()):
        raise Refused("settings: namespaces maps a namespace to hnx:core or hnx:site")
    out = []
    for path in sorted(_names(reader)):
        data = reader.metadata(path)
        if data is None:  # removed since it was listed
            continue
        label = _label(path, data.get("custom_metadata"), namespaces)
        out.append({"name": f"secret:{path}", "label": label})
    return out


def https(address: str, cafile: str | None) -> Any:
    """``request(method, path, token, body) -> (status, parsed body)`` over https only, the
    certificate verified; ``http.client`` follows no redirect and reads no proxy setting."""
    parts = urllib.parse.urlsplit(address)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.path.strip("/"):
        raise Refused("settings: address must be an https://<host>[:<port>] URL")
    context = ssl.create_default_context(cafile=cafile or None)

    def request(method: str, path: str, token: str = "", body: Any = None) -> tuple[int, Any]:
        shown = path.split("?", 1)[0]
        headers = {"Accept": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=TIMEOUT, context=context
        )
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            status, raw = resp.status, resp.read(MAX_BYTES + 1)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise Refused(f"{method} {shown!a}: {type(exc).__name__}") from None
        finally:
            conn.close()
        if len(raw) > MAX_BYTES:
            raise Refused(f"{method} {shown!a}: the answer is over {MAX_BYTES} bytes")
        if status != 200 or not raw.strip():
            return status, None
        try:
            return status, json.loads(raw)
        except ValueError:
            raise Refused(f"{method} {shown!a}: the answer is not JSON") from None

    return request


def run(cfg: dict[str, Any], request: Any) -> list[dict[str, str | None]]:
    """Sign in with the reader's AppRole, list, and revoke the token."""
    for key in ("role_id", "secret"):
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            raise Refused(f"settings: {key} is required")
    status, body = request(
        "POST",
        "/v1/auth/approle/login",
        "",
        {"role_id": cfg["role_id"], "secret_id": cfg["secret"]},
    )
    auth = body.get("auth") if isinstance(body, dict) else None
    token = auth.get("client_token") if isinstance(auth, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        raise Refused(f"the sign-in was refused (HTTP {status})")
    try:
        reader = ReadOnly(lambda path: request("GET", path, token), str(cfg.get("mount", "secret")))
        return read_secrets(reader, cfg.get("namespaces"))
    finally:
        # a revoke that fails leaves a token that lapses at the AppRole's short TTL
        with contextlib.suppress(Refused):
            request("POST", "/v1/auth/token/revoke-self", token, {})


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: census_read.py < settings.json", file=sys.stderr)
        return 2
    try:
        cfg = json.loads(sys.stdin.read(1 << 20))
        if not isinstance(cfg, dict):
            raise Refused("settings: not a JSON object")
        request = https(str(cfg.get("address", "")), cfg.get("cafile"))
        result = {"secrets": run(cfg, request)}
    except Refused as exc:
        print(f"secret-names-read: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"secret-names-read: failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
