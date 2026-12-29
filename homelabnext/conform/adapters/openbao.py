# SPDX-License-Identifier: Apache-2.0
"""The ``secrets`` contract on OpenBao (pinned: openbao 2.7, dev mode in the lab), stdlib HTTP.

``make(**config)`` builds an :class:`OpenBaoStore` on ``HNX_ENDPOINT_SECRETS`` with the token in
the environment variable ``token_env`` (the lab's throwaway ``LAB_SECRETS_DEV_TOKEN``), read at
request time so no object holds it.

Mapping:

* **Versioned values** are KV version 2 (``<mount>/data/<path>``).  ``put`` writes a version and
  returns its number, ``get`` reads the latest or ``?version=N`` (N >= 1: KV v2 reads 0 as
  "latest", so 0 and negative versions are refused as absent before any request), ``delete``
  removes the metadata (every version), ``list`` walks ``<mount>/metadata/...?list=true``.
  Every path lives under a namespace (``hnx-conform/<random>`` per subject in scratch mode,
  removed on ``close()``).
  KV v2 answers 204 to deleting a path that is not there, so ``delete`` reads the metadata first
  to raise ``SecretNotFound``.
* **Leases.**  KV v2 has no leases: its reads carry no lease id and nothing to revoke.  The
  mechanism the server does have for "time-limited access" is a **token**: ``lease(path, ttl)``
  creates a non-renewable child token with ``ttl`` and a policy that may only read this
  namespace, reads the value *with that token*, and returns the token's **accessor** as the lease
  id (an accessor is the server's non-secret handle on a token; the token itself is dropped).
  ``lease_valid`` is ``auth/token/lookup-accessor`` (valid while the token lives, and only for
  tokens this store minted, recognised by their metadata); ``revoke`` is
  ``auth/token/revoke-accessor``, and an accessor already gone counts as revoked.  Expiry is the
  server's: OpenBao revokes the token when its TTL lapses.
* **Redaction.**  Errors carry the operation, path and HTTP status only, never a request or
  response body, and are raised outside any ``except`` block so no exception that saw a body is
  on the chain.  ``Secret``/``Lease`` reprs are the contract's redacted ones.

**Export and import** (ADR-0040 decision 6; feature ``portable``, off unless the target sets
``portable``) is the ``json`` format: one file, sealed with ``age`` for a named recipient,
holding every path below the mount and namespace with every version that can still be read, under
its own number; a version that was deleted or destroyed is a gap, and an import makes it again
with a placeholder that it destroys at once.  Values are only ever in memory, on ``age``'s
standard input and in requests to the server.  Not carried: the values of deleted and destroyed
versions (a deleted one cannot be undeleted afterwards), a path with no readable version,
the source's per-path settings and custom metadata, creation times, leases and tokens, policies, sign-in
methods, and everything outside the mount and namespace.  Refused: a value that is not text, a
path that keeps more than 1000 versions (each number costs a request, a gap three), and an
import into a path or mount that keeps fewer versions than the export holds.  A history past
version 1000 starts again at 1 with the oldest version kept, so a reader that asks for a version
by number has to be told the new one; it is refused where a number would then name another value.  Every reply must
be JSON with the keys it has to have, and a listing that a missing right cuts is an error that
names the folder; a reply over 1 MiB is refused.

**An import removes what the export does not hold**: a path, and a path's history that has a
value the export lacks at that number (a newer version there).  On a store that is not
``disposable`` it is refused before the first change, naming how many and the first paths, unless
``allow_removal`` is set.  A path equal to the export's is left alone; another is deleted and
written again, keeping the target's own ``custom_metadata``, ``max_versions``, ``cas_required``
and ``delete_version_after`` for it (the last also sets a deletion time on the new versions).  An
export that finds no secret is refused unless ``allow_empty_export`` is set.

An export also needs ``export_ceiling``, the TLP ceiling of the place it is written to; this
adapter shows no labels, so only ``red`` lets one through.

**The token** needs, below ``<mount>`` and the namespace: ``list`` on ``metadata/`` (the namespace's
own folder and every one under it), and ``read`` on ``metadata/<path>`` and ``data/<path>``, which
is all an export needs.  An import needs those and ``create`` and ``update`` on ``data/<path>``,
``delete`` on ``metadata/<path>`` (``create`` and ``update`` where settings are kept), ``update`` on
``destroy/<path>``, ``read`` on ``<mount>/config`` and ``update`` on ``sys/capabilities-self`` (the
``default`` policy has it).  ``lease`` also needs to write its policy, ``sudo`` on
``auth/token/create`` (without it OpenBao answers 400: the child's policy is not the caller's) and
``update`` on ``auth/token/lookup-accessor`` and ``revoke-accessor``.

Before the first change the rights to write, destroy and remove are asked for
(``sys/capabilities-self``), and ``<mount>/config`` is read.  A gap's placeholder is destroyed before the next version is
written.  Paths are written before any is removed.  If anything stops a path's rewrite, its
versions are destroyed and its settings kept, and one error names the path and says whether it is
absent or partly written; run the import again.  Where the versions cannot be destroyed the
history is removed, and the error prints the settings.  A process killed between the two requests
of a gap leaves the placeholder readable until the import is run again.  Leases
given before an import stay until they expire.

Findings: KV v2 keeps ``max_versions`` versions per path (10 by default); older ones are pruned,
so "old versions remain readable" holds only within that bound.  Token TTLs are whole seconds,
so a fractional ``ttl`` is rounded up (a lease never ends earlier than asked).
"""

from __future__ import annotations

import json
import math
import secrets as _random
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from conformance.protocols.secrets import (
    InvalidPath,
    Lease,
    LeaseError,
    Secret,
    SecretNotFound,
    SecretsError,
)
from homelabnext._http import (
    ResponseTooLarge,
    check_plaintext,
    read_bounded,
    safe_urlopen,
)
from homelabnext.modules.importcheck import ImportRefused, Limits, build_manifest
from homelabnext.modules.sealed import AgeSealer

from ._env import AdapterConfigError, env_secret, resolve
from ._portable import (
    empty_dest,
    guards,
    parsed,
    read_export,
    refuse_empty,
    refuse_removal,
)

__all__ = ["OpenBaoError", "OpenBaoStore", "make"]

_LEASE_META = "hnx_lease"
_EXPORT_SCHEMA = "homelabnext.secrets-export/1"  # the fake's, so either imports the other's
_EXPORT_FILE = "secrets.sealed"
_EXPORT_LIMITS = Limits(max_files=1, max_bytes=1 << 26, max_file_bytes=1 << 26)
_MAX_VERSION = 1000  # more kept versions are refused: each number costs a request
_PLACEHOLDER = {"hnx-import": "placeholder"}  # written where a version is gone, then destroyed
_KEPT_BY_DEFAULT = 10  # versions KV v2 keeps when neither the mount nor the path says
_LEFT_BEHIND = (
    "the values of deleted and destroyed versions",
    "paths with no readable version",
    "per-path settings and custom metadata",
    "creation and deletion times",
    "leases and tokens",
    "policies and sign-in methods",
    "other mounts, engines and namespaces",
    f"the version numbers of a history past version {_MAX_VERSION} (it starts again at 1)",
)

Versions = list[dict[str, Any] | None]  # version n at n - 1; None for one that is gone


class OpenBaoError(SecretsError):
    """OpenBao answered with an unexpected status, or could not be reached."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _loses(meta: Mapping[str, Any], old: Versions, new: Versions) -> bool:
    """Whether a rewrite of ``old`` as ``new`` destroys something for good: a version the server
    still holds (a soft-deleted one too, which can be undeleted) that ``new`` lacks or differs
    from at that place."""
    first = meta["current_version"] - len(old) + 1
    for index, value in enumerate(old):
        info = meta["versions"].get(str(first + index))
        if info is None or info.get("destroyed") or value == _PLACEHOLDER:
            continue
        if value is None or index >= len(new) or new[index] != value:
            return True
    return False


def _is_text_mapping(values: Any) -> bool:
    return (
        isinstance(values, dict)
        and bool(values)
        and all(isinstance(x, str) for pair in values.items() for x in pair)
    )


def _check_path(path: str) -> list[str]:
    segs = path.split("/") if isinstance(path, str) else []
    if not path or any(s in ("", ".", "..") for s in segs):
        raise InvalidPath(f"invalid secret path {path!r}")  # the path only, never the values
    return segs


_bad = OpenBaoError  # for a reply that is not what was asked for


class OpenBaoStore:
    """:class:`conformance.protocols.secrets.SecretStore` on OpenBao KV v2 plus token leases."""

    features: frozenset[str] = frozenset()
    slot = "secrets"
    export_formats: tuple[str, ...] = ("json",)

    def __init__(
        self,
        base_url: str,
        token: Callable[[], str],
        *,
        mount: str = "secret",
        namespace: str = "hnx",
        ensure_mount: bool = False,
        scratch: bool = False,
        timeout: float = 10.0,
        allow_plaintext: bool = False,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        portable: bool = False,
        disposable: bool = False,
        allow_removal: bool = False,
        allow_empty_export: bool = False,
        export_ceiling: str | None = None,
        sealer: Any = None,
        identity_file: str | None = None,
    ):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        check_plaintext(base_url, credentials=True, allow_plaintext=allow_plaintext)
        _check_path(mount)
        _check_path(namespace)
        self._base = base_url.rstrip("/")
        self._token = token
        self.mount, self.namespace = mount.strip("/"), namespace.strip("/")
        self.timeout = timeout
        self._scratch = scratch
        self._clock, self._sleep = clock, sleep
        self.policy = "hnx-lease-" + self.namespace.replace("/", "-")
        self._policy_ready = False
        guards(self, disposable, allow_removal, allow_empty_export, export_ceiling)
        self._portable = portable is True
        if self._portable:
            self.features = frozenset({"portable"})
        self._sealer = sealer if sealer is not None else AgeSealer(identity_file)
        if ensure_mount:
            self._ensure_mount()

    def __repr__(self) -> str:
        return f"OpenBaoStore(mount={self.mount!r}, namespace={self.namespace!r})"

    # ---------------------------------------------------------------- transport
    def _call(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        *,
        token: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """``(status, json)``; never raises from inside an ``except`` with a body in scope."""
        headers = {"X-Vault-Token": token or self._token(), "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self._base}/v1/{path}", data=data, headers=headers, method=method
        )
        status, raw, failure = 0, b"", ""
        try:
            with safe_urlopen(req, timeout=self.timeout) as resp:
                status, raw = int(resp.status), read_bounded(resp)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            exc.close()
        except (urllib.error.URLError, OSError, ResponseTooLarge) as exc:
            failure = type(exc).__name__
        del req, data, body  # nothing that saw a value outlives the call
        if failure:
            raise _bad(f"{method} {self._safe(path)}: transport error: {failure}")
        try:
            doc = json.loads(raw) if raw else None
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            if status == 200:
                raise _bad(f"{method} {self._safe(path)}: HTTP 200 without a JSON object", status)
            doc = {}
        return status, doc

    @staticmethod
    def _safe(path: str) -> str:
        return path.split("?", 1)[0]

    def _fail(self, what: str, path: str, status: int) -> OpenBaoError:
        return OpenBaoError(f"{what} {path!r}: OpenBao answered HTTP {status}", status)

    def _kv(self, kind: str, path: str) -> str:
        return f"{self.mount}/{kind}/{self.namespace}/{urllib.parse.quote(path, safe='/')}"

    def _ensure_mount(self) -> None:
        status, doc = self._call("GET", f"sys/mounts/{self.mount}")
        if status == 200:
            opts = (doc.get("data") or doc).get("options") or {}
            if str(opts.get("version")) != "2":
                raise OpenBaoError(f"mount {self.mount!r} is not KV version 2")
            return
        status, _ = self._call(
            "POST", f"sys/mounts/{self.mount}", {"type": "kv", "options": {"version": "2"}}
        )
        if status not in (200, 204):
            raise self._fail("enable kv-v2 at", self.mount, status)
        for _ in range(100):  # a fresh KV v2 mount upgrades itself before it takes writes
            if self._call("GET", f"{self.mount}/config")[0] == 200:
                return
            self._sleep(0.1)
        raise OpenBaoError(f"mount {self.mount!r} did not become ready")

    # ---------------------------------------------------------------- versioned values
    def put(self, path: str, data: Mapping[str, str]) -> int:
        _check_path(path)
        if not data or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
            raise ValueError("data must be a non-empty mapping of str to str")
        status, doc = self._call("POST", self._kv("data", path), {"data": dict(data)})
        if status != 200:
            raise self._fail("put", path, status)
        return int((doc.get("data") or {}).get("version", 0))

    def get(self, path: str, version: int | None = None) -> Secret:
        _check_path(path)
        if version is not None and (
            not isinstance(version, int) or isinstance(version, bool) or version < 1
        ):
            # KV v2 reads ``?version=0`` as "the latest"; the Protocol numbers versions from 1,
            # so 0 and anything negative name a version that was never written.  Nothing else is
            # coerced into one: ``int()`` would read True as 1, 1.9 as 1 and "2" as 2, and raise
            # ValueError/OverflowError for nan/inf instead of the Protocol's error.
            # name the type, not the value: the version is an arbitrary caller object
            shown = version if type(version) is int else f"of type {type(version).__name__}"
            raise SecretNotFound(f"no secret at {path!r} version {shown}")
        q = "" if version is None else f"?version={version}"
        status, doc = self._call("GET", self._kv("data", path) + q)
        if status == 404:
            raise SecretNotFound(f"no secret at {path!r}" + (f" version {version}" if q else ""))
        if status != 200:
            raise self._fail("get", path, status)
        inner = doc.get("data") or {}
        values, meta = inner.get("data"), inner.get("metadata") or {}
        if values is None:  # a deleted or destroyed version
            raise SecretNotFound(f"no secret at {path!r}" + (f" version {version}" if q else ""))
        return Secret(
            path,
            int(meta.get("version", version or 0)),
            {str(k): str(v) for k, v in values.items()},
        )

    def delete(self, path: str) -> None:
        _check_path(path)
        status, _ = self._call("GET", self._kv("metadata", path))
        if status == 404:
            raise SecretNotFound(f"no secret at {path!r}")
        if status != 200:
            raise self._fail("delete", path, status)
        status, _ = self._call("DELETE", self._kv("metadata", path))
        if status not in (200, 204):
            raise self._fail("delete", path, status)

    def _list_dir(self, folder: str, *, listed: bool = False) -> list[str]:
        """The names in ``folder``; ``listed`` says its parent named it, so it cannot be empty."""
        sub = f"{self.mount}/metadata/{self.namespace}/{urllib.parse.quote(folder, safe='/')}"
        status, doc = self._call("GET", sub + "?list=true")
        if status == 404 and not listed:
            return []
        if status != 200:
            raise self._fail("list", folder or "/", status)
        data = doc.get("data")
        keys = data.get("keys") if isinstance(data, dict) else None
        if not keys or not all(isinstance(k, str) and k for k in keys):
            raise _bad(f"list {folder or '/'!r}: the reply has no keys", status)
        return list(keys)

    def list(self, prefix: str = "") -> Sequence[str]:
        if not isinstance(prefix, str) or ".." in prefix.split("/"):
            raise InvalidPath(f"invalid prefix {prefix!r}")
        out: list[str] = []
        start = prefix.rsplit("/", 1)[0] + "/" if "/" in prefix else ""
        todo = [start]
        while todo:
            folder = todo.pop()
            for key in self._list_dir(folder, listed=folder != start):
                full = folder + key
                if not (full.startswith(prefix) or prefix.startswith(full)):
                    continue
                if key.endswith("/"):
                    todo.append(full)
                elif full.startswith(prefix):
                    out.append(full)
        return sorted(out)

    # ---------------------------------------------------------------- leases (tokens)
    def _ensure_policy(self) -> None:
        if self._policy_ready:
            return
        rules = f'path "{self.mount}/data/{self.namespace}/*" {{ capabilities = ["read"] }}\n'
        status, _ = self._call("PUT", f"sys/policies/acl/{self.policy}", {"policy": rules})
        if status not in (200, 204):
            raise self._fail("write lease policy", self.policy, status)
        self._policy_ready = True

    def lease(self, path: str, ttl: float) -> Lease:
        _check_path(path)
        if not isinstance(ttl, int | float) or not math.isfinite(ttl) or not ttl > 0:
            # refused before anything is written: math.ceil(inf) would raise OverflowError only
            # after the lease policy was already in place
            raise LeaseError("ttl must be a positive, finite number of seconds")
        self.get(path)  # SecretNotFound before any token is minted
        self._ensure_policy()
        seconds = max(1, math.ceil(ttl))
        status, doc = self._call(
            "POST",
            "auth/token/create",
            {
                "policies": [self.policy],
                "ttl": f"{seconds}s",
                "explicit_max_ttl": f"{seconds}s",
                "renewable": False,
                "no_default_policy": True,
                "display_name": "hnx-lease",
                "meta": {_LEASE_META: self.namespace, "path": path},
            },
        )
        auth = doc.get("auth") or {}
        if status != 200 or not auth.get("accessor") or not auth.get("client_token"):
            raise self._fail("lease", path, status)
        issued = self._clock()
        child = str(auth["client_token"])
        status, rdoc = self._call("GET", self._kv("data", path), token=child)
        del child
        values = ((rdoc.get("data") or {}).get("data")) if status == 200 else None
        if values is None:
            self.revoke(str(auth["accessor"]))
            raise self._fail("read through lease for", path, status)
        lease_s = float(auth.get("lease_duration") or seconds)
        return Lease(
            str(auth["accessor"]),
            path,
            issued + lease_s,
            {str(k): str(v) for k, v in values.items()},
        )

    def lease_valid(self, lease_id: str) -> bool:
        if not isinstance(lease_id, str) or not lease_id:
            return False
        status, doc = self._call("POST", "auth/token/lookup-accessor", {"accessor": lease_id})
        if status in (400, 403, 404):  # invalid accessor / expired ("bad token") / unknown
            return False
        if status != 200:
            raise OpenBaoError(f"lease lookup: OpenBao answered HTTP {status}", status)
        meta = (doc.get("data") or {}).get("meta") or {}
        return meta.get(_LEASE_META) == self.namespace

    def revoke(self, lease_id: str) -> None:
        if not isinstance(lease_id, str) or not lease_id:
            return
        status, _ = self._call("POST", "auth/token/revoke-accessor", {"accessor": lease_id})
        if status not in (200, 204, 400, 403, 404):  # already gone is revoked
            raise OpenBaoError(f"revoke: OpenBao answered HTTP {status}", status)

    # ---------------------------------------------------------------- export and import
    def _need_portable(self) -> None:
        if not self._portable:
            raise SecretsError("this adapter is not configured `portable`")

    def export_recipient(self) -> str:
        self._need_portable()
        return self._sealer.recipient()

    def _data(self, path: str, what: str, status: int, doc: Mapping[str, Any]) -> Any:
        data = doc.get("data")
        if not isinstance(data, dict):
            raise _bad(f"{what} {path!r}: the reply has no data", status)
        return data

    def _metadata(self, path: str) -> dict[str, Any]:
        status, doc = self._call("GET", self._kv("metadata", path))
        if status != 200:
            raise self._fail("read the versions of", path, status)
        meta = self._data(path, "read the versions of", status, doc)
        current, listed = meta.get("current_version"), meta.get("versions")
        if not isinstance(current, int) or not isinstance(listed, dict):
            raise _bad(f"read the versions of {path!r}: the reply lacks them", status)
        # below oldest_version the server has pruned; from there on every number is listed
        oldest = max(int(meta.get("oldest_version") or 0), 1)
        if current - oldest >= _MAX_VERSION:
            raise _bad(
                f"{path!r} keeps more than {_MAX_VERSION} versions: set max_versions of the path "
                f"to {_MAX_VERSION} or less and write it once, so the server drops the oldest",
                status,
            )
        for number in range(oldest, current + 1):
            info = listed.get(str(number))
            if not isinstance(info, dict) or not {"destroyed", "deletion_time"} <= set(info):
                raise _bad(f"read the versions of {path!r}: {number} is missing", status)
        return meta

    def _versions(self, path: str, meta: Mapping[str, Any] | None = None) -> Versions:
        """Every version of ``path`` as the server holds it.  A history that has gone past the
        bound starts at the oldest version still kept."""
        meta = self._metadata(path) if meta is None else meta
        current = meta["current_version"]
        first = 1 if current <= _MAX_VERSION else max(int(meta.get("oldest_version") or 0), 1)
        out: Versions = []
        for number in range(first, current + 1):
            info = meta["versions"].get(str(number))
            if info is None or info.get("destroyed"):
                out.append(None)
                continue
            what = f"read version {number} of"
            status, doc = self._call("GET", self._kv("data", path) + f"?version={number}")
            if status == 404 and info["deletion_time"]:
                out.append(None)
                continue
            if status != 200:
                raise self._fail(what, path, status)
            data = self._data(path, what, status, doc)
            values = data.get("data")
            if "data" not in data or (values is None and not info["deletion_time"]):
                raise _bad(f"{what} {path!r}: the reply has no value", status)
            out.append(values)
        return out

    def export(self, dest: Path, fmt: str, *, recipient: str = "") -> dict[str, Any]:
        self._need_portable()
        dest = empty_dest(self, dest, fmt)
        if not recipient:
            raise ValueError("secrets are exported for a named recipient only")
        self._sealer.seal(b"", recipient)  # a bad recipient is refused before a value is read
        held: dict[str, Versions] = {}
        for path in self.list(""):
            _check_path(path)
            meta = self._metadata(path)
            versions = self._versions(path, meta)
            if all(v is None for v in versions):
                continue
            first = meta["current_version"] - len(versions) + 1
            if 1 < first <= len(versions):
                raise SecretsError(
                    f"export: {path!r} keeps versions {first} to {meta['current_version']}, which "
                    f"would become 1 to {len(versions)}: a number in both would name another "
                    f"value. Set max_versions of the path below {first} and write it once"
                )
            for number, values in enumerate(versions, start=1):
                if values is not None and not _is_text_mapping(values):
                    raise SecretsError(
                        f"export: version {number} of {path!r} is not a mapping of text to text"
                    )
            held[path] = versions
        refuse_empty(self, bool(held), f"secret below {self.namespace!r}", SecretsError)
        doc = {"schema": _EXPORT_SCHEMA, "secrets": held, "left_behind": list(_LEFT_BEHIND)}
        sealed = self._sealer.seal(json.dumps(doc, sort_keys=True).encode("utf-8"), recipient)
        (dest / _EXPORT_FILE).write_bytes(sealed)
        return build_manifest(dest, self.slot, fmt, _EXPORT_LIMITS)

    def _load(self, sealed: bytes) -> dict[str, Versions]:
        doc = json.loads(self._sealer.open(sealed))
        if doc["schema"] != _EXPORT_SCHEMA:
            raise ValueError("unknown export schema")
        held: dict[str, Versions] = {}
        for path, versions in doc["secrets"].items():
            _check_path(path)
            if len(versions) > _MAX_VERSION:
                raise ImportRefused([f"{path!r} has a history over {_MAX_VERSION} versions"])
            if all(v is None for v in versions) or not all(
                v is None or _is_text_mapping(v) for v in versions
            ):
                raise ValueError("not the versions of a secret")
            held[path] = versions
        return held

    def _refuse_what_would_not_fit(
        self, held: Mapping[str, Versions], present: Mapping[str, Mapping[str, Any]]
    ) -> None:
        """A path that keeps fewer versions would drop the oldest ones without a word."""
        status, doc = self._call("GET", f"{self.mount}/config")
        if status != 200:
            raise self._fail("read the config of", self.mount, status)
        config = self._data(self.mount, "read the config of", status, doc)
        if "max_versions" not in config:
            raise _bad(f"the config of {self.mount!r} lacks max_versions", status)
        for path, versions in held.items():
            own = int(present.get(path, {}).get("max_versions") or 0)
            keep = own or int(config["max_versions"] or 0) or _KEPT_BY_DEFAULT
            oldest = next(i for i, v in enumerate(versions) if v is not None)
            if len(versions) - oldest > keep:
                raise ImportRefused([f"{path!r} has more versions than are kept here ({keep})"])

    @staticmethod
    def _settings(meta: Mapping[str, Any]) -> dict[str, Any]:
        """The path's own settings, those that differ from none."""
        names = ("max_versions", "cas_required", "delete_version_after", "custom_metadata")
        return {n: meta[n] for n in names if meta.get(n) not in (None, 0, False, "", "0s", {})}

    def _refuse_missing_rights(self, needed: Mapping[str, set[str]]) -> None:
        paths = sorted(needed)
        for start in range(0, len(paths), 100):
            batch = paths[start : start + 100]
            status, doc = self._call("POST", "sys/capabilities-self", {"paths": batch})
            if status != 200:
                raise self._fail("ask for the rights on", batch[0], status)
            for path in batch:
                have = doc.get(path, (doc.get("data") or {}).get(path))
                if not isinstance(have, list):
                    raise _bad(f"the rights on {path!r} were not answered", status)
                missing = needed[path] - set(have)
                if missing and "root" not in have:
                    raise ImportRefused(
                        [
                            f"the token may not {', '.join(sorted(missing))} on {path!r}; "
                            "nothing was changed"
                        ]
                    )

    def _write_version(self, path: str, number: int, values: Mapping[str, str] | None) -> None:
        body = {"data": values or _PLACEHOLDER, "options": {"cas": number - 1}}
        status, doc = self._call("POST", self._kv("data", path), body)
        if status != 200 or (doc.get("data") or {}).get("version") != number:
            raise self._fail(f"import version {number} of", path, status)
        if values is None:  # at once: it is never left as what a reader gets
            status, _ = self._call("POST", self._kv("destroy", path), {"versions": [number]})
            if status not in (200, 204):
                raise self._fail("destroy a placeholder of", path, status)

    def _remove_history(self, path: str) -> None:
        status, _ = self._call("DELETE", self._kv("metadata", path))
        if status not in (200, 204):
            raise self._fail("import over", path, status)

    def _write_settings(self, path: str, settings: Mapping[str, Any]) -> None:
        status, _ = self._call("POST", self._kv("metadata", path), settings)
        if status not in (200, 204):
            raise self._fail("keep the settings of", path, status)

    def _rewrite(self, path: str, versions: Versions, settings: Mapping[str, Any]) -> None:
        """A fresh history: version n is written n-th.  Whatever stops it, no version of it
        stays readable, and the path's settings stay."""
        self._remove_history(path)
        try:
            if settings:
                self._write_settings(path, settings)
            for number, values in enumerate(versions, start=1):
                self._write_version(path, number, values)
        except BaseException as exc:
            state = self._abandon(path, len(versions), settings)
            if not isinstance(exc, Exception):
                raise
            raise _bad(
                f"import of {path!r} stopped ({exc}); the path is {state}; run the import again",
                getattr(exc, "status", 0),
            ) from exc

    def _abandon(self, path: str, count: int, settings: Mapping[str, Any]) -> str:
        """Destroy what a stopped rewrite wrote and keep the settings; say what is left."""
        kept = not settings
        if settings:
            try:
                self._write_settings(path, settings)
                kept = True
            except SecretsError:
                pass
        # by number up to the last: a write may have landed although its reply was lost
        try:
            status, _ = self._call(
                "POST", self._kv("destroy", path), {"versions": list(range(1, count + 1))}
            )
            destroyed = status in (200, 204)
        except SecretsError:
            destroyed = False
        state = "absent"
        if not destroyed:
            try:
                self._remove_history(path)
                kept = not settings
            except SecretsError:
                state = "partly written, do not use it"
        if not kept:
            state += f" and lacks its settings, set them again: {json.dumps(settings)}"
        return state

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        self._need_portable()
        staged = read_export(self, src, manifest, _EXPORT_LIMITS.tighten(limits))
        if set(staged) != {_EXPORT_FILE}:
            raise ImportRefused([f"a secrets export is the one file {_EXPORT_FILE}"])
        held = parsed("secrets this store's key opens", lambda: self._load(staged[_EXPORT_FILE]))
        present = {path: self._metadata(path) for path in self.list("")}
        self._refuse_what_would_not_fit(held, present)
        old = {path: self._versions(path, meta) for path, meta in present.items()}
        changed = [p for p in sorted(held) if old.get(p) != held[p]]
        gone = sorted(set(old) - set(held))
        lost = gone + [
            path for path in changed if path in old and _loses(present[path], old[path], held[path])
        ]
        refuse_removal(self, lost)
        needed: dict[str, set[str]] = {}
        for path in gone:
            needed[f"{self.mount}/metadata/{self.namespace}/{path}"] = {"delete"}
        for path in changed:
            below = f"{self.namespace}/{path}"
            meta = {"read", "delete"}
            if self._settings(present.get(path, {})):
                meta |= {"create", "update"}
            needed[f"{self.mount}/metadata/{below}"] = meta
            needed[f"{self.mount}/data/{below}"] = {"create", "update"}
            needed[f"{self.mount}/destroy/{below}"] = {"update"}
        self._refuse_missing_rights(needed)
        # everything is written before anything is taken out
        for path in changed:
            self._rewrite(path, held[path], self._settings(present.get(path, {})))
        for path in gone:
            self._remove_history(path)
        return len(staged)

    # ---------------------------------------------------------------- lifecycle
    def close(self) -> None:
        if not self._scratch:
            return
        for path in self.list(""):
            self._call("DELETE", self._kv("metadata", path))
        if self._policy_ready:
            self._call("DELETE", f"sys/policies/acl/{self.policy}")


def make(
    *,
    token_env: str = "LAB_SECRETS_DEV_TOKEN",
    mount: str = "secret",
    namespace: str | None = None,
    scratch: bool = True,
    ensure_mount: bool = True,
    timeout: float = 10.0,
    allow_plaintext: bool = False,
    capability: str = "secrets",
    portable: bool = False,
    disposable: bool = False,
    allow_removal: bool = False,
    allow_empty_export: bool = False,
    export_ceiling: str | None = None,
    identity_file: str | None = None,
) -> OpenBaoStore:
    """A store on the ``secrets`` endpoint.  ``scratch`` gives each subject its own namespace,
    removed on ``close()``; otherwise ``namespace`` names a standing one.  ``portable`` adds export
    and import (``identity_file``: the ``age`` key this store imports with); ``disposable`` says an
    import may wipe the namespace (the conformance checks need it)."""
    if portable and scratch and not disposable:
        raise AdapterConfigError(
            "portable: a scratch namespace holds nothing to move; set scratch and namespace"
        )
    if scratch:
        namespace = namespace or f"hnx-conform/{_random.token_hex(6)}"
    elif not namespace:
        raise ValueError("a standing store needs a namespace")
    return OpenBaoStore(
        resolve(capability, env_only=True, schemes=("http", "https")).url,
        env_secret(token_env),
        mount=mount,
        namespace=namespace,
        ensure_mount=ensure_mount,
        scratch=scratch,
        timeout=timeout,
        allow_plaintext=allow_plaintext,
        portable=portable,
        disposable=disposable,
        allow_removal=allow_removal,
        allow_empty_export=allow_empty_export,
        export_ceiling=export_ceiling,
        identity_file=identity_file,
    )
