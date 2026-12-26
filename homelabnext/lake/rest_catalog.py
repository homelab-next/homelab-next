# SPDX-License-Identifier: Apache-2.0
"""A standard-library client for the Iceberg REST catalog API (checked against Lakekeeper 0.14).

Only what the lake adapter needs: the warehouse ``prefix`` from ``GET /v1/config`` (under
``overrides`` or ``defaults``; Lakekeeper 0.14 serves it under ``defaults``), listing a
namespace's tables (with ``pageToken`` paging), loading a table's metadata, and committing
``set-properties`` / ``remove-properties`` updates guarded by ``assert-table-uuid``.  Errors use
the spec's error model (``{"error": {"message", "type", "code"}}``): 404 becomes
:class:`~.errors.UnknownTable`, everything else :class:`~.errors.LakeError`; a ``409`` commit
conflict is :class:`CommitConflict` so the caller can reload and retry.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

from homelabnext._http import ResponseTooLarge, safe_urlopen

from .errors import LakeError, UnknownTable

__all__ = ["CommitConflict", "RestCatalog"]


class CommitConflict(LakeError):
    pass


def _too_large(limit: int, partial: bytes, path: str) -> str:
    """The refusal of a reply over ``limit`` bytes. A table's metadata that outgrows the cap is
    almost always a table whose snapshots were never expired (every snapshot carries a
    ``manifest-list``), so the message counts the ones in the part already read."""
    msg = f"response larger than {limit} bytes"
    n = partial.count(b'"manifest-list"')
    if n and "/tables/" in path:
        msg += (
            f" (the table's metadata holds at least {n} snapshots within the first {limit} bytes:"
            " expire its snapshots, or raise the catalog reply cap)"
        )
    return msg


def _q(part: str) -> str:
    return urllib.parse.quote(part, safe="")


class RestCatalog:
    def __init__(
        self,
        base_url: str,
        *,
        warehouse: str,
        api_root: str = "/catalog",
        prefix_optional: bool = False,
        auth: Callable[[], str | None] | None = None,
        timeout: float = 15.0,
        max_bytes: int = 16 << 20,
        opener: urllib.request.OpenerDirector | None = None,
    ):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise LakeError("catalog base URL must be http(s)://host:port")
        self.root = base_url.rstrip("/") + "/" + api_root.strip("/")
        self.warehouse = warehouse
        self._auth = auth
        self._timeout = timeout
        self.max_bytes = max_bytes
        self._prefix: str | None = None
        #: set per target, never as a default: a catalog whose config names no warehouse prefix
        #: (the Apache REST catalog serves ``/v1/namespaces`` directly) is an error unless the
        #: caller says that is its shape
        self._prefix_optional = prefix_optional
        #: how requests are sent: by default same-origin redirects only, and only for GET/HEAD
        #: (writes follow none); a caller that sends a credential passes
        #: :func:`homelabnext._http.credential_opener` (no redirect, no proxy)
        self._opener = opener

    def __repr__(self) -> str:
        return f"RestCatalog(<endpoint>, warehouse={self.warehouse!r})"

    # ---------------------------------------------------------------- transport
    def _call(self, method: str, path: str, body: Any = None, *, renewed: bool = False) -> Any:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self._auth is not None:
            tok = self._auth()
            if tok:
                headers["Authorization"] = tok
        req = urllib.request.Request(self.root + path, data=data, headers=headers, method=method)
        try:
            send = self._opener.open if self._opener is not None else safe_urlopen
            with send(req, timeout=self._timeout) as resp:
                raw = resp.read(self.max_bytes + 1)
                if len(raw) > self.max_bytes:
                    raise ResponseTooLarge(_too_large(self.max_bytes, raw, path))
        except urllib.error.HTTPError as exc:
            # a 401 was refused before it was acted on, so it is safe to send again, once, with a
            # token fetched anew (an auth that can: client_credentials.ClientCredentials)
            renew = getattr(self._auth, "renew", None)
            if exc.code == 401 and renew is not None and not renewed:
                exc.close()
                renew()
                return self._call(method, path, body, renewed=True)
            detail = exc.read(4000)
            msg = detail.decode("utf-8", "replace")[:300]
            try:
                err = json.loads(detail).get("error") or {}
                msg = f"{err.get('type', '')}: {err.get('message', '')}".strip(": ")
            except (ValueError, AttributeError, RecursionError):
                pass
            bare = f"catalog {method} {path.split('?')[0]}: HTTP {exc.code}"
            cls = {404: UnknownTable, 409: CommitConflict}.get(exc.code, LakeError)
            err_out = cls(f"{bare} {msg}")
            # the status line alone, without the server's words, for a caller that must not
            # repeat them (a reply can echo the request, its credential included)
            err_out.bare = bare  # type: ignore[attr-defined]
            raise err_out from None
        except ResponseTooLarge as exc:
            raise LakeError(f"catalog reply: {exc}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise LakeError(f"cannot reach the catalog: {type(exc).__name__}: {exc}") from None
        if not raw:
            return None
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            raise LakeError("catalog reply is not JSON") from None

    @property
    def prefix(self) -> str:
        if self._prefix is None:
            doc = self._call("GET", f"/v1/config?warehouse={_q(self.warehouse)}") or {}
            pre = (doc.get("overrides") or {}).get("prefix") or (doc.get("defaults") or {}).get(
                "prefix"
            )
            if not pre and not self._prefix_optional:
                raise LakeError(f"catalog config for warehouse {self.warehouse!r} has no prefix")
            self._prefix = str(pre or "")
        return self._prefix

    @property
    def _v1(self) -> str:
        """The API path up to the namespaces: ``/v1/<prefix>``, or ``/v1`` for a prefix-less catalog."""
        return f"/v1/{_q(self.prefix)}" if self.prefix else "/v1"

    def _ns(self, namespace: str) -> str:
        return f"{self._v1}/namespaces/{_q(namespace)}"

    # ---------------------------------------------------------------- API
    def list_namespaces(
        self, limit: int | None = None, parent: list[str] | None = None
    ) -> list[list[str]]:
        """Every top-level namespace of the warehouse (or every namespace directly under
        ``parent``), each as its levels (``["ocsf"]``); more than ``limit`` fails."""
        names: list[list[str]] = []
        token: str | None = None
        for _ in range(10_000):
            path = f"{self._v1}/namespaces"
            query = []
            if parent:
                query.append(f"parent={_q(chr(0x1F).join(parent))}")
            if token:
                query.append(f"pageToken={_q(token)}")
            if query:
                path += "?" + "&".join(query)
            doc = self._call("GET", path) or {}
            for ns in doc.get("namespaces") or []:
                if not isinstance(ns, list) or not all(isinstance(p, str) for p in ns):
                    raise LakeError("catalog namespace listing: a namespace is not a list of text")
                names.append(ns)
            if limit is not None and len(names) > limit:
                raise LakeError(f"catalog namespace listing: over {limit} namespaces")
            token = doc.get("next-page-token")
            if not token:
                return names
        raise LakeError("catalog namespace listing did not terminate")

    def list_tables(self, namespace: str, limit: int | None = None) -> list[str]:
        """The tables of ``namespace``; more than ``limit`` fails."""
        names: list[str] = []
        token: str | None = None
        for _ in range(10_000):
            path = self._ns(namespace) + "/tables"
            if token:
                path += f"?pageToken={_q(token)}"
            doc = self._call("GET", path) or {}
            for ident in doc.get("identifiers") or []:
                if not isinstance(ident, dict) or not isinstance(ident.get("name"), str):
                    raise LakeError("catalog table listing: an identifier names no table")
                names.append(ident["name"])
            if limit is not None and len(names) > limit:
                raise LakeError(f"catalog table listing: over {limit} tables")
            token = doc.get("next-page-token")
            if not token:
                return names
        raise LakeError("catalog table listing did not terminate")

    def load_table_doc(self, namespace: str, table: str) -> dict[str, Any]:
        """The whole load-table reply: ``metadata-location`` (the pointer the catalog holds) and
        ``metadata`` (what that file says)."""
        doc = self._call("GET", self._ns(namespace) + f"/tables/{_q(table)}")
        if not isinstance(doc, dict):
            raise LakeError(f"catalog: table {table!r} load returned no document")
        return doc

    def load_table(self, namespace: str, table: str) -> dict[str, Any]:
        doc = self.load_table_doc(namespace, table)
        meta = (doc or {}).get("metadata")
        if not isinstance(meta, dict):
            raise LakeError(f"catalog: table {table!r} has no metadata in its load result")
        return meta

    def set_properties(
        self,
        namespace: str,
        table: str,
        updates: Mapping[str, str],
        *,
        table_uuid: str,
        removals: list[str] | None = None,
    ) -> dict[str, Any]:
        changes: list[dict[str, Any]] = [{"action": "set-properties", "updates": dict(updates)}]
        if removals:
            changes.append({"action": "remove-properties", "removals": list(removals)})
        body = {
            "requirements": [{"type": "assert-table-uuid", "uuid": table_uuid}],
            "updates": changes,
        }
        doc = self._call("POST", self._ns(namespace) + f"/tables/{_q(table)}", body)
        return (doc or {}).get("metadata") or {}

    def remove_snapshots(
        self,
        namespace: str,
        table: str,
        snapshot_ids: list[int],
        *,
        main_snapshot_id: int,
        table_uuid: str,
    ) -> dict[str, Any]:
        """Remove ``snapshot_ids`` (metadata only: no data, manifest or metadata file is deleted)
        in one commit that asserts the table is the one read and ``main`` still points at
        ``main_snapshot_id``; a commit that lost a race raises :class:`CommitConflict`."""
        body = {
            "requirements": [
                {"type": "assert-table-uuid", "uuid": table_uuid},
                {"type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": main_snapshot_id},
            ],
            "updates": [{"action": "remove-snapshots", "snapshot-ids": list(snapshot_ids)}],
        }
        doc = self._call("POST", self._ns(namespace) + f"/tables/{_q(table)}", body)
        return (doc or {}).get("metadata") or {}


def current_schema_fields(meta: Mapping[str, Any]) -> list[dict[str, Any]]:
    sid = meta.get("current-schema-id")
    for s in meta.get("schemas") or []:
        if s.get("schema-id") == sid:
            return list(s.get("fields") or [])
    if "schema" in meta:  # format v1
        return list(meta["schema"].get("fields") or [])
    raise LakeError("table metadata has no current schema")


def current_snapshot(meta: Mapping[str, Any]) -> dict[str, Any] | None:
    sid = meta.get("current-snapshot-id")
    if sid in (None, -1):
        return None
    for s in meta.get("snapshots") or []:
        if s.get("snapshot-id") == sid:
            return dict(s)
    return None
