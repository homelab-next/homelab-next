# SPDX-License-Identifier: Apache-2.0
"""An ``object-store`` adapter for S3-compatible servers (written against Garage v1.0), stdlib only.

``S3ObjectStore`` implements :class:`conformance.protocols.object_store.ObjectStore` over the S3
REST API with path-style addressing and SigV4 header signing (:mod:`.sigv4`):

* ``create_bucket`` PUT /bucket; ``BucketAlreadyOwnedByYou`` counts as success (idempotent);
* ``put``/``get``/``head``/``delete`` on /bucket/key; user metadata travels as ``x-amz-meta-*``;
* ``list`` is ListObjectsV2 (``prefix``, ``max-keys``, ``continuation-token``, ``encoding-type=url``);
  the opaque ``next`` token is the server's ``NextContinuationToken``.

Keys are opaque text: each is percent-encoded once, ``/`` kept, and a path segment that is only
``.`` or ``..`` has its dots encoded as ``%2E`` so no hop between here and the server can resolve
it as a path; the server decodes the key back verbatim.  The signature covers SigV4's canonical
URI: ``UriEncode`` of the decoded path, once (S3 performs no second encoding and no
normalisation), which is the path as sent except that a dot segment sent as ``%2E`` is signed as
``.``.  Garage v2 (and MinIO) rebuild it that way; Garage v1 signed the raw path, so a dot-segment
key no longer signs alike for a v1 server.

Errors map to the protocol's types: ``NoSuchBucket``, ``NoSuchKey``, anything else
``ObjectStoreError`` with the HTTP status and the S3 error code, never a credential.  A HEAD has no
body, so a 404 there is disambiguated with a HeadBucket.

**Export and import** (ADR-0040 decision 6; feature ``portable``, off unless the target sets
``portable``) is the ``object-tree`` format: every bucket under the adapter's bucket prefix
(empty ones too), every key as that text in ``index.json`` beside a numbered file with its bytes,
and its user metadata.  Objects are streamed both ways; an import first copies the verified tree
to a temporary directory, so it needs that much free space there.

**An import removes what the export does not hold**: every other object of the buckets under the
prefix, and every other bucket under it (with an empty ``bucket_prefix``, every other bucket the
key may list).  On a store that is not ``disposable`` it is refused before the first write,
naming how many and the first of them, unless ``allow_removal`` is set.  A key both hold gets
the export's bytes and metadata; one that already has them is read and not written, so a second
import writes nothing.  An export that finds no bucket is refused unless
``allow_empty_export`` is set.  Export and import hold keys, bucket names, sizes and metadata to
one rule, and each refusal names the object.  Not carried: content types and
other object headers, versions, tags, locks, policies, ACLs, lifecycle and bucket settings,
unfinished multipart uploads, access keys, and buckets the key may not list.  (Garage 2.5.0 has
no versioning: it answers 501 ``NotImplemented`` to PutBucketVersioning.)  Refused: an object
over 5 GiB (one PUT), over 100,000 files or 64 GiB in all, a key over 1024 bytes, or metadata or
a bucket name this adapter could not write back (metadata names: ``a-z 0-9 _ . -``).  A store in use is not frozen: what changes during an export may or may not
be in it.  An import is not atomic: one a server error stops is finished by running it again; a
missing right is met at the first write that needs it, not before.

An export also needs ``export_ceiling``, the TLP ceiling of the place it is written to; this
adapter shows no labels, so only ``red`` lets one through.

Garage specifics the lab relies on: the region is the server's ``s3_region`` (``LAB_S3_REGION``),
and the key must hold the ``createBucket`` permission for the suite's ``create_bucket`` calls
(``compose/lab-in-a-box/fakes/lab_init.py`` grants it).  Logical bucket names get a per-run prefix
(``bucket_prefix="auto"``) so repeated runs against one server never share a bucket.  The lab
runs Garage v2, whose breaking changes are in its admin API and configuration, neither of which
this adapter uses; the admin API v2 calls are ``lab_init.py``'s.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import secrets
import ssl
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._http import check_plaintext
from homelabnext.modules.importcheck import (
    ImportRefused,
    Limits,
    build_manifest,
    copy_tree,
)

from . import sigv4
from ._env import AdapterConfigError, env_reader, resolve, run_token
from ._portable import canonical_json, empty_dest, guards, parsed, refuse_empty, refuse_removal

__all__ = ["S3ObjectStore", "make_object_store"]


def _proto() -> Any:
    """The protocol's types, imported on first use (``conformance.protocols`` ships in the wheel;
    the rest of ``conformance/`` is a checkout directory)."""
    from conformance.protocols import object_store

    return object_store


_BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_META = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
DEFAULT_MAX_BYTES = 64 << 20
_CHUNK = 1 << 20
_EXPORT_SCHEMA = "homelabnext.object-export/1"  # the fake's, so either imports the other's
#: the largest object one PUT takes, and what an export may hold in all
EXPORT_LIMITS = Limits(max_files=100_000, max_bytes=64 << 30, max_file_bytes=5 << 30)
_LEFT_BEHIND = (
    "content types and other object headers but user metadata",
    "object versions and delete markers",
    "object tags, locks and legal holds",
    "bucket policies, ACLs, lifecycle, CORS and encryption settings",
    "unfinished multipart uploads",
    "access keys",
    "buckets the access key may not list",
)


class S3ObjectStore:
    features: tuple[str, ...] = ("metadata",)
    slot = "object-store"
    export_formats: tuple[str, ...] = ("object-tree",)
    limits = EXPORT_LIMITS

    def __init__(
        self,
        base_url: str,
        *,
        credentials: Callable[[], tuple[str, ...]],
        region: str,
        bucket_prefix: str = "",
        allow_plaintext: bool = False,
        timeout: float = 15.0,
        clock: Callable[[], datetime] | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        portable: bool = False,
        disposable: bool = False,
        allow_removal: bool = False,
        allow_empty_export: bool = False,
        export_ceiling: str | None = None,
    ):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        if parts.path not in ("", "/") or parts.query:
            raise ValueError("base_url must be scheme://host:port only (path-style addressing)")
        check_plaintext(base_url, credentials=True, allow_plaintext=allow_plaintext)
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = parts.port
        self._netloc = parts.netloc
        self._creds = credentials
        self._region = region
        self._prefix = bucket_prefix
        self._timeout = timeout
        self._clock = clock or (lambda: datetime.now(UTC))
        self.max_bytes = max_bytes
        guards(self, disposable, allow_removal, allow_empty_export, export_ceiling)
        self._portable = portable is True
        if self._portable:
            self.features = (*type(self).features, "portable")

    def __repr__(self) -> str:
        return "S3ObjectStore(<endpoint>)"

    def close(self) -> None:
        pass

    # ------------------------------------------------------------------ naming
    def _bucket(self, bucket: str) -> str:
        name = self._prefix + bucket
        if not isinstance(bucket, str) or not _BUCKET.fullmatch(name):
            raise ValueError(f"not a valid bucket name: {bucket!r}")
        return name

    @staticmethod
    def _key(key: str) -> str:
        if not isinstance(key, str) or not key:
            raise ValueError("an object key must be a non-empty string")
        segs = []
        for seg in sigv4.uri_encode(key, keep_slash=True).split("/"):
            segs.append(seg.replace(".", "%2E") if seg in (".", "..") else seg)
        return "/".join(segs)

    # ------------------------------------------------------------------ transport
    def _exchange(
        self,
        method: str,
        bucket: str | None,
        key: str | None,
        handle: Callable[[http.client.HTTPResponse], Any],
        *,
        query: list[tuple[str, str]] | None = None,
        body: Any = b"",
        payload: str | None = None,
        length: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:
        """One signed request; ``handle`` reads the answer while the connection is open.  A
        ``body`` that is a file comes with its SHA-256 (``payload``) and ``length``."""
        name = "/" if bucket is None else "/" + self._bucket(bucket)
        path = name + ("" if key is None else "/" + self._key(key))
        canonical = name + ("" if key is None else "/" + sigv4.uri_encode(key, keep_slash=True))
        query = list(query or [])
        qs = sigv4.canonical_query(query)
        send = {"host": self._netloc, **dict(headers or {})}
        access, secret = self._creds()[:2]
        send.update(
            sigv4.sign(
                method,
                canonical,
                query,
                send,
                payload or hashlib.sha256(body).hexdigest(),
                access_key=access,
                secret_key=secret,
                region=self._region,
                service="s3",
                when=self._clock(),
                content_sha256_header=True,
            )
        )
        if length is not None:
            send["content-length"] = str(length)  # or a file is sent chunked
        if self._scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        try:
            conn.request(method, path + ("?" + qs if qs else ""), body=body, headers=send)
            return handle(conn.getresponse())
        except (OSError, http.client.HTTPException) as exc:
            raise _proto().ObjectStoreError(
                f"transport error talking to the object store: {type(exc).__name__}"
            ) from None
        finally:
            conn.close()

    def _read(self, method: str, resp: http.client.HTTPResponse) -> bytes:
        data = resp.read(self.max_bytes + 1)
        if len(data) > self.max_bytes:
            raise _proto().ObjectStoreError(f"{method} reply larger than {self.max_bytes} bytes")
        return data

    def _call(
        self, method: str, bucket: str | None, key: str | None = None, **kw: Any
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        return self._exchange(
            method,
            bucket,
            key,
            lambda resp: (resp.status, resp.headers, self._read(method, resp)),
            **kw,
        )

    @staticmethod
    def _error(status: int, body: bytes, what: str) -> Any:
        code = message = ""
        if body:
            try:
                root = ET.fromstring(body)
                code = (root.findtext("Code") or "").strip()
                message = (root.findtext("Message") or "").strip()
            except ET.ParseError:
                message = body[:200].decode("utf-8", "replace")
        text = f"{what}: HTTP {status} {code or '(no S3 error code)'}"
        if message:
            text += f": {message[:200]}"
        if code == "NoSuchBucket":
            return _proto().NoSuchBucket(text)
        if code == "NoSuchKey":
            return _proto().NoSuchKey(text)
        return _proto().ObjectStoreError(text)

    @staticmethod
    def _meta(metadata: Mapping[str, str]) -> dict[str, str]:
        meta = {}
        for name, value in metadata.items():
            n = str(name).lower()
            v = str(value)
            if not _META.fullmatch(n) or not v.isascii() or any(c in v for c in "\r\n"):
                raise ValueError(f"metadata {name!r}: names [a-z0-9_.-], values one ASCII line")
            meta[n] = v
        return meta

    @staticmethod
    def _put_headers(meta: Mapping[str, str]) -> dict[str, str]:
        return {
            "content-type": "application/octet-stream",
            **{f"x-amz-meta-{n}": v for n, v in meta.items()},
        }

    # ------------------------------------------------------------------ contract
    def create_bucket(self, bucket: str) -> None:
        status, _, body = self._call("PUT", bucket)
        if status in (200, 204):
            return
        err = self._error(status, body, f"create bucket {bucket!r}")
        if "BucketAlreadyOwnedByYou" in str(err):
            return
        raise err

    def put(
        self, bucket: str, key: str, data: bytes, *, metadata: Mapping[str, str] | None = None
    ) -> Any:
        meta = self._meta(metadata or {})
        headers = self._put_headers(meta)
        status, h, body = self._call("PUT", bucket, key, body=bytes(data), headers=headers)
        if status != 200:
            raise self._error(status, body, f"put {key!r}")
        return _proto().ObjectInfo(key, len(data), (h.get("ETag") or "").strip('"'), meta)

    def get(self, bucket: str, key: str) -> bytes:
        status, _, body = self._call("GET", bucket, key)
        if status != 200:
            raise self._error(status, body, f"get {key!r}")
        return body

    def head(self, bucket: str, key: str) -> Any:
        status, h, body = self._call("HEAD", bucket, key)
        if status == 404:
            b_status, _, _ = self._call("HEAD", bucket)
            if b_status == 404:
                raise _proto().NoSuchBucket(f"head {key!r}: no bucket {bucket!r}")
            raise _proto().NoSuchKey(f"head {key!r}: no such key")
        if status != 200:
            raise self._error(status, body, f"head {key!r}")
        meta = {
            k.lower()[len("x-amz-meta-") :]: v
            for k, v in h.items()
            if k.lower().startswith("x-amz-meta-")
        }
        return _proto().ObjectInfo(
            key, int(h.get("Content-Length") or 0), (h.get("ETag") or "").strip('"'), meta
        )

    def delete(self, bucket: str, key: str) -> None:
        status, _, body = self._call("DELETE", bucket, key)
        if status in (200, 204):
            return
        err = self._error(status, body, f"delete {key!r}")
        if isinstance(err, _proto().NoSuchKey):
            return
        raise err

    def list(
        self, bucket: str, prefix: str = "", *, limit: int = 1000, after: str | None = None
    ) -> Any:
        if not 1 <= int(limit) <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        query = [
            ("list-type", "2"),
            ("encoding-type", "url"),
            ("max-keys", str(int(limit))),
            ("prefix", prefix),
        ]
        if after is not None:
            query.append(("continuation-token", after))
        status, _, body = self._call("GET", bucket, query=query)
        if status != 200:
            raise self._error(status, body, f"list {bucket!r}")
        return _parse_list(body)

    # ------------------------------------------------------------------ export and import
    def _need_portable(self) -> None:
        if not self._portable:
            raise _proto().ObjectStoreError("this adapter is not configured `portable`")

    def buckets(self) -> tuple[str, ...]:
        """Every bucket under the adapter's prefix, without it."""
        names: list[str] = []
        token, seen = None, set()
        while True:
            query = [] if token is None else [("continuation-token", token)]
            status, _, body = self._call("GET", None, query=query)
            if status != 200:
                raise self._error(status, body, "list buckets")
            found, token = _parse_buckets(body)
            names += found
            if token is None:
                break
            if token in seen:
                raise _proto().ObjectStoreError("list buckets: the server repeats a page")
            seen.add(token)
        cut = len(self._prefix)
        return tuple(sorted(n[cut:] for n in names if n.startswith(self._prefix)))

    def _object_problem(self, key: str, meta: Mapping[str, str]) -> str | None:
        """Why this store could not hold the object exactly: one rule for export and import."""
        try:
            size = len(key.encode("utf-8"))
        except UnicodeEncodeError:
            return "its key is not UTF-8 text"
        if not 1 <= size <= 1024:
            return "its key is not 1 to 1024 bytes, which is what S3 takes"
        try:
            same = self._meta(meta) == meta
        except ValueError:
            same = False
        if not same or any(v != v.strip() or v.startswith("=?") for v in meta.values()):
            return "its metadata could not be written back as it is"
        return None

    def _keys(self, bucket: str) -> list[str]:
        """Every key of a bucket, the listing paged to its end."""
        keys: dict[str, None] = {}
        after = None
        while True:
            page = self.list(bucket, after=after)
            if any(k in keys for k in page.keys):
                raise _proto().ObjectStoreError("list: the server repeats a page")
            keys.update(dict.fromkeys(page.keys))
            if page.next is None:
                return list(keys)
            after = page.next

    def _download(self, bucket: str, key: str, path: Path, room: int) -> tuple[int, dict[str, str]]:
        """Stream one object into ``path``: its size and user metadata."""

        def handle(resp: http.client.HTTPResponse) -> tuple[int, dict[str, str]]:
            if resp.status != 200:
                raise self._error(resp.status, self._read("GET", resp), f"export {key!r}")
            meta = {
                k.lower()[len("x-amz-meta-") :]: v
                for k, v in resp.headers.items()
                if k.lower().startswith("x-amz-meta-")
            }
            problem = self._object_problem(key, meta)
            if problem:
                raise _proto().ObjectStoreError(f"export: {bucket!r} {key!r}: {problem}")
            declared = resp.headers.get("Content-Length")
            size = 0
            with path.open("xb") as out:
                while chunk := resp.read(_CHUNK):
                    size += len(chunk)
                    if size > room:
                        raise _proto().ObjectStoreError(
                            f"export {key!r}: over the size limit of an export"
                        )
                    out.write(chunk)
            if declared is not None and size != int(declared):
                raise _proto().ObjectStoreError(f"export {key!r}: the object arrived cut short")
            return size, meta

        return self._exchange("GET", bucket, key, handle)

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        self._need_portable()
        dest = empty_dest(self, dest, fmt)
        buckets = self.buckets()
        refuse_empty(self, bool(buckets), "bucket", _proto().ObjectStoreError)
        (dest / "objects").mkdir()
        index: dict[str, list[dict[str, Any]]] = {}
        count = total = 0
        for bucket in buckets:
            if not _BUCKET.fullmatch(self._prefix + bucket):
                raise _proto().ObjectStoreError(f"export: cannot address bucket {bucket!r}")
            index[bucket] = []
            for key in self._keys(bucket):
                count += 1
                if count >= self.limits.max_files:  # index.json is a file too
                    raise _proto().ObjectStoreError("export: more objects than an export holds")
                name = f"objects/{count:08d}"
                room = min(self.limits.max_file_bytes, self.limits.max_bytes - total)
                size, meta = self._download(bucket, key, dest / name, room)
                total += size
                index[bucket].append({"key": key, "file": name, "metadata": meta, "size": size})
        doc = {"schema": _EXPORT_SCHEMA, "buckets": index, "left_behind": list(_LEFT_BEHIND)}
        (dest / "index.json").write_bytes(canonical_json(doc))
        return build_manifest(dest, self.slot, fmt, self.limits)

    def _load(self, tree: Path, manifest: Mapping[str, Any]) -> dict[str, list[tuple]]:
        """The export's buckets, each object checked for whether this store can hold it."""
        files = {f["path"]: f for f in manifest["files"]}
        doc = json.loads((tree / "index.json").read_bytes().decode("utf-8"))
        if doc["schema"] != _EXPORT_SCHEMA:
            raise ValueError("unknown export schema")
        plan: dict[str, list[tuple]] = {}
        used = {"index.json"}
        for bucket, rows in doc["buckets"].items():
            self._bucket(bucket)
            plan[bucket] = []
            keys: set[str] = set()
            for row in rows:
                key, name, meta = row["key"], row["file"], row["metadata"]
                if not isinstance(key, str) or key in keys or name in used:
                    raise ValueError("a key or a file is named twice, or a key is not text")
                problem = self._object_problem(key, meta)
                if problem:
                    raise ImportRefused([f"{bucket!r} {key!r}: {problem}"])
                if files[name]["size"] != row["size"]:
                    raise ValueError("a file is not as long as the index says")
                keys.add(key)
                used.add(name)
                plan[bucket].append((key, files[name], meta))
        if used != set(files):
            raise ValueError("a file the index does not name")
        return plan

    def _holds(self, bucket: str, key: str, file: Mapping, meta: Mapping[str, str]) -> bool:
        """Whether the object is already exactly the export's, so an import need not write it.
        It is read through: an ETag is no hash of an object that was uploaded in parts."""

        def handle(resp: http.client.HTTPResponse) -> bool:
            if resp.status != 200:
                raise self._error(resp.status, self._read("GET", resp), f"import {key!r}")
            held = {
                k.lower()[len("x-amz-meta-") :]: v
                for k, v in resp.headers.items()
                if k.lower().startswith("x-amz-meta-")
            }
            if held != meta or resp.headers.get("Content-Length") != str(file["size"]):
                return False
            digest = hashlib.sha256()
            while chunk := resp.read(_CHUNK):
                digest.update(chunk)
            return digest.hexdigest() == file["sha256"]

        return self._exchange("GET", bucket, key, handle)

    def _upload(self, bucket: str, key: str, tree: Path, file: Mapping, meta: Mapping) -> None:
        with (tree / file["path"]).open("rb") as body:
            status, _, reply = self._call(
                "PUT",
                bucket,
                key,
                body=body,
                payload=file["sha256"],
                length=file["size"],
                headers=self._put_headers(meta),
            )
        if status != 200:
            raise self._error(status, reply, f"import {key!r}")

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        self._need_portable()
        with tempfile.TemporaryDirectory(prefix="hnx-s3-import-") as scratch:
            tree = Path(scratch) / "tree"
            copy_tree(
                src,
                manifest,
                tree,
                self.limits.tighten(limits),
                slot=self.slot,
                formats=self.export_formats,
            )
            plan = parsed("buckets and objects", lambda: self._load(tree, manifest))
            held = self.buckets()
            if any(not _BUCKET.fullmatch(self._prefix + b) for b in held):
                raise ImportRefused(["the store holds a bucket this adapter cannot address"])
            wanted = {b: {key for key, _, _ in rows} for b, rows in plan.items()}
            present = {b: self._keys(b) for b in held}
            extra = {b: [k for k in present[b] if k not in wanted.get(b, ())] for b in held}
            lost = [f"{b}/{k}" for b, keys in extra.items() for k in keys]
            refuse_removal(self, lost + [f"{b}/" for b in held if b not in plan])
            # everything is written before anything is taken out
            for bucket, rows in plan.items():
                if bucket not in held:
                    self.create_bucket(bucket)
                there = set(present.get(bucket, ()))
                for key, file, meta in rows:
                    if key not in there or not self._holds(bucket, key, file, meta):
                        self._upload(bucket, key, tree, file, meta)
            for bucket in held:
                for key in extra[bucket]:
                    self.delete(bucket, key)
                if bucket not in plan:
                    status, _, body = self._call("DELETE", bucket)
                    if status not in (200, 204):
                        raise self._error(status, body, f"delete bucket {bucket!r}")
        return len(manifest["files"])


def _xml(body: bytes, root_tag: str, what: str) -> ET.Element:
    """The reply's root, which must be the listing asked for: a page of anything else with status
    200 is not an empty listing."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        raise _proto().ObjectStoreError(f"{what}: reply is not XML") from None
    if _local(root.tag) != root_tag:
        raise _proto().ObjectStoreError(f"{what}: the reply is not a {root_tag}")
    return root


def _parse_buckets(body: bytes) -> tuple[list[str], str | None]:
    root = _xml(body, "ListAllMyBucketsResult", "list buckets")
    names: list[str] = []
    token = None
    listed = False
    for el in root:
        if _local(el.tag) == "Buckets":
            listed = True
            for bucket in el:
                name = next((s.text for s in bucket if _local(s.tag) == "Name"), None)
                if not name:
                    raise _proto().ObjectStoreError("list buckets: a bucket without a name")
                names.append(name)
        elif _local(el.tag) == "ContinuationToken":
            token = (el.text or "").strip() or None
    if not listed:
        raise _proto().ObjectStoreError("list buckets: the reply has no Buckets element")
    return names, token


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_list(body: bytes) -> Any:
    root = _xml(body, "ListBucketResult", "list")
    fields: dict[str, str] = {}
    keys: list[str] = []
    for el in root:
        name = _local(el.tag)
        if name == "Contents":
            for sub in el:
                if _local(sub.tag) == "Key":
                    keys.append(sub.text or "")
                    break
            else:
                raise _proto().ObjectStoreError("list: an entry without a key")
        else:
            fields[name] = (el.text or "").strip()
    if fields.get("EncodingType", "").lower() == "url":
        keys = [urllib.parse.unquote_plus(k) for k in keys]  # "+" is a space (AWS, botocore)
    cut = fields.get("IsTruncated", "").lower()
    if cut not in ("true", "false"):
        raise _proto().ObjectStoreError("list: the reply does not say whether it is complete")
    truncated = cut == "true"
    token = fields.get("NextContinuationToken") or None
    if truncated and not token:
        raise _proto().ObjectStoreError("list: truncated reply without a continuation token")
    return _proto().ListPage(tuple(keys), token if truncated else None)


def make_object_store(
    *,
    domain: str | None = None,
    resolver: Any = None,
    bucket_prefix: str = "auto",
    access_key_env: str = "LAB_S3_ACCESS_KEY",
    secret_key_env: str = "LAB_S3_SECRET_KEY",
    region_env: str = "LAB_S3_REGION",
    allow_plaintext: bool = False,
    portable: bool = False,
    disposable: bool = False,
    allow_removal: bool = False,
    allow_empty_export: bool = False,
    export_ceiling: str | None = None,
) -> S3ObjectStore:
    """Target-file factory: endpoint from the resolver, credentials and region from the env.
    ``portable`` adds export and import; ``disposable`` says an import may wipe what the store
    holds (the conformance checks need it)."""
    if portable and bucket_prefix == "auto" and not disposable:
        raise AdapterConfigError(
            "portable: a per-run bucket_prefix holds nothing to move; set bucket_prefix"
        )
    ep = resolve("object-store", resolver=resolver, domain=domain)
    (region,) = env_reader(region_env)()
    prefix = f"hnx-{run_token()}-" if bucket_prefix == "auto" else bucket_prefix
    if bucket_prefix == "auto" and portable:
        # the portable checks move between two stores: each needs buckets of its own
        prefix += f"{secrets.token_hex(3)}-"
    return S3ObjectStore(
        ep.url,
        credentials=env_reader(access_key_env, secret_key_env),
        region=region,
        bucket_prefix=prefix,
        allow_plaintext=allow_plaintext,
        portable=portable,
        disposable=disposable,
        allow_removal=allow_removal,
        allow_empty_export=allow_empty_export,
        export_ceiling=export_ceiling,
    )
