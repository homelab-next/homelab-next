# SPDX-License-Identifier: Apache-2.0
"""Contract for ``object-store``: S3-like blobs in buckets.

Deliberately the common subset of S3, MinIO, Ceph and a directory on disk.  Keys are opaque text
(``/`` is just a character), values are bytes.  Keys are never resolved as paths: ``../x`` and
``a/../../b`` are either stored under exactly that key or refused (``ValueError`` /
``ObjectStoreError``).  A key is stored as exactly that text - no path syntax, no URL or form
decoding, no case folding: ``a//b``, ``a/./b``, ``./x``, ``a%2Fb``, ``a+b`` and ``Report`` are
keys of their own (or refused), never another name for ``a/b``, ``x``, ``a b`` or ``report``.  A
bucket is its own namespace, not a prefix of one flat key space: no key reaches an object of
another bucket, whatever the separator (``b`` + ``1k`` is not ``b1`` + ``k``; ``x`` + ``y.k`` is
not ``x.y`` + ``k``).  ``list`` is by prefix, ordered by key (code-point order of
the UTF-8 bytes), paginated with an opaque ``next`` token, and names existing objects only: a
deleted key is not listed.

**ADR-0040 decision 6 (leave-the-product export).** :class:`ObjectPortability` (contract 1.1,
optional, feature ``portable``), ``object-tree`` format.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from conformance.protocols.migration import Migratable

if TYPE_CHECKING:  # named in signatures only: not data types of this contract
    from pathlib import Path

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "ObjectPortability.export": "1.1",
    "ObjectPortability.export_formats": "1.1",
    "ObjectPortability.import_": "1.1",
    "ObjectPortability.slot": "1.1",
    "ObjectPortability.buckets": "1.1",
}

__all__ = [
    "ListPage",
    "NoSuchBucket",
    "NoSuchKey",
    "ObjectInfo",
    "ObjectPortability",
    "ObjectStore",
    "ObjectStoreError",
]


class ObjectStoreError(Exception):
    pass


class NoSuchBucket(ObjectStoreError):
    pass


class NoSuchKey(ObjectStoreError):
    pass


@dataclass(frozen=True)
class ObjectInfo:
    key: str
    size: int
    etag: str  # changes if and only if the content changes
    metadata: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ListPage:
    keys: tuple[str, ...]
    next: str | None  # None when this is the last page


@runtime_checkable
class ObjectStore(Protocol):
    def create_bucket(self, bucket: str) -> None:
        """Idempotent: creating an existing bucket is not an error."""

    def put(
        self, bucket: str, key: str, data: bytes, *, metadata: Mapping[str, str] | None = None
    ) -> ObjectInfo:
        """Create or overwrite (last writer wins).  Raises NoSuchBucket."""

    def get(self, bucket: str, key: str) -> bytes:
        """Raises NoSuchBucket / NoSuchKey."""

    def head(self, bucket: str, key: str) -> ObjectInfo:
        """Raises NoSuchBucket / NoSuchKey."""

    def delete(self, bucket: str, key: str) -> None:
        """Idempotent: deleting a missing key is not an error.  Raises NoSuchBucket."""

    def list(
        self, bucket: str, prefix: str = "", *, limit: int = 1000, after: str | None = None
    ) -> ListPage:
        """Keys with ``prefix`` in order; at most ``limit`` per page; ``after`` is a ``next``."""


@runtime_checkable
class ObjectPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with every bucket and object (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    ``import_`` makes the store hold exactly what the export holds: every bucket (empty ones too),
    every key as that text, its bytes and its user metadata, so running it twice changes nothing
    more.  Etags are the importing store's own.  Versions, policies and lifecycle rules are not
    seen through this contract and are not moved; neither is an object lock or a legal hold.  An
    import undoes what was done since the export: a deleted object comes back and a new one is
    removed, so do not import over a store in use.  It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that shows nothing through this contract; else they fail as not proved."""

    def buckets(self) -> Sequence[str]:
        """Every bucket the store holds."""

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        """Write every bucket and object into the empty directory ``dest`` in ``fmt`` (one of
        ``export_formats``) and return the manifest.  A key is data, never a file name."""
