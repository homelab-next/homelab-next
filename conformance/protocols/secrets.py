# SPDX-License-Identifier: Apache-2.0
"""Contract for ``secrets``: a versioned key-value store with leases.

The single most important property is negative: **no value ever appears in an error message,
``repr`` or ``str`` of anything the store returns or raises**.  A secret handed back is a
``Secret`` whose ``repr`` is redacted; callers read ``.data`` deliberately.

:class:`SecretPortability` (contract 1.1, optional, feature ``portable``) moves every secret to
another store (ADR-0040 decision 6): encrypted for a named recipient, or refused.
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
    "SecretPortability.export": "1.1",
    "SecretPortability.export_formats": "1.1",
    "SecretPortability.import_": "1.1",
    "SecretPortability.slot": "1.1",
    "SecretPortability.export_recipient": "1.1",
}

__all__ = [
    "InvalidPath",
    "Lease",
    "LeaseError",
    "Secret",
    "SecretNotFound",
    "SecretPortability",
    "SecretStore",
    "SecretsError",
]


class SecretsError(Exception):
    pass


class SecretNotFound(SecretsError):
    pass


class InvalidPath(SecretsError):
    pass


class LeaseError(SecretsError):
    pass


@dataclass(frozen=True)
class Secret:
    path: str
    version: int
    data: Mapping[str, str] = field(repr=False)

    def __repr__(self) -> str:
        return f"Secret(path={self.path!r}, version={self.version}, data=<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class Lease:
    id: str
    path: str
    expires_at: float
    data: Mapping[str, str] = field(repr=False)

    def __repr__(self) -> str:
        return f"Lease(id={self.id!r}, path={self.path!r}, data=<redacted>)"

    __str__ = __repr__


@runtime_checkable
class SecretStore(Protocol):
    def put(self, path: str, data: Mapping[str, str]) -> int:
        """Write a new version (1, 2, ...).  Paths are ``a/b/c``: no empty segment, no ``..``.
        The store keeps its own copy: changing ``data`` afterwards changes nothing stored."""

    def get(self, path: str, version: int | None = None) -> Secret:
        """Latest (or given) version.  Raises SecretNotFound, also for a version that was never
        written: ``0`` and negative versions are absent, never "latest" or "counted from the
        end".  A version is an ``int``: anything else (``True``, ``1.0``, ``"2"``, ``nan``,
        ``inf``) names no version and raises SecretNotFound too - it is never coerced."""

    def delete(self, path: str) -> None:
        """Remove every version, for good: a later ``put`` starts a fresh history at version 1,
        and no deleted version is readable again.  Raises SecretNotFound if absent."""

    def list(self, prefix: str = "") -> Sequence[str]:
        """Paths only, sorted, never values; a deleted path is not listed under any prefix."""

    def lease(self, path: str, ttl: float) -> Lease:
        """A time-limited read; ``data`` is the holder's own copy, like ``get``'s (of any
        version): changing it reaches neither the store nor another lease.  Raises SecretNotFound, or
        LeaseError for a ttl that is not a positive, finite number of seconds (``nan`` and
        ``inf`` included: either would be a read that never expires), before anything is
        granted."""

    def lease_valid(self, lease_id: str) -> bool: ...

    def revoke(self, lease_id: str) -> None:
        """Idempotent."""


@runtime_checkable
class SecretPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with everything it holds (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    ``import_`` makes the store hold exactly what the export holds, ids and links unchanged, so
    running it twice changes nothing more.  It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that shows nothing through this contract; else they fail as not proved."""

    def export_recipient(self) -> str:
        """The name other stores export to when this one is to import: a public key, never a
        secret."""

    def export(self, dest: Path, fmt: str, *, recipient: str = "") -> dict[str, Any]:
        """Write every path and every version into the empty directory ``dest``, encrypted for
        ``recipient``, and return the manifest.  No value (and no path) stands in clear in what is
        written.  ValueError, with nothing written, when no recipient is named or it is not one;
        the error never quotes it (it may be a private key)."""
