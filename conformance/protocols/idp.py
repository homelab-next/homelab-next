# SPDX-License-Identifier: Apache-2.0
"""Contract for ``idp``: issue and verify short-lived bearer tokens.

``issue`` returns an opaque string; ``verify`` returns the claims or raises.  Whatever the
product (OIDC provider, signed JWTs, opaque introspection), a token that was altered, expired,
revoked, empty or garbage is *always* ``InvalidToken`` - never a crash, never accepted, whether
or not a scope is required.

Scopes are opaque tokens with the grammar of an OAuth ``scope-token`` (RFC 6749 section 3.3,
``1*( %x21 / %x23-5B / %x5D-7E )``), which a JWT carries space-delimited: printable ASCII with no
space, compared exactly - codepoint for codepoint, case-sensitive, no Unicode normalisation - and
a token holds a set of them.  ``issue`` takes a list of them: it refuses a scope outside that
grammar (``""``, ``"read admin"``, which would read back as two scopes, a fullwidth look-alike of
``read``) with ``ValueError``, and a bare string for the list (``"read"`` is not ``['read']``,
and never ``('r', 'e', 'a', 'd')``) with ``TypeError`` or ``ValueError``.  ``required_scope`` names
one scope exactly: it is granted only when it is one of the token's scopes - never by matching
part of one, another case or another normalisation of one - so ``"READ"`` for ``read`` is
``Forbidden``; a required scope outside the grammar (``""``, ``" read"``, ``"read admin"``) is
never granted (``Forbidden``, or ``ValueError`` for a misconfigured route).  A forged token is
``InvalidToken`` whatever scope is required: the signature is checked before any claim is read.

A provider that adds default scopes to every token (Keycloak adds ``profile`` and ``email``, and
``openid`` where requested, unless the client's default client scopes are removed) returns more
scopes than were asked for, and fails the exact round trip; configure the test client without them.

Expiry allows at most one second of leeway: a token must fail to verify once one second has
passed beyond its ttl, so a JWT library's clock-skew allowance must be configured at or below 1s.

**ADR-0040 decision 6 (leave-the-product export).** :class:`IdpPortability` (contract 1.1,
optional, feature ``portable``), ``json`` format.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from conformance.protocols.migration import Migratable

if TYPE_CHECKING:  # named in signatures only: not data types of this contract
    from pathlib import Path

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "IdpPortability.export": "1.1",
    "IdpPortability.export_formats": "1.1",
    "IdpPortability.import_": "1.1",
    "IdpPortability.slot": "1.1",
    "IdpPortability.export_recipient": "1.1",
    "IdpPortability.revoked_ids": "1.1",
}

__all__ = ["Claims", "Forbidden", "IdentityProvider", "IdpError", "IdpPortability", "InvalidToken"]


class IdpError(Exception):
    pass


class InvalidToken(IdpError):
    pass


class Forbidden(IdpError):
    """The token is valid but lacks a required scope."""


@dataclass(frozen=True)
class Claims:
    subject: str
    scopes: tuple[str, ...]
    issued_at: float
    expires_at: float
    token_id: str


@runtime_checkable
class IdentityProvider(Protocol):
    def issue(self, subject: str, scopes: Sequence[str], ttl: float) -> str:
        """Raises ValueError for an empty subject, a scope that is empty or contains whitespace,
        or a ttl that is not a positive, finite number of seconds (``nan`` and ``inf`` included:
        either would never expire)."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims: ...

    def revoke(self, token: str) -> None:
        """Idempotent; revoking garbage is not an error."""


@runtime_checkable
class IdpPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with what this contract lets a caller
    see of it (ADR-0040 decision 6).  A provider without it claims the contract all the same.

    That is the key tokens are verified with and the revocations: after an import a token issued
    before the export still verifies, and a revoked one still does not.  ``idp`` is a trust root,
    so the export is encrypted for a named recipient and nothing of it stands in clear.
    **Clients, groups, users and their credentials are not seen through this contract and are
    not in the export**: they move by the product's own means or are made again from the
    registry.

    **``import_`` never makes a revoked token valid again**: it keeps every revocation the store
    holds and adds the export's, so running it twice changes nothing more.  It takes the export's
    key in place of the held one: where the two differ, tokens issued with the held key no longer
    verify.  Where a store's key was changed on purpose, to end every token of the old one, do not
    import an export that holds the old key: those tokens would verify again, and this contract
    cannot see why a key changed.  A revocation made in the new provider before the import holds
    too: ``revoke`` keeps the id of a token it cannot verify yet.  Only a short plain id is kept,
    and only so many: when full, ``revoke`` of another such token is refused with ValueError,
    and nothing already held is dropped.  Sealing hides an export but
    proves no origin: anyone with the public key can seal one, so import an ``idp`` export only
    from a source you trust.  It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces a store's key.  They write only into a
    store whose adapter has ``disposable = True``, set from the target's settings and never by
    default, and that shows nothing through this contract; else they fail as not proved."""

    def revoked_ids(self) -> Sequence[str]:
        """The ``token_id`` of every revocation held, each once."""

    def export_recipient(self) -> str:
        """The name other providers export to when this one is to import: a public key, never a
        secret."""

    def export(self, dest: Path, fmt: str, *, recipient: str = "") -> dict[str, Any]:
        """Write the key and the revocations into the empty directory ``dest``, encrypted for
        ``recipient``, and return the manifest.  ValueError, with nothing written, when no
        recipient is named or it is not one; the error never quotes it (it may be a private
        key)."""
