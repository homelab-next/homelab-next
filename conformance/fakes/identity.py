# SPDX-License-Identifier: Apache-2.0
"""In-memory identity provider: HS256 JWT-shaped tokens (``header.payload.signature``) with an
injected clock.  The header is checked, not trusted: only the one algorithm it issues verifies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from conformance.fakes.portable_defects import (
    ChainsTheClearExport,
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
    SealsForItself,
    SealsWithoutARecipient,
)
from conformance.fakes.portable_tree import (
    ChangesIds,
    DoublesHeldRecords,
    DropsDetail,
    LosesARecord,
    TreePortable,
    begin_export,
    canonical_json,
)
from conformance.fakes.toy_sealer import ToySealer
from conformance.protocols.idp import Claims, Forbidden, InvalidToken
from homelabnext.modules.importcheck import build_manifest

_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class FakeIdentityProvider:
    features = frozenset({"clock-control"})

    def __init__(self, key: bytes = b"fake-signing-key", clock: Callable[[], float] | None = None):
        self._key = key
        self._now = 1_700_000_000.0
        self._clock = clock or (lambda: self._now)
        self._revoked: set[str] = set()
        self._n = 0

    def tick(self, seconds: float) -> None:
        self._now += seconds

    _HEADER = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, sort_keys=True).encode("utf-8"))

    def _sign(self, signing_input: str) -> str:
        return _b64(hmac.new(self._key, signing_input.encode("ascii"), hashlib.sha256).digest())

    @staticmethod
    def _check_ttl(ttl: float) -> None:
        # ``nan <= 0`` is False and ``now + inf`` never passes: both would mint an immortal token
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl must be a positive, finite number of seconds")

    @staticmethod
    def _check_scopes(scopes: Sequence[str]) -> None:
        # a bare str is a sequence of characters: refused, never read as ('r', 'e', 'a', 'd')
        if isinstance(scopes, str | bytes):
            raise TypeError("scopes is a list of scope tokens, not a string")
        # RFC 6749 section 3.3 scope-token: 1*( %x21 / %x23-5B / %x5D-7E ), so no whitespace (a
        # space inside one would read back as two scopes) and no non-ASCII look-alike
        for s in scopes:
            if not isinstance(s, str) or not _SCOPE_TOKEN.fullmatch(s):
                raise ValueError("a scope is an RFC 6749 scope-token: printable ASCII, no space")

    def issue(self, subject: str, scopes: Sequence[str], ttl: float) -> str:
        if not subject:
            raise ValueError("subject is required")
        self._check_scopes(scopes)
        self._check_ttl(ttl)
        self._n += 1
        now = self._clock()
        body = {
            "sub": subject,
            "scp": list(scopes),
            "iat": now,
            "exp": now + ttl,
            "jti": self._token_id(),
        }
        payload = _b64(json.dumps(body, sort_keys=True).encode("utf-8"))
        signing_input = f"{self._HEADER}.{payload}"
        return f"{signing_input}.{self._sign(signing_input)}"

    def _token_id(self) -> str:
        return f"t{self._n}"

    def _decode(self, token: str) -> dict:
        if not isinstance(token, str) or token.count(".") != 2:
            raise InvalidToken("malformed token")
        header, payload, sig = token.split(".")
        # the header is compared, never interpreted: alg=none or any other algorithm is refused
        if not hmac.compare_digest(header.encode(), self._HEADER.encode()):
            raise InvalidToken("unexpected token header")
        if not sig or not hmac.compare_digest(
            sig.encode("ascii", "replace"), self._sign(f"{header}.{payload}").encode()
        ):
            raise InvalidToken("bad signature")
        return self._parse(payload)

    @staticmethod
    def _parse(payload: str) -> dict:
        try:
            return json.loads(_unb64(payload))
        except (ValueError, TypeError) as exc:
            raise InvalidToken("malformed token") from exc

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        body = self._decode(token)
        if body["jti"] in self._revoked:
            raise InvalidToken("token revoked")
        if self._clock() >= body["exp"]:
            raise InvalidToken("token expired")
        claims = Claims(body["sub"], tuple(body["scp"]), body["iat"], body["exp"], body["jti"])
        if required_scope is not None and required_scope not in claims.scopes:
            raise Forbidden(f"missing scope {required_scope!r}")
        return claims

    def revoke(self, token: str) -> None:
        try:
            self._revoked.add(self._decode(token)["jti"])
        except InvalidToken:
            return


class UnsignedIdentityProvider(FakeIdentityProvider):
    """Defect: the signature is never checked, so an altered payload is accepted."""

    def _decode(self, token: str) -> dict:
        if not isinstance(token, str) or token.count(".") != 2:
            raise InvalidToken("malformed token")
        return self._parse(token.split(".")[1])


class AlgNoneIdentityProvider(FakeIdentityProvider):
    """Defect: the header is trusted, so ``alg: none`` turns signature checking off."""

    def _decode(self, token: str) -> dict:
        if isinstance(token, str) and token.count(".") == 2:
            header = token.split(".")[0]
            try:
                alg = json.loads(_unb64(header)).get("alg")
            except (ValueError, TypeError, AttributeError):
                alg = None
            if isinstance(alg, str) and alg.lower() == "none":
                return self._parse(token.split(".")[1])
        return super()._decode(token)


class AlgNoneWhenScopedIdentityProvider(AlgNoneIdentityProvider):
    """Defect: ``alg: none`` is honoured only on a scoped verify (a scope-dependent decode path),
    so an unscoped check never sees it."""

    _scoped = False

    def _decode(self, token: str) -> dict:
        if not self._scoped:
            return FakeIdentityProvider._decode(self, token)
        return super()._decode(token)

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        self._scoped = required_scope is not None
        try:
            return super().verify(token, required_scope)
        finally:
            self._scoped = False


class DecodedSignatureIdentityProvider(FakeIdentityProvider):
    """Defect: the signature is compared only when present, so an empty one is skipped."""

    def _decode(self, token: str) -> dict:
        if not isinstance(token, str) or token.count(".") != 2:
            raise InvalidToken("malformed token")
        header, payload, sig = token.split(".")
        if header != self._HEADER:
            raise InvalidToken("unexpected token header")
        try:
            got = _unb64(sig)
        except (ValueError, TypeError) as exc:
            raise InvalidToken("bad signature") from exc
        if got and got != _unb64(self._sign(f"{header}.{payload}")):
            raise InvalidToken("bad signature")
        return self._parse(payload)


class NoExpiryIdentityProvider(FakeIdentityProvider):
    """Defect: ``exp`` is issued but never enforced."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        real = self._clock
        self._clock = lambda: float("-inf")
        try:
            return super().verify(token, required_scope)
        finally:
            self._clock = real


class SubstringScopeIdentityProvider(FakeIdentityProvider):
    """Defect: the required scope is matched as a substring of the granted scopes, so a token
    for ``readwrite`` passes a check for ``read``."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        claims = super().verify(token)
        if required_scope is not None and required_scope not in " ".join(claims.scopes):
            raise Forbidden(f"missing scope {required_scope!r}")
        return claims


class ScopedSkipsRevocationIdentityProvider(FakeIdentityProvider):
    """Defect: revocation is checked only when no scope is required, so a revoked token still
    passes every scoped check."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        if required_scope is None:
            return super().verify(token)
        body = self._decode(token)
        if self._clock() >= body["exp"]:
            raise InvalidToken("token expired")
        claims = Claims(body["sub"], tuple(body["scp"]), body["iat"], body["exp"], body["jti"])
        if required_scope not in claims.scopes:
            raise Forbidden(f"missing scope {required_scope!r}")
        return claims


class NonFiniteTtlIdentityProvider(FakeIdentityProvider):
    """Defect: only ``ttl <= 0`` is refused, so ``nan`` (which compares false with everything)
    and ``inf`` mint a token that never expires."""

    @staticmethod
    def _check_ttl(ttl: float) -> None:
        if ttl <= 0:
            raise ValueError("ttl must be positive")


class EmptyScopeIsNoScopeIdentityProvider(FakeIdentityProvider):
    """Defect: ``if required_scope:`` instead of ``is not None``, so ``required_scope=""`` (a
    misconfigured route) accepts any valid token."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        return super().verify(token, required_scope or None)


class CaseInsensitiveScopeIdentityProvider(FakeIdentityProvider):
    """Defect: scopes are compared case-insensitively, so ``read`` satisfies ``READ``."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        claims = super().verify(token)
        held = {s.lower() for s in claims.scopes}
        if required_scope is not None and required_scope.lower() not in held:
            raise Forbidden(f"missing scope {required_scope!r}")
        return claims


class SpaceDelimitedScopeIdentityProvider(FakeIdentityProvider):
    """Defect: scopes are kept OAuth-style as one space-delimited claim and any scope is
    accepted on issue, so a token issued for the one scope ``"read admin"`` grants ``admin``."""

    @staticmethod
    def _check_scopes(scopes: Sequence[str]) -> None:
        return None

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        claims = super().verify(token)
        held = tuple(" ".join(claims.scopes).split())
        claims = Claims(claims.subject, held, claims.issued_at, claims.expires_at, claims.token_id)
        if required_scope is not None and required_scope not in held:
            raise Forbidden(f"missing scope {required_scope!r}")
        return claims


class CharacterScopesIdentityProvider(FakeIdentityProvider):
    """Defect (the reference fake did this): a bare string is taken as the scope list, so
    ``issue("u", "read", ttl)`` grants the scopes ``('r', 'e', 'a', 'd')``."""

    @staticmethod
    def _check_scopes(scopes: Sequence[str]) -> None:
        FakeIdentityProvider._check_scopes(list(scopes))


class OAuthStringScopesIdentityProvider(FakeIdentityProvider):
    """Defect: ``issue`` accepts the OAuth wire form, one space-delimited string, for the scope
    list (``"read admin"`` -> ``('read', 'admin')``)."""

    def issue(self, subject: str, scopes: Sequence[str], ttl: float) -> str:
        return super().issue(subject, scopes.split() if isinstance(scopes, str) else scopes, ttl)


class ScopeBeforeSignatureIdentityProvider(FakeIdentityProvider):
    """Defect: a scope gate reads the unverified payload before the signature is checked (the
    ``verify_signature=False`` routing idiom), so a forged token lacking the scope is Forbidden
    instead of InvalidToken."""

    def verify(self, token: str, required_scope: str | None = None) -> Claims:
        if required_scope is not None and isinstance(token, str) and token.count(".") == 2:
            try:
                body = self._parse(token.split(".")[1])
            except InvalidToken:
                body = None
            if isinstance(body, dict) and required_scope not in body.get("scp", []):
                raise Forbidden(f"missing scope {required_scope!r}")
        return super().verify(token, required_scope)


_EXPORT_SCHEMA = "homelabnext.idp-export/1"
_EXPORT_FILE = "idp.sealed"


#: what ``revoke`` keeps of a token it cannot verify: an id of this form, and so many at most
_UNVERIFIED_ID = re.compile(r"[A-Za-z0-9._~-]{1,128}")
MAX_UNVERIFIED = 1000


class PortableIdentityProvider(TreePortable, FakeIdentityProvider):
    """The identity fake with ``json`` export/import: one file, sealed for a named recipient,
    holding the signing key and the revoked token ids.  Each instance has its own key.

    ``sealer`` offers ``recipient()``, ``seal(data, recipient)`` and ``open(data)``, as the
    secret store's does; the default is the fake's stand-in.
    """

    features = frozenset({"clock-control", "portable"})
    slot = "idp"
    export_formats = ("json",)

    def __init__(
        self,
        key: bytes | None = None,
        clock: Callable[[], float] | None = None,
        *,
        sealer: Any = None,
    ) -> None:
        super().__init__(key or secrets.token_bytes(32), clock)
        self._unverified: set[str] = set()
        self._sealer = sealer if sealer is not None else ToySealer()

    def _token_id(self) -> str:
        return secrets.token_hex(16)

    def revoke(self, token: str) -> None:
        """A token this provider cannot verify yet, issued by the one it is to import, is
        remembered by the id it claims."""
        try:
            self._revoked.add(self._decode(token)["jti"])
            return
        except InvalidToken:
            jti = self._claimed_id(token)
        if not jti or jti in self._revoked:
            return
        if len(self._unverified) >= MAX_UNVERIFIED:
            raise ValueError("not revoked: too many tokens that cannot be verified are held")
        self._unverified.add(jti)
        self._revoked.add(jti)

    def _claimed_id(self, token):
        """The id a token of this form says it has, unverified, or None."""
        parts = token.split(".") if isinstance(token, str) else []
        if len(parts) != 3 or parts[0] != self._HEADER:
            return None
        try:
            jti = self._parse(parts[1]).get("jti")
        except (InvalidToken, AttributeError, RecursionError):
            return None
        return jti if isinstance(jti, str) and _UNVERIFIED_ID.fullmatch(jti) else None

    def revoked_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._revoked))

    def export_recipient(self) -> str:
        return self._sealer.recipient()

    def export(self, dest: Path, fmt: str, *, recipient: str = "") -> dict[str, Any]:
        dest = begin_export(self, dest, fmt)
        if not recipient:
            raise ValueError("the identity provider is exported for a named recipient only")
        sealed = self._sealer.seal(self._clear_export(), recipient)  # before anything is written
        (dest / _EXPORT_FILE).write_bytes(sealed)
        return build_manifest(dest, self.slot, fmt, self._limits)

    def _clear_export(self) -> bytes:
        doc = {"schema": _EXPORT_SCHEMA, "key": self._key.hex(), "revoked": self.revoked_ids()}
        return canonical_json(doc)

    def _load(self, staged):
        if set(staged) != {_EXPORT_FILE}:
            raise ValueError("an idp export is one sealed file")
        doc = json.loads(self._sealer.open(staged[_EXPORT_FILE]))
        key, revoked = bytes.fromhex(doc["key"]), doc["revoked"]
        if (
            doc["schema"] != _EXPORT_SCHEMA
            or not key
            or not all(isinstance(x, str) for x in revoked)
        ):
            raise ValueError("not an idp export")
        return key, set(revoked)

    def _apply(self, loaded):
        self._key = loaded[0]
        self._keep_revocations(loaded[1])

    def _keep_revocations(self, imported):
        """Held revocations stay: an import never makes a revoked token valid again."""
        self._revoked = self._revoked | imported

    # -- what the defects work on --------------------------------------------------------------

    def _state(self):
        return self._key, set(self._revoked)

    def _set(self, state):
        self._key, self._revoked = state[0], set(state[1])

    def _keep(self, held, new):
        return held[0], new[1]

    def _lose(self, state):
        return state[0], set(sorted(state[1])[1:])

    def _rekey(self, state):
        return state[0], {f"{x}-moved" for x in state[1]}

    def _strip(self, state):
        return secrets.token_bytes(32), state[1]

    def _double(self, held, new):
        return new[0], new[1] | {f"{x}-again" for x in held[1] & new[1]}


class LostIdentityProvider(LosesARecord, PortableIdentityProvider):
    pass


class RenamingIdentityProvider(ChangesIds, PortableIdentityProvider):
    pass


class KeylessIdentityProvider(DropsDetail, PortableIdentityProvider):
    pass


class DoublingIdentityProvider(DoublesHeldRecords, PortableIdentityProvider):
    pass


class MemoryIdentityProvider(ImportsFromMemory, PortableIdentityProvider):
    pass


class KeepingIdentityProvider(KeepsHeldRecords, PortableIdentityProvider):
    pass


class ForgetfulRevokeIdentityProvider(PortableIdentityProvider):
    """Defect: revoking a token it cannot verify yet does nothing, and says nothing."""

    def _claimed_id(self, token):
        return None


class UnrevokingIdentityProvider(PortableIdentityProvider):
    """Defect: the export's revocation list replaces the held one."""

    def _keep_revocations(self, imported):
        self._revoked = set(imported)


class HalfIdentityProvider(ImportsBeforeRefusing, PortableIdentityProvider):
    pass


class SlotlessIdentityProvider(IgnoresTheSlot, PortableIdentityProvider):
    pass


class ClearExportIdentityProvider(PortableIdentityProvider):
    """Defect: the sealed file is followed by the clear export, "for the operator to check"."""

    def export(self, dest, fmt, *, recipient=""):
        super().export(dest, fmt, recipient=recipient)
        (Path(dest) / "readable.json").write_bytes(self._clear_export())
        return build_manifest(Path(dest), self.slot, fmt, self._limits)


class UnnamedRecipientIdentityProvider(SealsWithoutARecipient, PortableIdentityProvider):
    pass


class SelfSealingIdentityProvider(SealsForItself, PortableIdentityProvider):
    pass


class ChainingIdentityProvider(ChainsTheClearExport, PortableIdentityProvider):
    pass
