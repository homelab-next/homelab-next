# SPDX-License-Identifier: Apache-2.0
"""A run's trace context and run tokens (ADR-0047 decisions 1 to 6; ADR-0051 decision 13).

Pure functions: the key, the clock and the randomness are passed in. The shared vectors
(``conformance/fixtures/trace_context_vectors.json`` and ``run_token_vectors.json``) hold every
other implementation to this one.

A run token is ``hnxrun1.<base64url claims>.<base64url HMAC-SHA256>``, base64url without padding.
The MAC is over the ASCII bytes of ``hnxrun1.<base64url claims>``. The claims are canonical JSON:
keys sorted, no spaces, only the characters :func:`canonical_claims` writes, so every
implementation re-encodes an accepted token to the same bytes.

A refusal is a :class:`TraceError` with a stable ``code``. No key and no token is ever in an
exception, its context, a repr or a log line.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, NamedTuple

from .. import _wrap_up

__all__ = [
    "AUDIENCE_BROKER",
    "AUDIENCE_GATEWAY",
    "DEADLINE_GRACE_S",
    "MAX_SKEW_S",
    "MAX_TOKEN_CHARS",
    "MIN_KEY_BYTES",
    "MISMATCH_CODES",
    "RUN_FORMAT",
    "RUN_TOKEN_HEADER",
    "TRACE_HEADER",
    "RunTokenClaims",
    "TraceError",
    "Traceparent",
    "canonical_claims",
    "make_traceparent",
    "mint_run_token",
    "new_span_id",
    "new_trace_id",
    "parse_traceparent",
    "verify_run_token",
]

#: the header that carries the run's gateway token on every model call
RUN_TOKEN_HEADER = "X-HNX-Run-Token"
#: the W3C Trace Context header (ADR-0047 decision 1)
TRACE_HEADER = "traceparent"
#: the two verifiers' service ids: the gateway's token names a key alias, the broker's none
AUDIENCE_GATEWAY = "svc:llm-gateway"
AUDIENCE_BROKER = "svc:broker"

RUN_FORMAT = "hnxrun1"
#: ``exp`` is the run's deadline plus this (decision 5)
DEADLINE_GRACE_S = 60
#: how far ahead of the verifier's clock ``iat`` may be; ``exp`` gets no allowance beyond the grace
MAX_SKEW_S = 60
MAX_TOKEN_CHARS = 4096
MIN_KEY_BYTES = 32
#: the refusals a verifier answers as a mismatch (403); every other code is an invalid token (401)
MISMATCH_CODES = frozenset({"wrong-key-alias", "wrong-profile", "wrong-trace"})

_MAX_INT = 2**53 - 1
_MAX_COST = 1_000_000_000
_HEX = frozenset("0123456789abcdef")
_B64 = re.compile(r"[A-Za-z0-9_-]+")
_SLUG = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*"
# no pattern admits a character JSON escapes, in any implementation
#: the longest value of a text claim (with _wrap_up.MAX_CHARS they keep a token within its limit);
#: key_alias as in the gateway's own config (schemas/platform/gateway_config.schema.json)
_CLAIM_CHARS = {"aud": 128, "kid": 64, "run_id": 128, "profile": 128, "key_alias": 64}
_CLAIM_PATTERNS = {
    "aud": re.compile(rf"svc:{_SLUG}"),
    "kid": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "run_id": re.compile(r"[A-Za-z0-9._:-]{1,128}"),
    "profile": re.compile(rf"profile:{_SLUG}"),
    "key_alias": re.compile(_SLUG),
}
_REQUIRED_BUDGETS = ("max_input_tokens", "max_output_tokens", "max_runtime_s", "max_tool_calls")
_OPTIONAL_BUDGETS = ("max_cost_usd", "wrap_up_tools", "wrap_up_calls")
_REQUIRED_CLAIMS = ("aud", "kid", "trace_id", "run_id", "profile", "budgets", "iat", "exp")


class TraceError(ValueError):
    """A refused trace context or run token. The message is the code and nothing of the input."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code

    @property
    def mismatch(self) -> bool:
        return self.code in MISMATCH_CODES


class Traceparent(NamedTuple):
    trace_id: str
    span_id: str
    flags: str


@dataclass(frozen=True)
class RunTokenClaims:
    """The claims of a verified run token (``key_alias`` is the gateway audience's only)."""

    aud: str
    kid: str
    trace_id: str
    run_id: str
    profile: str
    key_alias: str | None
    budgets: Mapping[str, Any]
    iat: int
    exp: int


# --- trace context ---------------------------------------------------------------------------


def _hex_id(value: Any, length: int) -> bool:
    """``length`` lower-case hex digits, not all zero."""
    return (
        isinstance(value, str)
        and len(value) == length
        and _HEX.issuperset(value)
        and value != "0" * length
    )


def parse_traceparent(value: Any) -> Traceparent:
    """``00-<trace-id>-<span-id>-<flags>`` exactly; anything else is refused, never repaired."""
    if not isinstance(value, str) or not value.isascii() or len(value) != 55:
        raise TraceError("malformed")
    parts = value.split("-")
    if [len(p) for p in parts] != [2, 32, 16, 2]:
        raise TraceError("malformed")
    version, trace_id, span_id, flags = parts
    if version != "00":
        raise TraceError("unknown-version")
    if not _HEX.issuperset(trace_id + span_id + flags):
        raise TraceError("malformed")
    if not _hex_id(trace_id, 32):
        raise TraceError("zero-trace-id")
    if not _hex_id(span_id, 16):
        raise TraceError("zero-span-id")
    return Traceparent(trace_id, span_id, flags)


def make_traceparent(trace_id: str, span_id: str, flags: str = "01") -> str:
    value = f"00-{trace_id}-{span_id}-{flags}"
    parse_traceparent(value)
    return value


def _new_id(n: int, random_bytes: Callable[[int], bytes]) -> str:
    value = random_bytes(n).hex()
    if not _hex_id(value, 2 * n):
        raise TraceError("bad-random")
    return value


def new_trace_id(random_bytes: Callable[[int], bytes] = secrets.token_bytes) -> str:
    """16 bytes of the operating system's generator, 32 lower-case hex digits (decision 1)."""
    return _new_id(16, random_bytes)


def new_span_id(random_bytes: Callable[[int], bytes] = secrets.token_bytes) -> str:
    return _new_id(8, random_bytes)


# --- run tokens ------------------------------------------------------------------------------


def _int(value: Any, floor: int = 0) -> bool:
    return type(value) is int and floor <= value <= _MAX_INT


def _cost(value: Any) -> bool:
    """A number from 0 with at most six decimals (so every language writes it the same)."""
    if type(value) not in (int, float) or not 0 <= value <= _MAX_COST:  # NaN is not within
        return False
    return Decimal(repr(value)).as_tuple().exponent >= -6  # type: ignore[operator]


def _budgets_ok(b: Any) -> bool:
    if not isinstance(b, Mapping):
        return False
    if not set(_REQUIRED_BUDGETS) <= set(b) <= {*_REQUIRED_BUDGETS, *_OPTIONAL_BUDGETS}:
        return False
    if not all(_int(b[k], 0 if k == "max_tool_calls" else 1) for k in _REQUIRED_BUDGETS):
        return False
    if "max_cost_usd" in b and not _cost(b["max_cost_usd"]):
        return False
    if "wrap_up_calls" in b and not _int(b["wrap_up_calls"]):
        return False
    return _wrap_up.tools_ok(b.get("wrap_up_tools", []))


def _claims_ok(c: Mapping[str, Any]) -> bool:
    if not set(_REQUIRED_CLAIMS) <= set(c) <= {*_REQUIRED_CLAIMS, "key_alias"}:
        return False
    if not all(
        isinstance(c[k], str) and len(c[k]) <= _CLAIM_CHARS[k] and p.fullmatch(c[k])
        for k, p in _CLAIM_PATTERNS.items()
        if k in c
    ):
        return False
    return (
        _hex_id(c["trace_id"], 32)
        and _int(c["iat"])
        and _int(c["exp"])
        and c["exp"] > c["iat"]
        and _budgets_ok(c["budgets"])
    )


def _encode(value: Any) -> str:
    """Canonical JSON of claims that :func:`_claims_ok` accepted."""
    if isinstance(value, Mapping):
        return "{" + ",".join(f'"{k}":{_encode(value[k])}' for k in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_encode, value)) + "]"
    if isinstance(value, str):
        return f'"{value}"'
    if isinstance(value, int):
        return str(value)
    if value.is_integer():
        return str(int(value))
    return format(Decimal(repr(value)), "f")


def canonical_claims(claims: Mapping[str, Any]) -> bytes:
    """The one encoding of a token's claims; refuses claims outside their closed set."""
    if not _claims_ok(claims):
        raise TraceError("bad-claims")
    return _encode(claims).encode("ascii")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _mac(key: bytes, signed: str) -> str:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise ValueError(f"a run-token key is bytes, at least {MIN_KEY_BYTES} of them")
    return _b64(hmac.new(key, signed.encode("ascii"), hashlib.sha256).digest())


def mint_run_token(
    *,
    key: bytes,
    kid: str,
    aud: str,
    trace_id: str,
    run_id: str,
    profile: str,
    budgets: Mapping[str, Any],
    deadline: float,
    now: float,
    key_alias: str | None = None,
) -> str:
    """The token of one run for one verifier. ``key_alias`` is required for the gateway's audience
    and refused for the broker's; ``exp`` is ``deadline`` plus :data:`DEADLINE_GRACE_S`."""
    if (aud == AUDIENCE_GATEWAY and key_alias is None) or (
        aud == AUDIENCE_BROKER and key_alias is not None
    ):
        raise TraceError("bad-claims")
    claims: dict[str, Any] = {
        "aud": aud,
        "kid": kid,
        "trace_id": trace_id,
        "run_id": run_id,
        "profile": profile,
        "budgets": dict(budgets),
        "iat": math.floor(now),
        "exp": math.ceil(deadline) + DEADLINE_GRACE_S,
    }
    if key_alias is not None:
        claims["key_alias"] = key_alias
    signed = f"{RUN_FORMAT}.{_b64(canonical_claims(claims))}"
    token = f"{signed}.{_mac(key, signed)}"
    if len(token) > MAX_TOKEN_CHARS:
        raise TraceError("too-long")
    return token


def _no_constant(_: str) -> None:
    raise ValueError("NaN and Infinity are not JSON")


def _decode(token: Any) -> tuple[str, str, bytes, dict[str, Any]] | None:
    """``(signed, mac, payload, claims)`` of a token of the right shape, not yet verified."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS:
        return None
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != RUN_FORMAT:
        return None
    _, body, mac = parts
    if not (_B64.fullmatch(body) and _B64.fullmatch(mac)):
        return None
    try:
        payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        claims = json.loads(payload.decode("ascii"), parse_constant=_no_constant)
    except (binascii.Error, ValueError, RecursionError):
        return None  # the decoder's error holds the input: it is dropped here
    if _b64(payload) != body or not isinstance(claims, dict):
        return None
    return f"{RUN_FORMAT}.{body}", mac, payload, claims


def verify_run_token(
    token: Any,
    *,
    keys: Mapping[str, bytes],
    audience: str,
    now: float,
    trace_id: str | None,
    key_alias: str | None = None,
    profile: str | None = None,
) -> RunTokenClaims:
    """The claims of ``token``, or a :class:`TraceError`.

    ``keys`` is the verifier's ``{kid: key}`` (two during a rotation). The caller's binding is
    required: the gateway passes the calling key's ``key_alias``, the broker the ``profile`` of the
    caller's peer uid, exactly one of the two. ``trace_id`` is the request's; None matches no token.
    """
    if (key_alias is None) == (profile is None):
        raise ValueError("pass key_alias (gateway) or profile (broker), exactly one")
    if "" in keys:  # the kid a token without one would be read as asking for
        raise ValueError("a run-token key set names every key")
    decoded = _decode(token)
    if decoded is None:
        raise TraceError("malformed")
    signed, mac, payload, claims = decoded
    kid = claims.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        raise TraceError("unknown-kid")
    if not hmac.compare_digest(_mac(keys[kid], signed), mac):
        raise TraceError("bad-mac")
    if not _claims_ok(claims):
        raise TraceError("bad-claims")
    if _encode(claims).encode("ascii") != payload:
        raise TraceError("not-canonical")
    if claims["aud"] != audience:
        raise TraceError("wrong-audience")
    if ("key_alias" in claims) != (key_alias is not None):
        raise TraceError("bad-claims")
    if not now < claims["exp"]:  # refused unless provably inside: a NaN clock compares False
        raise TraceError("expired")
    if not claims["iat"] <= now + MAX_SKEW_S:
        raise TraceError("not-yet-valid")
    if key_alias is not None and claims["key_alias"] != key_alias:
        raise TraceError("wrong-key-alias")
    if profile is not None and claims["profile"] != profile:
        raise TraceError("wrong-profile")
    if claims["trace_id"] != trace_id:
        raise TraceError("wrong-trace")
    return RunTokenClaims(**{"key_alias": None, **claims})
