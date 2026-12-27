# SPDX-License-Identifier: Apache-2.0
"""Honeytokens at the broker (ADR-0047 decision 10, docs/honeytokens.md): a decoy in the
parameters of any action trips, and the call is refused.

The broker holds digests, never values: the set ``hnx honeytokens digests --verifier broker``
writes, and the key it was made with.  Every string of a request is looked at, names and nested
ones too: whole, for any planted value (a ``record`` decoy's fields are found only so), and
inside longer text for the declared credential formats and names under the canary zone.

A trip is answered as the same call would be to a caller that has no grant for the action
(``not-granted``): the ADR says "the TLP reason", and the broker has no TLP refusal to look
like.  A call that is refused anyway keeps its answer.  The audit record names the decoy's id and kind, and
none of the request's arguments.
"""

from __future__ import annotations

import hmac
import json
import os
import re
from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from homelabnext.honeytokens import FORMATS, MIN_KEY_BYTES, digest, key_check

from .common import ManifestError

#: what the request being served carries: ``{"tokens": [{id, kind}], "action": bool}``
_TRIP: ContextVar[Mapping[str, Any] | None] = ContextVar("hnx_broker_trip", default=None)

MAX_SET_BYTES = 1 << 20
MAX_TOKENS = 8
_MAX_UNESCAPE = 4
_MAX_LABEL = 63
_ZONE = re.compile(r"(?=.{3,190}\Z)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+")
_HEX = re.compile(r"[0-9a-f]{64}")
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
_ESCAPE = re.compile(r'\\(u[0-9a-fA-F]{4}|["\\/bfnrt])')


def _unescape(text: str) -> str:
    """JSON string escapes anywhere in ``text``, read once."""

    def one(m: re.Match[str]) -> str:
        e = m.group(1)
        if e[0] == "u":
            return chr(int(e[1:], 16))
        return " " if e in "bfnrt" else e

    return _ESCAPE.sub(one, text)


class Decoys:
    """The loaded detector."""

    def __init__(self, key: bytes, zone: str, digests: Mapping[str, Mapping[str, str]]) -> None:
        self._key = key
        self._digests = dict(digests)
        # a lookahead: candidates that overlap are all seen
        self._credentials = [
            re.compile(
                f"(?=({re.escape(f['prefix'])}[{re.escape(f['alphabet'])}]{{{f['length']}}}))"
            )
            for f in FORMATS.values()
        ]
        self._suffix = re.compile(rf"(?=\.{re.escape(zone)})", re.IGNORECASE | re.ASCII)
        self._zone = zone

    def _candidates(self, text: str) -> Iterable[str]:
        yield text
        for pattern in self._credentials:
            for m in pattern.finditer(text):
                yield m.group(1)
        for m in self._suffix.finditer(text):
            start = m.start()
            n = 0
            while n < min(start, _MAX_LABEL) and text[start - 1 - n].lower() in _LABEL_CHARS:
                n += 1
            if n:
                yield text[start - n : start + 1 + len(self._zone)].lower()

    def found(self, texts: Iterable[str]) -> list[dict[str, str]]:
        """``{id, kind}`` of each planted token in ``texts``, escaped ones too."""
        out: list[dict[str, str]] = []
        for text in texts:
            for _ in range(_MAX_UNESCAPE + 1):
                for c in self._candidates(text):
                    # a lone surrogate is a string too, and must not stop the look
                    hit = self._digests.get(
                        digest(self._key, c.encode("utf-8", "replace").decode())
                    )
                    if hit is not None and hit not in out and len(out) < MAX_TOKENS:
                        out.append(dict(hit))
                if "\\" not in text or (read := _unescape(text)) == text:
                    break
                text = read
        return out


def _strings(value: Any) -> Iterable[str]:
    """Every string of ``value``: a mapping's names too.  No recursion: depth is the caller's."""
    todo = [value]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            yield v
        elif isinstance(v, Mapping):
            todo += [*v.keys(), *v.values()]
        elif isinstance(v, list | tuple):
            todo += v


def _parse_set(
    data: bytes, key: bytes, path: Path, verifier: str = "broker"
) -> dict[str, dict[str, str]]:
    def bad(why: str) -> ManifestError:
        return ManifestError([f"honeytokens: the digest set {path} {why}"])

    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        raise bad("is not a digest set") from None
    if (
        not isinstance(doc, dict)
        or set(doc) - {"version", "verifier", "key_check", "digests"}
        or doc.get("version") != 1
        or doc.get("verifier") != verifier
        or not isinstance(doc.get("digests"), list)
    ):
        raise bad(f"is not a version 1 digest set for the {verifier}")
    check = doc.get("key_check")
    if not isinstance(check, str) or not _HEX.fullmatch(check):
        raise bad("has no key_check: run hnx honeytokens digests")
    if not hmac.compare_digest(check, key_check(key)):
        raise bad("was made with another key: run hnx honeytokens digests")
    out = {}
    for i, d in enumerate(doc["digests"]):
        if not (
            isinstance(d, dict)
            and not set(d) - {"id", "kind", "digest", "field"}
            and isinstance(d.get("id"), str)
            and re.fullmatch(r"hny-[0-9a-f]{12}", d["id"])
            and d.get("kind") in ("credential", "hostname", "record")
            and isinstance(d.get("digest"), str)
            and _HEX.fullmatch(d["digest"])
        ):
            raise bad(f"has an entry ({i}) that is not an id, a kind and a SHA-256 digest")
        out[d["digest"]] = {"id": d["id"], "kind": d["kind"]}
    return out


def load_decoys(block: Mapping[str, Any], base_dir: Path | None, resolve_secret: Any) -> Decoys:
    """The detector of a manifest's ``honeytokens`` block.  A key or a set that is missing,
    unreadable or not one raises, naming neither a value nor a digest: never silently off."""
    name, zone = block["digest_key"], block["canary_zone"]
    if not _ZONE.fullmatch(zone):
        raise ManifestError(["honeytokens.canary_zone: a lower-case DNS name of two labels"])
    try:
        key = resolve_secret(name).encode("utf-8")
    except Exception:
        raise ManifestError([f"honeytokens: secret {name} cannot be read"]) from None
    if len(key) < MIN_KEY_BYTES:
        raise ManifestError([f"honeytokens: secret {name} is shorter than {MIN_KEY_BYTES} bytes"])
    path = Path(base_dir or os.curdir) / block["digests_file"]
    try:
        with path.open("rb") as f:
            data = f.read(MAX_SET_BYTES + 1)
    except OSError as exc:
        raise ManifestError(
            [f"honeytokens: the digest set {path} cannot be read: {exc.strerror}"]
        ) from None
    if len(data) > MAX_SET_BYTES:
        raise ManifestError([f"honeytokens: the digest set {path} cannot be read whole"])
    return Decoys(key, zone, _parse_set(data, key, path))


class _DecoysMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    def _init_decoys(self) -> None:
        self._decoys: Decoys | None = None

    def decoys(self) -> Decoys | None:
        """The detector, read once; None without a ``honeytokens`` block."""
        block = self.manifest.get("honeytokens")
        if block is not None and self._decoys is None:
            self._decoys = load_decoys(block, self.base_dir, self.resolve_secret)
        return self._decoys

    def _trip_of(self, action: Any, args: Any, target: Any) -> Mapping[str, Any] | None:
        """What this request moves, or None."""
        detector = self.decoys()
        if detector is None:
            return None
        named = detector.found(_strings(action))
        tokens = detector.found(_strings([action, args, target]))
        return {"tokens": tokens, "action": bool(named)} if tokens else None
