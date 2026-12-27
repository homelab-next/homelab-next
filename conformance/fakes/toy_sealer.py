# SPDX-License-Identifier: Apache-2.0
"""A stand-in sealer for the in-memory secret store: **not encryption to rely on**.

It lets the fake meet the ``secrets`` export contract (nothing readable in what is written, opened
only by the store it was sealed for) on a machine without ``age``.  A real adapter uses
:class:`homelabnext.modules.sealed.AgeSealer`.  Keys live in this process only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from homelabnext.modules.sealed import SealError

__all__ = ["ToySealer"]

#: recipient name -> key, for every sealer of this process
_KEYS: dict[str, bytes] = {}
_NONCE, _TAG = 16, 32


def _xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    pad = hashlib.shake_256(key + nonce).digest(len(data))
    return bytes(a ^ b for a, b in zip(data, pad, strict=True))


class ToySealer:
    def __init__(self) -> None:
        key = secrets.token_bytes(32)
        self._name = "toy1" + hashlib.sha256(key).hexdigest()[:32]
        _KEYS[self._name] = key

    def recipient(self) -> str:
        return self._name

    def seal(self, data: bytes, recipient: str) -> bytes:
        key = _KEYS.get(recipient) if isinstance(recipient, str) else None
        if key is None:
            raise ValueError("no recipient of that name")  # never quoted: it may be a key
        nonce = secrets.token_bytes(_NONCE)
        body = nonce + _xor(key, nonce, data)
        return body + hmac.digest(key, body, "sha256")

    def open(self, sealed: bytes) -> bytes:
        key = _KEYS[self._name]
        body, tag = sealed[:-_TAG], sealed[-_TAG:]
        if len(body) < _NONCE or not hmac.compare_digest(tag, hmac.digest(key, body, "sha256")):
            raise SealError("that was not sealed for this key")
        return _xor(key, body[:_NONCE], body[_NONCE:])
