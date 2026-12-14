# SPDX-License-Identifier: Apache-2.0
"""The request-body length rule the lab's small stdlib HTTP services share (the tts and stt services):
a body needs a Content-Length (411 otherwise) and is refused above the service's cap (413) before a
byte of it is read; either refusal closes the connection."""

from __future__ import annotations

from typing import Any


def checked_length(handler: Any, max_bytes: int) -> int | None:
    """The request's body length, or ``None`` after answering 411 or 413 on ``handler`` (a
    :class:`http.server.BaseHTTPRequestHandler` with the service's ``_json(status, doc)``)."""
    try:
        length = int(handler.headers.get("Content-Length", "-1"))
    except ValueError:
        length = -1
    if length < 0:
        handler._json(411, {"detail": "Content-Length is required"})
        handler.close_connection = True
        return None
    if length > max_bytes:  # refused before a byte of the body is read
        handler._json(413, {"detail": "request body too large"})
        handler.close_connection = True
        return None
    return length
