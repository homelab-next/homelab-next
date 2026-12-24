# SPDX-License-Identifier: Apache-2.0
"""An id made here, from a record's content, for a record whose own id cannot be used.

A record somebody needs (an audit row, a denial, an alert) is never dropped because a sender gave
it no id or a malformed one, and never gets a repaired one, which two records could share. It gets
``x-`` and 40 hex digits of the SHA-256 of its canonical JSON: the same record the same id, two
different records two ids. The record says so beside the id; a sender's id of this form is not
taken. (The SIEM's alert webhook is a standalone script and holds its own copy of the rule.)
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

__all__ = ["MADE_ID", "as_unicode", "content_id"]

#: the form of a made id; reserved
MADE_ID = re.compile(r"x-[0-9a-f]{40}")


def content_id(content: Any) -> str:
    """The id of ``content`` (JSON-like). Never raises for what a JSON parser produced."""
    try:
        raw = json.dumps(
            content, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError):
        raw = repr(content).encode("utf-8", "backslashreplace")
    return "x-" + hashlib.sha256(raw).hexdigest()[:40]


def as_unicode(value: Any) -> Any:
    """``value`` with every lone surrogate in its text written out (``\\udcff``), so that it can be
    encoded, validated and stored. Text without one is unchanged."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, Mapping):
        return {as_unicode(k): as_unicode(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [as_unicode(v) for v in value]
    return value
