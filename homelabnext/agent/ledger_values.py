# SPDX-License-Identifier: Apache-2.0
"""What a value of the fleet ledger may be (ADR-0035, decisions 5 and 8).

A value is canonical JSON, at most :data:`MAX_VALUE_CHARS` characters, that passes the draft
schema ``agent/ledger_value`` for the tier its key names, and that belongs to that key. The fold
writes only such values. A stored value that fails is reported by its key, never shown to a model
and never repaired.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from typing import Any

from homelabnext import paths
from homelabnext.schema_registry import schema_registry

from .digest import canonical_json

__all__ = ["MAX_VALUE_CHARS", "OPEN_PREFIXES", "load", "rollup_key", "run_key", "tier_of"]

#: a memory value's limit
MAX_VALUE_CHARS = 2000
#: the keys of open items
OPEN_PREFIXES = ("task-", "run-", "runx-")
_TIERS = {"warm-": "warm", "exc-": "exception", "rollup-": "rollup"}
#: a run id that may stand in a memory key as it is. A key is a slug of at most 64 characters,
#: and ``warm-run-`` takes 9 of them
_KEYABLE = re.compile(r"(?=.{1,55}\Z)[a-z0-9]+(?:-[a-z0-9]+)*")
#: a profile name that may stand in a rollup key as it is (``rollup-``, the name, ``-YYYY-MM``)
_MAX_NAME = 49


def run_key(run: str) -> str:
    """The key of an open run."""
    if _KEYABLE.fullmatch(run):
        return f"run-{run}"
    return f"runx-{hashlib.sha256(run.encode()).hexdigest()[:32]}"


def rollup_key(profile: str | None, period: str) -> str:
    """``rollup-<profile>-<period>``; items with no profile are under ``unassigned``."""
    name = "unassigned" if profile is None else profile.removeprefix("profile:")
    if len(name) > _MAX_NAME:
        name = f"x{hashlib.sha256(name.encode()).hexdigest()[:32]}"
    return f"rollup-{name}-{period}"


def tier_of(key: str) -> str | None:
    """``hot``, ``warm``, ``exception`` or ``rollup``; None for a key that is none of them."""
    if key.startswith(OPEN_PREFIXES):
        return "hot"
    return next((tier for prefix, tier in _TIERS.items() if key.startswith(prefix)), None)


@lru_cache(maxsize=4)
def _validator(tier: str) -> Any:
    from jsonschema import Draft202012Validator

    path = paths.schema_file("agent", "ledger_value.schema.json")
    schema = json.loads(path.read_text("utf-8"))
    one = {"$id": schema["$id"], "$ref": f"#/$defs/{tier}", "$defs": schema["$defs"]}
    return Draft202012Validator(one, registry=schema_registry())


def _belongs(key: str, tier: str, doc: dict[str, Any]) -> bool:
    if tier == "rollup":
        return key == rollup_key(doc["profile"], doc["period"])
    open_key = key.removeprefix("warm-").removeprefix("exc-")
    if open_key.startswith("task-"):
        return open_key == f"task-{doc['id']}"
    return open_key == run_key(doc["id"])


def load(key: str, text: Any) -> dict[str, Any] | None:
    """The value stored as ``text`` under ``key``, or None when it does not pass."""
    tier = tier_of(key)
    if tier is None or not isinstance(text, str) or len(text) > MAX_VALUE_CHARS:
        return None
    try:
        doc = json.loads(text)
        if canonical_json(doc) != text:  # repeated names, spaces, another order
            return None
    except (ValueError, RecursionError):
        return None
    if not _validator(tier).is_valid(doc) or not _belongs(key, tier, doc):
        return None
    if tier in ("hot", "warm"):
        doc.setdefault("reopened", 0)  # a value written before the field was
    return doc
