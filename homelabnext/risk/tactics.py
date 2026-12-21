# SPDX-License-Identifier: Apache-2.0
"""ATT&CK technique id to tactics, from the packaged ``attack_tactics.json``.

The table is built once from MITRE's public enterprise-attack data (the file's ``source`` block
records the tag, the URL and the sha256; ``tools/build_attack_tactics.py`` rebuilds it).  Tactics
are in the hyphenated form ``homelabnext.detections.sigma`` uses.  An id the table does not know
is the tactic ``unknown``: reported, never an error.  A sub-technique that is not in the table
falls back to its parent.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

UNKNOWN = "unknown"
_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


@lru_cache(maxsize=1)
def _load() -> tuple[dict[str, tuple[str, ...]], dict]:
    text = resources.files("homelabnext.risk").joinpath("attack_tactics.json").read_text("utf-8")
    data = json.loads(text)
    return {k: tuple(v) for k, v in data["techniques"].items()}, data["source"]


def source() -> dict:
    """Where the table came from: tag, ATT&CK version, URL and sha256 of the source."""
    return dict(_load()[1])


def known(technique: str) -> bool:
    return _lookup(technique) is not None


def _lookup(technique: str) -> tuple[str, ...] | None:
    table = _load()[0]
    tid = technique.strip().upper()
    if not _ID.match(tid):
        return None
    if tid in table:
        return table[tid]
    return table.get(tid.split(".", 1)[0])


def tactics_of(technique: str) -> tuple[str, ...]:
    """The tactics of one technique id, sorted; ``("unknown",)`` when neither it nor its parent is
    in the table."""
    found = _lookup(technique)
    return found if found else (UNKNOWN,)


def tactics_of_all(techniques: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """The distinct tactics of several techniques, sorted; ``("unknown",)`` for none at all."""
    out = {t for tech in techniques for t in tactics_of(tech)}
    return tuple(sorted(out)) if out else (UNKNOWN,)
