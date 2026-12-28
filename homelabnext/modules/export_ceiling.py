# SPDX-License-Identifier: Apache-2.0
"""Whether an export may be written to a place (ADR-0040 decision 6, ADR-0033 decision 6).

A destination is a reader of the data.  One with no declared TLP ceiling holds nothing, as
ADR-0033 refuses a reader with none; data whose label is not known is ``red``.  The labels are
compared by :func:`homelabnext.tlp.allows`.  Two callers: the product adapters' ``export`` (the
ceiling is the target's ``export_ceiling``) and ``hnx modules replace`` and ``remove``, which take
an export from a directory (the ceiling is the site's ``export_destinations``).
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from homelabnext import tlp

__all__ = ["ceiling_at", "holding", "problem"]


def problem(ceiling: object, label: object = None) -> str | None:
    """Why a destination with ``ceiling`` may not hold an export labelled ``label``, or None when
    it may.  ``ceiling`` None: none is declared.  ``label`` None: not known, so ``red``."""
    if ceiling is None:
        return "no TLP ceiling is declared for it, and a place with none holds no export"
    try:
        limit = tlp.parse(ceiling)
    except ValueError:
        return "what is declared as its ceiling is not a TLP label"
    if not tlp.allows(limit, label):
        return f"the export is {tlp.read(label)} and the destination's ceiling is {limit}"
    return None


def ceiling_at(declared: Sequence[Any], path: Path) -> tlp.Label | None:
    """The ceiling of the directory or file ``path`` under the site's ``export_destinations``:
    that of the entry whose directory holds it, the lowest when several do, None when none does.
    Both sides are resolved, so a link cannot lead out of a declared directory."""
    there = Path(path).resolve()
    found = [
        tlp.parse(entry["ceiling"])
        for entry in declared
        if Path(entry["path"]).is_absolute() and there.is_relative_to(Path(entry["path"]).resolve())
    ]
    return min(found, default=None)


def holding(declared: Sequence[Any], label: object) -> list[str]:
    """The declared directories that may hold an export labelled ``label``."""
    found = []
    for entry in declared:
        limit = ceiling_at(declared, Path(entry["path"]))
        if Path(entry["path"]).is_absolute() and problem(limit, label) is None:
            found.append(entry["path"])
    return found
