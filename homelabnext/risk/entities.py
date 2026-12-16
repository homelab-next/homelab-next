# SPDX-License-Identifier: Apache-2.0
"""One host is one entity, whatever the letter case of its name in a table.

The expected list (and, for a name that is not on it, the spelling that sent the most events) is
the spelling the scorer shows and stores.  Observations come from tables that spell a host their
own way; they are renamed to the canonical spelling here, before they are scored.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace

from .model import Observation

__all__ = ["group_by_entity"]


def group_by_entity(
    observations: Iterable[Observation], canonical: Mapping[str, str]
) -> dict[str, list[Observation]]:
    """``{canonical name: its observations}``.  ``canonical`` maps a case-folded name to the name
    to use; an observation whose name is not in it is left out.  Two spellings of one host in the
    same hour and rule stay two observations; the scorer folds a rule's hours into one."""
    out: dict[str, list[Observation]] = {}
    for o in observations:
        name = canonical.get(o.entity.casefold())
        if name is None:
            continue
        out.setdefault(name, []).append(o if o.entity == name else replace(o, entity=name))
    return out
