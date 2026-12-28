# SPDX-License-Identifier: Apache-2.0
"""What the real-product adapters with the optional feature ``portable`` share (ADR-0040
decision 6): an empty destination, canonical JSON, a refusal that carries nothing of what it
read, the two settings that guard against a mistyped name, ``allow_empty_export`` and
``allow_removal``, and ``export_ceiling``, what the place an export is written to may hold."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from homelabnext.modules import export_ceiling as destination
from homelabnext.modules.importcheck import ImportRefused, Limits, read_tree

__all__ = [
    "canonical_json",
    "empty_dest",
    "guards",
    "parsed",
    "read_export",
    "refuse_empty",
    "refuse_removal",
]


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no spaces, trailing newline."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def empty_dest(adapter: Any, dest: Path, fmt: str) -> Path:
    """The head of every ``export``: a declared format, a destination that may hold the data and
    an empty directory.  A contract shows no labels here, so the export is ``red``."""
    if fmt not in adapter.export_formats:
        raise ValueError(f"{adapter.slot} does not export {fmt!r}")
    if why := destination.problem(adapter.export_ceiling):
        raise ValueError(f"export: the destination may not hold it: {why} (set export_ceiling)")
    dest = Path(dest)
    if not dest.is_dir() or any(dest.iterdir()):
        raise ValueError("export: the destination is not an empty directory")
    return dest


def guards(
    adapter: Any,
    disposable: Any,
    allow_removal: Any,
    allow_empty_export: Any,
    export_ceiling: Any,
) -> None:
    """Set the settings of a store's safety on the adapter; of the three switches only ``True``
    itself counts, and ``export_ceiling`` is judged at each export."""
    #: an import may replace everything the adapter covers, the conformance checks' too
    adapter.disposable = disposable is True
    adapter.allow_removal = allow_removal is True
    adapter.allow_empty_export = allow_empty_export is True
    adapter.export_ceiling = export_ceiling


def refuse_empty(adapter: Any, found: bool, what: str, error: type[Exception]) -> None:
    """An export that found nothing is more likely a mistyped name than an empty store."""
    if not found and not adapter.allow_empty_export:
        raise error(
            f"export: found no {what}; check the name that says what to move, or set "
            "allow_empty_export to write an empty export"
        )


def refuse_removal(adapter: Any, lost: Sequence[str]) -> None:
    """Refuse, before the first write, an import that would remove from a store in use what the
    export does not hold.  ``lost`` names each thing, never a value."""
    if lost and not (adapter.disposable or adapter.allow_removal):
        first = ", ".join(repr(name) for name in sorted(lost)[:5])
        raise ImportRefused(
            [
                f"the import would remove {len(lost)} thing(s) the export does not hold, such as "
                f"{first}; nothing was changed; set allow_removal to permit it"
            ]
        )


def read_export(adapter: Any, src: Path, manifest: Any, limits: Limits) -> dict[str, bytes]:
    """The head of an ``import_`` that holds its export in memory: the whole tree, verified."""
    return read_tree(Path(src), manifest, limits, slot=adapter.slot, formats=adapter.export_formats)


def parsed(what: str, load: Callable[[], Any]) -> Any:
    """``load()``, or ImportRefused.  It is raised outside the ``except`` block, so it chains
    nothing: a parser's error carries the document it was reading.  A refusal ``load`` raises
    itself passes as it is."""
    try:
        return load()
    except ImportRefused:
        raise
    except Exception:
        problem = f"the export does not hold {what}"
    raise ImportRefused([problem])
