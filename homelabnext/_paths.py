# SPDX-License-Identifier: Apache-2.0
"""The one rule for whether a path stays inside a folder (ADR-0048 decision 3).

A containment helper asks :func:`escape` instead of spelling ``resolve()`` and
``is_relative_to`` of its own (``tools/shared_helpers_lint.py``, rule ``paths``, fails on a new
helper it knows by its name; a check written inline is not seen). It answers why a path is refused
and leaves the error, and the path the caller then opens, to the caller.

It judges the tree as it is when asked. A caller that opens the file later and must hold against a
swap in between walks it with ``O_NOFOLLOW`` (``homelabnext.modules.loader.read_contained``).

``conformance/fixtures/path_containment_vectors.json`` is generated from this function; the Go
test of ``pathscope.Within`` reads its purely lexical part (``tests/modules/test_path_containment.py``).
"""

from __future__ import annotations

from pathlib import Path

#: a link may be crossed when what it reaches is still inside the root
FOLLOW = "follow"
#: the named file itself is no link; a directory on the way may be one that stays inside
NOT_LAST = "not-last"
#: no component below the root is a link, the file included
NO_LINKS = "none"

ABSOLUTE = "absolute"
LINK = "link"
OUTSIDE = "outside"


def escape(
    root: str | Path,
    rel: str | Path,
    *,
    links: str = FOLLOW,
    absolute: bool = False,
) -> str | None:
    """None when ``root / rel`` is ``root`` or under it once resolved, else why it is refused:
    :data:`ABSOLUTE`, :data:`LINK` or :data:`OUTSIDE`, checked in that order.

    An absolute ``rel`` is refused unless ``absolute`` is true, which is for a caller that holds
    a path it already joined itself, never for a name read from a document.  A path that cannot
    be resolved (a NUL, a loop of links) is :data:`OUTSIDE`."""
    if links not in (FOLLOW, NOT_LAST, NO_LINKS):
        raise ValueError(f"links: {links!r}")
    root, rel = Path(root), Path(rel)
    if rel.is_absolute() and not absolute:
        return ABSOLUTE
    path = root / rel
    if links == NOT_LAST and path.is_symlink():
        return LINK
    if links == NO_LINKS:
        hop = root
        for part in rel.parts:
            hop = hop / part
            if hop.is_symlink():
                return LINK
    try:
        inside = path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return OUTSIDE
    return None if inside else OUTSIDE
