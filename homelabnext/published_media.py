# SPDX-License-Identifier: Apache-2.0
"""The published-media path prefixes the content checks skip (``tools/published_media.json``).

Self-contained HTML explorers (``docs/explorer/``) and narrated videos (``docs/video/``) are
published as-is: they carry inlined data, scripts and binary, which the content checks (raw
endpoints, leak scan, private-overlay check, product-name lint, hygiene) are not meant to read.
This is the one reader of the one list; each of those tools asks it, and none hard-codes a path.

The file is JSON (stdlib only: leak_scan runs without third-party packages) with one list,
``published_media``, of objects with a ``prefix`` (a relative path ending in
``/``, no glob characters) and a ``reason``.  An absent file is an empty list; a malformed one
raises :class:`PublishedMediaError`, never a silent "skip nothing" or "skip everything".  A tool
that skips says so, with :func:`note`.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

__all__ = ["FILE", "PublishedMediaError", "is_published", "note", "prefixes"]

#: where the list lives, relative to a checkout root
FILE = "tools/published_media.json"
_GLOB = set("*?[]{}")


class PublishedMediaError(ValueError):
    """The list file is unreadable or not of the documented shape."""


def _check(i: int, entry: object) -> str:
    where = f"{FILE}: entry {i}"
    if not isinstance(entry, dict) or set(entry) != {"prefix", "reason"}:
        raise PublishedMediaError(f"{where} must be a mapping with exactly 'prefix' and 'reason'")
    prefix, reason = entry["prefix"], entry["reason"]
    if not isinstance(reason, str) or not reason.strip():
        raise PublishedMediaError(f"{where} has no 'reason'")
    if not isinstance(prefix, str) or not prefix.endswith("/") or prefix.startswith("/"):
        raise PublishedMediaError(f"{where}: 'prefix' must be a relative path ending in '/'")
    if _GLOB & set(prefix) or ".." in PurePosixPath(prefix).parts or prefix.startswith("./"):
        raise PublishedMediaError(f"{where}: 'prefix' is a plain path, no glob and no '..'")
    if prefix.count("/") < 2:
        raise PublishedMediaError(f"{where}: 'prefix' must be below a top-level folder")
    return prefix


def prefixes(root: Path | str) -> tuple[str, ...]:
    """The published-media prefixes of the checkout at ``root`` (empty when it has no list)."""
    path = Path(root) / FILE
    if not path.is_file():
        return ()
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PublishedMediaError(f"{FILE}: cannot be parsed ({exc.msg})") from exc
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise PublishedMediaError(f"{FILE}: cannot be read ({exc})") from exc
    if not isinstance(doc, dict) or set(doc) - {"_comment"} != {"published_media"}:
        raise PublishedMediaError(
            f"{FILE}: must hold exactly one key, 'published_media' (and '_comment')"
        )
    items = doc["published_media"]
    if not isinstance(items, list):
        raise PublishedMediaError(f"{FILE}: 'published_media' must be a list")
    return tuple(_check(i, e) for i, e in enumerate(items))


def is_published(rel: str, under: Iterable[str]) -> bool:
    """Whether the posix path ``rel`` (relative to the root) is under one of the prefixes."""
    rel = rel[2:] if rel.startswith("./") else rel
    return any(rel.startswith(p) for p in under)


def note(tool: str, under: Iterable[str]) -> str:
    """The line a tool prints so that skipped published media is never silent ('' when none)."""
    under = tuple(under)
    if not under:
        return ""
    return f"{tool}: skipped published media under {', '.join(under)} ({FILE})"
