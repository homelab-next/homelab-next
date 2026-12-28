# SPDX-License-Identifier: Apache-2.0
"""The path-glob allowlist file the repository's gates share (``tools/*.allow.yml``).

One shape: ``allow:`` is a list of mappings, each with a ``path`` glob and a ``reason`` (an
exemption must say why); a gate may read more keys from each entry.  An absent file is an empty
allowlist.  Each gate raises its own error class, so its exit code for a bad allowlist is kept.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

__all__ = ["count_entries", "count_problems", "entries", "run_count_gate"]


def entries(path: Path | None, error: type[Exception], why: str = "") -> list[dict[str, Any]]:
    """The entries of the allowlist at ``path``; ``error`` names the first malformed one.

    ``why`` is appended to the message for an entry without a ``reason``."""
    if path is None or not path.is_file():
        return []
    import yaml

    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = doc.get("allow", []) if isinstance(doc, dict) else None
    if not isinstance(out, list):
        raise error(f"{path}: 'allow' must be a list")
    for i, e in enumerate(out):
        if not isinstance(e, dict) or not str(e.get("path", "")).strip():
            raise error(f"{path}: entry {i} needs a 'path' glob")
        if not str(e.get("reason", "")).strip():
            raise error(f"{path}: entry {i} ({e['path']}) has no 'reason'{why}")
    return out


def count_entries(path: Path, error: type[Exception]) -> dict[str, int]:
    """``{path: count}`` of a per-file count allowlist: each entry a ``path``, a whole ``count``
    >= 1 and a ``reason``; a path listed twice is malformed."""
    out: dict[str, int] = {}
    for e in entries(path, error):
        n = e.get("count")
        if not isinstance(n, int) or isinstance(n, bool) or n < 1:
            raise error(f"{path}: {e['path']}: 'count' must be a whole number >= 1")
        if e["path"] in out:
            raise error(f"{path}: {e['path']} is listed twice")
        out[str(e["path"])] = n
    return out


def count_problems(
    found: dict[str, int], allowed: dict[str, int], above: str, allowlist: str
) -> list[str]:
    """One line per file above its count (``above`` is the text after ``<have> .. , <may>
    allowed:``, with ``{have}``/``{may}`` placeholders) or below it (lower it in ``allowlist``)."""
    out = []
    for rel in sorted(set(found) | set(allowed)):
        have, may = found.get(rel, 0), allowed.get(rel, 0)
        if have > may:
            out.append(f"{rel}: " + above.format(have=have, may=may))
        elif have < may:
            out.append(
                f"{rel}: {have} use(s), {may} allowed: lower its count in "
                f"{allowlist} (to {have}, or drop the entry) so the baseline shrinks"
            )
    return out


def run_count_gate(
    prog: str,
    description: str,
    default_allowlist: str,
    error: type[Exception],
    count: Callable[[Path], dict[str, int]],
    above: str,
    noun: str,
    argv: list[str] | None,
    out: Any,
    err: Any,
) -> int:
    """The shared ``main`` of the per-file count gates: parse ``[ROOT] [--allowlist FILE]``, hold
    ``count(root)`` to the allowlist, print each problem and a summary (exit 0, 1 or 2)."""
    out, err = out or sys.stdout, err or sys.stderr
    ap = argparse.ArgumentParser(prog=prog, description=description)
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--allowlist", help=f"default: <root>/{default_allowlist}")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    root = Path(args.root)
    try:
        allowed = count_entries(
            Path(args.allowlist) if args.allowlist else root / default_allowlist, error
        )
    except error as exc:
        print(f"{prog}: {exc}", file=err)
        return 2
    found = count(root)
    found_problems = count_problems(found, allowed, above, default_allowlist)
    for p in found_problems:
        print(f"{prog}: {p}", file=err)
    print(
        f"{prog}: {len(found_problems)} problem(s); {sum(found.values())} {noun} "
        f"in {len(found)} file(s) at the reviewed baseline",
        file=out,
    )
    return 1 if found_problems else 0
