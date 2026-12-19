#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: table-name-lint
#   kind: check
#   purpose: Fail when a lake table's name is written by hand outside schemas/ (ADR-0001 decision 2), beyond the counts in tools/table_name.allow.yml.
#   owner: maintainers
#   trigger: [make:gates]
#   inputs: schemas/**/*.json (each x-lake.table); the tracked text files outside schemas/ and docs/; tools/table_name.allow.yml
#   outputs: one line per file above or below its reviewed count
#   exit:
#     "0": every file at its count
#     "1": a file with more hand-written table names than its count (or one not listed), or fewer (lower the count)
#     "2": usage error or a malformed allowlist
"""Gate: a lake table's name is generated from ``schemas/``, not written by hand.

ADR-0001 decision 2: writers, DDL, table scopes and named queries are generated from the schema
files, and a hand-written table name outside ``schemas/`` is a lint failure.  The names are read
from the schemas themselves (every live schema's ``x-lake.table``), so a new table is covered the
day its schema lands.  A hand-written name is the qualified form ``ocsf.<table>`` (the core
namespace, ``homelabnext.lake.tables.CORE_NAMESPACE``), which also catches ``table:ocsf.<table>``
and ``<catalog>.ocsf.<table>``.  A module's own tables are not read here (their namespace is the
module's; the module loader binds them).

The gate counts each file's lines that name one and holds them to ``tools/table_name.allow.yml``:
a ``path``, its ``count`` and a ``reason`` per file.  A file above its count, or with hits and no
entry, fails: take the name from the schema registry.  A file below its count fails too, with the
count to lower it to, so the baseline only shrinks.  ``allowlist_ratchet`` holds the number of
entries.  Documentation (``docs/``, ``*.md``), ``schemas/`` and ``changelog.d/`` are not scanned.

Usage: python tools/table_name_lint.py [ROOT] [--allowlist FILE]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT_FOR_IMPORT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT_FOR_IMPORT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT_FOR_IMPORT))

from homelabnext.allowlist import entries  # noqa: E402

DEFAULT_ALLOWLIST = "tools/table_name.allow.yml"
CORE_NAMESPACE = "ocsf"
SKIP_DIRS = {".git", "schemas", "docs", "changelog.d", "node_modules", "__pycache__", ".venv"}
SUFFIXES = {".py", ".sql", ".yml", ".yaml", ".j2", ".sh", ".json", ".toml", ".cfg", ".txt", ".tpl"}


class AllowlistError(ValueError):
    """A malformed allowlist (exit 2)."""


def table_names(root: Path) -> list[str]:
    """The ``x-lake.table`` of every live schema under ``root/schemas`` (``_frozen`` is history)."""
    out: set[str] = set()
    for p in (root / "schemas").rglob("*.json"):
        if "_frozen" in p.parts:
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        lake = doc.get("x-lake") if isinstance(doc, dict) else None
        name = lake.get("table") if isinstance(lake, dict) else None
        if isinstance(name, str) and name:
            out.add(name)
    return sorted(out)


def pattern(names: list[str]) -> re.Pattern[str] | None:
    if not names:
        return None
    alt = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?<!\w){CORE_NAMESPACE}\.(?:{alt})\b")


def counts(root: Path) -> dict[str, int]:
    """``{path: lines}`` of every scanned file with at least one hand-written table name."""
    use = pattern(table_names(root))
    out: dict[str, int] = {}
    if use is None:
        return out
    for p in sorted(root.rglob("*")):
        rel_parts = p.relative_to(root).parts
        if SKIP_DIRS.intersection(rel_parts[:-1]) or p.suffix not in SUFFIXES or not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        n = sum(1 for line in text.splitlines() if use.search(line))
        if n:
            out[p.relative_to(root).as_posix()] = n
    return out


def load_allowlist(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for e in entries(path, AllowlistError):
        n = e.get("count")
        if not isinstance(n, int) or isinstance(n, bool) or n < 1:
            raise AllowlistError(f"{path}: {e['path']}: 'count' must be a whole number >= 1")
        if e["path"] in out:
            raise AllowlistError(f"{path}: {e['path']} is listed twice")
        out[str(e["path"])] = n
    return out


def problems(found: dict[str, int], allowed: dict[str, int]) -> list[str]:
    out = []
    for rel in sorted(set(found) | set(allowed)):
        have, may = found.get(rel, 0), allowed.get(rel, 0)
        if have > may:
            out.append(
                f"{rel}: {have} line(s) with a hand-written table name, {may} allowed: take the "
                "name from the schema (homelabnext.lake.tables) instead of writing it"
            )
        elif have < may:
            out.append(
                f"{rel}: {have} line(s), {may} allowed: lower its count in "
                f"{DEFAULT_ALLOWLIST} (to {have}, or drop the entry) so the baseline shrinks"
            )
    return out


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    ap = argparse.ArgumentParser(prog="table_name_lint", description=__doc__.split("\n\n")[0])
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--allowlist", help=f"default: <root>/{DEFAULT_ALLOWLIST}")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    root = Path(args.root)
    try:
        allowed = load_allowlist(
            Path(args.allowlist) if args.allowlist else root / DEFAULT_ALLOWLIST
        )
    except AllowlistError as exc:
        print(f"table_name_lint: {exc}", file=err)
        return 2
    found = counts(root)
    found_problems = problems(found, allowed)
    for p in found_problems:
        print(f"table_name_lint: {p}", file=err)
    print(
        f"table_name_lint: {len(found_problems)} problem(s); {sum(found.values())} hand-written "
        f"table name line(s) in {len(found)} file(s) at the reviewed baseline",
        file=out,
    )
    return 1 if found_problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
