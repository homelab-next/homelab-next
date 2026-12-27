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
#   input_args: [--allowlist]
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

import json
import re
import sys
from pathlib import Path

REPO_ROOT_FOR_IMPORT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT_FOR_IMPORT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT_FOR_IMPORT))

from homelabnext.allowlist import run_count_gate  # noqa: E402

DEFAULT_ALLOWLIST = "tools/table_name.allow.yml"
CORE_NAMESPACE = "ocsf"
SKIP_DIRS = {
    ".git",
    "schemas",
    "docs",
    "changelog.d",
    "node_modules",
    "__pycache__",
    ".venv",
    ".venv-ci",
}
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


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    return run_count_gate(
        "table_name_lint",
        __doc__.split("\n\n")[0],
        DEFAULT_ALLOWLIST,
        AllowlistError,
        counts,
        "{have} line(s) with a hand-written table name, {may} allowed: take the "
        "name from the schema (homelabnext.lake.tables) instead of writing it",
        "hand-written table name line(s)",
        argv,
        out,
        err,
    )


if __name__ == "__main__":
    raise SystemExit(main())
