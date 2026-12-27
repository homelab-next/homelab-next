#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: fuzz-coverage
#   kind: tool
#   purpose: Fail unless every entry point of docs/in-house.yml is covered by a fuzz target of its row or waived with a reason (ADR-0048 decision 1).
#   owner: maintainers
#   trigger: [make:schemas]
#   inputs: docs/in-house.yml and the tracked tree
#   outputs: one line per problem; then, as advice only, functions that might be entry points
#   exit:
#     "0": every entry point is covered or waived
#     "1": an entry point that does not exist, or is neither covered nor waived, or is both; or a fuzz target that does not exist
#     "2": the ledger or the tree cannot be read
"""Fuzz coverage of the ledger's entry points.

An entry point is a function that takes text, bytes or a reader from outside the process. Each is
listed under some fuzz target's ``covers:`` or waived in its row. Which functions are entry points
is the row's claim; the list of likely ones printed afterwards is advice and never fails.

Usage: python tools/fuzz_coverage.py [ROOT]
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))

import in_house_check as ledger

_GO_LIKELY = re.compile(
    r"^func (?:\(\s*(?:\w+\s+)?\*?(\w+)[^)]*\) )?"
    r"((?:Parse|Validate|Check|Decode|Read|Clip|Derive|New)\w*)\(([^\n]*)",
    re.MULTILINE,
)
_GO_TAKES = re.compile(r"\bstring\b|\[\]byte|\bio\.Reader\b")
_PY_LIKELY = re.compile(r"(?:read|parse|validate|derive)(?:_|$)")


def problems(root: Path, rows: list[dict]) -> list[str]:
    files = set(ledger.tracked(root))
    if bad := [p for r in rows for p in ledger.shape(r)]:
        return bad
    out = []
    covered: set[str] = set()
    for row in rows:
        out += ledger.entrypoint_problems(root, row, files)
        targets = ledger.target_problems(root, row, files)
        out += targets
        if not targets:
            covered |= {c for t in row["fuzz"] for c in t["covers"]}
    for row in rows:
        waived = {w["entrypoint"] for w in row["waived"]}
        for entry in row["entrypoints"]:
            if entry not in covered and entry not in waived:
                out.append(f"{row['id']}: {entry} has no fuzz target and no waiver")
            if entry in covered and entry in waived:
                out.append(f"{row['id']}: {entry} is covered: remove its waiver")
    return out


def likely(root: Path, rows: list[dict]) -> list[str]:
    """Functions under the rows' paths whose name and arguments suggest an entry point."""
    listed = {e for r in rows for e in r["entrypoints"]}
    paths = [p for r in rows for p in r["paths"]]
    found = []
    for name in ledger.tracked(root):
        if not ledger.listed_in(name, paths) or "tests" in PurePosixPath(name).parts:
            continue
        if name.endswith(".go") and not name.endswith("_test.go") and "testdata" not in name:
            for kind, func, args in _GO_LIKELY.findall((root / name).read_text(encoding="utf-8")):
                if _GO_TAKES.search(args.split(") ")[0]):
                    found.append(f"{name}:{f'{kind}.{func}' if kind else func}")
        elif name.endswith(".py"):
            tree = ast.parse((root / name).read_text(encoding="utf-8"))
            found += [
                f"{name}:{n.name}"
                for n in tree.body
                if isinstance(n, ast.FunctionDef) and _PY_LIKELY.match(n.name)
            ]
    return sorted(set(found) - listed)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0] if args else ".").resolve()
    try:
        rows = ledger.load(root)
        found = problems(root, rows)
        advice = [] if any(ledger.shape(r) for r in rows) else likely(root, rows)
    except (ledger.Unreadable, OSError, SyntaxError, UnicodeDecodeError) as exc:
        print(f"fuzz_coverage: {exc}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    for line in advice:
        print(f"advisory: might be an entry point: {line}")
    print(f"fuzz_coverage: {len(found)} problem(s), {len(advice)} advisory")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
