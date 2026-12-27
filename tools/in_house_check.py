#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: in-house-check
#   kind: tool
#   purpose: Hold docs/in-house.yml, the ledger of security-relevant code this repository maintains itself (ADR-0048 decision 5), to the tree, and docs/in-house.md to the ledger.
#   owner: maintainers
#   trigger: [make:schemas, ci:nightly/in-house-revisit]
#   inputs: docs/in-house.yml, docs/in-house.md, the tracked tree, .github/CODEOWNERS (the base's with --base), .github/review-tiers.yml when it exists
#   outputs: one line per problem; --write rewrites the page's generated block; --expired prints the rows past their date
#   exit:
#     "0": the ledger and the page are right (with --expired, no row is past its date)
#     "1": a problem, or with --expired a row past its date
#     "2": usage error, or the ledger, the tiers file or the base cannot be read
"""The build-versus-buy ledger's check.

Every row is complete, what it names exists (paths, entry points, fuzz targets, vectors, ADRs), its
owner owns every file under its paths, and every file that must be covered is in exactly one row:
the non-test Go files under ``orchestrator/internal`` and ``orchestrator/cmd``, and, when
``.github/review-tiers.yml`` exists, the files of its egress, grants, TLP and leak-gate classes.

A date that passed is not a problem of its own, so that no unrelated change turns red: ``--base``
reports it only for a row whose paths the change since that commit touches, and ``--expired`` (the
nightly run) reports every one.

Usage: python tools/in_house_check.py [ROOT] [--base REV] [--write] [--expired] [--today DATE] [--page FILE]
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import yaml  # noqa: E402

from homelabnext._yaml import UniqueKeyStrDateLoader  # noqa: E402
from homelabnext.modules.review_tier import codeowners_for, parse_codeowners  # noqa: E402

LEDGER = "docs/in-house.yml"
PAGE = "docs/in-house.md"
TIERS = ".github/review-tiers.yml"
CODEOWNERS = ".github/CODEOWNERS"
#: the classes of the tiers file whose paths must be in a row (ADR-0048 decision 5)
TIER_CLASSES = ("egress", "grants", "tlp", "leak gates")
GO_ROOTS = ("orchestrator/internal/", "orchestrator/cmd/")
FIELDS = (
    "id",
    "paths",
    "does",
    "owner",
    "why",
    "alternative",
    "entrypoints",
    "fuzz",
    "waived",
    "vectors",
    "adr",
    "revisit",
)
NONE_KNOWN = "none-known"
BEGIN = "<!-- hnx:gen:in-house -->"
END = "<!-- /hnx:gen -->"
_GO_FUNC = re.compile(
    r"^func (?:\(\s*(?:\w+\s+)?\*?(\w+)(?:\[[^\]]*\])?\s*\) )?(\w+)\s*[\[(]", re.MULTILINE
)


class Unreadable(Exception):
    """Something the check needs cannot be read (exit 2)."""


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
    if done.returncode:
        raise Unreadable(f"git {' '.join(args)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout.decode("utf-8", errors="surrogateescape")


def _yaml(text: str, where: str) -> Any:
    try:
        return yaml.load(text, Loader=UniqueKeyStrDateLoader)
    except yaml.YAMLError as exc:
        raise Unreadable(f"{where}: {exc}") from None


def _text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Unreadable(f"{path}: {exc}") from None


def load(root: Path) -> list[dict]:
    """The ledger's rows, each a mapping; what a row holds is judged by :func:`check_rows`."""
    doc = _yaml(_text(root / LEDGER), LEDGER)
    rows = doc.get("rows") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) for r in rows):
        raise Unreadable(f"{LEDGER}: expected rows: a list of mappings")
    return rows


def tracked(root: Path) -> list[str]:
    return [p for p in _git(root, "ls-files", "-z").split("\0") if p]


def listed_in(name: str, paths: list[str]) -> bool:
    return any(PurePosixPath(name).is_relative_to(p) for p in paths)


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)


def shape(row: dict) -> list[str]:
    """What is wrong with a row's fields; the other checks read only a row with nothing here."""
    name = row.get("id") if isinstance(row.get("id"), str) else "(a row with no id)"
    out = [f"{name}: the field {f!r} is missing" for f in FIELDS if f not in row]
    out += [f"{name}: {f!r} is no field of a row" for f in row if f not in FIELDS]
    if out:
        return out
    for f in ("id", "does", "owner", "why", "revisit"):
        if not isinstance(row[f], str) or not row[f].strip():
            out.append(f"{name}: {f!r} must be text")
    for f in ("paths", "entrypoints", "vectors", "adr"):
        if not _strings(row[f]):
            out.append(f"{name}: {f!r} must be a list of text")
    for f in ("paths", "adr"):
        if row[f] == []:
            out.append(f"{name}: {f!r} is empty")
    if not isinstance(row["fuzz"], list) or not all(
        isinstance(t, dict)
        and set(t) == {"target", "covers"}
        and isinstance(t["target"], str)
        and _strings(t["covers"])
        and t["covers"]
        for t in row["fuzz"]
    ):
        out.append(f"{name}: 'fuzz' must be a list of {{target, covers: [entry points]}}")
    if not isinstance(row["waived"], list) or not all(
        isinstance(w, dict)
        and set(w) == {"entrypoint", "reason"}
        and _strings([w["entrypoint"], w["reason"]])
        for w in row["waived"]
    ):
        out.append(f"{name}: 'waived' must be a list of {{entrypoint, reason}}")
    alt = row["alternative"]
    if not isinstance(alt, dict) or not _strings(list(alt.values())) or "name" not in alt:
        out.append(f"{name}: 'alternative' must name one, or {NONE_KNOWN}")
    else:
        basis = "looked_at" if alt["name"] == NONE_KNOWN else "lacks"
        if set(alt) != {"name", basis}:
            out.append(f"{name}: the alternative {alt['name']!r} takes name and {basis}")
    return out


def _functions(root: Path, rel: str) -> set[str]:
    """The functions of a Go or Python file: ``name`` and ``Type.name``."""
    source = _text(root / rel)
    if rel.endswith(".go"):
        return {f"{t}.{n}" if t else n for t, n in _GO_FUNC.findall(source)}
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise Unreadable(f"{rel}: {exc}") from None
    kinds = (ast.FunctionDef, ast.AsyncFunctionDef)
    found = {n.name for n in tree.body if isinstance(n, kinds)}
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        found |= {f"{cls.name}.{n.name}" for n in cls.body if isinstance(n, kinds)}
    return found


def entrypoint_problems(root: Path, row: dict, files: set[str]) -> list[str]:
    out = []
    for entry in row["entrypoints"]:
        rel, _, func = entry.partition(":")
        if rel not in files or not listed_in(rel, row["paths"]):
            out.append(f"{row['id']}: entry point {entry}: no such file under the row's paths")
        elif not rel.endswith((".go", ".py")) or func not in _functions(root, rel):
            out.append(f"{row['id']}: entry point {entry}: no such function")
    return out


def target_problems(root: Path, row: dict, files: set[str]) -> list[str]:
    """A Go target is ``directory:FuzzName``; a Python one ``file_properties.py:test_name`` (the
    files the nightly property run takes)."""
    out = []
    for item in row["fuzz"]:
        where, _, name = item["target"].partition(":")
        if where.endswith(".py"):
            ok = (
                where in files
                and where.endswith("_properties.py")
                and name.startswith("test_")
                and name in _functions(root, where)
            )
        else:
            declared = re.compile(rf"^func {re.escape(name)}\(\w+ \*testing\.F\)", re.MULTILINE)
            ok = name.startswith("Fuzz") and any(
                declared.search(_text(root / f))
                for f in files
                if f.endswith("_test.go") and str(PurePosixPath(f).parent) == where
            )
        if not ok:
            out.append(f"{row['id']}: fuzz target {item['target']}: no such target")
        out += [
            f"{row['id']}: {item['target']} covers {c}, which is not in the row's entrypoints"
            for c in item["covers"]
            if c not in row["entrypoints"]
        ]
    return out


def months_ahead(day: date, months: int = 12) -> date:
    try:
        return day.replace(year=day.year + months // 12)
    except ValueError:  # 29 February
        return day.replace(year=day.year + months // 12, day=28)


def revisit_date(row: dict) -> date | None:
    try:
        return date.fromisoformat(row["revisit"])
    except ValueError:
        return None


def _owner_rules(root: Path, base: str | None) -> list[tuple[str, list[str]]]:
    if base is None:
        return parse_codeowners(_text(root / CODEOWNERS))
    return parse_codeowners(_git(root, "show", f"{base}:{CODEOWNERS}"))


def _adr_texts(root: Path, row: dict, files: set[str]) -> tuple[list[str], str]:
    problems, texts = [], []
    for number in row["adr"]:
        found = [f for f in files if re.fullmatch(rf"docs/adr/{re.escape(number)}-[^/]+\.md", f)]
        if len(number) != 4 or not found:
            problems.append(f"{row['id']}: no ADR {number}")
        texts += [_text(root / f) for f in found]
    return problems, "\n".join(texts)


def check_rows(
    root: Path, rows: list[dict], files: list[str], today: date, base: str | None
) -> list[str]:
    out = [p for row in rows for p in shape(row)]
    if out:
        return out
    have = set(files)
    rules = _owner_rules(root, base)
    ids = [r["id"] for r in rows]
    out += [f"{i}: the id is used by two rows" for i in sorted(set(ids)) if ids.count(i) > 1]
    for row in rows:
        name = row["id"]
        for path in row["paths"]:
            under = [f for f in files if listed_in(f, [path])]
            if not under:
                out.append(f"{name}: path {path}: nothing tracked there")
            unowned = [f for f in under if row["owner"] not in codeowners_for(rules, f)]
            if unowned:
                out.append(
                    f"{name}: {row['owner']} is no code owner of {unowned[0]} "
                    f"({len(unowned)} file(s) of {path})"
                )
        out += [f"{name}: vectors {v}: no such file" for v in row["vectors"] if v not in have]
        out += entrypoint_problems(root, row, have)
        out += target_problems(root, row, have)
        out += [
            f"{name}: waived {w['entrypoint']} is not in the row's entrypoints"
            for w in row["waived"]
            if w["entrypoint"] not in row["entrypoints"]
        ]
        problems, adrs = _adr_texts(root, row, have)
        out += problems
        alt = row["alternative"]["name"]
        if alt != NONE_KNOWN and alt.casefold() not in " ".join(adrs.split()).casefold():
            out.append(f"{name}: the alternative {alt!r} is named in none of the row's ADRs")
        due = revisit_date(row)
        if due is None:
            out.append(f"{name}: revisit must be a date, YYYY-MM-DD")
        elif due > months_ahead(today):
            out.append(f"{name}: revisit {due} is more than twelve months ahead")
    return out


def tier_files(root: Path, files: list[str]) -> list[str]:
    """The files of the covered classes of the tiers file (``classes: {name: {paths: [...]}}``,
    patterns as CODEOWNERS reads them); none when there is no such file."""
    if not (root / TIERS).exists():
        return []
    doc = _yaml(_text(root / TIERS), TIERS)
    classes = doc.get("classes") if isinstance(doc, dict) else None
    if not isinstance(classes, dict):
        raise Unreadable(f"{TIERS}: expected classes: {{name: {{paths: [...]}}}}")
    named = {str(k).casefold(): v for k, v in classes.items()}
    out: set[str] = set()
    for wanted in TIER_CLASSES:
        entry = named.get(wanted)
        paths = entry.get("paths") if isinstance(entry, dict) else None
        if not _strings(paths) or not paths:
            raise Unreadable(f"{TIERS}: the class {wanted!r} has no paths")
        for pattern in paths:
            matched = [f for f in files if codeowners_for([(pattern, ["x"])], f)]
            if not matched:
                raise Unreadable(f"{TIERS}: {wanted}: {pattern} matches no file")
            out.update(matched)
    return sorted(out)


def required_files(root: Path, files: list[str]) -> list[str]:
    go = [
        f
        for f in files
        if f.startswith(GO_ROOTS)
        and f.endswith(".go")
        and not f.endswith("_test.go")
        and "testdata" not in PurePosixPath(f).parts
    ]
    return sorted(set(go) | set(tier_files(root, files)))


def coverage(rows: list[dict], required: list[str]) -> list[str]:
    """Each required file in exactly one row; one line per directory and fault."""
    faults: dict[tuple[str, str], str] = {}
    for name in required:
        held = [r["id"] for r in rows if listed_in(name, r["paths"])]
        if len(held) != 1:
            what = "in no row" if not held else f"in {len(held)} rows ({', '.join(held)})"
            faults.setdefault((str(PurePosixPath(name).parent), what), name)
    return [f"{d}: {what}, for example {name}" for (d, what), name in sorted(faults.items())]


def expired(rows: list[dict], today: date) -> list[dict]:
    return [r for r in rows if (due := revisit_date(r)) is None or due < today]


def changed_since(root: Path, base: str) -> list[str]:
    """What differs from the merge base of ``base`` and HEAD, uncommitted work included."""
    fork = _git(root, "merge-base", base, "HEAD").strip()
    out = _git(root, "diff", "--name-only", "--no-renames", "-z", fork)
    return [p for p in out.split("\0") if p]


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _code(items: list[str]) -> str:
    return "<br>".join(f"`{i}`" for i in items) or "none"


def render(root: Path, rows: list[dict]) -> str:
    """The generated block of the page."""
    files = tracked(root)
    lines = [
        BEGIN,
        "<!-- generated from in-house.yml by tools/in_house_check.py --write; do not edit -->",
        "",
        "| Row | What it does, and where | Why it is ours | Alternative | Tests | Owner, ADR | "
        "Revisit |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        alt = r["alternative"]
        if alt["name"] == NONE_KNOWN:
            other = f"none known. Looked at: {alt['looked_at']}"
        else:
            other = f"{alt['name']}. It lacks: {alt['lacks']}"
        tests = [f"fuzz: `{t['target']}`" for t in r["fuzz"]]
        tests += [f"vectors: `{v}`" for v in r["vectors"]]
        tests.append(f"entry points: {len(r['entrypoints'])}, waived: {len(r['waived'])}")
        adrs = []
        for number in r["adr"]:
            page = next(f for f in files if f.startswith(f"docs/adr/{number}-"))
            adrs.append(f"[{number}]({page.removeprefix('docs/')})")
        cells = [
            f"`{r['id']}`",
            f"{_cell(r['does'])}<br>{_code(r['paths'])}",
            _cell(r["why"]),
            _cell(other),
            "<br>".join(tests),
            f"`{r['owner']}`<br>{', '.join(adrs)}",
            r["revisit"],
        ]
        lines.append(f"| {' | '.join(cells)} |")
    return "\n".join([*lines, "", END])


def page_with(text: str, block: str) -> str:
    start, end = text.find(BEGIN), text.find(END)
    if start < 0 or end < start:
        raise Unreadable(f"{PAGE}: no {BEGIN} ... {END} block")
    return text[:start] + block + text[end + len(END) :]


def run(root: Path, today: date, base: str | None, write: bool, page: str = PAGE) -> list[str]:
    rows = load(root)
    files = tracked(root)
    out = check_rows(root, rows, files, today, base)
    if any(shape(r) for r in rows):
        return out
    out += coverage(rows, required_files(root, files))
    if base is not None:
        changed = changed_since(root, base)
        out += [
            f"{r['id']}: revisit {r['revisit']} has passed and this change touches its paths: "
            "re-decide the row (renew the date with a sentence of why, or file the swap)"
            for r in expired(rows, today)
            if any(listed_in(c, r["paths"]) for c in changed)
        ]
    if not out:  # a page is rendered only from a ledger that is right
        text = _text(root / page)
        new = page_with(text, render(root, rows))
        if write:
            out_file = root / page
            out_file.write_text(new, encoding="utf-8")  # run-output: allow an argument
        elif new != text:
            out.append(f"{page} is not what {LEDGER} gives: run tools/in_house_check.py --write")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--base", help="owners as of this commit; passed dates of rows it touches")
    ap.add_argument("--write", action="store_true", help="rewrite the page's generated block")
    ap.add_argument("--page", default=PAGE, help=f"the page, under ROOT (default {PAGE})")
    ap.add_argument("--expired", action="store_true", help="only list every row past its date")
    ap.add_argument("--today", type=date.fromisoformat, default=None)
    args = ap.parse_args(argv)
    root, today = Path(args.root).resolve(), args.today or date.today()
    try:
        if args.expired:
            rows = load(root)
            if bad := [p for r in rows for p in shape(r)]:
                raise Unreadable("; ".join(bad))
            late = expired(rows, today)
            for r in late:
                print(f"- `{r['id']}`: revisit {r['revisit']} has passed ({', '.join(r['paths'])})")
            return 1 if late else 0
        problems = run(root, today, args.base, args.write, args.page)
    except Unreadable as exc:
        print(f"in_house_check: {exc}", file=sys.stderr)
        return 2
    for line in problems:
        print(line)
    print(f"in_house_check: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
