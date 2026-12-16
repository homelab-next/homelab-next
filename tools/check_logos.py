#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: check-logos
#   kind: check
#   purpose: Fail when a third-party product logo under modules/*/logo/ is unlisted, altered, uncredited or missing from TRADEMARKS.md.
#   owner: maintainers
#   trigger: [make:logos-check]
#   inputs: [TRADEMARKS.md, modules/README.md]
#   outputs: 'one line per problem, or a line saying how many logo folders are clean'
#   exit:
#     "0": every logo is listed, unmodified, credited and named in TRADEMARKS.md
#     "1": some logo folder, README or TRADEMARKS.md row is wrong
#     "2": the tree cannot be read
"""Third-party logos carry their source, their terms and their credit, and are never altered.

For every ``modules/<id>/logo/``:

* ``logo.yml`` has every field (project, link, status, licence, terms, basis, credit, disclaimer
  and a ``files`` list of file, source and sha256);
* every file in the folder other than ``logo.yml`` is listed, every listed file exists, and its
  sha256 is the listed one (the files are the owners' originals, byte for byte);
* the module is a row of ``TRADEMARKS.md`` whose product and credit are ``logo.yml``'s, with a link
  to the folder's ``logo.yml``;
* the module's ``README.md`` shows the credit and the disclaimer, and every image it shows from
  ``logo/`` exists.

A ``TRADEMARKS.md`` row marked ``name only`` has no logo folder, and its module's README carries the
row's credit line.  ``modules/README.md`` that shows a logo carries the line saying product names
and logos belong to their owners and pointing to ``TRADEMARKS.md``, and every logo it shows exists.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

FIELDS = ("project", "link", "status", "licence", "terms", "basis", "credit", "disclaimer", "files")
FILE_FIELDS = ("file", "source", "sha256")
STATUSES = ("cleared", "credited")
NAME_ONLY = "name only"
INDEX_LINE = (
    "Product names and logos belong to their owners and are used only to identify each product; "
    "see [TRADEMARKS.md](../TRADEMARKS.md)."
)
#: an image a README takes from a module's logo folder
IMAGE = re.compile(r"""(?:src|srcset)\s*=\s*["']([^"']*\blogo/[^"']+)["']""")


class Unreadable(Exception):
    """The tree cannot be read: misconfiguration (exit 2), not a failed check."""


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Unreadable(f"{path}: {exc}") from None


def trademark_rows(text: str) -> dict[str, dict[str, str]]:
    """The rows of TRADEMARKS.md's table by module id: product, credit, logo."""
    rows: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4 or cells[0] in ("Module", "") or set(cells[0]) <= {"-", ":"}:
            continue
        rows[cells[0]] = {"product": cells[1], "credit": cells[2], "logo": cells[3]}
    return rows


def _load(path: Path) -> object:
    try:
        return yaml.safe_load(_read(path))
    except yaml.YAMLError as exc:
        return exc


def folder_problems(module: str, folder: Path) -> tuple[list[str], dict | None]:
    """The problems of one logo folder, and its logo.yml when it parsed."""
    where = f"modules/{module}/logo"
    meta = _load(folder / "logo.yml")
    if not isinstance(meta, dict):
        return [f"{where}/logo.yml: not a YAML mapping"], None
    out: list[str] = []
    for field in FIELDS:
        value = meta.get(field)
        if value is None or (isinstance(value, str) and not value.strip()) or value == []:
            out.append(f"{where}/logo.yml: missing field {field!r}")
    if meta.get("status") not in (*STATUSES, None):
        out.append(f"{where}/logo.yml: status must be one of {', '.join(STATUSES)}")
    listed: dict[str, dict] = {}
    files = meta.get("files")
    for i, entry in enumerate(files if isinstance(files, list) else []):
        if not isinstance(entry, dict):
            out.append(f"{where}/logo.yml: files[{i}] is not a mapping")
            continue
        for field in FILE_FIELDS:
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                out.append(f"{where}/logo.yml: files[{i}] is missing {field!r}")
        name = entry.get("file")
        if isinstance(name, str):
            listed[name] = entry
    present = {p.name for p in folder.iterdir() if p.is_file() and p.name != "logo.yml"}
    for name in sorted(present - set(listed)):
        out.append(f"{where}/{name}: not listed in logo.yml")
    for name, entry in sorted(listed.items()):
        path = folder / name
        if not path.is_file():
            out.append(f"{where}/{name}: listed in logo.yml but missing")
            continue
        want = entry.get("sha256")
        have = hashlib.sha256(path.read_bytes()).hexdigest()
        if want != have:
            out.append(f"{where}/{name}: sha256 is {have}, logo.yml says {want}")
    return out, meta


def readme_problems(root: Path, module: str, meta: dict | None, row: dict | None) -> list[str]:
    """What a module's README must show: the credit (and disclaimer) and images that exist."""
    readme = root / "modules" / module / "README.md"
    if not readme.is_file():
        return [f"modules/{module}/README.md: missing (it must carry the credit line)"]
    text = _read(readme)
    out = []
    credit = meta["credit"] if meta and isinstance(meta.get("credit"), str) else None
    credit = credit or (row["credit"] if row else None)
    if credit and credit not in text:
        out.append(f"modules/{module}/README.md: does not show the credit line: {credit}")
    disclaimer = meta.get("disclaimer") if meta else None
    if isinstance(disclaimer, str) and disclaimer not in text:
        out.append(f"modules/{module}/README.md: does not show the disclaimer: {disclaimer}")
    out += _image_problems(root, readme, text)
    return out


def _image_problems(root: Path, doc: Path, text: str) -> list[str]:
    out = []
    for m in IMAGE.finditer(text):
        if not (doc.parent / m[1]).is_file():
            out.append(f"{doc.relative_to(root)}: shows {m[1]}, which does not exist")
    return out


def problems(root: Path = ROOT) -> tuple[list[str], int]:
    """Every problem of the tree, and the number of logo folders checked."""
    rows = trademark_rows(_read(root / "TRADEMARKS.md"))
    out: list[str] = []
    folders = sorted(p.parent for p in (root / "modules").glob("*/logo/logo.yml"))
    stray = sorted(
        p
        for p in (root / "modules").glob("*/logo")
        if p.is_dir() and not (p / "logo.yml").is_file()
    )
    out += [f"{p.relative_to(root)}: logo folder without a logo.yml" for p in stray]
    shown = set()
    for folder in folders:
        module = folder.parent.name
        found, meta = folder_problems(module, folder)
        out += found
        row = rows.get(module)
        if row is None:
            out.append(f"TRADEMARKS.md: no row for module {module!r}, which has a logo.yml")
        elif meta:
            if row["logo"] == NAME_ONLY:
                out.append(
                    f"TRADEMARKS.md: row {module!r} says name only but modules/{module}/logo exists"
                )
            if row["credit"] != meta.get("credit"):
                out.append(f"TRADEMARKS.md: row {module!r} credit differs from logo.yml's")
            if row["product"] != meta.get("project"):
                out.append(f"TRADEMARKS.md: row {module!r} product differs from logo.yml's project")
            if f"modules/{module}/logo/logo.yml" not in row["logo"]:
                out.append(
                    f"TRADEMARKS.md: row {module!r} does not link modules/{module}/logo/logo.yml"
                )
        out += readme_problems(root, module, meta, row)
        shown.add(module)
    for module, row in sorted(rows.items()):
        if module in shown:
            continue
        if row["logo"] != NAME_ONLY:
            out.append(
                f"TRADEMARKS.md: row {module!r} links a logo but modules/{module}/logo/logo.yml is missing"
            )
        out += readme_problems(root, module, None, row)
    index = root / "modules" / "README.md"
    if index.is_file():
        text = _read(index)
        if "/logo/" in text and INDEX_LINE not in text:
            out.append(f"modules/README.md: shows logos but not the line: {INDEX_LINE}")
        out += _image_problems(root, index, text)
    return out, len(folders)


def main(root: Path = ROOT) -> int:
    try:
        found, count = problems(root)
    except Unreadable as exc:
        print(f"check_logos: {exc}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    if found:
        print(f"check_logos: {len(found)} problem(s)", file=sys.stderr)
        return 1
    print(f"check_logos: {count} logo folder(s) clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
