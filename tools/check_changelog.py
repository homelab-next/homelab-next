#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: check-changelog
#   kind: check
#   purpose: Fail unless CHANGELOG.md keeps an Unreleased section and one for the current version; with --base, also judge added or changed changelog.d/*.md fragments; with --cadence, fail when the newest released section is older than 28 days.
#   owner: maintainers
#   trigger: [make:changelog-check, make:changelog-cadence]
#   invariant: [F-15]
#   inputs: CHANGELOG.md; homelabnext/_version.py; the changelog.d/ fragments added or changed since --base REF
#   outputs: the reason on stderr when it fails
#   exit:
#     "0": the check passed
#     "1": the check failed
#     "2": the version, CHANGELOG.md or --base cannot be read
"""Check CHANGELOG.md and the per-PR fragments under changelog.d/.

Three modes, one at a time:

* no flag: CHANGELOG.md keeps an ``[Unreleased]`` section and one for the version in
  ``homelabnext/_version.py``.
* ``--base REF``: for each ``changelog.d/*.md`` that was added or changed between the merge base
  with REF and the working tree, every bullet joined to one line is at most 300 characters and
  names a pointer (a markdown link, an ``ADR-NNNN`` reference, a ``#NNN`` pull-request number, or
  a ``docs/`` path). Unchanged fragments are never judged. The front matter is parsed by
  ``tools/changelog_compile.py``. A REF that cannot be resolved is exit 2.
* ``--cadence``: exit 1 when the newest ``## [X.Y.Z] - DATE`` section of CHANGELOG.md is more than
  28 days old (28 passes, 29 fails). No date found is exit 2. The clock is an argument of the
  function, so tests need no real date.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import changelog_compile  # the parse_fragment that already exists

ROOT = Path(__file__).resolve().parents[1]
MAX_BULLET = 300
RELEASED_RE = re.compile(r"^## \[(?P<version>\d+\.\d+\.\d+)\] - (?P<date>\d{4}-\d{2}-\d{2})", re.M)
POINTER_RE = re.compile(r"\[[^\]]*\]\([^)]+\)|\bADR-\d{4}\b|#\d+|\bdocs/[^\s)]+")


class Unreadable(Exception):
    """The version or the changelog cannot be read: misconfiguration (exit 2), not a failed check."""


def current_version(root: Path = ROOT) -> str:
    try:
        text = (root / "homelabnext" / "_version.py").read_text()
    except OSError as exc:
        raise Unreadable(f"cannot read homelabnext/_version.py: {exc}") from None
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise Unreadable("VERSION not found in homelabnext/_version.py")
    return m.group(1)


def has_section(changelog: str, version: str) -> bool:
    return re.search(rf"^## \[{re.escape(version)}\]", changelog, re.M) is not None


def _git(*args: str, root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    )


def changed_fragments(base: str, root: Path = ROOT) -> list[Path]:
    """changelog.d/*.md added or modified between merge-base(base, HEAD) and the working tree."""
    try:
        _git("rev-parse", "--verify", f"{base}^{{commit}}", root=root)
    except subprocess.CalledProcessError as exc:
        raise Unreadable(
            f"cannot resolve --base {base!r}: {(exc.stderr or '').strip() or 'unknown ref'}"
        ) from None
    try:
        mb = _git("merge-base", base, "HEAD", root=root).stdout.strip()
    except subprocess.CalledProcessError as exc:
        raise Unreadable(
            f"no merge base with {base!r}: {(exc.stderr or '').strip() or 'none'}"
        ) from None
    # --no-renames: a fragment that was renamed and changed is a new one
    out = _git(
        *("diff", "--no-renames", "--diff-filter=AM", "--name-only", mb, "--", "changelog.d/"),
        root=root,
    ).stdout
    return sorted({root / Path(name) for name in out.splitlines() if name.endswith(".md")})


def check_fragment(path: Path) -> list[str]:
    """One line per complaint; empty list means the fragment passes."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"{path.name}: cannot read: {exc}"]
    try:
        _group, body = changelog_compile.parse_fragment(path.name, text)
    except changelog_compile.FragmentError as exc:
        return [str(exc)]
    # bullets are separated by a newline then "- " (parse_fragment ensured body starts with "- ")
    bullets = re.split(r"\n(?=- )", body)
    errors: list[str] = []
    for n, bullet in enumerate(bullets, 1):
        content = bullet[2:] if bullet.startswith("- ") else bullet
        joined = " ".join(piece.strip() for piece in content.splitlines() if piece.strip())
        if len(joined) > MAX_BULLET:
            errors.append(
                f"{path.name}: bullet {n} is {len(joined)} characters long (max {MAX_BULLET})"
            )
        if not POINTER_RE.search(joined):
            errors.append(
                f"{path.name}: bullet {n} has no pointer (markdown link, ADR-NNNN, #NNN or a docs/ path)"
            )
    return errors


def check_base(base: str, root: Path = ROOT) -> int:
    try:
        files = changed_fragments(base, root)
    except Unreadable as exc:
        print(f"check_changelog: {exc}", file=sys.stderr)
        return 2
    errors: list[str] = []
    for path in files:
        errors.extend(check_fragment(path))
    if errors:
        for err in errors:
            print(f"check_changelog: {err}", file=sys.stderr)
        return 1
    print(f"check_changelog: --base {base}: {len(files)} fragment(s) well formed")
    return 0


def newest_released(changelog: str) -> tuple[str, dt.date] | None:
    """The newest ``## [X.Y.Z] - DATE`` section in ``changelog``, or None."""
    found: list[tuple[str, dt.date]] = []
    for m in RELEASED_RE.finditer(changelog):
        try:
            found.append((m.group("version"), dt.date.fromisoformat(m.group("date"))))
        except ValueError:
            continue
    if not found:
        return None
    return max(found, key=lambda v: v[1])


def check_cadence(today: dt.date, root: Path = ROOT) -> int:
    try:
        changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError as exc:
        print(f"check_changelog: cannot read CHANGELOG.md: {exc}", file=sys.stderr)
        return 2
    newest = newest_released(changelog)
    if newest is None:
        print(
            "check_changelog: --cadence: CHANGELOG.md has no '## [X.Y.Z] - DATE' section",
            file=sys.stderr,
        )
        return 2
    version, date = newest
    age = (today - date).days
    if age > 28:
        print(
            f"check_changelog: --cadence: newest release {version} is {age} days old (max 28)",
            file=sys.stderr,
        )
        return 1
    print(f"check_changelog: --cadence: newest release {version} is {age} day(s) old")
    return 0


def main(argv: list[str] | None = None, root: Path = ROOT, today: dt.date | None = None) -> int:
    parser = argparse.ArgumentParser(prog="check_changelog", description=__doc__.splitlines()[0])
    parser.add_argument(
        "--base",
        metavar="REF",
        help="judge every added or changed changelog.d/*.md fragment against merge-base(REF, HEAD)",
    )
    parser.add_argument(
        "--cadence",
        action="store_true",
        help="exit 1 if the newest released section is more than 28 days old",
    )
    args = parser.parse_args(argv if argv is not None else [])
    if args.base is not None and args.cadence:
        parser.error("--base and --cadence do different things, one at a time")
    if args.base is not None:
        return check_base(args.base, root)
    if args.cadence:
        return check_cadence(today if today is not None else dt.date.today(), root)
    try:
        version = current_version(root)
        changelog = (root / "CHANGELOG.md").read_text()
    except (Unreadable, OSError) as exc:
        print(f"check_changelog: {exc}", file=sys.stderr)
        return 2
    if "## [Unreleased]" not in changelog:
        print("check_changelog: CHANGELOG.md must keep an [Unreleased] section", file=sys.stderr)
        return 1
    if not has_section(changelog, version):
        print(f"check_changelog: no '## [{version}]' section in CHANGELOG.md", file=sys.stderr)
        return 1
    print(f"check_changelog: version {version} present")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
