#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: test-selection
#   kind: tool
#   purpose: Decide what a pull request's change can affect, so CI runs the role and module tests, the key-order rerun and the coverage floor for exactly that, and all of them for anything it cannot place.
#   owner: maintainers
#   trigger: [ci:ci/lane, script:pr-guard, script:ci-local, script:precheck-modules]
#   inputs: git diff --no-renames --name-only of --base against --head (or the paths given); the role and module trees, the role and module tests and tools/coverage_floor.py of --repo
#   outputs: a summary, one line per decision; with --github-output, the lines mode, shards, keyorder_shards, ignore and coverage_parts
#   exit:
#     "0": decided (anything that could not be decided is the full suite)
"""Change-aware test selection for a pull request: what may be left out, never what must run.

Three jobs of ``ci.yml`` are most of a run's runner time and, for most changes, test nothing
the change can reach: the role and module tests of the test shards (``tests/roles`` is about 85%
of the suite's time), the key-order rerun of ``tests/roles`` (``test-role-keyorder``) and the
coverage floor of the security-critical units.  CI's ``lane`` job runs the BASE commit's copy of
this file (as it runs ``tools/docs_lane.py``, so a pull request cannot edit the rules it is
judged by) and the jobs read its answer.  The merge queue, the nightly and a push to main never ask: they run
everything (a push the queue already ran green runs none of the three again), and that run is what catches whatever a selection wrongly left out.

**The rule errs one way only.**  Every changed path must be *placed*; one that is not makes the
whole answer ``full`` (every test, every key-order shard, every coverage part), and so does
anything this tool cannot read or decide.  A path is placed when it is:

* inside a role (``ansible/roles/<role>/``, ``modules/<module>/roles/<role>/``) or a module
  (``modules/<module>/``): that role or module is *affected*;
* a test file (``test_*.py``) under ``tests/``, ``tools/tests/`` or ``conformance/``: it runs;
* a docs-lane file (``tools/docs_lane.py``'s allowlist): the tests that read one run.

Shared code is not placed, on purpose: ``homelabnext/``, ``tools/``, ``schemas/``, the Ansible
plugins, inventory and playbooks, a ``conftest.py`` or a test helper, ``pyproject.toml``,
``constraints/``, the workflows and this file all mean ``full`` for the tests (the coverage
floor has its own, narrower rule below).

**What a selection leaves out** is only files of ``tests/roles`` and ``tests/modules``
(:data:`PRUNED_DIRS`); every other suite runs whole on every change.  Of those two directories a
test file is left out only when all of this holds:

* it *names its subject*: a role or module name is one of its string literals, or follows
  ``roles/`` or ``modules/`` in one (its own source, the ``conftest.py`` beside it and the
  helper modules it imports from those directories are read; nothing is executed);
* it does not walk the trees (:data:`WALKER`: an ``iterdir``/``glob``/``walk`` over a roles or
  modules directory, or ``git ls-files``): a census runs on every change;
* no affected name appears anywhere in its literals; and
* it is not itself changed, and is not a docs reader while a docs-lane file changed.

The affected names are closed over references first: a role or module one of whose own files
has a line whose whole value is an affected name (``name: x`` under ``include_role``, a
``- role: x``, an entry of a list: how it includes that role, depends on it or ships it) is
affected too, and so on; a module and the roles it carries go together.

**The coverage floor** (``tools/coverage_floor.py``, read as text) runs a part when the change
touches the part's units, the top-level ``homelabnext`` package they live in, or the tests that
measure them; a change placed as above touches none and runs no part; any other change outside
``homelabnext/`` (the tools, the packaging, the workflow) runs every part.  So a change inside
``homelabnext/`` runs every test but only its own package's floor.

**The limits, said plainly.**  The reading is textual: a test that names one role and exercises
another through code this tool does not follow, or a unit whose coverage falls because a package
it calls changed, is found by the full run on main after the merge, not on the pull request.

Usage: python tools/test_selection.py --repo DIR --event NAME --base SHA [--head REV]
           [--labels A,B] --shards N --keyorder-shards N --coverage-parts N
           [--github-output FILE] | --repo DIR ... PATH...
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import re
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script's directory out
import docs_lane  # the docs-lane allowlist, the one copy (standard library only)

__all__ = [
    "FORCE_LABEL",
    "PRUNED_DIRS",
    "WALKER",
    "Selection",
    "Tree",
    "coverage_groups",
    "fast_select",
    "main",
    "not_placed",
    "place",
    "select",
]

#: a pull request carrying this label always runs everything (the docs lane's label)
FORCE_LABEL = docs_lane.FORCE_LABEL
#: the only directories a selection leaves test files out of
PRUNED_DIRS = ("tests/roles", "tests/modules")
#: where the tests live: a changed ``test_*.py`` below one of these is placed (it runs)
TEST_ROOTS = ("tests/", "tools/tests/", "conformance/")
#: a test that walks the role or module trees is about every role: it always runs
WALKER = re.compile(
    r"""(ROLES|MODULES|["'/]roles["'/]?|["'/]modules["'/]?)[^\n]{0,80}"""
    r"""(iterdir|glob|rglob|walk|listdir|scandir)\(|ls-files"""
)
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")
#: a line of a role's or module's own file whose whole value is one name (``name: x`` under
#: ``include_role``, ``- role: x``, a ``- x`` of a list): how one role or module refers to another
VALUE = re.compile(
    r"""^[ \t]*(?:-[ \t]*)?(?:[A-Za-z_][A-Za-z0-9_.-]*:[ \t]*)?["']?([A-Za-z0-9_][A-Za-z0-9_-]*)["']?[ \t]*$""",
    re.M,
)
#: what a test that runs a playbook says of itself; such tests are most of tests/roles' time
PLAYBOOK = re.compile(r"\brolerun\b|ansible[-_]playbook")
SUBJECT = re.compile(r"(?:roles|modules)/([A-Za-z0-9_][A-Za-z0-9_-]*)")

#: the shard counts of a selected run are sized from these (seconds of test time a file adds,
#: summed over the xdist workers; measured 2026-12-20 on hosted runners: tests/roles 27768 s over
#: 140 files, tests/modules 1539 s over 131, every other suite about 3400 s together), so that a
#: shard has about SHARD_SECONDS of tests on its four workers
ROLE_FILE_SECONDS = 230
MODULE_FILE_SECONDS = 25
OTHER_SUITES_SECONDS = 3400
SHARD_SECONDS = 4 * 150
#: a selected run never has fewer test shards than this (the other suites alone need them)
MIN_SHARDS = 4


def _norm(name: str) -> str:
    return name.replace("-", "_")


@dataclass
class Tree:
    """What the selection reads of a checkout: the roles and modules there, and the test files
    of :data:`PRUNED_DIRS` with what each names."""

    root: Path
    files: list[str]
    #: normalised name -> the directories that carry it (a role may ship in a module)
    names: dict[str, set[str]] = field(default_factory=dict)
    #: module (normalised) -> the roles (normalised) it carries
    carries: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def read(cls, root: Path) -> Tree:
        r = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False
        )
        if r.returncode != 0:
            raise OSError(r.stderr.decode("utf-8", "replace").strip() or "git ls-files failed")
        tree = cls(root, [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0") if p])
        for path in tree.files:
            subject = subject_of(path)
            if subject is None:
                continue
            for name, directory in subject:
                tree.names.setdefault(name, set()).add(directory)
            if len(subject) == 2:  # a role inside a module
                tree.carries.setdefault(subject[0][0], set()).add(subject[1][0])
        return tree

    def text(self, path: str) -> str:
        try:
            return (self.root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


def subject_of(path: str) -> list[tuple[str, str]] | None:
    """The module and/or role a path lies in, as ``(normalised name, directory)`` pairs (the
    module first), or None when it lies in neither."""
    parts = path.split("/")
    if parts[:2] == ["ansible", "roles"] and len(parts) > 3:
        return [(_norm(parts[2]), "/".join(parts[:3]))]
    if parts[0] == "modules" and len(parts) > 2:
        out = [(_norm(parts[1]), "/".join(parts[:2]))]
        if parts[2] == "roles" and len(parts) > 4:
            out.append((_norm(parts[3]), "/".join(parts[:4])))
        return out
    return None


def is_test_file(path: str) -> bool:
    return (
        path.startswith(TEST_ROOTS)
        and path.endswith(".py")
        and path.rsplit("/", 1)[-1].startswith("test_")
    )


def place(path: str) -> tuple[str, list[str]] | None:
    """Where a changed path belongs: ``("subject", names)``, ``("test", [path])`` or
    ``("docs", [])``; None when it is shared or unknown (the full suite)."""
    if path.startswith("/") or ".." in path.split("/"):
        return None
    subject = subject_of(path)
    if subject is not None:
        return "subject", [name for name, _ in subject]
    if is_test_file(path):
        return "test", [path]
    if docs_lane.eligible(path):
        return "docs", []
    return None


def _literals(source: str) -> tuple[set[str], set[str], list[str]] | None:
    """``(tokens of every string literal, subjects named outright, imported module names)`` of a
    Python source; None when it does not parse."""
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    tokens: set[str] = set()
    named: set[str] = set()
    imports: list[str] = []
    for node in ast.walk(module):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            tokens.update(_norm(t) for t in TOKEN.findall(node.value))
            named.update(_norm(t) for t in SUBJECT.findall(node.value))
            if TOKEN.fullmatch(node.value):
                named.add(_norm(node.value))
        elif isinstance(node, ast.Import):
            imports += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imports.append(node.module or "")
            imports += [a.name for a in node.names]
    return tokens, named, imports


def read_test(
    tree: Tree, path: str, seen: set[str] | None = None
) -> tuple[set[str], set[str], bool] | None:
    """``(names mentioned, names named as the subject, walks the trees)`` for a test file, its
    directory's ``conftest.py`` and the helpers of :data:`PRUNED_DIRS` it imports, followed to the
    end; None when one of them cannot be parsed (the file then always runs).  ``seen`` collects the
    files read."""
    helpers = {
        p.rsplit("/", 1)[-1][:-3]: p
        for p in tree.files
        if p.endswith(".py") and p.rsplit("/", 1)[0] in PRUNED_DIRS
    }
    todo = [path, path.rsplit("/", 1)[0] + "/conftest.py"]
    seen = set() if seen is None else seen
    tokens: set[str] = set()
    named: set[str] = set()
    walks = False
    while todo:
        current = todo.pop()
        if current in seen or current not in tree.files:
            continue
        seen.add(current)
        source = tree.text(current)
        read = _literals(source)
        if read is None:
            return None
        walks = walks or bool(WALKER.search(source))
        tokens |= read[0]
        named |= read[1]
        for name in read[2]:
            for part in name.split("."):
                if part in helpers:
                    todo.append(helpers[part])
    known = set(tree.names)
    return tokens & known, named & known, walks


def closure(tree: Tree, affected: set[str]) -> set[str]:
    """``affected`` with every role and module that refers to one of them in its own files
    (:data:`VALUE`), to a fixed point; a module and the roles it carries go together."""
    mentions: dict[str, set[str]] = {}
    for path in tree.files:
        subject = subject_of(path)
        if subject is None:
            continue
        found = {_norm(v) for v in VALUE.findall(tree.text(path))} & set(tree.names)
        for name, _ in subject:
            mentions.setdefault(name, set()).update(found)
    out = set(affected)
    while True:
        more = {name for name, found in mentions.items() if found & out}
        for module, roles in tree.carries.items():
            if module in out or roles & out:
                more |= {module, *roles}
        if more <= out:
            return out
        out |= more


def coverage_groups(source: str) -> list[tuple[tuple[str, ...], list[str]]]:
    """``tools/coverage_floor.py``'s groups, in its order (``groups()`` there: the units that name
    the same tests), read from its text: ``[(tests, units), ...]``.  ValueError when ``UNITS`` is
    not the literal this can read."""
    names: dict[str, object] = {}
    units = None
    for node in ast.parse(source).body:
        target = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        if not isinstance(target, ast.Name):
            continue
        if target.id == "UNITS":
            if not isinstance(value, ast.Dict):
                raise ValueError("UNITS is not a dict literal")
            units = {}
            for k, v in zip(value.keys, value.values, strict=True):
                tests = names[v.id] if isinstance(v, ast.Name) else ast.literal_eval(v)
                units[ast.literal_eval(k)] = tuple(tests)  # type: ignore[arg-type]
        else:
            try:
                names[target.id] = ast.literal_eval(value)
            except ValueError:
                continue
    if not units:
        raise ValueError("no UNITS in tools/coverage_floor.py")
    groups: dict[tuple[str, ...], list[str]] = {}
    for unit, tests in units.items():
        if not (isinstance(unit, str) and all(isinstance(t, str) for t in tests)):
            raise ValueError("UNITS is not a mapping of paths to test paths")
        groups.setdefault(tests, []).append(unit)
    return list(groups.items())


def _under(path: str, entry: str) -> bool:
    entry = entry.rstrip("/")
    return path == entry or path.startswith(entry + "/")


def _measures(path: str, tests: tuple[str, ...], units: list[str]) -> bool:
    """Whether ``path`` is one of a coverage group's tests or units, or in a unit's package."""
    packages = {"/".join(u.split("/")[:2]) for u in units if u.startswith("homelabnext/")}
    return any(_under(path, e) for e in (*tests, *units, *packages))


def coverage_parts(
    paths: Iterable[str], groups: list[tuple[tuple[str, ...], list[str]]], count: int
) -> list[int] | None:
    """The parts (1..count, group n in part ``n % count + 1`` as ``--part`` there) the change can
    move the floor of; None for all of them."""
    parts: set[int] = set()
    for path in paths:
        hit = {n % count + 1 for n, group in enumerate(groups) if _measures(path, *group)}
        parts |= hit
        if hit or path.startswith("homelabnext/") or place(path) is not None:
            continue
        return None  # the tools, the packaging, a workflow, a helper: every part
    return sorted(parts)


@dataclass
class Selection:
    mode: str  # "full" or "selected"
    why: list[str]
    shards: int
    keyorder_shards: int
    ignore: list[str]
    coverage_parts: list[int]

    def lines(self) -> list[str]:
        return [
            f"mode={self.mode}",
            f"shards={self.shards}",
            f"keyorder_shards={self.keyorder_shards}",
            "ignore=" + json.dumps(self.ignore, separators=(",", ":")),
            "coverage_parts=" + json.dumps(self.coverage_parts, separators=(",", ":")),
        ]


def full(why: str, shards: int, keyorder: int, parts: int) -> Selection:
    return Selection("full", [why], shards, keyorder, [], list(range(1, parts + 1)))


def docs_readers(tree: Tree) -> set[str]:
    """The tests that read a documentation file (tests/docs_readers.txt)."""
    return {
        line.strip()
        for line in tree.text("tests/docs_readers.txt").splitlines()
        if line.strip() and not line.startswith("#")
    }


def _prune(
    tree: Tree,
    affected: set[str],
    changed_tests: set[str],
    docs: bool,
    changed: frozenset[str] = frozenset(),
) -> tuple[set[str], list[str], dict[str, int]]:
    """``(affected names closed over references, the files of PRUNED_DIRS left out, how many of
    each directory's are kept)``.  A file that reads one of ``changed`` (its ``conftest.py``, a
    helper it imports) is kept."""
    for name in affected:
        tree.names.setdefault(name, set())  # a role the change deletes is still a name tests use
    affected = closure(tree, affected)
    readers = docs_readers(tree) if docs else set()
    ignore: list[str] = []
    kept = dict.fromkeys(PRUNED_DIRS, 0)
    for path in tree.files:
        directory = path.rsplit("/", 1)[0]
        if directory not in PRUNED_DIRS or not is_test_file(path):
            continue
        seen: set[str] = set()
        read = None if path in changed_tests or path in readers else read_test(tree, path, seen)
        if read is not None and not seen & changed:
            mentioned, named, walks = read
            if named and not walks and not mentioned & affected:
                ignore.append(path)
                continue
        kept[directory] += 1
    return affected, ignore, kept


def _named_by(paths: list[str]) -> re.Pattern[str] | None:
    """What the text of a test of one of the changed ``paths`` holds: a Python file's stem (as an
    import or a path says it; a package's for ``__init__.py``), any other file's whole name; of a
    golden or fixture beside the tests also its folders (``golden``).
    Files of a role or module are left to its name, unless they are Python."""
    words = set()
    for path in paths:
        parts = path.split("/")
        if path.endswith(".py"):
            stem = parts[-1][:-3]
            if stem in ("__init__", "__main__") and len(parts) > 1:
                stem = parts[-2]
            if stem != "conftest":  # who reads a conftest is followed through read_test
                words |= {stem, stem.replace("-", "_")}
        elif path.startswith(tuple(f"{folder}/" for folder in PRUNED_DIRS)):
            # a golden or fixture: a test may build its name from parts, but it names the folder
            words.update(parts[2:])
        elif place(path) is None:
            words.add(parts[-1])
    if not words:
        return None
    return re.compile(
        rf"(?<![A-Za-z0-9_])(?:{'|'.join(map(re.escape, sorted(words)))})(?![A-Za-z0-9])"
    )


def not_placed(paths: list[str], ignore: list[str]) -> tuple[list[str], int]:
    """``(the changed paths that are no role, module, test or document, the test files ``ignore``
    leaves out)``: what a fast run cannot speak for when both are there."""
    return [path for path in paths if place(path) is None], len(ignore)


def fast_select(tree: Tree, paths: list[str], *, parts: int) -> tuple[list[str], list[int]]:
    """The pre-push check's fast mode: ``(the files of PRUNED_DIRS to leave out, the coverage parts to
    run)``.  Never used by CI.

    Shared or unknown paths do not mean everything here.  Every suite outside PRUNED_DIRS runs
    whole, as in CI: that is the repo-wide guard set.  Inside them it starts from :func:`select`'s
    rules for the changed roles, modules and tests (a file that reads a changed ``conftest.py`` or
    helper is kept too), and then narrows tests/roles, which is where the time goes: a file there
    that runs a playbook (:data:`PLAYBOOK`) runs only when it names a changed role or module
    itself, not one that merely refers to it, and not because it walks the trees.  A file whose
    text names a changed file (:func:`_named_by`) is never left out.  The coverage parts are those
    whose tests or units the change touches."""
    affected: set[str] = set()
    changed_tests: set[str] = set()
    docs = False
    for path in paths:
        placed = place(path)
        if placed is None:
            continue
        kind, what = placed
        if kind == "subject":
            affected.update(what)
        elif kind == "test":
            changed_tests.update(what)
        else:
            docs = True
    groups = coverage_groups(tree.text("tools/coverage_floor.py"))
    hit = {
        n % parts + 1
        for n, group in enumerate(groups)
        if any(_measures(path, *group) for path in paths)
    }
    if "tools/coverage_floor.py" in paths:  # the floor or its units changed: every part
        hit = set(range(1, parts + 1))
    if any(
        path.rsplit("/", 1)[0] in PRUNED_DIRS
        and path.endswith(".py")
        and path not in tree.files
        and not is_test_file(path)
        for path in paths
    ):  # a conftest or helper is gone: who imported it cannot be read any more
        return [], sorted(hit)
    changed = frozenset(paths)
    ignore = set(_prune(tree, affected, changed_tests, docs, changed)[1])
    direct = affected.union(*(tree.carries.get(name, set()) for name in affected))
    readers = docs_readers(tree) if docs else set()
    for path in tree.files:
        if not (path.startswith("tests/roles/") and is_test_file(path)):
            continue
        source = tree.text(path)
        if path in changed_tests or path in readers or not PLAYBOOK.search(source):
            continue
        seen: set[str] = set()
        read_test(tree, path, seen)
        # its own literals: the conftest and the helpers beside it name roles for every test
        own = _literals(source)
        if own is not None and not seen & changed and not own[0] & direct:
            ignore.add(path)
    named = _named_by(paths)
    if named:
        ignore = {path for path in ignore if not named.search(tree.text(path))}
    return sorted(ignore), sorted(hit)


def select(tree: Tree, paths: list[str], *, shards: int, keyorder: int, parts: int) -> Selection:
    """The selection for the changed ``paths`` (see the module's text for the rules)."""
    everything = full("", shards, keyorder, parts)
    try:
        groups = coverage_groups(tree.text("tools/coverage_floor.py"))
    except (SyntaxError, ValueError) as exc:
        everything.why = [f"the coverage groups could not be read ({exc})"]
        return everything
    cover = coverage_parts(paths, groups, parts)
    cover = everything.coverage_parts if cover is None else cover
    if not paths:
        everything.why = ["an empty diff"]
        return everything
    affected: set[str] = set()
    changed_tests: set[str] = set()
    docs = False
    for path in paths:
        placed = place(path)
        if placed is None:
            everything.why = [f"shared or unknown: {path}"]
            everything.coverage_parts = cover
            return everything
        kind, what = placed
        if kind == "subject":
            affected.update(what)
        elif kind == "test":
            changed_tests.update(what)
        else:
            docs = True
    affected, ignore, kept = _prune(tree, affected, changed_tests, docs)
    roles, modules = kept["tests/roles"], kept["tests/modules"]
    work = ROLE_FILE_SECONDS * roles + MODULE_FILE_SECONDS * modules + OTHER_SUITES_SECONDS
    why = [
        f"affected: {', '.join(sorted(affected)) or 'no role or module'}",
        f"tests/roles: {roles} file(s) run, tests/modules: {modules}, left out: {len(ignore)}",
    ]
    return Selection(
        "selected",
        why,
        min(shards, max(MIN_SHARDS, math.ceil(work / SHARD_SECONDS))),
        min(keyorder, math.ceil(ROLE_FILE_SECONDS * roles / SHARD_SECONDS)),
        sorted(ignore),
        cover,
    )


def changed_paths(repo: str, base: str, head: str) -> list[str]:
    r = subprocess.run(
        ["git", "-C", repo, "diff", "-z", "--no-renames", "--name-only", base, head, "--"],
        capture_output=True,
        check=False,
    )
    if r.returncode != 0:
        raise OSError(r.stderr.decode("utf-8", "replace").strip() or "git diff failed")
    return [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="*", help="changed paths (instead of --base)")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--event", default="pull_request")
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--labels", default="", help="comma-separated labels on the pull request")
    ap.add_argument("--shards", type=int, required=True, help="the test shards of a full run")
    ap.add_argument("--keyorder-shards", type=int, required=True)
    ap.add_argument("--coverage-parts", type=int, required=True)
    ap.add_argument("--github-output", help="append the decision to this file")
    ns = ap.parse_args(argv)
    size = {"shards": ns.shards, "keyorder": ns.keyorder_shards, "parts": ns.coverage_parts}
    labels = {x.strip() for x in ns.labels.split(",") if x.strip()}
    try:
        if min(size.values()) < 1:
            raise ValueError("the counts of a full run are positive")
        if ns.event != "pull_request":
            sel = full(f"event {ns.event}: only a pull request is selected", *size.values())
        elif FORCE_LABEL in labels:
            sel = full(f"the {FORCE_LABEL} label", *size.values())
        elif not ns.paths and not ns.base:
            sel = full("no base to compare with", *size.values())
        else:
            paths = ns.paths or changed_paths(ns.repo, ns.base, ns.head)
            sel = select(Tree.read(Path(ns.repo)), paths, **size)
    except Exception as exc:  # unknown means everything
        print(f"test_selection: {exc!r}", file=sys.stderr)
        sel = full("the selection could not be made", *(max(1, v) for v in size.values()))
    for line in sel.why:
        print(f"test selection: {line}")
    for line in sel.lines():
        print(line if len(line) < 400 else line[:400] + " ...")
    if ns.github_output:
        with open(ns.github_output, "a", encoding="utf-8") as f:
            f.write("\n".join(sel.lines()) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
