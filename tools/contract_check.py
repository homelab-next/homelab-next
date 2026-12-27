#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: contract-check
#   kind: check
#   purpose: Fail when a suite's contract changes without the version, patch record and lock that say so (ADR-0041 decision 9).
#   owner: maintainers
#   trigger: [make:gates]
#   inputs: conformance/ (suites, protocols, fakes, versions/), schemas/, CHANGELOG.md, the module manifests; the base commit's locks (--base)
#   outputs: one line per problem (the suite, what changed, the bump it needs) and a summary
#   exit:
#     "0": every suite agrees with its lock
#     "1": a change is refused, or something could not be read
#     "2": the base commit cannot be used
"""The contract version gate (ADR-0041 decision 9).

For every suite it compares the surface extracted at each non-removed version with that version's
entry in ``conformance/versions/<capability>.json``, and the digest of the suite's import closure
with the newest patch record.  It refuses:

* a surface or digest that differs from the lock (naming the bump the change needs);
* a ``since`` or ``until`` that names no version, or a minor that skips one;
* a ``Suite.version`` that is not the newest entry and patch of the live major;
* a declared schema (``SCHEMAS``) whose live major is not the one the contract froze;
* a ``retroactive`` check that a patch record lists and the suite no longer has as one;
* a mutant that survives its check at an older minor of the live major;
* a removed version whose removal conditions (decision 6) do not hold: a later dated release,
  the window, no consumer in the tree, and none of the code that only it ran;
* with ``--base``, any lock entry or patch record at the base that is changed or missing, except
  a status that moves forward;
* an in-tree target binding (other than a built-in) without ``versions``, or a claim of a version
  that is not in the lock or is removed, or of two minors of one major;
* an in-tree module slot with a conformance target and no ``contract_versions`` (the module loader
  holds the two equal).

Not yet: a patch record on each older major during an overlap, a mutant deleted by the same change,
and a note for a bump larger than needed.

Usage: ``python tools/contract_check.py [--root DIR] [--base REF]``
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import yaml  # noqa: E402

from homelabnext._yaml import UniqueKeyStrDateLoader  # noqa: E402
from homelabnext.conform import surface  # noqa: E402
from homelabnext.conform.consumers import consumers  # noqa: E402
from homelabnext.conform.core import Suite, run_checks  # noqa: E402
from homelabnext.conform.matrix import MANIFEST_GLOBS, TARGET_GLOBS  # noqa: E402
from homelabnext.conform.registry import names  # noqa: E402
from homelabnext.conform.versions import member_tags, minors, parse, patch_of  # noqa: E402

#: a status only ever moves to a higher number
STATUS = {"live": 0, "deprecated": 1, "removed": 2}
#: decision 6: how long a deprecated major stays before it may be removed
WINDOW_DAYS = 30
_RELEASE = re.compile(r"^## \[(\d+\.\d+\.\d+)\](?: - (\d{4}-\d{2}-\d{2}))?", re.M)


class BaseError(Exception):
    """The base commit cannot be used (exit 2)."""


# ------------------------------------------------------------------- what changed, which bump


def _by(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {r[key]: r for r in rows}


def _check_changes(old: dict[str, Any], new: dict[str, Any]) -> list[tuple[str, str]]:
    out = []
    for name in ("requires", "skippable", "since", "until"):
        if old[name] != new[name]:
            out.append(("MAJOR", f"changed its {name} from {old[name]!r} to {new[name]!r}"))
    if old["severity"] != new["severity"]:
        raised = new["severity"] == "must"
        out.append(("MINOR", "was raised to MUST") if raised else ("MAJOR", "was lowered"))
    elif old["severity_since"] != new["severity_since"]:
        out.append(("MINOR", "changed its severity_since"))
    if old["summary"] != new["summary"]:
        out.append(("MINOR", "has a new summary"))
    return out


def changes(locked: dict[str, Any], now: dict[str, Any], version: str) -> list[tuple[str, str]]:
    """``(bump, what)`` for every difference between a locked surface and the extracted one."""
    out: list[tuple[str, str]] = []
    old, new = _by(locked["checks"], "id"), _by(now["checks"], "id")
    out += [("MAJOR", f"check {i!r} was removed") for i in sorted(old.keys() - new.keys())]
    out += [
        (
            "MINOR",
            f"new check {i!r} is tagged since {new[i]['since']}, which is already frozen "
            "(tag it with the next minor, or retroactive= for a security fix)",
        )
        for i in sorted(new.keys() - old.keys())
    ]
    for i in sorted(old.keys() & new.keys()):
        out += [(b, f"check {i!r} {what}") for b, what in _check_changes(old[i], new[i])]

    old, new = _by(locked["members"], "name"), _by(now["members"], "name")
    out += [("MAJOR", f"operation {n} was removed") for n in sorted(old.keys() - new.keys())]
    out += [
        ("MINOR", f"operation {n} is new at {version} (tag it in SINCE with the next minor)")
        for n in sorted(new.keys() - old.keys())
    ]
    out += [
        (
            "MAJOR",
            f"the signature of {n} changed (a MINOR if it only gained an optional parameter "
            "with a default)",
        )
        for n in sorted(old.keys() & new.keys())
        if old[n] != new[n]
    ]

    for key, what in (("types", "type"), ("constants", "constant")):
        old, new = _by(locked[key], "name"), _by(now[key], "name")
        out += [("MAJOR", f"{what} {n} was removed") for n in sorted(old.keys() - new.keys())]
        out += [("MINOR", f"{what} {n} is new") for n in sorted(new.keys() - old.keys())]
        out += [
            (
                "MAJOR",
                f"{what} {n} changed (a MINOR if it only grew: a field with a default, or a "
                "new name in a set)",
            )
            for n in sorted(old.keys() & new.keys())
            if old[n] != new[n]
        ]

    old_f, new_f = set(locked["features"]), set(now["features"])
    out += [("MAJOR", f"feature {f!r} was removed") for f in sorted(old_f - new_f)]
    out += [("MINOR", f"feature {f!r} is new") for f in sorted(new_f - old_f)]

    old_s, new_s = locked["schemas"], now["schemas"]
    for n in sorted(old_s.keys() | new_s.keys()):
        if n not in new_s:
            out.append(("MAJOR", f"schema {n} is no longer declared"))
        elif n not in old_s:
            out.append(("MINOR", f"schema {n} is newly declared"))
        elif old_s[n] != new_s[n]:
            out.append(("MAJOR", f"schema {n} moved from major {old_s[n]} to {new_s[n]}"))
    return out


# -------------------------------------------------------------------------------- one suite


def live_schema_majors(root: Path) -> dict[str, int]:
    """``$id`` name to major of every live schema under ``schemas/<family>/``."""
    out: dict[str, int] = {}
    for path in sorted((root / "schemas").glob("*/*.json")):
        if path.parent.name == "_frozen":
            continue
        found = surface.schema_id(path)
        if found:
            out[found[0]] = found[1]
    return out


def _tag_problems(suite: Suite, held: dict[str, Any], proto: Any) -> list[str]:
    """``since`` and ``until`` values that name no version, and minors that skip one."""
    out: list[str] = []
    named = {parse(v) for v in (*minors(suite), *held)}
    for major, minor in sorted(named):
        if minor and (major, minor - 1) not in named:
            out.append(
                f"version {major}.{minor} skips {major}.{minor - 1}: nothing is tagged with it "
                "and the lock does not hold it"
            )
        elif not minor and major > 1 and not any(m == major - 1 for m, _ in named):
            out.append(f"version {major}.0 skips major {major - 1}")
    for version in minors(suite):
        if parse(version) > parse(suite.version):
            out.append(f"a since names {version}, above Suite.version {suite.version}")
        elif version not in held:
            out.append(
                f"version {version} has no lock entry: run `hnx conform versions freeze "
                f"{suite.name}`"
            )
    untils = [(f"check {s.id!r}", s.since, s.until) for s in suite.specs if s.until]
    if proto is not None:
        since, until = member_tags(proto)
        untils += [(n, since.get(n, "1.0"), u) for n, u in sorted(until.items())]
    for what, since_v, until_v in untils:
        major, minor = parse(until_v)
        if minor or major <= parse(since_v)[0] or (major, minor) not in named:
            out.append(
                f"{what}: until {until_v} names no later major version (a removal is a MAJOR: "
                "until is the N.0 that removes it)"
            )
    removed = [parse(v) for v, e in held.items() if e["status"] == "removed"]
    kept = [parse(v) for v, e in held.items() if e["status"] != "removed"]
    for what, since_v, until_v in untils:
        first, end = parse(since_v), parse(until_v)
        if any(first <= v < end for v in removed) and not any(first <= v < end for v in kept):
            out.append(
                f"{what}: until {until_v}, and every version that ran it is removed: delete it "
                "in the same change"
            )
    return out


def _retroactive_problems(specs: dict[str, Any], held: dict[str, Any]) -> list[str]:
    """A retroactive check is as frozen as any other: it must equal every entry a patch record
    stored for it, and something (that, or a surface of its major) must hold it."""
    out: list[str] = []
    frozen: set[tuple[int, str]] = set()
    listed: set[tuple[int, str]] = set()
    for version, entry in held.items():
        major = parse(version)[0]
        frozen |= {(major, c["id"]) for c in entry["surface"]["checks"]}
        for record in entry["patches"]:
            listed |= {(major, i) for i in record["retroactive"]}
            for stored in record.get("retroactive_checks", []):
                i = stored["id"]
                frozen.add((major, i))
                if entry["status"] == "removed" or i not in specs:  # gone: said by the caller
                    continue
                now = surface.settle_until(surface.check_entry(specs[i], version), stored)
                out += [
                    f"retroactive check {i!r} {what}: needs a {bump} (stored in patch record "
                    f"{version}.{record['patch']})"
                    for bump, what in _check_changes(stored, now)
                ]
    out += [
        f"retroactive check {i!r} of major {major} is stored by no patch record and no entry"
        for major, i in sorted(listed - frozen)
    ]
    return out


def _release_key(release: str) -> tuple[int, ...]:
    return tuple(map(int, release.split(".")))


def _releases(changelog: str) -> list[tuple[str, str]]:
    """``(release, date or "")`` of every release heading, repeats included."""
    return _RELEASE.findall(changelog)


def changelog_problems(root: Path) -> list[str]:
    """A release with two headings: which date counts would depend on their order."""
    path = root / "CHANGELOG.md"
    if not path.is_file():
        return []
    seen = Counter(name for name, _ in _releases(path.read_text(encoding="utf-8")))
    return [f"CHANGELOG.md: release {n} appears {c} times" for n, c in seen.items() if c > 1]


def _window_problems(root: Path, release: str, today: date) -> list[str]:
    """Why the window of a version deprecated in ``release`` is not over.  Whatever the dates
    cannot show is a problem, never a pass."""
    releases = dict(_releases((root / "CHANGELOG.md").read_text(encoding="utf-8")))
    if release not in releases:
        return [f"CHANGELOG.md has no release {release}"]
    out: list[str] = []
    later = False
    for name, day in releases.items():
        if _release_key(name) < _release_key(release):
            continue
        if not day:
            out.append(f"release {name} has no date in CHANGELOG.md")
        elif date.fromisoformat(day) > today:
            out.append(f"release {name} is dated in the future ({day})")
        else:
            later = later or name != release
    if not later:
        out.append(f"there is no release after {release}")
    day = releases[release]
    if day and 0 <= (today - date.fromisoformat(day)).days < WINDOW_DAYS:
        out.append(f"it is less than {WINDOW_DAYS} days after {release} ({day})")
    return out


def _removal_problems(root: Path, cap: str, held: dict[str, Any], today: date) -> list[str]:
    """Decision 6's conditions for each removed version: a later major, a later release than
    ``deprecated_in``, the window, and no in-tree consumer of the major
    (:mod:`homelabnext.conform.consumers`)."""
    out: list[str] = []
    for version, entry in held.items():
        status, release = entry["status"], entry.get("deprecated_in")
        if status != "live" and not release:
            out.append(f"{version} is {status} with no deprecated_in release")
        if status != "removed" or not release:
            continue
        major = parse(version)[0]
        why = []
        if not any(parse(v)[0] > major and e["status"] == "live" for v, e in held.items()):
            why.append("no later major is live")
        why += _window_problems(root, release, today)
        why += [
            f"{c.path} ({c.kind}) still names major {major}" for c in consumers(root, cap, major)
        ]
        out += [f"{version} is removed but {w}" for w in why]
    return out


def suite_problems(cap: str, root: Path, schema_majors: dict[str, int], today: date) -> list[str]:
    """What is wrong between the suite of ``cap`` and its lock (no base needed)."""
    module = surface.load_module(cap, root)
    suite: Suite = module.SUITE
    lock = surface.load_lock(cap, root)
    if lock is None:
        return [f"no lock: run `hnx conform versions freeze {cap}`"]
    held: dict[str, Any] = lock["versions"]
    proto = None
    if suite.protocol:
        proto = importlib.import_module(suite.protocol.partition(":")[0])
    out = _tag_problems(suite, held, proto)
    out += _removal_problems(root, cap, held, today)
    for version, entry in held.items():
        numbers = [p["patch"] for p in entry["patches"]]
        if numbers != sorted(set(numbers)):
            out.append(f"{version}: patch numbers {numbers} do not increase")

    live = [parse(v) for v, e in held.items() if e["status"] == "live"]
    if not live:
        return [*out, "the lock holds no live version"]
    live_major = max(live)[0]
    newest = max(
        (v for v, e in held.items() if parse(v)[0] == live_major and e["status"] != "removed"),
        key=parse,
    )
    record = held[newest]["patches"][-1]
    if (parse(suite.version), patch_of(suite.version)) != (parse(newest), record["patch"]):
        out.append(
            f"Suite.version is {suite.version} but the lock's newest is {newest}.{record['patch']}"
        )

    listed = {
        (parse(v)[0], i) for v, e in held.items() for p in e["patches"] for i in p["retroactive"]
    }
    specs = {s.id: s for s in suite.specs}
    for major, i in sorted(listed):
        spec = specs.get(i)
        if spec is None or (not spec.retroactive and not spec.until):
            out.append(
                f"retroactive check {i!r} of major {major} was removed or is no longer "
                "retroactive: it needs a MAJOR"
            )
    out += _retroactive_problems(specs, held)

    same_surface = True
    for version, entry in sorted(held.items(), key=lambda kv: parse(kv[0])):
        if entry["status"] == "removed":
            continue
        now = surface.extract(cap, version, root)
        now, taken = surface.without_retroactive(now, entry["surface"], suite)
        now = surface.without_new_until(now, entry["surface"])
        out += [
            f"retroactive check {i!r} is in no patch record: raise Suite.version by a PATCH "
            "and freeze"
            for i in taken
            if (parse(version)[0], i) not in listed
        ]
        found = changes(entry["surface"], now, version)
        out += [f"{what}: needs a {bump} (entry {version} is frozen)" for bump, what in found]
        if version == newest:
            same_surface = not found
            for name, major in now["schemas"].items():
                froze = entry["surface"]["schemas"].get(name, major)
                actual = schema_majors.get(name)
                if actual is None:
                    out.append(f"declares schema {name}, which no file under schemas/ carries")
                elif actual != froze:
                    out.append(
                        f"schema {name} is at major {actual}, the contract froze {froze}: needs "
                        "a contract MAJOR"
                    )
                elif actual != major:
                    out.append(f"declares schema {name} at major {major}; it is at {actual}")

    digest = surface.closure_digest(surface.module_name(cap), root)
    if digest is None:
        out.append("the suite module is not a file of the checkout")
    elif same_surface and digest != record["suite_digest"]:
        out.append(
            f"its code changed since {newest}.{record['patch']}: needs a PATCH (raise "
            f"Suite.version to {newest}.{record['patch'] + 1} and run `hnx conform versions "
            f"freeze {cap}`)"
        )

    for version, entry in held.items():
        if parse(version)[0] != live_major or version == newest or entry["status"] == "removed":
            continue
        running = {s.id for s in suite.specs_at(version)}
        for name, mutant in getattr(module, "MUTANTS", {}).items():
            if mutant.fails not in running:
                continue
            (result,) = run_checks(
                suite,
                mutant.factory,
                features=mutant.features,
                only=[mutant.fails],
                contract_version=version,
            )
            if result.ok:
                out.append(
                    f"mutant {name!r} survives check {mutant.fails!r} at {version}: a patch may "
                    "not weaken a check"
                )
    return out


# -------------------------------------------------------------------------------- claims


def _yaml_of(path: Path) -> Any:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyStrDateLoader)


def _version_problems(root: Path, cap: str, versions: list[str]) -> list[str]:
    path = root / surface.LOCK_DIR / f"{cap}.json"
    held = json.loads(path.read_text(encoding="utf-8"))["versions"] if path.is_file() else {}
    out = [
        f"claims {v}, which the lock does not hold or holds as removed"
        for v in versions
        if v not in held or held[v]["status"] == "removed"
    ]
    if len({parse(v)[0] for v in versions}) != len(versions):
        out.append("claims two minors of one major (the highest one covers the others)")
    return out


def _target_problems(root: Path, path: Path) -> list[str]:
    out: list[str] = []
    for cap, spec in _yaml_of(path)["capabilities"].items():
        builtin = "builtin" in spec or "fake" in spec
        if "versions" in spec:
            out += [f"{cap}: {p}" for p in _version_problems(root, cap, spec["versions"])]
        elif not builtin:
            out.append(f"{cap}: the binding claims no `versions`")
    return out


def _manifest_problems(path: Path) -> list[str]:
    slots = (_yaml_of(path).get("provides") or {}).get("slots") or {}
    return [
        f"provides.slots.{slot}: a conformance target and no `contract_versions`"
        for slot, entry in slots.items()
        if "conformance" in entry and "contract_versions" not in entry
    ]


def claim_problems(root: Path) -> list[str]:
    """The claims of the tree's own targets and modules.  A site's files are not read here."""
    out: list[str] = []
    for globs, judge in (
        (TARGET_GLOBS, lambda p: _target_problems(root, p)),
        (MANIFEST_GLOBS, _manifest_problems),
    ):
        for path in sorted({p for g in globs for p in root.glob(g)}):
            rel = path.relative_to(root).as_posix()
            try:
                out += [f"{rel}: {p}" for p in judge(path)]
            except Exception as exc:  # what cannot be read is an error, never a pass
                out.append(f"{rel}: cannot be checked: {type(exc).__name__}: {exc}")
    return out


# ------------------------------------------------------------------------- against the base


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)


def _show(root: Path, rev: str, rel: str) -> str:
    r = _git(root, "show", f"{rev}:{rel}")
    if r.returncode:
        raise BaseError(f"cannot read {rel} at {rev}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode("utf-8")


def history_problems(root: Path, base: str) -> list[str]:
    """Lock entries and patch records of ``base`` that are changed or missing now."""
    if _git(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").returncode:
        raise BaseError(f"the base {base} is not a readable commit")
    listing = _git(root, "ls-tree", "--name-only", base, f"{surface.LOCK_DIR}/")
    if listing.returncode:
        raise BaseError(f"cannot list {surface.LOCK_DIR}/ at {base}")
    # a base from before this gate froze no schema declarations: they may be filled in once
    adopting = bool(_git(root, "cat-file", "-e", f"{base}:tools/contract_check.py").returncode)
    then = (
        _releases(_show(root, base, "CHANGELOG.md"))
        if not _git(root, "cat-file", "-e", f"{base}:CHANGELOG.md").returncode
        else []
    )
    log = root / "CHANGELOG.md"
    now = _releases(log.read_text(encoding="utf-8")) if log.is_file() else []
    released = ([r for r, _ in then], [r for r, _ in now])
    out: list[str] = []
    for rel in listing.stdout.decode().splitlines():
        if not rel.endswith(".json"):
            continue
        cap = Path(rel).stem
        try:
            old = json.loads(_show(root, base, rel))["versions"]
            path = root / rel
            if not path.is_file():
                out.append(f"{cap}: its lock is gone (entries are append-only)")
                continue
            new = json.loads(path.read_text(encoding="utf-8"))["versions"]
            for version, was in old.items():
                out += [
                    f"{cap}: {p}" for p in _entry_history(version, was, new, adopting, released)
                ]
        except (ValueError, KeyError, TypeError) as exc:
            out.append(f"{cap}: the lock cannot be compared with {base}: {exc!r}")
    return out


def _entry_history(
    version: str,
    was: dict[str, Any],
    new: dict[str, Any],
    adopting: bool,
    released: tuple[list[str], list[str]],
) -> list[str]:
    """``released``: the releases of the base's CHANGELOG.md and of the tree's."""
    is_now = new.get(version)
    if is_now is None:
        return [f"lock entry {version} is missing (entries are append-only)"]
    out = []
    before, after = was["surface"], is_now["surface"]
    if adopting and not before["schemas"]:
        before = {**before, "schemas": after["schemas"]}
    if before != after:
        out.append(f"the frozen surface of {version} was edited (add a new version instead)")
    if STATUS[is_now["status"]] < STATUS[was["status"]]:
        out.append(f"{version} moved back from {was['status']} to {is_now['status']}")
    if "deprecated_in" in was and was["deprecated_in"] != is_now.get("deprecated_in"):
        out.append(f"deprecated_in of {version} was changed")
    if is_now["status"] == "removed" and was["status"] == "live":
        out.append(f"{version} went from live to removed: it is deprecated in a release first")
    named = is_now.get("deprecated_in")
    if named and named != was.get("deprecated_in"):
        then, now = released
        if then:
            newest = max(then, key=_release_key)
            if _release_key(named) < _release_key(newest):
                out.append(
                    f"deprecated_in of {version} is {named}, older than {newest}, the newest "
                    "release at the base: the window starts with the release that deprecates"
                )
        elif named not in now:
            out.append(f"deprecated_in of {version} is {named}, which is no release")
    if is_now["patches"][: len(was["patches"])] != was["patches"]:
        out.append(f"a patch record of {version} was changed or removed (records are append-only)")
    return out


# ------------------------------------------------------------------------------------ main


def check(
    root: Path,
    base: str | None = None,
    *,
    capabilities: Sequence[str] | None = None,
    today: date | None = None,
) -> list[str]:
    """Every problem of the tree at ``root``; with ``base`` also against that commit's locks."""
    caps = list(capabilities if capabilities is not None else names(True))
    today = today or datetime.now(UTC).date()
    out = history_problems(root, base) if base else []
    out += claim_problems(root)
    out += changelog_problems(root)
    try:
        schema_majors = live_schema_majors(root)
    except (OSError, ValueError) as exc:
        return [*out, f"schemas/ cannot be read: {exc}"]
    for path in sorted((root / surface.LOCK_DIR).glob("*.json")):
        if path.stem not in caps:
            out.append(f"{path.stem}: a lock with no suite (removing a suite needs a MAJOR)")
    for cap in caps:
        try:
            out += [f"{cap}: {p}" for p in suite_problems(cap, root, schema_majors, today)]
        except Exception as exc:  # what cannot be read is an error, never a pass
            out.append(f"{cap}: cannot be checked: {type(exc).__name__}: {exc}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="contract_check", description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=REPO_ROOT)
    ap.add_argument("--base", help="refuse a lock entry or patch record changed since this commit")
    args = ap.parse_args(argv)
    try:
        problems = check(args.root.resolve(), args.base)
    except BaseError as exc:
        print(f"contract_check: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"ERROR {p}")
    against = f" against {args.base}" if args.base else ""
    print(f"contract_check: {len(problems)} problem(s){against}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
