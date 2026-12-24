#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: fuzz-targets
#   kind: tool
#   purpose: Run the Go module's fuzz targets for a short time each, all of them or those a change reaches, and keep every input one of them fails on.
#   owner: maintainers
#   trigger: [ci:fuzz/fuzz]
#   inputs: the module's _test.go files, `go list` for each target package's dependencies and, with --base, `git diff` from that commit
#   outputs: go test's own output, one line per target, and each failing input copied under --artifacts with the command that runs it again
#   exit:
#     "0": every selected target ran its time without a failure (or the change reaches none)
#     "1": a target failed
#     "2": the targets could not be listed or selected
"""Run Go's fuzz targets (ADR-0048 decision 1; .github/workflows/fuzz.yml).

``go test`` fuzzes one target a run, so each is run on its own. With ``--base`` only the targets a
change reaches run: those whose package, or a package of the module it imports, has a changed Go
file, seed or other file that is not Markdown (a package may embed one); those of a package that changed itself come first. A change of go.mod, go.sum, this
file or the workflow reaches every target. ``--max-targets`` bounds a pull request's time; what it
leaves out is printed, never dropped silently (the nightly run has no bound).

To add a target there is nothing to register here: a ``func FuzzX(f *testing.F)`` is found.

Usage: python tools/fuzz_targets.py [--seconds N] [--base REV] [--max-targets N]
       [--artifacts DIR] [--list]
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
MODULE = "orchestrator"
#: a change of one of these reaches every target
EVERY = frozenset(
    {
        f"{MODULE}/go.mod",
        f"{MODULE}/go.sum",
        "tools/fuzz_targets.py",
        ".github/workflows/fuzz.yml",
    }
)
_TARGET = re.compile(r"^func (Fuzz\w*)\(\w+ \*testing\.F\)", re.MULTILINE)


@dataclass(frozen=True, order=True)
class Target:
    package: str  # the package's directory, from the repository root
    name: str


class Unknown(RuntimeError):
    """The targets could not be listed or selected."""


def targets(root: Path) -> list[Target]:
    """Every fuzz target of the module."""
    found = []
    for path in sorted((root / MODULE).rglob("*_test.go")):
        rel = path.relative_to(root)
        if "testdata" in rel.parts or "vendor" in rel.parts:
            continue
        package = rel.parent.as_posix()
        found += [Target(package, n) for n in _TARGET.findall(path.read_text(encoding="utf-8"))]
    return sorted(found)


def select(
    found: Sequence[Target], reaches: Mapping[str, set[str]], changed: Sequence[str]
) -> list[Target]:
    """The targets of ``found`` that ``changed`` (paths from the repository root) reaches.
    ``reaches`` maps a target's package directory to the directories of the module's packages it
    is built from, its own included. Targets of a changed package come first."""
    if EVERY.intersection(changed):
        return list(found)
    dirs = set()
    for name in changed:
        parts = PurePosixPath(name).parts
        if "testdata" in parts:  # a seed or a fixture belongs to the package above testdata
            dirs.add("/".join(parts[: parts.index("testdata")]))
        elif not name.endswith(".md"):  # Go files, and what a package may embed
            dirs.add(PurePosixPath(name).parent.as_posix())
    hit = [t for t in found if dirs & (reaches.get(t.package, set()) | {t.package})]
    return sorted(hit, key=lambda t: (t.package not in dirs, t))


def _run(args: Sequence[str], cwd: Path) -> str:
    done = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise Unknown(f"{' '.join(args)}: exit {done.returncode}: {done.stderr.strip()[-2000:]}")
    return done.stdout


def _relative(package: str) -> str:
    """The package as go is given it, from inside the module."""
    return "./" + PurePosixPath(package).relative_to(MODULE).as_posix()


def dependencies(root: Path, packages: Sequence[str]) -> dict[str, set[str]]:
    """For each package directory, the module's directories its tests are built from."""
    module = (root / MODULE).resolve()
    out = {}
    for package in packages:
        listed = _run(
            ["go", "list", "-deps", "-test", "-f", "{{.Dir}}", _relative(package)], module
        )
        out[package] = {
            (PurePosixPath(MODULE) / Path(d).relative_to(module).as_posix()).as_posix()
            for d in listed.splitlines()
            if d and Path(d).is_relative_to(module)
        }
    return out


def changed_since(root: Path, base: str) -> list[str]:
    """The paths that differ between the merge base of ``base`` and HEAD (both sides of a
    rename)."""
    out = _run(["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...HEAD"], root)
    return [p for p in out.split("\0") if p]


def new_inputs(root: Path) -> list[str]:
    """The files under the module's testdata/fuzz that git does not track: what a failing run
    wrote."""
    out = _run(["git", "ls-files", "--others", "-z", "--", MODULE], root)
    return [p for p in out.split("\0") if "/testdata/fuzz/" in p]


def keep(root: Path, target: Target, inputs: Sequence[str], artifacts: Path | None) -> None:
    """Copy each new input of ``target`` under ``artifacts`` and say how to run it again."""
    for name in inputs:
        if artifacts is not None:
            (artifacts / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, artifacts / name)
        print(
            f"::error title=fuzz {target.name}::a failing input is kept as {name} (in the "
            "fuzz-inputs artifact). To run it locally, put that file at that path and run: "
            f"cd {MODULE} && go test -run '{target.name}/{PurePosixPath(name).name}' "
            f"{_relative(target.package)}",
            flush=True,
        )


def fuzz(root: Path, target: Target, seconds: int) -> bool:
    """Fuzz one target for ``seconds``; False when it failed."""
    args = ["go", "test", "-run", "^$", "-fuzz", f"^{target.name}$", "-fuzztime", f"{seconds}s"]
    args += ["-timeout", f"{seconds + 600}s", _relative(target.package)]
    return subprocess.run(args, cwd=root / MODULE, check=False).returncode == 0


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=30, help="per target (default 30)")
    parser.add_argument("--base", help="only the targets the change since this commit reaches")
    parser.add_argument("--max-targets", type=int, help="run at most this many")
    parser.add_argument("--artifacts", type=Path, help="copy failing inputs here")
    parser.add_argument("--list", action="store_true", help="print the selection and run nothing")
    args = parser.parse_args(argv)
    try:
        found = targets(root)
        if not found:
            raise Unknown(f"no fuzz target in {MODULE}/")
        chosen = found
        if args.base:
            reaches = dependencies(root, sorted({t.package for t in found}))
            chosen = select(found, reaches, changed_since(root, args.base))
        if args.max_targets is not None:
            chosen, left = chosen[: args.max_targets], chosen[args.max_targets :]
            for t in left:
                print(f"::warning title=fuzz::not run here (the time bound): {t.package} {t.name}")
        print(f"{len(chosen)} of {len(found)} fuzz targets, {args.seconds}s each", flush=True)
        failed = []
        for t in chosen:
            print(f"--- {t.package} {t.name}", flush=True)
            if args.list:
                continue
            before = set(new_inputs(root))
            if not fuzz(root, t, args.seconds):
                failed.append(t)
                inputs = sorted(set(new_inputs(root)) - before)
                keep(root, t, inputs, args.artifacts)
                if not inputs:
                    print(
                        f"::error title=fuzz {t.name}::failed without writing an input: see above"
                    )
    except (Unknown, OSError) as exc:
        print(f"::error title=fuzz::{exc}", file=sys.stderr)
        return 2
    for t in failed:
        print(f"FAILED {t.package} {t.name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
