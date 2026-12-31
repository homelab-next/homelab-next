#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: brought-back
#   kind: check
#   purpose: Fail when a file that this change deleted is back in its merged result, brought there by a merge of main without a conflict.
#   owner: maintainers
#   trigger: [make:ratchets]
#   inputs: the git history of BASE..HEAD, and origin/main when there is one
#   outputs: one line per file that came back, with the commit that deleted it
#   exit:
#     "0": no file came back
#     "1": a file came back
#     "2": usage error, or git could not say (an unknown base)
"""CHECK: no file that this change deleted is back in its merged result (LL-825).

The merge queue squashes.  A pull request built on another one then meets the other's work on main as one
new commit.  A file that came with the other pull request and was deleted here afterwards is on main and
is not in the common base, so a merge of main brings it back without a conflict.

A file counts when a commit since BASE that is not on origin/main deleted it (a merge commit too, by what
it changed over git's own merge), no later one wrote it again, and HEAD still has it.  The way out is to
redo the merge with the other pull request's last commit as the base:

    git merge-tree --write-tree --merge-base=<that commit> <your branch before the merge> origin/main

To keep such a file on purpose, change it in a commit of its own.

It cannot see a branch that the queue squashes onto main before main was merged into it: the deletion is
gone from the history then.  So merge main into a stacked branch after the pull request below it has
landed, and before its turn in the queue.

    tools/brought_back.py --base BASE
"""

from __future__ import annotations

import argparse
import subprocess
import sys


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout.decode(
        "utf-8", "surrogateescape"
    )


def brought_back(base: str, head: str = "HEAD") -> list[tuple[str, str]]:
    """(file, commit that deleted it), for each file deleted since ``base`` that ``head`` has all the same."""
    ours = [f"{base}..{head}"]
    if (
        subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"], capture_output=True
        ).returncode
        == 0
    ):
        ours.append(
            "^origin/main"
        )  # BASE may be older than the main merged here: main's own deletions are not this branch's
    log = git(
        "log",
        "-z",
        "--diff-merges=remerge",
        "--topo-order",
        "--no-renames",
        "--format=%x01%H",
        "--name-status",
        *ours,
    )
    changes: dict[str, list[tuple[str, str]]] = {}  # file -> (commit, status), newest first
    for block in log.split("\x01")[1:]:
        commit, *fields = [f for f in block.split("\0") if f.strip("\n")]
        pairs = iter(fields)
        for status, name in zip(pairs, pairs, strict=True):
            changes.setdefault(name, []).append((commit.strip(), status.strip()[0]))
    here = set(git("ls-tree", "-r", "-z", "--name-only", "--full-tree", head).split("\0"))
    found = []
    for name, seen in sorted(changes.items()):
        gone = next((commit for commit, status in seen if status == "D"), None)
        if gone is None or name not in here:
            continue
        later = [commit for commit, status in seen if status != "D"]
        if not any(
            subprocess.run(["git", "merge-base", "--is-ancestor", gone, c]).returncode == 0
            for c in later
        ):
            found.append((name, gone))
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True)
    ns = ap.parse_args(argv)
    try:
        found = brought_back(ns.base)
    except subprocess.CalledProcessError as exc:
        why = (exc.stderr or b"").decode(errors="replace").strip()
        print(f"brought_back: cannot judge: {why}", file=sys.stderr)
        return 2
    for name, commit in found:
        print(
            f"brought_back: {name!r}: deleted here in {commit[:9]}, and a merge brought it back "
            "(what to do: the first lines of tools/brought_back.py)"
        )
    print(f"brought_back: {len(found)} file(s) came back")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
