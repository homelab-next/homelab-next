#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: docs-lane
#   kind: tool
#   purpose: "Decide whether a pull request's diff is documentation only (the docs fast lane): print docs_only=true or docs_only=false."
#   owner: maintainers
#   trigger: [ci:ci/lane, ci:codeql/lane, ci:pr-guard/guard, script:pr-guard, script:test-selection, script:ci-local]
#   inputs: the git diff between a base commit and HEAD (--base, --head); the event name; the labels on the pull request
#   outputs: one line, docs_only=true or docs_only=false
#   exit:
#     "0": the answer was printed (false is the answer to anything it cannot decide)
#     "2": usage error
"""The docs-only lane's classifier: is this pull request's whole diff documentation?

``docs_only=true`` only when the event is ``pull_request``, the diff is not empty, no ``full-ci``
label is on the pull request and EVERY path of ``git diff --no-renames --name-only BASE HEAD``
(so a file moved out of code into ``docs/`` counts its old path too) is eligible.  Anything else,
and anything this tool cannot decide, is ``false``: the whole suite runs, as it always did.

CI runs the BASE commit's copy of this file (``python3 -I <base worktree>/tools/docs_lane.py
--repo <checkout>``), never the pull request's, so a change cannot edit the allowlist below and
call itself docs-only; when the base has no copy (the change that adds it) the answer is false.
The workflow file that runs is still the pull request's own ``ci.yml``; review of the CI tier
covers that, not this tool.

The allowlist is version 1 and deliberately narrow.  Markdown is not inert here: register
records, ADRs, generated pages and prompts are ``.md`` too, and many tests read ``docs/``.  Kept
here and nowhere else (tools/tests/test_docs_lane.py holds it against CODEOWNERS and against the
tests that read an eligible file).

Usage: python tools/docs_lane.py [--repo DIR] [--event NAME] [--base SHA] [--head REV]
                                 [--labels A,B]
"""

from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys

__all__ = ["ELIGIBLE", "EXCLUDED", "FORCE_LABEL", "GENERATED_MARK", "classify", "eligible", "main"]

#: a pull request carrying this label always runs the whole suite
FORCE_LABEL = "full-ci"
#: a Markdown file holding this (a generated span a ``hnx docs ... check`` rewrites) is never eligible
GENERATED_MARK = "hnx:gen"

#: the eligible paths: nothing else (fnmatch globs where ``*`` crosses ``/``)
ELIGIBLE = (
    "README.md",
    "docs/*.md",
    "docs/video/*",
    "docs/explorer/*",
    "docs/brand/*",
    "changelog.d/*.md",
)
#: taken out of the globs above: ADRs (their Status lines are operator-tier), pages a gate generates
#: or checks (docs/systems, docs/capabilities, the docs indexes, the terms page, the status source
#: catalog, the scripts catalog, the compiled changelog), strategy, and the version-controlled
#: examples of the rest.  ``docs/video`` and the others are media, not Markdown, and stay eligible
EXCLUDED = (
    "docs/adr/*",
    "docs/systems/*",
    "docs/capabilities/*",
    "docs/strategy/*",
    "docs/README.md",
    "docs/terms.md",
    "docs/status/*",
    "docs/scripts/*",
    "docs/changelog/*",
)


def eligible(path: str) -> bool:
    """Whether a path on its own (not its content) may ride the lane."""
    if path.startswith("/") or ".." in path.split("/"):
        return False
    if any(fnmatch.fnmatchcase(path, g) for g in EXCLUDED):
        return False
    if not any(fnmatch.fnmatchcase(path, g) for g in ELIGIBLE):
        return False
    if path.startswith("changelog.d/") and "/" in path[len("changelog.d/") :]:
        return False  # a fragment, not a file in a folder of it
    # a media folder holds media; Markdown there is allowed, any other docs/ file must be .md
    if path.startswith(("docs/video/", "docs/explorer/", "docs/brand/")):
        return True
    return path.endswith(".md")


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=False)


def _generated(repo: str, rev: str, path: str) -> bool | None:
    """Whether the file at ``rev`` holds a generated span; None when it is not there."""
    r = subprocess.run(
        ["git", "-C", repo, "show", f"{rev}:{path}"], capture_output=True, check=False
    )
    if r.returncode != 0:
        return None
    return GENERATED_MARK.encode() in r.stdout


def classify(
    repo: str, event: str, base: str, head: str = "HEAD", labels: tuple[str, ...] = ()
) -> bool:
    """True only for a non-empty, all-eligible pull request diff; False for everything else."""
    if event != "pull_request" or not base or FORCE_LABEL in labels:
        return False
    r = _git(repo, "diff", "--no-renames", "--name-only", "-z", base, head)
    if r.returncode != 0:
        return False
    paths = [p for p in r.stdout.split("\0") if p]
    if not paths or not all(eligible(p) for p in paths):
        return False
    for p in paths:
        if p.endswith(".md"):
            # a page with a generated span is checked by a gate that reads the whole tree: not ours
            seen = [_generated(repo, base, p), _generated(repo, head, p)]
            if True in seen or seen == [None, None]:
                return False
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--event", default="")
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--labels", default="", help="comma-separated labels on the pull request")
    ns = ap.parse_args(argv)
    labels = tuple(x.strip() for x in ns.labels.split(",") if x.strip())
    try:
        docs_only = classify(ns.repo, ns.event, ns.base, ns.head, labels)
    except Exception as e:  # unknown means false
        print(f"docs_lane: {e}", file=sys.stderr)
        docs_only = False
    print(f"docs_only={'true' if docs_only else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
