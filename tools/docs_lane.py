#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: docs-lane
#   kind: tool
#   purpose: "Decide whether a pull request's diff is documentation only (the docs fast lane): print docs_only=true or docs_only=false."
#   owner: maintainers
#   trigger: [ci:ci/lane, ci:codeql/lane, script:pr-guard, script:test-selection, script:ci-local]
#   inputs: the git diff between a base commit and HEAD (--base, --head); the event name; the labels on the pull request
#   outputs: one line, docs_only=true or docs_only=false
#   exit:
#     "0": the answer was printed (false is the answer to anything it cannot decide)
#     "2": usage error
"""The docs-only lane's classifier: is this whole diff documentation?

Two classes say ``docs_only=true``; the second alone holds in the merge queue.

**Video links added to a README** (a pull request or a ``merge_group`` run): every changed path is
``README.md`` or ``modules/<name>/README.md``, a regular file before and after with the same mode
(not added, deleted or renamed), with no generated span, and the new bytes are the old lines, each
unchanged and in order, plus added lines that are empty or exactly one
``https://github.com/user-attachments/assets/<uuid>`` link.  A missing newline at the end of the
file is not a change to the last line: appending after it counts (git shows it as removed and
added).  In the queue the range must also be the entry's one commit on its base, because a short
run counts as that commit's proof on the push to main (ci.yml, ``proven``).

**Documentation** (a pull request only): ``docs_only=true`` when the event is ``pull_request``, the diff is not empty, no ``full-ci``
label is on the pull request and EVERY path of ``git diff --no-renames --name-only BASE HEAD``
(so a file moved out of code into ``docs/`` counts its old path too) is eligible.  Anything else,
and anything this tool cannot decide, is ``false``: the whole suite runs, as it always did.

The ``full-ci`` label turns both off.  A ``merge_group`` run carries no labels, so it does not
reach the queue.

CI runs the BASE commit's copy of this file (``python3 -I <base worktree>/tools/docs_lane.py
--repo <checkout>``), never the pull request's, so a change cannot edit the allowlist below and
call itself docs-only; when the base has no copy (the change that adds it) the answer is false.
The workflow file that runs is still the pull request's own ``ci.yml``; review of the CI tier
covers that, not this tool.

The documentation allowlist is version 1 and deliberately narrow.  Markdown is not inert here: register
records, ADRs, generated pages and prompts are ``.md`` too, and many tests read ``docs/``.  Kept
here and nowhere else (tools/tests/test_docs_lane.py holds it against CODEOWNERS and against the
tests that read an eligible file).

Usage: python tools/docs_lane.py [--repo DIR] [--event NAME] [--base SHA] [--head REV]
                                 [--labels A,B]
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys

__all__ = [
    "ELIGIBLE",
    "EXCLUDED",
    "FORCE_LABEL",
    "GENERATED_MARK",
    "MEDIA_LINE",
    "MEDIA_README",
    "classify",
    "eligible",
    "main",
]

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
    "docs/recovery.md",  # its commands are run by a job of the code lane (secret-store-recovery)
)

#: the READMEs that may take a video link: the root's, or a module's own
MEDIA_README = re.compile(r"(?:modules/[^/]+/)?README\.md")
#: a line that may be added to one: empty, or what GitHub's web editor writes for a dropped video
MEDIA_LINE = re.compile(
    rb"(?:https://github\.com/user-attachments/assets/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})?"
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


def _only_media_added(old: bytes, new: bytes) -> bool:
    """Whether ``new`` is ``old``'s lines, unchanged and in order, plus media lines only."""
    if GENERATED_MARK.encode() in old + new:
        return False
    kept, i = old.split(b"\n"), 0
    for line in new.split(b"\n"):
        if i < len(kept) and line == kept[i]:
            i += 1
        elif not MEDIA_LINE.fullmatch(line):
            return False
    return i == len(kept)


def _media_only(repo: str, base: str, head: str) -> bool:
    """The diff only adds video links to READMEs that were there (the module docstring)."""
    r = _git(repo, "diff", "--raw", "--no-renames", "--no-abbrev", "-z", base, head)
    fields = r.stdout.split("\0")[:-1]
    if r.returncode != 0 or not fields:
        return False
    pairs = iter(fields)  # ":<modes> <blobs> <status>", then the path
    for meta, path in zip(pairs, pairs, strict=True):
        old_mode, new_mode, old, new, status = meta.removeprefix(":").split(" ")
        if status != "M" or not old_mode == new_mode == "100644":
            return False
        if not MEDIA_README.fullmatch(path):
            return False
        blobs = [
            subprocess.run(
                ["git", "-C", repo, "cat-file", "blob", sha], capture_output=True, check=True
            ).stdout
            for sha in (old, new)
        ]
        if not _only_media_added(*blobs):
            return False
    return True


def _one_commit(repo: str, base: str, head: str) -> bool:
    """Whether ``base..head`` is one commit, and ``base`` its only parent."""
    at = _git(repo, "rev-parse", "--verify", f"{base}^{{commit}}")
    r = _git(repo, "rev-list", "--parents", f"{base}..{head}")
    commits = [ln.split() for ln in r.stdout.splitlines()]
    if at.returncode != 0 or r.returncode != 0 or len(commits) != 1:
        return False
    return commits[0][1:] == [at.stdout.strip()]


def classify(
    repo: str, event: str, base: str, head: str = "HEAD", labels: tuple[str, ...] = ()
) -> bool:
    """True for a pull request's non-empty, all-eligible diff, and for one that only adds video
    links to READMEs (there also in the merge queue); False for everything else."""
    if event not in ("pull_request", "merge_group") or not base or FORCE_LABEL in labels:
        return False
    if event == "merge_group":
        return _one_commit(repo, base, head) and _media_only(repo, base, head)
    if _media_only(repo, base, head):
        return True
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
