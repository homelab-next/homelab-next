# SPDX-License-Identifier: Apache-2.0
"""The committed record of each question's wording, per version (ADR-0055 decision 2).

``wording.lock.json`` beside the question files holds, for every question and version, a hash of
what the model is sent and of what gives the labels their meaning.  ``hnx decide questions lock``
adds an entry and never replaces one; ``check`` compares the files with the record, and with
``--base REV`` compares the record with the one at that commit, which is how an edited or removed
old entry is seen (the tree alone no longer holds an old wording).
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping
from pathlib import Path

from homelabnext.state.store import atomic_write_text

from .questions import Question, wording_hash
from .spec import load_spec

RECORD = "wording.lock.json"
_LOCK = "hnx decide questions lock"

Record = dict[str, dict[int, str]]


class WordingError(ValueError):
    """The record cannot be read, or an entry cannot be added."""


def _parse(text: str, where: str) -> Record:
    try:
        raw = json.loads(text)["questions"]
        out = {qid: {int(v): str(h) for v, h in vs.items()} for qid, vs in raw.items()}
        if not all(out.values()):
            raise ValueError("a question without a version")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise WordingError(f"{where} is not a wording record; restore it from git.") from exc
    return out


def read_record(directory: str | Path) -> Record | None:
    """The record of ``directory``, or None when it has none."""
    path = Path(directory) / RECORD
    if not path.exists():
        return None
    return _parse(path.read_text(encoding="utf-8"), str(path))


def _problem(q: Question, versions: Mapping[int, str]) -> str:
    """Why ``q`` does not agree with its recorded versions, or ``""``."""
    last = max(versions, default=0)
    if q.version < last:
        return (
            f"{q.id}: version {q.version} is below v{last} in {RECORD}; a version only goes up, "
            f"so set it to {last} (same wording) or {last + 1} (new wording)."
        )
    if q.version in versions:
        if versions[q.version] == wording_hash(q):
            return ""
        return (
            f"{q.id}: the wording of v{q.version} changed; put it back, or set `version: "
            f"{q.version + 1}`, drop `measured`, run `{_LOCK} {q.id}` and grade on gold again."
        )
    if last and q.version != last + 1:
        return f"{q.id}: a version goes up by one, so set `version: {last + 1}`, not {q.version}."
    return f"{q.id}: v{q.version} is not in {RECORD}; run `{_LOCK} {q.id}` and commit the file."


def check(reg: Mapping[str, Question], record: Record) -> list[str]:
    """What the question files and the record disagree on."""
    out = []
    for qid, versions in sorted(record.items()):
        if qid not in reg:
            out.append(
                f"{qid}: {RECORD} has its wording but there is no {qid}.yml; restore the file (a "
                "question that ends gets `status: retired` and its file stays)."
            )
        gaps = sorted(set(range(min(versions), max(versions) + 1)) - set(versions))
        if gaps:
            out.append(f"{qid}: v{gaps[0]} was removed from {RECORD}; restore it from git.")
    for qid, q in sorted(reg.items()):
        if why := _problem(q, record.get(qid, {})):
            out.append(why)
    return out


def check_specs(reg: Mapping[str, Question], specs_dir: str | Path) -> list[str]:
    """A safety spec that bears a question's id carries that question's text, which the cascade
    sends: it must be the registry file's ``instructions``."""
    out = []
    for qid, q in sorted(reg.items()):
        path = Path(specs_dir) / f"{qid}.yml"
        if path.exists() and load_spec(path).question_set != (q.instructions,):
            out.append(
                f"{qid}: `question_set` in {path.name} differs from the question's `instructions`; "
                "make it that one text."
            )
    return out


def check_base(directory: str | Path, base: str) -> list[str]:
    """Every entry of the record at commit ``base`` must still be there, unchanged."""

    def git(*args: str) -> str:
        r = subprocess.run(
            ["git", "-C", str(directory), *args], capture_output=True, text=True, check=False
        )
        if r.returncode:
            raise WordingError(
                f"cannot read {RECORD} at {base}; run in a git checkout that has that commit."
            )
        return r.stdout

    if not git("ls-tree", base, "--", RECORD).strip():
        return []  # the base has no record yet
    old = _parse(git("show", f"{base}:./{RECORD}"), f"{RECORD} at {base}")
    now = read_record(directory) or {}
    return [
        f"{qid}: the entry for v{v} in {RECORD} was changed or removed since {base}; restore it "
        "(a new wording is a new version)."
        for qid, versions in sorted(old.items())
        for v, h in sorted(versions.items())
        if now.get(qid, {}).get(v) != h
    ]


def lock(directory: str | Path, reg: Mapping[str, Question]) -> list[str]:
    """Add the entry of every question in ``reg`` that has none; returns ``id vN`` of each.
    Writes nothing when any of them cannot be added."""
    record = read_record(directory) or {}
    added, refused = [], []
    for qid, q in sorted(reg.items()):
        versions = record.setdefault(qid, {})
        last = max(versions, default=0)
        if q.version not in versions and (not last or q.version == last + 1):
            versions[q.version] = wording_hash(q)
            added.append(f"{qid} v{q.version}")
        elif why := _problem(q, versions):
            refused.append(why)
    if refused:
        raise WordingError("\n".join(refused))
    if added:
        doc = {
            "generated_by": _LOCK,
            "questions": {
                qid: {str(v): h for v, h in sorted(vs.items())}
                for qid, vs in sorted(record.items())
            },
        }
        atomic_write_text(
            Path(directory) / RECORD, json.dumps(doc, indent=2) + "\n", new_file_mode=0o644
        )
    return added
