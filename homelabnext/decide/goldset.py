# SPDX-License-Identifier: Apache-2.0
"""Gold sets for decision questions (ADR-0055 decisions 3 and 5): frozen, hashed, kept apart.

A gold set is the operator-checked JSONL a question is graded on.  This module makes it
trustworthy and keeps it apart from training data:

* :func:`freeze` writes ``<file>.sha256`` (``sha256sum`` format) and refuses to overwrite one;
  :func:`verify` raises when the side file is missing or the file no longer matches it.
* :func:`overlap` lists the source keys two sets share; an evaluation against a training pool
  refuses any.
* :func:`stratified_sample` draws a deterministic sample (hash ordering, never ``random``).
* :func:`to_sheet` and :func:`apply_sheet` turn a sample into a YAML sheet a person fills in and
  back into gold.  The sheet never shows a teacher's label, so it cannot anchor the person.

Where the files live is the caller's setting: ``HNX_DECIDE_DATA`` (see :func:`data_root`).  The
recommended value is the private overlay's ``lab/model-evals`` folder, one folder per question.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import safe_load
from homelabnext.swap.record import sha256_file

from .questions import Question

DATA_ENV = "HNX_DECIDE_DATA"
RECOMMENDED_DATA_DIR = "lab/model-evals"  # inside the private overlay; one folder per question
_SILVER_KEYS = ("label", "teacher")


class GoldError(ValueError):
    """A gold set is unfrozen, changed, overlaps training data, or a sheet is not valid."""


def data_root(env: Mapping[str, str] | None = None) -> Path | None:
    """The private data directory named by ``HNX_DECIDE_DATA``, or None when it is unset."""
    value = (env if env is not None else os.environ).get(DATA_ENV, "").strip()
    return Path(value) if value else None


def gold_path(q: Question, env: Mapping[str, str] | None = None) -> Path:
    """``$HNX_DECIDE_DATA/<eval_set.gold>``; refuses when the setting is missing."""
    root = data_root(env)
    if root is None:
        raise GoldError(
            f"set {DATA_ENV} to the private data directory (recommended: the overlay's "
            f"{RECOMMENDED_DATA_DIR}/), or pass --data"
        )
    return root / q.eval_set["gold"]


def file_sha256(path: str | Path) -> str:
    """Hex SHA-256 of a file's bytes."""
    return sha256_file(path).removeprefix("sha256:")


def _side(path: str | Path) -> Path:
    p = Path(path)
    return p.with_name(p.name + ".sha256")


def freeze(path: str | Path) -> Path:
    """Write ``<file>.sha256`` beside the gold set.  An existing side file is never replaced."""
    side = _side(path)
    if side.exists():
        raise GoldError(f"{side.name} already exists: a frozen gold set is never re-frozen")
    side.write_text(f"{file_sha256(path)}  {Path(path).name}\n", encoding="utf-8")
    return side


def verify(path: str | Path) -> str:
    """The file's hash, if it matches its side file; raises when unfrozen or changed."""
    side = _side(path)
    if not side.is_file():
        raise GoldError(f"{Path(path).name} is not frozen (no {side.name}); run `freeze` first")
    parts = side.read_text(encoding="utf-8").split()
    recorded = parts[0] if parts else ""
    actual = file_sha256(path)
    if recorded != actual:
        raise GoldError(f"{Path(path).name} changed since it was frozen ({side.name} differs)")
    return actual


def source_key(item: Mapping[str, Any]) -> str:
    """What identifies the underlying record: ``source`` when present, else ``id``."""
    return str(item["source"] if item.get("source") else item["id"])


def overlap(gold_items: Iterable[Mapping], pool_items: Iterable[Mapping]) -> list[str]:
    """Source keys present in both sets, sorted."""
    return sorted({source_key(i) for i in gold_items} & {source_key(i) for i in pool_items})


def stratified_sample(items: Iterable[dict], by: str, per_stratum: int, seed: int) -> list[dict]:
    """Up to ``per_stratum`` items for each value of ``by``, chosen by a hash of the seed and the
    source key, so the same input gives the same sample on every machine."""
    groups: dict[str, list[dict]] = {}
    for it in items:
        groups.setdefault(str(it.get(by)), []).append(it)
    out: list[dict] = []
    for stratum in sorted(groups):
        ranked = sorted(
            groups[stratum],
            key=lambda i: hashlib.sha256(f"{seed}:{source_key(i)}".encode()).hexdigest(),
        )
        out.extend(ranked[: max(0, per_stratum)])
    return out


def _reads_as(state: Any) -> str:
    """The text a person reads for an item: what the model sees, nothing else."""
    if isinstance(state, str):
        return state
    if isinstance(state, dict) and isinstance(state.get("body"), str):
        return state["body"]
    return json.dumps(state, ensure_ascii=False, sort_keys=True)


def to_sheet(q: Question, items: Iterable[dict]) -> str:
    """A YAML sheet: one entry per item with ``id``, ``text``, an empty ``gold`` and
    ``checked: false``.  A teacher's or heuristic label is never shown."""
    rows = [
        {"id": str(it["id"]), "text": _reads_as(it["state"]), "gold": "", "checked": False}
        for it in items
    ]
    head = (
        f"# Gold sheet for question {q.id} v{q.version}.\n"
        f"# Set gold to one of: {', '.join(q.label_ids)}, then checked: true.\n"
        "# A row left unchecked is not gold.\n"
    )
    body = yaml.safe_dump(
        {"question": q.id, "version": q.version, "items": rows},
        sort_keys=False,
        allow_unicode=True,
        width=100,
    )
    return head + body


def apply_sheet(q: Question, items: Iterable[dict], sheet: str) -> list[dict]:
    """Gold items from a filled sheet: only ``checked: true`` rows with a valid label.  The
    teacher's and silver labels are dropped from the result."""
    doc = safe_load(sheet)
    if not isinstance(doc, dict) or doc.get("question") != q.id:
        raise GoldError(f"the sheet is not for question {q.id}")
    if doc.get("version") != q.version:
        raise GoldError(f"the sheet is for version {doc.get('version')}, not v{q.version}")
    rows = doc.get("items")
    if not isinstance(rows, list):
        raise GoldError("the sheet has no items list")
    by_id = {str(it["id"]): it for it in items}
    out: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        rid = str(row.get("id")) if isinstance(row, dict) else ""
        if rid not in by_id:
            raise GoldError(f"sheet row {rid!r} is not an item of the sample")
        if rid in seen:
            raise GoldError(f"sheet row {rid!r} appears twice")
        seen.add(rid)
        if row.get("checked") is not True:
            continue
        label = row.get("gold")
        if label not in q.label_ids:
            raise GoldError(f"sheet row {rid!r}: {label!r} is not a label of {q.id}")
        item = {k: v for k, v in by_id[rid].items() if k not in _SILVER_KEYS}
        item["gold"] = label
        out.append(item)
    return out
