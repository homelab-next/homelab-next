# SPDX-License-Identifier: Apache-2.0
"""Who in this repository names a major of a contract (ADR-0041 decision 6).

A removed major needs none left.  The sources are the module manifests (a ``requires``, a
``prefers``, the same of a ``kind: core`` module, and a claim) and the bindings of the target
files.  Nothing else asks for a contract version: a site binds providers without versions, and
:func:`homelabnext.modules.claims.meets` is only given what a manifest says.

A version is ``MAJOR.MINOR`` and is met by the same major alone, so it names exactly one.  What
cannot be read, and a claim or binding that should say a version and does not, counts.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext._yaml import safe_load
from homelabnext.modules.claims import capability_of, claimed

from .matrix import MANIFEST_GLOBS, TARGET_GLOBS
from .versions import parse

__all__ = ["Consumer", "consumers"]


@dataclass(frozen=True, order=True)
class Consumer:
    path: str  # relative to the root
    kind: str  # requires, prefers, core requires, core prefers, claim, target claim, unreadable
    version: str  # as written; "" when none is


def _manifest(doc: Any, capability: str) -> Iterator[tuple[str, str]]:
    core = "core " if doc.get("kind") == "core" else ""
    for relation in ("requires", "prefers"):
        for ask in (doc.get(relation) or {}).get("capabilities") or []:
            slot = str(ask.get("cap", "")).removeprefix("cap:")
            if capability_of(slot) == capability and not ask.get("provisional"):
                yield core + relation, str(ask.get("version") or "")
    for slot in (doc.get("provides") or {}).get("slots") or {}:
        if capability_of(slot) == capability:
            yield from (("claim", str(v)) for v in claimed(doc, slot))


def _target(doc: Any, capability: str) -> Iterator[tuple[str, str]]:
    binding = doc["capabilities"].get(capability)
    if binding is None:
        return
    if "versions" in binding:
        yield from (("target claim", str(v)) for v in binding["versions"])
    elif not ("builtin" in binding or "fake" in binding):
        yield "target claim", ""


def _names(version: str, major: int) -> bool:
    try:
        return parse(version, contract=True)[0] == major
    except ValueError:
        return True


def consumers(root: str | Path, capability: str, major: int) -> list[Consumer]:
    """Every place under ``root`` that names ``major`` of ``capability``'s contract."""
    base = Path(root)
    out: set[Consumer] = set()
    for globs, read in (
        ((*MANIFEST_GLOBS, "examples/**/module.yml"), _manifest),
        (TARGET_GLOBS, _target),
    ):
        for path in {p for g in globs for p in base.glob(g)}:
            rel = path.relative_to(base).as_posix()
            try:
                found = list(read(safe_load(path.read_text(encoding="utf-8")) or {}, capability))
            except Exception:  # in doubt it is a consumer
                out.add(Consumer(rel, "unreadable", ""))
                continue
            out |= {Consumer(rel, kind, v) for kind, v in found if _names(v, major)}
    return sorted(out)
