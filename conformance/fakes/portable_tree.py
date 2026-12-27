# SPDX-License-Identifier: Apache-2.0
"""What the portable fakes share (ADR-0040 decision 6), with no slot's code in it, so that one
slot's fake does not reach another's.

The head of every ``export`` and ``import_``, a base class for a store that writes its state as a
tree, and the defects that are about that state (``portable_defects`` holds the others).  A store
gives ``_write(dest)`` (all it holds, as files), ``_load(staged)`` (the files read back, raising on
anything else) and ``_apply(loaded)`` (replace what it holds, at once); the defects also use
``_state()``, ``_set(state)``, ``_lose(state)``, ``_rekey(state)``, ``_strip(state)`` and
``_double(held, new)``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from conformance.protocols.migration import ImportRefused, Limits
from homelabnext.modules.importcheck import build_manifest, check_manifest, read_tree

#: the size limits every portable adapter exports and imports under
TREE_LIMITS = Limits(max_files=10_000, max_bytes=1 << 26, max_file_bytes=1 << 22)


def canonical_json(value: Any) -> bytes:
    """Canonical JSON for a round-trip-stable export: sorted keys, no spaces, trailing newline."""
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def json_lines(body: bytes) -> list[Any]:
    return [json.loads(line) for line in body.decode("utf-8").split("\n") if line]


def begin_export(adapter: Any, dest: Path, fmt: str) -> Path:
    """The head every adapter's ``export`` shares: the format is declared, ``dest`` exists and is
    empty."""
    if fmt not in adapter.export_formats:
        raise ValueError(f"{adapter.slot} does not export {fmt!r}")
    dest = Path(dest)
    if not dest.is_dir():
        raise ValueError(f"export: destination {dest} is not a directory")
    if any(dest.iterdir()):
        raise ValueError("export: destination is not empty")
    return dest


def refuse_bad_manifest(manifest: Mapping[str, Any], slot: str, fmt: str) -> None:
    """The library's checks that run before the tree is touched (declared format, totals, paths)
    so a refused import never changes anything, as the Migratable MUST requires."""
    problems = check_manifest(manifest, slot=slot, formats=(fmt,))
    if problems:
        raise ImportRefused(problems)


def stage(adapter: Any, src: Path, manifest: Mapping[str, Any], limits: Limits | None):
    """The head every tree adapter's ``import_`` shares: refuse a bad manifest before touching
    anything, then read every file into memory under the adapter's limits and the caller's."""
    refuse_bad_manifest(manifest, adapter.slot, adapter.export_formats[0])
    return read_tree(
        Path(src),
        manifest,
        adapter._limits.tighten(limits),
        slot=adapter.slot,
        formats=adapter.export_formats,
    )


def parsed(what: str, load: Callable[[], Any]) -> Any:
    """``load()``: whatever goes wrong while reading an export is a refusal, raised before anything
    changes.  It is raised outside the ``except`` block, so it chains nothing: a parser's error
    carries the document it was reading, which for a sealed slot is the clear export.  (A context
    manager cannot do this: what it raises is chained to what it caught.)"""
    problem = ""
    try:
        return load()
    except Exception:
        problem = f"the export does not hold {what}"
    raise ImportRefused([problem])


class TreePortable:
    disposable = True
    _limits = TREE_LIMITS
    slot: str
    export_formats: tuple[str, ...]

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = begin_export(self, dest, fmt)
        self._write(dest)
        return build_manifest(dest, self.slot, fmt, self._limits)

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        staged = stage(self, src, manifest, limits)
        loaded = parsed(self.slot, lambda: self._load(staged))
        self._apply(loaded)
        return len(manifest["files"])


class LosesARecord:
    """Defect: the export leaves one record out."""

    def export(self, dest, fmt, **kw):
        held = self._state()
        self._set(self._lose(self._state()))
        try:
            return super().export(dest, fmt, **kw)
        finally:
            self._set(held)


class ChangesIds:
    """Defect: imported records are known by other names."""

    def import_(self, src, manifest, limits=None):
        n = super().import_(src, manifest, limits)
        self._set(self._rekey(self._state()))
        return n


class DropsDetail:
    """Defect: imported records arrive without part of what they held."""

    def import_(self, src, manifest, limits=None):
        n = super().import_(src, manifest, limits)
        self._set(self._strip(self._state()))
        return n


class DoublesHeldRecords:
    """Defect: an import of records already held adds a copy of each."""

    def import_(self, src, manifest, limits=None):
        held = self._state()
        n = super().import_(src, manifest, limits)
        self._set(self._double(held, self._state()))
        return n
