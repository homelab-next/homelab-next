# SPDX-License-Identifier: Apache-2.0
"""Open-format, leave-the-product exports for core capability fakes (ADR-0040 decision 6,
ADR-0008 decision 1).

An open-format export is the *leave the product* hook: a tree in a format the next product can
read, beside the database dump that restores the same product (ADR-0042 decision 2).  Each
adapter here wraps a slot's in-tree fake and is that slot's optional ``*Portability`` protocol
(feature ``portable``): the slot's own suite checks it, and the ``migration`` suite's shape of it
is the same.  The secrets one is beside its fake (``secret_store.PortableSecretStore``).

The dump is always a tree under an empty directory plus the draft ``platform/export_manifest``
1.0 the ``homelabnext.modules.importcheck`` library writes; a reader is held to that manifest
exactly, so an exporter never writes what its peer must refuse (hard links, special files,
traversal paths).  ``import_`` delegates to the library, then atomically replaces the fake's
state when every file verified, so a refused import never leaves half the data behind.

The adapters are the leave-the-product analogue of IRIS/OpenProject JSON (cases, projects) and
of the records lane layout (records).  MISP/Synapse STIX (threat-intel, cti-graph,
ioc-enrichment) adds the ``stix`` format with ADR-0049, which is the ADR that registers those
slots; it is out of scope here.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import shutil
from collections.abc import Iterator, Mapping
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from conformance.fakes.case_store import FakeCaseStore
from conformance.fakes.portable_defects import (
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
)
from conformance.fakes.project_store import FakeProjectStore
from conformance.fakes.records_target import FakeRecordsTarget
from conformance.protocols.cases import Alert, Case
from conformance.protocols.migration import ImportRefused, Limits
from homelabnext.modules.importcheck import (
    build_manifest,
    check_manifest,
    copy_tree,
    read_tree,
)
from homelabnext.projects.store import item_of
from homelabnext.records.notes import ALL_LANES as _NOTE_DIRS
from homelabnext.records.notes import parse_note, validate_note

__all__ = [
    "DoublingCaseStore",
    "DoublingProjectStore",
    "DoublingRecordsTarget",
    "LostCaseStore",
    "LostProjectStore",
    "LostRecordsTarget",
    "PortableCaseStore",
    "PortableProjectStore",
    "PortableRecordsTarget",
    "RenamingRecordsTarget",
    "RenumberingCaseStore",
    "RenumberingProjectStore",
    "UnlinkingCaseStore",
    "UnlinkingProjectStore",
    "UnlinkingRecordsTarget",
]


def _canonical_json(value: Any) -> bytes:
    """Canonical JSON for a round-trip-stable export: sorted keys, no spaces, trailing newline."""
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _empty(dest: Path) -> Path:
    """The library's ``export`` contract: ``dest`` exists and is empty."""
    dest = Path(dest)
    if not dest.is_dir():
        raise ValueError(f"export: destination {dest} is not a directory")
    if any(dest.iterdir()):
        raise ValueError("export: destination is not empty")
    return dest


def _refuse_bad_manifest(manifest: Mapping[str, Any], slot: str, fmt: str) -> None:
    """The library's checks that run before the tree is touched (declared format, totals, paths)
    so a refused import never changes anything, as the Migratable MUST requires."""
    problems = check_manifest(manifest, slot=slot, formats=(fmt,))
    if problems:
        raise ImportRefused(problems)


def _effective_limits(self_limits: Limits, caller: Limits | None) -> Limits:
    """``Migratable.import_`` MUST combine the caller's limits with the adapter's own."""
    return self_limits.tighten(caller) if caller is not None else self_limits


# the size limits every portable adapter exports and imports under
_TREE_LIMITS = Limits(max_files=10_000, max_bytes=1 << 26, max_file_bytes=1 << 22)


def _begin_export(adapter: Any, dest: Path, fmt: str) -> Path:
    """The head every adapter's ``export`` shares: the format is declared, ``dest`` is empty."""
    if fmt not in adapter.export_formats:
        raise ValueError(f"{adapter.slot} does not export {fmt!r}")
    return _empty(Path(dest))


def _stage(adapter: Any, src: Path, manifest: Mapping[str, Any], limits: Limits | None):
    """The head every tree adapter's ``import_`` shares: refuse a bad manifest before touching
    anything, then read every file into memory (a refusal leaves the adapter untouched)."""
    _refuse_bad_manifest(manifest, adapter.slot, adapter.export_formats[0])
    return read_tree(
        Path(src),
        manifest,
        _effective_limits(adapter._limits, limits),
        slot=adapter.slot,
        formats=adapter.export_formats,
    )


def _copy_regular_files(root: Path, dest: Path) -> None:
    """Byte-for-byte copy of every regular file under ``root`` into ``dest``.  Link and
    special-file entries are skipped (``build_manifest`` is then held to its own refusal rule
    over ``dest``, so an exporter never writes what its peer must refuse)."""
    root = Path(root).resolve()
    for top, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        rel_dir = os.path.relpath(top, root)
        for name in sorted(names):
            src = os.path.join(top, name)
            st = os.lstat(src)
            if st.st_mode & 0o170000 != 0o100000:  # regular file only
                continue
            if st.st_nlink != 1:
                continue
            target_dir = dest if rel_dir == "." else dest / rel_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            with open(src, "rb") as sh, open(target_dir / name, "wb") as dh:
                dh.write(sh.read())


class PortableCaseStore(FakeCaseStore):
    """Cases fake with IRIS-aligned JSONL export/import (``jsonl`` format), beside a
    product-level database dump.

    The leave-the-product shape: ``alerts.jsonl`` + ``cases.jsonl`` + ``meta.json`` (the id
    counter, so a fresh ``create_alert`` after an import does not collide with a restored id).
    The lane for next-product onboarding (IRIS cases, DFIR-IRIS templates) is JSON lines; a
    reader streams them in and recreates the records.  A ``markdown-tree`` export is left for a
    follow-up (`ADR-0040 decision 6`).

    Loss documented (ADR-0008 decision 4): the export is of the final alert states and the open
    dedup keys, so a de-duplicated alert history (every raw submission) is not recoverable from
    the dump.
    """

    features = frozenset({"portable"})
    disposable = True
    slot = "cases"
    export_formats = ("jsonl",)

    def __init__(self) -> None:
        super().__init__()
        self._limits = Limits(max_files=10_000, max_bytes=1 << 24, max_file_bytes=1 << 20)

    # -- export ----------------------------------------------------------------------------

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = _begin_export(self, dest, fmt)
        alerts = b"".join(
            _canonical_json(asdict(a)) for a in sorted(self._alerts.values(), key=lambda x: x.id)
        )
        cases = b"".join(
            _canonical_json(asdict(c)) for c in sorted(self._cases.values(), key=lambda x: x.id)
        )
        meta = _canonical_json({"id_counter": self._n, "dedup": dict(sorted(self._dedup.items()))})
        (dest / "alerts.jsonl").write_bytes(alerts)
        (dest / "cases.jsonl").write_bytes(cases)
        (dest / "meta.json").write_bytes(meta)
        return build_manifest(dest, self.slot, fmt, self._limits)

    # -- import ----------------------------------------------------------------------------

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        staged = _stage(self, src, manifest, limits)
        _require_files(staged, {"alerts.jsonl", "cases.jsonl", "meta.json"})
        with _parsing("cases"):
            alerts = {a["id"]: _mkalert(a) for a in _parse_jsonl(staged["alerts.jsonl"])}
            cases = {c["id"]: _mkcase(c) for c in _parse_jsonl(staged["cases.jsonl"])}
            meta = json.loads(staged["meta.json"].decode("utf-8"))
            dedup, counter = dict(meta["dedup"]), int(meta["id_counter"])
        # swap state after everything parses
        self._alerts, self._cases, self._dedup, self._n = alerts, cases, dedup, counter
        return len(manifest["files"])


@contextlib.contextmanager
def _parsing(what: str) -> Iterator[None]:
    """Whatever goes wrong while reading an export is a refusal, raised before anything changes;
    the parser's own message, which may quote the file, is dropped."""
    problem = ""
    try:
        yield
    except Exception:
        problem = f"the export does not hold {what}"
    if problem:
        raise ImportRefused([problem])


def _require_files(staged: Mapping[str, bytes], names: set[str]) -> None:
    if set(staged) != names:
        raise ImportRefused([f"the export is the files {', '.join(sorted(names))}"])


def _check_notes(tree: Path) -> None:
    """Every file of a records export is a valid note in one of the lanes, or the decision
    record the decider leaves beside a decided one."""
    with _parsing("records"):
        for path in tree.rglob("*"):
            if path.is_file():
                assert path.parent.relative_to(tree).as_posix() in _NOTE_DIRS
                text = path.read_bytes().decode("utf-8").replace("\r\n", "\n")
                if path.name.endswith(".md.decision.json"):
                    assert isinstance(json.loads(text), dict)
                else:
                    validate_note(parse_note(text)[0])


def _parse_jsonl(body: bytes) -> list[dict]:
    if not body:
        return []
    return [json.loads(line) for line in body.decode("utf-8").splitlines() if line.strip()]


def _mkalert(d: dict) -> Alert:
    return Alert(
        id=d["id"],
        source=d["source"],
        title=d["title"],
        severity=d["severity"],
        status=d["status"],
        count=d.get("count", 1),
        case_id=d.get("case_id"),
        reason=d.get("reason"),
    )


def _mkcase(d: dict) -> Case:
    return Case(
        id=d["id"],
        title=d["title"],
        status=d["status"],
        alert_ids=tuple(d.get("alert_ids", ())),
        notes=tuple(tuple(n) for n in d.get("notes", ())),
        resolution=d.get("resolution"),
        extra=dict(d.get("extra", {})),
    )


class PortableProjectStore(FakeProjectStore):
    """Projects fake with ``object-tree`` export/import.

    Leave-the-product shape: ``items/<uid>.json`` (one file per work item) + ``meta.json``.
    The library's ``MemoryBackend`` holds the canonical dict representation
    (``homelabnext.projects.store.doc_of``), and ``_backend._docs`` is reassigned atomically
    after every file parsed.

    Loss documented: the change feed's cursor (``changes_since``) is in-process and does not
    survive the export; a consumer must re-snapshot after a restore.
    """

    features = frozenset({"portable"})
    disposable = True
    slot = "projects"
    export_formats = ("object-tree",)
    _limits = _TREE_LIMITS

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = _begin_export(self, dest, fmt)
        items_dir = dest / "items"
        items_dir.mkdir()
        for uid, doc in sorted(self.backend._docs.items()):
            (items_dir / f"{uid}.json").write_bytes(_canonical_json(doc))
        meta = {"schema": "homelabnext.projects/1", "uid_count": len(self.backend._docs)}
        (dest / "meta.json").write_bytes(_canonical_json(meta))
        return build_manifest(dest, self.slot, fmt, self._limits)

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        staged = _stage(self, src, manifest, limits)
        docs: dict[str, dict] = {}
        with _parsing("work items"):
            meta = json.loads(staged["meta.json"].decode("utf-8"))
            assert meta["schema"] == "homelabnext.projects/1"
            for path, body in staged.items():
                if path == "meta.json":
                    continue
                doc = json.loads(body.decode("utf-8"))
                assert path == f"items/{item_of(doc).uid}.json"
                docs[doc["uid"]] = doc
            assert len(docs) == meta["uid_count"]
        # atomic swap; the change journal is of the replaced data, so its cursors end
        self.backend._docs = docs
        self.backend._journal = []
        return len(manifest["files"])


class PortableRecordsTarget(FakeRecordsTarget):
    """Records fake with ``markdown-tree`` export/import: a byte-for-byte copy of the lane
    layout (``inbox/``, ``decided/approved/``, ``decided/denied/``, ``decided/completed/``) plus
    the manifest.

    Leave-the-product shape: the lane tree is the natural interchange; a successor records
    product onboards by walking the same directory.  A round-trip wipes and copies back under
    ``homelabnext.modules.importcheck.copy_tree``, so a refused import never leaves the live
    tree half-rewritten.
    """

    features = frozenset({"portable"})
    disposable = True
    slot = "records"
    export_formats = ("markdown-tree",)
    _limits = _TREE_LIMITS

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = _begin_export(self, dest, fmt)
        # Walk the live records tree; ``build_manifest`` below refuses any symbolic link or
        # special file it finds, so an exporter never writes what its peer must refuse.
        _copy_regular_files(self._dir, dest)
        return build_manifest(dest, self.slot, fmt, self._limits)

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        _refuse_bad_manifest(manifest, self.slot, self.export_formats[0])
        # Stage into a verified copy beside the live tree; swap only when every file verified.
        staging = self._dir.parent / f".{self._dir.name}.staging"
        if staging.exists():
            shutil.rmtree(staging)
        n = copy_tree(
            Path(src),
            manifest,
            staging,
            _effective_limits(self._limits, limits),
            slot=self.slot,
            formats=self.export_formats,
        )
        try:
            _check_notes(staging)
        except ImportRefused:
            shutil.rmtree(staging)
            raise
        # Replace the live tree. The library's own atomic-copy guarantees nothing was partial.
        old = self._dir.parent / f".{self._dir.name}.old"
        if old.exists():
            shutil.rmtree(old)
        self._dir.rename(old)
        try:
            staging.rename(self._dir)
        except Exception:
            # best-effort rollback
            old.rename(self._dir)
            raise
        shutil.rmtree(old, ignore_errors=True)
        # Re-init the agent/reader/decider over the new tree (they hold only self._dir, so new
        # instances are enough).
        from datetime import UTC, datetime

        from homelabnext.records.agent import Records, RecordsReader
        from homelabnext.records.decider import Decider, init_tree

        init_tree(self._dir)
        clock = lambda: datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)  # noqa: E731
        self._agent = Records(self._dir, clock)
        self._reader = RecordsReader(self._dir)
        self._decider = Decider(self._dir, decided_by="operator", clock=clock)
        return n


class LostCaseStore(PortableCaseStore):
    """Defect: the export leaves the newest alert out."""

    def export(self, dest, fmt):
        held = dict(self._alerts)
        self._alerts.pop(max(self._alerts), None)
        try:
            return super().export(dest, fmt)
        finally:
            self._alerts = held


class RenumberingCaseStore(PortableCaseStore):
    """Defect: imported alerts get new ids."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        self._alerts = {f"{i}-new": replace(a, id=f"{i}-new") for i, a in self._alerts.items()}
        return count


class UnlinkingCaseStore(PortableCaseStore):
    """Defect: imported cases forget their alerts."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        self._cases = {i: replace(c, alert_ids=()) for i, c in self._cases.items()}
        return count


class DoublingCaseStore(PortableCaseStore):
    """Defect: an import keeps what was there and adds the imported records beside it."""

    def import_(self, src, manifest, limits=None):
        held = dict(self._alerts)
        count = super().import_(src, manifest, limits)
        again = {
            f"{i}-again": replace(a, id=f"{i}-again") for i, a in self._alerts.items() if i in held
        }
        self._alerts.update(again)
        return count


class LostProjectStore(PortableProjectStore):
    """Defect: the export leaves the newest item out."""

    def export(self, dest, fmt):
        held = dict(self.backend._docs)
        self.backend._docs.pop(max(self.backend._docs), None)
        try:
            return super().export(dest, fmt)
        finally:
            self.backend._docs = held


class RenumberingProjectStore(PortableProjectStore):
    """Defect: imported items get new uids."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        docs = {f"{u[:-1]}{'0' if u[-1] != '0' else '1'}": d for u, d in self.backend._docs.items()}
        self.backend._docs = {u: {**d, "uid": u} for u, d in docs.items()}
        return count


class UnlinkingProjectStore(PortableProjectStore):
    """Defect: imported items lose their links."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        self.backend._docs = {u: {**d, "links": []} for u, d in self.backend._docs.items()}
        return count


class DoublingProjectStore(PortableProjectStore):
    """Defect: an import of items already held adds a copy of each."""

    def import_(self, src, manifest, limits=None):
        held = set(self.backend._docs)
        count = super().import_(src, manifest, limits)
        for uid, doc in list(self.backend._docs.items()):
            if uid in held:
                copy = f"ffffffff{uid[8:]}"
                self.backend._docs[copy] = {**doc, "uid": copy, "external_key": None}
        return count


class LostRecordsTarget(PortableRecordsTarget):
    """Defect: the export leaves one note out."""

    def export(self, dest, fmt):
        manifest = super().export(dest, fmt)
        note = next(f["path"] for f in manifest["files"] if f["path"].endswith(".md"))
        (Path(dest) / note).unlink()
        return build_manifest(dest, self.slot, fmt, self._limits)


class RenamingRecordsTarget(PortableRecordsTarget):
    """Defect: imported notes get new names."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        for note in list(self._dir.rglob("*.md")):
            note.rename(note.with_name(f"{note.stem}-imported.md"))
        return count


class UnlinkingRecordsTarget(PortableRecordsTarget):
    """Defect: an imported completion request forgets the notes it names."""

    def import_(self, src, manifest, limits=None):
        count = super().import_(src, manifest, limits)
        for note in self._dir.rglob("*.md"):
            text = note.read_text(encoding="utf-8")
            note.write_text(text.replace("decided/approved/", "decided/denied/"), encoding="utf-8")
        return count


class DoublingRecordsTarget(PortableRecordsTarget):
    """Defect: an import keeps what was there beside what it brings."""

    def import_(self, src, manifest, limits=None):
        held = {p: p.read_bytes() for p in self._dir.rglob("*.md")}
        count = super().import_(src, manifest, limits)
        for path, body in held.items():
            path.with_name(f"{path.stem}-again.md").write_bytes(body)
        return count


# Deterministic seed data for round-trip tests (and the migration suite's own factory): a fresh
# instance exports the same tree every time, so an export/import/export round-trip has a
# fixed point.


def _seed_cases(store: PortableCaseStore) -> PortableCaseStore:
    a1 = store.create_alert("brute-force", "ssh login flood", "high", dedup_key="src=host-a")
    a2 = store.create_alert("exposure", "unencrypted bucket", "medium")
    c = store.promote(a1.id, title="investigate brute force")
    store.add_note(c.id, "analyst", "triage started")
    store.dismiss(a2.id, "known scanner")
    return store


def _seed_projects(store: PortableProjectStore) -> PortableProjectStore:
    p = store.create("project", "ship open-format exports", external_key="PRJ-EXPORTS")
    s1 = store.create("step", "write adapters", project=p.uid)
    store.create("step", "round-trip test", project=p.uid)
    store.close(s1.uid, result="adapters landed")
    return store


def _seed_records(store: PortableRecordsTarget) -> PortableRecordsTarget:
    base = {
        "type": "proposal",
        "requesting_agent": "profile:triage",
        "risk": "low",
        "rollback": "Revert the setting",
    }
    name = store.propose({**base, "title": "wire portable exports"}, body="scope this M\n")
    store.approve(name)
    name2 = store.propose({**base, "title": "wire portable cases"}, body="json lanes\n")
    store.deny(name2, reason="duplicate")
    return store


#: factories named by slot — the round-trip test parameterises over this map.
PORTABLE_FACTORIES = {
    "cases": lambda: _seed_cases(PortableCaseStore()),
    "projects": lambda: _seed_projects(PortableProjectStore()),
    "records": lambda: _seed_records(PortableRecordsTarget()),
}


class _CaseState:
    def _state(self):
        return dict(self._alerts), dict(self._cases), dict(self._dedup), self._n

    def _set(self, state):
        a, c, d, self._n = state
        self._alerts, self._cases, self._dedup = dict(a), dict(c), dict(d)

    def _keep(self, held, new):
        alerts = {k: held[0].get(k, v) for k, v in new[0].items()}
        cases = {k: held[1].get(k, v) for k, v in new[1].items()}
        return alerts, cases, new[2], new[3]


class _ProjectState:
    def _state(self):
        return copy.deepcopy(self.backend._docs)

    def _set(self, state):
        self.backend._docs = copy.deepcopy(state)

    def _keep(self, held, new):
        return {k: held.get(k, v) for k, v in new.items()}


class _RecordState:
    def _state(self):
        root = Path(self._dir)
        return {
            p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()
        }

    def _set(self, state):
        root = Path(self._dir)
        for rel in self._state():
            (root / rel).unlink()
        for rel, body in state.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(body)

    def _keep(self, held, new):
        by_name = {rel.rsplit("/", 1)[-1]: (rel, body) for rel, body in held.items()}
        return dict(by_name.get(rel.rsplit("/", 1)[-1], (rel, body)) for rel, body in new.items())


class MemoryCaseStore(ImportsFromMemory, _CaseState, PortableCaseStore):
    pass


class KeepingCaseStore(KeepsHeldRecords, _CaseState, PortableCaseStore):
    pass


class HalfCaseStore(ImportsBeforeRefusing, _CaseState, PortableCaseStore):
    pass


class SlotlessCaseStore(IgnoresTheSlot, PortableCaseStore):
    pass


class ForgettingCaseStore(PortableCaseStore):
    """Defect: the open dedup keys are not imported."""

    def import_(self, src, manifest, limits=None):
        n = super().import_(src, manifest, limits)
        self._dedup = {}
        return n


class MemoryProjectStore(ImportsFromMemory, _ProjectState, PortableProjectStore):
    pass


class KeepingProjectStore(KeepsHeldRecords, _ProjectState, PortableProjectStore):
    pass


class HalfProjectStore(ImportsBeforeRefusing, _ProjectState, PortableProjectStore):
    pass


class SlotlessProjectStore(IgnoresTheSlot, PortableProjectStore):
    pass


class MemoryRecordsTarget(ImportsFromMemory, _RecordState, PortableRecordsTarget):
    pass


class KeepingRecordsTarget(KeepsHeldRecords, _RecordState, PortableRecordsTarget):
    pass


class HalfRecordsTarget(ImportsBeforeRefusing, _RecordState, PortableRecordsTarget):
    pass


class SlotlessRecordsTarget(IgnoresTheSlot, PortableRecordsTarget):
    pass
