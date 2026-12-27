# SPDX-License-Identifier: Apache-2.0
"""``detections`` fake: the reference engine over the shipped rules and fixtures."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path, PurePosixPath

from conformance.fakes.portable_defects import (
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
)
from conformance.fakes.portable_tree import (
    ChangesIds,
    DoublesHeldRecords,
    DropsDetail,
    LosesARecord,
    TreePortable,
    canonical_json,
)
from homelabnext.detections.fixtures import load_fixtures
from homelabnext.detections.runner import FakeGenericEngine
from homelabnext.detections.sigma import load_mapping, load_rules

DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "detections"


class FakeDetectionTarget:
    features = frozenset()

    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root else DEFAULT_ROOT
        mapping = self.root / "mappings" / "generic.yml"
        self.engine = FakeGenericEngine(load_mapping(mapping if mapping.exists() else None))


class _AlwaysFire:
    def matches(self, rule, event) -> bool:
        return True


class AlwaysFireDetectionTarget(FakeDetectionTarget):
    """Defect: the engine matches every event (a rule that cannot stay quiet)."""

    def __init__(self, root: Path | str | None = None) -> None:
        super().__init__(root)
        self.engine = _AlwaysFire()


#: what of a rules directory is the dataset
HELD = ("sigma", "fixtures", "mappings")


def held_files(root: Path) -> dict[str, bytes]:
    """Every file of the dataset under ``root``, by its relative path."""
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for top in HELD
        for p in sorted((root / top).rglob("*"))
        if p.is_file()
    }


def _write_files(root: Path, files: dict[str, bytes]) -> None:
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(body)


class PortableDetectionTarget(TreePortable, FakeDetectionTarget):
    """The detections fake over its own copy of the shipped rules, with ``sigma`` export/import:
    the rule files as they are, their fixtures and the field mapping."""

    features = frozenset({"portable"})
    slot = "detections"
    export_formats = ("sigma",)

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hnx-detections-")
        _write_files(Path(self._tmp.name), held_files(DEFAULT_ROOT))
        super().__init__(Path(self._tmp.name))

    def close(self) -> None:
        self._tmp.cleanup()

    def _write(self, dest):
        held = held_files(self.root)
        _write_files(dest, held)
        sizes = {rel: len(body) for rel, body in held.items()}
        (dest / "index.json").write_bytes(canonical_json({"files": sizes}))

    def _load(self, staged):
        staged = dict(staged)
        index = json.loads(staged.pop("index.json"))
        if index["files"] != {rel: len(body) for rel, body in staged.items()}:
            raise ValueError("the files are not those the index names")
        for rel in staged:
            if PurePosixPath(rel).parts[0] not in HELD:
                raise ValueError("a file outside the rules directory's three folders")
        with tempfile.TemporaryDirectory(prefix="hnx-detections-") as d:
            _write_files(Path(d), staged)
            for rule in load_rules(Path(d)):
                load_fixtures(Path(d), rule.slug)
            for mapping in sorted(Path(d, "mappings").glob("*.yml")):
                load_mapping(mapping)
        return dict(staged)

    def _apply(self, loaded):
        for top in HELD:
            shutil.rmtree(self.root / top, ignore_errors=True)
        _write_files(self.root, loaded)
        FakeDetectionTarget.__init__(self, self.root)  # the engine reads the new mapping

    # -- what the defects work on --------------------------------------------------------------

    def _state(self):
        return held_files(self.root)

    def _set(self, state):
        self._apply(state)

    def _keep(self, held, new):
        return {rel: held.get(rel, body) for rel, body in new.items()}

    def _lose(self, state):
        del state[max(r for r in state if r.startswith("sigma/"))]
        return state

    def _rekey(self, state):
        return {
            rel.removesuffix(".yml") + "-moved.yml" if rel.startswith("sigma/") else rel: body
            for rel, body in state.items()
        }

    def _strip(self, state):
        return {rel: body for rel, body in state.items() if not rel.startswith("fixtures/")}

    def _double(self, held, new):
        for rel in held:
            if rel.startswith("sigma/") and rel in new:
                new[rel.removesuffix(".yml") + "-again.yml"] = new[rel]
        return new


class LostDetectionTarget(LosesARecord, PortableDetectionTarget):
    pass


class RenamingDetectionTarget(ChangesIds, PortableDetectionTarget):
    pass


class FixturelessDetectionTarget(DropsDetail, PortableDetectionTarget):
    pass


class DoublingDetectionTarget(DoublesHeldRecords, PortableDetectionTarget):
    pass


class MemoryDetectionTarget(ImportsFromMemory, PortableDetectionTarget):
    pass


class KeepingDetectionTarget(KeepsHeldRecords, PortableDetectionTarget):
    pass


class HalfDetectionTarget(ImportsBeforeRefusing, PortableDetectionTarget):
    pass


class SlotlessDetectionTarget(IgnoresTheSlot, PortableDetectionTarget):
    pass
