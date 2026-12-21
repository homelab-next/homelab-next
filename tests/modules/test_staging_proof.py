# SPDX-License-Identifier: Apache-2.0
"""ADR-0008 decision 3 gate and the data.md exception table."""

from __future__ import annotations

from pathlib import Path

from homelabnext.modules import loader as ld
from homelabnext.modules import rules as mr

ROOT = Path(__file__).resolve().parents[2]


def _docs() -> dict[str, dict]:
    return {p.parent.name: ld.load_yaml(p) for p in sorted((ROOT / "modules").glob("*/module.yml"))}


def _doc(**ds_extra) -> dict:
    return {"id": "m", "data": [{"id": "d", **ds_extra}]}


def test_dataset_without_proof_is_refused() -> None:
    assert len(mr.staging_proof_problems(_doc(), {})) == 1


def test_dataset_with_proof_passes() -> None:
    proof = {"date": "2026-12-01", "evidence": "report"}
    assert mr.staging_proof_problems(_doc(staging_proof=proof), {}) == []


def test_allowlisted_module_passes_and_stateless_needs_nothing() -> None:
    assert mr.staging_proof_problems(_doc(), {"m": "reason"}) == []
    assert mr.staging_proof_problems({"id": "m"}, {}) == []


def test_allowlist_is_exact_no_stale_entries() -> None:
    allowed = ld._staging_proof_allowed()
    docs = _docs()
    assert allowed
    for mid in allowed:
        assert mid in docs, f"{mid}: allowlisted but not a module"
        assert any("staging_proof" not in d for d in docs[mid].get("data", [])), (
            f"{mid}: every dataset records a proof; remove it from the allowlist"
        )
    for mid, doc in docs.items():
        if any("staging_proof" not in d for d in doc.get("data", [])):
            assert mid in allowed, mid


def test_every_object_tree_dataset_is_a_documented_exception() -> None:
    page = (ROOT / "docs" / "modules" / "data.md").read_text()
    for mid, doc in _docs().items():
        for ds in doc.get("data", []):
            if ds["kind"] != "database" and ds["export"]["formats"] == ["object-tree"]:
                assert f"| {mid} | {ds['id']} |" in page, f"{mid}:{ds['id']} not in data.md"


def test_the_generator_itself_declares_staging_proof():
    """The field comes from the generator, so regenerating the schema keeps it."""
    from homelabnext.schemas.module_manifest import module_schema

    dataset = module_schema()["$defs"]["dataset"]
    proof = dataset["properties"]["staging_proof"]
    assert proof["required"] == ["date", "evidence"]
    assert "staging_proof" not in dataset.get("required", [])
