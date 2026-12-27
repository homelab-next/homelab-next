# SPDX-License-Identifier: Apache-2.0
"""A profile that does not opt in to memory consolidation (ADR-0050 decision 1) behaves as it did
before the contracts and the store of it: the same compiled profile, pack, prompt text, log
records, entries, write results and reads.  ``fixtures/memory_optout_before.json`` was written by
the code before that change and is not regenerated."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from agent_support import item, labelled_pack, library, spec, uid, verified

from homelabnext.agent import compile_profile
from homelabnext.agent.memory import (
    FileBackend,
    InMemoryBackend,
    MemoryStore,
    memory_block_input,
)

BEFORE = Path(__file__).parent / "fixtures" / "memory_optout_before.json"
T0 = datetime(2026, 11, 6, 9, 0, tzinfo=UTC)


def scenario(backend):
    """Writes, a pack with a memory block, and reads of a profile without consolidation."""
    s = spec()
    s.update(memory_scopes=["analyst", "notes"], platform_scopes=["notes"])
    profile = verified(compile_profile(s, library()))
    clock = [T0]

    def tick():
        clock[0] += timedelta(minutes=1)
        return clock[0]

    store = MemoryStore(backend, now=tick)
    pack, digest = labelled_pack([item(1, "green")], profile=profile)

    def up(op, key, value=None, scope="analyst", sources=None):
        u = {"scope": scope, "op": op, "key": key}
        if value is not None:
            u["value"] = value
        if sources is not None:
            u["sources"] = sources
        return u

    def apply(*updates):
        return store.apply_updates(profile, list(updates), pack=pack, pack_hash=digest)

    results = [
        apply(up("add", "a", "one", sources=[uid(1)]), up("add", "b", "two")),
        apply(up("replace", "a", "three"), up("verify", "b", sources=[uid(1)])),
        apply(up("retire", "b")),
        apply(up("add", "b", "again")),
        store.apply_updates(profile, [up("add", "cursor", "x", scope="notes")], unchecked=True),
    ]
    block = memory_block_input(store, profile, ["analyst", "notes"])
    pack2, digest2 = labelled_pack([item(1, "green")], profile=profile, memory_block=block)
    return {
        "profile": profile.data(),
        "results": results,
        "stored": backend.load(profile["id"]),
        "block": block,
        "pack": pack2,
        "pack_hash": digest2,
        "read": store.read(profile, "analyst"),
        "history": store.history(profile, "analyst", "a"),
    }


@pytest.mark.parametrize("kind", ["memory", "file"])
def test_a_profile_that_does_not_opt_in_behaves_as_before(kind, tmp_path):
    backend = (
        InMemoryBackend()
        if kind == "memory"
        else FileBackend(tmp_path / "m.json", deny_path=tmp_path / "d.json")
    )
    got = json.loads(json.dumps(scenario(backend)))
    assert got == json.loads(BEFORE.read_text(encoding="utf-8"))
