# SPDX-License-Identifier: Apache-2.0
"""The export/import checks never write into a store that holds something, and the portable fakes
refuse a malformed export without changing anything."""

from __future__ import annotations

import pytest

from conformance.fakes import portable
from conformance.fakes.secret_store import PortableSecretStore
from conformance.suites.records import _note
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest


def _case(s):
    s.create_alert("elsewhere", "not the check's", "high")
    return lambda: {a.id: a for a in s.list_alerts()}


def _project(s):
    s.create("task", "not the check's")
    return lambda: {i.uid: i for i in s.list()}


def _record(s):
    s.propose(_note(), "keep me\n")
    return lambda: {n: s.read("inbox", n) for n in s.list("inbox")}


def _secret(s):
    s.put("keep/me", {"k": "not the check's"})
    return lambda: {p: (s.get(p).version, dict(s.get(p).data)) for p in s.list("")}


FOREIGN = {
    "cases": (portable.PortableCaseStore, _case),
    "projects": (portable.PortableProjectStore, _project),
    "records": (portable.PortableRecordsTarget, _record),
    "secrets": (PortableSecretStore, _secret),
}


def _portable_checks(suite):
    return [s.id for s in suite.specs if "portable" in s.requires]


@pytest.mark.parametrize("import_raises", [False, True])
@pytest.mark.parametrize("capability", sorted(FOREIGN))
def test_a_store_that_holds_a_record_is_not_written_by_the_portable_checks(
    capability, import_raises
):
    kind, put = FOREIGN[capability]

    class Store(kind):
        def close(self):  # one store for every check, as a standing target is
            pass

        def import_(self, *args, **kw):
            if import_raises:
                raise RuntimeError("the import broke")
            return super().import_(*args, **kw)

    store = Store()
    held = put(store)
    before = held()
    suite = load_suite(capability)
    ids = _portable_checks(suite)
    results = run_checks(suite, lambda: store, features=store.features, only=ids)
    assert [r.status for r in results] == ["fail"] * len(ids)
    assert all("not proved" in r.evidence for r in results), [r.evidence for r in results]
    assert held() == before, "a check wrote into a store that held something"
    # the whole suite: the other checks add records of their own, and the foreign one stays
    run_checks(suite, lambda: store, features=store.features)
    after = held()
    assert all(after[k] == v for k, v in before.items()), "the foreign record changed"


@pytest.mark.parametrize("capability", sorted(FOREIGN))
def test_a_store_that_does_not_say_it_may_be_wiped_is_not_written(capability):
    """Nothing the contract lists is in it, and still it may hold something: a case store with a
    case and no alert, a secret store that hides a path."""
    kind, _ = FOREIGN[capability]
    calls = []

    class Store(kind):
        disposable = False

        def import_(self, *args, **kw):
            calls.append("import_")

        def export(self, *args, **kw):
            calls.append("export")

    store = Store()
    suite = load_suite(capability)
    results = run_checks(
        suite, lambda: store, features=store.features, only=_portable_checks(suite)
    )
    assert results and all(r.status == "fail" for r in results)
    assert all("may be wiped" in r.evidence for r in results), [r.evidence for r in results]
    assert calls == [] and _portable_empty(capability)(store)


def _portable_empty(capability):
    return {
        "cases": lambda s: not s.list_alerts(),
        "projects": lambda s: not s.list(),
        "records": lambda s: not s.list("inbox"),
        "secrets": lambda s: not s.list(""),
    }[capability]


@pytest.mark.parametrize("capability", sorted(FOREIGN))
def test_a_target_with_one_store_does_not_prove_the_second(capability):
    kind, _ = FOREIGN[capability]
    store = kind()
    (res,) = run_checks(
        load_suite(capability),
        lambda: store,
        features=store.features,
        only=["import-restores-into-a-second-store"],
    )
    assert res.status == "fail" and "not proved" in res.evidence, res


def _filled(kind, put, dest):
    store = kind()
    held = put(store)
    extra = {}
    if hasattr(store, "export_recipient"):
        extra["recipient"] = store.export_recipient()
    store.export(dest, store.export_formats[0], **extra)
    return store, held


# a records export has no index beside its manifest, so a note left out of both cannot be seen
@pytest.mark.parametrize(
    ("capability", "name", "damage"),
    [
        (capability, name, damage)
        for capability, name in (
            ("cases", "alerts.jsonl"),
            ("cases", "cases.jsonl"),
            ("cases", "meta.json"),
            ("projects", "items/*.json"),
            ("projects", "meta.json"),
            ("records", "inbox/*.md"),
        )
        for damage in ("malformed", "missing")
        if (capability, damage) != ("records", "missing")
    ],
)
def test_a_damaged_export_is_refused_and_changes_nothing(tmp_path, capability, name, damage):
    kind, put = FOREIGN[capability]
    store, held = _filled(kind, put, tmp_path)
    before = held()
    (path,) = tmp_path.glob(name)
    if damage == "malformed":
        path.write_bytes(b"{not json\n")
    else:
        path.unlink()
    # a manifest that matches the damaged tree: the adapter itself has to refuse it
    manifest = build_manifest(tmp_path, store.slot, store.export_formats[0])
    with pytest.raises(ImportRefused):
        store.import_(tmp_path, manifest)
    assert held() == before


@pytest.mark.parametrize("capability", sorted(FOREIGN))
def test_a_file_the_manifest_lists_and_the_export_lacks_is_refused(tmp_path, capability):
    kind, put = FOREIGN[capability]
    store, held = _filled(kind, put, tmp_path)
    before = held()
    manifest = build_manifest(tmp_path, store.slot, store.export_formats[0])
    (tmp_path / manifest["files"][0]["path"]).unlink()
    with pytest.raises(ImportRefused):
        store.import_(tmp_path, manifest)
    assert held() == before
