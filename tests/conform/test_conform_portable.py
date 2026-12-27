# SPDX-License-Identifier: Apache-2.0
"""The export/import checks never write into a store that holds something, and the portable fakes
refuse a malformed export without changing anything."""

from __future__ import annotations

import pytest

from conformance.fakes import portable
from conformance.fakes.detection_target import PortableDetectionTarget
from conformance.fakes.dns_zone import PortableDnsZone
from conformance.fakes.event_bus import PortableEventBus
from conformance.fakes.identity import PortableIdentityProvider
from conformance.fakes.object_store import PortableObjectStore
from conformance.fakes.orchestrator import PortableOrchestrator
from conformance.fakes.secret_store import PortableSecretStore
from conformance.suites._util import ip
from conformance.suites.detections import _write_rule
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


def _record_in_zone(s):
    s.add("keep.example.internal", "A", ip(1))
    return lambda: {r.name: r for r in s.records() if r.name.startswith("keep.")}


def _rule(s):
    _write_rule(s, "not-the-checks")
    rule = s.root / "sigma" / "zz-portable-check" / "not-the-checks.yml"
    return lambda: {rule.name: rule.read_bytes()}


def _message(s):
    s.publish("not.the.checks", b"keep")
    return lambda: {"first": s.inventory()["messages"][0]}


def _revocation(s):
    s.revoke(s.issue("not-the-checks", ["read"], 3600))
    (mine,) = s.revoked_ids()
    return lambda: {mine: mine in s.revoked_ids()}


def _object(s):
    s.create_bucket("keep")
    s.put("keep", "me", b"not the check's")
    return lambda: {"me": s.get("keep", "me")}


def _run(s):
    s.define("keep", dict)
    run_id = s.submit("keep", {}, idempotency_key="not-the-checks")
    return lambda: {r["run_id"]: r for r in s.inventory()["runs"] if r["run_id"] == run_id}


FOREIGN = {
    "cases": (portable.PortableCaseStore, _case),
    "detections": (PortableDetectionTarget, _rule),
    "dns": (PortableDnsZone, _record_in_zone),
    "events": (PortableEventBus, _message),
    "idp": (PortableIdentityProvider, _revocation),
    "object-store": (PortableObjectStore, _object),
    "orchestration": (PortableOrchestrator, _run),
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
        "detections": lambda s: not list(s.root.rglob("not-the-checks*")),
        "dns": lambda s: not s.records(),
        "events": lambda s: not s.inventory()["messages"],
        "idp": lambda s: not s.revoked_ids(),
        "object-store": lambda s: not s.buckets(),
        "orchestration": lambda s: not s.inventory()["runs"],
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


@pytest.mark.parametrize(
    ("capability", "name"),
    [
        ("detections", "sigma/*/*.yml"),
        ("dns", "zone.db"),
        ("events", "messages.jsonl"),
        ("events", "durables.jsonl"),
        ("idp", "idp.sealed"),
        ("object-store", "index.json"),
        ("orchestration", "runs.jsonl"),
        ("orchestration", "fleet.json"),
    ],
)
def test_a_damaged_tree_export_is_refused_and_changes_nothing(tmp_path, capability, name):
    kind, put = FOREIGN[capability]
    store, held = _filled(kind, put, tmp_path)
    before = held()
    path = sorted(tmp_path.glob(name))[-1]
    path.write_bytes(b"{not: [json\n")
    # a manifest that matches the damaged tree: the adapter itself has to refuse it
    manifest = build_manifest(tmp_path, store.slot, store.export_formats[0])
    with pytest.raises(ImportRefused):
        store.import_(tmp_path, manifest)
    assert held() == before


def test_a_zone_export_keeps_any_text_and_is_a_master_file(tmp_path):
    zone = PortableDnsZone()
    zone.add("a b.example.internal", "TXT", 'say "hi"; \\ 123\n' + "y" * 600)
    zone.add("alias.example.internal", "CNAME", "a b.example.internal")
    manifest = zone.export(tmp_path, "zone-file")
    text = (tmp_path / "zone.db").read_text(encoding="ascii")
    assert text.startswith('a\\032b.example.internal. 300 IN TXT "say \\034hi')
    other = PortableDnsZone()
    other.import_(tmp_path, manifest)
    assert other.records() == zone.records()


def test_an_object_key_is_never_a_file_name(tmp_path):
    store = PortableObjectStore()
    store.create_bucket("b")
    store.put("b", "../../outside", b"x")
    manifest = store.export(tmp_path, "object-tree")
    assert [f["path"] for f in manifest["files"]] == ["index.json", "objects/00000001"]


def test_a_run_result_that_is_not_json_is_not_exported(tmp_path):
    o = PortableOrchestrator()
    o.define("j", lambda params: object())
    o.wait(o.submit("j", {}, idempotency_key="k"))
    with pytest.raises(ValueError, match="not a JSON value"):
        o.export(tmp_path, "jsonl")


def test_an_imported_queued_run_waits_for_its_job_and_keeps_its_deadline(tmp_path):
    o, other = PortableOrchestrator(), PortableOrchestrator()
    o.define("j", dict)
    run_id = o.submit("j", {}, idempotency_key="k", deadline_s=30)
    other.import_(tmp_path, o.export(tmp_path, "jsonl"))
    assert other.wait(run_id, timeout=0.05).state == "queued"
    assert other._runs[run_id]["deadline"] is not None and other._timers
    other.define("j", dict)
    assert other.wait(run_id).state == "succeeded"
    o.close()
    other.close()
