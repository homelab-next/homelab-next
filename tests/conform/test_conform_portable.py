# SPDX-License-Identifier: Apache-2.0
"""The export/import checks never write into a store that holds something, and the portable fakes
refuse a malformed export without changing anything."""

from __future__ import annotations

import base64
import json
import threading
from pathlib import Path

import pytest

from conformance.fakes import identity, portable, records_lifecycle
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
    s.consumer("keeper", "not.>")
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
    "records": (records_lifecycle.LifecycleRecordsTarget, _record),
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


def _cut(path):
    """The last line off."""
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))


@pytest.mark.parametrize(
    ("capability", "name", "damage"),
    [
        ("dns", "zone.db", _cut),
        ("dns", "zone.db", lambda p: p.write_bytes(p.read_bytes()[:-1])),
        ("dns", "index.json", Path.unlink),
        ("events", "messages.jsonl", _cut),
        ("events", "durables.jsonl", _cut),
        ("orchestration", "runs.jsonl", _cut),
        ("detections", "sigma/*/*.yml", Path.unlink),
        ("detections", "sigma/*/*.yml", _cut),
        ("detections", "index.json", Path.unlink),
        ("detections", ".", lambda p: [f.unlink() for f in p.rglob("*") if f.is_file()]),
        (
            "detections",
            ".",
            lambda p: [f.unlink() for f in p.rglob("*") if f.is_file() and f.name != "index.json"],
        ),
        ("object-store", "objects/*", lambda p: p.write_bytes(p.read_bytes()[:-1])),
        ("idp", "idp.sealed", lambda p: p.write_bytes(p.read_bytes()[:-1])),
    ],
)
def test_a_cut_export_with_a_manifest_that_matches_is_refused(tmp_path, capability, name, damage):
    kind, put = FOREIGN[capability]
    store, held = _filled(kind, put, tmp_path)
    before = held()
    damage(tmp_path if name == "." else sorted(tmp_path.glob(name))[-1])
    manifest = build_manifest(tmp_path, store.slot, store.export_formats[0])
    with pytest.raises(ImportRefused):
        store.import_(tmp_path, manifest)
    assert held() == before


# ---------------------------------------------------------------- an order walk, not one case
# the states a run can be in, and what it can become in the store that was exported
_RUN = ("absent", "queued", "running", "succeeded", "failed", "cancelled")
_LATER = {
    "absent": _RUN,
    "queued": _RUN[1:],
    "running": ("running", "succeeded", "failed"),
    "succeeded": ("succeeded",),
    "failed": ("failed",),
    "cancelled": ("cancelled",),
}


class _Walk:
    """An orchestrator with one job, whose body does what ``how`` says at the time it runs."""

    def __init__(self):
        self.o, self.calls, self.how = PortableOrchestrator(), 0, "succeed"
        self.gate, self.entered = threading.Event(), threading.Event()
        self.o.define("walk", self._body)

    def _body(self, params):
        self.calls += 1
        self.entered.set()
        if self.how == "block":
            self.gate.wait(10)
        if self.how == "fail":
            raise RuntimeError("no")
        return "done"

    def submit(self):
        return self.o.submit("walk", {}, idempotency_key="k")

    def to(self, state):
        """Takes the run of the key from wherever it is to ``state``."""
        if state == "absent":
            return
        run = self.submit()
        if state == "running":
            self.how = "block"
            assert self.o.wait(run, timeout=0.05).state == "running"
            # "running" is said before the worker's thread is in the body: without this a slow
            # machine counts the first execution after ``calls`` was read, as if it were a second
            assert self.entered.wait(10)
        elif state in ("succeeded", "failed"):
            self.how = "fail" if state == "failed" else "succeed"
            self.gate.set()
            assert self.o.wait(run, timeout=5).state == state
        elif state == "cancelled":
            self.o.cancel(run)

    def row(self):
        return next((r for r in self.o.inventory()["runs"] if r["idempotency_key"] == "k"), None)

    def close(self):
        self.gate.set()
        self.o.close()


@pytest.mark.parametrize(
    ("exported", "later", "same"),
    [(e, t, True) for e in _RUN for t in _LATER[e]] + [(e, t, False) for e in _RUN for t in _RUN],
)
def test_no_order_of_export_change_and_import_runs_a_run_again(tmp_path, exported, later, same):
    source = _Walk()
    target = source if same else _Walk()
    try:
        source.o.submit("walk", {}, idempotency_key="other")  # both count from one
        if not same:
            target.o.submit("walk", {}, idempotency_key="other")
        source.to(exported)
        manifest = source.o.export(tmp_path, "jsonl")
        theirs = source.row()
        if theirs and theirs["state"] == "running":
            theirs = {**theirs, "state": "failed", "error": "orchestrator moved: worker lost"}
        if not same or later != exported:
            target.to(later)
        mine, calls = target.row(), target.calls
        target.o.import_(tmp_path, manifest)
        state = mine["state"] if mine else "absent"
        if state in ("succeeded", "failed", "cancelled"):
            want = mine  # the whole record
        elif state == "running" and (theirs is None or theirs["state"] == "queued"):
            want = {**mine, "state": "failed", "error": "orchestrator moved: worker lost"}
        else:
            want = theirs
        assert target.row() == want
        # act again: the same key, and a new one
        target.gate.set()
        target.how = "succeed"
        ended = want is not None and want["state"] != "queued"
        before = target.o.inventory()["runs"]
        if want is not None:
            target.o.wait(target.submit(), timeout=5)
            assert not ended or target.calls == calls, "a run executed again"
            before = target.o.inventory()["runs"]
        new = target.o.submit("walk", {}, idempotency_key="new")
        after = target.o.inventory()["runs"]
        assert after[:-1] == before and after[-1]["run_id"] == new, (
            "an imported run was written over"
        )
    finally:
        source.close()
        target.close()


@pytest.mark.parametrize("submitted", [-1, 0, 1, 2, 3, 9])
def test_a_counter_below_the_highest_run_number_is_refused(tmp_path, submitted):
    source, target = PortableOrchestrator(), PortableOrchestrator()
    source.define("walk", dict)
    for key in ("a", "b", "c"):
        source.submit("walk", {}, idempotency_key=key)
    source.export(tmp_path, "jsonl")
    fleet = json.loads((tmp_path / "fleet.json").read_bytes())
    (tmp_path / "fleet.json").write_text(json.dumps({**fleet, "submitted": submitted}))
    manifest = build_manifest(tmp_path, "orchestration", "jsonl")
    if submitted < 3:
        with pytest.raises(ImportRefused):
            target.import_(tmp_path, manifest)
        return
    target.import_(tmp_path, manifest)
    target.define("walk", dict)
    target.submit("walk", {}, idempotency_key="d")
    keys = [r["idempotency_key"] for r in target.inventory()["runs"]]
    assert keys == ["a", "b", "c", "d"]


def test_an_id_of_an_ended_run_is_not_given_to_another(tmp_path):
    source, target = _Walk(), _Walk()
    source.o.submit("walk", {}, idempotency_key="theirs")
    source.o.export(tmp_path, "jsonl")
    target.to("succeeded")  # run-1 here too, under another key
    before = target.o.inventory()
    with pytest.raises(ImportRefused):
        target.o.import_(tmp_path, build_manifest(tmp_path, "orchestration", "jsonl"))
    assert target.o.inventory() == before


# a message's states for one durable, and what each can become in the store that was exported
_MESSAGE = ("absent", "undelivered", "unsettled", "nacked", "acked", "dead")
_THEN = {
    "absent": _MESSAGE,
    "undelivered": _MESSAGE[1:],
    "unsettled": ("unsettled", "nacked", "acked", "dead"),
    "nacked": ("nacked", "unsettled", "acked", "dead"),
    "acked": ("acked",),
    "dead": ("dead",),
}


def _worker(bus):
    return bus.consumer("w", "a.*", max_deliver=5)


def _take(bus, state, msg_id):
    """Takes the one message of ``bus``'s subject from wherever it is to ``state``."""
    if state == "absent":
        return
    _worker(bus)
    if not any(m["subject"] == "a.job" for m in bus.inventory()["messages"]):
        bus.publish("a.job", b"run me", msg_id=msg_id)
    if state == "undelivered":
        return
    for d in _worker(bus).fetch(10):
        if d.subject != "a.job":
            d.ack()
        elif state != "unsettled":
            {"nacked": d.nack, "acked": d.ack, "dead": d.term}[state]()


@pytest.mark.parametrize("msg_id", [None, "m1"])
@pytest.mark.parametrize(
    ("exported", "later", "same"),
    [(e, t, True) for e in _MESSAGE for t in _THEN[e]]
    + [(e, t, False) for e in _MESSAGE for t in _MESSAGE],
)
def test_no_order_of_export_change_and_import_runs_a_dead_letter_again(
    tmp_path, exported, later, same, msg_id
):
    source = PortableEventBus()
    target = source if same else PortableEventBus()
    if not same:  # so that the message has another number here
        for n in range(3):
            target.publish("b.filler", bytes([n]))
    _take(source, exported, msg_id)
    source.export(tmp_path, "jsonl")
    if not same or later != exported:
        _take(target, later, msg_id)
    dead = later == "dead" or (same and exported == "dead")
    manifest = build_manifest(tmp_path, "events", "jsonl")
    for _ in range(2):  # once, and once more after another import of the same export
        target.import_(tmp_path, manifest)
        got = [d.data for d in _worker(target).fetch(10) if d.subject == "a.job"]
        if dead:
            assert not got, "a dead letter runs again"
            if exported != "absent":
                assert [d.data for d in _worker(target).dead_letters()] == [b"run me"]


@pytest.mark.parametrize("same", [True, False])
@pytest.mark.parametrize("export_after_failure", [False, True])
@pytest.mark.parametrize("twin_after_failure", [False, True])
def test_of_two_equal_messages_only_the_failed_one_stays_dead(
    tmp_path, twin_after_failure, export_after_failure, same
):
    def fail_the_first(bus, twin_first):
        _worker(bus)
        bus.publish("a.job", b"run me")
        if twin_first:
            bus.publish("a.job", b"run me")
        yield
        _worker(bus).fetch(1)[0].term()
        yield

    source = PortableEventBus()
    target = source if same else PortableEventBus()
    steps = fail_the_first(source, not twin_after_failure)
    next(steps)
    exported = not export_after_failure
    if exported:
        source.export(tmp_path, "jsonl")
    if same or export_after_failure:
        next(steps)
    if same and twin_after_failure:
        source.publish("a.job", b"run me")
    if not exported:
        source.export(tmp_path, "jsonl")
    if not same:
        for n in range(3):
            target.publish("b.filler", bytes([n]))
        there = fail_the_first(target, not twin_after_failure)
        next(there), next(there)
        if twin_after_failure:
            target.publish("a.job", b"run me")
    manifest = build_manifest(tmp_path, "events", "jsonl")
    copies = (tmp_path / "messages.jsonl").read_bytes().count(b"\n")
    for _ in range(2):
        target.import_(tmp_path, manifest)
        got = _worker(target).fetch(10)
        assert len([d for d in got if d.subject == "a.job"]) == copies - 1
        assert len(_worker(target).dead_letters()) == 1


@pytest.mark.parametrize("claimed", ["x" * 129, "x" * 5_000_000, "\ud800", "a b", "", 7, None])
def test_an_unverifiable_token_with_a_strange_id_is_not_kept(tmp_path, claimed):
    other, p = PortableIdentityProvider(), PortableIdentityProvider()
    head, _, sig = other.issue("u", ["read"], 60).split(".")
    body = base64.urlsafe_b64encode(json.dumps({"jti": claimed}).encode()).decode().rstrip("=")
    p.revoke(f"{head}.{body}.{sig}")
    assert p.revoked_ids() == ()
    p.export(tmp_path, "json", recipient=p.export_recipient())


def test_revoking_deeply_nested_json_is_not_an_error():
    p = PortableIdentityProvider()
    head = p.issue("u", ["read"], 60).split(".")[0]
    body = base64.urlsafe_b64encode(b"[" * 200_000).decode().rstrip("=")
    p.revoke(f"{head}.{body}.x")
    assert p.revoked_ids() == ()


def test_unverifiable_revocations_are_bounded_and_none_is_dropped():
    p = PortableIdentityProvider()
    tokens = [PortableIdentityProvider().issue("u", ["read"], 60) for _ in range(3)]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(identity, "MAX_UNVERIFIED", 2)
        p.revoke(tokens[0])
        p.revoke(tokens[1])
        held = p.revoked_ids()
        p.revoke(tokens[0])  # held already: no error
        with pytest.raises(ValueError, match="not revoked"):
            p.revoke(tokens[2])
    assert p.revoked_ids() == held and len(held) == 2


@pytest.mark.parametrize("damage", ["two runs under one key", "a run with no key"])
@pytest.mark.parametrize("state", ["queued", "cancelled"])
def test_runs_without_a_key_of_their_own_are_refused(tmp_path, state, damage):
    source, target = PortableOrchestrator(), PortableOrchestrator()
    source.define("walk", dict)
    for key in ("a", "b"):
        run = source.submit("walk", {}, idempotency_key=key)
        if state == "cancelled":
            source.cancel(run)
    source.export(tmp_path, "jsonl")
    path = tmp_path / "runs.jsonl"
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    rows[1]["idempotency_key"] = "a" if damage == "two runs under one key" else None
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(ImportRefused):
        target.import_(tmp_path, build_manifest(tmp_path, "orchestration", "jsonl"))
    assert target.inventory()["runs"] == []
