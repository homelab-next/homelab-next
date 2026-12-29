# SPDX-License-Identifier: Apache-2.0
"""The S3 adapter's export and import (feature ``portable``) against the loopback fake."""

from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fake_s3 import FakeS3

from conformance.fakes.object_store import PortableObjectStore
from conformance.protocols.object_store import ObjectStoreError
from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.conform.adapters.s3 import S3ObjectStore, make_object_store
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, Limits, build_manifest

ACCESS = "GKfade0000000000000000face"
SECRET = "fake-secret-" + "fade" * 13
REGION = "lab"
CLOCK = datetime(2026, 3, 1, 8, 0, 0, tzinfo=UTC)
ROOT = Path(__file__).resolve().parents[2]
FMT = "object-tree"


def _store(server, prefix="t-", **kw):
    kw.setdefault("portable", True)
    kw.setdefault("export_ceiling", "red")  # a contract shows no labels: exports are red
    return S3ObjectStore(
        server.url,
        credentials=lambda: (ACCESS, SECRET),
        region=REGION,
        bucket_prefix=prefix,
        clock=lambda: CLOCK,
        **kw,
    )


@pytest.fixture
def server():
    with FakeS3(ACCESS, SECRET, REGION) as s:
        yield s


def _held(store):
    return {
        b: {k: (store.get(b, k), dict(store.head(b, k).metadata)) for k in store._keys(b)}
        for b in store.buckets()
    }


def _seed(store):
    for bucket in ("one", "two", "empty"):
        store.create_bucket(bucket)
    store.put("one", "../x", b"1", metadata={"kind": "note"})
    store.put("one", "a//B c+d%2F", bytes(range(256)) * 9000)  # over one read
    store.put("two", "a/b", b"")


def _exported(store, tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir()
    return d, store.export(d, FMT)


def _edit_index(d, change):
    """Rewrite the export's index and the manifest over it: what a hostile export would hold."""
    path = d / "index.json"
    doc = json.loads(path.read_bytes())
    change(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return build_manifest(d, "object-store", FMT)


def test_the_suite_passes_with_the_portable_checks(server):
    n = itertools.count()
    made = lambda: _store(server, prefix=f"p{next(n)}-", disposable=True)  # noqa: E731
    suite = load_suite("object-store", ROOT)
    res = run_checks(suite, made)
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []
    assert len(res) == len(suite.specs)


def test_the_portable_checks_write_nothing_into_a_store_not_marked_disposable(server):
    res = run_checks(load_suite("object-store", ROOT), lambda: _store(server))
    failed = [r for r in res if r.status == "fail" and "import" in r.check]
    assert failed and all("not proved" in r.evidence for r in failed)


def test_an_export_moves_to_the_fake_and_back(server, tmp_path):
    store = _store(server)
    _seed(store)
    before = _held(store)
    d, manifest = _exported(store, tmp_path)
    fake = PortableObjectStore()
    fake.import_(d, manifest)
    assert {b: fake._b[b] for b in fake.buckets()} == before
    back, again = _exported(fake, tmp_path, "back")
    other = _store(server, prefix="u-")
    other.import_(back, again)
    assert _held(other) == before


def test_the_export_says_what_it_leaves_behind_and_names_no_file_by_a_key(server, tmp_path):
    store = _store(server)
    _seed(store)
    d, manifest = _exported(store, tmp_path)
    index = json.loads((d / "index.json").read_bytes())
    assert any("versions" in line for line in index["left_behind"])
    assert [f["path"] for f in manifest["files"]] == [
        "index.json",
        "objects/00000001",
        "objects/00000002",
        "objects/00000003",
    ]


def test_an_import_takes_out_what_the_export_does_not_hold(server, tmp_path):
    store = _store(server, allow_removal=True)
    _seed(store)
    before = _held(store)
    d, manifest = _exported(store, tmp_path)
    for i in range(3):
        store.create_bucket(f"new{i}")
        store.put(f"new{i}", "k", b"v")
    store.put("one", "added", b"v")
    server.buckets["other-bucket"] = {"kept": (b"v", {})}  # outside the prefix: not ours
    store.import_(d, manifest)
    assert _held(store) == before
    assert set(server.buckets["other-bucket"]) == {"kept"}


def test_an_adapter_not_configured_portable_neither_exports_nor_imports(server, tmp_path):
    good = _store(server)
    _seed(good)
    d, manifest = _exported(good, tmp_path)
    plain = _store(server, portable=False)
    assert "portable" not in plain.features
    sent = len(server.requests)
    with pytest.raises(ObjectStoreError, match="not configured"):
        plain.export(tmp_path, FMT)
    with pytest.raises(ObjectStoreError, match="not configured"):
        plain.import_(d, manifest)
    assert len(server.requests) == sent


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda d: d["buckets"].update({"UPPER": []}), "does not hold buckets"),
        (lambda d: d["buckets"]["one"][0].update(key="k" * 1025), "1024 bytes"),
        (lambda d: d["buckets"]["one"][0].update(key="\ud800"), "not UTF-8 text"),
        (lambda d: d["buckets"]["one"][0].update(metadata={"Kind": "note"}), "as it is"),
        (lambda d: d["buckets"]["one"][0].update(metadata={"kind": " note "}), "as it is"),
        (lambda d: d["buckets"]["one"][0].update(size=2), "does not hold buckets"),
        (lambda d: d["buckets"]["two"].clear(), "does not hold buckets"),
    ],
)
def test_an_export_this_store_cannot_hold_is_refused_and_nothing_changes(
    server, tmp_path, change, match
):
    store = _store(server)
    _seed(store)
    d, _ = _exported(store, tmp_path)
    manifest = _edit_index(d, change)
    store.put("one", "added", b"v")
    before = _held(store)
    with pytest.raises(ImportRefused, match=match):
        store.import_(d, manifest)
    assert _held(store) == before


def test_a_changed_file_is_refused_and_nothing_changes(server, tmp_path):
    store = _store(server)
    _seed(store)
    d, manifest = _exported(store, tmp_path)
    (d / "objects" / "00000001").write_bytes(b"2")
    store.put("one", "added", b"v")
    before = _held(store)
    with pytest.raises(ImportRefused, match="does not match"):
        store.import_(d, manifest)
    assert _held(store) == before


def test_a_bucket_the_adapter_cannot_address_stops_both_ways(server, tmp_path):
    store = _store(server)
    _seed(store)
    d, manifest = _exported(store, tmp_path)
    server.buckets["t-dotted.name"] = {}
    before = dict(server.buckets["t-one"])
    with pytest.raises(ObjectStoreError, match="cannot address"):
        _exported(store, tmp_path, "again")
    store.put("one", "added", b"v")
    with pytest.raises(ImportRefused, match="cannot address"):
        store.import_(d, manifest)
    assert set(server.buckets["t-one"]) == {*before, "added"}


@pytest.mark.parametrize(
    "value",
    ["=?UTF-8?Q?caf=C3=A9?=", "caf\u00e9"],
)
def test_metadata_that_could_not_be_written_back_stops_the_export(server, tmp_path, value):
    store = _store(server)
    store.create_bucket("one")
    server.buckets["t-one"]["k"] = (b"v", {"x-amz-meta-a": value})
    with pytest.raises(ObjectStoreError, match="metadata"):
        _exported(store, tmp_path)


@pytest.mark.parametrize(
    ("limits", "match"),
    [
        (Limits(max_file_bytes=3), "size limit"),
        (Limits(max_bytes=6), "size limit"),
        (Limits(max_files=2), "more objects"),
    ],
)
def test_an_export_over_its_limits_is_refused(server, tmp_path, limits, match):
    store = _store(server)
    store.create_bucket("one")
    for k in ("a", "b"):
        store.put("one", k, b"1234" if limits.max_file_bytes == 3 else b"12345")
    store.limits = limits
    with pytest.raises(ObjectStoreError, match=match):
        _exported(store, tmp_path)


def test_an_object_cut_short_on_the_way_is_refused(server, tmp_path):
    store = _store(server)
    store.create_bucket("one")
    store.put("one", "k", b"12345678")

    def cut(h, srv):
        if h.command == "GET" and h.path.endswith("/t-one/k"):
            h.send_response(200)
            h.send_header("Content-Length", "8")
            h.end_headers()
            h.wfile.write(b"123")
            h.close_connection = True
            return True
        return None

    server.tamper = cut
    with pytest.raises(ObjectStoreError, match="cut short"):
        _exported(store, tmp_path)


@pytest.mark.parametrize("what", ["objects", "buckets"])
def test_a_listing_that_repeats_a_page_is_an_error_not_a_loop(server, tmp_path, what):
    store = _store(server)
    for i in range(3):
        store.create_bucket(f"b{i}")

    asked = []

    def again(h, srv):
        asked.append(h.path)
        if len(asked) > 20:  # an adapter that keeps asking gets an answer it cannot take
            srv._send(h, 500)
            return True
        query = "list-type=2" in h.path
        if what == "objects" and query:
            body = (
                b"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>k</Key>"
                b"</Contents><NextContinuationToken>t</NextContinuationToken></ListBucketResult>"
            )
        elif what == "buckets" and h.path.split("?")[0] == "/":
            body = (
                b"<ListAllMyBucketsResult><Buckets/><ContinuationToken>t</ContinuationToken>"
                b"</ListAllMyBucketsResult>"
            )
        else:
            return None
        srv._send(h, 200, body)
        return True

    server.tamper = again
    with pytest.raises(ObjectStoreError, match="repeats a page"):
        _exported(store, tmp_path)


def test_a_portable_target_on_a_per_run_prefix_is_refused(server, monkeypatch):
    monkeypatch.setenv("HNX_ENDPOINT_OBJECT_STORE", server.url)
    monkeypatch.setenv("LAB_S3_ACCESS_KEY", ACCESS)
    monkeypatch.setenv("LAB_S3_SECRET_KEY", SECRET)
    monkeypatch.setenv("LAB_S3_REGION", REGION)
    with pytest.raises(AdapterConfigError, match="per-run"):
        make_object_store(domain="example.internal", portable=True)
    real = make_object_store(domain="example.internal", portable=True, bucket_prefix="")
    assert "portable" in real.features and real.disposable is False
    scratch = make_object_store(domain="example.internal", portable=True, disposable=True)
    assert scratch.disposable is True
    assert make_object_store(domain="example.internal").features == ("metadata",)


def test_an_import_into_a_store_in_use_removes_nothing_unless_allowed(server, tmp_path):
    store = _store(server)
    _seed(store)
    d, manifest = _exported(store, tmp_path)
    store.create_bucket("extra")
    store.put("one", "added", b"v")
    before = _held(store)
    with pytest.raises(ImportRefused, match=r"remove 2 thing.*'extra/', 'one/added'.*allow_rem"):
        store.import_(d, manifest)
    assert _held(store) == before
    store.allow_removal = True
    store.import_(d, manifest)
    assert "extra" not in store.buckets()


def test_an_export_that_finds_no_bucket_is_refused_unless_asked_for(server, tmp_path):
    store = _store(server, prefix="mistyped-")
    with pytest.raises(ObjectStoreError, match=r"found no bucket.*allow_empty_export"):
        _exported(store, tmp_path)
    assert not list((tmp_path / "out").iterdir())
    d, manifest = _exported(_store(server, prefix="m-", allow_empty_export=True), tmp_path, "ok")
    target = _store(server)
    _seed(target)
    before = _held(target)
    with pytest.raises(ImportRefused, match="would remove"):
        target.import_(d, manifest)
    assert _held(target) == before


@pytest.mark.parametrize(
    "page",
    [
        b"<html><body>sign in</body></html>",
        b"<ListAllMyBucketsResult><Owner/></ListAllMyBucketsResult>",
        b"<ListAllMyBucketsResult><Buckets><Bucket/></Buckets></ListAllMyBucketsResult>",
    ],
)
def test_a_reply_that_is_not_the_bucket_listing_is_not_an_empty_store(server, tmp_path, page):
    store = _store(server, allow_empty_export=True)

    def reply(h, srv):
        srv._send(h, 200, page)
        return True

    server.tamper = reply
    with pytest.raises(ObjectStoreError, match="list buckets"):
        _exported(store, tmp_path)


@pytest.mark.parametrize(
    ("page", "match"),
    [
        (b"<html/>", "not a ListBucketResult"),
        (b"<ListBucketResult/>", "whether it is complete"),
        (
            b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents/></ListBucketResult>",
            "without a key",
        ),
    ],
)
def test_a_reply_that_is_not_the_object_listing_is_refused(server, tmp_path, page, match):
    store = _store(server)
    store.create_bucket("one")

    def reply(h, srv):
        if "list-type=2" not in h.path:
            return None
        srv._send(h, 200, page)
        return True

    server.tamper = reply
    with pytest.raises(ObjectStoreError, match=match):
        _exported(store, tmp_path)


def test_export_and_import_hold_metadata_to_one_rule(server, tmp_path):
    store = _store(server)
    store.create_bucket("one")
    server.buckets["t-one"]["k"] = (b"v", {"x-amz-meta-uploaded_by.x": "svc"})
    d, manifest = _exported(store, tmp_path)
    other = _store(server, prefix="u-")
    other.import_(d, manifest)
    assert other.head("one", "k").metadata == {"uploaded_by.x": "svc"}
    server.buckets["t-one"]["k"] = (b"v", {"x-amz-meta-a!b": "svc"})
    with pytest.raises(ObjectStoreError, match="'one' 'k': its metadata"):
        _exported(store, tmp_path, "again")


@pytest.mark.parametrize("ceiling", [None, "clear", "amber+strict", "everything"])
def test_an_export_to_a_destination_that_may_not_hold_it_reads_nothing(server, tmp_path, ceiling):
    store = _store(server, export_ceiling=ceiling)
    _seed(store)
    calls = []
    store.buckets = lambda: calls.append("buckets")
    with pytest.raises(ValueError, match="destination may not hold it"):
        _exported(store, tmp_path)
    assert calls == [] and list((tmp_path / "out").iterdir()) == []


def test_the_target_factory_passes_the_export_ceiling_on(server, monkeypatch):
    for name in ("KEY_ID", "ACCESS_KEY", "SECRET_KEY"):
        monkeypatch.setenv(f"LAB_S3_{name}", "x")
    monkeypatch.setenv("LAB_S3_REGION", "r")
    monkeypatch.setenv("HNX_ENDPOINT_OBJECT_STORE", server.url)
    made = make_object_store(
        domain="example.internal", portable=True, bucket_prefix="", export_ceiling="amber"
    )
    assert made.export_ceiling == "amber"


def test_a_second_import_writes_nothing_and_a_changed_object_is_written(server, tmp_path):
    a, b = _store(server, "a-"), _store(server, "b-", allow_removal=True)
    _seed(a)
    d, manifest = _exported(a, tmp_path)
    b.import_(d, manifest)

    def written():
        sent = len(server.requests)
        b.import_(d, manifest)
        return [p for m, p in server.requests[sent:] if m != "GET" and m != "HEAD"]

    assert written() == []
    b.put("one", "../x", b"2", metadata={"kind": "note"})  # as long, other bytes
    b.put("two", "a/b", b"", metadata={"kind": "other"})  # same bytes, other metadata
    assert len(written()) == 2
    assert _held(b) == _held(a)


def test_each_scratch_store_of_a_portable_target_has_buckets_of_its_own(server, monkeypatch):
    # the portable checks move between two stores of one run; on one prefix they see each other
    monkeypatch.setenv("HNX_ENDPOINT_OBJECT_STORE", server.url)
    monkeypatch.setenv("LAB_S3_ACCESS_KEY", ACCESS)
    monkeypatch.setenv("LAB_S3_SECRET_KEY", SECRET)
    monkeypatch.setenv("LAB_S3_REGION", REGION)

    def made():
        return make_object_store(
            domain="example.internal", portable=True, disposable=True, export_ceiling="red"
        )

    res = run_checks(load_suite("object-store", ROOT), made)
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []
