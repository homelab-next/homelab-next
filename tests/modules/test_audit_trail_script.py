# SPDX-License-Identifier: Apache-2.0
"""The audit-trail receiver: its HTTP answers, its spool, its staged objects and the lake writer's read
of them (synthetic events only; the object store is the in-memory fake)."""

from __future__ import annotations

import gzip
import http.client
import importlib.machinery
import importlib.util
import json
import os
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conformance.fakes.object_store import FakeObjectStore
from homelabnext.lake import FakeLake
from homelabnext.lake_receiver import Refused, flusher
from homelabnext.lake_staging import CURRENT, staging_key

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/audit-trail/roles/audit_trail/files/hnx_audit_trail.py"
LW_FILES = ROOT / "modules/lake-writer/roles/lake_writer/files"


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


aa = _load("hnx_audit_trail", SCRIPT)
lw = _load("hnx_lake_writer", LW_FILES / "hnx_lake_writer.py")

LOOPBACK = socket.gethostbyname("localhost")
BUCKET = "soc-staging"
PREFIX = "lake-writer/staging/"
KEY = "k-example-0123456789abcdef"
T0 = datetime(2026, 12, 1, 8, 30, 5, tzinfo=UTC)


class FailingStore(FakeObjectStore):
    def __init__(self):
        super().__init__()
        self.down = True

    def put(self, bucket, key, data, *, metadata=None):
        if self.down:
            raise OSError("the object store is down")
        return super().put(bucket, key, data, metadata=metadata)


def event(n: int, **more) -> dict:
    ev = {
        "schema_version": 1,
        "event_id": f"ev-{n}",
        "session_id": "sess-1",
        "timestamp_utc": "2026-12-01T08:00:00+00:00",
        "source": {"app": "claude"},
        "action": {"type": "tool_call", "outcome": "success"},
        "tool": {"name": "Bash", "qualified": "Bash", "command": "ls"},
    }
    ev.update(more)
    return ev


def make_spool(tmp_path, store=None, flush_rows=1000, tlp="amber"):
    store = store if store is not None else FakeObjectStore()
    if isinstance(store, FakeObjectStore):
        store.create_bucket(BUCKET)
    return aa.Spool(
        tmp_path / "spool", store, bucket=BUCKET, prefix=PREFIX, tlp=tlp,
        flush_rows=flush_rows, clock=lambda: T0,
    ), store  # fmt: skip


def staged(store) -> list[str]:
    return list(store.list(BUCKET, f"{PREFIX}agent_audit/").keys)


def lines_of(store, key) -> list[dict]:
    text = gzip.decompress(store.get(BUCKET, key)).decode()
    return [json.loads(x) for x in text.splitlines()]


@pytest.fixture
def server(tmp_path):
    spool, store = make_spool(tmp_path)
    srv = aa.http.server.ThreadingHTTPServer((LOOPBACK, 0), aa._handler(spool, KEY))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, spool, store
    srv.shutdown()
    srv.server_close()
    t.join(timeout=5)


def call(srv, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(LOOPBACK, srv.server_address[1], timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        return r.status, json.loads(data) if data else None
    finally:
        conn.close()


def post(srv, doc, key=KEY, raw=None):
    body = raw if raw is not None else json.dumps(doc).encode()
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["X-API-Key"] = key
    return call(srv, "POST", aa.INGEST_PATH, body, headers)


# ------------------------------------------------------------------ the HTTP answers


def test_an_event_is_accepted_with_its_uid_and_is_on_disk_before_the_answer(server, tmp_path):
    srv, _spool, _ = server
    status, doc = post(srv, event(1))
    assert (status, doc) == (202, {"status": "accepted", "uid": "ev-1"})
    spooled = (tmp_path / "spool" / CURRENT).read_text().splitlines()
    assert len(spooled) == 1 and json.loads(spooled[0])["uid"] == "ev-1"


def test_health_needs_no_credential(server):
    srv, _, _ = server
    assert call(srv, "GET", "/healthz") == (200, {"status": "ok"})
    assert call(srv, "GET", "/other")[0] == 404
    assert call(srv, "POST", "/other", b"{}")[0] == 404


@pytest.mark.parametrize("key", [None, "", "wrong", KEY + "x", KEY[:-1]])
def test_a_missing_or_wrong_key_is_refused_and_nothing_is_kept(server, tmp_path, key):
    srv, _, _ = server
    assert post(srv, event(1), key=key)[0] == 401
    assert not (tmp_path / "spool" / CURRENT).exists()


def test_the_key_is_compared_in_constant_time():
    text = (ROOT / "homelabnext/lake_receiver.py").read_text()  # the shared handler
    # bytes compared, no hash (CodeQL py/weak-sensitive-data-hashing)
    assert "hmac.compare_digest" in text and "hashlib" not in text


@pytest.mark.parametrize(
    "raw", [b"", b"not json", b"[1, 2]", b'"text"', b"7", b"null", b"[" * 20000]
)
def test_a_body_that_is_not_a_json_object_is_a_400(server, raw):
    srv, _, _ = server
    assert post(srv, None, raw=raw)[0] == 400


def test_a_body_over_the_cap_is_a_400_and_is_not_kept(server, tmp_path):
    srv, _, _ = server
    big = json.dumps(event(1, note="x" * aa.MAX_BODY)).encode()
    assert len(big) > aa.MAX_BODY
    assert post(srv, None, raw=big)[0] == 400
    assert not (tmp_path / "spool" / CURRENT).exists()
    ok = json.dumps(event(2, note="x" * (aa.MAX_BODY - 1000))).encode()
    assert len(ok) <= aa.MAX_BODY and post(srv, None, raw=ok)[0] == 202


def test_the_key_is_checked_before_the_body_is_read(server):
    srv, _, _ = server
    conn = http.client.HTTPConnection(LOOPBACK, srv.server_address[1], timeout=10)
    try:
        conn.putrequest("POST", aa.INGEST_PATH)
        conn.putheader("X-API-Key", "wrong")
        conn.putheader("Content-Length", str(aa.MAX_BODY))  # promised, never sent
        conn.endheaders()
        assert conn.getresponse().status == 401
    finally:
        conn.close()


def test_an_event_without_an_id_gets_the_content_uid(server):
    srv, _, _ = server
    ev = event(1)
    del ev["event_id"]
    status, doc = post(srv, ev)
    assert status == 202 and len(doc["uid"]) == 64
    assert post(srv, ev)[1]["uid"] == doc["uid"]


def test_an_event_with_a_malformed_id_is_kept_under_a_made_one(server):
    srv, _, _ = server
    status, doc = post(srv, {**event(1), "event_id": "ev-1\ud800", "note": "\udcff"})
    assert status == 202 and doc["uid"].startswith("x-")
    assert post(srv, {**event(2), "event_id": "ev-1\ud800"})[1]["uid"] != doc["uid"]


def test_a_byte_that_is_not_utf8_does_not_lose_the_record(server):
    srv, _, _ = server
    body = json.dumps({**event(1), "note": "MARK"}).encode().replace(b"MARK", b"\xff")
    assert post(srv, None, raw=body)[0] == 202


def test_a_spool_that_cannot_keep_an_event_is_a_503_not_a_lie(server, monkeypatch):
    srv, spool, _ = server
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disk full")))
    assert post(srv, event(1))[0] == 503
    monkeypatch.undo()
    assert post(srv, event(2))[0] == 202
    # the failed event left no half line in front of the next one
    cur = (spool.dir / CURRENT).read_text().splitlines()
    assert [json.loads(x)["uid"] for x in cur] == ["ev-2"]


# ------------------------------------------------------------------ the spool and its flush


def test_a_flush_stages_one_gzip_ndjson_object_with_the_label_in_the_lakes_layout(tmp_path):
    spool, store = make_spool(tmp_path)
    for n in range(3):
        spool.append(event(n))
    assert spool.flush() == (1, 0)
    (key,) = staged(store)
    assert key.startswith(f"{PREFIX}agent_audit/dt=2026-12-01/hour=08/") and key.endswith(
        ".ndjson.gz"
    )
    rows = lines_of(store, key)
    assert [r["uid"] for r in rows] == ["ev-0", "ev-1", "ev-2"]
    assert all(r["labels"] == {"hnx_tlp": "amber"} and "tlp" not in r for r in rows)
    assert rows[0]["attack_technique_id"] == "T1059.004" and rows[0]["source_app"] == "claude"
    assert list((tmp_path / "spool").iterdir()) == []
    assert spool.flush() == (0, 0) and len(staged(store)) == 1  # nothing new, nothing staged


def test_the_label_is_the_configured_one_and_must_be_canonical(tmp_path):
    spool, store = make_spool(tmp_path, tlp="red")
    spool.append(event(1))
    spool.flush()
    assert lines_of(store, staged(store)[0])[0]["labels"] == {"hnx_tlp": "red"}
    with pytest.raises(ValueError, match="canonical"):
        make_spool(tmp_path / "x", tlp="TLP:AMBER")


def test_a_failed_upload_keeps_the_events_and_the_retry_uses_the_same_key(tmp_path):
    store = FailingStore()
    store.create_bucket(BUCKET)
    spool, _ = make_spool(tmp_path, store=store)
    spool.append(event(1))
    assert spool.flush() == (0, 1) and staged(store) == []
    spool.append(event(2))  # a new event while the first batch waits
    store.down = False
    assert spool.flush() == (2, 0)
    keys = staged(store)
    assert len(keys) == 2 and len(set(keys)) == 2  # two batches, two keys: a key is never reused
    assert sorted(lines_of(store, k)[0]["uid"] for k in keys) == ["ev-1", "ev-2"]
    assert list((tmp_path / "spool").iterdir()) == []


def test_a_failure_in_the_middle_keeps_that_batch_and_the_later_ones(tmp_path):
    store = FailingStore()
    store.create_bucket(BUCKET)
    spool, _ = make_spool(tmp_path, store=store)
    for n in range(3):  # three batches waiting, store down
        spool.append(event(n))
        spool.flush()
    assert spool.pending() == 3
    store.down = False
    first = {"n": 0}
    real = store.put

    def put(bucket, key, data, *, metadata=None):
        first["n"] += 1
        if first["n"] == 2:
            raise OSError("one more failure")
        return real(bucket, key, data, metadata=metadata)

    store.put = put
    assert spool.flush() == (1, 2)
    store.put = real
    assert spool.flush() == (2, 0)
    uids = sorted(r["uid"] for k in staged(store) for r in lines_of(store, k))
    assert uids == ["ev-0", "ev-1", "ev-2"]


def test_a_retry_of_a_batch_writes_identical_bytes_under_the_same_key(tmp_path):
    store = FakeObjectStore()
    store.create_bucket(BUCKET)
    spool, _ = make_spool(tmp_path, store=store)
    spool.append(event(1))
    with spool._lock:
        path = spool._rotate()
    spool._put(path)
    spool._put(path)
    (key,) = staged(store)
    assert store.get(BUCKET, key) == gzip.compress(path.read_bytes(), mtime=0)


def test_a_spool_a_crash_left_is_staged_by_the_next_start(tmp_path):
    spool, store = make_spool(tmp_path)
    spool.append(event(1))
    spool.append(event(2))
    del spool  # the process died without a flush
    again, _ = make_spool(tmp_path, store=store)
    assert again.pending() == 1 and not (tmp_path / "spool" / CURRENT).exists()
    assert again.flush() == (1, 0)
    assert [r["uid"] for r in lines_of(store, staged(store)[0])] == ["ev-1", "ev-2"]


def test_the_row_threshold_wakes_the_flusher(tmp_path):
    spool, _ = make_spool(tmp_path, flush_rows=3)
    spool.append(event(1))
    spool.append(event(2))
    assert not spool.wake.is_set()
    spool.append(event(3))
    assert spool.wake.is_set()
    spool.flush()
    assert not spool.wake.is_set() and spool.rows == 0


def test_concurrent_senders_lose_nothing_and_never_interleave_a_line(tmp_path):
    spool, store = make_spool(tmp_path)

    def send(base):
        for n in range(40):
            spool.append(event(base * 100 + n, note="y" * 2000))

    threads = [threading.Thread(target=send, args=(b,)) for b in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    spool.flush()
    uids = [r["uid"] for k in staged(store) for r in lines_of(store, k)]
    assert len(uids) == 200 and len(set(uids)) == 200


def test_the_staging_key_is_the_lake_writers(tmp_path):
    for when in (T0, datetime(2027, 1, 2, 23, 59, 59, tzinfo=UTC)):
        for gz in (True, False):
            assert staging_key(PREFIX, "agent_audit", when, "abc", gz=gz) == lw.staging_key(
                PREFIX, "agent_audit", when, "abc", gz=gz
            )


# ------------------------------------------------------------------ the lake writer reads it


def test_the_lake_writer_commits_what_the_receiver_staged(tmp_path):
    schemas = lw.table_schemas(str(LW_FILES / "schemas"))
    assert "agent_audit" in schemas
    spool, store = make_spool(tmp_path)
    spool.append(event(1))
    key_path = (
        "~/.ssh/id_ed25519"  # scrub-allow: a private key file name the mapper and its test look for
    )
    spool.append(event(2, tool={"qualified": "Read", "arguments": {"path": key_path}}))
    spool.append({"note": "an event with nothing but a note"})  # no id, no time, no tool
    spool.flush()
    lake = FakeLake([schemas["agent_audit"]])
    writer = lw.Writer(
        lake, store, schemas["agent_audit"], namespace="soc", bucket=BUCKET, prefix=PREFIX,
        state_dir=tmp_path / "state", sleep=lambda s: None, clock=lambda: T0,
    )  # fmt: skip
    result = writer.run()
    assert lake.describe("agent_audit").row_count == 3, result
    assert [k for k in staged(store) if "_rejected" in k] == []


# ------------------------------------------------------------------ the settings


def env(tmp_path, **more):
    base = {
        "HNX_AA_LISTEN_HOST": LOOPBACK,
        "HNX_AA_LISTEN_PORT": "8481",
        "HNX_AA_SPOOL_DIR": str(tmp_path / "spool"),
        "HNX_AA_STAGING_BUCKET": BUCKET,
        "HNX_AA_STAGING_PREFIX": PREFIX,
        "HNX_AA_TLP": "amber",
        "HNX_AA_FLUSH_S": "60",
        "HNX_AA_FLUSH_ROWS": "500",
        "HNX_AA_INGEST_KEY": KEY,
    }
    base.update(more)
    return base


def test_a_complete_environment_builds_and_a_bad_one_is_refused_with_exit_2(tmp_path, monkeypatch):
    cfg = aa.Config(env(tmp_path))
    assert (cfg.port, cfg.flush_s, cfg.flush_rows, cfg.tlp) == (8481, 60, 500, "amber")
    for name, value in [
        ("HNX_AA_TLP", "tlp:amber"),
        ("HNX_AA_LISTEN_PORT", "80"),
        ("HNX_AA_LISTEN_PORT", "x"),
        ("HNX_AA_FLUSH_S", "0"),
        ("HNX_AA_FLUSH_ROWS", "0"),
        ("HNX_AA_INGEST_KEY", ""),
        ("HNX_AA_SPOOL_DIR", ""),
    ]:
        with pytest.raises(Refused):
            aa.Config(env(tmp_path, **{name: value}))
        assert aa.main(env(tmp_path, **{name: value})) == 2


def test_the_unit_environment_alone_reaches_the_object_store(tmp_path, monkeypatch):
    """No injected store: the receiver opens its own, from the variables the unit sets, and stages
    through it (a signature-checking loopback server)."""
    s3 = _load("fake_s3", ROOT / "tests/conform/fake_s3.py")
    access = "GKfade0000000000000000face"
    secret = "fake-secret-" + "fade" * 13
    with s3.FakeS3(access, secret, "region-1") as server:
        unit = {
            "HNX_ENDPOINT_OBJECT_STORE": server.url,
            "HNX_AA_S3_REGION": "region-1",
            "HNX_AA_S3_ACCESS_KEY": access,
            "HNX_AA_S3_SECRET_KEY": secret,
        }
        for name, value in unit.items():
            monkeypatch.setenv(name, value)
        spool, httpd, _ = aa.build(env(tmp_path, HNX_AA_LISTEN_PORT=str(free_port()), **unit))
        try:
            spool.store.create_bucket(BUCKET)
            spool.append(event(1))
            spool.flush()
            assert len([k for k in server.buckets[BUCKET] if k.startswith(PREFIX)]) == 1
        finally:
            httpd.server_close()


def free_port() -> int:
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def test_the_flusher_survives_a_failing_flush_and_stops_when_told(tmp_path):
    spool, _ = make_spool(tmp_path)
    calls = []

    def flush():
        calls.append(1)
        raise RuntimeError("boom")

    spool.flush = flush
    stop = threading.Event()
    t = threading.Thread(target=flusher, args=(spool, 3600, stop))
    t.start()
    spool.wake.set()
    for _ in range(100):
        if calls:
            break
        threading.Event().wait(0.02)
    spool.wake.clear()
    spool.wake.set()
    stop.set()
    t.join(timeout=5)
    assert calls and not t.is_alive()


def test_a_hooks_flat_payload_is_a_full_row_and_a_repeat_is_another(server, tmp_path):
    srv, _spool, _ = server
    doc = {
        "source_app": "claude",
        "event_type": "tool_called",
        "tool": {"qualified": "claude.Bash", "command": "ls"},
    }
    answers = [post(srv, doc) for _ in range(2)]
    assert [a[0] for a in answers] == [202, 202]
    rows = [json.loads(ln) for ln in (tmp_path / "spool" / CURRENT).read_text().splitlines()]
    assert len({r["uid"] for r in rows}) == 2
    assert {r["source_app"] for r in rows} == {"claude"}
    assert {r["tool_qualified"] for r in rows} == {"claude.Bash"}
