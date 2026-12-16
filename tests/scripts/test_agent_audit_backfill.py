# SPDX-License-Identifier: Apache-2.0
"""The agent-audit backfill tool: plan, stage (deterministic, resumable, rejects), upload, and the
lake writer's read of what it staged (synthetic archive only; the object store is the in-memory fake)."""

from __future__ import annotations

import gzip
import importlib.machinery
import importlib.util
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conformance.fakes.object_store import FakeObjectStore
from homelabnext.lake import FakeLake

ROOT = Path(__file__).resolve().parents[2]
LW_FILES = ROOT / "modules/lake-writer/roles/lake_writer/files"
AA_SCRIPT = ROOT / "modules/audit-trail/roles/audit_trail/files/hnx_audit_trail.py"


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


bf = _load("agent_audit_backfill", ROOT / "tools/migrate/agent_audit_backfill.py")
lw = _load("hnx_lake_writer", LW_FILES / "hnx_lake_writer.py")
aa = _load("hnx_audit_trail", AA_SCRIPT)

SCHEMA = (
    "CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,"
    " correlation_id TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '',"
    " timestamp_utc TEXT NOT NULL DEFAULT '', action_type TEXT NOT NULL DEFAULT '',"
    " action_outcome TEXT NOT NULL DEFAULT '', source_app TEXT NOT NULL DEFAULT '',"
    " tool_qualified TEXT NOT NULL DEFAULT '', event_json TEXT NOT NULL)"
)
BUCKET = "soc-staging"
PREFIX = "lake-writer/staging/"
T0 = datetime(2026, 12, 15, 9, 0, tzinfo=UTC)


def event(n: int, ts: str | None, app: str = "claude") -> dict:
    ev = {
        "schema_version": 1,
        "event_id": f"ev-{n}",
        "session_id": "sess-1",
        "source": {"app": app},
        "action": {"type": "tool_call", "outcome": "success"},
        "tool": {"name": "Bash", "qualified": "Bash", "command": "ls"},
    }
    if ts is not None:
        ev["timestamp_utc"] = ts
    return ev


def _insert(con, n: int, text: str, ts: str, app: str) -> None:
    con.execute(
        "INSERT INTO audit_events (event_id, timestamp_utc, source_app, event_json) VALUES (?,?,?,?)",
        (f"ev-{n}", ts, app, text),
    )


@pytest.fixture
def db(tmp_path):
    """Seven rows: ids 1-3 in the 08:00 hour, 4 is not JSON, 5 has no time (takes row 3's), 6-7 in
    the 09:00 hour of the same day, 8 in the next day."""
    path = tmp_path / "audit.db"
    con = sqlite3.connect(path)
    con.execute(SCHEMA)
    rows = [
        (1, event(1, "2026-12-01T08:05:00+00:00"), "2026-12-01T08:05:00+00:00", "claude"),
        (2, event(2, "2026-12-01T08:10:00+00:00"), "2026-12-01T08:10:00+00:00", "claude"),
        (3, event(3, "2026-12-01T08:59:59Z"), "2026-12-01T08:59:59Z", "codex"),
        (4, None, "2026-12-01T09:00:00Z", "codex"),
        (5, event(5, None), "", "codex"),
        (6, event(6, "2026-12-01T09:30:00+00:00"), "2026-12-01T09:30:00+00:00", "claude"),
        (7, event(7, "2026-12-01T11:30:00+02:00"), "2026-12-01T11:30:00+02:00", "claude"),
        (8, event(8, "2026-12-02T00:00:01Z"), "2026-12-02T00:00:01Z", "claude"),
    ]
    for n, ev, ts, app in rows:
        _insert(con, n, "{not json" if ev is None else json.dumps(ev), ts, app)
    con.commit()
    con.close()
    return path


def tree(out: Path) -> dict[str, bytes]:
    return {
        p.relative_to(out).as_posix(): p.read_bytes()
        for p in sorted(out.rglob("*"))
        if p.is_file() and p.name != bf.CHECKPOINT
    }


def keys(out: Path) -> list[str]:
    return [k for k, _ in bf.staged_files(out)]


def lines(out: Path, key: str) -> list[dict]:
    return [json.loads(x) for x in gzip.decompress((out / key).read_bytes()).decode().splitlines()]


def test_plan_counts_and_never_writes(db):
    before = db.read_bytes()
    report = bf.plan(db)
    assert db.read_bytes() == before
    assert report["rows"] == 8 and (report["first_id"], report["last_id"]) == (1, 8)
    assert report["rows_per_source_app"] == {"claude": 5, "codex": 3}
    assert report["rows_per_utc_day"] == {"2026-12-01": 6, "2026-12-02": 1, "unreadable": 1}
    assert report["oldest"] == "2026-12-01T08:05:00+00:00"
    assert report["newest"] == "2026-12-02T00:00:01+00:00"


def test_plan_opens_read_only(db):
    con = bf._open_ro(db)
    with pytest.raises(sqlite3.OperationalError):
        con.execute("DELETE FROM audit_events")
    con.close()


def test_plan_refuses_a_file_that_is_not_an_audit_database(tmp_path):
    other = tmp_path / "other.db"
    sqlite3.connect(other).close()
    with pytest.raises(bf.BackfillError):
        bf.plan(other)
    with pytest.raises(bf.BackfillError):
        bf.plan(tmp_path / "missing.db")


def test_stage_writes_one_object_per_hour_in_the_receivers_layout(db, tmp_path):
    out = tmp_path / "out"
    summary = bf.stage(db, out)
    assert keys(out) == [
        "agent_audit/dt=2026-12-01/hour=08/backfill-1-5.ndjson.gz",
        "agent_audit/dt=2026-12-01/hour=09/backfill-6-7.ndjson.gz",
        "agent_audit/dt=2026-12-02/hour=00/backfill-8-8.ndjson.gz",
    ]
    assert summary["total"] == {"rows": 8, "staged_rows": 7, "rejected": 1, "objects": 3}
    first = lines(out, keys(out)[0])
    assert [r["uid"] for r in first] == ["ev-1", "ev-2", "ev-3", "ev-5"]
    assert all("tlp" not in r and r["labels"] == {"hnx_tlp": "amber"} for r in first)
    # the row without a time takes the time of the row before it; the +02:00 row is 09:30 UTC
    carried = first[3]
    assert carried["uid"] == "ev-5" and carried["time"].startswith("2026-12-01T08:59:59")
    assert lines(out, keys(out)[1])[1]["time"].startswith("2026-12-01T09:30:00")  # +02:00 folded


def test_a_line_equals_what_the_receiver_writes(db, tmp_path):
    out = tmp_path / "out"
    bf.stage(db, out)
    ev = event(1, "2026-12-01T08:05:00+00:00")
    row = bf.row_from_event(ev, "amber")
    got = gzip.decompress((out / keys(out)[0]).read_bytes()).decode().splitlines()[0]
    assert got == aa.staged_line(row, "amber")
    assert bf.staged_line(row, "amber") == aa.staged_line(row, "amber")


def test_the_staging_key_is_the_lake_writers():
    for when in (T0, datetime(2027, 1, 2, 23, 59, 59, tzinfo=UTC)):
        for gz in (True, False):
            assert bf.staging_key(PREFIX, "agent_audit", when, "abc", gz=gz) == lw.staging_key(
                PREFIX, "agent_audit", when, "abc", gz=gz
            )


def test_a_rerun_makes_the_same_keys_and_bytes(db, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    bf.stage(db, a, batch_rows=2)
    bf.stage(db, b, batch_rows=2)
    assert tree(a) == tree(b) and tree(a)
    again = tree(a)
    summary = bf.stage(db, a, batch_rows=2)  # nothing left to do: the same files
    assert tree(a) == again and summary["this_run"]["rows"] == 0


def test_batch_rows_splits_an_hour_and_names_follow_the_id_range(db, tmp_path):
    out = tmp_path / "out"
    bf.stage(db, out, batch_rows=2)
    assert [k.rsplit("/", 1)[1] for k in keys(out)[:2]] == [
        "backfill-1-2.ndjson.gz",
        "backfill-3-5.ndjson.gz",
    ]


def test_resume_continues_after_the_checkpoint_and_equals_a_single_run(db, tmp_path):
    whole = tmp_path / "whole"
    bf.stage(db, whole, batch_rows=2)
    part = tmp_path / "part"
    bf.stage(db, part, batch_rows=2)
    # roll back to just after the first batch (id 2), as a crash after it would leave things; the
    # later batches are removed and a stray rejected line past the mark is what a crash may leave
    cp = json.loads((part / bf.CHECKPOINT).read_text())
    assert (part / bf.REJECTED).stat().st_size  # row 4 is on file; the resume must not double it
    for rel in keys(part):
        if int(rel.split("backfill-")[1].split("-")[0]) > 2:
            (part / rel).unlink()
    cp.update(last_id=2, carry_time="2026-12-01T08:10:00+00:00", rejected_bytes=0,
              rows=2, staged_rows=2, rejected=0, objects=1)  # fmt: skip
    (part / bf.CHECKPOINT).write_text(json.dumps(cp))
    summary = bf.stage(db, part, batch_rows=2)
    assert summary["resumed_from_id"] == 2 and summary["this_run"]["rows"] == 6
    assert tree(part) == tree(whole)  # the rejected file too: it was cut back to the mark first
    assert summary["total"] == {"rows": 8, "staged_rows": 7, "rejected": 1, "objects": 4}


def test_resume_with_other_settings_is_refused(db, tmp_path):
    out = tmp_path / "out"
    bf.stage(db, out)
    with pytest.raises(bf.BackfillError, match="other settings"):
        bf.stage(db, out, tlp="red")


def test_a_row_that_does_not_parse_is_rejected_and_the_run_goes_on(db, tmp_path):
    out = tmp_path / "out"
    con = sqlite3.connect(db)
    _insert(con, 9, "[1, 2]", "2026-12-02T00:10:00Z", "claude")  # JSON, not an object
    con.commit()
    con.close()
    summary = bf.stage(db, out)
    rejected = [json.loads(x) for x in (out / bf.REJECTED).read_text().splitlines()]
    assert [r["id"] for r in rejected] == [4, 9]
    assert all(r["reason"] for r in rejected)
    assert summary["total"]["rejected"] == 2 and summary["total"]["staged_rows"] == 7
    assert "{not json" not in (out / bf.REJECTED).read_text()  # the reason, not the payload


def test_since_and_until_bound_the_run(db, tmp_path):
    out = tmp_path / "out"
    summary = bf.stage(db, out, since="2026-12-02", until="2026-12-03")
    assert summary["total"]["rows"] == 1 and keys(out) == [
        "agent_audit/dt=2026-12-02/hour=00/backfill-8-8.ndjson.gz"
    ]


def test_a_bad_tlp_is_refused(db, tmp_path):
    with pytest.raises(bf.BackfillError, match="--tlp"):
        bf.stage(db, tmp_path / "out", tlp="tlp:amber")


def test_the_lake_writer_commits_the_staged_batches_and_a_replay_adds_nothing(db, tmp_path):
    out = tmp_path / "out"
    bf.stage(db, out)
    store = FakeObjectStore()
    store.create_bucket(BUCKET)
    bf.upload(out, store, BUCKET, PREFIX)
    schemas = lw.table_schemas(str(LW_FILES / "schemas"))
    lake = FakeLake([schemas["agent_audit"]])

    def run(state):
        return lw.Writer(
            lake, store, schemas["agent_audit"], namespace="soc", bucket=BUCKET, prefix=PREFIX,
            state_dir=tmp_path / state, sleep=lambda s: None, clock=lambda: T0,
        ).run()  # fmt: skip

    result = run("state")
    assert lake.describe("agent_audit").row_count == 7, result
    # the same objects again (a rerun of stage and upload) under a fresh writer state: no new rows
    out2 = tmp_path / "out2"
    bf.stage(db, out2)
    store2 = FakeObjectStore()
    store2.create_bucket(BUCKET)
    bf.upload(out2, store2, BUCKET, PREFIX)
    lw.Writer(
        lake, store2, schemas["agent_audit"], namespace="soc", bucket=BUCKET, prefix=PREFIX,
        state_dir=tmp_path / "state2", sleep=lambda s: None, clock=lambda: T0,
    ).run()  # fmt: skip
    assert lake.describe("agent_audit").row_count == 7


def test_upload_skips_keys_already_present_and_deletes_nothing(db, tmp_path):
    out = tmp_path / "out"
    bf.stage(db, out)
    store = FakeObjectStore()
    store.create_bucket(BUCKET)
    first_key = keys(out)[0]
    store.put(BUCKET, PREFIX + first_key, b"already there, other bytes")
    store.put(BUCKET, PREFIX + "unrelated/object", b"x")
    report = bf.upload(out, store, BUCKET, PREFIX)
    assert (report["objects"], report["uploaded"], report["skipped_existing"]) == (3, 2, 1)
    assert store.get(BUCKET, PREFIX + first_key) == b"already there, other bytes"
    assert store.get(BUCKET, PREFIX + "unrelated/object") == b"x"
    assert store.get(BUCKET, PREFIX + keys(out)[1]) == (out / keys(out)[1]).read_bytes()
    again = bf.upload(out, store, BUCKET, PREFIX)
    assert (again["uploaded"], again["skipped_existing"]) == (0, 3)


def test_upload_with_nothing_staged_is_an_error(tmp_path):
    store = FakeObjectStore()
    store.create_bucket(BUCKET)
    with pytest.raises(bf.BackfillError):
        bf.upload(tmp_path, store, BUCKET)


def test_the_command_line_prints_json_and_exits_2_on_a_refusal(db, tmp_path, capsys):
    assert bf.main(["plan", "--db", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["rows"] == 8
    assert bf.main(["stage", "--db", str(db), "--out", str(tmp_path / "o")]) == 0
    assert json.loads(capsys.readouterr().out)["total"]["objects"] == 3
    assert bf.main(["plan", "--db", str(tmp_path / "none.db")]) == 2


def test_upload_reads_credentials_by_name_from_the_environment(monkeypatch):
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return object()

    import homelabnext.conform.adapters.s3 as s3

    monkeypatch.setattr(s3, "make_object_store", fake)
    bf.open_store({"HNX_AA_S3_ACCESS_VAR": "MY_ACCESS", "HNX_ENDPOINT_OBJECT_STORE": "set"})
    assert (
        seen["access_key_env"] == "MY_ACCESS" and seen["secret_key_env"] == "HNX_AA_S3_SECRET_KEY"
    )
    assert seen["region_env"] == "HNX_AA_S3_REGION" and seen["bucket_prefix"] == ""


def test_upload_opens_the_real_store_from_the_environment_alone(db, tmp_path, monkeypatch, capsys):
    s3 = _load("fake_s3", ROOT / "tests/conform/fake_s3.py")
    access = "GKfade0000000000000000face"
    secret = "fake-secret-" + "fade" * 13
    out = str(tmp_path / "o")
    upload = ["upload", "--out", out, "--bucket", BUCKET, "--prefix", PREFIX]
    assert bf.main(["stage", "--db", str(db), "--out", out]) == 0
    monkeypatch.delenv("HNX_ENDPOINT_OBJECT_STORE", raising=False)
    assert bf.main(upload) == 2
    assert "HNX_ENDPOINT_OBJECT_STORE is not set" in capsys.readouterr().err
    with s3.FakeS3(access, secret, "region-1") as server:
        monkeypatch.setenv("HNX_ENDPOINT_OBJECT_STORE", server.url)
        monkeypatch.setenv("HNX_AA_S3_REGION", "region-1")
        monkeypatch.setenv("HNX_AA_S3_ACCESS_KEY", access)
        monkeypatch.setenv("HNX_AA_S3_SECRET_KEY", secret)
        bf.open_store().create_bucket(BUCKET)
        assert bf.main(upload) == 0
        assert len(server.buckets[BUCKET]) == 3
        assert bf.main(upload) == 0  # every key is there already
        assert len(server.buckets[BUCKET]) == 3
