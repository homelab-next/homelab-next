# SPDX-License-Identifier: Apache-2.0
"""The lake writer's health measurements (delivery pipeline, Stage 4): the age of the oldest staged
batch per table (LL-608: a stall that nothing alerted on) and the integrity of every table's
metadata pointers (LL-604), run in process against the object-store fake and a fake catalog.

Every check has three outcomes and the tests hold the third: it can fail to MEASURE, and that is
neither a pass nor a fail (``ok`` None, ``measured 0``, a non-zero exit)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from conformance.fakes.object_store import FakeObjectStore
from conformance.protocols.object_store import ObjectStoreError

ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "modules" / "lake-writer" / "roles" / "lake_writer" / "files"


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


lw = _load("hnx_lake_writer_health", FILES / "hnx_lake_writer.py")

BUCKET = "soc-staging"
PREFIX = "lake-writer/staging/"
NOW = datetime(2026, 11, 28, 12, 30, 0, tzinfo=UTC)
WAREHOUSE = "lake"


@pytest.fixture
def schemas():
    return lw.table_schemas(str(FILES / "schemas"))


@pytest.fixture
def store():
    s = FakeObjectStore()
    s.create_bucket(BUCKET)
    s.create_bucket(WAREHOUSE)
    return s


def stage_at(store, table, when, name="a"):
    key = lw.staging_key(PREFIX, table, when, name)
    store.put(BUCKET, key, b"{}\n")
    return key


def env(tmp_path, **over):
    e = {
        "HNX_LW_STAGING_BUCKET": BUCKET,
        "HNX_LW_STAGING_PREFIX": PREFIX,
        "HNX_LW_STATE_DIR": str(tmp_path / "state"),
        "HNX_LW_SCHEMA_DIR": str(FILES / "schemas"),
        "HNX_LW_LAKE_USER": "writer",
        "HNX_LW_LAKE_WAREHOUSE": "wh",
        "HNX_LW_LAKE_CREDENTIAL": "secret:lake-writer/lake-password",
        "HNX_LW_TABLES": "dns_activity,raw_archive",
    }
    e.update(over)
    return e


def write_last_run(tmp_path, table, ok=True):
    d = tmp_path / "state" / table
    d.mkdir(parents=True, exist_ok=True)
    lw.StateStore(d / "last-run.json").put(
        "last", {"ok": ok, "at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")}
    )


# ------------------------------------------------------------------ the oldest pending age


def test_staged_hour_reads_the_hour_in_the_key_and_nothing_else():
    k = lw.staging_key(PREFIX, "dns_activity", datetime(2026, 11, 28, 7, 41, tzinfo=UTC), "x")
    assert lw.staged_hour(k) == datetime(2026, 11, 28, 7, tzinfo=UTC)
    assert lw.staged_hour(f"{PREFIX}dns_activity/b1.jsonl") is None
    assert lw.staged_hour(f"{PREFIX}dns_activity/dt=2026-13-40/hour=99/b.gz") is None


def test_oldest_pending_is_the_oldest_key_and_counts_keys_without_an_hour():
    keys = [
        lw.staging_key(PREFIX, "t", NOW - timedelta(hours=9), "a"),
        lw.staging_key(PREFIX, "t", NOW - timedelta(hours=1), "b"),
        f"{PREFIX}t/flat.jsonl",
    ]
    age, unparsed = lw.oldest_pending(keys, NOW)
    assert unparsed == 1
    # the key says the HOUR: the age is that hour's start to now (never under the real age)
    assert 9 * 3600 <= age <= 10 * 3600
    assert lw.oldest_pending([], NOW) == (None, 0)


def _status(store, schemas, tmp_path, tables=("dns_activity",), **kw):
    return lw.status(
        store,
        schemas,
        list(tables),
        bucket=BUCKET,
        prefix=PREFIX,
        state_dir=tmp_path / "state",
        max_pending=0,
        max_age_s=0,
        now=NOW,
        **kw,
    )


def test_status_names_a_table_whose_oldest_batch_waited_over_its_limit(store, schemas, tmp_path):
    write_last_run(tmp_path, "dns_activity")
    stage_at(store, "dns_activity", NOW - timedelta(hours=8))
    doc = _status(store, schemas, tmp_path, max_oldest_age_s=6 * 3600)
    assert any("oldest staged object has waited" in p for p in doc["problems"])
    assert doc["tables"]["dns_activity"]["oldest_pending_limit_s"] == 6 * 3600
    # off by default: the existing callers see no new problem
    assert _status(store, schemas, tmp_path)["problems"] == []


def test_a_per_table_limit_overrides_the_default_in_both_directions(store, schemas, tmp_path):
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        stage_at(store, t, NOW - timedelta(hours=3))
    doc = _status(
        store,
        schemas,
        tmp_path,
        tables=("dns_activity", "raw_archive"),
        max_oldest_age_s=6 * 3600,
        oldest_limits={"raw_archive": 3600},
    )
    assert [p.split(":")[0] for p in doc["problems"]] == ["raw_archive"]
    doc = _status(
        store,
        schemas,
        tmp_path,
        tables=("dns_activity",),
        max_oldest_age_s=3600,
        oldest_limits={"dns_activity": 12 * 3600},
    )
    assert doc["problems"] == []


def test_a_staged_key_without_a_write_hour_is_a_finding_not_a_pass(store, schemas, tmp_path):
    write_last_run(tmp_path, "dns_activity")
    store.put(BUCKET, f"{PREFIX}dns_activity/flat.jsonl", b"{}\n")
    doc = _status(store, schemas, tmp_path, max_oldest_age_s=3600)
    assert any("no write hour" in p for p in doc["problems"])


def test_config_reads_the_limits_and_refuses_a_malformed_override(tmp_path):
    cfg = lw.Config(
        env(tmp_path, HNX_LW_MAX_OLDEST_AGE_OVERRIDES="raw_archive=3600, dns_activity=7200")
    )
    assert cfg.max_oldest_age_s == 6 * 3600
    assert cfg.oldest_limits == {"raw_archive": 3600, "dns_activity": 7200}
    for bad in ("raw_archive", "raw_archive=soon", "=5"):
        with pytest.raises(lw.Refused):
            lw.Config(env(tmp_path, HNX_LW_MAX_OLDEST_AGE_OVERRIDES=bad))


def test_status_command_judges_the_default_limit(store, schemas, tmp_path, capsys):
    write_last_run(tmp_path, "dns_activity")
    write_last_run(tmp_path, "raw_archive")
    stage_at(store, "raw_archive", NOW - timedelta(days=3))
    cfg = lw.Config(env(tmp_path))
    assert lw.cmd_status(cfg, schemas, 0, 0, store=store) == lw.EXIT_FAILED
    assert "raw_archive: the oldest staged object" in capsys.readouterr().err


# ------------------------------------------------------------------ metadata integrity


class FakeCatalog:
    """The catalog's load-table reply per table; a table with no entry is unreachable."""

    def __init__(self, docs):
        self.docs = docs

    def load_table_doc(self, namespace, table):
        assert namespace == "soc"
        if table not in self.docs:
            raise lw.LakeError("cannot reach the catalog: ConnectionRefusedError")
        return self.docs[table]


def table_doc(table, *, snapshot=True, location=None):
    loc = location or f"s3://{WAREHOUSE}/soc/{table}/metadata/00003.metadata.json"
    meta = {"current-snapshot-id": 7 if snapshot else -1, "snapshots": []}
    if snapshot:
        meta["snapshots"] = [
            {
                "snapshot-id": 6,
                "manifest-list": f"s3://{WAREHOUSE}/soc/{table}/metadata/snap-6.avro",
            },
            {
                "snapshot-id": 7,
                "manifest-list": f"s3://{WAREHOUSE}/soc/{table}/metadata/snap-7.avro",
            },
        ]
    return {"metadata-location": loc, "metadata": meta}


def put_files(store, table, *, metadata=True, manifest=True):
    if metadata:
        store.put(WAREHOUSE, f"soc/{table}/metadata/00003.metadata.json", b"{}")
    if manifest:
        store.put(WAREHOUSE, f"soc/{table}/metadata/snap-7.avro", b"x")


def test_a_table_whose_metadata_file_and_current_manifest_list_exist_is_ok(store):
    put_files(store, "dns_activity")
    ok, detail = lw.verify_table_metadata(
        FakeCatalog({"dns_activity": table_doc("dns_activity")}), store, "soc", "dns_activity"
    )
    assert ok is True, detail


def test_a_missing_metadata_file_is_the_ll604_finding(store):
    put_files(store, "dns_activity", metadata=False)
    ok, detail = lw.verify_table_metadata(
        FakeCatalog({"dns_activity": table_doc("dns_activity")}), store, "soc", "dns_activity"
    )
    assert ok is False and "metadata file is missing" in detail and "00003.metadata.json" in detail


def test_a_missing_current_manifest_list_is_a_finding_but_an_older_one_is_not_looked_at(store):
    put_files(store, "dns_activity", manifest=False)  # snap-6 (history) is absent too: not judged
    ok, detail = lw.verify_table_metadata(
        FakeCatalog({"dns_activity": table_doc("dns_activity")}), store, "soc", "dns_activity"
    )
    assert ok is False and "manifest list is missing" in detail and "snap-7" in detail


def test_a_table_with_no_snapshot_needs_only_its_metadata_file(store):
    put_files(store, "dns_activity", manifest=False)
    doc = table_doc("dns_activity", snapshot=False)
    assert (
        lw.verify_table_metadata(FakeCatalog({"dns_activity": doc}), store, "soc", "dns_activity")[
            0
        ]
        is True
    )


@pytest.mark.parametrize(
    "doc",
    [
        {"metadata": {}},  # the catalog names no pointer
        {"metadata-location": "file:///etc/x.json", "metadata": {}},  # not an object store URI
        {
            "metadata-location": f"s3://{WAREHOUSE}/a.json",
            "metadata": {"current-snapshot-id": 9, "snapshots": []},
        },
    ],
)
def test_a_pointer_that_cannot_be_followed_is_a_finding(doc, store):
    store.put(WAREHOUSE, "a.json", b"{}")
    ok, _ = lw.verify_table_metadata(FakeCatalog({"t": doc}), store, "soc", "t")
    assert ok is False


def test_an_unreachable_catalog_is_could_not_measure_never_a_verdict(store, tmp_path):
    cfg = lw.Config(env(tmp_path, HNX_LW_TABLES="dns_activity,raw_archive"))
    put_files(store, "dns_activity")
    rep = lw.metadata_report(
        FakeCatalog({"dns_activity": table_doc("dns_activity")}),
        store,
        cfg,
        ["dns_activity", "raw_archive"],
    )
    assert rep["dns_activity"]["ok"] is True
    assert rep["raw_archive"]["ok"] is None and "cannot reach" in rep["raw_archive"]["detail"]


def test_verify_metadata_command_exits_nonzero_for_broken_and_for_unmeasured(
    store, schemas, tmp_path, capsys
):
    cfg = lw.Config(env(tmp_path))
    put_files(store, "dns_activity")
    cat = FakeCatalog(
        {"dns_activity": table_doc("dns_activity"), "raw_archive": table_doc("raw_archive")}
    )
    assert (
        lw.cmd_verify_metadata(cfg, schemas, catalog=cat, store=store) == lw.EXIT_FAILED
    )  # raw_archive files absent
    assert "raw_archive: BROKEN" in capsys.readouterr().err
    put_files(store, "raw_archive")
    assert lw.cmd_verify_metadata(cfg, schemas, catalog=cat, store=store) == lw.EXIT_OK
    capsys.readouterr()
    assert (
        lw.cmd_verify_metadata(cfg, schemas, catalog=FakeCatalog({}), store=store) == lw.EXIT_FAILED
    )
    assert "could not measure" in capsys.readouterr().err


# ------------------------------------------------------------------ the metrics file


def parse(text):
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.rpartition(" ")
            out[name] = float(value)
    return out


def test_export_metrics_writes_lag_limit_and_integrity_and_exits_zero(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path, HNX_LW_MAX_OLDEST_AGE_OVERRIDES="raw_archive=3600"))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    stage_at(store, "raw_archive", NOW - timedelta(hours=5))
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "textfile" / "lake_writer.prom"
    out.parent.mkdir()
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
    assert rc == lw.EXIT_OK
    m = parse(out.read_text())
    assert m['hnx_lake_writer_measured{check="lag"}'] == 1
    assert m['hnx_lake_writer_measured{check="metadata"}'] == 1
    assert (
        5 * 3600 <= m['hnx_lake_writer_oldest_pending_age_seconds{table="raw_archive"}'] <= 6 * 3600
    )
    assert m['hnx_lake_writer_oldest_pending_limit_seconds{table="raw_archive"}'] == 3600
    assert m['hnx_lake_writer_oldest_pending_limit_seconds{table="dns_activity"}'] == 6 * 3600
    # nothing waiting: no age series (an absent series is "nothing pending", the count says 0)
    assert 'hnx_lake_writer_oldest_pending_age_seconds{table="dns_activity"}' not in m
    assert m['hnx_lake_writer_pending_objects{table="dns_activity"}'] == 0
    assert m['hnx_lake_table_metadata_ok{table="dns_activity"}'] == 1
    assert not list(out.parent.glob("*.tmp"))
    # never world-readable: 0600, handed to the exporter's user by --owner (CodeQL py/overly-permissive-file)
    assert out.stat().st_mode & 0o777 == 0o600


def test_export_metrics_reports_a_broken_table_as_zero(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
    put_files(store, "dns_activity")
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    assert lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW) == lw.EXIT_OK
    m = parse(out.read_text())
    assert m['hnx_lake_table_metadata_ok{table="raw_archive"}'] == 0
    assert m['hnx_lake_table_metadata_ok{table="dns_activity"}'] == 1


def test_export_metrics_marks_what_it_could_not_measure_and_exits_nonzero(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path))
    write_last_run(tmp_path, "dns_activity")
    put_files(store, "dns_activity")
    out = tmp_path / "w.prom"
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=FakeCatalog({}), now=NOW)
    assert rc == lw.EXIT_FAILED
    m = parse(out.read_text())
    assert m['hnx_lake_writer_measured{check="lag"}'] == 1
    assert 'hnx_lake_table_metadata_ok{table="dns_activity"}' not in m  # no value invented

    class Down(FakeObjectStore):
        def list(self, *a, **k):
            raise OSError("object store unreachable")

    down = Down()
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=down, catalog=FakeCatalog({}), now=NOW)
    assert rc == lw.EXIT_FAILED
    m = parse(out.read_text())
    assert (
        m['hnx_lake_writer_measured{check="lag"}'] == 0
        and m['hnx_lake_writer_measured{check="metadata"}'] == 0
    )
    assert not any(k.startswith("hnx_lake_writer_pending") for k in m)


def test_rest_catalog_load_table_doc_returns_the_pointer_and_the_metadata():
    from homelabnext.lake.rest_catalog import RestCatalog
    from tests.lake.fake_lab import FakeLab

    with FakeLab() as lab:
        lab.tables[("soc", "t")] = {
            "table-uuid": "u-1",
            "properties": {},
            "snapshots": [{"snapshot-id": 1, "manifest-list": "m1"}],
            "refs": {"main": {"snapshot-id": 1}},
        }
        lab.lakes["soc"] = None
        cat = RestCatalog(lab.url, warehouse="lab")
        doc = cat.load_table_doc("soc", "t")
        assert (
            doc["metadata-location"].startswith("s3://") and doc["metadata"]["table-uuid"] == "u-1"
        )
        assert cat.load_table("soc", "t") == doc["metadata"]


def test_the_health_unit_hands_the_metrics_file_to_a_configured_owner():
    # the export writes 0600, so the unit must name the owner (the site sets its exporter's user; the default is
    # a neutral root, never a product name: X-11)
    root = Path(__file__).resolve().parents[2] / "modules/lake-writer/roles/lake_writer"
    unit = (root / "templates/lake-writer-health.service.j2").read_text(encoding="utf-8")
    assert "--owner {{ lake_writer_textfile_owner }}" in unit
    defaults = yaml.safe_load((root / "defaults/main.yml").read_text(encoding="utf-8"))
    assert defaults["lake_writer_textfile_owner"] == "root"


def test_a_partial_record_exports_not_ok_and_partial_and_a_finished_run_ok(
    store, schemas, tmp_path
):
    # ``ok`` of a finished run: no error and not all rows refused. A partial record (a run that was
    # killed, or is still going) only says "no error so far": it must not read as a healthy finished run.
    cfg = lw.Config(env(tmp_path))
    at = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    for t, last in (
        ("dns_activity", {"ok": True, "at": at, "partial": True}),
        ("raw_archive", {"ok": True, "at": at}),
    ):
        d = tmp_path / "state" / t
        d.mkdir(parents=True)
        lw.StateStore(d / "last-run.json").put("last", last)
    out = tmp_path / "textfile" / "lake_writer.prom"
    out.parent.mkdir()
    lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=None, now=NOW)
    m = parse(out.read_text())
    assert m['hnx_lake_writer_last_run_ok{table="dns_activity"}'] == 0
    assert m['hnx_lake_writer_last_run_partial{table="dns_activity"}'] == 1
    assert m['hnx_lake_writer_last_run_ok{table="raw_archive"}'] == 1
    assert m['hnx_lake_writer_last_run_partial{table="raw_archive"}'] == 0
    # the alert inputs: the record's age, the run budget (0: none) and the foreign-batch count
    assert m['hnx_lake_writer_last_run_age_seconds{table="dns_activity"}'] == 0
    assert m['hnx_lake_writer_run_budget_seconds{table="dns_activity"}'] == 0
    assert m['hnx_lake_writer_foreign_batch_total{table="dns_activity"}'] == 0


def test_export_carries_the_budget_the_age_and_the_foreign_batches(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path, HNX_LW_MAX_RUN_S="1200"))
    d = tmp_path / "state" / "dns_activity"
    d.mkdir(parents=True)
    old = (NOW - timedelta(seconds=3000)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lw.StateStore(d / "last-run.json").put(
        "last", {"ok": True, "at": old, "partial": True, "foreign_batches": 2}
    )
    out = tmp_path / "textfile" / "lake_writer.prom"
    out.parent.mkdir()
    lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=None, now=NOW)
    m = parse(out.read_text())
    assert m['hnx_lake_writer_last_run_age_seconds{table="dns_activity"}'] == 3000
    assert m['hnx_lake_writer_run_budget_seconds{table="dns_activity"}'] == 1200
    assert m['hnx_lake_writer_foreign_batch_total{table="dns_activity"}'] == 2


def test_status_names_a_stale_partial_record_as_an_unfinished_run(store, tmp_path):
    d = tmp_path / "state" / "dns_activity"
    d.mkdir(parents=True)
    old = (NOW - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lw.StateStore(d / "last-run.json").put("last", {"ok": True, "at": old, "partial": True})
    st = lw.status(store, {"dns_activity": 1}, ["dns_activity"], bucket=BUCKET,
                   state_dir=tmp_path / "state", max_pending=0, max_age_s=2400, prefix=PREFIX, now=NOW)  # fmt: skip
    assert any("partial record: the run did not finish" in p for p in st["problems"])


def test_one_unreadable_table_state_is_not_measured_and_the_rest_is_still_exported(
    store, schemas, tmp_path, monkeypatch, capsys
):
    """The health unit once aborted every table's metric on the first PermissionError reading a
    state file (N-30/N-31 blind for all tables): now only that table's last-run series is lost."""
    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    stage_at(store, "dns_activity", NOW - timedelta(hours=2))
    real = lw.last_run

    def denied(state_dir, table):
        if table == "raw_archive":
            raise PermissionError(13, "Permission denied", f"{state_dir}/{table}/last-run.json")
        return real(state_dir, table)

    monkeypatch.setattr(lw, "last_run", denied)
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
    assert rc == lw.EXIT_FAILED  # could not measure is loud, never a green unit
    m = parse(out.read_text())
    assert m['hnx_lake_writer_measured{check="state"}'] == 0
    assert m['hnx_lake_writer_measured{check="lag"}'] == 1
    assert m['hnx_lake_writer_state_readable{table="raw_archive"}'] == 0
    assert m['hnx_lake_writer_state_readable{table="dns_activity"}'] == 1
    assert 'hnx_lake_writer_last_run_ok{table="raw_archive"}' not in m
    assert m['hnx_lake_writer_last_run_ok{table="dns_activity"}'] == 1
    # the object-store and catalog series of every table are still there
    assert m['hnx_lake_writer_oldest_pending_age_seconds{table="dns_activity"}'] >= 2 * 3600
    assert m['hnx_lake_writer_pending_objects{table="raw_archive"}'] == 0
    assert m['hnx_lake_table_metadata_ok{table="raw_archive"}'] == 1
    assert "state not measured: raw_archive" in capsys.readouterr().err
    # a normal run says the state check is made
    monkeypatch.setattr(lw, "last_run", real)
    assert lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW) == lw.EXIT_OK
    assert parse(out.read_text())['hnx_lake_writer_measured{check="state"}'] == 1


def test_status_still_raises_on_an_unreadable_state_unless_told_to_tolerate_it(
    store, schemas, tmp_path, monkeypatch
):
    cfg = lw.Config(env(tmp_path))

    def denied(state_dir, table):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(lw, "last_run", denied)
    kw = {
        "bucket": BUCKET,
        "prefix": PREFIX,
        "state_dir": cfg.state_dir,
        "max_pending": 0,
        "max_age_s": 0,
    }
    with pytest.raises(PermissionError):
        lw.status(store, schemas, ["raw_archive"], **kw)
    r = lw.status(store, schemas, ["raw_archive"], tolerate_unreadable_state=True, **kw)
    assert "state_unreadable" in r["tables"]["raw_archive"]
    assert any("state cannot be read" in p for p in r["problems"])


def test_export_reads_the_state_with_no_write_lock_or_file_creation(
    store, schemas, tmp_path, monkeypatch
):
    """The health unit holds only a read override: reading a table's last-run must not open the
    ``.lock`` sidecar for writing (the unit failed on exactly that), create anything, or quarantine."""
    import homelabnext.state.store as store_mod

    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    sd = tmp_path / "state"
    (
        sd / "raw_archive" / "last-run.json.lock"
    ).unlink()  # the sidecar is gone or unopenable: no matter
    (sd / "dns_activity" / "last-run.json.lock").chmod(0)  # the other user's 0600, unopenable here

    def boom(*a, **k):
        raise AssertionError("the health read path must not lock or write the state")

    monkeypatch.setattr(store_mod, "file_lock", boom)
    monkeypatch.setattr(store_mod, "atomic_write_text", boom)
    before = sorted(str(p) for p in sd.rglob("*"))
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    assert lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW) == lw.EXIT_OK
    m = parse(out.read_text())
    assert m['hnx_lake_writer_measured{check="state"}'] == 1
    assert m['hnx_lake_writer_last_run_ok{table="raw_archive"}'] == 1
    assert sorted(str(p) for p in sd.rglob("*")) == before  # nothing created, nothing renamed


def test_a_corrupt_state_file_is_one_unmeasured_table_not_a_crash(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    bad = tmp_path / "state" / "raw_archive" / "last-run.json"
    bad.write_text("{torn")
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    assert (
        lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
        == lw.EXIT_FAILED
    )
    m = parse(out.read_text())
    assert m['hnx_lake_writer_state_readable{table="raw_archive"}'] == 0
    assert m['hnx_lake_writer_last_run_ok{table="dns_activity"}'] == 1
    assert bad.read_text() == "{torn"  # left for the operator, not quarantined


def test_a_table_that_never_ran_is_exported_as_not_present_not_as_healthy(store, schemas, tmp_path):
    cfg = lw.Config(env(tmp_path))
    write_last_run(tmp_path, "dns_activity")  # raw_archive has no record at all
    for t in ("dns_activity", "raw_archive"):
        put_files(store, t)
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
    m = parse(out.read_text())
    assert m['hnx_lake_writer_last_run_present{table="raw_archive"}'] == 0
    assert m['hnx_lake_writer_last_run_present{table="dns_activity"}'] == 1
    assert 'hnx_lake_writer_last_run_ok{table="raw_archive"}' not in m
    # missing is not unreadable: the state check itself was made
    assert m['hnx_lake_writer_measured{check="state"}'] == 1 and rc == lw.EXIT_OK


def test_an_old_runtime_without_read_only_state_is_a_loud_not_measured_never_a_traceback(
    store, schemas, tmp_path, monkeypatch, capsys
):
    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    real = lw.StateStore

    class Old:
        def __init__(self, path, **kw):
            if "read_only" in kw:
                raise TypeError("__init__() got an unexpected keyword argument 'read_only'")
            self._s = real(path, **kw)

    monkeypatch.setattr(lw, "StateStore", Old)
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
    assert rc == lw.EXIT_FAILED
    m = parse(out.read_text())
    assert m['hnx_lake_writer_measured{check="runtime"}'] == 0
    assert m['hnx_lake_writer_measured{check="state"}'] == 0
    assert (
        m['hnx_lake_writer_measured{check="lag"}'] == 1
    )  # backlog age and metadata still measured
    assert "runtime too old" in capsys.readouterr().err
    with pytest.raises(
        lw.RuntimeTooOld
    ):  # the plain status command refuses, loudly, with its own type
        lw.status(
            store,
            schemas,
            ["raw_archive"],
            bucket=BUCKET,
            prefix=PREFIX,
            state_dir=cfg.state_dir,
            max_pending=0,
            max_age_s=0,
        )


def test_a_table_dir_the_reader_cannot_traverse_is_unreadable_never_ran(
    store, schemas, tmp_path, monkeypatch
):
    """A legacy 0700 table dir answers EACCES. The old is_file() pre-check read that as False, i.e.
    'never ran'; now it is an unreadable table (state_readable 0, measured state 0), and only a
    genuinely missing file is 'never ran'."""
    cfg = lw.Config(env(tmp_path))
    for t in ("dns_activity", "raw_archive"):
        write_last_run(tmp_path, t)
        put_files(store, t)
    target = str(tmp_path / "state" / "raw_archive")
    real_rb, real_stat = Path.read_bytes, Path.stat

    def guard(self):
        if str(self).startswith(target):
            raise PermissionError(13, "Permission denied", str(self))

    def read_bytes(self):
        guard(self)
        return real_rb(self)

    def stat(self, *a, **k):
        guard(self)
        return real_stat(self, *a, **k)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(Path, "stat", stat)
    cat = FakeCatalog({t: table_doc(t) for t in ("dns_activity", "raw_archive")})
    out = tmp_path / "w.prom"
    rc = lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=cat, now=NOW)
    m = parse(out.read_text())
    assert rc == lw.EXIT_FAILED
    assert m['hnx_lake_writer_state_readable{table="raw_archive"}'] == 0
    assert 'hnx_lake_writer_last_run_present{table="raw_archive"}' not in m  # not "never ran"
    assert m['hnx_lake_writer_measured{check="state"}'] == 0
    assert m['hnx_lake_writer_last_run_present{table="dns_activity"}'] == 1


def test_rows_rejected_and_rejected_objects_are_exported_so_a_partial_reject_run_is_not_silent(
    store, schemas, tmp_path
):
    """A partial-reject run is ``ok=True`` (one row through is enough): without these metrics,
    rows dead-lettered to ``<table>/_rejected/`` never raise an alert.  Reproduces the kanban
    'Lake writer REJECTS batches = lost data' finding (1,623 process_activity null-name rows,
    775 raw_archive unknown-column rows): both must surface as per-table series so a Prometheus
    rule can page on either the last-run reject count or the standing _rejected/ backlog.
    """
    cfg = lw.Config(env(tmp_path, HNX_LW_TABLES="process_activity,raw_archive"))
    at = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    # a run that wrote something AND dropped 1,623 nulls: ok stayed 1, nothing else told us
    d = tmp_path / "state" / "process_activity"
    d.mkdir(parents=True)
    lw.StateStore(d / "last-run.json").put(
        "last", {"ok": True, "at": at, "rows_written": 50, "rows_rejected": 1623}
    )
    # a table with no reject this run but 2 standing _rejected/ objects in the staging bucket
    d = tmp_path / "state" / "raw_archive"
    d.mkdir(parents=True)
    lw.StateStore(d / "last-run.json").put(
        "last", {"ok": True, "at": at, "rows_written": 10, "rows_rejected": 0}
    )
    store.put(BUCKET, f"{PREFIX}raw_archive/_rejected/a.jsonl", b"{}\n")
    store.put(BUCKET, f"{PREFIX}raw_archive/_rejected/b.jsonl", b"{}\n")
    out = tmp_path / "w.prom"
    lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=None, now=NOW)
    m = parse(out.read_text())
    # last-run rows_rejected is exported per table
    assert m['hnx_lake_writer_rows_rejected{table="process_activity"}'] == 1623
    assert m['hnx_lake_writer_rows_rejected{table="raw_archive"}'] == 0
    # the staging-bucket _rejected/ backlog is exported too (standing, across runs)
    assert m['hnx_lake_writer_rejected_objects{table="raw_archive"}'] == 2
    assert m['hnx_lake_writer_rejected_objects{table="process_activity"}'] == 0
    # the run reads ``ok`` even though 1,623 rows were silently dead-lettered: this is exactly
    # the gap the two new series close (LL-186: a check that is not scheduled is not a control)
    assert m['hnx_lake_writer_last_run_ok{table="process_activity"}'] == 1


def test_the_row_counters_of_the_last_run_are_exported_per_table_as_counters(
    store, schemas, tmp_path
):
    """LL-661: committed and staged rows per table, so a rule has two rates to compare."""
    cfg = lw.Config(env(tmp_path, HNX_LW_TABLES="process_activity,raw_archive"))
    at = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    d = tmp_path / "state" / "process_activity"
    d.mkdir(parents=True)
    totals = {"rows_staged": 900, "rows_committed": 700, "rows_rejected": 5, "mean_rows": 2.0}
    lw.StateStore(d / "last-run.json").put("last", {"ok": True, "at": at, "totals": totals})
    # a record from before the counters existed exports none, and never an invented zero
    d = tmp_path / "state" / "raw_archive"
    d.mkdir(parents=True)
    lw.StateStore(d / "last-run.json").put("last", {"ok": True, "at": at})
    out = tmp_path / "w.prom"
    lw.cmd_export_metrics(cfg, schemas, out, store=store, catalog=None, now=NOW)
    text = out.read_text()
    m = parse(text)
    assert m['hnx_lake_writer_rows_staged_total{table="process_activity"}'] == 900
    assert m['hnx_lake_writer_rows_committed_total{table="process_activity"}'] == 700
    assert m['hnx_lake_writer_rows_rejected_total{table="process_activity"}'] == 5
    assert not [
        k for k in m if k.startswith("hnx_lake_writer_rows_staged_total") and "raw_archive" in k
    ]
    assert "# TYPE hnx_lake_writer_rows_staged_total counter" in text
    assert "# TYPE hnx_lake_writer_rows_committed_total counter" in text


def test_a_stalled_list_is_retried_by_the_export_and_shows_in_the_metrics(
    tmp_path, store, schemas, monkeypatch
):
    class Stalls(FakeObjectStore):
        left = 1

        def list(self, *args, **kw):
            if self.left:
                self.left -= 1
                raise ObjectStoreError("transport error talking to the object store: TimeoutError")
            return super().list(*args, **kw)

    stalled = Stalls()
    stalled.create_bucket(BUCKET)
    monkeypatch.setattr(lw, "LIST_RETRY_DELAYS_S", (0,))
    cfg = lw.Config(env(tmp_path))
    out = tmp_path / "out.prom"
    lw.cmd_export_metrics(cfg, schemas, str(out), store=stalled, catalog=FakeCatalog({}))
    text = out.read_text()
    assert 'hnx_lake_writer_measured{check="lag"} 1\n' in text
    assert "\nhnx_lake_writer_export_list_retries 1\n" in text


def test_the_writers_cumulative_list_retries_are_exported(tmp_path, schemas):
    lag = {
        "dns_activity": {
            "pending": 0,
            "rejected_objects": 0,
            "oldest_pending_age_s": None,
            "oldest_pending_unparsed": 0,
            "oldest_pending_limit_s": 0,
            "last": {
                "ok": True,
                "at": "2026-11-22T11:00:00Z",
                "totals": {"list_retries": 3, "list_lost_s": 36.5},
            },
        }
    }
    text = lw.render_metrics(["dns_activity"], lag, None, datetime(2026, 11, 22, 12, tzinfo=UTC))
    assert 'hnx_lake_writer_list_retries_total{table="dns_activity"} 3\n' in text
    assert 'hnx_lake_writer_list_lost_seconds_total{table="dns_activity"} 36.5\n' in text
