# SPDX-License-Identifier: Apache-2.0
"""The service restore drill (ADR-0042 step 3): its target, its verdicts and its record."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import drill_target, drills, service_drill
from homelabnext.registry.model import load
from homelabnext.status.mapping import drill_records

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = load(ROOT / "examples" / "services.yml")
ADAPTER = "homelabnext.conform.adapters.lake:make_lake"
NOW = datetime.datetime(2026, 3, 1, 6, 0, tzinfo=datetime.UTC)
ENDPOINTS = {"lake-catalog": "http://drill-catalog:8181", "lake-query": "http://127.0.0.1:8080"}
SITE = {
    "zones": [
        {"id": "data", "subnet": "198.51.100.0/25", "gateway": "198.51.100.1"},
        {"id": "restore", "purpose": "restore", "subnet": "192.0.2.192/26"},
    ],
    "firewall": {"note": "printer.office.example"},
}
CONTENT = "row-of-dumped-data"
LIVE_SECRET = REGISTRY.services["lake-query"].metrics["auth"]["secret"]


def target(**config):
    return {
        "name": "lab",
        "capabilities": {
            "lake-catalog": {
                "versions": ["1.0"],
                "adapter": ADAPTER,
                "config": {"domain": "example.internal", "namespace": "auto", **config},
            },
            "lake-query": {"adapter": ADAPTER},
        },
    }


def render(doc=None, endpoints=ENDPOINTS, site=None):
    return drill_target.render(REGISTRY, "lake-catalog", doc or target(), endpoints, site=site)


# ---------------------------------------------------------------- the target


def test_the_target_is_re_pointed_at_the_drill():
    out = render(site=SITE)
    assert list(out.doc["capabilities"]) == ["lake-catalog"]
    assert out.doc["capabilities"]["lake-catalog"]["config"] == {
        "domain": "drill.invalid",
        "namespace": "auto",
    }
    assert out.environment == {
        "HNX_ENDPOINT_LAKE_CATALOG": "http://drill-catalog:8181",
        "HNX_ENDPOINT_LAKE_QUERY": "http://127.0.0.1:8080",
    }
    restore = {**ENDPOINTS, "lake-catalog": "https://192.0.2.200:8181"}
    assert render(site=SITE, endpoints=restore)
    assert render(target(credential="secret:drill/reader"))


@pytest.mark.parametrize(
    "url",
    [
        "http://198.51.100.40:8181",  # the registry's host of the row
        "http://[::ffff:198.51.100.40]:8181",
        "http://lake-core:8181",
        "http://lake-catalog.svc.example.internal:8181",
        "http://198.51.100.1:8181",  # the site file's
        "http://198.51.100.7:8181",  # nobody's: cannot be judged
        "http://printer.office.example:8181",
        "http://catalog:8181",
        "http://user@drill-catalog:8181",
        "http://drill-catalog",
        "http://drill-catalog:8181/?to=lake-core",
    ],
)
def test_a_live_or_unjudged_address_is_refused(url):
    with pytest.raises(drill_target.Refused, match="endpoint lake-catalog"):
        render(endpoints={**ENDPOINTS, "lake-catalog": url}, site=SITE)


@pytest.mark.parametrize(
    "config",
    [
        {"host": "lake-core"},
        {"host": "198.51.100.40"},
        {"via": "tcp:lake-core:22"},
        {"via_ip": "ssh:198.51.100.40"},
        {"file": "/etc/lake-core/ca"},
        {"other": "tcp:printer.office.example"},
        {"note": "see lake-catalog.svc.example.internal"},
        {"ca_file": "printer.office.example"},
        {"catalog_token_url": "https://drill-idp:443/token"},
        {"nested": [{"deep": "198.51.100.130:8000"}]},
        {"warehouse_env": "HNX_SECRET_LAKE_SCRAPER_PASSWORD"},
        {"catalog_client_secret": "hunter-two"},
        {"resolver": "x"},
    ],
)
def test_a_live_or_unjudged_setting_is_refused(config):
    with pytest.raises(drill_target.Refused) as refused:
        render(target(**config), site=SITE)
    assert next(iter(config)) in str(refused.value)
    assert "hunter-two" not in str(refused.value)


@pytest.mark.parametrize(
    "ref",
    [
        LIVE_SECRET,  # the live registry's
        "secret:lake-query/readers/analyst",  # any other live path
        f"{drill_target.DRILL_STORE}../lake/scraper",
    ],
)
def test_a_live_secret_is_refused(ref):
    with pytest.raises(drill_target.Refused, match="secret"):
        render(target(credential=ref))


def test_a_drill_secret_the_site_file_names_is_refused():
    site = {**SITE, "tailnet": {"key": "secret:drill/reader"}}
    with pytest.raises(drill_target.Refused, match="live secret: secret:drill/reader"):
        render(target(credential="secret:drill/reader"), site=site)


@pytest.mark.parametrize(
    "binding",
    [{"fake": True}, {"adapter": "my_adapters.lake:make"}, {"adapter": ADAPTER, "extra": 1}],
)
def test_a_binding_that_cannot_be_judged_is_refused(binding):
    with pytest.raises(drill_target.Refused):
        render({"capabilities": {"lake-catalog": binding}})


def test_the_command_refuses_by_name_and_writes_nothing(tmp_path, capsys):
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(target(host="lake-core")))
    args = ["target", "--registry", str(ROOT / "examples" / "services.yml"), "--no-site"]
    args += ["--row", "lake-catalog", "--target", str(path), "--out", str(tmp_path / "out.yml")]
    args += [f"--endpoint={k}={v}" for k, v in ENDPOINTS.items()]
    assert drills.main(args) == 1
    assert "lake-core" in capsys.readouterr().err and not (tmp_path / "out.yml").exists()
    path.write_text(yaml.safe_dump(target()))
    assert drills.main([*args, "--env-out", str(tmp_path / "env")]) == 0
    assert "drill.invalid" in (tmp_path / "out.yml").read_text()
    assert "HNX_ENDPOINT_LAKE_CATALOG=" in (tmp_path / "env").read_text()


# ---------------------------------------------------------------- the runner

ENTRY = {"catalog-db": {"rto": "4h", "dump": {"app": "app", "job": "postgres"}}}
ROWS = {"public.tables": 3}


def export_folder(tmp_path, name="export", created="2026-03-01T05:00:00Z", **change):
    folder = tmp_path / name
    (folder / "postgres").mkdir(parents=True)
    data = f"PGDMP {CONTENT}".encode()
    (folder / "postgres" / "catalog.dump").write_bytes(data)
    facts = {"image_digest": "sha256:aaaa", "fingerprint": ROWS, **change}
    manifest = {
        "schema": "homelabnext.compose-app.export/1",
        "app": "app",
        "created": created,
        "jobs": {
            "postgres": {
                "engine": "postgres",
                "files": ["catalog.dump"],
                "dumps": {"catalog.dump": {k: v for k, v in facts.items() if v is not None}},
            }
        },
    }
    (folder / "manifest.json").write_text(json.dumps(manifest))
    digest = hashlib.sha256(data).hexdigest()
    (folder / "listing.sha256").write_text(f"{digest}  postgres/catalog.dump\n")
    return folder


class Fake:
    """An instance that records its calls; ``fail`` names a method that raises."""

    def __init__(self, fail=None, rows=ROWS, passed=True, left=(), seconds=60):
        self.calls, self.fail, self.rows, self.passed = [], fail, rows, passed
        self.left, self.seconds, self.time = list(left), seconds, 0.0

    def clock(self):
        return self.time

    def _do(self, name):
        self.calls.append(name)
        if self.fail == name:
            raise RuntimeError(f"psql said: {CONTENT}")

    def start(self, digests):
        self.digests = dict(digests)
        self._do("start")

    def restore(self, entry, dumps):
        self._do("restore")

    def fingerprint(self, entry, dump):
        self._do("fingerprint")
        return self.rows

    def serve(self):
        self._do("serve")

    def suite(self, target):
        self._do("suite")
        self.time += self.seconds
        return self.passed

    def teardown(self):
        self._do("teardown")
        return self.left


def drill(tmp_path, fake, entries=ENTRY, renderer=render, folder=None, said=None):
    folder = folder or export_folder(tmp_path)
    return service_drill.run(
        entries,
        render=renderer,
        dumps_of=lambda app, job: service_drill.newest([folder], app, job),
        instance=fake,
        clock=fake.clock,
        now=NOW,
        say=(said if said is not None else []).append,
    )


def test_a_good_drill(tmp_path):
    fake = Fake()
    record = drill(tmp_path, fake)
    assert record == {
        "kind": "service",
        "snapshot": "2026-03-01T05:00:00Z",
        "verified": True,
        "suite": "lake-catalog",
        "fingerprint_match": True,
        "duration": 60,
        "last_verified": "2026-03-01T06:00:00Z",
    }
    assert fake.calls == ["start", "restore", "fingerprint", "serve", "suite", "teardown"]
    assert fake.digests == {"catalog-db": "sha256:aaaa"}


def failed(record, reason):
    assert record["verified"] is False and "last_verified" not in record
    assert record["failure"].startswith(f"{reason}: "), record["failure"]


def test_a_corrupted_dump_fails_the_fingerprint(tmp_path):
    fake = Fake(rows={"public.tables": 2})
    record = drill(tmp_path, fake)
    failed(record, "fingerprint-mismatch")
    assert record["fingerprint_match"] is False
    assert "serve" not in fake.calls and fake.calls[-1] == "teardown"
    assert "public.tables" not in json.dumps(record)


def test_a_dump_changed_after_it_was_taken_is_not_restored(tmp_path):
    folder = export_folder(tmp_path)
    (folder / "postgres" / "catalog.dump").write_bytes(b"PGDMP other")
    fake = Fake()
    failed(drill(tmp_path, fake, folder=folder), "dump-corrupt")
    assert fake.calls == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [({"fingerprint": None}, "no-fingerprint"), ({"image_digest": None}, "no-digest")],
)
def test_a_dump_that_cannot_be_judged_is_not_restored(tmp_path, change, reason):
    fake = Fake()
    failed(drill(tmp_path, fake, folder=export_folder(tmp_path, **change)), reason)
    assert fake.calls == []


def test_longer_than_the_rto_fails(tmp_path):
    record = drill(tmp_path, Fake(seconds=4 * 3600 + 1))
    failed(record, "rto-exceeded")
    assert record["duration"] == 4 * 3600 + 1


@pytest.mark.parametrize(
    "fake",
    [Fake(left=["volumes"]), Fake(fail="teardown")],
    ids=["left-behind", "raises"],
)
def test_a_failed_teardown_fails_the_drill(tmp_path, fake):
    failed(drill(tmp_path, fake), "teardown-failed")


@pytest.mark.parametrize(
    ("method", "reason"),
    [
        ("start", "start-failed"),
        ("restore", "restore-failed"),
        ("fingerprint", "restore-failed"),
        ("serve", "unhealthy"),
        ("suite", "suite-failed"),
    ],
)
def test_each_step_has_its_reason_and_is_torn_down(tmp_path, method, reason):
    fake, said = Fake(fail=method), []
    record = drill(tmp_path, fake, said=said)
    failed(record, reason)
    assert fake.calls[-1] == "teardown"
    assert CONTENT not in json.dumps(record) + " ".join(said)


def test_a_suite_that_does_not_pass(tmp_path):
    failed(drill(tmp_path, Fake(passed=False)), "suite-failed")


def test_a_refused_target_starts_nothing(tmp_path):
    fake, said = Fake(), []
    record = drill(tmp_path, fake, renderer=lambda: render(target(host="lake-core")), said=said)
    failed(record, "target-refused")
    assert fake.calls == [] and any("lake-core" in line for line in said)


def test_the_newest_dump_is_restored_and_a_broken_one_is_not_skipped(tmp_path):
    old = export_folder(tmp_path, "old", "2026-02-01T05:00:00Z")
    new = export_folder(tmp_path, "new")
    assert service_drill.newest([old, new], "app", "postgres").created.startswith("2026-03")
    (new / "manifest.json").write_text("{")
    with pytest.raises(service_drill.Failed):
        service_drill.newest([old, new], "app", "postgres")


# ---------------------------------------------------------------- the record


def role_script():
    path = ROOT / "ansible/roles/restore_drill/files/hnx-restore-drill.py"
    spec = importlib.util.spec_from_file_location("hnx_restore_drill_svc", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def judged(doc):
    day = datetime.timedelta(days=1)
    rows = drills.check(doc, NOW, 30 * day, 90 * day, require_export=1)
    return {item: state for item, state, _ in rows}


def test_an_old_guests_only_file_still_loads(tmp_path):
    path = tmp_path / "drills.json"
    guest = {"name": "g", "last_verified": "2026-02-28T00:00:00Z", "snapshot": "vm/1/x"}
    path.write_text(json.dumps({"guests": {"guest:g": guest}}))
    path.chmod(0o640)
    service_drill.save(path, "lake-catalog", drill(tmp_path, Fake()))
    doc = json.loads(path.read_text())
    assert doc["guests"] == {"guest:g": guest} and path.stat().st_mode & 0o777 == 0o640
    assert judged(doc) == {
        "guest:g": "ok",
        "service:lake-catalog": "ok",
        "export-restores": "fail",  # a service drill is no export restore
    }
    assert role_script().load_records(str(path))["guests"] == {"guest:g": guest}


def test_the_record_stays_beside_an_export_record_of_the_same_name(tmp_path):
    path = tmp_path / "drills.json"
    export = {"kind": "export", "source": "export", "last_verified": "2026-02-28T00:00:00Z"}
    path.write_text(json.dumps({"guests": {}, "services": {"lake-catalog": export}, "runs": 4}))
    service_drill.save(path, "lake-catalog", drill(tmp_path, Fake()))
    service_drill.save(path, "lake-catalog", drill(tmp_path / "2", Fake(passed=False)))
    doc = json.loads(path.read_text())
    entry = doc["services"]["lake-catalog"]
    assert {k: v for k, v in entry.items() if k != "service"} == export and doc["runs"] == 4
    assert entry["service"]["last_verified"] == "2026-03-01T06:00:00Z"
    assert judged(doc)["service:lake-catalog"] == "fail"
    assert judged(doc)["export:lake-catalog"] == "ok"
    items = {d.item: d.state for d in drill_records(doc, {}, NOW.timestamp())}
    assert len(items) == 2 and sorted(items.values()) == ["fail", "ok"]
    # the image drill's own update of the export keeps the service record
    records = role_script().load_records(str(path))
    guest = {"id": "guest:g", "name": "g"}
    result = {"snapshot": "vm/1/x", "duration_s": 1}
    role_script().apply_result(records, guest, "s", result, {"lake-catalog": export}, None, "t")
    assert records["services"]["lake-catalog"]["service"] == entry["service"]


def test_a_file_that_is_no_records_file_is_left_alone(tmp_path):
    path = tmp_path / "drills.json"
    path.write_text("[]")
    with pytest.raises(ValueError):
        service_drill.save(path, "lake-catalog", {"verified": True})
    assert path.read_text() == "[]"
