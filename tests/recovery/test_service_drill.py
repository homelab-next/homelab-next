# SPDX-License-Identifier: Apache-2.0
"""The service restore drill (ADR-0042 step 3): its target, its verdicts and its record."""

from __future__ import annotations

import copy
import dataclasses
import datetime
import hashlib
import importlib.util
import json
import threading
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
ENDPOINTS = {"lake-catalog": "http://drill-catalog:8181", "lake-query": "http://127.0.0.1:18080"}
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


PUBLISHED = drill_target.published_ports(drill_target.LAB_COMPOSE, {})


def render(doc=None, endpoints=ENDPOINTS, site=None, registry=REGISTRY, ports=(18080,)):
    return drill_target.render(
        registry,
        "lake-catalog",
        doc or target(),
        endpoints,
        site=site,
        drill_ports=frozenset(ports),
        published=PUBLISHED,
    )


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
        "HNX_ENDPOINT_LAKE_QUERY": "http://127.0.0.1:18080",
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
        {"endpoint_hint": "https://drill-catalog:443/x"},
        {"note": "somewhere.example.org"},
        {"note": "other.example.internal"},
        {"via": "somewhere.example.org:5432"},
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
    args += [f"--endpoint={k}={v}" for k, v in ENDPOINTS.items()] + ["--drill-port=18080"]
    assert drills.main(args) == 1
    assert "lake-core" in capsys.readouterr().err and not (tmp_path / "out.yml").exists()
    path.write_text(yaml.safe_dump(target()))
    assert drills.main([*args, "--env-out", str(tmp_path / "env")]) == 0
    assert "drill.invalid" in (tmp_path / "out.yml").read_text()
    assert "HNX_ENDPOINT_LAKE_CATALOG=" in (tmp_path / "env").read_text()


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Pass-Word",
        "passphrase",
        "pwd",
        "apikey",
        "API_KEY",
        "api-key",
        "auth",
        "Authorization",
        "private_key_file",
        "access_key_id",
        "secretName",
        "bearer",
        "client_credentials",
        "session_cookie",
    ],
)
def test_a_setting_named_like_a_credential_holds_no_literal(key):
    for config in ({key: "hunter-two"}, {key: {"value": "hunter-two"}}, {key: 7}):
        with pytest.raises(drill_target.Refused, match="not a secret reference"):
            render(target(**config))
    assert render(target(**{key: "secret:drill/reader"}))


@pytest.mark.parametrize(
    "value",
    ["167772161", "0x0a000001", "10.1", "10.0.1", "012.0.0.1", "0xa.0.0.1", 167772161, "10.1:80"],
)
def test_an_address_in_a_short_or_numeric_form_is_refused(value):
    with pytest.raises(drill_target.Refused):
        render(target(peer=value), site=SITE)


def test_a_plain_number_is_no_address():
    assert render(target(peer="8181", warehouse="1", max_bytes=10**9))


def test_a_relative_file_path_is_a_path_and_a_host_is_not():
    for path in ("config/x.yaml", "x.json", "certs/ca.pem"):
        assert render(target(x=path)), path
    bad = ("example.org", "config/example.org", "../x.yaml", "example.org/x.yaml")
    for value in (*bad, "lake-core/x.yaml", "tcp:x.yaml", "x.example.internal/a.yaml"):
        with pytest.raises(drill_target.Refused):
            render(target(x=value))


@pytest.mark.parametrize(
    "change",
    [
        {"features": {"t": "secret:area/live"}},
        {"features": ["secret:area/live"]},
        {"features": ["lake-core"]},
        {"features": "x"},
        {"versions": ["secret:area/live"]},
        {"versions": ["192.0.2.1"]},
        {"versions": [1.0]},
        {"waive": {"a-check": "see secret:area/live"}},
        {"waive": ["x"]},
        {"config": ["x"]},
    ],
)
def test_every_kept_key_is_judged(change):
    doc = target()
    doc["capabilities"]["lake-catalog"].update(change)
    with pytest.raises(drill_target.Refused):
        render(doc)


@pytest.mark.parametrize(
    "name",
    [
        "lake:os",
        "lake:os.system",
        "lake:make_lake.__globals__",
        "lake:Path",
        "lake:nothing",
        "nothing:make",
        "../lake:make_lake",
        "lake.lake:make_lake",
        "lake:make_lake:x",
    ],
)
def test_only_what_an_adapter_module_defines_is_an_adapter(name):
    doc = target()
    doc["capabilities"]["lake-catalog"]["adapter"] = f"homelabnext.conform.adapters.{name}"
    with pytest.raises(drill_target.Refused, match="adapter"):
        render(doc)


@pytest.mark.parametrize("port", [8181, 8080])
def test_loopback_on_a_port_the_lab_publishes_is_refused(port):
    url = f"http://127.0.0.1:{port}"
    for ports in ((18080,), (18080, port)):
        with pytest.raises(drill_target.Refused, match="loopback"):
            render(endpoints={**ENDPOINTS, "lake-catalog": url}, ports=ports)
        with pytest.raises(drill_target.Refused, match="loopback"):
            render(target(peer=f"localhost:{port}"), ports=ports)


def test_a_port_only_the_compose_file_publishes_is_refused_on_loopback():
    live = {r.port for r in REGISTRY.sorted_services()}
    live |= {(r.metrics or {}).get("port") for r in REGISTRY.sorted_services()}
    port = min(PUBLISHED - live)
    with pytest.raises(drill_target.Refused, match="the lab publishes"):
        render(endpoints={**ENDPOINTS, "lake-query": f"http://127.0.0.1:{port}"}, ports=(port,))


def test_loopback_needs_the_drill_s_ports():
    with pytest.raises(drill_target.Refused, match="loopback"):
        render(ports=())
    with pytest.raises(drill_target.Refused, match="loopback"):
        render(target(peer="127.0.0.1"))
    assert render(target(peer="127.0.0.1:18080"))


def test_a_port_the_live_registry_names_is_refused_on_loopback():
    port = REGISTRY.services["lake-query"].port
    assert port not in PUBLISHED
    with pytest.raises(drill_target.Refused, match="the lab publishes"):
        render(endpoints={**ENDPOINTS, "lake-query": f"http://127.0.0.1:{port}"}, ports=(port,))


def test_the_published_ports_follow_the_settings_of_the_lab(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text('services:\n  a:\n    ports: ["${B:-192.0.2.1}:${P:-1000}:80"]\n')
    (tmp_path / ".env").write_text("P=1001\n")
    assert drill_target.published_ports(compose, {"P": "1002"}) == {1000, 1001, 1002}


@pytest.mark.parametrize("address", ["192.0.2.200", "127.0.0.1"])
def test_a_registry_host_is_live_in_a_restore_zone_and_on_loopback(address):
    registry = copy.deepcopy(REGISTRY)
    registry.hosts["other"] = dataclasses.replace(
        registry.hosts["lake-core"], name="other", address=address
    )
    url = f"http://{address}:18080"
    assert render(site=SITE, endpoints={**ENDPOINTS, "lake-query": url})
    with pytest.raises(drill_target.Refused, match="registry host other"):
        render(site=SITE, registry=registry, endpoints={**ENDPOINTS, "lake-query": url})


def test_a_name_under_the_live_domain_is_live():
    url = "http://new.example.internal:8181"
    with pytest.raises(drill_target.Refused, match=r"a live name under example\.internal"):
        render(endpoints={**ENDPOINTS, "lake-catalog": url})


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
    [({"fingerprint": None}, "no-fingerprint")],
)
def test_a_dump_that_cannot_be_judged_is_not_restored(tmp_path, change, reason):
    fake = Fake()
    failed(drill(tmp_path, fake, folder=export_folder(tmp_path, **change)), reason)
    assert fake.calls == []


def two_dumps(tmp_path, **second):
    """An export whose job holds two dumps, the second one's facts changed by ``second``."""
    folder = export_folder(tmp_path)
    data = b"PGDMP second"
    (folder / "postgres" / "second.dump").write_bytes(data)
    with (folder / "listing.sha256").open("a") as fh:
        fh.write(f"{hashlib.sha256(data).hexdigest()}  postgres/second.dump\n")
    doc = json.loads((folder / "manifest.json").read_text())
    job = doc["jobs"]["postgres"]
    job["files"].append("second.dump")
    facts = {**job["dumps"]["catalog.dump"], **second}
    job["dumps"]["second.dump"] = {k: v for k, v in facts.items() if v is not None}
    (folder / "manifest.json").write_text(json.dumps(doc))
    return folder


@pytest.mark.parametrize(
    ("second", "reason"),
    [({"fingerprint": None}, "no-fingerprint")],
)
def test_every_dump_of_a_job_is_judged(tmp_path, second, reason):
    fake = Fake()
    failed(drill(tmp_path, fake, folder=two_dumps(tmp_path, **second)), reason)
    assert fake.calls == []


@pytest.mark.parametrize("change", ["stale", "another app"])
def test_a_manifest_that_is_not_this_job_s_dump_is_not_restored(tmp_path, change):
    folder = export_folder(tmp_path)
    doc = json.loads((folder / "manifest.json").read_text())
    if change == "stale":
        doc["jobs"]["postgres"]["stale"] = True
    else:
        doc["app"] = "other"
    (folder / "manifest.json").write_text(json.dumps(doc))
    fake = Fake()
    failed(drill(tmp_path, fake, folder=folder), "no-dump")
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


def beside(writer, other):
    """``writer`` with ``other`` started in a thread just before it, which must wait for it."""
    thread = threading.Thread(target=other)

    def write(*args, **kwargs):
        if not thread.ident:
            thread.start()
            thread.join(0.5)
            assert thread.is_alive(), "the second writer did not wait"
        return writer(*args, **kwargs)

    return write, thread


def test_two_drills_that_write_one_file_both_keep_their_record(tmp_path, monkeypatch):
    path = tmp_path / "drills.json"
    write, thread = beside(
        service_drill.atomic_write_text,
        lambda: service_drill.save(path, "second", {"verified": False}),
    )
    monkeypatch.setattr(service_drill, "atomic_write_text", write)
    service_drill.save(path, "first", {"verified": False})
    thread.join(30)
    assert set(json.loads(path.read_text())["services"]) == {"first", "second"}


def test_the_image_drill_does_not_lose_a_service_record(tmp_path, monkeypatch):
    path = tmp_path / "drills.json"
    script = role_script()
    read_before = script.load_records(str(path))
    service_drill.save(path, "first", {"verified": False})
    write, thread = beside(
        script.atomic_write, lambda: service_drill.save(path, "second", {"verified": False})
    )
    monkeypatch.setattr(script, "atomic_write", write)
    script.save_records(str(path), read_before)
    thread.join(30)
    assert set(json.loads(path.read_text())["services"]) == {"first", "second"}


def test_a_record_dated_in_the_future_fails_in_both_readers():
    record = {"last_verified": "2026-03-02T00:00:00Z", "verified": True}
    doc = {"guests": {}, "services": {"lake-catalog": {"service": record}}}
    assert judged(doc)["service:lake-catalog"] == "fail"
    (d,) = drill_records(doc, {}, NOW.timestamp())
    assert d.state == "fail" and "future" in d.summary


def test_a_stateful_row_that_was_never_drilled_is_shown():
    stateful = sorted(r.name for r in REGISTRY.sorted_services() if r.recovery)
    assert "lake-catalog" in stateful
    empty = {"guests": {}, "services": {}}
    assert drills.never_drilled(empty, REGISTRY) == stateful
    record = {"services": {"lake-catalog": {"service": {}}}}
    assert "lake-catalog" not in drills.never_drilled(record, REGISTRY)
    (d,) = drill_records({"services": {}}, {"rows": ["lake-catalog"]}, NOW.timestamp())
    assert (d.item, d.state) == ("service:lake-catalog", "warn") and "never drilled" in d.summary


@pytest.mark.parametrize("strict", [[], ["--strict"]])
def test_the_command_warns_of_a_never_drilled_row_and_does_not_fail_for_it(
    tmp_path, capsys, strict
):
    records = tmp_path / "drills.json"
    guest = {"last_verified": "2026-02-28T00:00:00Z", "snapshot": "s", "duration_s": 1}
    records.write_text(json.dumps({"guests": {"guest:g": guest}, "services": {}}))
    base = ["check", "--records", str(records), "--now", "2026-03-01T06:00:00Z", *strict]
    doc = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())
    for row in doc["services"].values():
        row.pop("recovery", None)
    entry = {"engine": "sql", "method": "pg-dump", "schedule": "24h", "retain": 14}
    entry |= {"rto": "1h", "rpo": "24h", "dump": {"app": "a", "job": "postgres"}}
    doc["services"]["lake-catalog"]["recovery"] = {"catalog-db": entry}
    registry = tmp_path / "services.yml"
    registry.write_text(yaml.safe_dump(doc))
    export = {"kind": "export", "source": "export", "guest": "guest:g", "snapshot": "s"}
    export["last_verified"] = "2026-02-28T00:00:00Z"
    records.write_text(json.dumps({"guests": {"guest:g": guest}, "services": {"a": export}}))
    assert drills.main([*base, "--rto", str(registry)]) == 0
    out = capsys.readouterr().out
    assert "WARN  service:lake-catalog: never drilled as a service (not judged)" in out
    assert drills.main(base) == 0 and "never drilled" not in capsys.readouterr().out


class Upgrading(Fake):
    """A :class:`Fake` that keeps every start; ``gone`` are digests no registry holds, ``bad``
    digests whose restore fails."""

    def __init__(self, gone=(), bad=(), **kwargs):
        super().__init__(**kwargs)
        self.gone, self.bad, self.started = set(gone), set(bad), []

    def start(self, digests):
        self.started.append(dict(digests))
        self._do("start")
        if self.gone & set(digests.values()):
            raise service_drill.ImageGone

    def restore(self, entry, dumps):
        self._do("restore")
        if self.bad & set(self.started[-1].values()):
            raise RuntimeError(CONTENT)


OLD = {"catalog-db": "sha256:aaaa"}
NEW = {"catalog-db": "sha256:cccc"}


def drill_pinned(tmp_path, fake, current, keep=None, **facts):
    folder = export_folder(tmp_path, **facts)
    return service_drill.run(
        ENTRY,
        render=render,
        dumps_of=lambda app, job: service_drill.newest([folder], app, job),
        instance=fake,
        clock=fake.clock,
        now=NOW,
        current=current,
        **({} if keep is None else {"keep": keep}),
    )


def test_a_differing_current_pin_is_restored_after_the_writing_digest(tmp_path):
    fake = Upgrading()
    record = drill_pinned(tmp_path, fake, NEW)
    assert fake.started == [OLD, NEW]
    assert record["verified"] is True and record["current_pin"] == "restored"
    assert record["duration"] == 60 and fake.calls.count("teardown") == 2


def test_the_same_current_pin_is_restored_once(tmp_path):
    fake = Upgrading()
    record = drill_pinned(tmp_path, fake, OLD)
    assert fake.started == [OLD]
    assert record["verified"] is True and record["current_pin"] == "same"


def test_a_current_pin_that_does_not_restore_fails_the_drill(tmp_path):
    record = drill_pinned(tmp_path, Upgrading(bad=["sha256:cccc"]), NEW)
    failed(record, "restore-failed")
    assert record["current_pin"] == "failed" and "current pin failed" in record["failure"]
    assert CONTENT not in json.dumps(record)


@pytest.mark.parametrize("broken", [{"bad": ["sha256:aaaa"]}, {"left": ["volumes"]}])
def test_no_second_restore_after_a_failed_first_or_a_dirty_teardown(tmp_path, broken):
    fake = Upgrading(**broken)
    record = drill_pinned(tmp_path, fake, NEW)
    assert fake.started == [OLD] and record["current_pin"] == "not-tried"
    assert record["verified"] is False


def test_a_writing_image_that_is_gone_is_its_own_outcome(tmp_path):
    fake = Upgrading(gone=["sha256:aaaa"])
    record = drill_pinned(tmp_path, fake, NEW)
    failed(record, "image-gone")
    assert record["outcome"] == "image-gone"
    assert service_drill.REASONS["image-gone"] in record["failure"]
    # the current pin is still tried: it is what would be restored with
    assert fake.started == [OLD, NEW] and record["current_pin"] == "restored"


def test_a_current_image_that_is_gone_says_which(tmp_path):
    record = drill_pinned(tmp_path, Upgrading(gone=["sha256:cccc"]), NEW)
    failed(record, "current-image-gone")
    assert record["outcome"] == "image-gone"


@pytest.mark.parametrize("digest", [None, "latest"])
def test_a_dump_with_no_digest_is_not_proven(tmp_path, digest):
    fake = Upgrading()
    record = drill_pinned(tmp_path / "a", fake, None, image_digest=digest)
    assert record["outcome"] == "not-proven" and record["verified"] is False
    assert not {"last_failure", "failure", "last_verified"} & set(record)
    assert record["not_proven"].startswith("no-digest: ") and fake.started == []
    # with a current pin it is restored with that, and still proves nothing about the writer
    fake = Upgrading()
    record = drill_pinned(tmp_path / "b", fake, NEW, image_digest=digest)
    assert fake.started == [NEW] and record["outcome"] == "not-proven"
    assert record["verified"] is False and "last_failure" not in record
    assert record["current_pin"] == "not-tried"


def test_a_dump_with_no_digest_that_does_not_restore_fails(tmp_path):
    record = drill_pinned(tmp_path, Upgrading(bad=["sha256:cccc"]), NEW, image_digest=None)
    failed(record, "restore-failed")
    assert "outcome" not in record


def test_a_not_proven_drill_is_neither_a_pass_nor_a_failure_to_the_reader(tmp_path):
    path = tmp_path / "drills.json"
    unproven = drill_pinned(tmp_path / "a", Upgrading(), None, image_digest=None)

    def judged():
        row = json.loads(path.read_text())["services"]["lake-catalog"]["service"]
        month = datetime.timedelta(days=30)
        return drills.judge(row, NOW, month, 3 * month)

    service_drill.save(path, "lake-catalog", unproven)
    state, why = judged()
    assert state == "fail" and "never verified" in why and "not proven" in why
    service_drill.save(path, "lake-catalog", drill(tmp_path / "b", Fake()))
    service_drill.save(path, "lake-catalog", unproven)
    state, why = judged()
    assert state == "warn" and "not proven" in why
    # a failure it has not answered stays
    service_drill.save(path, "lake-catalog", drill(tmp_path / "c", Fake(passed=False)))
    service_drill.save(path, "lake-catalog", unproven)
    state, why = judged()
    assert state == "fail" and "suite" in why


def test_the_hub_shows_a_not_proven_drill():
    row = {"last_verified": "2026-03-01T04:00:00Z"}
    row |= {"last_not_proven": "2026-03-01T05:00:00Z", "not_proven": "no-digest: x"}
    never = {k: v for k, v in row.items() if k != "last_verified"}
    out = drill_records(
        {"services": {"a": {"service": row}, "b": {"service": never}}}, {}, NOW.timestamp()
    )
    got = {d.item: (d.state, d.summary) for d in out}
    assert got["service:a"][0] == "warn" and "not proven" in got["service:a"][1]
    assert got["service:b"][0] == "unknown" and "not proven" in got["service:b"][1]


class Dies(Upgrading):
    """The process ends as the second instance starts."""

    def start(self, digests):
        if self.started:
            raise KeyboardInterrupt
        super().start(digests)


def test_the_first_restore_is_kept_before_the_second_starts(tmp_path):
    path = tmp_path / "drills.json"
    month = datetime.timedelta(days=30)

    def row():
        return json.loads(path.read_text())["services"]["lake-catalog"]["service"]

    def judged():
        hub = drill_records(json.loads(path.read_text()), {}, NOW.timestamp())
        return drills.judge(row(), NOW, month, 3 * month), (hub[0].state, hub[0].summary)

    def keep(record):
        service_drill.save(path, "lake-catalog", record)

    def interrupted(name, fake):
        with pytest.raises(KeyboardInterrupt):
            drill_pinned(tmp_path / name, fake, NEW, keep=keep)

    interrupted("a", Dies())
    assert row()["current_pin"] == "pending" and row()["writing_verified"]
    assert row()["verified"] is False and "last_verified" not in row()
    (state, why), (hub, summary) = judged()
    assert state == "fail" and "never verified" in why and "did not finish" in why
    assert hub == "unknown" and "did not finish" in summary

    # the full record replaces it
    record = drill_pinned(tmp_path / "b", Upgrading(), NEW, keep=keep)
    service_drill.save(path, "lake-catalog", record)
    assert row()["current_pin"] == "restored" and "writing_verified" not in row()
    assert judged()[0][0] == "ok"

    # after an earlier pass: a warning, not a silent ok
    interrupted("c", Dies())
    (state, why), (hub, summary) = judged()
    assert state == "warn" and "did not finish" in why
    assert hub == "warn" and "did not finish" in summary

    # a failure it has not answered stays
    failing = drill_pinned(tmp_path / "d", Upgrading(bad=["sha256:cccc"]), NEW)
    service_drill.save(path, "lake-catalog", failing)
    interrupted("e", Dies())
    assert judged()[0][0] == "fail" and "current pin failed" in row()["failure"]


def test_the_first_restore_s_failure_is_kept_too(tmp_path):
    kept = []
    with pytest.raises(KeyboardInterrupt):
        drill_pinned(tmp_path, Dies(gone=["sha256:aaaa"]), NEW, keep=kept.append)
    [record] = kept
    assert record["current_pin"] == "pending" and record["outcome"] == "image-gone"
    assert record["last_failure"] and "writing_verified" not in record


def test_nothing_is_kept_early_when_there_is_no_second_restore(tmp_path):
    kept = []
    drill_pinned(tmp_path, Upgrading(), OLD, keep=kept.append)
    assert kept == []


def test_a_record_that_cannot_be_kept_early_does_not_stop_the_drill(tmp_path):
    def keep(record):
        raise OSError("disk full")

    record = drill_pinned(tmp_path, Upgrading(), NEW, keep=keep)
    assert record["verified"] is True and record["current_pin"] == "restored"


@pytest.mark.parametrize("method", ["restore", "fingerprint", "serve", "suite"])
def test_an_image_gone_after_the_start_of_the_current_pin_says_which(tmp_path, method):
    class Late(Upgrading):
        def _do(self, name):
            super()._do(name)
            if name == method and self.started[-1] == NEW:
                raise service_drill.ImageGone

    record = drill_pinned(tmp_path, Late(), NEW)
    failed(record, "current-image-gone")
