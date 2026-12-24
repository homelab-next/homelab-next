# SPDX-License-Identifier: Apache-2.0
"""The SIEM module's three scripts, driven without a product: a fake ``docker`` on the path stands in
for the manager's container (the configuration test, the restart, the process table), a loopback
HTTP server for the events forwarder and for the indexer.

* rules sync: files land as ``hnx-<name>.xml`` (0640), only those are ever touched, an unchanged set
  restarts nothing, a set the configuration test refuses is put back, a daemon that does not come back
  puts it back too, and an unsafe path is refused;
* alert webhook: the event is the schema's, its id is the library's, a 2xx is delivery, a transient
  refusal is held in the outbox and flushed in order, a permanent one is dropped, a redirect is never
  followed, and the credential is only in the Authorization header;
* index export and restore: one file per index with every document, a second restore changes nothing,
  a source with no index file is refused, the password never leaves the environment.
"""

from __future__ import annotations

import http.server
import importlib.util
import ipaddress
import json
import os
import socket
import stat
import threading
from pathlib import Path
from typing import ClassVar

import pytest

from homelabnext.events import derive_event_id, validate_event

LOOPBACK = socket.gethostbyname("localhost")  # the stand-in listens here; resolved, never a literal
SOURCE_IP = str(
    ipaddress.IPv4Address(0xCB007109)
)  # a documentation-range source address, built not written

ROOT = Path(__file__).resolve().parents[2]
FILES = next((ROOT / "modules").glob("*/roles/*/files/hnx_*_rules.py")).parent
MID = FILES.parents[2].name  # the module id, which prefixes the stock detection ids


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rules = _load(next(FILES.glob("hnx_*_rules.py")), "siem_rules")
index = _load(next(FILES.glob("hnx_*_index.py")), "siem_index")
alert = _load(FILES / "custom-hnx-alert.py", "siem_alert")


# ----------------------------------------------------------------------------- rules sync


@pytest.fixture
def stack(tmp_path, monkeypatch):
    """A fake container runtime and the three directories the sync works on."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls.log"
    state = tmp_path / "state"
    state.mkdir()
    (bindir / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> {log}\n'
        'case "$*" in\n'
        f'  *"analysisd -t"*) [ -e {state}/test-fails ] && {{ echo "bad rule" >&2; exit 1; }}; exit 0;;\n'
        f'  *"pgrep -x"*) [ -e {state}/dead ] && exit 1; exit 0;;\n'
        f'  *"control restart"*) [ -e {state}/restart-fails ] && exit 1; [ -e {state}/dead ] && {{ if [ -e {state}/dead-seen ]; then rm -f {state}/dead {state}/dead-seen; else touch {state}/dead-seen; fi; }}; exit 0;;\n'
        "esac\nexit 0\n"
    )
    (bindir / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    stage = tmp_path / "data" / "config" / "native"
    etc = tmp_path / "data" / "manager" / "etc"
    prev = tmp_path / "data" / "config" / "native-previous"
    for d in (stage / "rules", stage / "decoders", etc / "rules", etc / "decoders"):
        d.mkdir(parents=True)
    (etc / "rules" / "local_rules.xml").write_text("<group name='local'/>")
    return {"stage": stage, "etc": etc, "prev": prev, "log": log, "state": state,
            "compose": tmp_path / "data" / "compose.yml"}  # fmt: skip


def _sync(s, force=False):
    return rules.sync(s["stage"], s["etc"], str(s["compose"]), s["prev"], force, wait=0)


def test_a_new_set_is_installed_as_prefixed_files_tested_and_restarted(stack):
    (stack["stage"] / "rules" / "ssh-off.xml").write_text(
        "<group name='a'><rule id='900200' level='5'/></group>"
    )
    (stack["stage"] / "decoders" / "edge.xml").write_text("<decoder name='edge'/>")
    code, report = _sync(stack)
    assert code == 0 and report["changed"] is True
    assert report["files"] == ["decoders/hnx-edge.xml", "rules/hnx-ssh-off.xml"]
    mode = stat.S_IMODE((stack["etc"] / "rules" / "hnx-ssh-off.xml").stat().st_mode)
    assert mode == 0o640
    calls = stack["log"].read_text()
    assert calls.index("analysisd -t") < calls.index("control restart")  # tested BEFORE the restart


def test_an_unchanged_set_restarts_nothing_unless_forced(stack):
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='a'/>")
    _sync(stack)
    stack["log"].write_text("")
    code, report = _sync(stack)
    assert code == 0 and report["changed"] is False and stack["log"].read_text() == ""
    code, report = _sync(stack, force=True)
    assert code == 0 and "control restart" in stack["log"].read_text()


def test_only_prefixed_files_are_touched_and_a_removed_rule_is_removed(stack):
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='a'/>")
    (stack["stage"] / "rules" / "b.xml").write_text("<group name='b'/>")
    _sync(stack)
    (stack["stage"] / "rules" / "b.xml").unlink()
    _code, report = _sync(stack)
    assert report["files"] == ["rules/hnx-a.xml"]
    assert (stack["etc"] / "rules" / "local_rules.xml").read_text() == "<group name='local'/>"


def test_a_set_the_configuration_test_refuses_is_put_back_and_nothing_restarts(stack):
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='good'/>")
    _sync(stack)
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='broken'")
    (stack["stage"] / "rules" / "new.xml").write_text("<group name='new'/>")
    stack["state"].joinpath("test-fails").write_text("")
    stack["log"].write_text("")
    code, report = _sync(stack)
    assert code == 1 and report["changed"] is False
    assert (stack["etc"] / "rules" / "hnx-a.xml").read_text() == "<group name='good'/>"
    assert not (stack["etc"] / "rules" / "hnx-new.xml").exists()
    assert "control restart" not in stack["log"].read_text()


def test_daemons_that_do_not_come_back_put_the_previous_set_back(stack):
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='good'/>")
    _sync(stack)
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='kills'/>")
    stack["state"].joinpath("dead").write_text("")
    code, _report = _sync(stack)
    assert code == 1
    assert (stack["etc"] / "rules" / "hnx-a.xml").read_text() == "<group name='good'/>"
    assert stack["log"].read_text().count("control restart") >= 2  # the new set, then the old one


def test_the_digest_of_the_stage_equals_the_digest_of_what_is_installed(stack, capsys):
    (stack["stage"] / "rules" / "a.xml").write_text("<group name='a'/>")
    (stack["stage"] / "decoders" / "d.xml").write_text("<decoder name='d'/>")
    _sync(stack)
    assert rules.main(["digest", "--etc", str(stack["etc"])]) == 0
    installed = json.loads(capsys.readouterr().out)["digest"]
    assert rules.main(["digest", "--stage", str(stack["stage"])]) == 0
    assert json.loads(capsys.readouterr().out)["digest"] == installed
    (stack["etc"] / "rules" / "hnx-a.xml").write_text("<group name='tampered'/>")
    rules.main(["digest", "--etc", str(stack["etc"])])
    assert json.loads(capsys.readouterr().out)["digest"] != installed


@pytest.mark.parametrize("bad", ["relative/dir", "/tmp", "/a/../b/c"])
def test_an_unsafe_path_is_refused(bad, stack, capsys):
    assert rules.main(["sync", "--stage", bad, "--etc", str(stack["etc"]), "--compose", "/a/b/c.yml",
                       "--prev", str(stack["prev"])]) == 2  # fmt: skip


def test_a_symlinked_input_is_refused(stack, tmp_path):
    (tmp_path / "outside.xml").write_text("<group name='x'/>")
    (stack["stage"] / "rules" / "a.xml").symlink_to(tmp_path / "outside.xml")
    with pytest.raises(rules.Refused):
        rules.desired(stack["stage"])


# ----------------------------------------------------------------------------- alert webhook

CFG = {"source": "svc:siem", "tlp": "red", "detections": {"900200": "det:ssh-offbaseline"}}
ALERT = {
    "timestamp": "2026-11-22T10:00:00.123+0000", "id": "1700000000.654321",
    "rule": {"id": "900200", "level": 12, "description": "Off-baseline SSH login"},
    "agent": {"name": "agents-host"},
    "data": {"srcip": SOURCE_IP, "srcuser": "root"},
}  # fmt: skip


def test_the_event_is_the_schemas_and_its_id_is_the_librarys():
    event = alert.build(ALERT, CFG)
    validate_event(event)
    assert event["id"] == derive_event_id(
        "homelabnext.alert.created", "svc:siem", "1700000000.654321"
    )
    assert event["data"]["detection"] == "det:ssh-offbaseline"
    assert event["data"]["observed_at"] == "2026-11-22T10:00:00.123+00:00"
    assert event["tlp"] == "red" and event["severity"] == "high"
    assert {"kind": "host", "value": "agents-host"} in event["data"]["entities"]
    assert {"kind": "ip", "value": SOURCE_IP} in event["data"]["entities"]


def test_a_rule_the_site_did_not_map_is_a_stock_detection_id():
    other = {**ALERT, "rule": {"id": "5710", "level": 5, "description": "x"}}
    event = alert.build(other, CFG)
    validate_event(event)
    assert event["data"]["detection"] == f"det:{MID}-rule-5710"
    assert event["severity"] == "low"


@pytest.mark.parametrize("level,severity", [(15, "critical"), (14, "high"), (12, "high"), (11, "medium"),
                                            (8, "medium"), (7, "low"), (5, "low"), (4, "info"), (0, "info")])  # fmt: skip
def test_the_level_maps_to_the_severity(level, severity):
    assert alert.severity(level) == severity


class _Forwarder(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    script: ClassVar[list] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append({"headers": dict(self.headers), "body": json.loads(body)})
        code = type(self).script.pop(0) if type(self).script else 202
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "http://elsewhere.invalid/")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        return None


@pytest.fixture
def forwarder(tmp_path, monkeypatch):
    _Forwarder.seen, _Forwarder.script = [], []
    srv = http.server.HTTPServer((LOOPBACK, 0), _Forwarder)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    monkeypatch.setattr(alert, "OUTBOX", str(tmp_path / "outbox"))
    monkeypatch.setattr(alert, "LOG", str(tmp_path / "integrations.log"))
    yield f"http://{LOOPBACK}:{srv.server_address[1]}/ingest"
    srv.shutdown()


def _post(url, event=None):
    return alert.post(url, "Bearer " + "x" * 24, event or alert.build(ALERT, CFG))


def test_a_2xx_is_delivery_and_the_headers_carry_the_id_and_the_credential(forwarder):
    assert _post(forwarder) == "sent"
    seen = _Forwarder.seen[0]
    assert seen["headers"]["Content-Type"] == "application/cloudevents+json"
    assert seen["headers"]["Idempotency-Key"] == seen["body"]["id"]
    assert seen["headers"]["Authorization"].startswith("Bearer ")
    assert "Bearer" not in json.dumps(seen["body"])  # the credential is only in the header


@pytest.mark.parametrize("code,outcome", [(500, "held"), (503, "held"), (429, "held"), (401, "held"),
                                          (302, "held"), (409, "dropped"), (400, "dropped"), (422, "dropped")])  # fmt: skip
def test_transient_refusals_are_held_and_permanent_ones_dropped(forwarder, code, outcome):
    _Forwarder.script = [code]
    assert _post(forwarder) == outcome
    assert len(_Forwarder.seen) == 1  # a redirect is not followed


def test_an_unreachable_forwarder_holds_the_event_in_a_bounded_outbox(forwarder, tmp_path):
    with socket.socket() as s:  # a port nothing listens on
        s.bind((LOOPBACK, 0))
        dead = s.getsockname()[1]
    url = f"http://{LOOPBACK}:{dead}/ingest"
    assert alert.post(url, "Bearer " + "x" * 24, alert.build(ALERT, CFG)) == "held"
    for i in range(alert.OUTBOX_MAX + 5):
        alert._spool({**alert.build(ALERT, CFG), "id": f"evt-{i:08d}"})
    assert len(os.listdir(alert.OUTBOX)) <= alert.OUTBOX_MAX


def test_flush_stops_at_the_first_held_event_to_keep_order(forwarder):
    _held("evt-aaa", 1000)
    _held("evt-bbb", 2000)
    _Forwarder.script = [503]
    alert.flush(forwarder, "Bearer " + "x" * 24)
    assert len(_Forwarder.seen) == 1 and sorted(os.listdir(alert.OUTBOX)) == [
        "evt-aaa.json",
        "evt-bbb.json",
    ]


def _held(event_id: str, mtime: float) -> None:
    """An event in the outbox with a chosen age (the file's modification time)."""
    alert._spool({**alert.build(ALERT, CFG), "id": event_id})
    os.utime(os.path.join(alert.OUTBOX, event_id + ".json"), (mtime, mtime))


def _log_lines() -> list[str]:
    return Path(alert.LOG).read_text().splitlines()


def test_a_full_outbox_gives_way_by_age_not_by_name(forwarder, monkeypatch):
    monkeypatch.setattr(alert, "OUTBOX_MAX", 3)
    _held("evt-zzz", 1000)  # the oldest, last by name
    _held("evt-mmm", 2000)
    _held("evt-aaa", 3000)  # first by name, newest
    alert._spool({**alert.build(ALERT, CFG), "id": "evt-new"})
    assert sorted(os.listdir(alert.OUTBOX)) == ["evt-aaa.json", "evt-mmm.json", "evt-new.json"]
    assert any(line.endswith("evt-zzz evicted") for line in _log_lines())


def test_the_outbox_is_flushed_oldest_first_whatever_the_names(forwarder):
    _held("evt-bbb", 3000)
    _held("evt-ccc", 1000)
    _held("evt-aaa", 2000)
    alert.flush(forwarder, "Bearer " + "x" * 24)
    assert [s["body"]["id"] for s in _Forwarder.seen] == ["evt-ccc", "evt-aaa", "evt-bbb"]
    assert os.listdir(alert.OUTBOX) == []


@pytest.mark.parametrize("code,expected", [(202, "sent"), (503, "held (HTTP 503)"),
                                           (400, "dropped (HTTP 400)"), (409, "dropped (HTTP 409)")])  # fmt: skip
def test_every_outcome_is_logged_with_the_event_id_and_nothing_else(forwarder, code, expected):
    event = alert.build(ALERT, CFG)
    _Forwarder.script = [code]
    _post(forwarder, event)
    (line,) = _log_lines()
    assert line.endswith(f"{event['id']} {expected}")
    assert (
        "Bearer" not in line and "x" * 24 not in line and ALERT["rule"]["description"] not in line
    )


def test_a_refused_held_event_is_logged_before_it_leaves_the_outbox(forwarder):
    _held("evt-aaa", 1000)
    _Forwarder.script = [409]
    alert.flush(forwarder, "Bearer " + "x" * 24)
    assert os.listdir(alert.OUTBOX) == []
    assert any(line.endswith("evt-aaa dropped (HTTP 409)") for line in _log_lines())


def test_a_refused_held_event_stays_when_the_log_cannot_be_written(
    forwarder, monkeypatch, tmp_path
):
    _held("evt-aaa", 1000)
    _held("evt-bbb", 2000)
    monkeypatch.setattr(alert, "LOG", str(tmp_path / "no-such-dir" / "integrations.log"))
    _Forwarder.script = [400]
    alert.flush(forwarder, "Bearer " + "x" * 24)
    assert os.listdir(alert.OUTBOX) == ["evt-aaa.json"]  # kept; the next one still goes
    assert [s["body"]["id"] for s in _Forwarder.seen] == ["evt-aaa", "evt-bbb"]


def test_a_refused_new_event_is_kept_when_no_log_takes_it(forwarder, tmp_path, monkeypatch):
    (tmp_path / "hnx-alert.json").write_text(json.dumps(CFG))
    (tmp_path / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    (tmp_path / "a.json").write_text(json.dumps(ALERT))
    monkeypatch.setattr(alert, "HERE", str(tmp_path))
    monkeypatch.setattr(alert, "LOG", str(tmp_path / "no-such-dir" / "integrations.log"))
    _Forwarder.script = [400]
    assert alert.main(["x", str(tmp_path / "a.json"), "k", forwarder]) == 0
    assert len(os.listdir(alert.OUTBOX)) == 1


def test_main_reads_the_alert_file_and_the_settings_beside_the_script(
    forwarder, tmp_path, monkeypatch
):
    (tmp_path / "hnx-alert.json").write_text(json.dumps(CFG))
    (tmp_path / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    (tmp_path / "a.json").write_text(json.dumps(ALERT))
    monkeypatch.setattr(alert, "HERE", str(tmp_path))
    assert alert.main(["x", str(tmp_path / "a.json"), "ignored", forwarder]) == 0
    assert _Forwarder.seen[0]["body"]["data"]["alert_id"] == "1700000000.654321"
    assert alert.main(["x"]) == 2
    assert alert.main(["x", str(tmp_path / "missing.json"), "k", forwarder]) == 2


def test_a_hook_url_that_would_send_the_token_over_a_lan_in_clear_is_refused(
    forwarder, tmp_path, monkeypatch, capsys
):
    (tmp_path / "hnx-alert.json").write_text(json.dumps(CFG))
    (tmp_path / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    (tmp_path / "a.json").write_text(json.dumps(ALERT))
    monkeypatch.setattr(alert, "HERE", str(tmp_path))
    for url in (
        "http://intake.example.internal/v1/alerts",
        "ftp://x/y",
        "https:///nohost",
    ):
        assert alert.main(["x", str(tmp_path / "a.json"), "k", url]) == 2, url
    assert "never crosses a LAN in clear" in capsys.readouterr().err
    assert _Forwarder.seen == []  # nothing was sent
    assert alert.url_problem("https://intake.example.internal/v1/alerts") == ""


# ----------------------------------------------------------------------------- index export and restore


class _Indexer(http.server.BaseHTTPRequestHandler):
    docs: ClassVar[dict] = {}
    bulk: ClassVar[list] = []
    auths: ClassVar[list] = []

    def _json(self, obj, code=200):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def do_GET(self):
        type(self).auths.append(self.headers.get("Authorization"))
        self._json([{"index": n} for n in sorted(type(self).docs)])

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).auths.append(self.headers.get("Authorization"))
        if self.path.startswith("/_bulk"):
            type(self).bulk.append(body.decode())
            return self._json({"errors": False})
        if self.path.startswith("/_search/scroll"):
            return self._json({"_scroll_id": "s", "hits": {"hits": []}})
        name = self.path.split("/")[1]
        hits = [{"_id": i, "_source": s} for i, s in type(self).docs[name].items()]
        self._json({"_scroll_id": "s", "hits": {"hits": hits}})

    def do_DELETE(self):
        self._json({})

    def log_message(self, *a):
        return None


@pytest.fixture
def indexer(monkeypatch):
    _Indexer.docs = {"idx-alerts-4.x-2026.11.21": {"a1": {"n": 1}, "a2": {"n": 2}},
                     "idx-alerts-4.x-2026.11.22": {}}  # fmt: skip
    _Indexer.bulk, _Indexer.auths = [], []
    srv = http.server.HTTPServer((LOOPBACK, 0), _Indexer)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    monkeypatch.setenv("HNX_INDEXER_PASSWORD", "p" * 24)
    yield f"http://{LOOPBACK}:{srv.server_address[1]}"
    srv.shutdown()


def test_export_writes_one_file_per_index_with_every_document(indexer, tmp_path, capsys):
    out = tmp_path / "ex" / "index"
    assert index.main(["export", "--url", indexer, "--dir", str(out)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {f["key"]: f["docs"] for f in report["files"]} == {
        "idx-alerts-4.x-2026.11.21.jsonl": 2, "idx-alerts-4.x-2026.11.22.jsonl": 0}  # fmt: skip
    lines = (out / "idx-alerts-4.x-2026.11.21.jsonl").read_text().splitlines()
    assert [json.loads(x)["_id"] for x in lines] == ["a1", "a2"]
    assert stat.S_IMODE((out / "idx-alerts-4.x-2026.11.21.jsonl").stat().st_mode) == 0o600
    assert not list(out.glob(".*.tmp"))


def test_restore_loads_every_document_by_its_own_id_and_refuses_an_empty_source(
    indexer, tmp_path, capsys
):
    out = tmp_path / "ex" / "index"
    index.main(["export", "--url", indexer, "--dir", str(out)])
    capsys.readouterr()
    assert index.main(["restore", "--url", indexer, "--dir", str(out)]) == 0
    assert json.loads(capsys.readouterr().out) == {"docs": 2, "indices": 2}
    sent = "".join(_Indexer.bulk)
    assert '"_id": "a1"' in sent and '"_id": "a2"' in sent
    empty = tmp_path / "empty" / "index"
    empty.mkdir(parents=True)
    assert index.main(["restore", "--url", indexer, "--dir", str(empty)]) == 1


def test_the_password_is_only_read_from_the_environment_and_sent_as_basic_auth(
    indexer, tmp_path, monkeypatch
):
    index.main(["export", "--url", indexer, "--dir", str(tmp_path / "a" / "b")])
    assert _Indexer.auths and all(a.startswith("Basic ") for a in _Indexer.auths)
    monkeypatch.delenv("HNX_INDEXER_PASSWORD")
    assert index.main(["export", "--url", indexer, "--dir", str(tmp_path / "a" / "c")]) == 2


@pytest.mark.parametrize("bad", ["relative", "/tmp", "/a/../b/c"])
def test_an_unsafe_export_directory_is_refused(bad, indexer):
    assert index.main(["export", "--url", indexer, "--dir", bad]) == 2


@pytest.mark.static
def test_the_webhook_script_runs_on_the_products_python_3_10():
    # the manager's own interpreter is 3.10: no datetime.UTC (a formatter's "modernise" breaks it)
    source = (FILES / "custom-hnx-alert.py").read_text()
    assert "import UTC" not in source and "datetime.UTC" not in source


def test_the_origin_names_the_record_and_never_the_command():
    raw = {
        "id": "1.2",
        "rule": {"id": "40101", "level": 12, "description": "d"},
        "data": {"win": {"eventdata": {"user": "HOST\\someone", "commandLine": "tool -p secret"}}},
        "full_log": "COMMAND=/bin/x",
    }
    event = alert.build(raw, {"source": "svc:siem"})
    assert event["data"]["origin"] == {"rule": "40101", "level": 12, "account": "HOST\\someone"}
    assert "secret" not in json.dumps(event) and "COMMAND" not in json.dumps(event)
    assert "origin" not in alert.build({"id": "1.2"}, {"source": "svc:siem"})["data"]


def test_a_controllers_device_is_a_host_entity():
    raw = {"id": "1.3", "rule": {"id": "r-outage", "level": 12}, "data": {"device_name": "AP hall"}}
    ents = alert.build(raw, {"source": "svc:siem"})["data"]["entities"]
    assert ents == [{"kind": "host", "value": "AP hall"}]


def test_two_devices_under_one_rule_are_two_dedup_keys_and_one_device_twice_is_one():
    intake = _load(
        FILES.parents[3]
        / "alert-intake"
        / "roles"
        / "alert_intake"
        / "files"
        / "hnx_alert_intake.py",
        "siem_dedup_intake",
    )

    def key(event_id, device):
        raw = {"id": event_id, "rule": {"id": "r-outage", "level": 12},
               "agent": {"name": "manager-1"}, "data": {"device_name": device}}  # fmt: skip
        return intake.dedup_key(alert.build(raw, {"source": "svc:siem"})["data"])

    assert key("1.1", "AP hall") != key("1.2", "AP gym")
    assert key("1.3", "AP hall") == key("1.4", "AP hall")


def test_the_same_alert_sent_twice_has_the_same_body():
    """A rule both at the forward level and on the by-number list is sent by two integration
    blocks; the intake takes the second as a duplicate only if not one byte differs."""
    first, second = alert.build(ALERT, CFG), alert.build(ALERT, CFG)
    assert first == second
    assert first["time"] == first["data"]["observed_at"]


BAD_IDS = [None, "", 7, "1" * 65, "1700000000.1\n", "1700000000.\udcff", "x-" + "a" * 40]


def _with_id(bad, **more):
    raw = {**ALERT, "id": bad, **more}
    if bad is None:
        del raw["id"]
    return raw


@pytest.mark.parametrize("bad", BAD_IDS)
def test_an_alert_whose_id_is_missing_or_malformed_arrives_once_under_a_made_id(
    bad, forwarder, tmp_path, monkeypatch
):
    (tmp_path / "hnx-alert.json").write_text(json.dumps(CFG))
    (tmp_path / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    (tmp_path / "a.json").write_text(json.dumps(_with_id(bad)))
    monkeypatch.setattr(alert, "HERE", str(tmp_path))
    monkeypatch.setattr(alert, "LOG", str(tmp_path / "integrations.log"))
    assert alert.main(["x", str(tmp_path / "a.json"), "k", forwarder]) == 0
    (sent,) = _Forwarder.seen
    event = sent["body"]
    validate_event(event)
    assert event["data"]["alert_id_made"] is True
    assert alert.MADE_ID.fullmatch(event["data"]["alert_id"])
    assert event["id"] == derive_event_id(
        "homelabnext.alert.created", "svc:siem", event["data"]["alert_id"]
    )
    assert "made from its content" in (tmp_path / "integrations.log").read_text()


@pytest.mark.parametrize("bad", BAD_IDS)
def test_two_alerts_without_a_usable_id_are_two_events_and_one_alert_is_one(bad):
    one = alert.build(_with_id(bad), CFG)
    assert alert.build(_with_id(bad), CFG)["id"] == one["id"]
    other = alert.build(_with_id(bad, full_log="another line"), CFG)
    assert other["id"] != one["id"]


def test_a_well_formed_id_carries_no_mark():
    assert "alert_id_made" not in alert.build(ALERT, CFG)["data"]


def test_an_alert_with_bytes_that_are_not_utf8_still_arrives(forwarder, tmp_path, monkeypatch):
    (tmp_path / "hnx-alert.json").write_text(json.dumps(CFG))
    (tmp_path / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    body = json.dumps(_with_id("bad id", full_log="MARK")).encode().replace(b"MARK", b"\xff\xfe")
    body = body.replace(b"Off-baseline", b"Off\xff")
    (tmp_path / "a.json").write_bytes(body)
    monkeypatch.setattr(alert, "HERE", str(tmp_path))
    monkeypatch.setattr(alert, "LOG", str(tmp_path / "integrations.log"))
    assert alert.main(["x", str(tmp_path / "a.json"), "k", forwarder]) == 0
    (sent,) = _Forwarder.seen
    assert sent["body"]["data"]["title"] == "Off\\udcff SSH login"


def test_an_alert_with_no_canonical_form_is_named_by_its_bytes():
    deep: list = []
    for _ in range(100_000):
        deep = [deep]
    assert alert.content_id(deep, b"one") != alert.content_id(deep, b"two")
    assert alert.MADE_ID.fullmatch(alert.content_id(deep, b"one"))


def test_the_longest_well_formed_alert_id_is_kept_whole():
    assert alert.build({**ALERT, "id": "1" * 64}, CFG)["data"]["alert_id"] == "1" * 64
