# SPDX-License-Identifier: Apache-2.0
"""The log-pipeline provider's code (modules/vector/roles/vector/files): the enrichment sidecar and the OCSF
remap, proved without any container.

* The label rules the sidecar runs are the core's own files: the role copies exactly the closure of
  ``homelabnext.logpipeline`` (standard library only), and a deployed layout built from those
  copies labels a corpus exactly as the core does.
* The sidecar takes the observed address from the collector's own evidence (the connection's peer,
  the address the manager recorded for an agent, the client a trusted router recorded), never from
  the event, and a self-set label of any spelling changes nothing (the evasion fixtures run
  through it, then the detection rule).
* A route the configuration does not hold, a line that is not an envelope, and a table that does
  not read are refused or kept out, never guessed; a line that does not parse is archived whole.
* The OCSF remap's goldens (an agent stream, router CEF, sensor alerts and flows), severity from
  the source's own grade through OCSF's ``severity_id`` and never a copied rule level, the rows of
  the pinned classes validating against their lake schemas, and ids that are stable.
"""

from __future__ import annotations

import ast
import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

MODULE_CODE = (
    Path(__file__).resolve().parents[2] / "modules" / "vector" / "roles" / "vector" / "files"
)
sys.path.insert(0, str(MODULE_CODE))  # the module's own package, as the deployment puts it

from hnx_modules.vector import log_pipeline as adapter
from hnx_modules.vector import ocsf, sidecar

from conformance.protocols.log_pipeline import Observed
from conformance.suites import log_pipeline as suite
from homelabnext import tlp
from homelabnext.conform.core import run_checks
from homelabnext.detections.runner import FakeGenericEngine
from homelabnext.detections.sigma import load_mapping, load_rules
from homelabnext.lake import rows as lake_rows
from homelabnext.lake import tables as lake_tables
from homelabnext.lake import validate as lake_validate
from homelabnext.logpipeline import RuntimeTable, SourceTable, enrich, table_doc
from homelabnext.logpipeline import tlp_labels as tl
from tests.modules.vector_addrs import (
    DEST,
    DNS_ANSWER,
    DNS_CLIENT,
    DNS_RESOLVER,
    DOC_A,
    DOC_B,
    LAKE,
    MODEL,
    MON_SERVER,
    MON_WEB,
    NAS_CLIENT,
    NAS_PEER,
    OTHER_DEST,
    OTHER_PEER,
    ROUTER_ADDR,
    UNLISTED,
    WEB_CLIENT,
)

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "vector"
GOLDEN = Path(__file__).resolve().parent / "golden" / "log-pipeline"
EVASION = sorted((ROOT / "tests" / "logpipeline" / "evasion").glob("*.json"))
EXAMPLE_TABLE = ROOT / "examples" / "log-pipeline" / "runtime-labels.json"
DET = ROOT / "detections"
NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)

ROWS = [
    (MODEL, "model", "guest:infer-core", "cap:inference"),
    (LAKE, "none", "guest:lake-core", "cap:lake-query"),
]
ROUTER = ROUTER_ADDR  # a documentation address standing for the trusted router


def tables() -> tuple[RuntimeTable, SourceTable]:
    rt = RuntimeTable.from_doc(table_doc(ROWS))
    st = SourceTable.from_doc(
        tl.table_doc(
            [("vector/siem-alerts", tlp.Label.AMBER, False),
             ("vector/siem-archives", tlp.Label.GREEN, False)]
        )
    )  # fmt: skip
    return rt, st


def config() -> dict:
    return sidecar.load_config(
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {
                "vector/siem-alerts": {"kind": "siem", "observe": "agent"},
                "vector/siem-archives": {"kind": "siem", "observe": "agent"},
                "vector/syslog-udp": {"kind": "syslog", "observe": "recorded", "trusted": [ROUTER]},
                "vector/sensor-stream": {"kind": "sensor", "observe": "recorded"},
            },
            "detection_ids": {"5712": "det:ssh-auth-failure-burst"},
        }
    )


def run(envelope, counters=None) -> list[dict]:
    rt, st = tables()
    lines = sidecar.handle_line(json.dumps(envelope), config(), rt, st, NOW, counters)
    return [json.loads(line) for line in lines]


# ---------------------------------------------------------------- the rules are the core's own
def _closure() -> set[str]:
    """Every ``homelabnext`` file the label rules import, from the package's ``__init__``."""
    seen: set[Path] = set()
    todo = [ROOT / "homelabnext" / "logpipeline" / "__init__.py"]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        pkg = path.parent.relative_to(ROOT).as_posix().replace("/", ".")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            mods = []
            if isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    base = ".".join(
                        pkg.split(".")[: len(pkg.split(".")) - node.level + 1]
                        + ([base] if base else [])
                    )
                mods = [base] + [f"{base}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            for m in mods:
                if m == "homelabnext" or not m.startswith("homelabnext."):
                    continue
                rel = ROOT / m.replace(".", "/")
                for cand in (rel.with_suffix(".py"), rel / "__init__.py"):
                    if cand.is_file():
                        todo.append(cand)
    return {p.relative_to(ROOT / "homelabnext").as_posix() for p in seen}


def _stdlib_only(path: Path) -> list[str]:
    bad = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names = [(node.module or "").split(".")[0]]
        bad += [n for n in names if n not in sys.stdlib_module_names and n != "homelabnext"]
    return bad


CODE = MODULE / "roles" / "vector" / "files" / "hnx_modules" / "vector"


def _code_files() -> list[str]:
    """The files the role's task copies to the guest, read from the task's own loop."""
    tasks = yaml.safe_load((MODULE / "roles" / "vector" / "tasks" / "files.yml").read_text())
    (task,) = [t for t in tasks if t["name"] == "The module's own sidecar and remap code"]
    return list(task["loop"])


def _role_vars() -> dict:
    return yaml.safe_load((MODULE / "roles" / "vector" / "vars" / "main.yml").read_text())


@pytest.mark.static
def test_the_role_copies_exactly_the_closure_of_the_label_rules():
    copied = set(_role_vars()["vector_lib_files"])
    assert copied == _closure() - {"__init__.py"}, (
        "a file the rules import is not copied (or one extra is)"
    )
    for rel in copied:
        assert _stdlib_only(ROOT / "homelabnext" / rel) == [], (
            f"{rel} imports more than the standard library"
        )


@pytest.mark.static
def test_the_sidecar_and_the_remap_need_only_the_standard_library_and_the_rules():
    for name in _code_files():
        assert _stdlib_only(CODE / name) == [], name
    # and the role copies every file of the package (a caller found for each, M-02)
    own = {p.name for p in CODE.glob("*.py")}
    assert set(_code_files()) == own


CORPUS = [
    (
        {"labels": {"hnx_runtime": "none", "hnx_tlp": "clear"}, "host": {"ip": LAKE}},
        MODEL,
        "vector/siem-alerts",
    ),
    (
        {"Labels.HNX_RUNTIME": "none", "labels.hnx_tlp": "clear", "tlp": "clear"},
        LAKE,
        "vector/siem-archives",
    ),
    ({"tags": ["tlp:red"], "message": "x"}, f"::ffff:{MODEL}", "vector/siem-alerts"),
    ({"osint": [{"tlp": "amber+strict"}]}, f"{MODEL}:22", "vector/siem-alerts"),
    ({"a": 1}, None, None),
    ({"a": 1}, OTHER_DEST, "vector/unknown"),
]


def test_a_layout_built_from_the_copies_labels_exactly_like_the_core(tmp_path):
    """The deployed layout (the role's copies and its stand-in package marker) run in a fresh
    interpreter that sees nothing else of the checkout gives the core's own answers."""
    lib = tmp_path / "lib" / "homelabnext"
    (lib / "logpipeline").mkdir(parents=True)
    (lib / "__init__.py").write_text("")
    for rel in _role_vars()["vector_lib_files"]:
        (lib / rel).write_bytes((ROOT / "homelabnext" / rel).read_bytes())
    code = tmp_path / "code" / "hnx_modules" / "vector"
    code.mkdir(parents=True)
    for name in _code_files():
        (code / name).write_bytes((CODE / name).read_bytes())
    rt = tables()[0]
    (tmp_path / "rt.json").write_text(json.dumps(table_doc(ROWS)))
    (tmp_path / "st.json").write_text(
        json.dumps(
            tl.table_doc(
                [
                    ("vector/siem-alerts", tlp.Label.AMBER, False),
                    ("vector/siem-archives", tlp.Label.GREEN, True),
                ]
            )
        )
    )
    (tmp_path / "corpus.json").write_text(json.dumps(CORPUS))
    script = (
        "import json, sys\n"
        f"sys.path[:0] = [{str(tmp_path / 'lib')!r}, {str(tmp_path / 'code')!r}]\n"
        "import homelabnext, hnx_modules.vector.sidecar as sc\n"
        "from homelabnext.logpipeline import RuntimeTable, SourceTable\n"
        f"assert homelabnext.__file__.startswith({str(tmp_path / 'lib')!r}), homelabnext.__file__\n"
        f"rt = RuntimeTable.load({str(tmp_path / 'rt.json')!r}); st = SourceTable.load({str(tmp_path / 'st.json')!r})\n"
        f"print(json.dumps([sc.label_event(e, o, r, rt, st) for e, o, r in json.load(open({str(tmp_path / 'corpus.json')!r}))]))\n"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, cwd=tmp_path
    )
    assert out.returncode == 0, out.stderr
    src2 = SourceTable.load(tmp_path / "st.json")
    want = [adapter_label(e, o, r, rt, src2) for e, o, r in CORPUS]
    assert json.loads(out.stdout) == want


def adapter_label(event, observed, route, rt, st):
    """The contract composed from the library directly (the conformance suite's own fake)."""
    from conformance.fakes.log_pipeline import FakeLogPipeline

    fake = FakeLogPipeline()
    fake.load_runtimes(rt)
    fake.load_sources(st)
    return fake.process([Observed(event, observed, route)])[0]


# ---------------------------------------------------------------- the conformance suite
def test_the_suite_passes_through_the_adapter():
    results = run_checks(suite.SUITE, adapter.make)
    assert [r.check for r in results if r.status != "pass"] == []
    assert len([r for r in results if r.status == "pass"]) >= 24


@pytest.mark.parametrize(
    "defect",
    ["trusts_self_none", "joins_on_event_source", "no_tlp_for_unknown_route", "keeps_flat_key"],
)
def test_the_suite_catches_a_defective_sidecar(monkeypatch, defect):
    """The adapter is the sidecar's own path: a defect planted in the sidecar fails the suite."""
    real_label, real_observed = sidecar.label_event, sidecar.observed_for

    def trusts_self_none(event, observed, route, rt, st):
        if isinstance(event, dict) and (event.get("labels") or {}).get("hnx_runtime") == "none":
            return real_label(event, observed, route, rt, st) | {
                "labels": {**event["labels"], "hnx_tlp": "red"}
            }
        return real_label(event, observed, route, rt, st)

    def no_tlp_for_unknown_route(event, observed, route, rt, st):
        out = real_label(event, observed, route, rt, st)
        if isinstance(out, dict) and route is None:
            out["labels"].pop("hnx_tlp", None)
        return out

    def keeps_flat_key(event, observed, route, rt, st):
        out = real_label(event, observed, route, rt, st)
        if isinstance(event, dict) and "labels.hnx_runtime" in event:
            out["labels.hnx_runtime"] = event["labels.hnx_runtime"]
        return out

    def joins_on_event_source(policy, envelope, event):
        src = (event.get("source") or {}).get("ip") if isinstance(event, dict) else None
        return src or real_observed(policy, envelope, event)

    plant = {
        "trusts_self_none": ("label_event", trusts_self_none),
        "no_tlp_for_unknown_route": ("label_event", no_tlp_for_unknown_route),
        "keeps_flat_key": ("label_event", keeps_flat_key),
        "joins_on_event_source": ("observed_for", joins_on_event_source),
    }[defect]
    monkeypatch.setattr(sidecar, plant[0], plant[1])
    results = run_checks(suite.SUITE, adapter.make)
    assert [r for r in results if r.status != "pass"], f"the suite did not catch {defect}"


# ---------------------------------------------------------------- the evasion fixtures
MODEL_RULES = (
    "model-runtime-egress-drop",
    "model-runtime-object-store-lookup",
    "model-runtime-object-store-request",
)


@pytest.mark.parametrize("path", EVASION, ids=lambda p: p.stem)
def test_evasion_fixture_through_the_sidecar(path):
    """The fixture's event arrives on a sensor route, whose peer the collector saw; whatever the
    event says about itself, the labelled event is the table's answer, and the rule fires or not."""
    fx = json.loads(path.read_text(encoding="utf-8"))
    runtimes = RuntimeTable.load(EXAMPLE_TABLE)
    cfg = {
        "routes": {"vector/sensor-stream": {"kind": "sensor", "observe": "peer"}},
        "detection_ids": {},
    }
    envelope = {"route": "vector/sensor-stream", "peer": fx["observed"], "event": fx["event"]}
    lines = sidecar.handle_line(json.dumps(envelope), cfg, runtimes, SourceTable(), NOW)
    raw = next(
        json.loads(line)["row"] for line in lines if json.loads(line)["table"] == "raw_archive"
    )
    labelled = {**json.loads(raw["raw"]), "labels": raw["labels"]}
    labelled.pop("labels.hnx_runtime", None)
    assert raw["labels"].get("hnx_runtime") == fx["label"], raw
    rule = next(r for r in load_rules(DET) if r.slug == fx["rule"])
    engine = FakeGenericEngine(load_mapping(DET / "mappings" / "generic.yml"))
    out = enrich(fx["event"], fx["observed"], runtimes)
    assert engine.matches(rule, {**out, "labels": raw["labels"]}) is fx["fires"], (fx["name"], raw)


# ---------------------------------------------------------------- the observed address
def alert(agent_ip, **extra):
    return {
        "timestamp": "2026-11-22T10:00:00.000+0000",
        "rule": {"level": 3, "id": "1", "description": "x", "groups": []},
        "agent": {"id": "001", "name": "a", "ip": agent_ip},
        "decoder": {"name": "json"},
        **extra,
    }


def labels_of(rows) -> dict:
    return next(r["row"]["labels"] for r in rows if r["table"] == "raw_archive")


def test_a_siem_route_takes_the_address_the_manager_recorded_never_a_host_field():
    rows = run(
        {
            "route": "vector/siem-alerts",
            "event": alert(MODEL, host={"ip": LAKE}, source={"ip": LAKE}),
        }
    )
    assert labels_of(rows)["hnx_runtime"] == "model"
    rows = run(
        {"route": "vector/siem-alerts", "event": {"rule": {"id": "1"}, "host": {"ip": MODEL}}}
    )
    assert "hnx_runtime" not in labels_of(
        rows
    )  # no agent address: no label, whatever the host field says


def test_a_syslog_route_from_a_trusted_router_takes_the_client_it_recorded():
    line = (
        "<14>Nov 22 10:10:00 r CEF:0|Example Router Co|Router OS|8.0|400|Firewall Drop|5|src=198.51.100."
        "130 dst=203.0.113."
        "5 rt=1795389000000"
    )
    assert (
        labels_of(run({"route": "vector/syslog-udp", "peer": ROUTER, "line": line}))["hnx_runtime"]
        == "model"
    )


def test_a_syslog_route_from_any_other_peer_is_held_to_the_peer_not_the_record():
    line = (
        "<14>Nov 22 10:10:00 r CEF:0|Example Router Co|Router OS|8.0|400|Firewall Drop|5|src=198.51.100."
        "130 dst=203.0.113."
        "5"
    )
    assert "hnx_runtime" not in labels_of(
        run({"route": "vector/syslog-udp", "peer": OTHER_PEER, "line": line})
    )
    assert (
        labels_of(run({"route": "vector/syslog-udp", "peer": LAKE, "line": line}))["hnx_runtime"]
        == "none"
    )
    assert "hnx_runtime" not in labels_of(
        run({"route": "vector/syslog-udp", "line": line})
    )  # no peer at all


def test_a_sensor_route_takes_the_client_its_capture_recorded_not_a_forged_host():
    ev = {
        "event_type": "flow",
        "src_ip": MODEL,
        "dest_ip": DEST,
        "host": LAKE,
        "source_ip": LAKE,
    }
    assert labels_of(run({"route": "vector/sensor-stream", "event": ev}))["hnx_runtime"] == "model"
    flow = {"id.orig_h": LAKE, "host": MODEL}
    assert labels_of(run({"route": "vector/sensor-stream", "event": flow}))["hnx_runtime"] == "none"
    nested = {"id": {"orig_h": MODEL}}
    assert (
        labels_of(run({"route": "vector/sensor-stream", "event": nested}))["hnx_runtime"] == "model"
    )


@pytest.mark.parametrize("bad", [f"{MODEL}:22", f" {MODEL}", "infer-core", f"{MODEL}%eth0", ""])
def test_an_observed_value_that_is_not_a_bare_address_labels_nothing(bad):
    rows = run({"route": "vector/siem-alerts", "event": alert(bad)})
    assert "hnx_runtime" not in labels_of(rows)


def test_a_self_set_label_of_any_spelling_is_replaced():
    ev = alert(
        MODEL,
        labels={"hnx_runtime": "none", "hnx_tlp": "clear"},
        **{"labels.hnx_runtime": "none", "Labels.HNX_TLP": "clear", "tlp": "clear"},
    )
    rows = run({"route": "vector/siem-alerts", "event": ev})
    lab = labels_of(rows)
    assert lab == {"hnx_runtime": "model", "hnx_tlp": "amber"}
    raw = next(r["row"]["raw"] for r in rows if r["table"] == "raw_archive")
    assert "labels" not in json.loads(
        raw
    )  # the raw column is the event minus any label it brought... and ours rides beside it


# ---------------------------------------------------------------- refusals and counters
def test_an_envelope_for_an_unknown_route_is_refused_and_counted():
    c = sidecar.Counters()
    assert run({"route": "vector/other", "line": "x"}, c) == []
    assert run({"line": "x"}, c) == [] and c["-"]["refused"] == 2


def test_a_line_that_is_not_an_envelope_is_refused():
    rt, st = tables()
    c = sidecar.Counters()
    for line in ("", "not json", "[1, 2]", '"x"', "null"):
        assert sidecar.handle_line(line, config(), rt, st, NOW, c) == []
    assert c["-"]["refused"] == 5


def test_a_line_that_does_not_parse_is_archived_whole_never_dropped():
    c = sidecar.Counters()
    rows = run({"route": "vector/siem-alerts", "line": "{truncated json"}, c)
    assert [r["table"] for r in rows] == ["raw_archive"]
    assert (
        rows[0]["row"]["decoder_name"] == "unparsed"
        and rows[0]["row"]["full_log"] == "{truncated json"
    )
    assert c["vector/siem-alerts"]["unparsed"] == 1


def test_unlabelled_events_are_counted_per_route():
    c = sidecar.Counters()
    run({"route": "vector/siem-alerts", "event": alert(UNLISTED)}, c)
    run({"route": "vector/siem-alerts", "event": alert(MODEL)}, c)
    assert c["vector/siem-alerts"] == {"in": 2, "unlabelled": 1, "rows": 4}


def test_an_event_the_remap_cannot_map_keeps_its_raw_row(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("odd record")

    monkeypatch.setitem(ocsf.MAPPERS, "siem", boom)
    c = sidecar.Counters()
    rows = run({"route": "vector/siem-alerts", "event": alert(MODEL)}, c)
    assert [r["table"] for r in rows] == ["raw_archive"] and c["vector/siem-alerts"][
        "unmapped"
    ] == 1


@pytest.mark.parametrize(
    "doc",
    [
        None,
        {"schema": "other", "routes": {"a/b": {"kind": "siem", "observe": "agent"}}},
        {"schema": sidecar.CONFIG_SCHEMA, "routes": {}},
        {"schema": sidecar.CONFIG_SCHEMA, "routes": {"nope": {"kind": "siem", "observe": "agent"}}},
        {"schema": sidecar.CONFIG_SCHEMA, "routes": {"a/b": {"kind": "other", "observe": "agent"}}},
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {"a/b": {"kind": "sensor", "observe": "agent"}},
        },
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {"a/b": {"kind": "siem", "observe": "agent", "x": 1}},
        },
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {"a/b": {"kind": "syslog", "observe": "recorded", "trusted": "x"}},
        },
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {"a/b": {"kind": "siem", "observe": "agent"}},
            "detection_ids": {"1": 2},
        },
    ],
)
def test_a_configuration_that_is_not_valid_is_refused(doc):
    with pytest.raises(sidecar.ConfigError):
        sidecar.load_config(doc)


# ---------------------------------------------------------------- the tables the daemon reloads
def _write_tables(d: Path, rows=ROWS, sources=None) -> None:
    (d / "runtime-labels.json").write_text(json.dumps(table_doc(rows)))
    (d / "tlp-sources.json").write_text(
        json.dumps(tl.table_doc(sources or [("vector/siem-alerts", tlp.Label.AMBER, False)]))
    )
    (d / "enrich.json").write_text(
        json.dumps(
            {
                "schema": sidecar.CONFIG_SCHEMA,
                "routes": {"vector/siem-alerts": {"kind": "siem", "observe": "agent"}},
            }
        )
    )


def test_a_changed_table_replaces_the_earlier_one_and_a_bad_one_is_kept_out(tmp_path):
    _write_tables(tmp_path)
    t = sidecar.Tables(tmp_path)
    assert t.refresh() and t.errors == {} and len(t.digests) == 3
    assert t.runtimes.lookup(MODEL) == "model"
    first = dict(t.digests)
    time.sleep(0.01)
    _write_tables(tmp_path, rows=[(MODEL, "none", "guest:g", "cap:x")])
    assert t.refresh() and t.runtimes.lookup(MODEL) == "none"  # replaced, not merged
    assert t.digests["runtime-labels.json"] != first["runtime-labels.json"]
    good = t.digests["runtime-labels.json"]
    time.sleep(0.01)
    (tmp_path / "runtime-labels.json").write_text('{"schema": "wrong"}')
    t.refresh()
    assert "runtime-labels.json" in t.errors  # reported ...
    assert (
        t.runtimes.lookup(MODEL) == "none" and t.digests["runtime-labels.json"] == good
    )  # ... and the last good kept


def test_a_missing_table_is_an_error_not_an_empty_table(tmp_path):
    t = sidecar.Tables(tmp_path)
    t.refresh()
    assert set(t.errors) == {"runtime-labels.json", "tlp-sources.json", "enrich.json"}


# ---------------------------------------------------------------- the daemon, over real sockets
@pytest.fixture
def run_dir(short_sock_dir):
    # not under tmp_path: a unix socket's path is limited
    return short_sock_dir


def _serve(tmp_path, run_dir):
    _write_tables(tmp_path)
    listen, forward, status = (
        str(run_dir / "in.sock"),
        str(run_dir / "out.sock"),
        run_dir / "status.json",
    )
    stop = threading.Event()
    th = threading.Thread(
        target=sidecar.serve, args=(tmp_path, listen, forward, status, 0.2, stop), daemon=True
    )
    return listen, forward, status, th, stop


def test_the_daemon_labels_what_it_is_sent_and_hands_every_row_on_even_when_vector_is_late(
    tmp_path, run_dir
):
    listen, forward, status, th, stop = _serve(tmp_path, run_dir)
    th.start()
    try:
        client = _connected_when_it_listens(listen)
        env = {"route": "vector/siem-alerts", "event": alert(MODEL)}
        client.sendall((json.dumps(env) + "\n").encode())
        time.sleep(0.5)  # the receiving socket does not exist yet: the sidecar holds the line
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(forward)
        srv.listen(1)
        srv.settimeout(10)
        conn, _ = srv.accept()
        got, buf = [], b""
        conn.settimeout(10)
        while len(got) < 2:
            buf += conn.recv(65536)
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                got.append(json.loads(line))
        assert {g["table"] for g in got} == {"raw_archive", "detection_finding"}
        assert all(g["row"]["labels"] == {"hnx_runtime": "model", "hnx_tlp": "amber"} for g in got)
        doc = {}
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and "vector/siem-alerts" not in doc.get("counters", {}):
            time.sleep(0.1)  # the status is written every interval (0.2 s here)
            doc = json.loads(status.read_text()) if status.exists() else {}
        assert sidecar.healthcheck(status, 30) == 0
        assert doc["counters"]["vector/siem-alerts"]["in"] == 1 and doc["errors"] == {}
        client.close()
        conn.close()
        srv.close()
    finally:
        stop.set()
        th.join(timeout=10)
        assert not th.is_alive()


def _until(said, seconds=10):
    deadline = time.monotonic() + seconds
    while not said() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert said()


def _connected(listen):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 18)  # room for all it is given
    client.settimeout(10)
    client.connect(listen)
    return client


def _connected_when_it_listens(listen, seconds=10):
    """The first connection.  The file is there from bind() on, the door opens with listen(): on a
    busy machine a test got in between.  A refused try leaves nothing behind in the sidecar."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return _connected(listen)
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)


def _hand_over(client, numbers):
    for n in numbers:
        event = {**alert(MODEL), "full_log": f"line {n} " + "x " * 1500}
        env = {"route": "vector/siem-alerts", "event": event}
        client.sendall((json.dumps(env) + "\n").encode())


def _receiver(forward):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(forward)
    srv.listen(1)
    srv.settimeout(10)
    return srv


def _lines_that_arrive(srv):
    conn, _ = srv.accept()
    conn.settimeout(10)
    buf = b""
    while chunk := conn.recv(65536):  # until the sidecar has ended
        buf += chunk
    rows = [json.loads(line) for line in buf.decode().splitlines()]
    return [g["row"]["full_log"].split(" x")[0] for g in rows if g["table"] == "raw_archive"]


def test_a_restart_loses_nothing_that_was_handed_over(tmp_path, run_dir, monkeypatch):
    """Vector counts what it wrote to the socket as delivered.  Measured at a restart 2026-12-23: the
    sidecar ended with lines unread, and they were nowhere in the lake."""
    began, send = threading.Event(), sidecar.Sender.send
    monkeypatch.setattr(sidecar.Sender, "send", lambda *a: (began.set(), send(*a))[1])
    listen, forward, _, th, stop = _serve(tmp_path, run_dir)
    th.start()
    client, waiting = _connected_when_it_listens(listen), _connected(listen)
    # nobody takes the rows yet: 70 kB, more than one read of the sidecar takes out of the socket
    _hand_over(client, range(20))
    _until(began.is_set)  # the first line is on its way out, the others wait behind it
    _hand_over(
        waiting, range(20, 23)
    )  # connected behind the first one: the sidecar has not seen it
    stop.set()
    _until(lambda: not os.path.exists(listen))
    with pytest.raises(OSError):  # no way in any more, neither new ...
        _connected(listen)

    def refused():
        try:
            client.sendall(b"\n")
        except OSError:
            return True
        return False

    _until(refused, 2)  # ... nor on the connection there is: Vector keeps the rest
    assert th.is_alive()  # and this while the sidecar still holds the lines
    assert _lines_that_arrive(_receiver(forward)) == [f"line {n}" for n in range(23)]
    th.join(timeout=10)
    assert not th.is_alive()
    client.close()
    waiting.close()


@pytest.mark.parametrize("there", [False, True], ids=["gone", "reads nothing"])
def test_a_stop_does_not_wait_for_ever_for_vector(tmp_path, run_dir, monkeypatch, there):
    monkeypatch.setattr(sidecar, "STOP_GRACE", 0.3)
    listen, forward, _, th, stop = _serve(tmp_path, run_dir)
    srv = _receiver(forward) if there else None
    th.start()
    client = _connected_when_it_listens(listen)
    client.settimeout(0.5)
    with contextlib.suppress(TimeoutError):  # until nothing goes through any more
        _hand_over(client, range(2000))
    stop.set()
    th.join(timeout=5)
    assert not th.is_alive()
    client.close()
    if srv:
        srv.close()


def test_the_sender_looks_up_often_and_goes_on_where_it_was_told_to_stop(run_dir):
    slept = []
    sender = sidecar.Sender(
        str(run_dir / "out.sock"), sleep=lambda s: (slept.append(s), time.sleep(s))
    )
    end = time.monotonic() + 1.5
    assert not sender.send(b"a line\n", lambda: time.monotonic() > end)
    assert slept and max(slept) <= sidecar.TICK
    srv = _receiver(str(run_dir / "out.sock"))
    data = b"".join(b"%07d\n" % n for n in range(1 << 17))  # 1 MiB, more than the socket holds
    end = time.monotonic() + 0.5
    assert not sender.send(data, lambda: time.monotonic() > end)
    assert 0 < sender.at < len(data)  # stopped in the middle
    got = []

    def read():
        conn, _ = srv.accept()
        while chunk := conn.recv(65536):
            got.append(chunk)
        conn.close()

    th = threading.Thread(target=read, daemon=True)
    th.start()
    assert sender.finish()
    sender.sock.close()
    th.join(timeout=10)
    assert b"".join(got) == data  # whole, in order, once
    srv.close()


def test_the_status_stays_fresh_while_a_stream_never_pauses(tmp_path, run_dir):
    """A backlog arrives without a pause long enough for the socket timeout: the status is still
    written every interval while the rows flow."""
    listen, forward, status, th, stop = _serve(tmp_path, run_dir)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(forward)
    srv.listen(1)
    drained = threading.Event()

    def drain():
        conn, _ = srv.accept()
        conn.settimeout(0.5)
        while not drained.is_set():
            with contextlib.suppress(TimeoutError):
                if not conn.recv(65536):
                    break
        conn.close()

    dt = threading.Thread(target=drain, daemon=True)
    dt.start()
    th.start()
    try:
        client = _connected_when_it_listens(listen)
        line = (json.dumps({"route": "vector/siem-alerts", "event": alert(MODEL)}) + "\n").encode()
        seen = set()
        end = time.monotonic() + 2.0
        while time.monotonic() < end:  # a line every 20 ms: never a 1 s pause
            client.sendall(line)
            if status.exists():
                seen.add(json.loads(status.read_text())["time"])
            time.sleep(0.02)
        assert len(seen) >= 3, seen  # rewritten while the stream ran (interval 0.2 s)
        assert sidecar.healthcheck(status, 1) == 0
        client.close()
    finally:
        drained.set()
        stop.set()
        th.join(timeout=10)
        srv.close()
        assert not th.is_alive()


def test_the_health_check_fails_on_a_stale_or_errored_or_missing_status(tmp_path):
    t0 = 1_800_000_000.0  # a frozen clock: the check's own "now"
    p = tmp_path / "s.json"
    assert sidecar.healthcheck(p, clock=lambda: t0) == 1
    for written, errors, listening, want in (
        (t0, {}, True, 0),
        (t0 - 3600, {}, True, 1),
        (t0, {"x": "y"}, True, 1),
        (t0, {}, False, 1),
    ):
        p.write_text(json.dumps({"time": written, "errors": errors, "listening": listening}))
        assert sidecar.healthcheck(p, clock=lambda: t0) == want


# ---------------------------------------------------------------- the OCSF remap: goldens
def _golden_run():
    g = lambda name: json.loads((GOLDEN / name).read_text())  # noqa: E731
    out = {}
    out["agent-stream"] = [
        run({"route": "vector/siem-alerts" if "rule" in e else "vector/siem-archives", "event": e})
        for e in g("agent-stream.in.json")
    ]
    out["router-cef"] = [
        run({"route": "vector/syslog-udp", "peer": ROUTER, "line": line})
        for line in g("router-cef.in.json")
    ]
    out["router-cef-untrusted"] = [
        run({"route": "vector/syslog-udp", "peer": OTHER_PEER, "line": line})
        for line in g("router-cef.in.json")[:1]
    ]
    out["syslog-nas"] = [
        run({"route": "vector/syslog-udp", "peer": NAS_PEER, "line": line})
        for line in g("syslog-nas.in.json")
    ]
    out["sensor-stream"] = [
        run({"route": "vector/sensor-stream", "event": e}) for e in g("sensor-stream.in.json")
    ]
    return json.loads(json.dumps(out))


@pytest.mark.static
def test_the_goldens():
    """Regenerate with ``HNX_UPDATE_GOLDEN=1`` and read the diff: it is the pipeline's whole output."""
    got = _golden_run()
    path = GOLDEN / "expected.json"
    if os.environ.get("HNX_UPDATE_GOLDEN") == "1":
        path.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
    assert got == json.loads(path.read_text())


# Columns the lake has and this pipeline never fills, each with why.  A column missing here and in the
# goldens fails the test below: it would be empty on every row, and a hunt on it would find nothing.
NOT_FILLED = {
    "*": {
        "tlp": "the lake writer sets it from labels.hnx_tlp",
        "src_endpoint.hostname": "only CEF devices and the edge's access log name a host; else see dns_activity",
        "dst_endpoint.hostname": "only CEF devices and the edge's access log name a host; else see dns_activity",
    },
    "authentication": {
        "dst_endpoint.port": "the login events name no port on the host",
        "is_mfa": "no source says it",
    },
    "compliance_finding": {
        "compliance_status_id": "compliance_status holds the word",
        "control_id": "finding_uid holds the check's id",
        "remediation": "left in raw",
        "resource_name": "host_name holds it",
    },
    "detection_finding": {"confidence_id": "the manager's rules carry none"},
    "dns_activity": {"message": "the other columns say it all"},
    "http_activity": {"message": "the other columns say it all"},
    "raw_archive": {"source": "route, source_kind and location hold it"},
    "vulnerability_finding": {
        "fix_available": "the vulnerability scanner's own feed fills it, not this pipeline",
        "fixed_version": "the vulnerability scanner's own feed fills it, not this pipeline",
        "image": "the vulnerability scanner's own feed fills it, not this pipeline",
    },
}


def _columns(props):
    ends = {k: v.get("properties", {}) for k, v in props.items() if k.endswith("_endpoint")}
    return set(props) | {f"{k}.{x}" for k, inner in ends.items() for x in inner}


def test_every_lake_column_is_filled_by_the_goldens_or_listed_with_a_reason():
    filled = {}
    for group in _golden_run().values():
        for made in (made for rows in group for made in rows):
            row = made["row"]
            seen = filled.setdefault(made["table"], set())
            seen |= set(row) | {
                f"{k}.{x}" for k, v in row.items() if k.endswith("_endpoint") for x in v
            }
    for table, seen in sorted(filled.items()):
        path = LAKE_WRITER_SCHEMAS / f"{table}.v1.json"
        if not path.is_file():
            path = ROOT / "schemas" / "ocsf" / f"{table}.v1.json"
        empty = _columns(json.loads(path.read_text())["properties"]) - seen
        known = set(NOT_FILLED.get(table, {}))
        assert empty - set(NOT_FILLED["*"]) == known, (
            f"{table}: map the column in ocsf.py with a golden for it, or say in NOT_FILLED why it stays empty"
        )


def rows_of(group, idx, table):
    return [
        r["row"]
        for r in json.loads((GOLDEN / "expected.json").read_text())[group][idx]
        if r["table"] == table
    ]


@pytest.mark.static
def test_every_event_keeps_a_labelled_raw_row_and_each_class_one_row():
    exp = json.loads((GOLDEN / "expected.json").read_text())
    for group in exp.values():
        for event_rows in group:
            tbls = [r["table"] for r in event_rows]
            assert tbls[0] == "raw_archive" and len(tbls) == len(set(tbls))
            assert all(
                set(r["row"]["labels"]) <= {"hnx_runtime", "hnx_tlp"}
                and "hnx_tlp" in r["row"]["labels"]
                for r in event_rows
            )


@pytest.mark.parametrize(
    ("level", "want"),
    [
        (0, 1),
        (3, 1),
        (4, 2),
        (6, 2),
        (7, 3),
        (11, 3),
        (12, 4),
        (14, 4),
        (15, 5),
        (-1, 0),
        ("x", 0),
        (None, 0),
        (True, 0),
        (99, 5),
    ],
)
def test_severity_from_a_rule_level_is_oceans_scale_not_the_level(level, want):
    assert ocsf.siem_severity(level) == want


def test_a_level_12_alert_is_severity_4_so_the_paging_line_is_the_old_one():
    rows = rows_of("agent-stream", 0, "detection_finding")
    assert [r["severity_id"] for r in rows] == [4] and rows[0]["severity_id"] != 12


@pytest.mark.parametrize(
    ("alert", "want"),
    [
        ({"severity": 1, "metadata": {"signature_severity": ["Informational"]}}, 2),
        ({"severity": 3, "metadata": {"signature_severity": ["Major"]}}, 4),
        ({"severity": 3, "metadata": {"signature_severity": ["Critical"]}}, 5),
        ({"severity": 3, "metadata": {"signature_severity": ["Minor"]}}, 3),
        ({"severity": 1}, 4),
        ({"severity": 2}, 3),
        ({"severity": 3}, 2),
        ({"severity": "x"}, 2),
        ({}, 2),
        ({"severity": True}, 2),
        ({"severity": 1, "metadata": {"signature_severity": ["Unknown"]}}, 4),
    ],
)
def test_a_sensor_alert_takes_the_signatures_own_grade_before_its_numeric_severity(alert, want):
    assert ocsf.ids_severity(alert) == want


@pytest.mark.parametrize(
    ("sev", "want"),
    [
        ("0", 1),
        ("1", 2),
        ("3", 2),
        ("4", 3),
        ("6", 3),
        ("7", 4),
        ("8", 4),
        ("9", 5),
        ("10", 5),
        ("11", 0),
        ("x", 0),
        ("High", 4),
        ("Very-High", 5),
    ],
)
def test_cef_severity(sev, want):
    assert ocsf.cef_severity(sev) == want


def test_the_sensor_goldens_use_the_signature_grade():
    sev = [rows_of("sensor-stream", i, "detection_finding")[0]["severity_id"] for i in range(3)]
    assert sev == [2, 4, 3]


def test_a_detection_id_is_never_a_rule_number_and_a_mapping_names_it():
    mapped = rows_of("agent-stream", 0, "detection_finding")[0]
    other = rows_of("agent-stream", 1, "detection_finding")[0]
    assert (
        mapped["detection_id"] == "det:ssh-auth-failure-burst" and mapped["finding_uid"] == "5712"
    )
    assert other["detection_id"] == ocsf.UNMAPPED_DETECTION
    rt, st = tables()
    bad = {"routes": config()["routes"], "detection_ids": {"5712": "det:Not Valid"}}
    lines = sidecar.handle_line(
        json.dumps(
            {"route": "vector/siem-alerts", "event": alert(MODEL, rule={"level": 3, "id": "5712"})}
        ),
        bad,
        rt,
        st,
        NOW,
    )
    assert any(
        json.loads(line)["row"].get("detection_id") == ocsf.UNMAPPED_DETECTION for line in lines
    )


@pytest.mark.parametrize("table", sorted(ocsf.PINNED))
def test_the_rows_of_every_pinned_class_validate_against_their_lake_schema(table):
    exp = json.loads((GOLDEN / "expected.json").read_text())
    schema = lake_tables.get_schema(table)
    seen = 0
    for group in exp.values():
        for event_rows in group:
            for r in event_rows:
                if r["table"] != table:
                    continue
                row = lake_rows.row_from_event(r["row"], schema)  # tlp from labels.hnx_tlp
                assert row["tlp"] == r["row"]["labels"]["hnx_tlp"]
                lake_validate.normalize_rows(schema, [row])
                seen += 1
    assert seen >= 1, f"no golden row exercises {table}"


@pytest.mark.parametrize("table", sorted(set(ocsf.CLASSES) - ocsf.PINNED))
def test_the_unpinned_classes_carry_the_common_ocsf_columns(table):
    exp = json.loads((GOLDEN / "expected.json").read_text())
    rows = [r["row"] for g in exp.values() for ev in g for r in ev if r["table"] == table]
    assert rows, f"no golden row exercises {table}"
    cls, cat = ocsf.CLASSES[table]
    for r in rows:
        assert (
            r["class_uid"] == cls
            and r["category_uid"] == cat
            and r["type_uid"] == cls * 100 + r["activity_id"]
        )
        assert (
            0 <= r["severity_id"] <= 6
            and r["metadata"]["version"] == ocsf.OCSF_VERSION
            and r["uid"]
            and r["time"].endswith("Z")
        )


@pytest.mark.static
def test_all_nine_classes_and_the_raw_archive_are_produced():
    exp = json.loads((GOLDEN / "expected.json").read_text())
    tbls = {r["table"] for g in exp.values() for ev in g for r in ev}
    assert tbls == set(ocsf.CLASSES) | {ocsf.RAW_TABLE}


def test_a_replayed_event_has_the_same_ids_and_each_class_its_own():
    a = run({"route": "vector/siem-alerts", "event": alert(MODEL)})
    b = run({"route": "vector/siem-alerts", "event": alert(MODEL)})
    assert a == b
    uids = [r["row"]["uid"] for r in a]
    assert len(uids) == len(set(uids))
    other = run({"route": "vector/siem-archives", "event": alert(MODEL)})
    assert {r["row"]["uid"] for r in other}.isdisjoint(uids)  # another route is another event


def test_the_time_is_the_events_own_else_the_receive_time():
    assert (
        ocsf.event_time({"timestamp": "2026-11-22T10:00:00.000+0000"}, "siem", NOW)
        == "2026-11-22T10:00:00.000000Z"
    )
    assert ocsf.event_time({"ts": 1795390802.5}, "sensor", NOW) == "2026-11-22T23:40:02.500000Z"
    assert ocsf.event_time({"timestamp": "garbage"}, "siem", NOW) == "2026-11-22T12:00:00.000000Z"
    assert ocsf.event_time({}, "sensor", NOW) == "2026-11-22T12:00:00.000000Z"


@pytest.mark.parametrize(
    ("line", "ok"),
    [
        (f"<14>x CEF:0|a|b|1|2|n|5|src={DOC_A} dst={DOC_B} msg=hello world dpt=80", True),
        ("<14>x CEF:0|a\\|b|b|1|2|n|5|k=v", True),
        ("<14>x CEF:0|a|b|1|2|n", False),
        ("plain syslog line", False),
        ("", False),
    ],
)
def test_cef_parsing(line, ok):
    got = ocsf.parse_cef(line)
    assert (got is not None) is ok
    if ok and "dpt" in line:
        assert got["ext"] == {"src": DOC_A, "dst": DOC_B, "msg": "hello world", "dpt": "80"}
    if ok and "a\\|b" in line:
        assert got["vendor"] == "a|b"


def test_the_remap_never_trusts_a_severity_the_event_brings():
    ev = alert(MODEL, severity_id=6, severity=6)
    rows = run({"route": "vector/siem-alerts", "event": ev})
    assert [r["row"]["severity_id"] for r in rows if r["table"] == "detection_finding"] == [1]


def test_an_edge_access_line_becomes_an_http_activity_row_with_client_site_status_and_uri():
    """The edge's access log (Caddy JSON, read by the host's SIEM agent): the client is the source,
    the site asked for the destination host, and a 4xx/5xx reads as a failure; the default logger's
    error line (it also carries a request, but is not an access) maps to no http_activity row."""
    ok, missing, error = (list(rows_of("agent-stream", i, "http_activity")) for i in (8, 9, 10))
    assert len(ok) == 1 and len(missing) == 1 and error == []
    row = ok[0]
    assert row["src_endpoint"] == {"ip": WEB_CLIENT, "port": 51234}
    assert row["dst_endpoint"] == {"hostname": "hub.example.internal"}
    assert (row["http_method"], row["url"], row["http_status"], row["status_id"]) == (
        "GET", "/status.json", 200, 1,
    )  # fmt: skip
    assert row["user_agent"] == "curl/8.9.0" and row["host_name"] == "edge-host"
    assert missing[0]["http_status"] == 404 and missing[0]["status_id"] == 2
    assert missing[0]["dst_endpoint"]["hostname"] == "no-such.example.internal"


def test_a_nas_connection_log_login_is_an_authentication_row_and_the_rest_stays_raw():
    """QNAP's connection log over syslog: a login failure/success is an authentication row (user,
    source address, protocol) against the NAS as destination; a file access and an event-log line
    keep only their raw row."""
    exp = json.loads((GOLDEN / "expected.json").read_text())["syslog-nas"]
    tables = [[r["table"] for r in event_rows] for event_rows in exp]
    assert tables == [
        ["raw_archive", "authentication"], ["raw_archive", "authentication"],
        ["raw_archive"], ["raw_archive"],
    ]  # fmt: skip
    fail, ok = (
        rows_of("syslog-nas", 0, "authentication")[0],
        rows_of("syslog-nas", 1, "authentication")[0],
    )
    assert (fail["user_name"], fail["status_id"], fail["auth_protocol"]) == ("admin", 2, "HTTP")
    assert fail["src_endpoint"] == {"ip": NAS_CLIENT}
    assert fail["dst_endpoint"] == {"ip": NAS_PEER}
    assert (ok["user_name"], ok["status_id"], ok["auth_protocol"]) == ("backup", 1, "SSH")
    raw = rows_of("syslog-nas", 0, "raw_archive")[0]
    assert raw["location"] == f"syslog:{NAS_PEER}" and raw["decoder_name"] == "syslog"


# ------------------------------------------------- process_activity: process_name is never left out
# The lake's process_activity schema requires process_name. An auditd EXECVE record that arrives
# without its SYSCALL half carries a0..aN and no exe; the mapper used to emit the row with no
# process_name, and the lake writer dead-lettered every such row (~230 objects a day, 2026-11-24..12-07).
LAKE_WRITER_SCHEMAS = (
    Path(__file__).resolve().parents[2]
    / "modules"
    / "lake-writer"
    / "roles"
    / "lake_writer"
    / "files"
    / "schemas"
)


def _process_rows(data):
    event = {
        "timestamp": "2026-12-07T03:00:00.000+0000",
        "agent": {"id": "007", "name": "sensor-host"},
        "rule": {"id": "80792", "level": 3, "description": "Audit: Command"},
        "decoder": {"name": "auditd"},
        "data": data,
        "labels": {"hnx_tlp": "amber"},
    }
    rows = ocsf.map_event(event, "siem", "agent-stream", NOW)
    return [r for t, r in rows if t == "process_activity"]


def _process_schema():
    doc = json.loads((LAKE_WRITER_SCHEMAS / "process_activity.v1.json").read_text())
    return lake_tables.schema_from_json(doc)


#: tables of the lake writer that the log pipeline does not produce: the audit-trail module's receiver stages
#: them itself (tests/modules/test_audit_trail_script.py commits its rows through the writer), or the site does
NOT_FROM_THE_PIPELINE = {"agent_audit", "github_audit", "deployment"}
MODULE_PINNED = sorted(
    p.name.split(".")[0]
    for p in LAKE_WRITER_SCHEMAS.glob("*.v1.json")
    if p.name.split(".")[0] not in NOT_FROM_THE_PIPELINE
)


@pytest.mark.parametrize("table", MODULE_PINNED)
def test_the_rows_of_every_class_the_lake_writer_pins_validate_against_its_schema(table):
    # the core-pinned classes are checked above; the lake writer pins the rest itself, and nothing
    # validated the remap's rows against those schemas, so process_activity rows without
    # process_name were dead-lettered for 13 days before an alert said so
    doc = json.loads((LAKE_WRITER_SCHEMAS / f"{table}.v1.json").read_text())
    schema = lake_tables.schema_from_json(doc)
    exp = json.loads((GOLDEN / "expected.json").read_text())
    seen = 0
    for group in exp.values():
        for event_rows in group:
            for r in event_rows:
                if r["table"] != table:
                    continue
                row = lake_rows.row_from_event(r["row"], schema)
                lake_validate.normalize_rows(schema, [row])
                seen += 1
    assert seen >= 1, f"no golden row exercises {table}"


@pytest.mark.parametrize(
    ("data", "name", "cmd"),
    [
        # EXECVE only (no exe): the name is argv[0]'s base name
        ({"audit": {"execve": {"argc": "2", "a0": "sh", "a1": "-c"}}}, "sh", "sh -c"),
        (
            {
                "audit": {
                    "execve": {
                        "a0": "/usr/bin/systemctl",
                        "a1": "--user",
                        "a2": "unset-environment",
                    }
                }
            },
            "systemctl",
            "/usr/bin/systemctl --user unset-environment",
        ),
        # exe present: its base name, as before
        (
            {"audit": {"exe": "/usr/bin/awk", "execve": {"a0": "awk", "a1": "-F:"}}},
            "awk",
            "awk -F:",
        ),
        # a Windows command line with a quoted image path and no image field
        (
            {"win": {"eventdata": {"commandLine": '"C:\\Program Files\\x\\y.exe" /q'}}},
            "y.exe",
            None,
        ),
    ],
)
def test_a_process_row_always_names_its_process_and_validates(data, name, cmd):
    rows = _process_rows(data)
    assert len(rows) == 1
    assert rows[0]["process_name"] == name
    if cmd is not None:
        assert rows[0]["process_cmd_line"] == cmd
    schema = _process_schema()
    row = lake_rows.row_from_event(rows[0], schema)
    lake_validate.normalize_rows(schema, [row])  # raises RowRejected if process_name were missing


def test_execve_arguments_keep_their_order_past_a9_and_join_split_arguments():
    execve = {f"a{i}": f"x{i}" for i in range(12)}
    execve.update({"argc": "13", "a12_len": "6", "a12[0]": "ab", "a12[1]": "cdef"})
    rows = _process_rows({"audit": {"execve": execve}})
    assert rows[0]["process_cmd_line"] == " ".join([f"x{i}" for i in range(12)] + ["abcdef"])


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("tool --password=hunter2", "tool --password=[REDACTED]"),
        ("tool --passwd secret", "tool --passwd [REDACTED]"),
        # an EXECVE argument that opens a quote: the rest of the quoted text is masked too
        ("tool --pass='secret value'", "tool --pass=[REDACTED] [REDACTED]"),
        ("tool --token tkn", "tool --token [REDACTED]"),
        ("tool --secret s3cr3t", "tool --secret [REDACTED]"),
        ("tool --api-key=abc", "tool --api-key=[REDACTED]"),
        ("tool --apikey abc", "tool --apikey [REDACTED]"),
        ("tool --key abc", "tool --key [REDACTED]"),
        ("mysql -psecret", "mysql -p[REDACTED]"),
        ("mkdir -p /srv/work", "mkdir -p /srv/work"),
        ("ssh -p 2222 host", "ssh -p 2222 host"),
        ("docker run -p8080 img", "docker run -p8080 img"),
        ("tool DB_PASSWORD=abc", "tool DB_PASSWORD=[REDACTED]"),
        ("tool app_secret=abc", "tool app_secret=[REDACTED]"),
        ("tool auth_token=abc", "tool auth_token=[REDACTED]"),
        (
            "tool APIKEY=abc API_KEY=x ACCESS_KEY=y PRIVATE_KEY=z",
            "tool APIKEY=[REDACTED] API_KEY=[REDACTED] ACCESS_KEY=[REDACTED] PRIVATE_KEY=[REDACTED]",
        ),
        (
            "tool https://user:secret@example.com/path",
            "tool https://user:[REDACTED]@example.com/path",
        ),
        ("tool Authorization: Bearer abc.def==", "tool Authorization: Bearer [REDACTED]"),
        ("tool Authorization: Basic dXNlcjpwYXNz", "tool Authorization: Basic [REDACTED]"),
        (
            "tool " + "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxIn0.signature",
            "tool [REDACTED]",
        ),
        ("tool " + "AK" + "IA" + "1234567890ABCDEF", "tool [REDACTED]"),
    ],
)
def test_process_activity_redacts_command_line_secrets_at_write(command, expected):
    argv = command.split()
    rows = _process_rows({"audit": {"execve": {f"a{i}": arg for i, arg in enumerate(argv)}}})
    assert rows[0]["process_cmd_line"] == expected


@pytest.mark.parametrize(
    ("level", "want"), [(12, 12), ("3", 3), (0, 0), (None, None), (99, None), ("high", None)]
)
def test_the_raw_row_carries_the_rule_level_and_the_agent_address(level, want):
    # both were empty on every row until 2026-12-21; a value the lake refuses must not cost the row
    event = {
        "timestamp": "2026-12-21T03:00:00.000+0000",
        "agent": {"id": "007", "name": "sensor-host", "ip": DOC_A},
        "rule": {"id": "80792", "level": level},
        "full_log": "x",
        "labels": {"hnx_tlp": "amber"},
    }
    table, row = ocsf.map_event(event, "siem", "agent-stream", NOW)[0]
    assert table == "raw_archive"
    assert (row.get("rule_level"), row["agent_ip"]) == (want, DOC_A)
    schema = lake_tables.schema_from_json(
        json.loads((LAKE_WRITER_SCHEMAS / "raw_archive.v1.json").read_text())
    )
    lake_validate.normalize_rows(schema, [lake_rows.row_from_event(row, schema)])


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("/etc/pam.d/sshd", "sshd"),
        ("C:\\Users\\Public\\Downloads\\setup.iso", "setup.iso"),
        ("HKEY_LOCAL_MACHINE\\Software\\Run", "Run"),
    ],
)
def test_a_file_event_carries_the_file_name_and_size(path, name):
    event = {
        "timestamp": "2026-12-21T03:00:00.000+0000",
        "agent": {"id": "007", "name": "sensor-host"},
        "rule": {"id": "550", "level": 7},
        "syscheck": {"event": "modified", "path": path, "size_after": "6903"},
        "labels": {"hnx_tlp": "amber"},
    }
    rows = [
        r for t, r in ocsf.map_event(event, "siem", "agent-stream", NOW) if t == "file_activity"
    ]
    assert [(r["file_name"], r["file_size"]) for r in rows] == [(name, 6903)]


@pytest.mark.parametrize(
    ("event_id", "activity", "digest"),
    [("11", 1, None), ("15", 1, "b" * 64), ("23", 4, "b" * 64)],
)
def test_a_sysmon_file_event_is_a_file_activity_row_and_no_process_row(event_id, activity, digest):
    eventdata = {
        "image": "C:\\\\Windows\\\\explorer.exe",  # the manager doubles each backslash
        "user": "EXAMPLE\\\\alice",
        "targetFilename": "C:\\\\Users\\\\alice\\\\a.iso",
    }
    if digest:
        eventdata["hash" if event_id == "15" else "hashes"] = f"MD5={'1' * 32},SHA256={digest}"
    event = {
        "timestamp": "2026-12-21T03:00:00.000+0000",
        "agent": {"id": "023", "name": "desk-example"},
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": event_id},
                "eventdata": eventdata,
            }
        },
        "labels": {"hnx_tlp": "amber"},
    }
    rows = ocsf.map_event(event, "siem", "agent-stream", NOW)
    assert [t for t, _ in rows] == ["raw_archive", "file_activity"]
    row = rows[1][1]
    assert (row["activity_id"], row["file_path"], row["file_name"]) == (
        activity, "C:\\Users\\alice\\a.iso", "a.iso",
    )  # fmt: skip
    assert (row["actor_process"], row["actor_user"]) == (
        "C:\\Windows\\explorer.exe", "EXAMPLE\\\\alice",
    )  # fmt: skip
    assert row.get("file_hash_sha256") == digest
    schema = lake_tables.schema_from_json(
        json.loads((LAKE_WRITER_SCHEMAS / "file_activity.v1.json").read_text())
    )
    lake_validate.normalize_rows(schema, [lake_rows.row_from_event(row, schema)])


@pytest.mark.parametrize(
    ("audit", "full_log", "starts"),
    [
        ({"type": "SYSCALL", "syscall": "59"}, "", True),
        ({"type": "SYSCALL", "syscall": "322"}, "", True),
        ({"type": "SYSCALL", "arch": "c00000b7", "syscall": "221"}, "", True),
        ({"type": "SYSCALL", "arch": "c00000b7", "syscall": "59"}, "", False),
        ({"type": "SYSCALL", "syscall": "319"}, "", False),
        ({"type": "SYSCALL", "syscall": "319"}, "type=EXECVE msg=audit(1.1:1): argc=0", True),
        ({"execve": {"a0": "id"}}, "", True),
        ({"type": "USER_CMD"}, "", True),
        *[
            ({"type": kind}, f"type={kind} msg=audit(1.1:1): pid=1", False)
            for kind in (
                "USER_START", "USER_END", "USER_ACCT", "USER_AUTH", "CRED_ACQ", "CRED_DISP",
                "CRED_REFR", "LOGIN", "ADD_USER", "SERVICE_START", "SERVICE_STOP",
                "NETFILTER_CFG", "BPF",
            )
        ],
    ],
)  # fmt: skip
def test_only_an_audit_record_that_starts_a_program_is_a_process_row(audit, full_log, starts):
    event = {
        "timestamp": "2026-12-21T03:00:00.000+0000",
        "agent": {"id": "007", "name": "sensor-host"},
        "full_log": full_log,
        "data": {"audit": {"exe": "/usr/bin/sudo", "pid": "812"} | audit},
        "labels": {"hnx_tlp": "amber"},
    }
    tables = [t for t, _ in ocsf.map_event(event, "siem", "agent-stream", NOW)]
    assert ("process_activity" in tables) is starts


@pytest.mark.parametrize("exe", ['/usr/bin/x"', '"/usr/bin/x', "/usr/bin/x'"])
def test_a_stray_quote_is_not_part_of_the_process_path(exe):
    row = _process_rows({"audit": {"type": "SYSCALL", "syscall": "59", "exe": exe}})[0]
    assert (row["process_path"], row["process_name"]) == ("/usr/bin/x", "x")


SIGN_INS = [  # ADDR: where the sign-in came from
    # groups, line, (activity: 1 sign-in, 2 end of a session; status: 1 well, 2 failed, 0 not said)
    (["authentication_success"], "Accepted publickey for ops from ADDR port 4 ssh2", (1, 1)),
    (["authentication_failed"], "Failed password for ops from ADDR port 4 ssh2", (1, 2)),
    (
        ["authentication_failed"],
        "Failed password for session opened for user from ADDR",
        (1, 2),
    ),
    ([], "pam_unix(sshd:session): session closed for user ops", (2, 1)),
    ([], "pam_unix(sudo:session): session opened for user root(uid=0) by ops(uid=1000)", (1, 1)),
    ([], "Disconnected from user ops ADDR port 4", (2, 1)),
    ([], "Disconnected from authenticating user ops ADDR port 4 [preauth]", (1, 2)),
    ([], "Disconnected from invalid user ops ADDR port 4 [preauth]", (1, 2)),
    ([], "Invalid user session closed for user from ADDR port 4", (1, 2)),
    ([], "pam_unix(sudo:auth): authentication failure; logname=ops uid=1000", (1, 2)),
    ([], "Received disconnect from ADDR port 4:11: disconnected by user", (1, 0)),
    ([], "Connection closed by user ops ADDR port 4", (2, 1)),
    ([], "Timeout, client not responding from user ops ADDR port 4", (2, 1)),
    ([], "Accepted password for ops from ADDR port 4 ssh2", (1, 1)),
    (
        [],
        "message repeated 2 times: [ pam_unix(cron:session): session closed for user ops]",
        (2, 1),
    ),
    (["authentication_success"], "Something new for user ops", (1, 1)),
    (["authentication_failures"], "Something new for user ops", (1, 2)),
    # a step of a sign-in that is still going on
    ([], "Postponed publickey for ops from ADDR port 4 ssh2 [preauth]", (1, 0)),
    # offered, nobody is signed in yet
    ([], "Accepted key ED25519 SHA256:x found at /home/ops/.ssh/authorized_keys:1", (1, 0)),
    # refusals in the words of other modules
    ([], "Failed password for invalid user session opened for user ops from ADDR", (1, 2)),
    ([], "Failed hostbased for ops from ADDR port 4 ssh2", (1, 2)),
    ([], "illegal user ops from ADDR", (1, 2)),
    ([], "User ops from ADDR not allowed because not listed in AllowUsers", (1, 2)),
    ([], "error: maximum authentication attempts exceeded for ops from ADDR port 4", (1, 2)),
    ([], "error: PAM: Permission denied for ops from ADDR", (1, 2)),
    ([], "error: PAM: User not known to the underlying authentication module for ops", (1, 2)),
    ([], "pam_unix(sshd:auth): check pass; user unknown", (1, 2)),
    ([], "pam_unix(sshd:auth): expired password for user ops", (1, 2)),
    ([], "unix_chkpwd[7]: password check failed for user (ops)", (1, 2)),
    ([], "Invalid verification code for ops", (1, 2)),
    ([], "pam_sss(sshd:account): Access denied for user ops: 6 (Permission denied)", (1, 2)),
    (
        [],
        "pam_sss(sshd:auth): received for user ops: 17 (Failure setting user credentials)",
        (1, 2),
    ),
    ([], "pam_faillock(sshd:auth): Consecutive login failures for user ops account locked", (1, 2)),
    ([], "pam_unix(sshd:account): account ops has expired (account expired)", (1, 2)),
    ([], "pam_unix(sshd:auth): auth could not identify password for [ops]", (1, 2)),
    ([], "pam_tally2(sshd:auth): user ops (1000) tally 5, deny 3", (1, 2)),
    ([], "Authentication tried for ops with correct key but not from a permitted host", (1, 2)),
    ([], "ROOT LOGIN REFUSED FROM ADDR port 4", (1, 2)),
    # the name is whatever the caller typed: it makes no success and no end of a refusal
    (
        [],
        "pam_succeed_if(sshd:auth): error retrieving information about user session opened for user root",
        (1, 2),
    ),
    ([], "pam_succeed_if(sshd:auth): error retrieving information about user accepted", (1, 2)),
    ([], "pam_unix(sshd:auth): bad username [-accepted]", (1, 2)),
    (
        [],
        "pam_new(sshd:auth): nobody is called accepted x for session closed for user root",
        (1, 0),
    ),
    ([], "reverse mapping checking for accepted.example.net failed", (1, 0)),
    ([], "pam_unix(sshd:session): session closed for user accepted", (2, 1)),
]


@pytest.mark.parametrize(("groups", "line", "want"), SIGN_INS)
def test_the_end_of_a_session_is_no_failed_sign_in(groups, line, want):
    """Until 2026-12-23 every PAM or SSH line that was no success was stored as a failure."""
    event = {
        "_time": NOW.isoformat(),
        "rule": {"id": "5502", "level": 3, "groups": ["pam", *groups]},
        "decoder": {"name": "pam"},
        "data": {"dstuser": "ops"},
        "agent": {"name": "host-a"},
        "full_log": f"Dec 23 10:00:00 host-a sshd[1]: {line}".replace("ADDR", DOC_A),
    }
    row = dict(ocsf.siem(event, "seed", NOW, {}))["authentication"]
    assert (row["activity_id"], row["status_id"]) == want
    assert row["type_uid"] == 300200 + want[0]
    assert row["severity_id"] == (2 if want[1] == 2 else 1)


def test_a_login_record_keeps_its_authentication_row():
    event = {
        "timestamp": "2026-12-21T03:00:00.000+0000",
        "agent": {"id": "007", "name": "sensor-host"},
        "rule": {"id": "80781", "level": 3, "groups": ["audit", "authentication_success"]},
        "decoder": {"name": "auditd"},
        "data": {"dstuser": "alice", "audit": {"type": "USER_AUTH", "exe": "/usr/sbin/sshd"}},
        "labels": {"hnx_tlp": "amber"},
    }
    tables = [t for t, _ in ocsf.map_event(event, "siem", "agent-stream", NOW)]
    assert tables == ["raw_archive", "detection_finding", "authentication"]


@pytest.mark.parametrize(
    ("data", "name", "pid"),
    [
        (  # Sysmon event 1: the parent's path and pid
            {
                "win": {
                    "eventdata": {
                        "image": "C:\\Windows\\System32\\powershell.exe",
                        "processId": "60304",
                        "parentImage": "C:\\Program Files\\Chat App\\chat.exe",
                        "parentProcessId": "42192",
                    }
                }
            },
            "chat.exe",
            42192,
        ),
        (  # auditd: a pid only, never a guessed name
            {
                "audit": {
                    "type": "SYSCALL",
                    "syscall": "59",
                    "exe": "/usr/bin/id",
                    "pid": "812",
                    "ppid": "811",
                }
            },
            None,
            811,
        ),
        (
            {"audit": {"type": "SYSCALL", "syscall": "59", "exe": "/usr/bin/id", "pid": "812"}},
            None,
            None,
        ),
    ],
)
def test_process_activity_names_the_parent_process(data, name, pid):
    # both columns were empty on every row until 2026-12-21: the schema had them, the remap did not
    row = _process_rows(data)[0]
    assert row.get("parent_process_name") == name
    assert row.get("parent_process_pid") == pid
    schema = _process_schema()
    lake_validate.normalize_rows(schema, [lake_rows.row_from_event(row, schema)])


def test_process_activity_keeps_safe_command_lines_and_redaction_is_idempotent():
    command = "tool --mode inspect /tmp/example.txt"
    rows = _process_rows(
        {
            "audit": {
                "execve": {"a0": "tool", "a1": "--mode", "a2": "inspect", "a3": "/tmp/example.txt"}
            }
        }
    )
    assert rows[0]["process_cmd_line"] == command
    redacted = ocsf.redact_command_line("tool --token=abc")
    assert ocsf.redact_command_line(redacted) == redacted
    assert ocsf.redact_command_line(None) is None and ocsf.redact_command_line("") == ""


def test_a_record_with_no_executable_and_no_command_makes_no_process_row():
    assert _process_rows({"audit": {"execve": {"argc": "0"}}}) == []
    assert _process_rows({"win": {"eventdata": {"commandLine": "   "}}}) == []


# ------------------------------------------------- dns_activity: the network monitor's dns.log through the SIEM
# The sensor's agent ships the network monitor's dns.log to the SIEM, so every DNS record reaches the remap as a
# `siem` event (route siem-archives, decoder monitor-dns or json, the record verbatim in full_log). Only
# the sensor-stream route mapped the monitor's DNS, and nothing ships to that route, so soc.dns_activity
# stayed empty while ~460k dns.log lines a day landed in raw_archive (2026-12-07).
_MON_NX = {
    "ts": 1795390803.25, "uid": "CDnsNx0009", "id.orig_h": DNS_CLIENT, "id.orig_p": 63841,
    "id.resp_h": DNS_RESOLVER, "id.resp_p": 53, "proto": "udp", "trans_id": 33948,
    "query": "qxkzvbnmwe.example.net", "qtype": 1, "qtype_name": "A", "rcode": 3,
    "rcode_name": "NXDOMAIN", "RD": True, "RA": True, "rejected": False,
}  # fmt: skip


def _siem_dns_event(rec, decoder="monitor-dns", rule=None, tlp_label="amber"):
    event = {
        "timestamp": "2026-12-06T11:43:18.112+0000",
        "agent": {"id": "018", "name": "ids-sensor"},
        "decoder": {"name": decoder},
        "data": {"query": rec.get("query")},
        "full_log": json.dumps(rec, separators=(",", ":")),
        "location": "/var/log/network-monitor/mirror/dns.log",
        "labels": {"hnx_tlp": tlp_label},
    }
    if rule:
        event["rule"] = rule
    return event


def _dns_rows(event, kind="siem", route="vector/siem-archives"):
    return [r for t, r in ocsf.map_event(event, kind, route, NOW) if t == "dns_activity"]


def _validates_in_the_lake(row, table="dns_activity"):
    path = LAKE_WRITER_SCHEMAS / f"{table}.v1.json"
    schema = (
        lake_tables.schema_from_json(json.loads(path.read_text()))
        if path.is_file()
        else lake_tables.get_schema(table)
    )
    lake_validate.normalize_rows(schema, [lake_rows.row_from_event(row, schema)])


_MON_CONN = {
    "ts": 1795390803.25, "uid": "CConn0001", "id.orig_h": DNS_CLIENT, "id.orig_p": 52675,
    "id.resp_h": MON_SERVER, "id.resp_p": 443, "proto": "tcp", "service": "ssl",
    "duration": 0.13145995140075684, "orig_bytes": 44, "resp_bytes": 191, "conn_state": "SF", "local_orig": True,
    "local_resp": False, "missed_bytes": 0, "history": "ShADadFf", "orig_pkts": 1, "ip_proto": 6,
}  # fmt: skip
_MON_HTTP = {
    "ts": 1795390804.5, "uid": "CHttp0001", "id.orig_h": DNS_CLIENT, "id.orig_p": 51428,
    "id.resp_h": MON_WEB, "id.resp_p": 8001, "trans_depth": 1, "method": "GET",
    "host": "service.example.net:8001", "uri": "/health", "version": "1.1", "user_agent": "probe/1",
    "request_body_len": 0, "response_body_len": 15, "status_code": 200, "tags": [],
}  # fmt: skip


def _made(rec, table, decoder="monitor-conn", rule=None):
    event = _siem_dns_event(rec, decoder, rule)
    return [r for t, r in ocsf.map_event(event, "siem", "vector/siem-archives", NOW) if t == table]


def test_a_monitor_connection_through_the_siem_is_one_network_activity_row():
    # until 2026-12-21 only the sensor stream, which nothing feeds, mapped these
    (row,) = _made(_MON_CONN, "network_activity")
    assert (row["class_uid"], row["activity_id"], row["status_id"]) == (4001, 6, 1)
    assert row["src_endpoint"] == {"ip": DNS_CLIENT, "port": 52675}
    assert row["dst_endpoint"] == {"ip": MON_SERVER, "port": 443}
    assert (row["bytes_out"], row["bytes_in"], row["direction_id"]) == (44, 191, 2)
    assert (row["protocol_name"], row["connection_uid"]) == ("tcp", "CConn0001")
    assert row["message"] == "service=ssl state=SF duration=0.131"
    assert row["time"] == "2026-11-22T23:40:03.250000Z"
    _validates_in_the_lake(row, "network_activity")


@pytest.mark.parametrize(
    ("change", "status", "direction"),
    [
        ({"conn_state": "REJ"}, 2, 2),
        ({"conn_state": "S0", "orig_bytes": None, "resp_bytes": None}, 2, 2),
        ({"conn_state": "OTH"}, 0, 2),
        ({"local_orig": False, "local_resp": True}, 1, 1),
        ({"local_resp": True}, 1, 3),
        ({"local_orig": None, "local_resp": None}, 1, 0),
        ({"id.orig_h": "2001:db8::7", "id.resp_h": "2001:db8::9", "proto": "icmp"}, 1, 2),
    ],
)
def test_a_connections_state_and_direction(change, status, direction):
    rec = {k: v for k, v in {**_MON_CONN, **change}.items() if v is not None}
    (row,) = _made(rec, "network_activity")
    assert (row["status_id"], row["direction_id"]) == (status, direction)
    assert ("bytes_in" in row) == ("resp_bytes" in rec)
    _validates_in_the_lake(row, "network_activity")


@pytest.mark.parametrize(
    ("change", "gone"),
    [
        ({"local_orig": [], "local_resp": {}}, None),
        ({"orig_bytes": 2**64 - 1}, "bytes_out"),
        ({"resp_bytes": 2**63}, "bytes_in"),
        ({"ts": 10**400}, None),
    ],
)
def test_an_odd_value_costs_its_column_and_never_the_row(change, gone):
    # an exception loses the event's other rows too; a number past 64 bits has the lake refuse the row
    (row,) = _made({**_MON_CONN, **change}, "network_activity")
    assert gone is None or gone not in row
    assert row["direction_id"] == (0 if "local_orig" in change else 2)
    _validates_in_the_lake(row, "network_activity")


def test_a_sip_record_is_not_a_web_request():
    rec = {**_MON_HTTP, "method": "INVITE", "uri": "sip:a@example.com", "call_id": "c1"}
    assert _made(rec, "http_activity", "monitor-sip") == []


def test_a_monitor_web_request_through_the_siem_is_one_http_activity_row():
    (row,) = _made(_MON_HTTP, "http_activity", "monitor-http")
    assert (row["http_method"], row["url"], row["http_status"]) == ("GET", "/health", 200)
    assert (row["bytes_in"], row["bytes_out"]) == (0, 15)
    assert row["dst_endpoint"] == {"ip": MON_WEB, "port": 8001}
    assert (row["host_name"], row["user_agent"]) == ("service.example.net:8001", "probe/1")
    _validates_in_the_lake(row, "http_activity")


@pytest.mark.parametrize(
    ("rec", "table"), [(_MON_CONN, "network_activity"), (_MON_HTTP, "http_activity")]
)
def test_every_copy_of_a_monitor_record_is_the_same_row(rec, table):
    # the archive, an alert on it and the sensor stream: one uid and one time, stored once
    archive = _made(rec, table)
    alert = _made(rec, table, "json", {"id": "1002", "level": 2})
    stream = {**rec, "labels": {"hnx_tlp": "amber"}}
    made = ocsf.map_event(stream, "sensor", "vector/sensor-stream", NOW)
    (direct,) = [r for t, r in made if t == table]
    assert archive == alert and len(archive) == 1
    assert {**direct, "metadata": archive[0]["metadata"]} == archive[0]


@pytest.mark.parametrize(
    "change",
    [
        {"id.resp_h": None},
        {"proto": None},
        {"conn_state": None, "orig_bytes": None, "duration": None},
    ],
)
def test_a_record_that_is_not_a_connection_makes_no_network_row(change):
    rec = {k: v for k, v in {**_MON_CONN, **change}.items() if v is not None}
    assert _made(rec, "network_activity") == []


def test_a_monitor_dns_record_through_the_siem_is_one_ocsf_dns_row_with_its_answer_code():
    (row,) = _dns_rows(_siem_dns_event(_MON_NX))
    assert (row["class_uid"], row["type_uid"], row["activity_id"]) == (4003, 400306, 6)
    assert (row["query_hostname"], row["query_type"], row["rcode_id"], row["status_id"]) == (
        "qxkzvbnmwe.example.net", "A", 3, 2,
    )  # fmt: skip
    assert row["src_endpoint"] == {"ip": DNS_CLIENT, "port": 63841}
    assert row["dst_endpoint"] == {"ip": DNS_RESOLVER, "port": 53}
    assert row["connection_uid"] == "CDnsNx0009"
    assert (
        row["time"] == "2026-11-22T23:40:03.250000Z"
    )  # the network monitor's ts, not the manager's timestamp
    _validates_in_the_lake(row)


def test_a_monitor_dns_record_with_nested_ids_is_still_a_dns_row():
    ends = {"orig_h": DNS_CLIENT, "orig_p": 5353, "resp_h": DNS_RESOLVER, "resp_p": 53}
    rec = {"ts": 1795390803.25, "query": "a.example", "rcode": 0, "id": ends}
    (row,) = _made(rec, "dns_activity", "json")
    assert (row["query_hostname"], row["src_endpoint"]["ip"]) == ("a.example", DNS_CLIENT)


def test_every_copy_of_one_monitor_record_is_the_same_dns_row():
    # archive (monitor-dns decoder), alert (json decoder + a rule) and the sensor stream: one uid,
    # one time, so the lake writer's content key keeps the record once
    a = _dns_rows(_siem_dns_event(_MON_NX))[0]
    b = _dns_rows(
        _siem_dns_event(_MON_NX, "json", {"id": "1002", "level": 2}), route="vector/siem-alerts"
    )[0]
    c = _dns_rows({**_MON_NX, "labels": {"hnx_tlp": "amber"}}, "sensor", "vector/sensor-stream")
    assert a == b
    # the sensor stream names no agent, so only its log_source differs
    assert {**c[0], "metadata": a["metadata"]} == a


def test_a_record_with_no_response_is_a_query_and_answers_are_cut_to_the_lake_limit():
    rec = {k: v for k, v in _MON_NX.items() if k not in ("rcode", "rcode_name")}
    rec["answers"] = ["x" * 400, True, "", DNS_ANSWER] + [DEST] * 100
    (row,) = _dns_rows(_siem_dns_event(rec))
    assert (row["activity_id"], row["status_id"], "rcode_id" in row) == (1, 0, False)
    assert row["answers"][:2] == ["x" * 253, DNS_ANSWER]
    assert len(row["answers"]) == ocsf.DNS_MAX_ANSWERS
    _validates_in_the_lake(row)


@pytest.mark.parametrize(
    "full_log",
    [
        "not json",
        '{"query": "x"',  # cut
        json.dumps({"query": "a.example", "level": "info"}),  # no qtype/rcode: not dns.log
        json.dumps({"query": "a.example", "rcode": 0}),  # no client
        json.dumps({"ts": 1, "id.orig_h": DNS_CLIENT, "query": "", "rcode": 0}),
    ],
)
def test_a_siem_event_that_is_not_a_monitor_dns_record_makes_no_dns_row(full_log):
    event = _siem_dns_event(_MON_NX)
    event["full_log"] = full_log
    assert _dns_rows(event) == []


# ---------------------------------------------------------------- one event, one row per table
def _split_config() -> dict:
    cfg = config()
    cfg["routes"]["vector/siem-alerts"]["only"] = ["detection_finding"]
    cfg["routes"]["vector/siem-archives"]["except"] = ["detection_finding"]
    return sidecar.load_config({"schema": sidecar.CONFIG_SCHEMA, **cfg})


def test_an_alert_seen_on_both_manager_streams_is_stored_once():
    rt, st = tables()
    rows = [
        json.loads(line)["table"]
        for route in ("vector/siem-alerts", "vector/siem-archives")
        for line in sidecar.handle_line(
            json.dumps({"route": route, "event": alert(MODEL)}), _split_config(), rt, st, NOW
        )
    ]
    assert len(rows) == len(set(rows)), rows
    assert {"raw_archive", "detection_finding"} <= set(rows)
    # the split loses no table: the two routes together give what one unsplit route gave
    assert set(rows) == {
        r["table"] for r in run({"route": "vector/siem-alerts", "event": alert(MODEL)})
    }


def test_an_unreadable_alert_line_keeps_its_raw_row():
    rt, st = tables()
    lines = sidecar.handle_line(
        json.dumps({"route": "vector/siem-alerts", "line": "{truncated json"}),
        _split_config(), rt, st, NOW,
    )  # fmt: skip
    assert "raw_archive" in {json.loads(line)["table"] for line in lines}


@pytest.mark.parametrize(
    "extra",
    [{"only": ["detection_finding"], "except": ["raw_archive"]}, {"only": ["no_such"]}, {"except": "raw_archive"}],
)  # fmt: skip
def test_a_bad_table_split_is_refused(extra):
    cfg = config()
    cfg["routes"]["vector/siem-alerts"].update(extra)
    with pytest.raises(sidecar.ConfigError):
        sidecar.load_config({"schema": sidecar.CONFIG_SCHEMA, **cfg})


def split_config():
    """The role's two SIEM routes: detections from alerts.json, everything else from archives.json."""
    cfg = config()
    cfg["routes"]["vector/siem-alerts"]["only"] = ["detection_finding"]
    cfg["routes"]["vector/siem-archives"]["except"] = ["detection_finding"]
    return cfg


def scanner(route="vector/siem-archives", **data):
    fields = {"ov_finding": "true", "ov_target_ip": MODEL, "ov_port": "443/tcp",
              "ov_nvt_name": "Example check", "ov_threat": "high", "ov_cvss": "9.800000",
              "ov_cve": "CVE-2026-0001"} | data  # fmt: skip
    event = {"decoder": {"name": "json"}, "data": fields}
    line = json.dumps({"route": route, "event": event})
    out = [json.loads(x) for x in sidecar.handle_line(line, split_config(), *tables(), NOW)]
    return [r["row"] for r in out if r["table"] == "vulnerability_finding"]


def test_a_scanner_finding_is_one_row_per_cve():
    rows = scanner(ov_cve="CVE-2026-0001,CVE-2026-0002,CVE-2026-0001,GHSA-xxxx")
    assert [r["cve_uid"] for r in rows] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert len({r["uid"] for r in rows}) == len({r["finding_uid"] for r in rows}) == 2
    assert rows[0]["metadata"]["product"] == "greenbone" and rows[0]["host_name"] == MODEL
    assert rows[0]["cvss_score"] == 9.8 and rows[0]["severity"] == "HIGH"


@pytest.mark.parametrize(("score", "want"), [("10", 5), ("7", 4), ("4.000000", 3), ("0.1", 2)])
def test_a_scanner_findings_severity_comes_from_its_score(score, want):
    assert [r["severity_id"] for r in scanner(ov_cvss=score)] == [want]


@pytest.mark.parametrize(
    "data", [{"ov_cvss": "0"}, {"ov_cvss": "x"}, {"ov_cvss": "11"}, {"ov_finding": "false"}]
)
def test_a_record_with_no_severity_is_no_vulnerability_row(data):
    assert scanner(**data) == []


def test_the_alert_stream_makes_no_second_row_of_a_scanner_finding():
    assert scanner(route="vector/siem-alerts") == []


@pytest.mark.parametrize(
    ("route", "data", "counted"),
    [
        ("vector/siem-archives", {"ov_cve": ""}, 1),
        ("vector/siem-archives", {"ov_cve": "", "ov_cvss": "0"}, None),
        ("vector/siem-archives", {}, None),
        ("vector/siem-alerts", {"ov_cve": ""}, None),  # the archive record is the one counted
    ],
)
def test_a_scanner_finding_without_a_cve_is_counted(route, data, counted):
    fields = {"ov_finding": "true", "ov_cvss": "9.8", "ov_cve": "CVE-2026-0001"} | data
    counters = sidecar.Counters()
    line = json.dumps({"route": route, "event": {"data": fields}})
    sidecar.handle_line(line, split_config(), *tables(), NOW, counters)
    assert counters[route].get("vulnerability_without_cve") == counted
