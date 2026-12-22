# SPDX-License-Identifier: Apache-2.0
"""What the retro job must never do (ADR-0063 decision 7): write outside its own namespace, raise an
alert or an event, import a notifier, open a case, page anyone, or open a connection anywhere but its
one platform reader.  These replace two of the sweep slice's tests ("writes nothing"), which hold on
for the person's own search; for the job they say exactly where it may write."""

from __future__ import annotations

import ast
import re
from datetime import timedelta
from pathlib import Path

import pytest
from retro_rig import NOW, Clock, FakeEngine, FakeIntel, addr, write_settings

from homelabnext.retro.model import Sighting, SightingRow
from homelabnext.retro.run import run_once
from homelabnext.retro.settings import load_settings
from homelabnext.retro.sweep import HUNTS

PACKAGE = Path(__file__).resolve().parents[2] / "homelabnext" / "retro"
FILES = sorted(PACKAGE.glob("*.py"))
WRITE_VERBS = re.compile(r"^\s*(INSERT|UPDATE|DELETE|MERGE|CREATE|DROP|ALTER|TRUNCATE)\b")


def _imports(path: Path) -> set[str]:
    out = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out |= {(node.module or "")} | {f"{node.module}.{a.name}" for a in node.names}
    return out


def _calls(path: Path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Call):
            yield ast.unparse(node.func)


@pytest.fixture(scope="module")
def full_run(tmp_path_factory):
    """A run that finds things, stores never-searched values and leaves nothing waiting."""
    tmp = tmp_path_factory.mktemp("mustnot")
    s = load_settings(write_settings(tmp))
    eng, intel = FakeEngine(), FakeIntel()
    for t in ("domain", "ip-dst"):
        intel.add(t, 1, "seed.example.com")
    run_once(s, engine=eng, intel=intel, clock=Clock())
    intel.add("domain", 2, "bad.example.com")
    intel.add("ip-dst", 2, addr(10, 0, 0, 1))  # never searched
    eng.dns(NOW - timedelta(days=2), "bad.example.com")
    run_once(s, engine=eng, intel=intel, clock=Clock())
    assert eng.rows("sighting")
    return eng


def test_the_package_has_no_writer_for_a_soc_table(full_run):
    writes = [q for q, _ in full_run.statements if not q.lstrip().startswith("SELECT")]
    assert writes
    for sql in writes:
        assert '"writecat"."retro"' in sql and '"soc"' not in sql and "readcat" not in sql, sql
    text = "\n".join(p.read_text() for p in FILES)
    assert not re.search(r"detection_finding|raw_archive|compliance_finding|agent_audit", text)
    assert {h.table for h in HUNTS} <= {
        "dns_activity",
        "network_activity",
        "http_activity",
        "file_activity",
    }


def test_the_only_tables_written_are_the_retro_tables(full_run):
    written = set()
    derived = {"ingress_pair", "ingress_new", "rare_domain"}  # created here, filled by `baseline`
    for sql, _ in full_run.statements:
        m = re.match(
            r'\s*(?:INSERT INTO|DELETE FROM|CREATE TABLE IF NOT EXISTS) "[^"]+"\."([^"]+)"\."([^"]+)"',
            sql,
        )
        if m:
            assert m.group(1) == "retro", sql
            written.add(m.group(2))
    assert written - derived == {"indicator", "sighting", "self_test"}
    # a reader of the tables never writes
    assert all(
        WRITE_VERBS.match(q) is None for q, _ in full_run.statements if q.startswith("SELECT")
    )


def test_the_package_emits_no_alert_and_no_event():
    banned_import = re.compile(r"events|alert|webhook|smtp", re.I)
    banned_call = re.compile(r"notify|webhook|send_|emit|publish", re.I)
    for path in FILES:
        for name in _imports(path):
            assert not banned_import.search(name), f"{path.name} imports {name}"
        for fn in _calls(path):
            assert not banned_call.search(fn), (path.name, fn)


def test_the_package_imports_no_notify_function():
    for path in FILES:
        for name in _imports(path):
            assert "notify" not in name.lower(), f"{path.name} imports {name}"


def test_only_the_intel_reader_may_open_a_connection():
    banned = re.compile(r"^(urllib\.request|http\.client|socket|requests|homelabnext\._http)\b")
    holders = {p.name for p in FILES if any(banned.search(n) for n in _imports(p))}
    assert holders == {"intel.py"}


def test_the_intel_reader_only_reads_attributes():
    path = PACKAGE / "intel.py"
    tree = ast.parse(path.read_text())
    paths = {
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant)
        and isinstance(n.value, str)
        and n.value.startswith("/")
        and len(n.value) > 1
    }
    assert paths == {"/attributes/restSearch"}
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "IntelReader")
    public = {
        f.name for f in cls.body if isinstance(f, ast.FunctionDef) and not f.name.startswith("_")
    }
    assert public == {"highest_id", "page"}
    assert not re.search(r"sighting|report|edit|add_|delete", " ".join(public), re.I)


def test_the_persons_sweep_still_writes_nothing():
    for name in ("sweep.py", "indicators.py"):
        path = PACKAGE / name
        for fn in _calls(path):
            assert not re.search(r"notify|webhook|send_|write_batch|\.write\(|execute", fn), (
                name,
                fn,
            )
        assert not re.search(r"\b(INSERT|CREATE TABLE|DELETE FROM)\b", path.read_text())
    cli = ast.parse((PACKAGE / "cli.py").read_text())
    body = next(n for n in cli.body if isinstance(n, ast.FunctionDef) and n.name == "_sweep")
    for node in ast.walk(body):
        if isinstance(node, ast.Call):
            fn = ast.unparse(node.func).replace("sys.stdout.write", "")
            assert not re.search(r"notify|webhook|send_|write_batch|\.write\(|store|Store", fn), fn


def test_a_sighting_cannot_carry_another_provenance(full_run):
    kwargs = dict(  # noqa: C408
        indicator_id="x", kind="domain", value="a.example.com", table="t", column="c",
        entity_kind="src_ip", entity="e", events=1, first_event=NOW, last_event=NOW, found_at=NOW,
    )  # fmt: skip
    for bad in (
        {"found_how": "live"},
        {"caught_at_the_time": True},
        {"tlp": "white"},
        {"source": "x"},
    ):
        with pytest.raises(TypeError):
            Sighting(**kwargs, **bad)
    row = dict(  # noqa: C408
        indicator_id="x", kind="domain", value="a.example.com", event_table="t", event_column="c",
        entity_kind="src_ip", entity="e", events=1, entities=1, noisy=False, first_event=NOW,
        last_event=NOW, window_from=NOW, window_to=NOW, table_oldest=None, intel_at=NOW,
        found_at=NOW, batch_id="b", run_id="r",
    )  # fmt: skip
    for bad in (
        {"found_how": "live"},
        {"caught_at_the_time": True},
        {"tlp": "white"},
        {"source": "x"},
    ):
        with pytest.raises(TypeError):
            SightingRow(**row, **bad)
    rows = full_run.rows("sighting")
    assert rows and all(
        r["found_how"] == "retro" and r["caught_at_the_time"] is False and r["tlp"] == "red"
        and r["source"] == "retro"
        for r in rows
    )  # fmt: skip
    assert all(r["tlp"] == "red" and r["source"] == "retro" for r in full_run.rows("indicator"))


def test_the_job_opens_no_case_and_pages_nobody():
    banned = re.compile(
        r"^homelabnext\.(cases_mcp|cases|tasking_mcp|tasking|broker|status|events|notify|"
        r"orchestration_mcp|orchestration|agent)\b"
    )
    for path in FILES:
        for name in _imports(path):
            assert not banned.search(name), f"{path.name} imports {name}"
