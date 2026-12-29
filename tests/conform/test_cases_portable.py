# SPDX-License-Identifier: Apache-2.0
"""The cases adapter's export and import (feature ``portable``) against the loopback stand-in."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from conformance.fakes import iris_api as fake_api
from conformance.fakes.portable import PortableCaseStore
from conformance.protocols.cases import CasesError
from homelabnext.conform.adapters import cases_iris as cases
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest

ON = {"portable": True, "disposable": True, "export_ceiling": "red"}
_FILES = ("alerts.jsonl", "cases.jsonl", "meta.json")


@pytest.fixture
def servers():
    made: list[fake_api.FakeIris] = []

    def server():
        made.append(fake_api.FakeIris().start())
        return made[-1]

    yield server
    for srv in made:
        srv.stop()


def _store(srv, **safety):
    store = cases._portable_class()[0](srv.url, token=lambda: fake_api.TOKEN)
    safety = {"disposable": False, "export_ceiling": "red", **safety}
    cases._portable_class()[1](store, *(safety.get(k) for k in cases._PORTABLE_SETTINGS))
    return store


def _fill(s):
    for _ in range(3):
        s.create_alert("sensor", "collapsed", "critical", dedup_key="dk")
    old = s.create_alert("sensor", "old of a key", "low", dedup_key="twice")
    s.dismiss(old.id, "benign, ümlaut\nsecond line")
    s.create_alert("sensor", "new of a key", "low", dedup_key="twice")
    s.create_alert("sensör", "T" * 250, "high")
    big = None
    for i in range(13):
        a = s.create_alert("sensor", f"member {i}", "low")
        if big is None:
            big = s.promote(a.id, "Several alerts")
        else:
            body = {"target_case_id": int(big.id)}
            s._ok("POST", f"/alerts/merge/{a.id}", body)
            s._ok("POST", f"/alerts/update/{a.id}", {"alert_status_id": 8})
    s.add_note(big.id, "analyst-ä", "one\ntwo\r\n<b>&amp;</b>  ")
    s.add_note(big.id, "b", "   ")
    going = s.promote(s.create_alert("sensor", "going", "medium").id)
    s.set_status(going.id, "in_progress")
    closed = s.promote(s.create_alert("sensor", "closed", "medium").id, "#1 - looks numbered")
    s.set_status(closed.id, "closed", resolution="scanner")
    again = s.promote(s.create_alert("sensor", "   ", "medium").id)
    s.set_status(again.id, "closed", resolution="first")
    s.set_status(again.id, "open")
    for i in range(101):
        s.promote(s.create_alert("sensor", f"case {i}", "medium").id)
    return big


def _export(s, tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir()
    return d, s.export(d, "jsonl")


def _same(a: Path, b: Path) -> bool:
    return all((a / f).read_bytes() == (b / f).read_bytes() for f in _FILES)


def _posts(srv) -> list[str]:
    return [r["path"] for r in srv.requests if r.get("method") == "POST"]


def test_the_cases_suite_passes_with_the_portable_checks():
    res = run_checks(
        load_suite("cases"), lambda: cases.make(recorded_fake=True, **ON), features=("portable",)
    )
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []
    assert len(res) == len(load_suite("cases").specs)


def test_it_is_off_unless_the_target_sets_it():
    s = cases.make(recorded_fake=True, portable="yes")
    try:
        assert s.features == frozenset() and not hasattr(s, "export")
    finally:
        s.close()


def test_the_adapter_alone_needs_neither_the_package_nor_the_portable_file():
    """alert-intake runs cases_iris.py on a guest with the contract file and nothing else."""
    tree = ast.parse(Path(cases.__file__).read_text(encoding="utf-8"))
    top = [n for n in tree.body if isinstance(n, ast.Import | ast.ImportFrom)]
    modules = [(n.module, n.level) for n in top if isinstance(n, ast.ImportFrom)]
    assert not [m for m, level in modules if level or m.startswith("homelabnext")]


def test_everything_comes_back_in_a_fresh_instance_and_a_second_run_writes_nothing(
    servers, tmp_path
):
    one, srv = _store(servers()), servers()
    two = _store(srv)  # not disposable: a fresh instance has nothing to lose
    big = _fill(one)
    d, manifest = _export(one, tmp_path)
    assert two.import_(d, manifest) == len(manifest["files"]) == 3
    again, _ = _export(two, tmp_path, "again")
    assert _same(d, again)
    assert len(two.get_case(big.id).alert_ids) == 13
    meta = json.loads((d / "meta.json").read_text())
    assert set(meta) == {"id_counter", "dedup", "older_keys"}
    before = len(_posts(srv))
    two.import_(d, manifest)
    assert len(_posts(srv)) == before
    new = two.create_alert("sensor", "after", "low")
    assert new.id not in {a.id for a in one.list_alerts()}
    assert int(two.promote(new.id).id) > max(int(i) for i in one._case_titles())
    reader = PortableCaseStore()  # the format is the fake's
    reader.import_(d, manifest)
    assert reader.get_case(big.id) == one.get_case(big.id)


@pytest.mark.parametrize("after", [1, 2, 30, 250, 500, 700])
def test_an_import_that_stops_is_finished_by_running_it_again(
    servers, tmp_path, monkeypatch, after
):
    one, srv = _store(servers()), servers()
    two = _store(srv)
    _fill(one)
    d, manifest = _export(one, tmp_path)
    real, writes = srv._route, []

    def route(method, path, q, body):
        if method == "POST":
            writes.append(path)
            if len(writes) == after + 1:
                raise fake_api._Error(500, "stopped")
        return real(method, path, q, body)

    monkeypatch.setattr(srv, "_route", route)
    with pytest.raises(CasesError):
        two.import_(d, manifest)
    two.import_(d, manifest)
    assert _same(d, _export(two, tmp_path, "again")[0])


def test_the_alerts_of_closed_and_reopened_cases_come_back_promoted(servers, tmp_path):
    one, srv = _store(servers()), servers()
    two = _store(srv)
    a, b = (one.create_alert("s", t, "low") for t in "ab")
    closed, reopened = one.promote(a.id), one.promote(b.id)
    one.set_status(closed.id, "closed", resolution="done")
    one.set_status(reopened.id, "closed", resolution="done")
    one.set_status(reopened.id, "open")
    d, manifest = _export(one, tmp_path)
    two.import_(d, manifest)
    assert _same(d, _export(two, tmp_path, "again")[0])
    # in the product too, the alert of the case that is open is Escalated again
    assert [srv._alerts[int(x.id)]["_status"] for x in (a, b)] == [6, 8]


def test_an_import_that_would_remove_from_a_store_in_use_is_refused_first(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    a = s.create_alert("sensor", "kept", "low")
    case = s.promote(a.id)
    d, manifest = _export(s, tmp_path)
    s.add_note(case.id, "a", "later")
    s.create_alert("sensor", "later", "low")
    before = len(_posts(srv))
    with pytest.raises(ImportRefused, match="would remove 2 thing"):
        s.import_(d, manifest)
    assert len(_posts(srv)) == before
    _store(srv, allow_removal=True).import_(d, manifest)
    assert _same(d, _export(s, tmp_path, "again")[0])


def test_another_alert_under_a_wanted_number_counts_as_removed(servers, tmp_path):
    one, srv = _store(servers()), servers()
    one.create_alert("sensor", "theirs", "low")
    d, manifest = _export(one, tmp_path)
    two = _store(srv)
    two.create_alert("sensor", "mine, also number 1", "low")
    with pytest.raises(ImportRefused, match="alert 1"):
        two.import_(d, manifest)
    assert two.get_alert("1").title == "mine, also number 1"


@pytest.mark.parametrize("gone", [-1, 0])
def test_a_case_number_the_product_has_given_out_is_refused_and_nothing_changes(
    servers, tmp_path, gone
):
    s = _store(servers(), disposable=True)
    made = [s.promote(s.create_alert("sensor", f"c{i}", "low").id) for i in range(3)]
    d, manifest = _export(s, tmp_path)
    s._delete_case(int(made[gone].id))
    before = s._snapshot()
    with pytest.raises(ImportRefused, match=f"case number {made[gone].id} "):
        s.import_(d, manifest)
    assert s._snapshot() == before


def _hand(tmp_path, alerts, held, name):
    d = tmp_path / name
    d.mkdir()
    for file, rows in (("alerts.jsonl", alerts), ("cases.jsonl", held)):
        (d / file).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (d / "meta.json").write_text(json.dumps({"id_counter": 1, "dedup": {}}), encoding="utf-8")
    return d, build_manifest(d, "cases", "jsonl")


def test_what_the_product_cannot_hold_is_refused_before_any_write(servers, tmp_path):
    srv = servers()
    s = _store(srv, disposable=True)
    good = json.loads((_export(s, tmp_path)[0] / "cases.jsonl").read_text())
    alert = {"id": "alert-0001", "source": "s", "title": "t", "severity": "low", "status": "new"}
    alert |= {"count": 1, "case_id": None, "reason": None}
    bad = {
        "another product's ids": ([alert], [good]),
        "a dismissed alert of a case": (
            [{**alert, "id": "1", "status": "dismissed", "case_id": "1"}],
            [{**good, "alert_ids": ["1"]}],
        ),
        "a title with its own number": ([], [{**good, "title": "a #1 - b"}]),
        "a long author": ([], [{**good, "notes": [["a" * 156, "x"]]}]),
        "no first case": ([], []),
        "an unknown state": ([], [{**good, "extra": {"state": "Elsewhere"}}]),
    }
    for name, (alerts, held) in bad.items():
        with pytest.raises(ImportRefused):
            s.import_(*_hand(tmp_path, alerts, held, name))
    assert not _posts(srv)


def test_what_is_not_moved_is_counted(servers, tmp_path):
    s = _store(servers())
    a = s.create_alert("sensor", "with details", "low")
    s.annotate(a.id, {"host": "web.example.test"})
    s._put_note(1, "by-hand", "a", "x")
    d, _ = _export(s, tmp_path)
    meta = json.loads((d / "meta.json").read_text())
    assert meta["not_moved"] == {"alerts_with_details": 1, "other_notes": 1}


def test_a_case_shows_more_alerts_than_one_page_of_the_product(servers):
    """The product answers a case's alerts 10 to a page unless more are asked for."""
    s = _store(servers())
    case = s.promote(s.create_alert("s", "t", "low").id)
    for _ in range(11):
        a = s.create_alert("s", "t", "low")
        s._ok("POST", f"/alerts/merge/{a.id}", {"target_case_id": int(case.id)})
    assert len(s.get_case(case.id).alert_ids) == 12


def test_an_author_longer_than_the_product_takes_is_cut(servers):
    """A note title over 155 characters is HTTP 500."""
    s = _store(servers())
    case = s.promote(s.create_alert("s", "t", "low").id)
    assert s.add_note(case.id, "a" * 200, "x").notes == (("a" * 155, "x"),)
