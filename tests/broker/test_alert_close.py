# SPDX-License-Identifier: Apache-2.0
"""The handler of ``alert.close`` (ADR-0072 decisions 10, 11 and 13) against a stand-in for the
case store: one read, then one write, and every case in which it writes nothing.  Every alert here
is invented."""

from __future__ import annotations

import io
import json
import subprocess
import textwrap
from pathlib import Path

import pytest
import yaml

from conformance.protocols.cases import CasesError
from homelabnext import alert_close, case_alerts
from homelabnext.broker.execute import file_digest
from homelabnext.conform.adapters.cases_iris import IrisCases

ROOT = Path(__file__).resolve().parents[2]
KEY = "stand-in-" + "key"
NOTE = "it was $(reboot) `id` <b>me</b>\nsecond line"
STATUSES = [{"status_id": 2, "status_name": "New"}, {"status_id": 6, "status_name": "Closed"}]
RESOLUTIONS = [
    {"resolution_status_id": 7, "resolution_status_name": "Legitimate"},
    {"resolution_status_id": 3, "resolution_status_name": "True Positive Without Impact"},
    {"resolution_status_id": 1, "resolution_status_name": "False Positive"},
]


def alert(**over):
    return {
        "alert_id": 7,
        "alert_title": "invented alert",
        "alert_customer_id": 1,
        "customer": {"customer_name": "example"},
        "severity": {"severity_name": "High"},
        "status": {"status_name": "New"},
        "modification_history": {"1.0": {"user": "intake", "action": "created"}},
        "cases": [],
        "alert_note": "seen twice before",
        "alert_context": {"hnx_rule": "r1"},
        **over,
    }


class Store(IrisCases):
    """The adapter's transport replaced: the calls it gets, in order."""

    def __init__(self, doc=None, *, read=200, write=200, resolutions=RESOLUTIONS):
        super().__init__("https://cases.example.com", token=lambda: KEY)
        self.doc = doc or alert()
        self.read, self.write, self.resolutions = read, write, resolutions
        self.calls: list[tuple[str, str]] = []
        self.written: dict | None = None

    def _call(self, method, path, body=None):
        self.calls.append((method, path))
        if method == "POST":
            self.written = body
            status, data = self.write, {}
        elif path == "/alerts/7":
            status, data = self.read, self.doc
        elif path == "/manage/alert-resolutions/list":
            status, data = 200, self.resolutions
        else:
            assert path == "/manage/alert-status/list", path
            status, data = 200, STATUSES
        said = "success" if status == 200 else "error"
        return status, {"status": said, "data": data, "message": "private words"}


def params(doc=None, **over):
    seen = case_alerts.digest(case_alerts.facts(doc or alert()))
    return {"alert_id": 7, "digest": seen, "reason": "harmless", "person": "operator",
            "note": NOTE, **over}  # fmt: skip


def test_it_reads_the_alert_and_then_makes_one_write():
    store = Store()
    assert alert_close.close(store, params(), [1]) == {"closed": True, "alert_id": 7}
    assert store.calls[-2:] == [("GET", "/alerts/7"), ("POST", "/alerts/update/7")]
    assert [m for m, _ in store.calls].count("POST") == 1
    assert store.written == {
        "alert_status_id": 6,
        "alert_resolution_status_id": 7,
        "alert_note": f"seen twice before\nClosed from the hub by operator: Harmless\n{NOTE}",
        "alert_context": {"hnx_rule": "r1", "hnx_reason": "Harmless"},
    }


def test_resolutions_and_closed_status_are_read_before_the_alert():
    store = Store()
    assert alert_close.close(store, params(), [1]) == {"closed": True, "alert_id": 7}
    assert store.calls == [
        ("GET", "/manage/alert-resolutions/list"),
        ("GET", "/manage/alert-status/list"),
        ("GET", "/alerts/7"),
        ("POST", "/alerts/update/7"),
    ]


@pytest.mark.parametrize("reason, resolution", [("harmless", 7), ("own-test", 3), ("repaired", 3)])
def test_each_reason_has_its_resolution_found_by_name(reason, resolution):
    store = Store()
    alert_close.close(store, params(reason=reason, note=""), [1])
    assert store.written["alert_resolution_status_id"] == resolution


@pytest.mark.parametrize(
    "store, asked, code",
    [
        (Store(alert(cases=[{"case_id": 3}])), None, "in-case"),
        (Store(alert(status={"status_name": "Closed"})), None, "already-closed"),
        (Store(alert(status={"status_name": "Merged"}, cases=[{}])), None, "already-closed"),
        (Store(alert(status={"status_name": "Escalated"})), None, "changed"),
        (Store(alert(alert_customer_id=2)), None, "not-listed"),
        (Store(alert(alert_title="another")), params(), "changed"),
        (Store(alert(modification_history={})), params(), "changed"),
        (Store(alert(severity={"severity_name": "Low"})), params(), "changed"),
        (Store(read=400), None, "unknown-alert"),
        (Store(read=500), None, "not-read"),
        (Store(alert(cases=None)), params(), "not-read"),
        (Store(resolutions=RESOLUTIONS[1:]), None, "no-resolution"),
    ],
)
def test_where_it_refuses_nothing_is_written(store, asked, code):
    asked = asked or params(store.doc if store.doc["cases"] is not None else None)
    assert alert_close.close(store, asked, [1]) == {"refused": code, "alert_id": 7}
    assert store.written is None and all(m == "GET" for m, _ in store.calls)


def test_a_write_without_success_is_not_a_refusal():
    with pytest.raises(CasesError):
        alert_close.close(Store(write=500), params(), [1])


@pytest.mark.parametrize(
    "change",
    [
        {"alert_id": "7"},
        {"alert_id": True},
        {"digest": "x"},
        {"reason": "False Positive"},
        {"person": ""},
        {"person": "a\nb"},
        {"person": "a\x85b"},
        {"person": "a\u2028b"},
        {"person": "a\u202eb"},
        {"note": "x" * 501},
        {"note": "a\x00"},
        {"status": "Closed"},
    ],
)
def test_a_parameter_out_of_form_reaches_nothing(change):
    store = Store()
    with pytest.raises(alert_close.AlertCloseError):
        alert_close.close(store, {**params(), **change}, [1])
    assert store.calls == []


def settings(tmp_path, **over):
    path = tmp_path / "settings.yml"
    doc = {"cases_url": "https://cases.example.com", "customers": [1], **over}
    path.write_text(yaml.safe_dump(doc))
    return path


@pytest.mark.parametrize(
    "over",
    [
        {"cases_url": "http://cases.example.com"},
        {"customers": [0]},
        {"customers": "1"},
        {"customer_id": 1},
        {"cases_ca_file": ""},
    ],
)
def test_bad_settings_are_refused(tmp_path, over):
    with pytest.raises(alert_close.AlertCloseError):
        alert_close.load_settings(settings(tmp_path, **over))


def run(tmp_path, monkeypatch, capsys, store, key=KEY):
    monkeypatch.setenv("HNX_ALERT_CLOSE_SETTINGS", str(settings(tmp_path)))
    monkeypatch.setenv("CLOSE_CASES_KEY", key)
    monkeypatch.setattr(IrisCases, "_call", lambda self, *a: store._call(*a))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(params())))
    code = alert_close.main()
    out = capsys.readouterr()
    return code, out.out, out.err


def test_the_handler_answers_one_document_and_never_quotes(tmp_path, monkeypatch, capsys):
    code, out, err = run(tmp_path, monkeypatch, capsys, Store())
    assert code == 0 and json.loads(out) == {"closed": True, "alert_id": 7} and not err
    code, out, err = run(tmp_path, monkeypatch, capsys, Store(write=500))
    assert code == 1 and not out and "private" not in err and "reboot" not in err
    code, out, err = run(tmp_path, monkeypatch, capsys, Store(), key="")
    assert code == 1 and "CLOSE_CASES_KEY" in err


def test_the_handler_document_pins_the_script_and_takes_exactly_these_params():
    doc = json.loads((ROOT / "workflows/handlers/alert-close.handler.json").read_text("utf-8"))
    script = ROOT / "workflows" / doc["handler"]
    assert doc["handler_digest"] == file_digest(script)
    assert (doc["tier"], doc["requires_approval"]) == ("write", False)
    assert doc["secrets"] == ["CLOSE_CASES_KEY"]
    assert set(doc["params_schema"]["required"]) == set(params())
    assert doc["params_schema"]["properties"]["reason"]["enum"] == list(case_alerts.REASONS)
    jsonschema = pytest.importorskip("jsonschema")
    check = jsonschema.Draft202012Validator(doc["params_schema"])
    check.validate(params())
    assert not check.is_valid({**params(), "person": "a\n"})


@pytest.mark.requires_tool("sh")
def test_the_script_says_when_the_module_cannot_be_imported(tmp_path):
    fake = tmp_path / "python"
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    done = subprocess.run(
        ["sh", str(ROOT / "workflows/handlers/alert-close.sh")],
        env={"PATH": "/usr/bin:/bin", "HNX_TRIAGE_PYTHON": str(fake)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1 and "cannot be imported" in done.stderr


def test_the_settings_example_of_the_docs_is_one_the_handler_takes(tmp_path):
    text = (Path(__file__).resolve().parents[2] / "docs" / "broker.md").read_text(encoding="utf-8")
    section = text.split("### Closing one alert", 1)[1]
    block = section.split("```yaml\n", 1)[1].split("```", 1)[0]
    path = tmp_path / "settings.yml"
    path.write_text(textwrap.dedent(block), encoding="utf-8")
    assert alert_close.load_settings(path)["customers"]
