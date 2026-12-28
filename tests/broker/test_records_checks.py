# SPDX-License-Identifier: Apache-2.0
"""The checks of a served records tree (checklist G-14 to G-16)."""

from __future__ import annotations

import copy
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest

from homelabnext.broker.records_checks import main

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "modules" / "records-checks" / "fixtures"
RED = {
    name: FIXTURES / f"{name}-red.json" for name in ("decisions", "findings", "capacity", "acks")
}
SIDECAR = "records/decided/approved/2026-01-15-triage-restart.md.decision.json"


def run(tmp_path, capsys, check, change=None, *extra):
    doc = json.loads(RED[check].read_text(encoding="utf-8"))
    if change:
        change(doc)
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(doc), encoding="utf-8")
    code = main(check, ["--fixture", str(fixture), *extra])
    return code, capsys.readouterr()


def sidecar(**fields):
    def change(doc):
        side = json.loads(doc["files"][SIDECAR]) | fields
        doc["files"][SIDECAR] = json.dumps(side)

    return change


@pytest.mark.parametrize("check", sorted(RED))
def test_the_positive_control_is_red(tmp_path, capsys, check):
    code, out = run(tmp_path, capsys, check)
    assert code == 1 and "RED " in out.out


def test_a_person_through_a_relay_passes(tmp_path, capsys):
    code, out = run(tmp_path, capsys, "decisions", sidecar(channel="relay"))
    assert code == 0 and "1 decided through a relay, 0 imported, 0 otherwise" in out.out


def test_break_glass_is_red_and_named(tmp_path, capsys):
    _code, out = run(tmp_path, capsys, "decisions")
    assert "decided on the command line by sso:operator-one" in out.out


@pytest.mark.parametrize("by", ["sso:nobody", "sso:robot", "operator-one"])
def test_an_account_that_is_no_person_on_the_list_is_red(tmp_path, capsys, by):
    def change(doc):
        doc["manifest"]["approvers"].append({"issuer": "sso", "subject": "robot", "kind": "agent"})
        sidecar(channel="relay", decided_by=by)(doc)

    code, _out = run(tmp_path, capsys, "decisions", change)
    assert code == 1


@pytest.mark.parametrize("text", [None, "not json", "[]"])
def test_a_decision_without_a_readable_record_is_red(tmp_path, capsys, text):
    def change(doc):
        if text is None:
            del doc["files"][SIDECAR]
        else:
            doc["files"][SIDECAR] = text

    assert run(tmp_path, capsys, "decisions", change)[0] == 1


def test_an_imported_note_is_counted_apart(tmp_path, capsys):
    def change(doc):
        path = SIDECAR.removesuffix(".decision.json")
        doc["files"][path] = doc["files"][path].replace(
            "rollback: none\n", "rollback: none\nimported: {from: old}\n"
        )
        doc["files"][SIDECAR] = '{"channel": "import", "decided_by": "legacy:old"}'

    code, out = run(tmp_path, capsys, "decisions", change)
    assert code == 100 and "no decision to judge (1 imported)" in out.err


def test_an_imported_note_decided_on_the_command_line_since_is_judged(tmp_path, capsys):
    def change(doc):
        path = SIDECAR.removesuffix(".decision.json")
        doc["files"][path] = doc["files"][path].replace(
            "rollback: none\n", "rollback: none\nimported: {from: old}\n"
        )
        doc["files"][SIDECAR] = '{"channel": "cli", "decided_by": "someone"}'

    code, out = run(tmp_path, capsys, "decisions", change)
    assert code == 1 and "command line" in out.out + out.err


def test_a_tree_with_nothing_decided_is_not_measured(tmp_path, capsys):
    def change(doc):
        doc["files"] = {"records/.served": "x", "records/inbox/.keep": ""}

    code, out = run(tmp_path, capsys, "decisions", change)
    assert code == 100 and "no decision to judge" in out.err


def test_an_unreadable_decided_note_is_not_measured(tmp_path, capsys):
    data = tmp_path / "data"
    where = data / "records" / "decided" / "approved"
    where.mkdir(parents=True)
    (data / "records" / ".served").write_text("x")
    (where / "2026-01-15-triage-restart.md").mkdir()  # a directory in a note's place
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(json.dumps(json.loads(RED["decisions"].read_text())["manifest"]))
    assert main("decisions", ["--data-root", str(data), "--manifest", str(manifest)]) == 100
    assert "cannot be read" in capsys.readouterr().err


# ---------------------------------------------------------------- G-15
def finding(name="seen", made="2026-01-15T09:05:00Z", **more):
    front = {"type": "finding", "title": "s", "requesting_agent": "profile:triage", "created": made,
             "area": "network", "severity": "low", **more}  # fmt: skip
    text = "".join(f"{k}: {json.dumps(v)}\n" for k, v in front.items())
    return f"records/findings/2026-01-15-triage-{name}.md", f"---\n{text}---\n"


def filed(*findings):
    return lambda doc: doc["files"].update(dict(findings))


@pytest.mark.parametrize(
    ("found", "code", "said"),
    [
        ([finding()], 0, "0 without a finding, 0 with several"),
        ([finding(run_id="run-1", made="2026-01-15T11:00:00Z")], 0, "0 without a finding"),
        ([finding(run_id="run-9", made="2026-01-16T09:30:00Z")], 1, "run run-1"),
        ([finding(made="2026-01-15T11:00:00Z")], 1, "run run-1"),
        ([finding(), finding("two")], 0, "WARN profile:triage run run-1: 2 findings"),
    ],
)
def test_each_finished_run_has_its_finding(tmp_path, capsys, found, code, said):
    got, out = run(tmp_path, capsys, "findings", filed(*found))
    assert got == code and said in out.out, out.out


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["manifest"]["callers"][0].update(findings="none", reason="x"),
        lambda d: d["jobs"][0].update(finished_at="2026-01-16T09:30:00Z"),  # still settling
        lambda d: d["jobs"][0].update(finished_at="2026-01-01T09:10:00Z"),  # past the window
        lambda d: d["jobs"][0].pop("started_at"),  # it never ran
    ],
)
def test_runs_that_owe_nothing_are_not_a_measurement(tmp_path, capsys, change):
    code, out = run(tmp_path, capsys, "findings", change)
    assert code == 100 and "could not measure" in out.err, out


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (lambda d: d["manifest"].pop("callers"), "no caller that files one finding per run"),
        (lambda d: d.update(jobs=[]), "the job list is empty"),
        (lambda d: d["jobs"][0].update(agent_key="triage-agent"), "no job is of a caller"),
        (
            lambda d: d["jobs"][0].update(finished_at="2026-01-01T09:10:00Z"),
            "no run of a caller finished",
        ),
    ],
)
def test_nothing_judged_says_which_way(tmp_path, capsys, change, said):
    code, out = run(tmp_path, capsys, "findings", change)
    assert code == 100 and said in out.err, out


def test_a_finding_of_a_run_the_list_has_not_means_a_partial_list(tmp_path, capsys):
    code, out = run(tmp_path, capsys, "findings", filed(finding(run_id="run-7")))
    assert code == 100 and "run-7" in out.err and "not the whole queue" in out.err


def job(run_id, start, end):
    at = "2026-01-15T{}:00Z".format
    return {"run_id": run_id, "agent_key": "triage", "created_at": at(start),
            "started_at": at(start), "finished_at": at(end) if end else None}  # fmt: skip


@pytest.mark.parametrize(
    ("jobs", "made", "code", "said"),
    [
        ([("a", "09:00", "09:30"), ("b", "09:10", "09:40")], ["09:15"], 1, "run b: not proven"),
        ([("a", "09:00", "09:30"), ("b", "09:10", "09:40")], ["09:15", "09:35"], 0, "2 name no"),
        # the one the earlier run can take leaves the later run its own
        ([("a", "09:00", "09:40"), ("b", "09:00", "09:12")], ["09:05", "09:35"], 0, "0 without"),
        # an older run, past the window, takes its finding first
        ([("a", "09:00", "09:30")], ["09:15", "09:16", "09:17"], 0, "run a: 3 findings"),
    ],
)
def test_one_finding_covers_one_run(tmp_path, capsys, jobs, made, code, said):
    def change(doc):
        doc["jobs"] = [job(*j) for j in jobs]
        for n, at in enumerate(made):
            doc["files"].update(dict([finding(f"f{n}", f"2026-01-15T{at}:00Z")]))

    got, out = run(tmp_path, capsys, "findings", change)
    assert got == code and said in out.out, out.out


def test_a_memory_pass_owes_no_finding(tmp_path, capsys):
    def change(doc):
        doc["jobs"] = [
            job("a", "09:00", "09:30"),
            {**job("p", "10:00", "10:30"), "purpose": "consolidate"},
        ]
        doc["files"].update(dict([finding("f", "2026-01-15T09:15:00Z")]))

    got, out = run(tmp_path, capsys, "findings", change)
    assert got == 0 and "1 finished runs judged, 0 without" in out.out, out.out


# ---------------------------------------------------------------- G-16
@pytest.mark.parametrize(("size", "code"), [(79, 0), (80, 1)])
def test_a_directory_warns_at_80_percent(tmp_path, capsys, size, code):
    def change(doc):
        (path,) = set(doc["files"]) - {"records/.served"}
        doc["files"][path] = "x" * size

    assert run(tmp_path, capsys, "capacity", change)[0] == code


def test_no_directory_to_measure_is_not_green(tmp_path, capsys):
    def change(doc):
        doc["files"] = {"records/.served": "x"}

    code, out = run(tmp_path, capsys, "capacity", change)
    assert code == 100 and "no records directory" in out.err


def test_a_directory_that_cannot_be_listed_is_not_green(tmp_path, capsys):
    data = tmp_path / "data"
    (data / "records").mkdir(parents=True)
    (data / "records" / "findings").write_text("not a directory")
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(json.dumps(json.loads(RED["capacity"].read_text())["manifest"]))
    assert main("capacity", ["--data-root", str(data), "--manifest", str(manifest)]) == 100


# ---------------------------------------------------------------- R-11
ACK = """---
type: recall-ack
title: Recall acknowledged
requesting_agent: profile:triage
created: 2026-01-15T09:05:00Z
recall: 2026-01-15-person-patch-now.md
recalled_at: 2026-01-15T09:00:00Z
part: stop and report
---
"""


def started(at):
    return lambda d: d.update(audit=[{"operation": "fleet-start", "outcome": "started", "at": at}])


@pytest.mark.parametrize(
    ("change", "code", "said"),
    [
        (None, 1, "profile:triage has not acked"),
        (
            lambda d: d["files"].update({"records/incidents/2026-01-15-triage-ack-1.md": ACK}),
            0,
            "1 of 1 have acked",
        ),
        (lambda d: d.update(now="2026-01-15T09:14:59Z"), 0, "0 of 1 have acked"),
        (started("2026-01-15T09:20:00Z"), 0, "0 of 1"),  # counted from the start after it
        (started("2026-01-15T09:10:00Z"), 1, "counted from 2026-01-15 09:10"),
        (
            lambda d: d["files"].pop("records/incidents/2026-01-15-person-patch-now.md"),
            0,
            "no recall",
        ),
    ],
)
def test_an_addressed_agent_owes_its_ack_in_time(tmp_path, capsys, change, code, said):
    got, out = run(tmp_path, capsys, "acks", change)
    assert got == code and said in out.out, out


def test_nobody_addressed_is_not_measured(tmp_path, capsys):
    change = lambda d: d["manifest"]["callers"][0].pop("recall")  # noqa: E731
    assert run(tmp_path, capsys, "acks", change)[0] == 100


# ---------------------------------------------------------------- never green without a source
@pytest.mark.parametrize("check", sorted(RED))
@pytest.mark.parametrize("missing", ["manifest", "tree", "lane"])
def test_a_missing_source_is_could_not_measure(tmp_path, capsys, check, missing):
    data = tmp_path / "data"
    (data / "records").mkdir(parents=True)
    (data / "records" / ".served").write_text("x")
    doc = json.loads(RED[check].read_text(encoding="utf-8"))["manifest"]
    manifest = tmp_path / "manifest.yml"
    if missing == "lane":
        doc = copy.deepcopy(doc) | {"lanes": []}
    if missing != "manifest":
        manifest.write_text(json.dumps(doc))
    root = data if missing != "tree" else tmp_path / "nowhere"
    argv = ["--data-root", str(root), "--manifest", str(manifest)]
    if check == "acks":
        argv += ["--state", str(tmp_path / "no-state")]
    if check == "findings":
        jobs = tmp_path / "jobs.json"
        jobs.write_text('{"jobs": []}')
        argv += ["--jobs", str(jobs)]
    assert main(check, argv) == 100
    assert "could not measure" in capsys.readouterr().err


@pytest.mark.parametrize("check", sorted(RED))
def test_a_tree_no_broker_served_is_not_measured(tmp_path, capsys, check):
    def change(doc):
        doc["files"].pop("records/.served", None)
        doc["files"]["records/inbox/.keep"] = ""

    code, out = run(tmp_path, capsys, check, change)
    assert code == 100 and "no broker has served" in out.err, out


def test_without_the_controller_the_findings_are_not_measured(tmp_path, capsys):
    data = tmp_path / "data"
    (data / "records").mkdir(parents=True)
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(json.dumps(json.loads(RED["findings"].read_text())["manifest"]))
    argv = ["--data-root", str(data), "--manifest", str(manifest)]
    assert main("findings", [*argv, "--controller", str(tmp_path / "none.yml")]) == 100


class _Jobs(BaseHTTPRequestHandler):
    pages: ClassVar[list] = []
    seen: ClassVar[list] = []

    summary = 200

    def do_GET(self):
        if self.path == "/admin/queue-summary":
            self.send_response(self.summary)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        self.seen.append((self.path, self.headers["Authorization"]))
        body = json.dumps(self.pages[len(self.seen) - 1]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("summary", [200, 403])
def test_the_controllers_job_list_is_read_in_pages(tmp_path, capsys, summary):
    row = json.loads(RED["findings"].read_text())["jobs"][0]
    now = datetime(2026, 1, 16, 10, 0, tzinfo=UTC)
    at = "2026-01-16T08:00:00Z"
    row |= {"created_at": at, "started_at": at, "finished_at": at}
    _Jobs.pages = [{"jobs": [row], "next_before_seq": 5}, {"jobs": [row | {"run_id": "run-2"}]}]
    _Jobs.seen = []
    _Jobs.summary = summary
    server = ThreadingHTTPServer(("localhost", 0), _Jobs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        token = tmp_path / "token"
        token.write_text("t\n")
        config = tmp_path / "controller.yml"
        url = f"http://localhost:{server.server_address[1]}"
        config.write_text(json.dumps({"url": url, "token_file": str(token)}))
        data = tmp_path / "data"
        (data / "records").mkdir(parents=True)
        (data / "records" / ".served").write_text("x")
        manifest = tmp_path / "manifest.yml"
        manifest.write_text(json.dumps(json.loads(RED["findings"].read_text())["manifest"]))
        argv = ["--data-root", str(data), "--manifest", str(manifest), "--controller", str(config)]
        assert main("findings", argv, clock=lambda: now) == (1 if summary == 200 else 100)
    finally:
        server.shutdown()
        server.server_close()
    if summary != 200:  # a token of scope jobs alone lists only its own
        assert "scope read" in capsys.readouterr().err
        return
    assert "2 finished runs judged, 2 without" in capsys.readouterr().out
    assert [path for path, _ in _Jobs.seen] == ["/jobs?limit=500", "/jobs?limit=500&before_seq=5"]
    assert _Jobs.seen[0][1] == "Bearer t"
