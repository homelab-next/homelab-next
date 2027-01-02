# SPDX-License-Identifier: Apache-2.0
"""The file-triage appliance's export script, ``hnx-al-export.py`` (modules/assemblyline README).

It is run here with a fake ``docker`` that answers the one ``compose exec`` the script makes with
rows a datastore query would print, and a fake ``rsync`` that records its calls: no appliance, no
network, no sample file (the "file" is a few bytes of text).

* results: one JSON per sid with sid, sha256, max score, verdict, services run and UTC start and
  end; a summary that exists is not rewritten; a sid that is not alphanumeric is skipped.
* handoff: the sidecar then its file, named by sha256, sidecar {sid, sha256, submitted_utc,
  source}, over ssh with the pinned host key and the dedicated key; sent once; a file whose bytes do
  not hash to its name is not sent.
* triage log (off by default): one line of eight checked fields per submission first seen running and
  one when finished; a field of the wrong form drops the line and is counted, never quoted; nothing else
  the appliance says reaches the log.
* copy-out and restore: a listing of key, size and sha256; a restore checks it and never overwrites.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules" / "assemblyline" / "roles" / "assemblyline" / "files" / "hnx-al-export.py"
BODY = b"lab-owned sample text, not a sample"
SHA = hashlib.sha256(BODY).hexdigest()
VERDICT = {"suspicious": 100, "highly_suspicious": 500, "malicious": 1000}

FAKE_DOCKER = """#!/usr/bin/env python3
import os, sys
mode = os.environ["FAKE_MODE"]
code = sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
if "state:submitted" in code:
    mode = "running"
if "HNX_SIDS" in code:
    mode = "sandbox"
if "FAKE_ROWS_" + mode in os.environ and os.path.exists(os.environ["FAKE_ROWS_" + mode]):
    sys.stdout.write(open(os.environ["FAKE_ROWS_" + mode]).read())
"""
FAKE_RSYNC = """#!/usr/bin/env python3
import os, sys
with open(os.environ["FAKE_RSYNC_LOG"], "a") as fh:
    fh.write(repr(sys.argv[1:]) + "\\n")
    src = sys.argv[-2]
    fh.write("BODY " + open(src).read().replace("\\n", " ") + "\\n")
"""


def _script(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def box(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _script(bindir / "docker", FAKE_DOCKER)
    _script(bindir / "rsync", FAKE_RSYNC)
    stage = tmp_path / "stage"
    stage.mkdir()
    cfg = {
        "compose": str(tmp_path / "docker-compose.yml"),
        "results_dir": str(tmp_path / "results"),
        "export_dir": str(tmp_path / "export"),
        "stage_dir": str(stage),
        "lookback_days": 7,
        "verdict": VERDICT,
        "state_file": str(stage / "sent.json"),
        "min_score": 500,
        "max_file_mb": 64,
        "file_types": ["executable/windows/pe32"],
        "host": "ghidra.example.org",
        "user": "inbox",
        "inbox": "/srv/ghidra/inbox",
        "port": 22,
        "key_file": str(tmp_path / "handoff-key"),
        "known_hosts": str(tmp_path / "known_hosts"),
    }
    (tmp_path / "export.json").write_text(json.dumps(cfg))
    env = dict(
        os.environ,
        PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}",
        FAKE_LOG=str(tmp_path / "docker.log"),
        FAKE_RSYNC_LOG=str(tmp_path / "rsync.log"),
        FAKE_ROWS_sandbox=str(tmp_path / "rows-sandbox"),
    )

    def run(cmd, rows=None, *extra, running_rows=None):
        if running_rows is not None:
            env["FAKE_ROWS_running"] = str(running_rows)
        if rows is not None:
            (tmp_path / f"rows-{cmd}").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
            env[f"FAKE_ROWS_{cmd}"] = str(tmp_path / f"rows-{cmd}")
        env["FAKE_MODE"] = cmd
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), cmd, "--config", str(tmp_path / "export.json"), *extra],
            capture_output=True, text=True, env=env,
        )  # fmt: skip

    return tmp_path, cfg, run


def row(sid="1abcDEF", score=1200, **kw):
    return {
        "sid": sid, "sha256": SHA, "files": [SHA], "max_score": score,
        "services": ["Extract", "PE"], "started": "2026-12-12T10:00:00.000000Z",
        "ended": "2026-12-12T10:05:30.250000+00:00", **kw,
    }  # fmt: skip


def test_results_writes_one_summary_per_submission_and_never_rewrites_one(box):
    _, cfg, run = box
    rows = [
        row(),
        row("2ghiJKL", score=-1),
        row("bad/sid"),
        row("3mnoPQR", score=150),
        row("4stuVWX", score=0),
    ]
    r = run("results", rows)
    assert r.returncode == 0, r.stderr
    out = Path(cfg["results_dir"])
    assert sorted(p.name for p in out.glob("*.json")) == [
        "1abcDEF.json",
        "2ghiJKL.json",
        "3mnoPQR.json",
        "4stuVWX.json",
    ]
    doc = json.loads((out / "1abcDEF.json").read_text())
    assert doc == {
        "sid": "1abcDEF", "sha256": SHA, "files": [SHA], "max_score": 1200, "verdict": "malicious",
        "services_run": ["Extract", "PE"], "started_utc": "2026-12-12T10:00:00.000000Z",
        "ended_utc": "2026-12-12T10:05:30.250000Z", "source": "assemblyline",
    }  # fmt: skip
    verdicts = {p.stem: json.loads(p.read_text())["verdict"] for p in out.glob("*.json")}
    assert verdicts == {
        "1abcDEF": "malicious",
        "2ghiJKL": "safe",
        "3mnoPQR": "suspicious",
        "4stuVWX": "informative",
    }
    assert oct((out / "1abcDEF.json").stat().st_mode & 0o777) == "0o600"
    (out / "1abcDEF.json").write_text("{}\n")
    assert run("results", rows).returncode == 0
    assert (out / "1abcDEF.json").read_text() == "{}\n"  # an existing summary is left alone


def test_results_fails_loudly_when_the_query_in_the_appliance_fails(box):
    tmp, _, run = box
    _script(tmp / "bin" / "docker", "#!/bin/sh\ncat >/dev/null\nexit 7\n")
    r = run("results", [])
    assert r.returncode != 0 and "failed" in r.stderr


def _handoff_row(body=BODY, sha=SHA):
    return {"sid": "1abcDEF", "sha256": sha, "submitted": "2026-12-12T10:00:00.000000Z",
            "b64": base64.b64encode(body).decode()}  # fmt: skip


def test_handoff_sends_the_sidecar_then_its_file_once_over_ssh_with_the_pinned_key(box):
    tmp, cfg, run = box
    r = run("handoff", [_handoff_row()])
    assert r.returncode == 0, r.stderr
    log = (tmp / "rsync.log").read_text().splitlines()
    calls = [json.loads(ln.replace("'", '"')) for ln in log if ln.startswith("[")]
    assert [c[-1] for c in calls] == [
        f"inbox@ghidra.example.org:/srv/ghidra/inbox/{SHA}.json",
        f"inbox@ghidra.example.org:/srv/ghidra/inbox/{SHA}",
    ]  # the sidecar first (module ghidra's inbox contract), and its group can read both
    assert all("--chmod=F640" in c for c in calls)
    ssh = calls[0][calls[0].index("-e") + 1]
    assert f"-i {cfg['key_file']}" in ssh and "StrictHostKeyChecking=yes" in ssh
    assert f"UserKnownHostsFile={cfg['known_hosts']}" in ssh and "BatchMode=yes" in ssh
    bodies = [ln for ln in log if ln.startswith("BODY ")]
    assert bodies[1] == "BODY " + BODY.decode()
    assert json.loads(bodies[0][5:]) == {
        "sid": "1abcDEF", "sha256": SHA, "source": "assemblyline",
        "submitted_utc": "2026-12-12T10:00:00.000000Z",
    }  # fmt: skip
    assert json.loads(Path(cfg["state_file"]).read_text()) == [SHA]
    assert list(Path(cfg["stage_dir"]).iterdir()) == [
        Path(cfg["state_file"])
    ]  # nothing left staged


def test_handoff_refuses_bytes_that_do_not_hash_to_their_name(box):
    tmp, cfg, run = box
    r = run("handoff", [_handoff_row(body=b"something else")])
    assert r.returncode == 0
    assert "does not hash" in r.stderr
    assert not (tmp / "rsync.log").exists()
    assert not Path(cfg["state_file"]).exists()


def test_copy_out_stage_is_owner_only_from_its_first_file(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("hnx_al_export", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "1abcDEF.json").write_text("{}\n")
    modes = []
    write_bytes = Path.write_bytes

    def watched(path, data):
        modes.append(stat.S_IMODE(path.parent.parent.stat().st_mode))  # the stage
        return write_bytes(path, data)

    monkeypatch.setattr(Path, "write_bytes", watched)
    export = tmp_path / "export"  # missing: made as a parent, with the umask's mode
    old = os.umask(0o022)
    try:
        script.cmd_copy_out({"results_dir": str(tmp_path / "results"), "export_dir": str(export)})
    finally:
        os.umask(old)
    assert modes and modes[0] & 0o077 == 0, oct(modes[0])
    (snap,) = export.iterdir()
    assert stat.S_IMODE(snap.stat().st_mode) == 0o700
    assert stat.S_IMODE((snap / "results").stat().st_mode) == 0o755
    assert stat.S_IMODE(export.stat().st_mode) == 0o755


def test_copy_out_lists_every_summary_with_its_size_and_sha256_and_restore_checks_it(box):
    _, cfg, run = box
    assert run("results", [row(), row("2ghiJKL", score=0)]).returncode == 0
    r = run("copy-out")
    assert r.returncode == 0, r.stderr
    (snap,) = [p for p in Path(cfg["export_dir"]).iterdir() if not p.name.startswith(".")]
    listing = [json.loads(ln) for ln in (snap / "listing.jsonl").read_text().splitlines()]
    assert [x["key"] for x in listing] == ["results/1abcDEF.json", "results/2ghiJKL.json"]
    for x in listing:
        blob = (snap / x["key"]).read_bytes()
        assert x["size"] == len(blob) and x["sha256"] == hashlib.sha256(blob).hexdigest()
    # restore into an empty results directory, then again: nothing is overwritten
    for p in Path(cfg["results_dir"]).glob("*.json"):
        p.unlink()
    r = run("restore", None, "--source", str(snap))
    assert r.returncode == 0, r.stderr
    assert "2 written" in r.stdout
    (Path(cfg["results_dir"]) / "1abcDEF.json").write_text("{}\n")
    (Path(cfg["results_dir"]) / "2ghiJKL.json").unlink()
    again = run("restore", None, "--source", str(snap))
    assert "1 written, 1 already present" in again.stdout
    assert (Path(cfg["results_dir"]) / "1abcDEF.json").read_text() == "{}\n"
    # a snapshot that does not match its listing is refused before anything is written
    (snap / "results" / "2ghiJKL.json").write_text("tampered\n")
    for p in Path(cfg["results_dir"]).glob("*.json"):
        p.unlink()
    r = run("restore", None, "--source", str(snap))
    assert r.returncode != 0 and "does not match" in r.stderr
    assert not list(Path(cfg["results_dir"]).glob("*.json"))


# ----------------------------------------------------------------------------- the triage log

LINE_KEYS = [
    "sha12", "sid", "score", "verdict", "submitted_utc", "completed_utc", "running", "account",
]  # fmt: skip


def sid_of(n: int) -> str:
    """An AssemblyLine-like id: 22 base62 characters."""
    return f"4Nf7QzKp2LmX9cRtB6w{n:03d}"


def done(n: int = 1, **kw) -> dict:
    return {**row(sid_of(n)), "submitter": "alice", **kw}


def live(n: int = 1, **kw) -> dict:
    return {
        "sid": sid_of(n), "sha256": SHA, "max_score": 0,
        "submitted": "2026-12-12T10:00:00.000000Z", "submitter": "alice", **kw,
    }  # fmt: skip


@pytest.fixture
def triage(box):
    tmp, cfg, run = box
    log, state = tmp / "triage.log", tmp / "triage-state.json"
    cfg["triage_log"] = {"path": str(log), "state_file": str(state), "accounts": ["alice", "bob"]}
    (tmp / "export.json").write_text(json.dumps(cfg))

    def go(finished=(), running=()):
        # the fake answers the running query from the file the helper below wrote
        (tmp / "rows-running").write_text("".join(json.dumps(r) + "\n" for r in running))
        r = run("results", list(finished), running_rows=tmp / "rows-running")
        assert r.returncode == 0, r.stderr
        return r

    def lines() -> list[dict]:
        return [json.loads(ln)["hnx_triage"] for ln in log.read_text().splitlines()]

    return go, lines, log, state


def test_an_empty_triage_path_changes_nothing(box):
    tmp, cfg, run = box
    without = run("results", [row()])
    summary = (Path(cfg["results_dir"]) / "1abcDEF.json").read_bytes()
    (Path(cfg["results_dir"]) / "1abcDEF.json").unlink()
    (tmp / "docker.log").unlink()
    state = tmp / "triage-state.json"
    cfg["triage_log"] = {"path": "", "state_file": str(state), "accounts": []}
    (tmp / "export.json").write_text(json.dumps(cfg))
    before = sorted(p.name for p in tmp.iterdir())
    with_empty = run("results", [row()])
    assert without.stdout == with_empty.stdout == "results: 1 written, 0 already present\n"
    assert with_empty.stderr == without.stderr == ""
    assert (Path(cfg["results_dir"]) / "1abcDEF.json").read_bytes() == summary
    # the results and the sandbox query, none for the triage log
    assert len((tmp / "docker.log").read_text().splitlines()) == 2
    assert not state.exists() and not (tmp / "triage.log").exists()
    assert sorted(p.name for p in tmp.iterdir()) == sorted([*before, "docker.log"])


def test_a_submission_is_logged_once_running_and_once_finished(triage):
    go, lines, log, _ = triage
    r = go(running=[live()])
    assert r.stdout == "results: 0 written, 0 already present, 0 dropped\n"
    assert lines() == [
        {
            "sha12": SHA[:12], "sid": sid_of(1), "score": 0, "verdict": "informative",
            "submitted_utc": "2026-12-12T10:00:00Z", "completed_utc": None, "running": True,
            "account": "alice",
        }
    ]  # fmt: skip
    go(running=[live()])
    assert len(lines()) == 1
    go(finished=[done()])
    assert len(lines()) == 2
    assert lines()[1]["running"] is False and lines()[1]["verdict"] == "malicious"
    assert lines()[1]["completed_utc"] == "2026-12-12T10:05:30Z"
    go(finished=[done()], running=[live()])
    assert len(lines()) == 2
    assert stat.S_IMODE(log.stat().st_mode) == 0o640


def test_a_submission_in_both_queries_gets_the_finished_line_only(triage):
    go, lines, _, _ = triage
    go(finished=[done()], running=[live()])
    assert [x["running"] for x in lines()] == [False]


def test_a_running_line_without_a_score_reads_as_informative(triage):
    go, lines, _, _ = triage
    go(running=[live(max_score=None)])
    assert (lines()[0]["score"], lines()[0]["verdict"]) == (0, "informative")


def test_a_log_with_another_mode_is_set_to_0640(triage):
    go, _, log, _ = triage
    log.write_text("")
    log.chmod(0o666)
    go(running=[live()])
    assert stat.S_IMODE(log.stat().st_mode) == 0o640


def test_a_lost_state_file_repeats_the_window_and_no_more(triage):
    go, lines, _, state = triage
    finished, running = [done(1)], [live(2)]
    go(finished, running)
    first = lines()
    assert len(first) == 2
    state.unlink()
    go(finished, running)
    assert lines() == first + first
    go(finished, running)
    assert len(lines()) == 4


def test_an_unreadable_state_file_counts_as_lost(triage):
    go, lines, _, state = triage
    state.write_text("not json")
    r = go(finished=[done()])
    assert "unreadable" in r.stderr and len(lines()) == 1
    assert json.loads(state.read_text()) == {"form": 2, "running": [], "finished": [sid_of(1)]}


def test_at_most_fifty_lines_a_run_running_and_finished_together(triage):
    go, lines, _, state = triage
    running = [live(n) for n in range(30)]
    finished = [done(n) for n in range(100, 140)]
    r = go(finished, running)
    assert r.stdout.strip().endswith(", 0 dropped, 20 deferred")
    assert len(lines()) == 50 and sum(x["running"] for x in lines()) == 30
    kept = json.loads(state.read_text())
    assert sorted(kept["running"] + kept["finished"]) == sorted(x["sid"] for x in lines())
    go(finished, running)
    assert len(lines()) == 70 and len({x["sid"] for x in lines()}) == 70


def test_a_window_larger_than_any_cap_is_never_logged_twice(triage):
    go, lines, _, _ = triage
    finished = [done(n) for n in range(260)]
    for _ in range(8):
        go(finished)
    assert len(lines()) == 260 and len({x["sid"] for x in lines()}) == 260


def test_the_state_forgets_what_left_the_window_and_bounds_the_running_list(triage):
    go, _, _, state = triage
    old = [f"{n:022d}" for n in range(2000)]
    state.write_text(json.dumps({"running": old, "finished": []}))
    go(running=[live(1)])
    assert json.loads(state.read_text())["running"] == [*old[1:], sid_of(1)]
    go(finished=[done(1)])
    go(finished=[done(2)])
    assert json.loads(state.read_text())["finished"] == [sid_of(2)]


def test_more_than_two_hundred_running_submissions_are_each_logged_once(triage):
    go, lines, _, _ = triage
    running = [live(n) for n in range(201)]
    for _ in range(7):
        go(running=running)
    assert [x["sid"] for x in lines()] == [sid_of(n) for n in range(201)]


def test_a_finished_submission_leaves_the_running_list(triage):
    go, _, _, state = triage
    go(running=[live(1), live(2)])
    go(finished=[done(1)])
    assert json.loads(state.read_text())["running"] == [sid_of(2)]


def test_a_deeply_nested_state_file_counts_as_lost(triage):
    go, lines, _, state = triage
    state.write_text("[" * 200_000 + "]" * 200_000)
    r = go(finished=[done()])
    assert "the state file is unreadable" in r.stderr and len(lines()) == 1
    assert json.loads(state.read_text()) == {"form": 2, "running": [], "finished": [sid_of(1)]}


def test_a_state_file_that_cannot_be_opened_counts_as_lost(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("hnx_al_export", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    state = tmp_path / "triage-state.json"
    state.write_text("{}")

    def refused(self, *args, **kwargs):  # root opens a file of any mode, so the mode proves nothing
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(script.Path, "read_text", refused)
    assert script.triage_state(state) == {"running": [], "finished": []}
    assert "the state file is unreadable (PermissionError)" in capsys.readouterr().err


def test_a_state_path_that_is_a_folder_fails_the_run_before_any_line(triage, box):
    tmp, _, run = box
    _, _, log, state = triage
    state.mkdir()
    (tmp / "rows-running").write_text(json.dumps(live()) + "\n")
    r = run("results", [], running_rows=tmp / "rows-running")
    assert r.returncode != 0 and not log.exists()


def test_a_date_that_is_not_in_the_calendar_drops_the_line(triage):
    go, lines, _, _ = triage
    bad, good = "2026-02-30T10:00:00Z", "2026-02-28T10:00:00Z"
    r = go(finished=[done(1, started=bad), done(2, ended=bad), done(3, started=good, ended=good)])
    assert [(x["sid"], x["submitted_utc"]) for x in lines()] == [(sid_of(3), good)]
    assert r.stdout.strip().endswith(", 2 dropped")
    assert "field=submitted_utc" in r.stderr and "field=completed_utc" in r.stderr


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("sha12", {"sha256": SHA[:8] + "\n" + SHA[9:]}),
        ("sha12", {"sha256": "<sha256>"}),
        ("sha12", {"sha256": SHA[:11]}),
        ("sha12", {"sha256": SHA + "a"}),
        ("sha12", {"sha256": 123456789012}),
        ("sha12", {"sha256": ""}),
        ("sid", {"sid": "A" * 15}),
        ("sid", {"sid": "A" * 33}),
        ("sid", {"sid": "<b>" + "A" * 17}),
        ("sid", {"sid": "A" * 20 + "\n"}),
        ("score", {"max_score": "1200"}),
        ("score", {"max_score": 10**7}),
        ("score", {"max_score": -(10**7)}),
        ("score", {"max_score": 1.5}),
        ("score", {"max_score": True}),
        ("submitted_utc", {"started": None}),
        ("submitted_utc", {"started": "2026-12-12T10:00:00+02:00"}),
        ("submitted_utc", {"started": "2026-12-12T10:00:00Z\n<x>"}),
        ("completed_utc", {"ended": None}),
        ("completed_utc", {"ended": "yesterday"}),
        ("account", {"submitter": "Alice"}),
        ("account", {"submitter": "<i>alice</i>"}),
        ("account", {"submitter": "user@example.test"}),
        ("account", {"submitter": "a" * 33}),
        ("account", {"submitter": None}),
    ],
)
def test_a_field_of_the_wrong_form_drops_the_line_and_is_counted_not_quoted(triage, field, change):
    go, lines, log, _ = triage
    r = go(finished=[done(**change)])
    assert r.stdout.strip().endswith(", 1 dropped")
    assert lines() == [] and log.read_text() == ""
    # a score that is no whole number also leaves the row out of the results
    left_out = field == "score" and type(change["max_score"]) is not int
    said = "1 rows left out: max_score is no whole number\n" if left_out else ""
    assert r.stderr == f"{said}triage-log: 1 line(s) dropped (field={field}, bad form)\n"


def test_a_running_row_with_a_completion_stamp_is_dropped(triage):
    go, lines, _, _ = triage
    r = go(running=[live(ended="2026-12-12T10:05:00Z")])
    assert "field=completed_utc" in r.stderr and lines() == []


@pytest.mark.parametrize(
    ("name", "expected"),
    [("QUERY_RUNNING", list(range(10, 60))), ("QUERY_RESULTS", list(range(70)))],
)
def test_the_query_run_in_the_appliance_yields_the_fields_the_log_reads(
    monkeypatch, capsys, name, expected
):
    spec = importlib.util.spec_from_file_location("hnx_al_export", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    subs = [
        {
            "sid": sid_of(n), "files": [{"sha256": SHA, "name": "foo.doc"}], "max_score": 5,
            "times": {"submitted": "s", "completed": "c"}, "params": {"submitter": "alice"},
        }
        for n in range(70)
    ]  # fmt: skip

    class Submissions:
        # the upstream signature: there is no row limit to pass
        def stream_search(self, query, fl=None, as_obj=True, item_buffer_size=200):
            yield from subs

    forge = types.SimpleNamespace(
        get_datastore=lambda: types.SimpleNamespace(submission=Submissions())
    )
    common = types.ModuleType("assemblyline.common")
    common.forge = forge
    monkeypatch.setitem(sys.modules, "assemblyline", types.ModuleType("assemblyline"))
    monkeypatch.setitem(sys.modules, "assemblyline.common", common)
    monkeypatch.setenv("HNX_LOOKBACK_DAYS", "7")
    monkeypatch.setenv("HNX_SKIP", json.dumps([sid_of(n) for n in range(10)]))
    exec(compile(getattr(script, name), name, "exec"), {})
    out = capsys.readouterr().out
    rows = [json.loads(ln) for ln in out.splitlines()]
    assert [r["sid"] for r in rows] == [sid_of(n) for n in expected]
    stamp = "submitted" if name == "QUERY_RUNNING" else "started"
    assert rows[0][stamp] == "s" and rows[0]["submitter"] == "alice" and rows[0]["sha256"] == SHA
    assert "foo.doc" not in out


def test_a_failing_running_query_is_loud_without_the_appliances_text(triage, box):
    tmp, _, run = box
    _, _, log, state = triage
    _script(
        tmp / "bin" / "docker",
        """#!/bin/sh
if grep -q state:submitted; then echo 'Traceback: foo.doc' >&2; exit 7; fi
""",
    )
    r = run("results", [])
    assert r.returncode != 0 and "failed (exit 7)" in r.stderr and "foo.doc" not in r.stderr
    assert not log.exists() and not state.exists()


def test_the_running_flag_must_be_a_boolean():
    spec = importlib.util.spec_from_file_location("hnx_al_export", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    cfg = {"verdict": VERDICT, "triage_log": {"accounts": ["alice"]}}
    with pytest.raises(script.BadField, match="running"):
        script.triage_line(live(), "true", cfg)


@pytest.mark.parametrize(
    "stamp",
    ["2026-12-12T10:00:00.123456Z", "2026-12-12T10:00:00+00:00", "2026-12-12T10:00:00.5+00:00"],
)
def test_a_stamp_is_cut_to_the_second_and_written_with_z(triage, stamp):
    go, lines, _, _ = triage
    go(finished=[done(started=stamp, ended=stamp)])
    assert lines()[0]["submitted_utc"] == lines()[0]["completed_utc"] == "2026-12-12T10:00:00Z"


def test_the_account_is_written_only_when_listed(triage):
    go, lines, _, _ = triage
    r = go(
        finished=[
            done(1),
            done(2, submitter="bob"),
            done(3, submitter="carol"),
            done(4, submitter="Alice"),
        ]
    )
    assert [x["account"] for x in lines()] == ["alice", "bob", "other"]
    assert r.stdout.strip().endswith(", 1 dropped")


def test_nothing_else_the_appliance_says_reaches_the_log_or_the_output(triage):
    go, lines, log, state = triage
    noise = {
        "errors": ["unable to open attachment foo.doc"],
        "metadata": {"source_url": "http://malware.example"},
        "extra": {"mail_subject": "RE: invoice", "submitter_email": "user@example.test"},
    }
    r = go(finished=[done(**noise)], running=[live(2, **noise)])
    assert [list(x) for x in lines()] == [LINE_KEYS, LINE_KEYS]
    seen = log.read_text() + state.read_text() + r.stdout + r.stderr
    for text in (
        "foo.doc", "example", "invoice", "user@", "RE:", "attachment", "source_url", "mail_subject",
    ):  # fmt: skip
        assert text not in seen, text


def test_every_line_stands_alone_under_one_key(triage):
    go, _, log, _ = triage
    go(finished=[done(1)], running=[live(2)])
    text = log.read_bytes()
    assert text.endswith(b"}}\n")
    raw = text.splitlines(keepends=True)
    assert len(raw) == 2
    for line in raw:
        assert line.startswith(b'{"hnx_triage": {') and line.endswith(b"}}\n")
        doc = json.loads(line)
        assert list(doc) == ["hnx_triage"] and list(doc["hnx_triage"]) == LINE_KEYS


@pytest.mark.parametrize("score", ["missing", None, "foo.doc", True, 1.5])
def test_a_row_without_a_whole_score_is_left_out_and_counted_not_quoted(box, score):
    _, cfg, run = box
    bad = row("2ghiJKL", score=score)
    if score == "missing":
        del bad["max_score"]
    r = run("results", [row(), bad, row("3mnoPQR", score=150.0)])
    assert r.returncode == 0, r.stderr
    out = Path(cfg["results_dir"])
    assert sorted(p.name for p in out.glob("*.json")) == ["1abcDEF.json", "3mnoPQR.json"]
    assert json.loads((out / "3mnoPQR.json").read_text())["max_score"] == 150
    assert r.stdout == "results: 2 written, 0 already present\n"
    assert r.stderr == "1 rows left out: max_score is no whole number\n"


# ---------------------------------------------------------------- what the sandbox did
def load_script():
    spec = importlib.util.spec_from_file_location("hnx_al_export", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    return script


DID_NOT = {"title_text": "Sample Did Not Execute", "body": "No program available"}
RAN = {"title_text": "Processes", "body": "[]"}
EVERY_RUN = "No module named 'pil'"


def errors_section(*lines):
    return {"title_text": "Analysis Errors", "body": "\n".join((EVERY_RUN, *lines))}


def ask(monkeypatch, capsys, files, service="default", sids=("s1",), reports=None):
    """Run QUERY_SANDBOX on a small datastore. ``files``: {sha: (type, sections, error)}; ``reports``:
    {sha: the bytes of the CAPE report its result names; None: named but not in the file store}."""
    if service == "default":
        service = {"enabled": True, "accepts": "executable/.*|document/.*", "rejects": ""}
    results, errors, docs, types_ = [], [], {}, {}
    for sha, (kind, sections, error) in files.items():
        types_[sha] = None if kind is None else {"type": kind}
        results.append(f"{sha}.Extract.v1.c0.e")
        if sections == "empty":
            results.append(f"{sha}.CAPE.v1.c0.e")
        elif sections is not None:
            results.append(f"{sha}.CAPE.v1.c0")
            docs[f"{sha}.CAPE.v1.c0"] = (
                None if sections == "gone" else {"result": {"sections": sections}}
            )
        if error:
            errors.append(f"{sha}.CAPE.v1.c0.e30")
    stored = {}
    for sha, report in (reports or {}).items():
        extra = [
            {"name": "7_console_output.txt", "sha256": "no"},
            {"name": "7_report.json", "sha256": f"r{sha}"},
        ]
        docs[f"{sha}.CAPE.v1.c0"]["response"] = {"supplementary": extra}
        stored[f"r{sha}"] = report
        types_[f"r{sha}"] = None if report is None else {"size": len(report)}
    sub = {"files": [{"sha256": next(iter(files))}], "results": results, "errors": errors}

    def table(rows):
        return types.SimpleNamespace(get_if_exists=lambda key, as_obj=True: rows.get(key))

    def get_service(name, as_obj=True):
        assert name == "CAPE"
        if service == "raises":
            raise KeyError(name)
        return service

    ds = types.SimpleNamespace(
        submission=table({"s1": sub}), result=table(docs), file=table(types_),
        get_service_with_delta=get_service,
    )  # fmt: skip
    common = types.ModuleType("assemblyline.common")
    common.forge = types.SimpleNamespace(
        get_datastore=lambda: ds, get_filestore=lambda: types.SimpleNamespace(get=stored.get)
    )
    monkeypatch.setitem(sys.modules, "assemblyline", types.ModuleType("assemblyline"))
    monkeypatch.setitem(sys.modules, "assemblyline.common", common)
    monkeypatch.setenv("HNX_SIDS", json.dumps(list(sids)))
    exec(compile(load_script().QUERY_SANDBOX, "QUERY_SANDBOX", "exec"), {})
    rows = [json.loads(ln) for ln in capsys.readouterr().out.splitlines()]
    assert [r["sid"] for r in rows] == list(sids)
    return rows[0]["sandbox"]


def block(**kw):
    counts = dict.fromkeys(("ran", "not_run", "no_program", "not_taken", "not_sent"), 0)
    return {**counts, "missing": [], **kw}


@pytest.mark.parametrize(
    ("lines", "word"),
    [
        (["Unable to find any winword.exe executable",
          "Error: unable to find any wordview.exe executable"], "word"),
        (["Unable to find any acrord32.exe executable",
          "unable to find any acrobat.exe executable"], "pdf-reader"),
        (["Unable to find any EXCEL.exe executable"], "excel"),
        (["Unable to find any powerpnt.exe executable"], "powerpoint"),
        (["Unable to find any onenote.exe executable"], "onenote"),
        (["Unable to find any secretviewer.exe executable"], "other"),
    ],
)  # fmt: skip
def test_a_run_without_its_program_is_not_run_and_named_by_our_word(
    monkeypatch, capsys, lines, word
):
    files = {"a": ("document/office/word", [errors_section(*lines), RAN, DID_NOT], False)}
    got = ask(monkeypatch, capsys, files)
    assert got == block(not_run=1, no_program=1, missing=[word])
    assert "secretviewer" not in json.dumps(got)


def test_the_error_section_alone_says_nothing(monkeypatch, capsys):
    lines = errors_section("Unable to find any winword.exe executable")
    files = {
        "a": ("document/x", [lines, RAN], False),
        "b": ("document/x", [RAN], True),
    }
    assert ask(monkeypatch, capsys, files) == block(ran=2)


def test_a_clean_result_without_processes_is_no_proof_of_a_run(monkeypatch, capsys):
    # the service completes with one of these when no analysis took place
    files = {
        "a": ("document/x", "empty", False),
        "b": ("document/x", [], False),
        "c": ("document/x", [{"title_text": "Requested Image Does Not Exist"}], False),
    }
    assert ask(monkeypatch, capsys, files) == block(not_run=3)


def test_not_run_without_a_missing_program_and_by_an_error_alone(monkeypatch, capsys):
    files = {
        "a": ("document/x", [DID_NOT, errors_section()], False),
        "b": ("document/x", None, True),
    }
    assert ask(monkeypatch, capsys, files) == block(not_run=2)


@pytest.mark.parametrize(
    "kind",
    ["image/png", "text/plain", "metadata/x", "empty", "document/email", "document/office/email"],
)
def test_a_kind_that_needs_no_mention_is_not_counted(monkeypatch, capsys, kind):
    service = {"enabled": True, "accepts": "executable/.*", "rejects": "empty|metadata/.*"}
    assert ask(monkeypatch, capsys, {"a": (kind, None, False)}, service) == block()


def test_not_taken_and_accepted_but_not_sent(monkeypatch, capsys):
    files = {
        "a": ("executable/windows/pe32", None, False),
        "b": ("archive/zip", None, False),
        "c": ("text/json", None, False),
        "d": ("executable/refused", None, False),
    }
    service = {"enabled": True, "accepts": "executable/.*", "rejects": "executable/refused"}
    assert ask(monkeypatch, capsys, files, service) == block(not_sent=1, not_taken=3)


@pytest.mark.parametrize(
    "service", [None, "raises", {"enabled": False, "accepts": ".*", "rejects": ""}]
)
def test_without_the_sandbox_service_there_is_no_block(monkeypatch, capsys, service):
    assert ask(monkeypatch, capsys, {"a": ("document/x", [], False)}, service) is None


@pytest.mark.parametrize(
    "files", [{"a": ("document/x", "gone", False)}, {"a": (None, None, False)}]
)
def test_an_unreadable_document_is_said_to_be_unknown(monkeypatch, capsys, files):
    assert ask(monkeypatch, capsys, files) == "unknown"


def test_a_missing_submission_is_said_to_be_unknown(monkeypatch, capsys):
    files = {"a": ("document/x", [RAN], False)}
    assert ask(monkeypatch, capsys, files, sids=("gone",)) == "unknown"


def answers(tmp, *rows):
    # what the fake appliance says to the sandbox query from now on
    (tmp / "rows-sandbox").write_text("".join(json.dumps(r) + "\n" for r in rows))


def sandbox_asks(tmp) -> int:
    return (tmp / "docker.log").read_text().count("HNX_SIDS")


GOT = block(not_run=1, no_program=1, missing=["word"])


def test_the_block_reaches_the_line_and_the_summary_and_is_asked_only_when_new(triage, box):
    tmp, cfg, _ = box
    go, lines, _, _ = triage
    answers(tmp, {"sid": sid_of(1), "sandbox": GOT}, {"sid": sid_of(2), "sandbox": None})
    go(finished=[done(1), done(2)], running=[live(3)])
    by_sid = {x["sid"]: x for x in lines()}
    assert by_sid[sid_of(1)]["sandbox"] == GOT
    assert list(by_sid[sid_of(1)]) == [*LINE_KEYS, "sandbox"]
    assert "sandbox" not in by_sid[sid_of(2)] and "sandbox" not in by_sid[sid_of(3)]
    out = Path(cfg["results_dir"])
    assert json.loads((out / f"{sid_of(1)}.json").read_text())["sandbox"] == GOT
    assert "sandbox" not in json.loads((out / f"{sid_of(2)}.json").read_text())
    assert sandbox_asks(tmp) == 1
    go(finished=[done(1), done(2)])
    assert sandbox_asks(tmp) == 1


def test_a_summary_alone_gets_the_block(box):
    tmp, cfg, run = box
    answers(tmp, {"sid": "1abcDEF", "sandbox": GOT})
    assert run("results", [row()]).returncode == 0
    summary = Path(cfg["results_dir"]) / "1abcDEF.json"
    assert json.loads(summary.read_text())["sandbox"] == GOT
    assert run("results", [row()]).returncode == 0
    assert sandbox_asks(tmp) == 1


def test_a_line_still_to_be_written_is_asked_about_again(triage, box):
    tmp, _, _ = box
    go, lines, _, _ = triage
    finished = [done(n) for n in range(60)]
    answers(tmp, *({"sid": sid_of(n), "sandbox": GOT} for n in range(60)))
    go(finished)
    go(finished)
    assert len(lines()) == 60 and all(x["sandbox"] == GOT for x in lines())
    go(finished)
    assert sandbox_asks(tmp) == 2


@pytest.mark.parametrize(
    "bad",
    [
        {**GOT, "ran": 1.0},
        {**GOT, "ran": True},
        {**GOT, "ran": -1},
        {**GOT, "ran": 100_001},
        {**GOT, "no_program": 2},
        {**GOT, "missing": []},
        {**GOT, "no_program": 0},
        {**GOT, "missing": ["foo.doc"]},
        {**GOT, "missing": ["word", "excel"]},
        {**GOT, "missing": ["word", "word"]},
        {**GOT, "missing": [["word"]]},
        {**GOT, "name": "foo.doc"},
        "foo.doc",
        "unknown",
    ],
)
def test_a_bad_block_reads_as_not_known_and_is_not_quoted(triage, box, bad):
    tmp, cfg, _ = box
    go, lines, _, _ = triage
    answers(tmp, {"sid": sid_of(1), "sandbox": bad})
    r = go(finished=[done(1)])
    assert r.stderr == "sandbox: 1 submission(s) written as not known\n"
    assert list(lines()[0]) == [*LINE_KEYS, "sandbox"] and lines()[0]["sandbox"] is None
    summary = (Path(cfg["results_dir"]) / f"{sid_of(1)}.json").read_text()
    assert json.loads(summary)["sandbox"] is None and "foo.doc" not in summary + r.stdout


def test_a_failing_sandbox_query_costs_the_block_only(triage, box):
    tmp, cfg, _ = box
    go, lines, _, _ = triage
    _script(
        tmp / "bin" / "docker",
        FAKE_DOCKER + 'if mode == "sandbox":\n    sys.exit("Traceback: foo.doc")\n',
    )
    r = go(finished=[done(1)])
    assert r.stderr == "sandbox: the query failed; written as not known\n"
    assert lines()[0]["sandbox"] is None
    summary = Path(cfg["results_dir"]) / f"{sid_of(1)}.json"
    assert json.loads(summary.read_text())["sandbox"] is None


def test_the_sids_are_asked_in_parts(monkeypatch):
    script = load_script()
    asked = []

    def fake(compose, code, env, quiet=False):
        asked.append(json.loads(env["HNX_SIDS"]))
        assert quiet and len(env["HNX_SIDS"]) < 128 * 1024
        return iter(())

    monkeypatch.setattr(script, "stream", fake)
    sids = [f"{n:064d}" for n in range(1201)]
    assert script.sandbox_blocks("c", sids) == {}
    assert [len(p) for p in asked] == [500, 500, 201] and [
        s for part in asked for s in part
    ] == sids


def test_an_old_state_logs_the_finished_once_more_and_only_once(triage):
    go, lines, _, state = triage
    finished = [done(n) for n in range(120)]
    state.write_text(
        json.dumps({"running": [sid_of(500)], "finished": [sid_of(n) for n in range(120)]})
    )
    for _ in range(5):
        go(finished, [live(500)])
    assert sorted(x["sid"] for x in lines()) == sorted(sid_of(n) for n in range(120))
    kept = json.loads(state.read_text())
    assert kept["form"] == 2 and kept["running"] == [sid_of(500)]
    # the script before this form reads these two lists and nothing else
    assert all(isinstance(s, str) for s in kept["running"] + kept["finished"])
    assert len(kept["finished"]) == 120


# ---------------------------------------------------------------- opened, not monitored
YES = "2027-01-15 08:00:25,104 [hnx] INFO: hnx-open: window=yes from=25s"


def report(log: str) -> bytes:
    return json.dumps({"debug": {"log": log, "errors": []}}).encode()


def one_not_run(monkeypatch, capsys, data, sections=(DID_NOT,)):
    files = {"a": ("document/office/word", list(sections), False)}
    return ask(monkeypatch, capsys, files, reports={"a": data})


@pytest.mark.parametrize(
    "log",
    [
        YES,
        f"first\r\n{YES} to=190s\r\nhnx-events: started=none connections=0 defender=0\r\n",
        "hnx-open: window=yes from=25s",
        f"hnx-open: window=no\n{YES}\n",
    ],
    ids=["from", "from-to", "bare", "no-then-yes"],
)
def test_a_document_that_a_window_showed_is_counted_as_opened(monkeypatch, capsys, log):
    got = one_not_run(monkeypatch, capsys, report(log))
    assert got == block(not_run=1, opened=1)


@pytest.mark.parametrize(
    "data",
    [
        report("2027-01-15 08:00:25,104 [hnx] INFO: hnx-open: window=no"),
        report("2027-01-15 08:00:25,104 [hnx] INFO: hnx-open: window=unknown"),
        report("nothing of it here"),
        report("x hnx-open: window=yes from=25s"),
        report(YES + " and more"),
        report(YES.replace("[hnx]", "[root]")),
        report("hnx-open: window=yes"),
        report(YES + "\n" + "a" * (33 * 1024 * 1024)),
        b"{not json " + YES.encode(),
        b"[" * 100000,
        json.dumps({"debug": {"log": [YES]}}).encode(),
        json.dumps({"log": YES}).encode(),
        None,
    ],
    ids=[
        "no", "unknown", "none", "inside-a-line", "tail", "another-logger", "no-time", "huge",
        "bad-json", "deep-json", "not-text", "no-debug", "not-stored",
    ],
)  # fmt: skip
def test_without_a_clear_mark_it_stays_not_run(monkeypatch, capsys, data):
    assert one_not_run(monkeypatch, capsys, data) == block(not_run=1)


def test_a_result_without_the_report_stays_not_run(monkeypatch, capsys):
    files = {"a": ("document/x", [DID_NOT], False)}
    assert ask(monkeypatch, capsys, files) == block(not_run=1)


def test_an_opened_file_is_not_one_without_a_program(monkeypatch, capsys):
    lines = errors_section("Unable to find any winword.exe executable")
    got = one_not_run(monkeypatch, capsys, report(YES), (lines, DID_NOT))
    assert got == block(not_run=1, opened=1)


def test_the_mark_changes_nothing_where_the_file_ran_or_did_not_say_so(monkeypatch, capsys):
    assert one_not_run(monkeypatch, capsys, report(YES), (RAN,)) == block(ran=1)
    # not run, but not for "did not execute": the log is not looked at
    assert one_not_run(monkeypatch, capsys, report(YES), ()) == block(not_run=1)


def test_a_malicious_submission_stays_malicious_with_the_mark(triage, box):
    tmp, cfg, _ = box
    go, lines, _, _ = triage
    answers(tmp, {"sid": sid_of(1), "sandbox": block(not_run=1, opened=1)})
    go(finished=[done(1)])
    (line,) = lines()
    assert (line["score"], line["verdict"]) == (1200, "malicious")
    assert line["sandbox"] == block(not_run=1, opened=1)
    doc = json.loads((Path(cfg["results_dir"]) / f"{sid_of(1)}.json").read_text())
    assert (doc["max_score"], doc["verdict"]) == (1200, "malicious")


@pytest.mark.parametrize(
    "bad",
    [
        block(not_run=1, opened=True),
        block(not_run=1, opened=-1),
        block(not_run=1, opened="HOSTILE"),
        block(not_run=1, opened=2),
        block(not_run=1, no_program=1, missing=["word"], opened=1),
    ],
)
def test_an_opened_count_that_cannot_be_is_refused(bad):
    assert not load_script().sandbox_ok(bad)


# ---------------------------------------------------------------- skipped accounts
def test_a_skipped_account_gets_no_triage_line_but_keeps_its_summary(triage, box):
    tmp, cfg, _ = box
    go, lines, _, state = triage
    cfg["triage_log"]["skip_accounts"] = ["feeder"]
    (tmp / "export.json").write_text(json.dumps(cfg))
    r = go(running=[live(1, submitter="feeder"), live(2, submitter="alice")])
    assert r.stdout == "results: 0 written, 0 already present, 0 dropped\n"
    assert r.stderr == ""
    assert [(x["sid"], x["running"], x["account"]) for x in lines()] == [(sid_of(2), True, "alice")]
    assert json.loads(state.read_text()) == {"form": 2, "running": [sid_of(2)], "finished": []}
    r = go(finished=[done(1, submitter="feeder"), done(2, submitter="alice")])
    assert r.stdout == "results: 2 written, 0 already present, 0 dropped\n"
    assert r.stderr == ""
    assert [(x["sid"], x["running"], x["account"]) for x in lines()] == [
        (sid_of(2), True, "alice"),
        (sid_of(2), False, "alice"),
    ]
    assert json.loads(state.read_text()) == {"form": 2, "running": [], "finished": [sid_of(2)]}
    out = Path(cfg["results_dir"])
    assert sorted(p.name for p in out.glob("*.json")) == [
        f"{sid_of(1)}.json",
        f"{sid_of(2)}.json",
    ]
    # already summarized and skipped: the sandbox is not asked again
    go(finished=[done(1, submitter="feeder"), done(2, submitter="alice")])
    assert sandbox_asks(tmp) == 1
    assert "-e HNX_SKIP_ACCOUNTS" in (tmp / "docker.log").read_text()


def test_a_config_without_skip_accounts_behaves_as_before(triage, box):
    tmp, _, _ = box
    go, lines, _, state = triage
    assert "skip_accounts" not in json.loads((tmp / "export.json").read_text())["triage_log"]
    r = go(running=[live(1, submitter="alice")])
    assert r.stdout == "results: 0 written, 0 already present, 0 dropped\n" and r.stderr == ""
    r = go(finished=[done(1, submitter="alice"), done(2, submitter="carol")])
    assert r.stdout == "results: 2 written, 0 already present, 0 dropped\n" and r.stderr == ""
    assert [(x["sid"], x["running"], x["account"]) for x in lines()] == [
        (sid_of(1), True, "alice"),
        (sid_of(1), False, "alice"),
        (sid_of(2), False, "other"),
    ]
    assert json.loads(state.read_text()) == {
        "form": 2,
        "running": [],
        "finished": [sid_of(1), sid_of(2)],
    }


def test_query_running_receives_skip_accounts_and_skips_them_before_the_limit(
    monkeypatch, capsys, tmp_path
):
    script = load_script()
    seen = []

    def fake(compose, code, env, quiet=False):
        seen.append((code, dict(env)))
        return iter(())

    monkeypatch.setattr(script, "stream", fake)
    cfg = {
        "compose": "c",
        "verdict": VERDICT,
        "triage_log": {
            "path": str(tmp_path / "triage.log"),
            "state_file": str(tmp_path / "state.json"),
            "accounts": ["alice"],
            "skip_accounts": ["feeder"],
        },
    }
    script.triage_run(cfg, [])
    assert seen[0][0] == script.QUERY_RUNNING
    assert json.loads(seen[0][1]["HNX_SKIP_ACCOUNTS"]) == ["feeder"]

    subs = [
        {
            "sid": sid_of(n),
            "files": [{"sha256": SHA}],
            "max_score": 5,
            "times": {"submitted": "s"},
            "params": {"submitter": "feeder" if n < 60 else "alice"},
        }
        for n in range(120)
    ]

    class Submissions:
        def stream_search(self, query, fl=None, as_obj=True, item_buffer_size=200):
            yield from subs

    forge = types.SimpleNamespace(
        get_datastore=lambda: types.SimpleNamespace(submission=Submissions())
    )
    common = types.ModuleType("assemblyline.common")
    common.forge = forge
    monkeypatch.setitem(sys.modules, "assemblyline", types.ModuleType("assemblyline"))
    monkeypatch.setitem(sys.modules, "assemblyline.common", common)
    monkeypatch.setenv("HNX_SKIP", json.dumps([sid_of(60)]))
    monkeypatch.setenv("HNX_SKIP_ACCOUNTS", json.dumps(["feeder"]))
    exec(compile(script.QUERY_RUNNING, "QUERY_RUNNING", "exec"), {})
    rows = [json.loads(ln) for ln in capsys.readouterr().out.splitlines()]
    assert [r["sid"] for r in rows] == [sid_of(n) for n in range(61, 111)]
    assert all(r["submitter"] == "alice" for r in rows)
