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
sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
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
    )

    def run(cmd, rows=None, *extra):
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
