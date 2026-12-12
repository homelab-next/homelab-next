# SPDX-License-Identifier: Apache-2.0
"""The self-assessment module's wrapper, ``modules/raptor/roles/raptor/files/hnx_raptor.py``.

The allowlist is the one gate: an unlisted or malformed target is refused before anything is written
or started, an empty allowlist runs nothing, a run writes its report directory and a summary record,
a scan run gets no credential, an agentic run gets only the gateway variables from a 0600 env file, and
the export and restore refuse an unsafe or inconsistent snapshot before changing anything.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pwd
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules" / "raptor" / "roles" / "raptor" / "files" / "hnx_raptor.py"
spec = importlib.util.spec_from_file_location("hnx_raptor_under_test", SCRIPT)
raptor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(raptor)

ME = pwd.getpwuid(os.geteuid()).pw_name
LISTED = [
    "repo:/srv/example/code",
    "repo:https://git.example.org/team/project.git",
    "host:app.example.org",
]

STUB = """\
import json, os, sys
out = os.environ["RAPTOR_OUT_DIR"]
os.makedirs(out, exist_ok=True)
open(os.path.join(out, "report.md"), "w").write("report for " + " ".join(sys.argv[1:]))
open(os.path.join(out, "env.json"), "w").write(json.dumps(sorted(os.environ)))
sys.exit(0)
"""


@pytest.fixture
def site(tmp_path, monkeypatch):
    for d in ("results", "workspace", "home"):
        (tmp_path / d).mkdir(mode=0o750)
    stub = tmp_path / "stub.py"
    stub.write_text(STUB)
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "HNX_GATEWAY_BASE_URL=https://gateway.example.org\nHNX_GATEWAY_KEY=k-0123456789abcdef\n"
    )
    env_file.chmod(0o600)
    cfg = {
        "user": ME, "targets": LISTED, "results": str(tmp_path / "results"),
        "workspace": str(tmp_path / "workspace"), "home": str(tmp_path / "home"),
        "env_file": str(env_file), "launcher": [sys.executable, str(stub)],
        "mode": "scan", "max_cost_usd": 5, "timeout_s": 20,
    }  # fmt: skip
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg))
    monkeypatch.setenv(raptor.CONFIG_ENV, str(path))

    def rewrite(**over):
        cfg.update(over)
        path.write_text(json.dumps(cfg))

    rewrite.root = tmp_path
    rewrite.env_file = env_file
    return rewrite


def runs(site) -> list[str]:
    return sorted(p.name for p in (site.root / "results").iterdir())


def test_a_listed_target_is_accepted_and_an_unlisted_one_is_refused_without_a_trace(site, capsys):
    assert raptor.main(["hnx-raptor", "check", "repo:/srv/example/code"]) == 0
    assert (
        raptor.main(["hnx-raptor", "check", "host:App.Example.Org."]) == 0
    )  # the canonical form is compared
    for bad in ("repo:/srv/example/other", "host:other.example.org", "host:app.example.org:8443",
                "repo:/srv/example/code/../secret", "repo:http://git.example.org/team/project.git",
                "repo:https://user:pw@git.example.org/team/project.git", "host:" + ".".join(("192", "0", "2", "7")), "app.example.org",
                "host:app.example.org extra", "", "repo:", "file:///etc/passwd"):  # fmt: skip
        assert raptor.main(["hnx-raptor", "check", bad]) == 2, bad
        assert raptor.main(["hnx-raptor", "run", bad]) == 2, bad
    assert runs(site) == []  # a refusal writes nothing and starts nothing
    assert "refused" in capsys.readouterr().err


def test_an_empty_allowlist_runs_nothing(site, capsys):
    site(targets=[])
    assert raptor.main(["hnx-raptor", "list"]) == 0
    assert capsys.readouterr().out == ""
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 2
    assert runs(site) == []


def test_a_broken_config_is_refused_not_guessed(site, capsys):
    site(mode="everything")
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 2
    site(mode="scan", targets=["repo:../relative"])
    assert raptor.main(["hnx-raptor", "list"]) == 2
    assert runs(site) == []


def test_a_scan_run_writes_the_report_and_the_summary_and_passes_no_credential(site, capsys):
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 0
    (run_id,) = [r for r in runs(site) if r != "index.jsonl"]
    rec = json.loads((site.root / "results" / run_id / "summary.json").read_text())
    assert set(rec) == {"schema", "run_id", "target", "mode", "started_utc", "ended_utc", "outcome",
                        "exit_code", "report_path", "detail"}  # fmt: skip
    assert (
        rec["target"] == "repo:/srv/example/code"
        and rec["outcome"] == "succeeded"
        and rec["exit_code"] == 0
    )
    assert rec["schema"] == "hnx-raptor-run/1" and rec["mode"] == "scan"
    assert rec["started_utc"].endswith("Z") and rec["ended_utc"] >= rec["started_utc"]
    report = Path(rec["report_path"])
    assert report == site.root / "results" / run_id / "report"
    assert "scan --repo /srv/example/code" in (report / "report.md").read_text()
    env = json.loads((report / "env.json").read_text())
    assert (
        "HNX_GATEWAY_KEY" not in env
        and "ANTHROPIC_API_KEY" not in env
        and "OPENAI_API_KEY" not in env
    )
    assert "RAPTOR_OUT_DIR" in env and not [k for k in env if "KEY" in k or "TOKEN" in k]
    index = [
        json.loads(ln) for ln in (site.root / "results" / "index.jsonl").read_text().splitlines()
    ]
    assert index == [rec] and json.loads(capsys.readouterr().out.splitlines()[-1]) == rec
    assert raptor.main(["hnx-raptor", "runs"]) == 0


def test_a_host_target_runs_the_web_mode_against_that_name_only(site):
    assert raptor.main(["hnx-raptor", "run", "host:app.example.org"]) == 0
    report = next((site.root / "results").glob("*/report/report.md"))
    assert report.read_text().endswith("web --url https://app.example.org")


def test_a_failed_and_a_timed_out_run_are_recorded_with_a_nonzero_exit(site):
    site(launcher=[sys.executable, "-c", "import sys; sys.exit(3)", "--"])
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 1
    site(launcher=[sys.executable, "-c", "import time; time.sleep(30)", "--"], timeout_s=1)
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 1
    outcomes = [
        json.loads(ln)["outcome"]
        for ln in (site.root / "results" / "index.jsonl").read_text().splitlines()
    ]
    assert outcomes == ["failed", "timed-out"]


def test_an_agentic_run_gets_only_the_gateway_variables_from_a_0600_env_file(site):
    site(mode="agentic")
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 0
    report = next((site.root / "results").glob("*/report"))
    env = json.loads((report / "env.json").read_text())
    assert {"HNX_GATEWAY_BASE_URL", "HNX_GATEWAY_KEY"} <= set(env)
    assert not [k for k in env if k.startswith(("OPENAI", "GEMINI", "MISTRAL", "AWS_", "AZURE"))]
    assert "--max-cost-usd 5" in (report / "report.md").read_text()


def test_an_env_file_with_another_provider_key_or_loose_mode_stops_the_run(site):
    site(mode="agentic")
    site.env_file.write_text("HNX_GATEWAY_KEY=k\nOPENAI_API_KEY=sk-example\n")
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 1
    rec = json.loads((site.root / "results" / "index.jsonl").read_text().splitlines()[-1])
    assert (
        rec["outcome"] == "failed"
        and "OPENAI_API_KEY" in rec["detail"]
        and "sk-example" not in json.dumps(rec)
    )
    site.env_file.write_text("HNX_GATEWAY_KEY=k\n")
    site.env_file.chmod(0o644)
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 1
    assert not list((site.root / "results").glob("*/report/report.md"))  # the stub never ran


def test_a_run_by_another_user_is_refused_after_the_allowlist_check(site):
    site(user="nobody-else")
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 3
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/other"]) == 2
    assert runs(site) == []


def seed_results(site) -> None:
    (site.root / "results" / "r1" / "report").mkdir(parents=True)
    (site.root / "results" / "r1" / "summary.json").write_text("{}\n")
    (site.root / "results" / "r1" / "report" / "report.md").write_text("findings\n")


def test_export_writes_a_listed_snapshot_and_restore_checks_it(site, tmp_path):
    seed_results(site)
    os.symlink("/etc/hostname", site.root / "results" / "r1" / "link")
    dest = tmp_path / "export"
    assert raptor.main(["hnx-raptor", "export", str(dest)]) == 0
    (snap,) = list(dest.iterdir())
    rows = [json.loads(ln) for ln in (snap / "listing.jsonl").read_text().splitlines()]
    assert sorted(r["key"] for r in rows) == [
        "r1/report/report.md",
        "r1/summary.json",
    ]  # the link is skipped
    assert all(len(r["sha256"]) == 64 and r["dataset"] == "runs" for r in rows)
    # restoring into a fresh results directory works; into one that has the run, it refuses
    assert raptor.main(["hnx-raptor", "restore", str(snap)]) == 2
    for p in sorted((site.root / "results" / "r1").rglob("*"), reverse=True):
        p.unlink() if not p.is_dir() else p.rmdir()
    assert raptor.main(["hnx-raptor", "restore", str(snap)]) == 0
    assert (site.root / "results" / "r1" / "report" / "report.md").read_text() == "findings\n"


def test_export_and_restore_refuse_nothing_to_export_and_a_tampered_snapshot(site, tmp_path):
    assert raptor.main(["hnx-raptor", "export", str(tmp_path / "e0")]) == 2  # no run yet
    seed_results(site)
    dest = tmp_path / "e1"
    assert raptor.main(["hnx-raptor", "export", str(dest)]) == 0
    (snap,) = list(dest.iterdir())
    (snap / "files" / "r1" / "summary.json").write_text("changed\n")
    assert raptor.main(["hnx-raptor", "restore", str(snap)]) == 2  # sha256 differs
    (snap / "files" / "r1" / "summary.json").write_text("{}\n")
    lines = (snap / "listing.jsonl").read_text().splitlines()
    row = json.loads(lines[0])
    row["key"] = "../escape"
    (snap / "listing.jsonl").write_text(json.dumps(row) + "\n")
    assert (
        raptor.main(["hnx-raptor", "restore", str(snap)]) == 2
    )  # a key leaving the results directory
    (snap / "listing.jsonl").write_text("")
    assert raptor.main(["hnx-raptor", "restore", str(snap)]) == 2  # an empty listing
    assert not (site.root / "escape").exists()


def test_the_wrapper_is_standard_library_only_and_holds_no_provider_name():
    text = SCRIPT.read_text()
    imports = {
        ln.split()[1].split(".")[0]
        for ln in text.splitlines()
        if ln.startswith(("import ", "from "))
    }
    assert imports <= set(sys.stdlib_module_names) | {"__future__"}, imports
    assert not any(n in text for n in ("OPENAI", "GEMINI", "MISTRAL", "AWS_", "AZURE"))
    assert stat.S_IMODE(os.stat(SCRIPT).st_mode) in (0o644, 0o755)
