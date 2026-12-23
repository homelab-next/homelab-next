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
import shutil
import stat
import sys
from pathlib import Path

import pytest

from tests.roles.rolerun import fake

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
packs = {"semgrep_failed_packs": [], "dropped_registry_packs": [], "total_files_scanned": 1}
open(os.path.join(out, "scan_metrics.json"), "w").write(json.dumps(packs))
open(os.path.join(out, "combined.sarif"), "w").write(
    '{"runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": []}]}')
sys.exit(0)
"""


@pytest.fixture
def site(tmp_path, monkeypatch):
    for d in ("results", "workspace", "home", "etc"):
        (tmp_path / d).mkdir(mode=0o750)
    stub = tmp_path / "stub.py"
    stub.write_text(STUB)
    cfg = {
        "user": ME, "targets": LISTED, "results": str(tmp_path / "results"),
        "workspace": str(tmp_path / "workspace"), "home": str(tmp_path / "home"),
        "launcher": [sys.executable, str(stub)],
        "timeout_s": 20,
        "rules": {"packs": {}, "cache": str(tmp_path), "record": str(tmp_path / "rules.json")},
        "installing": str(tmp_path / "etc" / "installing"),
    }  # fmt: skip
    (tmp_path / "rules.json").write_text('{"packs": {}}')
    # the containment has its own tests (test_raptor_sealed.py), where the kernel allows it
    monkeypatch.setattr(raptor, "contained", lambda argv, network=False: argv)
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg))
    monkeypatch.setenv(raptor.CONFIG_ENV, str(path))

    def rewrite(**over):
        cfg.update(over)
        path.write_text(json.dumps(cfg))

    rewrite.root = tmp_path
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
    site(targets="repo:/srv/example/code")  # a string, not a list
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 2
    site(targets=["repo:../relative"])
    assert raptor.main(["hnx-raptor", "list"]) == 2
    assert runs(site) == []


def test_a_scan_run_writes_the_report_and_the_summary_and_passes_no_credential(site, capsys):
    assert raptor.main(["hnx-raptor", "run", "repo:/srv/example/code"]) == 0
    (run_id,) = [r for r in runs(site) if r != "index.jsonl"]
    rec = json.loads((site.root / "results" / run_id / "summary.json").read_text())
    assert set(rec) == {"schema", "run_id", "target", "mode", "started_utc", "ended_utc", "outcome",
                        "exit_code", "report_path", "detail", "tools",
                        "semgrep_failed_packs", "dropped_registry_packs"}  # fmt: skip
    assert {k: v["state"] for k, v in rec["tools"].items()} == {
        "semgrep": "ran", "bandit": "not run", "gosec": "not run",  # neither is configured here
    }  # fmt: skip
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


def test_a_run_gets_a_minimal_environment_and_never_the_gateway_credentials(site):
    # even with an env file beside it, the wrapper reads none and passes none
    assert raptor.main(["hnx-raptor", "run", "host:app.example.org"]) == 0
    report = next((site.root / "results").glob("*/report"))
    env = json.loads((report / "env.json").read_text())
    assert sorted(env) == [
        "HOME",
        "LANG",
        "PATH",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONNOUSERSITE",
        "RAPTOR_OUT_DIR",
        "TZ",
    ]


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


def test_an_export_before_the_first_run_writes_nothing_and_stops_nothing(site, tmp_path, capsys):
    """The upgrade, the removal and the backup export first: a guest without a run has nothing to
    lose. A results directory that is not there, or holds something else, is not that."""
    dest = tmp_path / "e0"
    assert raptor.main(["hnx-raptor", "export", str(dest)]) == 0
    assert "nothing to export" in capsys.readouterr().out
    assert list(dest.iterdir()) == []
    (site.root / "results" / "link").symlink_to("/etc/hostname")
    assert raptor.main(["hnx-raptor", "export", str(dest)]) == 2
    site(results=str(tmp_path / "gone"))
    assert raptor.main(["hnx-raptor", "export", str(dest)]) == 2
    assert "cannot be read whole" in capsys.readouterr().err
    assert list(dest.iterdir()) == []


def test_export_and_restore_refuse_a_tampered_snapshot(site, tmp_path):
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


#: what upstream does before anything else, ``--version`` included: it creates directories inside its
#: own tree (``out/`` among them) and stops if it cannot
TREE_STUB = """\
import os, sys
logs = os.path.join(os.path.dirname(__file__), "out", "logs")
os.makedirs(logs, exist_ok=True)
if os.environ.get("RAPTOR_LOG_FILE_LEVEL") == "DEBUG":  # upstream opens the log file only then
    open(os.path.join(logs, "raptor.jsonl"), "a").close()
assert sys.argv[1:] == ["--version"] and os.environ["PYTHONDONTWRITEBYTECODE"] == "1"
print("9.9.9")
"""


def test_the_probe_fails_where_the_framework_cannot_start_and_passes_once_it_can(site, capsys):
    src = site.root / "src"
    src.mkdir()
    (src / "stub.py").write_text(TREE_STUB)
    site(launcher=[sys.executable, str(src / "stub.py")], targets=[])
    (src / "out").write_text(
        ""
    )  # in the way, as an unwritable tree is: the directory cannot be made
    assert raptor.main(["hnx-raptor", "probe"]) == 1
    assert "did not start" in capsys.readouterr().err
    (src / "out").unlink()
    (src / "out").mkdir()
    assert raptor.main(["hnx-raptor", "probe"]) == 0
    assert capsys.readouterr().out.strip() == "9.9.9"
    assert runs(site) == []  # a probe is not a run
    # the directory is there (made by hand as another user, say) and the service user cannot write in it
    (src / "out" / "logs" / "raptor.jsonl").unlink()
    (src / "out" / "logs" / "raptor.jsonl").mkdir()
    assert raptor.main(["hnx-raptor", "probe"]) == 1
    site(user="someone-else")
    assert raptor.main(["hnx-raptor", "probe"]) == 3


# ----------------------------------------------------------------------------- the other tools

SCAN_STUB = """\
import json, os
out = os.path.join(os.environ["RAPTOR_OUT_DIR"], "scan_x")
os.makedirs(out)
rules = [{"id": "r-error", "defaultConfiguration": {"level": "error"}}]
results = [{"ruleId": "r-error"}, {"ruleId": "other"}, {"ruleId": "r-error", "level": "note"}]
driver = {"name": "Semgrep OSS", "rules": rules}
runs = [{"tool": {"driver": driver}, "results": results}]
open(os.path.join(out, "combined.sarif"), "w").write(json.dumps({"runs": runs}))
packs = {"semgrep_failed_packs": [], "dropped_registry_packs": [], "total_files_scanned": 1}
if os.path.exists("packs.json"):  # the test's own, in the workspace
    packs = json.load(open("packs.json"))
if packs:
    open(os.path.join(out, "scan_metrics.json"), "w").write(json.dumps(packs))
"""
FAKE_BANDIT = """\
import json, os, sys, time
a = sys.argv
repo, out = a[a.index("-r") + 1], a[a.index("-o") + 1]
assert open(a[a.index("--ini") + 1]).read() == "[bandit]\\n" and a[a.index("-x") + 1] == "*/.git/*"
if os.path.exists(os.path.join(repo, "bandit-breaks")):
    sys.exit("Traceback: it broke")
if os.path.exists(os.path.join(repo, "bandit-hangs")):
    time.sleep(30)
read = [os.path.join(b, n) for b, _d, names in os.walk(repo) for n in names if n.endswith(".py")]
read = [p for p in read if "skipped" not in p]
# as the real one: a file that does not parse is in "errors" and in "metrics" both
errors = [{"filename": p, "reason": "syntax error"} for p in read if "python2" in p]
rows = [{"test_id": "B602", "issue_severity": s, "issue_text": "t", "line_number": 3,
         "filename": os.path.join(repo, "a.py")} for s in ("HIGH", "LOW", "LOW")]
totals = {"SEVERITY.HIGH": 1, "SEVERITY.MEDIUM": 0, "SEVERITY.LOW": 2}
json.dump({"results": rows, "errors": errors, "metrics": dict.fromkeys(read, {}) | {"_totals": totals}},
          open(out, "w"))
"""
FAKE_GO = """\
import os, sys
assert os.environ["GOTOOLCHAIN"] == "local" and os.environ["GOPROXY"] == "off"
assert os.environ["GOFLAGS"] == "-buildvcs=false" and os.environ["CGO_ENABLED"] == "0"
if os.path.exists("needs-newer-go"):
    sys.exit("go: go.mod requires go >= 9.9 (running go 1.0; GOTOOLCHAIN=local)\\n\\tgo get x")
"""
FAKE_GOSEC = """\
import json, os, sys
out = [x for x in sys.argv if x.startswith("-out=")][0][5:]
dirs = [x for x in sys.argv[1:] if not x.startswith("-")]
if os.path.exists("gosec-breaks"):
    sys.exit("panic: it broke")
read = [os.path.join(os.path.abspath(d), n) for d in dirs for n in sorted(os.listdir(d))
        if n.endswith(".go") and not n.endswith(("_test.go", "_windows.go"))]
issues = [{"rule_id": "G204", "severity": "MEDIUM", "details": "t", "file": f, "line": "3-4"}
          for f in read]
json.dump({"Golang errors": {}, "Issues": issues, "Stats": {"files": len(read)}}, open(out, "w"))
"""


@pytest.fixture
def tools(site):
    """A local repository with Python and two Go modules, and fakes for Bandit, go and gosec."""
    root = site.root
    repo, venv = root / "repo", root / "venv" / "bin"
    venv.mkdir(parents=True)
    for name in ("svc", "old"):
        (repo / name).mkdir(parents=True)
        (repo / name / "go.mod").write_text("module example.com/x\n")
        (repo / name / "main.go").write_text("package main\n")
    (repo / "old" / "needs-newer-go").write_text("")
    (repo / "a.py").write_text("x = 1\n")
    stub = root / "scan.py"
    stub.write_text(SCAN_STUB)
    sast = {
        "bandit": fake(venv / "bandit", FAKE_BANDIT), "bandit_timeout_s": 20,
        "gosec": fake(venv / "gosec", FAKE_GOSEC), "gosec_timeout_s": 20,
    }  # fmt: skip
    fake(venv / "go", FAKE_GO)
    site(launcher=[sys.executable, str(stub)], venv=str(venv.parent), sast=sast,
         targets=[f"repo:{repo}", "host:app.example.org"])  # fmt: skip

    def go(capsys, expect=0):
        assert raptor.main(["hnx-raptor", "run", f"repo:{repo}"]) == expect
        return json.loads(capsys.readouterr().out.splitlines()[-1])

    go.repo, go.sast, go.site = repo, sast, site
    return go


def test_bandit_and_gosec_run_after_the_scan_and_their_findings_do_not_fail_it(tools, capsys):
    record = tools(capsys)
    assert record["outcome"] == "succeeded" and record["exit_code"] == 0
    # it does not say it read everything: the module it could not load is named
    assert record["detail"].startswith("read in part: gosec: old not loaded: go: go.mod requires")
    bandit, gosec = record["tools"]["bandit"], record["tools"]["gosec"]
    assert bandit["state"] == "ran" and bandit["findings"] == {"high": 1, "medium": 0, "low": 2}
    assert bandit["reason"] == ""
    assert gosec["state"] == "ran" and gosec["findings"] == {"high": 0, "medium": 1, "low": 0}
    assert gosec["reason"].startswith("old not loaded: go: go.mod requires go >= 9.9")
    out = Path(record["report_path"]) / "scan_x"  # beside upstream's combined report
    results = json.loads((out / "bandit.sarif").read_text())["runs"][0]["results"]
    assert [r["level"] for r in results] == ["error"]  # the two LOW are counted above, not listed
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.py"
    (found,) = json.loads((out / "gosec.sarif").read_text())["runs"]
    where = [r["locations"][0]["physicalLocation"] for r in found["results"]]
    assert [(w["artifactLocation"]["uri"], w["region"]["startLine"]) for w in where] == [
        ("svc/main.go", 3)
    ]


def test_code_a_tool_did_not_read_is_said_and_never_counted_as_clean(tools, capsys):
    (tools.repo / "skipped.py").write_text("x = 1\n")
    svc = tools.repo / "svc"
    (svc / "only_windows.go").write_text("package main\n")  # a file the build leaves out
    (svc / "main_test.go").write_text("package main\n")  # a test file is not counted at all
    for nested in ("inner", "vendor", "testdata"):
        (svc / nested).mkdir()
        (svc / nested / "n.go").write_text("package n\n")
    (svc / "inner" / "go.mod").write_text("module example.com/inner\n")
    record = tools(capsys)
    assert record["tools"]["bandit"]["reason"] == "1 of 2 Python files read"
    gosec = record["tools"]["gosec"]
    assert gosec["state"] == "ran" and "svc: 1 of 2 Go files read" in gosec["reason"]
    assert gosec["findings"]["medium"] == 2  # svc and the nested module, each once
    (svc / "main.go").unlink()
    (svc / "inner" / "go.mod").unlink()
    (svc / "inner" / "n.go").unlink()
    gosec = tools(capsys, expect=1)["tools"]["gosec"]
    assert gosec["state"] == "read nothing" and "findings" not in gosec
    assert "svc: 0 of 1 Go files read" in gosec["reason"]


def test_one_module_breaking_keeps_what_the_others_found(tools, capsys):
    (tools.repo / "old" / "needs-newer-go").unlink()
    (tools.repo / "old" / "gosec-breaks").write_text("")
    record = tools(capsys, expect=1)
    assert record["outcome"] == "degraded" and record["detail"].startswith(
        "gosec crashed: old: exit 1"
    )
    gosec = record["tools"]["gosec"]
    assert gosec["state"] == "crashed" and "old: exit 1: panic: it broke" in gosec["reason"]
    assert gosec["findings"]["medium"] == 1


def test_a_run_stopped_during_a_tool_still_has_its_record(tools, capsys, monkeypatch):
    def interrupted(*_a):
        raise KeyboardInterrupt

    monkeypatch.setattr(raptor, "run_gosec", interrupted)
    with pytest.raises(KeyboardInterrupt):
        raptor.main(["hnx-raptor", "run", f"repo:{tools.repo}"])
    (summary,) = (tools.site.root / "results").glob("*/summary.json")
    record = json.loads(summary.read_text())
    assert record["outcome"] == "interrupted" and record["exit_code"] == 0
    assert record["tools"]["bandit"]["state"] == "ran"
    assert record["tools"]["gosec"] == {"state": "not run", "reason": "the run was interrupted"}


def test_a_tool_that_breaks_or_hangs_says_so_and_the_other_still_runs(tools, capsys):
    (tools.repo / "bandit-breaks").write_text("")
    record = tools(capsys, expect=1)
    assert record["outcome"] == "degraded" and record["detail"].startswith("bandit crashed: exit 1")
    assert record["tools"]["bandit"] == {
        "state": "crashed",
        "reason": "exit 1: Traceback: it broke",
    }
    assert record["tools"]["gosec"]["state"] == "ran"
    (tools.repo / "bandit-breaks").unlink()
    (tools.repo / "bandit-hangs").write_text("")
    tools.site(sast=tools.sast | {"bandit_timeout_s": 1})
    record = tools(capsys, expect=1)
    assert record["tools"]["bandit"] == {"state": "timed out", "reason": "no result within 1 s"}
    assert record["tools"]["gosec"]["state"] == "ran"


def test_a_tool_that_could_read_none_of_the_code_it_is_for_makes_the_run_degraded(tools, capsys):
    """Each names the tool and the reason; the other tool, which read its part, is not named."""
    venv = tools.site.root / "venv" / "bin"

    def degraded(tool: str, why: str) -> dict:
        record = tools(capsys, expect=1)
        entry = record["tools"][tool]
        assert record["outcome"] == "degraded" and entry["state"] == "read nothing"
        assert (
            record["detail"] == f"{tool} read nothing: {entry['reason']}" and why in entry["reason"]
        )
        assert "findings" not in entry
        # nor a file that reads as a clean result
        assert not list(Path(record["report_path"]).rglob(f"{tool}.sarif"))
        return record

    (tools.repo / "a.py").rename(tools.repo / "python2.py")
    degraded("bandit", "1 file(s) could not be parsed or read; 0 of 1 Python files read")
    (tools.repo / "b.py").write_text("x = 1\n")
    assert tools(capsys)["tools"]["bandit"]["reason"].endswith("1 of 2 Python files read")
    (tools.repo / "svc" / "needs-newer-go").write_text("")  # as one with missing dependencies
    degraded("gosec", "svc not loaded: go: go.mod requires go >= 9.9")
    go = (venv / "go").rename(venv / "go.away")
    if not shutil.which("go", path="/usr/bin:/bin"):
        degraded("gosec", "no Go toolchain on this guest")
    go.rename(venv / "go")
    for name in ("svc", "old"):
        (tools.repo / name / "go.mod").unlink()
    degraded("gosec", "2 Go file(s) under no go.mod")


def test_a_repository_without_code_for_a_tool_is_not_degraded_by_it(tools, capsys):
    (tools.repo / "a.py").unlink()
    for name in ("svc", "old"):  # only what no build of the module reads
        (tools.repo / name / "main.go").rename(tools.repo / name / "main_test.go")
    record = tools(capsys)
    assert record["outcome"] == "succeeded" and record["detail"] == ""
    assert record["tools"]["bandit"] == {
        "state": "not run",
        "reason": "no Python file in the repository",
    }
    assert record["tools"]["gosec"]["state"] == "not run"
    for name in ("svc", "old"):
        (tools.repo / name / "go.mod").unlink()
    assert tools(capsys)["tools"]["gosec"] == {
        "state": "not run",
        "reason": "no go.mod in the repository",
    }
    tools.site(sast=None)
    assert tools(capsys)["tools"]["gosec"] == {"state": "not run", "reason": "not configured"}
    assert raptor.main(["hnx-raptor", "run", "host:app.example.org"]) == 0
    assert "tools" not in json.loads(capsys.readouterr().out.splitlines()[-1])


def test_a_scan_with_a_failed_or_dropped_rule_pack_is_degraded_and_names_it(tools, capsys):
    record = tools(capsys)
    assert record["outcome"] == "succeeded"
    assert record["semgrep_failed_packs"] == {"count": 0, "names": []}
    assert record["tools"]["semgrep"]["findings"] == {"high": 1, "medium": 1, "low": 1}
    packs = tools.site.root / "workspace" / "packs.json"
    for failed, dropped in ((["p/one"], []), ([], ["p/two", "p/three"])):
        packs.write_text(
            json.dumps(
                {
                    "semgrep_failed_packs": failed,
                    "dropped_registry_packs": dropped,
                    "total_files_scanned": 1,
                }
            )
        )
        record = tools(capsys, expect=1)
        assert record["outcome"] == "degraded" and record["exit_code"] == 0
        assert record["semgrep_failed_packs"] == {"count": len(failed), "names": failed}
        assert record["dropped_registry_packs"] == {"count": len(dropped), "names": dropped}
        assert record["detail"] == f"{len(failed)} rule pack(s) failed and {len(dropped)} dropped"
    packs.write_text("{}")  # no scan_metrics.json at all: nothing says the scan was complete
    record = tools(capsys, expect=1)
    assert record["outcome"] == "degraded" and "no readable scan_metrics" in record["detail"]
