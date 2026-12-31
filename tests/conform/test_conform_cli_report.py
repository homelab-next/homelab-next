# SPDX-License-Identifier: Apache-2.0
"""``hnx conform``: list, run, mutants, report and the exporter's JSON."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from homelabnext import cli as hnx
from homelabnext.conform import CAPABILITIES, EXPERIMENTAL, build_report
from homelabnext.conform import report as report_module
from homelabnext.conform.cli import main
from homelabnext.conform.registry import load_module

ROOT = Path(__file__).resolve().parents[2]


def test_list_shows_the_eighteen(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert [ln.split()[0] for ln in out] == list(CAPABILITIES)
    assert len(out) == 18


def test_dash_dash_list_spelling_from_the_docs(capsys):
    assert main(["--list"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 18


def test_list_json_and_all(capsys):
    main(["list", "--json", "--all"])
    rows = json.loads(capsys.readouterr().out)["capabilities"]
    assert {r["capability"] for r in rows} >= set(CAPABILITIES) | {"backup", "dns", "edge"}
    assert {r["tier"] for r in rows} == {"core", "extended"}
    assert all(r["checks"]["must"] >= 6 for r in rows)


def test_run_passes_on_the_fake_and_prints_json(capsys):
    assert main(["run", "notify", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    (run,) = doc["runs"]
    assert run["ok"] and run["passing"] and run["counts"]["failed_must"] == 0
    assert all(r["status"] == "pass" for r in run["results"])


def test_run_all_and_out_file(tmp_path, capsys):
    out = tmp_path / "res.json"
    assert main(["run", "all", "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert [r["capability"] for r in doc["runs"]] == list(CAPABILITIES)
    assert "PASS" in capsys.readouterr().out


def test_run_single_check_and_verbose(capsys):
    assert main(["run", "secrets", "--check", "put-get-roundtrip", "-v"]) == 0
    out = capsys.readouterr().out
    assert "[ok] put-get-roundtrip" in out and "versions-increase" not in out


def test_unknown_capability_exits_2(capsys):
    assert main(["run", "teleporter"]) == 2
    assert "unknown capability" in capsys.readouterr().err


def test_missing_suites_exits_2(tmp_path, capsys):
    # a root with no conformance/ tree cannot produce a report
    assert main(["--root", str(tmp_path), "report"]) == 2
    assert "source checkout" in capsys.readouterr().err


def test_strict_turns_a_should_failure_into_a_failure(monkeypatch, capsys):
    mod = load_module("object-store")
    spec = next(s for s in mod.SUITE.specs if s.id == "user-metadata-preserved")
    monkeypatch.setitem(
        mod.SUITE._specs,
        spec.id,
        type(spec)(
            spec.id,
            spec.summary,
            "should",
            spec.requires,
            lambda s: (_ for _ in ()).throw(AssertionError("dropped")),
        ),
    )
    assert main(["run", "object-store"]) == 0
    assert "(should)" in capsys.readouterr().out
    assert main(["run", "object-store", "--strict"]) == 1


def test_could_not_measure_exits_100(tmp_path, capsys):
    t = tmp_path / "t.yml"
    t.write_text(
        "capabilities:\n  events:\n    adapter: conformance.fakes.object_store:FakeObjectStore\n"
        "    config: {nope: 1}\n"
    )
    assert main(["run", "events", "--target", str(t)]) == 100
    out = capsys.readouterr().out
    assert "could not build subject" in out
    # neither a pass nor a failure, in the text as in the exit code
    assert out.startswith("COULD NOT MEASURE  events  target=") and "FAIL" not in out


def test_mutants_command(capsys, monkeypatch):
    # every registered mutant is proved by tests/conform_sweeps/test_conform_mutants.py, and the report runs them all
    # again (test_report_all_green_on_the_fakes): here only the command is under test, so 'all'
    # walks two capabilities
    import homelabnext.conform.cli as cli

    monkeypatch.setattr(cli, "names", lambda extended=False: ["secrets", "idp"])
    assert main(["mutants"]) == 0
    out = capsys.readouterr().out
    n = len(load_module("secrets").MUTANTS) + len(load_module("idp").MUTANTS)
    assert out.count("caught") == n and "MISSED" not in out
    assert main(["mutants", "projects", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["mutants"][0]["detected"] is True


def test_mutants_all_flag_adds_the_extended_suites(capsys, monkeypatch):
    # 'all' is the core suites; --all adds the extended ones, as `hnx conform list --all` does
    import homelabnext.conform.cli as cli

    monkeypatch.setattr(cli, "names", lambda extended=False: ["secrets", *(["dns"] * extended)])
    assert main(["mutants", "--all", "--json"]) == 0
    caps = {m["capability"] for m in json.loads(capsys.readouterr().out)["mutants"]}
    assert caps == {"secrets", "dns"}
    assert main(["mutants", "--json"]) == 0
    assert {m["capability"] for m in json.loads(capsys.readouterr().out)["mutants"]} == {"secrets"}
    assert main(["mutants", "dns", "--all"]) == 2, "--all names every suite; it takes no capability"
    capsys.readouterr()


def test_report_all_green_on_the_fakes(capsys):
    assert main(["report", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["schema"] == "homelabnext.conform.report/1"
    assert rep["ok"] is True and rep["capabilities_without_passing_test"] == []
    assert set(rep["capabilities"]) == set(CAPABILITIES) - set(EXPERIMENTAL)
    assert sorted(rep["experimental_skipped"]) == sorted(EXPERIMENTAL)
    e = rep["capabilities"]["secrets"]
    assert e["passing"] and e["executed"] >= 6 and e["mutants"][0]["detected"] is True


def test_report_build_order_holds_under_parallel_workers(monkeypatch):
    # build_report's outer loop runs every capability through its fake and mutants; one
    # capability waits on nothing another does, so ADR-0041 decision 5 (one factory per
    # capability) lets a thread-pool parallelize the outer loop.  The report's content AND
    # the capabilities' order must not depend on how many workers ran: a serial pass and a
    # parallel pass have to produce the same dict.  A fake ``_build_one`` here, so this test
    # proves the parallelisation shape of ``build_report`` without paying another run of
    # every suite -- ``test_report_all_green_on_the_fakes`` above already runs them all.
    import threading
    import time

    seen: list[tuple[str, str]] = []
    lock = threading.Lock()

    def fake_build_one(cap, target, r, with_mutants):
        time.sleep(0.05)  # enough wall-clock to let other workers run beside this one
        entry = {
            "suite": True,
            "passing": True,
            "verdict": "pass",
            "executed": 7,
            "failed_must": [],
            "failed_should": [],
            "skipped": [],
            "untested": [],
            "error": None,
            "contract_version": "1.0",
            "suite_version": "1",
            "suite_digest": "d",
            "provenance": {},
        }
        with lock:
            seen.append((cap, threading.current_thread().name))
        return cap, entry, 0

    monkeypatch.setattr(report_module, "_build_one", fake_build_one)
    # ignore the real set of capabilities for this test; the list form is enough
    monkeypatch.setattr(
        report_module,
        "declared_capabilities",
        lambda r: ["c-a", "c-b", "c-c", "c-d", "c-e", "c-f"],
    )
    monkeypatch.setattr(report_module, "REPORT_WORKERS", 1)
    serial = report_module.build_report()

    seen.clear()
    monkeypatch.setattr(report_module, "REPORT_WORKERS", 4)
    parallel = report_module.build_report()

    # same content, same order (list(caps) equality, not set equality)
    expected_order = ["c-a", "c-b", "c-c", "c-d", "c-e", "c-f"]
    assert list(serial["capabilities"]) == expected_order
    assert list(parallel["capabilities"]) == expected_order
    assert serial == parallel
    # the pool actually used more than one worker thread (that no serial run could)
    worker_threads = {name for _, name in seen}
    assert len(worker_threads) >= 2, worker_threads
    # no wall-clock assertion: an "is it faster" check is flaky under loaded CI and the
    # thread-name check above already proves the pool ran in parallel


def test_a_real_target_gets_one_suite_at_a_time(monkeypatch):
    # four suites at once are fine on fakes in this process, not on a service people use
    import threading

    names: list[str] = []

    def fake_build_one(cap, target, r, with_mutants):
        names.append(threading.current_thread().name)
        return cap, {"suite": True, "passing": True, "verdict": "pass"}, 0

    monkeypatch.setattr(report_module, "_build_one", fake_build_one)
    monkeypatch.setattr(report_module, "REPORT_WORKERS", 4)
    report_module.build_report(target="t", mutants=False, capabilities=["secrets", "notify"])
    assert names == [threading.current_thread().name] * 2
    names.clear()
    report_module.build_report(target="fake", mutants=False, capabilities=["secrets", "notify"])
    assert len(names) == 2 and threading.current_thread().name not in names


def test_report_workers_env_is_at_least_one(monkeypatch):
    # a blank or zero HOMELABNEXT_CONFORM_REPORT_WORKERS reads as 1, never 0 or negative: the
    # env var moves workers up from the default, it does not disable the pool below serial.
    # The module is reloaded by this test so the import-time parse runs again; a finaliser puts
    # REPORT_WORKERS back to the file's default for the rest of the session.
    import importlib

    def restore_default():
        monkeypatch.delenv("HOMELABNEXT_CONFORM_REPORT_WORKERS", raising=False)
        importlib.reload(report_module)

    monkeypatch.undo()  # drop any env-var patch the outer fixture set
    orig_value = report_module.REPORT_WORKERS
    try:
        for bad in ("", "0", "-3"):
            monkeypatch.setenv("HOMELABNEXT_CONFORM_REPORT_WORKERS", bad)
            reloaded = importlib.reload(report_module)
            assert reloaded.REPORT_WORKERS == 1, bad
        monkeypatch.setenv("HOMELABNEXT_CONFORM_REPORT_WORKERS", "7")
        reloaded = importlib.reload(report_module)
        assert reloaded.REPORT_WORKERS == 7
    finally:
        restore_default()
        assert orig_value == report_module.REPORT_WORKERS or orig_value == 4


def test_report_names_capabilities_without_a_passing_test(monkeypatch, tmp_path):
    # 1. a declared capability with no suite at all
    root = tmp_path / "tree"
    shutil_tree(root)
    (root / "capabilities.yml").write_text("capabilities: [secrets, teleporter]\n")
    rep = build_report(root)
    assert rep["capabilities_without_passing_test"] == ["teleporter"]
    assert rep["capabilities"]["teleporter"]["suite"] is False
    assert rep["capabilities"]["secrets"]["passing"] is True


def shutil_tree(dst):
    import shutil

    shutil.copytree(
        ROOT / "conformance",
        dst / "conformance",
        ignore=shutil.ignore_patterns("__pycache__", "test_*.py"),
    )


def test_report_flags_a_vacuous_suite(monkeypatch):
    """A suite whose broken fake is not caught does not count as a passing test."""
    _vacuous_projects_suite(monkeypatch)
    rep = build_report(capabilities=["projects", "secrets"])
    assert rep["capabilities_without_passing_test"] == ["projects"]
    assert "harmless" in rep["capabilities"]["projects"]["reason"]


def _vacuous_projects_suite(monkeypatch):
    from homelabnext.conform.core import Mutant

    mod = load_module("projects")
    harmless = Mutant(mod.fakes.FakeProjectStore, "last-step-closes-project", "n")
    monkeypatch.setitem(mod.MUTANTS, "harmless", harmless)


def _three_declared(monkeypatch):
    # which declared capabilities a report blocks on needs no run of every suite;
    # test_report_all_green_on_the_fakes holds the whole set, projects among them
    monkeypatch.setattr(
        "homelabnext.conform.report.declared_capabilities",
        lambda root: ["idp", "projects", "secrets"],
    )


def test_a_frozen_capability_does_not_block_the_report_unless_named(monkeypatch, capsys):
    # a capability listed as frozen in tools/experimental.yml still runs when named (make
    # experimental), but a failure there no longer fails the blocking report; projects stands in
    # for one here because its suite is quick to make vacuous
    _vacuous_projects_suite(monkeypatch)
    _three_declared(monkeypatch)
    monkeypatch.setattr("homelabnext.conform.report.EXPERIMENTAL", ("projects",))
    rep = build_report(capabilities=None, mutants=True)
    assert set(rep["capabilities"]) == {"idp", "secrets"} and rep["ok"] is True
    assert rep["experimental_skipped"] == ["projects"]
    assert main(["report", "--capability", "projects", "--json"]) == 1
    named = json.loads(capsys.readouterr().out)
    assert named["capabilities_without_passing_test"] == ["projects"]
    assert named["experimental_skipped"] == []


def test_projects_stays_in_the_blocking_report(monkeypatch):
    # the home-built projects store is frozen, but the projects suite also holds the OpenProject
    # adapter (the lab's one backend) to the contract, so a vacuous projects suite still fails
    _vacuous_projects_suite(monkeypatch)
    _three_declared(monkeypatch)
    rep = build_report(capabilities=None, mutants=True)
    assert "projects" not in rep["experimental_skipped"]
    assert rep["capabilities_without_passing_test"] == ["projects"]


def test_report_flags_a_failing_must_check_on_a_real_target(tmp_path):
    t = tmp_path / "t.yml"
    t.write_text(
        "capabilities:\n  secrets:\n    adapter: conformance.fakes.secret_store:LeakyErrorSecretStore\n"
    )
    rep = build_report(target=str(t), capabilities=["secrets"])
    assert rep["capabilities_without_passing_test"] == ["secrets"]
    assert rep["capabilities"]["secrets"]["failed_must"] == ["errors-never-contain-values"]
    assert "mutants" not in rep["capabilities"]["secrets"]  # mutation proof is for the fake target


def test_report_exit_codes(tmp_path, capsys):
    t = tmp_path / "t.yml"
    t.write_text(
        "capabilities:\n  secrets:\n    adapter: conformance.fakes.secret_store:LeakyErrorSecretStore\n"
    )
    assert main(["report", "--target", str(t), "--json"]) in (1, 100)
    capsys.readouterr()


def test_human_report_lists_missing(capsys):
    main(["report", "--no-mutants"])
    out = capsys.readouterr().out
    assert out.strip().endswith("capabilities without a passing test: none")


def test_hnx_dispatcher_and_module_entry_point():
    assert "conform" in hnx.COMMANDS
    assert hnx.main(["conform", "list"]) == 0
    p = subprocess.run(
        [sys.executable, "-m", "homelabnext.cli", "conform", "run", "idp", "--target", "broken"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert p.returncode == 1 and "payload-splice-rejected" in p.stdout


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help(flag, capsys):
    with pytest.raises(SystemExit) as e:
        main([flag])
    assert e.value.code == 0


def test_run_rejects_unknown_check_ids(capsys):
    assert main(["run", "idp", "--check", "no-such-id"]) == 2
    assert "no-such-id" in capsys.readouterr().err
    assert main(["run", "all", "--check", "put-get-roundtrip"]) == 0  # secrets and object-store


def test_run_fails_when_too_few_checks_execute(tmp_path, capsys):
    """Skips are not passes: a target on which nearly everything skips fails `run`."""
    mod = tmp_path / "bare_store.py"
    mod.write_text(
        "from conformance.fakes.object_store import FakeObjectStore\n"
        "class Bare(FakeObjectStore):\n"
        "    features = frozenset()\n"
    )
    t = tmp_path / "t.yml"
    t.write_text("capabilities:\n  object-store: {adapter: 'bare_store:Bare'}\n")
    sys.path.insert(0, str(tmp_path))
    try:
        assert main(["run", "object-store", "--target", str(t)]) == 0  # one skip of twelve
        assert (
            main(["run", "object-store", "--target", str(t), "--check", "user-metadata-preserved"])
            == 1
        )
        assert "0 check(s) executed" in capsys.readouterr().out
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("bare_store", None)


def test_runs_and_reports_record_their_provenance(tmp_path, capsys):
    assert main(["run", "secrets", "--json"]) == 0
    prov = json.loads(capsys.readouterr().out)["runs"][0]["provenance"]
    assert len(prov["suite_sha256"]) == 64 and prov["adapter"] == "builtin:fake"
    t = tmp_path / "t.yml"
    t.write_text(
        "capabilities:\n  secrets: {adapter: 'conformance.fakes.secret_store:FakeSecretStore'}\n"
    )
    assert main(["run", "secrets", "--json", "--target", str(t)]) == 0
    prov = json.loads(capsys.readouterr().out)["runs"][0]["provenance"]
    assert prov["adapter_file"].endswith("conformance/fakes/secret_store.py")
    out = tmp_path / "rep.json"
    assert main(["report", "--out", str(out), "--no-mutants"]) == 0
    rep = json.loads(out.read_text())
    assert "git_sha" in rep and rep["capabilities"]["idp"]["provenance"]["suite_sha256"]
