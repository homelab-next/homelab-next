# SPDX-License-Identifier: Apache-2.0
"""The CI matrix: every claimed contract version runs in one job (homelabnext.conform.matrix,
ADR-0041 decision 5)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from homelabnext.conform import cli, matrix, runner
from homelabnext.conform.core import CheckResult
from homelabnext.conform.registry import load_module
from homelabnext.conform.target import Binding, Target

ROOT = Path(__file__).resolve().parents[2]
ENTRIES = matrix.entries(ROOT)
CI = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]


def _runs(job: str) -> str:
    return "\n".join(str(s.get("run", "")) for s in CI[job]["steps"])


@pytest.mark.static
def test_every_claimed_entry_is_in_exactly_one_job_or_named_as_unable_to_run():
    assert ENTRIES
    assert {e: matrix.job_of(e) for e in ENTRIES if len(matrix.assignments(e)) != 1} == {}


@pytest.mark.static
def test_no_rule_is_stale():
    used = {r for e in ENTRIES for r in matrix.assignments(e)}
    assert [r for r in matrix.RULES if r not in used] == []


@pytest.mark.parametrize("assigned", [0, 2])
def test_an_entry_in_no_job_or_in_two_is_seen(assigned, monkeypatch):
    rule = matrix.Rule("targets", "secrets", "test", "x")
    monkeypatch.setattr(matrix, "RULES", (rule,) * assigned)
    entry = matrix.Entry("conformance/targets/a.yml", "secrets", "1.0")
    assert len(matrix.assignments(entry)) == assigned
    assert (matrix.job_of(entry) == "NONE") is (assigned == 0)


@pytest.mark.static
def test_every_runner_runs_the_claimed_versions():
    for e in ENTRIES:
        (rule,) = matrix.assignments(e)
        if rule.job is None:
            assert rule.why, e
            continue
        assert rule.job in CI, rule.job
        path = matrix.runner_of(rule, e)
        text = (ROOT / path).read_text(encoding="utf-8")
        if path.startswith("tests/"):
            assert "claimed_checks(" in text or "run_claimed(" in text, path
            # the test names the module, or takes every provider of its adapter
            named = Path(e.target).parts[1] in text or Path(e.target).stem in text
            assert named or "PROVIDERS" in text, (path, e.target)
        elif path == "Makefile":
            assert f"conform matrix run --job {rule.job}" in text
        elif path == "tools/agent_runtime_hermes.py":
            assert "claimed_selection(" in text and 'binding["versions"]' in text
        else:
            assert "--claimed" in text, path


@pytest.mark.static
def test_each_job_reaches_its_runner():
    make = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "conform-check" in make and "make precheck" in _runs("precheck")
    assert "tests/modules/test_edge_module.py" in _runs("precheck")
    assert "compose/lab-in-a-box/smoke.sh" in _runs("lab-in-a-box")
    assert "tools/gateway_conformance.sh run" in _runs("gateway-conformance")
    assert "tools/orchestration_conformance.py run" in _runs("orchestration-conformance")
    assert "tools/agent_runtime_hermes.py run" in _runs("agent-runtime-hermes")
    (step,) = [r for r in _runs("lab-gateway").split("\n\n") if "conform run inference" in r][:1]
    assert "inference-gateway.yml --claimed" in step


@pytest.mark.static
def test_the_lab_smoke_runs_every_target_the_matrix_gives_it():
    smoke = (ROOT / "compose/lab-in-a-box/smoke.sh").read_text(encoding="utf-8")
    line = next(ln for ln in smoke.splitlines() if ln.startswith('conform_caps="'))
    caps = line.split(":-")[1].rstrip('}"').split()
    given = [e.target for e in ENTRIES if matrix.job_of(e) == "lab-in-a-box"]
    assert sorted(Path(t).stem for t in given if Path(t).stem not in caps) == []
    # smoke.sh picks the target file by the capability's name
    for e in ENTRIES:
        if matrix.job_of(e) == "lab-in-a-box":
            assert e.capability == Path(e.target).stem


def _target(*versions: str) -> Target:
    binding = Binding("secrets", adapter="a:make", versions=versions)
    return Target("t", {"secrets": binding})


@pytest.mark.parametrize(
    ("claims", "ran"),
    [(("1.2",), ["1.2"]), (("2.0", "1.2", "1.2"), ["1.2", "2.0"]), ((), [None])],
)
def test_each_claimed_version_is_run_once(claims, ran, monkeypatch):
    seen = []
    monkeypatch.setattr(
        runner, "run_capability", lambda *a, contract_version, **k: seen.append(contract_version)
    )
    runner.run_claimed("secrets", _target(*claims))
    assert seen == ran


def test_a_binding_failing_at_one_claimed_version_fails_its_job(monkeypatch, capsys):
    target = "conformance/targets/example.yml"
    monkeypatch.setattr(
        matrix,
        "entries",
        lambda root: [matrix.Entry(target, "secrets", v) for v in ("1.0", "2.0")],
    )

    def fake(capability, path, root, *, contract_version):
        ok = contract_version != "2.0"
        results = [CheckResult(f"c{n}", ok, "") for n in range(runner.MIN_CHECKS)]
        return runner.CapabilityRun(capability, "t", results, contract_version=contract_version)

    monkeypatch.setattr(matrix, "run_capability", fake)
    assert cli.main(["matrix", "run", "--job", "precheck"]) == 1
    out = capsys.readouterr().out
    assert "PASS  secrets@1.0" in out and "FAIL  secrets@2.0" in out


def test_a_job_the_matrix_runs_nothing_in_is_an_error(capsys):
    assert cli.main(["matrix", "run", "--job", "nowhere"]) == 2


def test_a_mutant_must_be_caught_at_every_live_minor(monkeypatch):
    """A check weakened at an older minor is caught."""
    real = runner.run_checks

    def weakened(suite, factory, **kw):
        results = real(suite, factory, features=kw.get("features"))
        if kw.get("contract_version") == "1.0":
            return [CheckResult(r.check, True, "", r.severity) for r in results]
        return results

    monkeypatch.setattr(runner, "run_checks", weakened)
    monkeypatch.setattr(runner, "live_versions", lambda cap, root: ["1.0"])
    rows = runner.mutation_runs("secrets")
    mod = load_module("secrets")
    # a newer check's mutant runs where it is live
    older = {s.id for s in mod.SUITE.specs_at("1.0")}
    rows = [m for m in rows if mod.MUTANTS[m.name].fails in older]
    assert rows and not any(m.detected for m in rows)
    assert all("did not fail at 1.0" in m.reason for m in rows if "did not fail" in m.reason)


@pytest.mark.static
def test_a_new_provider_with_another_adapter_is_in_no_rule():
    """No rule that says "cannot run" covers a provider it does not describe."""
    cannot = [e for e in ENTRIES if matrix.job_of(e).startswith("cannot run")]
    assert cannot
    new = [replace(e, adapter="hnx_modules.another_provider.adapter") for e in cannot]
    assert {e: matrix.job_of(e) for e in new if matrix.assignments(e)} == {}


@pytest.mark.parametrize("only", [["no-such-check"], []])
def test_a_selection_that_names_no_check_is_refused(only, tmp_path):
    target = tmp_path / "target.yml"
    target.write_text("capabilities:\n  secrets:\n    builtin: fake\n")
    with pytest.raises(ValueError, match="check"):
        runner.claimed_checks(target, "secrets", pytest.fail, only=only)


def test_a_selected_check_runs_at_the_claimed_versions_that_have_it():
    class Suite:
        name = "secrets"

        def specs_at(self, version):
            return [SimpleNamespace(id=i) for i in {"1.0": ["a"], "1.1": ["a", "b"]}[version]]

    select = runner.claimed_selection
    assert select(Suite(), ["1.0", "1.1"], ["b"]) == [("1.1", ["b"])]
    assert select(Suite(), ["1.0", "1.1"], ["a"]) == [("1.0", ["a"]), ("1.1", ["a"])]
    with pytest.raises(ValueError, match="no check\\(s\\) c "):
        select(Suite(), ["1.0", "1.1"], ["b", "c"])
