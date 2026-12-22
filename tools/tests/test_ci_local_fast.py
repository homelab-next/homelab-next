# SPDX-License-Identifier: Apache-2.0
"""``tools/ci-local --fast`` and ``PASS-HOST``: what the fast selection keeps (held against the diffs
that turned CI red on 2026-12-20 and 21), and when a failure counts as the host's."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec and spec.loader
    module = sys.modules.get(name) or importlib.util.module_from_spec(spec)
    if name not in sys.modules:
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


ci_local = _load("ci_local")
test_selection = _load("test_selection")

R = ci_local.Result
Outcome = ci_local.Outcome

# -- the fast selection against real red runs ------------------------------------------------

#: the role of the network sensor slot that renders local rules (the slot's name, not the product's)
SENSOR = next(ROOT.glob("modules/*/roles/*/templates/local.rules.j2")).parents[1]
SENSOR = SENSOR.relative_to(ROOT).as_posix() + "/"
MEDIA = "modules/media-automation/"
ART = "modules/atomic-red-team/"
#: (the commit CI ran, what its diff changed that decides the selection, the test files that failed)
RED_RUNS = [
    (
        "c09f7668c",
        ["homelabnext/conform/registry.py", "tools/experimental.yml", "Makefile"],
        ["tools/tests/test_conform_coverage.py"],
    ),
    (
        "083fc15b7",
        [
            "homelabnext/registry/model.py",
            "modules/vulnerability-scanner/registry/services.yml",
        ],
        ["tests/scripts/test_scripts.py", "tools/tests/test_docs_lane.py"],
    ),
    (
        "de460f0a2",
        ["homelabnext/modules/swap.py", "schemas/platform/module_swap.schema.json"],
        ["tests/schemas/test_module_swap_model_role_add.py"],
    ),
    ("c0469b208", ["homelabnext/codemode/runner.py"], ["tests/gates/test_suite_policy.py"]),
    (
        "250c37f1d",
        [
            "ansible/roles/last_run/files/hnx-last-run.py",
            MEDIA + "module.yml",
            MEDIA + "roles/media_automation/tasks/health.yml",
        ],
        ["tests/modules/test_media_automation_module.py"],
    ),
    (
        "d191b0787",
        [".github/workflows/ci.yml", "tools/test_selection.py"],
        ["tools/tests/test_orchestration_conformance.py"],
    ),
    (
        "b505bf27c",
        [".github/workflows/ci.yml", "tools/tests/test_ci_runs_tests.py"],
        ["tests/registers/test_register_events.py"],
    ),
    (
        "e6aa81779",
        [SENSOR + "tasks/main.yml", SENSOR + "templates/local.rules.j2"],
        ["tests/modules/test_network_sensor_module.py"],
    ),
    ("64570d216", [], ["tests/conform/test_conform_lock.py"]),
    (
        "d5194d053",
        ["homelabnext/invariants/__main__.py", "ansible/roles/criteria_runner/tasks/main.yml"],
        ["tests/cli/test_cli.py"],
    ),
    (
        "9ce65b858",
        [".github/workflows/ci.yml", "homelabnext/gitbase.py"],
        ["tests/gates/test_ci_base_rule.py", "tools/tests/test_lab_paths.py"],
    ),
    (
        "024d514ee",
        [ART + "module.yml", ART + "roles/atomic_red_team/files/hnx_art_run.py"],
        ["tests/modules/test_atomic_red_team_module.py"],
    ),
    ("2f73b3fb3", ["tools/ci_local.py", "tools/leak_scan.py"], ["tools/tests/test_ci_local.py"]),
]
# Three other red runs are not here: their diffs did not touch what failed (a connection race, an
# order-dependent assertion and a port that was in use; the last two were fixed in the tests later).


@pytest.fixture(scope="module")
def tree():
    return test_selection.Tree.read(ROOT)


@pytest.mark.parametrize("commit, paths, failed", RED_RUNS, ids=[r[0] for r in RED_RUNS])
def test_fast_selects_the_test_file_that_failed(tree, commit, paths, failed):
    ignore, _ = test_selection.fast_select(tree, paths, parts=17)
    for name in failed:
        assert (ROOT / name).is_file(), name
        assert name not in ignore


@pytest.mark.parametrize(
    "paths",
    [["workflows/deploy.yml", "tests/workflows/test_workflows_validate.py"]],
    ids=["1de29bacc"],
)
def test_fast_runs_the_coverage_part_whose_suite_went_over_budget(tree, paths):
    counts = ci_local.ci_counts(ci_local.CI.read_text())
    groups = test_selection.coverage_groups(tree.text("tools/coverage_floor.py"))
    parts = [
        n % counts["COVERAGE_PARTS"] + 1
        for n, (tests, _) in enumerate(groups)
        if "tests/workflows" in tests
    ]
    _, hit = test_selection.fast_select(tree, paths, parts=counts["COVERAGE_PARTS"])
    assert parts and set(parts) <= set(hit)


def test_fast_keeps_precheck_and_the_commit_leak_scan():
    assert set(ci_local.JOBS) - set(ci_local.NOT_FAST) == {
        "precheck",
        "leak-scan-commits",
        "test",
        "coverage",
    }


def test_fast_leaves_out_unaffected_role_tests_even_when_shared_code_changed(tree):
    paths = ["homelabnext/gitbase.py"]
    ignore, _ = test_selection.fast_select(tree, paths, parts=17)
    assert ignore and all(p.rsplit("/", 1)[0] in test_selection.PRUNED_DIRS for p in ignore)
    full = test_selection.select(tree, paths, shards=48, keyorder=40, parts=17)
    assert full.mode == "full" and full.ignore == []
    changed = ignore[0]
    assert changed not in test_selection.fast_select(tree, [changed], parts=17)[0]


# -- the host's failures ----------------------------------------------------------------------

ROOTS = [Path("/work/head"), Path("/cache/base/repo")]


def outcome(failed=None, over=None, times=None, exits=(1,)):
    where = {nodeid: [["t.py", "a", "assert x"]] for nodeid in failed or {}}
    return Outcome(failed or {}, over or {}, times or {}, list(exits), where=where)


def test_the_same_failure_at_base_is_the_hosts():
    head = outcome({"t.py::a": "PermissionError: /work/head/x pid 4711"})
    base = outcome({"t.py::a": "PermissionError: /cache/base/repo/x pid 5822"})
    host, real = ci_local.compare(head, base, ROOTS)
    assert len(host) == 1 and not real


@pytest.mark.parametrize(
    "at_base",
    [{}, {"t.py::a": "assert 1 == 0"}],
    ids=["passes at BASE or is new", "fails differently"],
)
def test_a_failure_base_does_not_share_is_the_changes(at_base):
    host, real = ci_local.compare(outcome({"t.py::a": "assert 2 == 0"}), outcome(at_base), ROOTS)
    assert not host and real and real[0].startswith("t.py::a")


@pytest.mark.parametrize(
    "base, verdict",
    [
        (outcome(over={"tests/workflows": (195.0, 180.0)}), "host"),
        (outcome(over={"tests/workflows": (185.0, 180.0)}), "real"),  # HEAD is 1.3x as long
        (outcome(times={"tests/workflows": 120.0}, exits=(0,)), "real"),
    ],
)
def test_a_suite_over_budget_is_the_hosts_only_when_base_is_too_and_both_times_show(base, verdict):
    head = outcome(over={"tests/workflows": (240.0 if verdict == "real" else 200.0, 180.0)})
    host, real = ci_local.compare(head, base, ROOTS)
    lines = host if verdict == "host" else real
    assert len(lines) == 1 and not (real if verdict == "host" else host)
    assert "HEAD" in lines[0] and "BASE" in lines[0] and "budget 180s" in lines[0]


@pytest.mark.parametrize(
    "head",
    [
        outcome(exits=(1,)),  # nothing named (a coverage floor not met)
        outcome({"t.py::a": "x"}, exits=()),  # no session recorded (a timeout)
        outcome({"t.py::a": "x"}, exits=(3,)),  # an internal error
        outcome({"t.py::a": "x"}, exits=(1, -1)),  # a report cut off
    ],
)
def test_what_cannot_be_compared_is_not(head):
    assert not head.comparable


def test_pass_host_is_its_own_verdict_and_never_pass():
    results = [R("precheck", "ok"), R("test", "HOST")]
    assert ci_local.verdict(results, 3, True) == "ci-local: PASS-HOST (fast) precheck HOST-test 3s"
    assert ci_local.verdict([*results, R("coverage", "FAIL")], 3).startswith("ci-local: FAIL ")
    skipped = [*results, R("go-tests", "SKIPPED")]
    assert ci_local.verdict(skipped, 3).startswith("ci-local: INCOMPLETE ")
    assert ci_local.EXIT["PASS-HOST"] not in (ci_local.EXIT["PASS"], ci_local.EXIT["FAIL"])


def test_the_hook_takes_a_pass_host_stamp_and_prints_the_list(tmp_path):
    stamp = tmp_path / "stamp.json"
    ci_local.write_stamp(stamp, "PASS-HOST", "ci-local: PASS-HOST x", True, "b", ["t.py::a: no"])
    ok, why = ci_local.verify_stamp(stamp, False)
    assert ok and "HOST t.py::a: no" in why and "PASS-HOST" in why
    ok, why = ci_local.verify_stamp(stamp, True)
    assert not ok and "HNX_CI_LOCAL_STRICT" in why


def test_fast_runs_the_tests_that_read_a_changed_helper_and_every_part_for_the_floor(tree):
    helper = "tests/roles/rolerun.py"
    ignore, _ = test_selection.fast_select(tree, [helper], parts=17)
    users = [
        p
        for p in tree.files
        if p.startswith("tests/roles/test_")
        and "import rolerun" in (ROOT / p).read_text(errors="replace")
    ]
    assert users and not set(users) & set(ignore)
    _, parts = test_selection.fast_select(tree, ["tools/coverage_floor.py"], parts=17)
    assert parts == list(range(1, 18))


@pytest.mark.parametrize("line", ci_local.SESSION_FAILURES)
def test_a_run_that_also_failed_as_a_whole_or_was_killed_is_not_compared(tmp_path, line):
    report = tmp_path / "report"
    report.mkdir()
    (report / "1.json").write_text(json.dumps({"exit": 1, "failed": {"t.py::a": "x"}}))
    log = tmp_path / "job.log"
    log.write_text("")
    assert ci_local.read_outcome(report, log).comparable
    log.write_text(f"==== {line} ====\n")
    assert not ci_local.read_outcome(report, log).comparable


def test_the_whole_message_is_compared_not_its_first_line():
    head = outcome({"t.py::a": "AssertionError: \nPLAY [x]\nfatal: template"})
    base = outcome({"t.py::a": "AssertionError: \nPLAY [x]\nfatal: no docker"})
    host, real = ci_local.compare(head, base, ROOTS)
    assert real and not host


@pytest.mark.parametrize(
    "paths, kept, left",
    [
        (
            ["ansible/roles/last_run/files/hnx-last-run.py"],
            "tests/roles/test_last_run.py",
            "tests/roles/test_forge_role.py",
        ),
        (
            ["homelabnext/gitbase.py"],
            "tests/roles/test_lake_compaction.py",
            "tests/roles/test_forge_role.py",
        ),
    ],
    ids=["a role many refer to", "shared code"],
)
def test_fast_runs_a_playbook_test_only_for_what_it_names(tree, paths, kept, left):
    ignore, _ = test_selection.fast_select(tree, paths, parts=17)
    assert left in ignore
    assert (ROOT / kept).is_file() and kept not in ignore


@pytest.mark.parametrize(
    "at_head, at_base",
    [
        ("assert 500 == 200", "assert 404 == 200"),
        ("assert 137 == 120", "assert 119 == 120"),
        ("no /tmp/tmpAbc12345/x.yml", "no /tmp/tmpQrs67890/y.yml"),
    ],
)
def test_numbers_and_names_still_tell_two_failures_apart(at_head, at_base):
    host, real = ci_local.compare(
        outcome({"t.py::a": at_head}), outcome({"t.py::a": at_base}), ROOTS
    )
    assert real and not host


def test_noise_does_not_tell_two_failures_apart():
    head = (
        "pid 4711 port 45000 at 0xdead 12:00:01 took 1.5s /tmp/pytest-of-a/pytest-3/x 0.0735165660"
    )
    base = (
        "pid 99 port 46000 at 0xbeef 13:10:09 took 2.25s /tmp/pytest-of-a/pytest-9/x 0.0912345678"
    )
    assert ci_local.normalise(head, ROOTS) == ci_local.normalise(base, ROOTS)


def test_the_worker_a_test_ran_on_and_a_files_inode_and_times_are_noise():
    """Seen in a real run: four failures of the host that were charged to the change."""
    stat = (
        "os.stat_result(st_mode={}, st_ino={}, st_dev=2049, st_nlink=1, st_uid=1000, st_gid=1000, "
        "st_size=14936, st_atime={}, st_mtime={}, st_ctime={}).st_mode"
    )
    at_head = f"x/popen-gw1/test_a0/play.yml {stat.format(33204, 1716432, 1797897258, 1797897257, 1797897257)}"
    at_base = f"x/popen-gw0/test_a0/play.yml {stat.format(33204, 1476222, 1797940247, 1797940243, 1797940243)}"
    assert ci_local.normalise(at_head, ROOTS) == ci_local.normalise(at_base, ROOTS)
    # the mode and the size are what such a test is about
    for other in (at_base.replace("33204", "33188"), at_base.replace("14936", "14937")):
        assert ci_local.normalise(at_head, ROOTS) != ci_local.normalise(other, ROOTS)


def test_a_file_that_does_not_load_is_the_changes_when_the_change_touches_it():
    head, base = outcome({"u.py": "no lib"}), outcome({"u.py": "no lib"})
    assert ci_local.compare(head, base, ROOTS)[0]
    host, real = ci_local.compare(head, base, ROOTS, frozenset({"u.py"}))
    assert real and not host


def test_fast_runs_everything_in_tests_roles_when_a_helper_is_gone(tree):
    assert test_selection.fast_select(tree, ["tests/roles/gone_helper.py"], parts=17)[0] == []


def test_fast_keeps_the_test_that_builds_a_golden_files_name_from_parts(tree):
    reader = "tests/roles/test_orchestration_runner_kinds.py"
    for path in (
        "tests/roles/golden/orchestration.exec-smoke.service",
        "tests/roles/golden/gone.service",
    ):
        left = test_selection.fast_select(tree, [path], parts=17)[0]
        assert reader not in left and left


def test_a_head_that_is_not_checked_out_writes_no_stamp():
    head = ci_local.git("rev-parse", "HEAD")
    assert ci_local.narrows_the_push("", head) == ""
    assert "--head" in ci_local.narrows_the_push("", "0" * 40)


def test_base_reruns_the_failed_files_and_the_over_budget_suites(tmp_path):
    for name in ("tests/a/test_x.py", "tests/b/test_y.py", "tests/test_top.py"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("")
    failed = {"tests/a/test_x.py::t[1]": "", "tests/a/test_new.py::t": ""}
    over = {"tests/b (shared fixture setup)": (20.0, 15.0), "tests": (99.0, 90.0)}
    assert ci_local.rerun_targets(outcome(failed, over), tmp_path) == [
        "tests/a/test_x.py",
        "tests/b",
        "tests/test_top.py",
    ]


def test_the_recorder_names_the_failures_and_leaves_no_trace_in_the_environment(tmp_path):
    (tmp_path / "test_two.py").write_text(
        "import os\n"
        "def test_ok():\n"
        "    assert 'ci_local_report' not in os.environ.get('PYTEST_ADDOPTS', '')\n"
        "    assert 'HNX_CI_LOCAL_REPORT' not in os.environ\n"
        "def test_bad():\n"
        "    assert False, 'boom'\n"
    )
    workdir = tmp_path / "work"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    env.update(ci_local.report_env(workdir))
    env["HNX_CI_LOCAL_REPORT"] = str(ci_local.fresh_dir(workdir / "report"))
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_two.py"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        check=False,
    )
    (report,) = (workdir / "report").glob("*.json")
    data = json.loads(report.read_text())
    assert data["exit"] == 1
    assert list(data["failed"]) == ["test_two.py::test_bad"]
    assert "boom" in data["failed"]["test_two.py::test_bad"]
    assert ci_local.OPTION == _load("ci_local_report").OPTION
    got = ci_local.read_outcome(workdir / "report", tmp_path / "no.log")
    assert got.comparable and list(got.failed) == ["test_two.py::test_bad"]
