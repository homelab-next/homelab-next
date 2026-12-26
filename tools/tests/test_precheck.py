# SPDX-License-Identifier: Apache-2.0
"""``make precheck`` (tools/precheck.sh), the pre-push hook that runs it, tools/hygiene.py, and
the ``static``/``perf`` markers that split the suite between precheck, the test shards and the
nightly workflow."""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PRECHECK = ROOT / "tools" / "precheck.sh"
HOOK = ROOT / "tools" / "install-prepush-hook.sh"
HYGIENE = ROOT / "tools" / "hygiene.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
NIGHTLY = ROOT / ".github" / "workflows" / "nightly.yml"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "-q")
    return path


# --- tools/precheck.sh -------------------------------------------------------------------------


def _precheck_repo(tmp_path: Path, makefile: str) -> Path:
    repo = _repo(tmp_path / "r")
    (repo / "tools").mkdir()
    shutil.copy(PRECHECK, repo / "tools" / "precheck.sh")
    (repo / "Makefile").write_text(makefile)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "c")
    return repo


#: what a precheck that runs these tests (module-tests) or CI leaves in the environment; make hands
#: its command line's BASE on in MAKEFLAGS
OUTER = (
    "BASE",
    "HNX_PR_BASE",
    "HNX_PUSH_BEFORE",
    "MAKEFLAGS",
    "MAKEOVERRIDES",
    "MFLAGS",
    "MAKELEVEL",
)


#: these tests start no real gate, so the memory of the machine they run on does not matter
BIG = {"PRECHECK_SMALL_MACHINE": "1"}


def _run_precheck(repo: Path, **env: str) -> subprocess.CompletedProcess:
    clean = {k: v for k, v in os.environ.items() if k not in OUTER}
    return subprocess.run(
        ["bash", str(repo / "tools" / "precheck.sh")],
        cwd=repo,
        env={**clean, "PRECHECK_JOBS": "2", "PRECHECK_SLOTS": "0", **BIG, **env},
        capture_output=True,
        text=True,
        check=False,
    )


FAKE = """\
precheck-run: good bad also
good:
\t@echo good ran
bad:
\t@echo bad ran; exit 3
also:
\t@echo "also ran with BASE=[$(BASE)]"
"""


def test_precheck_runs_every_target_and_names_the_failed_ones(tmp_path):
    repo = _precheck_repo(tmp_path, FAKE)
    r = _run_precheck(repo)
    assert r.returncode == 1, r.stdout + r.stderr
    # -k: a failure does not stop the other targets
    assert "good ran" in r.stdout and "bad ran" in r.stdout and "also ran" in r.stdout
    assert re.search(r"precheck: FAILED in \d+s: bad\s*$", r.stdout, re.M), r.stdout
    # no origin/main and no CI event: the ratchets get no base, and it says so
    assert "no base (no origin/main)" in r.stdout and "BASE=[]" in r.stdout


def _slot_env(tmp_path: Path, **env: str) -> dict[str, str]:
    """A machine of one slot of its own, outside CI and outside a precheck that runs these tests."""
    drop = (*OUTER, "CI", "PRECHECK_SLOT_HELD")
    clean = {k: v for k, v in os.environ.items() if k not in drop}
    one = {"PRECHECK_JOBS": "2", "PRECHECK_SLOTS": "1", "PRECHECK_SLOT_DIR": str(tmp_path / "s")}
    one |= BIG
    return {**clean, **one, **env}


@pytest.mark.parametrize(
    ("kib", "env", "code"),
    [
        (6066912, {}, 3),
        (6066912, {"PRECHECK_SMALL_MACHINE": ""}, 3),
        (6066912, {"PRECHECK_SMALL_MACHINE": "0"}, 3),
        (6066912, {"PRECHECK_SMALL_MACHINE": "1"}, 1),
        (6066912, {"CI": "true"}, 1),
        (16266912, {}, 1),
        (None, {}, 1),  # the system does not say
    ],
)
def test_a_small_machine_starts_the_checks_only_on_purpose(tmp_path, kib, env, code):
    """When memory runs out the kernel ends other programs of the machine too."""
    repo = _precheck_repo(tmp_path, FAKE)
    said = tmp_path / "meminfo"
    said.write_text("" if kib is None else f"MemTotal:       {kib} kB\nMemFree:  1 kB\n")
    machine = _slot_env(tmp_path, PRECHECK_SMALL_MACHINE="", PRECHECK_MEMINFO=str(said))
    r = subprocess.run(
        ["bash", str(repo / "tools" / "precheck.sh")],
        cwd=repo,
        env=machine | env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == code, r.stdout + r.stderr
    assert ("good ran" in r.stdout) is (code == 1)
    assert not (tmp_path / "s").exists() or code == 1  # it took no turn from another run
    if code == 3:
        assert "has 6 GB of memory" in r.stderr and "PRECHECK_SMALL_MACHINE=1" in r.stderr


def test_a_second_precheck_on_the_machine_waits_for_the_first(tmp_path):
    repo = _precheck_repo(tmp_path, FAKE.replace("good bad also", "good also"))
    (tmp_path / "s").mkdir()
    with (tmp_path / "s" / "1.lock").open("w") as first:
        fcntl.flock(first, fcntl.LOCK_EX)
        second = subprocess.Popen(
            ["bash", str(repo / "tools" / "precheck.sh")],
            cwd=repo,
            env=_slot_env(tmp_path),
            stdout=subprocess.PIPE,
            text=True,
        )
        assert second.stdout is not None
        said = [second.stdout.readline(), second.stdout.readline()]
        assert "waiting for a turn" in said[1], said
        assert second.poll() is None
        fcntl.flock(first, fcntl.LOCK_UN)
    rest, _ = second.communicate(timeout=60)
    assert second.returncode == 0 and "good ran" in rest and "precheck: OK" in rest, rest


@pytest.mark.parametrize(
    "env", [{"CI": "true"}, {"PRECHECK_SLOT_HELD": "1"}, {"PRECHECK_SLOTS": "0"}]
)
def test_ci_a_nested_run_and_no_slots_never_wait(tmp_path, env):
    repo = _precheck_repo(tmp_path, FAKE.replace("good bad also", "good also"))
    (tmp_path / "s").mkdir()
    with (tmp_path / "s" / "1.lock").open("w") as first:
        fcntl.flock(first, fcntl.LOCK_EX)
        r = subprocess.run(
            ["bash", str(repo / "tools" / "precheck.sh")],
            cwd=repo,
            env=_slot_env(tmp_path, **env),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    assert r.returncode == 0 and "waiting" not in r.stdout, r.stdout + r.stderr


def test_what_a_run_leaves_behind_does_not_keep_its_slot(tmp_path):
    """A gate that leaves a process running must not hold the next run up."""
    repo = _precheck_repo(tmp_path, "precheck-run:\n\t@sleep 30 >/dev/null 2>&1 & echo $$! > pid\n")
    env = _slot_env(tmp_path)
    left: list[int] = []
    try:
        for _ in range(2):
            r = subprocess.run(
                ["bash", str(repo / "tools" / "precheck.sh")],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            assert r.returncode == 0 and "waiting" not in r.stdout, r.stdout + r.stderr
            left.append(int((repo / "pid").read_text()))
            os.kill(left[-1], 0)  # still there
    finally:
        for pid in left:
            os.kill(pid, signal.SIGKILL)


def _share(tmp_path: Path, cpus: int, **env: str) -> tuple[int, str]:
    """(make's jobs, the pytest-xdist workers a gate sees) on a machine of ``cpus`` CPUs."""
    repo = _precheck_repo(
        tmp_path,
        'precheck-run:\n\t@echo "workers=[$$PYTEST_XDIST_AUTO_NUM_WORKERS]"\n',
    )
    stub = tmp_path / "bin" / "getconf"
    stub.parent.mkdir()
    stub.write_text(f"#!/bin/sh\necho {cpus}\n")
    stub.chmod(0o755)
    drop = (*OUTER, "CI", "PYTEST_XDIST_AUTO_NUM_WORKERS")
    clean = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("PRECHECK_")}
    path = f"{stub.parent}{os.pathsep}{clean['PATH']}"
    r = subprocess.run(
        ["bash", str(repo / "tools" / "precheck.sh")],
        cwd=repo,
        env={**clean, "PATH": path, "PRECHECK_SLOT_DIR": str(tmp_path / "s"), **BIG, **env},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    jobs = re.search(r"(\d+) jobs$", r.stdout, re.M)
    workers = re.search(r"^workers=\[(.*)\]$", r.stdout, re.M)
    assert jobs and workers, r.stdout
    return int(jobs[1]), workers[1]


@pytest.mark.parametrize(
    ("cpus", "env", "jobs", "workers"),
    [
        (32, {}, 16, "16"),
        (16, {}, 16, ""),
        (8, {"PRECHECK_SLOTS": "3"}, 2, "2"),
        (2, {"PRECHECK_SLOTS": "4"}, 1, "1"),
    ],
)
def test_a_run_that_shares_the_machine_takes_its_share(tmp_path, cpus, env, jobs, workers):
    assert _share(tmp_path, cpus, **env) == (jobs, workers)


@pytest.mark.parametrize(
    ("env", "jobs", "workers"),
    [
        ({"PRECHECK_JOBS": "5"}, 5, ""),
        ({"PYTEST_XDIST_AUTO_NUM_WORKERS": "3"}, 16, "3"),
        ({"PRECHECK_SLOTS": "0"}, 32, ""),
        ({"PRECHECK_SLOT_HELD": "1"}, 32, ""),
        ({"PRECHECK_SLOT_HELD": "1", "PYTEST_XDIST_AUTO_NUM_WORKERS": "16"}, 32, "16"),
        ({"CI": "true"}, 32, ""),
        ({"HNX_PR_BASE": "x", "BASE": "HEAD"}, 32, ""),
        ({"HNX_PUSH_BEFORE": "x", "BASE": "HEAD"}, 32, ""),
    ],
)
def test_what_the_caller_set_and_ci_are_left_alone(tmp_path, env, jobs, workers):
    assert _share(tmp_path, 32, **env) == (jobs, workers)


def test_precheck_passes_when_every_target_passes_and_hands_make_the_base(tmp_path):
    repo = _precheck_repo(tmp_path, FAKE.replace("good bad also", "good also"))
    head = _git(repo, "rev-parse", "HEAD")
    r = _run_precheck(repo, BASE=head)
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"^precheck: OK in \d+s$", r.stdout, re.M)
    assert f"BASE=[{head}]" in r.stdout and f"precheck: base {head}" in r.stdout


def test_precheck_takes_the_merge_base_with_origin_main(tmp_path):
    repo = _precheck_repo(tmp_path, FAKE.replace("good bad also", "also"))
    first = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", first)
    (repo / "x").write_text("x")
    _git(repo, "add", "x")
    _git(repo, "commit", "-qm", "d")
    r = _run_precheck(repo)
    assert r.returncode == 0 and f"BASE=[{first}]" in r.stdout, r.stdout + r.stderr


@pytest.mark.static
def test_make_precheck_runs_the_script_and_every_static_gate_of_check():
    """precheck-run holds every gate `make check` runs but the suite, the coverage floor and the
    fix check (which CI's regression-tests job reports as a warning)."""
    from test_experimental import make_rules

    prereqs, recipes = make_rules((ROOT / "Makefile").read_text())
    assert recipes["precheck"] == ['PY="python3" tools/precheck.sh']
    left_out = {"test", "coverage", "fix-check"}
    assert set(prereqs["check"]) - set(prereqs["precheck-run"]) == left_out
    assert {"hygiene", "invariants", "ratchets", "static-tests"} <= set(prereqs["precheck-run"])


@pytest.mark.static
def test_ci_starts_precheck_at_once_and_only_the_aggregate_checks_wait_for_it():
    """Wide and short (2026-12-20): precheck runs beside the matrix, not before it, so a
    run is as long as its slowest job and not precheck plus that.  A red precheck still fails the
    pull request: it is a required check itself, and the two aggregates that stand for the
    matrix in branch protection need it and ask for its success (tools/tests/test_ci_runs_tests.py
    holds their steps)."""
    jobs = yaml.safe_load(CI.read_text())["jobs"]
    runs = [s.get("run", "") for s in jobs["precheck"]["steps"]]
    assert "make precheck PY=python" in runs
    # the lane job takes seconds; the one condition skips a push the merge queue already ran green
    assert jobs["precheck"]["needs"] == "lane"
    assert jobs["precheck"]["if"] == "${{ !cancelled() && needs.lane.outputs.proven != 'true' }}"
    assert "continue-on-error" not in jobs["precheck"]

    def needs(name):
        got = jobs[name].get("needs") or []
        return [got] if isinstance(got, str) else got

    assert sorted(n for n in jobs if "precheck" in needs(n)) == ["go-ok", "test-ok"]
    for name in ("go-ok", "test-ok"):
        step = jobs[name]["steps"][-1]
        assert jobs[name]["if"] == "always() && needs.lane.outputs.proven != 'true'", name
        assert step["env"]["PRECHECK"] == "${{ needs.precheck.result }}", name
        assert step["run"].count('[ "$PRECHECK" = success ] && ') == 2, name  # lane and not
    for gone in ("lint", "schemas", "trusted-gates", "invariants", "register-ids", "hygiene"):
        assert gone not in jobs, gone
    for gone in ("dco", "markdown-links"):
        assert gone not in jobs, gone


# --- tools/install-prepush-hook.sh ---------------------------------------------------------------


def test_the_hook_runs_make_precheck_and_keeps_a_foreign_hook(tmp_path):
    repo = _repo(tmp_path / "r")
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-push").write_text("#!/bin/sh\necho mine\n")
    run = subprocess.run(["bash", str(HOOK)], cwd=repo, capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stderr
    hook = hooks / "pre-push"
    assert os.access(hook, os.X_OK)
    text = hook.read_text()
    assert "exec tools/ci-local --verify-stamp" in text and 'pre-push.saved" "$@"' in text
    assert (hooks / "pre-push.saved").read_text() == "#!/bin/sh\necho mine\n"
    # a second install refreshes its own hook and leaves the kept one alone
    again = subprocess.run(
        ["bash", str(HOOK)], cwd=repo, capture_output=True, text=True, check=False
    )
    assert again.returncode == 0 and hook.read_text() == text
    assert (hooks / "pre-push.saved").read_text() == "#!/bin/sh\necho mine\n"


def test_the_hook_installer_refuses_outside_a_work_tree(tmp_path):
    run = subprocess.run(
        ["bash", str(HOOK)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp_path.parent)},
    )
    assert run.returncode == 1 and "not inside a git work tree" in run.stdout


# --- tools/hygiene.py --------------------------------------------------------------------------


def _hygiene(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(HYGIENE), str(repo)], capture_output=True, text=True, check=False
    )


def test_hygiene_is_clean_on_a_clean_tree_and_names_each_problem(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / "ok.yml").write_text("a: !vault |\n  x\n")  # a tag is data: only syntax counts
    (repo / "ok.json").write_text("{}")
    _git(repo, "add", "-A")
    r = _hygiene(repo)
    assert (r.returncode, r.stdout.strip()) == (0, "hygiene: clean"), r.stdout + r.stderr
    (repo / "bad.yml").write_text("a: [\n")
    (repo / "bad.json").write_text("{")
    (repo / "conflict.txt").write_text("x\n" + "<" * 7 + " ours\ny\n")
    (repo / "big.txt").write_text("x" * (512 * 1024 + 1))
    (repo / "key.txt").write_text("-----BEGIN " + "OPENSSH PRIVATE KEY-----\n")
    (repo / "link").symlink_to("ok.yml")
    _git(repo, "add", "-A")
    r = _hygiene(repo)
    assert r.returncode == 1
    assert sorted(r.stdout.splitlines()) == [
        "bad.json: does not parse (JSONDecodeError)",
        "bad.yml: does not parse (ParserError)",
        "big.txt: larger than 512 KB",
        "conflict.txt: merge-conflict marker",
        "key.txt: private key block",
        "link: symbolic link (packaging refuses them)",
    ]


# --- the markers -------------------------------------------------------------------------------


def _marked(marker: str) -> set[str]:
    out = subprocess.run(
        ["git", "grep", "-l", "-e", rf"mark\.{marker}\b", "--", "tests/*.py", "tools/tests/*.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return {f for f in out if f != "tools/tests/test_precheck.py"}


@pytest.mark.static
def test_the_static_rules_the_operator_named_are_marked():
    static = _marked("static")
    for f in (
        "tests/roles/test_now_epoch.py",
        "tests/roles/test_last_run.py",
        "tests/modules/test_core_units.py",
        "tools/tests/test_pin_freshness.py",
        "tools/tests/test_make_matches_ci.py",
        "tools/tests/test_ci_runs_tests.py",
    ):
        assert f in static, f
    assert len(static) > 200


@pytest.mark.static
def test_the_shards_leave_static_to_precheck_and_perf_to_the_nightly():
    ci = CI.read_text()
    assert '-m "not live and not experimental and not static and not perf"' in ci
    make = (ROOT / "Makefile").read_text()
    assert '-m "static and not live and not experimental"' in make
    nightly = yaml.safe_load(NIGHTLY.read_text())
    runs = "\n".join(s.get("run", "") for j in nightly["jobs"].values() for s in j["steps"])
    assert '-m "perf and not live and not experimental"' in runs
    assert '-m "not live and not experimental and not perf"' in runs
    (floor,) = [
        s["with"]["python-version"]
        for s in nightly["jobs"]["test-floor"]["steps"]
        if "python-version" in s.get("with", {})
    ]
    assert floor == "3.11"
    assert "tests/context/test_levels.py" in _marked("perf")


@pytest.mark.static
def test_the_precheck_ratchets_scan_the_history_for_leaks():
    make = (ROOT / "Makefile").read_text()
    ratchets = make.split("\nratchets:\n", 1)[1].split("\n\n", 1)[0]
    assert "tools/leak_scan.py --history $(BASE)..HEAD" in ratchets
    assert "ratchets" in make.split("precheck-run:", 1)[1].split("\n\n", 1)[0]
