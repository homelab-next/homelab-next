# SPDX-License-Identifier: Apache-2.0
"""What makes a ``tools/ci-local --fast`` verdict safe to push on: two different failures are never
called the host's, a fast run says which tests it left out, and no process outlives a run."""

from __future__ import annotations

import importlib.util
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from tests import suite_policy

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


def clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}


# -- two failures under xdist ------------------------------------------------------------------


def _run_recorded(top: Path, body: str) -> object:
    """``body`` as a test file, run with two workers and the recorder; its outcome."""
    top.mkdir()
    (top / "test_out.py").write_text(body)
    env = {**clean_env(), **ci_local.report_env(top / "work")}
    env["HNX_CI_LOCAL_REPORT"] = str(ci_local.fresh_dir(top / "work" / "report"))
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "2", "test_out.py"],
        cwd=top,
        env=env,
        capture_output=True,
        check=False,
        timeout=300,
    )
    got = ci_local.read_outcome(top / "work" / "report", top / "no.log")
    assert got.comparable, got
    return got


def _playbook_test(fatal: str) -> str:
    return (
        "def test_play():\n"
        f"    out = 'ok: [h]\\n' * 200 + 'fatal: {fatal}\\n' + 'ok: [h]\\n' * 200\n"
        "    assert 'failed=0' in out\n"
    )


def test_workers_write_the_whole_explanation_so_two_failures_are_told_apart(tmp_path):
    head = _run_recorded(tmp_path / "head", _playbook_test("the template is broken"))
    base = _run_recorded(tmp_path / "base", _playbook_test("there is no docker"))
    assert "the template is broken" in head.failed["test_out.py::test_play"]
    host, real = ci_local.compare(head, base, [tmp_path / "head", tmp_path / "base"])
    assert real and not host


def test_the_recorder_says_where_a_failure_was(tmp_path):
    got = _run_recorded(tmp_path / "head", "def test_rc():\n    rc = 1\n    assert rc == 0\n")
    assert got.where["test_out.py::test_rc"] == [["test_out.py", 3, "assert rc == 0"]]


# -- messages that say nothing ------------------------------------------------------------------


@pytest.mark.parametrize(
    "message",
    ["assert 1 == 0", "Failed: DID NOT RAISE <class 'ValueError'>", "", "AssertionError"],
)
def test_a_message_that_says_nothing_is_the_hosts_only_at_the_same_untouched_line(message):
    def outcome(places):
        return ci_local.Outcome({"t.py::a": message}, exits=[1], where={"t.py::a": places})

    here = [["t.py", 3, "assert run() == 0"]]
    there = [["t.py", 9, "assert run() == 0"]]
    assert ci_local.compare(outcome(here), outcome(here), [])[0]
    for head, base, changed in (
        (here, there, frozenset()),
        ([], [], frozenset()),
        (here, here, frozenset({"t.py"})),
    ):
        host, real = ci_local.compare(outcome(head), outcome(base), [], changed)
        assert real and not host


def test_a_message_that_says_something_needs_no_place():
    text = "assert 1 == 0\n +  where 1 = run().returncode"
    assert not ci_local.says_nothing(text)
    assert not ci_local.says_nothing("PermissionError: /x")


# -- what a fast run leaves out ------------------------------------------------------------------


@pytest.fixture(scope="module")
def tree():
    return test_selection.Tree.read(ROOT)


@pytest.mark.parametrize(
    "changed, kept",
    [
        ("ansible/plugins/filter/hnx_bind.py", ["test_hnx_bind_filter.py"]),
        (
            "ansible/plugins/lookup/hnx_secret.py",
            ["test_hnx_secret_lookup.py", "test_credential_uri_tasks.py"],
        ),
        (
            "ansible/plugins/filter/hnx_address.py",
            ["test_hnx_address_filter.py", "test_hnx_address_parity.py"],
        ),
    ],
)
def test_fast_keeps_the_tests_that_name_a_changed_file(tree, changed, kept):
    ignore, _ = test_selection.fast_select(tree, [changed], parts=17)
    for name in kept:
        assert (ROOT / "tests/roles" / name).is_file(), name
        assert f"tests/roles/{name}" not in ignore


@pytest.mark.parametrize(
    "changed",
    ["ansible.cfg", "pyproject.toml", "tests/suite_policy.py", "homelabnext/gitbase.py"],
)
def test_a_path_that_cannot_be_placed_is_named_with_the_tests_left_out(tree, changed):
    ignore, _ = test_selection.fast_select(tree, [changed], parts=17)
    unplaced, left = test_selection.not_placed(tree, [changed], ignore)
    assert unplaced == [changed] and left > 0


def test_a_placed_change_is_not_partial(tree):
    path = "ansible/roles/last_run/files/hnx-last-run.py"
    ignore, _ = test_selection.fast_select(tree, [path], parts=17)
    assert test_selection.not_placed(tree, [path], ignore)[0] == []


def test_left_out_playbook_tests_end_the_line_and_it_is_never_a_bare_pass():
    sel = ci_local.Selection(unplaced=[f"p{n}.cfg" for n in range(6)], unrun=101)
    note = ci_local.partial_note(sel)
    line = ci_local.verdict([R("test", "ok")], 3, True, note)
    assert line.startswith("ci-local: PASS-PARTIAL (fast) test 3s; 101 playbook tests NOT run")
    assert "p0.cfg" in line and "+2 more" in line
    host = ci_local.verdict([R("test", "HOST")], 3, True, note)
    assert host.startswith("ci-local: PASS-HOST ") and host.endswith(note)
    assert ci_local.EXIT["PASS-PARTIAL"] not in (0, 1, 3, 4)


def test_the_hook_takes_a_partial_stamp_and_shows_what_was_not_placed(tmp_path):
    stamp = tmp_path / "stamp.json"
    line = "ci-local: PASS-PARTIAL (fast) test 3s; 101 playbook tests NOT run; not placed: a.cfg"
    ci_local.write_stamp(stamp, "PASS-PARTIAL", line, True, "b", unplaced=["a.cfg"])
    ok, why = ci_local.verify_stamp(stamp, False)
    assert ok and line in why and "NOT PLACED a.cfg" in why


# -- no process outlives a run --------------------------------------------------------------------

#: a test that leaves a child, one in a session of its own, and one that is also orphaned
SLEEPER = """
    import os, subprocess, time

    def test_sleeps():
        kids = [subprocess.Popen(["sleep", "300"]),
                subprocess.Popen(["sleep", "300"], start_new_session=True)]
        sh = "setsid sleep 300 >/dev/null 2>&1 & echo $!"
        orphan = int(subprocess.check_output(["sh", "-c", sh]))
        with open({pids!r} + ".part", "w") as fh:
            fh.write(" ".join(map(str, [os.getpid(), os.getppid(), *(k.pid for k in kids), orphan])))
        os.replace({pids!r} + ".part", {pids!r})
        time.sleep({seconds})
"""

#: ci_local's own stop handling around one of its two ways to start a test run
DRIVER = """
    import os, sys
    from pathlib import Path
    sys.path.insert(0, {tools!r})
    import ci_local

    def main():
        top = Path({top!r})
        argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "2",
                "test_sleeps.py"]
        try:
            if {how!r} == "coverage":
                ci_local.run_coverage(sys.executable, [1], 1, 1, top, {{}}, cwd=top)
            else:
                host = ci_local.Host(sys.executable)
                ci_local.run_job(host, "test", argv, top / "job.log", {{}},
                                 netns={how!r} == "netns", cwd=top)
        finally:
            ci_local.end_leftovers()  # as main() does before it removes BASE's checkout
            Path(top, "removed-base").write_text(str(alive(Path(top, "pids"))))
        return 0

    def alive(pids):
        return [p for p in map(int, pids.read_text().split()) if running(p)]

    def running(pid):
        try:
            return Path(f"/proc/{{pid}}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False

    ci_local.main = main
    sys.exit(ci_local.guarded())
"""


def _running(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


@pytest.mark.skipif(not Path("/proc/self/stat").is_file(), reason="needs /proc")
@pytest.mark.parametrize(
    "how, signum",
    [
        ("job", signal.SIGTERM),
        ("job", signal.SIGINT),
        ("job", signal.SIGHUP),
        ("coverage", signal.SIGTERM),
        ("netns", signal.SIGTERM),
        ("job", None),
        ("netns", None),
    ],
)
def test_a_run_leaves_no_process(tmp_path, how, signum):
    if how == "netns":
        suite_policy.require_tool(
            "unshare",
            available=ci_local.Host._probe_netns,
            unusable="sudo -n unshare --net makes no network namespace (not available)",
        )
    pids = tmp_path / "pids"
    (tmp_path / "test_sleeps.py").write_text(
        textwrap.dedent(SLEEPER.format(pids=str(pids), seconds=300 if signum else 0))
    )
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "coverage_floor.py").write_text(
        "import subprocess, sys\n"
        "sys.exit(subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider',\n"
        "                         'test_sleeps.py']).returncode)\n"
    )
    driver = tmp_path / "driver.py"
    driver.write_text(
        textwrap.dedent(DRIVER.format(tools=str(ROOT / "tools"), top=str(tmp_path), how=how))
    )
    proc = subprocess.Popen([sys.executable, str(driver)], env=clean_env(), cwd=tmp_path)
    started: list[int] = []
    try:
        deadline = time.monotonic() + 120
        while not pids.exists() and time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.1)
        started = [int(p) for p in pids.read_text().split()]
        if signum:
            proc.send_signal(signum)
        assert proc.wait(timeout=60) == (128 + signum if signum else 0)
        assert [p for p in started if _running(p)] == []
        # and they were gone before the point where BASE's checkout is removed
        assert (tmp_path / "removed-base").read_text() == "[]"
    finally:
        for pid in [*started, proc.pid]:
            if _running(pid):
                os.kill(pid, signal.SIGKILL)
        proc.wait()


def test_a_finished_command_leaves_nothing_running(tmp_path):
    pids = tmp_path / "pid"
    got = ci_local.run(["sh", "-c", f"sleep 300 >/dev/null 2>&1 & echo $! > {pids}"], timeout=30)
    assert got.returncode == 0
    assert not _running(int(pids.read_text()))


def test_a_part_that_was_never_held_to_its_floor_is_incomplete():
    results = [R("test", "ok"), R("coverage", "HOST"), R("coverage-floor", "SKIPPED")]
    assert ci_local.verdict(results, 3, True).startswith("ci-local: INCOMPLETE ")
    assert ci_local.hook_allows(results)
