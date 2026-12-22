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
    assert got.where["test_out.py::test_rc"] == [["test_out.py", "test_rc", "assert rc == 0"]]


def _raising(where: str) -> str:
    return (
        "def read():\n    {}['name']\n"
        "def parse():\n    {}['name']\n"
        f"def test_key():\n    {where}()\n"
    )


def test_the_same_message_from_another_place_is_the_changes(tmp_path):
    head = _run_recorded(tmp_path / "head", _raising("parse"))
    base = _run_recorded(tmp_path / "base", _raising("read"))
    assert head.failed == base.failed
    host, real = ci_local.compare(head, base, [tmp_path / "head", tmp_path / "base"])
    assert real and not host


# -- the same message is not the same failure --------------------------------------------------

HERE = [["tests/t.py", "test_a", "assert run().returncode == 0"]]


def _outcome(message, frames):
    return ci_local.Outcome({"t.py::a": message}, exits=[1], where={"t.py::a": frames})


@pytest.mark.parametrize(
    "message",
    [
        "subprocess.CalledProcessError: Command 'x' returned non-zero exit status 1.",
        "assert 1 == 0\n +  where 1 = CompletedProcess(args='x', returncode=1).returncode",
        "KeyError: 'name'",
    ],
)
def test_host_needs_the_same_frames_of_untouched_files(message):
    assert ci_local.compare(_outcome(message, HERE), _outcome(message, HERE), [])[0]
    for head, base, changed in (
        (HERE, [["tests/t.py", "test_a", "assert other()"]], frozenset()),
        (HERE, [["tests/t.py", "helper", HERE[0][2]]], frozenset()),
        ([], [], frozenset()),
        (HERE, HERE, frozenset({"tests/t.py"})),
    ):
        host, real = ci_local.compare(_outcome(message, head), _outcome(message, base), [], changed)
        assert real and not host


def test_a_worker_that_crashed_is_never_the_hosts():
    crash = _outcome("worker 'gw0' crashed while running 't.py::a'", HERE)
    host, real = ci_local.compare(crash, crash, [])
    assert real and not host


@pytest.mark.parametrize(
    "head, base, hosts",
    [
        ("assert port == 22", "assert port == 2222", False),
        ("assert port == 2222\nport 22", "assert port == 2222\nport 80", False),
        ("port=32768", "port=65535", True),
    ],
)
def test_only_a_port_the_kernel_hands_out_is_noise(head, base, hosts):
    host, real = ci_local.compare(_outcome(head, HERE), _outcome(base, HERE), [])
    assert bool(host) is hosts and bool(real) is not hosts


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
    unplaced, left = test_selection.not_placed([changed], ignore)
    assert unplaced == [changed] and left == len(ignore) > 0


def test_a_placed_change_is_not_partial(tree):
    path = "ansible/roles/last_run/files/hnx-last-run.py"
    ignore, _ = test_selection.fast_select(tree, [path], parts=17)
    assert test_selection.not_placed([path], ignore)[0] == []


def test_left_out_module_tests_count_too():
    left = ["tests/modules/test_a.py", "tests/roles/test_b.py"]
    assert test_selection.not_placed(["a.cfg"], left) == (["a.cfg"], 2)


def test_left_out_playbook_tests_end_the_line_and_it_is_never_a_bare_pass():
    sel = ci_local.Selection(unplaced=[f"p{n}.cfg" for n in range(6)], unrun=101)
    note = ci_local.partial_note(sel)
    line = ci_local.verdict([R("test", "ok")], 3, True, note)
    assert line.startswith("ci-local: PASS-PARTIAL (fast) test 3s; 101 test files NOT run")
    assert "p0.cfg" in line and "+2 more" in line
    host = ci_local.verdict([R("test", "HOST")], 3, True, note)
    assert host.startswith("ci-local: PASS-HOST ") and host.endswith(note)
    assert ci_local.EXIT["PASS-PARTIAL"] not in (0, 1, 3, 4)


def test_the_hook_takes_a_partial_stamp_and_shows_what_was_not_placed(tmp_path):
    stamp = tmp_path / "stamp.json"
    line = "ci-local: PASS-PARTIAL (fast) test 3s; 101 test files NOT run; not placed: a.cfg"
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
            Path(top, "removed-base").write_text(str(alive(Path(top, "pids"))))
        return 0

    def alive(pids):
        return [p for p in map(int, pids.read_text().split()) if running(p)]

    def running(pid):
        try:  # an ended process has no memory left; its state still says R for some milliseconds
            return Path(f"/proc/{{pid}}/statm").read_text().split()[0] != "0"
        except OSError:
            return False

    ci_local.main = main
    sys.exit(ci_local.guarded())
"""


def _running(pid: int) -> bool:
    """Whether a process still has memory.  Its state is no measure: a killed one says R until the
    kernel has freed its memory, which ci_local rightly takes for ended."""
    try:
        return Path(f"/proc/{pid}/statm").read_text().split()[0] != "0"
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


def test_a_part_that_was_never_held_to_its_floor_blocks_the_push():
    results = [R("test", "ok"), R("coverage", "HOST"), R("coverage-floor", "SKIPPED")]
    assert ci_local.verdict(results, 3, True).startswith("ci-local: INCOMPLETE ")
    assert not ci_local.hook_allows(results)


def test_base_runs_with_the_same_path_as_head_but_its_own_venv(monkeypatch):
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: True))
    host = ci_local.Host("/repo/.venv-ci/bin/python")

    def path_of(env):
        argv, _ = host.wrap(["pytest"], env, True)
        (entry,) = [a for a in argv if a.startswith("PATH=")]
        return entry.removeprefix("PATH=").split(":")

    base = path_of({"PATH": "/base/venv/bin:/home/someone/bin", "VIRTUAL_ENV": "/base/venv"})
    head = path_of({})
    assert head[0] == "/repo/.venv-ci/bin" and base[0] == "/base/venv/bin"
    assert head[1:] == base[1:] and "/home/someone/bin" not in base


@pytest.mark.skipif(not Path("/proc/self/statm").is_file(), reason="needs /proc")
def test_a_killed_process_is_not_running_while_its_memory_is_freed():
    hold = "b = bytearray(64 << 20)\nb[::4096] = b[::4096].replace(b'\\0', b'x')\nprint(flush=True)\ninput()"
    with subprocess.Popen(
        [sys.executable, "-c", hold], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=clean_env()
    ) as proc:
        assert proc.stdout.readline() == b"\n"
        assert _running(proc.pid)
        proc.kill()
        deadline = time.monotonic() + 10
        while Path(f"/proc/{proc.pid}/environ").exists() and time.monotonic() < deadline:
            try:
                if Path(f"/proc/{proc.pid}/environ").read_bytes():
                    continue
            except OSError:
                pass
            break  # what ci_local reads is empty: from here on it counts as ended
        assert not _running(proc.pid)
