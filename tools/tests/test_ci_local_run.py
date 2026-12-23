# SPDX-License-Identifier: Apache-2.0
"""``tools/ci-local``'s own ``main()`` in a small repository of its own: what it may signal, what
it leaves of a stamp and a BASE checkout, and what it exits with."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_local", ROOT / "tools" / "ci_local.py")
assert spec and spec.loader
ci_local = sys.modules.get("ci_local") or importlib.util.module_from_spec(spec)
if "ci_local" not in sys.modules:
    sys.modules["ci_local"] = ci_local
    spec.loader.exec_module(ci_local)

pytestmark = pytest.mark.skipif(not Path("/proc/self/environ").is_file(), reason="needs /proc")

#: main() of the copy, with the interpreter taken as fit (and BASE's venv too)
DRIVER = """
    import os, signal, sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "repo", "tools"))
    import ci_local
    ci_local.resolve_python = lambda requested: (sys.executable, os.environ.get("FAKE_PROBLEM"))
    ci_local.probe_python = lambda py: {}
    ci_local.venv_problem = lambda probe, root: None
    which = ci_local.shutil.which  # no Go: the small repository has no controller to build
    ci_local.shutil.which = lambda name, *a, **k: None if name == "go" else which(name, *a, **k)
    exec(os.environ.get("DRIVER_SETUP", ""))
    sys.exit(ci_local.guarded())
"""
FILES = {
    ".gitignore": "build/\n__pycache__/\n",
    ".github/workflows/ci.yml": 'TEST_SHARDS: "1"\nKEYORDER_SHARDS: "0"\nCOVERAGE_PARTS: "1"\n',
    "Makefile": "precheck:\n\t@true\n",
    "pyproject.toml": "",
    "constraints/ci-tools.in": "ruff==" + "0.1.0\n",  # BASE's venv installs what BASE pins
    "conftest.py": "def pytest_addoption(parser):\n"
    "    parser.addoption('--suite-times', action='store_true')\n",
    "tests/test_ok.py": "def test_ok():\n    pass\n",
    "tools/coverage_floor.py": "",
    # the job the tests use to do things: STUB runs once, in the step that checks the authors
    "tools/leak_scan.py": "import os, sys\n"
    "if '--check-authors' in sys.argv:\n    exec(os.environ.get('STUB', ''))\n",
}
ONLY = ["--only", "leak-scan-commits"]


def running(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def git(repo: Path, *args: str) -> None:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *who, *args], cwd=repo, check=True, capture_output=True)


class Fake:
    def __init__(self, top: Path, extra: dict[str, str] | None = None) -> None:
        self.top, self.repo = top, top / "repo"
        for name, text in {**FILES, **(extra or {})}.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        for name in ("ci_local.py", "ci_local_report.py"):
            shutil.copyfile(ROOT / "tools" / name, self.repo / "tools" / name)
        (top / "driver.py").write_text(textwrap.dedent(DRIVER))
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "base")
        git(self.repo, "checkout", "-q", "-b", "work")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "change")
        self.stamp = self.repo / "build" / "ci-local" / "stamp.json"

    def argv(self, *args: str) -> list[str]:
        return [sys.executable, str(self.top / "driver.py"), "--workers", "1", *args]

    def env(self, **extra: str) -> dict[str, str]:
        drop = ("PYTEST_", "HNX_CI_LOCAL_STRICT", "HNX_CI_LOCAL_REPORT")
        env = {k: v for k, v in os.environ.items() if not k.startswith(drop)}
        return {**env, "XDG_CACHE_HOME": str(self.top / "cache"), **extra}

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            self.argv(*args),
            env=self.env(**env),
            capture_output=True,
            text=True,
            check=False,
            timeout=240,
        )


# -- what may be signalled ------------------------------------------------------------------------


def test_a_background_child_of_the_calling_shell_is_left_alone(tmp_path):
    fake, pid = Fake(tmp_path), tmp_path / "pid"
    script = f'sleep 60 >/dev/null 2>&1 & echo $! > {pid}; exec "$@"'
    got = subprocess.run(
        ["bash", "-c", script, "bash", *fake.argv(*ONLY)],
        env=fake.env(),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    sleeper = int(pid.read_text())
    try:
        assert "ci-local: INCOMPLETE" in got.stdout, got.stdout + got.stderr
        assert running(sleeper)
    finally:
        if running(sleeper):
            os.kill(sleeper, signal.SIGKILL)


def test_output_through_a_process_substitution_arrives(tmp_path):
    fake, log, done = Fake(tmp_path), tmp_path / "log", tmp_path / "done"
    script = f'exec "$@" > >(cat > {log}; echo > {done})'
    subprocess.run(
        ["bash", "-c", script, "bash", *fake.argv(*ONLY)],
        env=fake.env(),
        check=False,
        timeout=120,
    )
    deadline = time.monotonic() + 10
    while not done.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert done.exists() and "ci-local: INCOMPLETE" in log.read_text()


def test_only_a_process_with_the_mark_is_ended(tmp_path):
    fake, pids = Fake(tmp_path), tmp_path / "pids"
    stub = (
        "import subprocess\n"
        "kids = [subprocess.Popen(['sleep', '60'], start_new_session=True, env=e,\n"
        "    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for e in (None, {})]\n"
        f"open({str(pids)!r}, 'w').write(' '.join(str(k.pid) for k in kids))\n"
    )
    fake.run(*ONLY, STUB=stub)
    inherited, cleaned = (int(p) for p in pids.read_text().split())
    try:
        assert not running(inherited)
        assert running(cleaned)  # not ours to judge: it carries no mark
    finally:
        for pid in (inherited, cleaned):
            if running(pid):
                os.kill(pid, signal.SIGKILL)


def test_a_child_that_ignores_term_is_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_local, "STOP_GRACE", 0.5)
    pid = tmp_path / "pid"
    with pytest.raises(subprocess.TimeoutExpired):
        ci_local.run(["sh", "-c", f"trap '' TERM; echo $$ > {pid}; exec sleep 60"], timeout=2)
    assert not running(int(pid.read_text()))


# -- stop signals ----------------------------------------------------------------------------------


def test_an_ignored_hangup_stays_ignored(tmp_path):
    fake, ready = Fake(tmp_path), tmp_path / "ready"
    stub = f"import time\nopen({str(ready)!r}, 'w').close()\ntime.sleep(3)\n"
    proc = subprocess.Popen(
        fake.argv(*ONLY),
        env=fake.env(STUB=stub, DRIVER_SETUP="signal.signal(signal.SIGHUP, signal.SIG_IGN)"),
        stdout=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 60
    while not ready.exists() and time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.05)
    proc.send_signal(signal.SIGHUP)
    assert proc.wait(timeout=60) == ci_local.EXIT["INCOMPLETE"]


def test_a_stop_during_the_last_cleanup_still_removes_base(tmp_path):
    fake, removed = Fake(tmp_path), tmp_path / "removed"
    setup = (
        "real = ci_local.BaseCheckout.remove\n"
        "def remove(self):\n"
        "    os.kill(os.getpid(), signal.SIGTERM)\n"
        f"    open({str(removed)!r}, 'w').close()\n"
        "    real(self)\n"
        "ci_local.BaseCheckout.remove = remove\n"
    )
    got = fake.run(*ONLY, DRIVER_SETUP=setup)
    assert removed.exists() and got.returncode == 128 + signal.SIGTERM


# -- the stamp -------------------------------------------------------------------------------------


def test_a_run_that_fails_early_leaves_no_older_stamp(tmp_path):
    fake = Fake(tmp_path)
    fake.stamp.parent.mkdir(parents=True)
    fake.stamp.write_text(json.dumps({"verdict": "PASS"}))
    got = fake.run(FAKE_PROBLEM="no ruff")
    assert got.returncode == 1 and not fake.stamp.exists()


@pytest.mark.parametrize(
    "args, stamped",
    [
        ((), True),
        (("--only", "leak-scan-commits"), False),
        (("--skip", "coverage"), False),
        (("--base", "HEAD"), False),
    ],
    ids=["whole", "only", "skip", "narrow base"],
)
def test_only_a_run_of_the_whole_change_writes_a_stamp(tmp_path, args, stamped):
    fake = Fake(tmp_path)
    got = fake.run(*args)
    assert "ci-local: " in got.stdout and "FAIL" not in got.stdout, got.stdout
    assert fake.stamp.exists() is stamped


# -- BASE, and the exit code -----------------------------------------------------------------------

FAILS_AT_BOTH = {"tests/test_host.py": "def test_host():\n    raise OSError('no such device')\n"}


def _uv(top: Path, exit_status: int) -> str:
    """A ``uv`` whose venv is this interpreter; the PATH with it first."""
    uv = top / "bin" / "uv"
    uv.parent.mkdir()
    script = f"""\
        #!{sys.executable}
        import os, sys
        with open({str(top / "uv.log")!r}, "a") as fh:
            print(*sys.argv[1:], file=fh)
        if {exit_status} or sys.argv[1] != "venv":
            sys.exit({exit_status})
        os.makedirs(sys.argv[-1] + "/bin")
        python = sys.argv[-1] + "/bin/python"
        with open(python, "w") as fh:
            fh.write('#!/bin/sh\\nexec {sys.executable} "$@"\\n')
        os.chmod(python, 0o755)
    """
    uv.write_text(textwrap.dedent(script))
    uv.chmod(0o755)
    return f"{uv.parent}{os.pathsep}{os.environ['PATH']}"


def _left_of_base(fake: Fake) -> list[str]:
    cache = fake.top / "cache" / "hnx-ci-local"
    trees = subprocess.run(
        ["git", "worktree", "list"], cwd=fake.repo, capture_output=True, text=True, check=True
    )
    others = trees.stdout.splitlines()[1:]
    return [*others, *(str(p) for p in cache.glob("*"))]


def test_a_failure_base_shares_lets_the_hook_go_and_base_is_removed(tmp_path):
    fake = Fake(tmp_path, FAILS_AT_BOTH)
    path = _uv(tmp_path, 0)
    got = fake.run("--hook", PATH=path)
    assert "HOST tests/test_host.py::test_host" in got.stdout, got.stdout + got.stderr
    assert got.returncode == 0 and _left_of_base(fake) == []
    assert fake.run("--hook", PATH=path, HNX_CI_LOCAL_STRICT="1").returncode != 0
    assert fake.run(PATH=path).returncode != 0


def test_base_s_venv_gets_the_ruff_that_base_pins(tmp_path):
    fake = Fake(tmp_path, FAILS_AT_BOTH)
    pin = fake.repo / "constraints" / "ci-tools.in"
    base, head = pin.read_text().strip(), "ruff==" + "0.2.0"
    pin.write_text(head + "\n")
    git(fake.repo, "commit", "-qam", "head moves ruff")
    fake.run("--hook", PATH=_uv(tmp_path, 0))
    installed = (tmp_path / "uv.log").read_text().split()
    assert base in installed and head not in installed, installed


def test_a_base_that_cannot_be_run_leaves_the_failure(tmp_path):
    fake = Fake(tmp_path, FAILS_AT_BOTH)
    got = fake.run("--hook", PATH=_uv(tmp_path, 1))
    assert "BASE could not be run" in got.stdout, got.stdout + got.stderr
    assert "BASE's venv" in got.stdout, got.stdout  # uv's failure, not something before it
    assert got.returncode == 1 and _left_of_base(fake) == []


@pytest.mark.parametrize(
    "word, ok, strict, code",
    [
        ("PASS", True, False, 0),
        ("PASS-PARTIAL", True, True, 0),
        ("PASS-HOST", True, False, 0),
        ("PASS-HOST", True, True, 4),
        ("INCOMPLETE", True, False, 0),
        ("INCOMPLETE", True, True, 3),
        ("INCOMPLETE", False, False, 3),
        ("FAIL", False, False, 1),
    ],
)
def test_the_hooks_exit_code(word, ok, strict, code):
    assert ci_local.exit_code(word, ok, True, strict) == code
    assert ci_local.exit_code(word, ok, False, strict) == ci_local.EXIT[word]
