#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-local
#   kind: tool
#   purpose: Run, on this host, the CI jobs the pull request's diff selects (precheck, the selected tests with their time budgets, the coverage parts, the key-order rerun, the orchestration conformance) and print one verdict line.
#   owner: maintainers
#   trigger: [manual, script:ci-local-run, script:ci-venv]
#   inputs: --base, --head, the working tree; CI's own selection (tools/test_selection.py and tools/docs_lane.py of the BASE commit); .github/workflows/ci.yml for the shard counts and the required modules
#   outputs: a status line per job, the tail of a failed job's log, logs under build/ci-local/, the failures that are the host's, and the verdict line (PASS, PASS-PARTIAL, PASS-HOST, FAIL or INCOMPLETE, the jobs, the seconds)
#   exit:
#     "0": PASS; with --hook also INCOMPLETE on host skips only and PASS-HOST (both not with HNX_CI_LOCAL_STRICT=1) and PASS-PARTIAL
#     "1": FAIL
#     "3": INCOMPLETE, a selected job could not run here (SKIPPED-job in the verdict)
#     "4": PASS-HOST, what failed also fails at BASE on this host (HOST-job in the verdict)
#     "5": PASS-PARTIAL, a --fast run that left out test files while it could not place a changed path
"""CI-equivalent check before a push: the jobs CI would select for this diff, run here.

CI is no surprise: ``ci.yml`` is in the checkout, and its ``lane`` job decides what a pull request
runs by calling the BASE commit's ``tools/test_selection.py`` (and ``tools/docs_lane.py``).  This
tool makes the same two calls, then runs the same commands:

* ``precheck``: ``make precheck`` against the base;
* ``leak-scan-commits``: the commit step of CI's ``leak-scan`` job (messages, authors, added lines of
  ``BASE..HEAD``: the three ``tools/leak_scan.py`` commands of that step, which precheck does not run);
* ``test``: the suite CI's shards run together (same marker expression, ``HNX_TEST_IGNORE``,
  ``HNX_REQUIRE_*``, ``-n auto --dist loadfile``), inside a loopback-only network namespace as an
  unprivileged user when ``sudo -n`` and ``unshare`` allow it; the time budgets of
  ``tests/suite_policy.py`` are enforced by that same pytest run (a suite over twice its budget fails it).
  In the docs-only lane: the tests that read a documentation file instead;
* ``coverage``: ``tools/coverage_floor.py --part I/N`` for each part the selection touches (the floor
  and the suite budgets, at the coverage run's scale);
* ``keyorder``: ``make test-role-keyorder`` when the selection reruns any role test;
* ``orchestration-conformance``: the controller built and the conformance suite run strict (three
  runner kinds), when this host has Go and ``pidfd`` (Linux).

``--fast`` (what to run before a push; minutes, not the whole suite) keeps ``precheck``,
``leak-scan-commits``, ``test`` and ``coverage``, and narrows the last two
(``tools/test_selection.py``'s ``fast_select``): shared code no longer means everything.  The test
job runs every suite outside ``tests/roles`` and ``tests/modules`` (the repo-wide guards: CI runs
them whole on every change).  In ``tests/modules`` it runs the changed test files, the tests of the
affected roles and modules, and the ones that walk the trees or name no subject.  ``tests/roles``
is most of the suite's time: there a file that runs a playbook runs only when it changed, reads a
changed helper, or names a changed role or module itself.  Coverage runs only the parts whose
tests or units the change touches.  The key-order rerun and the conformance
suite are left to CI, so a ``--fast`` PASS does not promise CI's.  A changed path that is no role,
module, test or document (a plugin, ``ansible.cfg``, ``homelabnext/``) leaves test files out
that may well exercise it: the verdict is then ``PASS-PARTIAL`` and its line says which paths.

**No process is left behind.**  Every child starts in a session of its own with a mark of its
own in its environment (:data:`MARK`).  When it ends, and when the run is stopped (SIGTERM, SIGINT,
SIGHUP, an error), every process carrying that mark is ended (TERM, a bounded wait, KILL) before the
BASE checkout is removed; a detached one inherits the mark (without /proc only the child itself is
ended).  A process without it is never signalled,
so one started with a cleaned environment can be left behind.

**A failure that is the host's.**  When ``test``, ``coverage`` or ``keyorder`` fails, the failed
test files (the failed coverage parts, the over-budget suites) are run again at BASE, on this host,
in a checkout and venv of its own.  A test is ``HOST`` only when it fails at both with the same
message through the same traceback frames (file, function, source line) and the change touches none
of those files.  A test that passes at BASE or is new, a worker crash, and a failure with no
traceback to compare are ``FAIL``.  A suite over its budget is ``HOST`` only when it is over at BASE
too and HEAD took at most ``BUDGET_SLACK`` times as long; both times are printed.  A run whose only
failures are ``HOST`` ends ``PASS-HOST`` (never ``PASS``) and lists them; the hook lets it push (not
with ``HNX_CI_LOCAL_STRICT=1``).  A coverage part whose tests failed was never held to its floor:
``INCOMPLETE``, and the hook refuses.  Anything that cannot be compared (a timeout, a failure that
names no test, a BASE that cannot be run) stays ``FAIL``.

A job this host cannot run is printed ``SKIPPED-<job>`` with the reason, and the verdict is then
``INCOMPLETE``, never ``PASS``.  A budget is wall-clock, so a slower or busier host than CI's can
overrun one that CI keeps: ``HNX_SUITE_BUDGET_SCALE`` (see tests/suite_policy.py) is passed through,
and a FAIL naming a suite budget on a slow host is worth a rerun before it is believed.

The wrapped jobs see this host as a runner would (LL-824): PATH without the operator's home, the
folders installed modules leave on a lab seat hidden, a failing stand-in for an engine a runner has and
this host lacks.  Without ``sudo -n unshare`` none of that happens (``SKIPPED-netns``).

Usage: tools/ci-local [--fast] [--base REV] [--head REV] [--only a,b] [--skip a,b] [--keep-going]
                      [--workers N|auto] [--dry-run] [--hook]
       tools/ci-local --exec -- COMMAND ...   (one command, e.g. pytest on the role tests you changed)
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
#: the pytest plugin that records what failed (beside this file: a BASE checkout may not have it)
RECORDER = Path(__file__).resolve().with_name("ci_local_report.py")
JOBS = (
    "precheck",
    "leak-scan-commits",
    "test",
    "coverage",
    "keyorder",
    "orchestration-conformance",
)
#: the one place that says which ruff CI installs; this file and tools/ci-venv read it from there
RUFF_PIN_FILE = "constraints/ci-tools.in"
VENV_DIR = ".venv-ci"
NO_VENV = "pre-push: no CI venv for this checkout; run tools/ci-venv"
PROBE = (
    "import json,importlib.util as u,subprocess,sys;"
    "r=subprocess.run([sys.executable,'-m','ruff','--version'],capture_output=True,text=True);"
    "import homelabnext;"
    "print(json.dumps({'ruff':r.stdout.strip(),'xdist':u.find_spec('xdist') is not None,"
    "'home':homelabnext.__file__}))"
)
#: skips that are about the host, not about the change: the hook lets a push through on these only
HOST_SKIPS = {"orchestration-conformance", "go-tests", "netns"}
#: what --fast leaves to CI
NOT_FAST = ("keyorder", "orchestration-conformance")
#: the jobs whose failure is compared with BASE
COMPARED = ("test", "coverage", "keyorder")
#: written to the log of a run that was stopped before its end
KILLED = "ci-local: the run was killed"
#: a suite over budget at BASE too is the host's only when HEAD took at most this much longer
BUDGET_SLACK = 1.25
#: what report_env adds to PYTEST_ADDOPTS (tools/ci_local_report.py takes it out again)
OPTION = "-o verbosity_assertions=2 -p ci_local_report"
EXTRAS = "dev,test,lake,mcp,ansible"
#: a job's wall-clock limit, as CI's timeout-minutes: a hung job fails instead of holding the push
TIMEOUTS = {"test": 10800, "keyorder": 7200}
DEFAULT_TIMEOUT = 3600
EXIT = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 3, "PASS-HOST": 4, "PASS-PARTIAL": 5}
#: seconds a child's processes get between TERM and KILL
STOP_GRACE = 10.0
#: the variable whose words say which of this run's children a process comes from
MARK = "HNX_CI_LOCAL_PROCESS"
MARKERS = "not live and not experimental and not static and not perf"
FLOOR_DESELECT = "tools/tests/test_coverage_floor.py::test_this_repo_meets_the_floor"
#: the same wrapper CI puts around the suite: loopback only, an unprivileged user, no_new_privs
NETNS = (
    "ip link set lo up && u=$1 g=$2 && shift 2 && "
    'exec setpriv --no-new-privs --reuid="$u" --regid="$g" --init-groups -- "$@"'
)
#: A lab seat has modules installed on it; a GitHub runner does not (LL-824: tests passed here and failed there).  Under the
#: network wrapper a mount namespace of its own hides these folders (an empty one nobody may read; the host is untouched) ...
SEAT_DIRS = (
    "/etc/hnx*",
    "/etc/homelabnext*",
    "/var/lib/hnx*",
    "/var/lib/homelabnext*",
    "/opt/hnx*",
    "/usr/local/lib/hnx*",
    "/usr/local/lib/homelabnext*",
)
#: ... these become empty, so that what a test expects not to exist below them does not ...
SEAT_PARENTS = ("/usr/local/libexec",)
#: ... a runner has both of these engines, so where the host lacks one a stand-in that fails takes its place
ENGINES = ("docker", "podman")
#: PATH is what the runner's has: nothing from the operator's home
RUNNER_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


@dataclass
class Selection:
    """What CI's lane job decides for this diff."""

    mode: str = "full"
    shards: int = 0
    keyorder_shards: int = 0
    ignore: str = "[]"
    coverage_parts: list[int] = field(default_factory=list)
    docs_only: bool = False
    note: str = ""
    #: a --fast run's changed paths it cannot place, when it leaves test files out, and how many
    unplaced: list[str] = field(default_factory=list)
    unrun: int = 0


@dataclass
class Result:
    job: str
    status: str  # ok | HOST | FAIL | SKIPPED | NOTRUN
    seconds: float = 0.0
    detail: str = ""
    log: Path | None = None


def ci_counts(text: str) -> dict[str, int]:
    """The shard and part counts of the lane job's select step (``KEYORDER_SHARDS: "40"`` ...).

    ``TEST_SHARDS`` is a number there, or an expression over the repository variable
    ``HNX_TEST_SHARDS`` whose default (``|| '48'``) is read instead."""
    out = {}
    for key in ("TEST_SHARDS", "KEYORDER_SHARDS", "COVERAGE_PARTS"):
        m = re.search(rf'^\s*{key}:\s*"(\d+)"', text, re.M)
        if not m and key == "TEST_SHARDS":
            m = re.search(r"HNX_TEST_SHARDS:\s*\$\{\{[^}]*\|\|\s*'(\d+)'", text)
        if not m:
            raise ValueError(f"{key} not found in ci.yml's select step")
        out[key] = int(m.group(1))
    return out


def ci_required_modules(text: str) -> list[str]:
    """``require-modules`` of the test matrix: the extras that must import (else the suite skips)."""
    m = re.search(r'require-modules:\s*"([^"]+)"', text)
    return m.group(1).split(",") if m else []


def parse_selection(out: str, docs_only: bool) -> Selection:
    """The key=value lines test_selection.py writes with --github-output."""
    kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    missing = {"mode", "shards", "keyorder_shards", "ignore", "coverage_parts"} - kv.keys()
    if missing:
        raise ValueError(f"selection output lacks {sorted(missing)}")
    return Selection(
        mode=kv["mode"],
        shards=int(kv["shards"]),
        keyorder_shards=int(kv["keyorder_shards"]),
        ignore=kv["ignore"],
        coverage_parts=[int(p) for p in json.loads(kv["coverage_parts"])],
        docs_only=docs_only,
    )


def full_selection(counts: dict[str, int], note: str) -> Selection:
    """CI's fallback when the selection cannot be made: everything runs."""
    return Selection(
        mode="full",
        shards=counts["TEST_SHARDS"],
        keyorder_shards=counts["KEYORDER_SHARDS"],
        ignore="[]",
        coverage_parts=list(range(1, counts["COVERAGE_PARTS"] + 1)),
        note=note,
    )


def verdict(results: list[Result], seconds: float, fast: bool = False, partial: str = "") -> str:
    """``ci-local: PASS|PASS-PARTIAL|PASS-HOST|FAIL|INCOMPLETE [(fast)] <jobs> <seconds>s``; neither
    a skipped job, a failure that is the host's nor tests left unrun (``partial``, which ends the
    line) is ever a ``PASS``."""
    if any(r.status in ("FAIL", "NOTRUN") for r in results):
        word = "FAIL"
    elif any(r.status == "SKIPPED" for r in results):
        word = "INCOMPLETE"
    elif any(r.status == "HOST" for r in results):
        word = "PASS-HOST"
    elif partial:
        word = "PASS-PARTIAL"
    else:
        word = "PASS"
    parts = []
    for r in results:
        if r.status == "ok":
            parts.append(r.job)
        elif r.status == "FAIL":
            parts.append(f"FAIL-{r.job}")
        elif r.status in ("SKIPPED", "HOST"):
            parts.append(f"{r.status}-{r.job}")
        else:
            parts.append(f"NOTRUN-{r.job}")
    mode = " (fast)" if fast else ""
    tail_note = f"; {partial}" if partial else ""
    return f"ci-local: {word}{mode} {' '.join(parts) or '-'} {seconds:.0f}s{tail_note}"


def partial_note(sel: Selection, shown: int = 4) -> str:
    """The end of the verdict line of a fast run that left test files out, or ""."""
    if not sel.unplaced:
        return ""
    names = ", ".join(sel.unplaced[:shown])
    more = len(sel.unplaced) - shown
    names += f" (+{more} more, listed above)" if more > 0 else ""
    return f"{sel.unrun} test files NOT run; not placed: {names}"


def ruff_pin(root: Path = ROOT) -> str:
    """The ruff version CI installs, from the one ``ruff==`` line of :data:`RUFF_PIN_FILE`.
    No file or no single such line is an error: there is no default."""
    path = root / RUFF_PIN_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"no ruff pin: cannot read {path}: {exc}") from exc
    found = re.findall(r"^ruff==(\d+(?:\.\d+)+)[ \t]*(?:#.*)?$", text, re.M)
    if len(found) != 1:
        raise RuntimeError(
            f"no ruff pin: {path} must hold exactly one line `ruff==X.Y.Z`, it holds {len(found)}"
        )
    return found[0]


def venv_problem(probe: dict | None, root: Path) -> str | None:
    """Why an interpreter is not this checkout's CI python, or None: the pinned ruff, pytest-xdist
    and an editable ``homelabnext`` that lives in this checkout (not another one's)."""
    if probe is None:
        return "the interpreter does not run or cannot import homelabnext"
    try:
        pin = ruff_pin(root)
    except RuntimeError as exc:
        return str(exc)
    if probe.get("ruff") != f"ruff {pin}":
        return f"ruff is {probe.get('ruff') or 'missing'}, CI uses {pin}"
    if not probe.get("xdist"):
        return "pytest-xdist is missing"
    home = Path(str(probe.get("home", ""))).resolve()
    if home != (root.resolve() / "homelabnext" / "__init__.py"):
        return f"homelabnext is imported from {home}, not from this checkout's own source ({root})"
    return None


def probe_python(py: str) -> dict | None:
    try:
        r = run(
            [py, "-c", PROBE], capture_output=True, text=True, check=False, cwd="/", timeout=120
        )
        return json.loads(r.stdout) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def resolve_python(requested: str, root: Path = ROOT) -> tuple[str, str | None]:
    """The interpreter to use: PY / --py, else the checkout's own ``.venv-ci``; and why it fails."""
    py = requested or str(root / VENV_DIR / "bin" / "python")
    if os.sep not in py:  # a bare name: the jobs' PATH is rebuilt from its folder, so it needs one
        py = shutil.which(py) or py
    if not Path(py).is_file():
        return py, f"{py} does not exist"
    return py, venv_problem(probe_python(py), root)


STAMP_MAX_AGE = 12 * 3600


def tree_of(rev: str = "HEAD") -> str:
    return git("rev-parse", f"{rev}^{{tree}}")


def write_stamp(
    path: Path,
    word: str,
    line: str,
    ok: bool,
    base: str,
    host: list[str] | None = None,
    unplaced: list[str] | None = None,
) -> None:
    """What the pre-push hook checks: a verdict for this exact tree, so the hook runs nothing."""
    path.write_text(
        json.dumps(
            {
                "tree": tree_of(),
                "base": base,
                "verdict": word,
                "hook_ok": ok,
                "line": line,
                "host": host or [],
                "unplaced": unplaced or [],
                "at": time.time(),
            }
        )
        + "\n"
    )


def verify_stamp(path: Path, strict: bool) -> tuple[bool, str]:
    """Is there a fresh ci-local verdict for the tree of HEAD that lets the push go?"""
    try:
        stamp = json.loads(path.read_text())
        tree = tree_of()
    except (OSError, ValueError, RuntimeError):
        return False, "no ci-local stamp"
    if stamp.get("tree") != tree:
        return False, "the last ci-local run was for a different tree"
    if time.time() - float(stamp.get("at", 0)) > STAMP_MAX_AGE:
        return False, "the last ci-local run is more than 12 hours old"
    word = stamp.get("verdict")
    if strict and word == "PASS-HOST":
        return False, f"HNX_CI_LOCAL_STRICT=1 refuses PASS-HOST: {stamp.get('line', '')}"
    passed = word in ("PASS", "PASS-PARTIAL", "PASS-HOST")
    if passed or (not strict and stamp.get("hook_ok")):
        listed = [f"  HOST {item}" for item in stamp.get("host", [])]
        listed += [
            f"  NOT PLACED {path} (test files left out)" for path in stamp.get("unplaced", [])
        ]
        return True, "\n".join([str(stamp.get("line", "")), *listed])
    return False, f"the last ci-local run was not a pass: {stamp.get('line', '')}"


def host_notes() -> list[str]:
    """Conditions of this checkout that make tests fail here and not in CI (said before the run)."""
    notes = []
    mask = os.umask(0o022)
    os.umask(mask)
    if mask & 0o022 != 0o022:
        notes.append(
            f"umask {mask:04o}: a checkout made under it has group-writable files and the tests that "
            "assert 644/755 modes fail; make checkouts with umask 022, or `git ls-files -z | xargs -0 chmod g-w`"
        )
    if str(ROOT).startswith("/tmp/"):
        notes.append("this checkout is under /tmp: tools/tests/test_migrate_* refuse to run there")
    return notes


def leak_scan_commands(py: str, base: str, head: str) -> list[str]:
    """The commit step of ci.yml's leak-scan job, for BASE..HEAD (the whole history with no base)."""
    rng = f"{base}..{head}" if base else head
    cmds = [
        f"git log --format=%B {shlex.quote(rng)} | {shlex.quote(py)} tools/leak_scan.py --stdin",
        f"{shlex.quote(py)} tools/leak_scan.py --check-authors {shlex.quote(rng)}",
    ]
    if base:
        cmds.append(f"{shlex.quote(py)} tools/leak_scan.py --history {shlex.quote(rng)}")
    return cmds


def exit_code(word: str, ok: bool, hook: bool, strict: bool) -> int:
    """With ``hook``, 0 also for what lets a push go: PASS-PARTIAL, and unless ``strict`` a
    PASS-HOST or an INCOMPLETE whose skips are all the host's (``ok``)."""
    if hook and (
        word == "PASS-PARTIAL" or (not strict and ok and word in ("PASS-HOST", "INCOMPLETE"))
    ):
        return 0
    return EXIT[word]


def hook_allows(results: list[Result]) -> bool:
    """The hook lets an INCOMPLETE push go only when every skip is about the host's abilities."""
    return all(r.job in HOST_SKIPS for r in results if r.status == "SKIPPED")


_stop = {"held": False, "asked": 0}


def carries(pid: int, mark: str) -> bool:
    """Whether a process's environment holds ``mark``; False when it cannot be read."""
    try:
        environ = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    name = f"{MARK}=".encode()
    return any(
        entry.startswith(name) and mark.encode() in entry[len(name) :].split()
        for entry in environ.split(b"\0")
    )


def marked(mark: str) -> list[int]:
    return [int(p.name) for p in Path("/proc").glob("[0-9]*") if carries(int(p.name), mark)]


@contextlib.contextmanager
def deferred_stop():
    """Hold a stop request until the block is done: it starts or ends processes."""
    outer, _stop["held"] = _stop["held"], True
    try:
        yield
    finally:
        _stop["held"] = outer
        if not outer and _stop["asked"]:
            signum, _stop["asked"] = _stop["asked"], 0
            raise SystemExit(128 + signum)


def end_tree(proc: subprocess.Popen) -> None:
    """End a child and every process that carries its mark: TERM, a bounded wait, KILL.  A stop
    request waits until that is done."""
    mark = proc.hnx_mark  # type: ignore[attr-defined]
    with deferred_stop():
        for signum in (signal.SIGTERM, signal.SIGKILL):
            if proc.poll() is not None and not marked(mark):
                return
            # the child itself is ours by its handle (sudo's environment cannot be read)
            proc.send_signal(signum)
            for pid in marked(mark):
                if carries(pid, mark):  # read again: the number may be another process's by now
                    with contextlib.suppress(OSError):
                        os.kill(pid, signum)
            deadline = time.monotonic() + STOP_GRACE
            while time.monotonic() < deadline and (proc.poll() is None or marked(mark)):
                time.sleep(0.05)
        left = marked(mark)
        if left or proc.poll() is None:
            print(f"ci-local: NOTE processes still alive after KILL: {left or proc.pid}")


def spawn(argv: list[str], *, env: dict[str, str] | None = None, **kwargs) -> subprocess.Popen:
    """Popen in a session and with a mark of its own.  A stop request that arrives meanwhile is
    honoured once the child is known, so none is left between its start and the caller's ``try``."""
    mark = secrets.token_hex(8)
    env = dict(os.environ if env is None else env)
    env[MARK] = f"{env.get(MARK, '')} {mark}".strip()  # an outer run's mark stays
    if argv[:3] == ["sudo", "-n", "env"]:  # sudo drops the environment: env sets it again
        argv = [*argv[:3], f"{MARK}={env[MARK]}", *argv[3:]]
    proc = None
    try:
        with deferred_stop():
            proc = subprocess.Popen(argv, env=env, start_new_session=True, **kwargs)
            proc.hnx_mark = mark  # type: ignore[attr-defined]
    except SystemExit:
        if proc is not None:
            end_tree(proc)
        raise
    return proc


def run(
    argv: list[str],
    *,
    input: str | bytes | None = None,
    timeout: float | None = None,
    capture_output: bool = False,
    check: bool = False,
    **kwargs,
) -> subprocess.CompletedProcess:
    """``subprocess.run`` whose child leaves no process behind, however this call ends."""
    if capture_output:
        kwargs["stdout"] = kwargs["stderr"] = subprocess.PIPE
    if input is not None:
        kwargs["stdin"] = subprocess.PIPE
    proc = spawn(argv, **kwargs)
    try:
        out, err = proc.communicate(input, timeout=timeout)
    finally:
        end_tree(proc)
    if check and proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, argv, out, err)
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def git(*args: str, cwd: Path = ROOT, check: bool = True) -> str:
    r = run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def holds_head(base: str) -> bool:
    """Whether ``base`` has every commit of the checkout and the checkout has nothing uncommitted:
    what fails there is then no evidence about the host."""
    r = run(["git", "merge-base", "--is-ancestor", "HEAD", base], cwd=ROOT, capture_output=True)
    return r.returncode == 0 and not git("status", "--porcelain", "--untracked-files=no")


def narrows_the_push(base: str, head: str) -> str:
    """Why a run with this ``--base`` and ``--head`` does not speak for what is pushed, or ""."""
    if head != git("rev-parse", "HEAD"):
        return "--head is not the checked-out commit"
    usual = default_base()
    if not base or not usual:
        return ""
    r = run(["git", "merge-base", "--is-ancestor", base, usual], cwd=ROOT, capture_output=True)
    return "" if r.returncode == 0 else "--base leaves commits of this branch out"


def default_base() -> str:
    for ref in ("origin/main", "main"):
        r = run(["git", "merge-base", ref, "HEAD"], cwd=ROOT, capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return ""


def select(base: str, head: str, workdir: Path, counts: dict[str, int]) -> Selection:
    """Call the BASE commit's selection and docs-lane tools exactly as ci.yml's lane job does."""
    if not base:
        return full_selection(counts, "no base (no origin/main): everything runs")
    judge = workdir / "judge"
    shutil.rmtree(judge, ignore_errors=True)
    (judge / "tools").mkdir(parents=True)
    paths = ["tools/test_selection.py", "tools/docs_lane.py"]
    have = run(
        ["git", "cat-file", "-e", f"{base}:tools/test_selection.py"], cwd=ROOT, capture_output=True
    )
    if have.returncode != 0:
        return full_selection(counts, "the base has no tools/test_selection.py: everything runs")
    tar = run(["git", "archive", base, *paths], cwd=ROOT, capture_output=True, check=False)
    untar = run(["tar", "-x", "-C", str(judge)], input=tar.stdout, capture_output=True, check=False)
    if tar.returncode != 0 or untar.returncode != 0:
        return full_selection(counts, "could not read the base's selection tools: everything runs")
    common = [
        "--repo",
        str(ROOT),
        "--event",
        "pull_request",
        "--base",
        base,
        "--head",
        head,
        "--labels",
        "",
    ]
    docs_only = False
    docs_tool = judge / "tools" / "docs_lane.py"
    if docs_tool.is_file():
        r = run(
            [sys.executable, "-I", str(docs_tool), *common],
            capture_output=True,
            text=True,
            check=False,
        )
        docs_only = r.returncode == 0 and r.stdout.strip() == "docs_only=true"
    out = workdir / "selection.txt"
    out.unlink(missing_ok=True)
    tool = judge / "tools" / "test_selection.py"
    r = run(
        [
            sys.executable,
            "-I",
            str(tool),
            *common,
            "--shards",
            str(counts["TEST_SHARDS"]),
            "--keyorder-shards",
            str(counts["KEYORDER_SHARDS"]),
            "--coverage-parts",
            str(counts["COVERAGE_PARTS"]),
            "--github-output",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        if r.returncode != 0:
            raise ValueError(f"test_selection.py exited {r.returncode}: {r.stderr.strip()[-200:]}")
        sel = parse_selection(out.read_text(), docs_only)
        sel.note = r.stdout.strip()
        return sel
    except (OSError, ValueError) as exc:
        sel = full_selection(counts, f"the selection failed ({exc}): everything runs")
        sel.docs_only = False
        return sel


def seat_dirs(keep: list[str], dirs=SEAT_DIRS, parents=SEAT_PARENTS) -> tuple[list[str], list[str]]:
    """``(folders to make unreadable, folders to empty)`` among those this host has; one that holds
    something the run needs (``keep``: the checkout, the interpreter) is left alone."""

    def wanted(patterns) -> list[str]:
        found = (d for pat in patterns for d in glob.glob(pat) if os.path.isdir(d))
        return sorted(d for d in found if not any(Path(k).is_relative_to(d) for k in keep))

    return wanted(dirs), wanted(parents)


def engine_stand_ins(shims: Path, bindir: str = "/usr/bin") -> list[str]:
    """Write a failing stand-in for each engine ``bindir`` lacks; the names written."""
    missing = [e for e in ENGINES if not os.path.exists(os.path.join(bindir, e))]
    shutil.rmtree(shims, ignore_errors=True)
    shims.mkdir(parents=True)
    for name in missing:
        shim = shims / name
        shim.write_text(
            "#!/bin/sh\n"
            f'echo "{name}: a stand-in (ci-local): a GitHub runner has a real {name}, fake it in the test" >&2\n'
            "exit 125\n"
        )
        shim.chmod(0o755)
    return missing


def mask_script(
    dirs: list[str], parents: list[str], shims: Path | None, bindir: str = "/usr/bin"
) -> str:
    """Shell that hides them; run as root inside a mount namespace of its own (never outside one)."""
    lines = [f"mount -t tmpfs -o mode=000 none {shlex.quote(d)} && " for d in dirs]
    lines += [f"mount -t tmpfs -o mode=755 none {shlex.quote(d)} && " for d in parents]
    if shims is not None:
        # bindir on top: the merged folder keeps its owner and mode (the stand-ins are only names it lacks)
        layers = shlex.quote(f"lowerdir={bindir}:{shims}")
        lines.append(f"mount -t overlay -o {layers} overlay {shlex.quote(bindir)} && ")
    return "".join(lines)


class Host:
    """What this host can do: the interpreter's extras, a network namespace, Go, pidfd."""

    def __init__(self, py: str) -> None:
        self.py = py
        self.netns = self._probe_netns()
        self.go = shutil.which("go")
        self.mask = ""  # filled by hide_the_seat()
        self.stand_ins: list[str] = []  # the engines this host lacks; also filled there

    def hide_the_seat(self, workdir: Path) -> str:
        """Prepare what makes this host look like a runner to the wrapped jobs; says what it hides."""
        keep = [str(ROOT), self.py, os.path.realpath(self.py), os.environ.get("TMPDIR", "/tmp")]
        dirs, parents = seat_dirs(keep)
        missing = self.stand_ins = engine_stand_ins(workdir / "runner-shims")
        self.mask = mask_script(dirs, parents, workdir / "runner-shims" if missing else None)
        hidden = ", ".join(dirs + parents) or "none here"
        return f"tests run as on a runner: hidden seat folders: {hidden}" + (
            f"; failing stand-ins for {', '.join(missing)}" if missing else ""
        )

    def runner_path(self, venv: str = "") -> str:
        """What a runner's PATH holds, after the interpreter's folder (or BASE's ``venv``) and Go."""
        first = str(Path(venv) / "bin") if venv else str(Path(self.py).parent)
        tools = [first, *([str(Path(self.go).parent)] if self.go else [])]
        return os.pathsep.join(dict.fromkeys([*tools, *RUNNER_PATH]))

    @staticmethod
    def _probe_netns() -> bool:
        if not (shutil.which("sudo") and shutil.which("unshare") and shutil.which("setpriv")):
            return False
        r = run(
            ["sudo", "-n", "unshare", "--net", "--mount", "--", "true"],
            capture_output=True,
            check=False,
        )
        return r.returncode == 0

    def missing_modules(self, modules: list[str]) -> list[str]:
        code = (
            "import importlib.util,sys;"
            "print(' '.join(m for m in sys.argv[1:] if importlib.util.find_spec(m) is None))"
        )
        try:
            r = run([self.py, "-c", code, *modules], capture_output=True, text=True, check=False)
        except OSError:
            return list(modules)
        return r.stdout.split() if r.returncode == 0 else list(modules)

    @staticmethod
    def pidfd() -> bool:
        return sys.platform.startswith("linux") and hasattr(os, "pidfd_open")

    def wrap(self, cmd: list[str], env: dict[str, str], netns: bool) -> tuple[list[str], dict]:
        """The command CI would run: under the namespace wrapper when asked and possible."""
        if not (netns and self.netns):
            return cmd, {**os.environ, **env}
        keep = {
            "HOME": os.environ.get("HOME", ""),
            "USER": os.environ.get("USER", ""),
            "LOGNAME": os.environ.get("LOGNAME", ""),
            **env,
            # last: HEAD and BASE must run with the same PATH, or a failure there differs from here
            "PATH": self.runner_path(env.get("VIRTUAL_ENV", "")),
        }
        if self.stand_ins:  # a test that asks for the real engine is skipped here and runs on CI (suite_policy.require_tool)
            keep["HNX_STAND_IN_TOOLS"] = ",".join(self.stand_ins)
        argv = ["sudo", "-n", "env", *(f"{k}={v}" for k, v in keep.items())]
        argv += [
            "unshare",
            "--net",
            "--mount",
            "--",
            "sh",
            "-c",
            self.mask + NETNS,
            "sh",
            str(os.getuid()),
        ]
        argv += [str(os.getgid()), *cmd]
        return argv, dict(os.environ)


def run_job(
    host: Host,
    job: str,
    cmd: list[str],
    log: Path,
    env: dict[str, str],
    netns: bool = False,
    cwd: Path = ROOT,
) -> Result:
    argv, full_env = host.wrap(cmd, env, netns)
    started = time.monotonic()
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w") as fh:
        fh.write(f"$ {' '.join(cmd)}\n")
        fh.flush()
        limit = TIMEOUTS.get(job, DEFAULT_TIMEOUT)
        try:
            rc = run(
                argv,
                cwd=cwd,
                env=full_env,
                stdout=fh,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=limit,
            ).returncode
            note = f"exit {rc}"
        except subprocess.TimeoutExpired:
            rc, note = 1, f"timed out after {limit}s"
            fh.write(f"\n{KILLED}\n")
        except OSError as exc:
            rc, note = 1, f"could not start: {exc}"
    secs = time.monotonic() - started
    return Result(job, "ok" if rc == 0 else "FAIL", secs, note, log)


def tail(path: Path | None, n: int = 40) -> str:
    if path is None or not path.is_file():
        return ""
    return "\n".join(path.read_text(errors="replace").splitlines()[-n:])


def tightest_budgets(log: Path | None, n: int = 3) -> list[str]:
    """The suites closest to their budget in a ``--suite-times`` table (secs / budget  suite)."""
    if log is None or not log.is_file():
        return []
    rows = []
    for m in re.finditer(
        r"^\s*([\d.]+)s / +([\d.]+)s  (\S+)", log.read_text(errors="replace"), re.M
    ):
        used, budget = float(m[1]), float(m[2])
        if budget:
            rows.append((used / budget, f"{m[3]} {used:.0f}s/{budget:.0f}s"))
    return [f"{ratio * 100:.0f}% {txt}" for ratio, txt in sorted(rows, reverse=True)[:n]]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--base",
        default="",
        help="the commit to compare with (default: merge base with origin/main)",
    )
    ap.add_argument("--head", default="HEAD")
    ap.add_argument(
        "--fast",
        action="store_true",
        help="before a push: the guard suites and the change's own tests, not the whole suite",
    )
    ap.add_argument("--only", default="", help=f"comma-separated subset of {','.join(JOBS)}")
    ap.add_argument(
        "--skip",
        default="",
        help="jobs to leave out; they print SKIPPED-<job> and the verdict is INCOMPLETE",
    )
    ap.add_argument(
        "--keep-going", action="store_true", help="run the remaining jobs after a failure"
    )
    ap.add_argument("--workers", default="auto", help="pytest-xdist workers (default: one per CPU)")
    ap.add_argument(
        "--coverage-parallel",
        type=int,
        default=0,
        help="coverage parts at once (default: one per 8 CPUs)",
    )
    ap.add_argument(
        "--check-venv",
        action="store_true",
        help="check the interpreter (see tools/ci-venv) and exit",
    )
    ap.add_argument(
        "--ruff-pin",
        action="store_true",
        help=f"print the ruff version CI installs (from {RUFF_PIN_FILE}) and exit",
    )
    ap.add_argument(
        "--exec",
        dest="run_one",
        action="store_true",
        help="`--exec -- COMMAND ...` (the last option): run the command as the test jobs run: no network, runner PATH, seat folders hidden",
    )
    ap.add_argument(
        "--verify-stamp",
        action="store_true",
        help="the pre-push hook: pass only on a fresh ci-local verdict for this tree (runs nothing)",
    )
    ap.add_argument(
        "--dry-run", action="store_true", help="print the selection and the plan, run nothing"
    )
    ap.add_argument(
        "--hook",
        action="store_true",
        help="exit 0 also for what lets a push go (see the exit codes; HNX_CI_LOCAL_STRICT=1 narrows it)",
    )
    ap.add_argument(
        "--py",
        default=os.environ.get("PY", ""),
        help=f"the interpreter (default: ./{VENV_DIR}, made by tools/ci-venv)",
    )
    argv = sys.argv[1:] if argv is None else argv
    command: list[str] = []
    if "--exec" in argv:  # what follows it is the command, options and all: argparse never sees it
        i = argv.index("--exec")
        argv, command = argv[: i + 1], argv[i + 1 :]
        command = command[1:] if command[:1] == ["--"] else command
    args = ap.parse_args(argv)

    started = time.monotonic()
    if args.ruff_pin:
        try:
            print(ruff_pin())
        except RuntimeError as exc:
            print(exc, file=sys.stderr)
            return 1
        return 0
    if args.verify_stamp:
        stamp = ROOT / "build" / "ci-local" / "stamp.json"
        ok, why = verify_stamp(stamp, os.environ.get("HNX_CI_LOCAL_STRICT") == "1")
        if ok:
            print(f"pre-push: ci-local verdict found for this tree: {why}")
            return 0
        print(
            f"pre-push: {why}; run tools/ci-local --fast first (the push waits on nothing), then push"
        )
        return 1
    stamp = ROOT / "build" / "ci-local" / "stamp.json"
    if not args.check_venv and not args.dry_run:
        stamp.unlink(missing_ok=True)  # a run that fails or is stopped leaves no older pass
    for note in host_notes():
        print(f"ci-local: NOTE {note}")
    py, problem = resolve_python(args.py)
    if args.check_venv:
        print(problem or f"ok: {py}")
        return 1 if problem else 0
    if args.run_one:
        if not Path(py).is_file():
            print(f"{NO_VENV} ({problem})")
            return EXIT["FAIL"]
        # not held to the editable install: PYTHONPATH names this checkout, so a shared venv serves a worktree
        workdir = ROOT / "build" / "ci-local"
        workdir.mkdir(parents=True, exist_ok=True)
        return run_one(Host(py), command, workdir)
    if problem and not args.dry_run:
        print(f"{NO_VENV} ({problem})")
        print("ci-local: FAIL no-ci-venv 0s")
        return EXIT["FAIL"]
    args.py = py
    # make's recipes say `python`: the CI venv's bin directory leads the PATH of every job
    # and CI's runner PATH has the sbin directories (sysctl, ip): a Debian user's does not
    sbin = [d for d in ("/usr/sbin", "/sbin") if d not in os.environ["PATH"].split(os.pathsep)]
    os.environ["PATH"] = os.pathsep.join([str(Path(py).parent), os.environ["PATH"], *sbin])
    os.environ["VIRTUAL_ENV"] = str(Path(py).parent.parent)
    workdir = ROOT / "build" / "ci-local"
    workdir.mkdir(parents=True, exist_ok=True)
    ci_text = CI.read_text()
    counts = ci_counts(ci_text)
    base = args.base or default_base()
    head = git("rev-parse", args.head)
    sel = select(base, head, workdir, counts)
    if args.fast:
        sel = fast_selection(sel, base, head, counts["COVERAGE_PARTS"])
    print(
        f"ci-local: base {base[:12] or 'none'} head {head[:12]}  mode={sel.mode} docs_only={sel.docs_only}"
    )
    if sel.note:
        print(f"ci-local: {sel.note.splitlines()[0] if sel.note else ''}")
    partial = partial_note(sel)
    ignore_n = len(json.loads(sel.ignore))
    print(
        f"ci-local: selection: {ignore_n} test files left out, key-order shards {sel.keyorder_shards}, "
        f"coverage parts {sel.coverage_parts or 'none'}"
    )
    if partial:
        print(f"ci-local: {sel.unrun} test files will NOT run; changed paths not placed:")
        for path in sel.unplaced:
            print(f"  NOT PLACED {path}")

    whole = not args.only and not args.skip and not args.dry_run
    wanted = [j for j in (args.only.split(",") if args.only else JOBS) if j]
    bad = [j for j in wanted + args.skip.split(",") if j and j not in JOBS]
    if bad:
        ap.error(f"unknown job(s) {bad}; jobs are {', '.join(JOBS)}")
    skipped_by_user = {j for j in args.skip.split(",") if j} | (set(JOBS) - set(wanted))
    host = Host(args.py)
    if host.netns and not args.dry_run:
        print(f"ci-local: {host.hide_the_seat(workdir)}")
    req_modules = ci_required_modules(ci_text)
    results: list[Result] = []
    stop = False

    def skip(job: str, why: str) -> Result:
        print(f"  SKIPPED-{job}: {why}")
        return Result(job, "SKIPPED", detail=why)

    env_base = {"HNX_TEST_IGNORE": sel.ignore, "HNX_REQUIRE_TOOLS": "ansible-playbook"}
    controller_bin = workdir / "controller"
    missing = host.missing_modules(req_modules) if req_modules else []
    go_ready = bool(host.go) and (ROOT / "orchestrator" / "go.mod").is_file()
    go_error = ""
    if go_ready and not args.dry_run:
        go_error = build_controller(ROOT, controller_bin)
        if go_error:
            print(f"  go build of the controller failed: {go_error}")
    # Go is on this host: CI requires the Go tests, so they must run, and a broken build is a FAIL
    test_env = {**env_base, "HNX_REQUIRE_MODULES": ",".join(req_modules)}
    if host.go:
        test_env["HNX_REQUIRE_GO"] = "1"
    if go_ready and not go_error:
        test_env["HNX_CONTROLLER_BIN"] = str(controller_bin)
    extras: list[str] = []
    if not host.go:
        extras.append("go-tests")
    env_precheck = {"BASE": base}
    dirty = git("status", "--porcelain", "--untracked-files=no", check=False)

    if args.dry_run:
        for job in JOBS:
            what = "skipped by request" if job in skipped_by_user else "would run"
            if args.fast and job in NOT_FAST:
                what = "not part of --fast"
            print(f"  {job}: {what}")
        print(
            f"ci-local: INCOMPLETE dry-run 0s (host: netns={host.netns} go={bool(host.go)} missing modules={missing})"
        )
        return 0 if args.hook else EXIT["INCOMPLETE"]

    record = report_env(workdir)
    checkout = BaseCheckout(base)
    hosts: list[str] = []
    try:
        for job in JOBS:
            if args.fast and job in NOT_FAST:
                print(f"  {job}: not part of --fast, CI runs it")
                continue
            if stop:
                results.append(Result(job, "NOTRUN"))
                continue
            if job in skipped_by_user:
                results.append(skip(job, "left out by --only/--skip"))
                continue
            log = workdir / f"{job}.log"
            failed_parts: list[int] = []
            if job == "precheck":
                if not base:
                    res = skip(job, "no base (no origin/main): the ratchets would not run")
                else:
                    res = run_job(
                        host, job, ["make", "precheck", f"PY={args.py}"], log, env_precheck
                    )
            elif job == "leak-scan-commits":
                script = "set -o pipefail; " + " && ".join(leak_scan_commands(args.py, base, head))
                res = run_job(host, job, ["bash", "-c", script], log, {})
            elif job == "test":
                if missing:
                    res = skip(
                        job,
                        f"the interpreter lacks {','.join(missing)} (CI installs the extras test,lake,mcp,ansible)",
                    )
                else:
                    cmd = pytest_command(args.py, job, sel.docs_only, args.workers)
                    env = {**test_env, **record}
                    env["HNX_CI_LOCAL_REPORT"] = str(fresh_dir(workdir / f"report-{job}"))
                    res = run_job(host, job, cmd, log, env, netns=True)
                    if res.status == "ok":
                        tight = tightest_budgets(log)
                        res.detail = "tightest budgets: " + "; ".join(tight) if tight else ""
            elif job == "coverage":
                parts = [] if sel.docs_only else sel.coverage_parts
                if not parts:
                    print("  coverage: no part selected")
                    continue
                n = counts["COVERAGE_PARTS"]
                par = args.coverage_parallel or max(1, (os.cpu_count() or 1) // 8)
                res, failed_parts = run_coverage(args.py, parts, n, par, workdir, record)
            elif job == "keyorder":
                if sel.docs_only or sel.keyorder_shards == 0:
                    print("  keyorder: no role test selected")
                    continue
                if missing:
                    res = skip(job, f"the interpreter lacks {','.join(missing)}")
                else:
                    env = {**test_env, **record}
                    env["HNX_CI_LOCAL_REPORT"] = str(fresh_dir(workdir / f"report-{job}"))
                    cmd = pytest_command(args.py, job, False, args.workers)
                    res = run_job(host, job, [*cmd, "tests/roles"], log, env, netns=True)
            else:  # orchestration-conformance
                if sel.docs_only:
                    print("  orchestration-conformance: docs-only lane, not run by CI either")
                    continue
                if go_error:
                    res = Result(job, "FAIL", 0.0, f"the controller does not build: {go_error}")
                elif not go_ready:
                    res = skip(job, "no Go toolchain")
                elif not host.pidfd():
                    res = skip(job, f"needs Linux pidfd, not {sys.platform}")
                else:
                    res = run_conformance(host, args.py, controller_bin, workdir)
            line = f"  {res.job}: {res.status} {res.seconds:.0f}s {res.detail}".rstrip()
            if res.status != "SKIPPED":
                print(line)
            if res.status == "FAIL":
                print(f"--- last lines of {res.log} ---\n{tail(res.log)}\n---")
                if job in COMPARED:
                    began = time.monotonic()
                    found = against_base(
                        host, res, checkout, sel, args.workers, workdir, test_env, record,
                        failed_parts, counts["COVERAGE_PARTS"],
                    )  # fmt: skip
                    hosts += found
                    res.seconds += time.monotonic() - began
                stop = res.status == "FAIL" and not args.keep_going
            results.append(res)
            if job == "coverage" and res.status == "HOST":
                results.append(
                    skip(
                        "coverage-floor",
                        f"the tests of part(s) {','.join(map(str, failed_parts))} failed here, so "
                        "their floor was not evaluated (and a part stops at its first failing group)",
                    )
                )
    finally:
        with deferred_stop():  # a stop request waits for the removal
            checkout.remove()
    # again at the end: a file edited while the jobs ran was tested in its edited form
    dirty = dirty or git("status", "--porcelain", "--untracked-files=no", check=False)
    if dirty:
        results.append(
            skip("clean-tree", "uncommitted changes: what ran is not the commit that is pushed")
        )
    if not host.netns and any(
        r.job in ("test", "keyorder", "orchestration-conformance") and r.status == "ok"
        for r in results
    ):
        results.append(
            skip("netns", "sudo -n unshare --net is not available: the suite ran with the network")
        )
    for extra in extras:
        results.append(
            skip(extra, "no Go toolchain: tests that need Go skip here, CI requires them")
        )
    if hosts:
        print(f"ci-local: {len(hosts)} failure(s) of this host, not of the change (same at BASE):")
        for item in hosts:
            print(f"  HOST {item}")
    if partial:
        print(f"ci-local: {sel.unrun} test files were NOT run; changed paths not placed:")
        for path in sel.unplaced:
            print(f"  NOT PLACED {path}")
    line = verdict(results, time.monotonic() - started, args.fast, partial)
    print(line)
    word = line.split()[1]
    ok = word in ("PASS", "PASS-PARTIAL", "PASS-HOST") or (
        word == "INCOMPLETE" and hook_allows(results)
    )
    narrowed = narrows_the_push(args.base, head)
    if whole and narrowed:
        print(f"ci-local: no stamp for the hook: {narrowed}")
    elif whole:
        write_stamp(stamp, word, line, ok, base, hosts, sel.unplaced)
    if word == "INCOMPLETE":
        print(
            "ci-local: INCOMPLETE is not PASS: say so in the report, and run the missing jobs on a Linux seat (docs/ci-local.md)"
        )
    return exit_code(word, ok, args.hook, os.environ.get("HNX_CI_LOCAL_STRICT") == "1")


def run_one(host: Host, command: list[str], workdir: Path) -> int:
    """``--exec``: one command as a test job would run it, or not at all."""
    if not command or not host.netns:
        print(
            f"ci-local: not run: {'no command' if not command else 'sudo -n unshare is not available'}"
        )
        return EXIT["INCOMPLETE"]
    print(f"ci-local: {host.hide_the_seat(workdir)}", flush=True)
    argv, env = host.wrap(command, {"PYTHONPATH": str(ROOT)}, True)
    return run(argv, cwd=ROOT, env=env, check=False).returncode


def against_base(
    host: Host,
    res: Result,
    checkout: BaseCheckout,
    sel: Selection,
    workers: str,
    workdir: Path,
    test_env: dict[str, str],
    record: dict[str, str],
    failed_parts: list[int],
    part_count: int,
) -> list[str]:
    """Run what a failed job failed on again at BASE.  Sets ``res.status`` to ``HOST`` when every
    failure is the host's, and returns those; prints the ones that are the change's."""
    job = res.job
    keys = [f"coverage-{p}" for p in failed_parts] if job == "coverage" else [job]
    heads = {k: read_outcome(workdir / f"report-{k}", workdir / f"{k}.log") for k in keys}
    unnamed = [k for k, o in heads.items() if not o.comparable]
    if unnamed or not heads:
        print(
            f"  {job}: not compared with BASE: {', '.join(unnamed)} names no failed test or did not "
            "run to the end (a timeout, a crash, or a coverage floor not met)"
        )
        return []
    hosts: list[str] = []
    real: list[str] = []
    try:
        changed = frozenset(git("diff", "--no-renames", "--name-only", checkout.base).splitlines())
        root = checkout.ready()
        print(f"  {job}: running what failed again at BASE ({checkout.base[:12]}) ...", flush=True)
        for key, head in heads.items():
            log = workdir / f"base-{key}.log"
            report = workdir / f"report-base-{key}"
            if job == "coverage":
                part = int(key.rsplit("-", 1)[1])
                baselogs = fresh_dir(workdir / "base-coverage")
                run_coverage(
                    checkout.python, [part], part_count, 1, baselogs,
                    {**record, **checkout.env()}, cwd=root,
                )  # fmt: skip
                base = read_outcome(baselogs / f"report-{key}", baselogs / f"{key}.log")
            else:
                targets = rerun_targets(head, root)
                fresh_dir(report)
                base = Outcome()
                if targets:
                    env = {**test_env, **record, **checkout.env()}
                    env["HNX_CI_LOCAL_REPORT"] = str(report)
                    env.pop("HNX_CONTROLLER_BIN", None)
                    if "HNX_REQUIRE_GO" in env:
                        controller = workdir / "controller-base"
                        if not build_controller(root, controller):
                            env["HNX_CONTROLLER_BIN"] = str(controller)
                    cmd = pytest_command(checkout.python, job, sel.docs_only, workers)
                    run_job(host, job, [*cmd, *targets], log, env, netns=True, cwd=root)
                    base = read_outcome(report, log)
            found = compare(head, base, [ROOT, root], changed)
            hosts += found[0]
            real += found[1]
    except (OSError, RuntimeError) as exc:
        print(f"  {job}: BASE could not be run, so every failure counts: {exc}")
        return []
    for item in real:
        print(f"  FAIL {item}")
    if not real:
        res.status = "HOST"
        res.detail = f"{len(hosts)} failure(s), all the same at BASE"
        print(f"  {job}: HOST {res.detail}")
    return hosts


def run_coverage(
    py: str,
    parts: list[int],
    n: int,
    par: int,
    workdir: Path,
    env: dict[str, str],
    cwd: Path = ROOT,
) -> tuple[Result, list[int]]:
    """The coverage parts, ``par`` at a time (each is its own pytest), and the ones that failed.
    Part I records its failures under ``workdir/report-coverage-I``.  A part that was killed (the
    time limit, a signal) says so at the end of its log."""
    started = time.monotonic()
    procs: list[tuple[int, subprocess.Popen, object]] = []
    failed: list[int] = []

    def reap() -> None:
        part, proc, fh = procs[0]  # stays in the list until it has ended: a stop must find it
        try:
            proc.wait(timeout=DEFAULT_TIMEOUT)
        except subprocess.TimeoutExpired:
            end_tree(proc)
        if proc.returncode < 0:
            fh.write(f"\n{KILLED}\n")  # type: ignore[attr-defined]
        end_tree(proc)  # what it left running
        procs.pop(0)
        fh.close()  # type: ignore[attr-defined]
        if proc.returncode != 0:
            failed.append(part)

    try:
        for part in parts:
            while len(procs) >= par:
                reap()
            log = workdir / f"coverage-{part}.log"
            fh = log.open("w")
            report = fresh_dir(workdir / f"report-coverage-{part}")
            proc = spawn(
                [py, "tools/coverage_floor.py", "--part", f"{part}/{n}"],
                cwd=cwd,
                env={**os.environ, **env, "HNX_CI_LOCAL_REPORT": str(report)},
                stdout=fh,
                stderr=subprocess.STDOUT,
            )
            procs.append((part, proc, fh))
        while procs:
            reap()
    finally:
        with deferred_stop():
            for _, proc, fh in procs:  # interrupted: leave no part running
                end_tree(proc)
                fh.close()  # type: ignore[attr-defined]
    secs = time.monotonic() - started
    failed.sort()
    if failed:
        nums = ",".join(map(str, failed))
        log = workdir / f"coverage-{failed[0]}.log"
        return Result("coverage", "FAIL", secs, f"parts failed: {nums}", log), failed
    return Result("coverage", "ok", secs, f"parts {','.join(map(str, parts))}", None), []


def fresh_dir(path: Path) -> Path:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


@dataclass
class Outcome:
    """What the pytest session(s) behind a job failed on."""

    failed: dict[str, str] = field(default_factory=dict)  # node id -> first message line
    over: dict[str, tuple[float, float]] = field(default_factory=dict)  # suite -> (secs, budget)
    times: dict[str, float] = field(default_factory=dict)  # suite -> secs
    exits: list[int] = field(default_factory=list)
    #: why the run failed beyond any test (:data:`SESSION_FAILURES`), or was cut off
    session: list[str] = field(default_factory=list)
    where: dict[str, list] = field(default_factory=dict)  # node id -> [file, function, source]

    @property
    def comparable(self) -> bool:
        """Every session ran to its end and something it failed on is named."""
        ran = bool(self.exits) and all(e in (0, 1) for e in self.exits)
        return ran and not self.session and bool(self.failed or self.over)


OVER = re.compile(r"^(\S.*?): ([\d.]+)s > budget ([\d.]+)s \(suite_budgets", re.M)
#: log lines of failures of a whole session, which name no test: a run holding one is not compared
SESSION_FAILURES = (
    "temporary directories left behind",  # tests/tmp_guard.py
    "the xdist workers collected different tests",  # tests/suite_policy.py
    KILLED,
)
#: what xdist says of a test whose worker died
WORKER_CRASH = "crashed while running"
EPHEMERAL = r"(?:3276[89]|327[7-9]\d|32[89]\d\d|3[3-9]\d{3}|[45]\d{4}|6[0-4]\d{3}|65[0-4]\d\d|655[0-2]\d|6553[0-5])"
#: what differs between two runs of the same failure, and nothing else: a status code, a count or
#: a version must still tell two failures apart
NOISE = tuple(
    (re.compile(pattern), mask)
    for pattern, mask in (
        (r"/tmp/(pytest-of-[^/\s'\"]+/pytest-\d+|tmp[\w-]{6,})", "<tmp>"),
        (r"0x[0-9a-fA-F]+", "<addr>"),
        (r"\bpopen-gw\d+\b", "<worker>"),  # which xdist worker had the test
        (r"\b(st_ino|st_[amc]time)=[\d.]+", r"\1=<n>"),
        (r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?", "<time>"),
        (r"\b\d\d:\d\d:\d\d(\.\d+)?\b", "<time>"),
        (r"\b\d+\.\d{6,}\b", "<float>"),  # a measured duration printed whole
        (r"\b\d+(\.\d+)?(?= ?(s|ms|seconds)\b)", "<secs>"),
        (r"\b(pid)([ =:]+)\d+", r"\1\2<n>"),
        # only a port the kernel hands out differs by itself (32768 up): 22 against 2222 is a fault
        (rf"\b(port[ =:]+|127\.0\.0\.1:|localhost:){EPHEMERAL}\b", r"\1<port>"),
    )
)
TIMES = re.compile(r"^\s*([\d.]+)s / +[\d.]+s  (\S+)", re.M)


def read_outcome(report: Path, log: Path) -> Outcome:
    """The report files of the sessions (tools/ci_local_report.py) and the log's budget lines."""
    out = Outcome()
    for path in sorted(report.glob("*.json")):
        try:
            data = json.loads(path.read_text())
            out.failed.update(data["failed"])
            out.exits.append(int(data["exit"]))
            out.where.update(data.get("where", {}))
        except (OSError, ValueError, KeyError, TypeError):
            out.exits.append(-1)  # a session cut off while writing
    text = log.read_text(errors="replace") if log.is_file() else ""
    for m in TIMES.finditer(text):
        out.times[m[2]] = float(m[1])
    for m in OVER.finditer(text):
        out.over[m[1]] = (float(m[2]), float(m[3]))
    out.session = [s for s in SESSION_FAILURES if s in text]
    return out


def normalise(message: str, roots: list[Path]) -> str:
    """A failure message without what differs between two checkouts and two runs."""
    for root in sorted(map(str, roots), key=len, reverse=True):
        message = message.replace(root, "<repo>")
    for pattern, mask in NOISE:
        message = pattern.sub(mask, message)
    return message


def same_place(head: Outcome, base: Outcome, nodeid: str, changed: frozenset[str]) -> bool:
    """Both failed through the same frames, and the change touches none of their files."""
    frames = head.where.get(nodeid)
    return (
        bool(frames) and frames == base.where.get(nodeid) and not {f[0] for f in frames} & changed
    )


def compare(
    head: Outcome, base: Outcome, roots: list[Path], changed: frozenset[str] = frozenset()
) -> tuple[list[str], list[str]]:
    """``(the host's failures, the change's)`` of a comparable HEAD outcome."""
    host: list[str] = []
    real: list[str] = []
    for nodeid, message in sorted(head.failed.items()):
        if "::" not in nodeid and nodeid in changed:
            # the whole file failed to load, so what the change put in it never ran
            real.append(f"{nodeid}: does not load, and the change touches it")
        elif nodeid not in base.failed:
            real.append(f"{nodeid}: fails at HEAD, not at BASE")
        elif WORKER_CRASH in message:
            real.append(f"{nodeid}: its worker crashed, which is never the host's")
        elif normalise(message, roots) != normalise(base.failed[nodeid], roots):
            real.append(f"{nodeid}: fails at BASE too, but differently")
        elif not same_place(head, base, nodeid, changed):
            real.append(
                f"{nodeid}: fails at BASE too, but not shown to fail through the same lines of "
                "files the change leaves alone"
            )
        else:
            host.append(f"{nodeid}: {(message.splitlines() or [''])[0][:200]}")
    for suite, (secs, budget) in sorted(head.over.items()):
        at_base = base.over[suite][0] if suite in base.over else base.times.get(suite)
        both = f"{suite}: HEAD {secs:.0f}s, BASE {'not run' if at_base is None else f'{at_base:.0f}s'}, budget {budget:.0f}s"
        if suite in base.over and secs <= base.over[suite][0] * BUDGET_SLACK:
            host.append(f"over budget {both}")
        else:
            real.append(f"over budget {both}")
    return host, real


def rerun_targets(outcome: Outcome, root: Path) -> list[str]:
    """What to run at BASE: the failed test files and the over-budget suites' files, of those
    that exist there."""
    files = {nodeid.split("::", 1)[0] for nodeid in outcome.failed}
    for name in outcome.over:
        suite = name.split(" ", 1)[0]
        if "/" in suite:
            files.add(suite)
        else:  # the files directly in a top directory: its whole tree is not one suite
            files.update(f"{suite}/{p.name}" for p in (root / suite).glob("test_*.py"))
    return sorted(f for f in files if (root / f).exists())


def report_env(workdir: Path) -> dict[str, str]:
    """The environment that loads the recorder into a pytest run (the plugin's directory holds
    nothing else, so nothing else becomes importable)."""
    plugin = workdir / "plugin"
    plugin.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(RECORDER, plugin / RECORDER.name)
    # never this checkout: the BASE run would import HEAD's code and reproduce HEAD's bug
    others = [
        p
        for p in os.environ.get("PYTHONPATH", "").split(os.pathsep)
        if p and not Path(p).resolve().is_relative_to(ROOT.resolve())
    ]
    return {
        "PYTHONPATH": os.pathsep.join([str(plugin), *others]),
        # the option goes last: ci_local_report takes exactly it out again
        "PYTEST_ADDOPTS": f"{os.environ.get('PYTEST_ADDOPTS', '')} {OPTION}".strip(),
    }


class BaseCheckout:
    """BASE in a worktree with a venv of its own, made only when something failed; removed after."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.top: Path | None = None
        self.root: Path | None = None
        self.error = ""

    @property
    def python(self) -> str:
        assert self.root
        return str(self.root / VENV_DIR / "bin" / "python")

    def ready(self) -> Path:
        """The checkout, made on the first call; RuntimeError when it cannot be."""
        if self.error:
            raise RuntimeError(self.error)
        if self.root:
            return self.root
        try:
            self._make()
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            self.error = str(exc)
            raise RuntimeError(self.error) from exc
        return self.root  # type: ignore[return-value]

    def _make(self) -> None:
        if not self.base:
            raise RuntimeError("there is no BASE")
        if holds_head(self.base):
            raise RuntimeError("BASE already holds HEAD: there is nothing to compare with")
        if not shutil.which("uv"):
            raise RuntimeError("uv is needed to make BASE's venv")
        cache = (
            Path(os.environ.get("XDG_CACHE_HOME") or Path("~/.cache").expanduser()) / "hnx-ci-local"
        )
        cache.mkdir(parents=True, exist_ok=True)
        self.top = Path(tempfile.mkdtemp(prefix="base-", dir=cache))
        root = self.top / "repo"
        # the same file modes as HEAD's checkout, or a mode test differs for no reason of its own
        mask = 0o002 if (ROOT / "pyproject.toml").stat().st_mode & 0o020 else 0o022
        old = os.umask(mask)
        try:
            git("worktree", "add", "--quiet", "--detach", str(root), self.base)
        finally:
            os.umask(old)
        venv = str(root / VENV_DIR)
        for cmd in (
            ["uv", "venv", "-q", "-p", "3.13", venv],
            ["uv", "pip", "install", "-q", "-e", f"{root}[{EXTRAS}]", f"ruff=={ruff_pin(root)}"],
        ):
            r = run(
                cmd,
                cwd=root,
                env={**os.environ, "VIRTUAL_ENV": venv},
                capture_output=True,
                text=True,
                check=False,
                timeout=900,
            )
            if r.returncode != 0:
                raise RuntimeError(f"BASE's venv: {r.stderr.strip()[-300:]}")
        problem = venv_problem(probe_python(f"{venv}/bin/python"), root)
        if problem:
            raise RuntimeError(f"BASE's venv: {problem}")
        self.root = root

    def env(self) -> dict[str, str]:
        """BASE's venv in the place of HEAD's on the PATH."""
        assert self.root
        head_bin = os.environ.get("VIRTUAL_ENV", "") + "/bin"
        path = [d for d in os.environ["PATH"].split(os.pathsep) if d != head_bin]
        venv = self.root / VENV_DIR
        return {"PATH": os.pathsep.join([str(venv / "bin"), *path]), "VIRTUAL_ENV": str(venv)}

    def remove(self) -> None:
        if not self.top:
            return
        run(
            ["git", "worktree", "remove", "--force", str(self.top / "repo")],
            cwd=ROOT,
            capture_output=True,
            check=False,
        )
        shutil.rmtree(self.top, ignore_errors=True)
        if self.top.exists():
            print(f"ci-local: NOTE could not remove the BASE checkout {self.top}")


def build_controller(root: Path, out: Path) -> str:
    """Build the Go controller of a checkout; the error, or "" when it built."""
    built = run(
        ["go", "build", "-o", str(out), "./cmd/controller"],
        cwd=root / "orchestrator",
        env={**os.environ, "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOTOOLCHAIN": "local"},
        capture_output=True,
        text=True,
        check=False,
    )
    if built.returncode != 0:
        return built.stderr.strip()[-300:] or f"go build exit {built.returncode}"
    return ""


def pytest_command(py: str, job: str, docs_only: bool, workers: str) -> list[str]:
    """The test job's and the key-order rerun's pytest, without the files to run."""
    marker = MARKERS + (" and docs" if docs_only and job == "test" else "")
    cmd = [py, "-m", "pytest", "-q", "-m", marker, "-n", workers, "--dist", "loadfile"]
    if job == "keyorder":
        return [*cmd, "-p", "no:cacheprovider", "--hnx-sort-role-inputs"]
    cmd.append("--suite-times")
    return cmd if docs_only else [*cmd, "--deselect", FLOOR_DESELECT]


def fast_selection(sel: Selection, base: str, head: str, parts: int) -> Selection:
    """``sel`` narrowed for --fast; ``sel`` as it is (CI's own, which runs more) when that cannot
    be decided."""
    if not base:
        return sel
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import test_selection

        paths = test_selection.changed_paths(str(ROOT), base, head)
        if not paths:
            return sel  # an empty diff: CI runs everything, so does this
        tree = test_selection.Tree.read(ROOT)
        ignore, hit = test_selection.fast_select(tree, paths, parts=parts)
        unplaced, unrun = test_selection.not_placed(paths, ignore)
    except Exception as exc:
        print(f"ci-local: NOTE the fast selection failed ({exc!r}): CI's selection runs")
        return sel
    finally:
        sys.path.remove(str(ROOT / "tools"))
    sel.ignore = json.dumps(ignore, separators=(",", ":"))
    sel.coverage_parts = hit
    sel.keyorder_shards = 0
    if unrun and not sel.docs_only:
        sel.unplaced, sel.unrun = unplaced, unrun
    return sel


def run_conformance(host: Host, py: str, controller: Path, workdir: Path) -> Result:
    """CI's orchestration-conformance steps: the example config check, then four strict runs."""
    started = time.monotonic()
    log = workdir / "orchestration-conformance.log"
    env = {"GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOTOOLCHAIN": "local"}
    steps: list[list[str]] = [["make", "controller-check", f"PY={py}"]]
    kinds = [
        ("exec", "exec", "agent"),
        ("profile-agent", "profile", "agent"),
        ("profile-exec", "profile", "exec"),
        ("agent", None, None),
    ]
    for name, kind, default in kinds:
        work = workdir / f"orchestration-{name}"
        out = workdir / f"orchestration-{name}.json"
        shutil.rmtree(work, ignore_errors=True)
        cmd = [
            py,
            "-I",
            "tools/orchestration_conformance.py",
            "run",
            "--controller",
            str(controller),
        ]
        cmd += ["--work", str(work), "--strict", "--out", str(out)]
        if kind:
            cmd += ["--runner", kind, "--profile-default", default or "agent"]
        steps.append(cmd)
        steps.append([py, "-I", "tools/orchestration_conformance.py", "verdict", str(out)])
    with log.open("w") as fh:
        for cmd in steps:
            fh.write(f"$ {' '.join(cmd)}\n")
            fh.flush()
            argv, full_env = host.wrap(cmd, env, netns="run" in cmd)
            rc = run(
                argv, cwd=ROOT, env=full_env, stdout=fh, stderr=subprocess.STDOUT, check=False
            ).returncode
            if rc != 0:
                return Result(
                    "orchestration-conformance",
                    "FAIL",
                    time.monotonic() - started,
                    f"exit {rc}: {' '.join(cmd[:4])}",
                    log,
                )
    return Result("orchestration-conformance", "ok", time.monotonic() - started, "", log)


STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


def stop_on_signal(signum: int, _frame) -> None:
    """A stop request unwinds, so no child is left running and BASE's checkout is removed.  A
    second one does not cut that short."""
    for other in STOP_SIGNALS:
        signal.signal(other, signal.SIG_IGN)
    if _stop["held"]:
        _stop["asked"] = signum
        return
    raise SystemExit(128 + signum)


def guarded() -> int:
    """main(), but an unexpected error still ends in a verdict line (and blocks the push)."""
    for signum in STOP_SIGNALS:
        if signal.getsignal(signum) != signal.SIG_IGN:  # nohup's choice stays
            signal.signal(signum, stop_on_signal)
    try:
        return main()
    except Exception as exc:
        print(f"ci-local: FAIL internal-error {type(exc).__name__}: {exc} 0s")
        return EXIT["FAIL"]


if __name__ == "__main__":
    sys.exit(guarded())
