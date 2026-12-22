#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-local
#   kind: tool
#   purpose: Run, on this host, the CI jobs the pull request's diff selects (precheck, the selected tests with their time budgets, the coverage parts, the key-order rerun, the orchestration conformance) and print one verdict line.
#   owner: maintainers
#   trigger: [manual, script:ci-local-run, script:ci-venv]
#   inputs: --base, --head, the working tree; CI's own selection (tools/test_selection.py and tools/docs_lane.py of the BASE commit); .github/workflows/ci.yml for the shard counts and the required modules
#   outputs: a status line per job, the tail of a failed job's log, logs under build/ci-local/, and the verdict line (PASS, FAIL or INCOMPLETE, the jobs, the seconds)
#   exit:
#     "0": PASS (or INCOMPLETE with --hook, unless HNX_CI_LOCAL_STRICT is 1)
#     "1": FAIL
#     "3": INCOMPLETE, a selected job could not run here (SKIPPED-job in the verdict)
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

A job this host cannot run is printed ``SKIPPED-<job>`` with the reason, and the verdict is then
``INCOMPLETE``, never ``PASS``.  A budget is wall-clock, so a slower or busier host than CI's can
overrun one that CI keeps: ``HNX_SUITE_BUDGET_SCALE`` (see tests/suite_policy.py) is passed through,
and a FAIL naming a suite budget on a slow host is worth a rerun before it is believed.

The wrapped jobs see this host as a runner would (LL-824): PATH without the operator's home, the
folders installed modules leave on a lab seat hidden, a failing stand-in for an engine a runner has and
this host lacks.  Without ``sudo -n unshare`` none of that happens (``SKIPPED-netns``).

Usage: tools/ci-local [--base REV] [--head REV] [--only a,b] [--skip a,b] [--keep-going]
                      [--workers N|auto] [--dry-run] [--hook]
       tools/ci-local --exec -- COMMAND ...   (one command, e.g. pytest on the role tests you changed)
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
JOBS = (
    "precheck",
    "leak-scan-commits",
    "test",
    "coverage",
    "keyorder",
    "orchestration-conformance",
)
#: the linter CI installs (the dev extra's pin lives with the CI venv recipe, tools/ci-venv)
RUFF_PIN = "0.17.3"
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
#: a job's wall-clock limit, as CI's timeout-minutes: a hung job fails instead of holding the push
TIMEOUTS = {"test": 10800, "keyorder": 7200}
DEFAULT_TIMEOUT = 3600
EXIT = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 3}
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


@dataclass
class Result:
    job: str
    status: str  # ok | FAIL | SKIPPED | NOTRUN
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


def verdict(results: list[Result], seconds: float) -> str:
    """``ci-local: PASS|FAIL|INCOMPLETE <jobs> <seconds>s``; a skipped job is never a pass."""
    if any(r.status in ("FAIL", "NOTRUN") for r in results):
        word = "FAIL"
    elif any(r.status == "SKIPPED" for r in results):
        word = "INCOMPLETE"
    else:
        word = "PASS"
    parts = []
    for r in results:
        if r.status == "ok":
            parts.append(r.job)
        elif r.status == "FAIL":
            parts.append(f"FAIL-{r.job}")
        elif r.status == "SKIPPED":
            parts.append(f"SKIPPED-{r.job}")
        else:
            parts.append(f"NOTRUN-{r.job}")
    return f"ci-local: {word} {' '.join(parts) or '-'} {seconds:.0f}s"


def venv_problem(probe: dict | None, root: Path) -> str | None:
    """Why an interpreter is not this checkout's CI python, or None: the pinned ruff, pytest-xdist
    and an editable ``homelabnext`` that lives in this checkout (not another one's)."""
    if probe is None:
        return "the interpreter does not run or cannot import homelabnext"
    if probe.get("ruff") != f"ruff {RUFF_PIN}":
        return f"ruff is {probe.get('ruff') or 'missing'}, CI uses {RUFF_PIN}"
    if not probe.get("xdist"):
        return "pytest-xdist is missing"
    home = Path(str(probe.get("home", ""))).resolve()
    if home != (root.resolve() / "homelabnext" / "__init__.py"):
        return f"homelabnext is imported from {home}, not from this checkout's own source ({root})"
    return None


def probe_python(py: str) -> dict | None:
    try:
        r = subprocess.run(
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


def write_stamp(path: Path, word: str, line: str, ok: bool, base: str) -> None:
    """What the pre-push hook checks: a verdict for this exact tree, so the hook runs nothing."""
    path.write_text(
        json.dumps(
            {
                "tree": tree_of(),
                "base": base,
                "verdict": word,
                "hook_ok": ok,
                "line": line,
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
    if stamp.get("verdict") == "PASS" or (not strict and stamp.get("hook_ok")):
        return True, str(stamp.get("line", ""))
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


def hook_allows(results: list[Result]) -> bool:
    """The hook lets an INCOMPLETE push go only when every skip is about the host's abilities."""
    return all(r.job in HOST_SKIPS for r in results if r.status == "SKIPPED")


def git(*args: str, cwd: Path = ROOT, check: bool = True) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


def default_base() -> str:
    for ref in ("origin/main", "main"):
        r = subprocess.run(
            ["git", "merge-base", ref, "HEAD"], cwd=ROOT, capture_output=True, text=True
        )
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
    have = subprocess.run(
        ["git", "cat-file", "-e", f"{base}:tools/test_selection.py"], cwd=ROOT, capture_output=True
    )
    if have.returncode != 0:
        return full_selection(counts, "the base has no tools/test_selection.py: everything runs")
    tar = subprocess.run(
        ["git", "archive", base, *paths], cwd=ROOT, capture_output=True, check=False
    )
    untar = subprocess.run(
        ["tar", "-x", "-C", str(judge)], input=tar.stdout, capture_output=True, check=False
    )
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
        r = subprocess.run(
            [sys.executable, "-I", str(docs_tool), *common],
            capture_output=True,
            text=True,
            check=False,
        )
        docs_only = r.returncode == 0 and r.stdout.strip() == "docs_only=true"
    out = workdir / "selection.txt"
    out.unlink(missing_ok=True)
    tool = judge / "tools" / "test_selection.py"
    r = subprocess.run(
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

    def hide_the_seat(self, workdir: Path) -> str:
        """Prepare what makes this host look like a runner to the wrapped jobs; says what it hides."""
        keep = [str(ROOT), self.py, os.path.realpath(self.py), os.environ.get("TMPDIR", "/tmp")]
        dirs, parents = seat_dirs(keep)
        missing = engine_stand_ins(workdir / "runner-shims")
        self.mask = mask_script(dirs, parents, workdir / "runner-shims" if missing else None)
        hidden = ", ".join(dirs + parents) or "none here"
        return f"tests run as on a runner: hidden seat folders: {hidden}" + (
            f"; failing stand-ins for {', '.join(missing)}" if missing else ""
        )

    def runner_path(self) -> str:
        tools = [str(Path(self.py).parent), *([str(Path(self.go).parent)] if self.go else [])]
        return os.pathsep.join(dict.fromkeys([*tools, *RUNNER_PATH]))

    @staticmethod
    def _probe_netns() -> bool:
        if not (shutil.which("sudo") and shutil.which("unshare") and shutil.which("setpriv")):
            return False
        r = subprocess.run(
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
            r = subprocess.run(
                [self.py, "-c", code, *modules], capture_output=True, text=True, check=False
            )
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
            "PATH": self.runner_path(),
            "HOME": os.environ.get("HOME", ""),
            "USER": os.environ.get("USER", ""),
            "LOGNAME": os.environ.get("LOGNAME", ""),
            **env,
        }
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
    host: Host, job: str, cmd: list[str], log: Path, env: dict[str, str], netns: bool = False
) -> Result:
    argv, full_env = host.wrap(cmd, env, netns)
    started = time.monotonic()
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w") as fh:
        fh.write(f"$ {' '.join(cmd)}\n")
        fh.flush()
        limit = TIMEOUTS.get(job, DEFAULT_TIMEOUT)
        try:
            rc = subprocess.run(
                argv,
                cwd=ROOT,
                env=full_env,
                stdout=fh,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=limit,
            ).returncode
            note = f"exit {rc}"
        except subprocess.TimeoutExpired:
            rc, note = 1, f"timed out after {limit}s"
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
        help="pre-push mode: INCOMPLETE exits 0 unless HNX_CI_LOCAL_STRICT=1",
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
    if args.verify_stamp:
        stamp = ROOT / "build" / "ci-local" / "stamp.json"
        ok, why = verify_stamp(stamp, os.environ.get("HNX_CI_LOCAL_STRICT") == "1")
        if ok:
            print(f"pre-push: ci-local verdict found for this tree: {why}")
            return 0
        print(
            f"pre-push: {why}; run tools/ci-local first (it takes minutes: the push waits on nothing), then push"
        )
        return 1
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
    print(
        f"ci-local: base {base[:12] or 'none'} head {head[:12]}  mode={sel.mode} docs_only={sel.docs_only}"
    )
    if sel.note:
        print(f"ci-local: {sel.note.splitlines()[0] if sel.note else ''}")
    ignore_n = len(json.loads(sel.ignore))
    print(
        f"ci-local: selection: {ignore_n} test files left out, key-order shards {sel.keyorder_shards}, "
        f"coverage parts {sel.coverage_parts or 'none'}"
    )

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
        built = subprocess.run(
            ["go", "build", "-o", str(controller_bin), "./cmd/controller"],
            cwd=ROOT / "orchestrator",
            env={**os.environ, "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOTOOLCHAIN": "local"},
            capture_output=True,
            text=True,
            check=False,
        )
        if built.returncode != 0:
            go_error = built.stderr.strip()[-300:] or f"go build exit {built.returncode}"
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
            print(f"  {job}: {'skipped by request' if job in skipped_by_user else 'would run'}")
        print(
            f"ci-local: INCOMPLETE dry-run 0s (host: netns={host.netns} go={bool(host.go)} missing modules={missing})"
        )
        return 0 if args.hook else EXIT["INCOMPLETE"]

    for job in JOBS:
        if stop:
            results.append(Result(job, "NOTRUN"))
            continue
        if job in skipped_by_user:
            results.append(skip(job, "left out by --only/--skip"))
            continue
        log = workdir / f"{job}.log"
        if job == "precheck":
            if not base:
                res = skip(job, "no base (no origin/main): the ratchets would not run")
            else:
                res = run_job(host, job, ["make", "precheck", f"PY={args.py}"], log, env_precheck)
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
                marker = MARKERS + (" and docs" if sel.docs_only else "")
                cmd = [args.py, "-m", "pytest", "-q", "-m", marker, "--suite-times"]
                if not sel.docs_only:
                    cmd += ["--deselect", FLOOR_DESELECT]
                cmd += ["-n", args.workers, "--dist", "loadfile"]
                res = run_job(host, job, cmd, log, test_env, netns=True)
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
            res = run_coverage(host, args.py, parts, n, par, workdir)
        elif job == "keyorder":
            if sel.docs_only or sel.keyorder_shards == 0:
                print("  keyorder: no role test selected")
                continue
            if missing:
                res = skip(job, f"the interpreter lacks {','.join(missing)}")
            else:
                res = run_job(
                    host,
                    job,
                    ["make", "test-role-keyorder", f"PY={args.py}"],
                    log,
                    test_env,
                    netns=True,
                )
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
        results.append(res)
        line = f"  {res.job}: {res.status} {res.seconds:.0f}s {res.detail}".rstrip()
        if res.status != "SKIPPED":
            print(line)
        if res.status == "FAIL":
            print(f"--- last lines of {res.log} ---\n{tail(res.log)}\n---")
            stop = not args.keep_going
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
    line = verdict(results, time.monotonic() - started)
    print(line)
    word = line.split()[1]
    ok = word == "PASS" or (word == "INCOMPLETE" and hook_allows(results))
    if not args.only and not args.skip:
        write_stamp(workdir / "stamp.json", word, line, ok, base)
    if word == "INCOMPLETE":
        print(
            "ci-local: INCOMPLETE is not PASS: say so in the report, and run the missing jobs on a Linux seat (docs/ci-local.md)"
        )
        if args.hook and os.environ.get("HNX_CI_LOCAL_STRICT") != "1" and ok:
            return 0
    return EXIT[word]


def run_one(host: Host, command: list[str], workdir: Path) -> int:
    """``--exec``: one command as a test job would run it, or not at all."""
    if not command or not host.netns:
        print(
            f"ci-local: not run: {'no command' if not command else 'sudo -n unshare is not available'}"
        )
        return EXIT["INCOMPLETE"]
    print(f"ci-local: {host.hide_the_seat(workdir)}", flush=True)
    argv, env = host.wrap(command, {"PYTHONPATH": str(ROOT)}, True)
    return subprocess.run(argv, cwd=ROOT, env=env, check=False).returncode


def run_coverage(host: Host, py: str, parts: list[int], n: int, par: int, workdir: Path) -> Result:
    """The coverage parts the selection touches, ``par`` at a time (each is its own pytest)."""
    started = time.monotonic()
    procs: list[tuple[int, subprocess.Popen, Path, object]] = []
    failed: list[tuple[int, Path]] = []

    def reap(block: bool) -> None:
        for item in list(procs):
            part, proc, log, fh = item
            if block and proc.poll() is None:
                try:
                    proc.wait(timeout=DEFAULT_TIMEOUT)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.poll() is not None:
                fh.close()  # type: ignore[attr-defined]
                procs.remove(item)
                if proc.returncode != 0:
                    failed.append((part, log))

    for part in parts:
        while len(procs) >= par:
            reap(block=True)
        log = workdir / f"coverage-{part}.log"
        fh = log.open("w")
        proc = subprocess.Popen(
            [py, "tools/coverage_floor.py", "--part", f"{part}/{n}"],
            cwd=ROOT,
            stdout=fh,
            stderr=subprocess.STDOUT,
        )
        procs.append((part, proc, log, fh))
    while procs:
        reap(block=True)
    secs = time.monotonic() - started
    if failed:
        nums = ",".join(str(p) for p, _ in sorted(failed))
        return Result("coverage", "FAIL", secs, f"parts failed: {nums}", sorted(failed)[0][1])
    return Result("coverage", "ok", secs, f"parts {','.join(map(str, parts))}", None)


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
            rc = subprocess.run(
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


def guarded() -> int:
    """main(), but an unexpected error still ends in a verdict line (and blocks the push)."""
    try:
        return main()
    except Exception as exc:
        print(f"ci-local: FAIL internal-error {type(exc).__name__}: {exc} 0s")
        return EXIT["FAIL"]


if __name__ == "__main__":
    sys.exit(guarded())
