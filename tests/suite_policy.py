# SPDX-License-Identifier: Apache-2.0
"""Pytest plugin: test suites are trustworthy (checklist Q-02).

Loaded for the whole suite by the root ``conftest.py``, next to ``tests/network_guard.py``.
Configuration is in ``[tool.pytest.ini_options]`` of ``pyproject.toml``.

**Time budgets.**  A *suite* is a test file's first two directories (``tests/lake``,
``tools/tests``, ``conformance/idp``; a file directly under ``tests/`` is suite ``tests``).  The
setup, call and teardown time of every test is summed per suite, less the setup of fixtures shared
by several tests (module, class, package, session scope), which runs once in each shard that needs
it and so grows with the shard count: that is kept out of the budgeted figure and budgeted per
shard instead (``suite_shared_budget_default``, ``suite_shared_budgets`` per suite); a suite over its budget is named in a
warning, and one over twice its budget (a runaway) fails the session (exit 1).  ``suite_budget_default`` (seconds) applies to every
suite, ``suite_budgets`` (``"<suite> = <seconds>"`` lines) overrides it per suite, and the
environment variable ``HNX_SUITE_BUDGET_SCALE`` multiplies every budget (a slow machine, a coverage
run) and ``HNX_SHARDS_ON_POOL=1`` (ci.yml sets it when the shards run on the self-hosted pool) multiplies them by
``suite_budget_pool_scale``.  ``--suite-times`` prints the table.

**No silent skips.**  A skip (``pytest.skip``, ``skipif``, ``importorskip``, at collection or at
run time) must give a reason matching one of the ``skip_reasons`` regular expressions (searched,
not anchored).  Each pattern names a legitimate, visible cause: an optional extra or external tool
is absent, the platform cannot run the test.  Any other skip -- including one with no reason -- is
turned into a failure.  ``xfail`` and ``-m`` deselection are not skips.

**Required tools.**  A test that needs an external tool asks for it through one helper,
:func:`require_tool` (``go_toolchain`` and the docker and linter checks use it): it returns the
tool's path, or skips with ``"<tool> is not installed"`` (a registered skip reason).  Where the
environment says the tool must be there, the helper fails the test instead of skipping, so a
broken install cannot pass as a skip.  ``HNX_REQUIRE_TOOLS`` names the required tools
(comma-separated, e.g. ``actionlint,zizmor,nats-server,docker,go``); ``HNX_REQUIRE_GO=1``, the
older switch for Go, still means ``go``.  The decision is made by the helper from the tool's
name, not by reading the wording of a skip afterwards: a test that skips for a tool on its own
(its own ``skipif``, an early return) is outside the contract, so every such test goes through
the helper, or through the ``@pytest.mark.requires_tool("name", ...)`` marker, which calls it
before any fixture is set up (``tests/gates/test_suite_policy.py`` checks the tools CI requires,
and that no test skips through ``skipif(shutil.which(...))`` or a probe of its own).  The
firewall and dnsmasq checks of the rendered files use :func:`require_nft_check` and
:func:`require_dnsmasq` (tools ``nft``, ``unshare``, ``dnsmasq``), the root-only user-switching
test :func:`require_root_setpriv` (tool ``setpriv``); CI's ``real-tools`` job installs them and
requires all four.

**Required modules.**  ``HNX_REQUIRE_MODULES`` (comma-separated module names, e.g.
``duckdb,pyiceberg,mcp,ansible``) names the optional extras that must import: an
``importorskip`` skip (``could not import 'X'``) of a listed module, or of a submodule of one,
is a failure there instead of a skip, so a broken extra cannot pass as a skip in the job that
installs it.  This one is read from the skip's reason, which pytest itself words.

**Quarantine.**  ``@pytest.mark.quarantine(owner="team-or-handle", until="YYYY-MM-DD",
reason="...")`` lets a known-flaky test keep running without breaking the build (it becomes a
non-strict ``xfail``) for a bounded time.  The owner, the date and the reason are required; a date
in the past fails the test ("quarantine expired"), and a date more than ``quarantine_max_days``
(default 90) ahead is refused, so a quarantine cannot be parked forever.  ``HNX_TODAY``
(``YYYY-MM-DD``) overrides today's date for the plugin's own tests.

**Shards.**  ``--shard I/N`` runs the I-th of N parts of the suite.  With recorded seconds per test
file, the test files under the arguments are listed without importing them and dealt out
(``tests/shard_report.py``), and a shard leaves the files of the others out of the collection, so it
imports only its own; a file split into parts is collected by each shard that holds one.  The kept
tests run heaviest file first (CI passes ``--no-loadscope-reorder`` so xdist keeps that order).
With no recorded files, or when a single test is named (``::``), every shard collects everything
and keeps its tests by node id hash or recorded seconds.
``--shard-report FILE`` writes what the shard collected, ran and timed; CI runs the suite as N such
jobs and ``python -m tests.shard_report`` proves from their reports that together they ran every
test once and that each suite's summed time is within its budget (``tests/shard_report.py``).
A module marked ``pytestmark = pytest.mark.shard_by_module`` goes to one shard whole (a file
whose text names the mark is never split, and in the collect-everything split its tests
are keyed by the module's path, not their own node ids), so a heavy module-scoped fixture it
shares (a wheel build, a venv) is built once in all, not once in each shard that draws one of
its tests and summed into the budget that many times.  Mark only a module whose shared setup
outweighs its tests: the whole module's time lands on one shard.

**Change-aware selection.**  ``HNX_TEST_IGNORE`` (a JSON list of test files) leaves those files
out of the collection: CI sets it on a pull request to the role and module tests the change
cannot affect (``tools/test_selection.py`` decides, and states the rules; ci.yml's lane job runs
it).  Only a ``test_*.py`` directly under ``tests/roles`` or ``tests/modules`` may be named;
anything else stops the session at start, so the variable cannot quietly drop another suite.
Every shard of a run gets the same list, so they deal the same files and the merge's
proof (each collected test ran exactly once) holds for what was selected.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from datetime import date
from pathlib import Path

import pytest

from tests import shard_report

#: the environment variable naming the test files a change-aware run leaves out (a JSON list)
IGNORE_ENV = "HNX_TEST_IGNORE"
#: what it may name: a test file directly under one of the two directories the selection prunes
IGNORABLE = re.compile(r"(tests/roles|tests/modules)/test_[A-Za-z0-9_]+\.py")

QUARANTINE = "quarantine"
REQUIRES_TOOL = "requires_tool"
SHARD_BY_MODULE = "shard_by_module"
_STATE = pytest.StashKey[dict]()


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addini("suite_budget_default", "default per-suite time budget, seconds", default="120")
    parser.addini(
        "suite_budget_xdist_scale",
        "factor on every budget when the run uses pytest-xdist workers (a test's own clock "
        "stretches while they share the cores)",
        default="1",
    )
    parser.addini(
        "suite_budget_pool_scale",
        "factor on every budget when HNX_SHARDS_ON_POOL=1 (ci.yml: the shards ran on the slower self-hosted pool)",
        default="1",
    )
    parser.addini(
        "suite_budgets", "per-suite budgets: '<suite> = <seconds>' lines", type="linelist"
    )
    parser.addini(
        "suite_shared_budget_default",
        "per-suite, per-shard budget for the setup of module/class/package/session fixtures, seconds",
        default="15",
    )
    parser.addini(
        "suite_shared_budgets",
        "per-suite overrides of the shared-fixture setup budget: '<suite> = <seconds>' lines",
        type="linelist",
    )
    parser.addini("skip_reasons", "regular expressions a skip reason must match", type="linelist")
    parser.addini("quarantine_max_days", "longest allowed quarantine, days", default="90")
    parser.addoption(
        "--suite-times", action="store_true", help="print the per-suite time against its budget"
    )
    parser.addoption("--shard", metavar="I/N", help="run the I-th of N parts of the suite")
    parser.addoption("--shard-report", metavar="FILE", help="write this shard's report (JSON)")


def ignored_files(env: dict[str, str] | None = None) -> frozenset[str]:
    """The test files ``HNX_TEST_IGNORE`` leaves out (none when unset or empty); ValueError for
    anything but a JSON list of :data:`IGNORABLE` paths."""
    env = os.environ if env is None else env
    raw = (env.get(IGNORE_ENV) or "").strip()
    if not raw:
        return frozenset()
    try:
        names = json.loads(raw)
    except ValueError:
        names = None
    if not isinstance(names, list) or not all(
        isinstance(n, str) and IGNORABLE.fullmatch(n) for n in names
    ):
        raise ValueError(
            f"{IGNORE_ENV} must be a JSON list of test files directly under tests/roles or "
            "tests/modules (tools/test_selection.py writes it)"
        )
    return frozenset(names)


def _today() -> date:
    override = os.environ.get("HNX_TODAY")
    if override:
        return date.fromisoformat(override)
    return date.today()  # hermetic: allow quarantine expiry is relative to the real date


def parse_budgets(lines: Iterable[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for line in lines:
        suite, sep, secs = line.partition("=")
        if not sep or not suite.strip():
            raise pytest.UsageError(f"suite_budgets: expected '<suite> = <seconds>', got {line!r}")
        out[suite.strip().rstrip("/")] = float(secs)
    return out


def suite_of(path: Path, rootdir: Path) -> str:
    try:
        rel = Path(path).resolve().relative_to(Path(rootdir).resolve())
    except ValueError:
        rel = Path(path)
    parts = rel.parts[:-1]
    return "/".join(parts[:2]) if parts else "."


def skip_reason_allowed(reason: str, patterns: Iterable[str]) -> bool:
    reason = reason.strip()
    return bool(reason) and any(re.search(p, reason) for p in patterns)


def check_quarantine(kwargs: dict, today: date, max_days: int) -> str | None:
    """None when the quarantine is valid, else why it is not."""
    owner, until, reason = kwargs.get("owner"), kwargs.get("until"), kwargs.get("reason")
    missing = [k for k, v in (("owner", owner), ("until", until), ("reason", reason)) if not v]
    if missing:
        return f"quarantine needs {', '.join(missing)} (owner=, until='YYYY-MM-DD', reason=)"
    try:
        end = date.fromisoformat(str(until))
    except ValueError:
        return f"quarantine until={until!r} is not a YYYY-MM-DD date"
    if end < today:
        return f"quarantine expired on {end} (owner {owner}): fix the test or remove it"
    if (end - today).days > max_days:
        return f"quarantine until {end} is more than {max_days} days ahead; renew it in steps"
    return None


def pytest_ignore_collect(collection_path: Path, config: pytest.Config) -> bool | None:
    """Leaves out the files ``HNX_TEST_IGNORE`` names (a change-aware run) and, in a shard that was
    dealt files, the test files of the other shards; None for the rest, so every other rule about
    what is collected stays as it is."""
    st = _state(config)
    ignore, dealt = st["ignore"], st["deal"]
    if not ignore and dealt is None:
        return None
    try:
        rel = Path(collection_path).resolve().relative_to(Path(config.rootpath).resolve())
    except ValueError:
        return None
    path = rel.as_posix()
    if path in ignore:
        return True
    if dealt is not None and path in dealt["listed"] and path not in dealt["mine"]:
        return True
    return None


def _timings(count: int) -> tuple | None:
    """The recorded seconds, for a run of more than one shard."""
    path = Path(os.environ.get("HNX_SHARD_TIMINGS") or shard_report.TIMINGS_FILE)
    return shard_report.load_timings(path) if count > 1 else None


def _deal(
    config: pytest.Config, index: int, count: int, timings: tuple | None, ignore: frozenset[str]
) -> dict | None:
    """This shard's share of the test files, or None when every shard has to collect everything:
    one shard, no recorded files, or a single test named."""
    if timings is None or not timings[2] or any("::" in str(a) for a in config.args):
        return None
    listed = shard_report.list_test_files(
        config.args,
        config.invocation_params.dir,
        config.rootpath,
        config.getini("python_files"),
        config.getini("norecursedirs"),
        config.getoption("ignore") or (),
        config.getoption("ignore_glob") or (),
    )
    files = [f for f in listed if f not in ignore]
    if not files:
        raise pytest.UsageError(f"--shard: no test file found under {list(config.args)}")
    whole = {
        f
        for f in files
        if SHARD_BY_MODULE in (config.rootpath / f).read_text(encoding="utf-8", errors="replace")
    }
    shares = shard_report.deal(files, count, timings[2], whole)
    return {
        "digest": shard_report.deal_digest(dict(enumerate(shares, 1))),
        "mine": shares[index - 1],
        "listed": frozenset(files),
    }


def _reason(longrepr: object) -> str:
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        text = str(longrepr[2])
    else:
        text = str(longrepr or "")
    return text.removeprefix("Skipped: ").removeprefix("Skipped")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{QUARANTINE}(owner, until, reason): known-flaky test, runs as non-strict xfail until "
        "the date (tests/suite_policy.py)",
    )
    config.addinivalue_line(
        "markers",
        f"{REQUIRES_TOOL}(*names): the test needs these external tools: require_tool() for each "
        "before any fixture (tests/suite_policy.py)",
    )
    config.addinivalue_line(
        "markers",
        f"{SHARD_BY_MODULE}: the module's tests all run in one shard, so a module-scoped fixture "
        "is built once over the shards (tests/suite_policy.py)",
    )
    shard = config.getoption("shard")
    try:
        index, count = shard_report.parse_shard(shard) if shard else (1, 1)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
    try:
        ignore = ignored_files()
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
    timings = _timings(count)
    dealt = _deal(config, index, count, timings, ignore)
    default = float(config.getini("suite_budget_default"))
    scale = float(os.environ.get("HNX_SUITE_BUDGET_SCALE", "1") or "1")
    if getattr(config.option, "numprocesses", None) or is_xdist_worker(config):
        scale *= float(config.getini("suite_budget_xdist_scale"))
    if os.environ.get("HNX_SHARDS_ON_POOL") == "1":
        scale *= float(config.getini("suite_budget_pool_scale"))
    config.stash[_STATE] = {
        "default": default,
        "budgets": parse_budgets(config.getini("suite_budgets")),
        "scale": scale,
        "skip_patterns": list(config.getini("skip_reasons")),
        "max_days": int(config.getini("quarantine_max_days")),
        "ignore": ignore,
        "times": {},
        "phases": {},
        "shared": {},
        "shared_default": float(config.getini("suite_shared_budget_default")),
        "shared_budgets": parse_budgets(config.getini("suite_shared_budgets")),
        "current": None,
        "over": [],
        "quarantined": [],
        "shard": (index, count),
        "timings": timings,
        "deal": dealt,
        "files": {},
        "seen": set(),
        "collected": None,
        "selected": [],
        "ran": [],
        "durations": {},
    }
    config.pluginmanager.register(_Timer(config), "hnx-suite-timer")
    config.pluginmanager.register(_Shard(config), "hnx-shard")
    config.pluginmanager.register(_Workers(config), "hnx-workers")


def _state(config: pytest.Config) -> dict:
    return config.stash[_STATE]


def is_xdist_controller(config: pytest.Config) -> bool:
    """True in the process that drives pytest-xdist workers (``-n``): it runs no test itself, so
    the figures it needs come from the workers (:func:`pytest_testnodedown`)."""
    return config.pluginmanager.hasplugin("dsession")


@pytest.hookimpl(optionalhook=True)  # the hook exists only where pytest-xdist is installed
def pytest_configure_node(node) -> None:
    """Tell each worker how the tests are handed out: its own ``--dist`` always reads "no"
    (``tests/roles/conftest.py`` starts a whole file's first runs only when the file stays whole)."""
    node.workerinput["hnx_dist"] = node.config.getoption("dist")


def is_xdist_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


def merge_worker_state(st: dict, out: dict) -> None:
    """Adds one worker's figures (``out``, what :func:`pytest_sessionfinish` left in the worker's
    ``workeroutput``) to the controller's state ``st``."""
    for key in ("times", "shared"):
        for suite, secs in out[key].items():
            st[key][suite] = st[key].get(suite, 0.0) + secs
    for suite, phases in out["phases"].items():
        mine = st["phases"].setdefault(suite, {})
        for phase, secs in phases.items():
            mine[phase] = mine.get(phase, 0.0) + secs
    st["ran"].extend(out["ran"])
    st.setdefault("durations", {}).update(out.get("durations") or {})
    st["quarantined"].extend(q for q in out["quarantined"] if q not in st["quarantined"])
    if out["collected"] is not None:
        if st["collected"] is None:
            st["collected"], st["selected"] = list(out["collected"]), list(out["selected"])
            st["files"] = out.get("files") or {}
        else:
            st["collected_disagree"] = st.get("collected_disagree", False) or (
                sorted(st["collected"]) != sorted(out["collected"])
                or st["files"] != (out.get("files") or {})
            )
            have = set(st["selected"])
            st["selected"].extend(n for n in out["selected"] if n not in have)


def required_tools(env: dict[str, str] | None = None) -> set[str]:
    """The tools the environment requires: ``HNX_REQUIRE_TOOLS`` (comma-separated), plus ``go``
    when ``HNX_REQUIRE_GO=1``."""
    env = os.environ if env is None else env
    tools = {t.strip() for t in env.get("HNX_REQUIRE_TOOLS", "").split(",") if t.strip()}
    if env.get("HNX_REQUIRE_GO") == "1":
        tools.add("go")
    return tools


def stand_in_tools(env: dict[str, str] | None = None) -> set[str]:
    """The engines that are only a failing stand-in here: ``HNX_STAND_IN_TOOLS`` (comma-separated), set by
    tools/ci_local.py on a host without them.  A test that needs the real one is skipped, as without the stand-in."""
    env = os.environ if env is None else env
    return {t.strip() for t in env.get("HNX_STAND_IN_TOOLS", "").split(",") if t.strip()}


def required_modules(env: dict[str, str] | None = None) -> set[str]:
    """The modules the environment requires to import: ``HNX_REQUIRE_MODULES`` (comma-separated)."""
    env = os.environ if env is None else env
    return {m.strip() for m in env.get("HNX_REQUIRE_MODULES", "").split(",") if m.strip()}


#: pytest.importorskip's own wording of its skip
_IMPORTORSKIP = re.compile(r"^could not import '([A-Za-z0-9_.]+)'")


def required_module_skipped(reason: str, required: set[str]) -> str | None:
    """The required module an ``importorskip`` skip with ``reason`` names (itself or the package
    it is a submodule of), else None."""
    m = _IMPORTORSKIP.match(reason.strip())
    if not m:
        return None
    parts = m[1].split(".")
    return next(
        (".".join(parts[:i]) for i in range(1, len(parts) + 1) if ".".join(parts[:i]) in required),
        None,
    )


def require_tool(
    name: str,
    available: Callable[[], bool] | None = None,
    search_path: str | None = None,
    unusable: str | None = None,
) -> str:
    """The path of the external tool ``name`` (or ``name`` when ``available`` decides instead of
    PATH; ``search_path`` replaces PATH for the lookup, for a tool in an sbin directory an
    unprivileged user's PATH lacks; ``unusable`` words the problem when the tool is found but
    ``available`` says no, and must still name a registered skip cause).  Missing: skip with ``"<name> is not installed"``, or fail
    when the environment requires the tool (:func:`required_tools`)."""
    path = None if name in stand_in_tools() else shutil.which(name, path=search_path)
    ok = (path is not None) if available is None else bool(path and available())
    if ok:
        return path or name
    if name in required_tools():
        switch = (
            "HNX_REQUIRE_GO=1"
            if name == "go" and os.environ.get("HNX_REQUIRE_GO") == "1"
            else "HNX_REQUIRE_TOOLS"
        )
        pytest.fail(
            f"{unusable if unusable and path else f'{name} is not on PATH (or not usable)'},"
            f" and {switch} requires it",
            pytrace=False,
        )
    pytest.skip(unusable if unusable and path else f"{name} is not installed")


#: where nft and dnsmasq live on a distribution whose unprivileged PATH omits the sbin directories
SBIN_PATH = "/usr/sbin:/sbin:/usr/bin:/bin"


def _userns_can_check(nft: str) -> bool:
    import subprocess
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".nft") as probe:
        probe.write("table inet probe {\n}\n")
        probe.flush()
        r = subprocess.run(
            ["unshare", "-rn", nft, "-c", "-f", probe.name], capture_output=True, check=False
        )
    return r.returncode == 0


def find_nft_check() -> str | None:
    """The path of an nft that can check a ruleset unprivileged inside ``unshare -rn``, or None.
    Never skips or fails (a module-level stand-in decision); :func:`require_nft_check` is the
    gate for a test."""
    nft = shutil.which("nft", path=SBIN_PATH)
    if not (nft and shutil.which("unshare", path=SBIN_PATH) and _userns_can_check(nft)):
        return None
    return nft


def require_nft_check() -> str:
    """The path of an nft that can check a ruleset (``nft -c``) unprivileged inside
    ``unshare -rn``.  A missing nft, a missing unshare, or an unshare that cannot make the user
    and network namespace are each a skip, or a failure where HNX_REQUIRE_TOOLS names ``nft`` or
    ``unshare``.  Never applies anything: ``-c`` only checks."""
    nft = require_tool("nft", search_path=SBIN_PATH)
    require_tool(
        "unshare",
        available=lambda: _userns_can_check(nft),
        search_path=SBIN_PATH,
        unusable="unshare cannot create a user and network namespace (not available)",
    )
    return nft


def require_dnsmasq() -> str:
    """The path of dnsmasq (for ``--test``), found in the sbin directories too."""
    return require_tool("dnsmasq", search_path=SBIN_PATH)


def require_visudo_includes() -> str:
    """visudo that judges a set with includes for a user who is not root: visudo-rs refuses an
    included directory root does not own, which counts as the tool being unusable."""

    def classic_or_root() -> bool:
        visudo = shutil.which("visudo", path=SBIN_PATH)
        said = subprocess.run([visudo, "--version"], capture_output=True, text=True, check=False)
        return "visudo-rs" not in said.stdout + said.stderr or os.geteuid() == 0

    return require_tool(
        "visudo",
        available=classic_or_root,
        search_path=SBIN_PATH,
        unusable="visudo-rs refuses an include root does not own (classic visudo not installed)",
    )


def require_root_setpriv() -> str:
    """setpriv, in a process running as root: the tests that switch between two other users need
    both.  Not root counts as the tool being unusable: a skip, or a failure where
    HNX_REQUIRE_TOOLS names ``setpriv``."""
    return require_tool(
        "setpriv",
        available=lambda: hasattr(os, "geteuid") and os.geteuid() == 0,
        unusable="setpriv needs root, and this process is not root (not available)",
    )


def require_throwaway_systemd() -> str:
    """systemctl, as root on a host that may be changed: the tests that create accounts and start
    units.  Needs ``HNX_THROWAWAY_HOST=1`` (a CI runner), so a root shell on a real machine never
    runs them by accident; otherwise a skip, or a failure where HNX_REQUIRE_TOOLS names
    ``systemctl``."""
    return require_tool(
        "systemctl",
        available=lambda: (
            os.environ.get("HNX_THROWAWAY_HOST") == "1"
            and hasattr(os, "geteuid")
            and os.geteuid() == 0
            and Path("/run/systemd/system").is_dir()
        ),
        unusable="systemctl: needs root on a throwaway systemd host (not available)",
    )


def _silent_skip(config: pytest.Config, rep) -> None:
    if not rep.skipped or hasattr(rep, "wasxfail"):
        return
    reason = _reason(rep.longrepr)
    module = required_module_skipped(reason, required_modules())
    if module:
        rep.outcome = "failed"
        rep.longrepr = (
            f"{reason.strip()}: {module} must import here (HNX_REQUIRE_MODULES requires it), so "
            "this is a broken install, not a skip"
        )
        return
    if skip_reason_allowed(reason, _state(config)["skip_patterns"]):
        return
    rep.outcome = "failed"
    rep.longrepr = (
        f"silent skip: reason {reason.strip()!r} matches no pattern in skip_reasons "
        "([tool.pytest.ini_options] in pyproject.toml).  Give the skip a reason that names the "
        "missing extra or tool, or register a new legitimate cause there."
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    _silent_skip(item.config, outcome.get_result())


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector):
    outcome = yield
    _silent_skip(collector.config, outcome.get_result())


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    st = _state(config)
    today = _today()
    for item in items:
        m = item.get_closest_marker(QUARANTINE)
        if m is None:
            continue
        problem = check_quarantine(dict(m.kwargs), today, st["max_days"])
        if problem:
            item.stash[_STATE] = {"problem": problem}
            continue
        st["quarantined"].append(
            f"{item.nodeid} (owner {m.kwargs['owner']}, until {m.kwargs['until']})"
        )
        item.add_marker(
            pytest.mark.xfail(
                reason=f"quarantined until {m.kwargs['until']} by {m.kwargs['owner']}: "
                f"{m.kwargs['reason']}",
                strict=False,
            )
        )


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    _state(item.config)["current"] = item
    info = item.stash.get(_STATE, None)
    if info and info.get("problem"):
        pytest.fail(info["problem"], pytrace=False)
    for mark in item.iter_markers(REQUIRES_TOOL):
        if not mark.args or not all(isinstance(a, str) and a for a in mark.args):
            pytest.fail(f"{REQUIRES_TOOL} needs one or more tool names", pytrace=False)
        for name in mark.args:
            require_tool(name)  # before any fixture: skips, or fails where the tool is required


def _budget(st: dict, suite: str) -> float:
    return st["budgets"].get(suite, st["default"]) * st["scale"]


def _shared_budget(st: dict, suite: str) -> float:
    return st["shared_budgets"].get(suite, st["shared_default"]) * st["scale"]


def _work(st: dict, suite: str) -> float:
    """The suite's time without the once-per-shard fixture setup (the budgeted figure)."""
    return st["times"].get(suite, 0.0) - st["shared"].get(suite, 0.0)


@pytest.hookimpl(hookwrapper=True)
def pytest_fixture_setup(fixturedef, request):
    """Times the setup of a fixture shared by several tests (module, class, package, session).

    It runs once in every shard that draws a test needing it, so its time grows with the shard
    count; it is kept out of the suite's budgeted time and budgeted per shard on its own.  A
    fixture's own dependencies are set up before this hook runs, so the figures do not overlap.
    """
    start = time.perf_counter()
    yield
    if fixturedef.scope == "function":
        return
    st = _state(request.config)
    item = st["current"]
    if item is not None:
        suite = suite_of(Path(str(item.path)), request.config.rootpath)
        st["shared"][suite] = st["shared"].get(suite, 0.0) + time.perf_counter() - start


class _Timer:
    """Sums setup + call + teardown time per suite (a plugin object: the hook needs config)."""

    def __init__(self, config: pytest.Config):
        self.config = config

    def pytest_runtest_logreport(self, report) -> None:
        if is_xdist_controller(self.config):
            return  # the workers time their own tests and hand the sums over (_Workers)
        st = _state(self.config)
        suite = suite_of(Path(str(report.fspath)), self.config.rootpath)
        st["times"][suite] = st["times"].get(suite, 0.0) + float(report.duration or 0.0)
        ph = st["phases"].setdefault(suite, {})
        ph[report.when] = ph.get(report.when, 0.0) + float(report.duration or 0.0)
        st["durations"][report.nodeid] = st["durations"].get(report.nodeid, 0.0) + float(
            report.duration or 0.0
        )
        if report.when == "setup":
            st["ran"].append(report.nodeid)


def shard_key(item: pytest.Item) -> str:
    """What ``--shard`` hashes for ``item``: its node id, or its module's path when the module is
    marked ``shard_by_module`` (the whole module then lands in one shard)."""
    if item.get_closest_marker(SHARD_BY_MODULE) is not None:
        return item.nodeid.split("::", 1)[0]
    return item.nodeid


class _Shard:
    """Keeps this shard's tests (a plugin object, so it can run after the other collection hooks)."""

    def __init__(self, config: pytest.Config):
        self.config = config

    def pytest_collectstart(self, collector: pytest.Collector) -> None:
        if isinstance(collector, pytest.Module):
            _state(self.config)["seen"].add(shard_report.file_of(collector.nodeid))

    @pytest.hookimpl(trylast=True)  # after -m, -k and --deselect have dropped theirs
    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> None:
        st = _state(self.config)
        index, count = st["shard"]
        nodeids = [item.nodeid for item in items]
        keys = [shard_key(item) for item in items]
        weights = None
        if (
            st["timings"] is not None
        ):  # the recorded seconds: shards of near equal time, not of count
            seconds, default, _ = st["timings"]
            weights = [seconds.get(shard_report.timing_key(n), default) for n in nodeids]
        if st["deal"] is None:
            keep = shard_report.select(keys, index, count, weights)
        else:
            keep = _keep_of_dealt(st, nodeids, keys, weights)
        st["collected"] = nodeids
        st["selected"] = [n for n, k in zip(nodeids, keep, strict=True) if k]
        dropped = [item for item, k in zip(items, keep, strict=True) if not k]
        if dropped:
            self.config.hook.pytest_deselected(items=dropped)
            items[:] = [item for item, k in zip(items, keep, strict=True) if k]
        if st["deal"] is not None:
            _heaviest_file_first(items, [w for w, k in zip(weights, keep, strict=True) if k])


def _keep_of_dealt(
    st: dict, nodeids: list[str], keys: list[str], weights: list[float]
) -> list[bool]:
    """Which of the collected tests a shard that was dealt files keeps, and what it reports for each
    of its files.  A test of a file the listing does not have is kept, and the merge names the file."""
    mine, listed = st["deal"]["mine"], st["deal"]["listed"]
    in_file: dict[str, list[int]] = {}
    for i, nodeid in enumerate(nodeids):
        in_file.setdefault(shard_report.file_of(nodeid), []).append(i)
    keep = [path not in listed for path in map(shard_report.file_of, nodeids)]
    for path, (parts, n) in mine.items():
        at = in_file.get(path, [])
        for part in parts:
            picked = shard_report.select([keys[i] for i in at], part, n, [weights[i] for i in at])
            for i, k in zip(at, picked, strict=True):
                keep[i] = keep[i] or k
        seen = path in st["seen"]  # None: the file was never collected, and the merge says so
        st["files"][path] = [
            parts,
            n,
            len(at) if seen else None,
            shard_report.digest(nodeids[i] for i in at) if seen else None,
        ]
    return keep


def _heaviest_file_first(items: list[pytest.Item], weights: list[float]) -> None:
    """Orders the kept tests by file, the file with the most recorded seconds here first (xdist
    hands the files out in this order); within a file the order stays."""
    paths = [shard_report.file_of(item.nodeid) for item in items]
    load: dict[str, float] = {}
    for path, weight in zip(paths, weights, strict=True):
        load[path] = load.get(path, 0.0) + weight
    order = sorted(range(len(items)), key=lambda i: (-load[paths[i]], paths[i]))
    items[:] = [items[i] for i in order]


class _Workers:
    """Collects the figures the xdist workers hand over (a plugin object: it needs config)."""

    def __init__(self, config: pytest.Config):
        self.config = config

    @pytest.hookimpl(optionalhook=True)  # the hook exists only where pytest-xdist is installed
    def pytest_testnodedown(self, node, error) -> None:
        out = (getattr(node, "workeroutput", None) or {}).get("hnx_suite_policy")
        if out is not None:
            merge_worker_state(_state(self.config), out)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus) -> None:
    st = _state(session.config)
    if is_xdist_worker(session.config):
        # the controller adds the workers' figures up, applies the budgets and writes the report
        session.config.workeroutput["hnx_suite_policy"] = {
            "times": st["times"],
            "shared": st["shared"],
            "phases": st["phases"],
            "ran": st["ran"],
            "durations": st["durations"],
            "quarantined": st["quarantined"],
            "collected": st["collected"],
            "selected": st["selected"],
            "files": st["files"],
        }
        return
    dealt = st["deal"]
    if (
        dealt is not None
        and session.exitstatus == pytest.ExitCode.NO_TESTS_COLLECTED
        and st["collected"] is not None
        and len(st["files"]) == len(dealt["mine"])
        and all(entry[2] is not None for entry in st["files"].values())
    ):  # its files hold no test for this run: the merge checks that file by file
        session.exitstatus = pytest.ExitCode.OK
    spent = [(suite, _work(st, suite), _budget(st, suite)) for suite in sorted(st["times"])] + [
        (f"{suite} (shared fixture setup)", secs, _shared_budget(st, suite))
        for suite, secs in sorted(st["shared"].items())
    ]
    st["over"] = [s for s in spent if s[1] > shard_report.FAIL_AT * s[2]]
    st["slow"] = [s for s in spent if s[2] < s[1] <= shard_report.FAIL_AT * s[2]]
    if (st["over"] or st.get("collected_disagree")) and session.exitstatus == 0:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
    out = session.config.getoption("shard_report")
    if out:
        index, count = st["shard"]
        data = shard_report.report(
            group="{}.{}".format(*sys.version_info[:2]),
            index=index,
            count=count,
            collected=st["collected"],
            selected=st["selected"],
            ran=st["ran"],
            times=st["times"],
            shared=st["shared"],
            phases=st["phases"],
            shared_budget=st["shared_default"] * st["scale"],
            shared_budgets={s: v * st["scale"] for s, v in st["shared_budgets"].items()},
            budgets={suite: secs * st["scale"] for suite, secs in st["budgets"].items()},
            default_budget=st["default"] * st["scale"],
            exitstatus=int(session.exitstatus),
            durations=st["durations"],
            deal=None if dealt is None else dealt["digest"],
            files=st["files"],
        )
        Path(out).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


def pytest_terminal_summary(terminalreporter, exitstatus, config: pytest.Config) -> None:
    st = _state(config)
    tr = terminalreporter
    if config.getoption("suite_times"):
        tr.section("suite time budgets")
        for suite, secs in sorted(st["times"].items(), key=lambda kv: -kv[1]):
            shared = st["shared"].get(suite, 0.0)
            tr.line(
                f"{secs - shared:8.1f}s / {_budget(st, suite):6.0f}s  {suite}"
                f"  (+ {shared:.1f}s shared fixture setup)"
            )
    if st["ignore"]:
        tr.line(
            f"change-aware selection ({IGNORE_ENV}): {len(st['ignore'])} test file(s) of "
            "tests/roles and tests/modules left out"
        )
    if st["quarantined"]:
        tr.section("quarantined tests")
        for q in st["quarantined"]:
            tr.line(q)
    if st.get("collected_disagree"):
        tr.line("the xdist workers collected different tests", red=True)
    for suite, secs, budget in st.get("slow", []):
        tr.line(
            shard_report.warning(
                f"{suite}: {secs:.1f}s > budget {budget:.0f}s (red above {shard_report.FAIL_AT:g} x)"
            )
        )
    if st["over"]:
        tr.section("suite time budget exceeded", red=True)
        for suite, secs, budget in st["over"]:
            tr.line(
                f"{suite}: {secs:.1f}s > budget {budget:.0f}s (suite_budgets in pyproject.toml)",
                red=True,
            )
