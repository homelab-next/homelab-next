# SPDX-License-Identifier: Apache-2.0
"""Q-02: the suite policy plugin -- per-suite time budgets, no silent skips, bounded quarantine."""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
import textwrap
from datetime import date
from pathlib import Path

import pytest

from tests import shard_report
from tests import suite_policy as sp

ROOT = str(Path(__file__).resolve().parents[2])
TODAY = date(2026, 1, 1)


def doubled_test_names(root: Path) -> dict[str, list[str]]:
    """Test files with one name in two folders that are no packages: pytest imports both as the same
    top-level module and stops at the second ("import file mismatch"), in every shard that draws it."""
    seen: dict[str, list[str]] = {}
    for top in ("tests", "tools/tests", "conformance"):
        for path in sorted((root / top).rglob("test_*.py")):
            if not (path.parent / "__init__.py").exists():
                seen.setdefault(path.name, []).append(path.relative_to(root).as_posix())
    return {name: paths for name, paths in seen.items() if len(paths) > 1}


@pytest.mark.static
def test_no_two_test_files_share_a_name(tmp_path):
    assert doubled_test_names(Path(ROOT)) == {}
    for folder in ("a", "b", "package"):
        (tmp_path / "tests" / folder).mkdir(parents=True)
        (tmp_path / "tests" / folder / "test_record.py").write_text("")
    (tmp_path / "tests" / "package" / "__init__.py").write_text("")
    assert doubled_test_names(tmp_path) == {
        "test_record.py": ["tests/a/test_record.py", "tests/b/test_record.py"]
    }


def test_parse_budgets():
    assert sp.parse_budgets(["tests/roles = 480", " tools/tests/ =2.5"]) == {
        "tests/roles": 480.0,
        "tools/tests": 2.5,
    }
    with pytest.raises(pytest.UsageError):
        sp.parse_budgets(["tests/roles 480"])


def test_suite_of(tmp_path):
    assert sp.suite_of(tmp_path / "tests" / "lake" / "x" / "test_a.py", tmp_path) == "tests/lake"
    assert sp.suite_of(tmp_path / "tools" / "tests" / "test_a.py", tmp_path) == "tools/tests"
    assert sp.suite_of(tmp_path / "tests" / "test_a.py", tmp_path) == "tests"
    assert sp.suite_of(tmp_path / "test_a.py", tmp_path) == "."


def test_skip_reasons():
    pats = ["^could not import '[A-Za-z0-9_.]+'", r"\bnot installed\b"]
    assert sp.skip_reason_allowed("could not import 'duckdb': No module named 'duckdb'", pats)
    assert sp.skip_reason_allowed("shellcheck not installed", pats)
    assert not sp.skip_reason_allowed("flaky, fix later", pats)
    assert not sp.skip_reason_allowed("", pats)
    assert not sp.skip_reason_allowed("unconditional skip", pats)


def test_a_skip_by_python_version_has_a_reason_the_policy_allows(pytestconfig):
    """Pull requests run on newer Pythons only, so a wrong reason first shows in the nightly run on the oldest."""
    pats = pytestconfig.getini("skip_reasons")
    seen, wrong = 0, []
    for path in sorted(Path(ROOT, "tests").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "version_info" not in text:
            continue
        for call in ast.walk(ast.parse(text)):
            if not isinstance(call, ast.Call) or not ast.unparse(call.func).endswith("mark.skipif"):
                continue
            if not call.args or "version_info" not in ast.unparse(call.args[0]):
                continue
            seen += 1
            reason = next((k.value for k in call.keywords if k.arg == "reason"), None)
            literal = reason.value if isinstance(reason, ast.Constant) else ""
            if not sp.skip_reason_allowed(str(literal), pats):
                wrong.append(f"{path.relative_to(ROOT)}:{call.lineno}: {literal!r}")
    assert seen, "no skip by Python version found: does the search still fit?"
    assert not wrong, "give a reason that matches skip_reasons in pyproject.toml: " + "; ".join(
        wrong
    )


@pytest.mark.parametrize(
    "kwargs, problem",
    [
        ({"owner": "data-team", "until": "2026-02-01", "reason": "flaky"}, None),
        ({"owner": "data-team", "until": "2026-01-01", "reason": "flaky"}, None),  # last day
        ({"owner": "data-team", "until": "2025-12-31", "reason": "flaky"}, "expired on 2025-12-31"),
        ({"until": "2026-02-01", "reason": "flaky"}, "needs owner"),
        ({"owner": "data-team", "reason": "flaky"}, "needs until"),
        ({"owner": "data-team", "until": "2026-02-01"}, "needs reason"),
        ({"owner": "data-team", "until": "soon", "reason": "flaky"}, "not a YYYY-MM-DD"),
        ({"owner": "data-team", "until": "2026-06-01", "reason": "flaky"}, "more than 90 days"),
    ],
)
def test_check_quarantine(kwargs, problem):
    got = sp.check_quarantine(kwargs, TODAY, 90)
    assert (got is None) if problem is None else (problem in got), got


@pytest.mark.parametrize(
    ("env", "want"),
    [
        ({}, set()),
        ({"HNX_REQUIRE_TOOLS": " zizmor , nats-server ,"}, {"zizmor", "nats-server"}),
        ({"HNX_REQUIRE_GO": "1"}, {"go"}),  # the older switch still works
        ({"HNX_REQUIRE_GO": "0", "HNX_REQUIRE_TOOLS": "docker"}, {"docker"}),
        ({"HNX_REQUIRE_GO": "1", "HNX_REQUIRE_TOOLS": "go,actionlint"}, {"go", "actionlint"}),
    ],
)
def test_required_tools(env, want):
    assert sp.required_tools(env) == want


@pytest.mark.parametrize(
    ("env", "outcome", "why"),
    [
        ({}, pytest.skip.Exception, "hnx-fake-lint is not installed"),
        ({"HNX_REQUIRE_TOOLS": "other"}, pytest.skip.Exception, "hnx-fake-lint is not installed"),
        (
            {"HNX_REQUIRE_TOOLS": "hnx-fake-lint"},
            pytest.fail.Exception,
            "HNX_REQUIRE_TOOLS requires",
        ),
    ],
)
def test_require_tool_skips_or_fails(monkeypatch, tmp_path, env, outcome, why):
    monkeypatch.setenv("PATH", str(tmp_path))  # nothing here
    monkeypatch.delenv("HNX_REQUIRE_TOOLS", raising=False)
    monkeypatch.delenv("HNX_REQUIRE_GO", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(outcome, match=why):
        sp.require_tool("hnx-fake-lint")


def test_require_tool_takes_a_failing_stand_in_for_no_tool(monkeypatch, tmp_path):
    """On a host without Docker tools/ci_local.py puts a failing stand-in where a runner has it: a test
    that fakes nothing and needs the real one is skipped there, not red (the 24 rule tests, 2026-12-31)."""
    tool = tmp_path / "hnx-fake-lint"
    tool.write_text("#!/bin/sh\nexit 125\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv("HNX_REQUIRE_TOOLS", raising=False)
    monkeypatch.setenv("HNX_STAND_IN_TOOLS", "podman, hnx-fake-lint")
    with pytest.raises(pytest.skip.Exception, match="hnx-fake-lint is not installed"):
        sp.require_tool("hnx-fake-lint", lambda: True)
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", "hnx-fake-lint")
    with pytest.raises(pytest.fail.Exception):
        sp.require_tool("hnx-fake-lint")


def test_the_local_run_names_its_stand_ins_to_the_tests(monkeypatch, tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "ci_local_for_stand_ins", Path(ROOT) / "tools/ci_local.py"
    )
    ci_local = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, ci_local)
    spec.loader.exec_module(ci_local)
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: True))
    host = ci_local.Host(sys.executable)
    assert not any(a.startswith("HNX_STAND_IN_TOOLS=") for a in host.wrap(["true"], {}, True)[0])
    monkeypatch.setattr(ci_local, "ENGINES", ("hnx-no-such-engine",))
    host.hide_the_seat(tmp_path)
    assert "HNX_STAND_IN_TOOLS=hnx-no-such-engine" in host.wrap(["true"], {}, True)[0]


def test_require_tool_returns_the_path_and_honours_its_availability_check(monkeypatch, tmp_path):
    tool = tmp_path / "hnx-fake-lint"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", "hnx-fake-lint")
    assert sp.require_tool("hnx-fake-lint") == str(tool)
    with pytest.raises(pytest.fail.Exception):  # on PATH but not usable (docker without compose)
        sp.require_tool("hnx-fake-lint", lambda: False)


def test_a_missing_required_tool_is_named_missing_not_unusable(monkeypatch, tmp_path):
    """The unusable wording (needs root, no user namespace) was used for a tool that is not
    installed at all, so the failure sent the reader after the wrong problem."""
    monkeypatch.setenv("PATH", str(tmp_path))  # nothing here
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", "hnx-fake-lint")
    with pytest.raises(pytest.fail.Exception, match="hnx-fake-lint is not on PATH") as info:
        sp.require_tool("hnx-fake-lint", lambda: False, unusable="needs root (not available)")
    assert "needs root" not in str(info.value)


def test_a_required_tools_skip_is_a_failure_end_to_end(tmp_path):
    _project(
        tmp_path,
        a__test_tools="""
            from tests.suite_policy import require_tool

            def test_needs_lint():
                require_tool("hnx-fake-lint")

            def test_needs_other():
                require_tool("hnx-fake-other")
        """,
    )
    proc = _pytest(tmp_path, env={"HNX_REQUIRE_TOOLS": "hnx-fake-lint"})
    assert proc.returncode == 1, proc.stdout
    assert "HNX_REQUIRE_TOOLS requires it" in proc.stdout
    assert "1 failed, 1 skipped" in proc.stdout
    assert _pytest(tmp_path).returncode == 0  # without the variable both are ordinary skips


def test_the_requires_tool_marker_skips_or_fails_before_any_fixture(tmp_path):
    """The marker calls require_tool before the module's fixtures: a required tool that is
    missing fails the test, never a fixture that shells out to it first."""
    _project(
        tmp_path,
        a__test_marked="""
            import pytest

            pytestmark = pytest.mark.requires_tool("hnx-fake-lint")

            @pytest.fixture(scope="module")
            def ran():
                raise AssertionError("the fixture ran before the tool check")

            def test_one(ran):
                pass

            @pytest.mark.requires_tool("sh", "hnx-fake-other")
            def test_two():
                pass
        """,
    )
    proc = _pytest(tmp_path)
    assert proc.returncode == 0, proc.stdout
    assert "2 skipped" in proc.stdout and "hnx-fake-lint is not installed" in proc.stdout
    proc = _pytest(tmp_path, env={"HNX_REQUIRE_TOOLS": "hnx-fake-lint"})
    assert proc.returncode == 1, proc.stdout
    assert "HNX_REQUIRE_TOOLS requires it" in proc.stdout
    assert "the fixture ran before" not in proc.stdout


@pytest.mark.parametrize(
    "reason, required, want",
    [
        ("could not import 'pyiceberg': No module named 'pyiceberg'", {"pyiceberg"}, "pyiceberg"),
        ("could not import 'ansible.errors': no", {"ansible"}, "ansible"),
        ("could not import 'ansible.errors': no", {"ansible.errors"}, "ansible.errors"),
        ("could not import 'ansiblex': no", {"ansible"}, None),
        ("could not import 'duckdb': no", set(), None),
        ("shellcheck is not installed", {"shellcheck"}, None),
    ],
)
def test_required_module_skipped(reason, required, want):
    assert sp.required_module_skipped(reason, required) == want


def test_a_required_modules_importorskip_is_a_failure_end_to_end(tmp_path):
    _project(
        tmp_path,
        a__test_extras="""
            import pytest

            def test_needs_extra():
                pytest.importorskip("hnx_fake_optional_extra.sub")

            def test_needs_other():
                pytest.importorskip("hnx_fake_other_extra")
        """,
    )
    proc = _pytest(tmp_path, env={"HNX_REQUIRE_MODULES": "hnx_fake_optional_extra"})
    assert proc.returncode == 1, proc.stdout
    assert "HNX_REQUIRE_MODULES requires it" in proc.stdout
    assert "1 failed, 1 skipped" in proc.stdout
    assert _pytest(tmp_path).returncode == 0  # without the variable both are ordinary skips


@pytest.mark.static
def test_no_test_skips_through_its_own_shutil_which():
    """A ``skipif(shutil.which(...))`` decides the skip itself, so HNX_REQUIRE_TOOLS can never
    turn it into a failure: every tool check goes through require_tool or the marker."""
    own = re.compile(r"skipif\(\s*(?:not\s+)?shutil\.which\(")
    offenders = []
    for base in ("tests", "tools/tests", "conformance"):
        for f in sorted((Path(ROOT) / base).rglob("*.py")):
            if f.name in ("suite_policy.py", "test_suite_policy.py"):  # they name the form
                continue
            text = f.read_text(encoding="utf-8")
            offenders += [f"{f.relative_to(ROOT)}: {m[0]}" for m in own.finditer(text)]
    assert offenders == []


@pytest.mark.static
def test_the_job_with_the_extras_requires_them():
    """CI's test job on the Python that installs the lake, mcp and ansible extras makes their
    imports and ansible-playbook required, so they fail there instead of skipping."""
    import yaml

    ci = yaml.safe_load((Path(ROOT) / ".github" / "workflows" / "ci.yml").read_text())
    job = ci["jobs"]["test"]
    (py313,) = [p for p in job["strategy"]["matrix"]["python"] if p["version"] == "3.13"]
    assert {"lake", "mcp", "ansible"} <= set(py313["extras"].split(","))
    assert set(py313["require-modules"].split(",")) >= {"duckdb", "pyiceberg", "mcp", "ansible"}
    assert "ansible-playbook" in py313["require-tools"].split(",")
    (run,) = [s for s in job["steps"] if "pytest" in s.get("run", "")]
    assert run["env"]["HNX_REQUIRE_MODULES"] == "${{ matrix.python.require-modules }}"
    assert run["env"]["HNX_REQUIRE_TOOLS"] == "${{ matrix.python.require-tools }}"


CI_REQUIRED = (
    "actionlint", "zizmor", "nats-server", "docker", "go", "nft", "dnsmasq", "unshare", "setpriv",
)  # fmt: skip


@pytest.mark.static
def test_the_tools_ci_requires_are_only_skipped_through_the_helper():
    """A skip that names one of these tools in its own words is outside the HNX_REQUIRE_TOOLS
    contract (CI could not turn it into a failure): it must go through require_tool."""
    tools = "|".join(map(re.escape, CI_REQUIRED))
    own = re.compile(
        rf"(?:pytest\.skip\(|reason=)\s*f?[\"'][^\"']*\b(?:{tools})\b[^\"']*\bnot "
        r"(?:installed|available)\b"
    )
    offenders = []
    for base in ("tests", "tools/tests", "conformance"):
        for f in sorted((Path(ROOT) / base).rglob("*.py")):
            if f.name == "suite_policy.py" or f.name == "test_suite_policy.py":
                continue
            for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                if own.search(line):
                    offenders.append(f"{f.relative_to(ROOT)}:{n}: {line.strip()}")
    assert offenders == []


#: Probes that predate the rule, shrink-only: a function that looks a tool up with shutil.which and
#: then skips or returns False decides the skip itself, so HNX_REQUIRE_TOOLS cannot make a missing
#: tool a failure.  Move one to require_tool (or the requires_tool marker) and delete its line;
#: a line whose probe is gone fails the test below.
LOCAL_PROBE_BASELINE = {
    "tests/browser/test_maps_browser.py::_node",
    "tests/compose/test_lab_in_a_box.py::docker_compose_available",
    "tests/decide/test_decide_lint.py::test_the_repository_specs_pass",
    "tests/decide/test_decide_lint.py::test_untracked_spec_fails_in_git",
    "tests/decide/test_decide_lint.py::test_frozen_and_negative_dirs_are_not_discovered",
    "tests/decide/test_decide_lint.py::test_not_a_git_tree_cannot_be_measured",
    "tests/overlay/test_private_overlay_example.py::_loader_step",
    "tests/overlay/test_private_overlay_example.py::_bash",
    "tests/overlay/test_private_overlay_example.py::upstream",
    "tests/overlay/test_private_overlay_example.py::hook",
    "tests/packaging/pkgbuild.py::export_tree",
    "tests/roles/test_role_render.py::docker_compose_ok",
    "tests/workflows/test_workflows_validate.py::test_r01_untracked_pack_fails_in_git",
}
#: root-only tests that skip on the euid themselves (module level); the agent memory retraction
#: tests are in another change's files
ROOT_SKIP_BASELINE = {
    "tests/agent/test_agent_memory_retraction.py",
    "tests/agent/test_agent_memory_retraction_audit.py",
}


def _test_sources():
    for base in ("tests", "tools/tests", "conformance"):
        for f in sorted((Path(ROOT) / base).rglob("*.py")):
            if f.name not in ("suite_policy.py", "test_suite_policy.py"):
                yield f.relative_to(ROOT).as_posix(), ast.parse(f.read_text(encoding="utf-8"))


def _scopes(tree: ast.AST):
    """(name, nodes) for each function (decorators and nested code included) and for the
    module-level statements outside any function (name ``<module>``)."""
    body = getattr(tree, "body", [])
    top = [n for n in body if not isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]
    decorators = [
        d
        for n in body
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        for d in n.decorator_list
    ]
    yield "<module>", [m for n in [*top, *decorators] for m in ast.walk(n)]
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            yield fn.name, list(ast.walk(fn))


def _skip_names(tree: ast.AST) -> set[str]:
    """Names a call can skip through: ``pytest.skip``, ``pytest.mark.skipif`` and any alias
    (``skip = pytest.skip``, ``from pytest import skip``)."""
    names = {"pytest.skip", "pytest.skipif", "pytest.mark.skipif", "skipif", "skip"}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and ast.unparse(n.value) in names:
            names |= {ast.unparse(t) for t in n.targets}
    return names


def _calls(nodes: list[ast.AST]) -> list[str]:
    return [ast.unparse(n.func) for n in nodes if isinstance(n, ast.Call)]


def _is_which(call: str) -> bool:
    return call == "which" or call.endswith(".which")


def local_probes(tree: ast.AST) -> list[str]:
    """Names of the scopes of ``tree`` that look a tool up with ``which`` (``shutil.which`` or
    ``from shutil import which``) and then decide a skip themselves: a skip call or ``skipif``
    (aliases included), or an answer of False, None or a bare ``return``."""
    skips = _skip_names(tree)
    found = []
    for name, nodes in _scopes(tree):
        calls = _calls(nodes)
        answers_no = any(
            isinstance(n, ast.Return)
            and (n.value is None or (isinstance(n.value, ast.Constant) and not n.value.value))
            for n in nodes
        )
        if any(map(_is_which, calls)) and (answers_no or any(c in skips for c in calls)):
            found.append(name)
    return found


def root_skips(tree: ast.AST) -> list[str]:
    """Names of the scopes of ``tree`` that skip on the process's uid or euid: a skip call or
    ``skipif`` (aliases included) that itself reads ``geteuid``/``getuid``, or an ``if`` on one
    whose body skips."""

    def reads_uid(node: ast.AST) -> bool:
        return any(
            ast.unparse(c.func).rsplit(".", 1)[-1] in ("geteuid", "getuid")
            for c in ast.walk(node)
            if isinstance(c, ast.Call)
        )

    skips = _skip_names(tree)
    found = []
    for name, nodes in _scopes(tree):
        for n in nodes:
            skip_call = isinstance(n, ast.Call) and ast.unparse(n.func) in skips
            if (skip_call and reads_uid(n)) or (
                isinstance(n, ast.If)
                and reads_uid(n.test)
                and any(
                    ast.unparse(c.func) in skips for c in ast.walk(n) if isinstance(c, ast.Call)
                )
            ):
                found.append(name)
                break
    return found


def test_no_new_local_probe_and_skip():
    """A function of a test file that finds a tool with shutil.which and then skips or returns
    False, or a skipif on the euid, decides the skip itself: HNX_REQUIRE_TOOLS can never turn it
    into a failure (the nft -c and dnsmasq --test checks skipped for good in CI that way).  New
    ones go through tests.suite_policy: require_tool, require_nft_check, require_dnsmasq,
    require_root_setpriv or the requires_tool marker."""
    probes, roots = set(), set()
    for rel, tree in _test_sources():
        probes |= {f"{rel}::{name}" for name in local_probes(tree)}
        if root_skips(tree):
            roots.add(rel)
    assert sorted(probes - LOCAL_PROBE_BASELINE) == []
    assert sorted(roots - ROOT_SKIP_BASELINE) == []
    assert sorted(LOCAL_PROBE_BASELINE - probes) == [], "delete the baseline lines already fixed"
    assert sorted(ROOT_SKIP_BASELINE - roots) == [], "delete the baseline lines already fixed"


def test_the_policy_catches_a_local_probe_and_a_root_skip():
    probe = ast.parse(
        "import shutil, pytest\n"
        "def _can(tmp):\n"
        "    if not shutil.which('nft'):\n"
        "        return False\n"
        "    return True\n"
        "def test_x():\n"
        "    if shutil.which('dnsmasq') is None:\n"
        "        pytest.skip('dnsmasq is not installed')\n"
    )
    assert local_probes(probe) == ["_can", "test_x"]
    assert root_skips(ast.parse("import os, pytest\nR = pytest.mark.skipif(os.geteuid() != 0)"))
    assert not root_skips(ast.parse("import os\nx = os.geteuid()"))
    assert local_probes(ast.parse("def test_y():\n    assert True\n")) == []
    # the shapes a first version missed
    for src in (
        "import shutil\ndef _p():\n    if not shutil.which('nft'):\n        return None\n",
        "import shutil\ndef _p():\n    if not shutil.which('nft'):\n        return\n",
        "from shutil import which\nimport pytest\n"
        "def test_x():\n    if not which('nft'):\n        pytest.skip('gone')\n",
        "import shutil, pytest\nX = shutil.which('nft')\n"
        "@pytest.mark.skipif(X is None, reason='checker is not available')\ndef test_x(): ...\n",
        "import shutil, pytest\nskip = pytest.skip\n"
        "def test_x():\n    if not shutil.which('nft'):\n        skip('gone')\n",
    ):
        assert local_probes(ast.parse(src)), src
    assert not local_probes(ast.parse("import shutil\ndef _node():\n    return shutil.which('n')"))
    for src in (
        "import os, pytest\ndef test_x():\n    if os.geteuid() != 0:\n"
        "        pytest.skip('root is not available')\n",
        "import os, pytest\nR = pytest.mark.skipif(os.getuid() != 0, reason='x')\n",
        "import os, pytest\nskip = pytest.skip\ndef test_x():\n    if os.geteuid():\n"
        "        skip('x')\n",
    ):
        assert root_skips(ast.parse(src)), src


@pytest.mark.static
def test_the_real_tool_checks_go_through_the_required_tools():
    """The nft -c, dnsmasq --test and setpriv tests ask for their tools through the helpers (so
    HNX_REQUIRE_TOOLS makes a missing one a failure), and the CI job that installs the tools
    requires every one of them and runs those files."""
    import yaml

    wanted = {
        "tests/network/test_external_tools.py": ("require_nft_check", "require_dnsmasq"),
        "tests/network/test_wan6.py": ("require_nft_check",),
        "tests/network/test_ipv6_render.py": ("require_nft_check",),
        "tests/roles/test_control_roles.py": ("require_nft_check",),
        "tests/orchestration/test_orchestration_readonly.py": ("require_root_setpriv",),
    }
    for rel, helpers in wanted.items():
        text = (Path(ROOT) / rel).read_text(encoding="utf-8")
        assert all(f"{h}()" in text for h in helpers), rel
    ci = yaml.safe_load((Path(ROOT) / ".github" / "workflows" / "ci.yml").read_text())
    steps = ci["jobs"]["real-tools"]["steps"]
    (run,) = [s for s in steps if "pytest" in s.get("run", "")]
    assert set(run["env"]["HNX_REQUIRE_TOOLS"].split(",")) >= {
        "nft", "dnsmasq", "unshare", "setpriv",
    }  # fmt: skip
    # the test ids sit in the step's env (scripts reality reads a path that starts a run line as a
    # script it runs), and the run passes each variable to pytest
    named = " ".join(str(v) for v in run["env"].values())
    for rel in wanted:
        assert rel in named, rel
    for var in ("REAL_TOOL_TESTS", "ROOT_TESTS"):
        assert f"${var}" in run["run"] and var in run["env"], var


def test_the_go_suite_stops_a_hanging_test_before_gos_own_ten_minutes():
    """A failed assertion can leave a stalled test server waiting: go stops the package at -timeout and
    prints which test it was."""
    import yaml

    ci = yaml.safe_load((Path(ROOT) / ".github" / "workflows" / "ci.yml").read_text())
    runs = [
        line
        for job in ci["jobs"].values()
        for step in job.get("steps", [])
        for line in step.get("run", "").splitlines()
        if re.search(r"\bgo test\b.*\./\.\.\.", line) and not line.lstrip().startswith("#")
    ]
    assert runs, "the step that runs the whole Go suite is not found: this test reads nothing"
    for line in runs:
        limit = re.search(r" -timeout=([1-9])m ", line)
        assert limit, line.strip()


def test_a_required_nft_that_cannot_check_fails_instead_of_skipping(monkeypatch):
    """nft is on PATH but the user and network namespace cannot be made (the runner's AppArmor
    restriction): a skip by default, a failure where HNX_REQUIRE_TOOLS names unshare."""
    monkeypatch.setattr(sp.shutil, "which", lambda name, path=None: f"/usr/sbin/{name}")
    monkeypatch.setattr(sp, "_userns_can_check", lambda nft: False)
    monkeypatch.delenv("HNX_REQUIRE_TOOLS", raising=False)
    with pytest.raises(
        pytest.skip.Exception, match="unshare cannot create a user and network namespace"
    ):
        sp.require_nft_check()
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", "nft,dnsmasq,unshare")
    with pytest.raises(pytest.fail.Exception, match="HNX_REQUIRE_TOOLS requires it"):
        sp.require_nft_check()
    monkeypatch.setattr(sp.shutil, "which", lambda name, path=None: None)
    with pytest.raises(pytest.fail.Exception, match="dnsmasq is not on PATH"):
        sp.require_dnsmasq()


def test_setpriv_as_a_normal_user_is_a_failure_where_it_is_required(monkeypatch):
    monkeypatch.setattr(sp.shutil, "which", lambda name, path=None: "/usr/bin/setpriv")
    monkeypatch.setattr(sp.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", "setpriv")
    with pytest.raises(pytest.fail.Exception, match="setpriv needs root"):
        sp.require_root_setpriv()
    monkeypatch.setattr(sp.os, "geteuid", lambda: 0)
    assert sp.require_root_setpriv() == "/usr/bin/setpriv"


def _project(tmp_path, ini_budgets="", **files):
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\n"
        "suite_budget_default = 60\n"
        f"suite_budgets =\n    {ini_budgets or 'unused = 1'}\n"
        "skip_reasons =\n    ^could not import '[A-Za-z0-9_.]+'\n    \\bnot installed\\b\n"
    )
    for rel, text in files.items():
        p = tmp_path / (rel.replace("__", "/") + ".py")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))


def _pytest(tmp_path, *extra, env=None, plugin=True):
    argv = ["-p", "tests.suite_policy"] if plugin else []
    argv += ["-p", "no:cacheprovider", "-q", "-rA"]
    argv += ["-c", str(tmp_path / "pytest.ini"), "--rootdir", str(tmp_path), *extra]
    e = {
        "PYTHONPATH": ROOT,
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HNX_TODAY": "2026-01-01",
        "HNX_SHARD_TIMINGS": os.environ.get(
            "HNX_SHARD_TIMINGS", "/nonexistent/timings.json"
        ),  # else the hash split
    }
    e.update(env or {})
    return subprocess.run(
        [sys.executable, "-m", "pytest", *argv, str(tmp_path)],
        capture_output=True, text=True, cwd=tmp_path, env=e, check=False,
    )  # fmt: skip


SKIPS = """
    import pytest

    def test_allowed_skip():
        pytest.skip("shellcheck not installed")

    def test_silent_skip():
        pytest.skip("flaky, fix later")

    @pytest.mark.skip
    def test_skip_without_reason():
        pass

    @pytest.mark.xfail(reason="known bug", strict=True)
    def test_xfail_is_not_a_skip():
        assert False

    @pytest.mark.quarantine(owner="data-team", until="2026-02-01", reason="flaky on slow disks")
    def test_quarantined_failure_does_not_break_the_build():
        assert False

    @pytest.mark.quarantine(owner="data-team", until="2025-12-01", reason="flaky")
    def test_expired_quarantine_fails():
        pass

    @pytest.mark.quarantine(until="2026-02-01", reason="flaky")
    def test_quarantine_without_owner_fails():
        pass
"""
MODULE_OK = """
    import pytest

    pytest.importorskip("hnx_fake_optional_extra")
"""
MODULE_SILENT = """
    import pytest

    pytest.skip("not ready", allow_module_level=True)
"""


def test_skips_and_quarantine_end_to_end(tmp_path):
    _project(
        tmp_path,
        a__test_skips=SKIPS,
        a__test_module_ok=MODULE_OK,
    )
    proc = _pytest(tmp_path)
    out = proc.stdout
    assert proc.returncode == 1, out
    assert "SKIPPED [1] a/test_skips.py" in out and "shellcheck not installed" in out
    assert "SKIPPED [1] a/test_module_ok.py" in out  # an absent optional extra
    assert "FAILED a/test_skips.py::test_silent_skip" in out
    assert "ERROR a/test_skips.py::test_skip_without_reason" in out  # refused at setup
    assert "XFAIL a/test_skips.py::test_xfail_is_not_a_skip" in out
    assert "XFAIL a/test_skips.py::test_quarantined_failure_does_not_break_the_build" in out
    assert "quarantined until 2026-02-01 by data-team" in out
    assert "ERROR a/test_skips.py::test_expired_quarantine_fails" in out  # refused at setup
    assert "quarantine expired on 2025-12-01 (owner data-team)" in out
    assert "ERROR a/test_skips.py::test_quarantine_without_owner_fails" in out  # refused at setup
    assert "quarantined tests" in out
    assert "1 failed, 2 skipped, 2 xfailed, 3 errors" in out


def test_without_the_plugin_the_same_suite_passes_silently(tmp_path):
    silent = "import pytest\n\ndef test_silent_skip():\n    pytest.skip('flaky, fix later')\n"
    _project(tmp_path, a__test_silent=silent)
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    proc = _pytest(tmp_path, plugin=False)
    assert proc.returncode == 0, proc.stdout  # the gap the plugin closes
    assert "1 skipped" in proc.stdout


def test_a_silent_module_level_skip_is_a_collection_error(tmp_path):
    _project(tmp_path, a__test_module_silent=MODULE_SILENT)
    proc = _pytest(tmp_path)
    assert proc.returncode == 2, proc.stdout  # collection errors interrupt the session
    assert "ERROR a/test_module_silent.py" in proc.stdout
    assert "silent skip: reason 'not ready'" in proc.stdout


def test_all_good_passes(tmp_path):
    _project(tmp_path, a__test_ok="def test_ok():\n    pass\n", a__test_module_ok=MODULE_OK)
    proc = _pytest(tmp_path, "--suite-times")
    assert proc.returncode == 0, proc.stdout
    assert "suite time budgets" in proc.stdout


SLOW = """
    import time

    def test_slow():
        time.sleep(0.3)
"""


def test_a_suite_over_its_budget_is_warned_about_and_passes(tmp_path):
    _project(
        tmp_path, ini_budgets="slow = 0.2", slow__test_slow=SLOW
    )  # 0.3s: over it, under twice it
    proc = _pytest(tmp_path, env={"GITHUB_ACTIONS": ""})
    assert proc.returncode == 0, proc.stdout
    assert "WARNING: slow: 0.3s > budget 0s (red above 2 x)" in proc.stdout
    assert "suite time budget exceeded" not in proc.stdout


def test_suite_over_twice_its_budget_fails_the_session(tmp_path):
    _project(
        tmp_path,
        ini_budgets="slow = 0.1",
        slow__test_slow=SLOW,
        fast__test_ok="def test_ok():\n    pass\n",
    )
    proc = _pytest(tmp_path)
    assert proc.returncode == 1, proc.stdout
    assert "2 passed" in proc.stdout
    assert "suite time budget exceeded" in proc.stdout
    assert "slow: 0.3s > budget 0s" in proc.stdout
    assert "fast:" not in proc.stdout.split("suite time budget exceeded")[1]
    # a slow machine scales every budget instead of editing them
    ok = _pytest(tmp_path, env={"HNX_SUITE_BUDGET_SCALE": "100"})
    assert ok.returncode == 0, ok.stdout


@pytest.mark.static
def test_this_suite_is_configured():
    import tomllib

    cfg = tomllib.loads((Path(ROOT) / "pyproject.toml").read_text())["tool"]["pytest"]
    ini = cfg["ini_options"]
    assert float(ini["suite_budget_default"]) > 0
    assert sp.parse_budgets(ini["suite_budgets"])
    assert ini["skip_reasons"]
    assert (Path(ROOT) / "conftest.py").read_text().count("tests.suite_policy") == 1


@pytest.mark.static
def test_the_budgets_absorb_runner_noise_and_still_catch_a_runaway_suite():
    """The budgets are a tripwire (operator 2026-11-23): the figures seen on green and red runs of
    main (roles 8112-10543 s) and a pool runner's ~27% slower cores pass, a suite that doubles is
    warned about and one that triples fails.  Raising a figure without the evidence that it was too
    tight breaks the second half."""
    import tomllib

    ini = tomllib.loads((Path(ROOT) / "pyproject.toml").read_text())["tool"]["pytest"][
        "ini_options"
    ]
    budgets = sp.parse_budgets(ini["suite_budgets"])
    seen = {  # the largest total seen over recent hosted runs, seconds (2026-11-23; tests/modules and tests/mcp
        # 2026-12-12: #910 summed 920.2 s and 203.5 s under the 1.75 xdist scale, i.e. 525.8 s and 116.3 s;
        # tests/roles 2026-12-15: main e169f46a summed 29526.5 s, every test green, i.e. 16872.3 s;
        # tests/modules 2026-12-18: main b1ebac69 summed 1381.4 s, every test green, i.e. 789.4 s;
        # tests/conform_sweeps and tests/conform 2026-12-20: the first 48-shard run, #1112 run 50696729836,
        # summed 505.0 s and 310.8 s, every test green, i.e. 288.6 s and 177.6 s;
        # tests/conform 2026-12-22: #1232's hosted run summed 444.9 s, i.e. 254.2 s;
        # roles, conform_sweeps, mcp 2026-12-22: run 51008685156 summed 32610, 607 and 262 s;
        # tests/modules and tools/tests 2026-12-26: runs 52021867441 and 52021198225 summed 4750.1 s and
        # 1070.6 s, every test green, i.e. 2714.3 s and 611.8 s)
        "tests/roles": 18634.3, "tests/modules": 2714.3, "tests/conform_sweeps": 347.0,
        "tests/conform": 254.2, "tests/graph": 138.7, "tests/schemas": 108.3, "tests/agent": 60.8,
        "tools/tests": 611.8, "tests/mcp": 149.9, "tests/gates": 66.9, "tests/compute": 62.6,
    }  # fmt: skip
    # the merge holds these unscaled (load_shared_limits), so the figure is over the measured seconds themselves
    assert sp.parse_budgets(ini["suite_shared_budgets"])["tests/browser"] >= 26.6 * 1.4
    for suite, worst in seen.items():
        assert worst * 1.35 <= budgets[suite], (suite, "too tight for a slow runner")
        assert worst * 2 > budgets[suite], (suite, "a doubled suite would not be warned about")
        assert worst * 3 > shard_report.FAIL_AT * budgets[suite], (
            suite,
            "a tripled suite would pass",
        )


@pytest.mark.parametrize("text", ["0/3", "4/3", "1/0", "3", "a/b", "1/2/3", ""])
def test_parse_shard_refuses(text):
    with pytest.raises(ValueError):
        shard_report.parse_shard(text)


def test_select_spreads_the_tests_over_the_shards_whatever_their_order():
    ids = [f"tests/x/test_{k // 10}.py::test_{k}" for k in range(400)]
    picks = [shard_report.select(ids, i, 4) for i in (1, 2, 3, 4)]
    assert all(sum(col) == 1 for col in zip(*picks, strict=True))  # each test in exactly one
    assert all(70 < sum(p) < 130 for p in picks), [sum(p) for p in picks]
    # by node id, not position: another collection order keeps every test in its shard
    assert shard_report.select(ids[::-1], 2, 4) == picks[1][::-1]
    assert shard_report.parse_shard("2/3") == (2, 3)
    assert shard_report.select(ids, 1, 1) == [True] * 400


def test_select_by_recorded_seconds_evens_out_the_shards_and_keeps_each_test_once():
    ids = [f"tests/x/test_{k // 10}.py::test_{k}" for k in range(400)]
    secs = [30.0 if k % 40 == 0 else 1.0 + (k % 7) for k in range(400)]  # a few heavy tests
    picks = [shard_report.select(ids, i, 8, secs) for i in range(1, 9)]
    assert all(sum(col) == 1 for col in zip(*picks, strict=True))
    loads = [sum(s for s, k in zip(secs, p, strict=True) if k) for p in picks]
    assert max(loads) - min(loads) <= 30.0, loads  # at most one heavy test apart
    hashed = [shard_report.select(ids, i, 8) for i in range(1, 9)]
    hashed_loads = [sum(s for s, k in zip(secs, p, strict=True) if k) for p in hashed]
    assert max(loads) < max(hashed_loads)
    # the deal is the same whatever the collection order, and a module marked shard_by_module stays whole
    assert shard_report.select(ids[::-1], 3, 8, secs[::-1]) == picks[2][::-1]
    keys = ["m.py"] * 6 + ids[:6]
    deal = [shard_report.select(keys, i, 3, [5.0] * 12) for i in (1, 2, 3)]
    assert (
        len(
            {
                i
                for i, p in enumerate(deal)
                for k, x in zip(keys, p, strict=True)
                if k == "m.py" and x
            }
        )
        == 1
    )


def test_timings_come_from_the_durations_the_shards_recorded(tmp_path):
    reports = [
        {"durations": {"a::t1": 12.34, "a::t2": 0.2}},
        {"durations": {"b::t3": 3.0, "b::t4": 0.4}},
    ]
    data = shard_report.timings_from(reports)
    key = shard_report.timing_key
    assert data["seconds"] == {key("a::t1"): 12.3, key("b::t3"): 3.0} and data["default"] == 0.3
    assert data["files"] == {
        key("a"): 12.5,
        key("b"): 3.4,
    }  # every test of the file, quick ones too
    path = tmp_path / "t.json"
    path.write_text(json.dumps(data))
    seconds = {key("a::t1"): 12.3, key("b::t3"): 3.0}
    assert shard_report.load_timings(path) == (seconds, 0.3, {key("a"): 12.5, key("b"): 3.4})
    path.write_text(json.dumps({k: v for k, v in data.items() if k != "files"}))
    assert shard_report.load_timings(path) == (seconds, 0.3, {})  # an older file: no deal
    assert shard_report.load_timings(tmp_path / "none.json") is None


def test_timings_that_do_not_know_a_fifth_of_the_time_are_outdated():
    reports = [{"durations": {"a::known": 8.0, "a::new": 1.9, "a::quick": 0.9}}]
    timings = ({shard_report.timing_key("a::known"): 5.0}, 0.1)
    assert (
        shard_report.outdated_timings(reports, timings) == ""
    )  # 1.9 of 9.9 s; the quick ones never count
    reports.append({"durations": {"b::new": 1.0}})
    assert "take 27% of the time" in shard_report.outdated_timings(reports, timings)
    assert (
        shard_report.outdated_timings(reports, None) == ""
    )  # no file: the hash split, nothing to renew
    assert shard_report.outdated_timings([{}], timings) == ""


SHARDED = {
    f"{suite}__test_{suite}_{name}": "".join(f"def test_{k}():\n    pass\n\n" for k in range(5))
    for suite in ("a", "b")
    for name in ("one", "two")
}


def _shards(tmp_path, count, *extra, **project):
    (tmp_path / "p").mkdir()
    _project(tmp_path / "p", **project)
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    procs = [
        _pytest(
            tmp_path / "p", f"--shard={i}/{count}", f"--shard-report={reports}/{i}.json", *extra
        )
        for i in range(1, count + 1)
    ]
    return procs, reports


def _merge(*argv):
    proc = subprocess.run(
        [sys.executable, "-m", "tests.shard_report", *map(str, argv)],
        capture_output=True, text=True, cwd=ROOT, check=False,
    )  # fmt: skip
    return proc.returncode, proc.stdout + proc.stderr


def test_shards_run_every_test_once_end_to_end(tmp_path):
    procs, reports = _shards(tmp_path, 3, "-k", "not test_4", **SHARDED)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    ran = [re.findall(r"^PASSED (\S+)", p.stdout, re.M) for p in procs]
    assert sorted(n for r in ran for n in r) == sorted(
        f"{s}/test_{s}_{n}.py::test_{k}" for s in "ab" for n in ("one", "two") for k in range(4)
    )  # -k dropped test_4 before the split, and no test ran twice
    assert all(ran), [len(r) for r in ran]
    rc, out = _merge(reports, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out
    assert "3 shards" in out and "  a  (+ " in out
    rc, out = _merge(reports, "--groups", "3.11,3.12,3.13,3.14")
    assert rc == 1 and "expected" in out


def test_shards_dealt_by_recorded_seconds_still_run_every_test_once(tmp_path, monkeypatch):
    timings = tmp_path / "timings.json"
    heavy = {f"a/test_a_one.py::test_{k}": 9.0 for k in range(4)}
    seconds = {shard_report.timing_key(k): v for k, v in heavy.items()}
    timings.write_text(json.dumps({"format": 1, "default": 0.1, "seconds": seconds}))
    monkeypatch.setenv("HNX_SHARD_TIMINGS", str(timings))
    procs, reports = _shards(tmp_path, 3, **SHARDED)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    rc, out = _merge(reports, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out
    sel = [json.loads(f.read_text())["selected"] for f in sorted(reports.glob("*.json"))]
    assert sorted(n for r in sel for n in r) == sorted(
        f"{s}/test_{s}_{n}.py::test_{k}" for s in "ab" for n in ("one", "two") for k in range(5)
    )
    assert (
        max(len([n for n in r if n in heavy]) for r in sel) <= 2
    )  # four heavy tests, three shards


WHOLE = "import pytest\n\npytestmark = pytest.mark.shard_by_module\n\n" + "".join(
    f"def test_{k}():\n    pass\n\n" for k in range(12)
)
SPREAD = "".join(f"def test_{k}():\n    pass\n\n" for k in range(12))


def test_a_module_marked_shard_by_module_runs_whole_in_one_shard(tmp_path):
    """Its module-scoped fixtures are then built once over the shards, not once per shard."""
    procs, reports = _shards(tmp_path, 3, a__test_whole=WHOLE, a__test_spread=SPREAD)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    ran = [re.findall(r"^PASSED (\S+)", p.stdout, re.M) for p in procs]
    whole = [sum(n.startswith("a/test_whole.py::") for n in r) for r in ran]
    spread = [sum(n.startswith("a/test_spread.py::") for n in r) for r in ran]
    assert sorted(whole) == [0, 0, 12], whole
    assert sum(spread) == 12 and max(spread) < 12, spread  # unmarked: still split by node id
    rc, out = _merge(reports, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out  # every test ran exactly once


def test_the_merge_refuses_shards_that_do_not_add_up(tmp_path):
    _, reports = _shards(tmp_path, 3, **SHARDED)
    data = {i: json.loads((reports / f"{i}.json").read_text()) for i in (1, 2, 3)}

    def merged(**changes):
        for i, change in changes.items():
            (reports / f"{i[1:]}.json").write_text(json.dumps({**data[int(i[1:])], **change}))
        try:
            return _merge(reports)
        finally:
            for i in (1, 2, 3):
                (reports / f"{i}.json").write_text(json.dumps(data[i]))

    assert _merge(reports)[0] == 0
    one = data[1]["selected"]
    cases = [
        ({"s2": {"selected": data[2]["selected"] + one[:1]}}, "not each of the 20"),
        ({"s2": {"selected": data[2]["selected"][1:]}}, "ran 19 tests"),
        ({"s3": {"shard": 2}}, "missing [3], reported twice [2]"),
        ({"s3": {"of": 4}}, "disagree on how many"),
        ({"s1": {"collected_sha256": "0" * 64}}, "did not collect the same tests"),
        ({"s1": {"exitstatus": 1}}, "shard 1/3 exited 1"),
        ({"s1": {"exitstatus": "0"}}, "shard 1/3 exited 0"),
        ({"s1": {"ran": data[1]["ran"][1:]}}, "shard 1/3 ran"),
        ({"s1": {"collected": None}}, "never finished collecting"),
        ({"s2": {"default_budget": 1.0}}, "different budgets"),
        (
            {"s1": {"times": {"a": 121.0}}},
            "a: 12",
        ),  # over twice 60s only once the shards are summed
        ({"s1": {"times": {"a": float("nan")}}}, "a: nan"),
        ({"s1": {"format": 0}}, "format 0"),
    ]
    for changes, problem in cases:
        rc, out = merged(**changes)
        assert rc == 1 and problem in out, (changes, out)
    (reports / "bad.json").write_text("{")
    assert _merge(reports)[0] == 2
    assert _merge(tmp_path / "nowhere")[0] == 2


def test_each_shard_keeps_the_budget_on_its_share_and_the_merge_on_the_sum(tmp_path):
    slow = "import time\n\n" + "".join(
        f"def test_{k}():\n    time.sleep(0.2)\n\n" for k in range(6)
    )
    procs, reports = _shards(tmp_path, 2, ini_budgets="slow = 0.5", slow__test_slow=slow)
    assert [p.returncode for p in procs] == [0, 0], [p.stdout for p in procs]  # 3 x 0.2s each
    rc, out = _merge(reports)
    assert rc == 1 and "over all shards > 2 x budget 0.5s" in out, out


def test_a_test_dropped_after_the_split_is_not_reported_as_run(tmp_path):
    # a later trylast hook (a conftest registers after the plugin) drops a kept test
    late = """
        import pytest

        @pytest.hookimpl(trylast=True)
        def pytest_collection_modifyitems(items):
            items[:] = [i for i in items if not i.nodeid.endswith("test_3")]
    """
    tests = "".join(f"def test_{k}():\n    pass\n\n" for k in range(4))
    procs, reports = _shards(tmp_path, 2, sub__conftest=late, sub__test_sub=tests)
    assert [p.returncode for p in procs] == [0, 0], [p.stdout for p in procs]
    rc, out = _merge(reports)
    assert rc == 1 and "shard 1/2 ran 2 of the 3 tests it kept" in out, out


HEAVY_FIXTURE = (
    "import time\nimport pytest\n\n"
    '@pytest.fixture(scope="module")\ndef heavy():\n    time.sleep(0.4)\n\n'
    "@pytest.fixture\ndef light():\n    time.sleep(0.01)\n\n"
    + "".join(f"def test_{k}(heavy, light):\n    time.sleep(0.02)\n\n" for k in range(12))
)


def _suite_totals(out: str, suite: str) -> float:
    return float(re.search(rf"^\s+([\d.]+)s / +\d+s  {suite}\b", out, re.M)[1])


def test_the_shard_count_does_not_inflate_a_suites_summed_time(tmp_path):
    """A module fixture built once per shard stays out of the budgeted figure at any shard count,
    so the same suite measures the same (give or take noise) in 1 shard and in 3."""
    totals = {}
    for n in (1, 3):
        base = tmp_path / str(n)
        base.mkdir()
        procs, reports = _shards(base, n, "--suite-times", heavy__test_heavy=HEAVY_FIXTURE)
        assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
        rc, out = _merge(reports)
        assert rc == 0, out
        assert "shared fixture setup" in out
        totals[n] = _suite_totals(out, "heavy")
        data = [json.loads(f.read_text()) for f in reports.glob("*.json")]
        shared = sum(d["shared"].get("heavy", 0.0) for d in data)
        assert shared >= 0.4 * len([d for d in data if d["selected"]]) * 0.9  # one per shard
        assert all(d["shared"].get("heavy", 0.0) <= d["times"].get("heavy", 0.0) for d in data)
    # without the split the 3-shard sum would be about 2 x 0.4s = 0.8s above the 1-shard sum
    assert abs(totals[3] - totals[1]) < 0.6, totals


def test_a_genuinely_slower_suite_still_goes_over_its_budget(tmp_path):
    slow = HEAVY_FIXTURE.replace("time.sleep(0.02)", "time.sleep(0.1)")
    _procs, reports = _shards(tmp_path, 3, ini_budgets="heavy = 0.3", heavy__test_heavy=slow)
    rc, out = _merge(reports)
    assert rc == 1 and "heavy: " in out and "over all shards > 2 x budget 0.3s" in out, out
    assert "fixtures" not in out  # the fixture was not what pushed it over


def test_a_heavy_shared_fixture_has_a_per_shard_budget_of_its_own(tmp_path):
    _project(tmp_path, heavy__test_heavy=HEAVY_FIXTURE)
    ini = tmp_path / "pytest.ini"
    ini.write_text(ini.read_text() + "suite_shared_budget_default = 0.1\n")
    proc = _pytest(tmp_path)
    assert proc.returncode == 1, proc.stdout
    assert "heavy (shared fixture setup):" in proc.stdout and "> budget 0s" in proc.stdout
    ok = _pytest(tmp_path, env={"HNX_SUITE_BUDGET_SCALE": "100"})
    assert ok.returncode == 0, ok.stdout


def _report(shard, times, shared, limit=15.0):
    return shard_report.report(
        group="3.12", index=shard, count=2, collected=["t::a", "t::b"],
        selected=[["t::a"], ["t::b"]][shard - 1], ran=[["t::a"], ["t::b"]][shard - 1],
        times=times, shared=shared, shared_budget=limit,
        budgets={"s": 20.0}, default_budget=60.0, exitstatus=0,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("secs", "warned", "red"),
    [(8.0, False, False), (9.0, True, False), (20.0, True, False), (21.0, False, True)],
)
def test_the_merge_warns_over_85_percent_of_a_budget_and_fails_only_over_twice_it(
    monkeypatch, capsys, secs, warned, red
):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    # two shards of `secs` each against s's 20s budget
    problems = shard_report.merge([_report(i, {"s": secs}, {}) for i in (1, 2)])
    assert bool(problems) is red, problems
    line = f"WARNING: 3.12: s takes {secs * 2:.0f}s, {secs / 10:.0%} of its 20s budget"
    assert (line in capsys.readouterr().out) is warned


def test_the_merge_warns_about_shared_setup_over_its_budget_and_under_twice_it(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    reports = [
        _report(1, {"s": 21.0}, {"s": 20.0}),
        _report(2, {"s": 1.0}, {}),
    ]  # 20s of fixtures, 15s budget
    assert shard_report.merge(reports) == []
    assert (
        "WARNING: 3.12: s: shard 1/2 spent 20.0s setting up shared fixtures"
        in capsys.readouterr().out
    )


def test_the_merge_prints_the_warning_nearest_to_red_first(monkeypatch, capsys):
    """GitHub shows ten warnings of a step: the worst group once stood behind them (LL-927)."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    budgets = {"small": 10.0, "big": 100.0, "s": 20.0}
    times = {"big": 45.0, "small": 9.0, "s": 14.0}  # 90 %, 180 % and, less its fixtures, 10 %
    reports = [{**_report(i, times, {"s": 13.0}), "budgets": budgets} for i in (1, 2)]
    assert shard_report.merge(reports) == []
    out = capsys.readouterr().out
    said = [ln.split("WARNING: 3.12: ")[1] for ln in out.splitlines() if "WARNING" in ln]
    assert [s.split()[0] for s in said] == ["small", "big", "s:", "s:"], said


def test_the_merge_sums_work_and_checks_shared_setup_per_shard(capsys):
    ok = [_report(1, {"s": 15.0}, {"s": 10.0}), _report(2, {"s": 15.0}, {"s": 10.0})]
    assert shard_report.merge(ok) == []  # 30s raw, 10s of work, under 20s
    assert "(+ 20.0s shared fixture setup" in capsys.readouterr().out
    slow = [_report(1, {"s": 45.0}, {"s": 1.0}), _report(2, {"s": 5.0}, {"s": 1.0})]
    assert any("s: 48.0s over all shards" in p for p in shard_report.merge(slow))
    heavy = [_report(1, {"s": 40.0}, {"s": 35.0}), _report(2, {"s": 5.0}, {"s": 1.0})]
    problems = shard_report.merge(heavy)
    assert len(problems) == 1 and "shard 1/2 spent 35.0s" in problems[0], problems
    old = [{**_report(i, {"s": 5.0}, {}), "shared": None, "phases": None} for i in (1, 2)]
    for r in old:
        r.pop("shared_budget")
    assert shard_report.merge(old) == []  # reports from before the split still merge


def test_a_suite_can_have_its_own_shared_setup_budget(tmp_path):
    _project(tmp_path, heavy__test_heavy=HEAVY_FIXTURE)
    ini = tmp_path / "pytest.ini"
    ini.write_text(
        ini.read_text()
        + "suite_shared_budget_default = 0.1\nsuite_shared_budgets =\n    heavy = 5\n"
    )
    assert _pytest(tmp_path).returncode == 0  # 0.4 s is over the default but under heavy's own
    ini.write_text(ini.read_text().replace("heavy = 5", "heavy = 0.2"))
    proc = _pytest(tmp_path)
    assert proc.returncode == 1 and "heavy (shared fixture setup):" in proc.stdout, proc.stdout


@pytest.mark.static
def test_this_repos_shared_setup_budgets_are_per_suite(monkeypatch):
    # the configured limits, as written: ci.yml sets HNX_SHARDS_ON_POOL for the whole run, precheck included
    monkeypatch.delenv("HNX_SHARDS_ON_POOL", raising=False)
    default, per = shard_report.load_shared_limits(Path(ROOT) / "pyproject.toml")
    assert (
        default == 15.0 and per["tests/roles"] == 60.0
    )  # 18.8 s serially on twelve shards, 30.5 s beside xdist workers
    assert per["tests/packaging"] == 40.0  # 7.9 s serially, 16.6 s beside xdist workers


def test_the_merge_rejects_shared_setup_the_suite_time_cannot_hold():
    bad = [_report(1, {"s": 5.0}, {"s": 9.0}), _report(2, {"s": 5.0}, {"s": 1.0})]
    problems = shard_report.merge(bad)
    assert any("shard 1/2 reports 9.0s of shared fixture setup in 5.0s" in p for p in problems)
    nan = [_report(1, {"s": 5.0}, {"s": float("nan")}), _report(2, {"s": 5.0}, {"s": 1.0})]
    assert any("reports nan" in p for p in shard_report.merge(nan))


def test_the_merge_rejects_shared_setup_reported_without_its_budget():
    r1 = _report(1, {"s": 5.0}, {"s": 1.0})
    r1.pop("shared_budget")
    problems = shard_report.merge([r1, _report(2, {"s": 5.0}, {"s": 1.0})])
    assert any("shard 1/2 reports shared fixture setup but no shared_budget" in p for p in problems)


def test_the_merge_enforces_the_configured_shared_limit_not_the_reports_own():
    pinned = (15.0, {"s": 30.0})
    # a shard that reports a generous limit of its own is held to the configuration
    loose = [{**_report(1, {"s": 41.0}, {"s": 40.0}, limit=99.0)}, _report(2, {"s": 1.0}, {})]
    assert shard_report.merge(loose) == []  # no pinned limits: the report's own are taken
    assert shard_report.merge(loose, shared_limits=pinned) == []  # s has 30 s
    assert any(
        "spent 40.0s" in p and "> 2 x 15.0s per shard" in p
        for p in shard_report.merge(loose, shared_limits=(15.0, {}))
    )
    other = [_report(1, {"t": 41.0}, {"t": 40.0}, limit=99.0), _report(2, {"t": 1.0}, {})]
    assert any("per shard" in p for p in shard_report.merge(other, shared_limits=pinned))


def test_the_merge_command_reads_the_shared_limits_from_the_pyproject(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    for i in (1, 2):
        r = _report(i, {"s": 41.0 if i == 1 else 1.0}, {"s": 40.0 if i == 1 else 0.0}, limit=99.0)
        (reports / f"{i}.json").write_text(json.dumps(r))
    cfg = tmp_path / "cfg.toml"

    def run(text):
        cfg.write_text(text)
        return _merge(reports, "--pyproject", cfg)

    head = "[tool.pytest.ini_options]\nsuite_shared_budget_default = {}\n"
    assert run(head.format(15))[0] == 1  # 40 s is over twice 15, whatever the report says
    assert "> 2 x 15.0s per shard" in run(head.format(15))[1]
    assert run(head.format(25) + 'suite_shared_budgets = ["s = 10"]\n')[0] == 1
    assert run(head.format(10) + 'suite_shared_budgets = ["s = 30"]\n')[0] == 0
    assert _merge(reports, "--pyproject", tmp_path / "missing.toml")[0] == 2
    assert run("[tool.pytest.ini_options]\n")[0] == 2  # no default configured


# --- pytest-xdist: -n N runs a shard's tests in N workers and the figures still add up ---------


def _xdist():
    pytest.importorskip(
        "xdist"
    )  # pytest-xdist is in the test extra; HNX_REQUIRE_MODULES names it in CI


def test_xdist_workers_add_their_figures_up_in_the_shard_report(tmp_path):
    """The same shard, serial and on two workers, reports the same tests collected, selected and
    run, and the same suites timed; the controller writes the one report."""
    _xdist()
    serial_dir, par_dir = tmp_path / "s", tmp_path / "p"
    serial_dir.mkdir()
    par_dir.mkdir()
    _, serial = _shards(serial_dir, 2, **SHARDED)
    procs, par = _shards(par_dir, 2, "-n", "2", "--dist", "loadfile", **SHARDED)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    for i in (1, 2):
        a = json.loads((serial / f"{i}.json").read_text())
        b = json.loads((par / f"{i}.json").read_text())
        for key in ("collected", "collected_sha256", "selected", "ran", "exitstatus", "budgets"):
            assert a[key] == b[key], (i, key)
        assert sorted(a["times"]) == sorted(b["times"]) and a["selected"]
        assert all(b["times"][s] > 0 for s in b["times"])
    rc, out = _merge(par, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out


def test_xdist_workers_budgets_are_on_summed_test_time_not_wall_clock(tmp_path):
    """Six 0.2s tests on three workers take about 0.4s of wall clock but sum to 1.2s: over twice a
    0.55s budget, as they are serially, so a budget means the same at any worker count."""
    _xdist()
    slow = "import time\n\n" + "".join(
        f"def test_{k}():\n    time.sleep(0.2)\n\n" for k in range(6)
    )
    _project(tmp_path, ini_budgets="slow = 0.55", slow__test_slow=slow)
    proc = _pytest(tmp_path, "-n", "3", "--dist", "loadfile", "--suite-times")
    assert proc.returncode == 1 and "suite time budget exceeded" in proc.stdout, proc.stdout
    assert re.search(r"slow: 1\.\ds > budget 1s", proc.stdout), proc.stdout
    ok = _pytest(tmp_path, "-n", "3", "--dist", "loadfile", env={"HNX_SUITE_BUDGET_SCALE": "5"})
    assert ok.returncode == 0, ok.stdout


def test_xdist_keeps_a_module_fixture_in_one_worker_under_loadfile(tmp_path):
    _xdist()
    _project(tmp_path, heavy__test_heavy=HEAVY_FIXTURE)
    reports = tmp_path / "r.json"
    proc = _pytest(tmp_path, "-n", "3", "--dist", "loadfile", f"--shard-report={reports}")
    assert proc.returncode == 0, proc.stdout
    data = json.loads(reports.read_text())
    assert 0.35 <= data["shared"]["heavy"] <= 0.8, data["shared"]  # built once, not once a worker


def test_xdist_still_turns_a_silent_skip_into_a_failure_and_names_the_test(tmp_path):
    _xdist()
    _project(tmp_path, skips__test_skips=SKIPS)
    proc = _pytest(tmp_path, "-n", "2", "--dist", "loadfile")
    assert proc.returncode == 1, proc.stdout
    assert "FAILED skips/test_skips.py::test_silent_skip" in proc.stdout
    assert "ERROR skips/test_skips.py::test_skip_without_reason" in proc.stdout
    assert "SKIPPED" in proc.stdout and "shellcheck not installed" in proc.stdout  # the allowed one


def test_a_worker_that_collected_other_tests_fails_the_run():
    st = {"times": {}, "shared": {}, "phases": {}, "ran": [], "quarantined": [],
          "collected": None, "selected": []}  # fmt: skip
    one = {"times": {"s": 1.0}, "shared": {"s": 0.5}, "phases": {"s": {"call": 1.0}},
           "ran": ["a"], "quarantined": [], "collected": ["a", "b"], "selected": ["a"]}  # fmt: skip
    two = {**one, "times": {"s": 2.0}, "ran": ["b"], "collected": ["a", "c"], "selected": ["b"]}
    sp.merge_worker_state(st, one)
    sp.merge_worker_state(st, {**one, "ran": ["b"], "selected": ["b"]})
    assert st["times"] == {"s": 2.0} and st["shared"] == {"s": 1.0}
    assert st["phases"] == {"s": {"call": 2.0}} and sorted(st["ran"]) == ["a", "b"]
    assert sorted(st["selected"]) == ["a", "b"] and not st.get("collected_disagree")
    sp.merge_worker_state(st, two)
    assert st["collected_disagree"] is True


@pytest.mark.static
def test_this_repos_budgets_are_scaled_only_for_runs_on_xdist_workers():
    import tomllib

    with open(Path(ROOT) / "pyproject.toml", "rb") as f:
        ini = tomllib.load(f)["tool"]["pytest"]["ini_options"]
    assert float(ini["suite_budget_xdist_scale"]) == 1.75
    src = (Path(ROOT) / "tests" / "suite_policy.py").read_text()
    assert 'getattr(config.option, "numprocesses", None) or is_xdist_worker(config)' in src


def test_the_pool_scale_applies_only_when_the_shards_ran_on_the_pool(tmp_path):
    """Six 0.2s tests sum to 1.2s: over twice a 0.55s budget, but under it once HNX_SHARDS_ON_POOL=1 scales
    the budget by suite_budget_pool_scale; any other value of the variable leaves the budget alone."""
    slow = "import time\n\n" + "".join(
        f"def test_{k}():\n    time.sleep(0.2)\n\n" for k in range(6)
    )
    _project(tmp_path, ini_budgets="slow = 0.55", slow__test_slow=slow)
    ini = tmp_path / "pytest.ini"
    ini.write_text(ini.read_text() + "suite_budget_pool_scale = 5\n")
    for value in (None, "", "0", "on"):
        env = {} if value is None else {"HNX_SHARDS_ON_POOL": value}
        bad = _pytest(tmp_path, env=env)
        assert bad.returncode == 1 and "suite time budget exceeded" in bad.stdout, (
            value,
            bad.stdout,
        )
    ok = _pytest(tmp_path, env={"HNX_SHARDS_ON_POOL": "1"})
    assert ok.returncode == 0, ok.stdout


def test_the_merge_scales_the_shared_setup_limits_for_the_pool(monkeypatch):
    path = Path(ROOT) / "pyproject.toml"
    monkeypatch.delenv("HNX_SHARDS_ON_POOL", raising=False)
    hosted_default, hosted = shard_report.load_shared_limits(path)
    monkeypatch.setenv("HNX_SHARDS_ON_POOL", "1")
    default, per = shard_report.load_shared_limits(path)
    import tomllib

    scale = float(
        tomllib.loads(path.read_text())["tool"]["pytest"]["ini_options"]["suite_budget_pool_scale"]
    )
    assert scale > 1 and default == hosted_default * scale
    assert per == {s: v * scale for s, v in hosted.items()}


@pytest.mark.static
def test_the_pool_scale_is_declared_once_and_ci_yml_tells_the_shards_and_test_ok_where_they_ran():
    import tomllib

    import yaml

    with open(Path(ROOT) / "pyproject.toml", "rb") as f:
        ini = tomllib.load(f)["tool"]["pytest"]["ini_options"]
    # 12.7-13.5 min a shard on the pool against 6.5-7.7 hosted (2026-11-23): middles 13.1 / 7.1
    assert float(ini["suite_budget_pool_scale"]) == 1.85
    ci = yaml.safe_load((Path(ROOT) / ".github" / "workflows" / "ci.yml").read_text())
    flag = ci["env"]["HNX_SHARDS_ON_POOL"]
    # the same condition as the shards' runs-on, so the scale applies exactly when they ran on the pool
    cond = flag.removeprefix("${{ ").removesuffix(" && '1' || '' }}")
    for job in ("test", "test-ok"):
        assert ci["jobs"][job]["runs-on"].startswith("${{ " + cond + " && fromJSON("), job
    for name, job in ci["jobs"].items():
        for step in job.get("steps", []):
            assert "HNX_SHARDS_ON_POOL" not in step.get("env", {}), (name, "set once, at the top")


# --- HNX_TEST_IGNORE: the change-aware selection (tools/test_selection.py) ------------------------

ONE = "def test_one():\n    pass\n\ndef test_two():\n    pass\n"
SELECTABLE = {
    "tests__roles__test_alpha": ONE,
    "tests__roles__test_beta": ONE,
    "tests__modules__test_gamma": ONE,
    "tests__broker__test_delta": ONE,
}


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        (None, frozenset()),
        ("", frozenset()),
        ("[]", frozenset()),
        ('["tests/roles/test_a.py","tests/modules/test_b_c.py"]',
         frozenset({"tests/roles/test_a.py", "tests/modules/test_b_c.py"})),
    ],
)  # fmt: skip
def test_the_ignore_list_is_read_from_the_environment(raw, want):
    assert sp.ignored_files({} if raw is None else {sp.IGNORE_ENV: raw}) == want


@pytest.mark.parametrize(
    "raw",
    [
        "tests/roles/test_a.py",  # not JSON
        '"tests/roles/test_a.py"',  # not a list
        '{"tests/roles/test_a.py": 1}',
        "[1]",
        '["tests/broker/test_a.py"]',  # another suite
        '["tests/roles"]',  # a whole directory
        '["tests/roles/"]',
        '["tests/roles/conftest.py"]',
        '["tests/roles/rolerun.py"]',  # a helper, not a test file
        '["tests/roles/sub/test_a.py"]',
        '["tests/roles/../broker/test_a.py"]',
        '["tests/roles/test_*.py"]',
        '["/tests/roles/test_a.py"]',
        '["tests/roles/test_a.py", "tools/tests/test_b.py"]',
    ],
)
def test_the_ignore_list_may_name_only_role_and_module_test_files(raw, tmp_path):
    with pytest.raises(ValueError, match="HNX_TEST_IGNORE"):
        sp.ignored_files({sp.IGNORE_ENV: raw})
    # and the session stops at start instead of running with a list it cannot hold to the rule
    _project(tmp_path, **SELECTABLE)
    proc = _pytest(tmp_path, env={sp.IGNORE_ENV: raw})
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "HNX_TEST_IGNORE must be" in proc.stderr and "PASSED" not in proc.stdout


def test_the_named_files_are_left_out_and_every_other_test_runs(tmp_path):
    _project(tmp_path, **SELECTABLE)
    left = '["tests/roles/test_beta.py","tests/modules/test_gamma.py"]'
    proc = _pytest(tmp_path, env={sp.IGNORE_ENV: left})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert sorted(re.findall(r"^PASSED (\S+)::", proc.stdout, re.M)) == [
        "tests/broker/test_delta.py",
        "tests/broker/test_delta.py",
        "tests/roles/test_alpha.py",
        "tests/roles/test_alpha.py",
    ]
    assert "2 test file(s) of tests/roles and tests/modules left out" in proc.stdout
    # unset, everything runs and nothing is said
    proc = _pytest(tmp_path)
    assert len(re.findall(r"^PASSED ", proc.stdout, re.M)) == 8
    assert "left out" not in proc.stdout


def test_shards_of_a_selected_run_still_add_up(tmp_path):
    (tmp_path / "p").mkdir()
    _project(tmp_path / "p", **SELECTABLE)
    reports = tmp_path / "reports"
    reports.mkdir()
    env = {sp.IGNORE_ENV: '["tests/roles/test_beta.py"]'}
    for i in (1, 2):
        proc = _pytest(
            tmp_path / "p", f"--shard={i}/2", f"--shard-report={reports}/{i}.json", env=env
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
    rc, out = _merge(reports, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out
    ran = [n for i in (1, 2) for n in json.loads((reports / f"{i}.json").read_text())["ran"]]
    assert len(ran) == 6 and not any("test_beta" in n for n in ran)
    # a shard that ran with another list collected other tests, and the merge says so
    proc = _pytest(tmp_path / "p", "--shard=2/2", f"--shard-report={reports}/2.json")
    assert proc.returncode == 0
    rc, out = _merge(reports)
    assert rc == 1 and "did not collect the same tests" in out


def test_the_recorded_timings_file_loads_and_covers_the_heavy_tests():
    loaded = shard_report.load_timings(shard_report.TIMINGS_FILE)
    assert loaded is not None, "tests/shard_timings.json is missing or not format 1"
    seconds, default, files = loaded
    assert len(seconds) > 1000 and 0 < default < 1.0
    assert all(len(k) == 12 and v >= 1.0 for k, v in seconds.items())
    assert len(files) > 1000 and all(len(k) == 12 and v >= 0 for k, v in files.items())


# --- the deal: whole test files to shards, so a shard imports only its own -----------------------


def _listing(config) -> list[str]:
    return shard_report.list_test_files(
        config.getini("testpaths"),
        Path(ROOT),
        Path(ROOT),
        config.getini("python_files"),
        config.getini("norecursedirs"),
    )


def _parts_of(shares) -> dict[str, list[int]]:
    got: dict[str, list[int]] = {}
    for share in shares:
        for path, (parts, _) in share.items():
            got.setdefault(path, []).extend(parts)
    return {path: sorted(parts) for path, parts in got.items()}


def test_the_deal_has_every_part_once_and_does_not_depend_on_the_order():
    files = [f"tests/x/test_{k}.py" for k in range(40)]
    key = shard_report.timing_key
    seconds = {key(f): float(k % 9) for k, f in enumerate(files[2:], 2)}  # 0 and 1: no record
    seconds |= {key(files[5]): 250.0, key(files[6]): 250.0, key(files[7]): 900.0}
    shares = shard_report.deal(files, 6, seconds, whole={files[6]})
    assert shares == shard_report.deal(files[::-1], 6, seconds, whole=[files[6]])
    got = _parts_of(shares)
    assert sorted(got) == sorted(files)
    assert got.pop(files[5]) == [1, 2, 3, 4, 5]  # ceil(250 / 60) parts
    assert got.pop(files[7]) == [1, 2, 3, 4, 5, 6]  # never more parts than shards
    assert set(map(tuple, got.values())) == {(1,)}  # the marked heavy one is whole
    # among equally loaded shards a part goes to one without a part of that file
    alone = shard_report.deal([files[5]], 6, {key(files[5]): 250.0})
    assert [files[5] in s for s in alone] == [True] * 5 + [False]
    # nothing recorded and no time at all: still spread, not all on one shard
    assert max(map(len, shard_report.deal(files, 4, {key(f): 0.0 for f in files}))) == 10


@pytest.mark.static
def test_the_deal_of_this_repository_is_even_over_48_shards(pytestconfig):
    files = _listing(pytestconfig)
    seconds = shard_report.load_timings(shard_report.TIMINGS_FILE)[2]
    whole = {f for f in files if "shard_by_module" in Path(ROOT, f).read_text(encoding="utf-8")}
    shares = shard_report.deal(files, 48, seconds, whole)
    load = [
        sum(
            seconds.get(shard_report.timing_key(p), shard_report.NEW_FILE_SECONDS) * len(parts) / n
            for p, (parts, n) in share.items()
        )
        for share in shares
    ]
    assert max(load) <= 1.1 * sum(load) / 48, sorted(load)
    assert sorted(_parts_of(shares)) == files


@pytest.mark.static
def test_the_listing_the_deal_uses_has_every_test_file_of_the_repository(pytestconfig):
    """A folder the listing passed over would be dealt to nobody, and nobody would notice."""
    testpaths = pytestconfig.getini("testpaths")
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *testpaths],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip("needs a git checkout")
    in_git = sorted(
        f
        for f in set(proc.stdout.split("\0"))
        if f
        and any(fnmatch.fnmatch(Path(f).name, p) for p in pytestconfig.getini("python_files"))
        and not any(
            fnmatch.fnmatch(part, p)
            for part in Path(f).parts[:-1]
            for p in pytestconfig.getini("norecursedirs")
        )
    )
    assert len(in_git) > 1000 and _listing(pytestconfig) == in_git


def test_the_listing_follows_pytests_rules_for_folders_and_named_files(tmp_path):
    for rel in (
        "t/test_a.py", "t/b_test.py", "t/helper.py", "t/conftest.py", "t/sub/test_c.py",
        "t/build/test_no.py", "t/.hidden/test_no.py", "t/__pycache__/test_no.py",
        "t/env/test_no.py", "t/out/test_no.py", "t/test_skip.py", "t/globbed/test_no.py",
        "t/odd.py",
    ):  # fmt: skip
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    (tmp_path / "t" / "env" / "pyvenv.cfg").write_text("")
    got = shard_report.list_test_files(
        ["t", "t/odd.py"],
        tmp_path,
        tmp_path,
        ["test_*.py", "*_test.py"],
        [".*", "build"],
        ignore=["t/out", "t/test_skip.py"],
        ignore_glob=["*/globbed/*"],
    )
    assert got == ["t/b_test.py", "t/odd.py", "t/sub/test_c.py", "t/test_a.py"]


def _marked(tests: int) -> str:
    """A test file that leaves a marker beside it when it is imported."""
    return (
        "from pathlib import Path\n\nPath(__file__).with_suffix('.imported').touch()\n\n"
        + "".join(f"def test_{k}():\n    pass\n\n" for k in range(tests))
    )


DEALT = {
    "a__test_heavy": _marked(12),
    "a__test_one": _marked(3),
    "b__test_two": _marked(3),
    "b__test_three": _marked(3),
    "b__test_new": _marked(2),  # no record
}
DEALT_SECONDS = {
    "a/test_heavy.py": 130.0,
    "a/test_one.py": 40.0,
    "b/test_two.py": 30.0,
    "b/test_three.py": 20.0,
}
DEALT_TESTS = sorted(
    f"{name.replace('__', '/')}.py::test_{k}"
    for name, text in DEALT.items()
    for k in range(text.count("def test_"))
)


def _file_timings(tmp_path, monkeypatch, files, tests=None):
    key = shard_report.timing_key
    path = tmp_path / "timings.json"
    path.write_text(
        json.dumps(
            {
                "format": 1,
                "default": 0.1,
                "seconds": {key(k): v for k, v in (tests or {}).items()},
                "files": {key(k): v for k, v in files.items()},
            }
        )
    )
    monkeypatch.setenv("HNX_SHARD_TIMINGS", str(path))


def _passed(proc) -> list[str]:
    return re.findall(r"^PASSED (\S+)", proc.stdout, re.M)


@pytest.mark.parametrize(
    "workers", [(), ("-n", "2", "--dist", "loadfile", "--no-loadscope-reorder")]
)
def test_a_shard_imports_only_its_own_files_and_all_tests_run_once(tmp_path, monkeypatch, workers):
    if workers:
        _xdist()
    _file_timings(tmp_path, monkeypatch, DEALT_SECONDS)
    project, reports = tmp_path / "p", tmp_path / "reports"
    project.mkdir()
    reports.mkdir()
    _project(project, **DEALT)
    ran, imported = [], []
    for i in (1, 2, 3):
        proc = _pytest(project, f"--shard={i}/3", f"--shard-report={reports}/{i}.json", *workers)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        ran += _passed(proc)
        markers = sorted(project.rglob("*.imported"))
        imported.append({m.relative_to(project).with_suffix(".py").as_posix() for m in markers})
        for m in markers:
            m.unlink()
        data = json.loads((reports / f"{i}.json").read_text())
        assert imported[-1] == set(data["files"]), (i, data["files"])
    assert sorted(ran) == DEALT_TESTS
    assert [len(f) for f in imported] == [2, 2, 3], imported
    assert all("a/test_heavy.py" in f for f in imported)  # three parts, one in each shard
    rc, out = _merge(reports, "--groups", "{}.{}".format(*sys.version_info[:2]))
    assert rc == 0, out


@pytest.mark.parametrize(
    "workers", [(), ("-n", "1", "--dist", "loadfile", "--no-loadscope-reorder")]
)
def test_a_shard_runs_its_heaviest_file_first(tmp_path, monkeypatch, workers):
    if workers:
        _xdist()
    # per test: a 6 x 1 s, b 4 x 4 s, c 3 x 10 s, d 2 x 20 s; the heavier the file, the fewer tests
    shape = {"a": (6, 1.0), "b": (4, 5.0), "c": (3, 10.0), "d": (2, 20.0)}
    files = {f"x/test_{name}.py": n * secs for name, (n, secs) in shape.items()}
    tests = {
        f"x/test_{name}.py::test_{k}": secs for name, (n, secs) in shape.items() for k in range(n)
    }
    _file_timings(tmp_path, monkeypatch, files, tests)
    project = {f"x__test_{name}": _marked(n) for name, (n, _) in shape.items()}
    procs, reports = _shards(tmp_path, 2, *workers, **project)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    for proc, names in zip(procs, (("d", "a"), ("c", "b")), strict=True):
        want = [f"x/test_{name}.py::test_{k}" for name in names for k in range(shape[name][0])]
        assert _passed(proc) == want
    assert _merge(reports)[0] == 0


def test_a_shard_with_no_file_or_an_ignored_one_still_adds_up(tmp_path, monkeypatch):
    project = {"tests__roles__test_alpha": _marked(2), "tests__roles__test_beta": _marked(2)}
    _file_timings(tmp_path, monkeypatch, {"tests/roles/test_alpha.py": 9.0})
    monkeypatch.setitem(os.environ, sp.IGNORE_ENV, "")
    env = {sp.IGNORE_ENV: '["tests/roles/test_beta.py"]'}
    (tmp_path / "p").mkdir()
    _project(tmp_path / "p", **project)
    reports = tmp_path / "reports"
    reports.mkdir()
    procs = [
        _pytest(tmp_path / "p", f"--shard={i}/2", f"--shard-report={reports}/{i}.json", env=env)
        for i in (1, 2)
    ]
    assert [p.returncode for p in procs] == [0, 0], [p.stdout + p.stderr for p in procs]
    assert [len(_passed(p)) for p in procs] == [2, 0]
    assert not list((tmp_path / "p").rglob("test_beta.imported"))
    rc, out = _merge(reports)
    assert rc == 0, out


def test_a_named_test_and_timings_without_files_collect_everything(tmp_path, monkeypatch):
    _file_timings(tmp_path, monkeypatch, DEALT_SECONDS)
    (tmp_path / "p").mkdir()
    _project(tmp_path / "p", **DEALT)
    report = tmp_path / "r.json"
    proc = _pytest(
        tmp_path / "p", "--shard=1/1", f"--shard-report={report}", "a/test_one.py::test_1"
    )
    assert proc.returncode == 0 and "deal" not in json.loads(report.read_text()), proc.stdout
    ran = []
    for i in (1, 2):
        proc = _pytest(
            tmp_path / "p", f"--shard={i}/2", f"--shard-report={report}", "a/test_one.py::test_1"
        )
        assert proc.returncode in (0, 5), proc.stdout + proc.stderr
        assert "deal" not in json.loads(report.read_text())
        ran += _passed(proc)
    assert ran.count("a/test_one.py::test_1") == 1
    _file_timings(tmp_path, monkeypatch, {})
    proc = _pytest(tmp_path / "p", "--shard=1/2", f"--shard-report={report}")
    assert "deal" not in json.loads(report.read_text())
    assert len(list((tmp_path / "p").rglob("*.imported"))) == len(DEALT)


def test_a_shard_refuses_a_listing_with_no_test_file(tmp_path, monkeypatch):
    _file_timings(tmp_path, monkeypatch, DEALT_SECONDS)
    (tmp_path / "p").mkdir()
    _project(tmp_path / "p", helper="X = 1\n")
    proc = _pytest(tmp_path / "p", "--shard=1/2")
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "no test file found" in proc.stderr


def test_the_merge_refuses_dealt_shards_that_do_not_add_up(tmp_path, monkeypatch):
    _file_timings(tmp_path, monkeypatch, DEALT_SECONDS)
    procs, reports = _shards(tmp_path, 3, **DEALT)
    assert all(p.returncode == 0 for p in procs), [p.stdout for p in procs]
    assert _merge(reports)[0] == 0
    good = {i: (reports / f"{i}.json").read_text() for i in (1, 2, 3)}
    heavy = "a/test_heavy.py"

    def merged(change):
        data = {i: json.loads(text) for i, text in good.items()}
        change(data)
        for i, d in data.items():
            (reports / f"{i}.json").write_text(json.dumps(d))
        return _merge(reports)

    def drop_tests(report, path, keep=0):
        mine = [n for n in report["selected"] if n.startswith(path + "::")]
        for name in ("selected", "ran"):
            report[name] = [n for n in report[name] if n not in mine[keep:]]

    def part(shard, parts):
        def change(d):
            d[shard]["files"][heavy][0] = parts

        return change

    def lost_file(d):
        del d[3]["files"]["b/test_new.py"]
        drop_tests(d[3], "b/test_new.py")

    def stray(d):
        del d[3]["files"]["b/test_new.py"]

    def old_way(d):
        del d[3]["deal"], d[3]["files"]

    cases = [
        (part(2, []), f"{heavy}: of [3] parts, missing [2]"),
        (part(1, [1, 2]), f"{heavy}: of [3] parts, missing [], in two shards [2]"),
        (lambda d: d[2].update(deal="0" * 64), "000000000000 in shards [2]"),
        (lambda d: d[2]["files"][heavy].__setitem__(2, 11), f"{heavy}: the shards collected diff"),
        (lambda d: d[2]["files"][heavy].__setitem__(2, None), f"{heavy}: shard 2/3 was dealt it"),
        (lambda d: drop_tests(d[2], heavy, keep=3), f"{heavy}: shards [1, 2, 3] kept 11 tests"),
        (lost_file, "do not make up the deal"),
        (stray, "b/test_new.py: shard 3/3 kept tests of it, but was not dealt it"),
        (old_way, "shards [3] collected everything"),
    ]
    for change, problem in cases:
        rc, out = merged(change)
        assert rc == 1 and problem in out, (problem, out)


def test_a_dealt_file_that_something_else_left_out_turns_the_merge_red(tmp_path, monkeypatch):
    _file_timings(tmp_path, monkeypatch, DEALT_SECONDS)
    conftest = 'collect_ignore = ["a/test_one.py"]\n'
    procs, reports = _shards(tmp_path, 3, conftest=conftest, **DEALT)
    assert [p.returncode for p in procs] == [0, 0, 0], [p.stdout for p in procs]
    rc, out = _merge(reports)
    assert rc == 1 and "a/test_one.py: shard" in out and "never collected it" in out, out


@pytest.mark.static
def test_every_sharded_xdist_run_keeps_the_order_of_the_files():
    seen = 0
    for rel in (".github/workflows/ci.yml", ".github/workflows/nightly.yml", "Makefile"):
        text = " ".join(Path(ROOT, rel).read_text(encoding="utf-8").split())
        for found in re.finditer(r"--dist loadfile(.{0,200}?)--shard ", text):
            seen += 1
            assert "--no-loadscope-reorder" in found[1], rel
    assert seen == 3
