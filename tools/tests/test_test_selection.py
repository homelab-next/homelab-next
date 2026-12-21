# SPDX-License-Identifier: Apache-2.0
"""tools/test_selection.py: the change-aware selection may only err toward running more.  A
change to shared code or to a path it does not know selects everything; a change to one role
leaves out only tests that name other roles; a test that walks the trees, names no role, cannot
be parsed, is itself changed or reads a changed docs file always runs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import coverage_floor
import test_selection as ts

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
SIZE = {"shards": 48, "keyorder": 40, "parts": 17}
git_missing = pytest.mark.requires_tool("git")

RUNS = 'def test_it(tmp_path):\n    run_role(tmp_path, "{role}", "main", {{}})\n'
FILES = {
    "ansible/roles/alpha/tasks/main.yml": "- ansible.builtin.debug:\n    msg: alpha\n",
    "ansible/roles/beta/tasks/main.yml": "- ansible.builtin.debug:\n    msg: beta\n",
    # gamma includes alpha: a change to alpha is a change to gamma
    "ansible/roles/gamma/tasks/main.yml": ("- ansible.builtin.include_role:\n    name: alpha\n"),
    "modules/delta/module.yml": "name: delta\n",
    "modules/delta-other/module.yml": "name: delta-other\n",
    "modules/delta/roles/delta_app/tasks/main.yml": "- ansible.builtin.debug:\n    msg: x\n",
    "tests/roles/conftest.py": "",
    "tests/roles/rolerun.py": "def run_role(*a):\n    pass\n",
    "tests/roles/test_alpha_role.py": RUNS.format(role="alpha"),
    "tests/roles/test_beta_role.py": RUNS.format(role="beta"),
    "tests/roles/test_gamma_role.py": RUNS.format(role="gamma"),
    "tests/roles/test_delta_app_role.py": RUNS.format(role="delta_app"),
    # names a role, and also walks every role: a census
    "tests/roles/test_census.py": (
        'ROLES = ROOT / "ansible" / "roles"\n\n'
        'def test_all():\n    for r in ROLES.iterdir():\n        run_role(r, "beta")\n'
    ),
    # names no role at all
    "tests/roles/test_generic.py": "def test_it():\n    assert 1\n",
    # names its role only through a helper it imports
    "tests/roles/beta_front.py": 'ROLE = "beta"\n',
    "tests/roles/test_beta_front.py": (
        "from beta_front import ROLE\n\ndef test_it(tmp_path):\n    run_role(tmp_path, ROLE)\n"
    ),
    "tests/roles/test_broken.py": "def test_it(:\n",
    # names beta, and reads a docs-lane file
    "tests/roles/test_beta_docs.py": (
        'def test_it(tmp_path):\n    run_role(tmp_path, "beta")\n    open("docs/guide.md")\n'
    ),
    "tests/modules/test_delta_module.py": (
        'def test_it():\n    load("modules/delta/module.yml")\n'
    ),
    "tests/modules/test_other_module.py": 'def test_it():\n    load("modules/delta-other")\n',
    "tests/docs_readers.txt": "# readers\ntests/roles/test_beta_docs.py\n",
    "tests/broker/test_broker.py": "def test_it():\n    assert 1\n",
    "homelabnext/broker/server.py": "",
    "homelabnext/cli.py": "",
    "docs/guide.md": "# guide\n",
    "pyproject.toml": "",
    "tools/coverage_floor.py": (
        '_BOTH = ("tests/agent", "tests/memory_admin")\n'
        "UNITS: dict[str, tuple[str, ...]] = {\n"
        '    "homelabnext/broker": ("tests/broker", "conformance/broker"),\n'
        '    "homelabnext/grants.py": ("tests/grants",),\n'
        '    "homelabnext/agent/compiler.py": _BOTH,\n'
        '    "homelabnext/agent/readers.py": _BOTH,\n'
        '    "tools/leak_scan.py": ("tools/tests/test_leak_scan.py",),\n'
        "}\n"
    ),
}
ROLE_TESTS = sorted(p for p in FILES if p.startswith("tests/roles/test_"))


@pytest.fixture
def tree(tmp_path):
    for name, text in FILES.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    subprocess.run([*GIT, "init", "-q", str(tmp_path)], check=True)
    subprocess.run([*GIT, "-C", str(tmp_path), "add", "-A"], check=True)
    return ts.Tree.read(tmp_path)


def chosen(tree, *paths):
    return ts.select(tree, list(paths), **SIZE)


def ran(sel):
    """The tests/roles test files a selection runs."""
    return [p for p in ROLE_TESTS if p not in sel.ignore]


# --- the three cases the selection is held to ----------------------------------------------------


@git_missing
@pytest.mark.parametrize(
    "path",
    [
        "homelabnext/broker/server.py",
        "homelabnext/cli.py",
        "pyproject.toml",
        "constraints/ci.txt",
        ".github/workflows/ci.yml",
        ".github/actions/python-deps/action.yml",
        "conftest.py",
        "tests/suite_policy.py",
        "tests/roles/conftest.py",
        "tests/roles/rolerun.py",  # a helper every role test imports
        "tests/modules/play_vars.py",
        "ansible/ansible.cfg",
        "ansible/plugins/filter/hnx.py",
        "ansible/playbooks/site.yml",
        "schemas/module.schema.json",
        "tools/test_selection.py",
        "tools/coverage_floor.py",
        "Makefile",
    ],
)
def test_a_change_to_shared_code_selects_everything(tree, path):
    sel = chosen(tree, path, "ansible/roles/alpha/tasks/main.yml")
    assert sel.mode == "full" and sel.ignore == []
    assert (sel.shards, sel.keyorder_shards) == (48, 40)
    assert path in sel.why[0]


@git_missing
@pytest.mark.parametrize(
    "path",
    [
        "weird/x",
        "new-top-level-file",
        "ansible/roles",  # not inside a role
        "ansible/roles/README.md",
        "modules/README.md",
        "docs/adr/0001-x.md",  # the docs lane excludes it
        "tests/roles/fixtures/x.yml",
        "tests/broker/helper.py",
        "../outside",
        "/absolute",
    ],
)
def test_an_unknown_path_selects_everything(tree, path):
    sel = chosen(tree, path)
    assert sel.mode == "full" and sel.ignore == [] and sel.shards == 48
    assert sel.coverage_parts == list(range(1, 18)) or path.startswith(("docs/", "tests/"))


@git_missing
def test_a_change_to_one_role_selects_that_roles_tests(tree):
    sel = chosen(tree, "ansible/roles/beta/tasks/main.yml")
    assert sel.mode == "selected"
    assert ran(sel) == [
        "tests/roles/test_beta_docs.py",
        "tests/roles/test_beta_front.py",  # through the helper it imports
        "tests/roles/test_beta_role.py",
        "tests/roles/test_broken.py",  # cannot be read: runs
        "tests/roles/test_census.py",  # walks the roles: runs
        "tests/roles/test_generic.py",  # names no role: runs
    ]
    assert "tests/modules/test_delta_module.py" in sel.ignore
    assert sel.coverage_parts == []  # no unit, and none of its tests, changed
    assert 1 <= sel.keyorder_shards < 40 and ts.MIN_SHARDS <= sel.shards < 48


# --- what is affected ----------------------------------------------------------------------------


@git_missing
def test_a_role_that_includes_the_changed_one_is_affected_too(tree):
    sel = chosen(tree, "ansible/roles/alpha/tasks/main.yml")
    assert "tests/roles/test_alpha_role.py" in ran(sel)
    assert "tests/roles/test_gamma_role.py" in ran(sel)
    assert "tests/roles/test_beta_role.py" in sel.ignore
    # the other way round, gamma's change is not alpha's
    sel = chosen(tree, "ansible/roles/gamma/tasks/main.yml")
    assert "tests/roles/test_alpha_role.py" in sel.ignore


@git_missing
def test_the_tests_of_a_role_the_change_deletes_still_run(tree):
    (tree.root / "ansible/roles/beta/tasks/main.yml").unlink()
    subprocess.run([*GIT, "-C", str(tree.root), "add", "-A"], check=True)
    sel = chosen(ts.Tree.read(tree.root), "ansible/roles/beta/tasks/main.yml")
    assert "tests/roles/test_beta_role.py" in ran(sel)
    assert "tests/roles/test_beta_front.py" in ran(sel)
    assert "tests/roles/test_alpha_role.py" in sel.ignore


@git_missing
def test_a_module_and_the_roles_it_carries_go_together(tree):
    for path in ("modules/delta/module.yml", "modules/delta/roles/delta_app/tasks/main.yml"):
        sel = chosen(tree, path)
        assert "tests/roles/test_delta_app_role.py" in ran(sel), path
        assert "tests/modules/test_delta_module.py" not in sel.ignore, path
        assert "tests/roles/test_beta_role.py" in sel.ignore, path
    # a hyphen and an underscore are one name, and a longer name is another
    assert "tests/modules/test_other_module.py" in chosen(tree, "modules/delta/module.yml").ignore


@git_missing
def test_a_changed_test_file_runs_and_a_docs_change_runs_its_readers(tree):
    sel = chosen(tree, "tests/roles/test_alpha_role.py")
    assert sel.mode == "selected" and "tests/roles/test_alpha_role.py" in ran(sel)
    assert "tests/roles/test_beta_role.py" in sel.ignore
    sel = chosen(tree, "docs/guide.md")
    assert sel.mode == "selected" and "tests/roles/test_beta_docs.py" in ran(sel)
    assert "tests/roles/test_beta_role.py" in sel.ignore
    assert "tests/roles/test_beta_docs.py" in chosen(tree, "tests/broker/test_broker.py").ignore


@git_missing
def test_only_role_and_module_tests_are_ever_left_out(tree):
    for path in ("ansible/roles/beta/tasks/main.yml", "docs/guide.md", "modules/delta/x.yml"):
        sel = chosen(tree, path)
        assert sel.ignore, path
        for name in sel.ignore:
            assert name.rsplit("/", 1)[0] in ts.PRUNED_DIRS and ts.is_test_file(name), name
    from tests import suite_policy

    assert all(suite_policy.IGNORABLE.fullmatch(n) for n in sel.ignore)


@git_missing
def test_an_empty_diff_or_an_unreadable_floor_is_everything(tree):
    assert chosen(tree).mode == "full"
    (tree.root / "tools/coverage_floor.py").write_text("UNITS = load()\n")
    sel = chosen(tree, "ansible/roles/beta/tasks/main.yml")
    assert sel.mode == "full" and sel.coverage_parts == list(range(1, 18))


# --- the coverage floor's parts ------------------------------------------------------------------


@git_missing
def test_the_coverage_parts_follow_the_units_the_change_touches(tree):
    groups = ts.coverage_groups(FILES["tools/coverage_floor.py"])
    assert [units for _, units in groups] == [
        ["homelabnext/broker"],
        ["homelabnext/grants.py"],
        ["homelabnext/agent/compiler.py", "homelabnext/agent/readers.py"],
        ["tools/leak_scan.py"],
    ]
    parts = lambda *paths: ts.coverage_parts(paths, groups, 4)  # noqa: E731
    assert parts("homelabnext/broker/server.py") == [1]
    assert parts("tests/broker/test_broker.py", "conformance/broker/test_x.py") == [1]
    assert parts("homelabnext/grants.py") == [2]
    assert parts("homelabnext/agent/other.py") == [3]  # the package the units live in
    assert parts("tests/memory_admin/test_x.py", "homelabnext/broker/x.py") == [1, 3]
    assert parts("tools/tests/test_leak_scan.py") == [4]
    assert parts("tools/leak_scan.py") == [4]
    assert parts("homelabnext/cli.py") == []  # in no unit's package
    assert parts("ansible/roles/beta/tasks/main.yml", "docs/guide.md") == []
    # the tools, the packaging, a workflow, a helper, an unknown path: every part
    for path in ("tools/experimental.py", "pyproject.toml", ".github/workflows/ci.yml", "x/y"):
        assert parts(path) is None, path
    assert parts("homelabnext/broker/server.py", "pyproject.toml") is None
    # fewer parts than groups: group n runs in part n % count + 1, as --part does
    assert ts.coverage_parts(["tools/leak_scan.py"], groups, 3) == [1]


def test_the_groups_read_from_the_text_are_the_floors_own():
    source = (ROOT / "tools" / "coverage_floor.py").read_text()
    assert ts.coverage_groups(source) == [(t, u) for t, u in coverage_floor.groups().items()]
    for count in (1, 5, 17):
        for n, (_, units) in enumerate(coverage_floor.groups().items()):
            assert ts.coverage_parts([units[0]], ts.coverage_groups(source), count) == [
                coverage_floor.part_of(n, count)
            ]


# --- the command, as CI runs it ------------------------------------------------------------------


def _run(repo, *args):
    out = repo / "out"
    out.unlink(missing_ok=True)
    cmd = [sys.executable, "-I", str(ROOT / "tools" / "test_selection.py"), "--repo", str(repo)]
    cmd += ["--shards", "48", "--keyorder-shards", "40", "--coverage-parts", "17"]
    r = subprocess.run([*cmd, "--github-output", str(out), *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return dict(line.split("=", 1) for line in out.read_text().splitlines()), r


@git_missing
def test_the_command_answers_from_a_diff_and_anything_it_cannot_decide_is_full(tree):
    repo = tree.root
    subprocess.run([*GIT, "-C", str(repo), "commit", "-qm", "base"], check=True)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (repo / "ansible/roles/beta/tasks/main.yml").write_text("- ansible.builtin.debug:\n")
    subprocess.run([*GIT, "-C", str(repo), "commit", "-qam", "beta"], check=True)
    full = {
        "mode": "full",
        "shards": "48",
        "keyorder_shards": "40",
        "ignore": "[]",
        "coverage_parts": json.dumps(list(range(1, 18)), separators=(",", ":")),
    }
    got, _ = _run(repo, "--event", "pull_request", "--base", base)
    assert got["mode"] == "selected" and got["coverage_parts"] == "[]"
    assert "tests/roles/test_alpha_role.py" in json.loads(got["ignore"])
    assert int(got["shards"]) < 48 and int(got["keyorder_shards"]) < 40
    assert _run(repo, "--event", "push", "--base", base)[0] == full
    assert _run(repo, "--event", "pull_request", "--base", base, "--labels", "x,full-ci")[0] == full
    assert _run(repo, "--event", "pull_request")[0] == full  # no base
    got, r = _run(repo, "--event", "pull_request", "--base", "0" * 40)  # an unreadable diff
    assert got == full and "test_selection:" in r.stderr
    nowhere = repo / "tests"  # no repository of its own files here: an unknown path decides
    got, r = _run(nowhere, "--event", "pull_request", "--base", base, "--head", "nope")
    assert got == full and "test_selection:" in r.stderr


def test_this_repository_selects_less_for_one_role_and_everything_for_the_package():
    tree = ts.Tree.read(ROOT)
    role = sorted(p for p in tree.files if p.startswith("ansible/roles/ssh_hardening/"))[0]
    sel = ts.select(tree, [role], **SIZE)
    assert sel.mode == "selected" and sel.ignore and sel.coverage_parts == []
    assert sel.shards < 48 and sel.keyorder_shards < 40
    assert not any("ssh_hardening" in (ROOT / p).read_text() for p in sel.ignore)
    for path in ("homelabnext/cli.py", "pyproject.toml", "tests/roles/rolerun.py"):
        assert ts.select(tree, [path, role], **SIZE).mode == "full", path
