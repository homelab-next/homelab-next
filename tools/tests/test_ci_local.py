# SPDX-License-Identifier: Apache-2.0
"""tools/ci_local.py: the pre-push check that runs the CI jobs a diff selects, and its verdict."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "ci_local.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"

spec = importlib.util.spec_from_file_location("ci_local", TOOL)
assert spec and spec.loader
ci_local = importlib.util.module_from_spec(spec)
sys.modules["ci_local"] = ci_local
spec.loader.exec_module(ci_local)
R = ci_local.Result


def test_counts_are_read_from_the_lane_job_of_ci_yml():
    counts = ci_local.ci_counts(CI.read_text())
    assert set(counts) == {"TEST_SHARDS", "KEYORDER_SHARDS", "COVERAGE_PARTS"}
    assert all(n > 0 for n in counts.values())
    with pytest.raises(ValueError):
        ci_local.ci_counts("nothing here")


def test_required_modules_are_the_test_matrix_ones():
    mods = ci_local.ci_required_modules(CI.read_text())
    assert "xdist" in mods and "ansible" in mods


def test_selection_output_is_parsed_as_the_lane_job_writes_it():
    out = 'mode=selected\nshards=7\nkeyorder_shards=2\nignore=["tests/roles/a.py"]\ncoverage_parts=[1,4]\n'
    sel = ci_local.parse_selection(out, docs_only=False)
    assert (sel.mode, sel.shards, sel.keyorder_shards, sel.coverage_parts) == (
        "selected",
        7,
        2,
        [1, 4],
    )
    assert sel.ignore == '["tests/roles/a.py"]'
    with pytest.raises(ValueError):
        ci_local.parse_selection("mode=full\n", docs_only=False)


def test_a_failed_selection_is_the_full_run_as_in_ci():
    sel = ci_local.full_selection(
        {"TEST_SHARDS": 96, "KEYORDER_SHARDS": 40, "COVERAGE_PARTS": 3}, "x"
    )
    assert sel.mode == "full" and sel.ignore == "[]" and sel.coverage_parts == [1, 2, 3]


def test_verdict_pass_only_when_every_job_ran_and_passed():
    assert (
        ci_local.verdict([R("precheck", "ok"), R("test", "ok")], 12.4)
        == "ci-local: PASS precheck test 12s"
    )


def test_a_skipped_job_makes_the_verdict_incomplete_never_pass():
    line = ci_local.verdict([R("precheck", "ok"), R("orchestration-conformance", "SKIPPED")], 3)
    assert line == "ci-local: INCOMPLETE precheck SKIPPED-orchestration-conformance 3s"


def test_a_failure_wins_over_a_skip_and_names_the_job():
    line = ci_local.verdict([R("precheck", "ok"), R("test", "FAIL"), R("coverage", "NOTRUN")], 5)
    assert line.startswith("ci-local: FAIL ") and "FAIL-test" in line and "NOTRUN-coverage" in line


def test_suite_budget_table_names_the_tightest_suites(tmp_path):
    log = tmp_path / "t.log"
    log.write_text(
        "     185.0s /    180s  tests/workflows  (+ 1.0s shared fixture setup)\n"
        "      10.0s /     90s  tools/tests  (+ 0.0s shared fixture setup)\n"
    )
    assert ci_local.tightest_budgets(log)[0].startswith("103% tests/workflows 185s/180s")


def test_dry_run_prints_the_plan_and_is_incomplete():
    r = subprocess.run(
        [sys.executable, str(TOOL), "--dry-run", "--base", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 3, r.stdout + r.stderr
    assert "orchestration-conformance: would run" in r.stdout
    assert r.stdout.strip().splitlines()[-1].startswith("ci-local: INCOMPLETE dry-run")


def test_the_hook_exit_for_incomplete_is_zero_unless_strict():
    r = subprocess.run(
        [sys.executable, str(TOOL), "--dry-run", "--hook", "--base", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0


def _probe(**kw):
    base = {
        "ruff": f"ruff {ci_local.ruff_pin(ROOT)}",
        "xdist": True,
        "home": str(ROOT / "homelabnext" / "__init__.py"),
    }
    return {**base, **kw}


def test_the_ci_python_is_accepted_when_ruff_xdist_and_this_checkout_match():
    assert ci_local.venv_problem(_probe(), ROOT) is None


def test_an_editable_install_of_another_checkout_is_refused():
    other = "/elsewhere/homelabnext/__init__.py"
    assert "not from this checkout" in ci_local.venv_problem(_probe(home=other), ROOT)


def test_a_stale_copy_installed_inside_the_checkout_is_refused():
    stale = (
        ROOT / ".venv-ci" / "lib" / "python3.13" / "site-packages" / "homelabnext" / "__init__.py"
    )
    assert ci_local.venv_problem(_probe(home=str(stale)), ROOT)


def test_wrong_ruff_missing_xdist_and_a_broken_interpreter_are_refused():
    assert "CI uses" in ci_local.venv_problem(_probe(ruff="ruff of another day"), ROOT)
    assert "xdist" in ci_local.venv_problem(_probe(xdist=False), ROOT)
    assert ci_local.venv_problem(None, ROOT)


def _pin_tree(tmp_path, text):
    """A copy of tools/ci-venv and ci_local.py beside a constraints/ci-tools.in of their own."""
    for name in ("ci-venv", "ci_local.py"):
        (tmp_path / "tools").mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "tools" / name, tmp_path / "tools" / name)
    if text is not None:
        (tmp_path / "constraints").mkdir(exist_ok=True)
        (tmp_path / "constraints" / "ci-tools.in").write_text(text)
    return tmp_path


def test_the_ruff_pin_is_read_from_ci_tools(tmp_path):
    version = "0.1.0"
    root = _pin_tree(tmp_path, f"# tools\nzizmor==9.9\nruff=={version}  # why\n")
    assert ci_local.ruff_pin(root) == version
    wrong = ci_local.venv_problem(_probe(ruff="ruff of another day"), root)
    assert wrong == f"ruff is ruff of another day, CI uses {version}"


@pytest.mark.parametrize(
    "text", [None, "zizmor==9.9\n", "ruff>=0.1\n", "ruff==\n", "ruff==" + "1.0\nruff==" + "1.1\n"]
)
def test_an_unreadable_ruff_pin_is_an_error_in_words_never_a_default(tmp_path, text):
    root = _pin_tree(tmp_path, text)
    with pytest.raises(RuntimeError, match=r"no ruff pin: .*ci-tools\.in"):
        ci_local.ruff_pin(root)
    assert ci_local.venv_problem(_probe(), root).startswith("no ruff pin")
    r = subprocess.run(
        [sys.executable, str(root / "tools" / "ci_local.py"), "--ruff-pin"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1 and r.stdout == "" and r.stderr.startswith("no ruff pin")


def _ci_venv(root, tmp_path):
    """Run the copied tools/ci-venv with a `uv` that only records its calls and makes a python."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "uv").write_text(
        '#!/bin/sh\necho "$@" >>"$UV_LOG"\n[ "$1" = venv ] || exit 0\n'
        'for d; do :; done\nmkdir -p "$d/bin"\n'
        'printf "#!/bin/sh\\nexit 0\\n" >"$d/bin/python"\nchmod +x "$d/bin/python"\n'
    )
    (stubs / "uv").chmod(0o755)
    log = tmp_path / "uv.log"
    env = {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}", "UV_LOG": str(log)}
    r = subprocess.run(
        ["bash", str(root / "tools" / "ci-venv")],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return r, log.read_text() if log.exists() else ""


def test_ci_venv_installs_the_ruff_of_ci_tools(tmp_path):
    version = "0.1.0"
    r, log = _ci_venv(_pin_tree(tmp_path / "r", f"ruff=={version}\n"), tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"ruff=={version}" in log.split()


def test_ci_venv_removes_and_installs_nothing_without_a_pin(tmp_path):
    root = _pin_tree(tmp_path / "r", "zizmor==9.9\n")
    (root / ".venv-ci").mkdir()
    (root / ".venv-ci" / "kept").write_text("x")
    r, log = _ci_venv(root, tmp_path)
    assert r.returncode == 1 and "no ruff pin" in r.stderr
    assert (root / ".venv-ci" / "kept").exists() and log == ""


def test_no_ci_venv_fails_with_one_clear_line(tmp_path):
    r = subprocess.run(
        [sys.executable, str(TOOL), "--py", str(tmp_path / "nope" / "python")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1
    assert "pre-push: no CI venv for this checkout; run tools/ci-venv" in r.stdout
    assert r.stdout.strip().splitlines()[-1] == "ci-local: FAIL no-ci-venv 0s"


def test_a_python_without_this_checkout_is_refused_by_the_tool(tmp_path):
    # a bare venv-less interpreter that cannot import homelabnext from /: the probe says so
    stub = tmp_path / "python"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o755)
    r = subprocess.run(
        [sys.executable, str(TOOL), "--py", str(stub)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1 and "run tools/ci-venv" in r.stdout


def test_the_hook_lets_only_host_skips_through():
    ok = [R("precheck", "ok"), R("go-tests", "SKIPPED"), R("orchestration-conformance", "SKIPPED")]
    assert ci_local.hook_allows(ok)
    for job in ("precheck", "test", "keyorder", "coverage", "clean-tree"):
        assert not ci_local.hook_allows([R(job, "SKIPPED")])


def _hook_repo(tmp_path):
    repo = tmp_path / "r"
    (repo / "tools").mkdir(parents=True)
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "init", "-q"], cwd=repo, check=True)
    (repo / "tools" / "ci-local").write_text(
        '#!/bin/sh\necho ci-local-ran "$@" "${GIT_DIR-no-GIT_DIR}"\n'
    )
    (repo / "tools" / "ci-local").chmod(0o755)
    subprocess.run([*git, "add", "-A"], cwd=repo, check=True)
    subprocess.run([*git, "commit", "-qm", "c"], cwd=repo, check=True)
    subprocess.run(
        ["bash", str(ROOT / "tools" / "install-prepush-hook.sh")],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return repo, head


def _push(repo, line):
    env = {**os.environ, "GIT_DIR": str(repo / ".git")}  # as git hands it to a hook
    return subprocess.run(
        [str(repo / ".git" / "hooks" / "pre-push"), "origin", "u"],
        cwd=repo,
        input=line,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_hook_runs_ci_local_for_head_skips_deletions_and_refuses_another_commit(tmp_path):
    repo, head = _hook_repo(tmp_path)
    ran = _push(repo, f"refs/heads/x {head} refs/heads/x {'0' * 40}\n")
    assert ran.returncode == 0 and "ci-local-ran --verify-stamp no-GIT_DIR" in ran.stdout
    deleted = _push(repo, f"(delete) {'0' * 40} refs/heads/x {head}\n")
    assert deleted.returncode == 0 and "ci-local-ran" not in deleted.stdout
    other = _push(repo, f"refs/heads/x {'1' * 40} refs/heads/x {'0' * 40}\n")
    assert other.returncode == 1 and "check it out first" in other.stdout


def _stamp(tmp_path, monkeypatch, tree="T1", **kw):
    monkeypatch.setattr(ci_local, "tree_of", lambda rev="HEAD": tree)
    path = tmp_path / "stamp.json"
    return path


def test_the_stamp_passes_the_hook_only_for_the_same_tree_and_a_pass(tmp_path, monkeypatch):
    path = _stamp(tmp_path, monkeypatch)
    assert ci_local.verify_stamp(path, False) == (False, "no ci-local stamp")
    ci_local.write_stamp(path, "PASS", "ci-local: PASS precheck 5s", True, "b")
    assert ci_local.verify_stamp(path, True)[0]
    monkeypatch.setattr(ci_local, "tree_of", lambda rev="HEAD": "T2")
    ok, why = ci_local.verify_stamp(path, False)
    assert not ok and "different tree" in why


def test_an_incomplete_stamp_passes_only_when_host_skips_and_not_strict(tmp_path, monkeypatch):
    path = _stamp(tmp_path, monkeypatch)
    ci_local.write_stamp(path, "INCOMPLETE", "ci-local: INCOMPLETE x", True, "b")
    assert ci_local.verify_stamp(path, False)[0] and not ci_local.verify_stamp(path, True)[0]
    ci_local.write_stamp(path, "INCOMPLETE", "ci-local: INCOMPLETE SKIPPED-test", False, "b")
    assert not ci_local.verify_stamp(path, False)[0]
    ci_local.write_stamp(path, "FAIL", "ci-local: FAIL", False, "b")
    assert not ci_local.verify_stamp(path, False)[0]


def test_a_stale_stamp_is_refused(tmp_path, monkeypatch):
    path = _stamp(tmp_path, monkeypatch)
    ci_local.write_stamp(path, "PASS", "l", True, "b")
    data = json.loads(path.read_text())
    data["at"] -= ci_local.STAMP_MAX_AGE + 5
    path.write_text(json.dumps(data))
    assert "12 hours" in ci_local.verify_stamp(path, False)[1]


def test_a_group_writable_umask_is_noted_before_the_run(monkeypatch):
    old = ci_local.os.umask(0o002)
    try:
        assert any("umask 0002" in n for n in ci_local.host_notes())
        ci_local.os.umask(0o022)
        assert not any("umask" in n for n in ci_local.host_notes())
    finally:
        ci_local.os.umask(old)


def test_the_commit_scan_is_the_command_of_the_leak_scan_job():
    text = (CI).read_text()
    for cmd in ci_local.leak_scan_commands("python", "B", "H"):
        tail = cmd.split("|", 1)[1].strip() if "|" in cmd else cmd.replace("python ", "python ", 1)
        assert tail.replace("B..H", '"$range"') in text.replace('"$range"', '"$range"'), cmd
    assert len(ci_local.leak_scan_commands("python", "", "H")) == 2  # no base: no history scan


def _scan(tmp_path, message):
    repo = tmp_path / "r"
    repo.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=1+t@users.noreply.github.com"]
    subprocess.run([*git, "init", "-q"], cwd=repo, check=True)
    (repo / "f").write_text("x")
    subprocess.run([*git, "add", "-A"], cwd=repo, check=True)
    subprocess.run([*git, "commit", "-qm", message], cwd=repo, check=True)
    (repo / "tools").symlink_to(ROOT / "tools")
    script = "set -o pipefail; " + " && ".join(
        ci_local.leak_scan_commands(sys.executable, "", "HEAD")
    )
    return subprocess.run(
        ["bash", "-c", script], cwd=repo, capture_output=True, text=True, check=False
    )


def test_a_commit_message_with_an_address_shaped_token_fails_the_scan(tmp_path):
    assert _scan(tmp_path, "restart user" + "@" + "UID.service").returncode != 0


def test_a_commit_message_with_a_documentation_address_passes_the_scan(tmp_path):
    ok = _scan(tmp_path, "mail ops@example.com about the nightly run")
    assert ok.returncode == 0, ok.stdout + ok.stderr


# --- the test jobs see the host as a runner would (LL-824) ---------------------------------------------------------


def test_the_wrapped_jobs_get_a_runner_path_and_a_mount_namespace(monkeypatch):
    monkeypatch.setenv("PATH", "/home/someone/.local/bin:/usr/bin")
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: True))
    host = ci_local.Host("/venv/bin/python")
    host.mask = "true && "
    argv, _ = host.wrap(["pytest"], {}, True)
    path = next(a for a in argv if a.startswith("PATH=")).removeprefix("PATH=").split(":")
    assert (
        path[0] == "/venv/bin"
        and "/usr/bin" in path
        and not [p for p in path if p.startswith("/home/")]
    )
    assert "--mount" in argv and argv[argv.index("-c") + 1].startswith("true && ip link set lo up")


def test_seat_folders_are_found_but_never_one_the_run_needs(tmp_path):
    for name in ("hnx-a", "hnx-b", "other"):
        (tmp_path / name).mkdir()
    dirs, parents = ci_local.seat_dirs(
        [str(tmp_path / "hnx-b" / "checkout")],
        dirs=[f"{tmp_path}/hnx*"],
        parents=[f"{tmp_path}/none"],
    )
    assert dirs == [str(tmp_path / "hnx-a")] and parents == []


def test_a_stand_in_is_written_only_for_an_engine_the_host_lacks(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "docker").write_text("")
    assert ci_local.engine_stand_ins(tmp_path / "shims", str(bindir)) == ["podman"]
    done = subprocess.run(
        [str(tmp_path / "shims" / "podman"), "ps"], capture_output=True, text=True
    )
    assert done.returncode == 125 and "stand-in" in done.stderr


def test_the_mask_hides_the_folders_from_a_command_and_leaves_the_host_alone(tmp_path):
    seat, libexec, bindir, shims = (tmp_path / n for n in ("seat", "libexec", "bin", "shims"))
    for d in (seat, libexec / "homelabnext", bindir, shims):
        d.mkdir(parents=True)
    (seat / "config").write_text("lab")
    (shims / "podman").write_text("")
    if subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode:
        pytest.skip("unprivileged mount namespace not available")
    mask = ci_local.mask_script([str(seat)], [str(libexec)], shims, str(bindir))
    look = f"ls -A {seat} {libexec} {bindir}"
    done = subprocess.run(
        ["unshare", "-rm", "sh", "-c", mask + look], capture_output=True, text=True
    )
    if "overlay" in done.stderr:  # an older kernel mounts no overlay in a user namespace
        pytest.skip("overlay in a user namespace not available")
    assert (
        "config" not in done.stdout and "homelabnext" not in done.stdout and "podman" in done.stdout
    )
    assert (seat / "config").read_text() == "lab" and (libexec / "homelabnext").is_dir()


def test_exec_runs_the_command_as_a_test_job_and_never_without_the_wrapper(
    monkeypatch, tmp_path, capsys
):
    ran = []
    monkeypatch.setattr(ci_local, "resolve_python", lambda py: (sys.executable, None))
    monkeypatch.setattr(
        ci_local,
        "select",
        lambda *a: ci_local.full_selection({"shards": 1, "keyorder": 1, "parts": 1}, ""),
    )
    monkeypatch.setattr(ci_local, "ci_counts", lambda text: {})
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: False))
    monkeypatch.setattr(
        ci_local.subprocess,
        "run",
        lambda *a, **k: ran.append(a) or subprocess.CompletedProcess(a, 0, "", ""),
    )
    monkeypatch.setenv("PATH", "/usr/bin")
    assert ci_local.main(["--base", "x", "--exec", "--", "pytest", "-q"]) == 3
    assert "not run" in capsys.readouterr().out and not [a for a in ran if "pytest" in a[0]]


def test_a_bare_interpreter_name_is_resolved_to_a_folder_for_the_jobs_path(monkeypatch):
    monkeypatch.setattr(ci_local, "probe_python", lambda py: None)
    py, _ = ci_local.resolve_python("sh")
    assert Path(py).is_absolute()
