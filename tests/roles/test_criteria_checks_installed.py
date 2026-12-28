# SPDX-License-Identifier: Apache-2.0
"""A criterion's check on a host with no source tree (ADR-0049 decision 7): ``hnx invariants units``
writes the scripts the units name, role ``criteria_runner`` installs them in a root of their own,
and a unit's command run from elsewhere passes and fails for real."""

from __future__ import annotations

import datetime
import grp
import json
import os
import pwd
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import run_role

from homelabnext.invariants import modules as modsel
from homelabnext.modules import rules as mr
from homelabnext.scripts import catalog
from homelabnext.scripts import run as scripts_run

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "ansible" / "roles" / "criteria_runner")
FIXTURES = ROOT / "tests" / "recovery" / "fixtures"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
CRIT = "core-recovery/restores-proven"


def _hnx(*args, cwd, env=None):
    return subprocess.run(
        [sys.executable, "-m", "homelabnext.cli", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(ROOT), **(env or {})},
    )


def _render(tmp: Path, checks_dir: Path, *modules: str, runner: str = "hnx"):
    """Assemble and render, as a site does; the register installed on the host names ``runner``
    for ``/opt/hnx/bin/hnx``, which no test machine has."""
    args = ["invariants", "assemble", "--modules-dir", str(ROOT / "modules")]
    for m in modules:
        args += ["--module", m]
    register = tmp / "assembled.yml"
    r = _hnx(*args, "--out", str(register), cwd=tmp)
    assert r.returncode == 0, r.stderr
    register.write_text(register.read_text().replace("/opt/hnx/bin/hnx", runner))
    r = _hnx(
        "invariants", "units", str(register), "--out", str(tmp / "out"),
        "--default-runs-on", "checks", "--checks-dir", str(checks_dir),
        "--state-dir", str(tmp / "state"), "--results-dir", str(tmp / "results"),
        *[a for m in modules for a in ("--no-notify-module", m)],
        cwd=tmp,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    return register, r


def _install(tmp: Path, role: str, checks_dir: Path) -> None:
    r = run_role(
        tmp,
        ROLE,
        "checks",
        {
            "criteria_runner_units_src": str(tmp / "out" / role),
            "criteria_runner_checks_dir": str(checks_dir),
            "criteria_runner_owner": USER,
            "criteria_runner_owner_group": GROUP,
        },
    )
    assert r.returncode == 0, r.stdout + r.stderr


def _files(top: Path) -> set[str]:
    return {p.relative_to(top).as_posix() for p in top.rglob("*") if p.is_file()}


@pytest.mark.parametrize("form", ["full path", "bare hnx"])
def test_a_units_command_runs_the_installed_check_from_anywhere(tmp_path, form):
    """With a unit's PATH, which holds no ``hnx``: the full path (a shim here) and a bare ``hnx``."""
    assert shutil.which("hnx", path="/usr/bin:/bin") is None
    checks = tmp_path / "installed"
    runner = tmp_path / "hnx"
    runner.write_text(
        f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(ROOT))} exec {shlex.quote(sys.executable)} -m homelabnext.cli "$@"\n'
    )
    runner.chmod(0o755)
    written = str(runner) if form == "full path" else "hnx"
    register, _ = _render(tmp_path, checks, "core-recovery", runner=written)
    _install(tmp_path, "checks", checks)
    assert _files(checks) == {
        "manifests/checks.manifest",
        "modules/core-recovery/checks/end-of-life.py",
        "modules/core-recovery/data/end-of-life.yml",
        "modules/core-recovery/data/pins.json",
        "modules/core-recovery/checks/recovery-drills.py",
        "modules/core-recovery/checks/recovery-dumps.py",
    }
    unit = (tmp_path / "out" / "checks" / "hnx-inv-core-recovery-daily.service").read_text()
    (line,) = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")]
    argv = shlex.split(line.removeprefix("ExecStart="))
    assert argv[argv.index("--root") + 1] == str(checks)
    argv = [str(runner), *argv[1:]]
    argv[argv.index(str(tmp_path / "assembled.yml"))] = str(register)
    (tmp_path / "results").mkdir()
    (tmp_path / "state").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    records, config = tmp_path / "drills.json", tmp_path / "etc"
    config.mkdir()
    (config / "required-guests.txt").write_text("guest:app-01\n")
    shutil.copy(FIXTURES / "no-export" / "services.yml", config / "services.yml")
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(ROOT),
        "HNX_DRILL_RECORDS": str(records),
        "HNX_RECOVERY_CONFIG": str(config),
    }
    results = tmp_path / "results" / "core-recovery.daily.json"

    def status(age_days: int) -> str:
        doc = json.loads((FIXTURES / "stale-drill" / "drills.json").read_text())
        now = datetime.datetime.now(datetime.UTC)  # hermetic: allow the check reads the real clock
        at = now - datetime.timedelta(days=age_days)
        _date(doc, at.strftime("%Y-%m-%dT%H:%M:%SZ"))
        records.write_text(json.dumps(doc))
        r = subprocess.run(argv, cwd=elsewhere, env=env, capture_output=True, text=True)
        got = json.loads(results.read_text())["results"][CRIT]
        return f"{got['status']}" if got["status"] != "error" else r.stdout + str(got)

    assert status(1) == "pass"
    assert status(400) == "fail"
    missing = checks / "modules" / "core-recovery" / "checks" / "recovery-drills.py"
    missing.unlink()
    subprocess.run(argv, cwd=elsewhere, env=env, capture_output=True, text=True)
    got = json.loads(results.read_text())["results"][CRIT]
    assert got["status"] == "error" and str(checks) in got["evidence"], got


def _date(node, stamp: str) -> None:
    """Every time of a drill record set to ``stamp``."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str) and v[:2] == "20" and v.endswith("Z"):
                node[k] = stamp
            else:
                _date(v, stamp)
    elif isinstance(node, list):
        for v in node:
            _date(v, stamp)


def _role(tmp: Path, checks: Path, role: str, *modules: str) -> Path:
    """One host role's render (under its own folder) installed into the shared checks folder."""
    site = tmp / f"render-{len(list(tmp.glob('render-*')))}"
    site.mkdir()
    _render(site, checks, *modules)
    units_dir = site / "out" / role
    (site / "out" / "checks").rename(units_dir)
    (site / "out" / "checks.checks").rename(site / "out" / f"{role}.checks")
    _install(site, role, checks)
    return checks


UPS = "modules/ups/checks/ups-criteria.py"
DRILLS = "modules/core-recovery/checks/recovery-drills.py"
PINS = "modules/core-recovery/data/pins.json"


@pytest.mark.parametrize("order", [("one", "two"), ("two", "one")])
def test_two_host_roles_on_one_machine_keep_each_others_checks(tmp_path, order):
    checks = tmp_path / "installed"
    wanted = {"one": "ups", "two": "core-recovery"}
    for role in order:
        _role(tmp_path, checks, role, wanted[role])
    assert {UPS, DRILLS} <= _files(checks)
    assert {p.name for p in (checks / "manifests").iterdir()} == {"one.manifest", "two.manifest"}


def test_a_check_one_role_drops_stays_while_another_names_it(tmp_path):
    checks = tmp_path / "installed"
    _role(tmp_path, checks, "one", "ups")
    _role(tmp_path, checks, "two", "core-recovery", "ups")
    (checks / "keep.txt").write_text("not the role's")
    _role(tmp_path, checks, "one", "core-recovery")  # one drops ups, two still names it
    assert {UPS, DRILLS, "keep.txt"} <= _files(checks)
    _role(tmp_path, checks, "two", "core-recovery")  # nobody names it
    got = _files(checks)
    assert UPS not in got and {DRILLS, "keep.txt"} <= got


def test_an_older_render_is_refused_before_anything_is_written(tmp_path):
    (tmp_path / "old").mkdir()
    r = run_role(
        tmp_path,
        ROLE,
        "validate",
        {
            "criteria_runner_register_src": str(tmp_path / "assembled.yml"),
            "criteria_runner_units_src": str(tmp_path / "old"),
        },
    )
    assert r.returncode != 0 and "Render the units again" in r.stdout, r.stdout + r.stderr
    first = yaml.safe_load((Path(ROLE) / "tasks" / "main.yml").read_text())[0]
    assert first["ansible.builtin.include_tasks"] == "validate.yml"


def test_end_of_life_runs_on_a_host_from_the_pins_read_at_render(tmp_path):
    checks = tmp_path / "installed"
    _, r = _render(tmp_path, checks, "core-recovery")
    assert "not run on hosts" not in r.stderr
    _install(tmp_path, "checks", checks)
    assert {"modules/core-recovery/checks/end-of-life.py", PINS} <= _files(checks)
    unit = (tmp_path / "out" / "checks" / "hnx-inv-core-recovery-weekly.service").read_text()
    assert "--not-on-host" not in unit
    r = _hnx("scripts", "run", "core-recovery/end-of-life", cwd=checks)
    assert "judging the pins of the whole tree as read " in r.stdout, r.stdout + r.stderr
    if not (ROOT / "build" / "pin-freshness.json").is_file():
        # no report was made for this tree: never a pass, whatever the pins say
        assert r.returncode in (1, 100) and "pin-freshness report" in r.stdout


def test_a_check_that_reads_the_source_tree_has_nothing_to_install(tmp_path):
    top = _module(tmp_path, "#   source_tree: true\n")
    assert modsel.check_files(_criterion("m/one"), [top]) is None
    got = modsel.check_files(_criterion("m/one"), [top], {"m/one": lambda d: {"data/x": b"1"}})
    assert sorted(got) == ["modules/m/checks/one.py", "modules/m/data/x"]


@pytest.mark.parametrize("name", ["../outside", "/etc/outside", "data/../../outside"])
def test_a_made_file_stays_inside_its_module(tmp_path, name):
    top = _module(tmp_path, "#   source_tree: true\n")
    with pytest.raises(modsel.CadenceError, match="outside the module"):
        modsel.check_files(_criterion("m/one"), [top], {"m/one": lambda d: {name: b"1"}})


def test_end_of_life_without_pins_could_not_measure(tmp_path):
    """Run by hand where only installed checks are: never a pass."""
    for rel in ("checks/end-of-life.py", "data/end-of-life.yml"):
        dest = tmp_path / "modules" / "core-recovery" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "modules" / "core-recovery" / rel, dest)
    r = _hnx("scripts", "run", "core-recovery/end-of-life", cwd=tmp_path)
    assert r.returncode == 100 and "pins.json" in r.stderr, r.stdout + r.stderr


def _module(top: Path, extra: str = "") -> Path:
    check = top / "m" / "checks" / "one.py"
    check.parent.mkdir(parents=True)
    check.write_text(
        "#!/usr/bin/env python3\n# hnx-script:\n#   id: one\n#   kind: check\n"
        "#   purpose: A check of the test module.\n#   owner: maintainers\n#   trigger: [manual]\n"
        '#   inputs: nothing\n#   outputs: a line\n#   exit: {"0": ok, "1": red}\n' + extra
    )
    return top


def _criterion(ref: str) -> dict:
    return {"id": "m/x", "evidence": "auto", "observable": f"hnx scripts run {ref}"}


@pytest.mark.parametrize(
    ("ref", "extra", "why"),
    [
        ("m/two", "", "no such check"),
        ("n/one", "", "no module 'n'"),
        ("m/one", "#   data: [data/gone.yml]\n", "data/gone.yml, which the module does not have"),
    ],
)
def test_rendering_refuses_what_the_module_does_not_have(tmp_path, ref, extra, why):
    with pytest.raises(modsel.CadenceError, match=why):
        modsel.check_files(_criterion(ref), [_module(tmp_path, extra)])


def test_two_files_with_one_script_id_run_neither(tmp_path):
    top = _module(tmp_path)
    one = top / "m" / "checks" / "one.py"
    # a document that quotes the header is no script, whatever its first line says
    (top / "m" / "README.md").write_text(one.read_text())
    assert list(modsel.check_files(_criterion("m/one"), [top])) == ["modules/m/checks/one.py"]
    assert mr.observable_problems([_criterion("m/one")], "m", top / "m") == []
    (top / "m" / "checks" / "zz.py").write_text(one.read_text())
    with pytest.raises(modsel.CadenceError, match="two files"):
        modsel.check_files(_criterion("m/one"), [top])
    (problem,) = mr.observable_problems([_criterion("m/one")], "m", top / "m")
    assert "two files with the script id one" in problem
    shutil.copytree(top, tmp_path / "root" / "modules")
    r = _hnx("scripts", "--root", str(tmp_path / "root"), "run", "m/one", cwd=tmp_path)
    assert r.returncode == 100 and "ambiguous" in r.stderr, r.stdout + r.stderr


def test_a_named_data_file_is_installed_beside_its_check(tmp_path):
    top = _module(tmp_path, "#   data: [data/table.yml]\n")
    (top / "m" / "data").mkdir()
    (top / "m" / "data" / "table.yml").write_text("a: 1\n")
    got = modsel.check_files(_criterion("m/one"), [top])
    assert sorted(got) == ["modules/m/checks/one.py", "modules/m/data/table.yml"]


def test_the_checks_directory_is_one_no_unit_writes(tmp_path):
    kw = {"register": "r", "state_dir": "/s", "results_dir": "/res", "last_run_dir": "/l",
          "last_run_group": "root", "default_runs_on": "checks"}  # fmt: skip
    for bad in ("relative", "/s/checks", "/res", "/a/../b"):
        with pytest.raises(modsel.CadenceError):
            modsel.units([], checks_dir=bad, **kw)


def test_an_overlays_own_module_resolves_from_the_overlay_root(tmp_path):
    overlay = tmp_path / "overlay"
    _module(overlay / "lab" / "modules")
    cat = catalog.build(overlay, catalog.tracked_files(overlay))
    assert scripts_run.resolve(cat, "m/one")["path"] == "lab/modules/m/checks/one.py"
    r = _hnx("scripts", "--root", str(overlay), "run", "m/one", cwd=tmp_path)
    assert r.returncode == 0, r.stderr


def test_the_checks_tasks_are_included_by_the_role():
    tasks = yaml.safe_load((Path(ROLE) / "tasks" / "main.yml").read_text())
    assert "checks.yml" in [t.get("ansible.builtin.include_tasks") for t in tasks]
