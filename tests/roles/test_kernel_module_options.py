# SPDX-License-Identifier: Apache-2.0
"""The role ``kernel_module_options`` (control driver-options) and its read-only check.

Everything runs against a fake modprobe directory, a fake /proc and /sys tree and fake commands
(``modinfo``, and logging stand-ins for ``modprobe``, ``rmmod``, ``insmod`` and ``update-initramfs``
that the role must never call).  Nothing here touches a real module.

* a line that is not ``options <module> <k=v>...`` (blacklist, install, remove, softdep, alias, a
  comment, a blank line, a second line smuggled into a value) is refused and nothing is written;
* a module the host does not already have is refused;
* the role never loads or unloads a module and never rebuilds an initramfs;
* the check: a file differing from the checked lines is red, a running value that does not match is
  red and says "reload owed" when the file is right, and the metrics say the same;
* a second apply changes nothing.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from rolerun import calls, fake, last_run_vars, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/kernel_module_options/files/hnx-module-options-check.py"

ROLE = pytest.mark.requires_tool("ansible-playbook")

GOOD = [
    "options example_drv ExampleFlag=0 ExampleMode=2",
    'options example_drv ExampleDwords="A=1;B=2"',
]
FILES = [{"name": "example-drv", "lines": GOOD}]
EXPECT = [{"path": "PARAMS", "key": "ExampleFlag", "value": "0"}]


def _lab(tmp_path: Path, params: str = "ExampleFlag: 0\nExampleMode: 2\n", **kw) -> dict:
    """A fake host and the role's inputs for it."""
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "modprobe.d").mkdir(exist_ok=True)
    (tmp_path / "sysmodule").mkdir(exist_ok=True)
    (tmp_path / "units").mkdir(exist_ok=True)
    params_file = tmp_path / "proc-params"
    if not params_file.exists():  # a test may change it between applies
        params_file.write_text(params)
    # the modules this host "has" on disk; the tests can name another that it lacks
    fake(
        tmp_path / "bin" / "modinfo",
        "import sys\nsys.exit(0 if sys.argv[-1] in ('example_drv', 'example-drv') else 1)\n",
    )
    for name in ("modprobe", "rmmod", "insmod", "update-initramfs", "dracut", "depmod"):
        fake(
            tmp_path / "bin" / name,
            f"import sys\nopen({str(tmp_path / 'calls.log')!r},'a').write('{name} '+' '.join(sys.argv[1:])+'\\n')\n",
        )
    fake(
        tmp_path / "bin" / "systemctl",
        "import sys\nprint({'is-enabled': 'enabled', 'is-active': 'active'}.get(sys.argv[1], ''))\n",
    )
    base = {
        "ansible_facts": {"os_family": "Debian"},
        "kernel_module_options_files": FILES,
        "kernel_module_options_expect_running": [{**e, "path": str(params_file)} for e in EXPECT],
        "kernel_module_options_modprobe_dir": str(tmp_path / "modprobe.d"),
        "kernel_module_options_sys_module_dir": str(tmp_path / "sysmodule"),
        "kernel_module_options_modinfo_cli": str(tmp_path / "bin" / "modinfo"),
        "kernel_module_options_textfile_dir": str(tmp_path / "text"),
        "kernel_module_options_conf_dir": str(tmp_path / "etc"),
        "kernel_module_options_libexec_dir": str(tmp_path / "libexec"),
        "kernel_module_options_systemd_dir": str(tmp_path / "units"),
        "kernel_module_options_systemctl_cli": str(tmp_path / "bin" / "systemctl"),
        **last_run_vars(tmp_path, "kernel_module_options"),
    }
    return {**base, **kw}


def _env(tmp_path: Path) -> dict:
    import os

    return {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}


def _apply(tmp_path, tasks_from="config", **kw):
    return run_role(
        tmp_path, "kernel_module_options", tasks_from, _lab(tmp_path, **kw), env=_env(tmp_path)
    )


# ------------------------------------------------------------------ the check (the script)


def _cfg(tmp_path: Path, expect=None) -> Path:
    import json

    cfg = tmp_path / "cfg.json"
    cfg.write_text(
        json.dumps(
            {
                "modprobe_dir": str(tmp_path / "modprobe.d"),
                "files": FILES,
                "expect_running": expect if expect is not None else [],
                "textfile_dir": str(tmp_path / "text"),
            }
        )
    )
    (tmp_path / "text").mkdir(exist_ok=True)
    (tmp_path / "modprobe.d").mkdir(exist_ok=True)
    return cfg


def _file(tmp_path: Path, lines=GOOD, header=True) -> None:
    head = (
        "# Managed by homelabnext (role kernel_module_options, control driver-options)\n"
        if header
        else ""
    )
    (tmp_path / "modprobe.d" / "example-drv.conf").write_text(head + "\n".join(lines) + "\n")


def _check(cfg: Path, *extra: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(cfg), *extra], capture_output=True, text=True
    )


def _metrics(tmp_path: Path) -> str:
    return (tmp_path / "text" / "module_options.prom").read_text()


def test_check_green_when_file_and_running_value_match(tmp_path):
    params = tmp_path / "params"
    params.write_text("ExampleFlag: 0\nOther: 7\n")
    cfg = _cfg(tmp_path, [{"path": str(params), "key": "ExampleFlag", "value": 0}])
    _file(tmp_path)
    r = _check(cfg, "--check")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _check(cfg).returncode == 0
    m = _metrics(tmp_path)
    assert 'hnx_module_option_in_place{file="example-drv"} 1' in m
    assert 'hnx_module_option_running_match{key="ExampleFlag"} 1' in m


def test_check_red_when_the_running_value_differs_and_says_reload_owed(tmp_path):
    params = tmp_path / "params"
    params.write_text("ExampleFlag: 18\n")
    cfg = _cfg(tmp_path, [{"path": str(params), "key": "ExampleFlag", "value": "0"}])
    _file(tmp_path)
    r = _check(cfg, "--check")
    assert r.returncode == 1
    assert "reload owed" in r.stdout and "18" in r.stdout
    assert _check(cfg).returncode == 0  # the timer run measures; the metrics carry the red
    m = _metrics(tmp_path)
    assert 'hnx_module_option_in_place{file="example-drv"} 1' in m
    assert 'hnx_module_option_running_match{key="ExampleFlag"} 0' in m


def test_check_red_when_the_file_is_missing_or_has_an_extra_line(tmp_path):
    cfg = _cfg(tmp_path)
    assert _check(cfg, "--check").returncode == 1  # no file
    _file(tmp_path, [*GOOD, "blacklist example_drv"])
    r = _check(cfg, "--check")
    assert r.returncode == 1 and "differs" in r.stdout
    _check(cfg)
    assert 'hnx_module_option_in_place{file="example-drv"} 0' in _metrics(tmp_path)


def test_check_reads_a_sys_module_parameter_file_whole(tmp_path):
    p = tmp_path / "sys" / "example_drv" / "parameters"
    p.mkdir(parents=True)
    (p / "ExampleFlag").write_text("0\n")
    cfg = _cfg(tmp_path, [{"path": str(p / "ExampleFlag"), "key": "ExampleFlag", "value": "0"}])
    _file(tmp_path)
    assert _check(cfg, "--check").returncode == 0
    (p / "ExampleFlag").write_text("1\n")
    assert _check(cfg, "--check").returncode == 1


def test_check_red_when_the_params_file_is_unreadable(tmp_path):
    cfg = _cfg(tmp_path, [{"path": str(tmp_path / "nope"), "key": "ExampleFlag", "value": "0"}])
    _file(tmp_path)
    r = _check(cfg, "--check")
    assert r.returncode == 1 and "unreadable" in r.stdout


def test_check_exits_2_on_a_missing_configuration(tmp_path):
    assert _check(tmp_path / "nope.json").returncode == 2


# ------------------------------------------------------------------ the role


@ROLE
def test_config_writes_the_file_and_never_touches_a_module(tmp_path):
    r = _apply(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "modprobe.d" / "example-drv.conf").read_text()
    assert text.splitlines()[0].startswith("# Managed by homelabnext")
    assert text.splitlines()[1:] == GOOD
    assert (tmp_path / "libexec" / "hnx-module-options-check").exists()
    assert (
        "OnCalendar=*-*-* *:0/5:00 UTC"
        in (tmp_path / "units" / "hnx-module-options-check.timer").read_text()
    )
    # no module loaded or unloaded, no initramfs rebuilt, nothing run but the read-only lookups
    assert calls(tmp_path) == []
    assert (
        'hnx_module_option_in_place{file="example-drv"} 1'
        in (tmp_path / "text" / "module_options.prom").read_text()
    )


@ROLE
def test_a_second_apply_changes_nothing(tmp_path):
    assert _apply(tmp_path).returncode == 0
    r2 = _apply(tmp_path)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "changed=0" in r2.stdout, r2.stdout


@ROLE
@pytest.mark.parametrize(
    "bad_line",
    [
        "blacklist example_drv",
        "install example_drv /bin/true",
        "remove example_drv /bin/true",
        "softdep example_drv pre: other",
        "alias pci:v00001234d* example_drv",
        "# a comment",
        "",
        "options example_drv ExampleFlag=0\nblacklist other",
        "options example_drv ExampleFlag=0; install x /bin/true",
        "options example_drv",
        "options example_drv ExampleFlag=$(id)",
        "OPTIONS example_drv ExampleFlag=0",
    ],
    ids=[
        "blacklist",
        "install",
        "remove",
        "softdep",
        "alias",
        "comment",
        "blank",
        "newline-smuggle",
        "semicolon-install",
        "no-options",
        "command-substitution",
        "uppercase",
    ],
)
def test_a_line_that_is_not_an_options_line_is_refused_and_nothing_is_written(tmp_path, bad_line):
    r = _apply(
        tmp_path,
        kernel_module_options_files=[{"name": "example-drv", "lines": [GOOD[0], bad_line]}],
    )
    assert r.returncode != 0
    assert "options <module>" in r.stdout + r.stderr
    assert list((tmp_path / "modprobe.d").iterdir()) == []
    assert calls(tmp_path) == []


@ROLE
def test_a_module_the_host_does_not_have_is_refused(tmp_path):
    r = _apply(
        tmp_path,
        kernel_module_options_files=[{"name": "ghost", "lines": ["options ghost_drv Flag=1"]}],
        kernel_module_options_expect_running=[],
    )
    assert r.returncode != 0
    assert "ghost_drv" in r.stdout + r.stderr and "already" in r.stdout + r.stderr
    assert list((tmp_path / "modprobe.d").iterdir()) == []
    assert calls(tmp_path) == []


@ROLE
def test_a_module_that_is_built_in_or_loaded_is_accepted_by_its_sys_module_directory(tmp_path):
    (tmp_path / "sysmodule").mkdir()
    (tmp_path / "sysmodule" / "loaded_drv").mkdir()
    r = _apply(
        tmp_path,
        kernel_module_options_files=[{"name": "loaded", "lines": ["options loaded-drv Flag=1"]}],
        kernel_module_options_expect_running=[],
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "modprobe.d" / "loaded.conf").exists()


@ROLE
@pytest.mark.parametrize(
    "bad",
    [
        {"kernel_module_options_files": []},
        {"kernel_module_options_files": [{"name": "../x", "lines": [GOOD[0]]}]},
        {
            "kernel_module_options_files": [
                {"name": "a", "lines": [GOOD[0]]},
                {"name": "a", "lines": [GOOD[0]]},
            ]
        },
        {"kernel_module_options_files": [{"name": "a", "lines": []}]},
        {"kernel_module_options_expect_running": [{"path": "relative", "key": "K", "value": "0"}]},
        {
            "kernel_module_options_expect_running": [
                {"path": "/proc/x", "key": "K", "value": "0\nx"}
            ]
        },
        {"kernel_module_options_interval": "*:*\nExecStart=/bin/false"},
    ],
)
def test_validate_refuses_values_that_could_add_a_line(tmp_path, bad):
    r = _apply(tmp_path, **bad)
    assert r.returncode != 0
    assert list((tmp_path / "modprobe.d").iterdir()) == []


@ROLE
def test_health_green_then_red_on_a_stale_running_value_then_red_on_an_edited_file(tmp_path):
    assert _apply(tmp_path).returncode == 0
    assert _apply(tmp_path, "health").returncode == 0
    (tmp_path / "proc-params").write_text(
        "ExampleFlag: 18\n"
    )  # the module still runs the old value
    r = _apply(tmp_path, "health")
    assert r.returncode != 0 and "reload owed" in r.stdout + r.stderr
    (tmp_path / "proc-params").write_text("ExampleFlag: 0\n")
    assert _apply(tmp_path, "health").returncode == 0
    conf = tmp_path / "modprobe.d" / "example-drv.conf"
    conf.write_text(conf.read_text() + "blacklist example_drv\n")
    r = _apply(tmp_path, "health")
    assert r.returncode != 0 and "differs" in r.stdout + r.stderr
    assert calls(tmp_path) == []
