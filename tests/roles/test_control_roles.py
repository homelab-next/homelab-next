# SPDX-License-Identifier: Apache-2.0
"""The roles bound to the remaining baseline controls (ADR-0016 decision 7).

Each per-guest role installs distribution packages in ``main``, so the part that matters, its
configuration and the check that keeps a bad one from going live, is its own tasks file and runs
here end to end on localhost against fake daemon commands; the package install is proven by the
``--syntax-check`` of the example lab's playbook (``tests/compute/test_products.py``).  Every
refusal is shown failing on a bad input and passing on a good one."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import calls, fake, first_run, last_run_vars, logging_fake, run_cases, run_role

from tests.suite_policy import find_nft_check, require_nft_check

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.requires_tool("ansible-playbook")

# A fake checker that fails when the staged file contains the word "bogus" (a stand-in for a
# directive the real daemon rejects) and logs the file it was given.
CHECKER = r"""
import os, sys
args = sys.argv[1:]
path = [a for a in args if os.path.isfile(a)][-1]
open(LOG, "a").write(NAME + " " + " ".join(a if a != path else "<staged>" for a in args) + "\n")
text = open(path).read()
text += "".join(open(t).read() for t in text.split() if t.startswith(BASE) and os.path.isfile(t))  # includes (the test's own files only)
sys.exit(1 if "bogus" in text else 0)
"""


def checker(tmp_path, name):
    body = (
        CHECKER.replace("LOG", repr(str(tmp_path / "calls.log")))
        .replace("NAME", repr(name))
        .replace("BASE", repr(str(tmp_path)))
    )
    return fake(tmp_path / name, body)


# ---------------------------------------------------------------- chrony
# A fake timedatectl whose zone lives in <tmp>/zone (UTC when absent): `show` prints it, and
# `set-timezone Z` writes Z and logs the call to calls.log (a read is not logged).
TIMEDATECTL = r"""
import os, sys
args = sys.argv[1:]
zone = ZONE
if args[0] == "set-timezone":
    open(LOG, "a").write("timedatectl " + " ".join(args) + "\n")
    open(zone, "w").write(args[1])
else:
    print(open(zone).read() if os.path.exists(zone) else "UTC")
"""


def timedatectl(tmp_path, zone=None):
    if zone is not None:
        (tmp_path / "zone").write_text(zone)
    body = TIMEDATECTL.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "ZONE", repr(str(tmp_path / "zone"))
    )
    return fake(tmp_path / "timedatectl", body)


def chrony_vars(tmp_path, **kw):
    d = {
        "chrony_server_ids": ["time"],
        "chrony_config_file": str(tmp_path / "chrony.conf"),
        "chrony_daemon_cli": checker(tmp_path, "chronyd"),
        "chrony_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "chrony_timedatectl_cli": timedatectl(tmp_path),
        "chrony_state_dir": str(tmp_path / "state"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = chrony_vars(tmp_path, chrony_timedatectl_cli=timedatectl(tmp_path, "America/Los_Angeles"))
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_sets_the_timezone_to_utc_and_restarts_cron_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "zone").read_text() == "UTC"
    tz_calls = [
        c for c in calls(tmp_path) if not c.startswith(("chronyd", "systemctl restart chrony"))
    ]
    assert tz_calls == [
        "timedatectl set-timezone UTC",
        "systemctl is-active --quiet cron",
        "systemctl restart cron",
    ]
    assert not (tmp_path / "state" / "timezone-restart-pending").exists()
    before = len(calls(tmp_path))
    again = run_role(tmp_path, "chrony", "config", v)
    assert again.returncode == 0 and len(calls(tmp_path)) == before  # already UTC: nothing runs


def _first(tmp_path):
    v = chrony_vars(tmp_path, chrony_timedatectl_cli=timedatectl(tmp_path, "America/Chicago"))
    (tmp_path / "state").mkdir()
    (tmp_path / "systemctl.fails").touch()  # chrony's restart fails first, before the zone
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_keeps_a_cron_restart_owed_until_it_succeeds(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout + r.stderr  # chrony's own restart failed, zone not reached
    assert (tmp_path / "zone").read_text() == "America/Chicago"
    (tmp_path / "systemctl.fails").unlink()
    # the next run sets the zone and restarts cron
    run = run_role(tmp_path, "chrony", "config", v)
    assert run.returncode == 0, run.stdout + run.stderr
    assert (tmp_path / "zone").read_text() == "UTC"
    assert calls(tmp_path)[-1] == "systemctl restart cron"
    assert not (tmp_path / "state" / "timezone-restart-pending").exists()
    # a pending marker left by an earlier failed run is honoured though the zone is already UTC
    (tmp_path / "state" / "timezone-restart-pending").write_text("owed\n")
    run = run_role(
        tmp_path,
        "chrony",
        "config",
        {**v, "chrony_timezone_restart_services": ["cron", "pvescheduler"]},
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert calls(tmp_path)[-2:] == ["systemctl restart cron", "systemctl restart pvescheduler"]
    assert not (tmp_path / "state" / "timezone-restart-pending").exists()


def _first(tmp_path):
    v = chrony_vars(tmp_path, chrony_timedatectl_cli=timedatectl(tmp_path, "America/Los_Angeles"))
    return {
        "role": "chrony",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"v": v},
        "check": True,
    }


@first_run(_first)
def test_chrony_check_mode_reports_the_timezone_change_and_changes_nothing(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "zone").read_text() == "America/Los_Angeles"
    assert "timedatectl set-timezone UTC" not in calls(tmp_path)
    assert re.search(
        r"TASK \[chrony : Mark the restart of the zone's readers as owed\][^\n]*\nchanged:",
        r.stdout,
    ), r.stdout


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "chrony",
        "tasks_from": "config",
        "base_vars": chrony_vars(tmp_path),
        "overrides": [
            {"chrony_timezone": "UTC\nallow all"},
            {"chrony_timezone": "../etc/passwd"},
            {"chrony_timezone_restart_services": ["cron; reboot"]},
        ],
    }


@first_run(_first)
def test_chrony_refuses_a_bad_timezone_or_restart_service(first):
    results, _ = first
    assert len(results) == 3
    assert all(f and "chrony: the timezone is a tz database name" in m for f, m in results), results


def _first(tmp_path):
    v = chrony_vars(tmp_path)
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_writes_the_registry_sources_checks_then_restarts_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    conf = (tmp_path / "chrony.conf").read_text()
    assert "server time-01.example.internal iburst\n" in conf and "pool " not in conf
    assert "makestep 1.0 3\n" in conf
    assert calls(tmp_path) == ["chronyd -p -f <staged>", "systemctl restart chrony"]
    again = run_role(tmp_path, "chrony", "config", v)
    assert again.returncode == 0 and len(calls(tmp_path)) == 2  # unchanged: no restart


def _first(tmp_path):
    v = chrony_vars(tmp_path)
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_never_installs_a_configuration_chronyd_rejects(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = (tmp_path / "chrony.conf").read_text()
    r = run_role(tmp_path, "chrony", "config", {**v, "chrony_pools": ["bogus.example.internal"]})
    assert r.returncode != 0
    assert (tmp_path / "chrony.conf").read_text() == good
    assert calls(tmp_path)[-1] == "chronyd -p -f <staged>"  # checked, never restarted


def _first(tmp_path):
    v = chrony_vars(tmp_path)
    (tmp_path / "systemctl.fails").touch()
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_keeps_a_failed_restart_owed(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout + r.stderr
    (tmp_path / "systemctl.fails").unlink()
    assert run_role(tmp_path, "chrony", "config", v).returncode == 0
    assert calls(tmp_path)[-1] == "systemctl restart chrony"
    assert not (tmp_path / "state" / "restart-pending").exists()


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "chrony",
        "tasks_from": "config",
        "base_vars": chrony_vars(tmp_path),
        "overrides": [
            {"chrony_server_ids": []},
            {"chrony_server_ids": [], "chrony_host_clock": False},
            {"chrony_dev_dir": "/dev\nallow all"},
            {"chrony_server_ids": ["Time"]},
            {"chrony_pools": ["pool.example.internal\nallow all"]},
            {"chrony_max_offset": 0},
        ],
    }


@first_run(_first)
def test_chrony_refuses_bad_inputs(first):
    results, tmp_path = first
    assert all(f and "chrony: time sources are registry" in m for f, m in results), results
    assert not (tmp_path / "chrony.conf").exists()


def _first(tmp_path):
    v = {
        **chrony_vars(tmp_path),
        "chrony_server_ids": [],
        "chrony_pools": ["pool.example.internal"],
    }
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_accepts_a_pool_alone_when_the_lab_has_no_time_server(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    conf = (tmp_path / "chrony.conf").read_text()
    assert "pool pool.example.internal iburst" in conf
    assert "\nserver " not in conf


def _first(tmp_path):
    v = chrony_vars(tmp_path)
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_leaves_nothing_beside_the_live_file(first):
    """The check runs on a copy beside the live file (AppArmor lets chronyd read there, not
    Ansible's temporary directory), and the copy is gone afterwards, refused or not; so is the
    staged file an earlier version of the role left."""
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list(tmp_path.glob(".homelabnext*"))
    (tmp_path / ".homelabnext-staged.conf").write_text("server old iburst\n")
    assert run_role(tmp_path, "chrony", "config", {**v, "chrony_max_offset": 2.0}).returncode == 0
    bad = run_role(tmp_path, "chrony", "config", {**v, "chrony_pools": ["bogus.example.internal"]})
    assert bad.returncode != 0
    assert not list(tmp_path.glob(".homelabnext*"))


def _first(tmp_path):
    etc = tmp_path / "etc-chrony"  # not there yet: the package that creates it is not installed
    v = chrony_vars(tmp_path, chrony_config_file=str(etc / "chrony.conf"))
    return {
        "role": "chrony",
        "tasks_from": "config",
        "extra_vars": v,
        "check": True,
        "setup": {"v": v, "etc": etc},
    }


@first_run(_first)
def test_chrony_config_runs_in_check_mode_against_an_empty_target(first):
    """--check on a guest the role never ran on: it reports the configuration it would write and
    the restart it would owe, and writes, runs and leaves nothing (no staged file to be missing on
    the first run, or stale on later ones)."""
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Write the configuration" in r.stdout and "changed=" in r.stdout
    assert not first.setup["etc"].exists() and not (tmp_path / "state").exists()
    assert calls(tmp_path) == []
    # and against a target that already holds the configuration: nothing to change
    (first.setup["etc"]).mkdir()
    assert run_role(tmp_path, "chrony", "config", v).returncode == 0
    again = run_role(tmp_path, "chrony", "config", v, check=True)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "changed=0" in again.stdout and not list(first.setup["etc"].glob(".homelabnext*"))


CHRONY_TRACKING = [
    ("C0000201,time-01,3,1792500000.1,-0.000012,0.0,0.0,1.0,0.0,0.1,0.01,0.01,64.0,Normal", True),
    ("C0000201,time-01,3,1792500000.1,1.5,0.0,0.0,1.0,0.0,0.1,0.01,0.01,64.0,Normal", False),
    ("00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,1.0,1.0,0.0,Not synchronised", False),
]  # fmt: skip


def _first(tmp_path):
    cases = [{"chrony_cli": fake(tmp_path / f"chronyc-{i}", f"print({line!r})\n")}
             for i, (line, _) in enumerate(CHRONY_TRACKING)]  # fmt: skip
    return {
        "runner": run_cases,
        "role": "chrony",
        "tasks_from": "health",
        "base_vars": chrony_vars(tmp_path),
        "overrides": cases,
    }


@first_run(_first)
def test_chrony_health_reads_the_tracking_line(first):
    results, _ = first
    assert [not f for f, _ in results] == [ok for _, ok in CHRONY_TRACKING], results


# ---------------------------------------------------------------- chrony: the host's clock
# A fake modprobe: <tmp>/loaded means the module is in the kernel, <tmp>/no-module that there is
# none, <tmp>/no-device that loading fails (no hypervisor clock). `-n` is a dry run; only a real
# load is logged.
MODPROBE = r"""
import os, sys
args = sys.argv[1:]
has = lambda n: os.path.exists(os.path.join(BASE, n))
if has("no-module"):
    sys.exit("modprobe: FATAL: Module ptp_kvm not found in directory /lib/modules/x")
if "-n" in args:
    if "--first-time" in args and has("loaded"):
        sys.exit("modprobe: ERROR: could not insert 'ptp_kvm': Module already in kernel")
    sys.exit(0)
open(LOG, "a").write("modprobe " + " ".join(args) + "\n")
if has("no-device"):
    sys.exit("modprobe: ERROR: could not insert 'ptp_kvm': No such device")
open(os.path.join(BASE, "loaded"), "w").close()
"""
KVM = "KVM virtual PTP"
NIC = "ena-ptp-05"


def host_clock(tmp_path, clocks=(("ptp0", KVM),), link="ptp0", **kw):
    """chrony_vars with the option on, no time server, and a fake /sys/class/ptp and /dev: the
    PTP clocks by number, and udev's ptp_kvm link (None: no link)."""
    sysfs, dev = tmp_path / "sys-ptp", tmp_path / "dev"
    sysfs.mkdir(exist_ok=True)
    dev.mkdir(exist_ok=True)
    for name, clock in clocks:
        (sysfs / name).mkdir()
        (sysfs / name / "clock_name").write_text(clock + "\n")
        (dev / name).touch()
    if link:
        (dev / "ptp_kvm").symlink_to(link)
    body = MODPROBE.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "BASE", repr(str(tmp_path))
    )
    return chrony_vars(
        tmp_path,
        **{
            "chrony_host_clock": True,
            "chrony_server_ids": [],
            "chrony_modprobe_cli": fake(tmp_path / "modprobe", body),
            "chrony_udevadm_cli": logging_fake(tmp_path, "udevadm"),
            "chrony_ptp_class_dir": str(sysfs),
            "chrony_dev_dir": str(dev),
            "chrony_modules_load_dir": str(tmp_path / "modules-load.d"),
            "chrony_unit_dir": str(tmp_path / "system"),
            **kw,
        },
    )


def boot_files(tmp_path):
    return (
        tmp_path / "modules-load.d" / "homelabnext-chrony.conf",
        tmp_path / "system" / "chrony.service.d" / "homelabnext-host-clock.conf",
    )


def nothing_written(tmp_path):
    assert not (tmp_path / "chrony.conf").exists()
    assert not (tmp_path / "state").exists()
    assert not any(f.exists() for f in boot_files(tmp_path))


CONF_TAIL = """keyfile /etc/chrony/chrony.keys
driftfile /var/lib/chrony/chrony.drift
ntsdumpdir /var/lib/chrony
logdir /var/log/chrony
maxupdateskew 100.0
rtcsync
makestep 1.0 3
leapsectz right/UTC
"""
CONF_HEAD = (
    "# Managed by homelabnext (role chrony, control time-sync); local changes are overwritten.\n"
)


def refclock(tmp_path):
    return f"refclock PHC {tmp_path}/dev/ptp_kvm refid KVM poll 2 dpoll -2 stratum 3\n"


def _first(tmp_path):
    v = chrony_vars(tmp_path, chrony_pools=["pool.example.internal"])
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_without_the_host_clock_renders_the_file_as_before(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "chrony.conf").read_text() == (
        CONF_HEAD
        + "server time-01.example.internal iburst\npool pool.example.internal iburst\n"
        + CONF_TAIL
    )
    assert calls(tmp_path) == ["chronyd -p -f <staged>", "systemctl restart chrony"]


def _first(tmp_path):
    v = host_clock(tmp_path)
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_reads_the_host_clock_without_any_time_server(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "chrony.conf").read_text() == CONF_HEAD + refclock(tmp_path) + CONF_TAIL
    load, dropin = boot_files(tmp_path)
    assert load.read_text().splitlines()[-1] == "ptp_kvm"
    assert dropin.read_text().splitlines()[-3:] == [
        "[Unit]",
        "Wants=dev-ptp_kvm.device",
        "After=dev-ptp_kvm.device systemd-modules-load.service",
    ]
    # loaded and settled first, then systemd reads the drop-in before the restart
    assert calls(tmp_path) == [
        "modprobe ptp_kvm",
        "udevadm settle",
        "chronyd -p -f <staged>",
        "systemctl daemon-reload",
        "systemctl restart chrony",
    ]
    again = run_role(tmp_path, "chrony", "config", v)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "changed=0" in again.stdout and len(calls(tmp_path)) == 5
    # switched off again: the role's file and the source line go, the module stays loaded
    off = run_role(
        tmp_path,
        "chrony",
        "config",
        {**v, "chrony_host_clock": False, "chrony_server_ids": ["time"]},
    )
    assert off.returncode == 0, off.stdout + off.stderr
    assert not load.exists() and not dropin.exists()
    assert (tmp_path / "chrony.conf").read_text() == (
        CONF_HEAD + "server time-01.example.internal iburst\n" + CONF_TAIL
    )
    assert calls(tmp_path)[5:] == [
        "chronyd -p -f <staged>",
        "systemctl daemon-reload",
        "systemctl restart chrony",
    ]
    assert (tmp_path / "loaded").exists()


def _first(tmp_path):
    # a network card's clock has number 0, the host's is number 1; a server beside it
    v = host_clock(
        tmp_path, clocks=(("ptp0", NIC), ("ptp1", KVM)), link="ptp1", chrony_server_ids=["time"]
    )
    return {"role": "chrony", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_chrony_host_clock_beside_a_server_and_under_another_number(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "chrony.conf").read_text() == (
        CONF_HEAD + "server time-01.example.internal iburst\n" + refclock(tmp_path) + CONF_TAIL
    )


HOST_CLOCK_REFUSALS = {
    "only a network card's clock": (
        {"clocks": (("ptp0", NIC),), "link": None},
        [],
        "no PTP clock is named 'KVM virtual PTP' (found: ptp0=ena-ptp-05)",
    ),
    "no module": ({}, ["no-module"], "the kernel module ptp_kvm is not available"),
    "no hypervisor clock": (
        {"clocks": (), "link": None},
        ["no-device"],
        "the kernel module ptp_kvm cannot be loaded",
    ),
    "no udev link": ({"link": None}, [], "does not point to the host's clock ptp0"),
    "link to the card": (
        {"clocks": (("ptp0", NIC), ("ptp1", KVM)), "link": "ptp0"},
        [],
        "does not point to the host's clock ptp1",
    ),
}


@pytest.mark.parametrize("case", list(HOST_CLOCK_REFUSALS))
def test_chrony_refuses_a_guest_without_the_host_clock_before_writing(tmp_path, case):
    kw, flags, sentence = HOST_CLOCK_REFUSALS[case]
    v = host_clock(tmp_path, **kw)
    for f in flags:
        (tmp_path / f).touch()
    r = run_role(tmp_path, "chrony", "config", v)
    assert r.returncode != 0, r.stdout + r.stderr
    assert sentence in r.stdout, r.stdout
    nothing_written(tmp_path)


@pytest.mark.parametrize("case", ["only a network card's clock", "no module", "no udev link"])
def test_chrony_check_mode_refuses_a_guest_without_the_host_clock(tmp_path, case):
    kw, flags, sentence = HOST_CLOCK_REFUSALS[case]
    v = host_clock(tmp_path, **kw)
    for f in [*flags, *([] if "no-module" in flags else ["loaded"])]:
        (tmp_path / f).touch()
    r = run_role(tmp_path, "chrony", "config", v, check=True)
    assert r.returncode != 0 and sentence in r.stdout, r.stdout + r.stderr
    nothing_written(tmp_path)


def test_chrony_check_mode_before_the_module_is_loaded_changes_nothing(tmp_path):
    """--check cannot see a clock that only the load creates: it reports and stops there."""
    v = host_clock(tmp_path, clocks=(), link=None)
    r = run_role(tmp_path, "chrony", "config", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "only an apply can check the clock" in r.stdout
    assert re.search(r"TASK \[chrony : Load ptp_kvm at every boot\][^\n]*\nchanged:", r.stdout)
    assert calls(tmp_path) == [] and not (tmp_path / "loaded").exists()
    nothing_written(tmp_path)


def test_chrony_looks_at_the_host_clock_before_it_installs_the_package():
    tasks = yaml.safe_load((ROOT / "ansible/roles/chrony/tasks/main.yml").read_text())
    text = [yaml.safe_dump(t) for t in tasks]
    clock = next(i for i, t in enumerate(text) if "host_clock.yml" in t)
    assert clock < next(i for i, t in enumerate(text) if "ansible.builtin.apt:" in t)


def test_chrony_host_clock_switched_off_with_no_server_is_refused_and_keeps_its_files(tmp_path):
    v = host_clock(tmp_path)
    assert run_role(tmp_path, "chrony", "config", v).returncode == 0
    conf, done = (tmp_path / "chrony.conf").read_text(), len(calls(tmp_path))
    r = run_role(tmp_path, "chrony", "config", {**v, "chrony_host_clock": False})
    assert r.returncode != 0 and "at least one source" in r.stdout, r.stdout + r.stderr
    assert all(f.exists() for f in boot_files(tmp_path))
    assert (tmp_path / "chrony.conf").read_text() == conf and len(calls(tmp_path)) == done


# a systemctl that fails only the subcommand named in <tmp>/systemctl.fails
SYSTEMCTL = r"""
import os, sys
open(LOG, "a").write("systemctl " + " ".join(sys.argv[1:]) + "\n")
sys.exit(1 if os.path.exists(FAIL) and open(FAIL).read() == sys.argv[1] else 0)
"""


@pytest.mark.parametrize("verb", ["daemon-reload", "restart"])
def test_chrony_host_clock_makes_up_for_a_failed_reload_or_restart(tmp_path, verb):
    fails = tmp_path / "systemctl.fails"
    body = SYSTEMCTL.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "FAIL", repr(str(fails))
    )
    v = host_clock(tmp_path, chrony_systemctl_cli=fake(tmp_path / "systemctl-by-verb", body))
    fails.write_text(verb)
    r = run_role(tmp_path, "chrony", "config", v)
    assert r.returncode != 0, r.stdout + r.stderr
    fails.unlink()
    done = len(calls(tmp_path))
    again = run_role(tmp_path, "chrony", "config", v)
    assert again.returncode == 0, again.stdout + again.stderr
    owed = ["systemctl daemon-reload"] if verb == "daemon-reload" else []
    assert calls(tmp_path)[done:] == [*owed, "systemctl restart chrony"]
    assert not list((tmp_path / "state").glob("*-pending"))


def tracking(refid, name, offset="0.000001", leap="Normal"):
    return f"{refid},{name},4,1792500000.1,{offset},0.0,0.0,1.0,0.0,0.1,0.0,0.0,4.0,{leap}"


IN_USE = "#,*,KVM,3,2,377,3,0.000001,0.000001,0.000010"
GONE = "#,?,KVM,3,2,0,37,0.000001,0.000001,0.000010"
# a chronyc that answers by subcommand (`-c tracking`, `-c sources`)
CHRONYC = r"""
import sys
sys.stdout.write({"tracking": TRACKING, "sources": SOURCES}[sys.argv[-1]])
"""


def chronyc(path, line, sources=IN_USE):
    body = CHRONYC.replace("TRACKING", repr(line + "\n")).replace(
        "SOURCES", repr(sources + "\n" if sources else "")
    )
    return fake(path, body)


HOST_HEALTH = [
    # (tracking line, a server beside the host clock, passes, what a refusal says[, sources])
    (tracking("4B564D00", "KVM"), False, True, ""),
    (tracking("4B564D00", "KVM"), False, False, "is no longer read", GONE),
    (tracking("4B564D00", "KVM"), False, False, "is no longer read", ""),
    (tracking("C0000201", "time-01"), False, False, "not the host's clock"),
    (tracking("4B564D00", "KVM", offset="28.0"), False, False, "offset is over"),
    (tracking("00000000", "", leap="Not synchronised"), False, False, "not synchronised"),
    (tracking("C0000201", "time-01"), True, True, ""),
]


def _first(tmp_path):
    v = host_clock(tmp_path)
    (tmp_path / "loaded").touch()
    cases = [
        {
            "chrony_cli": chronyc(tmp_path / f"chronyc-{i}", line, *sources),
            "chrony_server_ids": ["time"] if beside else [],
        }
        for i, (line, beside, _, _, *sources) in enumerate(HOST_HEALTH)
    ]
    return {
        "runner": run_cases,
        "role": "chrony",
        "tasks_from": "health",
        "base_vars": v,
        "overrides": cases,
    }


@first_run(_first)
def test_chrony_health_wants_the_host_clock_when_it_is_the_only_source(first):
    results, _ = first
    assert [not f for f, _ in results] == [c[2] for c in HOST_HEALTH], results
    for (failed, msg), case in zip(results, HOST_HEALTH, strict=True):
        assert not failed or case[3] in msg, results


@pytest.mark.parametrize("case", ["not loaded", "no clock"])
def test_chrony_health_fails_without_the_module_or_the_clock(tmp_path, case):
    v = host_clock(tmp_path, clocks=(("ptp0", NIC),), link=None)
    if case == "no clock":
        (tmp_path / "loaded").touch()
    v["chrony_cli"] = chronyc(tmp_path / "chronyc", tracking("4B564D00", "KVM"))
    r = run_role(tmp_path, "chrony", "health", v)
    sentence = "is not loaded" if case == "not loaded" else "no PTP clock is named"
    assert r.returncode != 0 and sentence in r.stdout, r.stdout + r.stderr
    assert calls(tmp_path) == []  # a health check never loads the module


# ---------------------------------------------------------------- unattended_upgrades
# Fake logind: the file ``logind`` holds "<type> <usec>" ("-" for an empty type) while a shutdown
# is scheduled.  busctl prints the ScheduledShutdown property (fails while ``busctl.fails``
# exists, prints something else while ``busctl.garbled`` does); shutdown -c removes the file
# (unless ``cancel.sticky`` exists, and exits 1 while ``cancel.fails`` does) and --show answers
# as systemd's does, on stderr (garbled while ``show.garbled`` exists).  Both log their calls.
FAKE_BUSCTL = r"""
import os, sys
open(LOG, "a").write("busctl " + " ".join(sys.argv[1:]) + "\n")
if os.path.exists(os.path.join(BASE, "busctl.fails")):
    sys.exit("Failed to connect to bus: No such file or directory")
if os.path.exists(os.path.join(BASE, "busctl.garbled")):
    sys.exit(print("Unknown property or interface."))
state = os.path.join(BASE, "logind")
kind, usec = open(state).read().split() if os.path.exists(state) else ("", "18446744073709551615")
print('(st) "%s" %s' % ("" if kind == "-" else kind, usec))
"""
FAKE_SHUTDOWN = r"""
import os, sys
open(LOG, "a").write("shutdown " + " ".join(sys.argv[1:]) + "\n")
state = os.path.join(BASE, "logind")
if sys.argv[1:] == ["-c"]:
    if os.path.exists(state) and not os.path.exists(os.path.join(BASE, "cancel.sticky")):
        os.remove(state)
    sys.exit(1 if os.path.exists(os.path.join(BASE, "cancel.fails")) else 0)
elif sys.argv[1:] == ["--show"]:
    if os.path.exists(os.path.join(BASE, "show.garbled")):
        sys.exit("shutdown: unrecognized option '--show'")
    if not os.path.exists(state):
        sys.exit("No scheduled shutdown.")
    sys.stderr.write("Reboot scheduled for Fri 2026-11-13 04:30:00 UTC, use 'shutdown -c' to cancel.\n")
"""
# 2026-11-13 04:30:00 UTC, in microseconds (logind's unit)
USEC_0430 = "1794544200000000"


def uu_logind(tmp_path) -> dict:
    def body(text):
        return text.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
            "BASE", repr(str(tmp_path))
        )

    return {
        "unattended_upgrades_busctl_cli": fake(tmp_path / "busctl", body(FAKE_BUSCTL)),
        "unattended_upgrades_shutdown_cli": fake(tmp_path / "shutdown", body(FAKE_SHUTDOWN)),
    }


def uu_vars(tmp_path, **kw):
    d = {
        "unattended_upgrades_reboot_time": "03:30",
        "unattended_upgrades_distribution": "Debian",
        "unattended_upgrades_config_file": str(tmp_path / "52hnx"),
        "unattended_upgrades_stamp_file": str(tmp_path / "stamp"),
        "unattended_upgrades_state_dir": str(tmp_path / "state"),
        **uu_logind(tmp_path),
    }
    d.update(kw)
    return d


def changed(r) -> int:
    m = re.search(r"localhost\s*:\s*ok=\d+\s+changed=(\d+)\s", r.stdout)
    assert m, r.stdout + r.stderr
    return int(m.group(1))


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_never_cancels_a_reboot_logind_still_holds(first):
    """A reboot unattended-upgrades scheduled under an earlier window survives the switch to
    "never" (Automatic-Reboot "false" governs only the next run; a secret store then reboots
    sealed): config cancels it, names it, and a second run is changed=0."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "logind").exists()
    assert "shutdown -c" in calls(tmp_path)
    assert "cancelled the reboot at 2026-11-13 04:30:00 UTC" in r.stdout, r.stdout
    again = run_role(tmp_path, "unattended_upgrades", "config", first.setup["v"])
    assert again.returncode == 0 and changed(again) == 0, again.stdout
    assert calls(tmp_path).count("shutdown -c") == 1


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "check": True, "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_check_mode_reports_the_cancel_it_would_make(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert changed(r) >= 1 and "would cancel the reboot at 2026-11-13 04:30:00 UTC" in r.stdout
    assert (tmp_path / "logind").exists() and "shutdown -c" not in calls(tmp_path)


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    v = uu_vars(tmp_path)  # a reboot window: the scheduled reboot is the policy working
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_unattended_upgrades_leaves_a_reboot_window_s_reboot_alone(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "logind").exists()
    assert not [c for c in calls(tmp_path) if c.startswith(("busctl", "shutdown"))]


def _first(tmp_path):
    (tmp_path / "busctl.fails").touch()
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_falls_back_to_shutdown_show(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "cancelled the reboot at Fri 2026-11-13 04:30:00 UTC" in r.stdout, r.stdout
    assert not (tmp_path / "logind").exists()
    again = run_role(tmp_path, "unattended_upgrades", "config", first.setup["v"])
    assert again.returncode == 0 and changed(again) == 0, again.stdout


def _first(tmp_path):
    for f in ("busctl.fails", "show.garbled"):
        (tmp_path / f).touch()
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_fails_when_the_schedule_cannot_be_read_or_cancelled(first):
    r, tmp_path = first
    assert r.returncode != 0 and "cannot read the scheduled shutdown" in r.stdout, r.stdout
    assert "Failed to connect to bus" in r.stdout and "unrecognized option" in r.stdout
    (tmp_path / "busctl.fails").unlink()
    (tmp_path / "cancel.sticky").touch()
    r = run_role(tmp_path, "unattended_upgrades", "config", first.setup["v"])
    assert r.returncode != 0 and "is still scheduled after" in r.stdout, r.stdout


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"poweroff {USEC_0430}\n")
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_never_leaves_a_scheduled_poweroff_alone(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "left the poweroff at 2026-11-13 04:30:00 UTC alone" in r.stdout, r.stdout
    assert (tmp_path / "logind").exists() and "shutdown -c" not in calls(tmp_path)
    (tmp_path / "stamp").touch()
    health = run_role(tmp_path, "unattended_upgrades", "health", first.setup["v"])
    assert health.returncode == 0, health.stdout


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"- {USEC_0430}\n")
    (tmp_path / "cancel.fails").touch()  # exits 1, yet the shutdown is gone: the re-read decides
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_unattended_upgrades_never_reads_an_untyped_shutdown_as_a_reboot(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "cancelled the shutdown of unknown type (read as a reboot) at 2026-11-13" in r.stdout
    assert not (tmp_path / "logind").exists()


def _first(tmp_path):
    (tmp_path / "busctl.garbled").touch()  # exits 0 with an answer that is not the property
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_unattended_upgrades_reads_shutdown_show_when_busctl_answers_something_else(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "shutdown --show" in calls(tmp_path) and "shutdown -c" in calls(tmp_path)
    assert not (tmp_path / "logind").exists()


def _first(tmp_path):
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    run_role(tmp_path, "unattended_upgrades", "config", v)  # converged: the file is written
    return {"role": "unattended_upgrades", "tasks_from": "config", "extra_vars": v,
            "check": True}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_check_mode_with_nothing_scheduled_is_clean(first):
    r, _ = first
    assert r.returncode == 0 and changed(r) == 0, r.stdout + r.stderr


def _first(tmp_path):
    (tmp_path / "busctl.fails").touch()
    (tmp_path / "show.garbled").touch()
    (tmp_path / "stamp").touch()
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "health", "extra_vars": v}


@first_run(_first)
def test_unattended_upgrades_health_fails_when_the_schedule_cannot_be_read(first):
    r, _ = first
    assert r.returncode != 0 and "cannot read the scheduled shutdown" in r.stdout, r.stdout


def _first(tmp_path):
    (tmp_path / "logind").write_text(f"reboot {USEC_0430}\n")
    (tmp_path / "stamp").touch()
    v = uu_vars(tmp_path, unattended_upgrades_reboot_time="never")
    return {"role": "unattended_upgrades", "tasks_from": "health", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_health_fails_while_a_reboot_never_host_has_one_scheduled(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout
    assert (
        "reboot_time is never but logind holds a pending reboot at 2026-11-13 04:30:00 UTC"
        in r.stdout
    )
    window = run_role(tmp_path, "unattended_upgrades", "health",
                      {**v, "unattended_upgrades_reboot_time": "03:30"})  # fmt: skip
    assert window.returncode == 0, window.stdout
    (tmp_path / "logind").unlink()
    assert run_role(tmp_path, "unattended_upgrades", "health", v).returncode == 0
    assert "shutdown -c" not in calls(tmp_path)  # health reads, never cancels


def _first(tmp_path):
    package_file = tmp_path / "50unattended-upgrades"
    package_file.write_text(
        'Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename},label=Debian"; };\n'
    )
    v = uu_vars(tmp_path, unattended_upgrades_extra_origins=["origin=Lab,label=Lab mirror"])
    return {
        "role": "unattended_upgrades",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"package_file": package_file, "v": v},
    }


@pytest.mark.requires_tool("apt-config")
@first_run(_first)
def test_unattended_upgrades_allows_only_the_security_origin(first):
    """The real apt-config reads the file: #clear drops whatever the package's own file listed,
    so the effective origins are exactly the security origin (and the opt-in extras)."""
    r, tmp_path = first
    package_file = first.setup["package_file"]
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    import subprocess

    dump = subprocess.run(
        ["apt-config", "-c", str(package_file), "-c", str(tmp_path / "52hnx"), "dump",
         "Unattended-Upgrade"], capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    origins = [
        x for x in dump.splitlines() if x.startswith("Unattended-Upgrade::Origins-Pattern:: ")
    ]
    assert origins == [
        'Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";',
        'Unattended-Upgrade::Origins-Pattern:: "origin=Lab,label=Lab mirror";',
    ]
    assert 'Unattended-Upgrade::Automatic-Reboot-Time "03:30";' in dump
    never = run_role(
        tmp_path, "unattended_upgrades", "config", {**v, "unattended_upgrades_reboot_time": "never"}
    )
    assert never.returncode == 0
    assert 'Automatic-Reboot "false"' in (tmp_path / "52hnx").read_text()


def _first(tmp_path):
    v = uu_vars(tmp_path, unattended_upgrades_apt_config_cli=checker(tmp_path, "apt-config"))
    return {
        "role": "unattended_upgrades",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"v": v},
    }


@first_run(_first)
def test_unattended_upgrades_never_installs_a_file_apt_cannot_parse(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = (tmp_path / "52hnx").read_text()
    bad = run_role(
        tmp_path, "unattended_upgrades", "config", {**v, "unattended_upgrades_blocklist": ["bogus"]}
    )
    assert bad.returncode != 0 and (tmp_path / "52hnx").read_text() == good


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "unattended_upgrades",
        "tasks_from": "config",
        "base_vars": uu_vars(tmp_path),
        "overrides": [
            {"unattended_upgrades_reboot_time": "3:30"},
            {"unattended_upgrades_reboot_time": "25:00"},
            {"unattended_upgrades_distribution": "Fedora"},
            {
                "unattended_upgrades_extra_origins": [
                    'origin=Lab"; APT::Periodic::Unattended-Upgrade "0'
                ]
            },
            {"unattended_upgrades_blocklist": ["linux-};"]},
            {"unattended_upgrades_mail": "root\n"},
        ],
    }


@first_run(_first)
def test_unattended_upgrades_refuses_bad_inputs(first):
    results, tmp_path = first
    assert all(f and "unattended_upgrades: a reboot window" in m for f, m in results), results
    assert not (tmp_path / "52hnx").exists()


def _first(tmp_path):
    v = uu_vars(tmp_path)
    return {"role": "unattended_upgrades", "tasks_from": "health", "extra_vars": v,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_unattended_upgrades_health_reads_the_stamp(first):
    import os

    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0  # never ran
    (tmp_path / "stamp").touch()
    assert run_role(tmp_path, "unattended_upgrades", "health", v).returncode == 0
    os.utime(tmp_path / "stamp", (86400, 86400))  # 1970: long stale
    r = run_role(tmp_path, "unattended_upgrades", "health", v)
    assert r.returncode != 0 and "no unattended run" in r.stdout


# ---------------------------------------------------------------- os_hardening
ALL_ITEMS = ["sysctl", "filesystems", "services", "file_modes", "core_dumps"]


# systemctl for systemd-resolved: <tmp>/no-unit takes the unit away, <tmp>/inactive stops it;
# only a restart is logged.
RESOLVED_SYSTEMCTL = r"""
import os, sys
args = sys.argv[1:]
if args[0] == "cat":
    sys.exit(1 if os.path.exists(TMP + "/no-unit") else 0)
if args[0] == "is-active":
    sys.exit(3 if os.path.exists(TMP + "/inactive") else 0)
open(TMP + "/calls.log", "a").write("systemctl " + " ".join(args) + "\n")
"""
RESTART = "systemctl restart systemd-resolved.service"


def resolved_systemctl(tmp_path):
    return fake(tmp_path / "systemctl", RESOLVED_SYSTEMCTL.replace("TMP", repr(str(tmp_path))))


def osh_modules(tmp_path, loaded="", builtin=""):
    (tmp_path / "proc-modules").write_text(loaded)
    release = tmp_path / "lib-modules" / os.uname().release
    release.mkdir(parents=True, exist_ok=True)
    (release / "modules.builtin").write_text(builtin)


# getent passwd NAME over a fixed table; 2 for a name it does not have, as getent does.
GETENT = r"""
import sys
uids = {"deploy": 1000, "puller": 1001, "twin": 1000}
name = sys.argv[2]
if name not in uids:
    sys.exit(2)
print(f"{name}:x:{uids[name]}:{uids[name]}::/home/{name}:/bin/sh")
"""


def osh_vars(tmp_path, **kw):
    secret = tmp_path / "shadow"
    secret.write_text("x\n")
    secret.chmod(0o644)
    d = {
        "os_hardening_items": ALL_ITEMS,
        "os_hardening_sysctl": {"kernel.dmesg_restrict": 1, "fs.suid_dumpable": 0},
        "os_hardening_file_modes": [
            {"path": str(secret), "mode": "0640"},
            {"path": str(tmp_path / "absent"), "mode": "0600"},
        ],
        "os_hardening_sysctl_file": str(tmp_path / "60-hardening.conf"),
        "os_hardening_modprobe_file": str(tmp_path / "modprobe.conf"),
        "os_hardening_limits_file": str(tmp_path / "limits.conf"),
        "os_hardening_sysctl_cli": logging_fake(tmp_path, "sysctl"),
        "os_hardening_resolved_file": str(tmp_path / "resolved.conf.d" / "60-hardening.conf"),
        "os_hardening_systemctl_cli": resolved_systemctl(tmp_path),
        "os_hardening_resolvectl_cli": fake(tmp_path / "resolvectl", "print('Global: no')\n"),
        "os_hardening_proc_modules_file": str(tmp_path / "proc-modules"),
        "os_hardening_modules_dir": str(tmp_path / "lib-modules"),
        "os_hardening_polkit_file": str(tmp_path / "rules.d" / "10-hardening.rules"),
        "os_hardening_linger_dir": str(tmp_path / "linger"),
        "os_hardening_systemd_dir": str(tmp_path / "system"),
        "os_hardening_getent_cli": fake(tmp_path / "getent", GETENT),
        "os_hardening_pkaction_cli": fake(tmp_path / "pkaction", "print('pkaction version 124')\n"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = osh_vars(tmp_path)
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_os_hardening_writes_and_applies_each_item_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "60-hardening.conf").read_text().splitlines()[1:] == [
        "fs.suid_dumpable = 0",
        "kernel.dmesg_restrict = 1",
    ]
    modprobe = (tmp_path / "modprobe.conf").read_text()
    assert "install cramfs /bin/false\nblacklist cramfs\n" in modprobe
    assert "squashfs" not in modprobe and "vfat" not in modprobe
    assert "*    hard    core    0" in (tmp_path / "limits.conf").read_text()
    assert oct((tmp_path / "shadow").stat().st_mode & 0o777) == "0o640"
    assert not (tmp_path / "absent").exists()  # a missing file is never created
    assert calls(tmp_path) == [f"sysctl -p {tmp_path / '60-hardening.conf'}"]
    assert run_role(tmp_path, "os_hardening", "config", v).returncode == 0
    assert len(calls(tmp_path)) == 1  # unchanged: not applied again


def _first(tmp_path):
    v = osh_vars(tmp_path, os_hardening_items=["core_dumps"])
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_os_hardening_leaves_out_what_is_not_chosen(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in tmp_path.glob("*.conf")) == ["limits.conf"]
    assert oct((tmp_path / "shadow").stat().st_mode & 0o777) == "0o644" and calls(tmp_path) == []


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "os_hardening",
        "tasks_from": "config",
        "base_vars": osh_vars(tmp_path),
        "overrides": [
            {"os_hardening_items": ["sysctl", "selinux"]},
            {"os_hardening_sysctl": {"kernel.dmesg_restrict\nkernel.x": 1}},
            {"os_hardening_sysctl": {"kernel.dmesg_restrict": "1\nkernel.x = 0"}},
            {"os_hardening_filesystems": ["cramfs /bin/true"]},
            {"os_hardening_file_modes": [{"path": "etc/shadow", "mode": "0640"}]},
            {"os_hardening_file_modes": [{"path": "/etc/shadow", "mode": "640"}]},
        ],
    }


@first_run(_first)
def test_os_hardening_refuses_bad_inputs(first):
    results, tmp_path = first
    assert all(f and "os_hardening: items among" in m for f, m in results), results
    assert not list(tmp_path.glob("*.conf"))


def _first(tmp_path, live, ok):
    v = osh_vars(
        tmp_path,
        os_hardening_sysctl_cli=fake(tmp_path / "sysctl-live", f"print({live!r}, end='')\n"),
    )
    (tmp_path / "shadow").chmod(0o640)
    return {"role": "os_hardening", "tasks_from": "health", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(("live", "ok"), [("0\n1\n", True), ("1\n1\n", False)])
@first_run(_first)
def test_os_hardening_health_compares_the_live_settings(first, live, ok):
    r, tmp_path = first
    v = first.setup["v"]
    assert (r.returncode == 0) is ok, r.stdout
    (tmp_path / "shadow").chmod(0o644)
    r = run_role(tmp_path, "os_hardening", "health", {**v, "os_hardening_items": ["file_modes"]})
    assert r.returncode != 0 and "has mode 0644, not 0640" in r.stdout


OSH_BOTH = {"os_hardening_llmnr_off": True, "os_hardening_kernel_modules": ["usb-storage", "dccp"]}


def _first(tmp_path):
    v = osh_vars(tmp_path)
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_os_hardening_llmnr_and_modules_off_by_default_and_taken_back(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    modprobe, dropin = tmp_path / "modprobe.conf", Path(v["os_hardening_resolved_file"])
    before = modprobe.read_text()
    # nothing of either switch: the file is the filesystem items alone, no drop-in, no restart
    assert before.splitlines()[1:] == [
        line
        for fs in ("cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf")
        for line in (f"install {fs} /bin/false", f"blacklist {fs}")
    ]
    assert not dropin.parent.exists() and RESTART not in calls(tmp_path)
    dry = run_role(tmp_path, "os_hardening", "config", {**v, **OSH_BOTH}, check=True)
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert not dropin.parent.exists() and modprobe.read_text() == before
    assert RESTART not in calls(tmp_path)
    on = run_role(tmp_path, "os_hardening", "config", {**v, **OSH_BOTH})
    assert on.returncode == 0, on.stdout + on.stderr
    assert dropin.read_text() == "[Resolve]\nLLMNR=no\n"
    assert modprobe.read_text() == before + (
        "# os_hardening_kernel_modules\n"
        "install usb-storage /bin/false\nblacklist usb-storage\n"
        "install dccp /bin/false\nblacklist dccp\n"
    )
    assert calls(tmp_path).count(RESTART) == 1
    assert run_role(tmp_path, "os_hardening", "config", {**v, **OSH_BOTH}).returncode == 0
    assert calls(tmp_path).count(RESTART) == 1  # unchanged: not restarted again
    off = run_role(tmp_path, "os_hardening", "config", v)
    assert off.returncode == 0, off.stdout + off.stderr
    assert not dropin.exists() and modprobe.read_text() == before
    assert calls(tmp_path).count(RESTART) == 2


def _first(tmp_path):
    v = osh_vars(tmp_path, os_hardening_items=["core_dumps"], **OSH_BOTH)
    (tmp_path / "inactive").touch()
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_os_hardening_module_list_and_llmnr_stand_without_items(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    modprobe = tmp_path / "modprobe.conf"
    assert "install dccp /bin/false" in modprobe.read_text()
    assert "cramfs" not in modprobe.read_text()
    assert Path(v["os_hardening_resolved_file"]).exists()
    assert calls(tmp_path) == []  # written, but a stopped resolver is not started
    r = run_role(tmp_path, "os_hardening", "config", {**v, "os_hardening_kernel_modules": []})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "dccp" not in modprobe.read_text()


def _first(tmp_path):
    v = osh_vars(tmp_path, os_hardening_llmnr_off=True)
    (tmp_path / "no-unit").touch()
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_os_hardening_leaves_llmnr_where_there_is_no_resolved(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "nothing written for LLMNR" in r.stdout
    assert not (tmp_path / "resolved.conf.d").exists() and RESTART not in calls(tmp_path)


def _first(tmp_path):
    osh_modules(
        tmp_path,
        loaded="usb_storage 90112 0 - Live 0x0\n",
        builtin="kernel/fs/ext4/ext4.ko\nkernel/drivers/x/nvme-core.ko\n",
    )
    return {
        "runner": run_cases,
        "role": "os_hardening",
        "tasks_from": "config",
        "base_vars": osh_vars(tmp_path),
        "overrides": [
            {"os_hardening_kernel_modules": ["dccp", "usb-storage"]},
            {"os_hardening_kernel_modules": ["nvme_core"]},
            {"os_hardening_kernel_modules": ["dccp /bin/true"]},
            {"os_hardening_kernel_modules": ["dccp\ninstall x /bin/sh"]},
        ],
    }


@first_run(_first)
def test_os_hardening_refuses_a_loaded_builtin_or_malformed_module(first):
    results, tmp_path = first
    assert all(failed for failed, _ in results), results
    assert "kernel module usb-storage is loaded now" in results[0][1]
    assert "kernel module nvme_core is builtin" in results[1][1]
    assert all("os_hardening: items among" in m for _, m in results[2:]), results
    assert not list(tmp_path.glob("*.conf"))


def _first(tmp_path):
    v = osh_vars(tmp_path, os_hardening_items=["core_dumps"], **OSH_BOTH)
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_os_hardening_health_checks_llmnr_and_the_module_list(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, "os_hardening", "health", v)
    assert r.returncode == 0, r.stdout + r.stderr
    on = {**v, "os_hardening_resolvectl_cli": fake(tmp_path / "rc-on", "print('Global: yes')\n")}
    r = run_role(tmp_path, "os_hardening", "health", on)
    assert r.returncode != 0 and "still has LLMNR on" in r.stdout
    more = {**v, "os_hardening_kernel_modules": ["dccp", "sctp"]}
    r = run_role(tmp_path, "os_hardening", "health", more)
    assert r.returncode != 0 and "does not refuse kernel module sctp" in r.stdout
    Path(v["os_hardening_resolved_file"]).unlink()
    r = run_role(tmp_path, "os_hardening", "health", v)
    assert r.returncode != 0 and "is missing or does not turn LLMNR off" in r.stdout


# A fake systemctl over <tmp>/units.json, put on PATH for Ansible's own modules too. As seen on
# real hosts: a unit masked while it runs is "failed" once stopped, and so is a socket that still
# listens when its service is stopped.
UNITS_SYSTEMCTL = r"""
import json, sys
FILE = TMP + "/units.json"
units = json.load(open(FILE))
argv = sys.argv[1:]
args = [a for a in argv if not a.startswith("-")]
verb = args[0]
name = argv[-1] if verb == "show" and not argv[-1].startswith("-") else (args + [""])[1]
u = units.get(name)
if verb == "list-units":
    for n, u in units.items():
        if n.endswith(".service"):
            load = "masked" if u["masked"] else "loaded"
            sub = "running" if u["active"] == "active" else "dead"
            print(n, load, u["active"], sub, n)
elif verb == "list-unit-files":
    for n, u in units.items():
        if n.endswith(".service"):
            print(n, "masked" if u["masked"] else u["enabled"])
elif verb == "show":
    load = "not-found" if u is None else "masked" if u["masked"] else "loaded"
    got = {"LoadState": load, "ActiveState": u["active"] if u else "inactive"}
    asked = [a for a in argv if a in got or a.startswith("--property=")]
    asked = [a.split("=")[-1] for a in asked] or list(got)
    for k in asked:
        print(got[k] if "--value" in argv else k + "=" + got[k])
elif verb == "is-enabled":
    state = "masked" if u["masked"] else u["enabled"]
    print(state)
    sys.exit(0 if state == "enabled" else 1)
elif verb == "is-active":
    sys.exit(0 if u and u["active"] == "active" else 3)
else:
    open(TMP + "/calls.log", "a").write("systemctl " + verb + " " + name + "\n")
    if verb == "mask":
        u["masked"] = True
        u["bad"] = u["active"] == "active"
    elif verb == "disable":
        u["enabled"] = "disabled"
    elif verb == "stop":
        u["active"] = "failed" if u.get("bad") else "inactive"
        sock = units.get(name.replace(".service", ".socket"))
        if name.endswith(".service") and sock and sock["active"] == "active":
            sock["active"] = "failed"
    elif verb == "reset-failed":
        u["active"] = "inactive"
    else:
        sys.exit("unexpected " + verb)
    json.dump(units, open(FILE, "w"))
"""


def osh_units(tmp_path, **units):
    """``name=(active, masked)`` units, a dot written as ``_``, and the vars and PATH to use them."""
    state = {
        name.replace("__", "-").replace("_", "."): {
            "active": active,
            "masked": masked,
            "enabled": "disabled" if masked else "enabled",
        }
        for name, (active, masked) in units.items()
    }
    (tmp_path / "units.json").write_text(json.dumps(state))
    (tmp_path / "bin").mkdir(exist_ok=True)
    body = UNITS_SYSTEMCTL.replace("TMP", repr(str(tmp_path)))
    cli = fake(tmp_path / "bin" / "systemctl", body)
    v = osh_vars(tmp_path, os_hardening_systemctl_cli=cli)
    env = {"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    return {"role": "os_hardening", "tasks_from": "services", "extra_vars": v, "env": env}


def unit_states(tmp_path):
    units = json.loads((tmp_path / "units.json").read_text())
    return {n: (u["active"], u["masked"]) for n, u in units.items()}


def _first(tmp_path):
    spec = osh_units(
        tmp_path,
        avahi__daemon_service=("active", False),
        avahi__daemon_socket=("active", False),
        cups_service=("failed", True),  # left behind by an earlier mask
        other_service=("failed", False),  # not the role's to clear
    )
    return {**spec, "setup": {"spec": spec}}


@first_run(_first)
def test_os_hardening_masks_stopped_units_and_leaves_none_failed(first):
    r, tmp_path = first
    spec = first.setup["spec"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert unit_states(tmp_path) == {
        "avahi-daemon.service": ("inactive", True),
        "avahi-daemon.socket": ("inactive", True),
        "cups.service": ("inactive", True),
        "other.service": ("failed", False),
    }
    done = calls(tmp_path)
    order = [c.split()[1:] for c in done]
    assert (
        order.index(["stop", "avahi-daemon.socket"])
        < order.index(["stop", "avahi-daemon.service"])
        < order.index(["mask", "avahi-daemon.socket"])
    )
    assert [c for c in done if "reset-failed" in c] == ["systemctl reset-failed cups.service"]
    assert run_role(tmp_path, **spec).returncode == 0
    assert calls(tmp_path) == done  # a second run changes nothing


def _first(tmp_path):
    spec = osh_units(
        tmp_path, avahi__daemon_socket=("active", False), cups_service=("failed", True)
    )
    return {**spec, "check": True}


@first_run(_first)
def test_os_hardening_services_in_check_mode_tell_and_touch_nothing(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == []
    assert "would clear the failed state of cups.service" in r.stdout


# systemctl for the start limit: <tmp>/live is what `show` answers (0 when absent).
LIMIT_SYSTEMCTL = r"""
import os, sys
args = sys.argv[1:]
if args[0] == "show":
    print(open(TMP + "/live").read() if os.path.exists(TMP + "/live") else "0")
else:
    open(TMP + "/calls.log", "a").write("systemctl " + " ".join(args) + "\n")
"""
RELOAD = "systemctl daemon-reload"


def osh_logins(tmp_path):
    """Both settings on for ``deploy`` and ``puller``, with polkit and one allowed lingering user."""
    (tmp_path / "rules.d").mkdir()
    (tmp_path / "linger").mkdir()
    (tmp_path / "linger" / "worker").touch()
    body = LIMIT_SYSTEMCTL.replace("TMP", repr(str(tmp_path)))
    v = osh_vars(
        tmp_path,
        os_hardening_items=["core_dumps"],
        os_hardening_systemctl_cli=fake(tmp_path / "systemctl-limit", body),
    )
    on = {
        "os_hardening_linger_off": True,
        "os_hardening_linger_allowed": ["worker"],
        "os_hardening_login_start_limit_off_users": ["deploy", "puller"],
    }
    return v, on


def dropins(tmp_path):
    return sorted(str(p.relative_to(tmp_path / "system")) for p in tmp_path.glob("system/*/*"))


def own_dropin(tmp_path):
    """Somebody else's drop-in beside one of ours, and its path below <tmp>/system."""
    path = tmp_path / "system" / f"user@{1001}.service.d" / "10-own.conf"
    path.write_text("x\n")
    return str(path.relative_to(tmp_path / "system"))


def dropins_of(*uids):
    name = "60-homelabnext-hardening-start-limit.conf"
    return sorted(
        f"{unit}@{uid}.service.d/{name}" for uid in uids for unit in ("user", "user-runtime-dir")
    )


def _first(tmp_path):
    v, on = osh_logins(tmp_path)
    return {
        "role": "os_hardening",
        "tasks_from": "config",
        "extra_vars": {**v, **on},
        "check": True,
        "setup": {"v": v, "on": on},
    }


@first_run(_first)
def test_os_hardening_linger_and_start_limit_on_twice_and_off(first):
    dry, tmp_path = first
    v, on = first.setup["v"], first.setup["on"]
    rule = tmp_path / "rules.d" / "10-hardening.rules"

    def run(**kw):
        r = run_role(tmp_path, "os_hardening", "config", {**v, **on, **kw})
        assert r.returncode == 0, r.stdout + r.stderr
        return r

    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert not rule.exists() and dropins(tmp_path) == [] and calls(tmp_path) == []
    assert "changed=0" not in dry.stdout
    run()
    assert "org.freedesktop.login1.set-self-linger" in rule.read_text()
    assert "org.freedesktop.login1.set-user-linger" in rule.read_text()
    assert oct(rule.stat().st_mode & 0o777) == "0o644"
    assert dropins(tmp_path) == dropins_of(1000, 1001)
    assert (tmp_path / "system" / dropins_of(1000)[0]).read_text() == (
        "[Unit]\nStartLimitIntervalSec=0\n"
    )
    assert calls(tmp_path) == [RELOAD]
    assert "changed=0" in run().stdout and calls(tmp_path) == [RELOAD]
    # a name off the list takes its two files with it; somebody else's drop-in stays
    other = own_dropin(tmp_path)
    run(os_hardening_login_start_limit_off_users=["deploy"])
    assert dropins(tmp_path) == sorted([*dropins_of(1000), other])
    assert calls(tmp_path) == [RELOAD] * 2
    r = run_role(tmp_path, "os_hardening", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not rule.exists() and dropins(tmp_path) == [other]
    assert calls(tmp_path) == [RELOAD] * 3
    assert (tmp_path / "linger" / "worker").exists()  # nothing that lingers is ended


def _first(tmp_path):
    v, on = osh_logins(tmp_path)
    (tmp_path / "linger" / "stranger").touch()
    return {
        "runner": run_cases,
        "role": "os_hardening",
        "tasks_from": "config",
        "base_vars": {**v, **on},
        "overrides": [
            {},
            {
                "os_hardening_linger_off": False,
                "os_hardening_login_start_limit_off_users": ["ghost"],
            },
            {
                "os_hardening_linger_off": False,
                "os_hardening_login_start_limit_off_users": ["deploy", "twin"],
            },
            {
                "os_hardening_linger_off": False,
                "os_hardening_login_start_limit_off_users": ["1000"],
            },
        ],
    }


@first_run(_first)
def test_os_hardening_refuses_a_foreign_linger_and_bad_accounts_before_writing(first):
    results, tmp_path = first
    assert all(failed for failed, _ in results), results
    assert "lingering user stranger is not in" in results[0][1]
    assert "no account named ghost" in results[1][1]
    assert "have the same uid" in results[2][1] and "twin=1000" in results[2][1]
    assert "lists of account names" in results[3][1]
    assert not list(tmp_path.glob("rules.d/*")) and dropins(tmp_path) == []
    assert not (tmp_path / "limits.conf").exists()


def _first(tmp_path):
    v, on = osh_logins(tmp_path)
    return {
        "role": "os_hardening",
        "tasks_from": "config",
        "extra_vars": {**v, **on},
        "setup": {"v": {**v, **on}},
    }


@first_run(_first)
def test_os_hardening_health_and_restore_with_linger_and_start_limit(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr

    def health():
        return run_role(tmp_path, "os_hardening", "health", v)

    r = health()
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "linger" / "stranger").touch()
    r = health()
    assert r.returncode != 0 and "lingering user stranger is not in" in r.stdout
    (tmp_path / "linger" / "stranger").unlink()
    (tmp_path / "live").write_text("10s")
    r = health()
    assert r.returncode != 0 and "not in force (live: 10s)" in r.stdout
    (tmp_path / "live").unlink()
    stale = tmp_path / "system" / dropins_of(999)[0]
    stale.parent.mkdir()
    stale.write_text("[Unit]\nStartLimitIntervalSec=0\n")
    r = health()
    assert r.returncode != 0 and "belongs to no listed account" in r.stdout
    stale.unlink()
    (tmp_path / "system" / dropins_of(1000)[0]).unlink()
    r = health()
    assert r.returncode != 0 and "is missing or not in force" in r.stdout
    r = run_role(tmp_path, "os_hardening", "restore", {})
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    (tmp_path / "rules.d" / "10-hardening.rules").unlink()
    r = health()
    assert r.returncode != 0 and "does not refuse linger" in r.stdout


def _first(tmp_path):
    v, on = osh_logins(tmp_path)
    (tmp_path / "rules.d").rmdir()
    (tmp_path / "linger" / "worker").unlink()
    (tmp_path / "linger").rmdir()  # a host where nobody ever lingered has no such folder
    on["os_hardening_pkaction_cli"] = str(tmp_path / "no-such-pkaction")
    return {
        "role": "os_hardening",
        "tasks_from": "config",
        "extra_vars": {**v, **on},
        "setup": {"v": {**v, **on}},
    }


@first_run(_first)
def test_os_hardening_writes_no_linger_rule_without_polkit(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "found no polkit" in r.stdout and not (tmp_path / "rules.d").exists()
    r = run_role(tmp_path, "os_hardening", "health", first.setup["v"])
    assert r.returncode == 0, r.stdout + r.stderr


def _first(tmp_path, version, ok):
    v, on = osh_logins(tmp_path)
    cli = fake(tmp_path / "pkaction-v", f"print('pkaction version {version}')\n")
    v = {**v, **on, "os_hardening_pkaction_cli": cli}
    return {"role": "os_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(("version", "ok"), [("0.105", False), ("0.106", True), ("124", True)])
@first_run(_first)
def test_os_hardening_refuses_linger_off_with_a_polkit_without_rules_files(first, version, ok):
    r, tmp_path = first
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert (tmp_path / "rules.d" / "10-hardening.rules").exists() is ok
    assert (dropins(tmp_path) != []) is ok and (tmp_path / "limits.conf").exists() is ok
    health = run_role(tmp_path, "os_hardening", "health", first.setup["v"])
    assert (health.returncode == 0) is ok, health.stdout + health.stderr
    if not ok:
        for run in (r, health):
            assert "older than 0.106" in run.stdout


# ---------------------------------------------------------------- ssh_hardening
# A fake sshd: -t parses the file and its Includes (failing on "bogus"); -T prints the effective
# settings, first value wins, keys lower-case, as sshd does.
SSHD = r"""
import glob, sys
args = sys.argv[1:]
conf = args[args.index("-f") + 1]
open(LOG, "a").write("sshd " + args[0] + "\n")
seen = {}
def read(path):
    for line in open(path).read().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(" ")
        if key == "bogus":
            sys.exit(255)
        if key.lower() == "include":
            for p in sorted(glob.glob(value)):
                read(p)
        else:
            seen.setdefault(key.lower(), value)
read(conf)
if "-T" in args:
    for k, v in seen.items():
        print(k, v)
"""

# A fake ssh-keygen -l -f FILE: fails unless every line is a public key line without "bogus" (a
# stand-in for a key that does not parse).
KEYGEN = r"""
import sys
open(LOG, "a").write("ssh-keygen " + " ".join(sys.argv[1:-1]) + "\n")
lines = [line for line in open(sys.argv[-1]).read().splitlines() if line.strip()]
ok = lines and all(line.startswith(("ssh-", "ecdsa-", "sk-")) and "bogus" not in line for line in lines)
sys.exit(0 if ok else 1)
"""
CA_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUserCA hnx-user-ca"
# a private key's first line (joined here so the leak scan does not read a key block in this file)
PEM_HEADER = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"


def ssh_setup(tmp_path, groups="ansible hnx-ssh", **kw):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAAfake ansible\n")
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {d}/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n")
    v = {
        "ssh_hardening_keep_user": "ansible",
        "ssh_hardening_manage_membership": False,
        "ssh_hardening_dropin": str(d / "00-homelabnext-hardening.conf"),
        "ssh_hardening_main_config": str(main),
        "ssh_hardening_state_dir": str(tmp_path / "state"),
        "ssh_hardening_sshd_cli": fake(
            tmp_path / "sshd", SSHD.replace("LOG", repr(str(tmp_path / "calls.log")))
        ),
        "ssh_hardening_id_cli": fake(tmp_path / "id", f"print({groups!r})\n"),
        "ssh_hardening_getent_cli": fake(
            tmp_path / "getent", f"print('ansible:x:1000:1000::{home}:/bin/sh')\n"
        ),
        "ssh_hardening_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "ssh_hardening_keygen_cli": fake(
            tmp_path / "ssh-keygen", KEYGEN.replace("LOG", repr(str(tmp_path / "calls.log")))
        ),
        "ssh_hardening_trusted_user_ca_file": str(tmp_path / "user_ca.pub"),
        "ssh_hardening_principals_dir": str(tmp_path / "principals"),
        "ssh_hardening_revoked_keys_file": str(tmp_path / "revoked"),
        "hnx_controls": [],
    }
    v.update(kw)
    return v


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_ssh_hardening_tests_the_drop_in_then_installs_and_reloads(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").read_text()
    assert "PasswordAuthentication no\n" in text and "AllowGroups hnx-ssh\n" in text
    assert "AuthorizedKeysCommand" not in text
    assert calls(tmp_path) == ["sshd -t", "sshd -T", "systemctl reload ssh"]
    assert sorted(p.name for p in (tmp_path / "state").iterdir()) == []  # nothing staged or owed
    signin = "TASK [ssh_hardening : Fail unless a new sign-in gets through the reloaded sshd]"
    assert signin in r.stdout and "reset_connection" not in r.stderr
    again = run_role(tmp_path, "ssh_hardening", "config", v)
    assert again.returncode == 0 and signin not in again.stdout
    assert len(calls(tmp_path)) == 3  # unchanged: not tested or reloaded again
    health = run_role(tmp_path, "ssh_hardening", "health", v)
    assert health.returncode == 0, health.stdout


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "check": True}


@first_run(_first)
def test_ssh_hardening_check_mode_reads_the_account_and_writes_nothing(first):
    """--check (the overlay's "--check --diff first") runs the lockout guard against the real
    account, not a skipped getent and /nonexistent (LL-563), and changes nothing: the drop-in it
    would write is reported, not installed, and sshd is neither tested on it nor reloaded."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "would lock it out" not in r.stdout
    assert not (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").exists()
    assert not (tmp_path / "state").exists()
    assert calls(tmp_path) == []


def _first_ssh_hardening_check_mode_on_a_converged_host_is_clean(tmp_path):
    v = ssh_setup(tmp_path)
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first_ssh_hardening_check_mode_on_a_converged_host_is_clean)
def test_ssh_hardening_check_mode_on_a_converged_host_is_clean(first):
    first_result, tmp_path = first
    v = first.setup["v"]
    assert first_result.returncode == 0
    before = calls(tmp_path)
    r = run_role(tmp_path, "ssh_hardening", "config", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", r.stdout), r.stdout
    assert calls(tmp_path) == before


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_ssh_hardening_health_reads_the_effective_configuration_in_a_dry_run(first):
    first_result, tmp_path = first
    assert first_result.returncode == 0, first_result.stdout + first_result.stderr
    r = run_role(tmp_path, "ssh_hardening", "health", first.setup["v"], check=True)
    assert r.returncode == 0, r.stdout + r.stderr


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    (tmp_path / "home" / ".ssh" / "authorized_keys").write_text("")
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "check": True}


@first_run(_first)
def test_ssh_hardening_check_mode_still_refuses_an_account_without_a_key(first):
    """The guard reads the account under --check too, so a real lockout still fails the dry run."""
    r, tmp_path = first
    assert r.returncode != 0 and "key-only SSH would lock it out" in r.stdout
    assert calls(tmp_path) == []


def _first(tmp_path):
    v = ssh_setup(tmp_path, hnx_controls=["ssh-hardening", "central-auth"])
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_ssh_hardening_takes_directory_keys_with_central_auth(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").read_text()
    assert (
        "AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys\nAuthorizedKeysCommandUser nobody\n"
        in text
    )


def _first(tmp_path):
    v = ssh_setup(tmp_path, groups="ansible users")
    return {
        "role": "ssh_hardening",
        "tasks_from": "config",
        "extra_vars": {**v, "ssh_hardening_allow_groups": ["wheel"]},
    }


@first_run(_first)
def test_ssh_hardening_never_locks_out_the_ansible_account(first):
    """An AllowGroups the kept account is not in, or an account with no key, is refused before
    anything goes live: sshd keeps its old configuration and is not reloaded."""
    r, tmp_path = first
    assert r.returncode != 0 and "it would lock out" in r.stdout
    assert not (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").exists()
    assert "systemctl reload ssh" not in calls(tmp_path)


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    (tmp_path / "home" / ".ssh" / "authorized_keys").write_text("")
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_ssh_hardening_refuses_key_only_ssh_for_an_account_without_a_key(first):
    r, tmp_path = first
    assert r.returncode != 0 and "key-only SSH would lock it out" in r.stdout
    assert calls(tmp_path) == []  # refused before sshd was even asked


def _first(tmp_path):
    v = ssh_setup(tmp_path)
    (tmp_path / "sshd_config").write_text("bogus yes\n" + (tmp_path / "sshd_config").read_text())
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_ssh_hardening_refuses_a_drop_in_sshd_rejects_or_that_another_file_overrides(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout + r.stderr
    assert not (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").exists()
    # health reads the live effective configuration: an earlier drop-in that re-enables
    # passwords is caught
    (tmp_path / "sshd_config").write_text(f"Include {tmp_path}/sshd_config.d/*.conf\n")
    assert run_role(tmp_path, "ssh_hardening", "config", v).returncode == 0
    (tmp_path / "sshd_config.d" / "00-aaa-local.conf").write_text("PasswordAuthentication yes\n")
    r = run_role(tmp_path, "ssh_hardening", "health", v)
    assert r.returncode != 0 and "not key-only" in r.stdout


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "ssh_hardening",
        "tasks_from": "config",
        "base_vars": ssh_setup(tmp_path),
        "overrides": [
            {"ssh_hardening_keep_user": "root"},
            {"ssh_hardening_keep_user": "ansible\nPermitRootLogin yes"},
            {"ssh_hardening_allow_groups": []},
            {"ssh_hardening_allow_groups": ["hnx-ssh root"]},
            {"ssh_hardening_authorized_keys_command": "sss_ssh_authorizedkeys"},
        ],
    }


@first_run(_first)
def test_ssh_hardening_refuses_bad_inputs(first):
    results, _ = first
    assert all(f and "ssh_hardening: the kept account" in m for f, m in results), results


def _first(tmp_path):
    v = ssh_setup(
        tmp_path,
        ssh_hardening_trusted_user_ca_keys=[CA_KEY],
        ssh_hardening_authorized_principals={"ansible": ["hnx-deploy"], "alice": ["hnx-admin"]},
    )
    (tmp_path / "principals").mkdir()
    (tmp_path / "principals" / "bob").write_text("hnx-admin\n")  # bob is no longer listed
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_ssh_hardening_trusts_the_user_ca_for_listed_principals_only(first):
    """sshd accepts a certificate from the CA for an account only for the principals listed for
    it; an account dropped from the list loses its principals file, and health fails once another
    drop-in points sshd at a different CA."""
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").read_text()
    assert f"TrustedUserCAKeys {tmp_path}/user_ca.pub\n" in text
    assert f"AuthorizedPrincipalsFile {tmp_path}/principals/%u\n" in text
    assert "RevokedKeys" not in text
    assert (tmp_path / "user_ca.pub").read_text() == CA_KEY + "\n"
    assert sorted(p.name for p in (tmp_path / "principals").iterdir()) == ["alice", "ansible"]
    assert (tmp_path / "principals" / "ansible").read_text() == "hnx-deploy\n"
    assert calls(tmp_path)[0] == "ssh-keygen -l -f"  # the CA file was parsed before it went live
    assert run_role(tmp_path, "ssh_hardening", "health", v).returncode == 0
    (tmp_path / "sshd_config.d" / "00-aaa-local.conf").write_text("TrustedUserCAKeys /etc/other\n")
    r = run_role(tmp_path, "ssh_hardening", "health", v)
    assert r.returncode != 0 and "does not read the role's user CA" in r.stdout


def _first(tmp_path):
    v = ssh_setup(
        tmp_path,
        ssh_hardening_trusted_user_ca_keys=[CA_KEY],
        ssh_hardening_authorized_principals={"ansible": ["hnx-deploy"]},
        ssh_hardening_keep_user_cert_only=True,
    )
    (tmp_path / "home" / ".ssh" / "authorized_keys").write_text("")
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_ssh_hardening_lets_the_kept_account_in_by_certificate_when_asked(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (
        "TrustedUserCAKeys"
        in (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").read_text()
    )


def _first(tmp_path):
    v = ssh_setup(
        tmp_path,
        ssh_hardening_trusted_user_ca_keys=[CA_KEY],
        ssh_hardening_authorized_principals={"ansible": ["hnx-deploy"]},
        ssh_hardening_keep_user_cert_only=True,
    )
    (tmp_path / "home" / ".ssh" / "authorized_keys").write_text(
        'from="203.0.113.0/24" ssh-ed25519 AAAAKeptKey ansible\n'
    )
    return {
        "runner": run_cases,
        "role": "ssh_hardening",
        "tasks_from": "config",
        "base_vars": v,
        "overrides": [
            # the kept account's only key is revoked, and no certificate path
            {
                "ssh_hardening_keep_user_cert_only": False,
                "ssh_hardening_trusted_user_ca_keys": [],
                "ssh_hardening_revoked_keys": ["ssh-ed25519 AAAAKeptKey"],
            },
            # a CA but no opt-in: a CA that parses may still be the wrong one
            {
                "ssh_hardening_keep_user_cert_only": False,
                "ssh_hardening_revoked_keys": ["ssh-ed25519 AAAAKeptKey"],
            },
            # opted in, but no principal listed for the kept account
            {
                "ssh_hardening_revoked_keys": ["ssh-ed25519 AAAAKeptKey"],
                "ssh_hardening_authorized_principals": {"alice": ["hnx-admin"]},
            },
            # opted in, but the CA itself is revoked
            {"ssh_hardening_revoked_keys": ["ssh-ed25519 AAAAKeptKey", CA_KEY]},
            # opted in, but no CA at all
            {
                "ssh_hardening_revoked_keys": ["ssh-ed25519 AAAAKeptKey"],
                "ssh_hardening_trusted_user_ca_keys": [],
            },
        ],
    }


@first_run(_first)
def test_ssh_hardening_refuses_when_neither_a_key_nor_a_certificate_path_is_left(first):
    """A key behind an options prefix counts as the kept account's key, unless it is revoked; a CA
    path counts only with the opt-in, an unrevoked CA and a principal for the kept account."""
    results, tmp_path = first
    assert all(f and "key-only SSH would lock it out" in m for f, m in results), results
    assert not (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").exists()
    assert not (tmp_path / "revoked").exists()


def _first(tmp_path):
    v = ssh_setup(
        tmp_path,
        ssh_hardening_trusted_user_ca_keys=["ssh-ed25519 AAAAbogus not-a-key"],
        ssh_hardening_authorized_principals={"ansible": ["hnx-deploy"]},
    )
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_ssh_hardening_never_installs_a_user_ca_ssh_keygen_rejects(first):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout + r.stderr
    assert not (tmp_path / "user_ca.pub").exists()
    assert not (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").exists()
    assert "systemctl reload ssh" not in calls(tmp_path)


def _first(tmp_path):
    v = ssh_setup(
        tmp_path,
        ssh_hardening_revoked_keys=["ssh-ed25519 AAAAOldLeakedKey"],
    )
    return {"role": "ssh_hardening", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_ssh_hardening_writes_the_revoked_keys_before_naming_them(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "sshd_config.d" / "00-homelabnext-hardening.conf").read_text()
    assert f"RevokedKeys {tmp_path}/revoked\n" in text and "TrustedUserCAKeys" not in text
    assert (tmp_path / "revoked").read_text() == "ssh-ed25519 AAAAOldLeakedKey\n"


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "ssh_hardening",
        "tasks_from": "config",
        "base_vars": ssh_setup(tmp_path),
        "overrides": [
            {"ssh_hardening_trusted_user_ca_keys": [PEM_HEADER]},
            {"ssh_hardening_trusted_user_ca_keys": [CA_KEY + "\nssh-ed25519 AAAAsecond"]},
            {"ssh_hardening_trusted_user_ca_keys": ["cert-authority " + CA_KEY]},
            {"ssh_hardening_trusted_user_ca_keys": CA_KEY},
            {"ssh_hardening_revoked_keys": ["not a key"]},
            {"ssh_hardening_authorized_principals": ["ansible"]},
            {"ssh_hardening_authorized_principals": {"ansible": "hnx-deploy"}},
            {"ssh_hardening_authorized_principals": {"ansible": []}},
            {"ssh_hardening_authorized_principals": {"ansible": ["hnx deploy"]}},
            {"ssh_hardening_authorized_principals": {"../etc": ["hnx-deploy"]}},
            {"ssh_hardening_principals_dir": "principals"},
            {"ssh_hardening_trusted_user_ca_file": "/etc/ssh/ca.pub\nPermitRootLogin yes"},
        ],
    }


@first_run(_first)
def test_ssh_hardening_refuses_bad_certificate_inputs(first):
    results, _ = first
    # a principals list where a map belongs is refused by the argument spec, before validate
    assert results[5][0] and "Validation of arguments failed" in results[5][1], results[5]
    rest = results[:5] + results[6:]
    assert all(f and "ssh_hardening: each user CA" in m for f, m in rest), results


# ---------------------------------------------------------------- nftables_host


REAL_NFT = find_nft_check()

# nft -c goes to the real nft when it can check unprivileged (it never touches the kernel's
# ruleset), else to a stand-in that refuses the word "bogus"; everything else is logged, so a
# test never loads a ruleset on the test machine.
NFT = r"""
import os, subprocess, sys
args = sys.argv[1:]
if args[:1] == ["-c"]:
    if REAL_NFT_PATH:
        sys.exit(subprocess.run(["unshare", "-rn", REAL_NFT_PATH, *args]).returncode)
    sys.exit(1 if "bogus" in open(args[-1]).read() else 0)
open(LOG, "a").write("nft " + " ".join(args) + "\n")
sys.exit(1 if os.path.exists(FAIL) else 0)
"""

FIREWALL = {
    "policy_out": "REJECT",
    "inbound_allow": [
        {"name": "query-api", "proto": "tcp", "ports": "8443:8444", "source": "198.51.100.128/25"},
        {"name": "ping", "proto": "icmp", "source": "192.0.2.0/24"},
        {"name": "https-public", "proto": "tcp", "ports": "443", "source": "any"},
        # a zone with a subnet6 (site 1.4): the inventory carries the rule once per family
        {"name": "ping", "proto": "icmp", "source": "2001:db8:0:10::/64"},
        # from any: no address match, so ICMP of both families (ICMPv6 echo included)
        {"name": "ping-any", "proto": "icmp", "source": "any"},
    ],
    "outbound_allow": [
        {"name": "dns", "proto": "udp", "ports": "53", "dest": "192.0.2.0/26"},
        {"name": "dns", "proto": "udp", "ports": "53", "dest": "2001:db8:0:10::/64"},
    ],
}


def nft_vars(tmp_path, **kw):
    body = (
        NFT.replace("LOG", repr(str(tmp_path / "calls.log")))
        .replace("FAIL", repr(str(tmp_path / "nft.fails")))
        .replace("REAL_NFT_PATH", repr(REAL_NFT))
    )
    d = {
        "nftables_host_ssh_sources": ["192.0.2.0/26"],
        "nftables_host_firewall": FIREWALL,
        "nftables_host_require_egress": True,
        "nftables_host_config_file": str(tmp_path / "nftables.conf"),
        "nftables_host_state_dir": str(tmp_path / "state"),
        "nftables_host_nft_cli": fake(tmp_path / "nft", body),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = nft_vars(tmp_path)
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_nftables_host_renders_the_models_rules_checks_and_loads_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "nftables.conf").read_text()
    assert "type filter hook input priority filter; policy drop;" in text
    assert 'ip saddr 192.0.2.0/26 tcp dport 22 accept comment "homelabnext-management-ssh"' in text
    assert 'ip saddr 198.51.100.128/25 tcp dport 8443-8444 accept comment "query-api"' in text
    assert 'ip saddr 192.0.2.0/24 ip protocol icmp accept comment "ping"' in text
    assert '\t\ttcp dport 443 accept comment "https-public"' in text
    assert (
        '"homelabnext-refused-destination"\n\t\tct state established,related accept\n\t\toif "lo" accept'
        in text
    )
    assert 'ip daddr 192.0.2.0/26 udp dport 53 accept comment "dns"' in text
    # the zone's IPv6 prefix: ip6, and ICMP as ICMPv6, never an IPv4 match on an IPv6 address
    assert 'ip6 saddr 2001:db8:0:10::/64 meta l4proto ipv6-icmp accept comment "ping"' in text
    assert '\t\tmeta l4proto { icmp, ipv6-icmp } accept comment "ping-any"' in text
    out = text.split("chain output {", 1)[1]
    assert 'ip6 daddr 2001:db8:0:10::/64 udp dport 53 accept comment "dns"' in out
    # the metadata refusal still comes first, IPv6 included, ahead of the IPv6 allow
    refused = "ip6 daddr { fd00:ec2::254 } drop"  # scrub-allow: cloud metadata, refused
    assert out.index(refused) < out.index("ip6 daddr 2001:db8:0:10::/64")
    assert text.rstrip().endswith(
        'log prefix "hnx-egress-drop: " level warn\n'
        "\t\treject with icmpx type admin-prohibited\n\t}\n}"
    )
    assert "flush ruleset" not in text  # other tables (a container engine's) are left alone
    assert calls(tmp_path) == [f"nft -f {tmp_path / 'nftables.conf'}"]
    assert run_role(tmp_path, "nftables_host", "config", v).returncode == 0
    assert len(calls(tmp_path)) == 1


@pytest.mark.parametrize(
    "role,applies,signs_in,clears",
    [
        (
            "nftables_host",
            "Load the ruleset (one transaction)",
            "Sign in anew under the loaded ruleset",
            "Clear the owed load",
        ),
        (
            "ssh_hardening",
            "Reload sshd while a reload is owed (open sessions stay up)",
            "Sign in anew under the reloaded sshd",
            "Clear the owed reload",
        ),
    ],
)
def test_a_role_that_can_lock_out_ssh_signs_in_anew(role, applies, signs_in, clears):
    """An open (multiplexed) connection survives rules or settings that refuse new sign-ins, so
    the change is followed by a fresh one, before the owed step is recorded as done."""
    tasks_dir = ROOT / "ansible" / "roles" / role / "tasks"
    tasks = yaml.safe_load((tasks_dir / "config.yml").read_text())
    names = [t["name"] for t in tasks]
    apply, signin, clear = names.index(applies), names.index(signs_in), names.index(clears)
    assert apply < signin < clear
    assert tasks[apply]["when"] == tasks[signin]["when"] == tasks[clear]["when"]
    assert tasks[signin]["ansible.builtin.include_tasks"] == "fresh_signin.yml"
    reset, wait = yaml.safe_load((tasks_dir / "fresh_signin.yml").read_text())
    assert reset["ansible.builtin.meta"] == "reset_connection"
    assert wait["ansible.builtin.wait_for_connection"] == {
        "timeout": f"{{{{ {role}_signin_timeout }}}}"
    }
    # a refused sign-in has to end the run: nothing may turn it into a pass
    assert set(wait) == {"name", "ansible.builtin.wait_for_connection"}
    assert not {"ignore_errors", "failed_when"} & set(tasks[signin])


# A fake ssh with connection reuse: the first sign-in opens a master, which later commands use and
# "-O stop" ends. REFUSE names a text in calls.log after which no new sign-in is accepted.
SSH = r"""
import os, subprocess, sys
args, logged, master = sys.argv[1:], LOG, BASE + "/master"
at = args.index("guest.test")
if "-O" in args:
    what = args[args.index("-O") + 1]
    known = os.path.exists(master)
    if known and what == "stop":
        os.remove(master)
    sys.exit(0 if known else 255)
if not os.path.exists(master):
    done = open(logged).read() if os.path.exists(logged) else ""
    refused = bool(REFUSE) and REFUSE in done
    open(logged, "a").write(("refused " if refused else "sign-in ") + " ".join(args[:at]) + "\n")
    if refused:
        sys.exit(print("Permission denied (publickey).", file=sys.stderr) or 255)
    open(master, "w").close()
sys.exit(subprocess.run(" ".join(args[at + 1 :]), shell=True).returncode)
"""


def over_ssh(tmp_path, refuse=""):
    """Connection variables for a guest on another port behind a jump host, through the fake ssh."""
    body = SSH.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "BASE", repr(str(tmp_path))
    )
    return {
        "ansible_connection": "ssh",
        "ansible_host": "guest.test",
        "ansible_user": "deployer",
        "ansible_port": 2222,
        "ansible_ssh_common_args": "-J jump.example.com",
        "ansible_ssh_executable": fake(tmp_path / "ssh", body.replace("REFUSE", repr(refuse))),
        "ansible_ssh_transfer_method": "piped",
        "ansible_remote_tmp": str(tmp_path / "remote"),
        "ssh_hardening_signin_timeout": 2,
        "nftables_host_signin_timeout": 2,
    }


LOCKOUT_ROLES = {
    "ssh_hardening": (lambda tmp: ssh_setup(tmp), "systemctl reload ssh", "reload-pending"),
    "nftables_host": (lambda tmp: nft_vars(tmp), "nft -f", "load-pending"),
}


@pytest.mark.parametrize("role", LOCKOUT_ROLES)
def test_the_new_sign_in_takes_the_same_way_and_a_refused_one_fails_the_run(tmp_path, role):
    """The guest is reached on another port through a jump host, as the deploy user, whatever a
    Match block says about some other account. Without the reset, the open master would hide a
    refusal; with it the run fails and the step stays owed."""
    setup, applied, owed = LOCKOUT_ROLES[role]
    for case, refuse in (("open", ""), ("locked", applied)):
        tmp = tmp_path / case
        tmp.mkdir()
        v = {**setup(tmp), **over_ssh(tmp, refuse)}
        if role == "ssh_hardening":
            block = "Match User svc-relay\n  PermitTTY no\n  ForceCommand /bin/false\n"
            (tmp / "sshd_config.d" / "50-svc-relay.conf").write_text(block)
        r = run_role(tmp, role, "config", v)
        log = calls(tmp)
        step = next(i for i, c in enumerate(log) if c.startswith(applied))
        before = [c for c in log[:step] if c.startswith("sign-in ")]
        after = [c for c in log[step:] if c.startswith(("sign-in ", "refused "))]
        assert len(before) == 1 and after, log  # reused up to the step, then a new one
        for c in (*before, *after):
            assert "Port=2222" in c and "-J jump.example.com" in c and 'User="deployer"' in c, c
        assert (r.returncode == 0) is (case == "open"), r.stdout + r.stderr
        assert (tmp / "state" / owed).exists() is (case == "locked")


def test_nftables_host_signs_in_anew_only_after_a_real_load(tmp_path):
    v = nft_vars(tmp_path)
    ran = "TASK [nftables_host : Fail unless a new sign-in gets through the loaded ruleset]"
    for check, loaded in ((True, False), (False, True), (False, False)):
        r = run_role(tmp_path, "nftables_host", "config", v, check=check)
        assert r.returncode == 0, r.stdout + r.stderr
        assert (ran in r.stdout) is loaded, r.stdout
        # meta: reset_connection ignores `when`, and says so if it inherits one
        assert "reset_connection" not in r.stderr, r.stderr
    (tmp_path / "state" / "load-pending").write_text("owed\n")
    r = run_role(tmp_path, "nftables_host", "config", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(calls(tmp_path)) == 1  # a dry run loads nothing


def _first(tmp_path):
    import importlib.util

    from homelabnext.compute import load_fleet, render

    spec = importlib.util.spec_from_file_location(
        "compute_test_firewall", ROOT / "tests" / "compute" / "test_firewall.py"
    )
    tf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tf)
    fleet = load_fleet(tf.physical_fleet(tmp_path / "src"), tf.STUB)
    hv = yaml.safe_load(render(fleet, "inventory")["host_vars/gpu-1.example.internal.yml"])
    egress = "egress-filter" in hv["hnx_controls"]
    v = nft_vars(tmp_path, nftables_host_firewall=hv["hnx_firewall"],
                 nftables_host_require_egress=egress)  # fmt: skip
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v,
            "setup": {"egress": egress}}  # fmt: skip


@first_run(_first)
def test_nftables_host_renders_a_physical_model_runtime_default_deny(first):
    """gpu-1 (kind host, cap:inference; tests/compute/physical) end to end: the inventory the
    compute model renders for it is what the role is fed, and the ruleset that passes nft's own
    check drops every outbound packet its lab allows do not name."""
    r, tmp_path = first
    assert first.setup["egress"] and r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "nftables.conf").read_text()
    out = text.split("chain output {", 1)[1]
    assert "type filter hook output priority filter; policy drop;" in out
    assert 'ip daddr 198.51.100.0/25 tcp dport 443 accept comment "model-store"' in out
    assert out.rstrip().endswith('log prefix "hnx-egress-drop: " level warn\n\t}\n}')
    assert 'ip saddr 198.51.100.0/25 tcp dport 8000 accept comment "inference-api"' in text
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    assert "type filter hook forward priority filter - 10; policy drop;" in fwd
    assert forward_verdict(fwd, "203.0.113.10") == "drop"  # a container's public bucket
    assert forward_verdict(fwd, "198.51.100.7") == "accept"  # the lab model store
    assert calls(tmp_path) == [f"nft -f {tmp_path / 'nftables.conf'}"]


def _first(tmp_path):
    fw = {"policy_out": "ACCEPT", "inbound_allow": [], "outbound_allow": []}
    v = nft_vars(tmp_path, nftables_host_firewall=fw, nftables_host_require_egress=False,
                 nftables_host_ssh_sources=["any"])  # fmt: skip
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_nftables_host_accept_egress_refuses_only_the_metadata_services(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "nftables.conf").read_text()
    out = text.split("chain output {", 1)[1]
    assert "policy accept;" in out and "\t\ttcp dport 22 accept" in text
    assert out.rstrip().endswith('"homelabnext-refused-destination"\n\t}\n}')
    assert "accept" not in out.split("policy accept;", 1)[1] and "hnx-egress-drop" not in out


def _first(tmp_path, policy):
    fw = {
        "policy_out": policy,
        "inbound_allow": [],
        "outbound_allow": []
        if policy == "ACCEPT"
        else [{"name": "link-local", "proto": "tcp", "ports": "80", "dest": "169.254.0.0/16"}],
    }
    v = nft_vars(tmp_path, nftables_host_firewall=fw, nftables_host_require_egress=False)
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v}


@pytest.mark.parametrize("policy", ["ACCEPT", "DROP"])
@first_run(_first)
def test_nftables_host_refuses_cloud_metadata_before_any_allow(first, policy):
    """No outbound_allow (here the whole link-local range) and no policy reopens the metadata
    services: their drop is the output chain's first verdict, ahead of established flows."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    out = (tmp_path / "nftables.conf").read_text().split("chain output {", 1)[1]
    lines = [ln.strip() for ln in out.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    verdicts = [
        ln
        for ln in lines[1:]
        if ln.endswith(("accept", "drop")) or '" accept' in ln or "drop comment" in ln
    ]
    assert (
        verdicts[0]
        == (
            "ip daddr { 169.254.169.254, 169.254.170.2, 192.0.0.192, 100.100.100.200 } "  # scrub-allow: cloud metadata, refused
            'drop comment "homelabnext-refused-destination"'
        )
    )
    assert (
        verdicts[1]
        == 'ip6 daddr { fd00:ec2::254 } drop comment "homelabnext-refused-destination"'  # scrub-allow: cloud metadata, refused
    )
    assert lines[1].endswith('log prefix "hnx-egress-refused: " level warn')
    assert ("hnx-egress-drop: " in out) is (policy == "DROP")
    # forwarded (container bridge) traffic: the same refusal, ahead of a container engine's
    # forward chains (priority filter is 0), and nothing else
    text = (tmp_path / "nftables.conf").read_text()
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    assert "type filter hook forward priority filter - 10; policy accept;" in fwd
    assert fwd.count('drop comment "homelabnext-refused-destination"') == 2
    assert "accept comment" not in fwd and "hnx-egress-drop" not in fwd


def _verdict_lines(chain: str) -> list[str]:
    """The rule lines of a rendered chain body, comments and the hook line dropped."""
    lines = [ln.strip() for ln in chain.splitlines()]
    return [ln for ln in lines if ln and not ln.startswith(("#", "type ", "}"))]


def forward_verdict(chain: str, daddr: str) -> str:
    """What the rendered forward chain does with the first packet of a NEW connection from a
    container to ``daddr`` (IPv4, no published-port translation, source outside any bridge-local
    set): the first rule whose address match holds decides, else the chain's policy. Only the
    shapes this template emits are understood; anything else fails the test rather than guess."""
    import ipaddress
    import re

    addr = ipaddress.ip_address(daddr)
    for ln in _verdict_lines(chain):
        if ln.startswith(("ct state established", "ct state invalid", "ct status dnat", "ip6 ")):
            continue  # never matches a new, untranslated IPv4 connection
        if " log prefix " in ln and not ln.endswith(("accept", "drop")):
            continue
        if ln.startswith("ip saddr {") and "homelabnext-bridge-local" in ln:
            continue  # the source is a container outside the bridge-local set
        if ln.startswith("reject"):
            return "drop"
        m = re.match(r"ip daddr \{ ([^}]*) \} drop", ln)
        if m:
            if any(addr == ipaddress.ip_address(a.strip()) for a in m.group(1).split(",")):
                return "drop"
            continue
        m = re.match(r"ip daddr (\S+) (?:tcp|udp) dport \S+ accept|ip daddr (\S+) ip protocol", ln)
        if m:
            if addr in ipaddress.ip_network(m.group(1) or m.group(2)):
                return "accept"
            continue
        if re.match(r"(?:tcp|udp) dport \S+ accept|ip protocol icmp accept", ln):
            return "accept"  # an allow to any destination
        raise AssertionError(f"forward_verdict does not understand {ln!r}")
    return re.search(r"policy (\w+);", chain).group(1)


def _first(tmp_path):
    v = nft_vars(tmp_path, nftables_host_forward_local=["198.51.100.192/26"])
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_nftables_host_holds_forwarded_traffic_to_the_outbound_allows(first):
    """Where egress is required, a container's traffic leaving the host (FORWARD, which the
    output chain never sees) is default-deny too: the metadata refusal first, then established
    flows, published ports, bridge-local traffic and the same outbound_allow; nothing else."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "nftables.conf").read_text()
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    lines = _verdict_lines(fwd)
    assert "type filter hook forward priority filter - 10; policy drop;" in fwd
    assert lines[1].endswith('drop comment "homelabnext-refused-destination"')
    assert lines[3].endswith('drop comment "homelabnext-refused-destination"')
    assert lines[4:7] == [
        "ct state established,related accept",
        "ct state invalid drop",
        'ct status dnat accept comment "homelabnext-published-port"',
    ]
    assert lines[7] == (
        "ip saddr { 198.51.100.192/26 } ip daddr { 198.51.100.192/26 } "
        'accept comment "homelabnext-bridge-local"'
    )
    assert lines[8] == 'ip daddr 192.0.2.0/26 udp dport 53 accept comment "dns"'
    assert lines[9] == 'ip6 daddr 2001:db8:0:10::/64 udp dport 53 accept comment "dns"'
    assert lines[-1] == "reject with icmpx type admin-prohibited"
    assert forward_verdict(fwd, "203.0.113.10") == "drop"
    assert forward_verdict(fwd, "169.254.169.254") == "drop"  # scrub-allow: cloud metadata, refused
    assert forward_verdict(fwd, "192.0.2.53") == "accept"
    # without egress-filter the forward chain stays as it was: the metadata refusal only
    v = nft_vars(tmp_path, nftables_host_require_egress=False)
    assert run_role(tmp_path, "nftables_host", "config", v).returncode == 0
    fwd = (tmp_path / "nftables.conf").read_text().split("chain forward {", 1)[1]
    fwd = fwd.split("chain output {", 1)[0]
    assert "policy accept;" in fwd and forward_verdict(fwd, "203.0.113.10") == "accept"


def _first(tmp_path):
    v = nft_vars(tmp_path, nftables_host_filter_published=True, nftables_host_require_egress=False)
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_nftables_host_holds_published_ports_to_the_inbound_rules(first):
    """A port a container engine publishes is DNATed in prerouting and crosses the forward hook,
    so the input chain never sees it. With nftables_host_filter_published a new translated-in
    connection is held to the inbound rules by the port the client sent to, and dropped
    otherwise; an ICMP rule has no port and is skipped."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "nftables.conf").read_text()
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    lines = _verdict_lines(fwd)
    assert lines[1].endswith('drop comment "homelabnext-refused-destination"')
    assert lines[3].endswith('drop comment "homelabnext-refused-destination"')
    assert lines[4:7] == [
        "ct state new ct status dnat ip saddr 198.51.100.128/25 meta l4proto tcp "
        'ct original proto-dst 8443-8444 accept comment "query-api"',
        "ct state new ct status dnat meta l4proto tcp ct original proto-dst 443 "
        'accept comment "https-public"',
        "ct state new ct status dnat limit rate 10/minute burst 20 packets "
        'log prefix "hnx-published-drop: " level warn',
    ]
    assert (
        lines[7] == 'ct state new ct status dnat drop comment "homelabnext-published-port-refused"'
    )
    assert len(lines) == 8 and "policy accept;" in fwd  # without egress-filter nothing else changes
    # off (the default): no published-port rule at all
    v = nft_vars(tmp_path, nftables_host_require_egress=False)
    assert run_role(tmp_path, "nftables_host", "config", v).returncode == 0
    assert "ct status dnat" not in (tmp_path / "nftables.conf").read_text()


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "nftables_host",
        "tasks_from": "config",
        "base_vars": nft_vars(tmp_path),
        "overrides": [
            {"nftables_host_forward_local": ["any"]},
            {"nftables_host_forward_local": ["198.51.100.192/26 accept"]},
        ],
    }


@first_run(_first)
def test_nftables_host_refuses_a_bridge_local_set_that_is_not_a_cidr(first):
    results, _ = first
    assert all(f and "bridge-local CIDRs" in m for f, m in results), results


def _first(tmp_path):
    v = nft_vars(tmp_path)
    (tmp_path / "nft.fails").touch()
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_nftables_host_retries_a_failed_load(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout + r.stderr
    (tmp_path / "nft.fails").unlink()
    assert run_role(tmp_path, "nftables_host", "config", v).returncode == 0
    assert calls(tmp_path) == [f"nft -f {tmp_path / 'nftables.conf'}"] * 2
    assert not (tmp_path / "state" / "load-pending").exists()


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "nftables_host",
        "tasks_from": "config",
        "base_vars": nft_vars(tmp_path),
        "overrides": [
            {"nftables_host_firewall": {**FIREWALL, "policy_out": "ACCEPT"}},  # egress required
            {"nftables_host_firewall": {**FIREWALL, "policy_out": "accept"}},
            {"nftables_host_ssh_sources": []},
            {"nftables_host_ssh_sources": ["192.0.2.0/26 accept"]},
            {
                "nftables_host_firewall": {
                    **FIREWALL,
                    "inbound_allow": [{"name": "x", "proto": "tcp", "source": "any"}],
                }
            },
            {
                "nftables_host_firewall": {
                    **FIREWALL,
                    "inbound_allow": [{"name": 'x"; accept', "proto": "icmp", "source": "any"}],
                }
            },
            {
                "nftables_host_firewall": {
                    **FIREWALL,
                    "inbound_allow": [{"name": "x", "proto": "icmp", "source": "zone:mgmt"}],
                }
            },
            {
                "nftables_host_firewall": {
                    **FIREWALL,
                    "outbound_allow": [{"name": "x", "proto": "udp", "ports": "53"}],
                }
            },
            # a rule address is any, an IPv4 CIDR or a well-formed IPv6 prefix (/48 to /64):
            # nothing wider, odder or written otherwise, and nothing that is neither family
            *(
                {
                    "nftables_host_firewall": {
                        **FIREWALL,
                        "outbound_allow": [
                            {"name": "x", "proto": "udp", "ports": "53", "dest": bad}
                        ],
                    }
                }
                for bad in (
                    "2001:db8::/32",
                    "2001:DB8:0:10::/64",
                    "2001:db8:0:10:0::/64",
                    "fe80::/64",
                    "2001:db8:0:10::/64 accept",
                    "2001:db8:0:10::/64%eth0",
                    "::ffff:192.0.2.0/120",
                    "10/8",
                    "abc/8",
                    "ff/0",
                )
            ),
        ],
    }


@first_run(_first)
def test_nftables_host_refuses_bad_inputs(first):
    results, tmp_path = first
    want = "nftables_host: policy_out ACCEPT, DROP or REJECT"
    assert all(f and want in m for f, m in results), results
    assert not (tmp_path / "nftables.conf").exists() and calls(tmp_path) == []


NFT_POLICIES = [
    ({"input": "drop", "output": "drop", "forward": "drop"}, True, True),
    ({"input": "drop", "output": "drop", "forward": "accept"}, True, False),  # containers leak
    ({"input": "drop", "output": "accept"}, False, True),
    ({"input": "drop", "output": "accept"}, True, False), ({"input": "accept", "output": "drop"}, False, False),
]  # fmt: skip


def test_nftables_host_health_reads_the_hook_policies(tmp_path):
    cases = []
    for i, (policies, egress, _) in enumerate(NFT_POLICIES):
        doc = {"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "homelabnext"}}]
               + [{"chain": {"family": "inet", "table": "homelabnext", "name": h, "type": "filter",
                             "hook": h, "prio": 0, "policy": p}} for h, p in policies.items()]}  # fmt: skip
        cli = fake(tmp_path / f"nft-json-{i}", f"print({json.dumps(doc)!r})\n")
        cases.append({"nftables_host_nft_cli": cli, "nftables_host_require_egress": egress})
    results = run_cases(tmp_path, "nftables_host", "health", nft_vars(tmp_path), cases)
    assert [not f for f, _ in results] == [ok for _, _, ok in NFT_POLICIES], results


def _first(tmp_path):
    v = nft_vars(tmp_path)
    return {"role": "nftables_host", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_nftables_host_never_installs_a_ruleset_nft_rejects(first):
    require_nft_check()  # a skip, or a failure where HNX_REQUIRE_TOOLS names nft or unshare
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = (tmp_path / "nftables.conf").read_text()
    port = {"name": "x", "proto": "tcp", "ports": "70000", "source": "any"}  # the shape passes
    r = run_role(tmp_path, "nftables_host", "config",
                 {**v, "nftables_host_firewall": {**FIREWALL, "inbound_allow": [port]}})  # fmt: skip
    assert r.returncode != 0 and (tmp_path / "nftables.conf").read_text() == good
    assert len(calls(tmp_path)) == 1  # never loaded


# ---------------------------------------------------------------- sssd_ldap
BIND = "bind-pass-fake"
SSSD_ENV = {"HNX_SECRET_IDP_LDAP_BIND_PASSWORD": BIND}


def sssd_vars(tmp_path, local=True, nsswitch="passwd: files systemd sss\n", **kw):
    (tmp_path / "nsswitch.conf").write_text(nsswitch)
    getent = f"import sys\nsys.exit(0 if {local!r} else 2)\n"
    d = {
        "sssd_ldap_ldap_id": "idp-ldap",
        "sssd_ldap_bind_dn": "cn=ldapservice,ou=users,dc=ldap,dc=goauthentik,dc=io",
        "sssd_ldap_break_glass_user": "breakglass",
        "sssd_ldap_config_file": str(tmp_path / "sssd.conf"),
        "sssd_ldap_nsswitch_file": str(tmp_path / "nsswitch.conf"),
        "sssd_ldap_state_dir": str(tmp_path / "state"),
        "sssd_ldap_sssctl_cli": checker(tmp_path, "sssctl"),
        "sssd_ldap_getent_cli": fake(tmp_path / "getent", getent),
        "sssd_ldap_systemctl_cli": logging_fake(tmp_path, "systemctl"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = sssd_vars(tmp_path)
    return {
        "role": "sssd_ldap",
        "tasks_from": "config",
        "extra_vars": v,
        "env": SSSD_ENV,
        "setup": {"v": v},
    }


@first_run(_first)
def test_sssd_ldap_writes_a_checked_0600_config_over_ldaps_and_restarts(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    conf = tmp_path / "sssd.conf"
    text = conf.read_text()
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    assert "ldap_uri = ldaps://idp-01.example.internal:636\n" in text
    assert "ldap_tls_reqcert = demand\n" in text and "simple_allow_groups = hnx-admins\n" in text
    assert "filter_users = root, breakglass\n" in text
    assert f"ldap_default_authtok = {BIND}\n" in text
    assert BIND not in r.stdout + r.stderr
    assert calls(tmp_path) == ["sssctl config-check -c <staged>", "systemctl restart sssd"]
    assert run_role(tmp_path, "sssd_ldap", "config", v, SSSD_ENV).returncode == 0
    assert len(calls(tmp_path)) == 2  # unchanged: neither checked nor restarted again


@pytest.mark.parametrize("local", [True, False])
@first_run(lambda tmp, local: {"role": "sssd_ldap", "tasks_from": "guard",
                               "extra_vars": sssd_vars(tmp, local=local), "check": True})  # fmt: skip
def test_sssd_ldap_looks_the_break_glass_account_up_in_a_dry_run(first, local):
    r, _ = first
    assert (r.returncode == 0) is local, r.stdout + r.stderr
    assert ("is not in /etc/passwd" in r.stdout) is not local


@pytest.mark.parametrize(
    ("kw", "why"),
    [({"local": False}, "is not in /etc/passwd"),
     ({"nsswitch": "passwd: sss files\n"}, "does not resolve files first (sss files)")],
)  # fmt: skip
@first_run(lambda tmp, kw, why: {"role": "sssd_ldap", "tasks_from": "config",
                                  "extra_vars": sssd_vars(tmp, **kw), "env": SSSD_ENV})  # fmt: skip
def test_sssd_ldap_never_takes_away_the_break_glass_account(first, kw, why):
    r, tmp_path = first
    assert r.returncode != 0 and why in r.stdout
    assert not (tmp_path / "sssd.conf").exists() and calls(tmp_path) == []


def _first(tmp_path):
    v = sssd_vars(tmp_path)
    return {
        "role": "sssd_ldap",
        "tasks_from": "config",
        "extra_vars": v,
        "env": SSSD_ENV,
        "setup": {"v": v},
    }


@first_run(_first)
def test_sssd_ldap_never_installs_a_config_sssctl_rejects(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = (tmp_path / "sssd.conf").read_text()
    r = run_role(
        tmp_path, "sssd_ldap", "config", {**v, "sssd_ldap_allow_groups": ["bogus"]}, SSSD_ENV
    )
    assert r.returncode != 0 and (tmp_path / "sssd.conf").read_text() == good
    assert BIND not in r.stdout + r.stderr


def _first(tmp_path):
    cases = [
        over
        for over, _ in [
            ({"sssd_ldap_ldap_id": "siem"}, SSSD_ENV),  # tcp, not ldaps
            ({"sssd_ldap_bind_dn": "cn=svc\nldap_tls_reqcert = never"}, SSSD_ENV),
            ({"sssd_ldap_break_glass_user": "root"}, SSSD_ENV),
            ({"sssd_ldap_allow_groups": []}, SSSD_ENV),
            ({"sssd_ldap_bind_ref": "bind-pass-fake"}, SSSD_ENV),
        ]
    ]
    return {
        "runner": run_cases,
        "role": "sssd_ldap",
        "tasks_from": "config",
        "base_vars": sssd_vars(tmp_path),
        "overrides": cases,
        "env": SSSD_ENV,
    }


@first_run(_first)
def test_sssd_ldap_refuses_bad_inputs(first):
    results, tmp_path = first
    want = "sssd_ldap: the outpost is a registry logical id"
    assert all(f and want in m for f, m in results), results
    assert not (tmp_path / "sssd.conf").exists()


def _first(tmp_path):
    env = {"HNX_SECRET_IDP_LDAP_BIND_PASSWORD": "bind-pass-fake\nldap_tls_reqcert = never"}
    return {
        "role": "sssd_ldap",
        "tasks_from": "config",
        "extra_vars": sssd_vars(tmp_path),
        "env": env,
    }


@first_run(_first)
def test_sssd_ldap_refuses_a_bind_credential_with_a_line_break(first):
    r, tmp_path = first
    assert (
        r.returncode != 0 and "holds a line break" in r.stdout and "bind-pass-fake" not in r.stdout
    )
    assert not (tmp_path / "sssd.conf").exists()


def _sssd_status(tmp, status, ok):
    v = sssd_vars(tmp, sssd_ldap_sssctl_cli=fake(tmp / "sssctl-status", f"print({status!r})\n"))
    return {"role": "sssd_ldap", "tasks_from": "health", "extra_vars": v}


@pytest.mark.parametrize(
    ("status", "ok"), [("Online status: Online\n", True), ("Online status: Offline\n", False)]
)
@first_run(_sssd_status)
def test_sssd_ldap_health(first, status, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout


# ---------------------------------------------------------------- rsyslog_forward
def rsyslog_vars(tmp_path, **kw):
    d = {
        "rsyslog_forward_collector_id": "log-collector",
        "rsyslog_forward_dropin": str(tmp_path / "60-forward.conf"),
        "rsyslog_forward_state_dir": str(tmp_path / "state"),
        "rsyslog_forward_rsyslogd_cli": checker(tmp_path, "rsyslogd"),
        "rsyslog_forward_systemctl_cli": logging_fake(tmp_path, "systemctl"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = rsyslog_vars(tmp_path)
    return {"role": "rsyslog_forward", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_rsyslog_forward_sends_everything_over_tls_to_the_registry_receiver(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "60-forward.conf").read_text()
    assert (
        '*.* action(type="omfwd"\n    target="logs-01.example.internal" port="6514" protocol="tcp"'
        in text
    )
    assert 'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"' in text
    assert 'StreamDriverPermittedPeers="logs-01.example.internal"' in text
    assert 'queue.saveOnShutdown="on"' in text and 'action.resumeRetryCount="-1"' in text
    assert calls(tmp_path) == ["rsyslogd -N1 -f <staged>", "systemctl restart rsyslog"]
    plain = run_role(tmp_path, "rsyslog_forward", "config", {**v, "rsyslog_forward_tls": False})
    assert (
        plain.returncode == 0 and "StreamDriver" not in (tmp_path / "60-forward.conf").read_text()
    )


def _first(tmp_path):
    v = rsyslog_vars(tmp_path)
    return {"role": "rsyslog_forward", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_rsyslog_forward_never_installs_a_rule_rsyslogd_rejects(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = (tmp_path / "60-forward.conf").read_text()
    r = run_role(
        tmp_path, "rsyslog_forward", "config", {**v, "rsyslog_forward_permitted_peer": "bogus"}
    )
    assert r.returncode != 0 and (tmp_path / "60-forward.conf").read_text() == good
    assert calls(tmp_path)[-1] == "rsyslogd -N1 -f <staged>"


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "rsyslog_forward",
        "tasks_from": "config",
        "base_vars": rsyslog_vars(tmp_path),
        "overrides": [
            {"rsyslog_forward_collector_id": "Logs"},
            {"rsyslog_forward_permitted_peer": 'logs" StreamDriverMode="0'},
            {"rsyslog_forward_selector": "*.* /dev/null\n*.*"},
            {"rsyslog_forward_queue_max_disk": "1 g"},
        ],
    }


@first_run(_first)
def test_rsyslog_forward_refuses_bad_inputs(first):
    results, tmp_path = first
    assert all(f and "rsyslog_forward: the receiver is a registry" in m for f, m in results), (
        results
    )
    assert not (tmp_path / "60-forward.conf").exists()


# ---------------------------------------------------------------- disk_encryption_check
LSBLK = {
    "blockdevices": [
        {"name": "vda2", "type": "part", "mountpoints": ["/"], "children": [{"name": "vda", "type": "disk"}]},
        {"name": "data-crypt", "type": "crypt", "mountpoints": ["/srv"],
         "children": [{"name": "vdb1", "type": "part", "children": [{"name": "vdb", "type": "disk"}]}]},
        {"name": "vg-lake", "type": "lvm", "mountpoints": ["/var/lib/lake"],
         "children": [{"name": "pv-crypt", "type": "crypt", "children": [{"name": "vdc", "type": "disk"}]}]},
        {"name": "vdd", "type": "disk", "mountpoints": ["/var/lib/docker", None]},
        {"name": "vde", "type": "disk", "mountpoints": ["/mnt/zfs-encrypted"]},
        {"name": "vdf", "type": "disk", "mountpoints": [None]},
    ]
}  # fmt: skip


def disk_vars(tmp_path, doc=LSBLK, **kw):
    d = {
        "disk_encryption_check_accepted": {
            "/mnt/zfs-encrypted": "encrypted on the hypervisor's pool"
        },
        "disk_encryption_check_lsblk_cli": fake(
            tmp_path / "lsblk", f"print({json.dumps(doc)!r})\n"
        ),
        "disk_encryption_check_state_dir": str(tmp_path / "state"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    return {
        "role": "disk_encryption_check",
        "tasks_from": "main",
        "extra_vars": disk_vars(tmp_path),
    }


@first_run(_first)
def test_disk_encryption_check_reports_the_volumes_without_a_crypt_layer(first):
    """Directly on a crypt mapping, or on LVM over one, counts; a bare disk does not; the system
    mounts, unmounted devices and accepted mounts are not data volumes to report."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr  # main reports, never fails or changes a disk
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    assert report["unencrypted"] == [{"mountpoint": "/var/lib/docker", "device": "vdd"}]
    assert "/var/lib/docker has no encrypted" in r.stdout
    health = run_role(tmp_path, "disk_encryption_check", "health", disk_vars(tmp_path))
    assert health.returncode != 0 and "no encrypted mapping under /var/lib/docker" in health.stdout
    ok = disk_vars(tmp_path, disk_encryption_check_accepted={
        "/mnt/zfs-encrypted": "encrypted on the hypervisor's pool",
        "/var/lib/docker": "rebuildable cache, nothing at rest worth keeping"})  # fmt: skip
    assert run_role(tmp_path, "disk_encryption_check", "health", ok).returncode == 0


@first_run(lambda tmp: {"role": "disk_encryption_check", "tasks_from": "scan",
                         "extra_vars": disk_vars(tmp), "check": True, "verbose": True})  # fmt: skip
def test_disk_encryption_check_lists_the_block_devices_in_a_dry_run(first):
    r, _ = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "/var/lib/docker" in r.stdout


def _first(tmp_path):
    return {
        "role": "disk_encryption_check",
        "tasks_from": "health",
        "extra_vars": disk_vars(tmp_path, disk_encryption_check_accepted={"/var/lib/docker": " "}),
    }


@first_run(_first)
def test_disk_encryption_check_needs_a_reason_for_each_accepted_volume(first):
    r, _ = first
    assert r.returncode != 0 and "non-empty reason" in r.stdout


def _first(tmp_path):
    v = disk_vars(tmp_path)
    del v["disk_encryption_check_lsblk_cli"]
    return {"role": "disk_encryption_check", "tasks_from": "main", "extra_vars": v}


@pytest.mark.requires_tool("lsblk")
@first_run(_first)
def test_disk_encryption_check_reads_the_real_lsblk(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert isinstance(
        json.loads((tmp_path / "state" / "report.json").read_text())["unencrypted"], list
    )


# ---------------------------------------------------------------- config_leak_scan
PEM = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nfake\n-----END OPENSSH " + "PRIVATE KEY-----\n"


def leak_tree(tmp_path):
    etc = tmp_path / "etc"
    (etc / "app").mkdir(parents=True)
    (etc / "ssh").mkdir()
    (etc / "app" / "settings.conf").write_text("listen = 8080\nlog_level = info\n")
    (etc / "ssh" / "ssh_host_ed25519_key").write_text(PEM)
    (etc / "blob.bin").write_bytes(b"\x00\x01binary")
    return etc


def leak_vars(etc, tmp_path, **kw):
    d = {
        "config_leak_scan_paths": [str(etc)],
        "config_leak_scan_accepted": [f"{etc}/ssh/ssh_host_*_key"],
        "config_leak_scan_python": __import__("sys").executable,
        "config_leak_scan_state_dir": str(tmp_path / "state"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    etc = leak_tree(tmp_path)
    v = leak_vars(etc, tmp_path)
    return {
        "role": "config_leak_scan",
        "tasks_from": "health",
        "extra_vars": v,
        "setup": {"etc": etc, "v": v},
    }


@first_run(_first)
def test_config_leak_scan_uses_the_repositorys_scanner_and_never_shows_the_value(first):
    clean, tmp_path = first
    etc = first.setup["etc"]
    v = first.setup["v"]
    assert clean.returncode == 0, clean.stdout + clean.stderr  # host key accepted, binary skipped
    (etc / "app" / "settings.conf").write_text("listen = 8080\n" + PEM)
    r = run_role(tmp_path, "config_leak_scan", "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    assert report["hits"] == [
        {"path": f"{etc}/app/settings.conf", "line": 2, "pattern": "private-key-block"}
    ]
    health = run_role(tmp_path, "config_leak_scan", "health", v)
    assert (
        health.returncode != 0 and f"{etc}/app/settings.conf:2:private-key-block" in health.stdout
    )
    assert "fake" not in health.stdout + r.stdout  # the matched text never leaves the guest
    assert "TASK [config_leak_scan : Remove the scanner]" in health.stdout


def _first(tmp_path):
    return {
        "role": "config_leak_scan",
        "tasks_from": "health",
        "extra_vars": leak_vars("etc", tmp_path),
    }


@first_run(_first)
def test_config_leak_scan_refuses_a_relative_path(first):
    r, _ = first
    assert r.returncode != 0 and "at least one absolute path" in r.stdout


def _first(tmp_path):
    import subprocess

    etc = leak_tree(tmp_path)
    # etckeeper makes /etc a git work tree whose .gitignore hides package leftovers
    subprocess.run(["git", "init", "-q", str(etc)], check=True)
    (etc / ".gitignore").write_text("*.dpkg-old\n")
    (etc / "app" / "app.conf.dpkg-old").write_text("old = 1\n" + PEM)
    (etc / ".git" / "description").write_text(PEM)  # .git itself is never scanned
    v = leak_vars(etc, tmp_path, config_leak_scan_unscanned_accepted=[f"{etc}/.git"])
    (etc / "vendor" / ".git").mkdir(parents=True)  # not accepted: it is reported
    return {
        "role": "config_leak_scan",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"etc": etc},
    }


@first_run(_first)
def test_config_leak_scan_walks_the_files_a_git_work_tree_ignores(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    assert report["hits"] == [
        {"path": f"{etc}/app/app.conf.dpkg-old", "line": 2, "pattern": "private-key-block"}
    ]
    # the binary is skipped, not a gap; a .git nothing accepts is one
    assert report["unscanned"] == [
        {"path": f"{etc}/vendor/.git", "reason": "named .git, never scanned"}
    ]
    # Documents the argv; the asserts above already fail when --walk is dropped or --allow-skip
    # comes back, so rewrap this check freely if the argv line is reformatted.
    scan = (ROOT / "ansible/roles/config_leak_scan/tasks/scan.yml").read_text()
    assert "'--walk'" in scan and "--allow-skip" not in scan.split("argv:")[1].split("\n")[0]


def _first(tmp_path):
    etc = leak_tree(tmp_path)
    (etc / "app" / "huge.conf").write_text("x" * (5 * 1024 * 1024 + 1))
    (etc / ".git").mkdir()
    v = leak_vars(etc, tmp_path)
    return {
        "role": "config_leak_scan",
        "tasks_from": "health",
        "extra_vars": v,
        "setup": {"etc": etc, "v": v},
    }


@first_run(_first)
def test_config_leak_scan_health_fails_on_a_file_it_could_not_scan_unless_accepted(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    assert r.returncode != 0, r.stdout + r.stderr
    assert f"{etc}/app/huge.conf (larger than 5 MB)" in r.stdout
    assert (
        f"{etc}/.git (never scanned; if that is known and accepted, add {etc}/.git to "
        "config_leak_scan_unscanned_accepted (its history stays unchecked))" in r.stdout
    )
    accepted = [f"{etc}/app/*.conf", f"{etc}/.git"]
    v = dict(first.setup["v"], config_leak_scan_unscanned_accepted=accepted)
    ok = run_role(tmp_path, "config_leak_scan", "health", v)
    assert ok.returncode == 0, ok.stdout + ok.stderr


def _first(tmp_path):
    import socket

    # A socket only: a FIFO hung the old scanner with no timeout (tools/tests covers it, bounded)
    etc = leak_tree(tmp_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with contextlib.chdir(etc / "app"):  # a relative name: sun_path is limited
        sock.bind("app.sock")
    sock.close()  # the socket file stays behind, as an app's does
    (etc / "venv").mkdir()  # pruned by a plain leak_scan, scanned under --walk
    (etc / "venv" / "creds").write_text(PEM)
    v = leak_vars(etc, tmp_path)
    return {
        "role": "config_leak_scan",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"etc": etc},
    }


@first_run(_first)
def test_config_leak_scan_skips_special_files_and_prunes_only_dot_git(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    assert report["unscanned"] == []  # sockets and FIFOs cannot hold a secret at rest
    assert report["hits"] == [
        {"path": f"{etc}/venv/creds", "line": 1, "pattern": "private-key-block"}
    ]


def _first(tmp_path):
    etc = leak_tree(tmp_path)
    # a directory named "x<newline>..." whose next printed line would read as the accepted host key
    forged = Path(f"{etc}/x\n{etc}/ssh")
    forged.mkdir(parents=True)
    (forged / "ssh_host_ed25519_key").write_text(PEM)
    # names that read as the scanner's own line: one as a hit of an accepted key, one as a binary
    posing = etc / "ssh" / "ssh_host_a_key:1: [x]"
    posing.mkdir(parents=True)
    (posing / "creds").write_text(PEM)
    (etc / "y: [not-scanned] binary z" / ".git").mkdir(parents=True)
    v = leak_vars(etc, tmp_path)
    return {
        "role": "config_leak_scan",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"etc": etc},
    }


@first_run(_first)
def test_config_leak_scan_a_crafted_file_name_cannot_pass_as_an_accepted_path(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    pem = {"line": 1, "pattern": "private-key-block"}
    assert sorted(report["hits"], key=lambda h: h["path"]) == [
        {"path": f"{etc}/ssh/ssh_host_a_key:1: \\x5bx]/creds", **pem},
        {"path": f"{etc}/x\\n{etc}/ssh/ssh_host_ed25519_key", **pem},
    ]
    assert report["unscanned"] == [
        {"path": f"{etc}/y: \\x5bnot-scanned] binary z/.git", "reason": "named .git, never scanned"}
    ]


def _first(tmp_path):
    etc = leak_tree(tmp_path)
    # "<path>: [not-scanned] ..." for a file named "name:12" reads as "<path>:<line>: [...]"
    (etc / "app" / "name:12").write_text("x" * (5 * 1024 * 1024 + 1))
    v = leak_vars(etc, tmp_path)
    return {
        "role": "config_leak_scan",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"etc": etc},
    }


@first_run(_first)
def test_config_leak_scan_an_unscanned_file_named_like_a_line_number_is_not_a_hit(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads((tmp_path / "state" / "report.json").read_text())
    assert report["hits"] == []
    assert report["unscanned"] == [{"path": f"{etc}/app/name:12", "reason": "larger than 5 MB"}]


# ---------------------------------------------------------------- restore_drill
DRILL = r"""
import json, os, sys
gid, name = sys.argv[1:3]
open(LOG, "a").write("drill " + gid + "\n")
if os.path.exists(os.path.join(DIR, name + ".fails")):
    sys.exit(3)
print(json.dumps({"snapshot": "vm/" + name + "/2026-10-20T02:30:00Z",
                  "verified": not os.path.exists(os.path.join(DIR, name + ".corrupt"))}))
"""
NOW = "2026-10-21T12:00:00Z"
DRILL_GUESTS = [
    {"id": "guest:bus-core", "name": "bus-core", "fqdn": "bus-core.example.internal", "ip": "192.0.2.80", "zone": "data"},
    {"id": "guest:lake-core", "name": "lake-core", "fqdn": "lake-core.example.internal", "ip": "192.0.2.90", "zone": "data"},
    {"id": "guest:edge-core", "name": "edge-core", "fqdn": "edge-core.example.internal", "ip": "203.0.113.10", "zone": "edge"},
]  # fmt: skip


def drill_vars(tmp_path, records=None, **kw):
    state = tmp_path / "drills.json"
    if records is not None:
        state.write_text(json.dumps({"guests": records}))
    body = DRILL.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "DIR", repr(str(tmp_path))
    )
    d = {
        "restore_drill_guests": DRILL_GUESTS,
        "restore_drill_cli": fake(tmp_path / "drill", body),
        "restore_drill_now": NOW,
        "restore_drill_state_file": str(state),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    records = {
        "guest:bus-core": {
            "last_verified": "2026-10-01T02:00:00Z",
            "snapshot": "vm/bus-core/old",
        },  # 20 days: not due
        "guest:lake-core": {
            "last_verified": "2026-08-01T02:00:00Z",
            "snapshot": "vm/lake-core/old",
        },  # 81 days: due
    }  # edge-core: never drilled
    return {
        "role": "restore_drill",
        "tasks_from": "main",
        "extra_vars": drill_vars(tmp_path, records),
        "setup": {"records": records},
    }


@first_run(_first)
def test_restore_drill_drills_only_the_due_guests_and_records_the_verified_restore(first):
    r, tmp_path = first
    records = first.setup["records"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == ["drill guest:lake-core", "drill guest:edge-core"]  # in guest order
    doc = json.loads((tmp_path / "drills.json").read_text())["guests"]
    assert doc["guest:bus-core"] == records["guest:bus-core"]
    assert doc["guest:lake-core"] == {
        "last_verified": NOW,
        "snapshot": "vm/lake-core/2026-10-20T02:30:00Z",
    }
    assert run_role(tmp_path, "restore_drill", "health", drill_vars(tmp_path)).returncode == 0


def _first(tmp_path):
    (tmp_path / "edge-core.fails").touch()
    (tmp_path / "lake-core.corrupt").touch()
    return {"role": "restore_drill", "tasks_from": "main", "extra_vars": drill_vars(tmp_path, {})}


@first_run(_first)
def test_restore_drill_records_a_failed_or_unverified_drill_and_fails_after_trying_all(first):
    r, tmp_path = first
    assert r.returncode != 0
    assert "the drill of guest:lake-core, guest:edge-core failed or did not verify" in r.stdout
    doc = json.loads((tmp_path / "drills.json").read_text())["guests"]
    assert doc["guest:bus-core"]["last_verified"] == NOW
    assert doc["guest:edge-core"] == {"last_failure": NOW, "failure": "exit 3"}
    assert doc["guest:lake-core"] == {"last_failure": NOW, "failure": "not verified"}


def _drilled_on_1_october(tmp, now, ok):
    records = {
        g["id"]: {"last_verified": "2026-10-01T02:00:00Z", "snapshot": "s"} for g in DRILL_GUESTS
    }
    v = drill_vars(tmp, records, restore_drill_now=now)
    return {"role": "restore_drill", "tasks_from": "health", "extra_vars": v}


@pytest.mark.parametrize(
    ("now", "ok"), [("2026-12-29T12:00:00Z", True), ("2027-01-21T12:00:00Z", False)]
)  # 2026-10-01 + 90 days = 2026-12-30
@first_run(_drilled_on_1_october)
def test_restore_drill_health_marks_a_drill_older_than_90_days_stale(first, now, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout
    if not ok:
        assert (
            "no verified restore drill within 90 days for guest:bus-core, guest:edge-core"
            in r.stdout
        )


def _first(tmp_path):
    return {"role": "restore_drill", "tasks_from": "health", "extra_vars": drill_vars(tmp_path, {})}


@first_run(_first)
def test_restore_drill_health_fails_for_a_guest_never_drilled(first):
    r, _ = first
    assert r.returncode != 0 and "guest:bus-core, guest:edge-core, guest:lake-core" in r.stdout


def _first(tmp_path):
    records = {"guest:bus-core": {"last_verified": "2026-10-01T02:00:00Z", "snapshot": "s"}}
    v = drill_vars(tmp_path, records)
    return {
        "role": "restore_drill",
        "tasks_from": "backup",
        "extra_vars": v,
        "setup": {"records": records, "v": v},
    }


@first_run(_first)
def test_restore_drill_backup_export_and_restore_keep_the_records(first):
    r, tmp_path = first
    records = first.setup["records"]
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((tmp_path / "backup-manifest.json").read_text())["paths"] == [
        str(tmp_path / "drills.json")
    ]
    out = tmp_path / "export"
    assert (
        run_role(
            tmp_path, "restore_drill", "export", {**v, "restore_drill_export_dir": str(out)}
        ).returncode
        == 0
    )
    (tmp_path / "drills.json").unlink()
    back = run_role(
        tmp_path,
        "restore_drill",
        "restore",
        {**v, "restore_drill_restore_source": str(out / "drills.json")},
    )
    assert (
        back.returncode == 0
        and json.loads((tmp_path / "drills.json").read_text())["guests"] == records
    )


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "restore_drill",
        "tasks_from": "main",
        "base_vars": drill_vars(tmp_path),
        "overrides": [
            {"restore_drill_guests": []},
            {"restore_drill_guests": [{**DRILL_GUESTS[0], "id": "bus-core"}]},
            {"restore_drill_guests": [{**DRILL_GUESTS[0], "name": "bus core; rm"}]},
            {"restore_drill_max_age_days": 10},
            {"restore_drill_now": "yesterday"},
        ],
    }


@first_run(_first)
def test_restore_drill_refuses_bad_inputs(first):
    results, tmp_path = first
    assert all(f and "restore_drill: at least one guest" in m for f, m in results), results
    assert calls(tmp_path) == []


# ---------------------------------------------------------------- etckeeper
def git(*args, cwd):
    import subprocess

    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


ETCKEEPER = r"""
import os, subprocess, sys
args = sys.argv[1:]
d = args[args.index("-d") + 1]
open(LOG, "a").write("etckeeper " + args[0] + "\n")
g = ["git", "-C", d, "-c", "user.name=etckeeper", "-c", "user.email=etckeeper@example.invalid"]
if args[0] == "unclean":
    sys.exit(0 if subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True, text=True).stdout else 1)
if args[0] == "commit":  # as etckeeper does with PUSH_REMOTE: commit, then push
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", args[-1]], check=True)
    subprocess.run(g + ["push", "-q", "origin", "HEAD"], check=True)
"""


def _etckeeper_case(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    git("init", "-q", "-b", "master", cwd=etc)
    (etc / "etckeeper").mkdir()
    conf = etc / "etckeeper" / "etckeeper.conf"
    conf.write_text('VCS="git"\nPUSH_REMOTE=""\n')
    v = {
        "etckeeper_remote_id": "config-git",
        "etckeeper_remote_path": "etc/bus-core.git",
        "etckeeper_dir": str(etc),
        "etckeeper_conf_file": str(conf),
        "etckeeper_cli": fake(
            tmp_path / "etckeeper", ETCKEEPER.replace("LOG", repr(str(tmp_path / "calls.log")))
        ),
    }
    # the push goes to a local bare repository standing in for the git service
    remote = tmp_path / "remote.git"
    git("init", "-q", "--bare", str(remote), cwd=tmp_path)
    git(
        "config",
        f"url.{remote}.insteadOf",
        "ssh://git-01.example.internal:22/etc/bus-core.git",
        cwd=etc,
    )
    return {
        "role": "etckeeper",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"etc": etc, "conf": conf, "v": v, "remote": remote},
    }


@pytest.mark.requires_tool("git")
@first_run(_etckeeper_case)
def test_etckeeper_points_origin_at_the_git_service_commits_and_health_sees_the_push(first):
    r, tmp_path = first
    etc = first.setup["etc"]
    conf = first.setup["conf"]
    v = first.setup["v"]
    remote = first.setup["remote"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (
        git("config", "--get", "remote.origin.url", cwd=etc).strip()
        == "ssh://git-01.example.internal:22/etc/bus-core.git"
    )
    assert 'PUSH_REMOTE="origin"\n' in conf.read_text()
    assert calls(tmp_path) == ["etckeeper unclean", "etckeeper commit"]
    again = run_role(tmp_path, "etckeeper", "config", v)
    assert again.returncode == 0 and "changed=0" in again.stdout
    assert git("log", "--format=%s", cwd=remote).strip() == "homelabnext: configuration run"
    assert run_role(tmp_path, "etckeeper", "health", v).returncode == 0
    (etc / "hosts").write_text("changed\n")
    r = run_role(tmp_path, "etckeeper", "health", v)
    assert r.returncode != 0 and "has uncommitted changes" in r.stdout


def _first(tmp_path):
    v = {"etckeeper_remote_id": "log-collector", "etckeeper_dir": str(tmp_path)}
    return {"role": "etckeeper", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_etckeeper_refuses_a_git_service_not_reached_over_ssh(first):
    r, _ = first
    assert r.returncode != 0 and "etckeeper: the git service is a registry logical id" in r.stdout


@pytest.mark.requires_tool("git")
def test_etckeeper_reads_the_repository_in_a_dry_run(tmp_path):
    case = _etckeeper_case(tmp_path)
    v, etc = case["extra_vars"], case["setup"]["etc"]
    fresh = run_role(tmp_path, "etckeeper", "config", v, check=True)
    assert fresh.returncode == 0, fresh.stdout + fresh.stderr
    assert calls(tmp_path) == ["etckeeper unclean"]  # read, not committed
    assert git("remote", cwd=etc) == ""  # reported, not added
    assert run_role(tmp_path, "etckeeper", "config", v).returncode == 0
    done = run_role(tmp_path, "etckeeper", "config", v, check=True)
    assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", done.stdout), done.stdout


# ---------------------------------------------------------------- the scheduled scanners
# Each scanner role writes a scan script and an OnCalendar timer; the tests render both, run the
# script itself against a fake scanner, and point the health hook at what the run left behind.
def scanner_vars(tmp_path, role, **kw):
    d = {
        f"{role}_unit_dir": str(tmp_path / "units"),
        f"{role}_script": str(tmp_path / "bin" / "scan"),
        f"{role}_state_dir": str(tmp_path / "state"),
        f"{role}_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        **last_run_vars(tmp_path, role),
    }
    if role == "trivy":
        # the role's other fixed paths: an empty trivy_intake_url removes the sender and its configuration, and the
        # package comparison is copied to its path, so the defaults would reach a real machine's files
        d.update(
            trivy_delta_script=str(tmp_path / "bin" / "sbom-delta"),
            trivy_intake_script=str(tmp_path / "bin" / "intake-send"),
            trivy_intake_config=str(tmp_path / "etc" / "trivy-intake.conf"),
        )
    if role == "clamav":
        # no known files means the role removes the file that holds them: the default is a real machine's own
        d["clamav_database_dir"] = str(tmp_path / "clamav-db")
    (tmp_path / "units").mkdir(exist_ok=True)
    d.update(kw)
    return d


def run_scan(tmp_path):
    import subprocess

    subprocess.run(["sh", str(tmp_path / "bin" / "scan")], check=True, capture_output=True)


def _first(tmp_path):
    v = scanner_vars(
        tmp_path,
        "lynis",
        lynis_min_hardening_index=60,
        lynis_dpkg_verify=False,
    )
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_scanner_units_are_oncalendar_timers_enabled_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    timer = (tmp_path / "units" / "hnx-lynis.timer").read_text()
    assert "OnCalendar=*-*-* 04:10:00 UTC\nPersistent=true\n" in timer
    assert "OnBootSec" not in timer and "OnUnitActiveSec" not in timer  # docs/role-interface.md 8
    # the unit names the script's catalogued install path (docs/scripts.md, installs_to)
    service = (tmp_path / "units" / "hnx-lynis.service").read_text()
    assert "ExecStart=/usr/local/libexec/homelabnext/lynis-scan\n" in service
    # a first run asks the timer's state, finds it neither enabled nor active, and enables it
    assert calls(tmp_path) == [
        "systemctl is-enabled hnx-lynis.timer",
        "systemctl is-active hnx-lynis.timer",
        "systemctl daemon-reload",
        "systemctl enable --now hnx-lynis.timer",
        # then the package's own timer: this fake knows none, so nothing is masked
        "systemctl is-enabled lynis.timer",
        "systemctl is-active lynis.timer",
    ]
    # the timer is now enabled and active: a second run only asks, and enables nothing
    fake(
        Path(v["lynis_systemctl_cli"]),
        "import sys\n"
        f"log = {str(tmp_path / 'calls.log')!r}\n"
        "open(log, 'a').write('systemctl ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[-1] == 'hnx-lynis.timer':\n"
        "    print({'is-enabled': 'enabled', 'is-active': 'active'}.get(sys.argv[1], ''))\n",
    )
    assert run_role(tmp_path, "lynis", "config", v).returncode == 0 and len(calls(tmp_path)) == 10
    assert calls(tmp_path)[6:] == [
        "systemctl is-enabled hnx-lynis.timer",
        "systemctl is-active hnx-lynis.timer",
        "systemctl is-enabled lynis.timer",
        "systemctl is-active lynis.timer",
    ]
    bad = run_role(tmp_path, "lynis", "config", {**v, "lynis_schedule": "daily\nExecStart=/bin/sh"})
    assert bad.returncode != 0 and "lynis: an OnCalendar schedule ending in UTC" in bad.stdout


# A fake systemctl for the package's own lynis.timer, behaving as systemd 257 was seen to: its states live in <tmp>/package-timer
# ("<is-enabled> <is-active>"). Masking a running timer leaves it failed, with --now or without; a failed state stays until
# reset-failed; disable does nothing to a masked unit. Every other unit answers nothing.
PACKAGE_TIMER = r"""
import sys
args = sys.argv[1:]
open(LOG, "a").write("systemctl " + " ".join(args) + "\n")
if args[-1] == "lynis.timer":
    enabled, active = open(STATE).read().split()
    verb = args[0]
    if verb in ("is-enabled", "is-active"):
        print(enabled if verb == "is-enabled" else active)
        sys.exit(0)
    if verb == "mask":
        enabled, active = "masked", "failed" if active == "active" else active
    elif verb == "disable" and enabled != "masked":
        enabled = "disabled"
    if (verb == "stop" or verb == "disable" and "--now" in args and enabled != "masked") and active == "active":
        active = "inactive"
    if verb == "reset-failed" and active == "failed":
        active = "inactive"
    open(STATE, "w").write(enabled + " " + active)
"""


@pytest.mark.parametrize(
    ("state", "end"),
    [
        ("enabled active", "masked inactive"),
        # disabled is not masked: an upgrade or a preset may enable it again
        ("disabled inactive", "masked inactive"),
        ("enabled failed", "masked inactive"),
        ("masked failed", "masked inactive"),  # what `mask --now` on the running timer left behind
        ("masked active", "masked inactive"),
        ("masked inactive", "masked inactive"),
        ("not-found inactive", "not-found inactive"),
    ],
)
def test_lynis_leaves_the_packages_own_timer_masked_and_not_failed(tmp_path, state, end):
    v = scanner_vars(tmp_path, "lynis", lynis_min_hardening_index=60, lynis_dpkg_verify=False)
    (tmp_path / "package-timer").write_text(state)
    fake(
        Path(v["lynis_systemctl_cli"]),
        PACKAGE_TIMER.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
            "STATE", repr(str(tmp_path / "package-timer"))
        ),
    )

    def changes():
        return [
            c
            for c in calls(tmp_path)
            if c.endswith(" lynis.timer") and c.split()[1] not in ("is-enabled", "is-active")
        ]

    r = run_role(tmp_path, "lynis", "config", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not changes() and (tmp_path / "package-timer").read_text() == state
    r = run_role(tmp_path, "lynis", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "package-timer").read_text() == end
    first = changes()
    assert bool(first) == (state != end)
    r = run_role(tmp_path, "lynis", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert changes() == first


LYNIS = r"""
import sys
args = sys.argv[1:]
report = args[args.index("--report-file") + 1]
open(report, "w").write(REPORT)
"""


def _first(tmp_path, report, ok, why):
    cli = fake(tmp_path / "lynis-cli", LYNIS.replace("REPORT", repr(report)))
    v = scanner_vars(
        tmp_path, "lynis", lynis_min_hardening_index=60, lynis_dpkg_verify=False, lynis_cli=cli
    )
    return {"role": "lynis", "tasks_from": "health", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(
    ("report", "ok", "why"),
    [
        ("hardening_index=72\nsuggestion[]=SSH-7408|tune|\n", True, ""),
        ("hardening_index=55\n", False, "hardening index 55 (at least 60)"),
        (
            "hardening_index=80\nwarning[]=KRNL-5830|Reboot of system is most likely needed|\n",
            False,
            "1\nwarning(s)",
        ),
    ],
)
@first_run(_first)
def test_lynis_run_and_health(first, report, ok, why):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0, r.stdout + r.stderr  # never ran
    assert run_role(tmp_path, "lynis", "config", v).returncode == 0
    run_scan(tmp_path)
    r = run_role(tmp_path, "lynis", "health", v)
    assert (r.returncode == 0) is ok, r.stdout
    assert why.split("\n")[0] in r.stdout


def _first(tmp_path):
    cli = fake(
        tmp_path / "lynis-cli",
        LYNIS.replace("REPORT", repr("hardening_index=70\nwarning[]=X-1|w|\n")),
    )
    filed, argv = tmp_path / "filed.json", tmp_path / "argv"
    hnx = fake(
        tmp_path / "hnx",
        "import shutil, sys\n"
        f"shutil.copy(sys.argv[sys.argv.index('--params-file') + 1], {str(filed)!r})\n"
        f"open({str(argv)!r}, 'w').write(' '.join(sys.argv[1:5]))\n",
    )
    v = scanner_vars(tmp_path, "lynis", lynis_min_hardening_index=60, lynis_dpkg_verify=False, lynis_cli=cli,
                     lynis_hnx_cli=hnx, lynis_broker_socket="/run/hnx-broker/broker.sock")  # fmt: skip
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_lynis_files_the_run_through_the_broker_when_a_socket_is_set(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    assert (tmp_path / "argv").read_text() == "broker call finding.write --socket"
    filed = json.loads((tmp_path / "filed.json").read_text())
    assert "-lynis-" in filed["name"] and "Hardening index: 70" in filed["content"]
    assert "- X-1|w|" in filed["content"]


# ---------------------------------------------------------------- aide
AIDE_PATHS = [{"path": "/etc/ssh", "rule": "p+i+n+u+g+s+m+c+sha256"}]


def _first(tmp_path):
    main = tmp_path / "aide.conf"
    main.write_text("database_in=file:/var/lib/aide/aide.db\n")
    v = scanner_vars(tmp_path, "aide", aide_paths=AIDE_PATHS, aide_config_file=str(main),
                     aide_dropin=str(tmp_path / "90_homelabnext"), aide_cli=checker(tmp_path, "aide"))  # fmt: skip
    return {"role": "aide", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_aide_checks_the_drop_in_in_a_test_config_before_it_goes_live(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "90_homelabnext").read_text().splitlines()[1:] == [
        "/etc/ssh p+i+n+u+g+s+m+c+sha256"
    ]
    assert calls(tmp_path)[0] == "aide --config-check --config <staged>"
    bad = run_role(
        tmp_path, "aide", "config", {**v, "aide_paths": [{"path": "/bogus", "rule": "p"}]}
    )
    assert bad.returncode != 0
    assert "/bogus" not in (tmp_path / "90_homelabnext").read_text()
    assert sorted(p.name for p in (tmp_path / "state").iterdir()) == []  # nothing staged is left


def _first(tmp_path):
    cases = [
        {"aide_paths": paths}
        for paths in [
            [{"path": "/etc/ssh\n/ R", "rule": "p"}],
            [{"path": "/etc", "rule": "p+i\n!/"}],
            [{"path": "etc"}],
        ]
    ]
    v = scanner_vars(tmp_path, "aide", aide_paths=[], aide_config_file=str(tmp_path / "aide.conf"),
                     aide_dropin=str(tmp_path / "90_homelabnext"), aide_cli=checker(tmp_path, "aide"))  # fmt: skip
    return {
        "runner": run_cases,
        "role": "aide",
        "tasks_from": "config",
        "base_vars": v,
        # a refusal that stops working must not touch the machine: the drop-in, the check command and, per case because
        # the role's vars/ paths outrank the play's variables (as for trivy), the scripts are in tmp_path
        "overrides": [{**v, **case} for case in cases],
    }


@first_run(_first)
def test_aide_refuses_bad_paths(first):
    results, _ = first
    assert all(f and "aide: an OnCalendar schedule ending in UTC" in m for f, m in results), results


def _first(tmp_path, rc, ok):
    cli = fake(
        tmp_path / "aide-cli",
        f"import sys\nprint('changed: /etc/ssh/sshd_config')\nsys.exit({rc} if '--check' in sys.argv else 0)\n",
    )
    v = scanner_vars(tmp_path, "aide", aide_paths=AIDE_PATHS, aide_cli=cli,
                     aide_dropin=str(tmp_path / "90_homelabnext"), aide_config_file=str(tmp_path / "aide.conf"))  # fmt: skip
    (tmp_path / "aide.conf").write_text("")
    return {"role": "aide", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(("rc", "ok"), [(0, True), (4, False)])
@first_run(_first)
def test_aide_health_follows_the_checks_exit_status(first, rc, ok):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    r = run_role(tmp_path, "aide", "health", v)
    assert (r.returncode == 0) is ok and (ok or "the last check exited 4" in r.stdout)


# ---------------------------------------------------------------- rkhunter
def rk_vars(tmp_path, **kw):
    (tmp_path / "default").write_text('CRON_DAILY_RUN="true"\nAPT_AUTOGEN="false"\n')
    return scanner_vars(tmp_path, "rkhunter", rkhunter_whitelist={"ALLOWHIDDENDIR": ["/etc/.git"]},
                        rkhunter_local_config=str(tmp_path / "rkhunter-local.conf"),
                        rkhunter_default_file=str(tmp_path / "default"), **kw)  # fmt: skip


def _first(tmp_path):
    # the fake config check rejects a local file that holds "bogus"
    local = str(tmp_path / "rkhunter-local.conf")
    check = fake(
        tmp_path / "rkhunter-cli",
        f"import sys\nsys.exit(1 if 'bogus' in open({local!r}).read() else 0)\n",
    )
    v = rk_vars(tmp_path, rkhunter_cli=check)
    return {"role": "rkhunter", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_rkhunter_writes_its_settings_refreshes_after_apt_and_puts_back_a_rejected_file(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    local = (tmp_path / "rkhunter-local.conf").read_text()
    assert (
        "PKGMGR=DPKG\n" in local
        and 'WEB_CMD=""\n' in local
        and "ALLOWHIDDENDIR=/etc/.git\n" in local
    )
    assert (tmp_path / "default").read_text() == 'CRON_DAILY_RUN="false"\nAPT_AUTOGEN="true"\n'
    bad = run_role(tmp_path, "rkhunter", "config", {**v, "rkhunter_settings": {"PKGMGR": "bogus"}})
    assert bad.returncode != 0 and "the previous one is back" in bad.stdout
    assert (tmp_path / "rkhunter-local.conf").read_text() == local
    assert sorted(p.name for p in tmp_path.glob("rkhunter-local.conf*")) == ["rkhunter-local.conf"]


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "rkhunter",
        "tasks_from": "config",
        "base_vars": rk_vars(tmp_path),
        "overrides": [
            {"rkhunter_whitelist": {"ALLOWHIDDENDIR": ["relative"]}},
            {"rkhunter_whitelist": {"PKGMGR": ["/x"]}},
            {"rkhunter_settings": {"PKGMGR": "DPKG\nWEB_CMD=curl"}},
        ],
    }


@first_run(_first)
def test_rkhunter_refuses_bad_inputs(first):
    results, _ = first
    assert all(f and "rkhunter: an OnCalendar schedule" in m for f, m in results), results


def _first(tmp_path, rc, ok):
    cli = fake(
        tmp_path / "rkhunter-cli", f"import sys\nsys.exit({rc} if '--check' in sys.argv else 0)\n"
    )
    v = rk_vars(tmp_path, rkhunter_cli=cli)
    return {"role": "rkhunter", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(("rc", "ok"), [(0, True), (1, False)])
@first_run(_first)
def test_rkhunter_health_follows_the_checks_exit_status(first, rc, ok):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    assert (run_role(tmp_path, "rkhunter", "health", v).returncode == 0) is ok


# ---------------------------------------------------------------- clamav
def _first(tmp_path, rc, fresh, ok):
    import os

    share = tmp_path / "share"
    share.mkdir()
    db = tmp_path / "clamdb"
    db.mkdir()
    (db / "daily.cld").write_text("")
    if not fresh:
        os.utime(db / "daily.cld", (86400, 86400))
    out = str(tmp_path / "argv")
    cli = fake(
        tmp_path / "clamscan",
        f"import sys\nopen({out!r}, 'w').write(' '.join(sys.argv[1:]))\nsys.exit({rc})\n",
    )
    v = scanner_vars(tmp_path, "clamav", clamav_paths=[str(share), str(tmp_path / "absent")], clamav_cli=cli,
                     clamav_exclude_dirs=["^/srv/cache"], clamav_database_dir=str(db),
                     clamav_freshclam_config=str(tmp_path / "freshclam.conf"))  # fmt: skip
    return {"role": "clamav", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v, "share": share}}  # fmt: skip


@pytest.mark.parametrize(
    ("rc", "fresh", "ok"), [(0, True, True), (1, True, False), (0, False, False)]
)
@first_run(_first)
def test_clamav_scans_the_paths_that_exist_and_health_wants_fresh_signatures(first, rc, fresh, ok):
    r, tmp_path = first
    v, share = first.setup["v"], first.setup["share"]
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    argv = (tmp_path / "argv").read_text()
    assert argv.startswith("--recursive --infected --no-summary --exclude-dir=^/srv/cache --log=")
    assert argv.endswith(f" {share}")  # the absent path is left out
    assert (run_role(tmp_path, "clamav", "health", v).returncode == 0) is ok


def _first(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    db = tmp_path / "clamdb"
    db.mkdir()
    # as clamscan does: append to the --log file, one line for each hit of this run
    cli = fake(
        tmp_path / "clamscan",
        f"""import os, sys
log = next(a for a in sys.argv if a.startswith("--log="))[6:]
hit = os.path.exists({str(tmp_path / "hit")!r})
open(log, "a").write("/srv/x: Sample FOUND\\n" if hit else "\\n")
sys.exit(1 if hit else 0)
""",
    )
    v = scanner_vars(tmp_path, "clamav", clamav_paths=[str(share)], clamav_cli=cli, clamav_database_dir=str(db),
                     clamav_freshclam_config=str(tmp_path / "freshclam.conf"),
                     clamav_known_files=[{"sha256": "ab" * 32, "size": 42, "reason": "a research sample"}])  # fmt: skip
    return {"role": "clamav", "tasks_from": "config", "extra_vars": v, "setup": {"v": v, "db": db}}


@first_run(_first)
def test_clamav_report_holds_one_run_and_known_files_are_exact(first):
    r, tmp_path = first
    v, known = first.setup["v"], first.setup["db"] / "hnx-known-files.sfp"
    assert r.returncode == 0, r.stdout + r.stderr
    assert known.read_text() == "ab" * 32 + ":42:known-file-1\n"
    report = Path(v["clamav_state_dir"]) / "clamscan.log"
    (tmp_path / "hit").write_text("")
    run_scan(tmp_path)
    run_scan(tmp_path)
    assert report.read_text().count("FOUND") == 1  # two runs, one file
    (tmp_path / "hit").unlink()
    run_scan(tmp_path)
    assert "FOUND" not in report.read_text()  # the file is gone, and so is the find
    bad = run_role(
        tmp_path, "clamav", "config",
        {**v, "clamav_known_files": [{"sha256": "AB" * 32, "size": 42, "reason": "x"}]},
    )  # fmt: skip
    assert bad.returncode != 0 and "64 lower-case hexadecimal" in " ".join(bad.stdout.split())
    cleared = run_role(tmp_path, "clamav", "config", {**v, "clamav_known_files": []})
    assert cleared.returncode == 0 and not known.exists()


def _first(tmp_path):
    conf = tmp_path / "freshclam.conf"
    conf.write_text("DatabaseMirror database.clamav.net\n")
    v = scanner_vars(tmp_path, "clamav", clamav_paths=["/srv"], clamav_freshclam_config=str(conf),
                     clamav_private_mirror="clamav-mirror.example.internal")  # fmt: skip
    return {
        "role": "clamav",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"conf": conf, "v": v},
    }


@first_run(_first)
def test_clamav_uses_a_private_mirror_when_set(first):
    r, tmp_path = first
    conf = first.setup["conf"]
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PrivateMirror clamav-mirror.example.internal\n" in conf.read_text()
    bad = run_role(
        tmp_path, "clamav", "config", {**v, "clamav_private_mirror": "x\nDatabaseMirror y"}
    )
    assert bad.returncode != 0 and "clamav: an OnCalendar schedule" in bad.stdout


# ---------------------------------------------------------------- trivy
TRIVY = r"""
import json, sys
args = sys.argv[1:]
open(LOG, "a").write(" ".join(args) + "\n")
out = args[args.index("--output") + 1]
if args[0] == "rootfs" and "cyclonedx" in args:
    json.dump({"bomFormat": "CycloneDX"}, open(out, "w"))
else:
    json.dump({"Results": [{"Target": "debian", "Vulnerabilities": VULNS}, {"Target": "x"}]}, open(out, "w"))
"""


def intake_in(tmp_path):
    """The sender's two files under the test's folder: the role removes them when no collector is set,
    and a machine that has the role installed holds real, root-owned ones at the default paths."""
    return {
        "trivy_intake_script": str(tmp_path / "bin" / "trivy-intake-send"),
        "trivy_intake_config": str(tmp_path / "etc" / "trivy-intake.conf"),
    }


def _first(tmp_path, vulns, ok):
    cli = fake(
        tmp_path / "trivy-cli",
        TRIVY.replace("LOG", repr(str(tmp_path / "trivy.log"))).replace("VULNS", repr(vulns)),
    )
    v = scanner_vars(tmp_path, "trivy", trivy_severity="HIGH", trivy_cli=cli, trivy_skip_db_update=True,
                     trivy_scan_containers=False)  # fmt: skip
    v.update(intake_in(tmp_path))
    return {"role": "trivy", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@pytest.mark.parametrize(
    ("vulns", "ok"), [([], True), ([{"VulnerabilityID": "CVE-2026-0001-FAKE"}], False)]
)
@first_run(_first)
def test_trivy_scans_the_root_filesystem_and_writes_an_sbom(first, vulns, ok):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    runs = (tmp_path / "trivy.log").read_text().splitlines()
    assert runs[0].startswith(
        "rootfs --quiet --severity HIGH,CRITICAL --skip-db-update --timeout 30m --scanners vuln --format json"
    )
    assert runs[0].endswith(
        " --skip-dirs /proc,/sys,/dev,/run,/var/lib/docker,/var/lib/containers,/var/lib/containerd /"
    )
    # the SBOM run carries the same database options as the scan (offline guests, mirrors)
    assert runs[1] == (
        "rootfs --quiet --severity HIGH,CRITICAL --skip-db-update --timeout 30m --format cyclonedx --output "
        f"{tmp_path / 'state' / 'sbom.cdx.json'} "
        "--skip-dirs /proc,/sys,/dev,/run,/var/lib/docker,/var/lib/containers,/var/lib/containerd /"
    )
    assert (tmp_path / "state" / "sbom.cdx.json").exists()
    h = run_role(tmp_path, "trivy", "health", v)
    assert (h.returncode == 0) is ok, h.stdout
    if not ok:
        assert "1 finding(s) (at most 0):" in h.stdout and "CVE-2026-0001-FAKE" in h.stdout


def _first_mirror(tmp_path):
    cli = fake(
        tmp_path / "trivy-cli",
        TRIVY.replace("LOG", repr(str(tmp_path / "trivy.log"))).replace("VULNS", "[]"),
    )
    v = scanner_vars(tmp_path, "trivy", trivy_severity="HIGH", trivy_cli=cli,
                     trivy_db_repository="mirror.example/trivy-db", trivy_scan_containers=False)  # fmt: skip
    v.update(intake_in(tmp_path))
    return {"role": "trivy", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first_mirror)
def test_trivy_mirror_reaches_both_the_scan_and_the_sbom(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    run_scan(tmp_path)
    runs = (tmp_path / "trivy.log").read_text().splitlines()
    assert "--db-repository mirror.example/trivy-db" in runs[0]
    assert "--db-repository mirror.example/trivy-db" in runs[1]
    assert "--format cyclonedx" in runs[1]


def _first(tmp_path):
    v = scanner_vars(tmp_path, "trivy", trivy_severity="HIGH")
    return {
        "runner": run_cases,
        "role": "trivy",
        "tasks_from": "config",
        "base_vars": v,
        # the role's vars/ paths outrank the play's variables but not a case's: a refusal that stops working must not
        # write to the machine's own scripts
        "overrides": [
            {**v, **over}
            for over in (
                {"trivy_severity": "high"},
                {"trivy_version": "0.60"},
                # pinned only: an empty version (the repository's newest) is refused for every profile
                {"trivy_version": ""},
                {"trivy_db_repository": "mirror db"},
                {"trivy_release_url": "http://mirror.example.internal/trivy"},
                # a version moved without its sums, and a sum that is not one
                {"trivy_version": "0.78.0"},
                {"trivy_checksums": {"x86_64": "abc", "aarch64": "0" * 64}},
            )
        ],
    }


@first_run(_first)
def test_trivy_refuses_bad_inputs(first):
    results, _ = first
    assert all(f and "trivy: an OnCalendar schedule" in m for f, m in results), results


@pytest.mark.static
def test_trivy_installs_the_pinned_version_and_holds_it():
    import re

    import yaml

    role = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "trivy"
    tasks = yaml.safe_load((role / "tasks" / "main.yml").read_text(encoding="utf-8"))
    install = yaml.safe_load((role / "tasks" / "install.yml").read_text(encoding="utf-8"))
    (block,) = [t["block"] for t in install if "block" in t]
    (fetch,) = [t["ansible.builtin.get_url"] for t in block if "ansible.builtin.get_url" in t]
    assert fetch["checksum"] == "sha256:{{ trivy_checksums[trivy_architecture] }}"
    (apt,) = [t["ansible.builtin.apt"] for t in block if "ansible.builtin.apt" in t]
    assert apt["deb"] == fetch["dest"] and apt["allow_change_held_packages"] is True
    holds = [
        t["ansible.builtin.dpkg_selections"]
        for t in tasks
        if "ansible.builtin.dpkg_selections" in t
    ]
    assert holds == [{"name": "trivy", "selection": "hold"}]
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", defaults["trivy_version"])
    assert defaults["trivy_checksums_release"] == defaults["trivy_version"]
    spec = yaml.safe_load((role / "meta" / "argument_specs.yml").read_text(encoding="utf-8"))
    options = spec["argument_specs"]["main"]["options"]
    for name in (
        "trivy_version",
        "trivy_release_url",
        "trivy_checksums_release",
        "trivy_checksums",
    ):
        assert options[name]["default"] == defaults[name], name


# ---------------------------------------------------------------- auditd
def auditd_vars(tmp_path, **kw):
    (tmp_path / "auditd.conf").write_text(
        "max_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n"
    )
    d = {
        "auditd_rule_groups": ["identity", "privilege", "sshd", "modules", "time"],
        "auditd_rules_file": str(tmp_path / "50-homelabnext.rules"),
        "auditd_conf_file": str(tmp_path / "auditd.conf"),
        "auditd_augenrules_cli": logging_fake(tmp_path, "augenrules", "No change\n"),
        "auditd_systemctl_cli": logging_fake(tmp_path, "systemctl"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    v = auditd_vars(tmp_path)
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_auditd_writes_the_keyed_rules_loads_them_and_rotates_the_log(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    rules = (tmp_path / "50-homelabnext.rules").read_text()
    for key in ("identity", "privilege", "sshd", "modules", "time"):
        assert f"-k hnx-{key}\n" in rules
    assert "-w /usr/bin/sudo -p x -k hnx-privilege" in rules
    assert "-S init_module,finit_module,delete_module -k hnx-modules" in rules
    conf = (tmp_path / "auditd.conf").read_text()
    assert "max_log_file = 50\n" in conf and "num_logs = 5\n" in conf
    assert calls(tmp_path) == [
        "augenrules --check",
        "augenrules --load",
        "systemctl kill --signal=SIGHUP auditd",
    ]
    assert run_role(tmp_path, "auditd", "config", v).returncode == 0
    assert calls(tmp_path)[3:] == ["augenrules --check"]  # unchanged: nothing loaded or signalled
    only = run_role(tmp_path, "auditd", "config", {**v, "auditd_rule_groups": ["time"]})
    assert (
        only.returncode == 0
        and "hnx-identity" not in (tmp_path / "50-homelabnext.rules").read_text()
    )


def _first(tmp_path):
    v = auditd_vars(tmp_path)
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_auditd_reloads_rules_augenrules_says_are_stale(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    stale = logging_fake(
        tmp_path, "augenrules", "/usr/sbin/augenrules: Rules have changed and should be updated\n"
    )
    assert (
        run_role(tmp_path, "auditd", "config", {**v, "auditd_augenrules_cli": stale}).returncode
        == 0
    )
    assert calls(tmp_path)[-1] == "augenrules --load"


def _first(tmp_path):
    v = auditd_vars(tmp_path, auditd_rule_groups=["time", "commands"])
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_auditd_commands_group_records_only_roots_commands_in_login_sessions(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    execs = [
        line
        for line in (tmp_path / "50-homelabnext.rules").read_text().splitlines()
        if "execve" in line and not line.startswith("#")
    ]
    # one rule, and never the login user's own programs
    assert execs == [
        "-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=-1 -k privileged_exec"
    ]


def test_auditd_command_lines_are_masked_in_the_row_but_not_in_the_raw_archive():
    """What the `commands` group collects passes the log pipeline's mask before process_activity
    stores it. The raw archive keeps the event unmasked: that is why the group is opt-in."""
    args = ["tool", "--password", "synthetic-value-1", "--verbose"]
    record = {"audit": {"exe": "/usr/bin/tool", "key": "privileged_exec",
                        "execve": {f"a{i}": a for i, a in enumerate(args)}}}  # fmt: skip
    probe = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT / 'modules/vector/roles/vector/files')!r})\n"
        "from datetime import UTC, datetime\n"
        "from hnx_modules.vector import ocsf\n"
        "data = json.load(sys.stdin)\n"
        "event = {'timestamp': '2026-01-01T00:00:00.000+0000', 'data': data,\n"
        "         'full_log': ' '.join(data['audit']['execve'].values())}\n"
        "rows = ocsf.map_event(event, 'siem', 'agent-stream', datetime.now(UTC))\n"
        "print(json.dumps(rows))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", probe], input=json.dumps(record), capture_output=True, text=True
    )
    assert out.returncode == 0, out.stderr
    rows = dict(json.loads(out.stdout))
    masked = "tool --password [REDACTED] --verbose"
    assert rows["process_activity"]["process_cmd_line"] == masked
    assert "synthetic-value-1" in json.dumps(rows["raw_archive"])


def _first(tmp_path):
    base = "-w /etc/localtime -p wa -k hnx-time\n"
    rule = "-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F key=privileged_exec\n"
    cases = [
        {"auditd_auditctl_cli": fake(tmp_path / f"auditctl-{i}",
                                     f"import sys\nprint('enabled 1\\n' if sys.argv[1] == '-s' else {loaded!r}, end='')\n")}
        for i, loaded in enumerate([base + rule, base])
    ]  # fmt: skip
    v = auditd_vars(tmp_path, auditd_rule_groups=["time", "commands"])
    return {"runner": run_cases, "role": "auditd", "tasks_from": "health", "base_vars": v,
            "overrides": cases}  # fmt: skip


@first_run(_first)
def test_auditd_health_looks_for_the_commands_key(first):
    results, _ = first
    assert [not f for f, _ in results] == [True, False], results
    assert "no rule is loaded for privileged_exec" in results[1][1]


def _first(tmp_path):
    v = auditd_vars(tmp_path, auditd_rule_groups=["log_tamper"])
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_auditd_log_tamper_group_leaves_the_log_writers_out_before_it_records(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    lines = [
        line
        for line in (tmp_path / "50-homelabnext.rules").read_text().splitlines()
        if line.startswith("-")
    ]
    never = [i for i, line in enumerate(lines) if line.startswith("-a never,exit")]
    keyed = [i for i, line in enumerate(lines) if line.endswith("-k log_tamper")]
    assert len(never) == 4 and len(keyed) == 5 and max(never) < min(keyed)
    # one exe field to a rule: the kernel refuses a second
    assert all(line.count("-F exe") <= 1 for line in lines)
    assert "-F path=/root/.bash_history -F exe!=/usr/bin/bash" in lines[-1]


def _first(tmp_path):
    bad = ["/no/such/folder/.bash_history", "relative/.bash_history", "~/.bash_history"]
    v = auditd_vars(tmp_path, auditd_rule_groups=["log_tamper"])
    return {"runner": run_cases, "role": "auditd", "tasks_from": "validate", "base_vars": v,
            "overrides": [{"auditd_log_tamper_history_files": [b]} for b in bad]}  # fmt: skip


@first_run(_first)
def test_auditd_refuses_a_history_path_the_kernel_would_refuse(first):
    results, _ = first
    assert [bool(f) for f, _ in results] == [True, True, True], results


def _first(tmp_path):
    v = auditd_vars(tmp_path, auditd_rule_groups=["persistence"])
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_auditd_persistence_group_is_file_watches_only(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    lines = [
        line
        for line in (tmp_path / "50-homelabnext.rules").read_text().splitlines()
        if line.startswith("-")
    ]
    # no syscall rule, so nothing records a program start
    assert all(re.fullmatch(r"-w /\S+ -p wa -k (cron|systemd_persistence)", x) for x in lines)
    assert "-w /etc/cron.d -p wa -k cron" in lines
    assert "-w /etc/systemd/system -p wa -k systemd_persistence" in lines


def _first(tmp_path):
    cron = "-w /etc/cron.d -p wa -k cron\n"
    units = "-w /etc/systemd/system -p wa -k systemd_persistence\n"
    cases = [
        {"auditd_auditctl_cli": fake(tmp_path / f"auditctl-{i}",
                                     f"import sys\nprint('enabled 1\\n' if sys.argv[1] == '-s' else {loaded!r}, end='')\n")}
        for i, loaded in enumerate([cron + units, cron])
    ]  # fmt: skip
    v = auditd_vars(tmp_path, auditd_rule_groups=["persistence"])
    return {"runner": run_cases, "role": "auditd", "tasks_from": "health", "base_vars": v,
            "overrides": cases}  # fmt: skip


@first_run(_first)
def test_auditd_health_wants_both_keys_of_the_persistence_group(first):
    results, _ = first
    assert [not f for f, _ in results] == [True, False], results
    assert "no rule is loaded for systemd_persistence" in results[1][1]


def _first(tmp_path):
    there = [tmp_path / "lib" / "security", tmp_path / "pam.d"]
    for folder in there:
        folder.mkdir(parents=True)
    plain = tmp_path / "a-file"
    plain.write_text("")
    # one folder whose parent is missing too: the kernel would refuse its watch
    others = [tmp_path / "other-arch" / "security", plain]
    v = auditd_vars(
        tmp_path,
        auditd_rule_groups=["auth_binaries"],
        auditd_auth_binary_folders=[
            {"path": str(p), "key": "auth_config" if p == there[1] else "auth_binaries"}
            for p in [there[0], *others, there[1]]
        ],
    )
    return {"role": "auditd", "tasks_from": "config", "extra_vars": v, "setup": {"v": v, "there": there}}  # fmt: skip


@first_run(_first)
def test_auditd_auth_binaries_group_watches_only_the_folders_that_are_there(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    rules = tmp_path / "50-homelabnext.rules"
    lines = [line for line in rules.read_text().splitlines() if line.startswith("-")]
    modules, config = first.setup["there"]
    assert lines == [
        "-w /usr/sbin/sshd -p wa -k auth_binaries",
        f"-w {modules} -p wa -k auth_binaries",
        f"-w {config} -p wa -k auth_config",
    ]
    # the look at the folders happens in a check run too: it finds nothing to change
    again = run_role(tmp_path, "auditd", "config", first.setup["v"], check=True)
    assert again.returncode == 0, again.stdout + again.stderr
    assert re.search(r"changed=0\s", again.stdout), again.stdout


@pytest.mark.static
def test_auditd_auth_binaries_folders_cover_the_architectures_and_the_group_is_opt_in():
    import yaml

    role = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "auditd"
    fixed = yaml.safe_load((role / "vars" / "main.yml").read_text(encoding="utf-8"))
    assert {f["path"]: f["key"] for f in fixed["auditd_auth_binary_folders"]} == {
        "/usr/lib/x86_64-linux-gnu/security": "auth_binaries",
        "/usr/lib/aarch64-linux-gnu/security": "auth_binaries",
        "/usr/lib/security": "auth_binaries",
        "/usr/lib64/security": "auth_binaries",
        "/usr/lib/openssh": "auth_binaries",
        "/etc/pam.d": "auth_config",
    }
    assert "auth_binaries" in fixed["auditd_known_groups"]
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert "auth_binaries" not in defaults["auditd_rule_groups"]


def _first(tmp_path):
    programs = "-w /usr/sbin/sshd -p wa -k auth_binaries\n"
    config = "-w /etc/pam.d -p wa -k auth_config\n"
    cases = [
        {"auditd_auditctl_cli": fake(tmp_path / f"auditctl-{i}",
                                     f"import sys\nprint('enabled 1\\n' if sys.argv[1] == '-s' else {loaded!r}, end='')\n")}
        for i, loaded in enumerate([programs + config, programs])
    ]  # fmt: skip
    v = auditd_vars(tmp_path, auditd_rule_groups=["auth_binaries"])
    return {"runner": run_cases, "role": "auditd", "tasks_from": "health", "base_vars": v,
            "overrides": cases}  # fmt: skip


@first_run(_first)
def test_auditd_health_wants_both_keys_of_the_auth_binaries_group(first):
    results, _ = first
    assert [not f for f, _ in results] == [True, False], results
    assert "no rule is loaded for auth_config" in results[1][1]


AUDIT_STATES = [
    ("-w /etc/passwd -p wa -k hnx-identity\n-a always,exit -S adjtimex -F key=hnx-time\n", "enabled 1\n", True),
    ("-w /etc/passwd -p wa -k hnx-identity\n", "enabled 1\n", False),
    ("-w /etc/passwd -p wa -k hnx-identity\n-a always,exit -F key=hnx-time\n", "enabled 0\n", False),
]  # fmt: skip


def _first(tmp_path):
    cases = [
        {"auditd_auditctl_cli": fake(tmp_path / f"auditctl-{i}",
                                     f"import sys\nprint({status!r} if sys.argv[1] == '-s' else {loaded!r}, end='')\n")}
        for i, (loaded, status, _) in enumerate(AUDIT_STATES)
    ]  # fmt: skip
    v = auditd_vars(tmp_path, auditd_rule_groups=["identity", "time"])
    return {
        "runner": run_cases,
        "role": "auditd",
        "tasks_from": "health",
        "base_vars": v,
        "overrides": cases,
    }


@first_run(_first)
def test_auditd_health(first):
    results, _ = first
    assert [not f for f, _ in results] == [ok for _, _, ok in AUDIT_STATES], results


def _first(tmp_path):
    return {
        "runner": run_cases,
        "role": "auditd",
        "tasks_from": "config",
        "base_vars": auditd_vars(tmp_path),
        "overrides": [
            {"auditd_rule_groups": []},
            {"auditd_rule_groups": ["network"]},
            {"auditd_num_logs": 0},
        ],
    }


@first_run(_first)
def test_auditd_refuses_bad_inputs(first):
    results, _ = first
    assert all(f and "auditd: rule groups among" in m for f, m in results), results


# ---------------------------------------------------------------- needrestart
NEEDRESTART = r"""
import sys
open(LOG, "a").write("needrestart " + " ".join(sys.argv[1:]) + "\n")
sys.stdout.write(open(OUT).read())
"""
BATCH = (
    "NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.1.0-25-amd64\nNEEDRESTART-KEXP: 6.1.0-25-amd64\n"
    "NEEDRESTART-KSTA: 1\n"
)


def nr_setup(tmp_path, **kw):
    log = str(tmp_path / "calls.log")
    out = tmp_path / "nr.out"
    out.write_text(BATCH)
    mail = fake(
        tmp_path / "sendmail",
        f"import sys\nopen({str(tmp_path / 'mail.log')!r}, 'a').write(sys.stdin.read() + '\\0')\n",
    )
    d = {
        "needrestart_notify": "mail",
        "needrestart_notify_test_on_change": False,  # test_alert_channel_test.py covers the deploy-time test
        "needrestart_cli": fake(
            tmp_path / "needrestart",
            NEEDRESTART.replace("LOG", repr(log)).replace("OUT", repr(str(out))),
        ),
        "needrestart_sendmail_cli": mail,
        "needrestart_perl_cli": checker(tmp_path, "perl"),
        "needrestart_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "needrestart_dropin": str(tmp_path / "50-homelabnext.conf"),
        "needrestart_aliases_file": str(tmp_path / "aliases"),
        "needrestart_unit_dir": str(tmp_path / "units"),
        "needrestart_state_dir": str(tmp_path / "state"),
        "needrestart_script": str(tmp_path / "bin" / "needrestart-check"),
        **last_run_vars(tmp_path, "needrestart"),
    }
    (tmp_path / "units").mkdir(exist_ok=True)
    d.update(kw)
    return d, out


def nr_check(tmp_path):
    import subprocess
    import sys

    return subprocess.run(
        [sys.executable, str(tmp_path / "bin" / "needrestart-check")],
        capture_output=True,
        text=True,
    )


def mails(tmp_path):
    p = tmp_path / "mail.log"
    return [m for m in p.read_text().split("\0") if m] if p.exists() else []


def _first(tmp_path):
    v, out = nr_setup(tmp_path)
    return {"role": "needrestart", "tasks_from": "config", "extra_vars": v,
            "setup": {"v": v, "out": out}}  # fmt: skip


@first_run(_first)
def test_needrestart_is_list_only_and_alerts_only_when_the_set_changes(first):
    import os

    r, tmp_path = first
    v, out = first.setup["v"], first.setup["out"]
    assert r.returncode == 0, r.stdout + r.stderr
    conf = (tmp_path / "50-homelabnext.conf").read_text()
    assert "$nrconf{restart} = 'l';" in conf and "$nrconf{kernelhints} = 1;" in conf
    assert "perl -c <staged>" in calls(tmp_path)
    timer = (tmp_path / "units" / "hnx-needrestart.timer").read_text()
    assert "OnCalendar=*-*-* 07:40:00 UTC\n" in timer and "OnBootSec" not in timer
    service = (tmp_path / "units" / "hnx-needrestart.service").read_text()
    assert "After=apt-daily-upgrade.service" in service
    assert "ExecStart=/usr/local/libexec/homelabnext/needrestart-check\n" in service
    assert nr_check(tmp_path).returncode == 0 and mails(tmp_path) == []  # nothing needs a restart
    state = tmp_path / "state" / "state.json"
    assert oct(state.stat().st_mode & 0o777) == "0o600"
    out.write_text(BATCH + "NEEDRESTART-SVC: ssh.service\nNEEDRESTART-SVC: cron.service\n")
    assert nr_check(tmp_path).returncode == 0
    (first,) = mails(tmp_path)
    assert first.startswith("To: root\nSubject: ") and "restart-required: 2 service(s)" in first
    assert "- cron.service\n- ssh.service" in first and "nothing was restarted" in first
    assert nr_check(tmp_path).returncode == 0 and len(mails(tmp_path)) == 1  # unchanged: silent
    out.write_text(BATCH)
    assert nr_check(tmp_path).returncode == 0
    assert "nothing needs a restart now" in mails(tmp_path)[-1] and len(mails(tmp_path)) == 2
    assert nr_check(tmp_path).returncode == 0 and len(mails(tmp_path)) == 2
    # it only ever ran `needrestart -b` (batch, list only) and restarted nothing itself
    nr_calls = [c for c in calls(tmp_path) if c.startswith("needrestart")]
    assert nr_calls and set(nr_calls) == {"needrestart -b"}
    assert not [c for c in calls(tmp_path) if "restart" in c.split()[1:2]]
    assert run_role(tmp_path, "needrestart", "health", v).returncode == 0
    os.utime(state, (86400, 86400))
    assert run_role(tmp_path, "needrestart", "health", v).returncode != 0


def _first(tmp_path):
    v, out = nr_setup(tmp_path)
    return {
        "role": "needrestart",
        "tasks_from": "config",
        "extra_vars": v,
        "setup": {"v": v, "out": out},
    }


@first_run(_first)
def test_needrestart_leaves_a_pending_kernel_to_patching_unless_asked(first):
    r, tmp_path = first
    v = first.setup["v"]
    out = first.setup["out"]
    assert r.returncode == 0, r.stdout + r.stderr
    out.write_text(BATCH.replace("KSTA: 1", "KSTA: 3").replace("KEXP: 6.1.0-25", "KEXP: 6.1.0-26"))
    assert (
        nr_check(tmp_path).returncode == 0 and mails(tmp_path) == []
    )  # unattended-upgrades mails reboots
    doc = json.loads((tmp_path / "state" / "state.json").read_text())
    assert doc["kernel"]["reboot_pending"] is True and doc["kernel"]["expected"] == "6.1.0-26-amd64"
    assert (
        run_role(
            tmp_path, "needrestart", "config", {**v, "needrestart_alert_kernel": True}
        ).returncode
        == 0
    )
    assert nr_check(tmp_path).returncode == 0
    assert "reboot into kernel 6.1.0-26-amd64" in mails(tmp_path)[0]


@first_run(_first)
def test_needrestart_reboot_check_is_installed_only_when_asked_and_removed_when_not(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    script = tmp_path / "bin" / "needrestart-reboot-check"
    units = tmp_path / "units"
    v = {**v, "needrestart_reboot_script": str(script)}
    assert not script.exists() and not (units / "hnx-needrestart-reboot.timer").exists()  # off
    on = {**v, "needrestart_alert_reboot": True}
    assert run_role(tmp_path, "needrestart", "config", on).returncode == 0
    assert oct(script.stat().st_mode & 0o777) == "0o700"
    timer = (units / "hnx-needrestart-reboot.timer").read_text()
    assert "OnCalendar=*-*-* *:17:00 UTC\n" in timer and "OnBootSec" not in timer
    service = (units / "hnx-needrestart-reboot.service").read_text()
    assert "ExecStart=/usr/local/libexec/homelabnext/needrestart-reboot-check\n" in service
    assert "--job timer:needrestart/reboot" in service
    assert 'MODE = "mail"' in script.read_text()
    assert "systemctl enable --now hnx-needrestart-reboot.timer" in calls(tmp_path)
    off = {**v, "needrestart_alert_reboot": False}
    assert run_role(tmp_path, "needrestart", "config", off).returncode == 0
    assert not script.exists() and not (units / "hnx-needrestart-reboot.timer").exists()
    assert not (units / "hnx-needrestart-reboot.service").exists()
    assert "systemctl disable --now hnx-needrestart-reboot.timer" in calls(tmp_path)


@first_run(_first)
def test_needrestart_reboot_check_refuses_to_be_installed_with_no_channel(first):
    _r, tmp_path = first
    v = {**first.setup["v"], "needrestart_notify": "none", "needrestart_alert_reboot": True}
    res = run_role(tmp_path, "needrestart", "config", v)
    assert res.returncode != 0 and "told to nobody" in res.stdout + res.stderr


def _auto_notify(tmp, aliases, mode):
    v, _ = nr_setup(tmp, needrestart_notify="auto")
    if aliases is not None:
        (tmp / "aliases").write_text(aliases)
    return {"role": "needrestart", "tasks_from": "config", "extra_vars": v}


@pytest.mark.parametrize(
    ("aliases", "mode"),
    [("root: ops@example.org\n", "mail"), ("postmaster: root\n", "none"), (None, "none")],
)
@first_run(_auto_notify)
def test_needrestart_auto_mails_only_where_root_mail_is_forwarded(first, aliases, mode):
    r, tmp_path = first
    out = tmp_path / "nr.out"
    assert r.returncode == 0, r.stdout
    assert f'MODE = "{mode}"' in (tmp_path / "bin" / "needrestart-check").read_text()
    out.write_text(BATCH + "NEEDRESTART-SVC: ssh.service\n")
    assert nr_check(tmp_path).returncode == 0
    assert len(mails(tmp_path)) == (1 if mode == "mail" else 0)


def test_needrestart_posts_to_the_notify_endpoint_and_retries_a_failed_alert(tmp_path):
    import http.server
    import threading

    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            got.append((self.path, dict(self.headers), body))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)  # no-raw-endpoint: allow test server
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    reg = tmp_path / "registry.yml"
    reg.write_text(
        f"services:\n  notify:\n    host: 127.0.0.1\n    port: {srv.server_port}\n    scheme: http\n"
    )
    v, out = nr_setup(
        tmp_path,
        needrestart_notify="notify",
        needrestart_notify_priority=4,
        hnx_registry_file=str(reg),
    )
    try:
        assert run_role(tmp_path, "needrestart", "config", v).returncode == 0
        out.write_text(BATCH + "NEEDRESTART-SVC: ssh.service\n")
        srv.shutdown()
        srv.server_close()
        failed = nr_check(tmp_path)
        assert failed.returncode == 2 and "alert not sent" in failed.stderr  # owed, not lost
        srv2 = http.server.HTTPServer(
            ("127.0.0.1", srv.server_port), H
        )  # no-raw-endpoint: allow test server
        threading.Thread(
            target=srv2.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        assert nr_check(tmp_path).returncode == 0
        assert nr_check(tmp_path).returncode == 0  # unchanged now: silent
        out.write_text(BATCH)  # nothing waits any more
        assert nr_check(tmp_path).returncode == 0
        srv2.shutdown()
        srv2.server_close()
    finally:
        srv.server_close()
    (path, headers, body) = got[0]
    assert len(got) == 2 and path == "/homelabnext-restarts"
    assert got[1][1]["Priority"] == "2" and "nothing needs a restart" in got[1][1]["Title"]
    assert headers["Priority"] == "4" and headers["Tags"] == "homelabnext,restart-required"
    assert "restart-required: 1 service(s)" in headers["Title"] and "- ssh.service" in body
    assert "Authorization" not in headers


def _first(tmp_path):
    v, _ = nr_setup(tmp_path)
    cases = [{"needrestart_notify": "slack"}, {"needrestart_notify_topic": "a/b"}, {"needrestart_notify_priority": 9},
             {"needrestart_notify_auth_ref": "tk_fake"}, {"needrestart_schedule": "daily"}]  # fmt: skip
    return {
        "runner": run_cases,
        "role": "needrestart",
        "tasks_from": "config",
        "base_vars": v,
        "overrides": cases,
        "setup": {"v": v},
    }


@first_run(_first)
def test_needrestart_refuses_bad_inputs_and_a_token_over_plain_http(first):
    results, tmp_path = first
    v = first.setup["v"]
    # an unknown channel is refused by the argument spec's choices, the rest by validate.yml
    assert results[0][0] and "needrestart_notify must be one of" in results[0][1]
    want = "needrestart: notify is auto, none, notify or mail"
    assert all(f and want in m for f, m in results[1:]), results
    reg = tmp_path / "registry.yml"
    reg.write_text(
        "services:\n  notify:\n    host: ntfy-01.example.internal\n    port: 80\n    scheme: http\n"
    )
    plain = {
        **v,
        "needrestart_notify": "notify",
        "needrestart_notify_auth_ref": "secret:notify/token-fake",
        "hnx_registry_file": str(reg),
    }
    r = run_role(
        tmp_path, "needrestart", "config", plain, {"HNX_SECRET_NOTIFY_TOKEN_FAKE": "tk-fake"}
    )
    assert r.returncode != 0 and "a token would go over plain http" in r.stdout


def test_needrestart_refuses_a_token_for_a_platform_row_that_is_plain_http(tmp_path):
    """A registry row carries ``protocol: http`` and ``tls: none``, not ``scheme``: the lookup used
    to render ``https://<host id>:80`` for it, so the token guard never saw http and the post died
    on a TLS handshake.  Now the row is http, and the guard fails the deploy before anything is
    written; the same row with ``tls: internal`` is https and passes."""
    v, _ = nr_setup(tmp_path)
    reg = tmp_path / "registry.yml"
    row = "{capability: notify, host: notify-01, protocol: http, port: 80, tls: %s}"
    head = (
        "lab: {name: demo, domain: example.internal, svc_label: svc, owner: platform-team}\n"
        "zones: {mgmt: {cidr: 192.0.2.0/26}}\n"
        "hosts:\n  notify-01: {address: 192.0.2.30, zone: mgmt}\n"
        "services:\n  notify: "
    )
    plain = {
        **v,
        "needrestart_notify": "notify",
        "needrestart_notify_auth_ref": "secret:notify/token-fake",
        "needrestart_notify_auth_file": str(tmp_path / "token" / "auth"),
        "hnx_registry_file": str(reg),
    }
    env = {"HNX_SECRET_NOTIFY_TOKEN_FAKE": "tk-fake"}
    reg.write_text(head + row % "none" + "\n")
    r = run_role(tmp_path, "needrestart", "config", plain, env)
    assert r.returncode != 0 and "a token would go over plain http" in r.stdout
    import re
    from urllib.parse import urlsplit

    shown = re.findall(r"notify endpoint ([a-z]+://\S+) is not http", r.stdout)
    assert len(set(shown)) == 1, r.stdout
    url = urlsplit(shown[0])
    assert (url.scheme, url.hostname, url.port) == ("http", "notify.svc.example.internal", 80)
    reg.write_text(head + row % "internal" + "\n")
    r = run_role(tmp_path, "needrestart", "config", plain, env)
    assert r.returncode == 0, r.stdout + r.stderr


def _plain_notify(tmp_path, ref="secret:notify/token-fake", **extra):
    """A platform-shape registry whose notify row is plain http, and the role vars to use it."""
    v, _ = nr_setup(tmp_path)
    reg = tmp_path / "registry.yml"
    reg.write_text(
        "lab: {name: demo, domain: example.internal, svc_label: svc, owner: platform-team}\n"
        "zones: {mgmt: {cidr: 192.0.2.0/26}}\n"
        "hosts:\n  notify-01: {address: 192.0.2.30, zone: mgmt}\n"
        "services:\n  notify: "
        "{capability: notify, host: notify-01, protocol: http, port: 80, tls: none}\n"
    )
    token = tmp_path / "token" / "auth"
    return {
        **v,
        "needrestart_notify": "notify",
        "needrestart_notify_auth_ref": ref,
        "needrestart_notify_auth_file": str(token),
        "hnx_registry_file": str(reg),
        **extra,
    }, token


def test_needrestart_plain_http_opt_in_sends_the_token_to_the_http_endpoint(tmp_path):
    """Default: a token for a plain-http notify row is refused (the test above).  With
    ``needrestart_notify_allow_plain_http`` the run passes, says the token goes in clear, writes the
    token file owner-only and renders the http endpoint into the check script."""
    from urllib.parse import urlsplit

    env = {"HNX_SECRET_NOTIFY_TOKEN_FAKE": "tk-fake"}
    v, token = _plain_notify(tmp_path)
    assert run_role(tmp_path, "needrestart", "config", v, env).returncode != 0
    v, token = _plain_notify(tmp_path, needrestart_notify_allow_plain_http=True)
    r = run_role(tmp_path, "needrestart", "config", v, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "the publish token goes in clear" in r.stdout
    assert token.read_text() == "tk-fake\n" and (token.stat().st_mode & 0o777) == 0o600
    import re

    script = Path(v["needrestart_script"]).read_text()
    (shown,) = re.findall(r'^NOTIFY_URL = "([^"]+)"', script, re.M)
    url = urlsplit(shown)
    assert (url.scheme, url.hostname, url.port) == ("http", "notify.svc.example.internal", 80)


def _first_needrestart_plain_http_opt_in_without_a_token_is_a_no_op(tmp_path):
    env = {}
    v, token = _plain_notify(tmp_path, ref="", needrestart_notify_allow_plain_http=True)
    return {
        "role": "needrestart",
        "tasks_from": "config",
        "extra_vars": v,
        "env": env,
        "setup": {"token": token},
    }


@first_run(_first_needrestart_plain_http_opt_in_without_a_token_is_a_no_op)
def test_needrestart_plain_http_opt_in_without_a_token_is_a_no_op(first):
    """No token, nothing travels in clear: no warning, no token file, same as the default."""
    r, _ = first
    token = first.setup["token"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert "goes in clear" not in r.stdout and not token.exists()


# ---------------------------------------------------------------- lynis: package integrity sweep
DPKG = r"""
import os, sys
args = sys.argv[1:]
if args == ["--verify"]:
    sys.stdout.write(open(OUT).read())
elif args[0] == "-S":
    pkg = {"/usr/bin/sudo": "sudo", "/usr/lib/libfoo.so.1": "libfoo1", "/opt/vendor/agent": "vendor-agent"}
    if args[1] in pkg:
        print(f"{pkg[args[1]]}: {args[1]}")
    else:
        sys.exit(1)
"""
VERIFY_DIRTY = (
    "??5??????   /usr/bin/sudo\n"  # digest mismatch: a finding
    "missing     /usr/lib/libfoo.so.1\n"  # missing: a finding
    "??5?????? c /etc/ssh/sshd_config\n"  # conffile: left out by default
    "??5??????   /opt/vendor/agent\n"  # accepted by package
)


def sweep_setup(tmp_path, verify_out, **kw):
    cfg = tmp_path / "dpkg.cfg.d"
    cfg.mkdir(exist_ok=True)
    (cfg / "excludes").write_text(
        "path-exclude=/usr/share/doc/*\npath-include=/usr/share/doc/*/copyright\n"
    )
    out = tmp_path / "verify.out"
    out.write_text(verify_out)
    mail = fake(
        tmp_path / "sendmail",
        f"import sys\nopen({str(tmp_path / 'mail.log')!r}, 'a').write(sys.stdin.read() + '\\0')\n",
    )
    v = scanner_vars(
        tmp_path, "lynis", lynis_min_hardening_index=60,
        lynis_cli=fake(tmp_path / "lynis-cli", LYNIS.replace("REPORT", repr("hardening_index=70\n"))),
        lynis_dpkg_cli=fake(tmp_path / "dpkg", DPKG.replace("OUT", repr(str(out)))),
        lynis_verify_script=str(tmp_path / "bin" / "verify"), lynis_notify="mail", lynis_notify_test_on_change=False, lynis_sendmail_cli=mail,
        lynis_dpkg_verify_allow=[{"package": "vendor-agent", "reason": "the vendor patches its own binary in place"}],
        lynis_dpkg_cfg_files=[str(tmp_path / "dpkg.cfg.d")],
        **kw,
    )  # fmt: skip
    return v, out


def run_sweep(tmp_path):
    import subprocess
    import sys

    return subprocess.run(
        [sys.executable, str(tmp_path / "bin" / "verify")], capture_output=True, text=True
    )


def _first(tmp_path):
    v, out = sweep_setup(tmp_path, VERIFY_DIRTY)
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v, "setup": {"v": v, "out": out}}


@first_run(_first)
def test_dpkg_verify_flags_digest_mismatches_and_missing_files_but_not_conffiles(first):
    r, tmp_path = first
    v = first.setup["v"]
    out = first.setup["out"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (
        "ExecStart=/usr/local/libexec/homelabnext/lynis-dpkg-verify"
        in (tmp_path / "units" / "hnx-lynis.service").read_text()
    )
    run_scan(tmp_path)
    assert run_sweep(tmp_path).returncode == 0
    result = tmp_path / "state" / "dpkg-verify.json"
    assert oct(result.stat().st_mode & 0o777) == "0o600"
    doc = json.loads(result.read_text())
    assert doc["findings"] == [
        {"path": "/usr/bin/sudo", "problem": "digest", "package": "sudo"},
        {"path": "/usr/lib/libfoo.so.1", "problem": "missing", "package": "libfoo1"},
    ]
    assert doc["accepted"][0]["path"] == "/opt/vendor/agent" and doc["conffiles_skipped"] == 1
    (mail,) = [m for m in (tmp_path / "mail.log").read_text().split("\0") if m]
    assert (
        "package integrity: 2 file(s) differ" in mail and "- digest: /usr/bin/sudo (sudo)" in mail
    )
    r = run_role(tmp_path, "lynis", "health", v)
    assert r.returncode != 0 and "package integrity: 2 finding(s)" in r.stdout
    assert run_sweep(tmp_path).returncode == 0  # unchanged: no second alert
    assert len([m for m in (tmp_path / "mail.log").read_text().split("\0") if m]) == 1
    out.write_text("")  # clean again: one more alert, then health passes with the count
    assert run_sweep(tmp_path).returncode == 0
    mails = [m for m in (tmp_path / "mail.log").read_text().split("\0") if m]
    assert len(mails) == 2 and "clean again" in mails[1]
    ok = run_role(tmp_path, "lynis", "health", v, verbose=True)
    assert (
        ok.returncode == 0
        and "package integrity: 0 findings, 0 accepted, 0 conffile(s) skipped" in ok.stdout
    )


def _first(tmp_path):
    v, _ = sweep_setup(tmp_path, VERIFY_DIRTY, lynis_dpkg_verify_include_conffiles=True)
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_dpkg_verify_reports_conffiles_when_asked(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert run_sweep(tmp_path).returncode == 0
    doc = json.loads((tmp_path / "state" / "dpkg-verify.json").read_text())
    assert (
        "/etc/ssh/sshd_config" in [f["path"] for f in doc["findings"]]
        and doc["conffiles_skipped"] == 0
    )


def _first(tmp_path):
    clean = ".M.......   /usr/bin/env\nmissing     /usr/share/doc/x/README.gz\n"
    v, _ = sweep_setup(tmp_path, clean)  # a mode difference; a doc file dpkg never unpacked
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_dpkg_verify_clean_host_and_bad_allow_entries(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert run_sweep(tmp_path).returncode == 0
    assert json.loads((tmp_path / "state" / "dpkg-verify.json").read_text())["findings"] == []
    assert not (tmp_path / "mail.log").exists()  # nothing changed from the empty set: silent
    cases = [{"lynis_dpkg_verify_allow": [{"path": "/usr/bin/*"}]},
             {"lynis_dpkg_verify_allow": [{"reason": "no target"}]},
             {"lynis_notify": "pager"}]  # fmt: skip
    results = run_cases(tmp_path, "lynis", "config", v, cases)
    assert all(f for f, _ in results), results


def _first(tmp_path):
    v, _ = sweep_setup(tmp_path, "missing     /usr/share/doc/sudo/copyright\n")  # path-include
    return {"role": "lynis", "tasks_from": "config", "extra_vars": v}


@first_run(_first)
def test_dpkg_verify_still_reports_a_missing_file_dpkg_was_told_to_keep(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert run_sweep(tmp_path).returncode == 0
    doc = json.loads((tmp_path / "state" / "dpkg-verify.json").read_text())
    assert [f["path"] for f in doc["findings"]] == ["/usr/share/doc/sudo/copyright"]


# ---------------------------------------------------------------- lynis and clamav: health that can fail
# One config run and one batched health run cover every state: the states are made with the
# generated scan and sweep scripts (plain Python), copied aside, and each copy is the state
# directory of one health case (run_cases).
LYNIS_STEERED = """
import os, sys
d = {tmp!r}
args = sys.argv[1:]
if not os.path.exists(d + "/skip-report"):
    open(args[args.index("--report-file") + 1], "w").write("hardening_index=70\\n")
sys.exit(int(open(d + "/rc").read()))
"""


def test_lynis_health_fails_on_every_stale_or_failed_audit_state(tmp_path):
    import os

    tmp = str(tmp_path)
    (tmp_path / "rc").write_text("0")
    v, _ = sweep_setup(tmp_path, "")
    filed = tmp_path / "filed.json"
    v["lynis_cli"] = fake(tmp_path / "lynis-cli", LYNIS_STEERED.format(tmp=tmp))
    v["lynis_hnx_cli"] = fake(
        tmp_path / "hnx",
        "import shutil, sys\n"
        f"shutil.copy(sys.argv[sys.argv.index('--params-file') + 1], {str(filed)!r})\n",
    )
    v["lynis_broker_socket"] = "/run/hnx-broker/broker.sock"
    assert run_role(tmp_path, "lynis", "config", v).returncode == 0
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    snaps: list[tuple[str, str]] = []  # (state copy, what its health run must say; "" = pass)

    def snap(name, says):
        shutil.copytree(state, tmp_path / name)
        snaps.append((str(tmp_path / name), says))

    # a good-looking report, but the scanner reported an error
    (tmp_path / "rc").write_text("1")
    run_scan(tmp_path)
    assert (state / "last-run").read_text().strip() == "1"
    snap("rc1", "the last audit exited 1")
    # a clean run, and its sweep
    (tmp_path / "rc").write_text("0")
    run_scan(tmp_path)
    assert run_sweep(tmp_path).returncode == 0
    snap("ok", "")
    last = (state / "last-run").stat().st_mtime
    # a leftover report: older than the run by more than the run's allowed duration
    os.utime(state / "report.dat", (last - 7200, last - 7200))
    snap("oldreport", "report.dat is missing or older")
    os.utime(state / "report.dat", (last, last))
    # a sweep result left by an earlier run
    os.utime(state / "dpkg-verify.json", (last - 60, last - 60))
    snap("oldsweep", "dpkg-verify.json is missing or older")
    # the sweep never wrote one: a clean failure, not a traceback
    (state / "dpkg-verify.json").unlink()
    snap("nosweep", "dpkg-verify.json is missing or older")
    # the broker filing name is one the example findings lanes accept
    import re

    name = json.loads(filed.read_text())["name"]
    root = Path(__file__).resolve().parents[2] / "examples" / "broker"
    for manifest in ("manifest.yml", "manifest.production.yml"):
        lanes = yaml.safe_load((root / manifest).read_text())["lanes"]
        (lane,) = [x for x in lanes if x["name"] == "findings"]
        assert re.fullmatch(lane["filename_pattern"], name), (manifest, name)
    # a scan that fails before writing a report never leaves an earlier report in place
    (state / "report.dat").write_text("hardening_index=99\n")
    (tmp_path / "rc").write_text("1")
    (tmp_path / "skip-report").write_text("")
    run_scan(tmp_path)
    assert not (state / "report.dat").exists()
    snap("noreport", "the last audit exited 1")
    cases = [{"lynis_state_dir": d} for d, _ in snaps]
    results = run_cases(tmp_path, "lynis", "health", v, cases)
    for (d, says), (failed, msg) in zip(snaps, results, strict=True):
        name = Path(d).name
        assert failed == bool(says), (name, msg)
        assert says in msg.replace("\n", " "), (name, msg)


def test_clamav_clearing_the_private_mirror_removes_the_line_and_restarts_freshclam(tmp_path):
    import subprocess

    from rolerun import _invocation

    conf = tmp_path / "freshclam.conf"
    conf.write_text("DatabaseMirror database.clamav.net\n")
    v = scanner_vars(tmp_path, "clamav", clamav_paths=["/srv"], clamav_freshclam_config=str(conf),
                     clamav_private_mirror="clamav-mirror.example.internal")  # fmt: skip
    cmd, env = _invocation(tmp_path, "clamav", "config", {})
    snap = {
        "ansible.builtin.shell": f"cp {conf} {conf}.{{n}}; cp -f {tmp_path}/calls.log {tmp_path}/calls.{{n}}"
    }
    tasks = []
    for n, over in enumerate(({}, {}, {"clamav_private_mirror": ""}), 1):
        tasks += [
            {
                "ansible.builtin.include_role": {"name": "clamav", "tasks_from": "config"},
                # task vars: the role's vars/main.yml (clamav_script) outranks play vars
                "vars": {**v, **over},
            },
            {"ansible.builtin.meta": "flush_handlers"},
            {"ansible.builtin.shell": snap["ansible.builtin.shell"].format(n=n)},
        ]
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": v,
            "tasks": tasks,
        }
    ]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    restart = "systemctl restart clamav-freshclam"

    def restarts(n):
        return (tmp_path / f"calls.{n}").read_text().splitlines().count(restart)

    assert (
        "PrivateMirror clamav-mirror.example.internal\n"
        in (tmp_path / "freshclam.conf.1").read_text()
    )
    assert restarts(1) == 1
    assert restarts(2) == 1  # unchanged: no restart
    cleared = (tmp_path / "freshclam.conf.3").read_text()
    assert "PrivateMirror" not in cleared and "DatabaseMirror" in cleared
    assert restarts(3) == 2


@pytest.mark.static
def test_clamav_config_reads_the_guest_file_not_the_controller():
    # controller == guest in the harness, so pin the structure: the guest stat is registered
    # before the lineinfile and gates it, and the controller-side `is file` test is gone.
    src = (ROOT / "ansible" / "roles" / "clamav" / "tasks" / "config.yml").read_text()
    assert "ansible.builtin.stat" in src and "register: clamav_freshclam_stat" in src
    assert src.index("ansible.builtin.stat") < src.index("ansible.builtin.lineinfile")
    assert "clamav_freshclam_stat.stat.exists" in src
    assert " is file" not in src
