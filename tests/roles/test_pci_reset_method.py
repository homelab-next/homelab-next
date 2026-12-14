# SPDX-License-Identifier: Apache-2.0
"""The role ``pci_reset_method`` (control pci-reset-method) and its sysfs-only check.

Everything runs against a fake sysfs tree (device directories with the cached ``vendor``, ``device``
and ``reset_method`` files, and a ``config`` file that must never be opened) and fake commands
(``udevadm``, ``lspci``, ``setpci``).  Nothing here reads real hardware.

* the rule matches by vendor and device id: a device at ANY address is matched, and no PCI address
  appears in the rule;
* udev is told to reload its rules and nothing else (never ``trigger``);
* the check opens only the three cached files per device (proved with an audit hook), starts no
  process, and a class with no device on the host is red;
* a device reporting another method is red; a second apply changes nothing.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from rolerun import calls, fake, last_run_vars, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/pci_reset_method/files/hnx-pci-reset-check.py"

ROLE = pytest.mark.requires_tool("ansible-playbook")

DEVICES = [{"vendor": "0x1234", "device": "0xabcd", "method": "bus"}]


def _dev(sysfs: Path, addr: str, vendor: str, device: str, method: str | None) -> Path:
    d = sysfs / addr
    d.mkdir(parents=True, exist_ok=True)
    (d / "vendor").write_text(vendor + "\n")
    (d / "device").write_text(device + "\n")
    (d / "config").write_text("PCI CONFIG SPACE: reading this is what crashes a host\n")
    if method is not None:
        (d / "reset_method").write_text(method + "\n")
    return d


def _cfg(tmp_path: Path, devices=None) -> Path:
    cfg = tmp_path / "cfg.json"
    (tmp_path / "text").mkdir(exist_ok=True)
    (tmp_path / "sys").mkdir(exist_ok=True)
    cfg.write_text(
        json.dumps(
            {
                "sysfs_dir": str(tmp_path / "sys"),
                "devices": devices or DEVICES,
                "textfile_dir": str(tmp_path / "text"),
            }
        )
    )
    return cfg


def _check(cfg: Path, *extra: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(cfg), *extra], capture_output=True, text=True
    )


def _metrics(tmp_path: Path) -> str:
    return (tmp_path / "text" / "pci_reset_method.prom").read_text()


# ------------------------------------------------------------------ the check (the script)


def test_check_green_for_a_device_at_any_address(tmp_path):
    cfg = _cfg(tmp_path)
    _dev(
        tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus"
    )  # an address no rule ever named
    _dev(tmp_path / "sys", "0000:00:1f.0", "0x8086", "0x1111", "flr bus")  # another device, ignored
    r = _check(cfg, "--check")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _check(cfg).returncode == 0
    m = _metrics(tmp_path)
    assert 'hnx_pci_reset_method_ok{vendor="0x1234",device="0xabcd"} 1' in m
    assert 'hnx_pci_reset_method_devices{vendor="0x1234",device="0xabcd"} 1' in m


def test_the_same_class_at_a_different_address_is_still_matched(tmp_path):
    cfg = _cfg(tmp_path)
    d = _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    assert _check(cfg, "--check").returncode == 0
    d.rename(tmp_path / "sys" / "0000:a0:00.0")  # the card moved to another slot
    assert _check(cfg, "--check").returncode == 0


def test_check_red_when_a_device_reports_the_wrong_method(tmp_path):
    cfg = _cfg(tmp_path)
    _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    _dev(tmp_path / "sys", "0000:80:00.0", "0x1234", "0xabcd", "flr bus")
    r = _check(cfg, "--check")
    assert r.returncode == 1 and "0000:80:00.0" in r.stdout and "'flr bus'" in r.stdout
    _check(cfg)
    assert 'hnx_pci_reset_method_ok{vendor="0x1234",device="0xabcd"} 0' in _metrics(tmp_path)


def test_check_red_when_the_device_has_no_reset_method_file(tmp_path):
    cfg = _cfg(tmp_path)
    _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", None)
    r = _check(cfg, "--check")
    assert r.returncode == 1 and "nothing" in r.stdout


def test_zero_matching_devices_is_red(tmp_path):
    cfg = _cfg(tmp_path)
    _dev(tmp_path / "sys", "0000:00:1f.0", "0x8086", "0x1111", "flr")
    r = _check(cfg, "--check")
    assert r.returncode == 1 and "no device on this host" in r.stdout
    _check(cfg)
    m = _metrics(tmp_path)
    assert 'hnx_pci_reset_method_ok{vendor="0x1234",device="0xabcd"} 0' in m
    assert 'hnx_pci_reset_method_devices{vendor="0x1234",device="0xabcd"} 0' in m


def test_check_exits_2_on_a_missing_configuration(tmp_path):
    assert _check(tmp_path / "nope.json").returncode == 2


def test_the_check_opens_only_the_cached_files_and_starts_no_process(tmp_path):
    """LL-601: reading the config space of some GPUs has crashed hosts.  Run the real script under an
    audit hook that records every file opened and every process started."""
    cfg = _cfg(tmp_path)
    _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    _dev(tmp_path / "sys", "0000:00:1f.0", "0x8086", "0x1111", "flr")
    log = tmp_path / "audit.log"
    runner = textwrap.dedent(
        f"""
        import runpy, sys
        events = []
        def hook(event, args):
            if event == "open":
                events.append("open " + str(args[0]))
            elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn"):
                events.append(event)
        sys.addaudithook(hook)
        sys.argv = [{str(SCRIPT)!r}, "--config", {str(cfg)!r}]
        try:
            runpy.run_path({str(SCRIPT)!r}, run_name="__main__")
        except SystemExit:
            pass
        open({str(log)!r}, "w", encoding="utf-8").write("\\n".join(events))
        """
    )
    # the log is written by the hook-free tail above, after the hook recorded the run
    subprocess.run([sys.executable, "-c", runner], check=True, capture_output=True)
    events = log.read_text().splitlines()
    sysfs = str(tmp_path / "sys")
    opened = [
        e.removeprefix("open ")
        for e in events
        if e.startswith("open ") and e.removeprefix("open ").startswith(sysfs)
    ]
    assert opened, events
    assert {os.path.basename(p) for p in opened} <= {"vendor", "device", "reset_method"}, opened
    assert not [e for e in events if not e.startswith("open ")], events  # no process of any kind


# ------------------------------------------------------------------ the role


def _lab(tmp_path: Path, **kw) -> dict:
    for d in ("bin", "sys", "rules.d", "units"):
        (tmp_path / d).mkdir(exist_ok=True)
    for name in ("udevadm", "lspci", "setpci"):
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
        "pci_reset_method_devices": DEVICES,
        "pci_reset_method_sysfs_dir": str(tmp_path / "sys"),
        "pci_reset_method_rules_dir": str(tmp_path / "rules.d"),
        "pci_reset_method_udevadm_cli": str(tmp_path / "bin" / "udevadm"),
        "pci_reset_method_textfile_dir": str(tmp_path / "text"),
        "pci_reset_method_conf_dir": str(tmp_path / "etc"),
        "pci_reset_method_libexec_dir": str(tmp_path / "libexec"),
        "pci_reset_method_systemd_dir": str(tmp_path / "units"),
        "pci_reset_method_systemctl_cli": str(tmp_path / "bin" / "systemctl"),
        **last_run_vars(tmp_path, "pci_reset_method"),
    }
    return {**base, **kw}


def _apply(tmp_path, tasks_from="config", **kw):
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    return run_role(tmp_path, "pci_reset_method", tasks_from, _lab(tmp_path, **kw), env=env)


RULE = "rules.d/90-hnx-pci-reset-method.rules"


@ROLE
def test_config_writes_a_rule_by_vendor_and_device_never_an_address_and_only_reloads_udev(tmp_path):
    _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    r = _apply(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    rule = (tmp_path / RULE).read_text()
    body = [ln for ln in rule.splitlines() if not ln.startswith("#")]
    assert body == [
        'SUBSYSTEM=="pci", ACTION=="add|change", ATTR{vendor}=="0x1234", ATTR{device}=="0xabcd", ATTR{reset_method}="bus"'
    ]
    assert not re.search(
        r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9]|KERNEL==", rule
    )  # no address match
    assert calls(tmp_path) == [
        "udevadm control --reload"
    ]  # a reload, never a trigger; no lspci, no setpci
    assert (
        'hnx_pci_reset_method_ok{vendor="0x1234",device="0xabcd"} 1'
        in (tmp_path / "text/pci_reset_method.prom").read_text()
    )


@ROLE
def test_a_second_apply_changes_nothing_and_does_not_reload_again(tmp_path):
    _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    assert _apply(tmp_path).returncode == 0
    r2 = _apply(tmp_path)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "changed=0" in r2.stdout, r2.stdout
    assert calls(tmp_path) == ["udevadm control --reload"]


@ROLE
def test_uppercase_ids_are_written_lowercase_and_several_classes_are_ordered(tmp_path):
    devs = [
        {"vendor": "0x1234", "device": "0xABCD", "method": "bus"},
        {"vendor": "0x5678", "device": "0x0001", "method": "flr"},
    ]
    r = _apply(tmp_path, pci_reset_method_devices=devs)
    assert r.returncode == 0, r.stdout + r.stderr
    rule = (tmp_path / RULE).read_text()
    assert 'ATTR{device}=="0xabcd"' in rule and "0xABCD" not in rule
    assert rule.index("0x1234") < rule.index("0x5678")


@ROLE
@pytest.mark.parametrize(
    "bad",
    [
        {"pci_reset_method_devices": []},
        {
            "pci_reset_method_devices": [
                {"vendor": "0000:43:00.0", "device": "0xabcd", "method": "bus"}
            ]
        },
        {"pci_reset_method_devices": [{"vendor": "1234", "device": "0xabcd", "method": "bus"}]},
        {"pci_reset_method_devices": [{"vendor": '0x1234"', "device": "0xabcd", "method": "bus"}]},
        {
            "pci_reset_method_devices": [
                {"vendor": "0x1234", "device": "0xabcd", "method": 'bus"\nRUN+="/bin/true'}
            ]
        },
        {
            "pci_reset_method_devices": [
                {"vendor": "0x1234", "device": "0xabcd", "method": "reboot"}
            ]
        },
        {
            "pci_reset_method_devices": [
                *DEVICES,
                {"vendor": "0x1234", "device": "0xABCD", "method": "flr"},
            ]
        },
        {"pci_reset_method_interval": "*:*\nExecStart=/bin/false"},
    ],
    ids=[
        "empty",
        "address",
        "no-0x",
        "quote",
        "injection",
        "unknown-method",
        "duplicate-class",
        "calendar",
    ],
)
def test_validate_refuses_an_address_or_anything_that_could_add_a_rule(tmp_path, bad):
    r = _apply(tmp_path, **bad)
    assert r.returncode != 0
    assert list((tmp_path / "rules.d").iterdir()) == []
    assert calls(tmp_path) == []


@ROLE
def test_health_green_then_red_on_a_wrong_method_and_on_no_device(tmp_path):
    d = _dev(tmp_path / "sys", "0000:7f:00.0", "0x1234", "0xabcd", "bus")
    assert _apply(tmp_path).returncode == 0
    assert _apply(tmp_path, "health").returncode == 0
    (d / "reset_method").write_text("flr bus\n")
    r = _apply(tmp_path, "health")
    assert r.returncode != 0 and "expected" in r.stdout + r.stderr
    (d / "reset_method").write_text("bus\n")
    assert _apply(tmp_path, "health").returncode == 0
    d.rename(tmp_path / "sys" / "0000:7f:00.0.gone")
    (tmp_path / "sys" / "0000:7f:00.0.gone" / "vendor").write_text("0x9999\n")
    r = _apply(tmp_path, "health")
    assert r.returncode != 0 and "no device on this host" in r.stdout + r.stderr
    assert calls(tmp_path) == ["udevadm control --reload"]
