# SPDX-License-Identifier: Apache-2.0
"""Role ``honeypot`` (modules/honeypot), run on localhost: a systemd older than 257 is refused."""

from __future__ import annotations

import ipaddress
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "honeypot" / "roles" / "honeypot"


@pytest.mark.parametrize(("version", "ok"), [(257, True), (256, False)])
def test_an_older_systemd_is_refused(tmp_path, version, ok):
    """It would ignore ``PrivatePIDs=`` with a warning only.  Through ``main``, before anything
    is read or written."""
    systemctl = fake(tmp_path / "systemctl", f'print("systemd {version} ({version}.1)")\n')
    v = {
        "honeypot_logical_id": "honeypot",
        "honeypot_lake_catalog": "cat",
        "honeypot_bind": str(ipaddress.IPv4Address(0xC0000232)),  # a documentation block
        "honeypot_systemctl_cli": systemctl,
        "honeypot_data_root": str(tmp_path / "data"),
        "honeypot_config_dir": str(tmp_path / "etc"),
    }
    r = run_role(tmp_path, str(ROLE), "systemd" if ok else "main", v)
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert ok or "systemd 257 or later" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "data").exists() and not (tmp_path / "etc").exists()


@pytest.mark.static
def test_readiness_asks_for_the_systemd_version_too():
    assert "include_tasks: systemd.yml" in (ROLE / "tasks" / "readiness.yml").read_text()


@pytest.mark.parametrize("hook", ["readiness", "upgrade"])
def test_a_runtime_release_without_the_password_reader_is_refused_before_the_converge(hook):
    """The script passes the lake client a reader for its login; an older client refuses that."""
    (block,) = yaml.safe_load((ROLE / "tasks" / f"{hook}.yml").read_text())
    (code,) = [
        t["ansible.builtin.command"]["argv"][3]
        for t in block["block"]
        if "make_clients" in str(t.get("ansible.builtin.command"))
    ]
    older = (
        "import sys, types; m = types.ModuleType('homelabnext.conform.adapters.lake'); "
        "m.make_clients = lambda *, domain, credential=None: None; sys.modules[m.__name__] = m; "
    )

    def probe(program):
        return subprocess.run([sys.executable, "-c", program], capture_output=True).returncode

    assert probe(code) == 0
    assert probe(older + code) != 0
