# SPDX-License-Identifier: Apache-2.0
"""The threat-intel provider's indicator job, its role tasks run on localhost against fakes: off, it
writes nothing; on, it installs the script, the settings (no secret), the root-only credentials and
the units."""

from __future__ import annotations

import grp
import os
import pwd
import stat
import sys
from pathlib import Path

from rolerun import fake, run_role

from tests.modules.threat_intel_module import MID, ROLE_DIR, var

USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
KEY = "a1" * 20  # 40 letters and digits, built here
LOGIN = "q7" * 12
ENV = {
    f"HNX_SECRET_{MID.upper()}_INDICATOR_KEY": KEY,
    f"HNX_SECRET_{MID.upper()}_LAKE_PASSWORD": LOGIN,
}


def run(tmp_path: Path, **over):
    v = {
        "enabled": True,
        "manage_accounts": False,
        "intel_url": "https://threat-intel.example.com",
        "lake_domain": "lake.example.com",
        "lake_query_id": "query-core",  # the example registry's name for the query service
        "lake_warehouse": "s3://example-warehouse",
        "user": USER,
        "group": GROUP,
        "owner": USER,
        "root_group": GROUP,
        "python": sys.executable,
        "bin_dir": str(tmp_path / "bin"),
        "config_dir": str(tmp_path / "etc"),
        "state_dir": str(tmp_path / "state"),
        "unit_dir": str(tmp_path / "units"),
        "last_run_dir": str(tmp_path / "lastrun"),
        "last_run_group": GROUP,
        "last_run_writer": str(tmp_path / "bin" / "hnx-last-run"),
    }
    v.update(over)
    for d in ("units", "fakebin"):
        (tmp_path / d).mkdir(exist_ok=True)
    fake(tmp_path / "fakebin" / "systemctl", "import sys\nsys.exit(0)\n")
    return run_role(
        tmp_path,
        str(ROLE_DIR),
        "indicators",
        {var(f"indicators_{k}"): x for k, x in v.items()},
        env={**ENV, "PATH": f"{tmp_path / 'fakebin'}:{os.environ['PATH']}"},
    )


def test_off_nothing_is_written(tmp_path):
    r = run(tmp_path, enabled=False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "etc").exists() and not list((tmp_path / "units").iterdir())


def test_on_it_installs_the_job_and_no_secret_is_world_readable(tmp_path):
    r = run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert KEY not in r.stdout and LOGIN not in r.stdout
    assert (tmp_path / "bin" / f"hnx-{MID}-indicators").stat().st_mode & stat.S_IXUSR
    assert (tmp_path / "etc" / "schemas" / "indicators.v1.json").is_file()
    credentials = tmp_path / "etc" / "credentials.env"
    assert stat.S_IMODE(credentials.stat().st_mode) == 0o600
    assert KEY in credentials.read_text() and LOGIN in credentials.read_text()
    for path in [tmp_path / "etc" / "settings.env", *(tmp_path / "units").iterdir()]:
        text = path.read_text()
        assert KEY not in text and LOGIN not in text, path.name
    assert sorted(p.suffix for p in (tmp_path / "units").iterdir()) == [".service", ".timer"]
