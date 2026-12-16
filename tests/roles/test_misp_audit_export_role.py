# SPDX-License-Identifier: Apache-2.0
"""Role ``misp``, hook ``audit_export`` (modules/misp/roles/misp), run on localhost against fakes (CI is
unprivileged): off by default it writes nothing; on it installs the exporter, the 0640 output file in
the agent's group, the rotation rule, the service and the timer, a second run is ``changed=0``, a
turned-off export disables its timer, and a malformed setting is refused before anything is written."""

from __future__ import annotations

import grp
import os
import sys
from pathlib import Path

import pytest
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "misp" / "roles" / "misp")
GROUP = grp.getgrgid(os.getgid()).gr_name
USER_NAME = os.environ.get("USER") or "root"


def pv(tmp_path: Path, **kw) -> dict:
    v = {
        "misp_dir": str(tmp_path / "compose"),
        "misp_start": False,
        "misp_owner": USER_NAME,
        "misp_group": GROUP,
        "misp_audit_export_enabled": True,
        "misp_audit_export_group": GROUP,
        "misp_audit_export_output": str(tmp_path / "log" / "hnx" / "audit.json"),
        "misp_audit_export_state": str(tmp_path / "var" / "hnx" / "state.json"),
        "misp_audit_export_unit_dir": str(tmp_path / "units"),
        "misp_audit_export_bin_dir": str(tmp_path / "bin"),
        "misp_audit_export_logrotate_dir": str(tmp_path / "logrotate"),
        "misp_audit_export_textfile_dir": str(tmp_path / "textfile"),
        "misp_audit_export_textfile_owner": USER_NAME,
        "misp_audit_export_last_run_dir": str(tmp_path / "lastrun"),
        "misp_audit_export_last_run_group": GROUP,
        "misp_audit_export_last_run_writer": str(tmp_path / "bin" / "hnx-last-run"),
    }
    v.update(kw)
    return v


def run(tmp_path, over=None, active=True):
    for d in ("units", "logrotate"):
        (tmp_path / d).mkdir(exist_ok=True)
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    fake(bindir / "systemctl", "import sys\nsys.exit(0)\n")
    return run_role(
        tmp_path, ROLE, "audit_export", pv(tmp_path, **(over or {})),
        env={"PATH": f"{bindir}:{os.environ['PATH']}"},
    )  # fmt: skip


def test_off_by_default_nothing_is_written(tmp_path):
    r = run(tmp_path, {"misp_audit_export_enabled": False})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "bin").exists() and not (tmp_path / "log").exists()
    assert list((tmp_path / "units").iterdir()) == []


def test_on_it_installs_the_exporter_the_output_the_rotation_and_the_units(tmp_path):
    r = run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    exporter = tmp_path / "bin" / "hnx-misp-audit-export"
    assert oct(exporter.stat().st_mode & 0o777) == "0o755"
    assert (
        exporter.read_text()
        == (ROOT / "modules/misp/roles/misp/files/hnx_misp_audit_export.py").read_text()
    )
    out = tmp_path / "log" / "hnx" / "audit.json"
    assert oct(out.stat().st_mode & 0o777) == "0o640" and out.read_text() == ""
    assert oct(out.parent.stat().st_mode & 0o777) == "0o750"
    assert oct((tmp_path / "var" / "hnx").stat().st_mode & 0o777) == "0o700"
    svc = (tmp_path / "units" / "hnx-misp-audit-export.service").read_text()
    exec_line = next(x for x in svc.splitlines() if x.startswith("ExecStart="))
    assert exec_line.startswith(
        f"ExecStart=/usr/local/libexec/homelabnext/hnx-misp-audit-export --compose-file {tmp_path}/compose/docker-compose.yml "
    )
    assert (
        f"--state {tmp_path}/var/hnx/state.json --out {out} --batch-rows 2000 --max-rows 100000"
        in exec_line
    )
    for pair in (
        "add:Attribute",
        "add:GalaxyCluster",
        "add:GalaxyClusterRelation",
        "soft_delete:Attribute:0",
    ):
        assert f'"--bulk={pair}"' in exec_line
    assert (
        "--backfill" not in exec_line
        and f"--textfile {tmp_path}/textfile/hnx_misp_audit_export.prom" in exec_line
    )
    assert (
        "timer:misp/hnx-misp-audit-export" in svc and "MYSQL" not in svc and "PASSWORD" not in svc
    )
    assert (
        "OnCalendar=*-*-* *:0/10:00 UTC"
        in (tmp_path / "units" / "hnx-misp-audit-export.timer").read_text()
    )
    rot = (tmp_path / "logrotate" / "hnx-misp-audit").read_text()
    assert f"create 0640 {USER_NAME} {GROUP}" in rot and "copytruncate" not in rot.replace(
        "no copytruncate", ""
    )


def test_the_bulk_list_the_backfill_and_no_metrics_are_the_sites(tmp_path):
    r = run(
        tmp_path,
        {
            "misp_audit_export_bulk": [],
            "misp_audit_export_backfill": True,
            "misp_audit_export_textfile_dir": "",
        },
    )
    assert r.returncode == 0, r.stdout + r.stderr
    exec_line = next(
        x
        for x in (tmp_path / "units" / "hnx-misp-audit-export.service").read_text().splitlines()
        if x.startswith("ExecStart=")
    )
    assert (
        "--bulk" not in exec_line
        and exec_line.endswith("--backfill")
        and "--textfile" not in exec_line
    )


def test_a_second_run_changes_nothing_and_never_touches_the_output(tmp_path):
    run(tmp_path)
    out = tmp_path / "log" / "hnx" / "audit.json"
    out.write_text('{"misp_id":1}\n')
    before = out.stat().st_mtime_ns
    again = run(tmp_path)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert out.read_text() == '{"misp_id":1}\n' and out.stat().st_mtime_ns == before


@pytest.mark.parametrize(
    "over",
    [
        {"misp_audit_export_output": "relative/audit.json"},
        {"misp_audit_export_output": "/var/../etc/passwd"},
        {"misp_audit_export_state": "/x"},
        {"misp_audit_export_state": "OUT"},  # replaced below: the same file as the output
        {"misp_audit_export_group": "Bad Group"},
        {"misp_audit_export_batch_rows": 0},
        {"misp_audit_export_batch_rows": 20001},
        {"misp_audit_export_max_rows": 0},
        {"misp_audit_export_bulk": "add:Attribute"},
        {"misp_audit_export_bulk": ["add"]},
        {"misp_audit_export_bulk": ['add:Attribute" --evil']},
        {"misp_audit_export_bulk": ["add:Attribute:x"]},
        {"misp_audit_export_oncalendar": "daily; rm"},
        {"misp_audit_export_logrotate_max_size": "big"},
    ],
)
def test_a_malformed_setting_is_refused_and_nothing_is_written(tmp_path, over):
    over = {
        k: (str(tmp_path / "log" / "hnx" / "audit.json") if v == "OUT" else v)
        for k, v in over.items()
    }
    r = run(tmp_path, over)
    assert r.returncode != 0 and "audit-log export" in r.stdout + r.stderr
    assert not (tmp_path / "bin").exists() and list((tmp_path / "units").iterdir()) == []


def test_turned_off_again_it_disables_the_timer_and_keeps_the_files(tmp_path):
    run(tmp_path)
    log = tmp_path / "systemctl.log"
    bindir = tmp_path / "fakebin"
    fake(
        bindir / "systemctl",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n",
    )
    r = run_role(tmp_path, ROLE, "audit_export", pv(tmp_path, misp_audit_export_enabled=False),
                 env={"PATH": f"{bindir}:{os.environ['PATH']}"})  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert "disable --now hnx-misp-audit-export.timer" in log.read_text()
    assert (tmp_path / "log" / "hnx" / "audit.json").exists() and (
        tmp_path / "bin" / "hnx-misp-audit-export"
    ).exists()
    assert sys.executable  # the fake runs under the test's interpreter
