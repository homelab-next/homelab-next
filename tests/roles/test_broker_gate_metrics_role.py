# SPDX-License-Identifier: Apache-2.0
"""The broker role's gate metrics timer: off unless asked, one file and nothing else to write, the
trail and nothing else to read, and gone without a trace when it is switched off."""

import stat

import pytest
import yaml
from rolerun import last_run_vars, run_role
from test_control_plane_roles import (
    BROKER,
    ROLES,
    _directives,
    _here_registry,
    _manifest,
    _me,
    _refusals,
    _render,
)

from homelabnext.broker.cli import _parser

pytestmark = pytest.mark.requires_tool("ansible-playbook")
UNITS = {"hnx-broker-gate-metrics.service", "hnx-broker-gate-metrics.timer"}
TEXTFILES = "/var/lib/homelabnext-textfile"


def test_the_service_sees_the_trail_and_may_write_its_own_page_alone(tmp_path):
    files = _render(tmp_path, "broker", {**BROKER, "broker_gate_metrics_dir": TEXTFILES})
    unit = _directives(files["hnx-broker-gate-metrics.service"])
    page = f"{TEXTFILES}/hnx_broker_gate.prom"
    assert unit["User"] == ["hnx-broker"]
    assert unit["TemporaryFileSystem"] == ["/var/lib/hnx-broker:ro"]
    assert unit["BindReadOnlyPaths"] == ["/var/lib/hnx-broker/state/audit"]
    assert (unit["ProtectSystem"], unit["ReadWritePaths"]) == (["strict"], [page])
    hidden = unit["InaccessiblePaths"][0].split()
    for path in ("/etc/hnx-broker", "/srv/agents", "/run/hnx-broker", "/run/hnx-broker-handlers",
                 "/etc/hnx-broker-relay", "/var/lib/hnx-broker-relay", "/var/backups/hnx-broker",
                 "/var/lib/hnx-broker-remote"):  # fmt: skip
        assert f"-{path}" in hidden
    # the broker runs as the same user: its /proc entry would lead around every line above
    assert (unit["PrivatePIDs"], unit["ProtectProc"]) == (["yes"], ["invisible"])
    assert unit["PrivateNetwork"] == ["yes"] and unit["CapabilityBoundingSet"] == [""]
    assert "EnvironmentFile" not in unit  # no secret of the broker's
    argv = unit["ExecStart"][0].split()
    args = _parser().parse_args(argv[2:])  # the command line is one the release takes
    assert (args.gate_cmd, args.out) == ("metrics", page)
    assert args.audit == unit["BindReadOnlyPaths"][0]
    timer = _directives(files["hnx-broker-gate-metrics.timer"])
    assert timer["OnCalendar"] == ["*-*-* *:2/5:00 UTC"]
    assert not {"OnBootSec", "OnUnitActiveSec"} & set(timer)


def test_it_is_installed_last_and_only_when_asked():
    main = yaml.safe_load((ROLES / "broker/tasks/main.yml").read_text())
    on, off = main[-2], main[-1]
    assert on["ansible.builtin.include_tasks"] == "gate_metrics.yml"  # after the broker started
    assert on["when"] == "broker_gate_metrics_dir | length > 0"
    assert off["ansible.builtin.include_tasks"] == "gate_metrics_remove.yml"
    assert off["when"] == "broker_gate_metrics_dir | length == 0"
    defaults = yaml.safe_load((ROLES / "broker/defaults/main.yml").read_text())
    assert defaults["broker_gate_metrics_dir"] == ""


def _vars(tmp_path):
    user, group = _me()
    for name in ("units", "textfile"):
        (tmp_path / name).mkdir()
    return {
        **last_run_vars(tmp_path, "broker"),
        "broker_logical_id": "broker",
        "broker_user": user,
        "broker_group": group,
        "broker_config_owner": user,
        "broker_systemd_dir": str(tmp_path / "units"),
        "broker_gate_metrics_dir": str(tmp_path / "textfile"),
        "broker_start": False,
    }


def test_on_then_off_leaves_the_shared_directory_as_it_was(tmp_path):
    settings = _vars(tmp_path)
    shared, units = tmp_path / "textfile", tmp_path / "units"
    shared.chmod(0o775)  # another writer's: the role must not reset it
    (shared / "other.prom").write_text("other 1\n")
    r = run_role(tmp_path, "broker", "gate_metrics", settings)
    assert r.returncode == 0, r.stdout + r.stderr
    page = shared / "hnx_broker_gate.prom"
    assert {p.name for p in units.iterdir()} == UNITS
    assert page.read_text() == "" and stat.S_IMODE(page.stat().st_mode) == 0o644
    assert stat.S_IMODE(shared.stat().st_mode) == 0o775
    page.write_text("hnx_broker_gate_wired 1\n")
    again = run_role(tmp_path, "broker", "gate_metrics", settings)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert page.read_text() == "hnx_broker_gate_wired 1\n"  # a deploy never empties the page
    record = tmp_path / "last-run" / "timer%3Abroker%2Fhnx-broker-gate-metrics.json"
    record.write_text("{}")  # the last run failed, say: its alert must not outlive the timer
    (tmp_path / "last-run" / "timer%3Aother.json").write_text("{}")
    off = {**settings, "broker_gate_metrics_dir": ""}
    r = run_role(tmp_path, "broker", "gate_metrics_remove", off)
    assert r.returncode == 0, r.stdout + r.stderr
    assert list(units.iterdir()) == []
    assert [p.name for p in shared.iterdir()] == ["other.prom"]
    assert [p.name for p in record.parent.iterdir()] == ["timer%3Aother.json"]
    again = run_role(tmp_path, "broker", "gate_metrics_remove", off)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_another_directory_takes_the_page_out_of_the_first(tmp_path):
    settings = _vars(tmp_path)
    assert run_role(tmp_path, "broker", "gate_metrics", settings).returncode == 0
    moved = {**settings, "broker_gate_metrics_dir": str(tmp_path / "moved")}
    r = run_role(tmp_path, "broker", "gate_metrics", moved)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "moved" / "hnx_broker_gate.prom").exists()
    assert list((tmp_path / "textfile").iterdir()) == []


def test_off_also_removes_an_installation_that_stopped_half_way(tmp_path):
    settings = _vars(tmp_path)
    assert run_role(tmp_path, "broker", "gate_metrics", settings).returncode == 0
    (tmp_path / "units" / "hnx-broker-gate-metrics.timer").unlink()
    off = {**settings, "broker_gate_metrics_dir": ""}
    r = run_role(tmp_path, "broker", "gate_metrics_remove", off)
    assert r.returncode == 0, r.stdout + r.stderr
    assert list((tmp_path / "units").iterdir()) == list((tmp_path / "textfile").iterdir()) == []


def test_the_role_refuses_a_page_it_should_not_write(tmp_path):
    good = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": _here_registry(tmp_path), "broker_gate_metrics_dir": TEXTFILES}  # fmt: skip
    _refusals(tmp_path, "broker", good, [
        {"broker_gate_metrics_dir": "textfile"},
        {"broker_gate_metrics_dir": "/var/lib/../etc"},
        {"broker_gate_metrics_dir": "/var/lib/x y"},
        {"broker_gate_metrics_dir": "/var/lib/hnx-broker/state"},
        {"broker_gate_metrics_oncalendar": "daily\nExecStart=/bin/sh"},
        {"broker_last_run_group": "root --job x"},
    ])  # fmt: skip
