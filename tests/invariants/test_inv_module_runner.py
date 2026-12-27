# SPDX-License-Identifier: Apache-2.0
"""The per-module criterion runner (ADR-0049 decision 7): selectors, the results file the hub's
``invariants-results`` mapper reads, and the rendered per-module, per-cadence units."""

from __future__ import annotations

import datetime as dt
import json
import shlex
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.generators import fleet_units
from homelabnext.invariants import Context, runner
from homelabnext.invariants import __main__ as invariants_main
from homelabnext.invariants import modules as mods
from homelabnext.invariants.__main__ import main
from homelabnext.invariants.runner import run_criteria
from homelabnext.registers.schema import RegisterError, validate_invariants
from homelabnext.scripts import cli as scripts_cli
from homelabnext.status.mapping import MappingError, apply_mapping
from homelabnext.status.model import parse_iso

ROOT = Path(__file__).resolve().parents[2]


def crit(cid, *, cadence=None, runs_on=None, observable="true", **extra):
    c = {
        "id": cid,
        "statement": "A statement that is long enough to pass.",
        "evidence": "auto",
        "observable": observable,
        "expected": "exit 0",
        "remediation": "A remediation that is long enough.",
    }
    if cadence:
        c["cadence"] = cadence
    if runs_on:
        c["runs_on"] = runs_on
    c.update(extra)
    return c


HOURLY = "*-*-* *:07:00 UTC"
DAILY = "*-*-* 06:30:00 UTC"


@pytest.fixture
def register(tmp_path):
    doc = mods.assemble(
        {
            "demo": [
                crit("demo/up", cadence=HOURLY, runs_on="checker"),
                crit("demo/red", cadence=HOURLY, runs_on="checker", observable="echo bad; exit 1"),
                crit("demo/daily", cadence=DAILY),
            ],
            "other": [crit("other/up", cadence=HOURLY)],
        }
    )
    path = tmp_path / "assembled.yml"
    path.write_text(mods.dump(doc))
    return path


# ---- names and selectors ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expr", "name"),
    [
        ("*-*-* *:07:00 UTC", "hourly"),
        ("*-*-* *:00:00 UTC", "hourly"),
        ("*-*-* 07:15:00 UTC", "daily"),
        ("Mon *-*-* 05:00:00 UTC", "weekly"),
        ("*-*-01 04:00:00 UTC", "monthly"),
        ("*-*-* *:00/15:00 UTC", "every-15m"),
        ("*-*-* */6:00:00 UTC", "every-6h"),
    ],
)
def test_a_calendar_has_the_cadence_name_its_shape_gives(expr, name):
    assert mods.cadence_name(expr) == name


@pytest.mark.parametrize("expr", ["hourly", "daily", "*-*-* 07:00:00", "*-*-* 07:00:00 CET"])
def test_a_shorthand_or_a_zone_other_than_utc_is_refused(expr):
    with pytest.raises(fleet_units.FleetUnitsError):
        mods.cadence_name(expr)


def test_selection_is_one_module_and_one_cadence(register):
    crit_ = validate_invariants(yaml.safe_load(register.read_text()))["criteria"]
    assert [c["id"] for c in mods.select(crit_, "demo", "hourly")] == ["demo/red", "demo/up"]
    assert [c["id"] for c in mods.select(crit_, "demo", "daily")] == ["demo/daily"]
    assert [c["id"] for c in mods.select(crit_, "demo", HOURLY)] == ["demo/red", "demo/up"]
    assert mods.select(crit_, "demo", "weekly") == []
    assert [c["id"] for c in mods.select(crit_, "other", "hourly")] == ["other/up"]


def test_results_file_names_never_collide_across_cadences():
    assert mods.results_name("alpha", "hourly") == "alpha.hourly.json"
    assert mods.results_name("alpha", "daily") != mods.results_name("alpha", "hourly")
    with pytest.raises(mods.CadenceError):
        mods.results_name("../alpha", "hourly")


def test_two_modules_may_not_share_a_criterion_id():
    with pytest.raises(mods.CadenceError, match="duplicate"):
        mods.assemble({"a": [crit("a/x")], "b": [crit("a/x")]})


def test_the_assembled_register_is_sorted_and_stable():
    a = mods.assemble({"b": [crit("b/z"), crit("b/a")], "a": [crit("a/m")]})
    assert [c["id"] for c in a["criteria"]] == ["a/m", "b/a", "b/z"]
    assert mods.dump(a) == mods.dump(
        mods.assemble({"a": [crit("a/m")], "b": [crit("b/a"), crit("b/z")]})
    )


# ---- the register schema (registers/invariant 1.1) --------------------------------------------


def test_the_module_form_of_id_and_its_fields_validate():
    validate_invariants(
        {
            "criteria": [
                crit(
                    "demo/up",
                    cadence=HOURLY,
                    runs_on="checker",
                    positive_control={"fixture": "tests/fixtures/x.txt"},
                    evidence_tlp="red",
                )
            ]
        }
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"cadence": "hourly"},
        {"cadence": "*-*-* *:00:00"},
        {"runs_on": "Not A Role"},
        {"positive_control": {"fixture": "a", "seeded": "b"}},
        {"positive_control": {"other": "a"}},
        {"evidence_tlp": "purple"},
    ],
)
def test_a_bad_module_field_is_refused(bad):
    with pytest.raises(RegisterError):
        validate_invariants({"criteria": [crit("demo/up", **bad)]})


def test_the_new_fields_belong_to_the_module_form_only():
    with pytest.raises(RegisterError, match="module form"):
        validate_invariants({"criteria": [crit("A-01", cadence=HOURLY)]})


# ---- the runner ------------------------------------------------------------------------------


def test_run_with_module_and_cadence_writes_only_that_selection(register, tmp_path, capsys):
    out = tmp_path / "res" / "demo.hourly.json"
    rc = main(
        [
            "run",
            str(register),
            "--module",
            "demo",
            "--cadence",
            "hourly",
            "--out",
            str(out),
            "--no-notify",
        ]
    )
    assert rc == 1  # demo/red failed
    doc = json.loads(out.read_text())
    assert sorted(doc["results"]) == ["demo/red", "demo/up"]
    assert doc["results"]["demo/red"]["status"] == "fail"
    assert doc["results"]["demo/up"]["status"] == "pass"
    assert not list(out.parent.glob(".*.tmp"))  # written by rename


def test_the_default_results_path_is_invariants_module_cadence(register, capsys):
    main(["run", str(register), "--module", "demo", "--cadence", "daily", "--no-notify"])
    assert (register.parent / "invariants" / "demo.daily.json").is_file()


def test_the_results_file_is_what_the_hubs_invariants_results_mapper_reads(register, tmp_path):
    out = tmp_path / "demo.hourly.json"
    main(
        [
            "run",
            str(register),
            "--module",
            "demo",
            "--cadence",
            "hourly",
            "--out",
            str(out),
            "--no-notify",
        ]
    )
    drafts = apply_mapping(
        json.loads(out.read_text()),
        {"builtin": "invariants-results", "module": "demo"},
        now=1_700_000_000.0,
        fallback_item="x",
    )
    by = {d.item: d for d in drafts}
    assert by["demo/up"].state == "ok" and by["demo/red"].state == "fail"
    assert by["demo/up"].link == "inv:demo/up"


def test_an_expired_results_document_is_not_measured_never_green(register, tmp_path):
    out = tmp_path / "r.json"
    main(["run", str(register), "--module", "demo", "--cadence", "hourly", "--no-notify",
          "--out", str(out)])  # fmt: skip
    doc = json.loads(out.read_text())
    ran = parse_iso(doc["generated_at"])
    assert parse_iso(doc["valid_until"]) - ran == 5400
    builtin = {"builtin": "invariants-results"}
    live = {d.item: d for d in apply_mapping(doc, builtin, now=ran + 5399, fallback_item="x")}
    assert live["demo/up"].state == "ok" and doc["generated_at"] in live["demo/up"].summary
    old = apply_mapping(doc, builtin, now=ran + 5400, fallback_item="x")
    assert [d.state for d in old] == ["unknown", "unknown"]
    assert all(d.summary.startswith("not measured: the last run was ") for d in old)


def test_a_results_document_with_an_unreadable_valid_until_is_refused():
    doc = {"schema": "homelabnext.invariants.results/1", "results": {}, "valid_until": "soon"}
    with pytest.raises(MappingError):
        apply_mapping(doc, {"builtin": "invariants-results"}, now=0.0, fallback_item="x")


@pytest.mark.parametrize(
    ("name", "seconds"),
    [("hourly", 5400), ("daily", 93600), ("every-5m", 2100), ("every-6h", 23400)],
)
def test_validity_is_one_period_and_a_grace(name, seconds):
    got = mods.validity(name, dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
    assert parse_iso(got["valid_until"]) - parse_iso(got["generated_at"]) == seconds


def test_a_selection_with_no_criterion_is_a_usage_failure_not_an_empty_pass(
    register, tmp_path, capsys
):
    rc = main(
        [
            "run",
            str(register),
            "--module",
            "demo",
            "--cadence",
            "weekly",
            "--out",
            str(tmp_path / "x.json"),
            "--no-notify",
        ]
    )
    assert rc == 2 and not (tmp_path / "x.json").exists()
    assert "no criterion of module demo" in capsys.readouterr().err


def test_module_and_cadence_come_together(register):
    with pytest.raises(SystemExit):
        main(["run", str(register), "--module", "demo"])


def test_two_cadences_never_overwrite_each_other_or_diff_across_each_other(register, tmp_path):
    for cad in ("hourly", "daily"):
        main(
            [
                "run",
                str(register),
                "--module",
                "demo",
                "--cadence",
                cad,
                "--out",
                str(tmp_path / f"demo.{cad}.json"),
                "--state",
                str(tmp_path / f"state.{cad}.json"),
                "--baseline",
            ]
        )
    assert set(json.loads((tmp_path / "state.hourly.json").read_text())) == {"demo/red", "demo/up"}
    assert set(json.loads((tmp_path / "state.daily.json").read_text())) == {"demo/daily"}


def test_an_unchanged_rerun_keeps_checked_at(register, tmp_path, monkeypatch):
    now = dt.datetime(2026, 1, 1, 12, tzinfo=dt.UTC)

    class Clock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    clock_dt = SimpleNamespace(datetime=Clock, UTC=dt.UTC, timedelta=dt.timedelta)
    monkeypatch.setattr(runner, "dt", clock_dt)
    monkeypatch.setattr(mods, "dt", clock_dt)
    out = tmp_path / "d.json"
    args = [
        "run",
        str(register),
        "--module",
        "demo",
        "--cadence",
        "daily",
        "--out",
        str(out),
        "--no-notify",
    ]
    main(args)
    first = json.loads(out.read_text())
    now += dt.timedelta(seconds=90)
    main(args)
    second = json.loads(out.read_text())
    ran = "2026-01-01T12:00:00+00:00"
    assert {i: r["checked_at"] for i, r in first["results"].items()} == {"demo/daily": ran}
    assert {i: r["checked_at"] for i, r in second["results"].items()} == {"demo/daily": ran}
    for key in ("generated_at", "valid_until"):
        assert parse_iso(second[key]) - parse_iso(first[key]) == 90


def test_assemble_reads_a_modules_manifest_and_writes_a_register_that_validates(tmp_path):
    out = tmp_path / "assembled.yml"
    rc = main(
        [
            "assemble",
            "--modules-dir",
            str(ROOT / "modules"),
            "--module",
            "source-census",
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    crit_ = validate_invariants(yaml.safe_load(out.read_text()))["criteria"]
    ids = [c["id"] for c in crit_]
    assert ids == sorted(ids) and "source-census/sources-flowing" in ids


def test_assemble_of_an_unknown_module_is_bad_input(tmp_path):
    assert (
        main(
            [
                "assemble",
                "--modules-dir",
                str(ROOT / "modules"),
                "--module",
                "nope",
                "--out",
                str(tmp_path / "a.yml"),
            ]
        )
        == 2
    )


# ---- the rendered units ----------------------------------------------------------------------


def _units(register, tmp_path, *extra):
    out = tmp_path / "units"
    rc = main(["units", str(register), "--out", str(out), "--default-runs-on", "checks", *extra])
    return rc, out


def test_one_unit_per_module_cadence_and_host_role(register, tmp_path):
    rc, out = _units(
        register,
        tmp_path,
        "--notify-cmd",
        "/usr/local/bin/page",
        "--notify-ceiling",
        "red",
        "--register-path",
        "/etc/hnx-criteria/assembled.yml",
    )
    assert rc == 0
    assert sorted(p.name for p in (out / "checker").glob("*.timer")) == [
        "hnx-inv-demo-hourly.timer"
    ]
    # a criterion with no runs_on goes to the site's checks role
    assert sorted(p.name for p in (out / "checks").glob("*.timer")) == [
        "hnx-inv-demo-daily.timer",
        "hnx-inv-other-hourly.timer",
    ]
    svc = (out / "checker/hnx-inv-demo-hourly.service").read_text()
    assert (
        "ExecStart=/opt/hnx/bin/hnx invariants run /etc/hnx-criteria/assembled.yml --root /usr/local/share/homelabnext/criteria --module demo --cadence hourly "
        "--out /var/lib/hnx-criteria/results/demo.hourly.json --state /var/lib/hnx-criteria/state/demo.hourly.json "
        "--notify-cmd /usr/local/bin/page --notify-ceiling red"
    ) in svc
    assert "User=hnx-demo" in svc and "DynamicUser" not in svc
    assert "ExecStartPre=-+/usr/local/libexec/homelabnext/hnx-last-run start" in svc
    assert "ExecStopPost=-+/usr/local/libexec/homelabnext/hnx-last-run finish" in svc
    assert "--job timer:criteria/inv-demo-hourly" in svc
    assert "UMask=0027" in svc and "ProtectSystem=strict" in svc and "NoNewPrivileges=yes" in svc
    assert "SuccessExitStatus=1" in svc
    assert "ReadWritePaths=/var/lib/hnx-criteria/results /var/lib/hnx-criteria/state" in svc
    timer = (out / "checker/hnx-inv-demo-hourly.timer").read_text()
    assert "OnCalendar=*-*-* *:07:00 UTC" in timer and "Persistent=true" in timer
    assert "enabled hnx-inv-demo-hourly.timer" in (out / "checker/fleet-units.manifest").read_text()


def test_a_unit_with_no_declared_channel_ceiling_is_not_rendered(register, tmp_path, capsys):
    rc, out = _units(register, tmp_path)
    assert rc == 1 and not out.exists()
    assert "no notify channel with a declared ceiling" in capsys.readouterr().err


def test_a_shadow_module_runs_with_no_notify_and_needs_no_channel(register, tmp_path):
    rc, out = _units(
        register, tmp_path, "--no-notify-module", "demo", "--no-notify-module", "other"
    )
    assert rc == 0
    svc = (out / "checker/hnx-inv-demo-hourly.service").read_text()
    assert svc.count("--no-notify") == 1 and "--notify-cmd" not in svc


def test_the_ceiling_comes_with_the_channel_and_not_alone(register, tmp_path, capsys):
    rc, _ = _units(register, tmp_path, "--notify-cmd", "/usr/local/bin/page")
    assert rc == 2


def test_a_criterion_unit_never_runs_as_root(register, tmp_path):
    rc, _ = _units(
        register,
        tmp_path,
        "--no-notify-module",
        "demo",
        "--no-notify-module",
        "other",
        "--user",
        "demo=root",
    )
    assert rc == 2  # fleet_units refuses user: root without run_as_root


def test_fleet_units_refuses_a_bad_umask_and_last_run():
    base = {"name": "x", "exec": "/bin/true", "on_calendar": "*-*-* 01:00:00 UTC"}
    for bad in (
        {"umask": "27"},
        {"umask": "0o27"},
        {"last_run": {"dir": "/v", "group": "g"}},
        {"last_run": {"dir": "rel", "group": "g", "job": "timer:a/b"}},
        {"last_run": {"dir": "/v", "group": "g", "job": "timer:a/b", "x": 1}},
        {"last_run": {"dir": "/v", "group": "g", "job": "evil\nExecStart=x"}},
    ):
        with pytest.raises(fleet_units.FleetUnitsError):
            fleet_units.validate([{**base, **bad}])


def test_a_retired_unit_runs_no_last_run_writer():
    files = fleet_units.render(
        [
            {
                "name": "x",
                "exec": "/bin/true",
                "on_calendar": "*-*-* 01:00:00 UTC",
                "replaced_by": "other:a.b",
                "last_run": {"dir": "/v", "group": "g", "job": "timer:a/b"},
            }
        ]
    )
    assert "hnx-last-run" not in files["hnx-x.service"]


def test_assemble_leaves_out_what_is_named_without(tmp_path):
    out = tmp_path / "assembled.yml"
    argv = ["assemble", "--modules-dir", str(ROOT / "modules"), "--module", "core-recovery"]
    argv += ["--out", str(out), "--without"]
    assert main([*argv, "core-recovery/restores-proven"]) == 0
    ids = [c["id"] for c in yaml.safe_load(out.read_text())["criteria"]]
    assert "core-recovery/restores-proven" not in ids and "core-recovery/engines-supported" in ids
    assert main([*argv, "core-recovery/none"]) == 2


def test_a_root_that_is_no_directory_is_refused_never_red(register, tmp_path, capsys):
    out = tmp_path / "r.json"
    rc = main(["run", str(register), "--root", str(tmp_path / "gone"), "--out", str(out)])
    assert rc == 2 and "is not a directory" in capsys.readouterr().err and not out.exists()


def test_a_crash_of_the_runner_is_not_the_exit_of_a_red_criterion(register, tmp_path, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk")

    monkeypatch.setattr(invariants_main, "run_criteria", boom)
    assert main(["run", str(register), "--out", str(tmp_path / "r.json")]) == 100


def test_a_criterion_that_cannot_start_could_not_measure(tmp_path):
    def boom(argv, timeout):
        raise FileNotFoundError("bash")

    crit = {"id": "a/b", "evidence": "auto", "observable": "true"}
    doc = run_criteria([crit], Context(tmp_path, run=boom))
    got = doc["results"]["a/b"]
    assert got["status"] == "error" and "FileNotFoundError" in got["evidence"]


def test_a_bare_hnx_runs_this_very_hnx(tmp_path):
    seen = []
    ctx = Context(tmp_path, run=lambda argv, t: (seen.append(argv[-1]), (0, ""))[1])
    crit = [
        {"id": "a/b", "evidence": "auto", "observable": "hnx scripts run a/c"},
        {"id": "a/d", "evidence": "auto", "observable": "/opt/hnx/bin/hnx x"},
    ]
    run_criteria(crit, ctx)
    assert seen[0].endswith(" -P -m homelabnext.cli scripts run a/c")
    assert shlex.split(seen[0])[0] == sys.executable and seen[1] == "/opt/hnx/bin/hnx x"


def test_a_runner_that_cannot_be_imported_is_not_the_exit_of_a_red_criterion(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "homelabnext.invariants.__main__", None)
    assert hnx.main(["invariants", "run", "x.yml"]) == 100
    assert "could not run" in capsys.readouterr().err


def test_scripts_run_that_cannot_read_its_catalog_could_not_measure(tmp_path, monkeypatch):
    def boom(*a):
        raise PermissionError("no")

    monkeypatch.setattr(scripts_cli, "build", boom)
    assert scripts_cli.main(["--root", str(tmp_path), "run", "a/b"]) == 100
