# SPDX-License-Identifier: Apache-2.0
"""The ``last_runs`` collector of role ``hardware_metrics``: every record role ``last_run`` leaves
becomes metrics. The records are written by the real writer where it can write them (success,
failure, running); corrupt, partial and hostile files are skipped and counted; a host without the
directory and without jobs exports nothing; an enabled timer whose job never ran says so
(hw_job_never_ran). The due time comes
from systemd's calendar parser, faked here with the real output's two shapes. The two alert rules
are read from the rules template.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rolerun import fake

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/hardware_metrics/files/hnx-hardware-metrics.py"
WRITER = ROOT / "ansible/roles/last_run/files/hnx-last-run.py"
# the metrics module's templates, found by what they hold
(RULES,) = ROOT.glob("modules/*/roles/*/templates/rules.yml.j2")
(SCRAPE_CONFIG,) = (
    p for p in RULES.parent.glob("*.yml.j2") if "- job_name: node\n" in p.read_text()
)

_spec = importlib.util.spec_from_file_location("hnx_hw_last_runs", SCRIPT)
hw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hw)

CAL = "*-*-* 05:30:00 UTC"
# 2026-12-03 05:30:07 and 05:33:07 UTC
STARTED, FINISHED = 1796275807, 1796275987


def record(job="timer:store/maintenance", unit="hnx-maint.service", **over):
    rec = {
        "schema": "homelabnext.status.last-run/1",
        "job": job,
        "unit": unit,
        "host": "node1",
        "on_calendar": CAL,
        "randomized_delay_s": 600,
        "started_at": "2026-12-03T05:30:07Z",
        "finished_at": "2026-12-03T05:33:07Z",
        "running": False,
        "result": "success",
        "exit_code": "exited",
        "exit_status": "0",
    }
    rec.update(over)
    return rec


def put(directory: Path, rec: dict, name: str | None = None) -> Path:
    directory.mkdir(exist_ok=True)
    p = directory / (name or rec["job"].replace(":", "%3A").replace("/", "%2F") + ".json")
    p.write_text(json.dumps(rec))
    return p


def analyze(tmp_path: Path, line: str = "    Next elapse: Fri 2026-12-04 05:30:00 UTC") -> str:
    return fake(tmp_path / "systemd-analyze", f"print('Normalized form: x')\nprint({line!r})\n")


def collect(tmp_path: Path, **cfg) -> str:
    o = hw.Out()
    hw.collect_last_runs(
        {
            "last_run_dir": str(tmp_path / "last-run"),
            "systemd_dir": str(tmp_path / "units"),
            "systemd_analyze_cli": str(tmp_path / "systemd-analyze"),
            **cfg,
        },
        o,
    )
    return o.text()


def timer(tmp_path: Path, name="hnx-maint.timer", calendar=CAL) -> None:
    (tmp_path / "units").mkdir(exist_ok=True)
    (tmp_path / "units" / name).write_text(f"[Timer]\nOnCalendar={calendar}\nPersistent=true\n")


def value(prom: str, family: str, job: str):
    m = re.search(rf'^{family}\{{job="{re.escape(job)}",unit="[^"]+"\}} (\S+)$', prom, re.M)
    return None if m is None else float(m.group(1))


JOB = "timer:store/maintenance"


def test_a_successful_run_gives_time_age_ok_duration_and_the_next_due_time(tmp_path, monkeypatch):
    put(tmp_path / "last-run", record())
    timer(tmp_path)
    analyze(tmp_path)
    monkeypatch.setattr(hw.time, "time", lambda: FINISHED + 100.0)
    prom = collect(tmp_path)
    lb = f'{{job="{JOB}",unit="hnx-maint.service"}}'
    assert f"hw_job_last_run_timestamp_seconds{lb} {FINISHED}\n" in prom
    assert f"hw_job_last_run_age_seconds{lb} 100\n" in prom
    assert f"hw_job_last_run_running{lb} 0\n" in prom
    assert f"hw_job_last_run_ok{lb} 1\n" in prom
    assert value(prom, "hw_job_last_run_duration_seconds", JOB) == FINISHED - STARTED
    # 2026-12-04 05:30:00 UTC plus the record's randomized delay
    assert value(prom, "hw_job_next_run_due_timestamp_seconds", JOB) == 1796362200 + 600
    assert "hw_job_last_run_unreadable_total 0\n" in prom


def test_the_calendar_tool_is_asked_from_the_runs_end_and_a_zoned_host_is_read_in_utc(tmp_path):
    put(tmp_path / "last-run", record(randomized_delay_s=0))
    timer(tmp_path)
    log = tmp_path / "argv"
    fake(
        tmp_path / "systemd-analyze",
        f"import sys\nopen({str(log)!r}, 'w').write('\\n'.join(sys.argv[1:]))\n"
        "print('    Next elapse: Thu 2026-12-03 23:30:00 CST')\n"
        "print('       (in UTC): Fri 2026-12-04 05:30:00 UTC')\n",
    )
    assert value(collect(tmp_path), "hw_job_next_run_due_timestamp_seconds", JOB) == 1796362200
    assert log.read_text().split("\n") == [
        "calendar", "--iterations=1", f"--base-time=@{FINISHED}", "--", CAL,
    ]  # fmt: skip


@pytest.mark.parametrize("result", ["exit-code", "signal", "timeout", "unknown"])
def test_any_result_but_success_is_not_ok(tmp_path, result):
    put(tmp_path / "last-run", record(result=result, exit_status="1"))
    assert value(collect(tmp_path), "hw_job_last_run_ok", JOB) == 0


def test_a_running_job_has_no_result_duration_or_due_time(tmp_path):
    put(tmp_path / "last-run", record(running=True, finished_at=None, result=None))
    timer(tmp_path)
    analyze(tmp_path)
    prom = collect(tmp_path)
    assert value(prom, "hw_job_last_run_running", JOB) == 1
    assert value(prom, "hw_job_last_run_timestamp_seconds", JOB) == STARTED
    for family in ("ok", "duration_seconds"):
        assert f"hw_job_last_run_{family}" not in prom
    assert "hw_job_next_run_due" not in prom


def test_no_due_time_is_guessed(tmp_path):
    """No installed timer, a timer whose calendar changed since the run, two calendars, a tool
    that fails, is missing, says never, or answers in a zone with no UTC line: no due series."""
    put(tmp_path / "last-run", record())
    analyze(tmp_path)
    due = "hw_job_next_run_due"
    assert due not in collect(tmp_path)  # no timer file
    timer(tmp_path, calendar="hourly")
    assert due not in collect(tmp_path)
    (tmp_path / "units/hnx-maint.timer").write_text(f"OnCalendar={CAL}\nOnCalendar=daily\n")
    assert due not in collect(tmp_path)
    timer(tmp_path)
    assert due in collect(tmp_path)
    for line in ("    Next elapse: never", "    Next elapse: Fri 2026-12-04 05:30:00 CST"):
        analyze(tmp_path, line)
        assert due not in collect(tmp_path)
    fake(tmp_path / "systemd-analyze", "import sys\nsys.exit(1)\n")
    assert due not in collect(tmp_path)
    prom = collect(tmp_path, systemd_analyze_cli=str(tmp_path / "absent"))
    assert due not in prom and value(prom, "hw_job_last_run_ok", JOB) == 1


def test_a_template_instance_is_judged_by_its_templates_timer(tmp_path):
    unit = "@".join(["hnx-lake", "events.service"])  # an instance unit, not an address
    put(tmp_path / "last-run", record(unit=unit))
    timer(tmp_path, "hnx-lake@.timer")
    analyze(tmp_path)
    assert "hw_job_next_run_due" in collect(tmp_path)


def test_a_record_the_real_writer_wrote_is_read(tmp_path):
    directory = tmp_path / "last-run"
    directory.mkdir()
    args = ["--dir", str(directory), "--group", "no-such-group", "--job", "timer:honeypot/lake",
            "--unit", "hnx-lake.service", "--calendar", CAL]  # fmt: skip
    for action, env in (
        ("start", {}),
        ("finish", {"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "3"}),
    ):
        subprocess.run([sys.executable, str(WRITER), action, *args], check=True, timeout=30,
                       env={**os.environ, **env}, capture_output=True)  # fmt: skip
    prom = collect(tmp_path)
    assert value(prom, "hw_job_last_run_ok", "timer:honeypot/lake") == 0
    assert "hw_job_last_run_unreadable_total 0\n" in prom


def test_corrupt_partial_and_hostile_files_are_counted_and_never_hide_the_good_one(
    tmp_path, capsys
):
    d = tmp_path / "last-run"
    put(d, record())
    canary = "-".join(["do", "not", "print", "me"])
    (d / "timer%3Aa%2Fcorrupt.json").write_text("{" + canary)
    (d / "timer%3Aa%2Fempty.json").write_text("")
    (d / "timer%3Aa%2Fbinary.json").write_bytes(b"\xff\xfe")
    (d / "timer%3Aa%2Fdeep.json").write_text("[" * 60000)
    (d / "timer%3Aa%2Flist.json").write_text("[1]")
    (d / "timer%3Aa%2Fbig.json").write_text(" " * 70000)
    (d / "timer%3Aa%2Fdir.json").mkdir()
    os.mkfifo(d / "timer%3Aa%2Ffifo.json")
    (d / "timer%3Aa%2Flink.json").symlink_to(d / "timer%3Astore%2Fmaintenance.json")
    bad = {
        "partial": {"finished_at": None},
        "noresult": {"result": None},
        "label": {"unit": 'x"} 1.service'},
        "time": {"started_at": "yesterday"},
        "month": {"started_at": "2026-13-01T00:00:00Z"},
        "delay": {"randomized_delay_s": True},
        "running": {"running": "no"},
        "schema": {"schema": "other/1"},
    }
    for name, over in bad.items():
        put(d, record(job=f"timer:a/{name}", **over))
    # a second file claiming a job that another file already holds (duplicate series)
    put(d, record(), name="copy.json")
    # the writer's own temporary file and a hub's per-host subdirectory are not records
    (d / ".last-run.abc").write_text("{")
    (d / "otherhost").mkdir()
    prom = collect(tmp_path)
    assert prom.count("hw_job_last_run_ok{") == 1
    assert value(prom, "hw_job_last_run_ok", JOB) == 1
    assert f"hw_job_last_run_unreadable_total {9 + len(bad) + 1}\n" in prom
    assert "# TYPE hw_job_last_run_unreadable_total counter" in prom
    assert canary not in capsys.readouterr().err + prom


def test_the_number_of_records_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(hw, "LAST_RUN_MAX_RECORDS", 2)
    for i in range(5):
        put(tmp_path / "last-run", record(job=f"timer:a/j{i}"))
    prom = collect(tmp_path)
    assert prom.count("hw_job_last_run_ok{") == 2
    assert "hw_job_last_run_unreadable_total 3\n" in prom


def test_a_host_without_the_directory_exports_nothing_and_fails_nothing(tmp_path):
    text = hw.build({"collectors": ["last_runs"], "last_run_dir": str(tmp_path / "absent")})
    assert "hw_job_" not in text and 'collector="last_runs"' not in text


def test_an_empty_directory_is_up_with_no_job_series_so_a_job_that_never_ran_is_not_reported(
    tmp_path,
):
    (tmp_path / "last-run").mkdir()
    text = hw.build({"collectors": ["last_runs"], "last_run_dir": str(tmp_path / "last-run")})
    assert 'hw_collector_up{collector="last_runs"} 1' in text
    assert "hw_job_last_run_unreadable_total 0\n" in text
    assert "hw_job_last_run_ok" not in text and "_present" not in text


def test_a_path_that_is_not_a_directory_is_a_failed_collector(tmp_path, capsys):
    (tmp_path / "file").write_text("")
    text = hw.build({"collectors": ["last_runs"], "last_run_dir": str(tmp_path / "file")})
    assert 'hw_collector_up{collector="last_runs"} 0' in text


def test_the_script_runs_with_the_collector_in_its_configuration(tmp_path):
    put(tmp_path / "last-run", record())
    (tmp_path / "cfg.json").write_text(json.dumps({
        "collectors": ["last_runs"], "textfile_dir": str(tmp_path),
        "last_run_dir": str(tmp_path / "last-run"), "systemd_dir": str(tmp_path / "units")}))  # fmt: skip
    r = subprocess.run([sys.executable, str(SCRIPT), "--config", str(tmp_path / "cfg.json")],
                       capture_output=True, text=True, timeout=30)  # fmt: skip
    assert r.returncode == 0, r.stderr
    assert "hw_job_last_run_ok{" in (tmp_path / "hardware_metrics.prom").read_text()


@pytest.mark.static
def test_the_job_rules_query_the_label_the_metrics_service_gives_the_job_id():
    """`job` is the scrape job's label and the host exporter's scrape does not honour the target's, so
    the exposed `job` is stored as `exported_job`."""
    text = RULES.read_text()
    rules = {}
    for name in ("JobLastRunFailed", "JobNotRunRecently"):
        block = (
            text.split(f"- alert: {name}\n")[1].split("\n      - alert:")[0].split("\n      #")[0]
        )
        assert "severity: warning" in block
        assert "{{ $labels.exported_job }}" in block and "$labels.job " not in block
        rules[name] = block
    assert "expr: last_over_time(hw_job_last_run_ok[10m]) == 0\n" in rules["JobLastRunFailed"]
    assert re.search(r"for: \{\{ \w+_alert_job_failed_for \}\}", rules["JobLastRunFailed"])
    assert (
        "max by (instance) (hw_collector_last_run_timestamp_seconds) - on (instance) group_right"
        " hw_job_next_run_due_timestamp_seconds > 0" in rules["JobNotRunRecently"]
    )
    assert "hw_collector_last_run_timestamp_seconds < 300" in rules["JobNotRunRecently"]
    assert re.search(r"for: \{\{ \w+_alert_job_overdue_for \}\}", rules["JobNotRunRecently"])
    assert "honor_labels" not in SCRAPE_CONFIG.read_text()


def installed(tmp_path: Path, name: str, job: str, *, directory=None, enabled=True, since=STARTED,
              calendar=CAL) -> None:  # fmt: skip
    """A timer and its service as a role installs them, last touched at ``since``."""
    units = tmp_path / "units"
    (units / "timers.target.wants").mkdir(parents=True, exist_ok=True)
    directory = directory or tmp_path / "last-run"
    timer(tmp_path, f"{name}.timer", calendar)
    service = units / f"{name}.service"
    service.write_text(
        f"[Service]\nExecStartPre=-+/usr/local/libexec/homelabnext/hnx-last-run start --dir {directory} "
        f'--group root --job {job} --unit %n --calendar "{CAL}" --delay 600\n'
    )
    os.utime(units / f"{name}.timer", (since, since))
    os.utime(service, (since, since))
    if enabled:
        link = units / "timers.target.wants" / f"{name}.timer"
        link.symlink_to(units / f"{name}.timer")
        os.utime(link, (since, since), follow_symlinks=False)


def never(prom: str) -> dict[str, int]:
    return {
        m[1]: int(m[2])
        for m in re.finditer(r'^hw_job_never_ran\{job="([^"]+)",unit="[^"]+"\} (\d+)$', prom, re.M)
    }


@pytest.mark.parametrize("has_records_dir", [True, False])
def test_an_enabled_job_without_a_record_is_never_ran_after_its_first_due_time(
    tmp_path, monkeypatch, has_records_dir
):
    due = 1796362200 + 600  # what the fake calendar answers, plus the delay
    installed(tmp_path, "hnx-new", "timer:new/job")
    installed(tmp_path, "hnx-maint", JOB)
    installed(tmp_path, "hnx-held", "timer:held/job", enabled=False)
    installed(tmp_path, "hnx-other", "timer:other/job", directory="/srv/elsewhere")
    if has_records_dir:
        put(tmp_path / "last-run", record())  # hnx-maint ran
    analyze(tmp_path)
    monkeypatch.setattr(hw.time, "time", lambda: due - 1.0)
    before = never(collect(tmp_path))
    monkeypatch.setattr(hw.time, "time", lambda: due + 1.0)
    after = never(collect(tmp_path))
    expected = {"timer:new/job"} if has_records_dir else {"timer:new/job", JOB}
    assert before == dict.fromkeys(expected, 0) and after == dict.fromkeys(expected, 1)


def test_the_first_due_time_counts_from_the_newest_of_enable_and_rewrite(tmp_path, monkeypatch):
    """A job renamed in its service file (LL-814) is not overdue from the old enable date."""
    installed(tmp_path, "hnx-new", "timer:new/job")
    os.utime(tmp_path / "units" / "hnx-new.service", (FINISHED, FINISHED))
    asked = []
    monkeypatch.setattr(
        hw, "elapse", lambda cfg, job, cal, base, delay: asked.append((int(base), delay))
    )
    assert never(collect(tmp_path)) == {}  # an unreadable schedule is not judged
    assert asked == [(FINISHED, 600)]


def test_a_host_without_records_or_jobs_exports_nothing(tmp_path):
    with pytest.raises(hw.Skip):
        collect(tmp_path)


def test_the_never_ran_alert_reads_the_series():
    text = RULES.read_text()
    rule = text.split("- alert: JobNeverRan", 1)[1].split("- alert:", 1)[0]
    assert (
        "expr: last_over_time(hw_job_never_ran[10m]) == 1" in rule
        and "_alert_job_overdue_for" in rule
    )


def test_a_template_timers_instance_is_judged(tmp_path):
    units = tmp_path / "units"
    (units / "timers.target.wants").mkdir(parents=True)
    (units / "hnx-tables@.timer").write_text(
        f"[Timer]\nOnCalendar={CAL}\nUnit=hnx-tables@%i.service\n"
    )
    (units / "hnx-tables@.service").write_text(
        f"[Service]\nExecStartPre=-+/usr/local/libexec/homelabnext/hnx-last-run start --dir {tmp_path / 'last-run'} "
        f'--group root --job timer:store/tables --unit %n --calendar "{CAL}" --delay 0\n'
    )
    instance = "hnx-tables" + "@" + "one"  # joined: the whole reads as an address
    (units / "timers.target.wants" / f"{instance}.timer").symlink_to(units / "hnx-tables@.timer")
    found = hw.expected_jobs({"systemd_dir": str(units)}, str(tmp_path / "last-run"))
    assert [(j["job"], j["unit"]) for j in found] == [("timer:store/tables", f"{instance}.service")]
