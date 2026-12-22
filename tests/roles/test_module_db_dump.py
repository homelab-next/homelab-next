# SPDX-License-Identifier: Apache-2.0
"""The nightly SQLite copy of the modules that are no compose application (orchestration,
cti-pipeline, risk-score) and of the document library: what each wires into compose_app's export
timer, and that the dump reports a damaged source or a target it cannot write."""

from __future__ import annotations

import errno
import importlib.util
import json
import sqlite3
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import _invocation
from test_compose_app_export_timer import role_vars

from homelabnext.modules import egress

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hnx_export_run_dumps", ROOT / "ansible/roles/compose_app/files/hnx-export-run.py"
)
export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export)

MODULES = {
    "orchestration": ("orchestration", "orchestration"),
    "cti-pipeline": ("cti_pipeline", "cti_pipeline"),
    "risk-score": ("risk_score", "risk_score"),
}


def _load(path):
    return yaml.safe_load(path.read_text())


def include_of(module):
    role = MODULES[module][0]
    tasks = yaml.safe_load((ROOT / f"modules/{module}/roles/{role}/tasks/main.yml").read_text())
    (task,) = [
        t
        for t in tasks
        if t.get("ansible.builtin.include_role", {}).get("tasks_from") == "export_timer"
    ]
    return task


@pytest.mark.static
@pytest.mark.parametrize("module", sorted(MODULES))
def test_each_module_has_its_own_record_low_priority_and_is_off_until_switched_on(module):
    role, pfx = MODULES[module]
    v = include_of(module)["vars"]
    assert v["compose_app_export_low_priority"] is True
    assert v["compose_app_export_job_suffix"].startswith("-")
    assert f"if {pfx}_db_dump | bool else []" in v["compose_app_export_files"]
    defaults = yaml.safe_load(
        (ROOT / f"modules/{module}/roles/{role}/defaults/main.yml").read_text()
    )
    assert defaults[f"{pfx}_db_dump"] is False


def run_task(tmp_path, task, extra):
    """One task of a module's main.yml on localhost, with the module's own task vars."""
    cmd, env = _invocation(tmp_path, "compose_app", "export_timer", extra)
    play = {"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [task]}
    (tmp_path / "play.yml").write_text(yaml.safe_dump([play]))
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)


@pytest.mark.parametrize("module", sorted(MODULES))
def test_the_modules_own_include_installs_a_low_priority_timer_and_removes_it_when_off(
    tmp_path, module
):
    _role, pfx = MODULES[module]
    task = include_of(module)
    base = role_vars(tmp_path, spec={})
    mine = {k: base[k] for k in base if k.startswith("compose_app_")}
    root = str(tmp_path / "module")
    for key, value in mine.items():
        # the module's own wiring stays, pointed at this test's paths
        if key in task["vars"] and key not in ("compose_app_name", "compose_app_spec"):
            task["vars"][key] = value
    task["vars"].pop("compose_app_export_dir")
    task["vars"].pop("compose_app_export_manifest")
    extra = base | {
        "compose_app_export_dir": f"{root}/export",
        "compose_app_export_manifest": f"{root}/db-dump.json",
        "cti_pipeline_logical_id": "cti",
        "cti_pipeline_data_root": root,
        "orchestration_db_path": f"{root}/controller.db",
        "risk_score_state_dir": root,
        f"{pfx}_db_dump_calendar": "*-*-* 08:10:00 UTC",
    }
    del extra["compose_app_name"], extra["compose_app_spec"]
    (tmp_path / "module").mkdir()
    for on in (True, False):
        r = run_task(tmp_path, task, extra | {f"{pfx}_db_dump": on})
        assert r.returncode == 0, r.stdout + r.stderr
        services = sorted((tmp_path / "units").glob("*.service"))
        if not on:
            assert not services
            continue
        (service,) = services
        text = service.read_text()
        name = "cti" if module == "cti-pipeline" else module
        assert service.name == f"hnx-export-{name}.service"
        assert f"--job timer:compose_app/export-{name} " in text
        assert "Nice=19" in text and "IOSchedulingClass=idle" in text and "CPUWeight=1" in text
        assert "docker" not in text
        (job,) = json.loads((tmp_path / "module" / "db-dump.json").read_text())["jobs"]
        assert job["engine"] == "sqlite" and job["glob"].startswith(root)


@pytest.mark.static
@pytest.mark.parametrize("module", [*sorted(MODULES), "documents"])
def test_removing_a_module_stops_and_deletes_its_dump_units(module):
    (play,) = yaml.safe_load((ROOT / f"modules/{module}/playbooks/remove.yml").read_text())
    name = "{{ cti_pipeline_logical_id }}" if module == "cti-pipeline" else module
    text = yaml.safe_dump(play["tasks"], width=1000)
    assert "disable" in text and f"hnx-export-{name}.timer" in text
    assert f"hnx-export-{name}.service" in text


@pytest.mark.static
def test_the_risk_dump_writes_its_record_where_the_scorer_does():
    v = include_of("risk-score")["vars"]
    for key in ("dir", "group", "writer"):
        assert v[f"compose_app_export_last_run_{key}"] == f"{{{{ risk_score_last_run_{key} }}}}"


@pytest.mark.static
def test_the_document_library_refuses_its_switch_without_the_export_timer():
    (task,) = yaml.safe_load(
        (ROOT / "modules/documents/roles/documents/tasks/validate.yml").read_text()
    )[:1]
    assert (
        "not (documents_db_dump | bool) or (compose_app_export_timer | default(false) | bool)"
        in task["ansible.builtin.assert"]["that"]
    )


@pytest.mark.static
@pytest.mark.parametrize("module", sorted(MODULES))
def test_the_dump_timer_does_not_make_a_native_role_a_container_role(module):
    """A role read as a container role gets no egress policy: the timer-only include must not count."""
    role = MODULES[module][0]
    assert not egress.runs_containers(ROOT / f"modules/{module}/roles/{role}", _load)


@pytest.mark.static
@pytest.mark.parametrize(
    "tasks_from,spec",
    [
        (None, {}),
        ("export_timer", None),
        ("export_timer", "{{ app }}"),
        ("export_timer", {"services": {}}),
    ],
)
def test_any_other_include_of_compose_app_still_counts_as_containers(tmp_path, tasks_from, spec):
    include = {"name": "compose_app"} | ({"tasks_from": tasks_from} if tasks_from else {})
    task = {
        "ansible.builtin.include_role": include,
        "vars": {} if spec is None else {"compose_app_spec": spec},
    }
    (tmp_path / "tasks").mkdir()
    (tmp_path / "tasks" / "main.yml").write_text(yaml.safe_dump([task]))
    assert egress.runs_containers(tmp_path, _load)


def db(path, rows=2000):
    con = sqlite3.connect(path)
    con.execute("create table t (i integer primary key, s text)")
    con.executemany("insert into t (s) values (?)", [("x" * 200,) for _ in range(rows)])
    con.commit()
    con.close()


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setattr(export, "STAGE_BASE", str(tmp_path / "stage"))
    src = tmp_path / "data" / "one.db"
    src.parent.mkdir()
    db(src)
    out = tmp_path / "root" / "export" / "db"
    man = tmp_path / "manifest.json"
    man.write_text(
        json.dumps(
            {
                "app": "demo",
                "export_dir": str(out),
                "jobs": [{"service": "one", "engine": "sqlite", "glob": str(src)}],
            }
        )
    )
    run = lambda: export.main(["--manifest", str(man)])  # noqa: E731
    assert run() == 0
    return src, out, run


def test_a_damaged_page_fails_the_check_of_the_copy_and_keeps_the_last_good_one(job, capsys):
    src, out, run = job
    good = (out / "one" / "one.db").read_bytes()
    data = bytearray(src.read_bytes())
    data[4096 * 3 : 4096 * 4] = b"\x07" * 4096  # past the header and the schema page
    src.write_bytes(bytes(data))
    assert run() == 1
    assert "FAILED" in capsys.readouterr().err
    assert (out / "one" / "one.db").read_bytes() == good


def test_a_missing_source_fails_and_keeps_the_last_good_one(job, capsys):
    src, out, run = job
    src.unlink()
    assert run() == 1
    assert "matches no file" in capsys.readouterr().err
    assert (out / "one" / "one.db").exists()


@pytest.mark.parametrize("err", [errno.ENOSPC, errno.EROFS])
def test_a_full_or_read_only_target_fails_and_keeps_the_last_good_one(
    job, capsys, monkeypatch, err
):
    _src, out, run = job
    good = (out / "one" / "one.db").read_bytes()

    def refuse(*a, **k):
        raise OSError(err, "cannot write")

    monkeypatch.setattr(export.shutil, "copyfileobj", refuse)
    assert run() == 1
    assert "FAILED" in capsys.readouterr().err
    assert (out / "one" / "one.db").read_bytes() == good
    assert not [p for p in out.iterdir() if p.name.startswith(".one.new-")]
