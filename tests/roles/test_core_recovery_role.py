# SPDX-License-Identifier: Apache-2.0
"""Role ``core_recovery`` (modules/core-recovery/roles/core_recovery), run on localhost with a fake
``systemctl`` and ``hnx``: off unless the site sets it; a second run is ``changed=0``; ``remove``
takes away only what ``main`` installed; and the installed unit's own command lines run the module's
checks on the records, naming each, with nothing unmeasured read as a pass."""

from __future__ import annotations

import datetime
import grp
import json
import os
import pwd
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import fake, first_run, last_run_vars, run_role

from homelabnext.generators.fleet_units import HARDENING

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "core-recovery"
ROLE_DIR = MODULE / "roles" / "core_recovery"
ROLE = str(ROLE_DIR)
P = "core_recovery_"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
FIXTURES = ROOT / "tests" / "recovery" / "fixtures"
DRILL_IDS = [
    "core-recovery/exports-exercised",
    "core-recovery/recovery-targets-met",
    "core-recovery/restores-proven",
]


def _vars(tmp: Path) -> dict:
    for d in ("bin", "units", "records"):
        (tmp / d).mkdir(exist_ok=True)
    state = tmp / "enabled"
    systemctl = fake(
        tmp / "bin" / "systemctl",
        "import sys, pathlib\n"
        f"open({str(tmp / 'calls.log')!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"state = pathlib.Path({str(state)!r})\n"
        "if sys.argv[1] == 'enable': state.touch()\n"
        "if sys.argv[1] == 'disable': state.unlink(missing_ok=True)\n"
        "if sys.argv[1] == 'is-enabled': print('enabled' if state.exists() else 'disabled')\n",
    )
    v = {
        "logical_id": "core-recovery",
        "schedule_enabled": True,
        "registry_src": str(FIXTURES / "no-export" / "services.yml"),
        "required_guests": ["guest:app-01"],
        "records_file": str(tmp / "records" / "drills.json"),
        "user": USER,
        "owner": USER,
        "owner_group": GROUP,
        "results_group": GROUP,
        "config_dir": str(tmp / "etc"),
        "root_dir": str(tmp / "root"),
        "data_dir": str(tmp / "data"),
        "unit_dir": str(tmp / "units"),
        "systemctl_cli": systemctl,
    }
    out = {P + k: x for k, x in v.items()}
    out.update(last_run_vars(tmp, "core_recovery"))
    return out


def _main(tmp_path):
    v = _vars(tmp_path)
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "setup": {"v": v}}


def _tree(tmp: Path) -> set[str]:
    skip = {".ansible", "play.yml", "vars.json", "calls.log"}
    return {
        p.relative_to(tmp).as_posix()
        for p in tmp.rglob("*")
        if p.relative_to(tmp).parts[0] not in skip
    }


def test_off_unless_the_site_sets_it(tmp_path):
    v = _vars(tmp_path)
    del v[P + "schedule_enabled"]
    before = _tree(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    assert _tree(tmp_path) == before


@first_run(_main)
def test_a_second_run_changes_nothing(first):
    r, tmp = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp / "units" / "hnx-core-recovery.timer").read_text().count("OnCalendar=") == 1
    again = run_role(tmp, ROLE, "main", first.setup["v"])
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    health = run_role(tmp, ROLE, "health", first.setup["v"])
    assert health.returncode == 0, health.stdout


@first_run(_main)
def test_remove_takes_away_only_what_main_installed(first):
    r, tmp = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    theirs = [
        tmp / "records" / "drills.json",
        tmp / "data" / "results" / "other.hourly.json",
        tmp / "etc" / "their.yml",
        tmp / "units" / "hnx-restore-drill.timer",
    ]
    for path in theirs:
        path.write_text("{}")
    (tmp / "data" / "results" / "core-recovery.daily.json").write_text("{}")
    r = run_role(tmp, ROLE, "remove", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert all(p.read_text() == "{}" for p in theirs)
    assert sorted(p.name for p in (tmp / "units").iterdir()) == ["hnx-restore-drill.timer"]
    assert not (tmp / "root").exists()
    assert sorted(p.name for p in (tmp / "etc").iterdir()) == ["their.yml"]
    assert [p.name for p in (tmp / "data" / "results").iterdir()] == ["other.hourly.json"]
    assert pwd.getpwnam(USER)  # the account was there before the role
    # whatever systemd was asked, it was about this role's own timer
    for line in (tmp / "calls.log").read_text().splitlines():
        assert line == "daemon-reload" or line.endswith(" hnx-core-recovery.timer"), line
    again = run_role(tmp, ROLE, "remove", v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def _unit(tmp: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (tmp / "units" / "hnx-core-recovery.service").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            out.setdefault(key, []).append(value)
    return out


def _hnx(tmp: Path) -> str:
    return fake(
        tmp / "bin" / "hnx",
        "import os, sys\n"
        f"os.environ['PYTHONPATH'] = {str(ROOT)!r}\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from homelabnext.cli import main\nsys.exit(main(sys.argv[1:]))\n",
    )


def _run_unit(tmp: Path) -> tuple[int, dict]:
    """What systemd would do: hand over the records (or the stand-in), then run the runner with the
    unit's environment."""
    unit, hnx = _unit(tmp), _hnx(tmp)
    creds = tmp / "creds"
    shutil.rmtree(creds, ignore_errors=True)
    creds.mkdir()
    criteria = tmp / "root" / "modules" / "core-recovery" / "criteria" / "criteria.yml"
    criteria.write_text(criteria.read_text().replace("/opt/hnx/bin/hnx", hnx))
    (load,), (fallback,) = unit["LoadCredential"], unit["SetCredential"]
    name, _, source = load.partition(":")
    if Path(source).is_file():
        shutil.copyfile(source, creds / name)
    else:
        (creds / name).write_text(fallback.partition(":")[2])
    env = dict(os.environ)
    for item in unit["Environment"]:
        key, _, value = item.replace("%d", str(creds)).partition("=")
        env[key] = value
    (command,) = unit["ExecStart"]
    argv = shlex.split(command)
    assert argv[0] == "/opt/hnx/bin/hnx"
    done = subprocess.run(
        [hnx, *argv[1:]], env=env, cwd=tmp / "bin", capture_output=True, text=True
    )
    out = tmp / "data" / "results" / "core-recovery.daily.json"
    assert out.exists(), done.stdout + done.stderr
    return done.returncode, json.loads(out.read_text())


def _records(tmp: Path, fixture: str) -> None:
    """The fixture's records, dated now."""
    doc = (FIXTURES / fixture / "drills.json").read_text()
    then = (FIXTURES / fixture / "now").read_text().strip()
    at = datetime.datetime.fromisoformat(then.replace("Z", "+00:00"))
    shift = (
        datetime.datetime.now(datetime.UTC) - at  # hermetic: allow the unit reads the real clock
    )
    data = json.loads(doc)
    for group in ("guests", "services"):
        for row in data.get(group, {}).values():
            for key in ("last_verified", "last_failure"):
                if key in row:
                    old = datetime.datetime.fromisoformat(row[key].replace("Z", "+00:00"))
                    row[key] = (old + shift).strftime("%Y-%m-%dT%H:%M:%SZ")
    (tmp / "records" / "drills.json").write_text(json.dumps(data))


def _statuses(doc: dict) -> dict[str, str]:
    return {i.split("/")[1]: r["status"] for i, r in doc["results"].items()}


@first_run(_main)
def test_the_unit_runs_each_check_and_one_failing_does_not_stop_the_others(first):
    r, tmp = first
    assert r.returncode == 0, r.stdout + r.stderr
    _records(tmp, "no-export")
    rc, doc = _run_unit(tmp)
    assert sorted(doc["results"]) == DRILL_IDS  # no end-of-life, and no dumps without manifests
    assert _statuses(doc)["exports-exercised"] == "fail" and rc == 1, doc
    assert _statuses(doc)["restores-proven"] == "pass", doc
    until = datetime.datetime.fromisoformat(doc["valid_until"])
    made = datetime.datetime.fromisoformat(doc["generated_at"])
    assert until - made == datetime.timedelta(hours=26)  # after that it is not measured


@pytest.mark.parametrize("how", ["missing", "not-a-file", "not-json"])
def test_records_that_cannot_be_read_are_never_a_pass(tmp_path, how):
    r = run_role(tmp_path, ROLE, "main", _vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    records = tmp_path / "records" / "drills.json"
    if how == "not-a-file":
        records.mkdir()
    elif how == "not-json":
        records.write_text("{")
    rc, doc = _run_unit(tmp_path)
    assert rc == 100 and set(_statuses(doc).values()) == {"error"}, doc
    why = f"not read: {records}"
    if how != "not-json":
        assert all(why in x["evidence"] for x in doc["results"].values()), doc


def test_an_empty_guest_list_could_not_be_measured(tmp_path):
    v = {**_vars(tmp_path), P + "required_guests": []}
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    _records(tmp_path, "no-export")
    result = _run_unit(tmp_path)[1]["results"]["core-recovery/restores-proven"]
    assert result["status"] == "error" and "names no guest" in result["evidence"], result


def test_with_manifests_the_unit_judges_the_dumps_too(tmp_path):
    v = {**_vars(tmp_path), P + "manifests_dir": str(FIXTURES / "stale-dump" / "manifests")}
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    _records(tmp_path, "no-export")
    dumps = _run_unit(tmp_path)[1]["results"]["core-recovery/dumps-current"]
    assert dumps["status"] == "fail" and "TOO-OLD" in dumps["evidence"], dumps


@pytest.mark.static
def test_the_unit_is_hardened_and_can_change_only_its_results():
    text = (ROLE_DIR / "templates" / "core-recovery.service.j2").read_text()
    lines = text.splitlines()
    for directive, value in HARDENING:
        assert f"{directive}={value}" in lines, directive
    assert "PrivateNetwork=yes" in lines and "RestrictAddressFamilies=AF_UNIX" in lines
    assert [x for x in lines if x.startswith("ReadWritePaths=")] == [
        "ReadWritePaths={{ core_recovery_results_dir }}"
    ]
    assert "User={{ core_recovery_user }}" in lines
    for word in ("EnvironmentFile", "SupplementaryGroups", "AmbientCap", "RuntimeDirectory"):
        assert word not in text
    # with privilege: the shared last-run writer and nothing else
    privileged = [x for x in lines if x.startswith("Exec") and "+" in x.split("/")[0]]
    assert len(privileged) == 2 and all("hnx-last-run" in x for x in privileged)
    # what systemd hands over is the records file, not a secret
    assert [x for x in lines if "Credential=" in x] == [
        "LoadCredential=drills.json:{{ core_recovery_records_file }}",
        "SetCredential=drills.json:not read: {{ core_recovery_records_file }}",
    ]


@pytest.mark.static
def test_the_timer_is_the_criteria_cadence_and_the_results_are_the_criteria_runners():
    ours = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())
    criteria = yaml.safe_load((MODULE / "criteria" / "criteria.yml").read_text())["criteria"]
    assert {c["id"]: c["cadence"] == ours[P + "cadence"] for c in criteria} == {
        "core-recovery/restores-proven": True,
        "core-recovery/recovery-targets-met": True,
        "core-recovery/exports-exercised": True,
        "core-recovery/dumps-current": True,
        "core-recovery/engines-supported": False,
    }
    mine = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
    runner = yaml.safe_load((ROOT / "ansible/roles/criteria_runner/defaults/main.yml").read_text())
    assert mine[P + "results_group"] == runner["criteria_runner_group"]
    assert mine[P + "data_dir"] == runner["criteria_runner_data_dir"]
    assert mine[P + "schedule_enabled"] is False


@pytest.mark.static
def test_the_role_runs_only_these_commands_and_never_another_unit():
    commands = []
    for path in (ROLE_DIR / "tasks").glob("*.yml"):
        for task in yaml.safe_load(path.read_text()):
            for t in [task, *task.get("block", [])]:
                if "ansible.builtin.command" in t:
                    commands.append(t["ansible.builtin.command"]["argv"])
                assert (
                    "ansible.builtin.systemd_service" not in t and "ansible.builtin.shell" not in t
                )
    for argv in commands:
        if argv[0] == "{{ core_recovery_systemctl_cli }}":
            assert argv[-1] in ("daemon-reload", "{{ core_recovery_timer }}"), argv
        else:
            assert argv[0] in ("getent", "id"), argv
