# SPDX-License-Identifier: Apache-2.0
"""Role criteria_runner (ADR-0049 decision 7): the read-only reader the hub's pull account runs, its
fit with the hub's pull helper, and the role's wiring of units, directories and keys."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "ansible/roles/criteria_runner"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


reader = _load("hnx_status_reader", ROLE / "files/hnx-status-reader.py")
pull = _load("hnx_hub_pull_for_reader", ROOT / "ansible/roles/status_hub/files/hnx-hub-pull.py")

DOC = {"schema": "homelabnext.invariants.results/1", "results": {"demo/up": {"status": "pass"}}}


def test_the_reader_bundles_only_verdict_files_that_are_json_objects(tmp_path, capsys):
    (tmp_path / "demo.hourly.json").write_text(json.dumps(DOC))
    (tmp_path / "demo.daily.json").write_text(json.dumps(DOC))
    (tmp_path / "broken.hourly.json").write_text("{not json")
    (tmp_path / "list.hourly.json").write_text("[1]")
    (tmp_path / "notes.txt").write_text("{}")
    (tmp_path / "Bad.hourly.json").write_text(json.dumps(DOC))
    (tmp_path / ".demo.hourly.json.1.tmp").write_text(json.dumps(DOC))
    os.symlink("/etc/hostname", tmp_path / "link.hourly.json")
    assert reader.main(["r", "--dir", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert sorted(out["files"]) == ["demo.daily.json", "demo.hourly.json"]


def test_a_file_over_the_size_cap_is_left_out(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(reader, "MEMBER_MAX", 10)
    (tmp_path / "demo.hourly.json").write_text(json.dumps(DOC))
    assert reader.main(["r", "--dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {"files": {}}


def test_the_reader_takes_only_its_fixed_arguments(capsys):
    assert reader.main(["r"]) == 2
    assert reader.main(["r", "--dir", "relative"]) == 2
    assert reader.main(["r", "--dir", "/nonexistent-dir-for-test"]) == 2


def test_the_reader_prints_the_record_that_is_asked_for_and_no_other(tmp_path, capfd, monkeypatch):
    (tmp_path / "one.json").write_text('{"one": 1}')
    (tmp_path / "two.json").write_text('{"two": 2}')
    (tmp_path / "three.json").write_text('{"three": 3}')
    os.symlink(tmp_path / "three.json", tmp_path / "link.json")
    argv = ["r"]
    for name in ("one", "two", "link", "gone"):
        argv += ["--record", f"{name}={tmp_path}/{name}.json"]

    def ask(word, line=argv):
        monkeypatch.setenv("SSH_ORIGINAL_COMMAND", word)
        return reader.main(line), capfd.readouterr().out

    assert ask("two") == (0, '{"two": 2}')
    # no word: the first, as the plain command printed it before there was a second
    assert ask("") == (0, '{"one": 1}')
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND")
    assert (reader.main(argv), capfd.readouterr().out) == (0, '{"one": 1}')
    for word in ("three", "two; id", "two one", f"{tmp_path}/three.json", "--dir /etc", "link", "gone", "../two"):  # fmt: skip
        assert ask(word) == (2, ""), word
    monkeypatch.setattr(reader, "RECORD_MAX", 3)
    assert ask("one") == (2, "")
    for line in (["r", "--record"], ["r", "--record", "one=relative"], ["r", "--record", "/x"],
                 [*argv, "--dir", "/etc"]):  # fmt: skip
        assert ask("one", line) == (2, "")


def test_what_the_reader_prints_is_what_the_hub_pull_files(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "demo.hourly.json").write_text(json.dumps(DOC))
    (src / "other.hourly.json").write_text(json.dumps(DOC))
    reader.main(["r", "--dir", str(src)])
    stream = capsys.readouterr().out.encode()
    members = pull.bundle_members({"bundle": {"dir": "invariants", "modules": ["demo"]}}, stream)
    assert sorted(members) == ["demo.hourly.json"]
    assert json.loads(members["demo.hourly.json"]) == DOC


def test_the_key_line_is_restricted_to_the_read_only_command():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    opts = defaults["criteria_runner_reader_options"]
    assert "restrict,command=" in opts
    assert 'command="{{ criteria_runner_reader_command }}"' in opts
    assert "--dir {{ criteria_runner_results_dir }}" in defaults["criteria_runner_reader_command"]
    assert "hnx-status-reader" in defaults["criteria_runner_reader_script"]


def test_the_role_wires_group_writable_results_the_reader_group_reads():
    main = (ROLE / "tasks/main.yml").read_text()
    assert 'mode: "3770"' in main and "criteria_runner_users" in main
    assert "fleet-units.manifest" in main and "include_role" in main
    reader_tasks = (ROLE / "tasks/reader.yml").read_text()
    assert 'password: "!"' in reader_tasks and 'mode: "0600"' in reader_tasks


@pytest.mark.parametrize(
    "tasks_file, variable",
    [
        ("ansible/roles/criteria_runner/tasks/reader.yml", "criteria_runner_reader_ssh_group"),
        ("modules/lab-checks/roles/lab_checks/tasks/reader.yml", "lab_checks_reader_ssh_group"),
        ("modules/lake-mcp/roles/lake_mcp/tasks/dirs.yml", "lake_mcp_ssh_group"),
    ],
)
def test_an_account_appends_no_group_when_the_ssh_group_is_empty(tasks_file, variable):
    tasks = yaml.safe_load((ROOT / tasks_file).read_text())
    (user,) = [t["ansible.builtin.user"] for t in tasks if "ansible.builtin.user" in t]
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    for group, expected in (("", "False"), ("hnx-ssh", "True")):
        assert env.from_string(user["append"]).render({variable: group}) == expected


def test_every_role_interface_hook_exists():
    for hook in ("readiness", "health", "backup", "restore", "export", "upgrade", "validate"):
        assert (ROLE / "tasks" / f"{hook}.yml").is_file(), hook
