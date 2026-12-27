# SPDX-License-Identifier: Apache-2.0
"""How the wazuh role installs the index reader, refuses it and takes it away again.

The tasks run for real against a root under tmp_path where that needs no privilege, else in check mode.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

from tests.roles.rolerun import calls, fake, run_cases, run_role

#: the documentation ranges (RFC 5737), joined at run time: no test writes an address literal
DOC1, DOC2 = "192.0.2", "198.51.100"
ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "modules/wazuh/roles"
ROLE = ROLES / "wazuh"
UNIT = "hnx-wazuh-index-reader.service"
P = "wazuh_index_reader_"
RULES = ROOT / "modules/prometheus/roles/prometheus/templates/rules.yml.j2"
ADMIN = "Admin-pass.example-0001"
V5 = {
    f"wazuh_{part}_image": f"registry.example.test/{part}:5.0.0@sha256:{'0' * 64}"
    for part in ("manager", "indexer", "dashboard")
}
ENV = {"ANSIBLE_ROLES_PATH": str(ROLES), "HNX_SECRET_WAZUH_INDEXER_ADMIN_PASSWORD": ADMIN}


def _yaml(*parts: str):
    return yaml.safe_load(ROLE.joinpath(*parts).read_text())


def _unit(**over) -> str:
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["bool"] = bool
    vals = _yaml("defaults", "main.yml") | _yaml("vars", "main.yml")
    vals |= {"wazuh_bind": (DOC1 + ".5"), "wazuh_network_subnet": (DOC2 + ".0/24")}
    vals |= {P + "url": ("https://" + DOC1 + ".5:9200"), P + "out": "/srv/siem/manager/logs"} | over
    return env.from_string((ROLE / "templates" / f"{UNIT}.j2").read_text()).render(**vals)


def _vars(tmp: Path, **over) -> dict:
    """The role's inputs with every path it writes under ``tmp``."""
    return {
        "wazuh_data_root": str(tmp / "data"),
        "wazuh_textfile_dir": str(tmp / "textfile"),
        "wazuh_unit_dir": str(tmp / "units"),
        "wazuh_bind": (DOC1 + ".5"),
        "wazuh_network_subnet": (DOC2 + ".0/24"),
        P + "dir": str(tmp / "etc"),
        P + "state_dir": str(tmp / "state"),
        P + "libexec": str(tmp / "libexec"),
        P + "metrics_dir": str(tmp / "metrics"),
        P + "user": "hnx-test-no-such-user",
        "wazuh_runtime_python": sys.executable,
        **over,
    }


def _files(tmp: Path) -> set[str]:
    own = {".ansible", "play.yml", "vars.json", "calls.log"}
    return {
        str(p.relative_to(tmp)) for p in tmp.rglob("*") if p.relative_to(tmp).parts[0] not in own
    }


def test_the_reader_is_off_by_default_and_every_entry_point_knows_its_settings():
    defaults = _yaml("defaults", "main.yml")
    assert defaults[P + "enabled"] is False and defaults[P + "rules_file"] == ""
    ours = {k: v for k, v in defaults.items() if k.startswith(P)}
    assert len(ours) == 6
    for name, spec in _yaml("meta", "argument_specs.yml")["argument_specs"].items():
        assert {k: spec["options"][k]["default"] for k in ours} == ours, name


def test_the_unit_reaches_the_indexer_alone_and_has_its_secret_only_as_a_credential():
    unit = _unit()
    lines = unit.splitlines()
    for line in (
        "User=hnx-index-reader",
        "ProtectSystem=strict",
        "IPAddressDeny=any",
        # the published address, and the network behind it: the host rewrites the one to the other
        ("IPAddressAllow=" + DOC1 + ".5 " + DOC2 + ".0/24"),
        "LoadCredential=indexer-auth:/etc/hnx-wazuh-index-reader/indexer-auth",
        "BindPaths=/srv/siem/manager/logs/alerts:/run/hnx-wazuh-index-reader/out/alerts",
        "CapabilityBoundingSet=",
        "StartLimitBurst=10",
    ):
        assert line in lines, line
    assert (
        "Environment" not in unit and "PASSWORD" not in unit and "SupplementaryGroups" not in unit
    )
    assert "--rules" not in unit
    assert "--rules /usr/local/libexec/homelabnext/hnx-wazuh-index-reader-rules.json" in _unit(
        **{P + "rules_file": "/srv/site/rules.json"}
    )


def test_the_program_takes_every_flag_the_unit_and_the_role_give_it():
    start = next(x for x in _unit(**{P + "rules_file": "/x/y"}).splitlines() if "ExecStart=" in x)
    source = (ROLE / "files/hnx_wazuh_index_reader.py").read_text()
    for flag in (w for w in start.split() if w.startswith("--")):
        assert f'"{flag}"' in source, flag
    helper = (ROLE / "files/hnx_wazuh_index_reader_account.py").read_text()
    for flag in set(re.findall(r"- (--[a-z-]+)=", (ROLE / "tasks/index_reader.yml").read_text())):
        assert f'"{flag}"' in helper, flag


def test_the_alert_rules_name_only_metrics_the_reader_writes(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "wazuh_index_reader_names", ROLE / "files/hnx_wazuh_index_reader.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    feed = mod.Feed(None, tmp_path / "out", tmp_path / "state.json")
    written = set(re.findall(r"^# TYPE (\S+)", feed.metrics(), re.MULTILINE))
    read = set(re.findall(r"\bsiem_index_reader_[a-z_]+", RULES.read_text()))
    read.discard("siem_index_reader_")  # the comment's `siem_index_reader_*`
    assert read and read <= written, read - written
    assert written - read == {
        "siem_index_reader_complete_pass_timestamp_seconds",  # the README's order at an upgrade
        "siem_index_reader_lines_total",
        "siem_index_reader_monitor_alerts_total",
    }
    seed = next(
        t
        for t in _yaml("tasks", "index_reader.yml")[0]["block"]
        if t["name"].startswith("Make the metrics file")
    )["ansible.builtin.copy"]
    assert seed["content"] == "siem_index_reader_checked_timestamp_seconds 0\n"
    assert seed["force"] is False  # a reader that never came up reads as stopped


def test_the_reader_is_stopped_before_the_stack_changes_and_installed_before_the_sender():
    tasks = _yaml("tasks", "main.yml")
    at = {t.get("ansible.builtin.include_tasks"): i for i, t in enumerate(tasks)}
    render = next(i for i, t in enumerate(tasks) if t["name"] == "Render and start the service")
    assert at["index_reader_off.yml"] < render < at["index_reader.yml"] < at["alert_sender.yml"]
    assert tasks[at["index_reader_off.yml"]]["when"] == f"not ({P}enabled | bool)"
    secret = [
        t
        for block in _yaml("tasks", "index_reader.yml")
        for t in _flat(block)
        if "stdin" in t.get("ansible.builtin.command", {})
    ]
    assert len(secret) == 2 and all(t["no_log"] is True for t in secret)


def _flat(task):
    yield task
    for child in task.get("block", []):
        yield from _flat(child)


@pytest.mark.requires_tool("ansible-playbook")
def test_it_is_refused_beside_a_manager_that_writes_its_files_and_without_what_it_needs(tmp_path):
    base = {
        "ansible_host": (DOC1 + ".5"),
        "wazuh_logical_id": "siem",
        "wazuh_network_subnet": (DOC2 + ".0/24"),
        P + "enabled": True,
        **V5,
    }
    old = {k: v.replace(":5.0.0@", ":4.14.11@") for k, v in V5.items()}
    cases = [
        ({}, None),
        (old | {P + "enabled": False}, None),
        (old, "two writers"),
        ({"wazuh_network_subnet": ""}, "needs wazuh_network_subnet"),
        ({"wazuh_textfile_dir": ""}, "needs wazuh_network_subnet"),
        ({P + "url": ("http://" + DOC1 + ".5:9200")}, "needs wazuh_network_subnet"),
        ({P + "url": ("https://other.example.test" + ":9200")}, "needs wazuh_network_subnet"),
        ({P + "url": ("https://" + DOC1 + ".5:9300")}, "needs wazuh_network_subnet"),
        ({P + "url": ("https://wazuh.indexer" + ":9200")}, None),
        ({P + "limit_mb": 0}, "needs wazuh_network_subnet"),
        ({P + "keep": 0}, "needs wazuh_network_subnet"),
        ({P + "rules_file": "rules.json"}, "needs wazuh_network_subnet"),
    ]
    got = run_cases(tmp_path, "wazuh", "validate", base, [c for c, _ in cases], env=ENV)
    for (over, want), (failed, msg) in zip(cases, got, strict=True):
        assert failed is (want is not None), (over, msg)
        assert want is None or want in msg, (over, msg)


@pytest.mark.requires_tool("ansible-playbook")
def test_a_dry_run_works_where_nothing_is_installed_and_writes_nothing(tmp_path):
    r = run_role(
        tmp_path, "wazuh", "index_reader", _vars(tmp_path, **{P + "enabled": True}), ENV,
        check=True,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert _files(tmp_path) == set()
    assert ADMIN not in r.stdout + r.stderr


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("tasks_from", ["index_reader_off", "index_reader"])
def test_off_changes_nothing_where_there_never_was_a_reader(tmp_path, tasks_from):
    streams = tmp_path / "data/manager/logs/alerts"
    streams.mkdir(parents=True)
    streams.chmod(0o770)
    r = run_role(tmp_path, "wazuh", tasks_from, _vars(tmp_path), ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"changed=0\b", r.stdout), r.stdout
    assert streams.stat().st_mode & 0o777 == 0o770  # a manager's own folder is left as it is
    assert _files(tmp_path) == {
        "data",
        "data/manager",
        "data/manager/logs",
        "data/manager/logs/alerts",
    }


def _installed(tmp: Path) -> set[str]:
    for d in ("units", "libexec", "etc", "state", "data/manager/logs/alerts"):
        (tmp / d).mkdir(parents=True)
    (tmp / "units" / UNIT).write_text("[Unit]\n")
    (tmp / "libexec/hnx-wazuh-index-reader").write_text("")
    (tmp / "etc/indexer-auth").write_text("u:p\n")
    (tmp / "state/position.json").write_text("{}")
    (tmp / "data/manager/logs/alerts/alerts.json").write_text("{}\n")
    return _files(tmp)


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.skipif(os.getuid() == 0, reason="root's state directory reads as already handed over")
def test_switching_off_shows_in_a_dry_run_what_goes_and_touches_nothing(tmp_path):
    before = _installed(tmp_path)
    r = run_role(tmp_path, "wazuh", "index_reader_off", _vars(tmp_path), ENV, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    for name in ("Remove the unit and the metrics", "Hand the position to root"):
        assert re.search(rf"{name}[^\n]*\*\n(?:[^\n]*\n)*?changed:", r.stdout), r.stdout
    assert _files(tmp_path) == before


def _helper(tmp: Path, rc: int) -> Path:
    (tmp / "libexec").mkdir()
    (tmp / "etc").mkdir()
    log = tmp / "calls.log"
    fake(
        tmp / "libexec/hnx-wazuh-index-reader-account",
        "import sys\n"
        f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\nstdin=' + sys.stdin.read())\n"
        f"print('changed: user' if {rc} == 0 else '')\n"
        f"sys.stderr.write('' if {rc} == 0 else 'GET roles/x: HTTP 503')\n"
        f"sys.exit({rc})\n",
    )
    return tmp / "libexec/hnx-wazuh-index-reader-account"


@pytest.mark.requires_tool("ansible-playbook")
def test_off_takes_the_account_back_with_the_password_on_standard_input_only(tmp_path):
    helper = _helper(tmp_path, 0)
    r = run_role(tmp_path, "wazuh", "index_reader", _vars(tmp_path), ENV, verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    argv, stdin = calls(tmp_path)[:2]
    assert argv.startswith("remove ") and ("--connect=" + DOC1 + ".5") in argv and ADMIN not in argv
    assert stdin == f"stdin={ADMIN}" and ADMIN not in r.stdout + r.stderr
    assert not helper.exists() and not (tmp_path / "etc").exists()


@pytest.mark.requires_tool("ansible-playbook")
def test_an_account_that_cannot_be_removed_fails_the_run_and_keeps_the_means(tmp_path):
    helper = _helper(tmp_path, 1)
    r = run_role(tmp_path, "wazuh", "index_reader", _vars(tmp_path), ENV)
    assert r.returncode != 0
    assert "HTTP 503" in r.stdout and ADMIN not in r.stdout + r.stderr
    assert helper.exists() and (tmp_path / "etc").exists()


#: a group this account can give a file to without root (none: the real change of owner cannot be made here)
OTHER_GROUPS = [g for g in os.getgroups() if g != os.getgid()]


def _victim(tmp: Path) -> Path:
    """A file only its owner may read, of the kind a link would be aimed at."""
    victim = tmp / "victim"
    victim.write_text("secret\n")
    victim.chmod(0o600)
    return victim


def _seen(path: Path) -> tuple[int, int, int]:
    s = path.stat()
    return s.st_uid, s.st_gid, s.st_mode & 0o7777


def _planted(tmp: Path, where: str, target: Path) -> None:
    (tmp / where).parent.mkdir(parents=True, exist_ok=True)
    (tmp / where).symlink_to(target)


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "where",
    [
        "data/manager/logs/alerts/alerts.json",
        "data/manager/logs/archives",
        "state",
        "metrics",
        "metrics/siem_index_reader.prom",
        "textfile/siem_index_reader.prom",
    ],
)
def test_a_link_where_another_account_writes_is_refused(tmp_path, where):
    # a place for a folder is aimed at a folder
    if where.endswith(("archives", "state", "metrics")):
        victim = tmp_path / "victim.d"
        victim.mkdir(mode=0o700)
    else:
        victim = _victim(tmp_path)
    before = _seen(victim)
    _planted(tmp_path, where, victim)
    r = run_role(
        tmp_path, "wazuh", "index_reader", _vars(tmp_path, **{P + "enabled": True}), ENV,
        check=True,
    )  # fmt: skip
    assert r.returncode != 0 and "is a link to" in r.stdout, r.stdout + r.stderr
    assert _seen(victim) == before


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.skipif(os.getuid() == 0, reason="root's state directory reads as already handed over")
def test_switching_off_refuses_a_link_before_it_hands_anything_on(tmp_path):
    _installed(tmp_path)
    (tmp_path / "units" / UNIT).unlink()  # nothing for systemctl to do
    victim = _victim(tmp_path)
    (tmp_path / "data/manager/logs/alerts/alerts.json").unlink()
    _planted(tmp_path, "data/manager/logs/alerts/alerts.json", victim)
    before = _seen(victim)
    r = run_role(tmp_path, "wazuh", "index_reader_off", _vars(tmp_path), ENV)
    assert r.returncode != 0 and "is a link to" in r.stdout, r.stdout + r.stderr
    assert "Hand the two streams" not in r.stdout
    assert _seen(victim) == before


def _role_task(file: str, name: str) -> dict:
    return next(t for top in _yaml("tasks", file) for t in _flat(top) if t["name"].startswith(name))


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.skipif(not OTHER_GROUPS, reason="needs a second group to give files to")
@pytest.mark.parametrize("follow", [False, True])
def test_the_hand_overs_change_a_link_and_never_what_it_points_to(tmp_path, follow):
    """The role's own tasks, for real, with a group of this account in place of the other accounts.
    With ``follow`` put back to true the victim changes: the run does reach the links."""
    group = OTHER_GROUPS[0]
    victim = _victim(tmp_path)
    for where in ("state/entry", "logs/alerts/entry", "logs/alerts/alerts.json"):
        _planted(tmp_path, where, victim)
    (tmp_path / "logs/archives").mkdir()
    before = _seen(victim)
    names = [
        ("index_reader.yml", "Give the state directory"),
        ("index_reader.yml", "Give the two files"),
        ("index_reader_off.yml", "Hand the two streams"),
        ("index_reader_off.yml", "Hand the position"),
    ]
    tasks = []
    for file, name in names:
        task = _role_task(file, name)
        args = task["ansible.builtin.file"]
        assert args["follow"] is False, name
        args |= {"owner": os.getuid(), "group": group, "follow": follow}
        tasks.append(task | {"when": "item.stat.exists" if "two files" in name else True})
    play = [{
        "hosts": "localhost",
        "gather_facts": False,
        "vars": _vars(tmp_path)
        | {
            P + "out": str(tmp_path / "logs"),
            P + "old": {"results": [{"item": "alerts", "stat": {"exists": True}}]},
            P + "streams": {"results": [{"item": "alerts", "stat": {"exists": True}}]},
        },
        "tasks": tasks,
    }]  # fmt: skip
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", "play.yml"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    if follow:
        # the single-file task refuses nothing and reaches through; the victim has the group now
        assert _seen(victim)[1] == group, r.stdout + r.stderr
    else:
        assert _seen(victim) == before, r.stdout + r.stderr
        assert (tmp_path / "state").stat().st_gid == group  # the tasks did run
