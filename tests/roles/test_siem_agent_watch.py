# SPDX-License-Identifier: Apache-2.0
"""The siem-agent control's watch configuration (siem_agent_watch): the managed <ossec_config> block
with file-integrity paths and, where the guest has a kernel audit system, the audit log; the
remote-command switches forced to 0; refusal of bad paths; idempotence; the health hook; and the
including role's wiring (the agent restarts once when the configuration changed)."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml
from rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "ansible" / "roles"
ROLE = "siem_agent_watch"
pytestmark = pytest.mark.requires_tool("ansible-playbook")
VENDOR = "<ossec_config>\n  <syscheck><disabled>no</disabled></syscheck>\n</ossec_config>\n"
BLOCK = re.compile(
    r"<!-- BEGIN homelabnext siem-agent -->(.*)<!-- END homelabnext siem-agent -->", re.S
)
IGNORED = [
    ".dpkg-new$|.dpkg-old$|.dpkg-dist$|.dpkg-tmp$|.dpkg-bak$",
    ".ucf-new$|.ucf-old$|.ucf-dist$",
    ".swp$",
    "~$",
]


def sregex(pattern: str, text: str) -> bool:
    """The agent's own matching for type="sregex": pieces split at every |, each a plain substring
    unless it starts with ^ or ends with $. No other character is special."""
    for piece in pattern.split("|"):
        start, end = piece.startswith("^"), piece.endswith("$")
        plain = piece[start : len(piece) - end]
        if start and end:
            hit = text == plain
        elif start:
            hit = text.startswith(plain)
        elif end:
            hit = text.endswith(plain)
        else:
            hit = plain in text
        if hit:
            return True
    return False


def setup(tmp_path, **kw):
    conf = tmp_path / "ossec.conf"
    conf.write_text(VENDOR)
    daemon = tmp_path / "auditd"
    daemon.write_text("")
    return {
        "siem_agent_watch_auditd": "auto",
        "siem_agent_watch_config_file": str(conf),
        "siem_agent_watch_local_options_file": str(tmp_path / "local_internal_options.conf"),
        "siem_agent_watch_auditd_binary": str(daemon),
        "siem_agent_watch_manifest_dir": str(tmp_path / "manifest"),
        **kw,
    }


def managed(conf: Path):
    """The managed block parsed as XML (the whole file must stay well formed, several roots)."""
    text = conf.read_text()
    ET.fromstring(f"<root>{text}</root>")
    m = BLOCK.search(text)
    assert m, text
    return ET.fromstring(f"<root>{m.group(1)}</root>")


def test_fim_paths_and_the_audit_log_are_written_once(tmp_path):
    v = setup(tmp_path)
    conf = Path(v["siem_agent_watch_config_file"])
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    root = managed(conf)
    real = [
        d.text
        for d in root.iter("directories")
        if d.get("realtime") == "yes" and not d.get("restrict")
    ]
    sched = [d.text for d in root.iter("directories") if d.get("realtime") is None]
    assert real == [
        "/etc/ssh",
        "/etc/pam.d",
        "/etc/sudoers.d",
        "/etc/audit/rules.d",
        "/etc/cron.d",
        "/etc/systemd/system",
        "/etc/profile.d",
        "/var/spool/cron/crontabs",
        "/etc/default",
        "/etc/udev/rules.d",
        "/etc/modules-load.d",
    ]
    assert [i.text for i in root.iter("ignore")] == IGNORED
    assert all(i.get("type") == "sregex" for i in root.iter("ignore"))
    assert sched == ["/usr/local/bin", "/usr/local/sbin"]
    assert [x.text for x in root.iter("location")] == ["/var/log/audit/audit.log"]
    assert [x.text for x in root.iter("log_format")] == ["audit"]
    text = conf.read_text()
    assert text.startswith(VENDOR) and text.count("BEGIN homelabnext siem-agent") == 1
    again = run_role(tmp_path, ROLE, "main", v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert conf.read_text() == text


@pytest.mark.static
@pytest.mark.parametrize(
    ("path", "ignored"),
    [
        ("/etc/cron.d/job.dpkg-new", True),
        ("/etc/pam.d/common-auth.dpkg-bak", True),
        ("/etc/ssh/sshd_config.ucf-dist", True),
        ("/etc/profile.d/.x.sh.swp", True),
        ("/etc/profile.d/x.sh~", True),
        # seen live: a word inside a name hid the file from every report
        ("/etc/systemd/system/threshold.service", False),
        ("/etc/systemd/system/tmp-clean.service", False),
        ("/etc/profile.d/distcc.sh", False),
        ("/usr/bin/systemd-tmpfiles", False),
        ("/etc/cron.d/dpkg-new-job", False),
    ],
)
def test_only_package_and_editor_leftovers_are_ignored(path, ignored):
    defaults = yaml.safe_load((ROLES / ROLE / "defaults" / "main.yml").read_text())
    patterns = defaults["siem_agent_watch_fim_ignore"]
    assert patterns == IGNORED
    assert any(sregex(p, path) for p in patterns) is ignored


def test_a_host_adds_a_folder_without_repeating_the_defaults(tmp_path):
    v = setup(tmp_path, siem_agent_watch_fim_realtime_extra_paths=["/srv/app/uploads"])
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    root = managed(Path(v["siem_agent_watch_config_file"]))
    real = [d.text for d in root.iter("directories") if d.get("realtime") == "yes"]
    d = yaml.safe_load((ROLES / ROLE / "defaults" / "main.yml").read_text())
    usual = len(d["siem_agent_watch_fim_realtime_paths"]) + len(
        d["siem_agent_watch_fim_account_roots"]
    )
    assert real[-1] == "/srv/app/uploads" and "/etc/ssh" in real
    assert len(real) == usual + 1


def test_only_the_named_account_files_are_watched_under_the_homes(tmp_path):
    v = setup(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    watched = {
        d.text: d
        for d in managed(Path(v["siem_agent_watch_config_file"])).iter("directories")
        if d.get("restrict")
    }
    assert {p: d.get("recursion_level") for p, d in watched.items()} == {"/home": "2", "/root": "1"}
    for d in watched.values():
        assert d.get("realtime") == "yes" and d.get("report_changes") == "no"
    restrict = watched["/home"].get("restrict")
    for path in ("/home/a/.ssh/authorized_keys", "/home/a/.profile", "/root/.bashrc"):
        assert sregex(restrict, path), path
    for path in (
        "/home/a/.ssh/config",
        "/home/a/.ssh/authorized_keys.bak",
        "/home/a/.bash_history",
        "/home/a/notes.profile",
    ):
        assert not sregex(restrict, path), path


@pytest.mark.parametrize(
    "over",
    [{"siem_agent_watch_fim_account_files": []}, {"siem_agent_watch_fim_account_roots": []}],
)
def test_the_account_watch_is_off_with_an_empty_list_and_never_unrestricted(tmp_path, over):
    v = setup(tmp_path, **over)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    root = managed(Path(v["siem_agent_watch_config_file"]))
    paths = [d.text for d in root.iter("directories")]
    assert "/home" not in paths and "/root" not in paths


def test_the_manager_is_never_allowed_to_run_commands(tmp_path):
    v = setup(tmp_path)
    opts = Path(v["siem_agent_watch_local_options_file"])
    opts.write_text("logcollector.remote_commands=1\nsyscheck.debug=2\n")
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    assert sorted(opts.read_text().splitlines()) == [
        "logcollector.remote_commands=0",
        "sca.remote_commands=0",
        "syscheck.debug=2",
    ]


@pytest.mark.parametrize(
    ("over", "audit"),
    [
        ({}, True),  # auto, audit daemon present, not a container
        ({"siem_agent_watch_auditd": "disabled"}, False),
        ({"siem_agent_watch_auditd_binary": "/nonexistent/auditd"}, False),
        ({"ansible_facts": {"virtualization_type": "lxc"}}, False),
        (
            {"siem_agent_watch_auditd": "enabled", "ansible_facts": {"virtualization_type": "lxc"}},
            True,
        ),
    ],
    ids=["auto-vm", "disabled", "auto-no-daemon", "auto-container", "enabled-forced"],
)
def test_the_audit_log_is_a_source_only_where_the_guest_has_one(tmp_path, over, audit):
    v = setup(tmp_path, **over)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert bool(list(managed(Path(v["siem_agent_watch_config_file"])).iter("localfile"))) is audit
    h = run_role(tmp_path, ROLE, "health", v)
    assert h.returncode == 0, h.stdout + h.stderr  # health agrees with main for every case


@pytest.mark.parametrize(
    "over",
    [
        {"siem_agent_watch_fim_paths": ["/etc/<x>"]},
        {"siem_agent_watch_fim_paths": ["/usr/local/bin</directories><x/>"]},
        {"siem_agent_watch_fim_realtime_paths": ["relative/path"]},
        {"siem_agent_watch_fim_realtime_extra_paths": ["/srv/<x>"]},
        {"siem_agent_watch_fim_ignore": ["x</ignore><y/>"]},
        # the engine splits these at the | and ignores every path that holds "old"
        {"siem_agent_watch_fim_ignore": [r"\.dpkg-(new|old|dist)$"]},
        {"siem_agent_watch_fim_ignore": [".bak$|old"]},
        {"siem_agent_watch_fim_ignore": [".bak$|"]},
        {"siem_agent_watch_fim_ignore": ["$"]},
        {"siem_agent_watch_fim_account_files": ['/.profile$" whodata="yes']},
        {"siem_agent_watch_fim_account_files": [".profile"]},
        {"siem_agent_watch_fim_account_files": ["/.profile$|/"]},
        {"siem_agent_watch_fim_account_roots": [{"path": "/", "depth": 2}]},
        {"siem_agent_watch_fim_account_roots": [{"path": "/./", "depth": 2}]},
        {"siem_agent_watch_fim_account_roots": [{"path": "//", "depth": 2}]},
        {"siem_agent_watch_fim_account_roots": [{"path": "/home/..", "depth": 2}]},
        {"siem_agent_watch_fim_account_roots": [{"path": "/home<x>", "depth": 2}]},
        {"siem_agent_watch_fim_account_roots": [{"path": "/home", "depth": 40}]},
        {"siem_agent_watch_auditd": "sometimes"},
        {"siem_agent_watch_audit_log": "audit.log"},
    ],
)
def test_bad_paths_and_modes_are_refused_before_the_file_is_touched(tmp_path, over):
    v = setup(tmp_path, **over)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode != 0, over
    assert Path(v["siem_agent_watch_config_file"]).read_text() == VENDOR


def test_health_fails_on_a_missing_block_and_on_a_switch_turned_on(tmp_path):
    v = setup(tmp_path)
    assert run_role(tmp_path, ROLE, "health", v).returncode != 0  # nothing rendered yet
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    assert run_role(tmp_path, ROLE, "health", v).returncode == 0
    opts = Path(v["siem_agent_watch_local_options_file"])
    opts.write_text(opts.read_text().replace("sca.remote_commands=0", "sca.remote_commands=1"))
    assert run_role(tmp_path, ROLE, "health", v).returncode != 0


@pytest.mark.static
def test_the_agent_role_includes_the_watch_role_and_restarts_only_on_a_change():
    """Exactly one role (the siem-agent control's) includes the watch role."""
    includers = []
    for main in sorted(ROLES.glob("*/tasks/main.yml")):
        tasks = yaml.safe_load(main.read_text()) or []
        if any(t.get("ansible.builtin.include_role", {}).get("name") == ROLE for t in tasks):
            includers.append((main, tasks))
    ((_, tasks),) = includers
    names = [t["name"] for t in tasks]
    (inc,) = [
        i
        for i, t in enumerate(tasks)
        if t.get("ansible.builtin.include_role", {}).get("name") == ROLE
    ]
    (svc,) = [i for i, t in enumerate(tasks) if "ansible.builtin.systemd_service" in t]
    assert inc < svc, names  # configured before the final enable-and-start
    state = tasks[svc]["ansible.builtin.systemd_service"]["state"]
    assert "restarted" in state and "started" in state and "siem_agent_watch_changed" in state
    assert tasks[inc]["vars"]["siem_agent_watch_auditd"]  # the required input is passed
