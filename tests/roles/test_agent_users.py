# SPDX-License-Identifier: Apache-2.0
"""The agent_users role (ADR-0045 step 10, ADR-0051 step 4a): one unprivileged user per compiled
profile, and the ``validate`` audit that fails on any user that can do more.

The role creates accounts, so what runs here is the audit (each refusal shown failing against
account files built under a temporary directory, and a clean tree shown passing), the input
validation, the module's own function, the rendered mount unit, and the shape of the converging
tasks (read from the YAML, as the broker role's tests do)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import ANSIBLE, ROOT, run_cases, run_role

pytestmark = pytest.mark.requires_tool("ansible-playbook")

ROLE = ANSIBLE / "roles" / "agent_users"
MODULE = ROLE / "library" / "agent_users_audit.py"
CLIENTS = "hnx-broker-clients"
CONTROLLER = "orchestrator"
SLUGS = ["triage", "vault-ops"]


def _module():
    pytest.importorskip("ansible.module_utils.basic")
    spec = importlib.util.spec_from_file_location("agent_users_audit", MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def host(base: Path, slugs=SLUGS, **mutate) -> dict:
    """A host's account files under ``base``, clean for ``slugs``; ``mutate`` names a change:
    ``passwd``/``group``/``sudoers``/``at_deny``/``cron_deny`` replace a file's text, ``dropin``
    adds a sudoers.d file, ``keys`` adds an authorized_keys file for a user, ``linger`` a linger
    file.  Returns the role's path variables."""
    base.mkdir(parents=True, exist_ok=True)
    users = [f"hnx-agent-{s}" for s in slugs]
    passwd = [
        "root:x:0:0:root:/root:/bin/bash",
        f"{CONTROLLER}:x:900:900::/home/{CONTROLLER}:/bin/bash",
    ]
    group = ["root:x:0:", "sudo:x:27:", f"{CLIENTS}:x:800:{','.join(users)}"]
    group.append(f"{CONTROLLER}:x:900:")
    for i, u in enumerate(users):
        passwd.append(f"{u}:x:{1000 + i}:{1000 + i}::/nonexistent:/usr/sbin/nologin")
        group.append(f"{u}:x:{1000 + i}:{CONTROLLER}")
    files = {
        "passwd": "\n".join(passwd) + "\n",
        "group": "\n".join(group) + "\n",
        "sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir "
        + str(base / "sudoers.d")
        + "\n",
        "at_deny": "\n".join(users) + "\n",
        "cron_deny": "\n".join(users) + "\n",
    }
    files.update({k: v for k, v in mutate.items() if k in files})
    for name, text in files.items():
        (base / name).write_text(text)
    (base / "sudoers.d").mkdir(exist_ok=True)
    (base / "sudoers.d" / "90-ops").write_text(
        "# the deploy user\nopsuser ALL=(ALL) NOPASSWD: ALL\n"
    )
    (base / "linger").mkdir(exist_ok=True)
    (base / "ssh").mkdir(exist_ok=True)
    if "dropin" in mutate:
        (base / "sudoers.d" / "91-agent").write_text(mutate["dropin"])
    if "keys" in mutate:
        (base / "ssh" / mutate["keys"]).write_text("ssh-ed25519 AAAA key\n")
    if "linger" in mutate:
        (base / "linger" / mutate["linger"]).write_text("")
    return {
        "agent_users_accounts_file": str(base / "passwd"),
        "agent_users_group_file": str(base / "group"),
        "agent_users_sudoers_file": str(base / "sudoers"),
        "agent_users_sudoers_dir": str(base / "sudoers.d"),
        "agent_users_at_deny": str(base / "at_deny"),
        "agent_users_cron_deny": str(base / "cron_deny"),
        "agent_users_linger_dir": str(base / "linger"),
        "agent_users_authorized_keys_files": [str(base / "ssh") + "/{user}"],
    }


def _vars(**kw) -> dict:
    return {"agent_users_profiles": SLUGS, **kw}


# ---------------------------------------------------------------- the audit (validate tag)
def _case_files(base: Path) -> dict[str, dict]:
    """The refusals, each a change to a clean host, with the words its message must carry."""
    clean = host(base / "_probe")
    group = Path(clean["agent_users_group_file"]).read_text()
    passwd = Path(clean["agent_users_accounts_file"]).read_text()
    u = "hnx-agent-triage"
    return {
        "a sudo group": (
            {"group": group.replace("sudo:x:27:", f"sudo:x:27:{u}")},
            "sudo group sudo",
        ),
        "an admin group by primary gid": (
            {"group": group + "admin:x:1000:\n"},
            "primary group is admin",
        ),
        "a sudoers line": ({"dropin": f"{u} ALL=(ALL) NOPASSWD: ALL\n"}, "sudoers names it"),
        "a sudoers line by its uid": ({"dropin": "#1000 ALL=(ALL) ALL\n"}, "sudoers names it"),
        "a sudoers line by its group": ({"dropin": f"%{u} ALL=(ALL) ALL\n"}, "sudoers names it"),
        "a sudoers line by the clients group": (
            {"dropin": f"%{CLIENTS} ALL=(ALL) ALL\n"},
            "sudoers names it",
        ),
        "a sudoers line in the main file": (
            {"sudoers": f"{u},root ALL=(ALL) ALL\n"},
            "sudoers names it",
        ),
        "a sudoers line behind an include": (
            {"dropin": "#include " + str(base / "included") + "\n"},
            "sudoers names it",
        ),
        "an authorized_keys file": ({"keys": u}, "authorized_keys file"),
        "linger on": ({"linger": u}, "linger is on"),
        "a missing at.deny entry": ({"at_deny": "hnx-agent-vault-ops\n"}, f"{u}: is not denied at"),
        "a missing cron.deny entry": (
            {"cron_deny": "hnx-agent-vault-ops\n"},
            f"{u}: is not denied cron",
        ),
        "a login shell": (
            {
                "passwd": passwd.replace(
                    f"{u}:x:1000:1000::/nonexistent:/usr/sbin/nologin",
                    f"{u}:x:1000:1000::/nonexistent:/bin/bash",
                )
            },
            "not a nologin shell",
        ),
        "another member of the group": (
            {
                "group": group.replace(
                    f"{u}:x:1000:{CONTROLLER}", f"{u}:x:1000:{CONTROLLER},mallory"
                )
            },
            "has mallory as a member",
        ),
        "the other agent in the group": (
            {
                "group": group.replace(
                    f"{u}:x:1000:{CONTROLLER}", f"{u}:x:1000:{CONTROLLER},hnx-agent-vault-ops"
                )
            },
            "has hnx-agent-vault-ops as a member",
        ),
        "a second primary member of the group": (
            {"passwd": passwd + "mallory:x:1500:1000::/nonexistent:/usr/sbin/nologin\n"},
            "has mallory as a member",
        ),
        "an extra supplementary group": ({"group": group + f"docker:x:998:{u}\n"}, "is in docker"),
        "outside the clients group": (
            {"group": group.replace(f"{CLIENTS}:x:800:{u},", f"{CLIENTS}:x:800:")},
            "is not in " + CLIENTS,
        ),
        "a stray hnx-agent group with a member": (
            {"group": group + "hnx-agent-old:x:1900:mallory\n"},
            "group hnx-agent-old: has mallory",
        ),
        "a declared user that does not exist": (
            {"passwd": "\n".join(ln for ln in passwd.splitlines() if not ln.startswith(u)) + "\n"},
            "does not exist",
        ),
    }


def test_validate_passes_on_a_clean_host_and_fails_on_each_way_to_do_more(tmp_path):
    cases = _case_files(tmp_path)
    (tmp_path / "included").write_text("hnx-agent-triage ALL=(ALL) ALL\n")
    overrides = [_vars(**host(tmp_path / "clean"))]
    for i, (_, (mut, _)) in enumerate(cases.items()):
        overrides.append(_vars(**host(tmp_path / f"case{i}", **mut)))
    results = run_cases(tmp_path, "agent_users", "validate", {}, overrides, parallel=True)
    assert results[0] == (False, results[0][1]), results[0]
    for (name, (_, words)), (failed, msg) in zip(cases.items(), results[1:], strict=True):
        assert failed, f"{name}: the audit passed"
        assert words in msg, f"{name}: {msg}"


def test_validate_reports_every_problem_not_just_the_first(tmp_path):
    base = tmp_path / "h"
    tree = host(
        base,
        keys="hnx-agent-triage",
        linger="hnx-agent-vault-ops",
        dropin="hnx-agent-triage ALL=(ALL) ALL\n",
    )
    r = run_role(tmp_path, "agent_users", "validate", _vars(**tree))
    out = r.stdout + r.stderr
    assert r.returncode != 0
    for words in ("authorized_keys file", "linger is on", "sudoers names it"):
        assert words in out, out


def test_validate_runs_under_the_validate_tag_of_main_without_converging(tmp_path):
    """--tags validate on main: inputs and audit only; nothing is created (a user task would
    fail unprivileged)."""
    tree = host(tmp_path / "h")
    pb = tmp_path / "play.yml"
    pb.write_text(
        yaml.safe_dump(
            [
                {
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "roles": [{"role": "agent_users"}],
                }
            ]
        )
    )
    ev = tmp_path / "vars.json"
    ev.write_text(json.dumps({"ansible_python_interpreter": sys.executable, **_vars(**tree)}))
    import os

    env = dict(
        os.environ,
        ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"),
        ANSIBLE_HOME=str(tmp_path / ".a"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_LOCALHOST_WARNING="False",
    )
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{ev}", "--tags", "validate", str(pb)],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Create the profile's user" not in r.stdout and "Audit the agent users" in r.stdout


def test_health_is_the_same_audit(tmp_path):
    ok = run_role(tmp_path, "agent_users", "health", _vars(**host(tmp_path / "ha")))
    bad = run_role(
        tmp_path, "agent_users", "health", _vars(**host(tmp_path / "hb", linger="hnx-agent-triage"))
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert bad.returncode != 0 and "linger is on" in bad.stdout + bad.stderr


# ---------------------------------------------------------------- the inputs
def test_validate_refuses_bad_inputs(tmp_path):
    tree = host(tmp_path / "h")
    base = _vars(**tree)
    bad = [
        {"agent_users_profiles": ["Triage"]},
        {"agent_users_profiles": ["1triage"]},
        {"agent_users_profiles": ["tri_age"]},
        {"agent_users_profiles": ["tri--age"]},
        {"agent_users_profiles": ["triage-"]},
        {"agent_users_profiles": ["-triage"]},
        {"agent_users_profiles": ["tri age"]},
        {"agent_users_profiles": ["triage\nroot"]},
        {"agent_users_profiles": ["a" * 23]},  # hnx-agent- + 23 = 33 characters
        {"agent_users_profiles": [""]},
        {"agent_users_profiles": [7]},
        {"agent_users_profiles": ["triage", "triage"]},
        {"agent_users_profiles": "triage"},
        {"agent_users_profiles": {"triage": True}},
        {"agent_users_controller_user": "root"},
        {"agent_users_controller_user": "hnx-agent-triage"},
        {"agent_users_controller_user": "Bad User"},
        {"agent_users_clients_group": "root"},
        {"agent_users_clients_group": "hnx-agent-clients"},
        {"agent_users_output_root": "var/lib/x"},
        {"agent_users_output_root": "/var/../etc"},
        {"agent_users_output_root": "/var/lib/x y"},
        {"agent_users_output_size": "0M"},
        {"agent_users_output_size": "256"},
        {"agent_users_output_size": "10%"},
        {"agent_users_output_filesystem": "ext4"},
        {"agent_users_prune": "sometimes"},
        {"agent_users_sudo_groups": "sudo"},
        {"agent_users_authorized_keys_files": ["relative/{user}"]},
        {"agent_users_at_deny": "at.deny"},
    ]
    results = run_cases(tmp_path, "agent_users", "validate", base, [{}, *bad], parallel=True)
    assert results[0] == (False, results[0][1]), results[0]
    assert all(failed for failed, _ in results[1:]), [
        b for b, (failed, _) in zip(bad, results[1:], strict=True) if not failed
    ]


def test_validate_accepts_the_edges_of_a_slug(tmp_path):
    longest = "a" * 21 + "1"  # 22 characters: hnx-agent- + 22 = 32
    slugs = ["a", "a1", "a-b", "a1-b2-c3", longest]
    tree = host(tmp_path / "h", slugs=slugs)
    results = run_cases(
        tmp_path,
        "agent_users",
        "validate",
        {},
        [
            {**tree, "agent_users_profiles": slugs},
            {**host(tmp_path / "e", slugs=[]), "agent_users_profiles": []},
        ],
    )
    assert results == [(False, results[0][1]), (False, results[1][1])], results
    assert len(f"hnx-agent-{longest}") == 32


# ---------------------------------------------------------------- the module's own function
def test_the_audit_reads_a_sudoers_continuation_and_a_uid_form(tmp_path):
    mod = _module()
    tree = host(
        tmp_path / "h",
        dropin="Cmnd_Alias X = /bin/true\nroot,\\\n   hnx-agent-vault-ops ALL=(ALL) ALL\n",
    )
    p = {
        "prefix": "hnx-agent-",
        "declared": [f"hnx-agent-{s}" for s in SLUGS],
        "controller_user": CONTROLLER,
        "clients_group": CLIENTS,
        "sudo_groups": ["sudo", "wheel", "admin"],
        "passwd_file": tree["agent_users_accounts_file"],
        "group_file": tree["agent_users_group_file"],
        "sudoers_file": tree["agent_users_sudoers_file"],
        "sudoers_dir": tree["agent_users_sudoers_dir"],
        "at_deny": tree["agent_users_at_deny"],
        "cron_deny": tree["agent_users_cron_deny"],
        "linger_dir": tree["agent_users_linger_dir"],
        "authorized_keys_files": tree["agent_users_authorized_keys_files"],
    }
    problems = mod.audit(p)
    assert [x for x in problems if "hnx-agent-vault-ops: sudoers" in x], problems
    assert not [x for x in problems if "hnx-agent-triage" in x]
    # a name that only starts like an agent user is not the agent user
    Path(tree["agent_users_sudoers_dir"], "92-x").write_text("hnx-agent-triage2 ALL=(ALL) ALL\n")
    assert not [x for x in mod.audit(p) if "hnx-agent-triage:" in x]
    # a comment is not a rule
    Path(tree["agent_users_sudoers_dir"], "92-x").write_text("# hnx-agent-triage ALL=(ALL) ALL\n")
    assert not [x for x in mod.audit(p) if "hnx-agent-triage:" in x]


# ---------------------------------------------------------------- what the role converges to
def _tasks(name):
    return yaml.safe_load((ROLE / "tasks" / name).read_text())


def _task(file, prefix):
    return next(t for t in _tasks(file) if t.get("name", "").startswith(prefix))


def test_a_user_is_in_its_own_group_and_the_clients_group_and_nothing_else():
    task = _task("profile.yml", "Create the profile's user")
    user = task["ansible.builtin.user"]
    assert user["name"] == "{{ agent_users_name }}" and user["group"] == "{{ agent_users_name }}"
    assert user["groups"] == ["{{ agent_users_clients_group }}"]
    assert user["append"] is False  # a group added by hand is taken back
    assert user["system"] is True and user["shell"] == "/usr/sbin/nologin"
    assert user["create_home"] is False and user["home"] == "/nonexistent"
    assert user["password_lock"] is True
    assert "sudo" not in json.dumps(user)
    assert (
        _task("profile.yml", "Name the profile's user")["ansible.builtin.set_fact"][
            "agent_users_name"
        ]
        == "{{ 'hnx-agent-' ~ agent_users_slug }}"
    )


def test_the_role_writes_no_ssh_key_and_no_sudoers_file():
    body = "".join(p.read_text() for p in (ROLE / "tasks").glob("*.yml"))
    for module in ("authorized_key", "ansible.posix.authorized_key"):
        assert module not in body.replace("authorized_keys", "")
    assert "/sudoers" not in "".join(
        t.get("ansible.builtin.copy", {}).get("dest", "")
        + t.get("ansible.builtin.template", {}).get("dest", "")
        for f in ("profile.yml", "mount.yml", "main.yml")
        for t in _tasks(f)
    )


def test_the_user_is_denied_at_and_cron_and_linger_is_turned_off():
    deny = _task("profile.yml", "Deny the user at and cron")
    assert deny["loop"] == ["{{ agent_users_at_deny }}", "{{ agent_users_cron_deny }}"]
    assert deny["ansible.builtin.lineinfile"]["line"] == "{{ agent_users_name }}"
    linger = _task("profile.yml", "Turn linger off")
    assert linger["ansible.builtin.command"]["argv"] == [
        "loginctl",
        "disable-linger",
        "{{ agent_users_name }}",
    ]
    assert (
        linger["when"] == "agent_users_linger.stat.exists"
    )  # idempotent: nothing to turn off, no change


def test_the_controller_joins_each_group_and_must_already_exist():
    names = [t["name"] for t in _tasks("main.yml")]
    assert names.index("Check that the controller's account exists") < names.index(
        "Put the controller in each agent group (the only member besides the agent itself)"
    )
    t = _task("main.yml", "Put the controller")
    assert t["ansible.builtin.user"]["append"] is True
    assert (
        t["ansible.builtin.user"]["create_home"] is False
    )  # else the module creates a missing home
    assert (
        t["ansible.builtin.user"]["groups"]
        == "{{ agent_users_profiles | map('regex_replace', '^', 'hnx-agent-') | list }}"
    )
    assert (
        _task("main.yml", "Check that the controller")["ansible.builtin.getent"]["database"]
        == "passwd"
    )


def test_the_output_root_is_root_owned_setgid_in_the_profile_group():
    d = _task("profile.yml", "Create the profile's output root")["ansible.builtin.file"]
    assert (d["owner"], d["group"], d["mode"], d["state"]) == (
        "root",
        "{{ agent_users_name }}",
        "2770",
        "directory",
    )
    assert d["path"] == "{{ agent_users_where }}"


def test_prune_is_off_unless_asked_and_never_deletes_data():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["agent_users_prune"] is False
    assert (
        _task("main.yml", "Remove what is no longer declared")["when"] == "agent_users_prune | bool"
    )
    for t in _tasks("prune.yml"):
        user = t.get("ansible.builtin.user")
        if user:
            assert user["remove"] is False
        f = t.get("ansible.builtin.file")
        assert not f or f["path"].startswith("{{ agent_users_systemd_dir }}")  # only unit files


def _facts(tmp_path, root, slug, size="256M") -> dict:
    """The facts profile.yml's first task sets, and the mount unit it renders for them."""
    fact_task = _tasks("profile.yml")[0]
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "agent_users_output_root": root,
                "agent_users_slug": slug,
                "agent_users_output_size": size,
                "agent_users_gid": 1234,
                "ansible_managed": "managed",
            },
            "tasks": [
                fact_task,
                {
                    "ansible.builtin.copy": {
                        "dest": str(tmp_path / "unit"),
                        "content": "{{ lookup('template', '"
                        + str(ROLE / "templates/output-root.mount.j2")
                        + "') }}",
                    }
                },
                {
                    "ansible.builtin.copy": {
                        "dest": str(tmp_path / "facts.json"),
                        "content": "{{ {'unit': agent_users_unit, 'where': agent_users_where} | to_json }}",
                    }
                },
            ],
        }
    ]
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    import os

    r = subprocess.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "-e",
            f"ansible_python_interpreter={sys.executable}",
            str(tmp_path / "play.yml"),
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=dict(
            os.environ,
            ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"),
            ANSIBLE_HOME=str(tmp_path / ".a"),
            ANSIBLE_NOCOLOR="1",
        ),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return {
        **json.loads((tmp_path / "facts.json").read_text()),
        "text": (tmp_path / "unit").read_text(),
    }


def test_each_output_root_is_its_own_size_limited_tmpfs(tmp_path):
    got = _facts(tmp_path, "/var/lib/hnx-agent", "vault-ops", size="64M")
    assert got["where"] == "/var/lib/hnx-agent/vault-ops"
    # systemd's name for that path: '-' inside a segment is \x2d, '/' becomes '-'
    assert got["unit"] == "var-lib-hnx\\x2dagent-vault\\x2dops.mount"
    if shutil.which("systemd-escape"):
        want = subprocess.run(
            ["systemd-escape", "--path", "--suffix=mount", got["where"]],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert got["unit"] == want
    opts = dict(
        line.split("=", 1)
        for line in got["text"].splitlines()
        if "=" in line and not line.startswith("#")
    )
    assert opts["Where"] == got["where"] and opts["Type"] == "tmpfs" and opts["What"] == "tmpfs"
    assert opts["Options"] == "size=64M,mode=2770,uid=0,gid=1234,nosuid,nodev,noexec"


def test_the_mount_is_remounted_not_stopped_when_its_unit_changes():
    tasks = _tasks("mount.yml")
    remount = next(t for t in tasks if t["name"].startswith("Remount"))
    assert remount["ansible.builtin.systemd_service"]["state"] == "reloaded"
    start = next(t for t in tasks if t["name"].startswith("Mount it"))[
        "ansible.builtin.systemd_service"
    ]
    assert start["state"] == "started" and start["enabled"] is True
    assert (
        ROOT.joinpath("ansible/roles/agent_users/tasks/mount.yml")
        .read_text()
        .count("state: stopped")
        == 0
    )


# ---------------------------------------------------------------- --check and a user to be
def _profile_vars(tmp_path, slug) -> dict:
    return {
        "agent_users_slug": slug,
        "agent_users_output_root": str(tmp_path / "out"),
        "agent_users_systemd_dir": str(tmp_path / "systemd"),
        "agent_users_at_deny": str(tmp_path / "at.deny"),
        "agent_users_cron_deny": str(tmp_path / "cron.deny"),
        "agent_users_linger_dir": str(tmp_path / "linger"),
        "agent_users_output_filesystem": "tmpfs",
    }


def test_check_mode_passes_for_an_agent_user_that_does_not_exist_yet(tmp_path):
    """--check creates no user, so its group has no id to write into the mount unit: the unit is
    skipped with one line saying so, and nothing is written."""
    v = _profile_vars(tmp_path, "zz-not-there")
    r = run_role(tmp_path, "agent_users", "profile", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--check skips the mount unit of hnx-agent-zz-not-there" in r.stdout, r.stdout
    assert not (tmp_path / "systemd").exists() and not (tmp_path / "at.deny").exists()


def test_a_real_run_still_needs_the_group(tmp_path):
    v = {
        "agent_users_name": "hnx-agent-zz-not-there",
        "agent_users_unit": "x.mount",
        "agent_users_systemd_dir": str(tmp_path),
    }
    r = run_role(tmp_path, "agent_users", "mount", v)
    assert r.returncode != 0 and "Read the group's id" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "x.mount").exists()
