# SPDX-License-Identifier: Apache-2.0
"""The scoped_sudo role (ADR-0045 step 13): what a handler's rule may name, the swap that never
leaves sudo broken (with the real ``visudo``), and a converge with stand-in account commands."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
import yaml
from rolerun import ROOT, bare_site_config, fake, role_module, run_role

from tests.suite_policy import require_visudo_includes

pytestmark = pytest.mark.requires_tool("ansible-playbook")

MANIFEST = ROOT / "examples" / "broker" / "manifest.yml"
VISUDO = shutil.which("visudo", path=os.environ["PATH"] + ":/usr/sbin")
ACTIONS = [
    {"action": "service.restart", "handler": "handlers/service-restart.sh"},
    {"action": "service.status", "handler": "handlers/service-status.sh"},
    {"action": "memory.write", "handler": "builtin/lane"},
]


def _module(name):
    return role_module("scoped_sudo", name)


def tree(base: Path, *programs: str) -> Path:
    """A root of executables owned by whoever runs the test."""
    root = base / "root"
    for p in ("usr/bin/restart-app", "usr/bin/systemctl", *programs):
        f = root / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x\n")
        f.chmod(0o755)
    for d in (root, *(x for x in root.rglob("*") if x.is_dir())):
        d.chmod(0o755)
    return root


def params(base: Path, root: Path, handlers, **kw) -> dict:
    base.mkdir(exist_ok=True)
    (base / "passwd").write_text("root:x:0:0::/root:/bin/sh\nansible:x:900:900::/h:/bin/sh\n")
    (base / "group").write_text("root:x:0:\n")
    return {
        "handlers": handlers,
        "actions": ACTIONS,
        "reserved": ["root", "ansible", "hnx-breakglass"],
        "principals": {},
        "state": str(base / "accounts.json"),
        "accounts_file": str(base / "passwd"),
        "group_file": str(base / "group"),
        "path_root": str(root),
        "root_uid": os.getuid(),
        **kw,
    }


def handler(root, *command, action="service.restart", account="h-restart", **kw):
    command = (
        [str(root / command[0]), *command[1:]] if command else [str(root / "usr/bin/restart-app")]
    )
    return {"action": action, "account": account, "commands": [command], **kw}


# ---------------------------------------------------------------- the rules
@pytest.mark.requires_tool("visudo")
def test_the_rules_name_only_the_handlers_absolute_commands_and_pass_visudo(tmp_path):
    require_visudo_includes()
    root = tree(tmp_path)
    app = str(root / "usr/bin/restart-app")
    mod = _module("hnx_scoped_sudo")
    out = mod.plan(
        params(
            tmp_path / "p",
            root,
            [
                handler(root, "usr/bin/restart-app", "--unit=a.service", "a,b:c"),
                handler(root, "usr/bin/systemctl", "restart", "app.service",
                        action="service.status", account="h-status"),
            ],
        )
    )  # fmt: skip
    assert out["problems"] == [] and out["accounts"] == ["h-restart", "h-status"]
    assert f"h-restart ALL=(root) NOPASSWD: {app} --unit\\=a.service a\\,b\\:c\n" in out["content"]
    assert "systemctl restart app.service\n" in out["content"]
    assert "SETENV" not in out["content"] and "NOPASSWD: ALL" not in out["content"]
    bare = mod.plan(params(tmp_path / "q", root, [handler(root)]))
    assert f'NOPASSWD: {app} ""\n' in bare["content"]
    sudoers = _module("hnx_sudoers")
    (tmp_path / "d").mkdir()
    main = tmp_path / "sudoers"
    main.write_text(f"root ALL=(ALL:ALL) ALL\n@includedir {tmp_path / 'd'}\n")
    for text in (out["content"], bare["content"]):
        sudoers.apply(
            str(tmp_path / "d" / "hnx"), text, str(main), VISUDO, os.getuid(), os.getgid()
        )


REFUSED = [
    "bin/sh", "bin/bash", "usr/bin/python3.13", "usr/bin/perl", "usr/bin/vim.basic",
    "usr/bin/nano", "usr/bin/less", "usr/bin/find", "usr/bin/tar", "usr/bin/awk", "usr/bin/ssh",
    "usr/bin/rsync", "usr/bin/docker", "usr/bin/apt-get", "usr/bin/env", "usr/bin/tee",
    "usr/bin/nc.openbsd", "usr/bin/journalctl",
    "usr/bin/passwd", "usr/bin/mariadb", "usr/bin/mc", "usr/bin/sg", "usr/bin/newgrp",
    "usr/bin/run0", "usr/bin/systemd-inhibit", "usr/bin/choom", "usr/bin/setarch",
    "usr/bin/ansible-playbook", "usr/bin/tcpdump", "usr/bin/bsdtar", "usr/bin/usermod",
    "usr/bin/useradd", "usr/bin/userdel", "usr/bin/groupmod", "usr/bin/chpasswd",
    "usr/bin/chmod", "usr/bin/chown", "usr/bin/chgrp", "usr/bin/setfacl",
    "usr/bin/cp", "usr/bin/mv", "usr/bin/ln", "usr/bin/install", "usr/bin/dd", "usr/bin/pydoc3",
    "usr/bin/zless", "usr/bin/zmore", "usr/bin/dmesg", "usr/bin/pct", "usr/bin/qm",
    "usr/bin/virsh", "usr/bin/ld.so", "usr/bin/ld-linux-x86-64.so.2",
    *[f"usr/bin/{n}" for n in ["ssh-agent", "ssh-keygen", "rm", "patch", "sysctl", "modprobe"]],
    *[f"usr/bin/{n}" for n in ["gpg", "crun", "rclone", "rlwrap", "systemd-tmpfiles", "lynx"]],
    *[f"usr/bin/{n}" for n in ["dnsmasq", "openvpn", "wg-quick", "nft", "adduser", "login", "gpasswd"]],
]  # fmt: skip


@pytest.mark.parametrize("program", REFUSED)
def test_a_program_that_starts_programs_is_refused(tmp_path, program):
    root = tree(tmp_path, program)
    out = _module("hnx_scoped_sudo").plan(params(tmp_path / "p", root, [handler(root, program)]))
    assert out["problems"] and " is a" in out["problems"][0] and out["content"] == "", out


@pytest.mark.parametrize(
    "command,words",
    [
        (["usr/bin/restart-app", "*"], "not a fixed plain word"),
        (["usr/bin/restart-app", "a?"], "not a fixed plain word"),
        (["usr/bin/restart-app", "[ab]"], "not a fixed plain word"),
        (["usr/bin/restart-app", "^.*$"], "not a fixed plain word"),
        (["usr/bin/restart-app", "a b"], "not a fixed plain word"),
        (["usr/bin/restart-app", "a\nroot ALL=(ALL) ALL"], "not a fixed plain word"),
        (["usr/bin/restart-app", '""'], "not a fixed plain word"),
        (["usr/bin/systemctl", "status", "a.service"], "anything else may page"),
        (["usr/bin/systemctl", "edit", "a.service"], "anything else may page"),
        (["usr/bin/systemctl", "restart"], "anything else may page"),
        (["usr/bin/systemctl", "restart", "--host=x", "a.service"], "anything else may page"),
    ],
)
def test_an_argument_that_is_not_fixed_is_refused(tmp_path, command, words):
    root = tree(tmp_path)
    out = _module("hnx_scoped_sudo").plan(params(tmp_path / "p", root, [handler(root, *command)]))
    assert words in " ".join(out["problems"]) and out["content"] == "", out


@pytest.mark.parametrize(
    "commands,words",
    [
        ([["restart-app"]], "not a plain absolute path"),
        ([["ALL"]], "not a plain absolute path"),
        ([["SETENV: /usr/bin/x"]], "not a plain absolute path"),
        ([["/usr/bin/../bin/x"]], "not a plain absolute path"),
        ([["/usr/bin/"]], "not a plain absolute path"),
        ([["/usr/bin/x*"]], "not a plain absolute path"),
        (["/usr/bin/x"], "a command is a list"),
        ([], "no commands"),
    ],
)
def test_what_is_no_command_is_refused(tmp_path, commands, words):
    root = tree(tmp_path)
    h = {"action": "service.restart", "account": "h-restart", "commands": commands}
    out = _module("hnx_scoped_sudo").plan(params(tmp_path / "p", root, [h]))
    assert words in " ".join(out["problems"]), out


def test_a_path_somebody_else_can_write_or_a_link_is_refused(tmp_path):
    mod = _module("hnx_scoped_sudo")

    def problem(name, change, command="usr/bin/restart-app", uid=None):
        root = tree(tmp_path / name)
        change(root)
        p = params(tmp_path / name / "p", root, [handler(root, command)])
        if uid is not None:
            p["root_uid"] = uid
        return " ".join(mod.plan(p)["problems"])

    assert problem("ok", lambda r: None) == ""
    assert "writable" in problem("file", lambda r: (r / "usr/bin/restart-app").chmod(0o775))
    assert "writable" in problem("dir", lambda r: (r / "usr").chmod(0o757))
    assert "not root's" in problem("owner", lambda r: None, uid=os.getuid() + 1)
    link = lambda r: (r / "usr/bin/alias").symlink_to(r / "usr/bin/restart-app")  # noqa: E731
    assert "is a link" in problem("link", link, "usr/bin/alias")
    linked = lambda r: (r / "bin").symlink_to(r / "usr/bin")  # noqa: E731
    assert "is a link" in problem("linkdir", linked, "bin/restart-app")
    assert "does not exist" in problem("gone", lambda r: None, "usr/bin/nothing")
    noexec = lambda r: (r / "usr/bin/restart-app").chmod(0o644)  # noqa: E731
    assert "not an executable" in problem("noexec", noexec)


def test_accounts_are_one_per_handler_and_only_the_roles_own(tmp_path):
    root = tree(tmp_path)
    mod = _module("hnx_scoped_sudo")

    def problems(name, *handlers):
        return " ".join(mod.plan(params(tmp_path / name, root, list(handlers)))["problems"])

    two = handler(root, action="service.status")
    assert "two handlers share it" in problems("a", handler(root), two)
    assert "listed twice" in problems("b", handler(root), handler(root, account="h-other"))
    for reserved in ("root", "ansible", "hnx-breakglass", "hnx-agent-x"):
        assert "not a handler's account" in problems("c", handler(root, account=reserved))
    assert "plain user name" in problems("d", handler(root, account="a b"))
    extra = handler(root, setenv=True)
    assert "action, account and commands only" in problems("e", extra)
    (tmp_path / "f").mkdir()
    p = params(tmp_path / "f", root, [handler(root, account="bob")])
    Path(p["accounts_file"]).write_text("bob:x:5:5::/h:/bin/sh\n")
    assert "did not make it" in " ".join(mod.plan(p)["problems"])


def test_a_handler_taken_out_of_the_manifest_loses_its_rule_and_account(tmp_path):
    root = tree(tmp_path)
    mod = _module("hnx_scoped_sudo")
    p = params(tmp_path / "p", root, [handler(root)], actions=[ACTIONS[1]])
    Path(p["state"]).write_text('["h-restart", "h-old", "h-deleted"]')
    with Path(p["accounts_file"]).open("a") as f:
        f.write("h-restart:x:5:5::/n:/bin/sh\nh-old:x:6:6::/n:/bin/sh\n")
    out = mod.plan(p)
    assert out["problems"] == [] and out["content"] == "" and out["accounts"] == []
    assert out["removed"] == ["h-old", "h-restart"]
    assert out["known"] == ["h-deleted", "h-old", "h-restart"]
    lane = handler(root, action="memory.write")
    assert mod.plan(params(tmp_path / "q", root, [lane]))["accounts"] == []


def test_what_cannot_be_read_is_a_problem(tmp_path):
    root = tree(tmp_path)
    p = params(tmp_path / "p", root, [])
    p["accounts_file"] = str(tmp_path / "none")
    assert "could not measure" in _module("hnx_scoped_sudo").plan(p)["problems"][0]


# ---------------------------------------------------------------- the swap
def host(base: Path):
    (base / "d").mkdir(parents=True)
    (base / "d" / "other").write_text("alice ALL=(ALL) ALL\n")
    main = base / "sudoers"
    main.write_text(f"root ALL=(ALL:ALL) ALL\n@includedir {base / 'd'}\n")
    return str(main), str(base / "d" / "hnx")


def judge(path: Path, fail_on: int = 0) -> str:
    """A visudo that records what it was asked and fails on one call."""
    log = str(path) + ".log"
    return fake(
        path,
        "import sys\n"
        f"open({log!r}, 'a').write(open(sys.argv[-1]).read() + '=====\\n')\n"
        f"sys.exit(1 if open({log!r}).read().count('=====') == {fail_on} else 0)\n",
    )


def apply(mod, main, dest, text, cli, **kw):
    return mod.apply(dest, text, main, cli, os.getuid(), os.getgid(), **kw)


@pytest.mark.parametrize(
    "fail_on,words", [(1, "refuses the new file"), (2, "whole set"), (3, "old file is back")]
)
def test_a_failed_check_leaves_the_old_file(tmp_path, fail_on, words):
    mod = _module("hnx_sudoers")
    main, dest = host(tmp_path)
    Path(dest).write_text("old ALL=(ALL) ALL\n")
    with pytest.raises(mod.Refused, match=words):
        apply(mod, main, dest, "new ALL=(ALL) ALL\n", judge(tmp_path / "v", fail_on))
    assert Path(dest).read_text() == "old ALL=(ALL) ALL\n"
    assert sorted(p.name for p in (tmp_path / "d").iterdir()) == ["hnx", "other"]


def test_the_whole_set_is_judged_with_the_new_file_in_it(tmp_path):
    mod = _module("hnx_sudoers")
    main, dest = host(tmp_path)
    cli = judge(tmp_path / "v")
    assert apply(mod, main, dest, "new ALL=(ALL) ALL\n", cli) is True
    seen = Path(cli + ".log").read_text().split("=====\n")
    assert seen[0] == "new ALL=(ALL) ALL\n" and "root ALL" in seen[1] and "root ALL" in seen[2]
    assert Path(dest).stat().st_mode & 0o777 == 0o440
    assert apply(mod, main, dest, "new ALL=(ALL) ALL\n", cli) is False
    assert apply(mod, main, dest, None, cli) is True and not Path(dest).exists()
    Path(dest).write_text("x\n")
    with pytest.raises(mod.Refused, match="old file is back"):
        apply(mod, main, dest, None, judge(tmp_path / "w", 2))
    assert Path(dest).read_text() == "x\n"


@pytest.mark.requires_tool("visudo")
def test_the_real_visudo_refuses_a_broken_file(tmp_path):
    mod = _module("hnx_sudoers")
    main, dest = host(tmp_path)
    with pytest.raises(mod.Refused, match="refuses the new file"):
        apply(mod, main, dest, "this is not sudoers\n", VISUDO)
    assert not Path(dest).exists()


@pytest.mark.requires_tool("visudo")
def test_the_real_visudo_refuses_a_clash_with_the_set(tmp_path):
    require_visudo_includes()
    mod = _module("hnx_sudoers")
    main, dest = host(tmp_path)
    alias = "Cmnd_Alias HNX = /usr/bin/true\nbob ALL=(ALL) HNX\n"
    (tmp_path / "d" / "other").write_text(alias)
    with pytest.raises(
        mod.Refused, match=r"(?i)already defined|multiple occurrences|redefin|duplicate Cmnd_Alias"
    ):
        apply(mod, main, dest, alias, VISUDO)
    assert not Path(dest).exists()


def test_check_mode_a_skipped_name_and_a_folder_nothing_includes(tmp_path):
    mod = _module("hnx_sudoers")
    main, dest = host(tmp_path)
    cli = judge(tmp_path / "v")
    assert apply(mod, main, dest, "new ALL=(ALL) ALL\n", cli, check=True) is True
    assert not Path(dest).exists()
    with pytest.raises(mod.Refused, match="sudo skips"):
        apply(mod, main, str(tmp_path / "d" / "a.conf"), "x\n", cli)
    with pytest.raises(mod.Refused, match="does not include"):
        apply(mod, main, str(tmp_path / "elsewhere"), "x\n", cli)
    Path(dest).symlink_to(tmp_path / "d" / "other")
    with pytest.raises(mod.Refused, match="is a link"):
        apply(mod, main, dest, "x\n", cli)


# ---------------------------------------------------------------- the role
@pytest.mark.requires_tool("visudo")
def test_the_role_writes_the_rules_and_takes_them_away(tmp_path):
    require_visudo_includes()
    root = tree(tmp_path)
    base = tmp_path / "h"
    (base / "d").mkdir(parents=True)
    main = base / "sudoers"
    main.write_text(f"root ALL=(ALL:ALL) ALL\n@includedir {base / 'd'}\n")
    (base / "passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    (base / "group").write_text("root:x:0:\n")
    bin_dir = base / "bin"
    bin_dir.mkdir()
    for name in ("useradd", "usermod", "groupadd"):
        fake(
            bin_dir / name,
            f"import sys\nopen({str(base / 'calls')!r}, 'a').write("
            f"{name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}"}
    # the stand-ins create nothing, so the account is a group every Debian has and no user
    v = {
        "scoped_sudo_manifest": str(MANIFEST),
        "scoped_sudo_handlers": [handler(root, account="users")],
        "scoped_sudo_ssh_group": "staff",
        "scoped_sudo_dropin": str(base / "d" / "hnx-scoped-sudo"),
        "scoped_sudo_sudoers_file": str(main),
        "scoped_sudo_state_dir": str(base / "state"),
        "scoped_sudo_accounts_file": str(base / "passwd"),
        "scoped_sudo_group_file": str(base / "group"),
        "scoped_sudo_principals_dir": str(base / "principals"),
        "scoped_sudo_path_root": str(root),
        "scoped_sudo_root_uid": os.getuid(),
        "scoped_sudo_owner_uid": os.getuid(),
        "scoped_sudo_owner_gid": os.getgid(),
    }
    off = run_role(tmp_path, "scoped_sudo", "main", {**v, "scoped_sudo_manifest": ""}, env=env)
    assert off.returncode == 0 and not (base / "state").exists(), off.stdout + off.stderr
    bad = {**v, "scoped_sudo_handlers": [handler(root, "usr/bin/restart-app", "*")]}
    r = run_role(tmp_path, "scoped_sudo", "main", bad, env=env)
    assert r.returncode != 0 and not (base / "calls").exists()
    assert not (base / "d" / "hnx-scoped-sudo").exists()
    r = run_role(tmp_path, "scoped_sudo", "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    rule = (base / "d" / "hnx-scoped-sudo").read_text()
    assert f'users ALL=(root) NOPASSWD: {root / "usr/bin/restart-app"} ""\n' in rule
    assert yaml.safe_load((base / "state" / "accounts.json").read_text()) == ["users"]
    missing = run_role(
        tmp_path, "scoped_sudo", "main", {**v, "scoped_sudo_manifest": str(base / "no")}, env=env
    )
    assert missing.returncode != 0 and (base / "d" / "hnx-scoped-sudo").read_text() == rule
    # the handler leaves the manifest: rule gone, account expired, its principals file removed
    (base / "passwd").write_text("users:x:5:5::/n:/bin/sh\n")
    (base / "principals").mkdir()
    (base / "principals" / "users").write_text("users\n")
    (base / "manifest.yml").write_text("actions: []\n")
    (base / "calls").unlink()
    gone = {**v, "scoped_sudo_manifest": str(base / "manifest.yml")}
    r = run_role(tmp_path, "scoped_sudo", "main", gone, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (base / "d" / "hnx-scoped-sudo").exists()
    assert not (base / "principals" / "users").exists()
    calls = (base / "calls").read_text()
    assert "-e 1970-01-01" in calls and "-s /usr/sbin/nologin" in calls
    assert run_role(tmp_path, "scoped_sudo", "main", v, env=env).returncode == 0
    r = run_role(tmp_path, "scoped_sudo", "remove", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (base / "d" / "hnx-scoped-sudo").exists()


@pytest.mark.parametrize(
    "argument",
    ["/tmp/x", "/var/tmp/x", "/dev/shm/x", "/home/a/x", "--file=/tmp/x", "-f/tmp/x",
     "/etc/../tmp/x", "//tmp/x", "a,/home", "/run/user/1/x", "/var/run/user/1/x"],
)  # fmt: skip
def test_an_argument_in_a_place_others_write_is_refused(tmp_path, argument):
    root = tree(tmp_path)
    out = _module("hnx_scoped_sudo").plan(
        params(tmp_path / "p", root, [handler(root, "usr/bin/restart-app", argument)])
    )
    assert "a place others can write" in out["problems"][0] and out["content"] == "", out


def test_a_bad_handler_loses_its_rule_and_keeps_no_other_alive(tmp_path):
    root = tree(tmp_path)
    mod = _module("hnx_scoped_sudo")
    good = handler(root)
    bad = handler(root, "usr/bin/restart-app", "*", action="service.status", account="h-status")
    p = params(tmp_path / "p", root, [bad, good])
    Path(p["state"]).write_text('["h-gone", "h-restart", "h-status"]')
    with open(p["accounts_file"], "a") as fh:
        fh.write("".join(f"{a}:x:1:1::/n:/bin/sh\n" for a in ("h-gone", "h-restart", "h-status")))
    out = mod.plan(p)
    assert len(out["problems"]) == 1 and out["measured"]
    assert "h-restart ALL=" in out["content"] and "h-status" not in out["content"]
    assert out["removed"] == ["h-gone"] and out["accounts"] == ["h-restart"]
    # an entry that names no account: nobody is expired on a guess
    assert mod.plan({**p, "handlers": [good, "nonsense"]})["removed"] == []
    assert mod.plan({**p, "accounts_file": str(tmp_path / "none")})["measured"] is False


def test_a_handlers_principal_under_another_account_is_refused(tmp_path):
    root = tree(tmp_path)
    mod = _module("hnx_scoped_sudo")
    listed = {"ansible": ["hnx-deploy", "h-restart"], "h-restart": ["h-restart"]}
    out = mod.plan(params(tmp_path / "p", root, [handler(root)], principals=listed))
    assert "is listed under ansible" in out["problems"][0] and out["content"] == ""


@pytest.mark.requires_tool("visudo")
def test_the_role_takes_access_away_before_it_fails_on_another_handler(tmp_path):
    """Stand-in visudo, so that it runs wherever the account commands can be faked."""
    root = tree(tmp_path)
    base = tmp_path / "h"
    (base / "d").mkdir(parents=True)
    main = base / "sudoers"
    main.write_text(f"root ALL=(ALL:ALL) ALL\n@includedir {base / 'd'}\n")
    (base / "d" / "hnx-scoped-sudo").write_text("daemon ALL=(root) NOPASSWD: ALL\n")
    (base / "passwd").write_text("daemon:x:1:1::/n:/bin/sh\n")
    (base / "group").write_text("root:x:0:\n")
    (base / "state").mkdir()
    (base / "state" / "accounts.json").write_text('["daemon"]')
    bin_dir = base / "bin"
    bin_dir.mkdir()
    for name in ("useradd", "usermod", "groupadd"):
        fake(
            bin_dir / name,
            f"import sys\nopen({str(base / 'calls')!r}, 'a').write("
            f"{name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    v = {
        "scoped_sudo_manifest": str(MANIFEST),
        "scoped_sudo_handlers": [handler(root, "usr/bin/restart-app", "*", account="users")],
        "scoped_sudo_ssh_group": "staff",
        "scoped_sudo_dropin": str(base / "d" / "hnx-scoped-sudo"),
        "scoped_sudo_sudoers_file": str(main),
        "scoped_sudo_visudo_cli": fake(base / "visudo", "raise SystemExit(0)\n"),
        "scoped_sudo_state_dir": str(base / "state"),
        "scoped_sudo_accounts_file": str(base / "passwd"),
        "scoped_sudo_group_file": str(base / "group"),
        "scoped_sudo_principals_dir": str(base / "principals"),
        "scoped_sudo_path_root": str(root),
        "scoped_sudo_root_uid": os.getuid(),
        "scoped_sudo_owner_uid": os.getuid(),
        "scoped_sudo_owner_gid": os.getgid(),
    }
    r = run_role(
        tmp_path, "scoped_sudo", "main", v, env={"PATH": f"{bin_dir}:{os.environ['PATH']}"}
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "not a fixed plain word" in out, out
    assert not (base / "d" / "hnx-scoped-sudo").exists()


def test_the_modules_load_with_a_sites_bare_ansible_cfg(tmp_path):
    root = tree(tmp_path)
    (tmp_path / "passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    (tmp_path / "group").write_text("root:x:0:\n")
    v = {
        "scoped_sudo_manifest": str(MANIFEST),
        "scoped_sudo_handlers": [handler(root)],
        "scoped_sudo_state_dir": str(tmp_path / "state"),
        "scoped_sudo_accounts_file": str(tmp_path / "passwd"),
        "scoped_sudo_group_file": str(tmp_path / "group"),
        "scoped_sudo_path_root": str(root),
        "scoped_sudo_root_uid": os.getuid(),
    }
    r = run_role(tmp_path, "scoped_sudo", "validate", v, env=bare_site_config(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "argument",
    ["app.conf", "--config=conf/app.yml", "conf/app", "../x", "..", "-fconf/x", "-fapp.conf"],
)
def test_a_relative_path_is_refused(tmp_path, argument):
    root = tree(tmp_path)
    out = _module("hnx_scoped_sudo").plan(
        params(tmp_path / "p", root, [handler(root, "usr/bin/restart-app", argument)])
    )
    assert "working directory that the handler chooses" in out["problems"][0], out


@pytest.mark.parametrize(
    "argument", ["--unit=a.service", "a,b:c", "--file=/etc/app.conf", "-f/etc/app.conf", "192.0.2"]
)
def test_what_is_no_relative_path_stays(tmp_path, argument):
    root = tree(tmp_path)
    out = _module("hnx_scoped_sudo").plan(
        params(tmp_path / "p", root, [handler(root, "usr/bin/restart-app", argument)])
    )
    assert out["problems"] == [], out


def test_an_account_that_loses_its_access_is_named_first_and_reserved_ones_stay(tmp_path):
    root = tree(tmp_path)
    mod = _module("hnx_scoped_sudo")
    p = params(tmp_path / "p", root, [handler(root, action="service.restrat")])
    Path(p["state"]).write_text('["ansible", "h-old", "h-restart"]')
    with open(p["accounts_file"], "a") as fh:
        fh.write("h-old:x:1:1::/n:/bin/sh\nh-restart:x:2:2::/n:/bin/sh\n")
    out = mod.plan(p)
    assert out["removed"] == ["h-old", "h-restart"]  # ansible is reserved and in passwd
    assert out["notes"] == [
        "h-old loses its access because no handler names it",
        "h-restart loses its access because its handler names no action of the manifest: "
        "service.restrat",
    ]
    (tmp_path / "manifest.yml").write_text("actions: []\n")
    v = {
        "scoped_sudo_manifest": str(tmp_path / "manifest.yml"),
        "scoped_sudo_handlers": [handler(root)],
        "scoped_sudo_state_dir": str(tmp_path / "state"),
        "scoped_sudo_accounts_file": p["accounts_file"],
        "scoped_sudo_group_file": p["group_file"],
        "scoped_sudo_path_root": str(root),
        "scoped_sudo_root_uid": os.getuid(),
    }
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "accounts.json").write_text('["h-restart"]')
    r = run_role(tmp_path, "scoped_sudo", "validate", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "h-restart loses its access because its handler names no action" in r.stdout
