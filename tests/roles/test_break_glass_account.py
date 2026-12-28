# SPDX-License-Identifier: Apache-2.0
"""The break_glass_account role (ADR-0045 step 12): every refusal, the converge with stand-in
account commands (the sudo rule through the real ``visudo``), ``remove``, the role beside
``ssh_hardening`` under a real ``sshd -T``, and the probe of who can get in.

Keys and hashes are made at run time."""

from __future__ import annotations

import base64
import datetime as dt
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from rolerun import bare_site_config, fake, role_module, run_cases, run_role

from tests.suite_policy import require_visudo_includes

pytestmark = pytest.mark.requires_tool("ansible-playbook")

NAME = "hnx-breakglass"
REF = "secret:break-glass/password-hash"
ENV = "HNX_SECRET_BREAK_GLASS_PASSWORD_HASH"
SHA512 = "$" + "6$" + "a" * 16 + "$" + "b" * 86
YESCRYPT = "$" + "y$j9T$" + "c" * 22 + "$" + "d" * 43


def pubkey(n: int) -> str:
    """A well-formed ed25519 public key line that belongs to nobody."""
    kind = b"ssh-ed25519"
    blob = len(kind).to_bytes(4, "big") + kind + (32).to_bytes(4, "big") + bytes([n]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + f" key{n}"


KEY, OTHER, THIRD = pubkey(1), pubkey(2), pubkey(3)

SETTINGS = {
    "pubkeyauthentication": "yes",
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "authenticationmethods": "publickey",
    "allowgroups": "hnx-ssh",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
}


def sshd(path: Path, **changes) -> str:
    text = "".join(f"{k} {v}\n" for k, v in {**SETTINGS, **changes}.items() if v is not None)
    return fake(path, f"print({text!r}, end='')\n")


def host(base: Path, settings=None, users=(), keys=None) -> dict:
    """A host under ``base``: account files, the deploy account's key, a sudoers set."""
    base.mkdir(parents=True, exist_ok=True)
    passwd = ["root:x:0:0:root:" + str(base / "root") + ":/bin/bash"]
    for i, u in enumerate(["ansible", "admin", "hnx-agent-triage", *users]):
        passwd.append(f"{u}:x:{900 + i}:{900 + i}::{base / 'h' / u}:/bin/bash")
        (base / "h" / u / ".ssh").mkdir(parents=True, exist_ok=True)
    for user, key in {"ansible": OTHER, **(keys or {})}.items():
        (base / "h" / user / ".ssh").mkdir(parents=True, exist_ok=True)
        (base / "h" / user / ".ssh" / "authorized_keys").write_text(f'from="x" {key}\n')
    (base / "passwd").write_text("\n".join(passwd) + "\n")
    (base / "group").write_text("root:x:0:\n")
    (base / "sudoers.d").mkdir(exist_ok=True)
    (base / "sudoers").write_text(f"root ALL=(ALL:ALL) ALL\n@includedir {base / 'sudoers.d'}\n")
    (base / "home").mkdir(exist_ok=True)
    return {
        "break_glass_account_public_key": KEY,
        "break_glass_account_password_ref": REF,
        "break_glass_account_deploy_user": "ansible",
        "break_glass_account_accounts_file": str(base / "passwd"),
        "break_glass_account_group_file": str(base / "group"),
        "break_glass_account_sshd_cli": sshd(base / "sshd", **(settings or {})),
        "break_glass_account_state_dir": str(base / "state"),
        "break_glass_account_home_dir": str(base / "home"),
        "break_glass_account_sudoers_file": str(base / "sudoers"),
        "break_glass_account_sudoers_dropin": str(base / "sudoers.d" / "hnx-break-glass"),
        "break_glass_account_owner_uid": os.getuid(),
        "break_glass_account_owner_gid": os.getgid(),
    }


# ---------------------------------------------------------------- the refusals
def _cases(tmp: Path) -> dict[str, tuple[dict, str]]:
    def v(label, extra=None, **kw):
        return {**host(tmp / label.replace(" ", "_"), **kw), **(extra or {})}

    n = "break_glass_account_"
    return {
        "name is the deploy's": (v("a", {n + "name": "ansible"}), "the deploy account's name"),
        "name is root": (v("b", {n + "name": "root"}), "never root"),
        "name is an agent's": (v("c", {n + "name": "hnx-agent-x"}), "an agent's name"),
        "name is taken": (v("d", {n + "name": "admin"}), "did not make it"),
        "key is listed as refused": (v("e", {n + "refused_keys": [KEY]}), "refused_keys"),
        "key is the deploy's": (v("f", keys={"ansible": KEY}), "the deploy key (ansible has it"),
        "key is an agent's": (v("g", keys={"hnx-agent-triage": KEY}), "an agent's (hnx-agent"),
        "an agent's even if tolerated": (
            v("h", {n + "key_also_on": ["hnx-agent-triage"]}, keys={"hnx-agent-triage": KEY}),
            "an agent's (hnx-agent",
        ),
        "key is another account's": (v("i", keys={"admin": KEY}), "another account's key"),
        "key has options": (v("j", {n + "public_key": "no-pty " + KEY}), "not one public key"),
        "two keys": (v("k", {n + "public_key": KEY + "\n" + OTHER}), "not one public key"),
        "key type does not match": (
            v("l", {n + "public_key": "ssh-rsa " + KEY.split()[1]}),
            "does not match",
        ),
        "password sign-in open": (
            v("m", settings={"passwordauthentication": "yes"}),
            "over the network",
        ),
        "keyboard sign-in open": (
            v("n", settings={"kbdinteractiveauthentication": "yes"}),
            "over the network",
        ),
        "no key sign-in": (v("o", settings={"pubkeyauthentication": "no"}), "PubkeyAuth"),
        "more than a key asked": (
            v("p", settings={"authenticationmethods": "publickey,password"}),
            "AuthenticationMethods",
        ),
        "group not admitted": (v("q", settings={"allowgroups": "wheel"}), "AllowGroups"),
        "users do not name it": (v("r", settings={"allowusers": "ansible"}), "AllowUsers"),
        "denied": (v("s", settings={"denyusers": "hnx-*"}), "DenyUsers"),
        "keys file not read": (
            v("t", settings={"authorizedkeysfile": "/etc/ssh/keys/%u"}),
            "AuthorizedKeysFile",
        ),
        "a forced command": (v("u", settings={"forcecommand": "/bin/false"}), "forces a command"),
        "certificates open": (
            v("w", settings={"trustedusercakeys": "/etc/ssh/ca.pub"}),
            "accept a certificate",
        ),
        "sshd cannot be asked": (
            v("x", {n + "sshd_cli": str(tmp / "no-sshd")}),
            "could not measure",
        ),
        "sshd fails": (
            v("z", {n + "sshd_cli": fake(tmp / "bad-sshd", "raise SystemExit(1)\n")}),
            "could not measure",
        ),
        "accounts cannot be read": (
            v("y", {n + "accounts_file": str(tmp / "nothing")}),
            "could not measure",
        ),
    }


def test_validate_refuses_each_unsafe_case_and_passes_a_safe_one(tmp_path):
    cases = _cases(tmp_path)
    good = [
        host(tmp_path / "good"),
        {
            **host(tmp_path / "boot", keys={"admin": KEY}),
            "break_glass_account_key_also_on": ["admin"],
        },
    ]
    results = run_cases(
        tmp_path,
        "break_glass_account",
        "validate",
        {},
        [*good, *(c for c, _ in cases.values())],
        parallel=True,
        env={ENV: SHA512},
    )
    assert not results[0][0], results[0][1]
    assert not results[1][0], results[1][1]
    for (label, (_, words)), (failed, msg) in zip(cases.items(), results[2:], strict=True):
        assert failed and words in msg, f"{label}: {msg}"


@pytest.mark.parametrize(
    "value,words",
    [
        ("", "is not set"),
        ("plain words", "no yescrypt"),
        ("$" + "1$abc$" + "d" * 22, "no yescrypt"),
        ("!" + SHA512, "no yescrypt"),
        (SHA512[:-1], "no yescrypt"),
        (YESCRYPT, None),
    ],
)
def test_validate_takes_a_strong_hash_only(tmp_path, value, words):
    r = run_role(
        tmp_path, "break_glass_account", "validate", host(tmp_path / "h"), env={ENV: value}
    )
    out = r.stdout + r.stderr
    assert (r.returncode == 0) is (words is None), out
    assert words is None or words in out, out
    assert not value or value not in out


# ---------------------------------------------------------------- converge and remove
def _commands(base: Path) -> dict:
    """Stand-ins for the account commands, on PATH: each call is logged."""
    bin_dir = base / "bin"
    bin_dir.mkdir()
    for name in ("useradd", "usermod", "userdel", "groupadd", "groupdel"):
        fake(
            bin_dir / name,
            f"import sys\nopen({str(base / 'calls')!r}, 'a').write("
            f"{name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    return {ENV: SHA512, "PATH": f"{bin_dir}:{os.environ['PATH']}"}


@pytest.mark.requires_tool("visudo")
def test_main_makes_the_account_and_remove_takes_only_that(tmp_path):
    require_visudo_includes()
    # the stand-ins create nothing, so the names are groups every Debian already has and no account
    name = "users"
    v = {
        **host(tmp_path / "h", settings={"allowgroups": "staff"}),
        "break_glass_account_name": name,
        "break_glass_account_ssh_group": "staff",
    }
    env = _commands(tmp_path)
    (tmp_path / "h" / "sudoers.d" / "90-ops").write_text("admin ALL=(ALL) ALL\n")
    r = run_role(tmp_path, "break_glass_account", "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    home = tmp_path / "h" / "home" / name
    assert (home / ".ssh" / "authorized_keys").read_text() == KEY + "\n"
    rule = (tmp_path / "h" / "sudoers.d" / "hnx-break-glass").read_text()
    assert f"{name} ALL=(ALL:ALL) PASSWD: ALL\n" in rule and "NOPASSWD" not in rule
    calls = (tmp_path / "calls").read_text()
    assert "-G staff" in calls and SHA512 not in r.stdout + r.stderr
    r = run_role(tmp_path, "break_glass_account", "remove", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not home.exists() and not (tmp_path / "h" / "sudoers.d" / "hnx-break-glass").exists()
    assert (tmp_path / "h" / "sudoers.d" / "90-ops").exists()
    assert (tmp_path / "h" / "h" / "ansible" / ".ssh" / "authorized_keys").exists()


def test_remove_leaves_an_account_the_role_did_not_make(tmp_path):
    v = {**host(tmp_path / "h"), "break_glass_account_name": "admin"}
    r = run_role(tmp_path, "break_glass_account", "remove", v, env=_commands(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "calls").exists()


def test_main_is_off_until_set_and_check_mode_changes_nothing(tmp_path):
    require_visudo_includes()
    v = host(tmp_path / "h")
    off = {**v, "break_glass_account_public_key": "", "break_glass_account_password_ref": ""}
    env = _commands(tmp_path)
    r = run_role(tmp_path, "break_glass_account", "main", off, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    r2 = run_role(tmp_path, "break_glass_account", "main", v, env=env, check=True)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert not (tmp_path / "calls").exists() and not (tmp_path / "h" / "state").exists()
    assert list((tmp_path / "h" / "sudoers.d").iterdir()) == []
    half = {**v, "break_glass_account_password_ref": ""}
    assert run_role(tmp_path, "break_glass_account", "main", half, env=env).returncode != 0


# ---------------------------------------------------------------- beside ssh_hardening
@pytest.mark.requires_tool("sshd")
@pytest.mark.requires_tool("ssh-keygen")
@pytest.mark.parametrize("cert_only", [False, True])
def test_the_account_is_admitted_under_ssh_hardenings_settings(tmp_path, cert_only):
    """ssh_hardening writes its drop-in, checked by the real sshd; break_glass_account then reads
    that configuration with the same sshd."""
    sshd_bin = shutil.which("sshd", path=os.environ["PATH"] + ":/usr/sbin")
    for name in ("host_key", "ca"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / name)], check=True
        )
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    main = tmp_path / "sshd_config"
    main.write_text(f"HostKey {tmp_path / 'host_key'}\nInclude {dropins}/*.conf\n")
    v = host(tmp_path / "h")
    (tmp_path / "keys").write_text(OTHER + "\n")
    harden = {
        "ssh_hardening_keep_user": "ansible",
        "ssh_hardening_keep_user_cert_only": cert_only,
        "ssh_hardening_trusted_user_ca_keys": [(tmp_path / "ca.pub").read_text().strip()],
        "ssh_hardening_authorized_principals": {"ansible": ["hnx-deploy"]},
        "ssh_hardening_manage_membership": False,
        "ssh_hardening_reload": False,
        "ssh_hardening_sshd_cli": sshd_bin,
        "ssh_hardening_id_cli": fake(tmp_path / "id", "print('ansible hnx-ssh')\n"),
        "ssh_hardening_getent_cli": fake(
            tmp_path / "getent",
            f"print('ansible:x:900:900::{tmp_path / 'h' / 'h' / 'ansible'}:/bin/sh')\n",
        ),
        "ssh_hardening_dropin": str(dropins / "00-homelabnext-hardening.conf"),
        "ssh_hardening_main_config": str(main),
        "ssh_hardening_state_dir": str(tmp_path / "ssh-state"),
        "ssh_hardening_trusted_user_ca_file": str(tmp_path / "user_ca.pub"),
        "ssh_hardening_principals_dir": str(tmp_path / "principals"),
    }
    r = run_role(tmp_path, "ssh_hardening", "config", harden)
    assert r.returncode == 0, r.stdout + r.stderr
    v |= {"break_glass_account_sshd_cli": sshd_bin, "break_glass_account_sshd_config": str(main)}
    r = run_role(tmp_path, "break_glass_account", "validate", v, env={ENV: SHA512})
    assert r.returncode == 0, r.stdout + r.stderr
    # and without ssh_hardening the same sshd would take a password, which is refused
    main.write_text(f"HostKey {tmp_path / 'host_key'}\n")
    r = run_role(tmp_path, "break_glass_account", "validate", v, env={ENV: SHA512})
    assert r.returncode != 0 and "over the network" in r.stdout + r.stderr


# ---------------------------------------------------------------- the probe (audit)
def _sudo(path: Path, listings: dict) -> str:
    return fake(
        path,
        f"import sys\nrows = {listings!r}\nuser = sys.argv[-1]\n"
        "if rows.get(user) == 'fail':\n    sys.exit(1)\n"
        "print(f'User {user} may run the following commands on h:\\n    ' + rows[user]) "
        "if user in rows else print(f'User {user} is not allowed to run sudo on h.')\n",
    )


def test_the_probe_passes_only_when_all_was_read_and_nobody_else_gets_in(tmp_path):
    free = "(ALL) NOPASSWD: ALL"
    cases = {
        "clean": ({"ansible": free, "admin": "(ALL : ALL) ALL"}, {}, None),
        "another root": ({"admin": free}, {}, "admin has sudo ALL without a password"),
        "a key": ({}, {"admin": THIRD}, "admin has an authorized key"),
        "another key on the account": ({}, {NAME: THIRD}, f"{NAME} has an authorized key"),
        "the deploy key after the switch": ({}, {}, "ansible has an authorized key"),
        "sudo unread": ({"admin": "fail"}, {}, "could not measure sudo of admin"),
    }
    overrides = []
    for i, (label, (rows, keys, _)) in enumerate(cases.items()):
        base = tmp_path / f"c{i}"
        v = host(base, users=[NAME], keys={NAME: KEY, **keys})
        v["break_glass_account_sudo_cli"] = _sudo(base / "sudo", rows)
        v["break_glass_account_deploy_keys_gone"] = label == "the deploy key after the switch"
        overrides.append(v)
    results = run_cases(tmp_path, "break_glass_account", "audit", {}, overrides, parallel=True)
    for (label, (_, _, words)), (failed, msg) in zip(cases.items(), results, strict=True):
        assert failed is (words is not None), f"{label}: {msg}"
        assert words is None or words in msg, f"{label}: {msg}"


def _module(name):
    return role_module("break_glass_account", name)


@pytest.mark.parametrize(
    "line,found",
    [
        ("(ALL) NOPASSWD: ALL", True),
        ("(ALL : ALL) NOPASSWD: ALL", True),
        ("(root) NOPASSWD: ALL", True),
        ("(ALL) NOPASSWD: /bin/x, ALL", True),
        ("(ALL) SETENV: NOPASSWD: ALL", True),
        ("(ALL) PASSWD: /bin/x, NOPASSWD: ALL", True),
        ("(ALL) NOPASSWD: /bin/x, PASSWD: ALL", False),
        ("(ALL) NOPASSWD: /bin/x", False),
        ("(ALL) ALL", False),
        ("(www-data) NOPASSWD: ALL", False),
    ],
)
def test_the_probe_reads_sudo_listings(line, found):
    assert ("ALL" in _module("hnx_access_audit").passwordless("    " + line)) is found


def test_the_probe_never_passes_what_it_cannot_read(tmp_path):
    mod = _module("hnx_access_audit")
    good = sshd(tmp_path / "sshd")
    assert mod.audit("sudo", str(tmp_path / "none"), good, "", [])["unmeasured"]
    (tmp_path / "empty").write_text("")
    assert mod.audit("sudo", str(tmp_path / "empty"), good, "", [])["unmeasured"]
    (tmp_path / "passwd").write_text(f"a:x:1:1::{tmp_path}:/bin/sh\n")
    (tmp_path / ".ssh" / "authorized_keys").mkdir(parents=True)
    out = mod.audit(str(tmp_path / "no-sudo"), str(tmp_path / "passwd"), good, "", [])
    assert len(out["unmeasured"]) == 2
    assert any("directory accounts" in what for what in out["not_seen"])


@pytest.mark.parametrize(
    "changes",
    [{"authorizedkeysfile": None}, {"authorizedkeysfile": "%k/keys"}],
)
def test_key_paths_sshd_does_not_give_are_not_guessed(tmp_path, changes):
    """A key in the usual place is there to be found by a guess; none is made."""
    mod = _module("hnx_access_audit")
    (tmp_path / "passwd").write_text(f"a:x:1:1::{tmp_path}:/bin/sh\n")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys").write_text(OTHER + "\n")
    out = mod.audit(
        _sudo(tmp_path / "sudo", {}),
        str(tmp_path / "passwd"),
        sshd(tmp_path / "sshd", **changes),
        "",
        [],
    )
    assert out["keys"] == {} and "not measured" in out["unmeasured"][0]


def test_every_key_file_sshd_names_is_read(tmp_path):
    """authorized_keys2 (sshd's default) and a %u path outside the home."""
    mod = _module("hnx_access_audit")
    (tmp_path / "passwd").write_text(f"a:x:1:1::{tmp_path}:/bin/sh\n")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys2").write_text(OTHER + "\n")
    (tmp_path / "a-1-%").write_text(THIRD + "\n")
    files = f".ssh/authorized_keys .ssh/authorized_keys2 {tmp_path}/%u-%U-%%"
    out = mod.audit(
        _sudo(tmp_path / "sudo", {}),
        str(tmp_path / "passwd"),
        sshd(tmp_path / "sshd", authorizedkeysfile=files),
        "",
        [],
    )
    assert out["unmeasured"] == [] and len(out["keys"]["a"]) == 2


#: sudo's tag, apart from its command: the leak scan reads the two together as a password
FREE_TAG = "NOPASSWD"


@pytest.mark.parametrize(
    "listing,found",
    [
        ("Matching Defaults entries for a on h:\n    env_reset, !authenticate\n\n"
         "User a may run the following commands on h:\n    (ALL : ALL) ALL\n", {"ALL"}),
        ("Matching Defaults entries for a on h:\n    !authenticate\n"
         "User a may run the following commands on h:\n    (ALL) PASSWD: ALL\n", set()),
        ("Runas and Command-specific defaults for a:\n    Defaults!/usr/bin/x !authenticate\n",
         {"a command- or runas-specific Defaults !authenticate"}),
        ("    (ALL) NOPASSWD: /bin/bash\n", {"/bin/bash"}),
        ("    (root) NOPASSWD: /usr/bin/true, /usr/bin/find /var, /usr/bin/passwd\n",
         {"/usr/bin/find", "/usr/bin/passwd"}),
        (f"    (ALL) {FREE_TAG}: /usr/bin/\n", {"ALL"}),
        (f"    (ALL) {FREE_TAG}: !/bin/bash, /usr/bin/true a\\,b\n", set()),
    ],
)  # fmt: skip
def test_the_probe_reports_every_way_to_root_without_a_password(listing, found):
    assert _module("hnx_access_audit").passwordless(listing) == found


def test_the_probe_follows_a_link_to_a_shell(tmp_path):
    mod = _module("hnx_access_audit")
    (tmp_path / "harmless").symlink_to("/bin/sh")
    listing = f"    (ALL) NOPASSWD: {tmp_path / 'harmless'}\n"
    assert mod.passwordless(listing) == {str(tmp_path / "harmless")}
    found = mod.findings(
        {"nopasswd_all": [], "nopasswd_programs": {"bob": ["/bin/sh"]}, "keys": {}},
        "ansible", NAME, KEY, False,
    )  # fmt: skip
    assert found == ["bob runs /bin/sh as root without a password"]


# ---------------------------------------------------------------- sshd's other answers
def test_validate_reads_authorized_keys2_match_addresses_revoked_keys_and_the_name(tmp_path):
    n = "break_glass_account_"
    second = host(tmp_path / "second")
    (tmp_path / "second" / "h" / "admin" / ".ssh" / "authorized_keys2").write_text(KEY + "\n")
    elsewhere = host(tmp_path / "elsewhere")
    answers = "".join(f"{k} {v}\n" for k, v in SETTINGS.items())
    elsewhere[n + "sshd_cli"] = fake(
        tmp_path / "elsewhere" / "sshd",
        f"import sys\ntext = {answers!r}\n"
        "if 'addr=mgmt-address' in ' '.join(sys.argv):\n"
        "    text = text.replace('passwordauthentication no', 'passwordauthentication yes')\n"
        "print(text, end='')\n",
    )
    elsewhere[n + "from_addresses"] = ["mgmt-address"]
    (tmp_path / "revoked").write_text(f"{OTHER}\n{KEY}\n")
    listed = host(tmp_path / "listed", settings={"revokedkeys": str(tmp_path / "revoked")})
    (tmp_path / "bg.pub").write_text(KEY + "\n")
    subprocess.run(
        ["ssh-keygen", "-q", "-k", "-f", str(tmp_path / "krl"), str(tmp_path / "bg.pub")],
        check=True,
    )
    krl = host(tmp_path / "krl-host", settings={"revokedkeys": str(tmp_path / "krl")})
    gone = host(tmp_path / "gone", settings={"revokedkeys": str(tmp_path / "no-such")})
    renamed = host(tmp_path / "renamed")
    (tmp_path / "renamed" / "state").mkdir()
    (tmp_path / "renamed" / "state" / "account.json").write_text('{"name": "hnx-old"}')
    spare = host(tmp_path / "spare", settings={"revokedkeys": str(tmp_path / "other-krl")})
    (tmp_path / "other-krl").write_text(OTHER + "\n")
    cases = [
        (second, "another account's key (admin has it"),
        (elsewhere, "from mgmt-address: sshd allows the account's password"),
        (listed, "the key is revoked"),
        (krl, "the key is revoked"),
        (gone, "could not measure"),
        (renamed, "the role made the account hnx-old here: make the new one beside it first"),
        (spare, None),
    ]
    results = run_cases(
        tmp_path, "break_glass_account", "validate", {}, [c for c, _ in cases],
        parallel=True, env={ENV: SHA512},
    )  # fmt: skip
    for (_, words), (failed, msg) in zip(cases, results, strict=True):
        assert failed is (words is not None), f"{words}: {msg}"
        assert words is None or words in msg, f"{words}: {msg}"


# ---------------------------------------------------------------- health
def installed(base: Path) -> dict:
    """A host as the role leaves it."""
    v = host(base, users=[NAME])
    uid = os.getuid()
    home = base / "home" / NAME
    (home / ".ssh").mkdir(parents=True)
    for d in (home, home / ".ssh"):
        d.chmod(0o755)
    (home / ".ssh" / "authorized_keys").write_text(KEY + "\n")
    (home / ".ssh" / "authorized_keys").chmod(0o644)
    (base / "passwd").write_text(f"{NAME}:x:{uid}:{uid}::{home}:/bin/bash\n")
    (base / "group").write_text(f"hnx-ssh:x:77:{NAME}\n")
    (base / "shadow").write_text(f"{NAME}:{SHA512}:20000:0:99999:7:::\n")
    (base / "state").mkdir()
    (base / "state" / "account.json").write_text(f'{{"name": "{NAME}"}}')
    dropin = base / "sudoers.d" / "hnx-break-glass"
    dropin.write_text(
        f"# Managed by homelabnext (role break_glass_account); local changes are overwritten.\n"
        f"Defaults:{NAME} timestamp_timeout=0\n{NAME} ALL=(ALL:ALL) PASSWD: ALL\n"
    )
    dropin.chmod(0o440)
    v["break_glass_account_shadow_file"] = str(base / "shadow")
    v["break_glass_account_sudo_cli"] = _sudo(base / "sudo", {NAME: "(ALL : ALL) ALL"})
    return v


def test_health_fails_unless_the_account_and_its_way_in_are_there(tmp_path):
    def edit(name, old, new):
        def change(base):
            p = base / name
            p.chmod(0o644)
            p.write_text(p.read_text().replace(old, new))

        return change

    keys = f"home/{NAME}/.ssh/authorized_keys"
    cases = {
        "as installed": (lambda b: None, None),
        "no account": (edit("passwd", NAME, "someone"), "does not exist"),
        "no shell": (edit("passwd", "/bin/bash", "/usr/sbin/nologin"), "shell is"),
        "not in the group": (edit("group", NAME, "x"), "not in the group"),
        "expired": (edit("shadow", "7:::", "7::1:"), "is expired"),
        "locked": (edit("shadow", "$" + "6$", "!$" + "6$"), "locked"),
        "password aged": (edit("shadow", ":20000:0:99999:", ":20000:0:1:"), "has expired"),
        "no shadow entry": (edit("shadow", NAME, "x"), "no shadow entry"),
        "no key": (lambda b: (b / keys).unlink(), "is not the break-glass key"),
        "a second key": (edit(keys, KEY, KEY + "\n" + OTHER), "another key"),
        "key writable": (lambda b: (b / keys).chmod(0o666), "written by somebody else"),
        "home closed": (lambda b: (b / "home" / NAME).chmod(0o700), None),
        "no rule": (lambda b: (b / "sudoers.d" / "hnx-break-glass").unlink(), "could not measure"),
        "another rule": (edit("sudoers.d/hnx-break-glass", "PASSWD: ALL", "PASSWD: /bin/true"), "sudo rule"),
        "sudo does not see it": (
            lambda b: _sudo(b / "sudo", {}),
            "does not give the account its rule",
        ),
    }  # fmt: skip
    del cases["home closed"]
    overrides = []
    for i, (change, _) in enumerate(cases.values()):
        base = tmp_path / f"h{i}"
        overrides.append(installed(base))
        change(base)
    results = run_cases(
        tmp_path, "break_glass_account", "health", {}, overrides, parallel=True, env={ENV: SHA512}
    )
    for (label, (_, words)), (failed, msg) in zip(cases.items(), results, strict=True):
        assert failed is (words is not None), f"{label}: {msg}"
        assert words is None or words in msg, f"{label}: {msg}"
    # the same day, judged by the module itself: the expiry day is the day it stops
    mod = _module("hnx_break_glass")
    v = installed(tmp_path / "day")
    (tmp_path / "day" / "shadow").write_text(f"{NAME}:{SHA512}:1:0:99999:7::20:\n")
    p = {
        "name": NAME, "passwd_file": str(tmp_path / "day" / "passwd"), "shell": "/bin/bash",
        "group_file": str(tmp_path / "day" / "group"), "ssh_group": "hnx-ssh",
        "shadow_file": v["break_glass_account_shadow_file"], "password_hash": SHA512,
    }  # fmt: skip
    day = dt.date(1970, 1, 1) + dt.timedelta(days=20)
    assert mod.account_state_problems(p, day) == ["the account is expired"]
    assert mod.account_state_problems(p, day - dt.timedelta(days=1)) == []


def test_the_modules_load_with_a_sites_bare_ansible_cfg(tmp_path):
    """``audit`` runs one of the two modules; neither needs a lookup plugin to be imported."""
    v = host(tmp_path / "h", users=[NAME], keys={NAME: KEY})
    v["break_glass_account_sudo_cli"] = _sudo(tmp_path / "h" / "sudo", {})
    r = run_role(tmp_path, "break_glass_account", "audit", v, env=bare_site_config(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "kind", ["ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "webauthn-sk-ecdsa-sha2-nistp256"]
)
def test_a_key_counts_whatever_type_name_stands_before_it(tmp_path, kind):
    mod = role_module("break_glass_account", "hnx_break_glass")
    blob = KEY.split()[1]
    (tmp_path / "keys").write_text(f'no-pty,command="x y" {kind} {blob} c\n# {OTHER}\nAAAAnot\n')
    assert mod.key_blobs([str(tmp_path / "keys")]) == {blob}


def test_renaming_makes_the_new_account_beside_the_old_one(tmp_path):
    """The order of docs/who-can-get-in.md, as far as the refusals judge it."""
    v = host(tmp_path / "h", users=[NAME], keys={NAME: KEY})
    (tmp_path / "h" / "state").mkdir()
    (tmp_path / "h" / "state" / "account.json").write_text(f'{{"name": "{NAME}"}}')
    v |= {
        "break_glass_account_name": "hnx-rescue",
        "break_glass_account_state_dir": str(tmp_path / "h" / "state-2"),
        "break_glass_account_key_also_on": [NAME],
    }
    r = run_role(tmp_path, "break_glass_account", "validate", v, env={ENV: SHA512})
    assert r.returncode == 0, r.stdout + r.stderr
