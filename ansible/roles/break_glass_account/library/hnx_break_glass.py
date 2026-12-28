# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: break-glass-checks
#   kind: tool
#   purpose: Read everything that would refuse a break-glass account on a host, before anything changes (ADR-0045 decision 8).
#   owner: platform
#   trigger: [role:break_glass_account]
#   inputs: the account and deploy names, the public key, the password hash, the account files and sshd
#   outputs: one sentence per problem (JSON, as an Ansible module); the role fails when there is any
#   exit:
#     "0": the run finished (problems are a result, not a failure)
#     "1": the arguments are unusable
"""Everything the role ``break_glass_account`` refuses, read before it changes anything
(ADR-0045 decision 8). Read-only: it returns ``problems``, one line each.

The account and key must be nobody else's, sudo's password hash a strong one, and sshd as it is
now must let the account in by its key and by nothing else. Anything that cannot be read is a
problem, never a pass.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import fnmatch
import json
import os
import re
import stat
import subprocess
import tempfile

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.hnx_access import (
    HERE,
    account_key_files,
    blobs_in,
    effective,
    key_blobs,
)

NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
KEY = re.compile(
    r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
    r"sk-ecdsa-sha2-nistp256@openssh\.com) (AAAA[A-Za-z0-9+/]+={0,3})( [ -~]*)?\Z"
)
HASHES = (
    re.compile(r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{1,86}\$[./A-Za-z0-9]{43}\Z"),
    re.compile(r"\$6\$(rounds=[0-9]{1,9}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}\Z"),
)


def key_problem(line):
    """Why ``line`` is not one public key, or None."""
    m = KEY.match(line or "")
    if not m:
        return "the key is not one public key line (<type> <base64> [comment], no options)"
    try:
        blob = base64.b64decode(m[2], validate=True)
    except (ValueError, binascii.Error):
        return "the key's base64 does not decode"
    if len(blob) < 24 or not blob.startswith(len(m[1]).to_bytes(4, "big") + m[1].encode()):
        return "the key's type does not match what it holds"
    return None


def accounts(path):
    """``{name: (uid, home)}`` of an account file."""
    out = {}
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            f = line.rstrip("\n").split(":")
            if len(f) == 7:
                out[f[0]] = (f[2], f[5])
    return out


def marked(marker):
    """The account the role made here, or None."""
    try:
        with open(marker, encoding="utf-8") as fh:
            return json.load(fh)["name"]
    except FileNotFoundError:
        return None


def admission_problems(s, name, group):
    """Why sshd, with the settings ``s``, would not let ``name`` in by its key alone."""

    def one(key, default=""):
        return (s.get(key) or [default])[0]

    def hit(key, value):
        return any(fnmatch.fnmatchcase(value, p.split("@")[0]) for p in s.get(key, []))

    out = []
    if one("pubkeyauthentication") != "yes":
        out.append("sshd does not allow key sign-in (PubkeyAuthentication)")
    for key in ("passwordauthentication", "kbdinteractiveauthentication"):
        if one(key) != "no":
            out.append(f"sshd allows the account's password over the network ({key}): harden it")
    methods = s.get("authenticationmethods") or ["any"]
    if "any" not in methods and "publickey" not in methods:
        out.append(f"sshd asks for more than a key (AuthenticationMethods {' '.join(methods)})")
    if s.get("allowgroups") and not hit("allowgroups", group):
        out.append(f"sshd's AllowGroups does not admit the group {group}")
    if s.get("allowusers") and not any(fnmatch.fnmatchcase(name, p) for p in s["allowusers"]):
        out.append("sshd's AllowUsers does not name the account")
    if hit("denyusers", name) or hit("denygroups", group) or hit("denygroups", name):
        out.append("sshd's DenyUsers or DenyGroups shuts the account out")
    if not any(
        f in (".ssh/authorized_keys", "%h/.ssh/authorized_keys")
        for f in s.get("authorizedkeysfile", [])
    ):
        out.append("sshd does not read .ssh/authorized_keys (AuthorizedKeysFile)")
    if one("forcecommand", "none") != "none":
        out.append("sshd forces a command on the account, so it would get no shell")
    if (
        one("trustedusercakeys", "none") != "none"
        and one("authorizedprincipalsfile", "none") == "none"
    ):
        out.append("sshd would accept a certificate for the account (no AuthorizedPrincipalsFile)")
    return out


def account_problems(p, users):
    name, deploy = p["name"], p["deploy_user"]
    if not NAME.match(name) or name == "root":
        return ["the account is a plain user name, never root"]
    if name == deploy:
        return ["the account is the deploy account's name: break-glass is an account of its own"]
    if name.startswith("hnx-agent-"):
        return ["the account is an agent's name"]
    with open(p["group_file"], encoding="utf-8", errors="surrogateescape") as fh:
        groups = {line.split(":")[0] for line in fh}
    made = marked(p["marker"])
    if made and made != name:
        return [
            f"the role made the account {made} here: make the new one beside it first, then "
            "remove the old one (docs/who-can-get-in.md, Renaming)"
        ]
    if (name in users or name in groups) and made != name:
        return [f"the account or group {name} exists and this role did not make it: name another"]
    return []


def shared_key_problems(p, users, blob):
    out = []
    for other in p["refused_keys"]:
        if blob in blobs_in(other):
            out.append("the key is the deploy key's or an agent's (refused_keys)")
    for user, (_, home) in sorted(users.items()):
        if user == p["name"]:
            continue
        uid = users[user][0]
        paths = account_key_files(p["sshd"], p["sshd_config"], p["from_addresses"], user, uid, home)
        if blob not in key_blobs(paths):
            continue
        if user.startswith("hnx-agent-"):
            out.append(f"the key is an agent's ({user} has it)")
        elif user not in p["key_also_on"]:
            whose = "the deploy key" if user == p["deploy_user"] else "another account's key"
            out.append(f"the key is {whose} ({user} has it; key_also_on tolerates it)")
    return out


def revoked(p):
    """Why sshd would refuse the break-glass key as revoked, or None."""
    settings = effective(p["sshd"], p["sshd_config"], p["name"])
    path = (settings.get("revokedkeys") or ["none"])[0]
    if path == "none":
        return None
    with open(path, "rb") as fh:
        held = fh.read()
    if held.startswith(b"SSHKRL\n\0"):
        with tempfile.NamedTemporaryFile("w", dir=p["tmp"], suffix=".pub") as key:
            key.write(p["public_key"] + "\n")
            key.flush()
            r = subprocess.run(
                [p["keygen"], "-Q", "-f", path, key.name],
                capture_output=True,
                check=False,
                timeout=60,
            )
        hit = r.returncode != 0
    else:
        hit = KEY.match(p["public_key"])[2] in blobs_in(held.decode("utf-8", "replace"))
    return f"the key is revoked, or cannot be shown not to be (RevokedKeys {path})" if hit else None


def shadow_row(path, name):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            f = line.rstrip("\n").split(":")
            if len(f) == 9 and f[0] == name:
                return f
    return None


def account_state_problems(p, today):
    """The account as it is on the host: there, with its shell and group, not expired or locked."""
    name = p["name"]
    with open(p["passwd_file"], encoding="utf-8", errors="surrogateescape") as fh:
        rows = {f[0]: f for line in fh if len(f := line.rstrip("\n").split(":")) == 7}
    if name not in rows:
        return [f"the account {name} does not exist"]
    out = []
    if rows[name][6] != p["shell"]:
        out.append(f"the account's shell is {rows[name][6]}, not {p['shell']}")
    with open(p["group_file"], encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            f = line.rstrip("\n").split(":")
            if len(f) == 4 and f[0] == p["ssh_group"]:
                if name not in f[3].split(",") and f[2] != rows[name][3]:
                    out.append(f"the account is not in the group {p['ssh_group']}")
                break
        else:
            out.append(f"the group {p['ssh_group']} does not exist")
    row = shadow_row(p["shadow_file"], name)
    if row is None:
        return [*out, "the account has no shadow entry"]
    days = (today - dt.date(1970, 1, 1)).days
    if row[7] and int(row[7]) <= days:
        out.append("the account is expired")
    if row[1] != p["password_hash"]:
        out.append("the account's password is locked or is not the one sudo should ask for")
    aged = row[2] and row[4] and int(row[2]) + int(row[4]) < days
    if row[2] == "0" or aged:
        out.append("the account's password has expired, which refuses the sign-in")
    return out


def path_trust_problems(p, path, uid):
    """Why sshd (StrictModes) or a careful reader would not take this key file."""
    home = os.path.join(p["home_dir"], p["name"])
    parts = [path]
    while parts[-1].startswith(home + os.sep):
        parts.append(os.path.dirname(parts[-1]))
    out = []
    for part in parts:
        st = os.stat(part)
        if st.st_uid not in (p["owner_uid"], int(uid)) or st.st_mode & 0o022:
            out.append(f"{part} can be written by somebody else: sshd refuses it")
        elif not st.st_mode & (0o005 if stat.S_ISDIR(st.st_mode) else 0o004):
            out.append(f"{part} cannot be read by the account")
    return out


def installed_problems(p, users):
    """The key file as sshd reads it, and the sudo rule."""
    name = p["name"]
    uid, home = users[name]
    paths = account_key_files(p["sshd"], p["sshd_config"], p["from_addresses"], name, uid, home)
    there = [path for path in paths if os.path.exists(path)]
    want = KEY.match(p["public_key"])[2]
    lines = []
    for path in there:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines += [x.strip() for x in fh if x.strip() and not x.lstrip().startswith("#")]
    out = []
    if p["public_key"] not in lines:
        out.append("the key sshd reads for the account is not the break-glass key")
    if key_blobs(there) - {want}:
        out.append("sshd reads another key for the account too")
    for path in there:
        out += path_trust_problems(p, path, uid)
    st = os.stat(p["dropin"])
    with open(p["dropin"], encoding="utf-8", errors="replace") as fh:
        if fh.read().strip() != p["rule"].strip():
            out.append(f"{p['dropin']} is not the role's sudo rule")
    if stat.S_IMODE(st.st_mode) != 0o440 or st.st_uid != p["owner_uid"]:
        out.append(f"{p['dropin']} has another owner or mode than sudo's 0440")
    r = subprocess.run(
        [p["sudo"], "-n", "-l", "-U", name],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=dict(os.environ, LC_ALL="C", LANG="C"),
    )
    if r.returncode or not re.search(r"^\s*\(ALL[^)]*\)\s*(PASSWD:\s*)?ALL$", r.stdout, re.M):
        out.append("sudo does not give the account its rule")
    return out


def health_problems(p, today):
    """What an existing account needs to be the way in, beyond the refusals."""
    try:
        out = account_state_problems(p, today)
        if "does not exist" in "".join(out[:1]):
            return out
        return out + installed_problems(p, accounts(p["passwd_file"]))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        return [
            f"could not measure: {exc.__class__.__name__}: {getattr(exc, 'filename', None) or exc}"
        ]


def check(p):
    try:
        users = accounts(p["passwd_file"])
        problems = account_problems(p, users)
        if problems:
            return problems
        why_key = key_problem(p["public_key"])
        if why_key:
            problems.append(why_key)
        else:
            problems += shared_key_problems(p, users, KEY.match(p["public_key"])[2])
        secret = p["password_hash"] or ""
        if not secret:
            problems.append("the password hash is empty")
        elif not any(h.match(secret) for h in HASHES):
            problems.append("the password hash is no yescrypt ($y$) or sha512crypt ($6$) hash")
        for address in [HERE, *p["from_addresses"]]:
            settings = effective(p["sshd"], p["sshd_config"], p["name"], address)
            seen = admission_problems(settings, p["name"], p["ssh_group"])
            where = "" if address == HERE else f"from {address}: "
            problems += [where + why for why in seen]
        if not why_key and (why := revoked(p)):
            problems.append(why)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        return [
            f"could not measure: {exc.__class__.__name__}: {getattr(exc, 'filename', None) or exc}"
        ]
    return problems


def main():
    module = AnsibleModule(
        argument_spec={
            "name": {"type": "str", "required": True},
            "deploy_user": {"type": "str", "required": True},
            "public_key": {"type": "str", "required": True},
            "refused_keys": {"type": "list", "elements": "str", "default": [], "no_log": False},
            "key_also_on": {"type": "list", "elements": "str", "default": [], "no_log": False},
            "password_hash": {"type": "str", "required": True, "no_log": True},
            "ssh_group": {"type": "str", "required": True},
            "marker": {"type": "path", "required": True},
            "passwd_file": {"type": "path", "default": "/etc/passwd"},
            "group_file": {"type": "path", "default": "/etc/group"},
            "from_addresses": {"type": "list", "elements": "str", "default": []},
            "keygen": {"type": "str", "default": "ssh-keygen"},
            "health": {"type": "bool", "default": False},
            "shadow_file": {"type": "path", "default": "/etc/shadow"},
            "shell": {"type": "str", "default": "/bin/bash"},
            "home_dir": {"type": "path", "default": "/home"},
            "dropin": {"type": "path", "default": "/etc/sudoers.d/hnx-break-glass"},
            "rule": {"type": "str", "default": ""},
            "sudo": {"type": "str", "default": "sudo"},
            "owner_uid": {"type": "int", "default": 0},
            "sshd": {"type": "str", "default": "sshd"},
            "sshd_config": {"type": "str", "default": ""},
        },
        supports_check_mode=True,
    )
    p = dict(module.params, tmp=module.tmpdir)
    problems = check(p)
    if p["health"] and not key_problem(p["public_key"]):
        problems += health_problems(p, dt.datetime.now(dt.UTC).date())
    module.exit_json(changed=False, problems=problems)


if __name__ == "__main__":
    main()
