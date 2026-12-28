# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: access-audit
#   kind: tool
#   purpose: List who is root without a password and who has authorized keys on a host, read-only (the F-04 probe).
#   owner: platform
#   trigger: [role:break_glass_account]
#   inputs: sudo, the account file and sshd's effective settings
#   outputs: the accounts, their keys, what could not be read and the findings (JSON, as an Ansible module)
#   exit:
#     "0": the run finished (problems are a result, not a failure)
#     "1": the arguments are unusable
"""Who can get into this host and who is root without a password (ADR-0045 decision 8, the F-04
server probe). Read-only. Every local account is asked of ``sudo -l -U``, and the key files
``sshd -T`` names for it are read; what cannot be read is listed in ``unmeasured``, and the caller
must fail on it. What it does not look at at all is listed in ``not_seen``.
"""

from __future__ import annotations

import os
import re
import subprocess

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.hnx_access import (
    account_key_files,
    blobs_in,
    key_blobs,
    refused_program,
)

NOT_SEEN = [
    "members of groups that are root in effect (docker, lxd, disk and the like)",
    "polkit rules",
    "keys served by AuthorizedKeysCommand",
    "directory accounts (only the local account file is read)",
]

#: one rule of `sudo -l`: "(runas) [TAG: ]command[, [TAG: ]command ...]"
RULE = re.compile(r"\s*\(([^)]*)\)\s*(.*)\Z")
TAGS = re.compile(r"\s*([A-Z_]+):\s*")


def dangerous(command):
    """What a command listed without a password gives away: "ALL", the program, or None."""
    words = command.split()
    if not words or words[0].startswith("!"):
        return None
    path = words[0]
    if path == "ALL" or path.endswith("/") or "*" in path:
        return "ALL"
    for name in (os.path.basename(path), os.path.basename(os.path.realpath(path))):
        if refused_program(name):
            return path
    return None


def passwordless(listing):
    """What a ``sudo -l -U`` listing gives as root or anybody with no password: a set of "ALL"
    and program paths. ``NOPASSWD`` holds for the commands after it until ``PASSWD`` cancels it;
    ``Defaults !authenticate`` makes it the starting state."""
    found, section, unasked = set(), "", False
    for line in listing.splitlines():
        if not line.startswith((" ", "\t")):
            section = line
            continue
        if "!authenticate" in line and section.startswith("Matching Defaults"):
            unasked = True
        if "!authenticate" in line and section.startswith("Runas and Command-specific"):
            found.add("a command- or runas-specific Defaults !authenticate")
        m = RULE.match(line)
        if not m:
            continue
        runas = m[1].split(":")[0]
        if not {"ALL", "root"} & {r.strip() for r in runas.split(",")}:
            continue
        free = unasked
        for command in re.split(r"(?<!\\),", m[2]):
            while tag := TAGS.match(command):
                if tag[1] in ("NOPASSWD", "PASSWD"):
                    free = tag[1] == "NOPASSWD"
                command = command[tag.end() :]
            if free and (what := dangerous(command)):
                found.add(what)
    return found


def audit(sudo, passwd_file, sshd, sshd_config, from_addresses):
    out = {
        "nopasswd_all": [], "nopasswd_programs": {}, "keys": {}, "unmeasured": [], "accounts": 0,
        "not_seen": NOT_SEEN,
    }  # fmt: skip
    try:
        with open(passwd_file, encoding="utf-8", errors="surrogateescape") as fh:
            rows = [f for line in fh if len(f := line.rstrip("\n").split(":")) == 7]
    except OSError as exc:
        out["unmeasured"].append(f"accounts: {exc.__class__.__name__}")
        return out
    if not rows:
        out["unmeasured"].append("accounts: the account file lists none")
    env = dict(os.environ, LC_ALL="C", LANG="C")
    for name, _, uid, _, _, home, _ in rows:
        out["accounts"] += 1
        try:
            r = subprocess.run(
                [sudo, "-n", "-l", "-U", name],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env=env,
            )
            said = "may run the following commands" in r.stdout
            if r.returncode or not (said or "is not allowed to run sudo" in r.stdout):
                out["unmeasured"].append(f"sudo of {name}: exit {r.returncode}")
            elif said and (free := passwordless(r.stdout)):
                if "ALL" in free:
                    out["nopasswd_all"].append(name)
                if programs := sorted(free - {"ALL"}):
                    out["nopasswd_programs"][name] = programs
        except (OSError, subprocess.SubprocessError) as exc:
            out["unmeasured"].append(f"sudo of {name}: {exc.__class__.__name__}")
        try:
            paths = account_key_files(sshd, sshd_config, from_addresses, name, uid, home)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            out["unmeasured"].append(f"keys of {name}: not measured ({exc})")
            continue
        try:
            if blobs := key_blobs(paths):
                out["keys"][name] = sorted(blobs)
        except OSError as exc:
            out["unmeasured"].append(f"keys of {name}: {exc.__class__.__name__}")
    return out


def findings(result, deploy_user, account, public_key, deploy_keys_gone):
    """What breaks decision 8 among what was measured."""
    want = set(blobs_in(public_key))
    out = [
        f"{n} has sudo ALL without a password" for n in result["nopasswd_all"] if n != deploy_user
    ]
    out += [
        f"{n} runs {', '.join(programs)} as root without a password"
        for n, programs in sorted(result["nopasswd_programs"].items())
        if n != deploy_user
    ]
    for name, blobs in sorted(result["keys"].items()):
        if name == account and set(blobs) <= want:
            continue
        if name == deploy_user and not deploy_keys_gone:
            continue
        out.append(f"{name} has an authorized key other than the break-glass account's own")
    return out


def main():
    module = AnsibleModule(
        argument_spec={
            "sudo": {"type": "str", "default": "sudo"},
            "passwd_file": {"type": "path", "default": "/etc/passwd"},
            "sshd": {"type": "str", "default": "sshd"},
            "sshd_config": {"type": "str", "default": ""},
            "from_addresses": {"type": "list", "elements": "str", "default": []},
            "deploy_user": {"type": "str", "required": True},
            "account": {"type": "str", "required": True},
            "public_key": {"type": "str", "default": ""},
            "deploy_keys_gone": {"type": "bool", "default": False, "no_log": False},
        },
        supports_check_mode=True,
    )
    p = module.params
    result = audit(p["sudo"], p["passwd_file"], p["sshd"], p["sshd_config"], p["from_addresses"])
    result["findings"] = findings(
        result, p["deploy_user"], p["account"], p["public_key"], p["deploy_keys_gone"]
    )
    module.exit_json(changed=False, **result)


if __name__ == "__main__":
    main()
