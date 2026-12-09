# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-users-audit
#   kind: check
#   purpose: Read the account files of a host and list every way an agent user (hnx-agent-<profile>) can do more than ADR-0045 decision 7 allows.
#   owner: platform
#   trigger: [role:agent_users]
#   inputs: the passwd, group, sudoers, at.deny, cron.deny and linger paths, the authorized_keys path templates, the declared agent users, the controller's user
#   outputs: one sentence per problem (JSON, as an Ansible module); the role fails when there is any
#   exit:
#     "0": the audit ran (problems are a result, not a failure)
#     "1": a file could not be read
"""Ansible module (role-local): audit the agent users of one host, read-only.

The ``agent_users`` role's ``validate`` tag (ADR-0045 decision 7, ADR-0051 decisions 7 and 8)
fails on an agent user that is in a sudo group, is named by sudoers, has an authorized_keys file,
has linger on, is not denied ``at`` and ``cron``, or whose group has a member other than itself
and the controller's user.  The files are read with the standard library, so a test points the
module at a directory it built.  An *agent user* is a declared one or any account whose name
starts with the prefix; an *agent group* is any group with that prefix.
"""

from __future__ import annotations

import os
import re

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: agent_users_audit
short_description: List what an agent user can do beyond its profile
description:
  - Reads the account files and returns C(problems), one sentence each; never changes anything.
options:
  prefix: {type: str, default: hnx-agent-, description: Name prefix of agent users and groups.}
  declared: {type: list, elements: str, default: [], description: Agent users the host must have (each must exist).}
  controller_user: {type: str, required: true, description: The one account besides the agent user allowed in its group.}
  clients_group: {type: str, required: true, description: The one supplementary group an agent user has.}
  sudo_groups: {type: list, elements: str, default: [sudo, wheel, admin], description: Groups that grant sudo.}
  passwd_file: {type: path, default: /etc/passwd, description: The passwd file.}
  group_file: {type: path, default: /etc/group, description: The group file.}
  sudoers_file: {type: path, default: /etc/sudoers, description: The sudoers file.}
  sudoers_dir: {type: path, default: /etc/sudoers.d, description: The sudoers drop-in directory.}
  at_deny: {type: path, default: /etc/at.deny, description: The at deny list.}
  cron_deny: {type: path, default: /etc/cron.deny, description: The cron deny list.}
  linger_dir: {type: path, default: /var/lib/systemd/linger, description: Where systemd keeps one file per lingering user.}
  authorized_keys_files: {type: list, elements: str, default: [], description: "Path templates; {user} and {home} are replaced."}
"""

RETURN = r"""
problems:
  description: One sentence per problem; empty when the host is clean.
  returned: always
  type: list
"""

#: a sudoers include directive (the file or directory it names is read too)
INCLUDE = re.compile(r"^[#@]include(dir)?\s+(\S+)")


def _read(path: str) -> list[str] | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except FileNotFoundError:
        return None


def _accounts(path: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in _read(path) or []:
        f = line.split(":")
        if len(f) >= 7 and f[0] and not line.startswith("#"):
            out[f[0]] = {"uid": f[2], "gid": f[3], "home": f[5], "shell": f[6]}
    return out


def _groups(path: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in _read(path) or []:
        f = line.split(":")
        if len(f) >= 4 and f[0] and not line.startswith("#"):
            out[f[0]] = {"gid": f[2], "members": [m for m in f[3].split(",") if m]}
    return out


def _sudoers_lines(path: str, depth: int = 0, seen: set | None = None) -> list[str]:
    """The effective lines of a sudoers file, continuations joined, comments dropped, includes
    followed (a line starting ``#include`` is a directive, any other ``#`` line a comment; a
    ``#1234`` is a uid, so it is kept)."""
    seen = set() if seen is None else seen
    real = os.path.realpath(path)
    if real in seen or depth > 5:
        return []
    seen.add(real)
    if os.path.isdir(path):
        names = sorted(os.listdir(path))
        return [ln for n in names for ln in _sudoers_lines(os.path.join(path, n), depth + 1, seen)]
    raw = _read(path)
    if raw is None:
        return []
    joined: list[str] = []
    pending = ""
    for line in raw:
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        joined.append(pending + line)
        pending = ""
    if pending:
        joined.append(pending)
    out: list[str] = []
    for line in joined:
        stripped = line.strip()
        m = INCLUDE.match(stripped)
        if m:
            target = m.group(2)
            if not os.path.isabs(target):
                target = os.path.join(os.path.dirname(path), target)
            out += _sudoers_lines(target, depth + 1, seen)
        elif stripped and not (stripped.startswith("#") and not re.match(r"#\d+\b", stripped)):
            out.append(stripped)
    return out


def _names(line: str, name: str, uid: str, groups: list[str]) -> bool:
    """Whether a sudoers line names the user, its uid (``#1234``) or one of its groups
    (``%group``) as a whole word."""
    for word in [name, f"#{uid}", *[f"%{g}" for g in groups]]:
        if re.search(r"(?<![\w.%#-])" + re.escape(word) + r"(?![\w.-])", line):
            return True
    return False


def audit(p: dict) -> list[str]:
    """Every problem of the agent users and agent groups under the paths in ``p``."""
    prefix = p["prefix"]
    accounts = _accounts(p["passwd_file"])
    groups = _groups(p["group_file"])
    controller = p["controller_user"]
    problems: list[str] = []
    agents = sorted({u for u in accounts if u.startswith(prefix)} | set(p["declared"]))
    sudoers = _sudoers_lines(p["sudoers_file"]) + _sudoers_lines(p["sudoers_dir"], 1)
    by_gid = {g["gid"]: n for n, g in groups.items()}
    deny = {"at": _read(p["at_deny"]), "cron": _read(p["cron_deny"])}
    for user in agents:
        acct = accounts.get(user)
        if acct is None:
            problems.append(f"{user}: the declared agent user does not exist")
            continue
        primary = by_gid.get(acct["gid"])
        if primary != user:
            problems.append(f"{user}: its primary group is {primary or acct['gid']}, not {user}")
        member_of = sorted(n for n, g in groups.items() if user in g["members"])
        extra = [g for g in member_of if g not in (p["clients_group"], user)]
        if extra:
            problems.append(
                f"{user}: is in {', '.join(extra)}: only {p['clients_group']} is allowed"
            )
        if p["clients_group"] not in member_of:
            problems.append(f"{user}: is not in {p['clients_group']}")
        for g in p["sudo_groups"]:
            if g in member_of or primary == g:
                problems.append(f"{user}: is in the sudo group {g}")
        if acct["shell"] not in (
            "/usr/sbin/nologin",
            "/sbin/nologin",
            "/bin/false",
            "/usr/bin/false",
        ):
            problems.append(f"{user}: its shell is {acct['shell']}, not a nologin shell")
        scope = [primary or user, *member_of]
        if any(_names(ln, user, acct["uid"], scope) for ln in sudoers):
            problems.append(f"{user}: sudoers names it (or its uid, or one of its groups)")
        for tmpl in p["authorized_keys_files"]:
            path = tmpl.replace("{user}", user).replace("{home}", acct["home"])
            if os.path.lexists(path):
                problems.append(f"{user}: has an authorized_keys file, {path}")
        if os.path.lexists(os.path.join(p["linger_dir"], user)):
            problems.append(f"{user}: linger is on (a user manager outlives its runs)")
        for what, lines in deny.items():
            if lines is None or user not in [ln.strip() for ln in lines]:
                problems.append(f"{user}: is not denied {what} ({p[what + '_deny']})")
    for name, g in sorted(groups.items()):
        if not name.startswith(prefix):
            continue
        members = set(g["members"]) | {u for u, a in accounts.items() if a["gid"] == g["gid"]}
        stray = sorted(members - {name, controller})
        if stray:
            problems.append(
                f"group {name}: has {', '.join(stray)} as a member; only {name} and {controller} may be"
            )
    return problems


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "prefix": {"type": "str", "default": "hnx-agent-"},
            "declared": {"type": "list", "elements": "str", "default": []},
            "controller_user": {"type": "str", "required": True},
            "clients_group": {"type": "str", "required": True},
            "sudo_groups": {
                "type": "list",
                "elements": "str",
                "default": ["sudo", "wheel", "admin"],
            },
            "passwd_file": {"type": "path", "default": "/etc/passwd"},
            "group_file": {"type": "path", "default": "/etc/group"},
            "sudoers_file": {"type": "path", "default": "/etc/sudoers"},
            "sudoers_dir": {"type": "path", "default": "/etc/sudoers.d"},
            "at_deny": {"type": "path", "default": "/etc/at.deny"},
            "cron_deny": {"type": "path", "default": "/etc/cron.deny"},
            "linger_dir": {"type": "path", "default": "/var/lib/systemd/linger"},
            "authorized_keys_files": {"type": "list", "elements": "str", "default": []},
        },
        supports_check_mode=True,
    )
    try:
        problems = audit(module.params)
    except OSError as exc:
        module.fail_json(msg=f"could not read an account file: {exc}")
    module.exit_json(changed=False, problems=problems)


if __name__ == "__main__":
    main()
