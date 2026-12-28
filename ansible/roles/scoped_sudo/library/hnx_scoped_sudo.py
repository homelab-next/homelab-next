# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: scoped-sudo-plan
#   kind: tool
#   purpose: Turn the commands a site lists per broker handler into sudoers text, or refuse them (ADR-0045 decision 8).
#   owner: platform
#   trigger: [role:scoped_sudo]
#   inputs: the handlers' commands, the broker manifest's actions and the account files
#   outputs: the sudoers text, the accounts kept and removed and every problem (JSON, as an Ansible module)
#   exit:
#     "0": the run finished (problems are a result, not a failure)
#     "1": the arguments are unusable
"""What sudo may do for the broker's handler accounts (ADR-0045 decision 8). Read-only: from the
site's commands per handler and the actions of the broker manifest it returns the sudoers text, the
accounts that keep access, those that lose it, and every ``problem`` that refuses the run.

A command is an absolute path and its exact arguments. Every directory on the way and the file
itself belong to root and nobody else writes them, and no part is a link. A program that can start
another one for its caller, or write what the caller says, is refused by name (``roles/access_reads/module_utils/hnx_access.py``). That
list cannot be complete: it stops the common mistakes, and the site's file is still reviewed.
"""

from __future__ import annotations

import json
import os
import re
import stat

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.hnx_access import refused_program

ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
PATH = re.compile(r"(/[A-Za-z0-9_+.-]+)+\Z")
#: no wildcard, no regex anchor, no quote, no blank: one argument is exactly itself
ARGUMENT = re.compile(r"[A-Za-z0-9_@+.,:=/-]+\Z")
#: places somebody other than root can put or replace a file
OPEN_PLACES = ("/tmp", "/var/tmp", "/dev/shm", "/home", "/run/user", "/var/run/user")
#: a word that ends like a file name is one, read from wherever the command is started
FILE_NAME = re.compile(
    r"\.(conf|cfg|cnf|ini|ya?ml|json|toml|env|sh|py|pl|rb|txt|xml|sql|pem|crt|key|rules|list|csv|"
    r"log|db|tar|gz|tgz|zip|bin|so)\Z"
)
UNIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_@.:-]*\.(service|timer|socket|target)\Z")
#: systemctl verbs that print nothing long, so no pager starts
SYSTEMCTL = {
    "start", "stop", "restart", "try-restart", "reload", "reload-or-restart",
    "is-active", "is-enabled", "is-failed",
}  # fmt: skip


def path_problem(path, root, uid):
    """Why somebody other than root could change what ``path`` runs, or None."""
    rel = os.path.relpath(path, root)
    if rel.startswith(".."):
        return "is outside the checked root"
    current, parts = root, rel.split("/")
    for part in [None, *parts]:
        if part is not None:
            current = os.path.join(current, part)
        try:
            st = os.lstat(current)
            acl = "system.posix_acl_access" in os.listxattr(current, follow_symlinks=False)
        except FileNotFoundError:
            return f"{current} does not exist"
        except OSError as exc:
            return f"{current} cannot be read ({exc.__class__.__name__})"
        if stat.S_ISLNK(st.st_mode):
            return f"{current} is a link"
        if st.st_uid != uid:
            return f"{current} is not root's"
        if st.st_mode & 0o022 or acl:
            return f"{current} is writable by somebody other than root"
    if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
        return f"{path} is not an executable file"
    return None


def open_place(argument):
    """Whether ``argument`` names a file under a place others can write."""
    for part in re.split("[=,:]", argument):
        if "/" not in part:
            continue
        path = "/" + os.path.normpath(part[part.index("/") :]).lstrip("/")
        if any(path == p or path.startswith(p + "/") for p in OPEN_PLACES):
            return True
    return False


def relative_path(argument):
    """Whether ``argument`` names a file by a path that does not start at /."""
    if argument.startswith("-") and "=" not in argument:
        slash = argument.find("/")
        # -f/etc/x is absolute; -fconf/x is not
        return (slash not in (-1, 2)) or (slash == -1 and bool(FILE_NAME.search(argument)))
    for part in re.split("[=,:]", argument):
        if part.startswith(("/", "-")) or not part:
            continue
        if "/" in part or part in (".", "..") or FILE_NAME.search(part):
            return True
    return False


def command_problem(command, root, uid):
    if not isinstance(command, list) or not command or not all(isinstance(a, str) for a in command):
        return "a command is a list: the path, then its exact arguments"
    path, args = command[0], command[1:]
    if not PATH.match(path) or os.path.normpath(path) != path:
        return f"{path!r} is not a plain absolute path"
    base = os.path.basename(path)
    if why := refused_program(base):
        return f"{path} is {why}"
    bad = [a for a in args if not ARGUMENT.match(a)]
    if bad:
        return (
            f"{path}: argument {bad[0]!r} is not a fixed plain word (no wildcard, blank or quote)"
        )
    if opened := [a for a in args if open_place(a)]:
        return f"{path}: argument {opened[0]!r} is a file in a place others can write"
    if base != "systemctl" and (loose := [a for a in args if relative_path(a)]):
        return (
            f"{path}: argument {loose[0]!r} is a relative path, read from a working directory "
            "that the handler chooses"
        )
    if base == "systemctl" and not (
        len(args) >= 2 and args[0] in SYSTEMCTL and all(UNIT.match(u) for u in args[1:])
    ):
        return (
            f"{path}: only {', '.join(sorted(SYSTEMCTL))} of named units (anything else may page)"
        )
    return path_problem(path, root, uid)


def line(command):
    """The command as sudoers writes it; no argument means none is allowed (``""``)."""
    args = [re.sub(r"([,:=])", r"\\\1", a) for a in command[1:]]
    return " ".join([command[0], *(args or ['""'])])


def rules(handlers):
    text = ["# Managed by homelabnext (role scoped_sudo); local changes are overwritten."]
    for h in handlers:
        text.append(f"# {h['action']}")
        text.append(f"Defaults:{h['account']} env_reset, always_set_home, !setenv")
        commands = ", ".join(line(c) for c in h["commands"])
        text.append(f"{h['account']} ALL=(root) NOPASSWD: {commands}")
    return "\n".join(text) + "\n"


def names_of(path):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        return {row.split(":")[0] for row in fh if ":" in row}


def made(state):
    """The accounts the role made here."""
    try:
        with open(state, encoding="utf-8") as fh:
            return list(json.load(fh))
    except FileNotFoundError:
        return []


def entry_problems(p, h, users, groups, ours):
    """Why this handler gets no rule: each reason names it."""
    action, account, commands = h["action"], h["account"], h["commands"]
    if not isinstance(account, str) or not ACCOUNT.match(account):
        return [f"{action}: the account is a plain user name"]
    out = []
    if account in p["reserved"] or account.startswith("hnx-agent-"):
        out.append(f"{action}: {account} is not a handler's account")
    for other, principals in sorted(p["principals"].items()):
        if other != account and account in (principals or []):
            out.append(
                f"{action}: the principal {account} is listed under {other}: the handler's "
                "certificate would sign in there"
            )
    if (account in users or account in groups) and account not in ours:
        out.append(f"{account}: exists and this role did not make it")
    if not isinstance(commands, list) or not commands:
        return [*out, f"{action}: no commands"]
    return out + [
        f"{action}: {why}"
        for c in commands
        if (why := command_problem(c, p["path_root"], p["root_uid"]))
    ]


def plan(p):
    """One bad handler loses its own rule and keeps nobody else's alive: ``content`` holds the
    safe ones, and the caller applies it before it fails with ``problems``."""
    out = {
        "problems": [], "content": "", "accounts": [], "removed": [], "known": [],
        "measured": False, "notes": [],
    }  # fmt: skip
    problems = out["problems"]
    actions = {
        a["action"]
        for a in p["actions"]
        if isinstance(a, dict) and not str(a.get("handler", "builtin/")).startswith("builtin/")
    }
    try:
        users, groups = names_of(p["accounts_file"]), names_of(p["group_file"])
        ours = made(p["state"])
    except (OSError, ValueError) as exc:
        problems.append(f"could not measure: {exc.__class__.__name__}")
        return out
    out["measured"] = True
    entries, listed, unnamed = [], set(), False
    for h in p["handlers"]:
        if not isinstance(h, dict) or set(h) != {"action", "account", "commands"}:
            problems.append("each handler is a mapping of action, account and commands only")
            account = h.get("account") if isinstance(h, dict) else None
            if isinstance(account, str):
                listed.add(account)
            else:
                unnamed = True
            continue
        if h["action"] in actions:
            listed.add(str(h["account"]))
        entries.append(h)
    named = [str(h["action"]) for h in entries]
    used = [str(h["account"]) for h in entries]
    problems.extend(f"{a}: listed twice" for a in sorted({a for a in named if named.count(a) > 1}))
    problems.extend(
        f"{a}: two handlers share it; each has an account of its own"
        for a in sorted({a for a in used if used.count(a) > 1})
    )
    kept = []
    for h in entries:
        if h["action"] not in actions:
            continue  # taken out of the manifest: its rule and access go
        found = entry_problems(p, h, users, groups, ours)
        problems.extend(found)
        twice = named.count(str(h["action"])) > 1 or used.count(str(h["account"])) > 1
        if not found and not twice:
            kept.append(h)
    out["content"] = rules(kept) if kept else ""
    out["accounts"] = sorted(h["account"] for h in kept)
    # an account deleted by hand is not made again only to be expired; one whose handler is still
    # listed, but refused, loses its rule and keeps the account
    if not unnamed:
        out["removed"] = sorted(
            a for a in ours if a not in listed and a in users and a not in p["reserved"]
        )
    for account in out["removed"]:
        named_by = [str(h["action"]) for h in entries if str(h["account"]) == account]
        why = (
            f"its handler names no action of the manifest: {', '.join(named_by)}"
            if named_by
            else "no handler names it"
        )
        out["notes"].append(f"{account} loses its access because {why}")
    out["known"] = sorted(set(ours) | set(out["accounts"]))
    return out


def main():
    module = AnsibleModule(
        argument_spec={
            "handlers": {"type": "list", "elements": "raw", "required": True},
            "actions": {"type": "list", "elements": "raw", "required": True},
            "reserved": {"type": "list", "elements": "str", "default": ["root"]},
            "principals": {"type": "dict", "default": {}},
            "state": {"type": "path", "required": True},
            "accounts_file": {"type": "path", "default": "/etc/passwd"},
            "group_file": {"type": "path", "default": "/etc/group"},
            "path_root": {"type": "path", "default": "/"},
            "root_uid": {"type": "int", "default": 0},
        },
        supports_check_mode=True,
    )
    module.exit_json(changed=False, **plan(module.params))


if __name__ == "__main__":
    main()
