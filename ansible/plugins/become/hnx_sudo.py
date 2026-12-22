# SPDX-License-Identifier: Apache-2.0
"""sudo that keeps a task's ``environment:`` out of the logs.

Ansible puts ``environment:`` in front of the command it hands to sudo, and sudo logs the whole
command, so each value lands in the journal (``no_log`` covers only Ansible's own output), and in
hex in ``audit.log`` where auditd watches sudo.  Log shipping carries both further.  With

    environment: {DB_PASSWORD: ...}

the built-in plugin runs, and sudo logs:

    sudo -H -S -n -u root /bin/sh -c 'echo BECOME-SUCCESS-... ; DB_PASSWORD=value python3'

This plugin gives the variables to sudo as its own environment and has sudo keep it (``-E``):

    env -i PATH="$PATH" DB_PASSWORD=value sudo -E -H -S -n -u root /bin/sh -c 'echo ... ; python3'

The log still says who ran which command, when and as whom.  ``env -i`` clears the login user's
other variables first, so the command sees what it sees with the built-in plugin, less ``MAIL``
and what a site's sudoers adds with ``env_keep``.  Not ``--preserve-env=NAME``: sudo logs the
variables of that list with their values.

* A variable that sudo removes or sets itself (``STAYS``: PATH, HOME, LD_*, PYTHONPATH, ...) stays
  in the logged command, or it would silently not arrive.  Never give a secret such a name.
* A command that starts with variables it cannot take apart fails the task; it is never run the old
  way.  So is a value that begins with ``()``, which sudo would drop, and ``-i`` in the flags, which
  sudo refuses beside ``-E``.  A ``raw`` command that begins with ``NAME=value`` is treated the same.
* The sudoers entry must allow ``-E`` (``SETENV``, implied by ``ALL``).  sudo-rs has no ``-E``: there
  a task with an ``environment:`` fails, others work.
* The value is still on a command line on the target while the task runs, as before, readable by
  its local users in ``/proc`` (without hidepid), and an audit rule on every execve would log it.
"""

from __future__ import annotations

DOCUMENTATION = """
    name: hnx_sudo
    short_description: sudo that keeps a task's environment out of the logs
    description:
        - The built-in sudo become plugin, but the variables of a task's environment reach sudo as
          its own environment and not on the command line that sudo logs.
    author: homelab-next
    options:
        become_user:
            description: User you 'become' to execute the task
            default: root
            ini: [{section: privilege_escalation, key: become_user}]
            vars: [{name: ansible_become_user}, {name: ansible_sudo_user}]
            env: [{name: ANSIBLE_BECOME_USER}]
            keyword: [{name: become_user}]
        become_exe:
            description: The sudo executable
            default: sudo
            ini: [{section: privilege_escalation, key: become_exe}]
            vars: [{name: ansible_become_exe}, {name: ansible_sudo_exe}]
            env: [{name: ANSIBLE_BECOME_EXE}]
            keyword: [{name: become_exe}]
        become_flags:
            description: Options to pass to sudo
            default: -H -S -n
            ini: [{section: privilege_escalation, key: become_flags}]
            vars: [{name: ansible_become_flags}, {name: ansible_sudo_flags}]
            env: [{name: ANSIBLE_BECOME_FLAGS}]
            keyword: [{name: become_flags}]
        become_pass:
            description: Password to pass to sudo
            required: False
            vars: [{name: ansible_become_password}, {name: ansible_become_pass}, {name: ansible_sudo_pass}]
            env: [{name: ANSIBLE_BECOME_PASS}]
        sudo_chdir:
            description: Directory to change to before invoking sudo
            required: False
            type: string
            vars: [{name: ansible_sudo_chdir}]
"""

import re  # noqa: E402  (Ansible reads DOCUMENTATION from the source; it stands first)

from ansible.errors import AnsibleError  # noqa: E402
from ansible.plugins.become.sudo import BecomeModule as SudoModule  # noqa: E402

#: a word as shlex.quote writes it, which is how Ansible writes each value
_WORD = r"""(?:[A-Za-z0-9_@%+=:,./-]|'[^']*'|"'")*"""
_ASSIGNMENT = re.compile(rf"([A-Za-z_][A-Za-z0-9_]*)=({_WORD})(?:\s+|$)")
_ANY_ASSIGNMENT = re.compile(r"\s*[^\s'\"=]+=")
#: a script task's ``chdir`` stands in front of its variables, not quoted
_CHDIR = re.compile(r"cd .*? && (?=\s*[^\s'\"=]+=)", re.DOTALL)
_LOGIN_FLAG = re.compile(r"(?:^|\s)(?:-[A-Za-z]*i[A-Za-z]*|--login)(?=\s|$)")
#: what sudo drops even with ``-E`` (its built-in list), or sets itself
STAYS = re.compile(
    r"PATH|HOME|MAIL|SHELL|USER|LOGNAME|SUDO_\w+|TERM|TZ|LANG|LANGUAGE|LINGUAS|LC_\w+|COLORTERM"
    r"|IFS|CDPATH|LOCALDOMAIN|RES_OPTIONS|HOSTALIASES|NLSPATH|PATH_LOCALE|LD_\w+|_RLD\w*|DYLD_\w+"
    r"|SHLIB_PATH|LDR_\w+|LIBPATH|AUTHSTATE|KRB5_CONFIG\w*|KRB5_KTNAME|VAR_ACE|USR_ACE|DLC_ACE"
    r"|TERMINFO|TERMINFO_DIRS|TERMPATH|TERMCAP|ENV|BASH_ENV|PS4|GLOBIGNORE|BASHOPTS|SHELLOPTS"
    r"|JAVA_TOOL_OPTIONS|PERLIO_DEBUG|PERLLIB|PERL5LIB|PERL5OPT|PERL5DB|FPATH|NULLCMD|READNULLCMD"
    r"|ZDOTDIR|TMPPREFIX|PYTHONHOME|PYTHONPATH|PYTHONINSPECT|PYTHONUSERBASE|RUBYLIB|RUBYOPT"
)
#: the login user's variables that sudo passes on by default
_KEPT = " ".join(
    ['PATH="$PATH"']
    + [f'${{{n}:+{n}="${n}"}}' for n in ("TERM", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE")]
)


def take_apart(cmd: str) -> tuple[list[str], str]:
    """``(assignments to move, the command without them)``.  Raises on one it cannot read."""
    chdir = _CHDIR.match(cmd)
    front, rest = (chdir.group(0), cmd[chdir.end() :]) if chdir else ("", cmd.lstrip())
    moved: list[str] = []
    while m := _ASSIGNMENT.match(rest):
        name, word = m.groups()
        if word.startswith(("()", "'()")):
            raise AnsibleError(f"hnx_sudo: sudo drops {name}, its value begins with (): not run")
        if STAYS.fullmatch(name):
            front += f"{name}={word} "
        else:
            moved.append(f"{name}={word}")
        rest = rest[m.end() :]
    if _ANY_ASSIGNMENT.match(rest):
        raise AnsibleError(
            "hnx_sudo: the variables in front of the command (the task's environment, or a raw "
            "command's own) could not be separated from it, and sudo would log them: not run"
        )
    return moved, front + rest


class BecomeModule(SudoModule):
    name = "hnx_sudo"

    def build_become_command(self, cmd, shell):
        self._moved = []
        if cmd:
            self._moved, cmd = take_apart(cmd)
        try:
            return super().build_become_command(cmd, shell)
        finally:
            self._moved = []

    def get_option(self, option, *args, **kwargs):
        value = super().get_option(option, *args, **kwargs)
        moved = getattr(self, "_moved", None)
        if moved and option == "become_exe":
            return f"env -i {_KEPT} {' '.join(moved)} {value or 'sudo'}"
        if moved and option == "become_flags":
            if _LOGIN_FLAG.search(value or ""):
                raise AnsibleError("hnx_sudo: become_flags has -i, which sudo refuses beside -E")
            return f"-E {value or ''}".rstrip()
        return value
