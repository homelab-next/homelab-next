# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: sudoers-dropin
#   kind: tool
#   purpose: Put one sudoers drop-in in place or take it away, checked by visudo alone and with the whole set.
#   owner: platform
#   trigger: [role:scoped_sudo]
#   inputs: the destination, the text or absence, the main sudoers file and visudo
#   outputs: whether anything changed (JSON, as an Ansible module)
#   exit:
#     "0": the drop-in is as asked
#     "1": a check refused, and the old file stands
"""Put one sudoers drop-in in place, or take it away, without ever leaving sudo broken.

The new text is checked alone with ``visudo -c -f``, then as part of a copy of the whole set
(the main file and everything it includes), then swapped in with one rename; the whole live set is
checked again and the old file comes back when that fails. Shared by the roles ``scoped_sudo`` and
``break_glass_account``.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile

from ansible.module_utils.basic import AnsibleModule

#: sudo reads no file of an included directory whose name ends in ~ or holds a dot
DROPIN = re.compile(r"[A-Za-z0-9_-]+\Z")
INCLUDE = re.compile(r"^\s*[@#](include|includedir)[ \t]+(\"[^\"]*\"|\S+)\s*$")
MODE = 0o440


class Refused(Exception):
    pass


def _visudo(cli, path):
    try:
        r = subprocess.run(
            [cli, "-c", "-f", path], capture_output=True, text=True, check=False, timeout=60
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(f"visudo cannot be run ({exc.__class__.__name__}): nothing changed") from None
    return r.returncode == 0, (r.stderr or r.stdout).strip()[:500]


def _read(path):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def _mirror(source, into, dest, content, seen, depth=0):
    """Copy the sudoers file ``source``, and what it includes, under ``into``, with ``dest``
    holding ``content`` (None: absent). Returns the copy's path and whether ``dest``'s directory
    or file is included at all."""
    if depth > 8:
        raise Refused(f"{source}: includes nest too deeply")
    text = content if source == dest else _read(source)
    reached, lines = source == dest, []
    for line in (text or "").splitlines():
        m = INCLUDE.match(line)
        if not m:
            lines.append(line)
            continue
        kind, target = m[1], m[2].strip('"')
        if "%" in target:
            raise Refused(f"{source}: an include with %h cannot be checked as a whole set")
        target = os.path.normpath(os.path.join(os.path.dirname(source), target))
        if kind == "include":
            copy, hit = _mirror(target, into, dest, content, seen, depth + 1)
            reached |= hit
            lines.append(f"@include {copy}")
            continue
        folder = tempfile.mkdtemp(dir=into)
        names = set(os.listdir(target)) if os.path.isdir(target) else set()
        if os.path.dirname(dest) == target:
            reached = True
            names.add(os.path.basename(dest))
        for name in sorted(names):
            path = os.path.join(target, name)
            if name.endswith("~") or "." in name or (path == dest and content is None):
                continue
            if path != dest and not os.path.isfile(path):
                continue
            copy, hit = _mirror(path, folder, dest, content, seen, depth + 1)
            os.replace(copy, os.path.join(folder, name))
            reached |= hit
        lines.append(f"@includedir {folder}")
    fd, copy = tempfile.mkstemp(dir=into)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(copy, 0o600)
    return copy, reached


def _write(dest, content, uid, gid):
    """``content`` at ``dest`` by one rename; the temporary name holds a dot, so sudo skips it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".hnx-", suffix=".new")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chown(tmp, uid, gid)
        os.chmod(tmp, MODE)
        os.replace(tmp, dest)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def apply(dest, content, sudoers, visudo, uid=0, gid=0, check=False, tmp=None):
    """``content`` (None: no file) at ``dest``; returns whether anything changed."""
    if not DROPIN.match(os.path.basename(dest)):
        raise Refused(f"{dest}: sudo skips a drop-in with a dot or ~ in its name")
    if os.path.islink(dest) or (os.path.lexists(dest) and not os.path.isfile(dest)):
        raise Refused(f"{dest} is a link or not a file")
    old = _read(dest) if os.path.exists(dest) else None
    if content is None and old is None:
        return False
    if content is not None and old == content:
        st = os.stat(dest)
        if (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (MODE, uid, gid):
            return False
    work = tempfile.mkdtemp(prefix="hnx-sudoers-", dir=tmp)
    try:
        if content is not None:
            alone = os.path.join(work, "new")
            with open(alone, "w", encoding="utf-8") as fh:
                fh.write(content)
            ok, why = _visudo(visudo, alone)
            if not ok:
                raise Refused(f"visudo refuses the new file; nothing changed: {why}")
        whole, reached = _mirror(sudoers, work, dest, content, set())
        if not reached:
            raise Refused(f"{sudoers} does not include {dest}: sudo would never read it")
        ok, why = _visudo(visudo, whole)
        if not ok:
            raise Refused(f"visudo refuses the whole set with the change; nothing changed: {why}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if check:
        return True
    if content is None:
        os.unlink(dest)
    else:
        _write(dest, content, uid, gid)
    try:
        ok, why = _visudo(visudo, sudoers)
    except Refused as exc:
        ok, why = False, str(exc)
    if not ok:
        if old is None:
            os.unlink(dest)
        else:
            _write(dest, old, uid, gid)
        raise Refused(f"the check after the swap failed; the old file is back: {why}")
    return True


def main():
    module = AnsibleModule(
        argument_spec={
            "dest": {"type": "path", "required": True},
            "content": {"type": "str"},
            "state": {"type": "str", "default": "present", "choices": ["present", "absent"]},
            "sudoers": {"type": "path", "default": "/etc/sudoers"},
            "visudo": {"type": "str", "default": "visudo"},
            "uid": {"type": "int", "default": 0},
            "gid": {"type": "int", "default": 0},
        },
        required_if=[("state", "present", ["content"])],
        supports_check_mode=True,
    )
    p = module.params
    try:
        changed = apply(
            p["dest"],
            p["content"] if p["state"] == "present" else None,
            p["sudoers"],
            p["visudo"],
            p["uid"],
            p["gid"],
            module.check_mode,
            module.tmpdir,
        )
    except (Refused, OSError, UnicodeError) as exc:
        module.fail_json(msg=f"sudoers: {exc}")
    module.exit_json(changed=changed)


if __name__ == "__main__":
    main()
