# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: access-reads
#   kind: tool
#   purpose: Read sshd's effective settings and key files and name the programs no bounded sudo command may be.
#   owner: platform
#   trigger: [manual]
#   inputs: the sshd binary and configuration, account names and key files (imported by the roles' modules)
#   outputs: settings, key file paths, key blobs and refusal reasons to the importing module
#   exit:
#     "0": imported; it runs nothing by itself
#     "1": import failed
"""What the access roles read alike (ADR-0045 decision 8): sshd's effective settings, the key files
it reads for one account, and the programs that must never be a bounded sudo command."""

from __future__ import annotations

import base64
import binascii
import os
import re
import subprocess

#: always asked: a sign-in from the host itself. A ``Match Address`` for another network is seen
#: only when one of its addresses is given too.
HERE = "127.0.0.1"  # no-raw-endpoint: allow sshd -T asks what a sign-in from the host itself gets

REFUSED = {
    "a shell": "sh bash dash ash rbash zsh csh tcsh ksh mksh fish busybox toybox sg newgrp",
    "an interpreter": (
        "python pypy perl ruby irb node nodejs deno bun php lua luajit tclsh wish expect awk gawk "
        "mawk nawk sed R Rscript julia java jshell groovy guile sbcl clisp elixir erl ghci runghc "
        "m4 make gmake cmake ninja pydoc ld.so"
    ),
    "an editor": (
        "vi vim view nvim rvim ex ed red nano pico rnano emacs emacsclient joe jed mcedit micro "
        "kak hx editor sensible-editor sudoedit visudo vipw vigr"
    ),
    "a pager": "less more most pg pager sensible-pager man info journalctl zless zmore dmesg",
    "a program that starts programs": (
        "find xargs parallel env nice nohup timeout stdbuf setsid ionice taskset chrt flock watch "
        "script screen tmux byobu su sudo doas pkexec runuser runcon chroot unshare nsenter "
        "setpriv capsh prlimit strace ltrace gdb lldb time ssh sshd scp sftp rsync git tar bsdtar "
        "cpio zip unzip 7z ar docker podman kubectl nerdctl lxc lxd incus machinectl systemd-run "
        "systemd-nspawn at batch crontab run-parts start-stop-daemon service invoke-rc.d ansible "
        "ansible-playbook apt aptitude apt-get dpkg yum dnf rpm zypper apk pacman snap flatpak "
        "pip pipx npm gem cargo go nmap socat nc ncat netcat openssl curl wget ftp tftp telnet "
        "mysql mariadb mc psql sqlite3 ip mount umount logrotate split sort busctl gdbus "
        "dbus-send certbot mail run0 systemd-inhibit choom setarch tcpdump pct qm virsh "
        "ssh-agent ssh-keygen sysctl modprobe gpg crun rclone rlwrap systemd-tmpfiles dnsmasq "
        "openvpn wg-quick nft login lynx"
    ),
    "a program that writes what the caller says": "tee dd cp mv ln install rm patch",
    "a program that changes who may do what": (
        "passwd chpasswd gpasswd usermod useradd userdel groupmod chmod chown chgrp setfacl adduser"
    ),
}
_BY_NAME = {name: why for why, names in REFUSED.items() for name in names.split()}


KEY_TYPE = re.compile(rb"[a-z0-9@.-]+\Z")


def is_key_blob(word):
    """Whether ``word`` decodes as a public key: a length, then the name of a key type."""
    if not word.startswith("AAAA"):
        return False
    try:
        blob = base64.b64decode(word, validate=True)
    except (ValueError, binascii.Error):
        return False
    size = int.from_bytes(blob[:4], "big")
    return 0 < size < len(blob) - 4 and bool(KEY_TYPE.match(blob[4 : 4 + size]))


def blobs_in(text):
    """The key blobs in ``text``, whatever stands before them: sshd takes type names that no
    list here would keep up with (rsa-sha2-512, webauthn-sk-...)."""
    return [word for word in text.split() if is_key_blob(word)]


def key_blobs(paths):
    """The key blobs of the key files; a file that is not there holds none, and one that is there
    and cannot be read raises OSError."""
    out = set()
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.lstrip().startswith("#"):
                        out.update(blobs_in(line))
        except (FileNotFoundError, NotADirectoryError):
            continue
    return out


def refused_program(base):
    """Why the program called ``base`` is refused, or None: also under a version or variant
    suffix (python3.13, vim.basic, nc.openbsd) and as the dynamic loader under any name."""
    if base.startswith(("ld-linux", "ld-musl", "ld.so")):
        return "a program that starts programs"
    for name in (base, base.split(".")[0], re.sub(r"[-.]?[0-9][0-9.]*\Z", "", base)):
        if name in _BY_NAME:
            return _BY_NAME[name]
    return None


def effective(sshd, config, user, address=HERE):
    """sshd's effective settings for ``user`` signing in from ``address``: {keyword: [value, ...]}.
    OSError when sshd cannot say."""
    argv = [sshd, "-T", "-C", f"user={user},host=localhost,addr={address}"]
    if config:
        argv += ["-f", config]
    r = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
    if r.returncode:
        raise OSError(f"sshd -T failed: {r.stderr.strip()[:200]}")
    out = {}
    for line in r.stdout.splitlines():
        key, _, value = line.partition(" ")
        out.setdefault(key.lower(), []).extend(value.split())
    return out


def key_files(settings, user, uid, home):
    """The paths of ``AuthorizedKeysFile`` for one account. ValueError when sshd did not say or
    names a token this does not expand: never a guess."""
    values = settings.get("authorizedkeysfile")
    if not values:
        raise ValueError("sshd -T named no AuthorizedKeysFile")
    if values == ["none"]:
        return []
    tokens = {"h": home, "u": user, "U": str(uid), "%": "%"}

    def expand(m):
        if m[1] not in tokens:
            raise ValueError(f"AuthorizedKeysFile: %{m[1]} is not expanded here")
        return tokens[m[1]]

    return [os.path.join(home, re.sub(r"%(.?)", expand, v)) for v in values]


def account_key_files(sshd, config, addresses, user, uid, home):
    """Every key file sshd reads for the account, from here and from each of ``addresses``."""
    out = []
    for address in [HERE, *addresses]:
        for path in key_files(effective(sshd, config, user, address), user, uid, home):
            if path not in out:
                out.append(path)
    return out
