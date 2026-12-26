#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: sealed-copy
#   kind: tool
#   purpose: For the holder of the private key - prove that an encrypted export (a sealed job of hnx-export-run) opens and is whole, or put its files into a new folder; one file that needs only python3 and age.
#   owner: maintainers
#   trigger: [manual]
#   inputs: <name>.tar.age and the <name>.tar.age.json beside it; the private key from a file (--key) or typed
#   outputs: one line per copy (never a file's content or name); restore also a new folder, mode 0700
#   exit:
#     "0": every copy opened and is what its manifest says (or was put back)
#     "1": a copy did not open, or is not what its manifest says
#     "2": bad arguments, a missing program, or a folder that is there already
"""Open the encrypted copies hnx-export-run makes (ansible/roles/compose_app, kind ``sealed``).

    python3 sealed_copy.py check   [--key FILE] COPY.tar.age ...
    python3 sealed_copy.py restore [--key FILE] COPY.tar.age NEW-FOLDER

``check`` decrypts to nowhere: it compares the file's length and checksum, the length of what is inside and the
number of files with the manifest beside the copy, and says whether the copy opens for this key only.  ``restore``
puts the files into a folder that must not exist yet; until everything was read and compared it is called
NEW-FOLDER.incomplete.  Links are left out and counted.  Without --key the private key is asked for and not shown.
The key is taken from nowhere else: a command line and the environment can be read by other programs."""

import argparse
import contextlib
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

VERSION_LINE = b"age-encryption.org/v1\n"
PRIVATE = re.compile(r"^AGE-SECRET-KEY-1[A-Z0-9]{58}\Z")
BLOCK = 1 << 20


class Wrong(Exception):
    """The copy does not open or is not what its manifest says."""


class Usage(Exception):
    """Nothing was tried."""


class Key:
    """The private key: a file age reads itself, or a typed line handed to age on its standard input."""

    def __init__(self, path):
        self.path, self.typed = path, None
        if path and path.upper().startswith("AGE-SECRET-KEY"):
            raise Usage(
                "--key takes the name of a file, not the key: it now stands in this shell's history, delete it there"
            )
        if path and not os.path.isfile(path):
            raise Usage(f"{path}: no such key file")
        if not path:
            typed = "".join(getpass.getpass("Private key (not shown): ").split()).upper()
            if not PRIVATE.match(typed):
                raise Usage(
                    "that is not an age private key (AGE-SECRET-KEY-1 and 58 more characters)"
                )
            self.typed = (typed + "\n").encode()

    def start(self, copy):
        """age, decrypting ``copy`` to a pipe."""
        argv = ["age", "-d", "-i", self.path or "-", copy]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if self.typed else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if self.typed:
            with contextlib.suppress(BrokenPipeError):
                proc.stdin.write(self.typed)
                proc.stdin.close()
        return proc

    def fingerprint(self):
        """The short name of the public half, or None when age-keygen cannot say (a key file with a passphrase)."""
        argv = ["age-keygen", "-y", *([self.path] if self.path else [])]
        proc = subprocess.run(argv, input=self.typed, capture_output=True, check=False)
        lines = proc.stdout.decode("ascii", "replace").split()
        if proc.returncode != 0 or len(lines) != 1:
            return None
        return "sha256:" + hashlib.sha256(lines[0].encode()).hexdigest()[:16]


class Counted:
    """What age hands out, counted."""

    def __init__(self, raw):
        self.raw, self.count = raw, 0

    def read(self, size=-1):
        data = self.raw.read(size)
        self.count += len(data)
        return data


def manifest_of(copy):
    try:
        with open(copy + ".json", encoding="utf-8") as fh:
            facts = json.load(fh)
        return {
            "size": int(facts["size"]),
            "sha256": str(facts["sha256"]),
            "files": int(facts["files"]),
            "stream_bytes": int(facts["stream_bytes"]),
            "recipient": str(facts["recipient"]),
            "created": str(facts["created"])[:20],
        }
    except FileNotFoundError:
        raise Wrong("its manifest (.json) is not beside it: nothing to compare with") from None
    except (OSError, ValueError, KeyError, TypeError):
        raise Wrong("its manifest (.json) cannot be read") from None


def check_outside(copy, facts):
    """What can be seen without the key: length, checksum, and that it opens for one key only."""
    size = os.path.getsize(copy)
    if size != facts["size"]:
        raise Wrong(f"{size} bytes, but it was made with {facts['size']}: cut off or changed")
    digest = hashlib.sha256()
    with open(copy, "rb") as fh:
        head = fh.read(4096)
        fh.seek(0)
        for block in iter(lambda: fh.read(BLOCK), b""):
            digest.update(block)
    if digest.hexdigest() != facts["sha256"]:
        raise Wrong("its checksum is not the one it was made with: changed")
    mac = head.find(b"\n--- ")
    if not head.startswith(VERSION_LINE) or mac < 0 or head.count(b"\n-> ", 0, mac) != 1:
        raise Wrong("it is not an age file for exactly one key")


def target(root, name):
    """Where an archive's entry goes below ``root``; refuses a name that would leave it."""
    parts = name.split("/")
    if parts[0] != "tree" or any(p in ("", ".", "..") for p in parts):
        raise Wrong("the archive holds a name that would leave the folder")
    return os.path.join(root, *parts[1:])


def put(tar, member, root, owners):
    """Write one entry below root."""
    path = target(root, member.name)
    os.makedirs(path if member.isdir() else os.path.dirname(path), mode=0o700, exist_ok=True)
    if member.isfile():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(tar.extractfile(member), out)
        os.utime(path, (member.mtime, member.mtime))
    if path != root:  # the new folder itself stays the reader's
        owners.append((path, member.uid, member.gid, member.mode & 0o777))


def read_copy(copy, key, facts, root=None, with_owners=False):
    """Decrypt a copy and count it, into ``root`` when one is given; (files, links left out)."""
    age = key.start(copy)
    stream, files, links, owners, broken = Counted(age.stdout), 0, 0, [], None
    try:
        try:
            with tarfile.open(fileobj=stream, mode="r|*") as tar:
                for member in tar:
                    files += member.isfile()
                    links += member.issym() or member.islnk()
                    if root and (member.isfile() or member.isdir()):
                        put(tar, member, root, owners)
        except (tarfile.TarError, EOFError) as exc:
            broken = exc  # age's own answer comes first: it says why the stream ended
        while stream.read(BLOCK):
            pass
        said = age.stderr.read()
        if age.wait() != 0:
            # never repeated as it is: some releases quote the line of the key they do not understand
            if b"no identity matched" in said:
                raise Wrong("this key does not open it")
            raise Wrong(
                f"age could not decrypt all of it (exit {age.returncode}): damaged, or not a key file"
            )
    finally:
        if age.poll() is None:
            age.kill()
        age.stdout.close()
        age.stderr.close()
        age.wait()
    if broken or files != facts["files"] or stream.count != facts["stream_bytes"]:
        raise Wrong(
            f"it opens, but holds {files} file(s) in {stream.count} bytes; its manifest says "
            f"{facts['files']} in {facts['stream_bytes']}"
        )
    if with_owners:
        for path, uid, gid, mode in reversed(owners):  # a folder after what is in it
            os.chown(path, uid, gid)
            os.chmod(path, mode)
    return files, links


def check(copies, key):
    mine, bad = key.fingerprint(), 0
    for copy in copies:
        name = os.path.basename(copy)
        try:
            facts = manifest_of(copy)
            check_outside(copy, facts)
            if mine and mine != facts["recipient"]:
                raise Wrong(f"it was made for the key {facts['recipient']}, this one is {mine}")
            files, _ = read_copy(copy, key, facts)
        except (Wrong, OSError) as exc:
            bad += 1
            print(f"NOT GOOD  {name}: {exc}")
            continue
        print(
            f"good      {name}: opens, {files} file(s), made {facts['created']}, for this key only"
        )
    return 1 if bad else 0


def restore(copy, folder, key, with_owners):
    folder = os.path.abspath(folder)
    work = folder + ".incomplete"
    for path in (folder, work):
        if os.path.lexists(path):
            raise Usage(f"{path} is there already: name a new folder")
    if with_owners and os.geteuid() != 0:
        raise Usage("--owners sets owners as on the machine the copy came from: only root can")
    try:
        facts = manifest_of(copy)
        check_outside(copy, facts)
        os.mkdir(work, 0o700)
        files, links = read_copy(copy, key, facts, work, with_owners)
        os.rename(work, folder)
    except (Wrong, OSError) as exc:
        print(f"NOT GOOD  {os.path.basename(copy)}: {exc}")
        if os.path.lexists(work):
            print(
                f"          what could be read is in {work}: not a whole copy, delete it after use"
            )
        return 1
    print(
        f"good      {files} file(s) are in {folder}, readable by you only"
        + (f"; {links} link(s) left out" if links else "")
    )
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Open an encrypted copy, or prove that it opens.")
    sub = ap.add_subparsers(dest="command", required=True)
    one = sub.add_parser("check", help="decrypt to nowhere and compare with the manifest")
    one.add_argument("copies", nargs="+", metavar="COPY.tar.age")
    two = sub.add_parser("restore", help="put the files into a new folder")
    two.add_argument("copy", metavar="COPY.tar.age")
    two.add_argument("folder", metavar="NEW-FOLDER")
    two.add_argument("--owners", action="store_true", help="also set owners and modes (root only)")
    for each in (one, two):
        each.add_argument(
            "--key", metavar="FILE", help="the file with the private key; asked for when left out"
        )
    args = ap.parse_args(argv)
    try:
        for program in ("age", "age-keygen"):
            if not shutil.which(program):
                raise Usage(f"the program {program} is missing: sudo apt install age")
        copies = args.copies if args.command == "check" else [args.copy]
        for copy in copies:
            if not os.path.isfile(copy):
                raise Usage(f"{copy}: no such file")
        key = Key(args.key)
        if args.command == "check":
            return check(copies, key)
        return restore(args.copy, args.folder, key, args.owners)
    except Usage as exc:
        print(f"sealed_copy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
