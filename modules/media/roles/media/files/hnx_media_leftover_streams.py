#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-leftover-streams
#   kind: tool
#   purpose: Remove converted films from the media server's transcode folder once nobody reads them, so an app that was cut off cannot leave the folder full.
#   owner: platform
#   trigger: [timer:media/hnx-media-leftover-streams, role:media]
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-leftover-streams
#   inputs: "--compose FILE --service NAME --transcode PATH --minutes N [--dry-run] [--now EPOCH] [--proc DIR] [--docker CMD]; asks docker for the container's main process, reads /proc"
#   outputs: "removes leftover stream files; one line with the number of streams, MB removed and MB free, never a file name"
#   exit:
#     "0": done, or nothing to look at (the container is not running, or it has no such folder)
#     "2": usage error, or it could not look or could not remove (the reason on stderr)
"""Clear converted films that nobody reads any more (modules/media/README.md, "No pausing").

Run by root on the host. The transcode folder is reached through the container's main process
(``/proc/<pid>/root``). The container can write to that folder, so nothing in it is trusted: each
part of the path is opened without following a link, every look and removal goes through the open
directory, and only plain files directly in it whose names begin with 32 lowercase hex digits (a
stream) are ever removed.

A stream is in use while a process has one of its files open, or while the newest access or
modification time of its files is younger than the limit. With less than a quarter of the folder's
space free the limit is 5 minutes, the least recently used stream goes first, and it stops as soon
as a quarter is free again.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
import time

STREAM = re.compile(r"[0-9a-f]{32}")
LOW_SPACE_MINUTES = 5
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY


def fail(why: str):
    sys.stderr.write("media: " + why + "\n")
    sys.exit(2)


def done(why: str):
    print("media: " + why + ", nothing done")
    sys.exit(0)


def docker(command, *args) -> str:
    try:
        r = subprocess.run(
            [command, *args], capture_output=True, text=True, errors="replace", timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        fail("docker cannot be asked (" + type(e).__name__ + ")")
    if r.returncode != 0:
        fail("docker " + args[0] + " exited " + str(r.returncode))
    return r.stdout.strip()


def main_process(command, compose, service) -> int:
    """The process id, on the host, of the service's one running container."""
    if not os.path.isfile(compose):
        done("the media server is not installed")
    ids = docker(command, "compose", "-f", compose, "ps", "-q", service).split()
    if not ids:
        done("the container is not running")
    if len(ids) != 1:
        fail("expected one container, found " + str(len(ids)))
    pid = docker(command, "inspect", "--format", "{{.State.Pid}}", ids[0])
    if not re.fullmatch(r"[0-9]+", pid):
        fail("docker inspect gave no process id")
    if int(pid) == 0:
        done("the container is not running")
    return int(pid)


def open_folder(proc, pid, path) -> int:
    """A descriptor of ``path`` inside the container. Only the /proc link to its root is followed:
    any other link would be resolved against the host's root."""
    parts = [p for p in path.split("/") if p]
    if not parts or "." in parts or ".." in parts:
        fail("the transcode path is not a plain absolute path")
    try:
        fd = os.open(os.path.join(proc, str(pid), "root"), DIRECTORY)
        for part in parts:
            below = os.open(part, DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = below
    except (FileNotFoundError, ProcessLookupError):
        done("the container has no transcode folder")
    except OSError as e:
        fail("the transcode folder cannot be opened (" + str(e.strerror) + ")")
    return fd


def open_files(proc) -> set:
    """(device, inode) of every file any process has open: the container's are among them. A process
    that cannot be looked into makes the answer unknown, and then nothing is removed."""
    found = set()
    try:
        for pid in os.listdir(proc):
            if not pid.isdigit():
                continue
            fds = os.path.join(proc, pid, "fd")
            try:
                names = os.listdir(fds)
            except (FileNotFoundError, ProcessLookupError):
                continue
            for name in names:
                try:
                    st = os.stat(os.path.join(fds, name))
                except PermissionError:
                    raise
                except OSError:  # closed meanwhile, or a dead mount elsewhere on the host
                    continue
                found.add((st.st_dev, st.st_ino))
    except OSError as e:
        fail("the open files cannot be read (" + str(e.strerror) + ")")
    return found


def streams(folder) -> dict:
    """Stream -> {name: stat} of its plain files directly in the open folder."""
    found = {}
    try:
        for name in os.listdir(folder):
            key = STREAM.match(name)
            if not key:
                continue
            try:
                st = os.stat(name, dir_fd=folder, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(st.st_mode):
                found.setdefault(key.group(), {})[name] = st
    except OSError as e:
        fail("the transcode folder cannot be read (" + str(e.strerror) + ")")
    return found


def last_used(files) -> float:
    return max(max(st.st_atime, st.st_mtime) for st in files.values())


def unused(files, limit, now, opened) -> bool:
    return now - last_used(files) >= limit and not any(
        (st.st_dev, st.st_ino) in opened for st in files.values()
    )


def space(folder) -> tuple:
    """(free, total) bytes of the folder's file system."""
    try:
        v = os.fstatvfs(folder)
    except OSError as e:
        fail("the free space cannot be read (" + str(e.strerror) + ")")
    return v.f_bavail * v.f_frsize, v.f_blocks * v.f_frsize


def clear(folder, proc, minutes, now, dry_run) -> tuple:
    """Remove what may go; (streams, bytes, streams' files that could not be removed)."""
    count = size = failed = 0

    def low():
        free, total = space(folder)
        return (free + (size if dry_run else 0)) * 4 < total

    seen = streams(folder)
    opened = open_files(proc)
    for key in sorted(seen, key=lambda k: (last_used(seen[k]), k)):
        limit = minutes * 60
        if not unused(seen[key], limit, now(), opened):
            limit = min(limit, LOW_SPACE_MINUTES * 60)
            if not (low() and unused(seen[key], limit, now(), opened)):
                continue
        # once more, just before: the player may have come back, or the converter written more
        # (the open files first: a read that starts after that look still shows in the times)
        opened_now = open_files(proc)
        files = streams(folder).get(key)
        if not files or not unused(files, limit, now(), opened_now):
            continue
        removed = False
        for name, st in files.items():
            if not dry_run:
                try:
                    os.unlink(name, dir_fd=folder)
                except FileNotFoundError:
                    continue
                except OSError:
                    failed += 1
                    continue
            removed = True
            size += st.st_blocks * 512
        count += removed
    return count, size, failed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--compose", required=True, help="the server's compose file")
    ap.add_argument("--service", required=True)
    ap.add_argument("--transcode", required=True, help="the transcode folder in the container")
    ap.add_argument("--minutes", type=int, required=True)
    ap.add_argument("--dry-run", action="store_true", help="say what would go, remove nothing")
    ap.add_argument("--now", type=float, default=0, help="0: the host's clock")
    ap.add_argument("--proc", default="/proc")
    ap.add_argument("--docker", default="docker")
    a = ap.parse_args(argv)
    if a.minutes < 1:
        ap.error("--minutes must be 1 or more")
    pid = main_process(a.docker, a.compose, a.service)
    folder = open_folder(a.proc, pid, a.transcode)
    try:
        count, size, failed = clear(
            folder, a.proc, a.minutes, lambda: a.now or time.time(), a.dry_run
        )
        free, total = space(folder)
    finally:
        os.close(folder)
    mb = 1024 * 1024
    print(
        f"media: {'would remove' if a.dry_run else 'removed'} {count} leftover stream(s), "
        f"{size // mb} MB; {free // mb} of {total // mb} MB free"
    )
    if failed:
        fail(str(failed) + " file(s) could not be removed")


if __name__ == "__main__":
    main()
