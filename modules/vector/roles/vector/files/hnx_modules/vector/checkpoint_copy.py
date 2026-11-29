# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: vector-checkpoints
#   kind: tool
#   purpose: Copy the aggregator's file checkpoints out of, and back into, its state directory as root without following a link the container left there.
#   owner: platform
#   trigger: [role:vector]
#   inputs: "export STATE_DIR OUT_DIR | put STATE_DIR SRC_FILE COMPONENT UID GID"
#   outputs: export prints one JSON object per copied file (component, path, size) on stdout; put prints nothing
#   exit:
#     "0": copied
#     "1": a path is a link, a special file or not where it must be (the reason on stderr)
#     "2": usage error
"""The vector role's checkpoint copy (modules/vector/README.md).

    python3 -I checkpoint_copy.py export STATE_DIR OUT_DIR
    python3 -I checkpoint_copy.py put STATE_DIR SRC_FILE COMPONENT UID GID

STATE_DIR is bind-mounted read-write into the container, so everything under it is the
container's to rename, replace or turn into a link at any moment, and this tool runs as root.
Every component of every path below STATE_DIR is therefore opened with ``O_NOFOLLOW`` relative to
the directory descriptor of its parent (no path is ever resolved twice, so there is no
check-then-open window), a file must be a regular file, and nothing is read or written through a
link (CWE-59, CWE-367).  ``export`` writes ``OUT_DIR/<component>.json`` (0600) for each
``checkpoints.json`` found; ``put`` writes ``STATE_DIR/<component>/checkpoints.json`` through a
temporary name in that directory and renames it into place.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys

NAME = "checkpoints.json"
COMPONENT = re.compile(r"\A[a-z0-9_.-]+\Z")
MAX_BYTES = 64 * 1024 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC


def fail(why: str) -> None:
    sys.exit("vector checkpoints refused: " + why)


def open_dir(path: str, parent_fd: int | None = None) -> int:
    try:
        return os.open(path, DIR_FLAGS, dir_fd=parent_fd)
    except OSError as e:
        fail(f"{path!r} is not a plain directory ({e.strerror})")
        raise  # unreachable


def read_regular(name: str, dir_fd: int) -> bytes:
    """The bytes of ``name`` under ``dir_fd``: never through a link, never from a pipe or a device."""
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd
        )
    except OSError as e:
        fail(f"{name!r} cannot be opened without following a link ({e.strerror})")
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail(f"{name!r} is not a regular file")
        if st.st_size > MAX_BYTES:
            fail(f"{name!r} is larger than {MAX_BYTES} bytes")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(MAX_BYTES + 1)
    finally:
        os.close(fd)


def found(dir_fd: int, depth: int = 0) -> list[tuple[str, bytes]]:
    """(component, content) of every checkpoints.json below ``dir_fd``; a link is skipped, never opened."""
    out: list[tuple[str, bytes]] = []
    if depth > 8:
        return out
    for entry in sorted(os.listdir(dir_fd)):
        try:
            st = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            sub = os.open(entry, DIR_FLAGS, dir_fd=dir_fd)
            try:
                if (entry_json := _own(sub, entry)) is not None:
                    out.append(entry_json)
                out.extend(found(sub, depth + 1))
            finally:
                os.close(sub)
    return out


def _own(sub_fd: int, component: str) -> tuple[str, bytes] | None:
    try:
        st = os.stat(NAME, dir_fd=sub_fd, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None  # a link or a special file: not a checkpoint, never followed
    return component, read_regular(NAME, sub_fd)


def export(state: str, out: str) -> None:
    sfd = open_dir(state)
    ofd = open_dir(out)
    try:
        for component, data in found(sfd):
            if not COMPONENT.match(component):
                fail(f"component {component!r} is not a plain name")
            tmp = f".{component}.json.tmp"
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=ofd)
            fd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=ofd,
            )
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.rename(  # run-output: allow OUT_DIR is the export directory the role passes
                tmp, f"{component}.json", src_dir_fd=ofd, dst_dir_fd=ofd
            )
            print(
                json.dumps(
                    {
                        "component": component,
                        "path": os.path.join(out, f"{component}.json"),
                        "size": len(data),
                    }
                )
            )
    finally:
        os.close(sfd)
        os.close(ofd)


def put(state: str, src: str, component: str, uid: int, gid: int) -> None:
    if not COMPONENT.match(component):
        fail(f"component {component!r} is not a plain name")
    sdir = open_dir(os.path.dirname(src))
    try:
        data = read_regular(os.path.basename(src), sdir)
    finally:
        os.close(sdir)
    sfd = open_dir(state)
    try:
        cfd = open_dir(component, sfd)
        try:
            tmp = ".checkpoints.json.hnx"
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=cfd)
            fd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=cfd,
            )
            with os.fdopen(fd, "wb") as fh:
                os.fchown(fh.fileno(), uid, gid)
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.rename(  # run-output: allow STATE_DIR is the directory the role passes
                tmp, NAME, src_dir_fd=cfd, dst_dir_fd=cfd
            )
        finally:
            os.close(cfd)
    finally:
        os.close(sfd)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "export":
        export(argv[1], argv[2])
        return 0
    if len(argv) == 6 and argv[0] == "put":
        put(argv[1], argv[2], argv[3], int(argv[4]), int(argv[5]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
