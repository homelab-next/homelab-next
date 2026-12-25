#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: status-reader
#   kind: tool
#   purpose: Print, read-only, every per-module verdict file (<module>.<cadence>.json) in one results directory as a single JSON bundle, so the status hub's pull account gets all of a host's criterion results through one forced command that names no path; or print one of a few named records, each a file that the forced command names.
#   owner: platform
#   trigger: [role:criteria_runner]
#   inputs: "--dir DIR: the results directory, or --record NAME=FILE, repeatable: the records (the forced command in the reader's authorized_keys fixes them); with records, $SSH_ORIGINAL_COMMAND: the one word the client may send, the name of a record (none: the first)"
#   outputs: 'one JSON object on stdout, {"files": {"<module>.<cadence>.json": <document>}}; a file that is not a small JSON object is left out. With records: the asked record as it is'
#   installs_to: /usr/local/libexec/hnx-status/hnx-status-reader
#   exit:
#     "0": the bundle was printed (possibly with no member), or the record
#     "2": usage error, an unreadable directory or record, or a name that is no record
"""Read-only reader for the hub's pull account (ADR-0049 decision 7, "The results transport").

The account's key is ``restrict`` with this as its forced command, so the hub (the client) sends no
command and this names its own directory.  Only plain files of the form ``<module>.<cadence>.json``
are read, never through a link, each under a size cap and only when it parses as a JSON object.

With ``--record NAME=FILE`` one account serves a few files of other writers: the client may send one
word, and it is compared with the names of this list.  It never becomes a path or a command.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys

MEMBER_RE = re.compile(r"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.json\Z")
MEMBER_MAX = 1024 * 1024
TOTAL_MAX = 3 * 1024 * 1024
RECORD_RE = re.compile(r"\A([a-z0-9][a-z0-9_-]{0,62})=(/[^\0\n]+)\Z")
RECORD_MAX = 4 * 1024 * 1024


def bundle(directory: str) -> dict:
    files: dict[str, object] = {}
    total = 0
    for name in sorted(os.listdir(directory)):
        if not MEMBER_RE.match(name):
            continue
        try:
            fd = os.open(os.path.join(directory, name), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_size > MEMBER_MAX
                or total + st.st_size > TOTAL_MAX
            ):
                continue
            with os.fdopen(fd, "rb", closefd=False) as fh:
                doc = json.loads(fh.read().decode("utf-8", "strict"))
        except (OSError, ValueError):
            continue
        finally:
            os.close(fd)
        if isinstance(doc, dict) and doc:
            files[name] = doc
            total += st.st_size
    return {"files": files}


def record(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a plain file")
        data = fh.read(RECORD_MAX + 1)
    if len(data) > RECORD_MAX:
        raise OSError("too large")
    return data


def records(argv: list[str], asked: str) -> int:
    pairs = [RECORD_RE.match(v) for v in argv[1:][::2]]
    if len(argv) % 2 or set(argv[::2]) != {"--record"} or not all(pairs):
        print("usage: hnx-status-reader --record NAME=/absolute/file ...", file=sys.stderr)
        return 2
    paths = {m.group(1): m.group(2) for m in pairs}
    path = paths.get(asked) if asked else pairs[0].group(2)
    if path is None:
        print("hnx-status-reader: no such record", file=sys.stderr)
        return 2
    try:
        data = record(path)
    except OSError:
        print("hnx-status-reader: cannot read the record", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(data)
    return 0


def main(argv: list[str]) -> int:
    if argv[1:2] == ["--record"]:
        return records(argv[1:], os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    if len(argv) != 3 or argv[1] != "--dir" or not argv[2].startswith("/"):
        print(
            "usage: hnx-status-reader --dir /absolute/results/dir | --record NAME=/absolute/file ...",
            file=sys.stderr,
        )
        return 2
    try:
        out = bundle(argv[2])
    except OSError:
        print("hnx-status-reader: cannot read the results directory", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
