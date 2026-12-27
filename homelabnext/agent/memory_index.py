# SPDX-License-Identifier: Apache-2.0
"""The memory index file (ADR-0050 decision 6): a small index of a profile's approved memory
that only the platform writes and the controller injects.

The file is one JSON object, ``<profile id with ':' as '-'>.json``: ``version``, ``profile``,
``profile_digest``, ``ceiling``, ``tlp`` (the strictest label shown), ``text``, ``text_digest``,
``memory`` (one block row ``{scope, key, rev, value_digest, tlp, closure}`` per fact and topic
in the text, none for a tail key), ``left_out`` and ``withheld``.  A reader refuses a file over
:func:`size_bound`; ``tests/agent/fixtures/memory_index/`` holds a golden file and golden bounds
for the controller to be tested against.

Nothing here happens for a profile without ``memory_index``.

``hnx agent memory index render`` writes the files (what a deploy runs); ``check`` checks the
ownership and mode of a file or directory and everything above it.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import pwd
import stat
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext.state import atomic_write_text

from .compiler import VerifiedProfile, load_verified_profile, require_verified
from .digest import sha256_text
from .errors import AgentError
from .memory import FileBackend, MemoryStore, read_ceiling

log = logging.getLogger(__name__)

VERSION = 1
#: what one block row may take in the file (32 closure identifiers of the longest kind), and
#: everything that is neither text nor row
ROW_BYTES, HEADER_BYTES = 10_240, 4_096
FILE_MODE = 0o644
#: tests only: stop the ownership walk at this directory, and who stands for root
_TRUST_ABOVE: Path | None = None
_ROOT_OWNERS = frozenset({0})

_HEADINGS = {"fact": "facts:", "topic": "topics:"}
_TAIL_HEADING = "unconfirmed, written since the last pass:"


def size_bound(max_bytes: int, max_entries: int) -> int:
    """The most bytes an index file may take.  The text is JSON-escaped in the file, which at
    most doubles it; a row is at most :data:`ROW_BYTES`."""
    return 2 * max_bytes + max_entries * ROW_BYTES + HEADER_BYTES


def file_name(profile_id: str) -> str:
    return profile_id.replace(":", "-") + ".json"


def _quoted(value: str) -> str:
    """``value`` as one line: a JSON string, with the line separators JSON leaves raw escaped."""
    out = json.dumps(value, ensure_ascii=False)
    return out.replace("\x85", "\\u0085").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def render(store: MemoryStore, profile: VerifiedProfile) -> dict[str, Any] | None:
    """The index document of ``profile`` as memory stands, or None without ``memory_index``.

    Facts in full, then each topic's summary line, then (``tail: keys``) unconfirmed keys, each
    group by scope and key.  It stops at the first entry that would take the text past
    ``max_bytes`` (headings and the last line included) or past ``max_entries``."""
    require_verified(profile, "the memory index")
    block = profile.get("memory_index")
    if not block:
        return None
    seen = store.index_entries(profile)
    entries = sorted(seen["entries"], key=lambda e: (e["kind"] == "topic", e["scope"], e["key"]))
    listed: list[tuple[str, str, Mapping[str, Any], dict[str, Any] | None]] = []
    for e in entries:
        kind = "topic" if e["kind"] == "topic" else "fact"
        shown = e["value"].splitlines()[0] if kind == "topic" and e["value"] else e["value"]
        row = {f: e[f] for f in ("scope", "key", "rev", "value_digest", "tlp", "closure")}
        line = f"- {e['scope']}/{e['key']}: {_quoted(shown)}"
        listed.append((_HEADINGS[kind], line, e, row))
    for e in seen.get("tail", ()):
        listed.append((_TAIL_HEADING, f"- {e['scope']}/{e['key']}", e, None))

    total, budget = len(listed), int(block["max_bytes"])
    lines: list[str] = []
    rows: list[dict[str, Any]] = []
    labels: list[Any] = []
    used, count, heading = 0, 0, None
    for head, line, entry, row in listed:
        if row is not None and (len(row["closure"]) > 32 or _size(row) >= ROW_BYTES):
            continue  # the store writes no such entry; the size bound counts on it
        new = [line] if head == heading else [head, line]
        size = sum(len(x.encode("utf-8")) + 1 for x in new)
        # the closing line must still fit after this entry
        last = len(f"left out: {total - count - 1}\n".encode())
        if (
            count >= int(block["max_entries"])
            or used + size + (last if count + 1 < total else 0) > budget
        ):
            break
        lines += new
        used, count, heading = used + size, count + 1, head
        labels.append(entry["tlp"])
        if row is not None:
            rows.append(row)
    left = total - count
    closing = f"left out: {left}\n"
    if left and used + len(closing.encode()) <= budget:
        lines.append(closing.rstrip("\n"))
    text = "".join(x + "\n" for x in lines)
    return {
        "version": VERSION,
        "profile": profile["id"],
        "profile_digest": profile["digest"],
        "ceiling": str(read_ceiling(profile)),
        "tlp": str(tlp.strictest(labels)) if labels else str(tlp.Label.CLEAR),
        "text": text,
        "text_digest": sha256_text(text),
        "memory": rows,
        "left_out": left,
        "withheld": seen["withheld"],
    }


def serialise(doc: Mapping[str, Any]) -> str:
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"


def load(path: str | Path, profile: VerifiedProfile) -> dict[str, Any]:
    """The index file at ``path`` for ``profile``, or :class:`AgentError`: a regular file, no
    link, at most :func:`size_bound` (checked before it is parsed), naming this profile, digest
    and ceiling.  The digest finds corruption; only ownership prevents tampering."""
    block = profile.get("memory_index")
    if not block:
        raise AgentError(f"{profile['id']} has no memory_index")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise AgentError(f"cannot open the memory index: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        bound = size_bound(block["max_bytes"], block["max_entries"])
        if not stat.S_ISREG(st.st_mode) or st.st_size > bound:
            raise AgentError("the memory index is not a regular file within its size bound")
        data = fh.read(bound + 1)
    try:
        doc = json.loads(data)
        named = (doc["version"], doc["profile"], doc["profile_digest"], doc["ceiling"])
        whole = sha256_text(doc["text"]) == doc["text_digest"]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AgentError("the memory index is not an index file") from None
    if named != (VERSION, profile["id"], profile["digest"], str(read_ceiling(profile))):
        raise AgentError("the memory index names another profile, digest, ceiling or version")
    if not whole:
        raise AgentError("the memory index text does not have its digest")
    return doc


class IndexFiles:
    """The index files under ``directory``, kept current by the store and the operator's admin
    (``MemoryStore(index=...)``, ``MemoryAdmin(index=...)``).  A file that cannot be brought up
    to date is removed, never left stale."""

    def __init__(
        self,
        directory: str | Path,
        store: MemoryStore | None = None,
        profiles: Iterable[VerifiedProfile] = (),
    ) -> None:
        self.directory = Path(directory)
        self.store = store
        self.profiles = {p["id"]: p for p in profiles}

    def path(self, profile_id: str) -> Path:
        return self.directory / file_name(profile_id)

    def refresh(self, profile: VerifiedProfile, store: MemoryStore) -> None:
        """Re-render ``profile``'s file from ``store`` (nothing without ``memory_index``)."""
        self.profiles[profile["id"]] = profile
        if not profile.get("memory_index"):
            return
        try:
            self.renew(profile, store)
        except Exception:  # the memory write stands
            log.exception("the memory index of %s could not be rendered", profile["id"])

    def changed(self, owner: str, store: MemoryStore) -> None:
        """``owner``'s memory changed under the operator: re-render it, or without its profile
        remove its file (the next render writes it again)."""
        profile = self.profiles.get(owner)
        if profile is None or not profile.get("memory_index"):
            self.remove(owner)
        else:
            self.refresh(profile, store)

    def write(self, profile: VerifiedProfile, store: MemoryStore | None = None) -> Path | None:
        doc = render(store or self.store, profile)
        if doc is None:
            return None
        return atomic_write_text(self.path(profile["id"]), serialise(doc), mode=FILE_MODE)

    def renew(self, profile: VerifiedProfile, store: MemoryStore | None = None) -> Path | None:
        """:meth:`write`, leaving no file behind when there is nothing to write or it fails."""
        try:
            path = self.write(profile, store)
        except BaseException:
            self.remove(profile["id"])
            raise
        if path is None:
            self.remove(profile["id"])
        return path

    def remove(self, profile_id: str) -> None:
        try:
            self.path(profile_id).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            log.exception("a stale memory index of %s could not be removed", profile_id)


def check(path: str | Path, owner: int) -> list[str]:
    """Why ``path`` or a directory above it is not trusted: each must be owned by root or
    ``owner`` (the platform's memory user), be no symbolic link and be writable by no group or
    other.  ACLs are not read."""
    path = Path(os.path.abspath(path))
    problems = []
    for p in (path, *path.parents):
        if p == _TRUST_ABOVE:
            break
        try:
            st = os.lstat(p)
        except OSError as exc:
            problems.append(f"{p}: {exc.strerror}")
            continue
        if stat.S_ISLNK(st.st_mode):
            problems.append(f"{p} is a symbolic link")
        elif p == path and not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            problems.append(f"{p} is not a regular file or a directory")
        if st.st_uid not in _ROOT_OWNERS | {owner}:
            problems.append(f"{p} is owned by uid {st.st_uid}, not root or the memory user")
        if stat.S_IMODE(st.st_mode) & 0o022 and not stat.S_ISLNK(st.st_mode):
            problems.append(f"{p} is writable by its group or others")
    return problems


def _uid(text: str | None) -> int:
    if text is None:
        return os.geteuid()
    if text.isdigit():
        return int(text)
    try:
        return pwd.getpwnam(text).pw_uid
    except KeyError:
        raise AgentError(f"no user {text}") from None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx agent memory index", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render", help="write the index file of each profile with memory_index")
    r.add_argument("--profile", action="append", required=True, help="a compiled profile")
    for name in ("--policy", "--lock", "--state", "--deny", "--out"):
        r.add_argument(name, required=True)
    c = sub.add_parser("check", help="check ownership and modes, up to the root directory")
    c.add_argument("paths", nargs="+")
    c.add_argument("--owner", help="the platform's memory user (default: the caller)")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check":
            problems = [x for p in args.paths for x in check(p, _uid(args.owner))]
            for problem in problems:
                print(f"hnx agent memory index check: {problem}", file=sys.stderr)
            return 1 if problems else 0
        return _render_command(args)
    except (AgentError, OSError, ValueError) as exc:
        print(f"hnx agent memory index {args.cmd}: {exc}", file=sys.stderr)
        return 1


def _render_command(args: argparse.Namespace) -> int:
    from .cli import _lock, _policy  # the agent CLI's readers; it imports this module lazily

    policy, lock = _policy(args.policy), _lock(args.lock)
    unsafe = check(args.out, os.geteuid())
    if unsafe:
        raise AgentError("the output directory is not trusted: " + "; ".join(unsafe))
    store = MemoryStore(FileBackend(args.state, deny_path=args.deny, quarantine=False))
    files = IndexFiles(args.out, store)
    for path in args.profile:
        profile = load_verified_profile(path, policy, lock)
        written = files.renew(profile)
        if written is None:  # it opted out: no index of it remains
            print(f"{profile['id']}: no memory_index, nothing written")
        else:
            print(f"{profile['id']}: {written}")
    return 0
