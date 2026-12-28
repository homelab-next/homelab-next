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

``hnx agent memory index render`` writes the files (what a deploy runs) and holds each dispatch
profile's ``prompt_context.memory_index`` block to the compiled profile; ``block`` prints that
block; ``check`` checks the ownership and mode of a file or directory and everything above it.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import pwd
import re
import stat
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from homelabnext import _yaml, tlp
from homelabnext.modules.rules import CLOUD_CEILING
from homelabnext.state import StateLockBusy, atomic_write_text
from homelabnext.state.store import directory_lock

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
#: how long a writer waits for another one's render
LOCK_WAIT = 30.0
_PROFILE_ID = re.compile(r"profile:[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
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


def dispatch_block(profile: VerifiedProfile) -> dict[str, Any] | None:
    """What a dispatch profile states under ``prompt_context.memory_index`` for ``profile``: the
    controller leaves out an index file that names anything else."""
    block = profile.get("memory_index")
    if not block:
        return None
    return {
        "profile": profile["id"],
        "digest": profile["digest"],
        "ceiling": str(read_ceiling(profile)),
        "max_bytes": int(block["max_bytes"]),
        "max_entries": int(block["max_entries"]),
    }


def dispatch_problems(
    paths: Iterable[str | Path], profiles: Mapping[str, VerifiedProfile]
) -> list[str]:
    """Why the dispatch profiles at ``paths`` would not carry the index of ``profiles`` (by id):
    a ``memory_index`` block that is not :func:`dispatch_block`'s, names none of them, or has a
    ceiling above :data:`~homelabnext.modules.rules.CLOUD_CEILING` without ``local_only``."""
    problems = []
    for path in paths:
        try:
            doc = _yaml.safe_load(Path(path).read_text(encoding="utf-8"))
            stated = (doc.get("prompt_context") or {}).get("memory_index")
        except Exception as exc:  # unreadable or not a profile: not checked is not right
            problems.append(f"{path}: not read: {type(exc).__name__}")
            continue
        if not isinstance(stated, Mapping):
            problems.append(f"{path}: has no prompt_context.memory_index")
            continue
        profile = profiles.get(str(stated.get("profile")))
        want = profile and dispatch_block(profile)
        if not want:
            problems.append(f"{path}: memory_index names no rendered profile with memory_index")
            continue
        wrong = sorted(k for k in {*want, *stated} if stated.get(k) != want.get(k))
        if wrong:
            problems.append(
                f"{path}: memory_index {', '.join(wrong)} differ from {want['profile']} "
                "(`hnx agent memory index block` prints it)"
            )
        if want["ceiling"] != str(CLOUD_CEILING) and doc.get("local_only") is not True:
            problems.append(f"{path}: ceiling {want['ceiling']} needs local_only: true")
    return problems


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
    to date is removed, never left stale.

    Every write and removal holds a lock on the directory from the read of the store to the
    rename, so an older render cannot land after a newer one (a purged value would come back).
    A lock, not a revision in the file: a lift or a changed deny file changes what may be shown
    without moving any count in the store.  ``owner`` is the uid that, beside root, may own the
    directory and what is above it (default: the caller)."""

    def __init__(
        self,
        directory: str | Path,
        store: MemoryStore | None = None,
        profiles: Iterable[VerifiedProfile] = (),
        owner: int | None = None,
    ) -> None:
        self.directory = Path(directory)
        self.store = store
        self.profiles = {p["id"]: p for p in profiles}
        self.owner = os.geteuid() if owner is None else owner

    def path(self, profile_id: str) -> Path:
        return self.directory / file_name(profile_id)

    def refresh(self, profile: VerifiedProfile, store: MemoryStore) -> None:
        """The store's hook: re-render ``profile``'s file (nothing without ``memory_index``).
        A failure is logged, not raised: the memory write stands."""
        self.profiles[profile["id"]] = profile
        if not profile.get("memory_index"):
            return
        try:
            self.renew(profile, store)
        except Exception:
            log.exception("the memory index of %s could not be rendered", profile["id"])

    def changed(self, owner: str, store: MemoryStore) -> None:
        """``owner``'s memory changed under the operator: re-render it, or without its profile
        remove its file (the next render writes it again).  Raises when that fails."""
        profile = self.profiles.get(owner)
        if profile is None or not profile.get("memory_index"):
            self.remove(owner)
        else:
            self.renew(profile, store)

    def renew(self, profile: VerifiedProfile, store: MemoryStore | None = None) -> Path | None:
        """Write ``profile``'s file, leaving none behind when there is nothing to write (None)
        or it fails (raised)."""
        name = profile["id"]
        try:
            with directory_lock(self.directory, timeout=LOCK_WAIT):
                self._sweep(name)
                problems = check(self.directory, self.owner)
                if problems:
                    raise AgentError("the index directory is not trusted: " + "; ".join(problems))
                return self._write(profile, store or self.store)
        except BaseException:
            self._unlink(name)  # even without the lock: no file is safer than a stale one
            raise

    def _write(self, profile: VerifiedProfile, store: MemoryStore) -> Path | None:
        """Render and rename, then render again: whoever could not get the lock removes the file
        without it, after changing memory, so a render that stalled must not put back what it
        read before."""
        name = profile["id"]
        for _ in range(3):
            doc = render(store, profile)
            if doc is None:
                self._unlink(name)
                return None
            written = atomic_write_text(self.path(name), serialise(doc), mode=FILE_MODE)
            if render(store, profile) == doc:
                return written
            self._unlink(name)
        raise AgentError("memory kept changing while its index was written")

    def remove(self, profile_id: str) -> None:
        """Remove ``profile_id``'s file; :class:`OSError` when it stays, and
        :class:`AgentError` when a render held the directory (the file is removed all the same,
        but that render may write it again)."""
        try:
            with directory_lock(self.directory, timeout=LOCK_WAIT):
                self._sweep(profile_id)
                self._unlink(profile_id)
        except FileNotFoundError:
            pass  # no directory, so no file
        except StateLockBusy:
            self._unlink(profile_id)
            raise AgentError(
                f"a render was running: {profile_id}'s index was removed, and that render may "
                "write it again; run `hnx agent memory index render` and check"
            ) from None

    def _unlink(self, profile_id: str) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.path(profile_id).unlink()

    def _sweep(self, profile_id: str) -> None:
        """Remove what a killed write of this profile's file left (it holds values): only the
        exact temporary names ``atomic_write_text`` gives that file.  Under the lock, so none is
        in use."""
        own = re.compile(rf"\.{re.escape(file_name(profile_id))}\.[0-9]+\.[0-9a-f]{{8}}\.tmp")
        for p in self.directory.iterdir():
            if own.fullmatch(p.name):
                p.unlink(missing_ok=True)


def check(path: str | Path, owner: int) -> list[str]:
    """Why ``path`` or a directory above it is not trusted: each must be owned by root or
    ``owner`` (the platform's memory user), be no symbolic link and be writable by no group or
    other.  ACLs are not read."""
    given = Path(path)
    if ".." in given.parts:  # collapsing it would check another place than the one used
        return [f"{given} has '..': name the file or directory itself"]
    path = given.absolute()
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
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--dispatch", action="append", default=[],
                   help="a dispatch profile whose memory_index block must be a rendered profile's")  # fmt: skip
    g.add_argument("--no-dispatch", action="store_true", help="no dispatch profile carries one")
    b = sub.add_parser("block", help="print the dispatch profile's memory_index block")
    for name in ("--profile", "--policy", "--lock"):
        b.add_argument(name, required=True)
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
        if args.cmd == "block":
            return _block_command(args)
        return _render_command(args)
    except (AgentError, OSError, ValueError) as exc:
        print(f"hnx agent memory index {args.cmd}: {exc}", file=sys.stderr)
        return 1


def _block_command(args: argparse.Namespace) -> int:
    from .cli import _lock, _policy

    profile = load_verified_profile(args.profile, _policy(args.policy), _lock(args.lock))
    block = dispatch_block(profile)
    if block is None:
        raise AgentError(f"{profile['id']} has no memory_index")
    print("prompt_context:\n  memory_index:")
    for key, value in block.items():
        print(f"    {key}: {json.dumps(value)}")
    return 0


def _render_command(args: argparse.Namespace) -> int:
    """Every profile is tried: one that fails loses its old file and makes the run fail."""
    from .cli import _lock, _policy  # the agent CLI's readers; it imports this module lazily

    store = MemoryStore(FileBackend(args.state, deny_path=args.deny, quarantine=False))
    files = IndexFiles(args.out, store)
    failed = []
    rendered: dict[str, VerifiedProfile] = {}
    for path in args.profile:
        profile = None
        try:
            policy, lock = _policy(args.policy), _lock(args.lock)
            profile = load_verified_profile(path, policy, lock)
            rendered[profile["id"]] = profile
            written = files.renew(profile)
        except Exception as exc:  # named below; the others are still rendered
            failed.append(path)
            print(f"hnx agent memory index render: {path}: {exc}", file=sys.stderr)
            if profile is None:  # renew removes its own; this one never got that far
                _remove_named(files, path)
            continue
        if written is None:  # it opted out: no index of it remains
            print(f"{profile['id']}: no memory_index, nothing written")
        else:
            print(f"{profile['id']}: {written}")
    if failed:
        print(f"hnx agent memory index render: failed: {', '.join(failed)}", file=sys.stderr)
    stale = dispatch_problems(args.dispatch, rendered)
    for problem in stale:
        print(f"hnx agent memory index render: {problem}", file=sys.stderr)
    return 1 if failed or stale else 0


def _remove_named(files: IndexFiles, path: str) -> None:
    """Remove the index of the profile ``path`` names, though the file does not verify."""
    try:
        name = _yaml.safe_load(Path(path).read_text(encoding="utf-8"))["id"]
        if isinstance(name, str) and _PROFILE_ID.fullmatch(name):
            files.remove(name)
    except Exception as exc:
        print(f"hnx agent memory index render: {path}: its index stays: {exc}", file=sys.stderr)
