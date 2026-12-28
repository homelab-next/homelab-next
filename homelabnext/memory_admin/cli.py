# SPDX-License-Identifier: Apache-2.0
"""``hnx agent memory init|dependents|retract|review|lift|purge|restamp``: the operator's memory tools
(ADR-0037 decisions 12 to 14, amended 2026-11-06).  Operator only, and a dry run unless
``--apply``.  Run it through ``sudo``: the agent runtime owns the state file, and the write keeps
that owner.

``init --state FILE --deny FILE``               before a site's first pack: make the state file and
                                                an empty deny file with its stamp, when neither
                                                exists; a state file that was never stamped gets
                                                them too.  Nothing is written when both exist and
                                                the stamp fits.  A stamped state without its deny
                                                file, a deny file alone, or a stamp that does not
                                                fit is refused.  It reads no operators file.
``dependents SOURCE [--revision all|this] [--include-exposed] [--include-alias UID ...]``
                                                what a retraction of SOURCE would reach: its
                                                alias set (and any ambiguous digest), the cited
                                                and exposed records across owners, and the
                                                confirm digest.
``retract SOURCE --reason R [same options] [--apply --confirm D]``
                                                without ``--apply``, the dry run; with it, deny
                                                every alias first, record what it reached, then
                                                retire the cited entries (and the exposed ones
                                                with ``--include-exposed``).  A rerun with the
                                                same settings completes a retraction already
                                                denied without ``--confirm``.
``review OWNER [--approve D ...] [--reject D ...] [--apply]``
                                                the pending promotions and suggestions of a
                                                consolidated memory (ADR-0050), and the
                                                operator's decisions on them: D is
                                                ``<scope>/<key>@<rev>=sha256:<value digest>``.
``lift SOURCE --reason R [--apply]``             lift SOURCE's active retractions.

Every ``--apply`` (``retract``, ``review``, ``lift``, ``purge``, ``restamp``) needs
``--index-dir DIR`` (the memory index files to bring up to date) or ``--no-index``.
``purge OWNER TARGET --reason R [--apply]``      blank a value: TARGET is a ``sha256:`` value
                                                digest (OWNER ``*`` for every owner holding it) or
                                                ``<scope>/<key>@<rev>``.  With ``--records DIR``
                                                (the run records, ADR-0068) the owner's run
                                                folders that hold it are removed too.
``restamp OWNER --reason R [--apply --expect-now T]``
                                                re-stamp records stamped in the future (the dry
                                                run lists from -> to); ``--expect-now`` is the
                                                UTC time you believe it is (ISO 8601).

Every other command takes ``--state FILE`` (the runtime's memory state file) and ``--operators FILE``
(honoured only for root; default ``/etc/homelabnext/memory-operators.yml``, see
:mod:`homelabnext.memory_admin.principal`), whose ``deny_file`` names the one deny file the runtime
reads too.  The owner of the state file is refused as an operator; the state file's path must hold
no link and be owned only by root or that owner, and a corrupt state file is refused (never
quarantined by an operator run); the deny file must be owned by root or the operator, writable by
no one else.  Run as root, every state-file operation runs as the state file's owner.  Output is JSON on stdout.  Exit codes: 0 done (or a dry run),
1 refused (who ran it, the operators file's ownership or content, a stale ``--confirm``, a bad
argument), 2 a usage error or a file that cannot be read, 3 a ``purge --records`` that could not
look into some run folders: they may hold the value, are named by full path on stderr and in
``not_looked_into``, and are to be removed by hand (a second purge does not find them).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from datetime import UTC, datetime
from typing import Any

from homelabnext.agent import AgentError, load_verified_profile
from homelabnext.agent.memory import FileBackend, MemoryAccessError, MemoryClockError
from homelabnext.agent.memory_index import IndexFiles
from homelabnext.state import StateCorruptError, StateLockBusy

from .admin import MemoryAdmin
from .principal import (
    DEFAULT_OPERATORS,
    MemoryAdminError,
    OperatorsUnreadable,
    check_root_owned,
    invoking_operator,
    load_operators,
)


class _Unreadable(Exception):
    pass


#: seconds the command waits for the state file's lock before it refuses (exit 2)
LOCK_TIMEOUT = 5.0


def _decision(text: str) -> dict[str, Any]:
    m = re.fullmatch(r"([a-z0-9-]+)/([a-z0-9-]+)@([1-9][0-9]{0,15})=(sha256:[0-9a-f]{64})", text)
    if not m:
        raise argparse.ArgumentTypeError("a decision is <scope>/<key>@<rev>=sha256:<64 hex>")
    return {"scope": m[1], "key": m[2], "rev": int(m[3]), "value_digest": m[4]}


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="hnx agent memory", description=__doc__.split("\n\n")[0] if __doc__ else None
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--state", required=True, help="the runtime's memory state file")
        p.add_argument("--operators", help=f"the operators file (root only; {DEFAULT_OPERATORS})")

    def scope(p: argparse.ArgumentParser) -> None:
        p.add_argument("source")
        p.add_argument("--revision", choices=("all", "this"), default="all")
        p.add_argument("--include-exposed", action="store_true", help="retire exposed entries too")
        p.add_argument("--include-alias", action="append", default=[], metavar="UID",
                       help="also deny a foreign uid an ambiguous digest is paired with")  # fmt: skip

    i = sub.add_parser("init", help="make the empty state and deny files of a new site")
    i.add_argument("--state", required=True, help="the runtime's memory state file")
    i.add_argument("--deny", required=True, help="the deny file (the operators file's deny_file)")
    d = sub.add_parser("dependents", help="what retracting SOURCE would reach (the dry run)")
    scope(d)
    r = sub.add_parser("retract", help="retract SOURCE and everything built on it")
    scope(r)
    r.add_argument("--confirm", help="the dry run's confirm digest")
    rv = sub.add_parser("review", help="the pending changes of a consolidated memory")
    rv.add_argument("owner")
    rv.add_argument("--approve", action="append", default=[], metavar="D", type=_decision)
    rv.add_argument("--reject", action="append", default=[], metavar="D", type=_decision)
    rv.add_argument("--apply", action="store_true", help="do it (default: a dry run)")
    lf = sub.add_parser("lift", help="lift SOURCE's active retractions")
    lf.add_argument("source")
    pg = sub.add_parser("purge", help="blank a value in every record that holds it")
    pg.add_argument("owner", help="a profile id, or * (with a value digest) for every owner")
    pg.add_argument("target", help="sha256:<value digest> or <scope>/<key>@<rev>")
    pg.add_argument("--records", help="the run records directory: its folders holding the value go")
    rs = sub.add_parser("restamp", help="re-stamp records stamped in the future")
    rs.add_argument("owner")
    rs.add_argument("--expect-now", help="the UTC time you believe it is (needed with --apply)")
    for p in (d, r, rv, lf, pg, rs):
        common(p)
    for p in (r, rv, lf, pg, rs):
        p.add_argument("--index-dir", help="the memory index files to bring up to date")
        p.add_argument("--no-index", action="store_true",
                       help="there are no memory index files (--apply needs this or --index-dir)")  # fmt: skip
    rv.add_argument("--profile", action="append", default=[],
                    help="a compiled profile whose index to re-render (with --policy, --lock)")  # fmt: skip
    rv.add_argument("--policy", help="the ceiling policy that verifies --profile")
    rv.add_argument("--lock", help="the lock of reviewed digests")
    for p in (r, lf, pg, rs):
        p.add_argument("--reason", required=True, help="why (one line; kept in the records)")
        p.add_argument("--apply", action="store_true", help="do it (default: a dry run)")
    return ap


def _expect(text: str | None) -> datetime | None:
    if text is None:
        return None
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise MemoryAdminError("--expect-now is an ISO 8601 time") from None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _euid() -> int:
    return os.geteuid()


def _owner(path: str) -> int:
    """The uid owning the state file: the agent runtime's, which is refused as an operator.  A
    symbolic link is refused (an operator never follows a name the runtime controls)."""
    return _pinned(path)[0]


def _pinned(path: str) -> tuple[int, int]:
    """``(uid, gid)`` of the state file, read once when the run starts; every later access is
    refused if it changed.  A symbolic link, or a file with another hard link, is refused."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise MemoryAdminError(f"{path} is a symbolic link: the state file is a real file")
    if st.st_nlink != 1:
        raise MemoryAdminError(f"{path} has {st.st_nlink} hard links: the state file has one")
    return st.st_uid, st.st_gid


def _index(args: argparse.Namespace, owner: int) -> IndexFiles | None:
    """The index files ``--index-dir`` names.  Without a verified ``--profile`` a changed
    owner's file is removed, so nothing stale stays; the next render writes it again."""
    directory = getattr(args, "index_dir", None)
    none = getattr(args, "no_index", False)
    if getattr(args, "apply", False) and (directory is None) != none:
        raise MemoryAdminError(
            "--apply must bring the memory index files up to date, else they go on showing what was "
            "changed: "
            "give --index-dir DIR, or --no-index where there are none"
        )
    if directory is None:
        return None
    if not os.path.isdir(directory):
        raise MemoryAdminError(f"--index-dir {directory} is not a directory")
    profiles = []
    if getattr(args, "profile", None):
        if not (args.policy and args.lock):
            raise MemoryAdminError("--profile needs --policy and --lock")
        from homelabnext.agent.cli import _lock, _policy

        policy, lock = _policy(args.policy), _lock(args.lock)
        profiles = [load_verified_profile(p, policy, lock) for p in args.profile]
    return IndexFiles(directory, profiles=profiles, owner=owner)


def _init(args: argparse.Namespace) -> dict[str, Any]:
    backend = FileBackend(
        args.state, deny_path=args.deny, quarantine=False, lock_timeout=LOCK_TIMEOUT
    )
    if _euid() == 0:  # the memory's user must not be able to change what root writes there
        paths = (backend.deny.path, backend.deny.lock_path)
        wrong = dict.fromkeys(why for p in paths for why in check_root_owned(p))
        if wrong:
            raise MemoryAdminError(f"nothing was made: {'; '.join(wrong)}")
    made = backend.initialise()
    note = (
        "the deny file and its stamp made"
        if made
        else "both files are there and fit: nothing was written"
    )
    return {"made": made, "note": note}


def _run(args: argparse.Namespace) -> dict[str, Any]:
    if args.cmd == "init":
        return _init(args)
    if args.operators is not None and _euid() != 0:
        raise MemoryAdminError(
            "--operators is honoured only for root (run through sudo); without it the command "
            f"reads {DEFAULT_OPERATORS}"
        )
    config = load_operators(args.operators or DEFAULT_OPERATORS)
    try:
        state_owner = _owner(args.state)
    except OSError as exc:
        raise _Unreadable(f"no memory state file at {args.state} ({exc.strerror})") from None
    # the runtime owns the state file, and the operators file cannot forge that
    by = invoking_operator(config.refusing([state_owner]))
    # the state file and its own directory may be the runtime's; every directory above them is
    # root's; no links anywhere
    chain = check_root_owned(args.state, owners=(state_owner,), depth=2)
    if chain:
        raise MemoryAdminError("the state file's path is not trusted: " + "; ".join(chain))
    # the one deny file: the operators file's, which the runtime reads too; a corrupt state file
    # is refused, never quarantined and recreated by an operator run
    pinned = _pinned(args.state) if _euid() == 0 else None
    backend = FileBackend(
        args.state,
        deny_path=config.deny_file,
        owner=pinned,
        quarantine=False,
        lock_timeout=LOCK_TIMEOUT,
    )
    unsafe = [
        p
        for path in (backend.deny.path, backend.deny.lock_path)
        for p in check_root_owned(path, owners=(0, by.uid), depth=2)
    ]
    if unsafe:
        raise MemoryAdminError(
            "the deny file must be owned by root or the operator and writable by no one else: "
            + "; ".join(unsafe)
        )
    admin = MemoryAdmin(backend, index=_index(args, state_owner))
    scope = {}
    if args.cmd in ("dependents", "retract"):
        scope = {
            "revision": args.revision,
            "include_exposed": args.include_exposed,
            "include_alias": args.include_alias,
        }
    if args.cmd == "dependents":
        return admin.dependents(args.source, by=by, **scope)
    if args.cmd == "retract":
        if not args.apply:
            return {"dry_run": True, **admin.dependents(args.source, by=by, **scope)}
        return admin.retract(args.source, args.reason, by=by, confirm=args.confirm, **scope)
    if args.cmd == "review":
        chosen = {"approve": args.approve, "reject": args.reject} if args.apply else {}
        out = admin.review(args.owner, by=by, **chosen)
        return out if args.apply else {"dry_run": True, **out}
    if args.cmd == "lift":
        return admin.lift(args.source, args.reason, by=by, dry_run=not args.apply)
    if args.cmd == "purge":
        if args.records is not None and not os.path.isdir(args.records):
            raise MemoryAdminError(f"--records {args.records} is not a directory")
        return admin.purge(
            args.owner,
            args.target,
            args.reason,
            by=by,
            dry_run=not args.apply,
            records=args.records,
        )
    return admin.restamp(
        args.owner,
        args.reason,
        by=by,
        dry_run=not args.apply,
        expect_now=_expect(args.expect_now),
    )


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        out = _run(args)
    except (OperatorsUnreadable, _Unreadable, OSError, StateCorruptError, StateLockBusy) as exc:
        print(f"hnx agent memory {args.cmd}: {exc}", file=sys.stderr)
        return 2
    except (MemoryAdminError, MemoryAccessError, MemoryClockError, AgentError) as exc:
        print(f"hnx agent memory {args.cmd}: refused: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    unread = out.get("not_looked_into")
    if unread:
        print(
            f"hnx agent memory {args.cmd}: could not look into {len(unread)} folders. They may "
            "hold the withdrawn value: remove them by hand. A second purge does not find them:",
            *unread,
            sep="\n",
            file=sys.stderr,
        )
        return 3
    return 0
