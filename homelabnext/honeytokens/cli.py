# SPDX-License-Identifier: Apache-2.0
"""``hnx honeytokens new|digests|check|collect|lake|drill`` (docs/honeytokens.md).

The secret store is OpenBao (``BAO_ADDR``, ``BAO_TOKEN``), as ``hnx secrets seed`` uses it.  No
command prints a value.
"""

from __future__ import annotations

import argparse
import datetime
import hmac
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from homelabnext import honeytokens as ht

#: how long a lake run waits for another one on the same state file
LAKE_LOCK_S = 600.0


def _store() -> ht.Store:
    from homelabnext.secretseed import value_store_from_env

    return value_store_from_env()


def _text(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


def _positive(text: str) -> int:
    if (n := int(text)) <= 0:
        raise argparse.ArgumentTypeError("a number of seconds above 0")
    return n


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx honeytokens", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("new", help="make a token, store its value, print its placement record")
    p.add_argument("--kind", required=True, choices=ht.KINDS)
    p.add_argument("--planted-in", required=True, metavar="TYPE:REF", help="where you will put it")
    p.add_argument("--format", default="api-key", help="the credential format")
    p.add_argument("--canary-zone", default="", help="for a hostname or a record")
    p.add_argument("--prefix", default="honeytoken", help="the secret store folder")
    p.add_argument("--expires-on", help="YYYY-MM-DD")
    placements = "the placements file, - for standard input"
    p = sub.add_parser("digests", help="write a verifier's digest set of the active tokens")
    p.add_argument("--placements", required=True, help=placements)
    p.add_argument("--verifier", required=True, choices=ht.VERIFIERS)
    p.add_argument("--digest-key", required=True, metavar="secret:NAME")
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("key-check", help="was a set made with the key on standard input")
    p.add_argument("--digests", required=True, type=Path)
    p = sub.add_parser("check", help="stored values, none in the tree, no retired one detected")
    p.add_argument("--placements", required=True, help=placements)
    p.add_argument("--tree", type=Path, help="a git checkout that must hold no value")
    p.add_argument("--digests", type=Path, action="append", default=[], help="a digest set file")
    p.add_argument("--digest-key", metavar="secret:NAME", help="the key of those sets")
    p = sub.add_parser("collect", help="publish and page the trips (one pass)")
    p.add_argument("--gateway-url", help="default: HNX_ENDPOINT_LLM_GATEWAY")
    p.add_argument(
        "--broker-audit",
        type=Path,
        help="the broker's trips instead: its state directory, audit/ or a file of records",
    )
    p.add_argument("--forwarder", required=True, help="the event bus intake URL")
    p.add_argument("--auth", metavar="secret:NAME")
    p.add_argument("--secrets-dir")
    p.add_argument("--state", required=True, type=Path, help="a state file")
    p.add_argument("--placements", help=placements)
    p.add_argument("--notify-config", type=Path, help="YAML: notify: {topic, token_file, ceiling}")
    p.add_argument("--since-s", type=int, default=3600, help="on the first run, how far back")
    p = sub.add_parser("lake", help="planted values in other lake columns (one read-only pass)")
    p.add_argument("--config", required=True, help="the settings; off unless enabled: true")
    p.add_argument("--forwarder", required=True, help="the event bus intake URL")
    p.add_argument("--auth", metavar="secret:NAME")
    p.add_argument("--secrets-dir")
    p.add_argument("--state", required=True, type=Path, help="a state file")
    p.add_argument("--notify-config", type=Path, help="YAML: notify: {topic, token_file, ceiling}")
    p.add_argument(
        "--since-s",
        type=_positive,
        default=86400,
        help="how far back at most; a table is read from where its last whole read ended",
    )
    p = sub.add_parser("drill", help="a throw-away token against the real gateway and fakes")
    p.add_argument("--gateway-binary", required=True, type=Path)
    p.add_argument("--evidence", required=True, type=Path)
    return ap


def main(argv: list[str] | None = None, *, clock: Callable[[], float] = time.time) -> int:
    a = _parser().parse_args(argv)
    try:
        return _run(a, clock)
    except ht.HoneytokenError as exc:
        print(f"honeytokens: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"honeytokens: {exc.filename or ''}: {exc.strerror}", file=sys.stderr)
        return 1


def _run(a: argparse.Namespace, clock: Callable[[], float]) -> int:
    from homelabnext.secretseed import SeedError

    try:
        if a.cmd == "new":
            return _new(a)
        if a.cmd == "digests":
            return _digests(a)
        if a.cmd == "key-check":
            return _key_check(a)
        if a.cmd == "check":
            return _check(a, clock)
    except SeedError as exc:  # names secrets, never values
        raise ht.HoneytokenError(str(exc)) from None
    if a.cmd == "collect":
        return _collect(a, clock)
    if a.cmd == "lake":
        try:
            return _lake(a, clock)
        except SeedError as exc:
            raise ht.HoneytokenError(str(exc)) from None
    from .drill import run

    return run(a.gateway_binary, a.evidence, clock=clock)


def _new(a: argparse.Namespace) -> int:
    import yaml

    where, sep, ref = a.planted_in.partition(":")
    if not sep:
        raise ht.HoneytokenError("--planted-in is TYPE:REF")
    record = ht.new(
        _store(), a.kind, where, ref, format=a.format, zone=a.canary_zone,
        prefix=a.prefix, expires_on=a.expires_on,
    )  # fmt: skip
    print(f"# {record['id']}")
    print(yaml.safe_dump({"honeytokens": [record]}, sort_keys=False), end="")
    return 0


def _digests(a: argparse.Namespace) -> int:
    from homelabnext.state import atomic_write_text

    records = ht.parse_placements(_text(a.placements))
    store = _store()
    key = store.read(a.digest_key.removeprefix("secret:")).encode()
    doc = ht.digest_set(records, store, key, a.verifier)
    atomic_write_text(a.out, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    tokens = len({d["id"] for d in doc["digests"]})
    print(f"honeytokens: {tokens} active token(s) in the {a.verifier} digest set {a.out}")
    return 0


def _key_check(a: argparse.Namespace) -> int:
    """For a deploy that holds the key and no store: the key arrives on standard input only."""
    key = sys.stdin.buffer.read()
    try:
        have = str(json.loads(a.digests.read_text(encoding="utf-8"))["key_check"])
    except (ValueError, KeyError, TypeError):
        raise ht.HoneytokenError("not a digest set: run hnx honeytokens digests") from None
    if not hmac.compare_digest(have.encode(), ht.key_check(key).encode()):
        raise ht.HoneytokenError("made with another key: run hnx honeytokens digests")
    return 0


def _check(a: argparse.Namespace, clock: Callable[[], float]) -> int:
    records = ht.parse_placements(_text(a.placements))
    sets = []
    for path in a.digests:
        try:
            sets.append(json.loads(path.read_text(encoding="utf-8")))
        except ValueError:
            raise ht.HoneytokenError(f"{path}: not a digest set") from None
    today = datetime.datetime.fromtimestamp(clock(), datetime.UTC).date()
    if sets and not a.digest_key:
        raise ht.HoneytokenError("--digests needs --digest-key: a set of another key finds nothing")
    store = _store()
    key = store.read(a.digest_key.removeprefix("secret:")).encode() if sets else None
    problems, warnings = ht.check(
        records, store, today=today, tree=a.tree, digest_sets=sets, digest_key=key
    )
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    for p in problems:
        print(f"honeytokens: {p}", file=sys.stderr)
    if not problems:
        print(f"honeytokens: {len(records)} placement(s) ok")
    return 1 if problems else 0


def _notifier(path: Path, store: Any) -> Any:
    from homelabnext._secretfile import read_secret_file
    from homelabnext._yaml import load_unique
    from homelabnext.notify import CeilingSender, Notifier, RateLimit, default_sender
    from homelabnext.notify.ceiling import ceiling_arg

    doc = load_unique(path, ht.HoneytokenError)
    n = doc.get("notify") if isinstance(doc, dict) else None
    if not isinstance(n, dict) or not all(n.get(k) for k in ("topic", "token_file", "ceiling")):
        raise ht.HoneytokenError(f"{path}: notify: {{topic, token_file, ceiling}} is required")
    token_file = str(n["token_file"])
    try:
        ceiling = ceiling_arg(str(n["ceiling"]))
    except argparse.ArgumentTypeError as exc:
        raise ht.HoneytokenError(f"{path}: notify.ceiling: {exc}") from None
    sender = default_sender(
        default_topic=str(n["topic"]),
        auth=lambda: "Bearer " + read_secret_file(token_file, "notify.token_file", one_token=True),
        allow_plaintext=n.get("allow_plaintext") is True,
    )
    limit = RateLimit(max_sends=6, window_s=3600.0, max_sends_all_scopes=30)
    return Notifier(CeilingSender(sender, ceiling), store, rate_limit=limit)


def _lake(a: argparse.Namespace, clock: Callable[[], float]) -> int:
    from homelabnext.state import StateLockBusy, file_lock

    try:
        # one run at a time on a state file: two would file one find with two times, and the
        # publisher would refuse the second for good
        with file_lock(a.state.with_name(f"{a.state.name}.run.lock"), timeout=LAKE_LOCK_S):
            return _lake_pass(a, clock)
    except StateLockBusy as exc:
        raise ht.HoneytokenError(str(exc)) from None


def _lake_pass(a: argparse.Namespace, clock: Callable[[], float]) -> int:
    from homelabnext.events.cli import _forwarder
    from homelabnext.events.publisher import Publisher
    from homelabnext.state import StateStore

    from . import lake

    state = StateStore(a.state)
    publisher = Publisher(_forwarder(a), state, clock=clock)
    publisher.flush()
    return lake.run(
        a.config,
        store=_store,
        publish=publisher.publish,
        state=state,
        notifier=_notifier(a.notify_config, state) if a.notify_config else None,
        since_s=a.since_s,
        now=datetime.datetime.fromtimestamp(clock(), datetime.UTC),
    )


def _audit_time(name: str, unknown: int) -> int:
    """When the audit record of this file name was written; ``unknown`` when it does not say."""
    from homelabnext.broker.state import AUDIT_STAMP

    try:
        at = datetime.datetime.strptime(name.partition("-")[0], AUDIT_STAMP)
    except ValueError:
        return unknown
    return int(at.replace(tzinfo=datetime.UTC).timestamp())


def _collect(a: argparse.Namespace, clock: Callable[[], float]) -> int:
    import os

    from homelabnext.broker.gate import read_audit
    from homelabnext.conform.adapters.gateway_usage import DEFAULT_KEY, UsageError, UsageReader
    from homelabnext.events.cli import _forwarder
    from homelabnext.events.publisher import Publisher
    from homelabnext.state import StateStore

    from .collect import OVERLAP_S, collect

    url = a.gateway_url or os.environ.get("HNX_ENDPOINT_LLM_GATEWAY", "")
    if not url and not a.broker_audit:
        raise ht.HoneytokenError("give --gateway-url, --broker-audit or HNX_ENDPOINT_LLM_GATEWAY")
    records = ht.parse_placements(_text(a.placements)) if a.placements else []
    state = StateStore(a.state)
    now = int(clock())
    mark = "honeytokens/broker_read_to" if a.broker_audit else "honeytokens/read_to"
    start = state.get(mark, now - a.since_s) - OVERLAP_S
    publisher = Publisher(_forwarder(a), state, clock=clock)
    notifier = _notifier(a.notify_config, state) if a.notify_config else None
    try:
        flushed = publisher.flush()
        unread: list[str] = []
        if a.broker_audit:
            since = datetime.datetime.fromtimestamp(start, datetime.UTC)
            try:
                found: Any = read_audit(a.broker_audit, since, unread)
            except ValueError:
                raise ht.HoneytokenError(f"{a.broker_audit}: not a file of audit records") from None
        else:
            found = UsageReader(url, DEFAULT_KEY).records(start, now, "")
        done = collect(found, publisher.publish, notifier, records)
    except UsageError as exc:
        raise ht.HoneytokenError(str(exc)) from None
    # never past a record whose event was not accepted, or one that could not be read: the next
    # run reads it again
    held = [] if done["held"] is None else [int(done["held"])]
    held += [_audit_time(name, start + OVERLAP_S) for name in unread]
    state.put(mark, min([now, *held]))
    print(
        f"honeytokens: {done['events']} event(s), {done['accepted']} accepted, "
        f"{done['paged']} page(s)"
    )
    rejected = sorted({*done["rejected"], *(r.id for r in flushed if r.status == "rejected")})
    if done["pending"]:
        print(
            f"honeytokens: {done['pending']} event(s) not accepted; they are read again next run",
            file=sys.stderr,
        )
    if rejected:
        print(f"honeytokens: rejected for good: {', '.join(rejected)}", file=sys.stderr)
    if unread:
        print(f"honeytokens: {len(unread)} audit record(s) cannot be read", file=sys.stderr)
    return 1 if done["pending"] or rejected or unread else 0
