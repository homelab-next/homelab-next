# SPDX-License-Identifier: Apache-2.0
"""``hnx codemode gen [--manifest FILE] [--out DIR] [--check]``: the Code Mode namespaces;
``hnx codemode mcp --index DIR --socket PATH``: the search and describe tools (stdio).

Renders, for every profile the broker manifest grants actions to, ``<out>/<profile>/types.d.ts``,
``stubs.pyi``, ``search.json`` and ``prelude.py`` (:mod:`homelabnext.codemode.render`, ``FILES``).  The defaults are the
public example and its committed goldens, ``examples/broker/manifest.yml`` into
``examples/codemode/``, relative to the working directory (the checkout, as ``make gates`` and CI
run it).  ``--check`` writes nothing and fails on any drift: a hand edit, a manifest or handler
document change that was not regenerated, or a profile directory no longer rendered.

``mcp`` serves ``codemode_search`` and ``codemode_describe`` (:mod:`homelabnext.codemode.mcp_tools`)
over the index ``gen`` wrote, for the profile the broker socket maps this process to.

``serve`` runs the runner as a service (:mod:`homelabnext.codemode.service`) and ``execute-client``
is what ``codemode.execute``'s handler runs against it (:mod:`homelabnext.codemode.client`; reads
the params on stdin, holds no key).  ``serve`` refuses, exit 2, to start with no action list, with
the test fake and no ``--test-only-fake``, on a loose state directory or broker socket path, and
with no ``--allow-uid``; ``execute-client`` exits 1 when the service refused the request and 100
when it could not be reached.

Exit (``docs/interfaces.md``): 0 written or clean; 1 drift; 2 bad input (an unreadable or
invalid manifest, one that cannot be rendered, an output directory that cannot be written or
holds a symlinked profile directory or file); 100 ``--check`` could not read the output
directory (it could not measure).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .client import DEFAULT_TIMEOUT_S, ClientError
from .client import execute as client_execute
from .model import CodemodeError
from .render import DEFAULT_MANIFEST, DEFAULT_OUT, check, render, write
from .service import EXECUTORS

#: ``--check`` could not read what it compares (docs/interfaces.md: >= 100)
COULD_NOT_MEASURE = 100


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx codemode",
        description="Code Mode (ADR-0031): the per-profile namespaces and search index",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("gen", help="render the stubs and search index of every granted profile")
    gen.add_argument("--manifest", default=DEFAULT_MANIFEST, help="broker manifest")
    gen.add_argument(
        "--out", default=DEFAULT_OUT, help="output directory, one subdirectory per profile"
    )
    gen.add_argument("--check", action="store_true", help="write nothing; fail on drift")
    m = sub.add_parser("mcp", help="codemode_search and codemode_describe over stdio (MCP)")
    m.add_argument("--index", default=DEFAULT_OUT, help="the directory gen wrote")
    m.add_argument("--socket", default=os.environ.get("HNX_BROKER_SOCKET"), help="broker socket")
    sv = sub.add_parser("serve", help="the runner as a service on a Unix socket (CM-8a)")
    sv.add_argument("--state-dir", required=True, help="the journal directory (0700)")
    sv.add_argument("--index", default=DEFAULT_OUT, help="the directory gen wrote")
    sv.add_argument("--broker-socket-runner", required=True, help="broker socket, runner login")
    sv.add_argument("--broker-socket-sandbox", required=True, help="broker socket, sandbox login")
    sv.add_argument("--listen-socket", required=True, help="the socket the handler connects to")
    sv.add_argument("--listen-group", required=True, help="group of the inbound login only")
    sv.add_argument("--allow-uid", type=int, action="append", default=[], help="peer uid, repeat")
    sv.add_argument("--relay-uid", type=int, action="append", default=None, help="sandbox uid")
    sv.add_argument("--executor", required=True, help="one of: " + ", ".join(sorted(EXECUTORS)))
    sv.add_argument("--test-only-fake", action="store_true", help="allow the test fake executor")
    sv.add_argument("--allow-action", action="append", default=None, help="a token may list it")
    sv.add_argument("--read-tier-only", action="store_true", help="tokens list read actions only")
    ec = sub.add_parser("execute-client", help="codemode.execute's handler: ask the service")
    ec.add_argument("--socket", required=True, help="the service's listen socket")
    ec.add_argument("--timeout-s", type=float, default=DEFAULT_TIMEOUT_S)
    args = ap.parse_args(list(argv) if argv is not None else None)
    if args.cmd == "mcp":
        return _mcp(args)
    if args.cmd == "serve":
        return _serve(args)
    if args.cmd == "execute-client":
        return _execute_client(args)
    from homelabnext.broker.service import ManifestError

    try:
        files = render(args.manifest)
    except (ManifestError, CodemodeError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.check:
        try:
            problems = check(args.out, files)
        except OSError as exc:
            print(f"codemode: cannot read {args.out}: {exc.strerror or exc}", file=sys.stderr)
            return COULD_NOT_MEASURE
        for p in problems:
            print(f"codemode: {p} (run `hnx codemode gen` and commit)", file=sys.stderr)
        if problems:
            return 1
        print(f"codemode: {len(files)} files in {args.out} match {args.manifest}")
        return 0
    try:
        written, unchanged, removed = write(args.out, files)
    except CodemodeError as exc:
        print(exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"codemode: cannot write {args.out}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    print(
        f"codemode: wrote {len(written)}, unchanged {len(unchanged)}, removed {len(removed)} "
        f"in {args.out}"
    )
    return 0


def _mcp(args) -> int:
    from homelabnext.broker.client import BrokerClient
    from homelabnext.mcp.server import sdk_missing

    from .mcp_tools import serve

    if not args.socket:
        print("hnx codemode mcp: --socket (or HNX_BROKER_SOCKET) is required", file=sys.stderr)
        return 2
    if sdk_missing():
        print(
            "hnx codemode mcp: the MCP SDK is not installed (pip install 'homelabnext[mcp]')",
            file=sys.stderr,
        )
        return 2
    serve(args.index, BrokerClient(args.socket))
    return 0


def _serve(args) -> int:
    import signal
    import threading

    from .service import ServiceError, make_executor, open_service

    executor = None
    try:
        executor = make_executor(args.executor, test_only_fake=args.test_only_fake)
        service = open_service(
            args.state_dir,
            args.index,
            args.broker_socket_runner,
            args.broker_socket_sandbox,
            args.listen_socket,
            executor,
            allowed_uids=args.allow_uid,
            group=args.listen_group,
            allow=args.allow_action,
            read_tier_only=args.read_tier_only,
            relay_uids=args.relay_uid,
        )
    except (ServiceError, OSError) as exc:
        print(f"hnx codemode serve: {exc}", file=sys.stderr)
        close = getattr(executor, "close", None)
        if callable(close):
            close()
        return 2

    def stop(_signo, _frame) -> None:  # shutdown() must not run on the serving thread
        threading.Thread(target=service.close, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.serve_forever()
    return 0


def _execute_client(args) -> int:
    import json

    request_id = os.environ.get("HNX_BROKER_REQUEST_ID", "")
    actor = os.environ.get("HNX_BROKER_ACTOR", "")
    if not request_id or not actor:
        print(
            "hnx codemode execute-client: HNX_BROKER_REQUEST_ID and HNX_BROKER_ACTOR",
            file=sys.stderr,
        )
        return 2
    try:
        params = json.loads(sys.stdin.read())
    except (ValueError, RecursionError):
        print("hnx codemode execute-client: stdin is not JSON", file=sys.stderr)
        return 2
    try:
        result = client_execute(
            args.socket,
            {"request_id": request_id, "actor": actor, "params": params},
            timeout_s=args.timeout_s,
        )
    except ClientError as exc:
        print(f"hnx codemode execute-client: {exc}", file=sys.stderr)
        return 100 if exc.unreachable else 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
