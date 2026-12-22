# SPDX-License-Identifier: Apache-2.0
"""``hnx prompt-check``: ``scan`` reads a prompt on stdin and prints the record as JSON; ``exec``
is the guard in front of a cloud client.

``scan``: exit 0 when the prompt is allowed (or observed), 3 when it is refused. A settings file
that cannot be read is a refusal too. Usage errors exit 2 (argparse).

``exec [options] -- <client> <args>``: reads the whole prompt on stdin, checks it, writes one
record line (to ``--record-file``, else stderr) and only then starts the client with the same
bytes on its stdin; the client's output and exit code are passed through. A refusal, an argument
shape the guard does not allow, or a fault in the check exits 3 and the client is never started.

``observe [options]``: for a caller that starts its own cloud client. Reads the prompt on stdin,
checks it in observe mode whatever the settings say, writes one record line (to ``--record-file``,
else stderr) and exits 0. It never refuses and never starts anything. Exit 4: the record line could
not be written to ``--record-file`` (it went to stderr).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from homelabnext import prompt_egress as pe

EXIT_REFUSED = pe.EXIT_REFUSED


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx prompt-check", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="check the prompt on stdin; JSON record out")
    scan.add_argument("--settings", help="JSON settings file (default: the built-in settings)")
    scan.add_argument("--caller", default="", help="module and job making the call")
    scan.add_argument("--provider", default="", help="destination provider")
    scan.add_argument("--model", default="", help="destination model name")
    scan.add_argument("--release-id", default=None, help="release id when one was used")
    ex = sub.add_parser(
        "exec", help="check the prompt on stdin, then start the client with the same bytes"
    )
    ex.add_argument("--settings", help="JSON settings file; one that cannot be read refuses")
    ex.add_argument("--caller", default="", help="module and job making the call")
    ex.add_argument("--provider", default="", help="destination provider")
    ex.add_argument("--record-file", default=None, help="append the record line here (else stderr)")
    ex.add_argument("--release-id", default=None, help="release id when one was used")
    ob = sub.add_parser(
        "observe", help="check the prompt on stdin in observe mode, write one record, never refuse"
    )
    ob.add_argument("--settings", help="JSON settings file (its mode is ignored: always observe)")
    ob.add_argument("--caller", default="", help="module and job making the call")
    ob.add_argument("--provider", default="", help="destination provider")
    ob.add_argument("--model", default="", help="destination model name")
    ob.add_argument("--record-file", default=None, help="append the record line here (else stderr)")
    ob.add_argument("--release-id", default=None, help="release id when one was used")
    ex.add_argument("client", help="the real client's path (after --)")
    ex.add_argument("client_args", nargs=argparse.REMAINDER, help="its arguments")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if args.cmd == "exec":
        return _exec(args)
    if args.cmd == "observe":
        return _observe(args)
    try:
        settings = pe.Settings.load(args.settings) if args.settings else pe.Settings()
        verdict = pe.check(sys.stdin.buffer.read(), settings)
    except Exception:  # fail closed
        verdict = pe.failed("error")
    record = verdict.record(
        caller=args.caller,
        provider=args.provider,
        model=args.model,
        release_id=args.release_id,
    )
    print(json.dumps(record, sort_keys=True))
    return EXIT_REFUSED if verdict.refused else 0


EXIT_NOT_RECORDED = 4


def _observe(args: argparse.Namespace) -> int:
    try:
        prompt = sys.stdin.buffer.read()
    except Exception:  # nothing was read: say so in a record, never "clean"
        prompt = b""
        settings = None
    else:
        try:
            settings = pe.Settings.load(args.settings) if args.settings else pe.Settings()
        except Exception:
            settings = None
    try:
        _verdict, written = pe.observe(
            prompt,
            settings,
            caller=args.caller,
            provider=args.provider,
            model=args.model,
            release_id=args.release_id,
            record_file=args.record_file,
        )
    except Exception:  # nothing was recorded: say so with the exit code, never a traceback
        return EXIT_NOT_RECORDED
    return 0 if written else EXIT_NOT_RECORDED


def _exec(args: argparse.Namespace) -> int:
    try:
        prompt: bytes | None = sys.stdin.buffer.read()
    except Exception:  # fail closed: nothing was read, nothing is started
        prompt = None
    settings = None
    if prompt is not None:
        try:
            settings = pe.Settings.load(args.settings) if args.settings else pe.Settings()
        except Exception:
            settings = None
    result = pe.guard(
        args.client,
        args.client_args,
        prompt or b"",
        settings,
        caller=args.caller,
        provider=args.provider,
        record_file=args.record_file,
        release_id=args.release_id,
    )
    if result.verdict.refused:
        names = ",".join(sorted(result.verdict.classes))
        print(f"prompt-check: call refused ({names}); the client was not started", file=sys.stderr)
    elif not result.started:
        print("prompt-check: the client could not be started", file=sys.stderr)
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
