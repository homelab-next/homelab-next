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

``held``, ``show <sha256>``, ``release <sha256> --by NAME`` and ``withdraw <sha256>`` are the
operator's: they read the guard's settings file (``--settings``) for the hold and release folders.
``held`` lists digests, never text. ``show`` and ``release`` run only as a user id in
``operator_uids``. Exit 1: the command could not be done.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import asdict

from homelabnext import prompt_egress as pe
from homelabnext import prompt_release as pr

EXIT_REFUSED = pe.EXIT_REFUSED
EXIT_NOT_DONE = 1
_OPERATOR_COMMANDS = ("held", "show", "release", "withdraw")
#: categories that are not seen on a screen: controls, format characters (zero width, direction,
#: tags), private use, unassigned, surrogates
_UNSEEN = frozenset({"Cc", "Cf", "Co", "Cn", "Cs"})


def _visible(text: str) -> str:
    """``text`` with every character the operator would not see written out, so a held prompt can
    neither hide text from its reader nor send controls to the terminal. Newline and tab stay."""
    out = []
    for ch in text:
        code = ord(ch)
        # the last two: variation selectors, marks that draw nothing by themselves
        if ch not in "\n\t" and (
            unicodedata.category(ch) in _UNSEEN
            or ch in "\u2028\u2029"
            or 0xFE00 <= code <= 0xFE0F
            or 0xE0100 <= code <= 0xE01EF
        ):
            ch = f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
        out.append(ch)
    return "".join(out)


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
    for name, text in (
        ("held", "list the held prompts: digest, time, size, classes"),
        ("show", "print one held prompt (operator only)"),
        ("release", "let one held prompt through once (operator only)"),
        ("withdraw", "take a release back"),
    ):
        op = sub.add_parser(name, help=text)
        op.add_argument("--settings", required=True, help="the guard's JSON settings file")
        if name != "held":
            op.add_argument("sha256", help="the refused prompt's digest")
        if name == "release":
            op.add_argument("--by", required=True, help="who releases it")
    ex.add_argument("client", help="the real client's path (after --)")
    ex.add_argument("client_args", nargs=argparse.REMAINDER, help="its arguments")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if args.cmd == "exec":
        return _exec(args)
    if args.cmd == "observe":
        return _observe(args)
    if args.cmd in _OPERATOR_COMMANDS:
        return _operator(args)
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


def _operator(args: argparse.Namespace) -> int:
    try:
        settings = pe.Settings.load(args.settings)
        if args.cmd in ("show", "release") and os.geteuid() not in settings.operator_uids:
            raise pr.ReleaseError("only an operator (operator_uids in the settings) may do this")
        folder = "hold_dir" if args.cmd in ("held", "show") else "release_dir"
        path = getattr(settings, folder)
        if not path:
            raise pr.ReleaseError(f"the settings name no {folder}")
        if args.cmd == "held":
            for item in pr.held(path):
                print(json.dumps(item, sort_keys=True))
            if count := pr.dropped(path):
                print(f"prompt-check: {count} older held prompts were dropped", file=sys.stderr)
        elif args.cmd == "show":
            text = pr.show(args.sha256, path).decode("utf-8", "backslashreplace")
            sys.stdout.write(_visible(text))
        elif args.cmd == "release":
            print(json.dumps(asdict(pr.release(args.sha256, args.by, path)), sort_keys=True))
        elif not pr.withdraw(args.sha256, path):
            raise pr.ReleaseError("there is no release of this digest")
    except (pr.ReleaseError, pe.SettingsError) as exc:
        print(f"prompt-check: {exc}", file=sys.stderr)
        return EXIT_NOT_DONE
    return 0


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
        kept = f"; held as {result.verdict.sha256}" if result.record.get("held") else ""
        print(
            f"prompt-check: call refused ({names}); the client was not started{kept}",
            file=sys.stderr,
        )
    elif not result.started:
        print("prompt-check: the client could not be started", file=sys.stderr)
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
