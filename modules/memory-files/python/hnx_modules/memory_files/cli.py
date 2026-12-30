# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-cli
#   kind: tool
#   purpose: Run the commands of memory-files.
#   owner: platform
#   trigger: [manual]
#   inputs: the command line
#   outputs: counts, ids, line ranges, labels and notes; page also the text of entries
#   exit:
#     "0": imported
"""``scan``, ``report``, ``copies``, ``screen``, ``marks``, ``page``, ``note``, ``take-out``,
``send``, ``put-back`` and ``taken``. Exit 0: done; 2: something cannot be read or is misconfigured, a model
call failed, or a request or an action is refused. Output is counts, ids, line ranges, sizes,
labels and notes of those. Only ``page`` also prints the text of entries, on standard output and
nowhere else. Only ``take-out``, ``send`` and ``put-back`` change a source."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._secretfile import SecretFileError, read_secret_file
from homelabnext.decide.ask import CouldNotAsk
from homelabnext.decide.questions import Question, QuestionError
from homelabnext.registry.models import Transport

from .config import Config, ConfigError, load_config
from .index import files_by_id, open_index, scan
from .page import BadRequest, note, page, read_request
from .proposal import NOTE_NAME, REASON, TakeError, propose, put_back_note
from .screen import (
    NOT_CALIBRATED,
    PERSON,
    Settings,
    load_screen_question,
    look_first,
    screen,
)
from .sources import Walk
from .state import StateError
from .store import spans
from .takeout import Done, Step, put_back, send, take_out, taken

PROG = "python -m hnx_modules.memory_files"


def _printable(name: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in name)


def _scan(config: Config, now: datetime) -> int:
    result = scan(config, now)
    print(f"indexed {result.files} files, {result.blocks} blocks")
    print(f"links not followed: {result.links}")
    for fid, source, reason in result.skipped:
        print(f"left out: file {fid} of source {source}: {reason}")
    for source in result.unreadable_sources:
        print(f"source {source}: something in it is missing or cannot be read", file=sys.stderr)
    return 0 if result.complete else 2


def _print_report(report: dict[str, Any]) -> None:
    print(f"scanned at {report['scanned_at']}")
    for sid, s in report["sources"].items():
        print(
            f"source {sid} ({s['kind']}): {s['files']} files, {s['bytes']} bytes,"
            f" {s['blocks']} entries, {s['chars']} characters,"
            f" {s['always_loaded']} always loaded, {s['deployed_copies']} in deployed copies"
        )
        print("  " + ", ".join(f"{k} {n}" for k, n in s["by_block_kind"].items()))
    several = report["in_several_places"]
    print(
        f"in more than one place: {several['entries']} entries, {several['copies']} copies of them"
    )
    print("left out: " + ", ".join(f"{r} {n}" for r, n in report["skipped"].items()))
    print(f"links not followed: {report['links_not_followed']}")
    if report["unreadable_sources"]:
        print("incomplete, not all read: " + ", ".join(report["unreadable_sources"]))


def _report(config: Config, as_json: bool, names: bool) -> int:
    with open_index(config) as index:
        report = index.report()
        key = index.key
    if names:
        report["names"] = {
            fid: _printable(str(mf.path)) for fid, mf in files_by_id(config, key, Walk())
        }
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    _print_report(report)
    if names:
        print("file names, which can carry a topic (--names):")
        for fid, name in report["names"].items():
            print(f"  {fid}  {name}")
    return 0


def _copies(config: Config) -> int:
    with open_index(config) as index:
        groups = index.copies()
    print(f"{len(groups)} entries stand in more than one place")
    for g in groups:
        print(f"entry {g['group']}: {g['kind']}, {g['chars']} characters, {g['files']} files")
        for b in g["blocks"]:
            print(f"  file {b['file']}  block {b['block']}  lines {b['start']}-{b['end']}")
    return 0


def _key(args: argparse.Namespace) -> str | None:
    key = os.environ.get(args.key_env, "").strip()
    if key or not args.key_file:
        return key or None
    try:
        return read_secret_file(Path(args.key_file), "--key-file", one_token=True)
    except (SecretFileError, OSError, UnicodeDecodeError):
        raise ConfigError("--key-file cannot be used") from None


def _screen(
    config: Config,
    args: argparse.Namespace,
    question: Question,
    now: datetime | None,
    transport: Transport | None,
    timing: Mapping[str, Callable[..., Any]],
) -> int:
    settings = Settings(
        metrics=Path(args.metrics),
        api_key=_key(args),
        timeout_ms=args.fallback_timeout_ms,
        limit=args.limit,
    )
    print(NOT_CALIBRATED)
    done = screen(
        config,
        question,
        settings,
        now=now,
        transport=transport,
        say=lambda line: print(line, flush=True),
        **timing,
    )
    labels = [*question.label_ids, PERSON]
    print(f"asked {done.asked} entries, marked {sum(done.marked.values())}")
    print("marks: " + ", ".join(f"{label} {done.marked.get(label, 0)}" for label in labels))
    print(f"not asked: changed since the scan {done.changed}, too long {done.too_long}")
    print(f"calls that failed: {done.failed} (no mark, asked again by the next run)")
    print(f"entries still without a mark: {done.left}")
    if done.uncounted:
        print(f"memory-files: the counts could not be written to {args.metrics}", file=sys.stderr)
    if done.stopped:
        print("memory-files: stopped after several failures in a row", file=sys.stderr)
    return 2 if done.failed or done.stopped else 0


def _marks(config: Config, question: Question, as_json: bool) -> int:
    with open_index(config) as index:
        marks, older = index.marks(question.id, question.version)
    marks.sort(key=look_first(question))
    if as_json:
        head = {"note": NOT_CALIBRATED, "question": question.id, "version": question.version}
        print(json.dumps({**head, "other_version": older, "marks": marks}, indent=2))
        return 0
    print(NOT_CALIBRATED)
    print(f"{len(marks)} entries marked by {question.id} version {question.version}")
    if older:
        print(f"{older} entries have a mark of another version only: run screen")
    for m in marks:
        print(
            f"entry {m['entry']}: {m['label']}, tier {m['tier'] or '-'}, {m['kind']},"
            f" {m['chars']} characters, {m['files']} files,"
            f" {'always loaded' if m['always_loaded'] else 'not always loaded'}"
        )
        for b in m["blocks"]:
            print(f"  file {b['file']}  block {b['block']}  lines {b['start']}-{b['end']}")
    return 0


def _page(config_file: str, question: Question | None) -> int:
    """For a forced command of SSH: the request is all that is taken from the caller, and a
    refusal is one fixed line, which quotes no request, file, path or error."""
    try:
        want = read_request(sys.stdin.buffer)
        config = load_config(config_file)
        if isinstance(want, str):
            sys.stdout.write(page(config, question or load_screen_question(), want))
        else:
            sys.stdout.write(note(config, want))
        sys.stdout.flush()
        return 0
    except BadRequest:
        why = "the request is not one that is taken"
    except ConfigError:
        why = "the configuration cannot be used"
    except StateError:
        why = "the index or the state folder cannot be used"
    except Exception as exc:
        why = f"failed ({type(exc).__name__})"
    print(f"memory-files: page: {why}", file=sys.stderr)
    return 2


def _note(config: Config, args: argparse.Namespace) -> int:
    if args.put_back is None:
        made = propose(config, args.entry or [], args.reason, args.all, args.send_to)
    elif args.entry or args.all or args.send_to is not None:
        raise TakeError("--put-back names a note: it takes no --entry, --all or --send-to")
    elif not NOTE_NAME.fullmatch(args.put_back) or not REASON.fullmatch(args.reason):
        raise TakeError("--put-back takes a note's file name, --reason one lower-case word")
    else:
        data = {"note": args.put_back, "reason": args.reason}
        for row in spans(config):
            if row.note == args.put_back and "sent" in row.record:
                data["sent_to"] = row.record["source"]
        made = put_back_note(data)
    print(json.dumps(made, indent=2))
    return 0


def _changed(done: Done, what: str) -> int:
    """The completion note on standard output, the counts beside it."""
    print(json.dumps(done.note, indent=2))
    for line in done.said:
        print(f"memory-files: {line}", file=sys.stderr)
    print(
        f"memory-files: {what}: {done.entries} entries, {done.files} files; run scan",
        file=sys.stderr,
    )
    return 0


def _taken(config: Config, as_json: bool) -> int:
    found = taken(config)
    for item in found:
        del item["text"]  # only page prints text
        for place in item["places"]:
            del place["file"]  # nor the name of a file
    if as_json:
        print(json.dumps({"taken": found}, indent=2))
        return 0
    print(f"{len(found)} entries are out")
    for item in found:
        state = "" if item["finished"] else "  (stopped half way: run its command again)"
        grew = "  IT GREW BACK" if item["grew_back"] else ""
        sent = f", sent to {item['sent_to']}" if "sent_to" in item else ""
        head = f"entry {item['entry']}: since {item['since']}{sent}, note {item['note']}"
        print(f"{head}{state}{grew}")
        for p in item["places"]:
            print(f"  source {p['source']}  file {p['file_id']}  lines {p['start']}-{p['end']}")
    return 0


def _at_least_one(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("a number from 1")
    return n


def main(
    argv: list[str] | None = None,
    *,
    now: datetime | None = None,
    question: Question | None = None,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    step: Step = lambda _: None,
) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="An index of memory kept as markdown files; changes a file only if told to.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("scan", "read the sources and rebuild the index"),
        ("report", "counts and sizes per source and kind"),
        ("copies", "the entries that stand in more than one file, by id"),
        ("screen", "ask a local model about each entry that has no mark"),
        ("marks", "what the screen said, by id"),
        ("page", "answer one request on standard input with entries and their text"),
        ("note", "print a proposal note to take entries out, or put them back"),
        ("take-out", "take out what an approved note says"),
        ("send", "move what an approved note says to another source's file"),
        ("put-back", "put back what a note took out"),
        ("taken", "what is out, by id"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--config", required=True, metavar="FILE")
        if name in ("marks", "taken"):
            p.add_argument("--json", action="store_true")
        if name == "note":
            p.add_argument("--entry", action="append", metavar="ID", help="of copies or marks")
            p.add_argument("--reason", required=True, metavar="WORD")
            p.add_argument("--all", action="store_true", help="take every copy, keep none")
            p.add_argument("--put-back", metavar="NAME", help="the note that took them out")
            p.add_argument("--send-to", metavar="SOURCE", help="a source with receives")
        if name in ("take-out", "send", "put-back"):
            p.add_argument("--note", required=True, metavar="NAME", help="an approved note")
        if name == "screen":
            p.add_argument("--metrics", required=True, metavar="FILE", help="counts (.prom)")
            p.add_argument("--limit", type=_at_least_one, help="ask at most N entries")
            p.add_argument("--key-env", default="HNX_DECIDE_KEY", help="variable with the key")
            p.add_argument("--key-file", metavar="FILE", help="used when the variable is empty")
            p.add_argument("--fallback-timeout-ms", type=_at_least_one, help="of one model call")
        if name == "report":
            p.add_argument("--json", action="store_true")
            p.add_argument(
                "--names",
                action="store_true",
                help="also show which file each id is (off by default: a name can carry a topic)",
            )
    args = parser.parse_args(argv)
    if args.command == "page":
        return _page(args.config, question)
    try:
        config = load_config(args.config)
        if args.command == "scan":
            return _scan(config, now or datetime.now(UTC))
        if args.command == "report":
            return _report(config, args.json, args.names)
        if args.command == "copies":
            return _copies(config)
        if args.command == "note":
            return _note(config, args)
        if args.command == "take-out":
            done = take_out(config, args.note, now or datetime.now(UTC), step)
            return _changed(done, "taken out")
        if args.command == "send":
            return _changed(send(config, args.note, now or datetime.now(UTC), step), "sent")
        if args.command == "put-back":
            return _changed(put_back(config, args.note, step), "put back")
        if args.command == "taken":
            return _taken(config, args.json)
        question = question or load_screen_question()
        if args.command == "marks":
            return _marks(config, question, args.json)
        timing = {"clock": clock, "sleep": sleep}
        return _screen(config, args, question, now, transport, timing)
    except (ConfigError, StateError, CouldNotAsk, TakeError) as exc:
        print(f"memory-files: {exc}", file=sys.stderr)
    except QuestionError:
        print("memory-files: the screen's question file is not valid", file=sys.stderr)
    except Exception as exc:
        # the message of an unforeseen error could quote a file: its type only, no traceback
        print(f"memory-files: failed ({type(exc).__name__})", file=sys.stderr)
    return 2
