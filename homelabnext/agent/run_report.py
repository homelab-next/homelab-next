# SPDX-License-Identifier: Apache-2.0
"""The report of one run (ADR-0068 decisions 6 to 10): found, checked, applied once.

``hnx agent run report RUN_ID`` reads an ``agent/run_report_request`` (what the controller knows
of the finished run), takes the report from ``--report-file`` when that file is there, else from
the one block of ``--answer`` between the run's own marks, adds ``pack_id``, ``profile`` and the
three lists where they are absent, checks the stored pack and the profile again, and applies the
report with :meth:`~homelabnext.agent.memory.MemoryStore.apply_report`.  Then it writes
``report.json`` (an applied report only) and ``outcome.json`` (``agent/run_report_outcome``):
memory first, the outcome last, so a call that was killed can be made again.  A memory pass's
report, applied or refused, then tells ``agent.memory.consolidated`` where ``--passes-dir`` or
``--forwarder`` is given (ADR-0050 decision 7).

The answer and the report file are untrusted text: bounded, no link followed, and anything that
is not one plain JSON object is ``unreadable``.  Nothing printed, logged or stored in an outcome
holds a value of a report.

Each call also removes run folders past ``--keep-days``
(:func:`~homelabnext.agent.run_records.retire`).

Exit codes: 0 the run has an outcome (written now or before), 2 a usage error or a request that
is not one, 1 anything else: nothing was decided, and the call may be made again.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import math
import os
import secrets
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext.events.cli import _forwarder
from homelabnext.events.publisher import Publisher, RetryPolicy
from homelabnext.state import StateCorruptError, StateLockBusy, StateStore
from homelabnext.state.store import directory_lock

from . import memory_report
from .digest import canonical_json, sha256_text
from .errors import AgentError
from .memory import (
    DenyFileProblem,
    FileBackend,
    MemoryAccessError,
    MemoryClockError,
    MemoryStore,
    MemoryUpdateError,
    applied_run,
    batch_digest,
    secret_problems,
)
from .memory_index import IndexFiles
from .pack import PURPOSE_CONSOLIDATE, pack_profile
from .report import validate_report
from .run_pack import (
    _LEFTOVER,
    DIR_MODE,
    FILE_MODE,
    MAX_REQUEST,
    Refused,
    _profile,
    _read,
    _there,
    _write,
    read_record,
    settle_folder,
)
from .run_records import KEEP_DAYS, OUTCOME, RUN_ID, retire_and_say
from .run_records import keep_days as _keep_days
from .schemas import schema_error_shapes

#: the most bytes of a report, as a file or as the block of an answer
MAX_REPORT = 256 * 1024
#: the most bytes of an answer that is searched for one
MAX_ANSWER = 8 * 1024 * 1024
#: the deepest a report may nest
MAX_DEPTH = 32
REPORT = "report.json"
#: a name that is there and is no plain file
_NOT_A_FILE = (errno.ELOOP, errno.EISDIR, errno.ENXIO)


class _Outcome(Exception):
    """The run's outcome, when it is not ``applied``."""

    def __init__(self, state: str, kind: str | None = None) -> None:
        self.state, self.kind = state, kind
        super().__init__(f"{state} {kind or ''}")


def _now() -> datetime:
    return datetime.now(UTC)


def _block(answer: str, mark: str) -> str:
    """The one block of ``answer`` between the marks of this run."""
    start, end = f"<<<report {mark}>>>", f"<<<end report {mark}>>>"
    found = answer.count(start)
    if found != 1:
        raise _Outcome("refused", "ambiguous") if found else _Outcome("none")
    body, closed, _ = answer.partition(start)[2].partition(end)
    if not closed:
        raise _Outcome("refused", "unreadable")
    return body


def _number(text: str) -> float:
    """A finite number: ``NaN``, ``Infinity`` and ``1e999`` are not JSON."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("not a finite number")
    return value


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):  # which one was meant cannot be told
        raise ValueError("a key twice")
    return out


def _parse(text: str) -> dict[str, Any]:
    """``text`` as one JSON object that is safe to walk, or ``unreadable``."""
    try:
        if len(text.encode("utf-8")) > MAX_REPORT:
            raise ValueError("too large")
        doc = json.loads(
            text, parse_constant=_number, parse_float=_number, object_pairs_hook=_object
        )
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        todo: list[tuple[Any, int]] = [(doc, 0)]
        while todo:
            node, depth = todo.pop()
            if depth > MAX_DEPTH:
                raise ValueError("too deep")
            if isinstance(node, str):
                node.encode("utf-8")  # a lone surrogate could not be stored
            elif isinstance(node, dict):
                todo += [(x, depth + 1) for pair in node.items() for x in pair]
            elif isinstance(node, list):
                todo += [(x, depth + 1) for x in node]
    except (ValueError, RecursionError):
        raise _Outcome("refused", "unreadable") from None
    return doc


def _hand_in(answer: str | None, report_file: str | None, mark: str) -> dict[str, Any]:
    if report_file is not None and os.path.lexists(report_file):  # then the answer is not read
        try:
            return _parse(_read(report_file, MAX_REPORT).decode("utf-8"))
        except (OSError, AgentError, UnicodeDecodeError):
            raise _Outcome("refused", "unreadable") from None
    if answer is None:
        raise AgentError("neither --report-file nor --answer is there")
    try:
        data = _read(answer, MAX_ANSWER)
    except OSError as exc:
        if exc.errno in _NOT_A_FILE:
            raise _Outcome("refused", "unreadable") from None
        raise AgentError(f"cannot read {answer}: {exc.strerror}") from None
    except AgentError:
        raise _Outcome("refused", "unreadable") from None
    return _parse(_block(data.decode("utf-8", "replace"), mark))


def hand_in_state(answer: str | None, report_file: str | None, mark: str) -> str:
    """How this module takes a finished run's report, without judging its content: ``found``,
    ``none``, ``ambiguous`` or ``unreadable``. The agent-runner suite reads a launcher's copies
    through it (ADR-0068 decision 13)."""
    try:
        _hand_in(answer, report_file, mark)
    except _Outcome as out:
        return out.kind or out.state
    return "found"


def _apply(
    request: Mapping[str, Any],
    folder: Path,
    *,
    answer: str | None,
    report_file: str | None,
    profiles: Sequence[str],
    policy: str,
    lock: str,
    state: str,
    deny: str,
    index_dir: str,
    records: str,
    now: Callable[[], datetime],
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Apply the run's report: ``(report, outcome fields)``, or :class:`_Outcome`.  When the
    store says this run's pack was applied already, that is the outcome; the report is None if
    the one handed in now is not the one applied."""
    if request["state"] != "done":
        raise _Outcome("not-applied", "run-state")
    if "pack_id" not in request or not os.path.lexists(folder / "result.json"):
        raise _Outcome("not-applied", "no-pack")
    try:
        result, pack_bytes, _ = read_record(records, request["run_id"])
        if result["status"] != "ready":
            raise _Outcome("not-applied", "no-pack")
        assert pack_bytes is not None
        pack = json.loads(pack_bytes)
        run, text = pack["run"], pack["text"]
        mark, ran = run["report_mark"], run["run_id"]
    except OSError as exc:  # a file of the record that is gone or is no file
        if exc.errno not in (errno.ENOENT, *_NOT_A_FILE):
            raise
        raise _Outcome("refused", "mismatch") from None
    except (AgentError, ValueError, KeyError, TypeError, RecursionError):
        raise _Outcome("refused", "mismatch") from None
    seen = {"pack_id": result["pack_id"], "trace_id": result["trace_id"]}
    if (
        ran != request["run_id"]
        or request["pack_id"] != result["pack_id"]
        or request.get("prompt_sha256") != sha256_text(text)
    ):
        raise _Outcome("refused", "mismatch")

    bound = pack_profile(pack)
    if bound is None:
        raise _Outcome("refused", "mismatch")

    def hand_in() -> dict[str, Any]:
        return _complete(_hand_in(answer, report_file, mark), result["pack_id"], bound[0])

    for path in (state, deny, policy, lock):
        _there(path, None)
    if not os.path.isdir(index_dir):
        raise AgentError(f"{index_dir} is not a directory")
    try:
        profile = _profile(bound[0].removeprefix("profile:"), profiles, policy, lock)
    except (Refused, AgentError):
        profile = None
    backend = FileBackend(state, deny_path=deny, quarantine=False)

    done = applied_run(backend, bound[0], result["pack_id"])
    if done is not None:  # memory changed already, whatever is true of the profile now
        # the call that applied it may have died before the index file was rendered
        index = IndexFiles(index_dir, profiles=[profile] if profile else [])
        index.changed(bound[0], MemoryStore(backend, now=now))
        report = None
        with contextlib.suppress(_Outcome, AgentError):
            found = hand_in()
            # checked as a first hand-in is, before anything of it is read
            if not validate_report(found, pack, result["pack_id"]):
                completed = found["status"] == "ok"
                if batch_digest(found["memory_updates"], completed) == done["batch"]:
                    report = found
        seen.update(updates=done["updates"], unsourced=done["unsourced"])
        return report, seen

    report = hand_in()
    if profile is None or profile["digest"] != bound[1]:  # recompiled since the pack was built
        raise _Outcome("refused", "profile")
    store = MemoryStore(backend, now=now, index=IndexFiles(index_dir))
    try:
        store.apply_report(profile, report, pack=pack, pack_hash=result["pack_id"])
    except (DenyFileProblem, MemoryClockError):  # the host's fault: the call may be made again
        raise
    except MemoryUpdateError as exc:
        raise _Outcome("refused", exc.refusal) from None
    except MemoryAccessError:  # a scope that is not the profile's
        raise _Outcome("refused", "schema") from None
    updates = report["memory_updates"]
    seen["updates"] = len(updates)
    seen["unsourced"] = sum(1 for u in updates if not u.get("sources"))
    return report, seen


def _count_pass(
    run_id: str,
    *,
    records: str,
    now: Callable[[], datetime],
    profiles: Sequence[str],
    policy: str,
    lock: str,
    state: str,
    deny: str,
    **_: Any,
) -> None:
    """A memory pass goes to its stuck counter (before the outcome file, which a killed call
    has not written).  It succeeded when the cursor has reached the newest run it was shown:
    only an ``ok`` report moves it there, whatever this call's outcome is.  Any other run, and
    a pass whose record or profile cannot be read, counts nothing."""
    try:
        pack_bytes = read_record(records, run_id)[1]
        pack = json.loads(pack_bytes) if pack_bytes else {}
        if pack.get("purpose") != PURPOSE_CONSOLIDATE:
            return
        bound = pack_profile(pack)
        if bound is None:
            return
        profile = _profile(bound[0].removeprefix("profile:"), profiles, policy, lock)
        through = max((t["finished_at"] for t in pack.get("transcripts") or ()), default="")
    except (Refused, AgentError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return
    store = MemoryStore(FileBackend(state, deny_path=deny, quarantine=False), now=now)
    cursor = store.pass_cursor(profile)
    applied = bool(through and cursor and cursor >= through)
    store.count_pass(profile, run_id, applied=applied)


def _tell(
    outcome: Mapping[str, Any],
    events: argparse.Namespace,
    *,
    records: str,
    now: Callable[[], datetime],
    profiles: Sequence[str],
    policy: str,
    lock: str,
    state: str,
    deny: str,
    **_: Any,
) -> None:
    """The event of a memory pass whose report was applied or refused (:mod:`.memory_report`),
    after the outcome file: a later call returns that file and tells nothing again.  Any other
    run, and a refusal the event has no class for, tells nothing.  Never raises: a failure is
    said on standard error by its type, and the pass stands as it is."""

    def failed(what: str, why: str) -> None:
        print(f"hnx agent run report: the pass event was not {what}: {why}", file=sys.stderr)

    try:
        refused = outcome["state"] == "refused"
        kind = memory_report.refusal_class(outcome.get("class")) if refused else None
        if outcome["state"] != "applied" and kind is None:
            return
        result, pack_bytes, _prompt = read_record(records, outcome["run_id"])
        pack = json.loads(pack_bytes) if pack_bytes else {}
        bound = pack_profile(pack)
        if pack.get("purpose") != PURPOSE_CONSOLIDATE or bound is None:
            return
        profile = _profile(bound[0].removeprefix("profile:"), profiles, policy, lock)
        store = MemoryStore(FileBackend(state, deny_path=deny, quarantine=False), now=now)
        event = memory_report.build(
            profile_id=profile["id"],
            run_id=outcome["run_id"],
            trace_id=result.get("trace_id"),
            counts=store.pass_counts(profile, result["pack_id"], applied=not refused),
            left_out=result.get("left_out") or (),
            refusal=kind,
            time=now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            source=events.event_source,
        )
    except Exception as exc:  # the type alone: a message could quote what was read
        failed("built", type(exc).__name__)
        return
    if events.passes_dir:
        try:
            memory_report.keep(event, events.passes_dir)
        except Exception as exc:
            failed("kept", type(exc).__name__)
    if not events.forwarder:
        return
    try:
        publisher = Publisher(
            _forwarder(events),
            StateStore(events.events_state),
            policy=RetryPolicy(max_attempts=1),  # the controller waits for this command
        )
        sent = publisher.publish(event)
        if sent.ok:
            publisher.flush()  # what an earlier call could not send
            publisher.prune()
        else:
            failed("sent", sent.status)
    except Exception as exc:
        failed("sent", type(exc).__name__)


def _complete(report: dict[str, Any], pack_id: str, profile_id: str) -> dict[str, Any]:
    """The hand-in as a ``report_result``: the platform's fields added where absent, and a secret
    anywhere refuses it."""
    if secret_problems(report):
        raise _Outcome("refused", "secret")
    for name, value in (("pack_id", pack_id), ("profile", profile_id)):
        if report.setdefault(name, value) != value:
            raise _Outcome("refused", "mismatch")
    for name in ("cites", "unknowns", "memory_updates"):
        report.setdefault(name, [])
    return report


def _create(path: Path, text: str, gid: int) -> None:
    """Write ``path`` whole, with its group and mode, only when it is not there
    (:class:`FileExistsError`)."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            # asked only when it differs: the unit's sandbox refuses the call itself
            if os.fstat(fh.fileno()).st_gid != gid:
                os.fchown(fh.fileno(), -1, gid)
            os.fchmod(fh.fileno(), FILE_MODE)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, path)  # never over a file that is there
    finally:
        tmp.unlink(missing_ok=True)


def report_run(
    request: Mapping[str, Any],
    *,
    records: str,
    now: Callable[[], datetime] = _now,
    events: argparse.Namespace | None = None,
    **inputs: Any,
) -> dict[str, Any]:
    """The outcome of ``request``'s run (schema-valid): the one that is stored, else the report
    is handled and it is written.  ``inputs``: what :func:`_apply` takes.  ``events``: where a
    memory pass's event goes (:func:`_tell`), or None."""
    run_id = request["run_id"]
    gid = os.stat(records).st_gid
    folder = Path(records) / run_id
    with contextlib.suppress(FileExistsError):
        os.mkdir(folder, DIR_MODE)
        settle_folder(folder, gid)
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise AgentError(f"{folder} is not a directory")
    with directory_lock(folder, timeout=0):
        if os.path.lexists(folder / OUTCOME):
            stored = json.loads(_read(folder / OUTCOME, MAX_REQUEST))
            if schema_error_shapes("agent", "run_report_outcome", stored):
                raise AgentError(f"{folder / OUTCOME} is not an outcome")
            return stored
        for left in folder.iterdir():
            if _LEFTOVER.fullmatch(left.name):
                left.unlink(missing_ok=True)
        outcome: dict[str, Any] = {"run_id": run_id, "finished_at": request["finished_at"]}
        try:
            report, seen = _apply(request, folder, records=records, now=now, **inputs)
        except _Outcome as exc:
            outcome["state"] = exc.state
            if exc.kind:
                outcome["class"] = exc.kind
            with contextlib.suppress(OSError, AgentError, ValueError, KeyError):
                outcome["trace_id"] = read_record(records, run_id)[0]["trace_id"]
        else:
            outcome.update(state="applied", **seen)
            if report is not None:
                _write(folder / REPORT, canonical_json(report), gid)
        if request["state"] != "cancelled":
            _count_pass(run_id, records=records, now=now, **inputs)
        _create(folder / OUTCOME, canonical_json(outcome), gid)
    if events is not None:  # a cancelled run is "not-applied", which tells nothing
        _tell(outcome, events, records=records, now=now, **inputs)
    return outcome


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx agent run report", description=__doc__.split("\n\n")[0])
    ap.add_argument("run_id")
    ap.add_argument("--request", required=True, help="an agent/run_report_request JSON file")
    ap.add_argument("--answer", help="the run's answer")
    ap.add_argument("--report-file", help="the report the runtime wrote, used when it is there")
    ap.add_argument("--profile", action="append", required=True, help="a compiled profile")
    for name, what in (
        ("--policy", "the ceiling policy"),
        ("--lock", "the lock of reviewed digests"),
        ("--state", "the memory state file"),
        ("--deny", "the deny file"),
        ("--index-dir", "the directory of the memory index files"),
        ("--records", "the run records directory"),
    ):
        ap.add_argument(name, required=True, help=what)
    ap.add_argument("--keep-days", type=_keep_days, default=KEEP_DAYS, help="retention")
    # what a memory pass did (ADR-0050 decision 7): without these no event is built
    ap.add_argument("--passes-dir", help="where the status hub reads each profile's last pass")
    ap.add_argument("--forwarder", help="events forwarder URL the pass event is POSTed to")
    ap.add_argument("--events-state", help="with --forwarder: the state file of what was sent")
    ap.add_argument("--event-source", default=memory_report.SOURCE, help="the event's source")
    ap.add_argument("--auth", help="secret:<name> sent as the Authorization header")
    ap.add_argument("--secrets-dir", help="directory of secret files")
    return ap


def main(argv: list[str], *, now: Callable[[], datetime] = _now) -> int:
    ap = _parser()
    args = ap.parse_args(argv)
    if args.forwarder and not args.events_state:
        ap.error("--forwarder needs --events-state")
    try:
        try:
            request = json.loads(_read(args.request, MAX_REQUEST))
            shapes = schema_error_shapes("agent", "run_report_request", request)
        except (OSError, ValueError, RecursionError, AgentError) as exc:
            shapes = [type(exc).__name__]
        if not shapes and (request["run_id"] != args.run_id or not RUN_ID.fullmatch(args.run_id)):
            shapes = ["run_id is not the run named"]
        if shapes:
            print("hnx agent run report: not a request: " + "; ".join(shapes[:5]), file=sys.stderr)
            return 2
        outcome = report_run(
            request,
            records=args.records,
            now=now,
            answer=args.answer,
            report_file=args.report_file,
            profiles=args.profile,
            policy=args.policy,
            lock=args.lock,
            state=args.state,
            deny=args.deny,
            index_dir=args.index_dir,
            events=args if args.passes_dir or args.forwarder else None,
        )
    except (AgentError, OSError, ValueError, KeyError, StateCorruptError, StateLockBusy) as exc:
        # the type alone: a message could quote what was read
        print(f"hnx agent run report: nothing was decided: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(outcome, indent=2, sort_keys=True))
    retire_and_say("hnx agent run report", args.records, args.keep_days, now())
    return 0
