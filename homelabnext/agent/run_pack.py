# SPDX-License-Identifier: Apache-2.0
"""The pack of one run (ADR-0068 decisions 2, 3, 9, 10 and 11): one request in, one stored pack
out.

``hnx agent run pack REQUEST`` reads an ``agent/run_pack_request``, builds the pack with the
agent library (:func:`~homelabnext.agent.access.start_session` for an ordinary run,
:func:`~homelabnext.agent.consolidate.build_pass` for a memory pass: there is no second
assembler) and writes ``<records>/<run_id>/``: ``pack.json``, ``prompt`` (the bytes of the pack's
text), then ``result.json`` (``agent/run_pack_result``), last.  A pack that cannot be built leaves
a ``result.json`` alone, with ``status: failed``, a class of :data:`FAILURES` and the kind of run
(``run`` or ``pass``); what to do about it is the caller's business.  Any other fault leaves no
result at all.  ``hnx agent run show`` reads a stored run back and checks it.

A named input that is not there is a failure, never "nothing to filter": the state and deny files
fail as ``deny-file``, the profiles, policy and lock as ``profile``, every other one without a
result.  An earlier dispatch's ``result.json`` is removed before anything can fail, and one call at
a time works on a run.

A record holds ``red`` text.  The folder is ``0750`` and its files ``0640``, with the group of the
records directory.

Exit codes of ``pack``: 0 stored, 3 a failed result was written, 2 a usage error or a request that
is not one, 1 anything else.  Of ``show``: 0 a whole pack, 3 a failed result, 1 no whole record.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import stat
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext.registry import RegistryError
from homelabnext.registry import load as load_registry
from homelabnext.state import StateCorruptError, StateLockBusy, atomic_write_text
from homelabnext.state.store import directory_lock

from . import consolidation as cons
from . import memory_index, run_records
from .access import start_session
from .compiler import VerifiedProfile, verified_profile
from .consolidate import _activity, build_pass, check_ttl
from .deny import DenySet
from .digest import canonical_json, sha256_text
from .errors import AgentError, SpecError
from .memory import DenyFileProblem, FileBackend, MemoryStore, denied, read_ceiling
from .pack import (
    DISPATCH_SOURCE,
    INDEX_OVER_CAP,
    INDEX_SECTION,
    PURPOSE_CONSOLIDATE,
    _index_problem,
)
from .report import report_form_section
from .resolved import ResolvedUids, resolve_input_uids
from .schemas import schema_error_shapes
from .transcripts import MAX_FILE

#: why this command stores no pack (the helper's part of ADR-0068 decision 5's list)
FAILURES = ("deferred", "profile", "deny-file", "grants", "over-bound", "mismatch")
#: the controller's bound on a prompt (``orchestrator/internal/prompt.MaxPromptBytes``)
MAX_PROMPT_BYTES = 1 << 20
#: the most bytes of a request file
MAX_REQUEST = 8 * 1024 * 1024
#: more than any session section holds: nothing of a run's pack is cut, its bytes are checked
UNCUT = 1 << 30
#: a request with this many job rows is a cut list, which would skip runs (the schema's maxItems)
MAX_RUNS = 5000
#: the most bytes of the sources file
MAX_SOURCES = 64 * 1024
DIR_MODE, FILE_MODE = 0o750, 0o640
PACK, PROMPT, RESULT = "pack.json", "prompt", "result.json"
_RUN_ID = re.compile(r"[0-9a-f]{32}")
#: the parts a dispatch text may be cut into, in the order they are sent (ADR-0068 step 7)
PARTS = (
    "dispatch-1-task",
    "dispatch-2-registers",
    "dispatch-3-facts",
    "dispatch-4-state",
    "dispatch-5-live",
    "dispatch-6-rules",
)
#: the one part that declares items: the lessons and runbooks it shows
REGISTERS = "dispatch-2-registers"
#: what a killed write of one of a run's own files leaves (``atomic_write_text``'s names)
_LEFTOVER = re.compile(
    r"\.(pack\.json|prompt|result\.json|report\.json|outcome\.json)\.[0-9]+\.[0-9a-f]{8}\.tmp"
)
#: what a terminal must not be sent raw
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class Refused(Exception):
    """The pack cannot be built: ``failure`` is one of :data:`FAILURES`."""

    def __init__(self, failure: str, why: str, left_out: Sequence[Mapping[str, Any]] = ()) -> None:
        self.failure = failure
        self.left_out = list(left_out)
        super().__init__(why)


def _now() -> datetime:
    return datetime.now(UTC)


def _new_mark() -> str:
    return secrets.token_hex(16)


def _profile(agent_key: str, paths: Sequence[str], policy: str, lock: str) -> VerifiedProfile:
    """The compiled profile named ``profile:<agent_key>``, verified."""
    from .cli import _load, _lock, _policy, _Unreadable

    wanted = f"profile:{agent_key}"
    try:
        for path in paths:
            try:
                doc = _load(path)
            except _Unreadable:  # another agent's broken file does not stop this run
                continue
            if isinstance(doc, dict) and doc.get("id") == wanted:
                return verified_profile(doc, policy=_policy(policy), lock=_lock(lock))
    except (_Unreadable, OSError, ValueError) as exc:
        raise Refused("profile", str(exc)) from None
    raise Refused("profile", f"no compiled profile {wanted} was given and readable")


def _grants(request: Mapping[str, Any], profile: VerifiedProfile) -> dict[str, list[Any]]:
    """The grants the pack records (decision 11): none for a memory pass, else the request's, each
    server's kind held to the compiled profile's MCP grants."""
    if request.get("purpose") == PURPOSE_CONSOLIDATE:
        return {"toolsets": [], "servers": []}
    asked = request["grants"]
    granted = set((profile.get("grants") or {}).get("mcp") or ())
    ids = [s["id"] for s in asked["servers"]]
    if len(set(ids)) != len(ids):
        raise Refused("grants", "a server id is listed twice")
    wider = sorted({s["kind"] for s in asked["servers"]} - granted)
    if wider:
        raise Refused("grants", f"{profile['id']} is not granted the server kinds {wider}")
    return {
        "toolsets": list(asked["toolsets"]),
        "servers": [{"id": s["id"], "kind": s["kind"]} for s in asked["servers"]],
    }


def _index(path: Path, profile: VerifiedProfile) -> tuple[dict[str, Any] | None, str | None]:
    """The index file, or why it may not go into a prompt.  Trusted as the controller trusts it:
    it and everything above it owned by root or this user and writable by no group or other, no
    link, and its label within the profile's ceiling."""
    if not os.path.lexists(path):
        return None, "missing"
    if memory_index.check(path, os.geteuid()):
        return None, "refused"
    try:
        index = memory_index.load(path, profile)
        label, ceiling = tlp.parse_stored(index.get("tlp")), read_ceiling(profile)
    except (AgentError, TypeError, ValueError):
        return None, "refused"
    if max(label, ceiling) != ceiling:
        return None, "refused"
    return index, None


def _parts(
    dispatch: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, list[dict[str, str]]], ResolvedUids | None]:
    """``({section: text}, {section: items}, their resolved uids)`` of ``dispatch``.  Without
    ``parts`` the text is the one section ``dispatch``.  With them, each part is ``bytes`` bytes of
    the text and the text is the parts joined by a blank line; an item's uid stands in its part, on
    the line of the record it names (``internal/lessons/dispatch.go``)."""
    text = dispatch["text"]
    if "parts" not in dispatch:
        return {"dispatch": text}, {}, None
    parts = dispatch["parts"]
    names = [p["name"] for p in parts]
    if names != sorted(set(names), key=PARTS.index):
        raise Refused("mismatch", "dispatch.parts are not the parts in order, each once")
    data, at = text.encode("utf-8"), 0
    sections: dict[str, str] = {}
    items: dict[str, list[dict[str, str]]] = {}
    for n, part in enumerate(parts):
        if n:
            if data[at : at + 2] != b"\n\n":
                raise Refused("mismatch", "dispatch.parts are not divided by a blank line")
            at += 2
        chunk, at = data[at : at + part["bytes"]], at + part["bytes"]
        try:
            sections[part["name"]] = chunk.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("mismatch", "a dispatch part ends inside a character") from None
        if part.get("items"):
            items[part["name"]] = [dict(i) for i in part["items"]]
    if at != len(data):
        raise Refused("mismatch", "the lengths of dispatch.parts are not dispatch.text's")
    if not items:
        return sections, {}, None
    rows = items.get(REGISTERS, [])
    for row in rows:  # the schema holds items to this part, and a uid to its form
        line = rf"^- (lesson|runbook) {re.escape(row['uid'])} \(score "
        if not re.search(line, sections[REGISTERS], re.MULTILINE):
            raise Refused("mismatch", "an item's uid does not stand in its part")
    if len({r["uid"] for r in rows}) != len(rows):
        raise Refused("mismatch", "a uid is listed twice")
    try:
        resolved = resolve_input_uids(rows, source="the run pack request")
    except SpecError as exc:  # one digest under two uids
        raise Refused("mismatch", str(exc)) from None
    return sections, items, resolved


def _ordinary(
    request: Mapping[str, Any],
    profile: VerifiedProfile,
    run: Mapping[str, Any],
    deny: DenySet,
    *,
    registry: str,
    index_dir: str,
    runs_on: str | None,
    broker: str | None,
    now: Callable[[], datetime],
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """The session pack of an ordinary run, and what it left out."""
    from .cli import _load, _Unreadable

    index, left_out = None, []
    if profile.get("memory_index"):
        index, why = _index(Path(index_dir) / memory_index.file_name(profile["id"]), profile)
        if why:
            left_out.append({"section": INDEX_SECTION, "class": why})
    form = report_form_section(run["report_mark"])
    sections, items, resolved = _parts(request["dispatch"])
    manifest = {
        "id": "agent-run",
        "persona": profile["persona"],
        "skills": [],
        "tools": [],
        "pregates": [],
        "memory_scopes": sorted(profile.get("memory_scopes") or ()),
        "must_cite": [],
        "budget_chars": UNCUT,
        "sections": [
            # the part with items is not required: a retracted one is left out, not quarantined
            *({"name": name, "tier": "session", "source": DISPATCH_SOURCE,
               "required": name not in items, "max_chars": UNCUT} for name in sections),
            form,
        ],
    }  # fmt: skip
    try:
        broker_doc = _load(broker) if broker else None
    except _Unreadable as exc:
        raise AgentError(str(exc)) from None
    pack, _ = start_session(
        manifest,
        {"sections": sections, **({"items": items} if items else {})},
        profile,
        load_registry(registry),
        runs_on=runs_on,
        broker=broker_doc,
        retracted=deny,
        memory_index=index,
        resolved_uids=resolved,
        run=run,
        now=now,
    )
    for name in sorted({i["section"] for i in pack.get("retracted", {}).get("inputs", ())}):
        left_out.append({"section": name, "class": "retracted"})
    if index and index["text"] and all(s["name"] != INDEX_SECTION for s in pack["sections"]):
        # the assembler leaves an index out for its own reasons or for a retracted revision
        why = _index_problem(index, profile)
        kind = "over-cap" if why == INDEX_OVER_CAP else "refused" if why else "retracted"
        left_out.append({"section": INDEX_SECTION, "class": kind})
    return pack, left_out


def sources_file(path: str) -> dict[str, str | None]:
    """The file fixed at deploy that names each profile's own activity source (None: it has
    none here): root's, writable by nobody else, one source per profile."""
    problems = memory_index.check(path, 0)  # root alone
    if problems:
        raise Refused("profile", "the sources file is not trusted: " + "; ".join(problems))
    try:
        named = json.loads(_read(path, MAX_SOURCES))
        names = [n for n in named.values() if n is not None]
        if not all(isinstance(n, str) and n for n in names) or len(set(names)) != len(names):
            raise ValueError("every profile needs a source of its own")
        if any(n.startswith("push:") for n in names):
            raise ValueError("a push sender is no profile's own source")
    except (OSError, ValueError, AttributeError, AgentError, RecursionError) as exc:
        raise Refused("profile", f"the sources file {path}: {exc}") from None
    return named


def _source(path: str, profile_id: str) -> str | None:
    """The activity source that is ``profile_id``'s own; a profile the file does not name is
    refused."""
    named = sources_file(path)
    if profile_id not in named:
        raise Refused("profile", f"the sources file does not name {profile_id}")
    return named[profile_id]


def _memory_pass(
    profile: VerifiedProfile,
    run: Mapping[str, Any],
    backend: FileBackend,
    deny: DenySet,
    *,
    runs: Sequence[Mapping[str, Any]],
    records: str,
    agents: str,
    sources: str,
    now: Callable[[], datetime],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The pack of a memory pass, and what it left out, by class."""
    if not cons.enabled(profile):
        raise Refused("profile", f"{profile['id']} has no memory_consolidation")
    if profile["memory_consolidation"]["model_role"] != profile["model_role"]:
        # a pass runs on the profile's own model role until the gateway has a role per purpose
        raise Refused("profile", f"{profile['id']}: the pass's model role is not the profile's")
    via = _source(sources, profile["id"])
    if len(runs) >= MAX_RUNS:
        raise Refused("over-bound", f"{len(runs)} job rows: the list is cut")
    activity, days = _activity(agents)
    try:
        check_ttl(profile, days)
    except AgentError as exc:
        raise Refused("profile", str(exc)) from None
    built = build_pass(
        profile,
        MemoryStore(backend, now=now),
        deny=deny,
        runs=runs,
        runs_dir=records,
        activity=activity,
        via=via,
        retention_days=days,
        now=now,
        run=run,
    )
    left_out: list[dict[str, Any]] = [
        {"section": "runs", "class": reason, "count": n}
        for reason, n in sorted(built.dropped.runs.items())
    ]
    if built.dropped.waiting:  # the read ended at a run that is not ready
        left_out.append({"section": "runs", "class": "waiting"})
    if built.dropped.foreign_rows:
        rows = built.dropped.foreign_rows
        left_out.append({"section": "records", "class": "foreign", "count": rows})
    unbound = sum(t.unbound for t in built.transcripts)
    if unbound:  # shown, but without step records: none of them can confirm anything
        left_out.append({"section": "runs", "class": "unbound", "count": unbound})
    if built.memory_left_out:
        left_out.append({"section": "memory", "class": "not-shown", "count": built.memory_left_out})
    if built.dropped.source_absent and unbound:  # a mistyped name would use them up for nothing
        raise Refused("profile", f"the activity store has no record from {via!r}", left_out)
    if built.pack is None:
        raise Refused("deferred", "no finished run can be shown to a pass", left_out)
    return built.pack, left_out


def _write(path: Path, text: str, gid: int) -> None:
    atomic_write_text(path, text, mode=FILE_MODE, gid=gid)  # both set before the name exists


def settle_folder(folder: Path, gid: int) -> None:
    """The group and permissions of a run's folder.  A records directory with the setgid bit gives
    the folder its group and keeps it on the files; a chmod by a user outside that group would drop
    the bit, so none is made unless the permissions are wrong."""
    info = os.lstat(folder)
    if info.st_gid != gid:
        os.chown(folder, -1, gid, follow_symlinks=False)
    if stat.S_IMODE(info.st_mode) & 0o777 != DIR_MODE:
        os.chmod(folder, DIR_MODE | (info.st_mode & stat.S_ISGID))


@contextlib.contextmanager
def _run_folder(records: str, run_id: str) -> Iterator[tuple[Path, int]]:
    """The run's folder, locked (:class:`StateLockBusy` at once when another call holds it) and
    emptied of an earlier dispatch's pack (its ``result.json`` first), and the group its files
    take."""
    gid = os.stat(records).st_gid
    folder = Path(records) / run_id
    with contextlib.suppress(FileExistsError):
        os.mkdir(folder, DIR_MODE)
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise AgentError(f"{folder} is not a directory")
    with directory_lock(folder, timeout=0):
        if os.path.lexists(folder / "outcome.json"):
            raise AgentError(f"run {run_id} has a report outcome: its record stays as it is")
        for name in (RESULT, PROMPT, PACK, "report.json"):
            (folder / name).unlink(missing_ok=True)
        for left in folder.iterdir():
            if _LEFTOVER.fullmatch(left.name):
                left.unlink(missing_ok=True)
        settle_folder(folder, gid)
        yield folder, gid


def _there(path: str, failure: str | None) -> None:
    """A named input file must be there and readable: ``failure`` names the class, None leaves no
    result."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                return
        finally:
            os.close(fd)
        why = f"{path} is not a file"
    except OSError as exc:
        why = f"cannot read {path}: {exc.strerror}"
    if failure:
        raise Refused(failure, why)
    raise AgentError(why)


def pack_run(
    request: Mapping[str, Any],
    *,
    profiles: Sequence[str],
    policy: str,
    lock: str,
    registry: str,
    state: str,
    deny: str,
    index_dir: str,
    records: str,
    runs_on: str | None = None,
    broker: str | None = None,
    agents: str | None = None,
    sources: str | None = None,
    now: Callable[[], datetime] = _now,
    mark: Callable[[], str] = _new_mark,
) -> tuple[dict[str, Any], str | None]:
    """Build and store the pack of ``request`` (schema-valid).  Returns the result document that
    was written and, for a failed one, why (for the log; never stored)."""
    consolidating = request.get("purpose") == PURPOSE_CONSOLIDATE
    with _run_folder(records, request["run_id"]) as (folder, gid):
        if consolidating and not (agents and sources):
            raise AgentError("a memory pass needs --agents and --sources")
        result: dict[str, Any] = {
            "run_id": request["run_id"],
            "trace_id": request["trace_id"],
            "kind": "pass" if consolidating else "run",
        }
        if not consolidating:  # so that the answer to another request can be told apart
            result["dispatch_sha256"] = request["dispatch"]["sha256"]
        try:
            for path in (state, deny):
                _there(path, "deny-file")
            for path in (policy, lock):  # a profile: only the run's own has to be there
                _there(path, "profile")
            for path in (registry, broker, *((agents, sources) if consolidating else ())):
                if path is not None:
                    _there(path, None)
            if not os.path.isdir(index_dir):
                raise AgentError(f"{index_dir} is not a directory")
            profile = _profile(request["agent_key"], profiles, policy, lock)
            grants = _grants(request, profile)
            if not consolidating:
                dispatch = request["dispatch"]
                if sha256_text(dispatch["text"]) != dispatch["sha256"]:
                    raise Refused("mismatch", "dispatch.text does not have dispatch.sha256")
            try:
                backend = FileBackend(state, deny_path=deny, quarantine=False)
                denyset = denied(backend)
            except (DenyFileProblem, StateCorruptError, OSError) as exc:
                raise Refused("deny-file", str(exc)) from None
            run = {"run_id": request["run_id"], "lane": request["lane"], "grants": grants,
                   "report_mark": mark()}  # fmt: skip
            if "purpose" in request:
                run["purpose"] = request["purpose"]
            left_out: list[dict[str, str]] = []
            if consolidating:
                pack, left_out = _memory_pass(
                    profile, run, backend, denyset,
                    runs=request.get("runs") or [], records=records, agents=agents,
                    sources=sources, now=now,
                )  # fmt: skip
            else:
                pack, left_out = _ordinary(
                    request, profile, run, denyset,
                    registry=registry, index_dir=index_dir, runs_on=runs_on, broker=broker, now=now,
                )  # fmt: skip
            if pack["status"] != "ready":
                # a pass is deferred to mean "no finished run to show", which passes by itself
                # (``_memory_pass``); its pack that cannot be assembled does not, so it counts
                failure = "over-bound" if consolidating else "deferred"
                raise Refused(failure, "; ".join(pack["deferred_reasons"]))
            body, prompt = canonical_json(pack), pack["text"]
            size = len(prompt.encode("utf-8"))
            if size > MAX_PROMPT_BYTES or len(body.encode("utf-8")) > MAX_FILE:
                raise Refused("over-bound", f"the prompt is {size} bytes, or the pack too large")
        except Refused as exc:
            result.update(status="failed", failure=exc.failure, left_out=exc.left_out)
            _write(folder / RESULT, canonical_json(result), gid)
            return result, str(exc)
        if consolidating:
            result["pass"] = {"budgets": dict(profile["memory_consolidation"]["budgets"])}
        result.update(
            status="ready",
            pack_id=sha256_text(body),
            prompt_sha256=sha256_text(prompt),
            prompt_bytes=size,
            grants=grants,
            left_out=left_out,
        )
        _write(folder / PACK, body, gid)
        _write(folder / PROMPT, prompt, gid)
        _write(folder / RESULT, canonical_json(result), gid)  # last: the other two are whole
        return result, None


def _read(path: str | Path, bound: int, dir_fd: int | None = None) -> bytes:
    """A plain file of at most ``bound`` bytes, no link followed at its name."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as fh:
        # a pipe is not read at all
        data = fh.read(bound + 1) if stat.S_ISREG(os.fstat(fh.fileno()).st_mode) else None
    if data is None or len(data) > bound:
        raise AgentError(f"{path} is not a plain file of at most {bound} bytes")
    return data


def read_record(records: str, run_id: str) -> tuple[dict[str, Any], bytes | None, bytes | None]:
    """``(result, pack.json, prompt)`` of a stored run, the last two None for a failed one.
    Raises when there is no result or the files do not have the digests it names."""
    if not _RUN_ID.fullmatch(run_id):
        raise AgentError("a run id is 32 lowercase hex characters")
    folder = os.open(Path(records) / run_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        result = json.loads(_read(RESULT, MAX_FILE, folder))
        if schema_error_shapes("agent", "run_pack_result", result) or result["run_id"] != run_id:
            raise AgentError(f"{RESULT} is not this run's result")
        if result["status"] != "ready":
            return result, None, None
        pack = _read(PACK, MAX_FILE, folder)
        prompt = _read(PROMPT, MAX_PROMPT_BYTES, folder)
    finally:
        os.close(folder)
    found = (sha256_text(pack.decode("utf-8")), sha256_text(prompt.decode("utf-8")))
    if found != (result["pack_id"], result["prompt_sha256"]):
        raise AgentError("the stored pack or prompt does not have the digest the result names")
    return result, pack, prompt


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx agent run", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pack", help="build and store the pack of one run")
    p.add_argument("request", help="an agent/run_pack_request JSON file")
    p.add_argument("--profile", action="append", required=True, help="a compiled profile")
    for name, what in (
        ("--policy", "the ceiling policy"),
        ("--lock", "the lock of reviewed digests"),
        ("--registry", "the service registry"),
        ("--state", "the memory state file"),
        ("--deny", "the deny file"),
        ("--index-dir", "the directory of the memory index files"),
        ("--records", "the run records directory"),
    ):
        p.add_argument(name, required=True, help=what)
    p.add_argument(
        "--keep-days",
        type=run_records.keep_days,
        default=run_records.KEEP_DAYS,
        help="retention of run folders",
    )
    p.add_argument("--runs-on", help="registry host the agent runs on")
    p.add_argument("--broker", help="broker manifest, to list the profile's broker actions")
    p.add_argument("--agents", help="memory pass: the agents config that names the activity store")
    p.add_argument("--sources", help="memory pass: each profile's own activity source (root's)")
    sub.add_parser("report", help="check a finished run's report and apply it")
    sub.add_parser("retire", help="remove run folders past retention")
    s = sub.add_parser("show", help="read a stored run back and check it")
    s.add_argument("run_id")
    s.add_argument("--records", required=True, help="the run records directory")
    what = s.add_mutually_exclusive_group()
    what.add_argument("--prompt", action="store_true", help="print the stored prompt")
    what.add_argument("--pack", action="store_true", help="print the stored pack")
    return ap


def _show(args: argparse.Namespace) -> int:
    result, pack, prompt = read_record(args.records, args.run_id)
    failed = result["status"] != "ready"
    if not (args.prompt or args.pack):
        print(json.dumps(result, indent=2, sort_keys=True))
    elif failed:
        print(f"hnx agent run show: no pack was stored: {result['failure']}", file=sys.stderr)
    else:
        text = (prompt if args.prompt else pack).decode("utf-8")
        if sys.stdout.isatty():
            text = _CONTROL.sub(lambda m: f"\\x{ord(m[0]):02x}", text)
        sys.stdout.write(text)
    return 3 if failed else 0


def main(argv: list[str], *, now: Callable[[], datetime] = _now) -> int:
    if argv[:1] == ["retire"]:
        return run_records.main(argv[1:])
    if argv[:1] == ["report"]:
        from .run_report import main as report

        return report(argv[1:])
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "show":
            return _show(args)
        request = None
        try:
            request = json.loads(_read(args.request, MAX_REQUEST))
            shapes = schema_error_shapes("agent", "run_pack_request", request)
        except (OSError, ValueError, RecursionError) as exc:
            shapes = [str(exc)]
        if shapes:
            run_id = request.get("run_id") if isinstance(request, dict) else None
            known = isinstance(run_id, str) and _RUN_ID.fullmatch(run_id)
            if known and os.path.isdir(Path(args.records) / run_id):
                with _run_folder(args.records, run_id):
                    pass  # no earlier dispatch's result answers this request
            print("hnx agent run pack: not a request: " + "; ".join(shapes[:5]), file=sys.stderr)
            return 2
        result, why = pack_run(
            request,
            profiles=args.profile,
            policy=args.policy,
            lock=args.lock,
            registry=args.registry,
            state=args.state,
            deny=args.deny,
            index_dir=args.index_dir,
            records=args.records,
            runs_on=args.runs_on,
            broker=args.broker,
            agents=args.agents,
            sources=args.sources,
        )
    except (
        AgentError,
        OSError,
        ValueError,
        KeyError,
        RegistryError,
        StateCorruptError,
        StateLockBusy,
    ) as exc:
        print(f"hnx agent run {args.cmd}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    run_records.retire_and_say("hnx agent run pack", args.records, args.keep_days, now())
    if why is None:
        return 0
    print(f"hnx agent run pack: {result['failure']}: {why}", file=sys.stderr)
    return 3
