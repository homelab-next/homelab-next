# SPDX-License-Identifier: Apache-2.0
"""Proposals from misses: for each step the lab did not see, a note a person can act on.

:func:`propose` reads nothing itself: it is given a run record, the scorer's result, a function
that returns the events of one step (:func:`read_step_events` is the bounded lake read that makes
one), and an outbox.  For each ``missed`` step it files one of two things, and nothing else:

* a **telemetry fix** when no event of the host shows the step (a rule cannot fire on what was
  never collected): a note, no rule;
* a **draft bundle** when events exist: ``sigma/<tactic>/<slug>.yml`` (status ``experimental``,
  a selection taken from the command the run issued), ``fixtures/<slug>/{must_fire,
  must_not_fire}/*.json`` (the step's own events, and events of the same host before the run),
  ``engine_fixtures/<slug>/...`` (raw lines, each with a provenance that names its lake row) and a
  note.  The detections lane (``lint`` and ``run``) is run on the draft in a staging folder inside
  the outbox; a draft that fails is still filed, marked ``lane: failing``, so a person sees the
  attempt.

Everything written is under the outbox; the lane's own staging folder is there too and is gone
when the call returns.  Every piece of text that came from an event or from the guest is cleaned
as the blue planner cleans a lead's text (:func:`homelabnext.lake.blue_planner.clean`) before it
reaches a file.  The module holds no SIEM client and never reads a clock: ``now`` is given.
Nothing is loaded anywhere: a person (or an agent) moves a bundle into a detection root by pull
request, and the deploy's lane is the gate.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext.state import atomic_write_text

from ..detections import lint as detections_lint
from ..detections.fixtures import SCHEMA_ID, FixtureError
from ..detections.runner import run_all
from ..detections.sigma import SLUG_RE, RuleError, load_mapping, load_rule, rule_matches
from ..lake.blue_planner import clean, plain
from ..lake.dialect import dialect_of, field_expr
from ..lake.sqlparams import quote_table
from .record import RunRecord, StepRecord
from .score import ReadConfig, ScoreResult, _day_range, _host, _host_in, _time_of, step_windows

__all__ = [
    "AGENT",
    "LakeEvent",
    "Proposal",
    "ProposeConfig",
    "ProposeError",
    "StepEvents",
    "command_shape",
    "propose",
    "read_step_events",
]

AGENT = "exercise"
KIND_TELEMETRY = "telemetry_fix"
KIND_DRAFT = "draft"
_ACTIONS = {1: "created", 2: "read", 3: "modified", 4: "deleted", 5: "renamed"}
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ash"})
_WRAPPERS = frozenset({"sudo", "env", "nohup", "command", "exec"})
_ENV_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_EXPANDS = re.compile(r"[~$*?\[`]")
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.-]+")


class ProposeError(Exception):
    """A read or an outbox that cannot be used (a bad setting, a row limit hit, no folder)."""


# ----------------------------------------------------------------------------- values
@dataclass(frozen=True)
class LakeEvent:
    """One lake row used as evidence: a process start, a file event or a raw line.  Text from the
    guest; it is cleaned before it is written anywhere."""

    table: str  # "process", "file" or "raw"
    uid: str
    time: datetime
    host: str
    process_path: str = ""
    process_name: str = ""
    cmd_line: str = ""
    file_path: str = ""
    actor_process: str = ""
    activity_id: int = 0
    location: str = ""
    line: str = ""


@dataclass(frozen=True)
class StepEvents:
    """What the lake holds about one step's host: ``window`` is inside the step's scoring window,
    ``before`` is the days before the run began (newest first)."""

    window: tuple[LakeEvent, ...] = ()
    before: tuple[LakeEvent, ...] = ()

    def of(self, table: str, where: str) -> tuple[LakeEvent, ...]:
        return tuple(e for e in getattr(self, where) if e.table == table)


@dataclass(frozen=True)
class ProposeConfig:
    """Where the reads go, and the bounds of a bundle.  ``read`` carries the catalog, the raw
    table's host column and the row limit of the scorer's reads."""

    read: ReadConfig
    process_table: str = "soc.process_activity"
    file_table: str = "soc.file_activity"
    process_host_column: str = "host_name"
    lookback_days: int = 7
    max_events: int = 200
    per_kind: int = 3

    def __post_init__(self) -> None:
        for t in (self.process_table, self.file_table):
            quote_table(self.read.full(t))
        if not 1 <= self.lookback_days <= 30:
            raise ProposeError("lookback_days is from 1 to 30")
        if self.max_events < 1 or self.per_kind < 1:
            raise ProposeError("max_events and per_kind are at least 1")


@dataclass(frozen=True)
class Proposal:
    """What :func:`propose` did for one missed step."""

    step_no: int
    kind: str  # "telemetry_fix" or "draft"
    name: str  # the note's file name in the outbox
    lane: str = "none"  # "passed", "failing" or "none" (a telemetry fix has no lane)
    problems: tuple[str, ...] = ()
    filed: bool = True
    reason: str = ""


# ----------------------------------------------------------------------------- the lake reads
def _select(
    lake: Any, cfg: ProposeConfig, table: str, columns: Sequence[tuple[str, str]], host_col: str
) -> tuple[str, str, str]:
    """(the SELECT ... FROM ... start, the time expression, the host expression); the caller adds
    its own WHERE.  Columns are names checked by the identifier rules of ``field_expr``."""
    d = dialect_of(lake)
    tbl = quote_table(cfg.read.full(table))
    time = field_expr(d, [cfg.read.time_column])
    host = field_expr(d, host_col.split("."))
    cols = ", ".join(f"{field_expr(d, c.split('.'))} AS {alias}" for alias, c in columns)
    return f"SELECT {cols}, {time} AS t, {host} AS host FROM {tbl}", time, host


_TABLES: dict[str, tuple[tuple[tuple[str, str], ...], str | None]] = {
    "process": (
        (
            ("uid", "uid"),
            ("process_path", "process_path"),
            ("process_name", "process_name"),
            ("cmd_line", "process_cmd_line"),
        ),
        "process_table",
    ),
    "file": (
        (
            ("uid", "uid"),
            ("file_path", "file_path"),
            ("actor_process", "actor_process"),
            ("activity_id", "activity_id"),
        ),
        "file_table",
    ),
    "raw": (
        (("uid", "uid"), ("location", "location"), ("line", "full_log")),
        None,
    ),
}


def _event(kind: str, row: Mapping[str, Any]) -> LakeEvent:
    def text(key: str) -> str:
        v = row.get(key)
        return "" if v is None else str(v)

    try:
        activity = int(row.get("activity_id") or 0)
    except (TypeError, ValueError):
        activity = 0
    return LakeEvent(
        table=kind,
        uid=text("uid"),
        time=_time_of(row["t"]),
        host=text("host"),
        process_path=text("process_path"),
        process_name=text("process_name"),
        cmd_line=text("cmd_line"),
        file_path=text("file_path"),
        actor_process=text("actor_process"),
        activity_id=activity,
        location=text("location"),
        line=text("line"),
    )


def read_step_events(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    cfg: ProposeConfig,
    record: RunRecord,
    step: StepRecord,
) -> StepEvents:
    """The step's own events (process starts, file events, raw lines of its target inside the
    scoring window) and the same host's events of the days before the run.  Six bounded reads: each
    carries whole days on the time column, binds the host, and raises when it reaches its limit."""
    windows = step_windows(record, cfg.read.grace)
    window = windows.get(step.step_no)
    if window is None:
        return StepEvents()
    start, end = window
    host = _host(step.target)
    names = {"h0": host}
    since, until = _day_range({step.step_no: window})
    in_window: list[LakeEvent] = []
    before: list[LakeEvent] = []
    for kind, (columns, table_attr) in _TABLES.items():
        table = getattr(cfg, table_attr) if table_attr else cfg.read.telemetry_table
        host_col = cfg.read.telemetry_host_column if kind == "raw" else cfg.process_host_column
        head, time, hexpr = _select(lake, cfg, table, columns, host_col)
        cond_host, _ = _host_in(hexpr, [host])
        limit = cfg.max_events + 1
        for where, sql_where, params in (
            (
                "window",
                f"{time} >= :since AND {time} < :until AND {time} >= :s AND {time} <= :e",
                {"since": since, "until": until, "s": start, "e": end},
            ),
            (
                "before",
                f"{time} >= :since AND {time} < :before",
                {
                    "since": (
                        record.started_at.replace(hour=0, minute=0, second=0, microsecond=0)
                        - timedelta(days=cfg.lookback_days)
                    ),
                    "before": record.started_at,
                },
            ),
        ):
            order = f"{time}" if where == "window" else f"{time} DESC"
            sql = (
                f"{head} WHERE {sql_where} AND {cond_host} "
                f'ORDER BY {order}, "uid" LIMIT {limit}'
            )  # fmt: skip
            got = run(sql, {**params, **names})
            if len(got) > cfg.max_events:
                raise ProposeError(
                    f"more than {cfg.max_events} {kind} rows for one step's host: not read "
                    "(a shorter answer would be silently wrong)"
                )
            (in_window if where == "window" else before).extend(_event(kind, r) for r in got)
    return StepEvents(tuple(in_window), tuple(before))


# ----------------------------------------------------------------------------- the command
@dataclass(frozen=True)
class CommandShape:
    """The first simple command of what a step ran: its program, its arguments as one text (words a
    shell would expand left out) and the path words that name a file."""

    binary: str
    args: str
    suffixes: tuple[str, ...]


def _tokens(text: str) -> list[str]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:
        return text.split()


def command_shape(command: str) -> CommandShape | None:
    """The shape of ``command`` (a ``sh -c`` wrapper is looked through once), or ``None`` when no
    program can be read from it."""
    words = _tokens(command)
    if (
        words
        and posixpath.basename(words[0]) in _SHELLS
        and "-c" in words[1:3]
        and len(words) > words.index("-c") + 1
    ):
        words = _tokens(words[words.index("-c") + 1])
    out: list[str] = []
    for w in words:
        if w and set(w) <= set(";&|()<>"):
            break  # the first command ends at a control operator
        out.append(w)
    while out and (
        posixpath.basename(out[0]) in _WRAPPERS
        or _ENV_ASSIGN.match(out[0])
        or out[0].startswith("-")
    ):
        out.pop(0)
    if not out:
        return None
    binary = posixpath.basename(out[0]).strip()
    if not binary or not re.fullmatch(r"[A-Za-z0-9_.+-]+", binary):
        return None
    rest = out[1:]
    literal = [w for w in rest if not _SHELL_EXPANDS.search(w)]
    suffixes = []
    for w in rest:
        if "/" in w and not re.search(r"[*?\[$`]", w):
            s = w.lstrip("~")
            suffixes.append(s if s.startswith("/") else "/" + s)
    return CommandShape(binary, " ".join(literal)[:120], tuple(dict.fromkeys(suffixes)))


def _process_matches(shape: CommandShape, events: Sequence[LakeEvent]) -> list[LakeEvent]:
    binary = shape.binary.casefold()
    out = []
    for e in events:
        names = {posixpath.basename(e.process_path).casefold(), e.process_name.casefold()}
        if binary in names and shape.args.casefold() in clean(e.cmd_line, 1000).casefold():
            out.append(e)
    return out


def _file_matches(shape: CommandShape, events: Sequence[LakeEvent]) -> list[LakeEvent]:
    return [
        e
        for e in events
        if any(e.file_path.casefold().endswith(s.casefold()) for s in shape.suffixes)
    ]


# ----------------------------------------------------------------------------- the draft
def _doc_event(e: LakeEvent) -> dict[str, Any]:
    """The event in the fixtures' generic shape (``mappings/generic.yml``), every text cleaned."""
    if e.table == "process":
        proc = {"executable": clean(e.process_path, 300), "command_line": clean(e.cmd_line, 1000)}
        return {"process": {k: v for k, v in proc.items() if v}}
    doc: dict[str, Any] = {"file": {"path": clean(e.file_path, 400)}}
    if e.actor_process:
        doc["process"] = {"executable": clean(e.actor_process, 300)}
    if e.activity_id in _ACTIONS:
        doc["event"] = {"action": _ACTIONS[e.activity_id]}
    return doc


def _fixture_doc(name: str, description: str, event: dict[str, Any]) -> dict[str, Any]:
    return {"schema": SCHEMA_ID, "name": name, "description": description, "event": event}


def _slug(technique: str, shape: CommandShape) -> str:
    base = f"exercise-{technique.lower().replace('.', '-')}-{shape.binary.lower()}"
    return re.sub(r"[^a-z0-9]+", "-", base).strip("-")[:60].strip("-")


def _rule_text(step: StepRecord, slug: str, kind: str, shape: CommandShape, suffix: str) -> str:
    tactic = re.sub(r"[^a-z-]", "", step.tactic.lower()) or "unknown"
    if kind == "process":
        selection: dict[str, Any] = {"Image|endswith": f"/{shape.binary}"}
        if shape.args:
            selection["CommandLine|contains"] = clean(shape.args, 120)
        logsource = {"category": "process_creation", "product": "linux"}
    else:
        selection = {"TargetFilename|endswith": clean(suffix, 200)}
        logsource = {"category": "file_event", "product": "linux"}
    doc = {
        "title": f"Exercise draft: {plain(step.technique)} {plain(shape.binary, 40)}",
        "det": f"det:{slug}",
        "description": (
            f"Draft from a missed exercise step ({plain(step.technique)}); the selection is taken "
            "from the command the run issued and is likely broad. A person edits or drops it."
        ),
        "status": "experimental",
        "logsource": logsource,
        "detection": {"selection": selection, "condition": "selection"},
        "level": "low",
        "tags": [
            f"attack.{tactic.replace('-', '_')}",
            f"attack.{step.technique.lower()}",
        ],
        "falsepositives": ["Ordinary use of the same program or file on the host"],
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False, default_flow_style=False)


def _write_json(path: Path, doc: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


def _stamp(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _engine_docs(
    lines_in: Sequence[LakeEvent],
    lines_before: Sequence[LakeEvent],
    tokens: Sequence[str],
    per: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Raw lines as engine fixtures: those of the step that carry the program or file, and lines of
    the host before the run that do not.  A line too long to keep whole is left out."""
    toks = [t.casefold() for t in tokens if t]

    def doc(e: LakeEvent) -> dict[str, Any] | None:
        line = clean(e.line, 4000)
        if not line or line.endswith("…"):
            return None
        return {
            "event": line,
            "location": clean(e.location, 200),
            "format": "json" if line.startswith("{") else "syslog",
            "provenance": (
                f"soc.raw_archive row {plain(e.uid, 60)} at {_stamp(e.time)} on "
                f"{plain(e.host, 80)}; control characters removed and whitespace collapsed, "
                "nothing else changed"
            ),
        }

    fire = [d for e in lines_in if any(t in e.line.casefold() for t in toks) and (d := doc(e))]
    quiet = [
        d for e in lines_before if not any(t in e.line.casefold() for t in toks) and (d := doc(e))
    ]
    return fire[:per], quiet[:per]


@dataclass
class _Built:
    slug: str
    kind: str
    must_fire: int = 0
    must_not_fire: int = 0
    engine_fire: int = 0
    engine_quiet: int = 0
    synthetic_quiet: bool = False
    problems: list[str] = field(default_factory=list)
    report: str = ""

    @property
    def lane(self) -> str:
        return "failing" if self.problems else "passed"


def _build(
    root: Path,
    step: StepRecord,
    shape: CommandShape,
    kind: str,
    matches: Sequence[LakeEvent],
    events: StepEvents,
    cfg: ProposeConfig,
    mapping_path: Path,
) -> _Built:
    """Write the draft bundle under ``root`` and run the lane on it there."""
    slug = _slug(step.technique, shape)
    built = _Built(slug, kind)
    suffix = ""
    if kind == "file":
        suffix = next(
            s
            for s in shape.suffixes
            if any(m.file_path.casefold().endswith(s.casefold()) for m in matches)
        )
    tactic_dir = re.sub(r"[^a-z-]", "", step.tactic.lower()) or "unknown"
    rule_path = root / "sigma" / tactic_dir / f"{slug}.yml"
    rule_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(rule_path, _rule_text(step, slug, kind, shape, suffix))
    mapping_dest = root / "mappings" / "generic.yml"
    mapping_dest.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(mapping_dest, Path(mapping_path).read_text(encoding="utf-8"))

    per = cfg.per_kind
    fire_docs, seen = [], set()
    for e in matches:
        ev = _doc_event(e)
        key = json.dumps(ev, sort_keys=True)
        if key not in seen:
            seen.add(key)
            fire_docs.append(ev)
    fire_docs = fire_docs[:per]
    candidates, seen_c = [], set()
    for e in events.of(kind, "before"):
        ev = _doc_event(e)
        key = json.dumps(ev, sort_keys=True)
        if key not in seen_c:
            seen_c.add(key)
            candidates.append(ev)
    try:
        rule = load_rule(rule_path)
        mapping = load_mapping(mapping_dest)
        fires = [rule_matches(rule, ev, mapping) for ev in candidates]
        # events that the rule would fire on go first: they show a draft that is too broad
        ordered = [c for c, f in zip(candidates, fires, strict=True) if f] + [
            c for c, f in zip(candidates, fires, strict=True) if not f
        ]
    except RuleError as exc:
        built.problems.append(clean(str(exc), 300))
        ordered = candidates
    quiet_docs = ordered[:per]
    if not quiet_docs:
        # no earlier event of this host exists: an unrelated event stands in, and the note says so
        quiet_docs = [
            {"process": {"executable": "/usr/bin/true", "command_line": "true"}}
            if kind == "process"
            else {"file": {"path": "/tmp/unrelated-file"}}
        ]
        built.synthetic_quiet = True
    base = root / "fixtures" / slug
    for i, ev in enumerate(fire_docs, 1):
        _write_json(
            base / "must_fire" / f"step-event-{i}.json",
            _fixture_doc(f"step-event-{i}", "an event of the missed step, from the lake", ev),
        )
    for i, ev in enumerate(quiet_docs, 1):
        what = (
            "a synthetic unrelated event: the host had no earlier event to use"
            if built.synthetic_quiet
            else "an event of the same host before the run, which must stay silent"
        )
        _write_json(
            base / "must_not_fire" / f"before-run-{i}.json",
            _fixture_doc(f"before-run-{i}", what, ev),
        )
    built.must_fire, built.must_not_fire = len(fire_docs), len(quiet_docs)

    tokens = [shape.binary] + ([suffix] if suffix else [])
    efire, equiet = _engine_docs(
        events.of("raw", "window"), events.of("raw", "before"), tokens, per
    )
    for sub, docs in (("must_fire", efire), ("must_not_fire", equiet)):
        for i, d in enumerate(docs, 1):
            _write_json(root / "engine_fixtures" / slug / sub / f"line-{i}.json", d)
    built.engine_fire, built.engine_quiet = len(efire), len(equiet)

    try:
        built.problems += [clean(p, 300) for p in detections_lint.lint_rules(root)]
        report = run_all(root)
        built.report = clean(report.render(), 1500)
        if not report.ok:
            built.problems.append("the fixtures do not all pass (see the run result)")
    except (RuleError, FixtureError, ValueError) as exc:
        built.problems.append(clean(str(exc), 300))
    shutil.rmtree(root / "mappings")  # the staging folder's own copy; the bundle carries none
    return built


# ----------------------------------------------------------------------------- the note
def _ident(record: RunRecord, step: StepRecord) -> str:
    return hashlib.sha256(f"{record.run_id}:{step.step_no}".encode()).hexdigest()[:16]


def _note_name(now: datetime, ident: str, slug: str) -> str:
    return f"{now.astimezone(UTC):%Y-%m-%d}-{AGENT}-{ident}-{slug}.md"


def _front(
    record: RunRecord, step: StepRecord, now: datetime, kind: str, title: str, lane: str
) -> list[str]:
    now = now.astimezone(UTC)
    return [
        "---",
        "type: proposal",
        "producer_tier: local",
        "status: action-needed",
        f"agent: {AGENT}",
        f"date: {now:%Y-%m-%d}",
        f"time: {now:%H%M}Z",
        "severity: medium",
        f"title: {json.dumps(plain(title, 110), ensure_ascii=False)}",
        f"run_id: {_SAFE_ID.sub('-', record.run_id)[:80]}",
        f"step_no: {step.step_no}",
        f"technique: {step.technique}",
        f"kind: {kind}",
        f"lane: {lane}",
        "tlp: red",
        "related:",
        f"  - lake://purple.exercise_run/{_SAFE_ID.sub('-', record.run_id)[:80]}",
        "---",
        "",
    ]


def _step_section(record: RunRecord, step: StepRecord, events: StepEvents) -> list[str]:
    return [
        "## The step",
        f"- technique `{step.technique}`, tactic `{plain(step.tactic, 40) or 'none'}`, step "
        f"{step.step_no} of run `{_SAFE_ID.sub('-', record.run_id)[:80]}`",
        f"- target `{plain(step.target, 80)}`, verdict `missed`",
        f"- command as the run issued it (text from the guest, quoted): > {clean(step.command, 300)}",
        f"- the host's events in the step's window: {len(events.of('process', 'window'))} process, "
        f"{len(events.of('file', 'window'))} file, {len(events.of('raw', 'window'))} raw",
        "",
    ]


def _telemetry_note(record: RunRecord, step: StepRecord, events: StepEvents, now: datetime) -> str:
    out = _front(
        record, step, now, KIND_TELEMETRY, f"Exercise telemetry fix for {step.technique}", "none"
    )
    out += [
        "## Ask",
        "The host did not log this step, so no rule can fire on it. Bring the missing "
        "source online (process or file telemetry for this host) and run the chain again. "
        "No rule is drafted.",
        "",
    ]
    out += _step_section(record, step, events)
    return "\n".join(out) + "\n"


def _draft_note(
    record: RunRecord,
    step: StepRecord,
    events: StepEvents,
    now: datetime,
    built: _Built,
    bundle: str,
) -> str:
    out = _front(
        record, step, now, KIND_DRAFT, f"Exercise draft rule for {step.technique}", built.lane
    )
    out += [
        "## Ask",
        "Read the draft rule and its fixtures; accept, edit or drop it. Nothing here is loaded "
        "anywhere. To keep it, move the bundle into the site's private detection root by pull "
        "request; the deploy's lane (lint, fixtures, det map, compile, then the engine's rule "
        "tester with engine fixtures) is the gate.",
        "",
    ]
    out += _step_section(record, step, events)
    out += [
        "## The draft",
        f"- bundle `{bundle}` (rule `det:{built.slug}`, status experimental)",
        f"- lane: `{built.lane}` (lint and the fixture run, in a staging folder)",
        f"- fixtures: {built.must_fire} must-fire, {built.must_not_fire} must-not-fire"
        + (
            " (the must-not-fire is synthetic: the host had no earlier event)"
            if built.synthetic_quiet
            else ""
        ),
        f"- engine fixtures: {built.engine_fire} must-fire, {built.engine_quiet} must-not-fire"
        + (
            ""
            if built.engine_fire and built.engine_quiet
            else " (a deployed rule needs both kinds before it can ship: add the missing kind)"
        ),
        "- the fixtures hold real events of a range guest: keep this bundle private; a rule moved "
        "to the public tree gets synthetic fixtures",
        "",
    ]
    if built.problems:
        out += ["## Why the lane failed"] + [f"- {p}" for p in built.problems] + [""]
    if built.report:
        out += ["## Run result", *("> " + ln for ln in built.report.splitlines()), ""]
    return "\n".join(out) + "\n"


# ----------------------------------------------------------------------------- the entry point
def _filed_already(outbox: Path, ident: str) -> str:
    mark = f"-{AGENT}-{ident}-"
    names = sorted(p.name for p in outbox.iterdir() if mark in p.name and p.name.endswith(".md"))
    return names[0] if names else ""


def propose(
    record: RunRecord,
    result: ScoreResult,
    events_for: Callable[[StepRecord], StepEvents],
    *,
    outbox: str | Path,
    mapping_path: str | Path,
    now: datetime,
    cfg: ProposeConfig | None = None,
) -> list[Proposal]:
    """File one proposal per ``missed`` step of ``result`` in ``outbox``.  A step that already has
    a note there (whatever its day) is left alone.  ``mapping_path`` is the detection root's
    ``mappings/generic.yml``, which the lane needs.  Returns what was done, in step order."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ProposeError("a time without a zone was given")
    base = Path(outbox)
    if not base.is_dir():
        raise ProposeError(f"the outbox {base} is not a folder")
    if not Path(mapping_path).is_file():
        raise ProposeError(f"the field map {mapping_path} is not a file")
    cfg = cfg or ProposeConfig(ReadConfig(catalog="unused"))
    verdicts = {v.step_no: v for v in result.steps}
    done: list[Proposal] = []
    for step in record.steps:
        v = verdicts.get(step.step_no)
        if v is None or v.verdict != "missed":
            continue
        ident = _ident(record, step)
        earlier = _filed_already(base, ident)
        if earlier:
            done.append(
                Proposal(step.step_no, KIND_DRAFT, earlier, filed=False, reason="already filed")
            )
            continue
        events = events_for(step)
        shape = command_shape(clean(step.command, 400))
        kind, matches = "", []
        if shape is not None:
            matches = _process_matches(shape, events.of("process", "window"))
            kind = "process" if matches else ""
            if not matches:
                matches = _file_matches(shape, events.of("file", "window"))
                kind = "file" if matches else ""
        if shape is None or not kind:
            name = _note_name(now, ident, f"telemetry-{step.technique.lower().replace('.', '-')}")
            atomic_write_text(
                base / name, _telemetry_note(record, step, events, now), exclusive=True
            )
            done.append(Proposal(step.step_no, KIND_TELEMETRY, name))
            continue
        slug = _slug(step.technique, shape)
        if not SLUG_RE.match(slug):
            raise ProposeError(f"not a usable rule slug: {slug!r}")
        name = _note_name(now, ident, slug)
        bundle = name[: -len(".md")] + ".bundle"
        work = base / f".{bundle}.work"
        if work.exists():
            shutil.rmtree(work)  # left by a call that stopped half way: ours, by its name
        work.mkdir()
        try:
            built = _build(work, step, shape, kind, matches, events, cfg, Path(mapping_path))
            work.rename(base / bundle)
        except BaseException:
            shutil.rmtree(work, ignore_errors=True)
            raise
        atomic_write_text(
            base / name, _draft_note(record, step, events, now, built, bundle), exclusive=True
        )
        done.append(Proposal(step.step_no, KIND_DRAFT, name, built.lane, tuple(built.problems)))
    return done
