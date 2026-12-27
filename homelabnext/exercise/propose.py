# SPDX-License-Identifier: Apache-2.0
"""A miss becomes a proposal, never a loaded rule (ADR-0064, decision 9).

``hnx exercise propose`` scores the run again from the lake (nothing is written there) and, for
each step that is ``missed`` or ``blind`` (a person's ruling, when there is one, decides), writes
one folder, owner-only (0700, files 0600):

``proposal.md``                what was found, and what to do
``sigma/<tactic>/<slug>.yml``  a DRAFT rule, only when the lake holds process events of the step
``fixtures/<slug>/``           must_fire: the step's events; must_not_fire: the few earlier events
                               of the host that the rule also matches, secrets replaced by
                               ``REDACTED`` (one made-up event when it matches none)

Steps that were not measured are listed with the reason; only a host that sent nothing gets a
telemetry fix for one.

With no process event of the step, the proposal is a telemetry fix.  A draft is run through the
repository's own lint and fixture runner and the result is written into ``proposal.md``.  The
folder is a detection root of its own: nothing here talks to a SIEM, and a rule reaches an engine
only by a person adding it to a detection root and passing that lane's gates.

A draft is tested against the events as the lake holds them: one that would not match the real
event (the command had to be cut or cleaned) is not written.

The events are lab data.  ``proposal.md``, the rule and the must-fire fixtures hold the command as
it ran (the rule and its test need it); only the must-not-fire fixtures are redacted.  Text that is
written is bounded, stripped of control characters and written only through YAML and JSON writers;
it is matched here, in memory, and never made part of a query.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from ..credential_mask import default as _masker
from ..detections.lint import lint_rules
from ..detections.runner import run_all
from ..detections.sigma import RuleError, load_rule, rule_matches
from ..lake.dialect import dialect_of, field_expr
from ..lake.sqlparams import quote_table
from . import results
from .record import RunRecord, StepRecord
from .score import SILENT, ScoreError, score_from_lake, step_windows

__all__ = ["draft_rule", "of_step", "propose_command", "write_proposal"]

MAX_MATCHES = 5  # events of the step kept as must-fire fixtures
MAX_EARLIER = 200  # the newest earlier events of the host kept as must-not-fire fixtures
MAX_TEXT = 1000
_SHELLS = ("sh", "bash", "dash", "zsh")
_TACTIC = re.compile(r"[a-z]+(-[a-z]+)*\Z")
#: after the shared credential list: password-like options, the password options of the usual
#: programs, ``-u name:``, ``-U name%``, a URL's user part, long hex and base64 words
_VALUE = r"""(?:"[^"]*"?|'[^']*'?|[^\s'"]+)"""
_USER = r"""(?:-[A-Za-z]*[uU]|--user)[\s=]*"""
_HIDE = tuple(
    re.compile(p)
    for p in (
        r"(?i)(--?[\w-]*(?:pass|pwd|token|secret|auth|key)[\w-]*(?:=|\s+))" + _VALUE,
        r"(\b(?:mysql|mariadb|mysqldump)\b[^;|&\n]*?\s-p)" + _VALUE,
        r"(\bsshpass\b[^;|&\n]*?\s-p\s*)" + _VALUE,
        r"(\bredis-cli\b[^;|&\n]*?\s-a\s*)" + _VALUE,
        rf"""(\s{_USER}(["'])[^\s:%'"]+[:%])(?:(?!\2).)+""",
        rf"""(\s{_USER}[^\s:'"+%-][^\s:'"%]*[:%])""" + _VALUE,
        r"""(://)[^/\s'"]+(?=@)""",
        r"()\b[0-9a-fA-F]{32,}\b",
        r"()(?<![\w+/.-])(?=[\w+/-]*\d)(?=[\w+/-]*[a-z])(?=[\w+/-]*[A-Z])[\w+][\w+/-]{23,}={0,2}",
    )
)
#: what stays silent when no earlier event of the host matches the rule
_MADE_UP = {"process": {"executable": "/usr/bin/true", "command_line": "true"}}
#: the fixtures' field map: the three of ``detections/mappings/generic.yml`` a draft can name
_MAPPING = {
    "fields": {
        "Image": "process.executable",
        "CommandLine": "process.command_line",
        "ParentImage": "process.parent.executable",
    }
}


def _norm(command: str) -> str:
    """A command line without quotes or extra spaces, the program by its base name."""
    parts = command.replace('"', "").replace("'", "").split()
    if parts:
        parts[0] = parts[0].rsplit("/", 1)[-1]
    return " ".join(parts)


def of_step(command_line: str, command: str) -> bool:
    """The process ran the step's command: the same line, or a shell given it with ``-c``."""
    want, got = _norm(command), _norm(command_line)
    if not want:
        return False
    head, sep, tail = got.partition(" -c ")
    return got == want or bool(sep and head in _SHELLS and _norm(tail) == want)


def redact(text: str) -> str:
    """``text`` with what looks like a secret replaced by ``REDACTED``."""
    masker = _masker()
    text = masker.text(text)[0].replace(masker.replacement, "REDACTED")
    for pattern in _HIDE:
        text = pattern.sub(r"\1REDACTED", text)
    return text


def _raw(row: Mapping[str, Any]) -> dict[str, Any]:
    """A process row as an event, its text untouched: what a rule is tested against."""
    name = str(row.get("path") or row.get("name") or "")
    process: dict[str, Any] = {"command_line": str(row.get("cmd") or "")}
    if name:
        process["executable"] = name
    if row.get("parent"):
        process["parent"] = {"executable": str(row["parent"])}
    return {"process": process}


def _event(raw: Mapping[str, Any], change: Callable[[str], str] = str) -> dict[str, Any]:
    """A raw event as it is written: ``change`` applied to each text, then cleaned and bounded."""

    def text(value: str) -> str:
        return results.clean(change(value), MAX_TEXT)

    process = dict(raw["process"])
    for key in ("command_line", "executable"):
        if key in process:
            process[key] = text(process[key])
    if "parent" in process:
        process["parent"] = {"executable": text(process["parent"]["executable"])}
    return {"process": process}


def _events_sql(lake: Any, catalog: str, limit: int, order: str) -> str:
    time = field_expr(dialect_of(lake), ["time"])
    table = quote_table(f"{catalog}.soc.process_activity")
    return (
        f'SELECT "process_cmd_line" AS cmd, "process_path" AS path, "process_name" AS name, '
        f'"parent_process_name" AS parent, {time} AS t FROM {table} '
        f'WHERE {time} >= :since AND {time} <= :until AND lower("host_name") = :host '
        f"ORDER BY {time} {order} LIMIT {int(limit)}"
    )


def _read_events(
    lake: Any, settings: results.Settings, host: str, since: datetime, until: datetime, *,
    newest: bool,
) -> list[dict[str, Any]]:  # fmt: skip
    """The step's window is read whole or not at all; the earlier events are the newest few."""
    limit = MAX_EARLIER if newest else settings.read.max_rows + 1
    sql = _events_sql(lake, settings.read.catalog, limit, "DESC" if newest else "ASC")
    params = {"since": since, "until": until, "host": host.strip().lower()}
    rows = results.reader(lake)(sql, params)
    if not newest and len(rows) > settings.read.max_rows:
        raise ScoreError("too many process events in a step's window: not read")
    return rows


def draft_rule(
    record: RunRecord, step: StepRecord, events: Sequence[Mapping[str, Any]]
) -> tuple[str, str, str]:
    """``(tactic, slug, yaml text)`` of the draft for a step, from the step's own events."""
    tactic = step.tactic if _TACTIC.match(step.tactic) else "discovery"
    mark = hashlib.sha256(record.run_id.encode()).hexdigest()[:8]
    slug = f"drill-{step.technique.lower().replace('.', '-')}-{mark}-{step.step_no}"
    processes = [e["process"] for e in events]
    selection: dict[str, Any] = {
        "CommandLine": sorted({p["command_line"] for p in processes}),
    }
    paths = [str(p.get("executable", "")) for p in processes]
    if all("/" in p for p in paths):
        selection = {
            "Image|endswith": sorted({"/" + p.rsplit("/", 1)[-1] for p in paths})
        } | selection
    rule = {
        "title": f"DRAFT: {step.technique} seen in a drill and not alerted",
        "det": f"det:{slug}",
        "description": (
            f"Drafted from exercise run {record.run_id}, step {step.step_no}. A draft: it matches "
            "what the drill ran, not the technique at large. Widen it and tune it before use."
        ),
        "status": "experimental",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {"selection": selection, "condition": "selection"},
        "level": "low",
        "tags": [f"attack.{tactic}", f"attack.{step.technique.lower()}"],
    }  # fmt: skip
    return tactic, slug, yaml.safe_dump(rule, sort_keys=False, width=100)


def _folder(path: Path) -> None:
    """Make ``path`` and what is missing above it, each owner-only."""
    if not path.is_dir():
        _folder(path.parent)
        path.mkdir(mode=0o700)
        path.chmod(0o700)


def _write(path: Path, text: str) -> None:
    _folder(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _fixtures(root: Path, slug: str, kind: str, what: str, events: Sequence[Mapping]) -> None:
    for i, event in enumerate(events, 1):
        doc = {
            "schema": "homelabnext.detections.fixture/v1",
            "name": f"{kind.replace('_', '-')}-{i}",
            "description": what,
            "event": event,
        }
        _write(root / "fixtures" / slug / kind / f"{i:03}.json", json.dumps(doc, indent=2) + "\n")


def write_proposal(
    root: Path,
    record: RunRecord,
    step: StepRecord,
    verdict: str,
    matched: Sequence[Mapping[str, Any]],
    earlier: Sequence[Mapping[str, Any]],
    ruling: Mapping[str, Any] | None = None,
) -> str:
    """Write one step's folder; returns one line about it.  ``matched`` and ``earlier`` are raw
    events."""
    host = results.clean(step.target, 253)
    text = [
        f"# Exercise run {record.run_id}, step {step.step_no}: {step.technique} {verdict}",
        "",
        f"Host: {host}. Command the drill ran:",
        "",
        f"    {results.clean(step.command, MAX_TEXT)}",
        "",
        "Owner-only folder. This file, the rule under sigma/ and fixtures/*/must_fire/ hold the "
        "command as it ran, secrets included.",
        "",
    ]
    said = ""
    if ruling:
        said = (
            f"ruled {verdict} by {results.clean(ruling['ruled_by'], 100)}: "
            f"{results.clean(ruling['reason'], 500)}"
        )
        text += [f"A person {said}", ""]
    _folder(root.parent)
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    tactic, slug, rule, loaded = "", "", "", None
    if matched:
        tactic, slug, rule = draft_rule(record, step, [_event(e) for e in matched])
        loaded = load_rule(Path(f"{slug}.yml"), rule)
        if not all(rule_matches(loaded, dict(e), _MAPPING["fields"]) for e in matched):
            text += [
                "## No rule drafted",
                "",
                "A rule made from this step's events would not match them as the lake holds them: "
                f"the command is over {MAX_TEXT} characters, holds a newline, tab or control "
                "character, or a backslash that a rule reads differently. Write the rule by hand "
                "from the events in soc.process_activity.",
            ]
            _write(root / "proposal.md", "\n".join(text) + "\n")
            return "no rule drafted: it would not match the real event"
    if loaded is None:
        why = "no process event of this step is in soc.process_activity"
        if verdict == "blind":
            why = said or SILENT
        text += [
            "## Telemetry fix",
            "",
            f"No rule is drafted: {why}. Check that {host} records program starts and that they "
            "reach the lake, then run the drill and score it again.",
        ]
        _write(root / "proposal.md", "\n".join(text) + "\n")
        return "telemetry fix"
    _write(root / "sigma" / tactic / f"{slug}.yml", rule)
    _write(root / "mappings" / "generic.yml", yaml.safe_dump(_MAPPING))
    noisy = [e for e in earlier if rule_matches(loaded, dict(e), _MAPPING["fields"])]
    fire = [_event(e) for e in matched]
    _fixtures(root, slug, "must_fire", "a process event of the drill step", fire)
    quiet = [_event(e, redact) for e in noisy[:MAX_MATCHES]]
    what = "an earlier process event of the host that the rule matches"
    if not quiet:
        quiet, what = [_MADE_UP], "a made-up event: no earlier one of the host matches the rule"
    _fixtures(root, slug, "must_not_fire", what, quiet)
    problems = lint_rules(root)
    try:
        report = run_all(root)
        passed, ran = report.ok and not problems and not noisy, report.render()
    except (RuleError, ValueError) as exc:
        passed, ran = False, f"the fixtures could not be run: {exc}"
    state = "passed" if passed else "FAILED"
    text += [
        "## Draft rule (not loaded anywhere)",
        "",
        f"sigma/{tactic}/{slug}.yml, from {len(matched)} event(s) of the step; "
        f"the rule also matches {len(noisy)} of {len(earlier)} earlier event(s) of the host.",
        "",
        f"Lint and fixtures: {state}.",
        "",
        *(f"    {line}" for line in [*problems, *ran.splitlines()]),
        "",
        "The fixtures are lab data: read them before they go anywhere public. A `*` or `?` in the "
        "command reads as a wildcard in the rule.",
    ]
    _write(root / "proposal.md", "\n".join(text) + "\n")
    return f"draft rule det:{slug}, lint and fixtures {state}; read the files before sharing them"


def _now() -> datetime:
    return datetime.now(UTC)


def propose_command(args: argparse.Namespace, *, clock: Callable[[], datetime] = _now) -> int:
    try:
        settings = results.load_settings(args.config)
        record = results.read_record(args.record)
        lake = results.open_lake(settings)
        scored = score_from_lake(results.reader(lake), lake, settings.read, record, now=clock())
        store = results.open_store(settings)
        stored = store.steps(record.run_id)
        if stored and not store.complete(record.run_id):
            raise ScoreError(results.INCOMPLETE.format(record.run_id))
        scored = results.keep_earlier(scored, stored)
        rulings = store.rulings(record.run_id)
        windows = step_windows(record, settings.read.grace)
        work, unmeasured = [], []
        for v, step in zip(scored.steps, record.steps, strict=True):
            ruled = rulings.get(v.step_no)
            verdict = str(ruled["verdict"]) if ruled else v.verdict
            if verdict not in results.MEASURED:
                why = f"ruled by {ruled['ruled_by']}" if ruled else v.reason
                line = f"step {step.step_no} {step.technique} not measured, {verdict}"
                unmeasured.append(f"{line}: {results.clean(why, 500)}".rstrip(": "))
            silent = verdict == "blind" and (bool(ruled) or v.reason == SILENT)
            if not (verdict == "missed" or silent) or v.step_no not in windows:
                continue
            start, end = windows[v.step_no]
            start -= settings.read.slack  # the same tolerance as the scoring
            matched, earlier = [], []
            if verdict == "missed":
                rows = _read_events(lake, settings, step.target, start, end, newest=False)
                hits = [r for r in rows if of_step(str(r.get("cmd") or ""), step.command)]
                matched = [_raw(r) for r in hits[:MAX_MATCHES]]
            if matched:
                before = record.started_at - settings.read.slack - timedelta(microseconds=1)
                rows = _read_events(
                    lake, settings, step.target, before - settings.earlier, before, newest=True
                )
                earlier = [_raw(r) for r in rows if r.get("cmd")]
            work.append((step, verdict, matched, earlier, ruled))
    except results.ERRORS as exc:
        return results.failed(exc)
    for line in unmeasured:
        print(line)
    for step, verdict, matched, earlier, ruled in work:
        root = Path(args.out) / f"{record.run_id}-step{step.step_no}"
        try:
            line = write_proposal(root, record, step, verdict, matched, earlier, ruled)
        except FileExistsError:
            line = "already there, left as it is"
        except OSError as exc:
            print(f"hnx exercise: cannot write {root}: {exc.strerror}", file=sys.stderr)
            return 2
        print(f"step {step.step_no} {step.technique} {verdict}: {line} ({root})")
    if not work:
        print(
            "nothing is proposed: not every step was measured"
            if unmeasured
            else "every step was measured and none was missed: nothing to propose"
        )
    return 0
