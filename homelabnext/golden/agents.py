# SPDX-License-Identifier: Apache-2.0
"""Golden tasks for agents: fixed tasks, a deterministic grader, a dated results file, and a
trigger that fails when what an agent is made of changed after the newest results.

An agent here is a profile (``default_task_description`` is its charter and prompt, ``grants`` what
it may touch) run on a model role.  The golden suite of an agent is an ordinary chat suite
(:mod:`homelabnext.golden.tasks`): each task's ``prompt`` carries the synthetic tool results the
agent would have read, and the agent's own charter is the system message, taken from the profile
at run time (never copied into the suite, so it cannot drift from the profile).  Single turn, no
tools: it judges the charter, the prompt and the model on fixed evidence, not the tool plumbing
(the Code Mode harness does that).

The manifest (``hnx-agent-golden/1``)::

    format: hnx-agent-golden/1
    role: main-reasoner
    agents:
      - agent: alert-triage
        profile: ../orchestration/profiles/alert-triage.yaml   # relative to the manifest
        suite: alert-triage.yml
        sources: [../orchestration/charters/alert-triage.md]    # more files the agent is made of

Results (``results-YYYY-MM-DD[-n].json``, ``hnx-agent-golden-results/1``) record, per agent, the
digest of every source, of the suite and of the system prompt, plus the role's pins and the
suite's report.  ``check`` fails when the newest results are missing, failing, from the fake when
``require_live``, or stale: any digest or pin differs from the files and table now.  That is the
rule "a change to a model, prompt or charter must re-run the set".
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext.registry.models import RoleTable, normalize_role

from .report import Report
from .runner import Completer, run_suite
from .tasks import Suite, load_suite

MANIFEST_FORMAT = "hnx-agent-golden/1"
RESULTS_FORMAT = "hnx-agent-golden-results/1"
RESULTS_NAME = re.compile(r"^results-(\d{4}-\d{2}-\d{2})(?:-[a-z0-9]+)?\.json$")
SLUG = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
MODES = ("live", "fake")


class AgentGoldenError(ValueError):
    pass


@dataclasses.dataclass(frozen=True)
class AgentEntry:
    agent: str
    profile: Path
    suite: Path
    sources: tuple[Path, ...]


@dataclasses.dataclass(frozen=True)
class Manifest:
    path: Path
    role: str
    agents: tuple[AgentEntry, ...]


def _digest_bytes(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _file_digest(p: Path) -> str:
    return _digest_bytes(p.read_bytes())


def _rel(base: Path, raw: Any, where: str) -> Path:
    if not isinstance(raw, str) or not raw or Path(raw).is_absolute():
        raise AgentGoldenError(f"{where}: a path relative to the manifest")
    return (base / raw).resolve()


def load_manifest(path: str | Path) -> Manifest:
    from homelabnext import _yaml

    p = Path(path).resolve()
    doc = _yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != MANIFEST_FORMAT:
        raise AgentGoldenError(f"{p.name}: not a {MANIFEST_FORMAT} manifest")
    role = doc.get("role")
    if not isinstance(role, str) or not role:
        raise AgentGoldenError("role: the model role the agents run on")
    raw = doc.get("agents")
    if not isinstance(raw, list) or not raw:
        raise AgentGoldenError("agents: a non-empty list")
    out: list[AgentEntry] = []
    for i, a in enumerate(raw):
        where = f"agents[{i}]"
        name = a.get("agent") if isinstance(a, dict) else None
        if not isinstance(name, str) or not SLUG.match(name) or any(e.agent == name for e in out):
            raise AgentGoldenError(f"{where}: agent must be a unique slug")
        srcs = a.get("sources") or []
        if not isinstance(srcs, list):
            raise AgentGoldenError(f"{where}: sources must be a list")
        entry = AgentEntry(
            name,
            _rel(p.parent, a.get("profile"), f"{where}.profile"),
            _rel(p.parent, a.get("suite"), f"{where}.suite"),
            tuple(_rel(p.parent, s, f"{where}.sources") for s in srcs),
        )
        for f in (entry.profile, entry.suite, *entry.sources):
            if not f.is_file():
                raise AgentGoldenError(f"{where}: no such file {f.name}")
        out.append(entry)
    return Manifest(p, normalize_role(role), tuple(out))


def system_prompt(profile: Path) -> str:
    """The agent's charter and prompt: the profile's ``default_task_description``."""
    from homelabnext import _yaml

    doc = _yaml.safe_load(profile.read_text(encoding="utf-8"))
    text = doc.get("default_task_description") if isinstance(doc, dict) else None
    if not isinstance(text, str) or not text.strip():
        raise AgentGoldenError(f"{profile.name}: no default_task_description")
    return text.strip()


def load_agent_suite(entry: AgentEntry) -> Suite:
    """The agent's suite with its own charter as every task's system message."""
    suite = load_suite(entry.suite)
    if suite.kind != "chat" or suite.modes:
        raise AgentGoldenError(f"{entry.suite.name}: an agent suite is a plain chat suite")
    system = system_prompt(entry.profile)
    tasks = tuple(dataclasses.replace(t, system=t.system or system) for t in suite.tasks)
    return dataclasses.replace(suite, tasks=tasks)


def inputs_of(manifest: Manifest, entry: AgentEntry, table: RoleTable) -> dict:
    """What one agent's result is a function of; any change makes a stored result stale."""
    files = sorted({entry.profile, *entry.sources}, key=lambda p: p.name)
    return {
        "sources": {p.name: _file_digest(p) for p in files},
        "suite": _file_digest(entry.suite),
        "system": _digest_bytes(system_prompt(entry.profile).encode("utf-8")),
        "pins": table.pins().get(manifest.role, []),
    }


def run_agents(
    manifest: Manifest,
    table: RoleTable,
    completer: Completer,
    *,
    model_id: str,
    mode: str,
    date: str,
    only: str | None = None,
) -> dict:
    """Run the agents' suites (all, or ``only`` one) and return a results document."""
    if mode not in MODES:
        raise AgentGoldenError(f"mode: one of {list(MODES)}")
    entries = [e for e in manifest.agents if only in (None, e.agent)]
    if not entries:
        raise AgentGoldenError(f"no agent {only!r} in the manifest")
    agents: dict[str, Any] = {}
    for e in entries:
        rep: Report = run_suite(
            load_agent_suite(e), completer, role=manifest.role, model_id=model_id
        )
        agents[e.agent] = {
            "inputs": inputs_of(manifest, e, table),
            "ok": rep.ok,
            "report": rep.to_dict(),
        }
    return {
        "format": RESULTS_FORMAT,
        "date": date,
        "mode": mode,
        "role": manifest.role,
        "model_id": model_id,
        "agents": agents,
        "ok": all(a["ok"] for a in agents.values()),
    }


def newest_results(results_dir: Path) -> Path | None:
    """The newest ``results-DATE[-n].json`` by name (the date is the order)."""
    # sorted by stem: "results-D" before "results-D-b" ("-" sorts before ".", so not by name)
    names = sorted(
        (p for p in results_dir.glob("results-*.json") if RESULTS_NAME.match(p.name)),
        key=lambda p: p.stem,
    )
    return names[-1] if names else None


def check_results(
    manifest: Manifest, table: RoleTable, results_dir: Path, *, require_live: bool = False
) -> list[str]:
    """Problems with the newest results against the agents as they are now (empty = pass)."""
    newest = newest_results(results_dir)
    if newest is None:
        return [f"no results-DATE.json in {results_dir.name}: run the agents' golden set"]
    try:
        doc = json.loads(newest.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"{newest.name}: not JSON ({exc})"]
    if not isinstance(doc, Mapping) or doc.get("format") != RESULTS_FORMAT:
        return [f"{newest.name}: not a {RESULTS_FORMAT} file"]
    problems: list[str] = []
    if doc.get("role") != manifest.role:
        problems.append(
            f"{newest.name}: ran on {doc.get('role')!r}, the manifest says {manifest.role!r}"
        )
    if require_live and doc.get("mode") != "live":
        problems.append(f"{newest.name}: ran against the {doc.get('mode')!r} model, not a live one")
    have = doc.get("agents") if isinstance(doc.get("agents"), Mapping) else {}
    for e in manifest.agents:
        got = have.get(e.agent)
        if not isinstance(got, Mapping):
            problems.append(f"{e.agent}: not in {newest.name}; rerun the golden set")
            continue
        want = inputs_of(manifest, e, table)
        old = got.get("inputs") if isinstance(got.get("inputs"), Mapping) else {}
        changed = [k for k in ("suite", "system", "pins") if old.get(k) != want[k]]
        old_src = old.get("sources") if isinstance(old.get("sources"), Mapping) else {}
        changed += [
            f"source {n}"
            for n in sorted(set(want["sources"]) | set(old_src))
            if want["sources"].get(n) != old_src.get(n)
        ]
        if changed:
            problems.append(
                f"{e.agent}: changed since {newest.name}: {', '.join(changed)}; "
                "rerun the golden set and commit the new results"
            )
        if not got.get("ok"):
            problems.append(f"{e.agent}: the golden set did not pass in {newest.name}")
        else:
            report = got.get("report") if isinstance(got.get("report"), Mapping) else {}
            ran = {t.get("id") for t in report.get("tasks", []) if isinstance(t, Mapping)}
            if ran != {t.id for t in load_suite(e.suite).tasks}:
                problems.append(f"{e.agent}: {newest.name} does not cover the suite's tasks")
    return problems


def results_path(date: str, results_dir: Path) -> Path:
    """``results-DATE.json``, or ``results-DATE-b.json`` ... when that date already has one."""
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        raise AgentGoldenError("date: YYYY-MM-DD")
    p = results_dir / f"results-{date}.json"
    for suffix in "bcdefghijk":
        if not p.exists():
            return p
        p = results_dir / f"results-{date}-{suffix}.json"
    raise AgentGoldenError(f"too many results files for {date}")
