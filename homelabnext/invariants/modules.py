# SPDX-License-Identifier: Apache-2.0
"""A module's criteria as scheduled runs (ADR-0049 decision 7).

``hnx invariants assemble`` writes the **assembled register** (every selected module's criteria
in one file, sorted by id); ``hnx invariants run REGISTER --module M --cadence C`` runs the
criteria of module ``M`` whose ``cadence`` is ``C``; ``hnx invariants units`` renders one
``fleet_units`` entry per (module, cadence, ``runs_on``) whose ``exec`` is that run.

A criterion's ``cadence`` is a calendar expression in the ``fleet_units`` grammar (an explicit
``UTC``, no shorthand).  The **cadence name** that selects it and names its files is read from the
expression: ``hourly`` (every hour), ``daily``, ``weekly``, ``monthly``, or ``every-<n>m`` /
``every-<n>h`` for a ``*/n`` step; an expression that fits none of these is its own name only if
the criterion gives none, so the loader refuses it (:class:`CadenceError`) rather than guess.
Results go to ``invariants/<module>.<cadence>.json`` and the state diff to
``<state dir>/<module>.<cadence>.json``, so two cadences never overwrite or diff across each other.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import yaml

from homelabnext import _paths
from homelabnext._yaml import safe_load

from ..generators import fleet_units
from ..registers.schema import MODULE_CRIT_ID
from ..scripts import catalog as script_catalog
from ..scripts import run as scripts_run

#: criterion units are named ``hnx-inv-<module>-<cadence>`` (fleet_units prefixes ``hnx-``)
UNIT_PREFIX = "inv-"
RESULTS_DIR = "invariants"
#: where a host's copy of the criteria's check scripts is installed: the root the units run from
#: (role criteria_runner, root-owned; never a directory a unit writes)
CHECKS_DIR = "/usr/local/share/homelabnext/criteria"
#: the list, beside the rendered checks, of every file the role installs
CHECKS_MANIFEST = "files.manifest"
_NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_HOURLY = re.compile(r"\*-\*-\* \*:(\d{2})(?::(\d{2}))? UTC")
_DAILY = re.compile(r"\*-\*-\* (\d{2}):(\d{2})(?::(\d{2}))? UTC")
_WEEKLY = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[A-Za-z,.-]* \*-\*-\* (\d{2}):\d{2}(?::\d{2})? UTC"
)
_MONTHLY = re.compile(r"\*-\*-(\d{1,2}) (\d{2}):\d{2}(?::\d{2})? UTC")
_STEP_M = re.compile(r"\*-\*-\* \*:(?:\d{1,2}|\*)/(\d+)(?::\d{2})? UTC")
_STEP_H = re.compile(r"\*-\*-\* (?:\d{1,2}|\*)/(\d+):\d{2}(?::\d{2})? UTC")


class CadenceError(ValueError):
    """A cadence that cannot be named or a criterion that cannot be scheduled."""


def cadence_name(expr: str) -> str:
    """The name (``hourly``, ``daily``...) of a validated calendar expression."""
    expr = fleet_units._check_calendar("cadence", expr)
    if _HOURLY.fullmatch(expr):
        return "hourly"
    if _DAILY.fullmatch(expr):
        return "daily"
    if _WEEKLY.fullmatch(expr):
        return "weekly"
    if _MONTHLY.fullmatch(expr):
        return "monthly"
    m = _STEP_M.fullmatch(expr)
    if m:
        return f"every-{m.group(1)}m"
    m = _STEP_H.fullmatch(expr)
    if m:
        return f"every-{m.group(1)}h"
    raise CadenceError(
        f"cadence '{expr}' has no name (hourly, daily, weekly, monthly, every-Nm or every-Nh): "
        "write it in one of those shapes"
    )


def module_of(criterion_id: str) -> str | None:
    """``source-census`` for ``source-census/sources-flowing``; None for a central id."""
    return criterion_id.split("/", 1)[0] if MODULE_CRIT_ID.match(criterion_id) else None


def period_s(cadence: str) -> int:
    """Seconds between two runs of a cadence name (``hourly``, ``every-5m``...)."""
    fixed = {"hourly": 3600, "daily": 86400, "weekly": 7 * 86400, "monthly": 31 * 86400}
    if cadence in fixed:
        return fixed[cadence]
    m = re.fullmatch(r"every-(\d+)([mh])", cadence)
    if not m:
        raise CadenceError(f"unknown cadence name {cadence!r}")
    return int(m.group(1)) * (60 if m.group(2) == "m" else 3600)


def validity(cadence: str, now: dt.datetime | None = None) -> dict[str, str]:
    """The run time of a results document and the instant it stops counting: one period plus a
    grace (a twelfth of it, at least 30 minutes: the randomised delay, the run and the pull)."""
    now = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)
    period = period_s(cadence)
    until = now + dt.timedelta(seconds=period + max(period // 12, 1800))
    return {"generated_at": now.isoformat(), "valid_until": until.isoformat()}


def results_name(module: str, cadence: str) -> str:
    """The file name of one module's results for one cadence."""
    if not _NAME.fullmatch(module) or not _NAME.fullmatch(cadence):
        raise CadenceError(f"module {module!r} and cadence {cadence!r} must be plain names")
    return f"{module}.{cadence}.json"


def select(criteria: list[dict], module: str, cadence: str) -> list[dict]:
    """The criteria of ``module`` whose cadence is the name (or exactly the expression) ``cadence``."""
    out = []
    for c in criteria:
        if module_of(str(c.get("id", ""))) != module or not c.get("cadence"):
            continue
        if cadence in (cadence_name(c["cadence"]), c["cadence"].strip()):
            out.append(c)
    return out


def load_module_criteria(modules_dir: pathlib.Path, module: str) -> list[dict]:
    """The criteria a module contributes (``contributes.invariants`` files of its manifest)."""
    mdir = pathlib.Path(modules_dir) / module
    doc = safe_load((mdir / "module.yml").read_text(encoding="utf-8"))
    out: list[dict] = []
    for e in (doc.get("contributes") or {}).get("invariants", []):
        out += safe_load((mdir / e["file"]).read_text(encoding="utf-8")).get("criteria", [])
    return out


def assemble(by_module: dict[str, list[dict]], without: tuple[str, ...] = ()) -> dict[str, Any]:
    """The assembled register: every module's criteria in one document, sorted by id, less the
    ids in ``without`` (criteria something else runs); an id no module has is refused."""
    crit = [dict(c) for cs in by_module.values() for c in cs]
    unknown = sorted(set(without) - {c.get("id") for c in crit})
    if unknown:
        raise CadenceError(f"no such criterion to leave out: {', '.join(unknown)}")
    crit = [c for c in crit if c.get("id") not in without]
    ids = [c.get("id") for c in crit]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise CadenceError(f"duplicate criterion id(s): {', '.join(map(str, dup))}")
    return {"criteria": sorted(crit, key=lambda c: str(c["id"]))}


def dump(doc: dict) -> str:
    return (
        "# Assembled register: generated by hnx invariants assemble; do not edit.\n"
        + yaml.safe_dump(doc, sort_keys=True, width=100, allow_unicode=True)
    )


def check_files(
    criterion: dict,
    module_dirs: Sequence[pathlib.Path],
    host_data: Mapping[str, Callable[[pathlib.Path], dict[str, bytes]]] | None = None,
) -> dict[str, pathlib.Path | bytes] | None:
    """``{modules/<id>/<path>: source file}`` a host needs to run the criterion's observable:
    the check it names and the data files that check's header names.  Empty for an observable
    that is no ``hnx scripts run``; None for a check that reads the source tree (no host runs
    it).  A script or a data file the module does not have is refused.  ``host_data`` makes, for a
    check by its ``<module>/<script id>``, the files a host needs in place of the tree: given the
    module's directory it returns ``{module-relative path: content}``, and the check runs."""
    if criterion.get("evidence") != "auto":
        return {}
    parsed = scripts_run.parse_observable(str(criterion.get("observable", "")))
    if not parsed:
        return {}
    cid, (module, _, script) = criterion["id"], parsed[0].partition("/")
    mdir = next((d / module for d in map(pathlib.Path, module_dirs) if (d / module).is_dir()), None)
    if not _NAME.fullmatch(module) or mdir is None:
        raise CadenceError(f"{cid}: {parsed[0]}: no module {module!r} in the module directories")
    checks, twice = script_catalog.module_checks(mdir)
    if script in twice:
        raise CadenceError(
            f"{cid}: {parsed[0]}: two files of the module have the script id {script}"
        )
    entry = checks.get(script)
    if entry is None:
        raise CadenceError(f"{cid}: {parsed[0]}: the module has no such check")
    make = (host_data or {}).get(parsed[0])
    if entry.get("source_tree") and not make:
        return None
    out: dict[str, pathlib.Path | bytes] = {}
    for rel, content in (make(mdir) if make else {}).items():
        if _paths.escape(mdir, rel, links=_paths.NO_LINKS):
            raise CadenceError(f"{cid}: {parsed[0]} makes {rel}, which is outside the module")
        out[f"modules/{module}/{rel}"] = content
    for rel in (entry["path"], *entry.get("data", [])):
        src = mdir / rel
        if (
            not src.is_file()
            or src.is_symlink()
            or not src.resolve().is_relative_to(mdir.resolve())
        ):
            raise CadenceError(f"{cid}: {parsed[0]} names {rel}, which the module does not have")
        out[f"modules/{module}/{rel}"] = src
    return out


def write_checks(files: dict[str, pathlib.Path | bytes], out_dir: pathlib.Path) -> None:
    """The files at their paths under ``out_dir``, and :data:`CHECKS_MANIFEST` naming them.  Two
    checks of one script id are refused: ``scripts run`` would run neither."""
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for rel, src in sorted(files.items()):
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(src if isinstance(src, bytes) else src.read_bytes())
    twice = [p for p in script_catalog.build(out_dir, sorted(files)).problems if "duplicate" in p]
    if twice:
        raise CadenceError("; ".join(twice))
    (out_dir / CHECKS_MANIFEST).write_text("".join(f"{r}\n" for r in sorted(files)))


def schedule(criteria: list[dict]) -> dict[tuple[str, str, str], dict[str, Any]]:
    """{(module, cadence name, runs_on): {"calendar": expr, "ids": [...]}} for every criterion with
    a cadence.  Criteria of one (module, runs_on) with different expressions of one name share the
    first (sorted) expression, and a criterion with no ``runs_on`` is refused here: the site's
    checks role is the caller's default (:func:`units`' ``default_runs_on``)."""
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for c in sorted(criteria, key=lambda c: str(c["id"])):
        mod = module_of(str(c["id"]))
        if mod is None or not c.get("cadence"):
            continue
        key = (mod, cadence_name(c["cadence"]), c.get("runs_on") or "")
        slot = out.setdefault(key, {"calendar": c["cadence"].strip(), "ids": []})
        if c["cadence"].strip() != slot["calendar"] and slot["calendar"] > c["cadence"].strip():
            slot["calendar"] = c["cadence"].strip()
        slot["ids"].append(c["id"])
    return out


def units(
    criteria: list[dict],
    *,
    register: str,
    state_dir: str,
    results_dir: str,
    last_run_dir: str,
    last_run_group: str,
    notify_cmd: str | None = None,
    notify_ceiling: str | None = None,
    no_notify: frozenset[str] | set[str] = frozenset(),
    default_runs_on: str,
    users: dict[str, str] | None = None,
    runner: str = "/opt/hnx/bin/hnx",
    checks_dir: str = CHECKS_DIR,
    not_on_host: frozenset[str] | set[str] = frozenset(),
) -> tuple[dict[str, list[dict]], list[str]]:
    """({host role: fleet_units entries}, skipped reasons).

    One entry per (module, cadence, runs_on).  A unit pages only through ``notify_cmd`` at
    ``notify_ceiling``; a module in ``no_notify`` (its ledger row is ``new-shadow``) runs with
    ``--no-notify``.  A module with neither is NOT rendered, and the reason is returned (ADR-0033
    decision 6: a channel with no declared ceiling is refused).  Units never run as root: each runs
    as the module's own principal (``users``, default ``hnx-<module>``).
    """
    root = pathlib.PurePosixPath(checks_dir)
    if (
        not root.is_absolute()
        or ".." in root.parts
        or any(root.is_relative_to(d) for d in (state_dir, results_dir))
    ):
        raise CadenceError(
            f"the checks directory {checks_dir!r} is an absolute path no unit writes "
            "(not under the state or results directory)"
        )
    if bool(notify_cmd) != bool(notify_ceiling):
        raise CadenceError("--notify-cmd and --notify-ceiling are given together or not at all")
    by_role: dict[str, list[dict]] = {}
    skipped: list[str] = []
    for (mod, cad, role), slot in schedule(criteria).items():
        role = role or default_runs_on
        quiet = mod in no_notify
        if not quiet and not notify_cmd:
            skipped.append(
                f"{mod}.{cad}: no notify channel with a declared ceiling (and the module is not in shadow)"
            )
            continue
        fname = results_name(mod, cad)
        exec_ = (
            f"{runner} invariants run {register} --root {checks_dir} --module {mod} --cadence {cad}"
            f" --out {results_dir}/{fname} --state {state_dir}/{fname}"
        )
        exec_ += (
            " --no-notify"
            if quiet
            else f" --notify-cmd {notify_cmd} --notify-ceiling {notify_ceiling}"
        )
        user = (users or {}).get(mod, f"hnx-{mod}")
        if away := [i for i in slot["ids"] if i in not_on_host]:
            exec_ += f" --not-on-host {','.join(away)}"
        entry = {
            "name": f"{UNIT_PREFIX}{mod}-{cad}",
            "description": f"Criteria of {mod} ({cad}): {', '.join(slot['ids'])}"[:200],
            "exec": exec_,
            "on_calendar": slot["calendar"],
            "user": user,
            "persistent": True,
            "randomized_delay_sec": 300,
            "timeout_start_sec": 900,
            # exit 1 is "ran, a criterion is red" (the run pages it itself); 100 still fails the unit
            "success_exit_status": [1],
            "read_write_paths": [results_dir, state_dir],
            "umask": "0027",
            "last_run": {
                "dir": last_run_dir,
                "group": last_run_group,
                "job": f"timer:criteria/{UNIT_PREFIX}{mod}-{cad}",
                "delay": 300,
            },
        }
        by_role.setdefault(role, []).append(entry)
    return by_role, skipped
