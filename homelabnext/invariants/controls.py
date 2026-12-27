# SPDX-License-Identifier: Apache-2.0
"""``hnx invariants controls``: does each check fail on its known-bad input? (ADR-0049 decision 7)

For every criterion whose ``positive_control`` is a ``fixture``, the check its observable names
runs on that fixture, through the option the script header declares as ``fixture_arg`` (for an
``hnx`` command, the one in ``scripts.run.PLATFORM_FIXTURE_ARGS``), added after the observable's
own arguments (an observable that already gives a recorded input, or ``--``, is refused).  It must
exit 1 to 99.  Exit 0 means the check passes on bad input.  A control that cannot run (no such
script, no option, no fixture, a script that does not parse, a crash, a usage error, output that
is not text, exit 100 or more, a timeout) is a failure of its own kind and never a pass.  Seeded controls are lab procedures: listed, not run.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, field

from ..scripts import run as scripts_run
from ..scripts.catalog import Catalog
from .api import Context
from .runner import DEFAULT_TIMEOUT

__all__ = ["Report", "run_controls"]


@dataclass
class Report:
    caught: list[str] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)  # the check passed on its bad fixture
    cannot_run: dict[str, str] = field(default_factory=dict)
    not_run: list[str] = field(default_factory=list)  # another kind of control

    @property
    def exit_code(self) -> int:
        if self.passed:
            return 1
        return 100 if self.cannot_run else 0

    def lines(self) -> list[str]:
        out = [f"caught      {i}" for i in self.caught]
        out += [f"PASSED      {i}: the check passes on its bad fixture" for i in self.passed]
        out += [f"CANNOT-RUN  {i}: {why}" for i, why in self.cannot_run.items()]
        out += [f"not-run     {i}: the control is not a fixture" for i in self.not_run]
        out.append(
            f"controls: {len(self.caught)} caught, {len(self.passed)} passed on the fixture, "
            f"{len(self.cannot_run)} could not run, {len(self.not_run)} not run here"
        )
        return out


def _syntax_error(path: pathlib.Path, language: str) -> str | None:
    """Why the script cannot start, or None.  Its interpreter would exit 1 or 2, which reads as
    the check's verdict; nothing of the script runs here."""
    if language == "python":
        try:
            compile(path.read_bytes(), str(path), "exec")
        except (SyntaxError, ValueError) as exc:
            return f"{type(exc).__name__}, line {getattr(exc, 'lineno', '?')}"
        return None
    done = subprocess.run(["bash", "-n", str(path)], capture_output=True, timeout=DEFAULT_TIMEOUT)
    return f"bash -n exits {done.returncode}" if done.returncode else None


def _one(c: dict, cat: Catalog, ctx: Context) -> tuple[bool, str]:
    """``(ran, detail)``: ``detail`` is why it could not run, or ``""``/``"passed"``."""
    observable = str(c.get("observable", ""))
    try:
        target = (
            scripts_run.fixture_target(cat, observable) if c.get("evidence") == "auto" else None
        )
    except scripts_run.Refused as exc:
        return False, str(exc)
    if target is None:
        return False, "the criterion's observable is not one `hnx scripts run` command"
    ref, entry, args, option = target.ref, target.entry, target.args, target.option
    if not option:
        return False, f"{ref} declares no fixture_arg in its header"
    used = scripts_run.recorded_input_option(cat, observable)
    if used:
        return False, f"the observable already gives a recorded input ({used})"
    if "--" in args:
        return False, "`--` in the observable would make the fixture option a plain argument"
    if entry:
        broken = _syntax_error(ctx.root / entry["path"], entry["language"])
        if broken:
            return False, f"{ref} does not parse: {broken}"
    rel = c["positive_control"]["fixture"]
    path = (ctx.root / rel).resolve()
    if not path.is_relative_to(ctx.root.resolve()) or not path.exists():
        return False, f"fixture {rel}: no such file under {ctx.root}"
    given = [*args, option, str(path)]
    if entry:
        argv = scripts_run.command(ctx.root, entry, given)
    else:
        argv = [sys.executable, "-m", "homelabnext.cli", *given]
    timeout = int(c.get("timeout") or DEFAULT_TIMEOUT)
    try:
        rc, out = ctx.run(argv, timeout)
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout}s"
    except UnicodeDecodeError:
        return False, "its output is not UTF-8"
    if rc == 0:
        return True, "passed"
    # an interpreter exits 1 on a crash and argparse 2 on a bad option: neither is the check's verdict
    crashed = "Traceback (most recent call last)" in out
    usage = rc == 2 and re.search(r"^usage: ", out, re.M)
    if not 0 < rc < 100 or crashed or usage:
        what = "a crash" if crashed else "a usage error" if usage else "no verdict"
        return False, f"{what}, exit {rc}"
    return True, ""


def run_controls(criteria: list[dict], cat: Catalog, root: pathlib.Path | Context) -> Report:
    ctx = root if isinstance(root, Context) else Context(root)
    report = Report()
    for c in sorted(criteria, key=lambda c: str(c["id"])):
        control = c.get("positive_control")
        if not control:
            continue
        if "fixture" not in control:
            report.not_run.append(c["id"])
            continue
        try:
            ran, detail = _one(c, cat, ctx)
        except Exception as exc:  # one control's trouble is never a verdict, nor the others'
            ran, detail = False, f"{type(exc).__name__}: {exc}"
        if not ran:
            report.cannot_run[c["id"]] = detail
        elif detail == "passed":
            report.passed.append(c["id"])
        else:
            report.caught.append(c["id"])
    return report
