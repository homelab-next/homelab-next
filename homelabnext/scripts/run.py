# SPDX-License-Identifier: Apache-2.0
"""Run one catalogued check by id: ``hnx scripts run <component>/<script id> [args]``.

This is the form an invariant criterion's ``observable`` takes (ADR-0049 decision 7).  The
component is the module of a script under ``modules/<id>/``, the role of one under
``ansible/roles/<role>/``, the profile of one under ``profiles/<name>/``, else the script's top
directory (``tools/leak-scan``).  Only a ``kind: check`` script runs, without a shell, and its
exit code is the command's.  A refusal exits :data:`EXIT_REFUSED`, which the invariants runner
reads as "could not measure": never a pass, and never the failure of a check that did not run.
"""

from __future__ import annotations

import os.path
import pathlib
import shlex
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

from .catalog import Catalog

__all__ = [
    "EXIT_REFUSED",
    "PLATFORM_FIXTURE_ARGS",
    "Refused",
    "command",
    "component_of",
    "fixture_target",
    "parse_observable",
    "resolve",
    "run",
]

EXIT_REFUSED = 100
_OPERATORS = set("();<>|&")
#: the ``hnx`` commands a criterion may run that take a recorded input instead of the live system:
#: what a script header's ``fixture_arg`` says, for a command that is no catalogued script
PLATFORM_FIXTURE_ARGS = {("lake", "source-census"): "--control"}


class Refused(ValueError):
    """The reference names no one check that can be run."""


def component_of(path: str) -> str:
    parts = path.split("/")
    if parts[0] in ("modules", "profiles") and len(parts) > 2:
        return parts[1]
    if parts[:2] == ["ansible", "roles"] and len(parts) > 3:
        return parts[2]
    return parts[0]


def resolve(cat: Catalog, ref: str) -> dict[str, Any]:
    """The catalog entry of ``ref``, or :class:`Refused`, which names it."""
    component, sep, sid = ref.partition("/")
    if not (component and sep and sid):
        raise Refused(f"{ref}: name a script as <module or component>/<script id>")
    if any(f"duplicate script id {sid!r} " in p for p in cat.problems):
        raise Refused(f"{ref}: ambiguous, more than one script has the id {sid}")
    entry = cat.by_id().get(sid)
    if entry is None or component_of(entry["path"]) != component:
        hint = f" ({sid} is {component_of(entry['path'])}/{sid})" if entry else ""
        raise Refused(f"{ref}: unknown script{hint}")
    if entry["kind"] != "check":
        raise Refused(f"{ref}: kind: {entry['kind']}, not a check")
    if entry["path"].endswith(".j2"):
        raise Refused(f"{ref}: a template; it runs only where a role installed it")
    return entry


def command(root: pathlib.Path, entry: dict[str, Any], args: list[str]) -> list[str]:
    """The argv that runs ``entry``: its interpreter and its path, never a shell string."""
    interpreter = sys.executable if entry["language"] == "python" else "bash"
    return [interpreter, str(pathlib.Path(root).resolve() / entry["path"]), *args]


def _one_command(text: str) -> list[str] | None:
    """The words of ``text`` when it is exactly one command, else None.

    A second command, a pipe or a redirection makes it something else: only the one command's
    exit code may decide."""
    text = text.strip()
    if "\n" in text:
        return None
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        argv = list(lex)
    except ValueError:
        return None
    if any(set(a) <= _OPERATORS for a in argv if a):
        return None
    return argv


def parse_observable(text: str) -> tuple[str, list[str]] | None:
    """``(ref, args)`` when ``text`` is exactly one ``hnx scripts run`` command, else None."""
    argv = _one_command(text)
    if (
        argv is None
        or len(argv) < 4
        or os.path.basename(argv[0]) != "hnx"
        or argv[1:3] != ["scripts", "run"]
    ):
        return None
    return argv[3], argv[4:]


@dataclass(frozen=True)
class FixtureTarget:
    """What a fixture control runs: the check a criterion's observable names, and how to give it
    the fixture.  ``entry`` is None for a platform command, whose words are then in ``args``."""

    ref: str
    entry: dict[str, Any] | None
    args: list[str]
    option: str | None


def fixture_target(cat: Catalog, text: str) -> FixtureTarget | None:
    """The target of an observable in one of the three forms a fixture can be given to, else None:
    ``hnx scripts run <ref>``, the ``installs_to`` path of a catalogued check (a role's installed
    copy; the control runs the tree's) or an ``hnx`` command of :data:`PLATFORM_FIXTURE_ARGS`.
    :class:`Refused` when ``scripts run`` would refuse its reference."""
    parsed = parse_observable(text)
    if parsed:
        entry = resolve(cat, parsed[0])
        return FixtureTarget(parsed[0], entry, parsed[1], entry.get("fixture_arg"))
    argv = _one_command(text)
    if not argv:
        return None
    for entry in cat.entries:
        if entry["kind"] == "check" and entry.get("installs_to") == argv[0]:
            return FixtureTarget(entry["id"], entry, argv[1:], entry.get("fixture_arg"))
    words = tuple(argv[1:3])
    if os.path.basename(argv[0]) == "hnx" and words in PLATFORM_FIXTURE_ARGS:
        return FixtureTarget("hnx " + " ".join(words), None, argv[1:], PLATFORM_FIXTURE_ARGS[words])
    return None


def run(root: pathlib.Path, cat: Catalog, ref: str, args: list[str]) -> int:
    try:
        argv = command(root, resolve(cat, ref), args)
        rc = subprocess.run(argv, cwd=root, check=False).returncode
    except (Refused, OSError) as exc:
        print(f"hnx scripts run: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    return 128 - rc if rc < 0 else rc  # killed by a signal: could not measure
