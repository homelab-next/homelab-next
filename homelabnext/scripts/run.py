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
from typing import Any

from .catalog import Catalog

__all__ = [
    "EXIT_REFUSED",
    "Refused",
    "command",
    "component_of",
    "parse_observable",
    "resolve",
    "run",
]

EXIT_REFUSED = 100
_OPERATORS = set("();<>|&")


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


def parse_observable(text: str) -> tuple[str, list[str]] | None:
    """``(ref, args)`` when ``text`` is exactly one ``hnx scripts run`` command, else None.

    A second command, a pipe or a redirection makes it something else: only the one script's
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
    if len(argv) < 4 or os.path.basename(argv[0]) != "hnx" or argv[1:3] != ["scripts", "run"]:
        return None
    return argv[3], argv[4:]


def run(root: pathlib.Path, cat: Catalog, ref: str, args: list[str]) -> int:
    try:
        argv = command(root, resolve(cat, ref), args)
        rc = subprocess.run(argv, cwd=root, check=False).returncode
    except (Refused, OSError) as exc:
        print(f"hnx scripts run: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    return 128 - rc if rc < 0 else rc  # killed by a signal: could not measure
