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
    "recorded_input_option",
    "resolve",
    "run",
]

EXIT_REFUSED = 100
_OPERATORS = set("();<>|&")
#: the ``hnx`` commands a criterion may run that take a recorded input instead of the live system:
#: what a script header's ``fixture_arg`` says, for a command that is no catalogued script
PLATFORM_FIXTURE_ARGS = {
    ("lake", "source-census"): "--control",
    ("agent-ops", "check"): "--control",
}
#: other options of those commands that also replace the live system with a recorded input
_PLATFORM_OTHER_INPUTS = {("lake", "source-census"): ("--fixture",)}


class Refused(ValueError):
    """The reference names no one check that can be run."""


def component_of(path: str) -> str:
    parts = path.split("/")
    if parts[:2] == ["lab", "modules"] and len(parts) > 3:  # a site's own module, in its overlay
        return parts[2]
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
    installed = [e for e in cat.entries if e.get("installs_to") == argv[0]]
    if len(installed) > 1:
        ids = ", ".join(e["id"] for e in installed)
        raise Refused(f"{argv[0]}: more than one script installs there ({ids})")
    if installed:
        ref = f"{component_of(installed[0]['path'])}/{installed[0]['id']}"
        entry = resolve(cat, ref)
        return FixtureTarget(ref, entry, argv[1:], entry.get("fixture_arg"))
    words = tuple(argv[1:3])
    if os.path.basename(argv[0]) == "hnx" and words in PLATFORM_FIXTURE_ARGS:
        return FixtureTarget("hnx " + " ".join(words), None, argv[1:], PLATFORM_FIXTURE_ARGS[words])
    return None


def _gives(word: str, option: str) -> bool:
    """Is ``word`` the option: whole, with ``=value``, abbreviated (argparse takes that), or a
    one-letter option with its value attached?"""
    name = word.split("=", 1)[0]
    if name.startswith("--"):
        return len(name) > 2 and option.startswith(name)
    return len(option) == 2 and word.startswith(option)


def _words(text: str) -> list[str]:
    """The words of ``text``, and in place of a quoted one with spaces the words inside it
    (``sh -c "..."``)."""
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        words = list(lex)
    except ValueError:
        words = text.split()
    out: list[str] = []
    for w in words:
        inner = w != text and any(c.isspace() for c in w)
        out += _words(w) if inner else [w]
    return out


def _paths(words: list[str]) -> list[str]:
    """``words``, a relative one also as it reads after the ``cd`` words before it."""
    cwd, out = "", list(words)
    for i, w in enumerate(words):
        if i and words[i - 1] == "cd":
            cwd = os.path.normpath(os.path.join(cwd, w))
        elif cwd and not os.path.isabs(w):
            out.append(os.path.normpath(os.path.join(cwd, w)))
    return out


def recorded_input_option(cat: Catalog, text: str) -> str | None:
    """The word by which the command ``text`` gives a catalogued check, or a command of
    :data:`PLATFORM_FIXTURE_ARGS`, a recorded input in place of the live system, else None.

    Any command shape counts (a pipe, ``|| true``, an interpreter first): a check is named by its
    path, its installed path, its ``scripts run`` reference or its ``hnx`` words, also inside a
    quoted command and after a ``cd``.  The inputs are the header's ``fixture_arg`` and
    ``input_args``.  Not seen: a shell variable, a wrapper script, another tree given as a plain
    argument, and an option the header leaves out on purpose (docs/scripts.md, "Recorded
    inputs")."""
    words = _words(text)
    named = _paths(words)
    options: list[str] = []
    for entry in cat.entries:
        takes = [*entry.get("input_args", [])]
        if entry.get("fixture_arg"):
            takes.append(entry["fixture_arg"])
        if not takes:
            continue
        path = entry["path"]
        names = {path, entry.get("installs_to"), f"{component_of(path)}/{entry['id']}"}
        if any(w in names or w.endswith("/" + path) for w in named):
            options += takes
    for command_words, option in PLATFORM_FIXTURE_ARGS.items():
        n = len(command_words)
        if any(tuple(words[i : i + n]) == command_words for i in range(len(words))):
            options += [option, *_PLATFORM_OTHER_INPUTS.get(command_words, ())]
    return next((w for w in words for o in options if _gives(w, o)), None)


def unmeasured_option(cat: Catalog, text: str, args: list[str]) -> str | None:
    """The word by which the observable ``text`` (with the check's arguments ``args``) makes its
    check answer without looking: help, or a recorded input, else None."""
    for w in args:
        if w.startswith("-h") or any(_gives(w, o) for o in ("--help", "--control", "--fixture")):
            return w
    return recorded_input_option(cat, text)


def run(root: pathlib.Path, cat: Catalog, ref: str, args: list[str]) -> int:
    try:
        argv = command(root, resolve(cat, ref), args)
        rc = subprocess.run(argv, cwd=root, check=False).returncode
    except (Refused, OSError) as exc:
        where = pathlib.Path(root).resolve()
        print(f"hnx scripts run: {exc} (looked under {where})", file=sys.stderr)
        return EXIT_REFUSED
    return 128 - rc if rc < 0 else rc  # killed by a signal: could not measure
