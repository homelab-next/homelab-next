# SPDX-License-Identifier: Apache-2.0
"""The memory arms of a task-eval suite (ADR-0050 decision 7).

A profile with ``memory_consolidation`` must name four arms in its suite's ``memory`` block:
``off`` (no memory), ``unconsolidated`` (the fixture state as runs left it) and ``consolidated``
twice, after the pass recorded on the profile's own role (``own-role``) and on its consolidation
role (``model_role``).  A recorded pass is the list of updates it made.  The arms measure memory
as it would stand once those were taken up; nothing here applies anything to a store, and the pass
itself only suggests.

This module reads the fixtures and builds each arm's entries.  :mod:`.evals` renders and runs them.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from homelabnext import _yaml
from homelabnext.agent.digest import sha256_text
from homelabnext.registry.models import normalize_role

__all__ = ["ARMS", "GAINS", "MemoryArms", "MemoryFixtureError", "load"]

OFF, UNCONSOLIDATED = "off", "unconsolidated"
OWN, PASS_ROLE = "consolidated/own-role", "consolidated/model_role"
ARMS = (OFF, UNCONSOLIDATED, OWN, PASS_ROLE)
#: the reported gains, each ``(name, arm, against)``; none of them gates anything
GAINS = (
    ("unconsolidated-over-off", UNCONSOLIDATED, OFF),
    ("own-role-over-off", OWN, OFF),
    ("own-role-over-unconsolidated", OWN, UNCONSOLIDATED),
    ("model_role-over-off", PASS_ROLE, OFF),
    ("model_role-over-unconsolidated", PASS_ROLE, UNCONSOLIDATED),
)
_RUNGS = ("hypothesis", "note", "index")


class MemoryFixtureError(ValueError):
    """A memory block or one of its fixtures the evals refuse."""


@dataclass(frozen=True)
class MemoryArms:
    #: arm key -> the entries the agent is shown (``off``: none)
    entries: Mapping[str, tuple[Mapping[str, str], ...]]
    #: pass role (``own-role``, ``model_role``) -> the model role that recorded the pass
    pass_roles: Mapping[str, str]
    #: digest of each fixture file, by its path in the suite
    files: Mapping[str, str]


def _read(base: Path, name: str, files: dict[str, str]) -> Any:
    path = (base / name).resolve()
    if not path.is_relative_to(base.resolve()):
        raise MemoryFixtureError(f"memory: {name} is outside the suite's directory")
    try:
        text = path.read_text(encoding="utf-8")
        doc = _yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise MemoryFixtureError(f"memory: {name}: {exc}") from None
    files[name] = sha256_text(text)
    return doc


def _mapping(value: Any, need: Collection[str], may: Collection[str], where: str) -> dict:
    if not isinstance(value, Mapping) or not set(need) <= set(value) <= {*need, *may}:
        raise MemoryFixtureError(
            f"{where}: needs {sorted(need)}" + (f", may have {sorted(may)}" if may else "")
        )
    bad = sorted(k for k in value if k not in ("entries", "updates") and not _text(value[k]))
    if bad:
        raise MemoryFixtureError(f"{where}: {', '.join(bad)} must be non-empty text")
    return dict(value)


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _list(value: Any, where: str) -> list:
    if not isinstance(value, list) or not value:
        raise MemoryFixtureError(f"{where}: must be a non-empty list")
    return value


def _state(doc: Any, name: str, scopes: Collection[str]) -> dict[tuple[str, str], dict[str, str]]:
    doc = _mapping(doc, ("entries",), (), f"memory: {name}")
    state: dict[tuple[str, str], dict[str, str]] = {}
    for n, raw in enumerate(_list(doc["entries"], f"memory: {name}: entries")):
        where = f"memory: {name}: entries[{n}]"
        e = _mapping(raw, ("scope", "key", "value", "rung"), (), where)
        if e["scope"] not in scopes:
            raise MemoryFixtureError(f"{where}: {e['scope']!r} is not a memory scope of the agent")
        if e["rung"] not in _RUNGS:
            raise MemoryFixtureError(f"{where}: rung is one of {', '.join(_RUNGS)}")
        if (e["scope"], e["key"]) in state:
            raise MemoryFixtureError(f"{where}: {e['scope']}/{e['key']} appears twice")
        state[e["scope"], e["key"]] = e
    return state


def _after(
    state: Mapping[tuple[str, str], Mapping[str, str]],
    doc: Mapping[str, Any],
    name: str,
    scopes: Collection[str],
) -> list[dict[str, str]]:
    """``state`` once the recorded pass ``doc`` is taken up: an add is a new hypothesis, a
    replace changes a live entry's value, rung or both, a retire removes it."""
    out = {k: dict(v) for k, v in state.items()}
    touched: set[tuple[str, str]] = set()
    for n, raw in enumerate(_list(doc["updates"], f"memory: {name}: updates")):
        where = f"memory: {name}: updates[{n}]"
        u = _mapping(raw, ("op", "scope", "key"), ("value", "rung"), where)
        op, at = u["op"], (u["scope"], u["key"])
        if op not in ("add", "replace", "retire"):
            raise MemoryFixtureError(f"{where}: op is add, replace or retire")
        if at[0] not in scopes:
            raise MemoryFixtureError(f"{where}: {at[0]!r} is not a memory scope of the agent")
        if at in touched:
            raise MemoryFixtureError(f"{where}: a pass updates a key once")
        touched.add(at)
        if (op == "add") == (at in out):
            why = "already in" if op == "add" else "not in"
            raise MemoryFixtureError(f"{where}: {at[0]}/{at[1]} is {why} the fixture state")
        if "rung" in u and u["rung"] not in _RUNGS:
            raise MemoryFixtureError(f"{where}: rung is one of {', '.join(_RUNGS)}")
        if op == "retire":
            if "value" in u or "rung" in u:
                raise MemoryFixtureError(f"{where}: a retire states no value or rung")
            del out[at]
        elif op == "add":
            if "value" not in u or u.get("rung", "hypothesis") != "hypothesis":
                raise MemoryFixtureError(f"{where}: an add states a value, as a hypothesis")
            out[at] = {"scope": at[0], "key": at[1], "value": u["value"], "rung": "hypothesis"}
        else:
            change = {f: u[f] for f in ("value", "rung") if f in u and u[f] != out[at][f]}
            if not change:
                raise MemoryFixtureError(f"{where}: the replace changes nothing")
            out[at].update(change)
    return [out[k] for k in sorted(out)]


def load(suite_dir: Path, block: Mapping[str, Any], profile: Mapping[str, Any]) -> MemoryArms:
    """The arms of the schema-checked ``block`` for the compiled ``profile``."""
    consolidation = profile.get("memory_consolidation")
    if consolidation is None:
        raise MemoryFixtureError("memory: the agent's profile has no memory_consolidation")
    scopes = set(profile["memory_scopes"]) - set(profile.get("platform_scopes") or ())
    roles = {
        "own-role": normalize_role(profile["model_role"]),
        "model_role": normalize_role(consolidation["model_role"]),
    }
    files: dict[str, str] = {}
    state = _state(_read(suite_dir, block["fixture"], files), block["fixture"], scopes)
    entries: dict[str, tuple] = {
        OFF: (),
        UNCONSOLIDATED: tuple(state[k] for k in sorted(state)),
    }
    for arm in block["arms"]:
        if arm["name"] != "consolidated":
            continue
        which, name = arm["pass_role"], arm["pass"]
        doc = _mapping(_read(suite_dir, name, files), ("role", "updates"), (), f"memory: {name}")
        if normalize_role(doc["role"]) != roles[which]:
            raise MemoryFixtureError(
                f"memory: {name}: recorded by {doc['role']}, but the {which} pass is "
                f"{roles[which]}'s: record it again"
            )
        entries[f"consolidated/{which}"] = tuple(_after(state, doc, name, scopes))
    return MemoryArms(entries, roles, files)
