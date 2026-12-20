# SPDX-License-Identifier: Apache-2.0
"""The agent roster of record (ADR-0043 decision 9) and ``hnx cutover roster check``.

``roster-of-record.yml`` (``schemas/registers/agent_roster.schema.json``) is authoritative for agent
keys and membership.  The check reads names-only lists (charters, profiles, deployed agents, the
status hub's roster, the keyring's agent names, the keys that job rows cite) and fails on any
name in any of them that the roster neither lists nor marks ``dropped`` with a reason.  A key is
never renamed: a job row that cites a key the roster does not hold is a refused rename.
"""

from __future__ import annotations

import pathlib
from collections.abc import Mapping

import yaml

from homelabnext._yaml import UniqueKeyLoader

#: the name lists the check can read, each a ``--<name>`` option of the command
SOURCES = ("charters", "profiles", "deployed", "hub", "keyring", "jobs")


def load_roster(path) -> tuple[dict, list[str]]:
    """The roster document and its schema problems (a duplicate key is one)."""
    from .model import _validator

    p = pathlib.Path(path)
    try:
        doc = yaml.load(p.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except (OSError, yaml.YAMLError) as exc:
        return {}, [f"{p.name}: {exc}"]
    if not isinstance(doc, dict):
        return {}, [f"{p.name}: the roster must be a mapping"]
    problems = [
        f"{p.name}: {'/'.join(map(str, e.absolute_path)) or '$'}: {e.message}"
        for e in sorted(_validator("agent_roster.schema.json").iter_errors(doc), key=str)
    ]
    seen: set[str] = set()
    for a in doc.get("agents") or []:
        key = str(a.get("key")) if isinstance(a, dict) else ""
        if key in seen:
            problems.append(f"{p.name}: agent key {key!r} is listed twice")
        seen.add(key)
    return doc, problems


def check_roster(
    doc: dict,
    sources: Mapping[str, set[str]],
    row_uids: set[str] | None = None,
) -> list[str]:
    """Names in a source that the roster neither lists nor drops with a reason."""
    known = {
        str(a["key"])
        for a in doc.get("agents") or []
        if isinstance(a, dict)
        and "key" in a
        and (a.get("status", "active") == "active" or a.get("reason"))
    }
    out = [
        f"{src}: {name!r} is not in the roster of record (list it, or mark it dropped with a reason)"
        for src, names in sources.items()
        for name in sorted(names - known)
    ]
    if row_uids is not None:
        out += [
            f"agent {a['key']!r}: row {a['row']} is not a ledger row"
            for a in doc.get("agents") or []
            if isinstance(a, dict) and a.get("row") and a["row"] not in row_uids
        ]
    return sorted(dict.fromkeys(out))
