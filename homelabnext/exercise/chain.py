# SPDX-License-Identifier: Apache-2.0
"""The reviewed chain file (ADR-0064, decision 4): its loader and the ability allow list.

A step is an ability of the pinned release named in :data:`ALLOWED`, or one the file defines with a
fixed command and its cleanup.  Anything else is refused whole, with the reason.  The shape is
``schemas/exercise/chain.schema.json``; what JSON Schema cannot express is checked here.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import yaml

from homelabnext import paths
from homelabnext._yaml import UniqueKeyStrDateLoader

__all__ = [
    "ALLOWED",
    "RELEASE",
    "SCHEMA",
    "Allowed",
    "Chain",
    "ChainError",
    "Step",
    "load_chain",
]

SCHEMA = "hnx-exercise-chain/v1"
#: the release the ids below were read from (modules/caldera pins the same one; a test holds it)
RELEASE = "5.3.0"


@dataclass(frozen=True)
class Allowed:
    """One stock ability as the pinned release ships it: what the server must still hold."""

    name: str
    technique: str
    command: str
    tactic: str = "discovery"
    platform: str = "linux"


#: read-only, local discovery abilities of the stock set; none has a payload or changes anything.
#: Adding one is a reviewed change here.
ALLOWED: dict[str, Allowed] = {
    "335cea7b-bec0-48c6-adfb-6066070f5f68": Allowed("View Processes", "T1057", "ps"),
    "52177cc1-b9ab-4411-ac21-2eadc4b5d3b8": Allowed("List Directory", "T1083", "ls"),
    "5c4dd985-89e3-4590-9b57-71fed66ff4e2": Allowed(
        "Permission Groups Discovery", "T1069.001", "groups"
    ),
    "6e1a53c0-7352-4899-be35-fa7f364d5722": Allowed("Print Working Directory", "T1083", "pwd"),
    "bd527b63-9f9e-46e0-9816-b8434d2b8989": Allowed("Current User", "T1033", "whoami"),
    "fa6e8607-e0b1-425d-8924-9b894da5a002": Allowed(
        "Get System Time", "T1124", 'date -u +"%Y-%m-%dT%H:%M:%SZ"'
    ),
}


class ChainError(Exception):
    """The chain file is refused.  Nothing was contacted."""


@dataclass(frozen=True)
class Step:
    number: int
    name: str
    technique: str
    tactic: str
    platform: str
    command: str
    cleanup: str  # "" for an allow-list ability: it changes nothing
    ability_id: str  # the stock id; "" when the file defines the ability


@dataclass(frozen=True)
class Chain:
    id: str
    sha256: str
    step_timeout: int
    run_timeout: int
    steps: tuple[Step, ...]


def _validate(doc: object) -> None:
    from jsonschema import Draft202012Validator

    from homelabnext.schema_registry import schema_registry

    root = paths.schemas_dir()
    schema = json.loads((root / "exercise" / "chain.schema.json").read_text(encoding="utf-8"))
    errors = sorted(
        Draft202012Validator(schema, registry=schema_registry(root)).iter_errors(doc),
        key=lambda e: [str(p) for p in e.absolute_path],
    )
    if errors:
        raise ChainError(
            "chain file refused: "
            + "; ".join(
                f"{'.'.join(map(str, e.absolute_path)) or 'file'}: {e.message}" for e in errors
            )
        )


def load_chain(path: str | Path) -> Chain:
    """The chain of ``path``, or :class:`ChainError`."""
    try:
        data = Path(path).read_bytes()
        doc = yaml.load(data.decode("utf-8"), Loader=UniqueKeyStrDateLoader)
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
        # ValueError: not UTF-8, or a number too long to read
        raise ChainError(f"chain file unreadable: {exc}") from None
    _validate(doc)
    steps: list[Step] = []
    seen: set[str] = set()
    for n, s in enumerate(doc["steps"], 1):
        if "ability" in s:
            ident = s["ability"]
            known = ALLOWED.get(ident)
            if known is None:
                raise ChainError(f"step {n}: ability {ident} is not on the allow list")
            if ident in seen:
                raise ChainError(f"step {n}: ability {ident} is named twice")
            seen.add(ident)
            for field in ("technique", "tactic", "platform"):
                if s[field] != getattr(known, field):
                    raise ChainError(
                        f"step {n}: {field} is {s[field]}, the allow list says "
                        f"{getattr(known, field)}"
                    )
            name, command, cleanup = known.name, known.command, ""
        else:
            ident = ""
            d = s["define"]
            name, command, cleanup = d["name"], d["command"].strip(), d["cleanup"].strip()
        steps.append(
            Step(n, name, s["technique"], s["tactic"], s["platform"], command, cleanup, ident)
        )
    return Chain(
        doc["id"],
        hashlib.sha256(data).hexdigest(),
        doc["step_timeout_seconds"],
        doc["run_timeout_seconds"],
        tuple(steps),
    )
