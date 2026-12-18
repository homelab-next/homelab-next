# SPDX-License-Identifier: Apache-2.0
"""The chain format of the attack-the-lab loop: what a run may do, and nothing else.

A chain file (``schemas/platform/exercise_chain.schema.json``) lists at most
:data:`MAX_STEPS` steps.  Each names one Caldera ability, its technique and tactic, its platform
and ``local_only: true``.  :func:`parse_chain` refuses the whole chain, with every reason, when

* a step names an ability that is neither on the repository's allow list
  (``allowed_abilities.yml``: abilities of the pinned release, read at the pinned commit) nor
  defined by the chain itself;
* a step's technique, tactic or platform disagrees with the ability's own entry;
* a chain holds more than :data:`MAX_STEPS` steps, or a step is not ``local_only``;
* a step's tactic is lateral movement, exfiltration or impact (not in the first release);
* the chain targets another Caldera release than the allow list was read at;
* an ability the chain defines has no cleanup command, a command that takes a value from a run
  (a Caldera ``#{fact}``, a template or substitution marker) or that names a network tool, an id
  that is on the allow list, or an id used twice.

The command of an ability the chain defines is a fixed string: nothing a person types at run
time can reach it.  The checks here are a tripwire for review, not the control: the chain's pull
request is read by a person, the target guard and the isolated network stand apart from it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader

__all__ = [
    "FORBIDDEN_TACTICS",
    "MAX_STEPS",
    "AllowList",
    "AllowedAbility",
    "Chain",
    "ChainRefused",
    "OwnAbility",
    "Step",
    "load_allow_list",
    "load_chain",
    "load_shipped",
    "parse_chain",
    "shipped_chains",
]

#: the most steps one chain may hold
MAX_STEPS = 10
#: tactics a chain may not use in the first release
FORBIDDEN_TACTICS = frozenset({"lateral-movement", "exfiltration", "impact"})

_HERE = Path(__file__).resolve().parent
_ALLOW_LIST = _HERE / "allowed_abilities.yml"
_CHAINS = _HERE / "chains"

#: markers of a value taken from a run or from the shell's own expansion of fetched data:
#: Caldera facts (``#{name}``), template tags and ``${{ }}`` style substitutions
_RUN_INPUT = re.compile(r"#\{|\{\{|\}\}|<%|%>|\$\{\{")
#: network and remote-execution tools a fixed local command must not name (whole words; a path
#: such as ``.ssh`` or a key type such as ``ssh-ed25519`` is not one)
_NETWORK_TOOLS = re.compile(
    r"(?<![\w.\-])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|tftp|telnet|nmap|"
    r"ping|dig|nslookup|host|sshpass)(?![\w\-])|/dev/(tcp|udp)/"
)


class ChainRefused(ValueError):
    """A chain that may not run; ``reasons`` names every problem."""

    def __init__(self, reasons: list[str]):
        self.reasons = list(reasons)
        super().__init__("chain refused: " + "; ".join(self.reasons))


@dataclass(frozen=True)
class AllowedAbility:
    """One ability of the pinned release's library, as read at the pinned commit."""

    id: str
    name: str
    tactic: str
    technique: str
    platform: str
    executor: str
    command: str


@dataclass(frozen=True)
class AllowList:
    caldera_version: str
    caldera_commit: str
    stockpile_commit: str
    abilities: Mapping[str, AllowedAbility]


@dataclass(frozen=True)
class OwnAbility:
    """An ability the chain defines: a fixed command and its cleanup."""

    id: str
    name: str
    description: str
    tactic: str
    technique: str
    platform: str
    executor: str
    command: str
    cleanup: str


@dataclass(frozen=True)
class Step:
    no: int
    ability_id: str
    name: str
    tactic: str
    technique: str
    platform: str
    own: bool
    local_only: bool = True


@dataclass(frozen=True)
class Chain:
    id: str
    name: str
    description: str
    caldera_version: str
    platform: str
    abilities: tuple[OwnAbility, ...]
    steps: tuple[Step, ...]


def _read_yaml(path: Path) -> Any:
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyStrDateLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise ChainRefused([f"{path.name}: cannot be read: {exc}"]) from exc


def load_allow_list(path: str | Path | None = None) -> AllowList:
    """The allow list (default: the one shipped with the package)."""
    p = Path(path) if path else _ALLOW_LIST
    doc = _read_yaml(p)
    try:
        abilities = {
            a["id"]: AllowedAbility(
                id=a["id"],
                name=a["name"],
                tactic=a["tactic"],
                technique=a["technique"],
                platform=a["platform"],
                executor=a["executor"],
                command=a["command"],
            )
            for a in doc["abilities"]
        }
        if len(abilities) != len(doc["abilities"]):
            raise ChainRefused(["allow list: an ability id is listed twice"])
        return AllowList(
            caldera_version=doc["caldera_version"],
            caldera_commit=doc["caldera_commit"],
            stockpile_commit=doc["stockpile_commit"],
            abilities=abilities,
        )
    except (KeyError, TypeError) as exc:
        raise ChainRefused([f"allow list: malformed ({exc!r})"]) from exc


def _own_problems(a: OwnAbility, allow: AllowList) -> list[str]:
    out: list[str] = []
    tag = f"ability {a.id}"
    if a.id in allow.abilities:
        out.append(f"{tag}: the id is on the allow list; a chain cannot redefine a library ability")
    if not a.cleanup.strip():
        out.append(f"{tag}: no cleanup command")
    for field, text in (("command", a.command), ("cleanup", a.cleanup)):
        if _RUN_INPUT.search(text):
            out.append(f"{tag}: the {field} takes a value from a run; it must be a fixed string")
        if "\n" in text.strip() or "\r" in text:
            out.append(f"{tag}: the {field} is more than one line")
        m = _NETWORK_TOOLS.search(text)
        if m:
            out.append(
                f"{tag}: the {field} names a network tool ({m.group(0).strip('/')}); steps are local only"
            )
    if a.tactic in FORBIDDEN_TACTICS:
        out.append(f"{tag}: tactic {a.tactic} is not allowed in this release")
    return out


def parse_chain(doc: Any, allow: AllowList | None = None) -> Chain:
    """A :class:`Chain` from a parsed document, or :class:`ChainRefused` naming every problem."""
    from homelabnext.schema_registry import validator

    allow = allow or load_allow_list()
    errors = sorted(
        validator("platform", "exercise_chain.schema.json").iter_errors(doc),
        key=lambda e: [str(p) for p in e.absolute_path],
    )
    if errors:
        raise ChainRefused(
            [
                f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
                for e in errors
            ]
        )
    # the schema also caps the lists; this stays as the rule the loader is named for
    problems: list[str] = []
    if len(doc["steps"]) > MAX_STEPS:
        problems.append(f"more than {MAX_STEPS} steps")
    if doc["caldera_version"] != allow.caldera_version:
        problems.append(
            f"the chain targets Caldera {doc['caldera_version']}; the allow list was read at "
            f"{allow.caldera_version}"
        )
    own: dict[str, OwnAbility] = {}
    for a in doc.get("abilities", []):
        oa = OwnAbility(
            id=a["id"],
            name=a["name"],
            description=a.get("description", ""),
            tactic=a["tactic"],
            technique=a["technique"],
            platform=a["platform"],
            executor=a["executor"],
            command=a["command"],
            cleanup=a["cleanup"],
        )
        if oa.id in own:
            problems.append(f"ability {oa.id}: defined twice")
        own[oa.id] = oa
        problems += _own_problems(oa, allow)
    steps: list[Step] = []
    for i, s in enumerate(doc["steps"], 1):
        where = f"step {i}"
        if s["tactic"] in FORBIDDEN_TACTICS:
            problems.append(f"{where}: tactic {s['tactic']} is not allowed in this release")
        if s.get("local_only") is not True:
            problems.append(f"{where}: not local_only")
        aid = s["ability"]
        if aid in own:
            ref = own[aid]
            name, is_own = ref.name, True
        elif aid in allow.abilities:
            ref = allow.abilities[aid]
            name, is_own = ref.name, False
        else:
            problems.append(
                f"{where}: ability {aid} is not on the allow list and not defined by the chain"
            )
            continue
        for field in ("technique", "tactic", "platform"):
            if s[field] != getattr(ref, field):
                problems.append(
                    f"{where}: {field} {s[field]} disagrees with the ability's {getattr(ref, field)}"
                )
        steps.append(Step(i, aid, name, s["tactic"], s["technique"], s["platform"], is_own))
    used = {s["ability"] for s in doc["steps"]}
    for aid in own:
        if aid not in used:
            problems.append(f"ability {aid}: defined but no step uses it")
    if problems:
        raise ChainRefused(problems)
    return Chain(
        id=doc["id"],
        name=doc["name"],
        description=doc.get("description", ""),
        caldera_version=doc["caldera_version"],
        platform=doc["platform"],
        abilities=tuple(own.values()),
        steps=tuple(steps),
    )


def load_chain(path: str | Path, allow: AllowList | None = None) -> Chain:
    """Read and check one chain file."""
    return parse_chain(_read_yaml(Path(path)), allow)


def shipped_chains() -> list[str]:
    """The ids (file stems) of the chains shipped with the package."""
    return sorted(p.stem for p in _CHAINS.glob("*.yml"))


def load_shipped(chain_id: str, allow: AllowList | None = None) -> Chain:
    """One shipped chain by id; a name that is not a plain stem is refused."""
    if chain_id not in shipped_chains():
        raise ChainRefused([f"no shipped chain named {chain_id!r}"])
    return load_chain(_CHAINS / f"{chain_id}.yml", allow)
