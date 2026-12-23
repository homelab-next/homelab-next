# SPDX-License-Identifier: Apache-2.0
"""Two units of one account: a limit or a secret that only one of them has needs a process view of
its own.

``InaccessiblePaths=``, ``ReadWritePaths=`` and ``LoadCredential=`` belong to one unit; its account
belongs to all of them, and the kernel lets processes of one account look at each other. So a unit
that has less than another unit of its account sets ``PrivatePIDs=yes`` (it sees its own processes
only), or one of the two sets ``PrivateUsers=yes``. ``PrivatePIDs=yes`` in the unit that has
*more* is no help: a process outside still sees it. An account of its own needs neither."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from itertools import permutations
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
#: a unit that may see the others of its account, and why; an entry that is not needed fails
MAY_SEE = {
    "hnx-hub.service.j2": "it holds every secret and folder of the collector and the push ingest",
    "hnx-broker.service.j2": "agent-watch reads the broker's own records and keeps nothing secret",
    "cleanup-downloads.service.j2": "one service in three jobs: one environment file, one state",
    "stalled-repair.service.j2": "one service in three jobs: one environment file, one state",
}

IF_BLOCK = re.compile(r"\{%-? *if\b(?:(?!\{%-? *if\b).)*?\{%-? *endif.*?%\}", re.S)


@dataclass(frozen=True)
class Unit:
    name: str
    user: str
    secrets: frozenset[str]
    hidden: frozenset[str]
    #: None: the unit does not limit where it may write
    writes: frozenset[str] | None
    own_pids: bool
    own_users: bool


def read_unit(name: str, text: str, defaults: dict | None = None) -> Unit:
    """The unit a template describes: every ``{% if %}`` branch counts, but a wall inside one does
    not; a ``{{ name }}`` is its default, any other expression stays as it is written (one word)."""
    names = {k: str(v) for k, v in (defaults or {}).items() if isinstance(v, str | int)}
    got: dict[str, list[str]] = defaultdict(list)
    for line in re.sub(r"\{[%#].*?[%#]\}", "", text, flags=re.S).splitlines():
        if not (m := re.match(r"([A-Z]\w+)=(.*)", line)):
            continue
        value = m[2]
        for _ in range(8):  # a default may name another one
            value = re.sub(r"\{\{ *(\w+) *\}\}", lambda x: names.get(x[1], x[0]), value)
        got[m[1]] += re.sub(r"\{\{.*?\}\}", lambda x: x[0].replace(" ", ""), value).split()

    always, cut = text, 1
    while cut:  # the innermost first
        always, cut = IF_BLOCK.subn("", always)

    def wall(key: str) -> list[str]:
        return re.findall(rf"^{key}=(\S+)", always, re.M)[-1:]

    def paths(*keys: str) -> frozenset[str]:
        return frozenset(v.lstrip("-+").split(":")[0] for k in keys for v in got[k])

    writes = paths("ReadWritePaths", "BindPaths") | {
        f"{base}/{d}"
        for key, base in (("StateDirectory", "/var/lib"), ("CacheDirectory", "/var/cache"),
                          ("LogsDirectory", "/var/log"))
        for d in got[key]
    }  # fmt: skip
    return Unit(
        name=name,
        user=" ".join(got["User"]) or "root",
        secrets=paths("EnvironmentFile")
        | {v for k in ("LoadCredential", "LoadCredentialEncrypted", "SetCredential",
                       "SetCredentialEncrypted") for v in got[k]},
        hidden=paths("InaccessiblePaths", "TemporaryFileSystem"),
        writes=writes if got["ProtectSystem"] == ["strict"] else None,
        own_pids=wall("PrivatePIDs") == ["yes"],
        own_users=wall("PrivateUsers") not in ([], ["no"]),
    )  # fmt: skip


def more_than(other: Unit, unit: Unit) -> list[str]:
    """What ``other`` has and ``unit`` does not."""
    found = [f"secret {s}" for s in sorted(other.secrets - unit.secrets)]
    found += [f"hidden {p}" for p in sorted(unit.hidden - other.hidden)]
    if unit.writes is not None:
        inside = tuple(f"{w.rstrip('/')}/" for w in unit.writes)
        more = ["/"] if other.writes is None else sorted(other.writes)
        found += [f"writes {p}" for p in more if not f"{p.rstrip('/')}/".startswith(inside)]
    return found


def unwalled(units: list[Unit]) -> dict[str, list[str]]:
    """Unit name -> what it could reach through another unit of its account. A root unit has no
    account to share."""
    found: dict[str, list[str]] = defaultdict(list)
    for unit, other in permutations(units, 2):
        if unit.user != other.user or unit.user in ("root", "0"):
            continue
        if unit.own_pids or unit.own_users or other.own_users:
            continue
        found[unit.name] += [f"{other.name}: {what}" for what in more_than(other, unit)]
    return {k: v for k, v in found.items() if v}


def role_units() -> list[Unit]:
    units = []
    for role in [*ROOT.glob("ansible/roles/*"), *ROOT.glob("modules/*/roles/*")]:
        names: dict = {}
        for part in ("defaults", "vars"):
            if (f := role / part / "main.yml").is_file():
                names |= yaml.safe_load(f.read_text()) or {}
        units += [
            read_unit(p.name, p.read_text(), names)
            for p in sorted(role.glob("templates/**/*.service.j2"))
        ]
    return units


def test_a_unit_with_less_than_another_of_its_account_has_its_own_process_view() -> None:
    units = role_units()
    assert len(units) > 80
    shared = {u.user for u, o in permutations(units, 2) if u.user == o.user}
    assert {"hnx-hub", "hnx-broker"} <= shared  # the defaults were resolved, across roles too
    found = unwalled(units)
    assert {k: v for k, v in found.items() if k not in MAY_SEE} == {}
    assert sorted(set(MAY_SEE) - set(found)) == [], "no longer needed: take it out of MAY_SEE"


FULL = "User=a\nProtectSystem=strict\nReadWritePaths=/srv/a /srv/b\nLoadCredential=k:/etc/k\n"
LESS = "User=a\nProtectSystem=strict\nReadWritePaths=/srv/a/in\n"


@pytest.mark.parametrize(
    ("full", "less", "reaches"),
    [
        (FULL, LESS, ["full: secret k:/etc/k", "full: writes /srv/a", "full: writes /srv/b"]),
        (FULL, "User=a\nInaccessiblePaths=-/srv/a\nLoadCredential=k:/etc/k\n", ["full: hidden /srv/a"]),
        (FULL, LESS.replace("User=a", "User=b"), []),
        (FULL, LESS + "PrivatePIDs=yes\n", []),
        (FULL, LESS + "PrivateUsers=yes\n", []),
        (FULL + "PrivateUsers=yes\n", LESS, []),
        # a wall that a setting can take away is none
        ("User=a\n", LESS + "{% if x %}\n{% if y %}\n{% endif %}\nPrivatePIDs=yes\n{% endif %}\n", ["full: writes /"]),
        # the view of the unit that has more: it hides nothing from the other one
        (FULL + "PrivatePIDs=yes\n", LESS,
         ["full: secret k:/etc/k", "full: writes /srv/a", "full: writes /srv/b"]),
        ("User=root\nLoadCredential=k:/etc/k\n", "User=root\n", []),
    ],
)  # fmt: skip
def test_the_rule_names_what_a_unit_could_reach(full, less, reaches) -> None:
    found = unwalled([read_unit("full", full), read_unit("less", less)])
    assert found.get("less", []) == reaches
    assert "full" not in found or "InaccessiblePaths" in less


def test_a_template_without_its_process_view_is_named() -> None:
    """The hub's push ingest as it is, then without the line."""
    units = {u.name: u for u in role_units() if u.user == "hnx-hub"}
    name = "hnx-hub-ingest.service.j2"
    assert name not in unwalled(list(units.values()))
    role = ROOT / "ansible/roles/status_hub"
    names = yaml.safe_load((role / "defaults/main.yml").read_text())
    text = (role / "templates" / name).read_text().replace("PrivatePIDs=yes\n", "")
    units[name] = read_unit(name, text, names)
    assert (
        "hnx-hub.service.j2: secret /etc/hnx-hub/secrets.env"
        in unwalled(list(units.values()))[name]
    )
