# SPDX-License-Identifier: Apache-2.0
"""Every role a play of this repository names is where its Ansible configuration looks: the core's
roles, a module's role a baseline control is bound to, and a module's own playbooks' roles beside
them (the apply path's roles path)."""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda loader, suffix, node: None)


def _roles_path(config: str, checkout: str = "") -> list[Path]:
    """The folders of an ``ansible.cfg``; an overlay's names this repository as ``hnx/``."""
    ini = configparser.ConfigParser(interpolation=None)
    ini.read_string((ROOT / config).read_text(encoding="utf-8"))
    base = (ROOT / config).parent
    return [
        ROOT / part.removeprefix(checkout) if checkout else (base / part).resolve()
        for part in ini["defaults"]["roles_path"].split(":")
    ]


def _named(path: Path) -> set[str]:
    """The role names of a playbook's plays, or of a baseline set's bound controls."""
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    if isinstance(doc, dict):
        return {c["role"] for c in (doc.get("controls") or {}).values() if c.get("role")}
    names = set()
    for play in doc or []:
        if not isinstance(play, dict) or "hosts" not in play:
            continue
        for entry in play.get("roles") or []:
            names.add(entry if isinstance(entry, str) else entry.get("role") or entry.get("name"))
    return {n for n in names if "{" not in n and "/" not in n}


def _missing(files: list[Path], path: list[Path]) -> list[str]:
    return [
        f"{f.relative_to(ROOT)}: {name}"
        for f in files
        for name in sorted(_named(f))
        if not any((folder / name).is_dir() for folder in path)
    ]


BASELINES = sorted(ROOT.glob("examples/**/_baselines.yml"))
PLAYS = sorted(
    ROOT.glob("ansible/playbooks/*.yml")
)  # the rendered baseline playbook names what BASELINES bind


@pytest.mark.parametrize(
    ("config", "checkout"),
    [("ansible/ansible.cfg", ""), ("examples/private-overlay/ansible.cfg", "hnx/")],
)
def test_the_repository_s_plays_and_baselines_find_their_roles(config, checkout):
    assert BASELINES and PLAYS
    assert _missing([*PLAYS, *BASELINES], _roles_path(config, checkout)) == []


@pytest.mark.parametrize(
    "module",
    sorted(p.parent.parent for p in ROOT.glob("modules/*/playbooks/install.yml")),
    ids=lambda p: p.name,
)
def test_a_module_s_playbooks_find_their_roles(module):
    path = [*_roles_path("ansible/ansible.cfg"), module / "roles"]
    assert _missing(sorted((module / "playbooks").glob("*.yml")), path) == []
