# SPDX-License-Identifier: Apache-2.0
"""Where the scheduled self-audit feature module is, found by what its role is (a reviewed technique list
and a pinned upstream commit; the tests name no product): its directory, its id, its role's name and the
helpers that spell the role's variables."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
MARKERS = ("techniques", "upstream_commit")


def _find() -> Path:
    found = []
    for manifest in sorted((ROOT / "modules").glob("*/module.yml")):
        role = manifest.parent.name.replace("-", "_")
        defaults = manifest.parent / "roles" / role / "defaults" / "main.yml"
        if not defaults.is_file():
            continue
        keys = yaml.safe_load(defaults.read_text()) or {}
        if all(f"{role}_{m}" in keys for m in MARKERS):
            found.append(manifest.parent)
    assert len(found) == 1, f"exactly one module has a reviewed technique list: {found}"
    return found[0]


MODULE = _find()
MID = MODULE.name  # the module id
ROLE = MID.replace("-", "_")  # the role's name and its variables' prefix
P = ROLE + "_"
ROLE_DIR = MODULE / "roles" / ROLE
RUNNER = ROLE_DIR / "files" / "hnx_art_run.py"


def var(name: str) -> str:
    """The role's variable ``<role>_<name>``."""
    return P + name


def defaults() -> dict:
    return yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
