# SPDX-License-Identifier: Apache-2.0
"""Where the module that takes files in for the research machine is, and the names its tests share."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "research-intake"
MID = MODULE.name  # the module id
ROLE = MID.replace("-", "_")  # the role's name and its variables' prefix
ROLE_DIR = MODULE / "roles" / ROLE
SCRIPT = ROLE_DIR / "files" / "hnx_research_intake.py"


_NET = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["zones"]["mgmt"]["cidr"]
#: three hosts of the fictional site: the closed guest, a sender's machine, the one that reads the index
GUEST, DESK, READER = (str(ipaddress.ip_network(_NET)[n]) for n in (57, 10, 21))


def var(name: str) -> str:
    """The role's variable ``<role>_<name>``."""
    return f"{ROLE}_{name}"


def ref(name: str) -> str:
    """The module's own secret reference ``secret:<id>/<name>``."""
    return f"secret:{MID}/{name}"


def env_for(secret_ref: str) -> str:
    """The environment variable the secret lookup reads a reference from."""
    return "HNX_SECRET_" + "".join(c if c.isalnum() else "_" for c in secret_ref[7:]).upper()


def load(name: str) -> dict:
    """A YAML file of the role, by its path in the role."""
    return yaml.safe_load((ROLE_DIR / name).read_text())
