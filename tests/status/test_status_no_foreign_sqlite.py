# SPDX-License-Identifier: Apache-2.0
"""ADR-0040 decision 2: no status code path opens a SQLite file outside its own state directory.

The hub reads another module's telemetry through a status source file, never its database.  The
only status modules that may touch SQLite are the three that keep the hub's own stores (the agent
activity store, the HUD history and the persons' settings, all under the hub's state directory)."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATUS = ROOT / "homelabnext" / "status"
#: the hub's own stores, under its own state directory
OWN_STATE = {"agents/store.py", "hud_history.py", "person_store.py"}
#: modules whose import is a database open of another module's store
FOREIGN = ("sqlite3", "homelabnext._sqlite", "homelabnext.orchestration.store")


def database_imports(source: str) -> list[str]:
    """The imported names in ``source`` that reach a database."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = ("." * node.level) + (node.module or "")
            names = [base] + [f"{base}.{a.name}" for a in node.names]
        else:
            continue
        found += [
            n for n in names if n.lstrip(".") in FOREIGN or n.endswith("store.TelemetryStore")
        ]
    return found


def offenders(root: Path) -> list[str]:
    out = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if rel not in OWN_STATE and database_imports(path.read_text(encoding="utf-8")):
            out.append(rel)
    return out


def test_no_status_module_opens_a_database_outside_its_own_state():
    assert offenders(STATUS) == []


def test_the_own_state_list_names_real_files():
    for rel in OWN_STATE:
        assert (STATUS / rel).is_file(), rel


def test_the_guard_fails_on_a_planted_foreign_open(tmp_path):
    (tmp_path / "ok.py").write_text("import json\n", encoding="utf-8")
    (tmp_path / "bad1.py").write_text("import sqlite3\n", encoding="utf-8")
    (tmp_path / "bad2.py").write_text(
        "from homelabnext.orchestration.store import TelemetryStore\n", encoding="utf-8"
    )
    (tmp_path / "bad3.py").write_text(
        "from homelabnext._sqlite import transaction\n", encoding="utf-8"
    )
    assert offenders(tmp_path) == ["bad1.py", "bad2.py", "bad3.py"]
