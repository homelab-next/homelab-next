# SPDX-License-Identifier: Apache-2.0
"""The appliance's configuration script in password mode, against stand-in AssemblyLine libraries,
and the role task that runs it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "assemblyline" / "roles" / "assemblyline"
SCRIPT = (ROLE / "files" / "hnx-al-configure.py").read_text()

FORGE = """
import json, os
class _Users:
    def get_if_exists(self, name, as_obj=True):
        return json.load(open(os.environ["FAKE_DB"])).get(name)
    def save(self, name, value):
        db = json.load(open(os.environ["FAKE_DB"])); db[name] = value
        json.dump(db, open(os.environ["FAKE_DB"], "w"))
    def commit(self):
        pass
class _Store:
    user = _Users()
def get_datastore():
    return _Store()
"""
SECURITY = """
def get_password_hash(value):
    return "hash:" + value[::-1]
def verify_password(value, stored):
    return stored == get_password_hash(value)
"""


def run(tmp_path: Path, stdin: str, user: str = "admin"):
    common = tmp_path / "assemblyline" / "common"
    common.mkdir(parents=True, exist_ok=True)
    (common / "__init__.py").write_text("")
    (common / "forge.py").write_text(FORGE)
    (common / "security.py").write_text(SECURITY)
    (common.parent / "__init__.py").write_text("")
    db = tmp_path / "db.json"
    if not db.exists():
        db.write_text(
            json.dumps({"admin": {"uname": "admin", "password": "hash:dlo", "type": ["admin"]}})
        )
    env = dict(
        os.environ,
        PYTHONPATH=str(tmp_path),
        FAKE_DB=str(db),
        HNX_MODE="password",
        HNX_ADMIN_USER=user,
    )
    r = subprocess.run(
        [sys.executable, "-c", SCRIPT], input=stdin, capture_output=True, text=True, env=env
    )
    return r, json.loads(db.read_text())


def test_password_mode_sets_a_differing_value_and_only_then(tmp_path):
    r, db = run(tmp_path, "new\n")
    assert r.returncode == 0 and r.stdout.strip() == "HNX-PASSWORD changed", r.stderr
    assert db["admin"] == {"uname": "admin", "password": "hash:wen", "type": ["admin"]}
    r, _ = run(tmp_path, "new\n")
    assert r.returncode == 0 and r.stdout.strip() == "HNX-PASSWORD unchanged"


@pytest.mark.parametrize("stdin, user", [("", "admin"), ("new\n", "nobody")])
def test_password_mode_fails_without_a_value_or_an_account(tmp_path, stdin, user):
    r, db = run(tmp_path, stdin, user)
    assert r.returncode != 0 and db["admin"]["password"] == "hash:dlo"


def test_the_task_passes_the_value_on_stdin_only_and_is_off_by_default():
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())
    (task,) = [t for t in tasks if "password from the secret store" in t.get("name", "")]
    cmd = task["ansible.builtin.command"]
    assert "hnx_secret" in cmd["stdin"] and "environment" not in task and task["no_log"] is True
    assert not any("hnx_secret" in str(a) for a in cmd["argv"])
    assert "assemblyline_admin_set_from_store | bool" in task["when"]
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["assemblyline_admin_set_from_store"] is False
