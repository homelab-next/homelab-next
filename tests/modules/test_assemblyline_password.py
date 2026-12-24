# SPDX-License-Identifier: Apache-2.0
"""The appliance's configuration script in password, hand-in and CAPE mode, against stand-in AssemblyLine
libraries, and the role tasks that run it."""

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
class _Rows:
    def __init__(self, prefix=""):
        self.prefix = prefix
    def get_if_exists(self, name, as_obj=True):
        return json.load(open(os.environ["FAKE_DB"])).get(self.prefix + name)
    def save(self, name, value):
        db = json.load(open(os.environ["FAKE_DB"])); db[self.prefix + name] = value
        json.dump(db, open(os.environ["FAKE_DB"], "w"))
    def commit(self):
        pass
class _Store:
    user = _Rows()
    apikey = _Rows("key:")
    service_delta = _Rows("service:")
    service_delta.model_class = dict
class _Any:
    host = port = "x"
    def __getattr__(self, name):
        return self
def get_config():
    return _Any()
def get_datastore():
    return _Store()
"""
SECURITY = """
def get_password_hash(value):
    return "hash:" + value[::-1]
def verify_password(value, stored):
    return stored == get_password_hash(value)
"""


# the real models fill in the fields that are left out; the script reads some of those back
MODELS = """
def User(d):
    return {"can_impersonate": False, "is_active": True, "roles": [], **d}
def Apikey(d):
    return {"expiry_ts": None, **d}
def get_apikey_id(key, user):
    return key + "+" + user
"""


def run(tmp_path: Path, stdin: str, user: str = "admin", mode: str = "password", backend: str = ""):
    common = tmp_path / "assemblyline" / "common"
    common.mkdir(parents=True, exist_ok=True)
    (common / "__init__.py").write_text("")
    (common / "forge.py").write_text(FORGE)
    (common / "security.py").write_text(SECURITY)
    (common.parent / "__init__.py").write_text("")
    models = tmp_path / "assemblyline" / "odm" / "models"
    models.mkdir(parents=True, exist_ok=True)
    for p in (models.parent / "__init__.py", models / "__init__.py"):
        p.write_text("")
    (models / "user.py").write_text(MODELS)
    (models / "apikey.py").write_text(MODELS)
    for name, text in (
        ("odm/messages/changes.py", "class Operation:\n    Modified = 'modified'\n"),
        (
            "remote/datatypes/events.py",
            "class EventSender:\n    def __init__(self, *a, **k): pass\n"
            "    def send(self, name, what): print('sent', name, what['operation'])\n",
        ),
    ):
        f = tmp_path / "assemblyline" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        for d in f.relative_to(tmp_path).parents[:-1]:
            (tmp_path / d / "__init__.py").touch()
    db = tmp_path / "db.json"
    if not db.exists():
        db.write_text(
            json.dumps({"admin": {"uname": "admin", "password": "hash:dlo", "type": ["admin"]}})
        )
    env = dict(
        os.environ,
        PYTHONPATH=str(tmp_path),
        FAKE_DB=str(db),
        HNX_MODE=mode,
        HNX_ADMIN_USER=user,
        HNX_HANDIN_USER=user,
        HNX_CAPE_BACKEND=backend,
        HNX_CAPE_TOKEN="capetokenexample05",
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


VALUE = "a1" * 32


def test_hand_in_mode_makes_an_account_that_can_only_submit_and_only_once(tmp_path):
    r, db = run(tmp_path, VALUE + "\n", "folder-pc", "handin")
    assert r.returncode == 0 and r.stdout.strip() == "HNX-HANDIN changed", r.stderr
    account, key = db["folder-pc"], db["key:folder+folder-pc"]
    assert account["type"] == ["custom"] and account["roles"] == [
        "apikey_access",
        "submission_create",
    ]
    assert key["roles"] == ["submission_create"] and key["acl"] == ["C"]
    assert key["password"] == "hash:" + VALUE[::-1] and VALUE[::-1] not in account["password"]
    r, again = run(tmp_path, VALUE + "\n", "folder-pc", "handin")
    assert r.stdout.strip() == "HNX-HANDIN unchanged" and again == db


@pytest.mark.parametrize(
    "where, field, value",
    [
        ("folder-pc", "roles", ["apikey_access", "submission_create", "administration"]),
        ("folder-pc", "can_impersonate", True),
        ("key:folder+folder-pc", "roles", []),
        ("key:folder+folder-pc", "acl", ["R", "W"]),
        ("key:folder+folder-pc", "password", "hash:other"),
        ("key:folder+folder-pc", "expiry_ts", "2026-01-01T00:00:00Z"),
    ],
)
def test_hand_in_mode_repairs_a_wider_account_or_key(tmp_path, where, field, value):
    _, good = run(tmp_path, VALUE + "\n", "folder-pc", "handin")
    (tmp_path / "db.json").write_text(json.dumps({**good, where: {**good[where], field: value}}))
    r, db = run(tmp_path, VALUE + "\n", "folder-pc", "handin")
    assert r.stdout.strip() == "HNX-HANDIN changed" and db == good


@pytest.mark.parametrize(
    "stdin, user", [("", "folder-pc"), ("short\n", "folder-pc"), (VALUE, "admin")]
)
def test_hand_in_mode_refuses_a_weak_value_and_a_person_s_account(tmp_path, stdin, user):
    r, db = run(tmp_path, stdin, user, "handin")
    assert r.returncode != 0 and list(db) == ["admin"] and db["admin"]["type"] == ["admin"]


def test_hand_in_mode_leaves_other_accounts_and_a_switched_off_one_alone(tmp_path):
    _, good = run(tmp_path, VALUE + "\n", "folder-pc", "handin")
    for change, code, word in (
        ({"name": "A person"}, 1, ""),
        ({"is_active": False}, 0, "left switched off"),
    ):
        before = {**good, "folder-pc": {**good["folder-pc"], "roles": ["alert_view"], **change}}
        (tmp_path / "db.json").write_text(json.dumps(before))
        r, db = run(tmp_path, "b2" * 32 + "\n", "folder-pc", "handin")
        assert r.returncode == code and word in r.stdout and db == before
    _, quota = run(tmp_path, VALUE + "\n", "other-pc", "handin")
    quota["other-pc"]["submission_quota"] = 3
    (tmp_path / "db.json").write_text(json.dumps(quota))
    r, db = run(tmp_path, VALUE + "\n", "other-pc", "handin")
    assert r.stdout.strip() == "HNX-HANDIN unchanged" and db == quota


def test_the_hand_in_task_passes_the_value_on_stdin_only_and_none_is_made_by_default():
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text())
    (task,) = [t for t in tasks if "only hand in files" in t.get("name", "")]
    cmd = task["ansible.builtin.command"]
    assert "hnx_secret" in cmd["stdin"] and "environment" not in task and task["no_log"] is True
    assert not any("hnx_secret" in str(a) for a in cmd["argv"])
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["assemblyline_handin_accounts"] == {}


@pytest.mark.parametrize("images, copies", [([], 1), (["win-1"], 1), (["win-1", "win-2"], 2)])
def test_cape_runs_one_copy_for_each_machine(tmp_path, images, copies):
    (tmp_path / "db.json").write_text(json.dumps({"service:CAPE": {"enabled": False}}))
    backend = json.dumps({"host": "cape.example.org", "port": 8000, "images": images})
    r, db = run(tmp_path, "", mode="cape", backend=backend)
    assert r.returncode == 0 and r.stdout.split("\n")[:2] == [
        "sent CAPE modified",
        "HNX-CAPE enabled",
    ], r.stderr
    assert db["service:CAPE"]["licence_count"] == copies and db["service:CAPE"]["enabled"] is True
    r, again = run(tmp_path, "", mode="cape", backend=backend)
    assert r.stdout.strip() == "HNX-CAPE unchanged enabled" and again == db
    db["service:CAPE"]["licence_count"] = 0
    (tmp_path / "db.json").write_text(json.dumps(db))
    r, back = run(tmp_path, "", mode="cape", backend=backend)
    assert "HNX-CAPE enabled" in r.stdout and back == again
    r, off = run(tmp_path, "", mode="cape")
    assert "HNX-CAPE disabled" in r.stdout and off["service:CAPE"]["enabled"] is False
