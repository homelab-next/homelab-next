# SPDX-License-Identifier: Apache-2.0
"""The swap gate (``hnx modules swap-gate --overlay``) over an ``extend`` leg: one more deployment
of a model a role already binds (the same store entry on a new backend).  The model's evidence is
the role's own, so the leg carries no report; everything else about it is held: the table after is
the table before plus that one binding, the model is one the role had, the backend is the
instance the swap moves, and the new binding never leaves the lab."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from homelabnext import paths
from homelabnext.models import store as st
from homelabnext.modules import cli as mcli
from homelabnext.modules import swap as ms
from homelabnext.registry.models import RoleTable

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "schemas/platform/examples/module_swap.inference-add.json"
STORE_FILE = paths.example_file("model-serving", "model_store.json")
SHIPPED = RoleTable.load(paths.example_file("model_roles.json"))
(ENTRY,) = (
    e
    for e in st.load(STORE_FILE).entries.values()
    if e.served_model_name == SHIPPED.get("fast-classifier").bindings[0].model_id
)
LAB_ROLES = "lab/model_roles.json"
LAB_STORE = "lab/model-serving/model_store.json"
LAB_SWAPS = "lab/swaps"
ADDED = {
    "version": 1,
    "roles": {
        "fast-classifier": {
            "kind": "decision",
            "tier": "fast",
            "bindings": [
                {
                    "backend": "svc:inference",
                    "model_id": ENTRY.served_model_name,
                    "version": ENTRY.revision,
                    "digest": ENTRY.digest,
                }
            ],
        }
    },
}


def _git(root: Path, *args: str) -> None:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}  # fmt: skip
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=env)


def _write(root: Path, rel: str, doc) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _overlay(tmp_path: Path, start: dict, end: dict) -> Path:
    root = tmp_path / "overlay"
    (root / "lab" / "model-serving").mkdir(parents=True)
    _write(root, LAB_ROLES, start)
    shutil.copy(STORE_FILE, root / LAB_STORE)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _write(root, LAB_ROLES, end)
    return root


def _gate(root: Path, capsys) -> tuple[int, dict]:
    rc = mcli.main(["swap-gate", "--overlay", str(root), "--base", "HEAD", "--json"])
    return rc, json.loads(capsys.readouterr().out)


ROLE = "fast-classifier"


def _table(*extra: dict, priority: int | None = 1) -> dict:
    doc = json.loads(json.dumps(ADDED))
    first = doc["roles"][ROLE]["bindings"][0]
    if priority is not None:
        first["priority"] = priority
    doc["roles"][ROLE]["bindings"] += [dict(first, **e) for e in extra]
    return doc


BEFORE = _table()
AFTER = _table({"backend": "svc:inference-b"})


def _pin(doc: dict, backend: str) -> str:
    (b,) = (b for b in RoleTable.from_dict(doc).get(ROLE).bindings if b.backend == backend)
    return ms._pin_of(b)


def _record(after: dict, backend: str = "inference-b", *, name_role: bool = True) -> dict:
    swap = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    swap["swap_id"] = "fast-classifier-extend"
    swap["slots"] = [{"slot": "inference", "instance": backend}]
    swap["route"] = {"endpoint": {"host": "example-host", "port": 8013}}
    leg = {
        "slot": "inference",
        "instance": backend,
        "role": f"mdl:{ROLE}",
        "change": "extend",
        "to": {"pin": _pin(after, backend)},
    }
    swap["model_roles"] = [leg]
    if not name_role:
        del swap["model_role_changes"]
    return swap


def _run(tmp_path, capsys, after: dict, record: dict) -> tuple[int, list[str]]:
    root = _overlay(tmp_path, BEFORE, after)
    _write(root, f"{LAB_SWAPS}/extend.json", record)
    rc, out = _gate(root, capsys)
    return rc, out["problems"]


def test_an_extend_record_adds_a_deployment_of_the_same_model(tmp_path, capsys):
    rc, problems = _run(tmp_path, capsys, AFTER, _record(AFTER))
    assert (rc, problems) == (0, [])


def test_without_a_record_the_added_binding_is_uncovered(tmp_path, capsys):
    root = _overlay(tmp_path, BEFORE, AFTER)
    rc, out = _gate(root, capsys)
    assert rc == 1 and any("uncovered" in out.get("decided", "") or "covers it" in p
                           for p in out["problems"])  # fmt: skip


def test_the_role_must_still_be_named_for_its_binding_list(tmp_path, capsys):
    rc, problems = _run(tmp_path, capsys, AFTER, _record(AFTER, name_role=False))
    assert rc == 1 and any("model_role_changes" in p for p in problems), problems


def test_an_extend_cannot_bring_a_new_model(tmp_path, capsys):
    after = _table({"backend": "svc:inference-b", "digest": "sha256:" + "1" * 64})
    rc, problems = _run(tmp_path, capsys, after, _record(after))
    assert rc == 1 and any("is not one the role binds before" in p for p in problems), problems


def test_an_extend_cannot_also_drop_a_binding(tmp_path, capsys):
    after = json.loads(json.dumps(AFTER))
    after["roles"][ROLE]["bindings"] = after["roles"][ROLE]["bindings"][1:]
    rc, problems = _run(tmp_path, capsys, after, _record(after))
    assert rc == 1 and any("not the table before plus the new binding" in p
                           for p in problems), problems  # fmt: skip


def test_an_extend_binding_must_be_on_the_moving_instance(tmp_path, capsys):
    record = _record(AFTER)
    record["slots"] = [{"slot": "inference", "instance": "inference-c"}]
    record["model_roles"][0]["instance"] = "inference-c"
    rc, problems = _run(tmp_path, capsys, AFTER, record)
    assert rc == 1 and any("is not the instance the leg moves" in p for p in problems), problems


def test_an_extend_binding_may_not_leave_the_lab(tmp_path, capsys):
    after = _table({"backend": "svc:inference-b", "leaves_lab": True})
    rc, problems = _run(tmp_path, capsys, after, _record(after))
    assert rc == 1 and any("leaves the lab" in p for p in problems), problems


def test_an_extend_does_not_bring_a_new_role(tmp_path, capsys):
    root = _overlay(tmp_path, {"version": 1, "roles": {}}, AFTER)
    record = _record(AFTER)
    _write(root, f"{LAB_SWAPS}/extend.json", record)
    rc, out = _gate(root, capsys)
    assert rc == 1 and any("needs an add leg" in p for p in out["problems"]), out


def test_other_kinds_still_need_their_report(tmp_path, capsys):
    record = _record(AFTER)
    record["model_roles"][0]["change"] = "rebind"
    record["model_roles"][0]["from"] = {"pin": _pin(BEFORE, "inference")}
    rc, problems = _run(tmp_path, capsys, AFTER, record)
    assert rc == 1 and any("'evaluation' is a required property" in p for p in problems), problems
