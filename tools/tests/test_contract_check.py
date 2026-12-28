# SPDX-License-Identifier: Apache-2.0
"""tools/contract_check.py (ADR-0041 decision 9, step 3): one fixture change per class."""

from __future__ import annotations

import json
import subprocess
import sys
import types
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Protocol, runtime_checkable

import pytest

from homelabnext.conform import Mutant, Suite, runner, surface, versions
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import ConformError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import allowlist_ratchet
import contract_check

PROTO = "conformance_fixture_gate_protocol"
TODAY = date(2027, 6, 1)


def _protocol(signature: str = "key"):
    if signature == "key":

        @runtime_checkable
        class Store(Protocol):
            def put(self, key: str) -> None: ...

    else:

        @runtime_checkable
        class Store(Protocol):
            def put(self, key: str, ttl: int) -> None: ...

    Store.__module__ = PROTO
    return Store


def _suite(cap: str, version: str = "1.0.0", *, checks=("base",), **extra) -> Suite:
    s = Suite(cap, "a fixture", f"{PROTO}:Store", version=version)
    for cid in checks:
        s.check(cid, f"the {cid} check")(lambda subject: None)
    for cid, kwargs in extra.items():
        s.check(cid.replace("_", "-"), f"the {cid} check", **kwargs)(_refuse)
    return s


def _refuse(subject):
    assert subject == "good", "the control is not there"


class Tree:
    """A checkout with the fixture suites ``fx`` and ``fy`` (both import ``_util``)."""

    def __init__(self, root: Path, monkeypatch) -> None:
        self.root = root
        self.write("conformance/suites/__init__.py", "")  # conformance itself has none
        self.write("conformance/suites/_util.py", "def uniq(x):\n    return x\n")
        for cap in ("fx", "fy"):
            self.write(f"conformance/suites/{cap}.py", "from ._util import uniq\n")
        self.schema(1)
        proto = types.ModuleType(PROTO)
        proto.Store = _protocol()
        proto.__all__ = ["Store"]
        proto.SINCE = {}
        monkeypatch.setitem(sys.modules, PROTO, proto)
        self.proto = proto
        self.modules = {
            c: types.SimpleNamespace(SUITE=_suite(c), MUTANTS={}, SCHEMAS={"platform/thing": 1})
            for c in ("fx", "fy")
        }
        monkeypatch.setattr(surface, "load_module", lambda cap, root=None: self.modules[cap])
        monkeypatch.setattr(surface, "module_name", lambda cap: f"conformance.suites.{cap}")
        for cap in ("fx", "fy"):
            surface.freeze(cap, root, today="2026-12-20")

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def schema(self, major: int) -> None:
        sid = f"https://schemas.example.internal/homelabnext/platform/thing/{major}.0"
        self.write("schemas/platform/thing.schema.json", json.dumps({"$id": sid}))

    def check(self, base: str | None = None) -> list[str]:
        return contract_check.check(self.root, base, capabilities=["fx", "fy"], today=TODAY)

    def lock(self) -> dict:
        return json.loads(surface.lock_path("fx", self.root).read_text())

    def save_lock(self, doc: dict) -> None:
        surface.lock_path("fx", self.root).write_text(json.dumps(doc))

    def git(self, *args: str) -> None:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(self.root), *who, *args], check=True, capture_output=True)

    def commit(self) -> str:
        self.write("tools/contract_check.py", "")  # the base already has the gate
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        return "HEAD"


@pytest.fixture
def tree(tmp_path, monkeypatch) -> Tree:
    return Tree(tmp_path, monkeypatch)


def _one(problems: list[str], *words: str) -> None:
    assert any(all(w in p for w in words) for p in problems), problems


def test_an_untouched_tree_passes_with_and_without_a_base(tree):
    assert tree.check() == []
    assert tree.check(tree.commit()) == []


# --------------------------------------------------------------------- one change per class


def test_a_docstring_edit_needs_nothing(tree):
    tree.write("conformance/suites/_util.py", '"""doc"""\n# note\ndef uniq(x):\n    return x\n')
    assert tree.check() == []


def test_a_body_edit_needs_a_patch(tree):
    tree.write("conformance/suites/fx.py", "from ._util import uniq\nV = 2\n")
    (problem,) = tree.check()
    assert problem.startswith("fx:") and "needs a PATCH" in problem and "1.0.1" in problem


def test_a_shared_helper_edit_needs_a_patch_on_every_importing_suite(tree):
    tree.write("conformance/suites/_util.py", "def uniq(x):\n    return [x]\n")
    problems = tree.check()
    assert [p.split(":")[0] for p in problems] == ["fx", "fy"]
    assert all("needs a PATCH" in p for p in problems)


def test_a_new_check_at_a_frozen_version_is_refused_and_needs_a_minor(tree):
    tree.modules["fx"].SUITE = _suite("fx", checks=("base", "added"))
    _one(tree.check(), "fx:", "'added'", "tagged since 1.0", "needs a MINOR")


def test_a_new_check_at_the_next_minor_passes_once_frozen(tree):
    suite = _suite("fx", "1.1.0")
    suite.check("added", "arrives at 1.1", since="1.1")(lambda subject: None)
    tree.modules["fx"].SUITE = suite
    _one(tree.check(), "version 1.1 has no lock entry")
    surface.freeze("fx", tree.root, today="2026-12-21")
    assert tree.check() == []


def test_a_removed_check_needs_a_major_and_a_minor_bump_is_too_small(tree):
    suite = _suite("fx", "1.1.0", checks=())
    suite.check("other", "arrives at 1.1", since="1.1")(lambda subject: None)
    tree.modules["fx"].SUITE = suite
    _one(tree.check(), "'base' was removed", "needs a MAJOR")


def test_a_changed_signature_needs_a_major(tree):
    tree.proto.Store = _protocol("ttl")
    _one(tree.check(), "signature of Store.put", "needs a MAJOR")


def test_a_schema_major_is_a_contract_major(tree):
    tree.schema(2)
    _one(tree.check(), "fx:", "platform/thing is at major 2", "contract MAJOR")
    tree.modules["fx"].SCHEMAS = {"platform/thing": 2}
    _one(tree.check(), "schema platform/thing moved from major 1 to 2", "needs a MAJOR")


def test_a_declared_schema_no_file_carries_is_refused(tree):
    (tree.root / "schemas/platform/thing.schema.json").unlink()
    _one(tree.check(), "no file under schemas/ carries")


# ------------------------------------------------------------------- versions and the lock


def test_a_since_that_skips_a_minor_is_refused(tree):
    suite = _suite("fx", "1.2.0")
    suite.check("far", "arrives at 1.2", since="1.2")(lambda subject: None)
    tree.modules["fx"].SUITE = suite
    _one(tree.check(), "1.2 skips 1.1")


def test_a_since_above_the_suite_version_is_refused(tree):
    tree.modules["fx"].SUITE.check("far", "arrives at 1.1", since="1.1")(lambda s: None)
    _one(tree.check(), "names 1.1, above Suite.version 1.0.0")


def test_an_until_that_names_no_version_is_refused(tree):
    tree.modules["fx"].SUITE = _suite("fx", checks=(), base={"until": "2.0"})
    _one(tree.check(), "until 2.0 names no later major")
    tree.modules["fx"].SUITE = _suite("fx")
    tree.proto.UNTIL = {"Store.put": "2.0"}
    _one(tree.check(), "Store.put", "until 2.0 names no later major")


def test_a_suite_version_that_differs_from_the_lock_is_refused(tree):
    tree.modules["fx"].SUITE = _suite("fx", "1.0.4")
    _one(tree.check(), "Suite.version is 1.0.4", "1.0.0")


def test_a_lock_with_no_suite_and_a_suite_with_no_lock_are_refused(tree):
    path = surface.lock_path("fx", tree.root)
    path.rename(path.with_name("gone.json"))
    problems = tree.check()
    _one(problems, "gone:", "no suite")
    _one(problems, "fx: no lock")


def test_what_cannot_be_read_is_an_error(tree):
    surface.lock_path("fx", tree.root).write_text("{not json")
    _one(tree.check(), "fx: cannot be checked")


# ------------------------------------------------------------------------- against the base


def _edit_surface(doc):
    doc["versions"]["1.0"]["surface"]["checks"][0]["summary"] = "reworded"


def _edit_record(doc):
    doc["versions"]["1.0"]["patches"][0]["date"] = "2027-01-01"


def _drop_record(doc):
    doc["versions"]["1.0"]["patches"][0]["patch"] = 1


def _drop_entry(doc):
    doc["versions"]["1.1"] = doc["versions"].pop("1.0")


@pytest.mark.parametrize(
    "edit, words",
    [
        (_edit_surface, "frozen surface of 1.0 was edited"),
        (_edit_record, "patch record of 1.0 was changed"),
        (_drop_record, "patch record of 1.0 was changed or removed"),
        (_drop_entry, "lock entry 1.0 is missing"),
    ],
)
def test_an_edited_or_deleted_entry_or_record_is_refused(tree, edit, words):
    base = tree.commit()
    doc = tree.lock()
    edit(doc)
    tree.save_lock(doc)
    _one(tree.check(base), "fx:", words)


def test_a_deleted_lock_is_refused(tree):
    base = tree.commit()
    surface.lock_path("fx", tree.root).unlink()
    _one(tree.check(base), "fx: its lock is gone")


def test_a_status_moves_only_forward(tree):
    doc = tree.lock()
    doc["versions"]["1.0"] |= {"status": "deprecated", "deprecated_in": "0.2.0"}
    tree.save_lock(doc)
    base = tree.commit()
    doc["versions"]["1.0"]["status"] = "live"
    tree.save_lock(doc)
    _one(tree.check(base), "moved back from deprecated to live")


def test_a_base_without_the_gate_may_gain_schema_declarations_and_nothing_else(tree):
    doc = tree.lock()
    old = json.loads(json.dumps(doc))
    old["versions"]["1.0"]["surface"]["schemas"] = {}
    tree.save_lock(old)
    tree.git("init", "-q")
    tree.git("add", "-A")
    tree.git("commit", "-qm", "before the gate")
    tree.save_lock(doc)
    assert tree.check("HEAD") == []
    tree.write("tools/contract_check.py", "")
    tree.save_lock(old)
    tree.git("add", "-A")
    tree.git("commit", "-qm", "with the gate")
    tree.save_lock(doc)
    _one(tree.check("HEAD"), "frozen surface of 1.0 was edited")


def test_an_unreadable_base_is_exit_2(tree):
    tree.commit()
    assert contract_check.main(["--root", str(tree.root), "--base", "nowhere"]) == 2


# ------------------------------------------------------------------------ mutants and fixes


def _two_minors(tree: Tree, check) -> None:
    """``fx`` at 1.1 with a check ``guard`` since 1.0 and a mutant it must fail."""
    suite = Suite("fx", "a fixture", f"{PROTO}:Store", version="1.1.0")
    suite.check("guard", "a bad subject is refused")(check)
    suite.check("added", "arrives at 1.1", since="1.1")(lambda subject: None)
    tree.modules["fx"].SUITE = suite
    tree.modules["fx"].MUTANTS = {"bad": Mutant(lambda: "bad", "guard", "no control")}
    surface.lock_path("fx", tree.root).unlink()
    surface.freeze("fx", tree.root, today="2026-12-20")


def test_a_mutant_that_survives_at_an_older_minor_is_refused(tree):
    _two_minors(tree, _refuse)
    assert tree.check() == []
    tree.modules["fx"].SUITE._specs.pop("guard")
    tree.modules["fx"].SUITE.check("guard", "a bad subject is refused")(lambda subject: None)
    _one(tree.check(), "mutant 'bad' survives", "at 1.0")


def test_a_retroactive_check_binds_a_frozen_minor(tree):
    _two_minors(tree, _refuse)
    suite = tree.modules["fx"].SUITE
    suite.version = "1.1.1"
    suite.check("fix", "a security fix", since="1.1", retroactive="token scope")(_refuse)
    tree.write("conformance/suites/fx.py", "from ._util import uniq\nFIX = 1\n")
    _one(tree.check(), "needs a PATCH")
    surface.freeze("fx", tree.root, today="2026-12-21")
    assert tree.lock()["versions"]["1.1"]["patches"][-1]["retroactive"] == ["fix"]
    assert "fix" not in [c["id"] for c in tree.lock()["versions"]["1.0"]["surface"]["checks"]]
    assert tree.check() == []
    # it runs at every live minor, and fails a provider that claims only 1.0
    for version in ("1.0", "1.1"):
        results = run_checks(suite, lambda: "bad", contract_version=version)
        assert [r.ok for r in results if r.check == "fix"] == [False]
    # and it cannot be dropped within the major
    suite._specs.pop("fix")
    _one(tree.check(), "retroactive check 'fix'", "needs a MAJOR")


def _add_fix(tree: Tree, **changed) -> None:
    """``fx`` at 1.0.1 with the retroactive MUST ``fix``; ``changed`` rewrites it at 1.0.2."""
    suite = _suite("fx", "1.0.2" if changed else "1.0.1")
    kwargs = {"retroactive": "token scope", "summary": "a security fix", **changed}
    body = kwargs.pop("body", _refuse)
    suite.check("fix", kwargs.pop("summary"), **kwargs)(body)
    tree.modules["fx"].SUITE = suite
    tree.write("conformance/suites/fx.py", f"from ._util import uniq\nV = {suite.version!r}\n")
    surface.freeze("fx", tree.root, today="2026-12-21")


def test_a_patch_may_not_gut_a_retroactive_check(tree):
    _add_fix(tree)
    stored = tree.lock()["versions"]["1.0"]["patches"][-1]["retroactive_checks"]
    assert [(c["id"], c["severity"]) for c in stored] == [("fix", "must")]
    assert tree.check() == []
    gutted = {"severity": "should", "requires": ("never",), "skippable": True}
    _add_fix(tree, body=lambda subject: None, **gutted)
    problems = tree.check()
    _one(problems, "retroactive check 'fix' was lowered", "needs a MAJOR", "1.0.1")
    _one(problems, "retroactive check 'fix' changed its requires")
    _one(problems, "retroactive check 'fix' changed its skippable")


def test_a_patch_may_reword_the_evidence_of_a_retroactive_check(tree):
    _add_fix(tree)

    def reworded(subject):
        assert subject == "good", "the token was accepted outside its scope"

    _add_fix(tree, body=reworded)
    assert tree.check() == []
    patches = tree.lock()["versions"]["1.0"]["patches"]
    assert [p["patch"] for p in patches] == [0, 1, 2]
    assert "retroactive_checks" not in patches[-1]  # stored once


def test_an_edited_stored_entry_in_an_old_record_is_refused(tree):
    _add_fix(tree)

    def reworded(subject):
        assert subject == "good", "reworded"

    _add_fix(tree, body=reworded)
    base = tree.commit()
    doc = tree.lock()
    doc["versions"]["1.0"]["patches"][1]["retroactive_checks"][0]["severity"] = "should"
    tree.save_lock(doc)
    problems = tree.check(base)
    _one(problems, "patch record of 1.0 was changed")
    _one(problems, "retroactive check 'fix'", "stored in patch record 1.0.1")
    del doc["versions"]["1.0"]["patches"][1]["retroactive_checks"]
    tree.save_lock(doc)
    _one(tree.check(), "'fix' of major 1 is stored by no patch record")


def test_a_retroactive_check_the_newest_entry_holds_is_not_stored_twice(tree):
    _two_minors(tree, _refuse)
    suite = tree.modules["fx"].SUITE
    suite.version = "1.1.1"
    suite.check("fix", "a security fix", retroactive="token scope")(_refuse)
    surface.lock_path("fx", tree.root).unlink()
    surface.freeze("fx", tree.root, today="2026-12-21")
    assert all(
        "retroactive_checks" not in p
        for e in tree.lock()["versions"].values()
        for p in e["patches"]
    )
    assert tree.check() == []


def test_a_retroactive_check_needs_a_reason_and_stays_in_its_major():
    suite = _suite("fx", checks=(), late={"since": "2.0", "retroactive": "why"})
    assert [s.id for s in suite.specs_at("1.0")] == []
    with pytest.raises(ValueError, match="needs a reason"):
        _suite("fx", checks=(), x={"retroactive": " "})


# ------------------------------------------------------------------------------- removal


def _two_majors(tree: Tree, deprecated_in: str | None) -> None:
    doc = tree.lock()
    doc["versions"]["2.0"] = json.loads(json.dumps(doc["versions"]["1.0"]))
    doc["versions"]["1.0"]["status"] = "removed"
    if deprecated_in:
        doc["versions"]["1.0"]["deprecated_in"] = deprecated_in
    tree.save_lock(doc)
    tree.modules["fx"].SUITE = _suite("fx", "2.0.0", checks=(), base={"since": "2.0"})


@pytest.mark.parametrize(
    "deprecated_in, log, words",
    [
        (None, "", "no deprecated_in release"),
        ("0.2.0", "## [0.1.0] - 2027-01-01\n", "has no release 0.2.0"),
        ("0.2.0", "## [0.2.0] - 2027-01-01\n", "no release after 0.2.0"),
        ("0.2.0", "## [0.3.0] - 2027-05-30\n## [0.2.0] - 2027-05-25\n", "less than 30 days"),
    ],
)
def test_a_removal_before_its_conditions_is_refused(tree, deprecated_in, log, words):
    tree.write("CHANGELOG.md", log)
    _two_majors(tree, deprecated_in)
    _one(tree.check(), "fx:", words)


def test_a_removal_with_a_consumer_left_is_refused(tree):
    tree.write("CHANGELOG.md", "## [0.3.0] - 2027-03-01\n## [0.2.0] - 2027-01-01\n")
    _two_majors(tree, "0.2.0")
    assert not any("still names" in p for p in tree.check())
    tree.write(
        "modules/demo/module.yml",
        'requires:\n  capabilities:\n    - {cap: cap:fx, version: "1.0"}\n',
    )
    _one(tree.check(), "modules/demo/module.yml (requires) still names major 1")


# -------------------------------------------------------------------------- 1 goes to 2


class _Keys:
    """A provider of both majors of the fixture contract."""

    def put(self, key: str) -> None: ...

    def put_ttl(self, key: str, ttl: int) -> None: ...


class _OnlyNew:
    def put_ttl(self, key: str, ttl: int) -> None: ...


def _major_suite(*, overlap: bool, version: str) -> Suite:
    """``fx`` during the overlap (old parts tagged ``until``), or after they are deleted."""
    old = {"old_only": {"until": "2.0"}} if overlap else {}
    return _suite("fx", version, **old, new_only={"since": "2.0"})


def _protocol_of_both(*, overlap: bool):
    if overlap:

        @runtime_checkable
        class Store(Protocol):
            def put(self, key: str) -> None: ...
            def put_ttl(self, key: str, ttl: int) -> None: ...

    else:

        @runtime_checkable
        class Store(Protocol):
            def put_ttl(self, key: str, ttl: int) -> None: ...

    Store.__module__ = PROTO
    return Store


def _check(tree: Tree, base: str | None = None) -> list[str]:
    return contract_check.check(tree.root, base, capabilities=["fx"], today=TODAY)


def _overlap(tree: Tree) -> None:
    """1.0 frozen with ``put`` and ``old-only``, then 2.0 in the same live suite."""
    for cap in ("fx", "fy"):  # the other fixture suite shares the protocol module: drop it
        surface.lock_path(cap, tree.root).unlink()
    tree.modules["fx"].SUITE = _suite("fx", old_only={})
    surface.freeze("fx", tree.root, today="2026-12-20")
    tree.proto.Store = _protocol_of_both(overlap=True)
    tree.proto.SINCE = {"Store.put_ttl": "2.0"}
    tree.proto.UNTIL = {"Store.put": "2.0"}
    tree.modules["fx"].SUITE = _major_suite(overlap=True, version="2.0.0")
    surface.freeze("fx", tree.root, today="2027-01-01")
    doc = tree.lock()
    doc["versions"]["1.0"] |= {"status": "deprecated", "deprecated_in": "0.2.0"}
    tree.save_lock(doc)


def _delete_old_code(tree: Tree) -> None:
    tree.proto.Store = _protocol_of_both(overlap=False)
    tree.proto.UNTIL = {}
    tree.modules["fx"].SUITE = _major_suite(overlap=False, version="2.0.1")
    tree.write("conformance/suites/fx.py", "from ._util import uniq\nOLD = None\n")


def _mark_removed(tree: Tree) -> None:
    doc = tree.lock()
    doc["versions"]["1.0"]["status"] = "removed"
    tree.save_lock(doc)


_LATER = "## [0.3.0] - 2027-03-01\n## [0.2.0] - 2027-01-01\n"
_CONSUMER = 'requires:\n  capabilities:\n    - {cap: cap:fx, version: "1.0"}\n'


def test_both_majors_of_one_live_suite_run_as_claimed(tree, monkeypatch):
    _overlap(tree)
    assert _check(tree) == []
    suite = tree.modules["fx"].SUITE
    target = tree.root / "target.yml"
    target.write_text('capabilities:\n  fx:\n    versions: ["1.0", "2.0"]\n    adapter: a:make\n')
    monkeypatch.setattr(runner, "load_suite", lambda cap, root=None: suite)
    monkeypatch.setattr(runner, "load_module", lambda cap, root=None: tree.modules[cap])
    monkeypatch.setattr(runner, "make_factory", lambda *a: lambda: "good")
    monkeypatch.setattr(runner, "provenance", lambda *a: {})
    runs = runner.run_claimed("fx", str(target), tree.root)
    ran = {r.contract_version: [c.check for c in r.results] for r in runs}
    assert ran == {"1.0": ["base", "old-only"], "2.0": ["base", "new-only"]}
    assert not any(r.failed_must for r in runs)
    assert [r.deprecated for r in runs] == ["0.2.0", None]
    assert runs[0].to_dict()["deprecated_in"] == "0.2.0"
    assert "deprecated_in" not in runs[1].to_dict()
    # the signature change: each major asks only for its own member
    assert versions.missing_members(_Keys(), suite, "1.0") == []
    assert versions.missing_members(_Keys(), suite, "2.0") == []
    assert versions.missing_members(_OnlyNew(), suite, "2.0") == []
    assert versions.missing_members(_OnlyNew(), suite, "1.0") == ["Store.put"]


def test_old_code_may_not_go_while_its_major_is_not_removed(tree):
    _overlap(tree)
    _delete_old_code(tree)
    problems = _check(tree)
    _one(problems, "check 'old-only' was removed", "entry 1.0 is frozen")
    _one(problems, "operation Store.put was removed", "entry 1.0 is frozen")


@pytest.mark.parametrize(
    ("log", "consumer", "words"),
    [
        ("## [0.2.0] - 2027-01-01\n", False, "no release after 0.2.0"),
        ("## [0.3.0] - 2027-05-30\n## [0.2.0] - 2027-05-25\n", False, "less than 30 days"),
        (_LATER, True, "modules/demo/module.yml (requires) still names major 1"),
        ("## [0.3.0]\n## [0.2.0] - 2027-01-01\n", False, "release 0.3.0 has no date"),
        ("## [0.3.0] - 2027-03-01\n## [0.2.0]\n", False, "release 0.2.0 has no date"),
        ("## [0.3.0] - 2027-07-01\n## [0.2.0] - 2027-01-01\n", False, "dated in the future"),
        ("## [0.3.0] - 2027-03-01\n", False, "has no release 0.2.0"),
    ],
)
def test_the_removal_is_refused(tree, log, consumer, words):
    _overlap(tree)
    _mark_removed(tree)
    _delete_old_code(tree)
    surface.freeze("fx", tree.root, today="2027-03-01")
    tree.write("CHANGELOG.md", log)
    if consumer:
        tree.write("modules/demo/module.yml", _CONSUMER)
    _one(_check(tree), "1.0 is removed", words)


def test_a_removal_keeps_no_old_code_and_passes_without_it(tree):
    _overlap(tree)
    before = tree.commit()
    tree.write("CHANGELOG.md", _LATER)
    _mark_removed(tree)
    problems = _check(tree)
    _one(problems, "check 'old-only'", "delete it in the same change")
    _one(problems, "Store.put", "delete it in the same change")
    _delete_old_code(tree)
    surface.freeze("fx", tree.root, today="2027-03-01")
    assert _check(tree, before) == []
    assert surface.live_versions("fx", tree.root) == ["2.0"]
    with pytest.raises(ValueError, match="removed"):
        surface.check_version("fx", "1.0", tree.root)


@pytest.mark.parametrize(
    "log",
    [
        # a second heading backdates the window
        "## [0.3.0] - 2027-05-30\n## [0.2.0] - 2027-05-25\n## [0.2.0] - 2027-01-01\n",
        # or hides one with no date, or one dated in the future
        "## [0.3.0]\n## [0.3.0] - 2027-03-01\n## [0.2.0] - 2027-01-01\n",
        "## [0.3.0] - 2027-07-01\n## [0.3.0] - 2027-03-01\n## [0.2.0] - 2027-01-01\n",
    ],
)
def test_a_release_named_twice_is_refused(tree, log):
    _overlap(tree)
    _mark_removed(tree)
    _delete_old_code(tree)
    surface.freeze("fx", tree.root, today="2027-03-01")
    tree.write("CHANGELOG.md", log)
    _one(_check(tree), "CHANGELOG.md: release", "appears 2 times")


def _set(tree: Tree, status: str, release: str) -> None:
    doc = tree.lock()
    doc["versions"]["1.0"] |= {"status": status, "deprecated_in": release}
    tree.save_lock(doc)


def test_live_does_not_go_to_removed_in_one_change(tree):
    tree.write("CHANGELOG.md", _LATER)
    base = tree.commit()
    _set(tree, "removed", "0.3.0")
    _one(tree.check(base), "fx: 1.0 went from live to removed")


@pytest.mark.parametrize("was", ["live", "deprecated"])
def test_a_deprecation_is_not_backdated(tree, was):
    tree.write("CHANGELOG.md", _LATER)
    if was == "deprecated":
        _set(tree, was, "0.3.0")
    base = tree.commit()
    _set(tree, "deprecated", "0.2.0")
    _one(tree.check(base), "deprecated_in of 1.0 is 0.2.0, older than 0.3.0")


@pytest.mark.parametrize("release", ["0.3.0", "0.4.0"])
def test_a_deprecation_in_the_newest_release_or_a_later_one_is_right(tree, release):
    tree.write("CHANGELOG.md", _LATER)
    base = tree.commit()
    _set(tree, "deprecated", release)
    assert not any("deprecated_in" in p for p in tree.check(base))


@pytest.mark.parametrize(("release", "refused"), [("0.2.0", False), ("0.9.0", True)])
def test_with_no_release_at_the_base_the_tree_must_have_it(tree, release, refused):
    base = tree.commit()
    tree.write("CHANGELOG.md", _LATER)
    _set(tree, "deprecated", release)
    assert any("which is no release" in p for p in tree.check(base)) is refused


# -------------------------------------------------------------------------- the real tree


PRIVILEGED = [
    "secrets",
    "idp",
    "edge",
    "broker",
    "broker-tokens",
    "orchestration",
    "orchestration-features",
    "records",
    "endpoint-forensics",
]


@pytest.mark.parametrize("cap", PRIVILEGED)
def test_the_privileged_suites_closures_are_operator_tier(cap):
    owners = (ROOT / ".github/CODEOWNERS").read_text()
    files = [
        surface._file_of(m, ROOT).relative_to(ROOT).as_posix()
        for m in surface.import_closure(surface.module_name(cap), ROOT)
    ]
    files.append(f"{surface.LOCK_DIR}/{cap}.json")
    assert [f for f in files if not allowlist_ratchet.human_tier(owners, f)] == []


# ------------------------------------------------ a patch on each older major


def _patches(tree: Tree, version: str) -> list[dict]:
    return tree.lock()["versions"][version]["patches"]


def test_a_code_change_during_an_overlap_is_a_patch_on_each_major(tree):
    _overlap(tree)
    tree.write("conformance/suites/fx.py", "from ._util import uniq\nFIX = 1\n")
    tree.modules["fx"].SUITE = _major_suite(overlap=True, version="2.0.1")
    surface.freeze("fx", tree.root, today="2027-01-02")
    assert [p["patch"] for p in _patches(tree, "1.0")] == [0, 1]
    assert _patches(tree, "1.0")[-1]["suite_digest"] == _patches(tree, "2.0")[-1]["suite_digest"]
    assert _check(tree) == []
    assert not surface.freeze("fx", tree.root, today="2027-01-03").changed
    doc = tree.lock()
    doc["versions"]["1.0"]["patches"].pop()  # recorded on the newest major only
    tree.save_lock(doc)
    _one(_check(tree), "since 1.0.0", "major 1 needs its patch record too")


def test_a_security_fix_during_an_overlap_is_recorded_on_the_older_major(tree):
    _overlap(tree)
    tree.write("conformance/suites/fx.py", "from ._util import uniq\nFIX = 1\n")
    suite = _major_suite(overlap=True, version="2.0.1")
    suite.check("fix", "a security fix", retroactive="token scope")(_refuse)
    tree.modules["fx"].SUITE = suite
    surface.freeze("fx", tree.root, today="2027-01-02")
    assert _patches(tree, "1.0")[-1]["retroactive"] == ["fix"]
    assert [c["id"] for c in _patches(tree, "1.0")[-1]["retroactive_checks"]] == ["fix"]
    assert _check(tree) == []


# ------------------------------------------------ since for types, constants and fields


def _data_contract(tree: Tree, *, grown: bool, required: bool = False) -> None:
    @dataclass
    class Info:
        key: str

    if grown:

        @dataclass
        class Info:
            key: str
            tier: str = ""

        if required:

            @dataclass
            class Info:
                key: str
                tier: str

        @dataclass
        class Extra:
            size: int = 0

        Extra.__module__ = PROTO
        tree.proto.Extra, tree.proto.LIMIT = Extra, 5
        tree.proto.__all__ = ["Store", "Info", "Extra", "LIMIT"]
    else:
        tree.proto.__all__ = ["Store", "Info"]
    Info.__module__ = PROTO
    tree.proto.Info = Info


def _freeze_data(tree: Tree) -> dict:
    _data_contract(tree, grown=False)
    for cap in ("fx", "fy"):
        surface.lock_path(cap, tree.root).unlink()
        surface.freeze(cap, tree.root, today="2026-12-20")
    return tree.lock()["versions"]["1.0"]["surface"]


_NEW = {"Extra": "1.1", "LIMIT": "1.1", "Info.tier": "1.1"}


def test_an_untagged_type_constant_or_field_is_named_with_the_way_to_tag_it(tree):
    _freeze_data(tree)
    _data_contract(tree, grown=True)
    problems = tree.check()
    for what, name in (("type", "Extra"), ("constant", "LIMIT"), ("field", "Info.tier")):
        _one(problems, f"{what} {name} is new", f'SINCE = {{"{name}": "X.Y"}}', "needs a MINOR")
    assert not any("type Info changed" in p for p in problems), problems


def test_a_tagged_type_constant_and_field_leave_the_frozen_version_as_it_was(tree):
    frozen = _freeze_data(tree)
    _data_contract(tree, grown=True)
    tree.proto.SINCE = dict(_NEW)
    for cap in ("fx", "fy"):
        tree.modules[cap].SUITE = _suite(cap, "1.1.0")
        surface.freeze(cap, tree.root, today="2026-12-21")
    assert tree.check() == []
    held = tree.lock()["versions"]
    assert json.dumps(held["1.0"]["surface"]) == json.dumps(frozen)
    new = held["1.1"]["surface"]
    assert [c["name"] for c in new["constants"]] == ["LIMIT"]
    types = {t["name"]: [f["name"] for f in t["fields"]] for t in new["types"]}
    assert types == {"Extra": ["size"], "Info": ["key", "tier"]}


def test_a_type_a_major_removes_is_not_in_it(tree):
    _data_contract(tree, grown=True)
    tree.proto.UNTIL = {"Extra": "2.0", "LIMIT": "2.0", "Info.tier": "2.0"}
    tree.modules["fx"].SUITE = _suite("fx", "2.0.0", base={"since": "2.0"}, checks=())
    new = surface.extract("fx", "2.0", tree.root)
    assert [t["name"] for t in new["types"]] == ["Info"]
    assert [f["name"] for f in new["types"][0]["fields"]] == ["key"]
    assert new["constants"] == []


@pytest.mark.parametrize(
    ("since", "required", "words"),
    [
        ({**_NEW, "Extar": "1.1"}, False, "name no member, type, constant or field: ['Extar']"),
        (_NEW, True, "a required field is a MAJOR"),
    ],
)
def test_a_tag_that_cannot_be_right_is_refused(tree, since, required, words):
    _freeze_data(tree)
    _data_contract(tree, grown=True, required=required)
    tree.proto.SINCE = dict(since)
    _one(tree.check(), "fx: cannot be checked", words)


# ------------------------------------------------ a mutant deleted by the same change


def _base_mutants(tree: Tree, live: str = "base") -> str:
    """A base whose ``fx`` has a mutant of the check ``live`` and one of a check ``old``."""
    tree.write(
        "conformance/suites/fx.py",
        "from types import SimpleNamespace as M\n"
        f'MUTANTS = {{"bad": M(fails="{live}"), "old-bad": M(fails="old")}}\n',
    )
    before = tree.commit()
    tree.write("conformance/suites/fx.py", "from ._util import uniq\n")
    return before


def _mutant(check_id: str) -> Mutant:
    return Mutant(lambda: "bad", check_id, "no control")


@pytest.mark.parametrize(
    ("now", "words"),
    [
        ({}, "was deleted"),
        ({"renamed": _mutant("base")}, "a renamed mutant is a deleted one and a new one"),
        ({"bad": _mutant("other")}, "now fails 'other' instead"),
    ],
)
def test_a_mutant_gone_while_its_check_is_live_is_refused(tree, now, words):
    before = _base_mutants(tree)
    tree.modules["fx"].MUTANTS = now
    problems = tree.check(before)
    _one(problems, "mutant 'bad'", "check 'base' is still live", words)
    assert not any("old-bad" in p for p in problems), problems
    assert not any("mutant" in p for p in tree.check())  # only a base can show it


def test_a_mutant_kept_or_gone_with_a_removed_major_passes(tree):
    before = _base_mutants(tree)
    tree.modules["fx"].MUTANTS = {"bad": _mutant("base")}
    assert not any("mutant" in p for p in tree.check(before))
    tree.modules["fx"].MUTANTS = {}
    tree.modules["fx"].SUITE = _suite(
        "fx", "2.0.0", checks=(), base={"until": "2.0"}, new={"since": "2.0"}
    )
    doc = tree.lock()
    doc["versions"]["1.0"]["status"] = "removed"  # nothing held runs the check now
    tree.save_lock(doc)
    assert not any("mutant" in p for p in tree.check(before))


# ------------------------------------------------ a check an older major still runs


def _old_mutant(tree: Tree) -> None:
    _overlap(tree)
    tree.modules["fx"].MUTANTS = {"bad": _mutant("old-only")}


def test_a_check_gutted_for_the_older_major_is_caught_by_its_mutant(tree):
    _old_mutant(tree)
    assert _check(tree) == []
    suite = tree.modules["fx"].SUITE
    suite._specs.pop("old-only")
    suite.check("old-only", "the old_only check", until="2.0")(lambda subject: None)
    _one(_check(tree), "mutant 'bad' survives check 'old-only' at 1.0")


def test_a_mutant_of_an_older_majors_check_may_not_be_deleted(tree):
    _overlap(tree)
    before = _base_mutants(tree, "old-only")
    tree.modules["fx"].MUTANTS = {}
    _one(_check(tree, before), "mutant 'bad' was deleted", "'old-only' is still live")


def test_a_mutant_of_an_older_majors_check_is_not_run_where_the_check_is_not(tree, monkeypatch):
    _old_mutant(tree)
    monkeypatch.setattr(runner, "load_module", lambda cap, root=None: tree.modules[cap])
    (run,) = runner.mutation_runs("fx", tree.root)
    assert run.detected, run.reason


# ------------------------------------------------ what would break a caller of the older minor


def _export(tree: Tree, **since: type | str) -> None:
    """The protocol module exports ``Store`` and these classes."""
    for name, cls in since.items():
        cls.__module__ = PROTO
        cls.__name__ = cls.__qualname__ = name
        setattr(tree.proto, name, cls)
    tree.proto.__all__ = ["Store", *since]


def _refused(tree: Tree, words: str) -> None:
    with pytest.raises(ConformError, match=words):
        surface.extract("fx", "1.0", tree.root)


def test_a_new_field_stands_last_or_is_keyword_only(tree):
    @dataclass
    class Before:
        tier: str = ""
        key: str = ""

    @dataclass
    class Last:
        key: str = ""
        tier: str = ""

    @dataclass
    class Named:
        tier: str = field(default="", kw_only=True)
        key: str = ""

    tree.proto.SINCE = {"Info.tier": "1.1"}
    _export(tree, Info=Before)
    _refused(tree, "put it last or make it kw_only")
    for cls in (Last, Named):
        _export(tree, Info=cls)
        (entry,) = surface.extract("fx", "1.0", tree.root)["types"]
        assert [f["name"] for f in entry["fields"]] == ["key"]
        assert "kw_only" not in entry


def test_a_new_exception_is_one_an_older_handler_catches(tree):
    class Old(Exception):
        pass

    class Loose(Exception):
        pass

    class Caught(Old):
        pass

    tree.proto.SINCE = {"New": "1.1"}
    _export(tree, Old=Old, New=Loose)
    _refused(tree, r"derive it from one of \['Old'\]")
    _export(tree, Old=Old, New=Caught)
    assert [t["name"] for t in surface.extract("fx", "1.0", tree.root)["types"]] == ["Old"]


def test_a_new_method_of_a_data_type_is_tagged_like_a_field(tree):
    @dataclass
    class Plain:
        key: str = ""

    @dataclass
    class Grown:
        key: str = ""

        def render(self) -> str:
            return self.key

    _export(tree, Info=Plain)
    frozen = surface.extract("fx", "1.0", tree.root)["types"]
    old = tree.lock()["versions"]["1.0"]["surface"]
    _export(tree, Info=Grown)
    now = surface.extract("fx", "1.0", tree.root)
    found = contract_check.changes({**old, "types": frozen}, {**old, "types": now["types"]}, "1.0")
    assert [b for b, _ in found] == ["MINOR"] and 'SINCE = {"Info.render": "X.Y"}' in found[0][1]
    tree.proto.SINCE = {"Info.render": "1.1"}
    assert surface.extract("fx", "1.0", tree.root)["types"] == frozen


def _type_change(tree: Tree, before: type, after: type) -> list[str]:
    old = tree.lock()["versions"]["1.0"]["surface"]
    types = []
    for cls in (before, after):
        _export(tree, Info=cls)
        types.append(surface.extract("fx", "1.0", tree.root)["types"])
    pair = [{**old, "types": x} for x in types]
    return [f"{bump} {what}" for bump, what in contract_check.changes(*pair, "1.0")]


def test_a_dataclass_that_becomes_keyword_only_is_a_major(tree):
    @dataclass
    class Plain:
        key: str = ""

    @dataclass(kw_only=True)
    class Named:
        key: str = ""

    _one(_type_change(tree, Plain, Named), "MAJOR type Info changed")


def test_an_exception_that_loses_or_gains_a_second_base_is_a_major(tree, monkeypatch):
    class One(ValueError):
        pass

    class Two(ValueError, KeyError):
        pass

    _one(_type_change(tree, One, Two), "MAJOR type Info changed")
    # one of the older locks, which hold the first base only
    monkeypatch.setitem(surface._UNRECORDED_BASES, f"{PROTO}.Info", ("KeyError",))
    _export(tree, Info=Two)
    assert "bases" not in surface.extract("fx", "1.0", tree.root)["types"][0]
    _export(tree, Info=One)
    assert surface.extract("fx", "1.0", tree.root)["types"][0]["bases"] == ["ValueError"]


def _port(tree: Tree, *inherited: str) -> None:
    """The module exports ``Port``, which inherits the attributes ``inherited``."""
    base = runtime_checkable(
        type(Protocol)("Base", (Protocol,), {"__annotations__": dict.fromkeys(inherited, "str")})
    )
    base.__module__ = PROTO

    @runtime_checkable
    class Port(base, Protocol):
        def export(self) -> None: ...

    _export(tree, Port=Port)


def _port_names(tree: Tree, version: str) -> list[str]:
    members = surface.extract("fx", version, tree.root)["members"]
    return [m["name"] for m in members if m["name"].startswith("Port.")]


@pytest.mark.parametrize("since", [{"Port.slot": "1.2"}, {}], ids=["retagged", "untagged"])
def test_an_unrecorded_inherited_attribute_keeps_the_version_it_counts_from(
    tree, monkeypatch, since
):
    monkeypatch.setitem(surface._UNRECORDED_ATTRIBUTES, f"{PROTO}.Port.slot", ("1.1", "str"))
    _port(tree, "slot")
    tree.proto.SINCE = {"Port.slot": "1.1"}
    assert _port_names(tree, "1.0") == ["Port.export"]  # as the older locks hold it
    tree.proto.SINCE = {**since, "Port.export": "1.2"}
    _refused(tree, "counts from 1.1")


def test_a_new_inherited_attribute_is_a_member_like_any_other(tree, monkeypatch):
    _port(tree)
    assert _port_names(tree, "1.0") == ["Port.export"]
    _port(tree, "label")
    assert _port_names(tree, "1.0") == ["Port.export", "Port.label"]  # the gate: a new member
    tree.proto.SINCE = {"Port.label": "1.1"}
    assert _port_names(tree, "1.0") == ["Port.export"]
    monkeypatch.setitem(surface._UNRECORDED_ATTRIBUTES, f"{PROTO}.Port.gone", ("1.0", "str"))
    _refused(tree, "Port.gone is gone")


# ------------------------------------------------ a base whose suites do not behave


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("import os\nos._exit(3)\n", "exit 3"),
        ("raise SystemExit(0)\n", "exit 0"),
        ("import time\ntime.sleep(60)\n", "not done after 2 s"),
    ],
)
def test_a_base_whose_suites_exit_or_hang_cannot_be_used(tree, monkeypatch, body, words):
    monkeypatch.setattr(contract_check, "MUTANTS_TIMEOUT", 2)
    tree.write("conformance/suites/fx.py", body)
    before = tree.commit()
    tree.write("conformance/suites/fx.py", "from ._util import uniq\n")
    with pytest.raises(contract_check.BaseError, match=words):
        tree.check(before)


def test_what_a_base_suite_prints_does_not_spoil_its_mutants(tree):
    tree.write(
        "conformance/suites/fx.py",
        "import atexit\nfrom types import SimpleNamespace as M\n"
        'atexit.register(print, "bye")\nprint("{")\nMUTANTS = {"bad": M(fails="base")}\n',
    )
    before = tree.commit()
    tree.write("conformance/suites/fx.py", "from ._util import uniq\n")
    _one(tree.check(before), "mutant 'bad' was deleted")


# ------------------------------------------------ a bump larger than needed


def test_a_minor_with_the_surface_of_the_one_before_is_reported_not_refused(tree):
    suite = Suite("fx", "a fixture", f"{PROTO}:Store", version="1.1.0")
    suite.check("base", "the base check", severity_since={"must": "1.1"})(lambda subject: None)
    tree.modules["fx"].SUITE = suite
    surface.lock_path("fx", tree.root).unlink()
    surface.freeze("fx", tree.root, today="2026-12-20")
    notes: list[str] = []
    found = contract_check.check(tree.root, capabilities=["fx", "fy"], today=TODAY, notes=notes)
    assert found == []
    assert len(notes) == 1 and "1.1 is a larger bump" in notes[0], notes
    assert "a patch would do" in notes[0]


@pytest.mark.parametrize(
    ("grow", "words"), [(False, "a patch would do"), (True, "a minor would do")]
)
def test_a_major_that_only_grew_is_reported(tree, grow, words):
    doc = tree.lock()
    doc["versions"]["2.0"] = json.loads(json.dumps(doc["versions"]["1.0"]))
    if grow:
        checks = doc["versions"]["2.0"]["surface"]["checks"]
        checks.append({**checks[0], "id": "more", "since": "2.0"})
    tree.save_lock(doc)
    notes = contract_check.oversize_notes("fx", tree.root, {"1.0"})
    assert len(notes) == 1 and words in notes[0], notes
    assert contract_check.oversize_notes("fx", tree.root, {"1.0", "2.0"}) == []


def test_a_bump_the_change_needs_is_not_reported(tree):
    _two_minors(tree, _refuse)
    assert contract_check.oversize_notes("fx", tree.root, None) == []


def _target(tree, binding: str) -> list[str]:
    tree.write("conformance/targets/t.yml", f"capabilities:\n  fx: {binding}\n")
    return tree.check()


def test_a_target_binding_without_versions_is_refused(tree):
    _one(_target(tree, "{adapter: a.b:make}"), "conformance/targets/t.yml", "no `versions`")


@pytest.mark.parametrize(
    "binding",
    [
        '{adapter: a.b:make, versions: ["1.0"]}',
        "{builtin: broken}",
        "{builtin: 'broken:some-mutant'}",
        "{builtin: fake}",
        "{fake: true}",
    ],
)
def test_a_claimed_or_built_in_binding_passes(tree, binding):
    assert _target(tree, binding) == []


def test_a_claim_of_a_version_the_lock_does_not_hold_is_refused(tree):
    _one(_target(tree, '{adapter: a.b:make, versions: ["1.1"]}'), "claims 1.1", "lock")


def test_a_module_slot_with_a_target_and_no_claim_is_refused(tree):
    tree.write("modules/m/module.yml", "provides:\n  slots:\n    fx: {conformance: {target: t}}\n")
    _one(tree.check(), "modules/m/module.yml", "no `contract_versions`")
