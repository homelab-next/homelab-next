# SPDX-License-Identifier: Apache-2.0
"""ADR-0041 step 3, first half: the import-closure digest, the surface and the lock."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Protocol, runtime_checkable

import pytest

from homelabnext.conform import Suite, surface
from homelabnext.conform.cli import main
from homelabnext.conform.registry import ConformError, find_root, names, schema_problems
from homelabnext.conform.surface import closure_digest, extract, freeze, import_closure
from homelabnext.conform.versions import minors

ROOT = find_root(None)
PROTO_MODULE = "conformance_fixture_lock_protocol"
SCHEMAS = ROOT / "schemas" / "conform"


# ------------------------------------------------------------------------------- a fixture tree
def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp_path


_BASE = {
    "conformance/suites/_util.py": '"""helpers"""\n\ndef uniq(x):\n    """doc"""\n    return x\n',
    "conformance/suites/alpha.py": (
        '"""alpha"""\nfrom ._util import uniq\nfrom conformance.fakes import store\n'
        "def check(s):\n    return uniq(s)\n"
    ),
    "conformance/suites/beta.py": '"""beta"""\nfrom ._util import uniq\n\nX = uniq(1)\n',
    "conformance/fakes/store.py": '"""store"""\nimport os\nfrom homelabnext.conform.core import Suite\n',
    "conformance/suites/lonely.py": "Y = 1\n",
}


def test_the_closure_follows_relative_and_absolute_imports_but_not_the_harness(tmp_path):
    root = _tree(tmp_path, {**_BASE, "homelabnext/conform/core.py": "Suite = 1\n"})
    assert import_closure("conformance.suites.alpha", root) == [
        "conformance.fakes.store",
        "conformance.suites",
        "conformance.suites._util",
        "conformance.suites.alpha",
    ] or import_closure("conformance.suites.alpha", root) == [
        "conformance.fakes.store",
        "conformance.suites._util",
        "conformance.suites.alpha",
    ]
    assert not any(
        m.startswith("homelabnext.conform") for m in import_closure("conformance.fakes.store", root)
    )
    assert import_closure("conformance.suites.lonely", root) == ["conformance.suites.lonely"]


def test_a_package_init_is_part_of_the_closure(tmp_path):
    root = _tree(
        tmp_path,
        {
            "pkg/__init__.py": "from . import leaf\n",
            "pkg/leaf.py": "Z = 1\n",
            "pkg/user.py": "from pkg import leaf\n",
        },
    )
    assert import_closure("pkg.user", root) == ["pkg", "pkg.leaf", "pkg.user"]


def test_a_docstring_or_comment_edit_keeps_the_digest_and_a_body_edit_changes_it(tmp_path):
    root = _tree(tmp_path, _BASE)
    before = closure_digest("conformance.suites.alpha", root)
    assert before and len(before) == 64
    util = root / "conformance/suites/_util.py"
    util.write_text(
        '"""helpers, reworded"""\n# a comment\ndef uniq(x):\n    """another doc"""\n    return x\n'
    )
    assert closure_digest("conformance.suites.alpha", root) == before
    util.write_text('"""helpers"""\n\ndef uniq(x):\n    return x + 0\n')
    assert closure_digest("conformance.suites.alpha", root) != before


def test_an_edit_to_a_shared_helper_changes_every_importing_suite_and_no_other(tmp_path):
    root = _tree(tmp_path, _BASE)
    mods = ["conformance.suites.alpha", "conformance.suites.beta", "conformance.suites.lonely"]
    before = {m: closure_digest(m, root) for m in mods}
    (root / "conformance/suites/_util.py").write_text("def uniq(x):\n    return [x]\n")
    after = {m: closure_digest(m, root) for m in mods}
    assert after["conformance.suites.alpha"] != before["conformance.suites.alpha"]
    assert after["conformance.suites.beta"] != before["conformance.suites.beta"]
    assert after["conformance.suites.lonely"] == before["conformance.suites.lonely"]


_LIBRARY = {
    "conformance/suites/_util.py": "from homelabnext.direct import thing\n",
    "conformance/suites/alpha.py": "from ._util import thing\n",
    "conformance/suites/beta.py": "from . import _util\n",
    "conformance/suites/lonely.py": "Y = 1\n",
    "homelabnext/__init__.py": "from homelabnext import unrelated\n",
    "homelabnext/direct.py": "from homelabnext import deep\nthing = deep\n",
    "homelabnext/deep.py": "D = 1\n",
    "homelabnext/unrelated.py": "U = 1\n",
}
_MODS = ["conformance.suites.alpha", "conformance.suites.beta", "conformance.suites.lonely"]


def test_a_library_module_counts_when_imported_directly_and_is_not_followed(tmp_path):
    root = _tree(tmp_path, _LIBRARY)
    closure = import_closure("conformance.suites.alpha", root)
    assert [m for m in closure if m.startswith("homelabnext")] == [
        "homelabnext",
        "homelabnext.direct",
    ]


@pytest.mark.parametrize(
    "edited, changed",
    [
        ("homelabnext/deep.py", []),  # reached only through another library module
        ("homelabnext/unrelated.py", []),  # imported by the package's __init__
        ("homelabnext/direct.py", ["alpha", "beta"]),
        ("conformance/suites/_util.py", ["alpha", "beta"]),
    ],
)
def test_which_edit_changes_which_digest(tmp_path, edited, changed):
    root = _tree(tmp_path, _LIBRARY)
    before = {m: closure_digest(m, root) for m in _MODS}
    path = root / edited
    path.write_text(path.read_text() + "PLANTED = 1\n")
    assert [m.rpartition(".")[2] for m in _MODS if closure_digest(m, root) != before[m]] == changed


@pytest.mark.parametrize("cap", names(True))
def test_the_protocol_a_suite_names_is_in_its_closure(cap):
    protocol = surface.load_module(cap, ROOT).SUITE.protocol.partition(":")[0]
    assert protocol in import_closure(surface.module_name(cap), ROOT)


def test_a_protocol_named_only_as_a_string_changes_the_digest(tmp_path):
    root = _tree(
        tmp_path,
        {
            "conformance/suites/alpha.py": "SUITE = Suite('a', 'b', 'conformance.p:Store')\n",
            "conformance/p.py": "X = 1\n",
        },
    )
    before = closure_digest("conformance.suites.alpha", root)
    (root / "conformance/p.py").write_text("X = 2\n")
    assert closure_digest("conformance.suites.alpha", root) != before


def test_a_module_that_is_not_a_file_has_no_digest(tmp_path):
    assert closure_digest("conformance.suites.missing", _tree(tmp_path, _BASE)) is None


# ------------------------------------------------------------------------- freezing a fixture
@runtime_checkable
class Store(Protocol):
    def put(self, key: str) -> None: ...


def _store_with_delete():  # the protocol once a member arrives at 1.1 (same name, same module)
    @runtime_checkable
    class Store(Protocol):
        def put(self, key: str) -> None: ...
        def delete(self, key: str) -> None: ...

    Store.__module__ = PROTO_MODULE
    return Store


Store.__module__ = PROTO_MODULE


@pytest.fixture
def fixture_tree(tmp_path, monkeypatch):
    root = _tree(tmp_path, {"conformance/suites/fx.py": '"""fx"""\nVALUE = 1\n'})
    proto = types.ModuleType(PROTO_MODULE)
    proto.Store = Store
    proto.__all__ = ["Store"]
    proto.SINCE = {}
    monkeypatch.setitem(sys.modules, PROTO_MODULE, proto)
    state = {"suite": _suite("1.0.0"), "proto": proto}
    monkeypatch.setattr(
        surface, "load_module", lambda cap, root=None: types.SimpleNamespace(SUITE=state["suite"])
    )
    monkeypatch.setattr(surface, "module_name", lambda cap: "conformance.suites.fx")
    return root, state


def _suite(version: str, *, with_new: bool = False) -> Suite:
    s = Suite("fx", "a fixture", f"{PROTO_MODULE}:Store", version=version)
    s.check("base", "present at every minor", requires=["feat"])(lambda subject: None)
    if with_new:
        s.check("added", "arrives at 1.1", since="1.1")(lambda subject: None)
    return s


def test_freeze_writes_a_valid_lock_and_is_deterministic(fixture_tree):
    root, _ = fixture_tree
    first = freeze("fx", root, today="2026-12-20")
    assert first.changed
    lock = json.loads(first.path.read_text())
    assert schema_problems(lock, "contract_versions") == []
    entry = lock["versions"]["1.0"]
    assert entry["status"] == "live" and [p["patch"] for p in entry["patches"]] == [0]
    assert entry["surface"]["features"] == ["feat"]
    assert [m["name"] for m in entry["surface"]["members"]] == ["Store.put"]
    text = first.path.read_text()
    second = freeze("fx", root, today="2027-01-01")
    assert not second.changed and first.path.read_text() == text
    assert extract("fx", "1.0", root) == extract("fx", "1.0", root)


def test_a_code_change_needs_a_new_patch_number_and_adds_one_record(fixture_tree):
    root, state = fixture_tree
    freeze("fx", root, today="2026-12-20")
    (root / "conformance/suites/fx.py").write_text("VALUE = 2\n")
    with pytest.raises(ConformError, match=r"raise Suite\.version"):
        freeze("fx", root, today="2026-12-21")
    state["suite"] = _suite("1.0.1")
    res = freeze("fx", root, today="2026-12-21")
    patches = json.loads(res.path.read_text())["versions"]["1.0"]["patches"]
    assert [(p["patch"], p["date"]) for p in patches] == [(0, "2026-12-20"), (1, "2026-12-21")]
    assert patches[0]["suite_digest"] != patches[1]["suite_digest"]
    (root / "conformance/suites/fx.py").write_text('"""now documented"""\nVALUE = 2\n')
    assert not freeze("fx", root, today="2026-12-22").changed  # documentation is not a patch


def test_a_patch_number_with_no_change_is_refused(fixture_tree):
    root, state = fixture_tree
    freeze("fx", root, today="2026-12-20")
    state["suite"] = _suite("1.0.3")
    with pytest.raises(ConformError, match="nothing changed"):
        freeze("fx", root, today="2026-12-21")


def test_a_changed_surface_is_never_written_over_an_entry(fixture_tree):
    root, state = fixture_tree
    freeze("fx", root, today="2026-12-20")
    state["suite"].check("sneaky", "a new check at 1.0")(lambda subject: None)
    with pytest.raises(ConformError, match="differs from its lock entry"):
        freeze("fx", root, today="2026-12-21")


def test_a_new_minor_is_a_new_entry_and_the_old_one_is_left_alone(fixture_tree):
    root, state = fixture_tree
    freeze("fx", root, today="2026-12-20")
    old = json.loads(surface.lock_path("fx", root).read_text())["versions"]["1.0"]
    state["proto"].Store = _store_with_delete()
    state["proto"].SINCE = {"Store.delete": "1.1"}
    state["suite"] = _suite("1.1.0", with_new=True)
    res = freeze("fx", root, today="2026-12-21")
    lock = json.loads(res.path.read_text())
    assert sorted(lock["versions"]) == ["1.0", "1.1"]
    assert lock["versions"]["1.0"] == old
    ids = [c["id"] for c in lock["versions"]["1.1"]["surface"]["checks"]]
    assert ids == ["added", "base"]
    members = {
        v: [m["name"] for m in lock["versions"][v]["surface"]["members"]] for v in lock["versions"]
    }
    assert members == {"1.0": ["Store.put"], "1.1": ["Store.delete", "Store.put"]}


# ---------------------------------------------------------------- an unknown version exits 2
def _removed_lock(tmp_path: Path, status: str) -> Path:
    real = json.loads((ROOT / "conformance/versions/secrets.json").read_text())
    real["versions"]["1.0"]["status"] = status
    p = tmp_path / "secrets.json"
    p.write_text(json.dumps(real))
    return p


def test_a_version_the_lock_does_not_hold_is_refused(tmp_path):
    with pytest.raises(ValueError, match="not in the lock"):
        surface.check_version("secrets", "1.7", ROOT)
    surface.check_version("secrets", "1.0", ROOT)
    surface.check_version("not-locked-anywhere", "9.9", tmp_path)  # no lock, no opinion


def test_a_removed_version_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        surface, "lock_path", lambda cap, root=None: _removed_lock(tmp_path, "removed")
    )
    assert main(["run", "secrets", "--contract-version", "1.0"]) == 2
    assert "removed" in capsys.readouterr().err


def test_a_deprecated_version_still_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(
        surface, "lock_path", lambda cap, root=None: _removed_lock(tmp_path, "deprecated")
    )
    assert main(["run", "secrets", "--contract-version", "1.0"]) == 0


# --------------------------------------------------------------------------------- the real lock
@pytest.mark.parametrize("cap", names(True))
def test_every_suite_has_a_lock_in_step_with_its_version(cap):
    lock = surface.load_lock(cap, ROOT)
    assert lock is not None, (
        f"conformance/versions/{cap}.json is missing: hnx conform versions freeze {cap}"
    )
    suite = surface.load_module(cap, ROOT).SUITE
    assert list(lock["versions"]) == minors(suite)
    for minor, entry in lock["versions"].items():
        assert entry["status"] == "live"
        assert [p["patch"] for p in entry["patches"]] == list(range(len(entry["patches"])))
        assert entry["surface"] == extract(cap, minor, ROOT)
    newest, entry = list(lock["versions"].items())[-1]
    assert f"{newest}.{entry['patches'][-1]['patch']}" == suite.version


def test_there_is_one_lock_file_per_capability_and_no_other():
    held = sorted(p.stem for p in (ROOT / "conformance/versions").glob("*.json"))
    assert held == sorted(names(True))


def test_the_closure_digest_is_the_run_and_report_digest():
    from homelabnext.conform.runner import run_capability, suite_digest

    run = run_capability("secrets", "fake")
    assert (
        run.suite_digest == suite_digest("secrets") == closure_digest("conformance.suites.secrets")
    )
    assert "conformance.suites._util" in import_closure("conformance.suites.secrets")


def test_versions_list_and_freeze_commands(capsys, tmp_path):
    assert main(["versions", "list", "secrets", "--json"]) == 0
    row = json.loads(capsys.readouterr().out)["capabilities"][0]
    assert row["in_step"] and row["versions"] == [
        {"version": v, "status": "live", "patch": patch} for v, patch in (("1.0", 0), ("1.1", 0))
    ]
    assert main(["versions", "freeze"]) == 2  # neither a capability nor --all
    assert main(["versions", "freeze", "secrets"]) == 0
    assert "unchanged" in capsys.readouterr().out


# ------------------------------------------------------------------------------ the schema
def test_the_schema_examples_validate_and_the_negatives_are_refused():
    good = sorted((SCHEMAS / "examples").glob("contract_versions.*.json"))
    bad = sorted((SCHEMAS / "negative").glob("contract_versions.*.json"))
    assert len(good) >= 2 and len(bad) >= 5
    for p in good:
        assert schema_problems(json.loads(p.read_text()), "contract_versions") == [], p.name
    for p in bad:
        assert schema_problems(json.loads(p.read_text()), "contract_versions"), p.name
