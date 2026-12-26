# SPDX-License-Identifier: Apache-2.0
"""ADR-0040 decision 1: a module's state class, its datasets' recovery entries and the counted
list of what is still owed (homelabnext.modules.rules.state_problems)."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import loader as ld
from homelabnext.modules import rules as mr

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import allowlist_ratchet as ar

LIFECYCLE = {
    "install": {"playbook": "playbooks/install.yml"},
    "backup": {"playbook": "playbooks/backup.yml"},
    "restore": {"playbook": "playbooks/restore.yml"},
}
ENTRY = {"engine": "sql", "method": "pg-dump", "schedule": "24h", "retain": 7, "rto": "4h",
         "rpo": "24h"}  # fmt: skip


def _module(state="private", datasets=None, lifecycle=LIFECYCLE) -> dict:
    if datasets is None:
        datasets = [{"id": "db", "kind": "database", "recovery": "db"}]
    return {
        "id": "demo",
        "state": state,
        "data": datasets,
        "lifecycle": lifecycle,
        "contributes": {"services": [{"file": "registry/services.yml"}]},
    }


def _check(doc, entries=("db",), **excused) -> list[str]:
    rows = {"services": {"demo": {"recovery": dict.fromkeys(entries, ENTRY)} if entries else {}}}
    return mr.state_problems(doc, Path("demo"), lambda _p: rows, **excused)


def _one(problems: list[str], *words: str) -> None:
    assert len(problems) == 1 and all(w in problems[0] for w in words), problems


def test_a_covered_private_module_passes() -> None:
    assert _check(_module()) == []


def test_none_and_git_declare_no_data() -> None:
    slot = [{"id": "t", "kind": "lake-table"}]
    for state in ("none", "git"):
        _one(_check(_module(state, slot), ()), "data.t", f"state {state}")
        assert _check(_module(state, []), ()) == []


def test_platform_keeps_nothing_on_its_host() -> None:
    for kind in ("files", "database", "state"):
        _one(_check(_module("platform", [{"id": "d", "kind": kind}]), ()), "platform", kind)
    assert _check(_module("platform", [{"id": "t", "kind": "lake-table"}]), ()) == []


def test_private_needs_a_host_dataset() -> None:
    for datasets in ([], [{"id": "t", "kind": "lake-table"}]):
        _one(_check(_module(datasets=datasets), ()), "private without")


def test_a_private_dataset_needs_a_recovery_entry() -> None:
    two = [{"id": "db", "kind": "database", "recovery": "db"}, {"id": "up", "kind": "files"}]
    _one(_check(_module(datasets=two)), "data.up.recovery", "no recovery entry covers")


def test_a_dataset_names_an_entry_the_row_has() -> None:
    doc = _module(datasets=[{"id": "db", "kind": "database", "recovery": "other"}])
    got = _check(doc)
    assert any("no registry row of the module has a recovery entry 'other'" in p for p in got), got


def test_an_entry_covers_a_dataset() -> None:
    _one(_check(_module(), ("db", "spare")), "recovery.spare", "covers no dataset")
    _one(_check(_module("git", []), ("db",)), "recovery.db", "covers no dataset")


def test_only_a_host_dataset_names_an_entry() -> None:
    doc = _module("platform", [{"id": "t", "kind": "lake-table", "recovery": "db"}])
    got = _check(doc)
    assert any("only a dataset on the module's own host" in p for p in got), got


def test_rebuild_needs_both_view_fields() -> None:
    view = {"id": "v", "kind": "database", "recovery": "rebuild"}
    full = {"view_of": "table:ocsf.alert", "rebuild_from": "table:ocsf.alert"}
    for extra in ({}, {"view_of": full["view_of"]}, {"rebuild_from": full["rebuild_from"]}):
        _one(_check(_module(datasets=[view | extra]), ()), "view_of and rebuild_from")
    assert _check(_module(datasets=[view | full]), ()) == []


def test_private_names_backup_and_restore_playbooks() -> None:
    for step in ("backup", "restore"):
        rest = {k: v for k, v in LIFECYCLE.items() if k != step}
        _one(_check(_module(lifecycle=rest)), f"lifecycle.{step}")


def test_the_list_excuses_what_it_names_and_nothing_else() -> None:
    doc = _module(datasets=[{"id": "up", "kind": "files"}], lifecycle={})
    assert _check(doc, (), uncovered={"up"}, unhooked={"backup", "restore"}) == []
    assert len(_check(doc, (), uncovered={"other"}, unhooked={"backup"})) == 3


def test_an_undeclared_entry_excuses_only_the_missing_dataset() -> None:
    bare = _module(datasets=[])
    assert _check(bare, (), undeclared=True) == []
    _one(_check(_module(datasets=[], lifecycle={"backup": {}}), (), undeclared=True), "restore")
    _one(_check(bare, ("db",), undeclared=True), "recovery.db", "covers no dataset")


def test_an_undeclared_entry_is_refused_once_a_host_dataset_is_declared() -> None:
    _one(_check(_module(), undeclared=True), "undeclared entry excuses nothing")
    for state in ("none", "git", "platform"):
        _one(_check(_module(state, []), (), undeclared=True), "undeclared entry excuses nothing")


def test_an_entry_that_excuses_nothing_is_refused() -> None:
    _one(_check(_module(), uncovered={"db"}), "'db' excuses nothing")
    _one(_check(_module(), unhooked={"backup"}), "lifecycle.backup excuses nothing")


def test_every_module_of_the_tree_passes_and_the_list_names_no_stranger() -> None:
    allowed = ld._module_state_allowed(ROOT)
    tree, found = ld.discover(public=ROOT / "modules")
    assert found == [] and set(allowed) <= set(tree.mods)
    load = ld.module_reader(tree)
    for mid, doc in tree.mods.items():
        assert mr.state_problems(doc, tree.dirs[mid], load, *allowed.get(mid, ())[:3]) == [], mid


def _checked(public=ROOT / "modules", overlay=None) -> tuple[list[str], list[str]]:
    tree, _ = ld.discover(public=public, overlay=overlay)
    slots = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
    report = ld.check(tree, slots=slots, roles={}, in_tree_roots=(public,))
    return [str(p) for p in report.problems], report.notes


def _state(problems: list[str]) -> list[str]:
    marks = ("recovery", "lifecycle.", "state:", "module_state.allow", "undeclared")
    return [p for p in problems if any(m in p for m in marks)]


def _tree(tmp_path: Path, listed: str | None) -> Path:
    """A second tree holding one private module, with ``listed`` as its list's entries."""
    shutil.copytree(ROOT / "modules" / "gateway", tmp_path / "modules" / "gateway")
    if listed is not None:
        (tmp_path / "tools").mkdir()
        (tmp_path / ld.MODULE_STATE_ALLOW).write_text(f"allow: {listed}\n")
    return tmp_path / "modules"


GATEWAY = (
    "[{module: gateway, dataset: usage, reason: r}, "
    "{module: gateway, lifecycle: [backup, restore], reason: r}]"
)


def _overlay(tmp_path: Path) -> Path:
    """An overlay with a listed module's copy and a list of its own, neither of which counts."""
    over = tmp_path / "overlay"
    shutil.copytree(ROOT / "modules" / "gateway", over / "lab" / "modules" / "gateway")
    for base in (over, over / "lab"):
        (base / "tools").mkdir()
        (base / ld.MODULE_STATE_ALLOW).write_text(f"allow: {GATEWAY}\n")
    return over


@pytest.mark.parametrize("installed", [False, True])
def test_the_checked_tree_s_list_counts_wherever_hnx_is_installed(monkeypatch, installed) -> None:
    listed = _checked()
    if installed:
        monkeypatch.setattr(ld.paths, "checkout_root", lambda: None)
    problems, notes = _checked()
    assert _state(problems) == [] and notes == listed[1]
    assert any(ld.MODULE_STATE_ALLOW in n for n in notes), notes


@pytest.mark.parametrize("installed", [False, True])
def test_an_overlay_module_of_a_listed_id_is_not_excused(tmp_path, monkeypatch, installed) -> None:
    if installed:
        monkeypatch.setattr(ld.paths, "checkout_root", lambda: None)
    got, _ = _checked(tmp_path / "no-public", _overlay(tmp_path))
    assert any("data.usage.recovery: no recovery entry covers" in p for p in got), got


def test_a_second_tree_is_judged_by_its_own_list(tmp_path) -> None:
    assert _state(_checked(_tree(tmp_path / "a", GATEWAY))[0]) == []
    got = _state(_checked(_tree(tmp_path / "b", "[]"))[0])
    assert any("data.usage.recovery: no recovery entry covers" in p for p in got), got


def test_a_public_tree_without_its_list_is_one_problem(tmp_path) -> None:
    got = _state(_checked(_tree(tmp_path, None))[0])
    _one(got, "the public tree has no tools/module_state.allow.yml")


@pytest.mark.parametrize(
    "entry",
    [
        "{module: m, reason: r}",
        "{module: m, dataset: d}",
        "{module: m, dataset: d, undeclared: u, reason: r}",
        "{module: m, undeclared: '', reason: r}",
        "{module: m, lifecycle: [], reason: r}",
        "{module: m, lifecycle: backup, reason: r}",
        "{module: m, lifecycle: [upgrade], reason: r}",
        "{module: m, mount: '', reason: r}",
        "{module: m, mount: /x, dataset: d, reason: r}",
    ],
)
def test_a_broken_list_entry_is_refused(tmp_path, entry) -> None:
    (tmp_path / "tools").mkdir()
    (tmp_path / ld.MODULE_STATE_ALLOW).write_text(f"allow: [{entry}]\n")
    with pytest.raises(ld.LoaderError):
        ld._module_state_allowed(tmp_path)


def test_the_ratchet_refuses_a_grown_list(tmp_path) -> None:
    for rel in ("tools/module_state.allow.yml", "tools/allowlist_counts.yml"):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    name = "module-state-allow"
    reviewed = ar.load_counts(tmp_path / ar.COUNTS)[0][name]
    assert len(ar.ENTRY_LISTS[name](tmp_path)) == reviewed
    doc = yaml.safe_load((tmp_path / "tools/module_state.allow.yml").read_text())
    doc["allow"].append({"module": "new-module", "dataset": "db", "reason": "planted"})
    (tmp_path / "tools/module_state.allow.yml").write_text(yaml.safe_dump(doc))
    counts, sums = ar.load_counts(tmp_path / ar.COUNTS)
    have = {**counts, name: len(ar.ENTRY_LISTS[name](tmp_path))}
    problems = ar.compare(have, counts, sums, sums)
    assert any(p.startswith(f"{name}: {reviewed + 1} entries") for p in problems), problems
