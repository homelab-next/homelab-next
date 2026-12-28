# SPDX-License-Identifier: Apache-2.0
"""``hnx modules replace`` steps 1 to 5 (ADR-0040 plan step 14) on fakes, over the example
object-store swap."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from homelabnext.conform import cli as conform_cli
from homelabnext.conform import surface
from homelabnext.conform.runner import run_capability
from homelabnext.modules import cli, replace, replace_migrate

ROOT = Path(__file__).resolve().parents[2]
FROM, TO = "example-object-store", "other-object-store"
DATASET = "external-collector.samples"
DATASETS = ("external-collector.report", DATASET)
REPORT = f"{FROM}--{TO}.object-store.samples.json"
NOW = dt.datetime(2026, 1, 15, 10, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _import_path(monkeypatch):
    """The suites' registry puts the repository it is given first on the import path; left there, a
    later test of the same worker found this file's copies of ``homelabnext`` (#1536)."""
    monkeypatch.setattr(sys, "path", list(sys.path))


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def _role(examples: Path, module: str, *hooks: str, named: bool = False) -> None:
    role = examples / module / "roles" / module.replace("-", "_")
    (role / "tasks").mkdir(parents=True, exist_ok=True)
    for hook in ("main", *hooks):
        (role / "tasks" / f"{hook}.yml").write_text("[]\n")
    if named:  # the role says it can be installed under another instance name
        (role / "meta").mkdir(exist_ok=True)
        spec = {"argument_specs": {"main": {"options": {"hnx_instance": {"type": "str"}}}}}
        (role / "meta" / "argument_specs.yml").write_text(yaml.safe_dump(spec))


class Lab:
    """A repository holding the example modules, and a site that selects FROM for ``samples``."""

    def __init__(
        self, tmp: Path, *, change=None, import_hook: bool = True, named: bool = True
    ) -> None:
        self.tmp = tmp
        self.root = tmp / "repo"
        self.examples = self.root / "examples" / "modules"
        shutil.copytree(ROOT / "examples" / "modules", self.examples)
        shutil.copytree(
            ROOT / "conformance",
            self.root / "conformance",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        # the suite's digest covers what it imports from the package too
        for name in surface.import_closure("conformance.suites.object_store", ROOT):
            source = surface._file_of(name, ROOT)
            copy = self.root / source.relative_to(ROOT)
            if not copy.exists():
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, copy)
        _role(self.examples, FROM, "export")
        _role(self.examples, TO, "export", *(["import"] if import_hook else []), named=named)
        self.site = self.root / "site.yml"
        self.doc = yaml.safe_load((self.examples / "sites/small-lab.yml").read_text())
        #: every tree a test fetches lies under tmp
        self.doc["export_destinations"] = [{"path": str(tmp), "ceiling": "red", "why": "tests"}]
        if change:
            change(self)
        self.site.write_text(yaml.safe_dump(self.doc))
        _git(self.root, "init", "-q")
        self.commit("base")
        self.record = tmp / "state" / "swap.json"
        self.ran: list[list[str]] = []
        self.books: list[list[dict]] = []
        self.overlay: Path | None = None

    def commit(self, why: str) -> None:
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-qm", why)
        self.base = _git(self.root, "rev-parse", "HEAD")

    def module(self, mid: str, edit) -> None:
        path = self.examples / mid / "module.yml"
        doc = yaml.safe_load(path.read_text())
        edit(doc)
        path.write_text(yaml.safe_dump(doc))

    def run(self, argv: list[str], timeout: int) -> tuple[int, str]:
        self.ran.append(argv)
        if "--list-hosts" in argv:
            return 0, "  play #1\n    hosts (1):\n"
        self.books.append(json.loads(Path(argv[-1]).read_text()))
        return 0, ""

    def playbooks(self) -> list[str]:
        return [Path(a[-1]).name for a in self.ran if "--list-hosts" not in a]

    def go(self, *extra: str, run: bool = True, pair: tuple[str, str] = (FROM, TO)) -> int:
        argv = ["replace", *pair, "--root", str(self.root), "--examples", "--base", self.base]
        argv += ["--site", str(self.site), "--inventory", str(self.tmp / "inventory.yml")]
        if run:
            argv += ["--run", "--record", str(self.record)]
        if self.overlay:
            argv += ["--overlay", str(self.overlay)]
        args = cli._parser().parse_args([*argv, *extra])
        return replace.main(args, run=self.run, now=NOW)

    def swap(self) -> dict:
        return json.loads(self.record.read_text())

    def report(self, *, edit=None, version: str = "1.0") -> str:  # what both modules claim
        got = run_capability("object-store", "fake", self.root, contract_version=version).to_dict()
        got["provenance"]["adapter"] = "homelabnext.conform.adapters.s3:make_object_store"
        got["target"] = TO  # the target file's name; the report's own "target" is its path
        doc = {"target": str(self.examples / TO / "conformance/target.yml"), "runs": [got]}
        if edit:
            edit(doc)
        path = self.tmp / "conform.json"
        path.write_text(json.dumps(doc))
        return str(path)

    def tree(self, name: str, files: dict[str, str] | None = None) -> str:
        path = self.tmp / name
        path.mkdir(exist_ok=True)
        for rel, text in (files or {"a.bin": "alpha", "b.bin": "bravo"}).items():
            (path / rel).write_text(text)
        return str(path)

    def fetched(self, flag: str, name: str) -> list[str]:
        """``flag`` for every dataset that moves, a tree of its own each."""
        return [x for d in DATASETS for x in (flag, f"{d}={self.tree(f'{name}-{d}')}")]

    def imported(self) -> list[str]:
        """Run up to TO's re-export being awaited: what was passed."""
        given = ["--report", self.report(), *self.fetched("--export", "export")]
        assert self.go(*given) == 1
        return given

    def migrated(self) -> list[str]:
        """Every argument up to the migration having held: the re-export is fetched after the
        import ran."""
        return self.imported() + self.fetched("--reexport", "back")

    def evidence(self, *, commit: bool = True, **change) -> None:
        where = self.root / "examples" / "compare"
        where.mkdir(exist_ok=True)
        declared = {"slot": "object-store", "equivalence": "exact"}
        declared["corpus"] = [{"id": "one", "input": "head a.bin"}]
        raw = json.dumps(declared).encode()
        (where / "object-store.json").write_bytes(raw)
        report = {"slot": "object-store", "instance": "samples", "from": FROM, "to": TO}
        report["corpus_sha256"] = hashlib.sha256(raw).hexdigest()
        report["export_manifest_sha256"] = self.swap()["migration"]["export_manifest_sha256"]
        report["answers"] = {"from": {"one": "same"}, "to": {"one": "same"}}
        (where / REPORT).write_text(json.dumps(report | change))
        if commit:
            self.commit("evidence")


def _snapshot(top: Path) -> dict:
    return {
        str(p): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
        for p in sorted(top.rglob("*"))
    }


def test_the_plan_changes_nothing_and_says_what_would_happen(tmp_path, capsys):
    lab = Lab(tmp_path)
    services = lab.root / "services.yml"
    services.write_text("services: {}\n")
    lab.commit("registry")
    before = _snapshot(tmp_path)
    assert lab.go(run=False) == 0
    out = capsys.readouterr().out
    assert "slot instances: object-store/samples" in out
    assert "dependant external-collector (requires object-store): holds" in out
    assert f"datasets that move: {', '.join(DATASETS)}" in out
    assert "secret:other-object-store/admin-token" in out
    assert lab.go("--abandon", "--services", str(services), run=False) == 0
    assert _snapshot(tmp_path) == before
    assert not lab.ran


def test_the_steps_run_in_order_and_an_interrupted_run_goes_on(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go() == 1
    assert "waiting for conformance" in capsys.readouterr().err
    assert lab.playbooks() == ["swap.shadow.yml"]
    assert lab.go("--report", lab.report()) == 1
    assert f"waiting for the export of {', '.join(DATASETS)}" in capsys.readouterr().err
    assert lab.go(*lab.fetched("--export", "export")) == 1
    assert f"waiting for {TO}'s export" in capsys.readouterr().err
    assert lab.go(*lab.fetched("--reexport", "back")) == 1
    assert "read from the base" in capsys.readouterr().err
    swap = lab.swap()
    assert swap["route"]["selection_diff"] == [
        {"slot": "object-store", "instance": "samples", "from": FROM, "to": TO}
    ]
    assert swap["migration"]["boundary"] == {
        "min": f"{DATASETS[0]}/a.bin",
        "max": f"{DATASET}/b.bin",
        "count": 4,
    }
    lab.evidence()
    assert lab.go() == 0
    assert "nothing was switched" in capsys.readouterr().out
    assert lab.playbooks() == [
        "swap.shadow.yml",
        "swap.export.yml",
        "swap.import.yml",
        "swap.reexport.yml",
    ]
    imported = lab.books[2][0]
    assert imported["hosts"] == "mod_other_object_store_store"
    assert imported["vars"]["hnx_import_path"] == str(tmp_path / f"export-{DATASETS[0]}")
    assert json.loads(lab.record.with_name("swap.state.json").read_text())["mark"] == (
        "2026-01-15T10:00:00Z"
    )
    assert yaml.safe_load(lab.site.read_text()) == lab.doc  # nothing was switched


def test_the_shadow_has_no_consumer_and_no_public_route(tmp_path):
    def public(lab):
        path = lab.examples / TO / "registry/services.yml"
        rows = yaml.safe_load(path.read_text())
        rows["services"]["object-store"]["public_hostname"] = "blobs.example.com"
        path.write_text(yaml.safe_dump(rows))

    lab = Lab(tmp_path, change=public)
    assert lab.go() == 1
    shown = json.loads(lab.record.with_name("swap.shadow.json").read_text())
    assert shown["label"] == f"hnx:{TO}" and shown["consumers"] == []
    assert list(shown["services"]) == ["samples-shadow"]
    assert "public_hostname" not in shown["services"]["samples-shadow"]
    nft = lab.record.with_name("swap.shadow.egress.data.nft").read_text()
    assert "other_object_store" in nft and "external_collector" not in nft
    assert [p["hosts"] for p in lab.books[0]] == ["mod_other_object_store_store"]


@pytest.mark.parametrize(
    "key,value",
    [("public_routes", {TO: ["object-store"]}), ("internet_facing", {TO: ["store"]})],
)
def test_a_shadow_is_refused_a_grant_that_exposes_it(tmp_path, capsys, key, value):
    lab = Lab(tmp_path, change=lambda x: x.doc["grants"].__setitem__(key, value))
    assert lab.go() == 1
    assert f"grants.{key} names {TO}" in capsys.readouterr().err
    assert not lab.ran


def _idp(extra: str | None = None):
    def change(lab: Lab) -> None:
        for mid in ("idp-old", "idp-new"):
            doc = yaml.safe_load((lab.examples / FROM / "module.yml").read_text())
            doc["id"] = mid
            doc["provides"] = {"slots": {"idp": doc["provides"]["slots"]["object-store"]}}
            us = mid.replace("-", "_")
            doc["credentials"] = []
            doc["contributes"] = {"roles": [{"file": f"roles/{us}"}]}
            doc["requires"]["capabilities"] = []
            doc["requires"]["hosts"][0]["roles"] = [f"role:{us}"]
            (lab.examples / mid).mkdir()
            _role(lab.examples, mid, named=True)
            if mid == "idp-new" and extra == "by-instance":
                doc["contributes"]["services"] = [{"file": "registry/services.yml"}]
                rows = yaml.safe_load((lab.examples / TO / "registry/services.yml").read_text())
                row = rows["services"].pop("object-store") | {"capability": "idp"}
                rows["services"]["portal"] = row | {"upstreams": ["login"]}
                (lab.examples / mid / "registry").mkdir()
                (lab.examples / mid / "registry/services.yml").write_text(yaml.safe_dump(rows))
            (lab.examples / mid / "module.yml").write_text(yaml.safe_dump(doc))
        lab.doc["slots"]["idp"] = [
            {"provider": "idp-old", "instance": "login", "placement": {"store": "data"}}
        ]
        if extra == "upstreams":
            lab.doc["grants"]["upstreams"] = {"idp-new": ["cap:idp"]}
        if extra == "egress":
            lab.module(
                "idp-new",
                lambda d: d.__setitem__("egress", [{"host": "store", "to": ["internet"]}]),
            )
        if extra == "ceiling":
            lab.doc["lake_catalog"] = "lake"
            lab.doc["tlp_readers"] = [
                {"reader": "module:idp-new", "ceiling": "red", "why": "x" * 9}
            ]

    return change


@pytest.mark.parametrize(
    "extra,said",
    [
        ("upstreams", "grants.upstreams names idp-new"),
        ("by-instance", "names the upstream login, which is idp"),
        ("egress", "is default-deny"),
        ("ceiling", "above idp-old's ceiling"),
    ],
)
def test_a_shadow_of_a_privileged_slot_with_more_rights_is_refused(tmp_path, capsys, extra, said):
    lab = Lab(tmp_path, change=_idp(extra))
    assert lab.go(pair=("idp-old", "idp-new")) == 1
    assert said in capsys.readouterr().err
    assert not lab.ran


def test_a_privileged_shadow_with_no_more_rights_gets_past_the_shadow(tmp_path, capsys):
    lab = Lab(tmp_path, change=_idp())
    assert lab.go(pair=("idp-old", "idp-new")) != 0  # no target of idp-new is in this lab
    assert "shadow: holds" in capsys.readouterr().out


def test_the_change_cannot_say_a_slot_is_no_longer_privileged(tmp_path, capsys):
    lab = Lab(tmp_path, change=_idp("upstreams"))
    path = lab.examples / "slots.yml"
    slots = yaml.safe_load(path.read_text())
    slots["slots"]["idp"].update(privileged=False, authority=False)
    path.write_text(yaml.safe_dump(slots))
    # not committed: the base still says privileged
    assert lab.go(pair=("idp-old", "idp-new")) == 1
    assert "grants.upstreams names idp-new" in capsys.readouterr().err


@pytest.mark.parametrize("field", ["dependants", "route", "extra"])
def test_a_record_edited_by_hand_stops_the_run(tmp_path, capsys, field):
    lab = Lab(tmp_path)
    assert lab.go() == 1
    swap = lab.swap()
    if field == "dependants":
        swap["dependants"]["report"] = []
    elif field == "route":
        swap["route"]["selection_diff"][0]["instance"] = "objects"
    else:
        swap["credentials_revoked"] = ["secret:example-object-store/admin-token"]
    lab.record.write_text(json.dumps(swap))
    ran = len(lab.ran)
    for run in (True, False):
        assert lab.go(*([] if run else ["--record", str(lab.record)]), run=run) == 1
        assert "differs in" in capsys.readouterr().err
    assert len(lab.ran) == ran


def test_another_replacements_record_is_refused(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go() == 1
    swap = lab.swap() | {"swap_id": "a-to-b", "from_module": "a-store", "to_module": "b-store"}
    lab.record.write_text(json.dumps(swap))
    assert lab.go() == 1
    assert "not the record of this replacement" in capsys.readouterr().err
    assert lab.go("--abandon") == 1
    assert "not the record of this replacement" in capsys.readouterr().err
    assert lab.swap() == swap


def test_from_and_to_must_differ_and_to_must_not_be_selected(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go(pair=(FROM, FROM)) == 1
    assert "needs two modules" in capsys.readouterr().err
    lab.doc["slots"]["object-store"].append(
        {"provider": TO, "instance": "objects", "placement": {"store": "data"}}
    )
    lab.site.write_text(yaml.safe_dump(lab.doc))
    assert lab.go() == 1
    assert f"already selects {TO}" in capsys.readouterr().err
    assert not lab.record.exists()


def test_a_dependant_that_cannot_be_met_blocks_before_anything_is_deployed(tmp_path, capsys):
    lab = Lab(tmp_path, change=lambda x: x.module(TO, _no_features))
    assert lab.go() == 1
    assert "cannot meet external-collector" in capsys.readouterr().err
    assert lab.swap()["dependants"]["blocked"] == ["external-collector"]
    assert not lab.ran


def _no_features(doc: dict) -> None:
    doc["provides"]["slots"]["object-store"].update(features=[], formats=[])


def test_of_two_instances_only_the_one_from_serves_moves(tmp_path, capsys):
    def third(lab):
        shutil.copytree(lab.examples / TO, lab.examples / "third-object-store")
        lab.module("third-object-store", lambda d: d.__setitem__("id", "third-object-store"))
        lab.doc["slots"]["object-store"].append(
            {
                "provider": "third-object-store",
                "instance": "objects",
                "placement": {"store": "data"},
            }
        )

    lab = Lab(tmp_path, change=third)
    assert lab.go() == 1
    swap = lab.swap()
    assert swap["slots"] == [{"slot": "object-store", "instance": "samples"}]
    assert {e["instance"] for e in swap["dependants"]["report"]} == {"samples"}
    assert "legs" not in swap


@pytest.mark.parametrize(
    "edit,said",
    [
        (lambda d: d["runs"][0].__setitem__("target", FROM), "not of a run against"),
        (lambda d: d["runs"][0].__setitem__("contract_version", "9.9"), "no run of"),
        (lambda d: d["runs"][0].__setitem__("suite_digest", "0" * 64), "base's lock"),
        (lambda d: d["runs"][0]["results"][0].update(status="fail"), "MUST check fails"),
        (lambda d: d["runs"][0]["provenance"].update(adapter="builtin:fake"), "did not run"),
    ],
)
def test_conformance_is_held_to_to_and_the_base(tmp_path, capsys, edit, said):
    lab = Lab(tmp_path)
    assert lab.go("--report", lab.report(edit=edit)) == 1
    assert said in capsys.readouterr().err
    assert "swap.export.yml" not in lab.playbooks()


def test_a_version_the_new_provider_does_not_claim_stops_before_anything_is_deployed(
    tmp_path, capsys
):
    def asks(doc):
        for ask in doc["requires"]["capabilities"]:
            if ask["cap"] == "cap:object-store":
                ask["version"] = "1.7"

    lab = Lab(tmp_path, change=lambda x: x.module("external-collector", asks))
    assert lab.go("--report", lab.report()) == 1
    assert "cannot meet external-collector: nothing was deployed" in capsys.readouterr().err
    assert lab.playbooks() == []


def test_every_version_a_dependant_requires_is_in_the_bases_lock(tmp_path, capsys):
    lab = Lab(tmp_path)
    report = lab.report()
    path = lab.root / "conformance/versions/object-store.json"
    lock = json.loads(path.read_text())
    del lock["versions"]["1.0"]
    path.write_text(json.dumps(lock))
    lab.commit("the lock loses the version")
    assert lab.go("--report", report) == 1
    assert "object-store 1.0 is required" in capsys.readouterr().err


def test_a_slot_without_an_import_stops_before_any_export(tmp_path, capsys):
    lab = Lab(tmp_path, import_hook=False)
    args = ["--report", lab.report(), *lab.fetched("--export", "export")]
    assert lab.go(*args) == 1
    assert f"{TO} has no import for the object-store slot yet" in capsys.readouterr().err
    assert lab.playbooks() == ["swap.shadow.yml"]
    assert "migration" not in lab.swap()


def test_a_failed_round_trip_blocks(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = lab.migrated()
    lab.tree(f"back-{DATASET}", {"b.bin": "brav0"})
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "the round trip failed: 1 file(s)" in capsys.readouterr().err
    assert "migration" not in lab.swap()


def test_the_export_is_not_its_own_round_trip(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = ["--report", lab.report(), *lab.fetched("--export", "export")]
    assert lab.go(*args, *lab.fetched("--reexport", "export")) == 1
    assert "proves nothing" in capsys.readouterr().err
    assert "migration" not in lab.swap()


def test_a_migration_is_read_again_on_every_run(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go(*lab.migrated()) == 1
    swap = lab.swap()
    swap["migration"]["boundary"]["count"] = 200
    lab.record.write_text(json.dumps(swap))
    assert lab.go() == 1
    assert "it was edited" in capsys.readouterr().err
    lab.tree(f"export-{DATASET}", {"c.bin": "late"})
    assert lab.go() == 1
    assert "not the copy that was imported" in capsys.readouterr().err


def _destinations(*entries):
    def change(lab: Lab) -> None:
        lab.doc["export_destinations"] = [
            {"path": str(lab.tmp / name), "ceiling": ceiling, "why": "tests"}
            for name, ceiling in entries
        ]

    return change


@pytest.mark.parametrize(
    ("entries", "said"),
    [
        ((("elsewhere", "red"),), "no TLP ceiling is declared"),
        (((".", "red"), ("export-external-collector.samples", "amber")), "ceiling is amber"),
    ],
)
def test_an_export_from_a_place_that_may_not_hold_it_is_not_taken(tmp_path, capsys, entries, said):
    lab = Lab(tmp_path, change=_destinations(*entries))
    args = ["--report", lab.report(), *lab.fetched("--export", "export")]
    assert lab.go(*args) == 1
    assert said in capsys.readouterr().err
    assert "swap.import.yml" not in lab.playbooks()
    assert not json.loads(lab.record.with_name("swap.state.json").read_text()).get("exports")


@pytest.mark.parametrize("entries", [(), ((".", "amber"),)])
def test_with_no_destination_for_an_export_nothing_is_installed(tmp_path, capsys, entries):
    lab = Lab(tmp_path, change=_destinations(*entries))
    assert lab.go("--report", lab.report()) == 1
    err = capsys.readouterr().err
    assert "no directory under export_destinations" in err and f"{DATASET} (red)" in err
    assert "run again with the new --base" in err
    assert lab.playbooks() == []


def test_the_plan_says_which_destination_the_export_needs(tmp_path, capsys):
    assert Lab(tmp_path / "a").go(run=False) == 0
    out = capsys.readouterr().out
    assert f"export {DATASET} is red: may be kept under {tmp_path / 'a'}" in out
    assert "at a rollback" not in out  # the slot cannot merge
    assert Lab(tmp_path / "b", change=_destinations()).go(run=False) == 0
    assert f"export {DATASET} is red: BLOCKED" in capsys.readouterr().out


def test_abandoning_holds_tos_exports_to_what_it_imported_too(tmp_path, capsys):
    def change(lab: Lab) -> None:
        own = OWN | {"tlp": "clear", "prefix": "other-object-store/blobs/"}
        for part in ("export", "import"):
            own[part] = own[part] | {"via": "role:other_object_store"}
        lab.module(TO, lambda d: d.__setitem__("data", [own]))

    lab = Lab(tmp_path, change=change)
    services = lab.root / "services.yml"
    services.write_text("services: {}\n")
    book = lab.examples / TO / "playbooks" / "remove.yml"
    book.parent.mkdir()
    book.write_text("- hosts: all\n  tasks: []\n")
    lab.commit("registry")
    lab.go(*lab.imported())  # TO holds what FROM's red datasets held
    _destinations((".", "amber"))(lab)
    lab.site.write_text(yaml.safe_dump(lab.doc))
    lab.commit("only an amber destination")
    capsys.readouterr()
    ran = lab.playbooks()
    assert lab.go("--abandon", "--services", str(services)) == 1
    assert "export of blobs (red)" in capsys.readouterr().err
    assert lab.playbooks() == ran
    assert json.loads(lab.record.with_name("swap.abandon.json").read_text())["holds"] == "red"
    # as the message says: declare it, and run again with the new base
    _destinations((".", "red"))(lab)
    lab.site.write_text(yaml.safe_dump(lab.doc))
    lab.commit("a red destination")
    assert lab.go("--abandon", "--services", str(services)) == 1
    assert "waiting for the export of blobs" in capsys.readouterr().err


def test_the_datasets_declared_label_decides_what_the_destination_needs(tmp_path, capsys):
    def change(lab: Lab) -> None:
        _destinations((".", "green"))(lab)

        def green(doc):
            for d in doc["data"]:
                d["tlp"] = "green"

        lab.module("external-collector", green)

    lab = Lab(tmp_path, change=change)
    lab.imported()
    assert "swap.import.yml" in lab.playbooks()


def test_a_destination_the_working_tree_alone_declares_counts_for_nothing(tmp_path, capsys):
    lab = Lab(tmp_path, change=_destinations())
    _destinations((".", "red"))(lab)
    lab.site.write_text(yaml.safe_dump(lab.doc))
    assert lab.go("--report", lab.report(), *lab.fetched("--export", "export")) == 1
    assert "no directory under export_destinations" in capsys.readouterr().err


def test_a_reexport_is_held_to_the_destination_too(tmp_path, capsys):
    change = _destinations(*[(f"export-{d}", "red") for d in DATASETS])
    lab = Lab(tmp_path, change=change)
    given = lab.imported()
    assert lab.go(*given, *lab.fetched("--reexport", "back")) == 1
    err = capsys.readouterr().err
    assert "--reexport" in err and "no TLP ceiling is declared" in err
    assert "migration" not in lab.swap()


def test_evidence_that_arrives_with_the_change_counts_for_nothing(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go(*lab.migrated()) == 1
    capsys.readouterr()
    lab.evidence(commit=False)
    assert lab.go() == 1
    assert "read from the base" in capsys.readouterr().err
    lab.commit("evidence")
    assert lab.go() == 0


@pytest.mark.parametrize(
    "change,said",
    [
        ({"export_manifest_sha256": "0" * 64}, "against the migrated TO"),
        ({"to": FROM}, "of something else"),
        ({"answers": {"from": {"one": "x"}, "to": {}}}, "whole corpus"),
        ({"answers": {"from": {"one": "x"}, "to": {"one": "y"}}}, "differ on one"),
    ],
)
def test_the_comparison_is_of_the_migrated_to(tmp_path, capsys, change, said):
    lab = Lab(tmp_path)
    assert lab.go(*lab.migrated()) == 1
    lab.evidence(**change)
    assert lab.go() == 1
    assert said in capsys.readouterr().err


def test_start_empty_needs_a_reason_and_is_recorded(tmp_path, capsys):
    lab = Lab(tmp_path, import_hook=False)
    args = ["--report", lab.report(), "--decided-by", "operator"]
    assert lab.go(*args, "--start-empty", "short") == 1
    assert "needs a reason" in capsys.readouterr().err
    assert lab.go(*args, "--start-empty", "samples are scratch files") == 1
    assert lab.swap()["start_empty"]["decided_by"] == "operator"
    assert lab.playbooks() == ["swap.shadow.yml"]


def test_a_hand_written_start_empty_is_not_taken(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go() == 1
    swap = lab.swap() | {"start_empty": {"reason": "because I said", "decided_by": "me"}}
    lab.record.write_text(json.dumps(swap))
    assert lab.go("--report", lab.report()) == 1
    assert "not one this command recorded" in capsys.readouterr().err


def test_abandoning_hands_to_to_modules_remove(tmp_path, capsys):
    lab = Lab(tmp_path)
    services = lab.root / "services.yml"
    services.write_text("services: {}\n")
    lab.commit("registry")
    book = lab.examples / TO / "playbooks" / "remove.yml"
    book.parent.mkdir()
    book.write_text("- hosts: all\n  tasks: []\n")
    assert lab.go() == 1
    kept = _snapshot(lab.root)
    lab.go("--abandon", "--services", str(services))
    assert f"handing {TO} to hnx modules remove" in capsys.readouterr().out
    assert lab.record.with_name("swap.abandon.json").exists()
    assert set(kept) <= set(_snapshot(lab.root))  # nothing is deleted
    assert lab.go() == 1
    assert "was abandoned" in capsys.readouterr().err


def test_an_inference_provider_cannot_be_replaced_yet(tmp_path, capsys):
    def second(lab):
        shutil.copytree(lab.examples / "example-inference", lab.examples / "other-inference")
        lab.module("other-inference", lambda d: d.__setitem__("id", "other-inference"))

    lab = Lab(tmp_path, change=second)
    assert lab.go(pair=("example-inference", "other-inference")) == 1
    assert "nothing vouches for other-inference" in capsys.readouterr().err
    assert not lab.ran and not lab.record.exists()
    assert lab.go(run=False, pair=("example-inference", "other-inference")) == 1
    assert "checked by hnx modules swap-check" in capsys.readouterr().err


# ------------------------------------------------------------------------- the shadow's own name


def _vars(book: list[dict]) -> list[str]:
    return sorted(p["vars"]["hnx_instance"] for p in book)


def test_to_is_installed_and_fed_under_the_shadows_name(tmp_path):
    lab = Lab(tmp_path)
    assert lab.go(*lab.migrated()) == 1
    shadow, export, imported, reexport = lab.books
    assert _vars(shadow) == ["samples-shadow"]
    assert _vars(export) == ["samples", "samples"]  # FROM stays the live instance
    assert _vars(imported) == _vars(reexport) == ["samples-shadow", "samples-shadow"]
    assert "hnx_shadow" not in json.dumps(lab.books)


def test_a_role_that_takes_no_instance_name_stops_before_anything_is_installed(tmp_path, capsys):
    lab = Lab(tmp_path, named=False)
    assert lab.go() == 1
    assert "does not declare hnx_instance" in capsys.readouterr().err
    assert not lab.ran


# ------------------------------------------------------------------------- nothing left behind


OWN = {
    "id": "blobs",
    "kind": "files",
    "description": "the store's own files",
    "export": {"formats": ["object-tree"], "via": "role:example_object_store"},
    "import": {"formats": ["object-tree"], "via": "role:example_object_store"},
    "retention": {"keep": "forever"},
}


def _own_data(lab: Lab) -> None:
    lab.module(FROM, lambda d: d.__setitem__("data", [OWN]))


def test_every_instance_that_holds_a_dataset_is_moved(tmp_path, capsys):
    def two(lab):
        _own_data(lab)
        lab.doc["slots"]["object-store"].append(
            {"provider": FROM, "instance": "objects", "placement": {"store": "data"}}
        )

    lab = Lab(tmp_path, change=two)
    moving = [*DATASETS, f"{FROM}.blobs@objects", f"{FROM}.blobs@samples"]
    args = ["--report", lab.report()]
    args += [x for k in moving for x in ("--export", f"{k}={lab.tree('export-' + k)}")]
    assert lab.go(*args) == 1
    assert f"waiting for {TO}'s export" in capsys.readouterr().err
    _, export, imported, _ = lab.books
    went = sorted((p["vars"]["hnx_dataset"], p["vars"]["hnx_instance"]) for p in export)
    came = sorted((p["vars"]["hnx_dataset"], p["vars"]["hnx_instance"]) for p in imported)
    assert [i for d, i in went if d == f"{FROM}.blobs"] == ["objects", "samples"]
    assert came == [(d, f"{i}-shadow") for d, i in went]


def test_own_data_that_no_slot_can_be_told_for_stops_before_anything(tmp_path, capsys):
    def two_slots(lab):
        _own_data(lab)
        for mid in (FROM, TO):
            lab.module(
                mid,
                lambda d: d["provides"]["slots"].__setitem__(
                    "media", json.loads(json.dumps(d["provides"]["slots"]["object-store"]))
                ),
            )
        lab.doc["slots"]["media"] = [
            {"provider": FROM, "instance": "shelf", "placement": {"store": "data"}}
        ]

    lab = Lab(tmp_path, change=two_slots)
    assert lab.go(run=False) == 0
    assert f"BLOCKED: cannot move {FROM}.blobs" in capsys.readouterr().out
    assert lab.go() == 1
    assert "does not say which of the slots media, object-store" in capsys.readouterr().err
    assert not lab.ran
    # --start-empty leaves everything behind, and both say what that is
    for run in (True, False):
        lab.go(run=run)
        said = capsys.readouterr()
        text = said.err if run else said.out
        assert "leaves all of these behind" in text and DATASET in text and f"{FROM}.blobs" in text
    lab.go("--start-empty", "the blobs are a cache", "--decided-by", "operator")
    assert "shadow: holds" in capsys.readouterr().out


def test_data_of_a_fallen_back_preference_moves_with_the_fallback():
    asks = {"cap": "cap:lake-catalog", "fallback": {"to": "cap:hot-index"}}
    data = {"id": "sessions", "via": {"cap": "cap:lake-catalog"}}
    mods = {
        "reader": {"kind": "feature", "data": [data], "prefers": {"capabilities": [asks]}},
        "old": {"kind": "provider"},
    }
    site = {
        "slots": {"hot-index": [{"provider": "old", "instance": "hot"}]},
        "features": {"reader": {}},
    }
    r = SimpleNamespace(frm="old", pairs=[("hot-index", "hot")], site=site, mods=mods, slots={})
    assert replace.datasets(r)[:2] == ([("reader.sessions", "hot-index", "hot")], [])


# ------------------------------------------------------------------------- what vouches for TO


def test_a_run_that_fails_is_not_hidden_by_one_that_passes(tmp_path, capsys):
    def twice(doc):
        doc["runs"].append(doc["runs"][0] | {"verdict": "fail"})

    lab = Lab(tmp_path)
    assert lab.go("--report", lab.report(edit=twice)) == 1
    assert "its verdict is 'fail'" in capsys.readouterr().err


def test_the_report_hnx_conform_run_writes_is_read(tmp_path, capsys):
    lab = Lab(tmp_path)
    out = tmp_path / "real.json"
    target = lab.examples / TO / "conformance/target.yml"
    argv = ["--root", str(lab.root), "run", "object-store", "--claimed", "--target", str(target)]
    conform_cli.main([*argv, "--out", str(out)])
    assert lab.go("--report", str(out)) == 1
    err = capsys.readouterr().err
    assert "does not hold: its verdict is" in err and "not of a run against" not in err


def test_beside_an_overlay_the_public_files_must_be_the_committed_ones(tmp_path, capsys):
    lab = Lab(tmp_path)
    lab.overlay = tmp_path / "overlay"
    (lab.overlay / "lab").mkdir(parents=True)
    (lab.overlay / "lab" / "note.txt").write_text("overlay\n")
    _git(lab.overlay, "init", "-q")
    _git(lab.overlay, "add", "-A")
    _git(lab.overlay, "commit", "-qm", "base")
    lab.base = _git(lab.overlay, "rev-parse", "HEAD")
    path = lab.examples / "slots.yml"
    path.write_text(path.read_text() + "# edited\n")
    assert lab.go() == 1
    assert "slots.yml in the public checkout differs from its HEAD" in capsys.readouterr().err
    assert not lab.ran


def test_the_committed_manifest_of_to_must_meet_the_dependants_too(tmp_path, capsys):
    lab = Lab(tmp_path, change=lambda x: x.module(TO, _no_features))
    lab.module(TO, lambda d: d["provides"]["slots"]["object-store"].update(
        features=["metadata"], formats=[{"format": "s3", "version": "2006-03-01"}]
    ))  # fmt: skip
    assert lab.go() == 1
    assert "committed manifest cannot meet external-collector" in capsys.readouterr().err
    assert not lab.ran


# ------------------------------------------------------------------------- the state file


def _tasks(lab: Lab, module: str, hook: str) -> Path:
    return lab.examples / module / "roles" / module.replace("-", "_") / "tasks" / f"{hook}.yml"


@pytest.mark.parametrize("what", ["role", "inventory"])
def test_the_shadow_is_installed_again_when_what_it_ran_on_changes(tmp_path, what):
    lab = Lab(tmp_path)
    inventory = tmp_path / "inventory.yml"
    inventory.write_text("all: {}\n")
    lab.go()
    lab.go()
    assert lab.playbooks() == ["swap.shadow.yml"]
    changed = _tasks(lab, TO, "main") if what == "role" else inventory
    changed.write_text("# changed\n[]\n")
    lab.go()
    assert lab.playbooks() == ["swap.shadow.yml"] * 2


def test_a_changed_export_hook_stops_and_asks_for_the_trees_again(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = lab.imported()
    _tasks(lab, FROM, "export").write_text("# changed\n[]\n")
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "fetch each tree again" in capsys.readouterr().err
    assert "exports" not in json.loads(lab.record.with_name("swap.state.json").read_text())


def test_a_changed_import_hook_imports_again_and_wants_a_new_reexport(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = lab.migrated()
    assert lab.go(*args) == 1  # migrated; no comparison yet
    hour_ago = NOW.timestamp()
    for path in tmp_path.glob("back-*/*"):
        os.utime(path, (hour_ago, hour_ago))
    _tasks(lab, TO, "import").write_text("# changed\n[]\n")
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "older than the import" in capsys.readouterr().err
    assert lab.playbooks().count("swap.import.yml") == 2
    assert "migration" not in lab.swap()


def test_a_copy_made_before_the_import_is_not_a_reexport(tmp_path, capsys):
    lab = Lab(tmp_path)
    early = lab.fetched("--reexport", "early")  # trees made before the import
    for path in tmp_path.glob("early-*/*"):
        os.utime(path, (NOW.timestamp(), NOW.timestamp()))
    args = lab.imported()
    capsys.readouterr()
    assert lab.go(*args, *early) == 1
    assert "older than the import" in capsys.readouterr().err
    assert "migration" not in lab.swap()


# ------------------------------------------------------------------------- a shadow of nothing


def _hosts(kind: str | None):
    def change(lab: Lab) -> None:
        def edit(doc):
            if kind is None:
                del doc["requires"]["hosts"]
            else:
                doc["requires"]["hosts"][0].update(kind=kind)

        lab.module(TO, edit)

    return change


def test_a_shadow_that_would_install_nothing_stops(tmp_path, capsys):
    lab = Lab(tmp_path, change=_hosts(None))
    assert lab.go() == 1
    assert "a shadow that installs nothing holds nothing" in capsys.readouterr().err
    assert not lab.ran


def test_an_external_only_shadow_says_what_to_do_by_hand(tmp_path, capsys):
    lab = Lab(tmp_path, change=_hosts("external"))
    lab.go("--place", "store=collector-edge")
    out = capsys.readouterr().out
    assert f"by hand: install {TO} on its external host role store as samples-shadow" in out
    assert "shadow: holds" not in out and "shadow: nothing was installed here" in out
    assert not lab.ran


# ------------------------------------------------------------------------- an interrupted step


def _state(lab: Lab) -> Path:
    return lab.record.with_name("swap.state.json")


def test_an_interrupted_import_does_not_keep_an_older_reexport(tmp_path, capsys, monkeypatch):
    lab = Lab(tmp_path)
    args = lab.migrated()
    assert lab.go(*args) == 1  # migrated; no comparison yet
    first = lab.record.with_name("swap.imported").stat().st_mtime_ns
    for path in tmp_path.glob("back-*/*"):
        os.utime(path, ns=(first + 1, first + 1))  # after the first import, before the next
    _tasks(lab, TO, "import").write_text("# changed\n[]\n")
    real = replace_migrate.atomic_write_text

    def interrupted(path, *a, **kw):
        if path.name == "swap.imported":
            raise OSError("interrupted")
        real(path, *a, **kw)

    monkeypatch.setattr(replace_migrate, "atomic_write_text", interrupted)
    assert lab.go() == 2
    monkeypatch.setattr(replace_migrate, "atomic_write_text", real)
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "older than the import" in capsys.readouterr().err


def test_an_interrupted_export_does_not_keep_the_older_trees(tmp_path, capsys, monkeypatch):
    lab = Lab(tmp_path)
    lab.imported()
    before = json.loads(_state(lab).read_text())["export"]
    _tasks(lab, FROM, "export").write_text("# changed\n[]\n")
    real = replace.Files.save

    def interrupted(files):
        real(files)
        if files.state.get("export") not in (None, before):
            raise OSError("interrupted")

    monkeypatch.setattr(replace.Files, "save", interrupted)
    assert lab.go() == 2
    monkeypatch.setattr(replace.Files, "save", real)
    capsys.readouterr()
    assert lab.go() == 1
    assert "waiting for the export of" in capsys.readouterr().err


def test_an_export_that_did_not_finish_wants_the_trees_again(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = lab.imported()
    _tasks(lab, FROM, "export").write_text("# changed\n[]\n")
    real = lab.run

    def failing(argv, timeout):
        rc, out = real(argv, timeout)
        return (rc, out) if "--list-hosts" in argv else (2, "lost the host")

    lab.run = failing
    assert lab.go() == 1
    lab.run = real
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "fetch each tree again" in capsys.readouterr().err


# ------------------------------------------------------------------------- a way on


@pytest.mark.parametrize(
    "how,said",
    [
        ("round trip", "the round trip failed"),
        ("changed export", "not the copy that was imported"),
        ("another copy", "another copy was already imported"),
    ],
)
def test_a_stopped_data_step_can_be_begun_again(tmp_path, capsys, how, said):
    lab = Lab(tmp_path)
    args = lab.migrated()
    if how == "round trip":
        lab.tree(f"back-{DATASET}", {"b.bin": "brav0"})
    else:
        assert lab.go(*args) == 1  # migrated
        if how == "changed export":
            lab.tree(f"export-{DATASET}", {"c.bin": "late"})
            args = []
        else:
            args = ["--export", f"{DATASET}={lab.tree('other')}"]
    capsys.readouterr()
    assert lab.go(*args) == 1
    err = capsys.readouterr().err
    assert said in err and "shadow instance samples-shadow" in err
    assert f"delete {_state(lab)} and run again" in err
    _state(lab).unlink()
    assert lab.go() == 1
    assert "waiting for the export of" in capsys.readouterr().err
    assert lab.go(*lab.fetched("--export", "new")) == 1
    assert lab.go(*lab.fetched("--reexport", "new-back")) == 1
    assert "read from the base" in capsys.readouterr().err  # the data step held


def test_data_in_a_slot_that_does_not_move_is_named(tmp_path, capsys):
    kept = OWN | {"kind": "object-prefix", "via": {"cap": "cap:records"}}
    lab = Lab(tmp_path, change=lambda x: x.module(FROM, lambda d: d.__setitem__("data", [kept])))
    said = f"stays where it is, {TO} does not get it: {FROM}.blobs in records"
    assert lab.go(run=False) == 0
    assert said in capsys.readouterr().out
    assert lab.go() == 1
    out, err = capsys.readouterr()
    assert said in out and "waiting for conformance" in err  # it does not stop the run


def test_the_same_inventory_typed_another_way_is_not_a_change(tmp_path, monkeypatch):
    lab = Lab(tmp_path)
    (tmp_path / "inventory.yml").write_text("all: {}\n")
    lab.go()
    monkeypatch.chdir(tmp_path)
    lab.go("--inventory", "inventory.yml")
    assert lab.playbooks() == ["swap.shadow.yml"]


# ------------------------------------------------------------------------- malformed files


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d.__setitem__("runs", 5),
        lambda d: d["runs"][0].__setitem__("provenance", "s3"),
        lambda d: d["runs"][0].__setitem__("results", 5),
        lambda d: d["runs"][0].__setitem__("suite_digest", []),
    ],
)
def test_a_malformed_report_is_one_sentence(tmp_path, capsys, edit):
    lab = Lab(tmp_path)
    assert lab.go("--report", lab.report(edit=edit)) == 1
    assert "is not one hnx conform run --out writes" in capsys.readouterr().err


@pytest.mark.parametrize("value", [5, {DATASET: 5}])
def test_a_malformed_state_file_is_one_sentence(tmp_path, capsys, value):
    lab = Lab(tmp_path)
    lab.imported()
    state = json.loads(_state(lab).read_text()) | {"exports": value}
    _state(lab).write_text(json.dumps(state))
    capsys.readouterr()
    assert lab.go() == 1
    assert "exports is not dataset to directory" in capsys.readouterr().err


def test_a_record_with_no_swap_id_is_not_abandoned(tmp_path, capsys):
    lab = Lab(tmp_path)
    lab.go()
    swap = lab.swap()
    del swap["swap_id"]
    lab.record.write_text(json.dumps(swap))
    capsys.readouterr()
    assert lab.go("--abandon") == 1
    assert "not the record of this replacement" in capsys.readouterr().err


@pytest.mark.parametrize(
    "change",
    [{"answers": ["x"]}, {"answers": {"from": ["one"], "to": {"one": "same"}}}],
)
def test_a_malformed_comparison_is_one_sentence(tmp_path, capsys, change):
    lab = Lab(tmp_path)
    assert lab.go(*lab.migrated()) == 1
    lab.evidence(**change)
    capsys.readouterr()
    assert lab.go() == 1
    assert "is not in the shape" in capsys.readouterr().err


@pytest.mark.parametrize("how", ["no git", "not committed"])
def test_a_public_checkout_that_cannot_be_read_is_named(tmp_path, capsys, how):
    lab = Lab(tmp_path)
    lab.overlay = tmp_path / "overlay"
    (lab.overlay / "lab").mkdir(parents=True)
    (lab.overlay / "lab" / "note.txt").write_text("overlay\n")
    _git(lab.overlay, "init", "-q")
    _git(lab.overlay, "add", "-A")
    _git(lab.overlay, "commit", "-qm", "base")
    lab.base = _git(lab.overlay, "rev-parse", "HEAD")
    if how == "no git":
        (lab.root / ".git").rename(tmp_path / "dot-git")
    else:
        _git(lab.root, "rm", "-q", "--cached", "examples/modules/slots.yml")
        _git(lab.root, "commit", "-qm", "gone")
    assert lab.go() == 2
    err = capsys.readouterr().err
    assert f"cannot be read from the public checkout {lab.root}" in err and "--base" not in err
