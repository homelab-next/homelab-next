# SPDX-License-Identifier: Apache-2.0
"""``hnx modules replace`` steps 1 to 5 (ADR-0040 plan step 14) on fakes, over the example
object-store swap."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from homelabnext.conform.runner import run_capability
from homelabnext.modules import cli, replace, replace_compare
from homelabnext.modules.remove_lists import Stop

ROOT = Path(__file__).resolve().parents[2]
FROM, TO = "example-object-store", "other-object-store"
DATASET = "external-collector.samples"
DATASETS = ("external-collector.report", DATASET)
REPORT = f"{FROM}--{TO}.object-store.samples.json"
NOW = dt.datetime(2026, 1, 15, 10, 0, tzinfo=dt.UTC)


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def _role(examples: Path, module: str, *hooks: str) -> None:
    tasks = examples / module / "roles" / module.replace("-", "_") / "tasks"
    tasks.mkdir(parents=True, exist_ok=True)
    for hook in ("main", *hooks):
        (tasks / f"{hook}.yml").write_text("[]\n")


class Lab:
    """A repository holding the example modules, and a site that selects FROM for ``samples``."""

    def __init__(self, tmp: Path, *, change=None, import_hook: bool = True) -> None:
        self.tmp = tmp
        self.root = tmp / "repo"
        self.examples = self.root / "examples" / "modules"
        shutil.copytree(ROOT / "examples" / "modules", self.examples)
        shutil.copytree(
            ROOT / "conformance",
            self.root / "conformance",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        _role(self.examples, FROM, "export")
        _role(self.examples, TO, "export", *(["import"] if import_hook else []))
        self.site = self.root / "site.yml"
        self.doc = yaml.safe_load((self.examples / "sites/small-lab.yml").read_text())
        if change:
            change(self)
        self.site.write_text(yaml.safe_dump(self.doc))
        _git(self.root, "init", "-q")
        self.commit("base")
        self.record = tmp / "state" / "swap.json"
        self.ran: list[list[str]] = []
        self.books: list[list[dict]] = []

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
        args = cli._parser().parse_args([*argv, *extra])
        return replace.main(args, run=self.run, now=NOW)

    def swap(self) -> dict:
        return json.loads(self.record.read_text())

    def report(self, *, edit=None, version: str | None = None) -> str:
        got = run_capability("object-store", "fake", self.root, contract_version=version).to_dict()
        got["provenance"]["adapter"] = "homelabnext.conform.adapters.s3:make_object_store"
        doc = {"target": TO, "runs": [got]}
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

    def migrated(self) -> list[str]:
        """Every argument up to the migration having held."""
        given = ["--report", self.report()]
        return given + self.fetched("--export", "export") + self.fetched("--reexport", "back")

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
            doc["credentials"], doc["contributes"] = [], {"roles": []}
            doc["requires"] = {}
            (lab.examples / mid).mkdir()
            (lab.examples / mid / "module.yml").write_text(yaml.safe_dump(doc))
        lab.doc["slots"]["idp"] = [{"provider": "idp-old", "instance": "login"}]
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
        (lambda d: d.__setitem__("target", FROM), "not of a run against"),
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


def test_every_version_a_dependant_requires_is_run(tmp_path, capsys):
    def asks(doc):
        for ask in doc["requires"]["capabilities"]:
            if ask["cap"] == "cap:object-store":
                ask["version"] = "1.7"

    lab = Lab(tmp_path, change=lambda x: x.module("external-collector", asks))
    assert lab.go("--report", lab.report()) == 1
    assert "object-store 1.7 is required" in capsys.readouterr().err


def test_a_slot_without_an_import_stops_before_any_export(tmp_path, capsys):
    lab = Lab(tmp_path, import_hook=False)
    assert lab.go(*lab.migrated()) == 1
    assert f"{TO} has no import for the object-store slot yet" in capsys.readouterr().err
    assert lab.playbooks() == ["swap.shadow.yml"]
    assert "migration" not in lab.swap()


def test_a_failed_round_trip_blocks(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = lab.migrated()
    lab.tree(f"back-{DATASET}", {"b.bin": "brav0"})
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


def test_inference_wants_live_evidence_from_the_base(tmp_path):
    for rel in (
        "examples/model_roles.json",
        "examples/model_roles.eval.json",
        "examples/model-serving/model_store.json",
        "homelabnext/golden/examples/classifier_smoke.yml",
        "homelabnext/golden/examples/decision_smoke.yml",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    r = SimpleNamespace(repo=tmp_path, root=tmp_path, sha=_git(tmp_path, "rev-parse", "HEAD"))
    with pytest.raises(Stop, match="pins check does not hold"):
        replace_compare._pins(r)
