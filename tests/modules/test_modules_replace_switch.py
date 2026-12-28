# SPDX-License-Identifier: Apache-2.0
"""``hnx modules replace`` steps 6 to 9 (ADR-0040 plan step 15), end to end on fakes: the
playbooks act on an in-memory pair of object stores."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from test_module_replace import DATASETS, FROM, NOW, ROOT, TO, Lab, _git

from homelabnext.conform.report import build_report
from homelabnext.modules import cli, replace, replace_migrate, replace_switch
from homelabnext.modules import swap as ms

STAMP = "%Y-%m-%dT%H:%M:%SZ"
UID = "01a15e4e-758c-7311-82ff-6357fd41e8c9"
OLD, NEW = (FROM, "samples"), (TO, "samples")
SHADOW = (TO, "samples-shadow")


def _spec(role: Path, *, main: bool, since: bool) -> None:
    specs = {}
    if main:
        specs["main"] = {"options": {"hnx_instance": {"type": "str"}}}
    if since:
        specs["export"] = {"options": {"hnx_since": {"type": "str"}}}
    (role / "meta").mkdir(exist_ok=True)
    (role / "meta" / "argument_specs.yml").write_text(yaml.safe_dump({"argument_specs": specs}))


def _hooks(lab: Lab, mid: str, hooks: tuple[str, ...], since: bool) -> None:
    role = lab.examples / mid / "roles" / mid.replace("-", "_")
    for hook in hooks:
        (role / "tasks" / f"{hook}.yml").write_text("[]\n")
    _spec(role, main=mid == TO, since=since)


def _product(lab: Lab, mid: str) -> str:
    return yaml.safe_load((lab.examples / mid / "module.yml").read_text())["product"]["name"]


class World(Lab):
    """The lab of steps 1 to 5 with the hooks of steps 6 to 9, a registry and a ledger."""

    def __init__(self, tmp: Path, *, merge: bool = False, since: bool = True, adopt=True) -> None:
        def change(lab: Lab) -> None:
            _hooks(lab, FROM, ("stop_writes", "resume_writes", "import"), since)
            extra = ("stop_writes", "resume_writes", *(["adopt"] if adopt else []))
            _hooks(lab, TO, extra, since)
            book = lab.examples / FROM / "playbooks" / "remove.yml"
            book.parent.mkdir()
            book.write_text("- hosts: all\n  tasks: []\n")
            if merge:
                path = lab.examples / "slots.yml"
                slots = yaml.safe_load(path.read_text())
                slots["slots"]["object-store"] |= {
                    "import_mode": "merge",
                    "merge_test": "conformance/merge-rule.txt",
                }
                path.write_text(yaml.safe_dump(slots))
                (lab.root / "conformance/merge-rule.txt").write_text("the newer write wins\n")
            registry = yaml.safe_load((ROOT / "examples/services.yml").read_text())
            old = registry["services"].pop("object-store") | {"impl": _product(lab, FROM)}
            old.pop("metrics", None)
            new = json.loads(json.dumps(old)) | {"impl": _product(lab, TO), "port": 9001}
            registry["services"] |= {"samples": old, "samples-next": new}
            registry["services"] = registry.pop("services")  # last, so the line below is its row's
            text = yaml.safe_dump(registry, sort_keys=False, default_flow_style=None, width=10000)
            text += '    standing: {tier: eval, until: "2026-03-01", why: the candidate}\n'
            (lab.root / "services.yml").write_text(text)
            (lab.root / "ledger").mkdir()
            row = {"uid": UID, "type": "cutover", "title": "object store swap", "kind": "service",
                   "old": [f"module:{FROM}"], "new": f"module:{TO}", "disposition": "replace",
                   "rollback_days": 7}  # fmt: skip
            (lab.root / "ledger" / f"{UID}.md").write_text(f"---\n{yaml.safe_dump(row)}---\n")

        super().__init__(tmp, change=change)
        self.services = self.root / "services.yml"
        self.now = NOW
        start = {"a.bin": "alpha", "b.bin": "bravo"}
        self.store = {(FROM, d, "samples"): dict(start) for d in DATASETS}
        self.wrote: dict[tuple, dict[str, str]] = {}  # key -> file -> when
        self.stopped: set[tuple[str, str]] = set()
        self.fail: str | None = None
        self.fetches = 0
        self.half: str | None = None  # a playbook that does its work and then fails
        self.recap = True  # whether a playbook's output says how much it changed

    def commit(self, why: str) -> None:
        when = getattr(self, "now", NOW).strftime(STAMP)
        with pytest.MonkeyPatch.context() as env:
            env.setenv("GIT_COMMITTER_DATE", when)
            super().commit(why)

    # the fake hosts
    def run(self, argv: list[str], timeout: int) -> tuple[int, str]:
        code, out = super().run(argv, timeout)
        if "--list-hosts" in argv:
            return code, out
        if Path(argv[-1]).name == self.fail:
            return 2, "injected failure"
        changed = 0
        for p in self.books[-1]:
            if "tasks" not in p:
                continue
            mid = FROM if "example" in str(p["hosts"]) else TO
            hook = p["tasks"][0]["ansible.builtin.include_role"]["tasks_from"]
            v = p.get("vars", {})
            inst = v.get("hnx_instance")
            key = (mid, v.get("hnx_dataset"), inst)
            if hook == "stop_writes":
                changed += (mid, inst) not in self.stopped
                self.stopped.add((mid, inst))
            elif hook == "resume_writes":
                self.stopped.discard((mid, inst))
            elif hook == "import" and "hnx_import_path" in v:
                for f in Path(v["hnx_import_path"]).iterdir():
                    self.store.setdefault(key, {})[f.name] = f.read_text()
            elif hook == "adopt":
                old = (mid, key[1], v["hnx_shadow_instance"])
                self.store[key] = dict(self.store[old])
        if Path(argv[-1]).name == self.half:
            return 2, "injected failure half-way"
        recap = f"PLAY RECAP *****\ndata : ok=1 changed={changed} failed=0\n"
        return code, out + (recap if self.recap else "")

    def write(self, who: tuple[str, str], name: str, text: str) -> None:
        assert who not in self.stopped, f"{who} is stopped for writes"
        self.now += dt.timedelta(minutes=1)
        for d in DATASETS:
            key = (who[0], d, who[1])
            self.store.setdefault(key, {})[name] = text
            self.wrote.setdefault(key, {})[name] = self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def fetch(self, flag: str, who: tuple[str, str], since: str | None = None) -> list[str]:
        out = []
        for d in DATASETS:
            self.fetches += 1
            top = self.tmp / f"fetch-{self.fetches}"
            top.mkdir()
            key = (who[0], d, who[1])
            for name, text in self.store.get(key, {}).items():
                if since is None or self.wrote.get(key, {}).get(name, "") > since:
                    (top / name).write_text(text)
            out += [f"--{flag}", f"{d}={top}"]
        return out

    def go(self, *extra: str, run: bool = True) -> int:
        argv = ["replace", FROM, TO, "--root", str(self.root), "--examples", "--base", self.base]
        argv += ["--site", str(self.site), "--inventory", str(self.tmp / "inventory.yml")]
        argv += ["--services", str(self.services), "--ledger", str(self.root / "ledger")]
        if run:
            argv += ["--run", "--record", str(self.record)]
        args = cli._parser().parse_args([*argv, *extra])
        return replace.main(args, run=self.run, now=self.now)

    def claimed(self) -> list[str]:
        """``--evidence``: what hnx conform report writes for TO's claimed version."""
        doc = build_report(self.root, "fake", mutants=False, capabilities=["object-store"])
        entry = doc["capabilities"]["object-store"]
        entry["provenance"]["adapter"] = "homelabnext.conform.adapters.s3:make_object_store"
        path = self.tmp / "evidence.json"
        path.write_text(json.dumps(doc))
        return ["--evidence", str(path)]

    # the walk
    def compared(self) -> None:
        assert self.go(*self.migrated()) == 1
        self.evidence()

    def state(self) -> dict:
        return json.loads(self.record.with_name("swap.state.json").read_text())

    def switched(self) -> None:
        """Compared, then a late write, then the whole switch."""
        self.compared()
        self.write(OLD, "c.bin", "late")
        assert self.go("--switch") == 1
        mark = self.state()["mark"]
        assert self.go("--switch", *self.fetch("delta", OLD, mark), *self.fetch("final", OLD)) == 1
        assert self.go("--switch", *self.fetch("final-reexport", SHADOW), *self.claimed()) == 0

    def selected(self) -> str:
        return yaml.safe_load(self.site.read_text())["slots"]["object-store"][0]["provider"]

    def primary(self) -> str:
        rows = yaml.safe_load(self.services.read_text())["services"]
        return next(n for n in ("samples", "samples-next") if "standing" not in rows[n])

    def texts(self) -> tuple[str, str]:
        return self.site.read_text(), self.services.read_text()

    def later(self, days: int) -> None:
        self.now = NOW + dt.timedelta(days=days)


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    """The real-date bound of a promotion, held to the tests' clock."""
    monkeypatch.delenv("HNX_TODAY", raising=False)
    monkeypatch.setattr(ms, "_real_today", lambda: NOW.date())


def test_writes_between_migrate_and_switch_reach_to(tmp_path, capsys):
    lab = World(tmp_path)
    before = lab.texts()
    lab.switched()
    out = capsys.readouterr().out
    assert "nothing is committed or deployed" in out and "7 day(s) left" in out
    assert (FROM, "samples") in lab.stopped
    for d in DATASETS:
        assert lab.store[(TO, d, "samples")]["c.bin"] == "late"
    assert (lab.selected(), lab.primary()) == (TO, "samples-next")
    # only the provider's name moved in the site file
    assert lab.site.read_text() == before[0].replace(FROM, TO, 1)
    record = lab.swap()["switch"]
    assert record["on"] == "2026-01-15" and record["promotion"]["rollback_days"] == 7
    assert lab.go() == 0
    assert "is kept until 2026-01-22" in capsys.readouterr().out
    assert lab.go("--abandon") == 1
    assert "was switched" in capsys.readouterr().err


def test_a_patch_leaves_the_working_tree_alone(tmp_path):
    lab = World(tmp_path)
    lab.compared()
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    assert lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD)) == 1
    before = lab.texts()
    patch = tmp_path / "switch.patch"
    args = [*lab.fetch("final-reexport", SHADOW), *lab.claimed(), "--patch", str(patch)]
    assert lab.go("--switch", *args) == 0
    assert lab.texts() == before
    _git(lab.root, "apply", str(patch))
    assert (lab.selected(), lab.primary()) == (TO, "samples-next")


@pytest.mark.parametrize(
    "book",
    ["stop", "delta", "final", "delta-import", "delta-reexport", "adopt", "second-write"],
)
@pytest.mark.parametrize("how", ["goes-on", "undone"])
def test_an_interrupted_switch_goes_on_or_is_undone(tmp_path, monkeypatch, book, how):
    lab = World(tmp_path)
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    before = lab.texts()
    real = replace_switch.atomic_write_text

    def torn(path, text, **kw):
        if Path(path) == lab.services:
            raise OSError("disk full")
        real(path, text, **kw)

    if book == "second-write":
        monkeypatch.setattr(replace_switch, "atomic_write_text", torn)
    else:
        lab.fail = f"swap.{book}.yml"

    def step() -> int:
        given = lab.claimed()
        if lab.record.with_name("swap.stopped").exists():
            given += lab.fetch("delta", OLD, lab.state()["mark"]) + lab.fetch("final", OLD)
        if lab.record.with_name("swap.delta-imported").exists() and book != "delta-reexport":
            given += lab.fetch("final-reexport", SHADOW)
        return lab.go("--switch", *given)

    codes = [step() for _ in range(3)]
    assert 0 not in codes[:1]
    lab.fail = None
    monkeypatch.setattr(replace_switch, "atomic_write_text", real)
    if how == "undone":
        assert lab.go("--undo") == 0
        assert lab.texts() == before and not lab.stopped
        assert "switch" not in lab.swap()
        return
    for _ in range(3):
        if lab.selected() == TO and lab.primary() == "samples-next":
            break
        if lab.record.with_name("swap.delta-imported").exists():
            lab.go("--switch", *lab.fetch("final-reexport", SHADOW), *lab.claimed())
        else:
            step()
    assert (lab.selected(), lab.primary()) == (TO, "samples-next")
    assert lab.store[(TO, DATASETS[0], "samples")]["c.bin"] == "late"


def test_a_delta_that_misses_a_write_or_a_deletion_stops(tmp_path, capsys):
    lab = World(tmp_path)
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    assert lab.go("--switch") == 1
    before = lab.texts()
    mark = lab.state()["mark"]
    args = [*lab.fetch("delta", OLD, "9999"), *lab.fetch("final", OLD)]
    assert lab.go("--switch", *args) == 1
    assert "a write is not in the delta" in capsys.readouterr().err
    for d in DATASETS:
        del lab.store[(FROM, d, "samples")]["a.bin"]
    args = [*lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD)]
    assert lab.go("--switch", *args) == 1
    assert "deleted something" in capsys.readouterr().err
    assert lab.texts() == before


def test_to_changed_since_the_comparison_stops_the_switch(tmp_path, capsys):
    lab = World(tmp_path)
    lab.compared()
    before = lab.texts()
    for d in DATASETS:
        lab.store[(*SHADOW[:1], d, SHADOW[1])]["x.bin"] = "not FROM's"
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    assert lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD)) == 1
    assert lab.go("--switch", *lab.fetch("final-reexport", SHADOW)) == 1
    assert f"{TO} does not hold what {FROM} holds" in capsys.readouterr().err
    assert lab.texts() == before


def test_a_changed_role_stops_the_switch_before_from_is_touched(tmp_path, capsys):
    lab = World(tmp_path)
    lab.compared()
    (lab.examples / TO / "roles/other_object_store/tasks/main.yml").write_text("- debug: {}\n")
    assert lab.go("--switch") == 1
    assert "changed since the comparison" in capsys.readouterr().err
    assert not lab.stopped


@pytest.mark.parametrize(
    "kw,said",
    [({"since": False}, "has no mark"), ({"adopt": False}, "has no adopt")],
)
def test_a_role_that_cannot_carry_the_delta_stops_before_from_is_touched(
    tmp_path, capsys, kw, said
):
    lab = World(tmp_path, **kw)
    lab.compared()
    assert lab.go("--switch") == 1
    assert said in capsys.readouterr().err
    assert not lab.stopped


def test_started_empty_switches_without_a_delta(tmp_path):
    lab = World(tmp_path, since=False, adopt=False)
    args = ["--report", lab.report(), "--start-empty", "samples are scratch files"]
    assert lab.go(*args, "--decided-by", "operator") == 1
    where = lab.root / "examples" / "compare"
    where.mkdir()
    raw = json.dumps({"slot": "object-store", "equivalence": "exact",
                      "corpus": [{"id": "one", "input": "x"}]}).encode()  # fmt: skip
    (where / "object-store.json").write_bytes(raw)
    report = {"slot": "object-store", "instance": "samples", "from": FROM, "to": TO,
              "corpus_sha256": replace_switch.hashlib.sha256(raw).hexdigest(),
              "export_manifest_sha256": None,
              "answers": {"from": {"one": "s"}, "to": {"one": "s"}}}  # fmt: skip
    (where / f"{FROM}--{TO}.object-store.samples.json").write_text(json.dumps(report))
    lab.commit("evidence")
    assert lab.go("--switch", *lab.claimed()) == 0
    assert lab.selected() == TO and (FROM, "samples") in lab.stopped
    assert "swap.delta.yml" not in lab.playbooks()


def test_two_runs_at_once(tmp_path, capsys):
    lab = World(tmp_path)
    lab.compared()
    with replace.remove.one_run(lab.record, "replacement"):
        assert lab.go("--switch") == 1
    assert "in use by another replacement" in capsys.readouterr().err
    assert not lab.stopped


@pytest.mark.parametrize("field", ["on", "promotion", "base"])
def test_a_changed_switch_record_stops_the_run(tmp_path, capsys, field):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    doc = lab.swap()
    if field == "on":
        doc["switch"]["on"] = "2025-12-01"
    elif field == "promotion":
        doc["switch"]["promotion"]["until"] = "2025-12-08"
    else:
        doc["switch"]["base"] = lab.base
    lab.record.write_text(json.dumps(doc))
    lab.later(20)
    capsys.readouterr()
    assert lab.go("--decommission") == 1
    err = capsys.readouterr().err
    assert "the record's switch" in err or "was edited" in err
    assert "swap.remove.yml" not in str(lab.playbooks())


def test_a_merge_rollback_restores_from_with_tos_writes(tmp_path, capsys):
    lab = World(tmp_path, merge=True)
    before = lab.texts()
    lab.switched()
    switched = lab.texts()
    lab.commit("switch merged")
    lab.write(NEW, "d.bin", "new")
    lab.later(3)
    assert lab.go("--rollback") == 1
    cut = lab.swap()["switch"]["cut"]
    args = [*lab.fetch("delta-back", NEW, cut), *lab.fetch("final-back", NEW)]
    assert lab.go("--rollback", *args) == 1
    assert lab.texts() == switched
    assert lab.go("--rollback", *lab.fetch("reexport-back", OLD)) == 0
    for d in DATASETS:
        assert lab.store[(FROM, d, "samples")] == {
            "a.bin": "alpha", "b.bin": "bravo", "c.bin": "late", "d.bin": "new"
        }  # fmt: skip
    assert (lab.selected(), lab.primary()) == (FROM, "samples")
    assert yaml.safe_load(lab.services.read_text()) == yaml.safe_load(before[1])
    assert (FROM, "samples") not in lab.stopped and (TO, "samples") in lab.stopped
    assert lab.swap()["rollback"]["writes"] == "merged"
    assert lab.go("--rollback") == 0
    assert lab.go("--switch") == 1
    assert "new record" in capsys.readouterr().err


def test_a_rollback_without_merge_records_the_loss_and_needs_approval(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    lab.write(NEW, "d.bin", "new")
    switched = lab.texts()
    capsys.readouterr()
    assert lab.go("--rollback") == 1
    err = capsys.readouterr().err
    assert "is lost" in err and "does not declare import_mode: merge" in err
    word = err.split("--accept-loss ")[1].split()[0]
    assert lab.go("--rollback", "--accept-loss", "0" * 12, "--decided-by", "operator") == 1
    assert lab.go("--rollback", "--accept-loss", word) == 1
    assert lab.texts() == switched and "rollback" not in lab.swap()
    assert lab.go("--rollback", "--accept-loss", word, "--decided-by", "operator") == 0
    said = lab.swap()["rollback"]
    assert said["writes"] == "lost" and said["approved_by"] == "operator"
    assert "d.bin" not in lab.store[(FROM, DATASETS[0], "samples")]
    assert lab.selected() == FROM


@pytest.mark.parametrize("book", ["back-stop", "resume", "second-write"])
def test_an_interrupted_rollback_goes_on(tmp_path, monkeypatch, capsys, book):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    assert lab.go("--rollback") == 1
    word = capsys.readouterr().err.split("--accept-loss ")[1].split()[0]
    args = ["--rollback", "--accept-loss", word, "--decided-by", "operator"]
    real = replace_switch.atomic_write_text

    def torn(path, text, **kw):
        if Path(path) == lab.services:
            raise OSError("disk full")
        real(path, text, **kw)

    if book == "second-write":
        monkeypatch.setattr(replace_switch, "atomic_write_text", torn)
    else:
        lab.fail = f"swap.{book}.yml"
    assert lab.go(*args) != 0
    lab.fail = None
    monkeypatch.setattr(replace_switch, "atomic_write_text", real)
    assert lab.go(*args) == 0
    assert (lab.selected(), lab.primary()) == (FROM, "samples")
    assert (FROM, "samples") not in lab.stopped


def test_a_merge_that_cannot_carry_a_deletion_can_be_given_up(tmp_path, capsys):
    lab = World(tmp_path, merge=True)
    lab.switched()
    lab.commit("switch merged")
    lab.write(NEW, "d.bin", "new")
    for d in DATASETS:
        del lab.store[(TO, d, "samples")]["a.bin"]
    assert lab.go("--rollback") == 1
    cut = lab.swap()["switch"]["cut"]
    args = [*lab.fetch("delta-back", NEW, cut), *lab.fetch("final-back", NEW)]
    assert lab.go("--rollback", *args) == 1
    assert "a merge cannot carry that" in capsys.readouterr().err
    assert (TO, "samples") in lab.stopped
    assert lab.go("--undo") == 0
    assert (TO, "samples") not in lab.stopped and lab.selected() == TO


def test_no_rollback_after_the_window(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    lab.later(8)
    switched = lab.texts()
    assert lab.go("--rollback") == 1
    assert "window ended on 2026-01-22" in capsys.readouterr().err
    assert lab.texts() == switched


def _census(lab: World, *labelled: tuple[str, str], volumes: bool = True) -> list[str]:
    doc = {"schema_version": "1.0", "tables": [], "units": [], "rows": [], "mcp_servers": [],
           "agents": []}  # fmt: skip
    doc["labelled"] = {k: [] for k in ("sso_clients", "dns_records", "firewall_rules", "secrets")}
    doc["labelled"]["dns_records"] = [{"name": n, "label": lb} for n, lb in labelled]
    if volumes:
        doc["volumes"] = [{"host": "data", "found": [], "unused_anonymous": 0, "unread": []}]
    path = lab.tmp / "census.json"
    path.write_text(json.dumps(doc))
    snapshot = lab.tmp / "snapshot.json"
    snapshot.write_text(json.dumps({"secrets": {"names": []}}))
    return ["--running", str(path), "--snapshot", str(snapshot)]


def test_decommission_waits_for_the_window_and_close_for_the_census(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.later(20)
    assert lab.go("--decommission") == 1
    assert "not merged" in capsys.readouterr().err
    lab.later(0)
    lab.commit("switch merged")
    lab.later(7)
    assert lab.go("--decommission") == 1
    assert "window runs until" in capsys.readouterr().err
    assert "swap.remove.json" not in [p.name for p in lab.record.parent.iterdir()]
    lab.later(8)
    kept = lab.texts()
    lab.go("--decommission")
    assert f"handing {FROM} to hnx modules remove" in capsys.readouterr().out
    assert lab.record.with_name("swap.remove.json").exists() and lab.texts() == kept
    manifest = lab.examples / FROM / "module.yml"
    was = manifest.read_text()
    assert lab.go("--close") == 1
    assert "not measured" in capsys.readouterr().err
    assert lab.go("--close", *_census(lab, ("old.example.com/A", FROM))) == 1
    assert "still sees" in capsys.readouterr().err
    assert manifest.read_text() == was
    assert lab.go("--close", *_census(lab, volumes=False)) == 1
    assert "volumes" in capsys.readouterr().err and manifest.read_text() == was
    assert lab.go("--close", *_census(lab)) == 1
    assert "not revoked" in capsys.readouterr().err
    revoked = [f"--revoked=secret:{FROM}/{n}" for n in ("access-key", "admin-token")]
    lab.go("--decommission", *revoked)
    assert lab.go("--close", *_census(lab)) == 0
    doc = yaml.safe_load(manifest.read_text())
    assert (doc["status"], doc["replaced_by"]) == ("retired", TO)
    assert manifest.read_text().startswith("# SPDX")
    assert lab.swap()["close"]["ledger"] == UID
    assert lab.go("--close", *_census(lab)) == 0


# ------------------------------------------------------------------------- broken by a reader


def _until_import(lab: World) -> None:
    """A switch that stops FROM, takes its trees and fails at the delta import."""
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    lab.fail = "swap.delta-import.yml"
    assert lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD)) == 1
    lab.fail = None


def _switch_to_the_end(lab: World) -> None:
    lab.go("--switch")
    mark = lab.state()["mark"]
    lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD))
    assert lab.go("--switch", *lab.fetch("final-reexport", SHADOW), *lab.claimed()) == 0


@pytest.mark.parametrize("recap", [True, False])
def test_from_running_again_drops_the_trees_of_the_switch(tmp_path, capsys, recap):
    lab = World(tmp_path)
    _until_import(lab)
    before = lab.texts()
    lab.stopped.discard(OLD)
    lab.write(OLD, "d.bin", "after the failure")
    lab.recap = recap
    old = lab.fetch("final-reexport", SHADOW)
    capsys.readouterr()
    assert lab.go("--switch", *old, *lab.claimed()) == 1
    said = capsys.readouterr()
    assert "start afresh" in said.out and lab.texts() == before
    assert f"{FROM} takes no writes now" in said.err and "--undo" in said.err
    if recap:
        _switch_to_the_end(lab)
        assert lab.store[(TO, DATASETS[0], "samples")]["d.bin"] == "after the failure"


def test_to_running_again_drops_the_trees_of_the_rollback(tmp_path, capsys):
    lab = World(tmp_path, merge=True)
    lab.switched()
    lab.commit("switch merged")
    lab.write(NEW, "d.bin", "new")
    assert lab.go("--rollback") == 1
    cut = lab.swap()["switch"]["cut"]
    lab.fail = "swap.back-import.yml"
    args = [*lab.fetch("delta-back", NEW, cut), *lab.fetch("final-back", NEW)]
    assert lab.go("--rollback", *args) == 1
    lab.fail = None
    lab.stopped.discard(NEW)
    lab.write(NEW, "e.bin", "after the failure")
    capsys.readouterr()
    assert lab.go("--rollback") == 1
    said = capsys.readouterr()
    assert "start afresh" in said.out and f"{TO} takes no writes now" in said.err
    args = [*lab.fetch("delta-back", NEW, cut), *lab.fetch("final-back", NEW)]
    assert lab.go("--rollback", *args) == 1
    assert lab.go("--rollback", *lab.fetch("reexport-back", OLD)) == 0
    assert lab.store[(FROM, DATASETS[0], "samples")]["e.bin"] == "after the failure"


def test_a_hand_written_rollback_skips_nothing(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    doc = lab.swap() | {"rollback": {"on": "2026-01-16", "writes": "none"}}
    lab.record.write_text(json.dumps(doc))
    switched = lab.texts()
    assert lab.go("--rollback") == 1
    assert "--accept-loss" in capsys.readouterr().err and lab.texts() == switched
    lab.record.write_text(json.dumps(doc))
    lab.later(30)
    assert lab.go("--rollback") == 1
    assert "window ended" in capsys.readouterr().err and lab.texts() == switched


def test_both_sides_stopped_has_a_way_out(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    lab.later(7)
    assert lab.go("--rollback") == 1
    word = capsys.readouterr().err.split("--accept-loss ")[1].split()[0]
    lab.half = "swap.back-stop.yml"
    assert lab.go("--rollback", "--accept-loss", word, "--decided-by", "operator") == 1
    assert f"{TO} takes no writes now" in capsys.readouterr().err
    assert {OLD, NEW} <= lab.stopped
    lab.half = None
    lab.later(8)
    assert lab.go("--rollback") == 1
    assert "--undo" in capsys.readouterr().err
    assert lab.go("--undo") == 0
    assert NEW not in lab.stopped and lab.selected() == TO


@pytest.mark.parametrize("flag", ["delta", "final", "final-reexport"])
def test_a_tree_of_the_switch_is_held_to_the_destination(tmp_path, capsys, flag):
    lab = World(tmp_path)
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    trees = {"delta": lab.fetch("delta", OLD, mark), "final": lab.fetch("final", OLD)}
    if flag == "final-reexport":
        assert lab.go("--switch", *trees["delta"], *trees["final"]) == 1
        trees = {flag: lab.fetch(flag, SHADOW)}
    with tempfile.TemporaryDirectory() as outside:  # beside tmp, not beneath it
        key, _, path = trees[flag][1].partition("=")
        moved = Path(outside) / "tree"
        shutil.copytree(path, moved)  # copytree keeps the files' times
        trees[flag][1] = f"{key}={moved}"
        capsys.readouterr()
        assert lab.go("--switch", *[x for t in trees.values() for x in t], *lab.claimed()) == 1
    err = capsys.readouterr().err
    assert f"--{flag} " in err and "no TLP ceiling is declared" in err
    assert flag not in lab.state() or not lab.state()[flag]


def _green_world(tmp_path: Path, ceiling: str) -> World:
    """A merge slot whose moved data is green, TO's own undeclared (so red)."""
    lab = World(tmp_path, merge=True)
    path = lab.examples / "external-collector" / "module.yml"
    doc = yaml.safe_load(path.read_text())
    for d in doc["data"]:
        d["tlp"] = "green"
    path.write_text(yaml.safe_dump(doc))
    _declare(lab, ceiling)
    return lab


def _declare(lab: World, ceiling: str) -> None:
    site = yaml.safe_load(lab.site.read_text())
    site["export_destinations"] = [{"path": str(lab.tmp), "ceiling": ceiling, "why": "tests"}]
    lab.site.write_text(yaml.safe_dump(site, sort_keys=False))
    lab.commit(f"a {ceiling} destination")


def _refused_with_nothing_stopped(lab: World, step: str, capsys) -> None:
    ran, stopped = lab.playbooks(), set(lab.stopped)
    capsys.readouterr()
    assert lab.go(step) == 1
    err = capsys.readouterr().err
    assert "nothing was stopped" in err and "(red)" in err, err
    assert lab.stopped == stopped
    assert not [p for p in lab.playbooks()[len(ran) :] if "stop" in p]


def test_a_switch_whose_rollback_has_no_destination_stops_nothing(tmp_path, capsys):
    lab = _green_world(tmp_path, "green")
    lab.compared()
    _refused_with_nothing_stopped(lab, "--switch", capsys)


def test_a_rollback_with_no_destination_stops_nothing(tmp_path, capsys):
    lab = _green_world(tmp_path, "red")
    lab.switched()
    lab.commit("switch merged")
    _declare(lab, "green")
    _refused_with_nothing_stopped(lab, "--rollback", capsys)


def test_a_half_written_switch_with_no_rollback_destination_stops_nothing(
    tmp_path, monkeypatch, capsys
):
    lab = _green_world(tmp_path, "red")
    lab.compared()
    real = replace_switch.atomic_write_text

    def torn(path, text, **kw):
        if Path(path) == lab.services:
            raise OSError("disk full")
        real(path, text, **kw)

    monkeypatch.setattr(replace_switch, "atomic_write_text", torn)
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD))
    assert lab.go("--switch", *lab.fetch("final-reexport", SHADOW), *lab.claimed()) != 0
    monkeypatch.setattr(replace_switch, "atomic_write_text", real)
    half = lab.site.read_text()
    _git(lab.root, "stash", "-q")
    _declare(lab, "green")
    lab.site.write_text(half.replace("ceiling: red", "ceiling: green"))
    _refused_with_nothing_stopped(lab, "--switch", capsys)


def test_the_plan_names_a_merge_rollbacks_need(tmp_path, capsys):
    lab = _green_world(tmp_path, "green")
    assert lab.go(run=False) == 0
    out = capsys.readouterr().out
    assert "samples is green: may be kept under" in out
    assert "samples at a rollback is red: BLOCKED" in out


def test_what_to_wrote_takes_its_label_from_tos_datasets_too(tmp_path):
    def held(label):
        return (None, {"data": [{"id": "samples", "tlp": label} if label else {"id": "samples"}]})

    def label(frm, to, **kw):
        r = SimpleNamespace(to="new", trusted_manifest={"old": held(frm), "new": held(to)}.get)
        return str(replace_migrate.label_of(r, "old.samples@a", **kw))

    assert label("green", None) == "green"
    assert label("green", None, to_wrote=True) == "red"
    assert label("green", "amber", to_wrote=True) == "amber"
    assert label("amber", "clear", to_wrote=True) == "amber"
    assert label(None, "clear") == "red"
    nothing = SimpleNamespace(to="new", trusted_manifest=lambda mid: (None, {}))
    assert str(replace_migrate.label_of(nothing, "old.samples")) == "red"
    frm_only = {"old": held("clear"), "new": (None, {})}
    bare = SimpleNamespace(to="new", trusted_manifest=frm_only.get)
    assert str(replace_migrate.label_of(bare, "old.samples", to_wrote=True)) == "red"


def test_the_trees_of_a_rollback_are_judged_as_what_to_wrote(tmp_path, monkeypatch):
    lab = World(tmp_path, merge=True)
    lab.switched()
    lab.commit("switch merged")
    seen = []
    real = replace_migrate.may_hold

    def spy(r, flag, trees, **kw):
        seen.append((flag, kw.get("to_wrote", False)))
        return real(r, flag, trees, **kw)

    monkeypatch.setattr(replace_migrate, "may_hold", spy)
    lab.go("--rollback")
    lab.go(
        "--rollback",
        *lab.fetch("delta-back", (TO, "samples")),
        *lab.fetch("final-back", (TO, "samples")),
    )
    assert ("--delta-back", True) in seen and ("--final-back", True) in seen, seen


def test_the_window_counts_from_the_merge(tmp_path, capsys, monkeypatch):
    lab = World(tmp_path)
    lab.switched()
    lab.later(10)
    lab.commit("switch merged ten days later")
    lab.later(17)
    assert lab.go("--decommission") == 1
    assert "window runs until 2026-02-01" in capsys.readouterr().err
    assert lab.go("--rollback") == 1
    assert "--accept-loss" in capsys.readouterr().err
    lab.later(18)
    assert lab.go("--rollback") == 1
    assert "window ended on 2026-02-01" in capsys.readouterr().err
    # a history cut off before the merge: neither way, whatever the day
    monkeypatch.setattr(replace_switch, "merged_day", lambda *a: None, raising=False)
    for step in ("--decommission", "--rollback"):
        assert lab.go(step) == 1
        assert "cannot be found" in capsys.readouterr().err


def test_a_moved_site_file_only_makes_the_window_longer(tmp_path, capsys):
    lab = World(tmp_path)
    lab.switched()
    lab.commit("switch merged")
    lab.later(5)
    lab.site = lab.site.rename(lab.site.with_name("moved-modules.yml"))
    lab.commit("the site file has another name")
    lab.later(12)  # seven days after the move, twelve after the merge
    assert lab.go("--decommission") == 1
    assert "window runs until 2026-01-27" in capsys.readouterr().err
    lab.later(13)
    assert lab.go("--rollback") == 1
    assert "window ended on 2026-01-27" in capsys.readouterr().err


@pytest.mark.parametrize("patch", [True, False])
def test_undo_says_that_a_copy_of_the_switch_must_be_discarded(tmp_path, capsys, patch):
    lab = World(tmp_path)
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD))
    extra = ["--patch", str(tmp_path / "switch.patch")] if patch else []
    args = [*lab.fetch("final-reexport", SHADOW), *lab.claimed(), *extra]
    assert lab.go("--switch", *args) == 0
    capsys.readouterr()
    assert lab.go("--undo") == 0
    assert "must be discarded" in capsys.readouterr().out


def test_a_half_written_switch_stops_from_again_first(tmp_path, monkeypatch, capsys):
    lab = World(tmp_path)
    lab.compared()
    lab.write(OLD, "c.bin", "late")
    real = replace_switch.atomic_write_text

    def torn(path, text, **kw):
        if Path(path) == lab.services:
            raise OSError("disk full")
        real(path, text, **kw)

    monkeypatch.setattr(replace_switch, "atomic_write_text", torn)
    assert lab.go("--switch") == 1
    mark = lab.state()["mark"]
    lab.go("--switch", *lab.fetch("delta", OLD, mark), *lab.fetch("final", OLD))
    assert lab.go("--switch", *lab.fetch("final-reexport", SHADOW), *lab.claimed()) != 0
    monkeypatch.setattr(replace_switch, "atomic_write_text", real)
    lab.stopped.discard(OLD)
    lab.write(OLD, "d.bin", "after the failure")
    half = lab.texts()
    capsys.readouterr()
    assert lab.go("--switch") == 1
    assert "--undo" in capsys.readouterr().err and lab.texts() == half
    assert OLD in lab.stopped
    assert lab.go("--switch") == 1  # and it stays unfinished
    assert lab.go("--undo") == 0
    _switch_to_the_end(lab)
    assert lab.store[(TO, DATASETS[0], "samples")]["d.bin"] == "after the failure"
