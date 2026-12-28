# SPDX-License-Identifier: Apache-2.0
"""``hnx modules remove`` (ADR-0040 plan step 12) on fakes: the example collector, and a small
synthetic module that can be proven gone."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.broker import request_digest
from homelabnext.modules import cli, remove

ROOT = Path(__file__).resolve().parents[2]
MOD = "external-collector"
ROW = "external-collector-receiver"
CHAIN = "m_external_collector__receiver"
NOW = dt.datetime(2026, 1, 15, 10, 0, tzinfo=dt.UTC)


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


class Lab:
    """A repository whose base commit selects the module, and whose tree no longer does."""

    def __init__(
        self,
        tmp: Path,
        module: str = MOD,
        *,
        extra: dict | None = None,
        others: tuple[dict, ...] = (),
        swap: tuple[str, str] | None = None,
        ceiling: str | None = "red",
        where: str = ".",
        rows_now: dict | None = None,
        row: dict | None = None,
    ) -> None:
        self.tmp, self.module = tmp, module
        self.root = tmp / "repo"
        examples = self.root / "examples" / "modules"
        shutil.copytree(ROOT / "examples" / "modules", examples)
        self.site = self.root / "site.yml"
        self.services = self.root / "services.yml"
        source = "example-object-store" if swap else MOD
        rows = yaml.safe_load((examples / source / "registry/services.yml").read_text())["services"]
        if swap:  # the registry names a provider's row by its instance
            rows = {swap[0]: rows["object-store"] | (row or {})}
        else:
            rows = {k: v | (row or {}) for k, v in rows.items()}
        site = yaml.safe_load((examples / "sites/small-lab.yml").read_text())
        if ceiling:  # every copy a test fetches lies under tmp
            site["export_destinations"] = [
                {"path": str(tmp / where), "ceiling": ceiling, "why": "tests"}
            ]
        self.mod_dir = examples / module
        for doc in (extra, *others):
            if doc is not None:
                (examples / doc["id"]).mkdir()
                (examples / doc["id"] / "module.yml").write_text(yaml.safe_dump(doc))
                site["features"][doc["id"]] = {}
        if extra is None:
            book = self.mod_dir / "playbooks" / "remove.yml"
            book.parent.mkdir()
            book.write_text("- hosts: all\n  tasks: []\n")
        if swap:
            site["slots"]["object-store"][0]["instance"] = swap[0]
        self.site.write_text(yaml.safe_dump(site))
        self.services.write_text(yaml.safe_dump({"services": rows}))
        _git(self.root, "init", "-q")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-qm", "base")
        self.base = _git(self.root, "rev-parse", "HEAD")
        if swap:
            line = site["slots"]["object-store"][0]
            line |= {"provider": "other-object-store", "instance": swap[1]}
            rows = {swap[1]: rows[swap[0]] | {"impl": "other"}}
        else:
            del site["features"][module]
            site.get("grants", {}).get("egress", {}).pop(module, None)
            rows = {} if module == MOD else rows
        self.site.write_text(yaml.safe_dump(site))
        self.services.write_text(
            yaml.safe_dump({"services": rows if rows_now is None else rows_now})
        )
        self.record = tmp / "state" / "removal.json"
        self.ran: list[list[str]] = []
        self.hosts = 1
        self.fail = False
        self.now = NOW
        self.broker = self.manifest()

    def manifest(self, **action) -> Path:
        entry = {"action": "module.reconcile", "tier": "execute", "handler": "handlers/x.sh"}
        entry |= {"requires_approval": True} | action
        grant = {"profile": "profile:operator", "actions": [entry["action"]]}
        doc = {"manifest_id": "lab", "default": "deny", "mode": "enforce", "actions": [entry]}
        doc["grants"] = [grant | {"max_tier": "privileged"}]
        doc["approvers"] = [{"issuer": "sso", "subject": s} for s in ("approver-one", "operator")]
        path = self.tmp / "broker.json"
        path.write_text(json.dumps(doc))
        return path

    def run(self, argv: list[str], timeout: int) -> tuple[int, str]:
        self.ran.append(argv)
        if "--list-hosts" in argv:
            return 0, f"  play #1\n    hosts ({self.hosts}):\n"
        return (2 if self.fail else 0), ""

    def playbooks(self) -> list[str]:
        return [Path(a[-1]).name for a in self.ran if "--list-hosts" not in a]

    def census(self, *, tables=(), **labelled) -> str:
        kinds = ("units", "rows", "mcp_servers", "agents")
        doc = {"schema_version": "1.0", "tables": list(tables)}
        doc |= {k: [] for k in kinds}
        doc["labelled"] = {
            k: [{"name": n, **({"label": lb} if lb else {})} for n, lb in labelled.get(k, ())]
            for k in ("sso_clients", "dns_records", "firewall_rules", "secrets")
        }
        path = self.tmp / "census.json"
        path.write_text(json.dumps(doc))
        return str(path)

    def go(self, *extra: str, run: bool = True) -> int:
        argv = ["remove", self.module, "--root", str(self.root), "--examples", "--base", self.base]
        argv += ["--site", str(self.site), "--services", str(self.services)]
        argv += ["--inventory", str(self.tmp / "inventory.yml")]
        if run:
            argv += ["--run", "--record", str(self.record)]
        args = cli._parser().parse_args([*argv, *extra])
        return remove.main(args, run=self.run, now=self.now)

    def doc(self) -> dict:
        return json.loads(self.record.read_text())

    def exports(self) -> list[str]:
        out = []
        for name in ("sessions", "samples", "report", "findings"):
            copy = self.tmp / f"copy-{name}"
            copy.write_text(f"{name}\n")
            out += ["--export", f"{name}={copy}"]
        return out

    def listed(self, kind: str) -> list[str]:
        path = self.record.with_name(f"removal.reconcile.{kind}.json")
        return json.loads(path.read_text())["delete"]

    def approvals(self, *, change=None, manifest: bool = True, **approval) -> list[str]:
        out = []
        for i, path in enumerate(sorted(self.record.parent.glob("removal.proposal.*.json"))):
            req = json.loads(path.read_text())
            req |= {"request_id": f"req-{i}", "actor": "profile:operator"}
            req["created"] = "2026-01-15T09:00:00Z"
            if change:
                change(req["params"])
            req["digest"] = request_digest(req)
            ok = {"approval_id": f"appr-{i}", "request_id": req["request_id"]}
            ok |= {"request_digest": req["digest"], "decision": "approved"}
            ok |= {"approved_at": "2026-01-15T09:55:00Z"}
            ok |= {"approver": {"subject": "approver-one", "issuer": "sso"}} | approval
            receipt = self.tmp / f"receipt-{i}.json"
            receipt.write_text(json.dumps({"request": req, "approval": ok}))
            out += ["--approval", str(receipt)]
        return [*out, "--broker-manifest", str(self.broker)] if manifest else out


def _everything() -> dict:
    """A census holding the module's objects, another's, and forged and unlabelled ones."""
    other = "example-object-store"
    return {
        "tables": ["table:external_collector.sessions", "table:external_collector.forged"],
        "dns_records": [
            (f"{MOD}.example.com/A", MOD),
            ("samples.example.com/A", MOD),  # a forged label: never this module's row
            (f"{ROW}.example.com/A", MOD),  # a primary row does not answer by its name
            (f"{MOD}.example.com/TXT", other),
            (f"{MOD}.example.com/AAAA", None),
        ],
        "firewall_rules": [(CHAIN, MOD), ("m_example_lake__lake", MOD)],
        "secrets": [("secret:external-collector/not-declared", MOD)],
        "sso_clients": [("samples", MOD)],
    }


def test_the_plan_changes_nothing_and_says_what_would_happen(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go("--running", lab.census(**_everything()), run=False) == 0
    out = capsys.readouterr().out
    assert "export: sessions, samples, report, findings" in out
    assert "playbook: playbooks/remove.yml" in out
    assert f"reconcile firewall_rules: {CHAIN}\n" in out
    assert f"tombstone dns_names: {MOD}\n" in out
    assert not lab.ran and not lab.record.parent.exists()


def test_refused_while_selected_or_depended_on(tmp_path, capsys):
    lab = Lab(tmp_path)
    _git(lab.root, "checkout", "--", "site.yml")
    assert lab.go() == 1
    assert "the site still selects external-collector" in capsys.readouterr().err
    lab.module = "example-object-store"
    site = yaml.safe_load(lab.site.read_text())
    site["slots"]["object-store"] = "none"
    lab.site.write_text(yaml.safe_dump(site))
    assert lab.go() == 1
    assert "external-collector needs object-store" in capsys.readouterr().err
    assert not lab.ran and not lab.record.exists()


def test_export_comes_first_and_needs_a_receipt(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go() == 1
    assert "waiting for the export of sessions" in capsys.readouterr().err
    assert lab.playbooks() == ["removal.export.yml"]
    plays = json.loads(lab.record.with_name("removal.export.yml").read_text())
    assert [p["hosts"] for p in plays] == ["mod_external_collector_receiver"]
    assert lab.go(*lab.exports()) == 1
    assert lab.playbooks() == ["removal.export.yml", "remove.yml"]  # export ran once
    got = lab.doc()["exports"]["sessions"]
    assert got["size"] == 9 and len(got["sha256"]) == 64


@pytest.mark.parametrize("bad", ["empty", "link", "unknown"])
def test_a_copy_that_is_no_export_stops_it(tmp_path, bad):
    lab = Lab(tmp_path)
    args = lab.exports()
    if bad == "empty":
        (tmp_path / "copy-samples").write_text("")
    elif bad == "link":
        (tmp_path / "copy-samples").unlink()
        (tmp_path / "copy-samples").symlink_to(tmp_path / "copy-report")
    else:
        args = ["--export", f"nothing={tmp_path / 'copy-report'}"]
    assert lab.go(*args) in (1, 2)
    assert "remove.yml" not in lab.playbooks()


@pytest.mark.parametrize("ceiling", [None, "amber"])
def test_with_no_destination_for_an_export_nothing_is_run(tmp_path, capsys, ceiling):
    lab = Lab(tmp_path, ceiling=ceiling)
    assert lab.go(*lab.exports()) == 1
    err = capsys.readouterr().err
    assert "no directory under export_destinations" in err and "sessions (red)" in err
    assert lab.playbooks() == []


def test_a_copy_outside_the_declared_directory_is_not_taken(tmp_path, capsys):
    lab = Lab(tmp_path, where="kept")
    assert lab.go(*lab.exports()) == 1
    assert "no TLP ceiling is declared" in capsys.readouterr().err
    assert lab.doc()["exports"] == {} and "export" not in lab.doc()["done"]


def test_the_plan_says_what_each_export_needs(tmp_path, capsys):
    assert Lab(tmp_path / "a").go(run=False) == 0
    assert f"export sessions is red: may be kept under {tmp_path / 'a'}" in capsys.readouterr().out
    assert Lab(tmp_path / "b", ceiling="amber").go(run=False) == 0
    assert "export sessions is red: BLOCKED" in capsys.readouterr().out


def test_a_destination_declared_after_the_removal_began_is_reached_as_the_message_says(
    tmp_path, capsys
):
    """The module is already deselected and that is committed: no later commit can be --base,
    and the record belongs to the one it began with."""
    lab = Lab(tmp_path, ceiling=None)
    _git(lab.root, "commit", "-qam", "the module is deselected")
    assert lab.go(*lab.exports()) == 1
    assert "--destinations-base COMMIT" in capsys.readouterr().err
    site = yaml.safe_load(lab.site.read_text())
    site["export_destinations"] = [{"path": str(tmp_path), "ceiling": "red", "why": "tests"}]
    lab.site.write_text(yaml.safe_dump(site))
    _git(lab.root, "commit", "-qam", "an export destination")
    merged = _git(lab.root, "rev-parse", "HEAD")
    lab.go(*lab.exports(), "--destinations-base", merged)
    assert "export" in lab.doc()["done"], capsys.readouterr().err


def test_a_destinations_commit_that_does_not_follow_the_base_is_refused(tmp_path, capsys):
    lab = Lab(tmp_path)
    other = _git(lab.root, "commit-tree", "HEAD^{tree}", "-m", "of no history")
    assert lab.go("--destinations-base", other) == 2
    assert "does not come after --base" in capsys.readouterr().err


def test_a_copy_recorded_before_is_judged_again_before_the_export_step_is_done(tmp_path, capsys):
    lab = Lab(tmp_path)
    assert lab.go(*lab.exports()[:2]) == 1  # one of the copies: the step waits for the rest
    doc = lab.doc()
    (name,) = doc["exports"]
    doc["exports"][name]["path"] = "/srv/not-declared"
    lab.record.write_text(json.dumps(doc))
    capsys.readouterr()
    assert lab.go(*lab.exports()[2:]) == 1
    assert "/srv/not-declared: no TLP ceiling is declared" in capsys.readouterr().err
    assert "export" not in lab.doc()["done"]


def test_a_dataset_with_no_export_stops_it(tmp_path, capsys):
    lab = Lab(tmp_path, "demo-feed", extra=_demo(export=False))
    assert lab.go() == 2  # the schema gives every dataset an export
    assert "'export' is a required property" in capsys.readouterr().err
    assert not lab.ran


@pytest.mark.parametrize("why", ["no-host", "failed"])
def test_a_playbook_that_did_nothing_or_failed_is_not_done(tmp_path, why):
    lab = Lab(tmp_path)
    lab.hosts, lab.fail = (0, False) if why == "no-host" else (1, True)
    assert lab.go() == 1
    assert "export-run" not in lab.doc()["done"]


def test_lists_hold_only_what_the_previous_render_labelled(tmp_path):
    lab = Lab(tmp_path)
    assert lab.go(*lab.exports(), "--running", lab.census(**_everything())) == 1
    assert lab.listed("dns_records") == [f"{MOD}.example.com/A"]
    assert lab.listed("firewall_rules") == [CHAIN]
    assert lab.doc()["lists"]["tables"] == ["table:external_collector.sessions"]
    assert lab.listed("secrets") == lab.listed("sso_clients") == []
    assert lab.doc()["tombstones"]["dns_names"] == [MOD]


def test_nothing_destructive_without_the_approval_of_that_list(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = [*lab.exports(), "--running", lab.census(**_everything())]
    assert lab.go(*args) == 1
    assert "waiting for approval of: tables" in capsys.readouterr().err
    assert "proof" not in lab.doc()["done"]
    assert lab.listed("tables") == [] and lab.listed("firewall_rules") == [CHAIN]
    assert lab.go(*args, *lab.approvals(decision="denied")) == 1
    other = lab.approvals(change=lambda p: p["names"].append("table:example_lake.all"))
    assert lab.go(*args, *other) == 1
    assert "counts for nothing" in capsys.readouterr().err
    assert lab.doc()["approvals"] == {}
    assert lab.go(*args, *lab.approvals()) == 1  # approved; the proof still has open kinds
    assert lab.doc()["approvals"]["tables"]["approval_id"] == "appr-0"
    assert lab.listed("tables") == ["table:external_collector.sessions"]
    assert lab.doc()["waiting"] == [] and lab.doc()["finished"] is False
    assert "firewall_rules" in lab.doc()["open"]


def test_an_approval_does_not_cover_a_longer_list_later(tmp_path, capsys):
    lab = Lab(tmp_path)
    args = [*lab.exports(), "--running", lab.census(**_everything())]
    lab.go(*args)
    lab.go(*args, *lab.approvals())
    doc = lab.doc()
    doc["approvals"]["tables"]["list"] = "sha256:" + "0" * 64
    lab.record.write_text(json.dumps(doc))
    assert lab.go(*args) == 1
    assert "waiting for approval of: tables" in capsys.readouterr().err


def test_an_interrupted_removal_resumes_after_every_step(tmp_path, monkeypatch):
    lab = Lab(tmp_path)
    args = [*lab.exports(), "--running", lab.census()]
    saves = []
    real = remove.Record.save

    class Cut(BaseException):
        pass

    for cut in range(1, 40):

        def save(self, cut=cut):
            saves.append(1)
            if len(saves) == cut:
                raise Cut
            real(self)

        saves.clear()
        lab.record.unlink(missing_ok=True)
        monkeypatch.setattr(remove.Record, "save", save)
        try:
            lab.go(*args)
            break  # fewer than ``cut`` writes: every one has been cut
        except Cut:
            monkeypatch.setattr(remove.Record, "save", real)
            assert lab.go(*args) == 1
            assert lab.doc()["done"][-1] == "proof"
            assert lab.doc()["step"] is None
    assert cut > 10


def test_a_record_belongs_to_one_removal(tmp_path, capsys):
    lab = Lab(tmp_path)
    lab.go()
    doc = lab.doc() | {"base": "0" * 40}
    lab.record.write_text(json.dumps(doc))
    assert lab.go() == 2
    assert "another module's or another base's" in capsys.readouterr().err


def _demo(*, export: bool = True) -> dict:
    doc = yaml.safe_load((ROOT / "examples/modules" / MOD / "module.yml").read_text())
    keep = ("manifest_version", "kind", "title", "description", "owner", "author", "status")
    out = {k: doc[k] for k in (*keep, "state", "version", "origin")}
    out |= {"id": "demo-feed", "requires": {}, "contributes": {}, "config": {}, "data": []}
    if not export:
        entry = {"id": "notes", "kind": "records-prefix", "prefix": "findings/demo-feed/"}
        entry |= {"via": {"cap": "cap:records"}, "description": "notes of the feed"}
        entry |= {"import": {"formats": ["jsonl"], "via": "role:demo_feed"}}
        out["data"] = [entry | {"retention": {"keep": "forever"}}]
    return out


def test_finished_only_when_the_audit_proves_it(tmp_path, capsys):
    lab = Lab(tmp_path, "demo-feed", extra=_demo())
    assert lab.go() == 1 and lab.doc()["open"]  # no census: nothing is proven
    assert lab.go("--running", lab.census()) == 0
    assert lab.doc()["finished"] is True
    assert "demo-feed is removed" in capsys.readouterr().out


STORE = "example-object-store"
SECRET_NAMES = [f"secret:{STORE}/access-key", f"secret:{STORE}/admin-token"]


def _store(tmp_path: Path, now: str = "objects", **kw) -> tuple[Lab, list[str]]:
    lab = Lab(tmp_path, STORE, swap=("samples", now), **kw)
    census = lab.census(
        sso_clients=[("samples", STORE), ("other", STORE)],
        secrets=[(n, STORE) for n in SECRET_NAMES],
    )
    return lab, ["--running", census]


def test_sso_clients_and_secrets_are_listed_only_once_approved(tmp_path, capsys):
    lab, args = _store(tmp_path, row={"auth": "idp"})
    assert lab.go(*args) == 1
    assert "waiting for approval of: sso_clients, secrets" in capsys.readouterr().err
    assert lab.listed("sso_clients") == lab.listed("secrets") == []
    assert lab.go(*args, *lab.approvals()) == 1
    assert lab.listed("sso_clients") == ["samples"]
    assert lab.listed("secrets") == SECRET_NAMES
    assert lab.doc()["approvals"]["secrets"]["expires"] == "2026-01-15T10:10:00+00:00"


def test_an_approval_releases_nothing_after_it_expired(tmp_path, capsys):
    lab, args = _store(tmp_path)
    lab.go(*args)
    lab.go(*args, *lab.approvals())
    assert lab.listed("secrets") == SECRET_NAMES
    lab.go(*args)  # unchanged and still valid: no new approval
    assert lab.listed("secrets") == SECRET_NAMES
    lab.now = NOW + dt.timedelta(minutes=11)
    capsys.readouterr()
    assert lab.go(*args) == 1
    assert "waiting for approval of: secrets" in capsys.readouterr().err
    assert lab.listed("secrets") == [] and lab.doc()["waiting"] == ["secrets"]


@pytest.mark.parametrize(
    ("approval", "why"),
    [
        ({"approved_at": "2026-01-15T09:30:00Z"}, "approval-expired"),
        ({"expires_at": "2026-01-15T09:59:00Z"}, "approval-expired"),
        ({"approved_at": "2026-01-15T10:05:00Z"}, "approval-time-invalid"),
        ({"approved_at": "2026-01-15T08:59:00Z"}, "approval-time-invalid"),
        ({"approver": {"issuer": "sso", "subject": "operator"}}, "approval-self-approved"),
        ({"approver": {"issuer": "sso", "subject": "nobody"}}, "approval-approver-not-allowed"),
        ({"decision": "denied"}, "approval-denied"),
        ({"unknown": 1}, "schema"),
    ],
)
def test_an_approval_the_broker_would_refuse_releases_nothing(tmp_path, capsys, approval, why):
    lab, args = _store(tmp_path)
    lab.go(*args)
    assert lab.go(*args, *lab.approvals(**approval)) == 1
    assert why in capsys.readouterr().err
    assert lab.listed("secrets") == [] and lab.doc()["approvals"] == {}


def test_the_broker_manifest_must_hold_the_action_behind_an_approval(tmp_path, capsys):
    lab, args = _store(tmp_path)
    lab.go(*args)
    assert lab.go(*args, *lab.approvals(manifest=False)) == 2
    lab.broker = lab.manifest(tier="write", requires_approval=False)
    assert lab.go(*args, *lab.approvals()) == 1
    assert "needs no approval" in capsys.readouterr().err
    lab.broker = lab.manifest(action="module.other")
    assert lab.go(*args, *lab.approvals()) == 1
    assert "no action module.reconcile" in capsys.readouterr().err


def test_a_receipt_for_a_list_no_longer_waiting_is_skipped(tmp_path, capsys):
    lab, args = _store(tmp_path)
    lab.go(*args)
    given = lab.approvals()
    lab.go(*args, *given)
    lab.census()  # the provider has deleted the objects
    lab.go(*args, *given)
    out = capsys.readouterr()
    assert "no secrets list is waiting; skipped" in out.out
    assert "counts for nothing" not in out.err


def test_a_successor_that_keeps_the_instance_name_can_finish(tmp_path, capsys):
    lab = Lab(tmp_path, STORE, swap=("object-store", "object-store"))
    lab.go("--running", lab.census())
    assert "exempt: row object-store" in capsys.readouterr().out
    assert "rows" not in lab.doc()["open"]


def test_an_instance_a_successor_serves_is_not_the_modules(tmp_path):
    lab, args = _store(tmp_path, "samples", row={"auth": "idp"}, rows_now={})
    lab.go(*args)
    assert lab.doc()["lists"]["sso_clients"] == []


def test_a_capability_a_successor_serves_is_on_no_list(tmp_path):
    served = {"successor-receiver": {"capability": MOD}}
    lab = Lab(tmp_path, rows_now=served)
    lab.go(*lab.exports(), "--running", lab.census(**_everything()))
    assert lab.doc()["lists"]["dns_records"] == []


@pytest.mark.parametrize("how", ["changed", "deleted", "emptied"])
def test_an_export_copy_must_still_be_what_was_recorded(tmp_path, capsys, how):
    lab = Lab(tmp_path)
    args = lab.exports()
    assert lab.go() == 1  # the export playbook has run; the copies are awaited
    lab.fail = True  # then the remove playbook fails
    assert lab.go(*args) == 1 and "export" in lab.doc()["done"]
    copy = tmp_path / "copy-samples"
    if how == "deleted":
        copy.unlink()
    else:
        copy.write_text("" if how == "emptied" else "other\n")
    lab.fail, lab.ran = False, []
    assert lab.go(*args) == 1
    assert "copy-samples" in capsys.readouterr().err and not lab.ran


def test_a_failed_playbook_shows_its_own_output(tmp_path, capsys):
    lab = Lab(tmp_path)
    lab.run = lambda argv, timeout: (127, "\n".join(f"line {i}\x1b" for i in range(30)))
    assert lab.go() == 1
    err = capsys.readouterr().err
    assert "failed (exit 127)" in err and "no host" not in err
    assert "line 29?" in err and "line 9?" not in err


def _feed(name: str) -> dict:
    return _demo() | {"id": name}


def test_what_only_a_name_points_at_blocks_the_proof(tmp_path):
    lab = Lab(tmp_path, "demo-feed", extra=_demo())
    census = lab.census()
    doc = json.loads(Path(census).read_text()) | {"units": ["old-demo-feed-sync"]}
    Path(census).write_text(json.dumps(doc))
    assert lab.go("--running", census) == 1
    assert lab.doc()["open"] == ["units"]


def test_a_neighbour_with_a_longer_id_is_left_alone(tmp_path):
    lab = Lab(tmp_path, "demo-feed", extra=_demo(), others=(_feed("demo-feed-ui"),))
    census = lab.census(dns_records=[("demo-feed-ui.example.com/A", "demo-feed-ui")])
    doc = json.loads(Path(census).read_text()) | {"units": ["demo-feed-ui-sync"]}
    Path(census).write_text(json.dumps(doc))
    assert lab.go("--running", census) == 0
    assert lab.listed("dns_records") == []


def test_a_missing_ansible_playbook_is_reported_as_itself(tmp_path):
    code, said = remove._run([str(tmp_path / "no-ansible-playbook")], 5)
    assert code == 127 and "no-ansible-playbook" in said
