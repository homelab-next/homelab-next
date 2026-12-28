# SPDX-License-Identifier: Apache-2.0
"""``hnx agent run report`` (ADR-0068 step 4): a run's report is found, checked and applied once,
against the pack ``hnx agent run pack`` stored for it."""

from __future__ import annotations

import json
import logging
import os
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from agent_support import uid, write_policy_lock
from memory_admin_support import operator, operators_file
from memory_index_support import backend as backend_of
from memory_index_support import profile, record
from test_agent_memory_pass import NOW, World
from test_agent_memory_retraction import _cli, _cli_env
from test_agent_run_pack import MARK, OFFLINE, REPO, RUN, TRACE, Site, request

from homelabnext import cli
from homelabnext.agent import AgentError, memory, memory_index, run_records, run_report
from homelabnext.agent.memory import MemoryStore, MemoryUpdateError
from homelabnext.agent.schemas import schema_errors
from homelabnext.memory_admin import MemoryAdmin
from homelabnext.state.store import directory_lock
from tests.suite_policy import require_tool

SECRET_SHAPE = "ghp_" + "a1B2" * 9
VALUE = "the finding was a stale exception"


@pytest.fixture(autouse=True)
def _trusted_from_the_test_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(memory_index, "_TRUST_ABOVE", tmp_path.parent)


def update(key="finding", value=VALUE, sources=(), **fields):
    out = {"scope": "analyst", "op": "add", "key": key, "value": value, **fields}
    if sources:
        out["sources"] = list(sources)
    return out


def hand_in(*updates, **fields):
    return {"status": "partial", "summary": "looked", "memory_updates": list(updates), **fields}


def marked(doc, mark=MARK):
    text = doc if isinstance(doc, str) else json.dumps(doc)
    return f"I looked.\n<<<report {mark}>>>\n{text}\n<<<end report {mark}>>>\n"


class Run:
    """A stored pack, and what the controller hands the report helper."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.site = Site(tmp)
        self.site.write_index()
        self.result = self.site.pack()
        self.folder = self.site.records / RUN
        self.answer = tmp / "answer"
        self.report_file = tmp / "report-file.json"

    def request(self, **over):
        req = {
            "run_id": RUN,
            "state": "done",
            "finished_at": "2026-01-15T10:00:00Z",
            "pack_id": self.result["pack_id"],
            "prompt_sha256": self.result["prompt_sha256"],
        }
        req.update(over)
        return {k: v for k, v in req.items() if v is not None}

    def argv(self, req, *extra):
        site = self.site
        (self.tmp / "report-request.json").write_text(json.dumps(req))
        return [
            RUN, "--request", str(self.tmp / "report-request.json"),
            "--answer", str(self.answer), "--report-file", str(self.report_file),
            "--profile", str(self.tmp / "profile.json"), "--policy", str(site.policy),
            "--lock", str(site.lock), "--state", str(site.state), "--deny", str(site.deny),
            "--index-dir", str(site.index), "--records", str(site.records), *extra,
        ]  # fmt: skip

    def report(self, answer=None, *extra, **over):
        """Run the command; the outcome it left, or None."""
        if answer is not None:
            self.answer.write_text(answer if isinstance(answer, str) else marked(answer))
        argv = self.argv(self.request(**over), *extra)
        assert run_report.main(argv, now=lambda: NOW) == 0
        return self.outcome()

    def outcome(self):
        path = self.folder / "outcome.json"
        if not path.exists():
            return None
        doc = json.loads(path.read_text())
        assert schema_errors("agent", "run_report_outcome", doc) == []
        return doc

    def memory(self):
        return self.site.backend.load(self.site.profile["id"])

    def live(self, key="finding"):
        entry = self.memory()["entries"].get("analyst", {}).get(key)
        return None if entry is None else (entry["rev"], entry.get("value"))


@pytest.fixture
def run(tmp_path):
    return Run(tmp_path)


def test_the_command_is_reached_through_hnx(run, capsys):
    run.answer.write_text("nothing")
    assert cli.main(["agent", "run", "report", *run.argv(run.request())]) == 0
    assert '"state": "none"' in capsys.readouterr().out


def test_a_marked_report_is_applied_and_stored(run):
    out = run.report(hand_in(update()))
    assert (out["state"], out["updates"], out["unsourced"]) == ("applied", 1, 1)
    assert (out["pack_id"], out["trace_id"]) == (run.result["pack_id"], TRACE)
    assert run.live() == (1, VALUE)
    stored = json.loads((run.folder / "report.json").read_text())
    assert stored["pack_id"] == run.result["pack_id"]
    assert stored["profile"] == run.site.profile["id"]
    assert stored["cites"] == stored["unknowns"] == []
    for name in ("report.json", "outcome.json"):
        assert stat.S_IMODE((run.folder / name).stat().st_mode) == 0o640


@pytest.mark.parametrize(
    ("answer", "state", "kind"),
    [
        (marked('{"a": 1e999}'), "refused", "unreadable"),
        (marked('{"a": 1, "a": 1}'), "refused", "unreadable"),
        ("no block here", "none", None),
        (marked(hand_in(), mark="e" * 32), "none", None),
        (marked(hand_in()) * 2, "refused", "ambiguous"),
        (f"<<<report {MARK}>>>\n{{}}", "refused", "unreadable"),
        (marked("{broken"), "refused", "unreadable"),
        (marked("[1]"), "refused", "unreadable"),
        (marked('{"a":' * 5000 + "1" + "}" * 5000), "refused", "unreadable"),
        (marked('{"a":' + "[" * 40 + "]" * 40 + "}"), "refused", "unreadable"),
        (marked('{"status": NaN}'), "refused", "unreadable"),
        (marked('{"status": "\\ud800"}'), "refused", "unreadable"),
        (marked('{"a": "' + "x" * run_report.MAX_REPORT + '"}'), "refused", "unreadable"),
    ],
    ids=["infinite", "key-twice", "none", "other-mark", "two", "no-end", "broken", "not-object", "nested", "deep", "nan",
         "surrogate", "too-large"],
)  # fmt: skip
def test_only_the_one_block_of_this_runs_mark_is_a_report(run, answer, state, kind):
    out = run.report(answer)
    assert (out["state"], out.get("class")) == (state, kind)
    assert not (run.folder / "report.json").exists()


def test_a_report_file_is_the_report_and_the_answer_is_not_searched(run):
    run.report_file.write_text(json.dumps(hand_in(update(value="from the file"))))
    assert run.report(hand_in(update(value="from the answer")))["state"] == "applied"
    assert run.live() == (1, "from the file")


@pytest.mark.parametrize("spoil", ["link", "pipe", "bytes"])
def test_a_report_file_that_is_no_plain_text_is_unreadable(run, spoil):
    if spoil == "link":
        (run.tmp / "real").write_text(json.dumps(hand_in()))
        run.report_file.symlink_to(run.tmp / "real")
    elif spoil == "pipe":
        os.mkfifo(run.report_file)
    else:
        run.report_file.write_bytes(b"\xff{}")
    assert run.report(hand_in(update()))["class"] == "unreadable"
    assert run.live() is None


@pytest.mark.parametrize("field", ["pack_id", "profile"])
def test_a_hand_in_naming_another_pack_or_profile_is_a_mismatch(run, field):
    wrong = "sha256:" + "0" * 64 if field == "pack_id" else "profile:other"
    assert run.report(hand_in(update(), **{field: wrong}))["class"] == "mismatch"
    assert run.live() is None


def test_nothing_but_the_platforms_fields_is_added(run):
    out = run.report({"status": "partial", "memory_updates": [update()]})  # no summary
    assert (out["state"], out["class"]) == ("refused", "schema")


def test_a_source_the_runs_pack_did_not_render_is_refused(run):
    out = run.report(hand_in(update(sources=[uid(999)])))
    assert (out["state"], out["class"]) == ("refused", "source")
    assert run.live() is None


def test_an_index_entry_of_the_packs_memory_block_is_a_source(run):
    out = run.report(hand_in(update(sources=["mem:profile:reader/analyst/fact-0@1"])))
    assert (out["state"], out["unsourced"]) == ("applied", 0)


@pytest.mark.parametrize("over", ["digest", "pack-id", "stored-pack", "run-id"])
def test_a_pack_that_is_not_what_the_run_got_is_a_mismatch(run, over):
    extra = {}
    if over == "digest":
        extra = {"prompt_sha256": "sha256:" + "0" * 64}
    elif over == "pack-id":
        extra = {"pack_id": "sha256:" + "0" * 64}
    elif over == "stored-pack":
        (run.folder / "pack.json").write_text("{}")
    else:  # another run's whole record, moved under this run's name
        result = json.loads((run.folder / "result.json").read_text())
        pack = json.loads((run.folder / "pack.json").read_text())
        pack["run"]["run_id"] = "b" * 32
        body = run_report.canonical_json(pack)
        result["pack_id"] = run_report.sha256_text(body)
        (run.folder / "pack.json").write_text(body)
        (run.folder / "result.json").write_text(json.dumps(result))
        extra = {"pack_id": result["pack_id"]}
    out = run.report(hand_in(update()), **extra)
    assert (out["state"], out["class"]) == ("refused", "mismatch")
    assert run.live() is None


def test_a_profile_recompiled_since_the_pack_refuses_the_report(run):
    changed = profile(index={}, reads_untrusted=False)
    write_policy_lock(run.tmp, changed)
    (run.tmp / "profile.json").write_text(json.dumps(dict(changed)))
    out = run.report(hand_in(update()))
    assert (out["state"], out["class"]) == ("refused", "profile")
    assert run.live() is None


def test_a_report_with_a_credential_shape_is_refused_and_no_file_holds_it(run, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    out = run.report(hand_in(update(value=f"token {SECRET_SHAPE}")))
    assert (out["state"], out["class"]) == ("refused", "secret")
    assert run.live() is None
    held = [p for p in run.site.records.rglob("*") if p.is_file()] + [run.site.state]
    assert not any(SECRET_SHAPE in p.read_text() for p in held)
    said = capsys.readouterr()
    assert SECRET_SHAPE not in said.out + said.err + caplog.text


def test_a_refused_report_leaves_no_word_of_it(run, capsys):
    run.report(hand_in(update(value="UNIQUEWORD", sources=[uid(999)])))
    said = capsys.readouterr()
    assert "UNIQUEWORD" not in said.out + said.err + (run.folder / "outcome.json").read_text()


@pytest.mark.parametrize("state", ["failed", "cancelled", "budget_killed"])
def test_only_a_done_run_writes_memory(run, state):
    out = run.report(hand_in(update()), state=state)
    assert (out["state"], out["class"]) == ("not-applied", "run-state")
    assert run.live() is None


@pytest.mark.parametrize("why", ["no-pack-id", "failed-pack", "no-folder"])
def test_a_run_without_a_pack_is_not_applied(run, why):
    extra = {}
    if why == "no-pack-id":
        extra = {"pack_id": None}
    elif why == "failed-pack":
        (run.folder / "result.json").unlink()
        run.site.pack(request(servers=(("shell", "shell"),)))
    else:
        for path in run.folder.iterdir():
            path.unlink()
        run.folder.rmdir()
    out = run.report(hand_in(update()), **extra)
    assert (out["state"], out["class"]) == ("not-applied", "no-pack")
    assert run.live() is None


def test_a_folder_the_report_makes_keeps_the_controllers_group(run, monkeypatch):
    """A run without a pack has no folder yet: the setgid records directory gives it the group, and
    a chmod by the helper, no member of that group, would drop the bit."""
    for path in run.folder.iterdir():
        path.unlink()
    run.folder.rmdir()
    run.site.records.chmod(0o2750)
    real, asked = os.chmod, []
    monkeypatch.setattr(os, "chmod", lambda p, *a, **k: (asked.append(Path(p)), real(p, *a, **k)))
    old = os.umask(0o027)
    try:
        out = run.report(hand_in(update()))
    finally:
        os.umask(old)
    assert (out["state"], out["class"]) == ("not-applied", "no-pack")
    assert run.folder not in asked and stat.S_IMODE(run.folder.stat().st_mode) == 0o2750


def test_a_second_run_of_the_helper_changes_nothing(run):
    first = run.report(hand_in(update()))
    before = (run.memory(), (run.folder / "outcome.json").read_bytes())
    assert run.report(hand_in(update(key="another"))) == first
    assert (run.memory(), (run.folder / "outcome.json").read_bytes()) == before


@pytest.mark.parametrize("at", ["report.json", "outcome.json"])
def test_a_report_killed_after_the_memory_write_is_not_applied_twice(run, monkeypatch, at):
    def killed(path, *_):
        raise KeyboardInterrupt(path.name)

    name = "_write" if at == "report.json" else "_create"
    with monkeypatch.context() as m:
        m.setattr(run_report, name, killed)
        with pytest.raises(KeyboardInterrupt):
            run.report(hand_in(update()))
    assert run.live() == (1, VALUE) and run.outcome() is None
    index = run.site.index / memory_index.file_name(run.site.profile["id"])
    index.unlink()
    out = run.report()
    assert (out["state"], out["updates"]) == ("applied", 1)
    assert run.live() == (1, VALUE) and len(run.memory()["log"]) == 2
    assert (run.folder / "report.json").exists() and index.exists()


def test_the_store_refuses_a_second_batch_of_a_runs_pack(run):
    pack = json.loads((run.folder / "pack.json").read_text())
    store = MemoryStore(run.site.backend, now=lambda: NOW)
    args = {"pack": pack, "pack_hash": run.result["pack_id"]}
    store.apply_updates(run.site.profile, [update()], **args)
    for again in ([update()], [update(key="other")]):
        with pytest.raises(MemoryUpdateError) as exc:
            store.apply_updates(run.site.profile, again, **args)
        assert exc.value.refusal == "duplicate"
    assert run.live("other") is None


def test_the_record_of_an_applied_run_outlives_later_writes(run):
    run.report(hand_in(update()))
    held = [k for k in run.memory()["exposure"] if k.startswith(memory.RUN_PREFIX)]
    assert held == [memory.RUN_PREFIX + run.result["pack_id"]]
    pack = json.loads((run.folder / "pack.json").read_text())
    pack["run"]["run_id"] = "b" * 32
    MemoryStore(run.site.backend, now=lambda: NOW).apply_updates(
        run.site.profile,
        [update(key="other")],
        pack=pack,
        pack_hash=run_report.sha256_text(run_report.canonical_json(pack)),
    )
    held = [k for k in run.memory()["exposure"] if k.startswith(memory.RUN_PREFIX)]
    assert len(held) == 2


def test_another_report_after_a_killed_call_is_applied_and_not_stored(run, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(run_report, "_create", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            run.report(hand_in(update()))
    out = run.report(hand_in(update(key="second")))
    assert (out["state"], out["updates"]) == ("applied", 1)
    assert run.live("second") is None
    stored = json.loads((run.folder / "report.json").read_text())  # the one that was applied
    assert [u["key"] for u in stored["memory_updates"]] == ["finding"]


def test_the_index_file_is_rendered_again_after_an_applied_report(run):
    path = run.site.index / memory_index.file_name(run.site.profile["id"])
    path.unlink()
    run.report(hand_in(update()))
    assert path.exists()


@pytest.mark.parametrize("gone", ["state", "deny", "policy", "lock", "index", "answer"])
def test_a_named_input_that_is_not_there_decides_nothing(run, gone):
    run.answer.write_text(marked(hand_in(update())))
    site = run.site
    if gone == "index":
        for path in site.index.iterdir():
            path.unlink()
        site.index.rmdir()
    else:
        {"state": site.state, "deny": site.deny, "policy": site.policy, "lock": site.lock,
         "answer": run.answer}[gone].unlink()  # fmt: skip
    assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 1
    assert run.outcome() is None


@pytest.mark.parametrize("over", [{"state": "running"}, {"run_id": "b" * 32}])
def test_a_request_that_is_not_this_runs_decides_nothing(run, over):
    assert run_report.main(run.argv(run.request(**over))) == 2
    assert run.outcome() is None


def aged(folder, days):
    at = (NOW - timedelta(days=days)).timestamp()
    for path in (*folder.iterdir(), folder):
        os.utime(path, (at, at), follow_symlinks=False)


def old_folder(records, n, *, days, outcome=True, pack=True, result=None):
    folder = records / f"{n:032x}"
    folder.mkdir()
    if pack:
        (folder / "pack.json").write_text('{"profile": {"id": "profile:other"}}')
    if result:
        (folder / "result.json").write_text(json.dumps({"status": result}))
    if outcome:
        (folder / "outcome.json").write_text("{}")
    aged(folder, days)
    return folder


def test_at_most_twenty_folders_past_retention_go_oldest_first(run):
    old = [old_folder(run.site.records, n, days=100 - n) for n in range(21)]
    young = old_folder(run.site.records, 50, days=29)
    waiting = old_folder(run.site.records, 60, days=28, outcome=False)
    run.answer.write_text("nothing")
    assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 0
    assert [p.exists() for p in old] == [False] * 20 + [True]
    assert young.exists() and waiting.exists() and run.folder.exists()


def test_retention_follows_no_link_in_the_records_directory(run):
    outside = run.tmp / "outside"
    outside.mkdir()
    real = old_folder(outside, 1, days=100)
    (run.site.records / real.name).symlink_to(real)
    held = old_folder(run.site.records, 2, days=100)
    (held / "link").symlink_to(real / "pack.json")
    aged(held, 100)
    run.answer.write_text("nothing")
    assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 0
    assert (real / "pack.json").exists() and (real / "outcome.json").exists()
    assert not held.exists()


def test_a_purge_removes_the_run_folders_that_hold_the_value(run):
    value = 'a "quoted"\nvalue to purge'
    run.report(hand_in(update(value=value)))
    keeps = old_folder(run.site.records, 1, days=1)
    admin = MemoryAdmin(run.site.backend, now=lambda: NOW)
    who = operator(run.tmp)
    target = (run.site.profile["id"], "analyst/finding@1", "purged")
    dry = admin.purge(*target, by=who, dry_run=True, records=str(run.site.records))
    assert dry["run_folders"] == [RUN] and run.folder.exists()
    done = admin.purge(*target, by=who, records=str(run.site.records))
    assert done["run_folders"] == [RUN]
    assert not run.folder.exists() and keeps.exists()


def test_a_purge_of_a_value_a_pack_showed_removes_that_runs_folder(run):
    admin = MemoryAdmin(run.site.backend, now=lambda: NOW)
    done = admin.purge(
        run.site.profile["id"], "analyst/fact-0@1", "purged", by=operator(run.tmp),
        records=str(run.site.records),
    )  # fmt: skip
    assert done["run_folders"] == [RUN] and not run.folder.exists()


def test_the_pass_stops_before_a_run_without_an_outcome_for_an_hour(tmp_path):
    world = World(tmp_path)
    for n in (1, 2, 3):
        world.run(n)
    (world.runs / "run-2" / "outcome.json").unlink()
    soon = world.build(at=NOW.replace(hour=10, minute=30))
    assert [t.run_id for t in soon.transcripts] == ["run-1"]
    assert soon.dropped.waiting == "no-outcome"
    late = world.build(at=NOW.replace(hour=11, minute=30))
    assert [t.run_id for t in late.transcripts] == ["run-1", "run-3"]
    assert late.dropped.runs["no-outcome"] == 1


def test_the_operators_purge_command_takes_the_records(run, capsys, monkeypatch):
    _cli_env(monkeypatch, run.tmp)
    command = [
        "purge", run.site.profile["id"], "analyst/fact-0@1", "--reason", "r",
        "--state", str(run.site.state), "--operators", str(operators_file(run.tmp)),
        "--records", str(run.site.records),
    ]  # fmt: skip
    code, out, _ = _cli(command, capsys)
    assert (code, json.loads(out)["run_folders"]) == (0, [RUN])
    assert run.folder.exists()
    code, out, _ = _cli([*command, "--apply", "--no-index"], capsys)
    assert code == 0 and not run.folder.exists()


def test_a_purge_that_cannot_remove_a_folder_changes_nothing(run):
    admin = MemoryAdmin(run.site.backend, now=lambda: NOW)
    args = (run.site.profile["id"], "analyst/fact-0@1", "purged")
    before = run.memory()
    with directory_lock(run.folder, timeout=0), pytest.raises(AgentError, match=RUN):
        admin.purge(*args, by=operator(run.tmp), records=str(run.site.records))
    assert run.folder.exists() and run.memory() == before


def test_a_run_with_an_outcome_and_no_report_is_not_waited_for(tmp_path):
    world = World(tmp_path)
    world.run(1)
    world.run(2)
    (world.runs / "run-1" / "report.json").unlink()
    built = world.build(at=NOW.replace(hour=10, minute=10))
    assert [t.run_id for t in built.transcripts] == ["run-2"]
    assert built.dropped.runs == {"no-report": 1} and built.dropped.waiting is None


def test_a_killed_call_and_a_recompiled_profile_still_end_applied(run, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(run_report, "_write", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            run.report(hand_in(update()))
    changed = profile(index={}, reads_untrusted=False)
    write_policy_lock(run.tmp, changed)
    (run.tmp / "profile.json").write_text(json.dumps(dict(changed)))
    out = run.report()
    assert (out["state"], out["updates"], out["unsourced"]) == ("applied", 1, 1)
    assert json.loads((run.folder / "report.json").read_text())["profile"] == changed["id"]


@pytest.mark.parametrize("spoil", ["gone", "changed", "link"])
def test_a_spoiled_pack_gets_an_outcome(run, spoil):
    path = run.folder / "pack.json"
    if spoil == "changed":
        path.write_text("{}")
    else:
        path.rename(run.tmp / "moved")
        if spoil == "link":
            path.symlink_to(run.tmp / "moved")
    assert run.report(hand_in(update()))["class"] == "mismatch"


def test_an_answer_that_is_a_link_gets_an_outcome(run):
    (run.tmp / "real").write_text(marked(hand_in(update())))
    run.answer.symlink_to(run.tmp / "real")
    assert run.report()["class"] == "unreadable"
    assert run.live() is None


def test_a_report_of_no_runs_pack_keeps_the_class_schema(run):
    pack = json.loads((run.folder / "pack.json").read_text())
    del pack["run"]
    pack_hash = run_report.sha256_text(run_report.canonical_json(pack))
    report = hand_in(update(sources=[uid(999)]))
    report.update(pack_id=pack_hash, profile=run.site.profile["id"], cites=[], unknowns=[])
    with pytest.raises(MemoryUpdateError) as exc:
        MemoryStore(run.site.backend, now=lambda: NOW).apply_report(
            run.site.profile, report, pack=pack, pack_hash=pack_hash
        )
    assert exc.value.refusal == "schema"


def test_a_purge_finds_a_topic_that_the_index_shows_in_part(tmp_path):
    made = Run(tmp_path)
    site = made.site
    backend_of(
        site.profile,
        [record("guide", "the heading\nthe rest to purge", 2, kind="topic")],
        into=site.backend,
    )
    site.write_index()
    site.pack()
    pack = (made.folder / "pack.json").read_text()
    assert "the heading" in pack and "the rest to purge" not in pack
    admin = MemoryAdmin(site.backend, now=lambda: NOW)
    done = admin.purge(
        site.profile["id"], "analyst/guide@2", "purged", by=operator(tmp_path),
        records=str(site.records),
    )  # fmt: skip
    assert done["run_folders"] == [RUN] and not made.folder.exists()


def purge(run, monkeypatch, capsys):
    _cli_env(monkeypatch, run.tmp)
    command = [
        "purge", run.site.profile["id"], "analyst/fact-0@1", "--reason", "r",
        "--state", str(run.site.state), "--operators", str(operators_file(run.tmp)),
        "--records", str(run.site.records),
    ]  # fmt: skip
    return _cli(command, capsys)


@pytest.mark.parametrize("spoil", ["not-json", "too-large", "leftover", "link"])
def test_a_purge_names_the_folders_it_cannot_look_into(run, spoil, monkeypatch, capsys):
    other = run.site.records / ("c" * 32)
    other.mkdir()
    if spoil == "not-json":
        (other / "pack.json").write_text("{")
    elif spoil == "too-large":
        (other / "pack.json").write_text('{"profile": {"id": "profile:other"}}')
        monkeypatch.setattr(run_records, "_MAX_RECORD", 10)
    elif spoil == "leftover":
        (other / ".pack.json.1.0123abcd.tmp").write_text('{"cut')
    else:
        other.rmdir()
        other.symlink_to(run.tmp)
    code, out, err = purge(run, monkeypatch, capsys)
    named = str(run.site.records / ("c" * 32))
    assert code == 3 and named in json.loads(out)["not_looked_into"]
    assert "remove them by hand" in err and "A second purge does not find them" in err
    assert f"\n{named}\n" in err


def test_a_purge_looks_into_a_leftover_of_a_killed_write(run):
    (run.folder / "pack.json").rename(run.folder / ".pack.json.1.0123abcd.tmp")
    (run.folder / "prompt").unlink()
    admin = MemoryAdmin(run.site.backend, now=lambda: NOW)
    done = admin.purge(
        run.site.profile["id"], "analyst/fact-0@1", "purged", by=operator(run.tmp),
        records=str(run.site.records),
    )  # fmt: skip
    assert done["run_folders"] == [RUN] and done["not_looked_into"] == []


def test_a_purge_leaves_another_owners_folders(run):
    other = run.site.records / ("c" * 32)
    other.mkdir()
    (other / "pack.json").write_text(
        json.dumps({"profile": {"id": "profile:other"}, "text": "value 0"})
    )
    admin = MemoryAdmin(run.site.backend, now=lambda: NOW)
    done = admin.purge(
        run.site.profile["id"], "analyst/fact-0@1", "purged", by=operator(run.tmp),
        records=str(run.site.records),
    )  # fmt: skip
    assert done["run_folders"] == [RUN] and other.exists()


def test_every_old_folder_goes_whatever_its_state(run, capsys):
    records = run.site.records
    gone = [
        old_folder(records, 1, days=31, outcome=False, pack=False, result="failed"),
        old_folder(records, 2, days=31, outcome=False, result="ready"),
        old_folder(records, 3, days=31, outcome=False, pack=False),
        old_folder(records, 4, days=31),
    ]
    stays = [
        old_folder(records, 5, days=29, outcome=False),
        old_folder(records, 6, days=99),
    ]
    (stays[-1] / "report.json").write_text("{}")  # newer than the rest of its folder
    os.utime(stays[-1] / "report.json", (NOW.timestamp(), NOW.timestamp()))
    run.answer.write_text("nothing")
    assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 0
    assert not any(p.exists() for p in gone) and all(p.exists() for p in stays)
    assert "removed 3 old run folders that had no outcome" in capsys.readouterr().err


def test_a_folder_that_cannot_be_removed_is_named_and_does_not_count(run, capsys):
    old = [old_folder(run.site.records, n, days=100 - n) for n in range(21)]
    (old[0] / "inner").mkdir()
    aged(old[0], 100)
    run.answer.write_text("nothing")
    assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 0
    assert [p.exists() for p in old] == [True] + [False] * 20
    assert old[0].name in capsys.readouterr().err


def test_a_folder_is_removed_pack_and_outcome_last(run, monkeypatch):
    run.report(hand_in(update()))
    order = []
    real = os.unlink

    def unlink(name, **kw):
        order.append(name)
        real(name, **kw)

    monkeypatch.setattr(os, "unlink", unlink)
    run_records.remove(str(run.site.records), [RUN])
    assert order[-2:] == ["pack.json", "outcome.json"]


def test_a_report_that_is_not_the_one_applied_is_not_stored(run, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(run_report, "_write", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            run.report(hand_in(update()))
    assert run.report(hand_in(update(key="second")))["state"] == "applied"
    assert not (run.folder / "report.json").exists()


def test_a_report_touches_no_folder_another_call_holds(run):
    run.answer.write_text(marked(hand_in(update())))
    with directory_lock(run.folder, timeout=0):
        assert run_report.main(run.argv(run.request()), now=lambda: NOW) == 1
    assert run.outcome() is None and run.live() is None


def test_an_outcome_is_never_overwritten(tmp_path):
    path = tmp_path / "outcome.json"
    path.write_text("first")
    with pytest.raises(FileExistsError):
        run_report._create(path, "second", tmp_path.stat().st_gid)
    assert path.read_text() == "first" and list(tmp_path.iterdir()) == [path]


def apply_as(run, n, key):
    pack = json.loads((run.folder / "pack.json").read_text())
    pack["run"]["run_id"] = f"{n:032x}"
    MemoryStore(run.site.backend, now=lambda: NOW + timedelta(seconds=n)).apply_updates(
        run.site.profile,
        [update(key=key)],
        pack=pack,
        pack_hash=run_report.sha256_text(run_report.canonical_json(pack)),
    )


def applied_records(run):
    held = run.memory()["exposure"]
    return {k: v for k, v in held.items() if k.startswith(memory.RUN_PREFIX)}


def test_only_the_newest_records_of_applied_runs_are_kept(run, monkeypatch):
    monkeypatch.setattr(memory, "APPLIED_RUNS", 2)
    for n in (1, 2, 3):
        apply_as(run, n, f"key-{n}")
    stamps = sorted(v["at"] for v in applied_records(run).values())
    assert len(stamps) == 2 and stamps[0].endswith(":02.000000Z")


def test_records_of_applied_runs_do_not_count_against_the_exposure_budget(run, monkeypatch):
    apply_as(run, 1, "key-1")
    one = sum(
        memory._size(e)
        for k, e in run.memory()["exposure"].items()
        if not k.startswith(memory.RUN_PREFIX)
    )
    monkeypatch.setattr(memory, "exposure_budget", lambda profile: 2 * one)
    apply_as(run, 2, "key-2")
    assert len(applied_records(run)) == 2


def test_retention_has_its_own_command_and_says_what_is_left(run, capsys):
    old = [old_folder(run.site.records, n, days=100 - n) for n in range(22)]
    argv = ["agent", "run", "retire", "--records", str(run.site.records), "--keep-days", "30"]
    assert cli.main(argv) == 0
    said = json.loads(capsys.readouterr().out)
    assert said == {"removed": 20, "without_outcome": 0, "left_over": 2, "failed": []}
    assert [p.exists() for p in old] == [False] * 20 + [True] * 2 and run.folder.exists()
    (old[-1] / "inner").mkdir()
    aged(old[-1], 60)
    assert cli.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["failed"] == [str(old[-1])]


@pytest.mark.parametrize("broken", [False, True], ids=["works", "broken"])
def test_a_pack_call_also_retires_and_never_fails_for_it(tmp_path, monkeypatch, broken):
    made = Run(tmp_path)
    old = old_folder(made.site.records, 1, days=999)
    if broken:

        def fail(*_, **__):
            raise RuntimeError("retention")

        monkeypatch.setattr(run_records, "retire", fail)
    assert cli.main(made.site.argv(request())) == 0
    assert old.exists() is broken


@pytest.mark.parametrize(
    "spoil",
    [{"extra": 1}, {"status": None}, {"memory_updates": 5}, {"cites": [{"source": "no", "ref": "x"}]}],
    ids=["extra-key", "no-status", "no-list", "bogus-cite"],
)  # fmt: skip
def test_a_retry_with_an_invalid_hand_in_is_applied_and_not_stored(run, monkeypatch, spoil):
    with monkeypatch.context() as m:
        m.setattr(run_report, "_write", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            run.report(hand_in(update()))
    again = {**hand_in(update()), **spoil}
    out = run.report({k: v for k, v in again.items() if v is not None})
    assert (out["state"], out["updates"]) == ("applied", 1)
    assert not (run.folder / "report.json").exists()


def test_the_controllers_halves_join_both_commands(tmp_path):
    """A pack and then a report through the Go builder and reporter (internal/runpack): memory
    changes once, and an answer with another mark changes nothing."""
    require_tool(
        "go",
        available=lambda: subprocess.run(
            ["go", "list", "-deps", "./internal/runpack"],
            cwd=REPO / "orchestrator", env=OFFLINE, capture_output=True, check=False,
        ).returncode == 0,
        unusable="the orchestrator module is not available offline",
    )  # fmt: skip
    site = Site(tmp_path)
    site.write_index()
    argv = site.argv(request())
    # as conftest does in this process: one uid plays the operator and the runtime here
    start = (
        "import sys; from homelabnext.agent import memory, memory_index; "
        "from pathlib import Path; memory._CHECK_DENY_WRITABLE = False; "
        "memory_index._TRUST_ABOVE = Path(sys.argv.pop(1)); "
        "from homelabnext.cli import main; sys.exit(main(sys.argv[1:]))"
    )
    run = [sys.executable, "-c", start, str(site.tmp.parent)]
    flags = argv[4:-2]  # --profile .. --index-dir D
    at = flags.index("--registry")
    env = {
        **OFFLINE,
        "PYTHONPATH": str(REPO),
        "HNX_RUNREPORT_HELPER": json.dumps(
            {
                "pack": [*run, *argv[:3], *flags],
                "report": [*run, "agent", "run", "report", *flags[:at], *flags[at + 2 :]],
                "records": str(site.records),
            }
        ),
    }
    done = subprocess.run(
        ["go", "test", "-tags=realhelper", "-count=1", "-v", "-run",
         "TestRunReport_JoinsTheRealHelpers", "./internal/runpack/"],
        cwd=REPO / "orchestrator", env=env, capture_output=True, text=True, timeout=100, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    assert "--- PASS: TestRunReport_JoinsTheRealHelpers" in done.stdout, done.stdout
    memory_now = site.backend.load(site.profile["id"])
    assert sorted(
        (k, e["rev"])
        for k, e in memory_now["entries"]["analyst"].items()
        if k in ("joined", "large", "not-joined")
    ) == [("joined", 1), ("large", 1)]
