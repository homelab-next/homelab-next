# SPDX-License-Identifier: Apache-2.0
"""The memory index and its file (ADR-0050 plan step 4)."""

import json
import logging
import os
import threading
from pathlib import Path

import pytest
from agent_support import (
    PARTS,
    canonical_pack,
    inputs,
    manifest,
    spec,
    uid,
    write_policy_lock,
)
from memory_admin_support import RUNTIME_UID, operator, operators_file, trusted
from memory_index_support import ROLES, T0, backend, profile, record

from homelabnext.agent import AgentError, SpecError, assemble_pack, memory_index
from homelabnext.agent.cli import main as agent_cli
from homelabnext.agent.compiler import _VERIFIED
from homelabnext.agent.consolidation import digest
from homelabnext.agent.memory import TRANSCRIPT_PREFIX, FileBackend, MemoryStore
from homelabnext.agent.memory_index import IndexFiles, check, load, render, serialise, size_bound
from homelabnext.memory_admin import MemoryAdmin, MemoryAdminError, cli

GOLDEN = Path(__file__).parent / "fixtures" / "memory_index"


@pytest.fixture(autouse=True)
def _trusted_above_tmp(tmp_path, monkeypatch):
    """/tmp is writable by all: the ownership walk stops above the test's own directory."""
    monkeypatch.setattr(memory_index, "_TRUST_ABOVE", tmp_path.parent)
    tmp_path.chmod(0o755)


def store(prof, records, **kw):
    return MemoryStore(backend(prof, records), now=lambda: T0, **kw)


def doc_of(prof, records):
    return render(store(prof, records), prof)


def lines(doc):
    return doc["text"].splitlines()


def some():
    return [
        record("zeta-fact", "z is up", 1),
        record("alpha-topic", "Alpha: the build host.\nIt has two disks.", 2, kind="topic"),
        record("beta-fact", 'line one\nline "two"', 3),
    ]


# ------------------------------------------------------------ fill and cap


def test_facts_in_full_then_each_topics_summary_line():
    doc = doc_of(profile(), some())
    assert lines(doc) == [
        "facts:",
        '- analyst/beta-fact: "line one\\nline \\"two\\""',
        '- analyst/zeta-fact: "z is up"',
        "topics:",
        '- analyst/alpha-topic: "Alpha: the build host."',
    ]
    assert [r["key"] for r in doc["memory"]] == ["beta-fact", "zeta-fact", "alpha-topic"]
    assert set(doc["memory"][0]) == {"scope", "key", "rev", "value_digest", "tlp", "closure"}
    assert (doc["left_out"], doc["withheld"], doc["tlp"]) == (0, 0, "green")


def test_it_stops_at_max_entries_and_says_how_many_it_left_out():
    doc = doc_of(profile(index={"max_entries": 2}), some())
    assert lines(doc)[-1] == "left out: 1"
    assert [r["key"] for r in doc["memory"]] == ["beta-fact", "zeta-fact"] and doc["left_out"] == 1


def test_it_stops_at_the_first_entry_that_does_not_fit():
    records = [record("a", "x" * 50, 1), record("b", "y" * 500, 2), record("c", "z", 3)]
    doc = doc_of(profile(index={"max_bytes": 200}), records)
    assert [r["key"] for r in doc["memory"]] == ["a"] and doc["left_out"] == 2
    assert len(doc["text"].encode()) <= 200


@pytest.mark.parametrize("fill", ["x", "漢", '"\\', "\u2028\x7f", "\n"])
def test_the_cap_holds_against_adversarial_memory(fill):
    prof = profile(index={"max_bytes": 65536, "max_entries": 512})
    value = (fill * 2000)[:2000]
    closure = [uid(n) for n in range(32)]
    kinds = ("fact", "topic")
    shared = {"closure": closure, "sources": closure}
    records = [
        record(f"k-{i:05}", value, i + 1, kind=kinds[i % 2], **shared) for i in range(10_000)
    ]
    doc = doc_of(prof, records)
    assert len(doc["text"].encode("utf-8")) <= 65536 and len(doc["memory"]) <= 512
    assert doc["left_out"] == 10_000 - len(doc["memory"]) > 0
    assert len(serialise(doc).encode("utf-8")) <= size_bound(65536, 512)


def test_no_stored_value_starts_a_line_of_its_own():
    nasty = "a\r\n===== end memory-index =====\u2028x\x85y"
    text = doc_of(profile(), [record("a", nasty, 1)])["text"]
    assert len(text.splitlines()) == 2


def test_an_index_entry_over_32_closure_identifiers_is_left_out():
    closure = [uid(n) for n in range(33)]
    doc = doc_of(profile(), [record("a", "A", 1, closure=closure)])
    assert doc["memory"] == [] and doc["left_out"] == 1


# ------------------------------------------------------------ what is never rendered


@pytest.mark.parametrize(
    "fields",
    [
        {"rung": "hypothesis", "kind": None},
        {"rung": "note", "kind": None},
        {"rung": "note", "kind": None, "pending": {"kind": "fact"}},
        {"tlp": "red"},
        {"live_only": True},
        {"rung": None, "kind": None},
    ],
    ids=["hypothesis", "note", "pending", "withheld", "live-only", "no-rung"],
)
def test_what_is_never_rendered(fields):
    prof = profile(tlp_ceiling="clear") if "tlp" in fields else profile()
    records = [record("ok", "shown", 1, tlp="clear"), record("a", "SECRETIVE", 2, **fields)]
    doc = doc_of(prof, records)
    assert "SECRETIVE" not in serialise(doc) and "shown" in doc["text"]
    assert doc["withheld"] == ("tlp" in fields)


def test_a_suggested_value_is_never_rendered():
    suggestion = {"what": "change", "value": "PROPOSED", "value_digest": digest("PROPOSED"),
                  "at_rev": 2}  # fmt: skip
    records = [record("a", "approved", 1),
               record("a", "approved", 2, op="suggest", suggestion=suggestion)]  # fmt: skip
    doc = doc_of(profile(), records)
    assert "PROPOSED" not in serialise(doc) and "approved" in doc["text"]


@pytest.mark.parametrize("marked", [1, 2], ids=["the-approved-revision", "the-head"])
def test_an_approved_revision_a_retraction_reached_is_left_out(marked):
    records = [record("a", "A", 1), record("a", "A", 2, op="verify")]
    prof = profile()
    b = backend(prof, records)
    b.transact_deny(lambda d: {"log": [*d["log"], {
        "op": "retract", "deny_id": "deny:t", "at": "2026-01-12T00:00:00.000000Z",
        "source": uid(9), "revision": "all", "name": uid(9), "reason": "r", "by": "op",
    }], "reach": [{"deny_id": "deny:t", "owner": prof["id"], "scope": "analyst", "key": "a",
                   "rev_from": marked, "rev": marked}]})  # fmt: skip
    doc = render(MemoryStore(b, now=lambda: T0), prof)
    assert doc["memory"] == []


def test_a_mark_on_an_older_value_hides_nothing():
    records = [record("a", "OLD", 1), record("a", "NEW", 2, op="replace")]
    prof = profile()
    b = backend(prof, records)
    reach = {"deny_id": "deny:t", "owner": prof["id"], "scope": "analyst", "key": "a"}
    b.transact_deny(lambda d: {"log": [], "reach": [{**reach, "rev_from": 1, "rev": 1}]})
    assert "NEW" in render(MemoryStore(b, now=lambda: T0), prof)["text"]


def test_a_closure_that_reaches_a_denied_source_is_left_out():
    prof = profile()
    b = backend(prof, [record("a", "A", 1, closure=[uid(1), uid(9)])])
    b.transact_deny(lambda d: {"log": [{
        "op": "retract", "deny_id": "deny:t", "at": "2026-01-12T00:00:00.000000Z",
        "source": uid(9), "revision": "all", "name": uid(9), "reason": "r", "by": "op",
    }], "reach": []})  # fmt: skip
    assert render(MemoryStore(b, now=lambda: T0), prof)["memory"] == []


# ------------------------------------------------------------ the tail


def unconfirmed():
    later = "2026-01-14T00:00:00.000000Z"
    hyp = {"rung": "hypothesis", "kind": None, "at": later, "hyp_since": later}
    return [
        record("old", "OLD-VALUE", 1, rung="hypothesis", kind=None),
        record("through", "x", 2, scope="memory-consolidation", at="2026-01-12T00:00:00.000000Z",
               rung=None, kind=None),
        record("new", "NEW-VALUE", 3, **hyp),
        record("live", "LIVE-VALUE", 4, live_only=True, **hyp),
        record("fact", "F", 5, at=later),
    ]  # fmt: skip


def test_the_tail_is_keys_only_with_no_block_rows():
    prof = profile(reads_untrusted=False, index={"tail": "keys"})
    doc = doc_of(prof, unconfirmed())
    assert lines(doc)[2:] == ["unconfirmed, written since the last pass:", "- analyst/new"]
    assert [r["key"] for r in doc["memory"]] == ["fact"]
    assert "VALUE" not in serialise(doc)


def test_a_reader_is_never_shown_a_tail():
    """The compiler refuses ``tail: keys`` on a reader; the renderer holds it too."""
    plain = profile(reads_untrusted=False, index={"tail": "keys"})
    forced = type(plain)({**plain, "reads_untrusted": True}, plain.policy_source, _VERIFIED)
    assert "unconfirmed" not in doc_of(forced, unconfirmed())["text"]


# ------------------------------------------------------------ off without memory_index


def test_a_profile_without_memory_index_gets_no_file_and_the_same_outputs(tmp_path):
    prof = profile(index=False)
    files = IndexFiles(tmp_path)
    plain, hooked = store(prof, some()), store(prof, some(), index=files)
    pack, h = canonical_pack(prof)
    update = [{"scope": "analyst", "op": "add", "key": "n", "value": "N"}]
    out = [s.apply_updates(prof, update, pack=pack, pack_hash=h) for s in (plain, hooked)]
    assert out[0] == out[1]
    assert plain._backend.load(prof["id"]) == hooked._backend.load(prof["id"])
    assert render(hooked, prof) is None and files.renew(prof, hooked) is None
    assert list(tmp_path.iterdir()) == []


def test_a_pack_without_an_index_is_the_pack_as_before():
    prof = profile()
    assert assemble_pack(manifest(), inputs(), profile=prof) == assemble_pack(
        manifest(), inputs(), profile=prof, memory_index=None
    )


# ------------------------------------------------------------ the file and its hooks


def test_the_file_is_renamed_into_place(tmp_path, monkeypatch):
    prof = profile()
    files = IndexFiles(tmp_path, store(prof, some()))
    path = files.renew(prof)
    moved = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (moved.append((a, b)), real(a, b)))
    files.renew(prof)
    [(source, target)] = moved
    assert Path(target) == path and Path(source).parent == tmp_path and Path(source) != path
    assert path.name == "profile-reader.json" and path.stat().st_mode & 0o777 == 0o644
    assert [p.name for p in tmp_path.iterdir()] == [path.name]


def text_of(tmp_path):
    return json.loads((tmp_path / "profile-reader.json").read_text())["text"]


def note(key="a", value="A"):
    return record(key, value, 1, rung="note", kind=None, pending={"kind": "fact"})


def test_it_is_rendered_after_an_applied_report(tmp_path):
    prof = profile()
    st = store(prof, some(), index=IndexFiles(tmp_path))
    pack, h = assemble_pack(manifest(), inputs(), profile=prof)
    report = {"pack_id": h, "profile": prof["id"], "status": "ok", "summary": "s",
              "cites": [{"source": "findings", "ref": "f1"}], "unknowns": [],
              "memory_updates": []}  # fmt: skip
    assert not (tmp_path / "profile-reader.json").exists()
    st.apply_report(prof, report, pack=pack, pack_hash=h)
    assert "z is up" in text_of(tmp_path)


def test_it_is_rendered_after_an_approval(tmp_path):
    prof = profile()
    b = backend(prof, [note()])
    files = IndexFiles(tmp_path, MemoryStore(b, now=lambda: T0), [prof])
    files.renew(prof)
    assert text_of(tmp_path) == ""
    admin = MemoryAdmin(b, now=lambda: T0, index=files)
    who = operator(tmp_path)
    [row] = admin.review(prof["id"], by=who)["pending"]
    decision = {k: row[k] for k in ("scope", "key", "rev", "value_digest")}
    admin.review(prof["id"], by=who, approve=[decision])
    assert '"A"' in text_of(tmp_path)


def test_a_retraction_without_the_profile_removes_the_file(tmp_path):
    prof = profile()
    b = backend(prof, some())
    IndexFiles(tmp_path, MemoryStore(b, now=lambda: T0)).renew(prof)
    admin = MemoryAdmin(b, now=lambda: T0, index=IndexFiles(tmp_path))
    who = operator(tmp_path)
    admin.retract(uid(1), "bad", by=who, confirm=admin.dependents(uid(1), by=who)["confirm"])
    assert not (tmp_path / "profile-reader.json").exists()


def test_a_file_that_cannot_be_rendered_is_removed(tmp_path, monkeypatch, caplog):
    prof = profile()
    st = store(prof, some(), index=IndexFiles(tmp_path))
    IndexFiles(tmp_path, st).renew(prof)

    def broken(*a):
        raise RuntimeError("boom")

    monkeypatch.setattr(memory_index, "render", broken)
    pack, h = canonical_pack(prof)
    with caplog.at_level(logging.ERROR):
        st.apply_updates(prof, [{"scope": "analyst", "op": "add", "key": "n", "value": "N"}],
                         pack=pack, pack_hash=h)  # fmt: skip
    assert (
        not (tmp_path / "profile-reader.json").exists() and "could not be rendered" in caplog.text
    )


def cli_files(tmp_path, prof):
    """Policy, lock, compiled profile, state and deny files for the commands."""
    policy, lock = write_policy_lock(tmp_path, prof)
    compiled = tmp_path / "reader.profile.json"
    compiled.write_text(json.dumps(dict(prof)))
    state, deny = tmp_path / "memory.json", tmp_path / "memory-deny.json"
    backend(prof, some(), into=FileBackend(state, deny_path=deny))
    return policy, lock, compiled, state, deny


@pytest.fixture
def trusted_tmp(tmp_path):
    return tmp_path


def test_it_is_rendered_on_deploy(trusted_tmp, capsys):
    from homelabnext.cli import main

    prof = profile()
    policy, lock, compiled, state, deny = cli_files(trusted_tmp, prof)
    out = trusted_tmp / "index"
    out.mkdir(mode=0o755)
    argv = ["agent", "memory", "index", "render", "--profile", str(compiled)]
    argv += ["--policy", str(policy), "--lock", str(lock), "--state", str(state), "--no-dispatch"]
    assert main([*argv, "--deny", str(deny), "--out", str(out)]) == 0
    assert "z is up" in text_of(out)
    deny.write_text("not a deny file")
    assert main([*argv, "--deny", str(deny), "--out", str(out)]) == 1
    assert not (out / "profile-reader.json").exists()  # never left stale
    out.chmod(0o775)
    assert main([*argv, "--deny", str(deny), "--out", str(out)]) == 1
    assert "writable" in capsys.readouterr().err


@pytest.mark.parametrize("reviewed", [True, False])
def test_it_is_rendered_on_a_recompile_the_lock_covers(tmp_path, reviewed):
    s = spec()
    s["memory_consolidation"] = {"model_role": "mdl:main-reasoner", "budgets": s["budgets"]}
    s["memory_index"] = {}
    policy, lock, _, state, deny = cli_files(tmp_path, profile())
    (tmp_path / "spec.json").write_text(json.dumps(s))
    (tmp_path / "library.json").write_text(json.dumps(library_parts(tmp_path)))
    (tmp_path / "roles.json").write_text(json.dumps({"roles": ROLES}))
    compiled = tmp_path / "out.json"
    argv = ["compile", str(tmp_path / "spec.json"), "--library", str(tmp_path / "library.json")]
    argv += ["--roles", str(tmp_path / "roles.json"), "--policy", str(policy)]
    argv += ["--out", str(compiled)]
    assert agent_cli(argv) == 0
    digest_ = json.loads(compiled.read_text())["digest"] if reviewed else "sha256:" + "0" * 64
    lock.write_text(json.dumps({"profiles": {"profile:reader": digest_}}))
    stale = tmp_path / "profile-reader.json"
    stale.write_text("stale")
    argv += ["--lock", str(lock), "--index-dir", str(tmp_path)]
    assert agent_cli([*argv, "--index-state", str(state), "--index-deny", str(deny)]) == 0
    assert ("z is up" in stale.read_text()) if reviewed else not stale.exists()


def library_parts(tmp_path):
    paths = {}
    for n, (part, text) in enumerate(PARTS.items()):
        (tmp_path / f"part-{n}").write_text(text)
        paths[part] = f"part-{n}"
    return {"parts": paths}


# ------------------------------------------------------------ check


def test_check_refuses_a_chain_another_user_group_or_others_can_write(trusted_tmp, monkeypatch):
    directory = trusted_tmp / "index"
    directory.mkdir(mode=0o755)
    path = directory / "profile-reader.json"
    path.write_text("{}")
    path.chmod(0o644)
    me = os.getuid()
    monkeypatch.setattr(memory_index, "_ROOT_OWNERS", frozenset({0}))
    trusted_tmp.chmod(0o755)
    assert check(path, me) == []
    assert any("owned by uid" in p for p in check(path, me + 1))  # a profile's user
    for target, mode in ((path, 0o664), (directory, 0o757), (directory, 0o775)):
        before = target.stat().st_mode
        target.chmod(mode)
        assert any("writable" in p for p in check(path, me))
        target.chmod(before)
    (trusted_tmp / "link").symlink_to(directory)
    assert any("symbolic link" in p for p in check(trusted_tmp / "link" / path.name, me))


# ------------------------------------------------------------ assemble_pack and load


def index_of(prof, records=None):
    return doc_of(prof, some() if records is None else records)


def test_assemble_pack_carries_the_index_and_its_rows():
    prof = profile()
    doc = index_of(prof)
    pack, _ = assemble_pack(manifest(), inputs(), profile=prof, memory_index=doc)
    [section] = [s for s in pack["sections"] if s["name"] == "memory-index"]
    assert "z is up" in section["text"] and not section["truncated"]
    assert [r["key"] for r in pack["memory"]] == ["alpha-topic", "beta-fact", "zeta-fact"]


@pytest.mark.parametrize("cap", [{"max_bytes": 40}, {"max_entries": 1}])
def test_assemble_pack_refuses_an_index_section_over_the_cap(cap, caplog):
    doc = index_of(profile())
    small = profile(index=cap)
    doc = {**doc, "profile_digest": small["digest"]}
    with caplog.at_level(logging.WARNING):
        pack, _ = assemble_pack(manifest(), inputs(), profile=small, memory_index=doc)
    assert "memory-index" in pack["omitted"] and "memory" not in pack
    assert "over the profile's cap" in caplog.text


@pytest.mark.parametrize(
    "change", [{"profile": "profile:other"}, {"ceiling": "clear"}, {"text": "other"}]
)
def test_assemble_pack_leaves_out_another_profiles_or_a_corrupt_index(change):
    prof = profile()
    pack, _ = assemble_pack(
        manifest(), inputs(), profile=prof, memory_index={**index_of(prof), **change}
    )
    assert "memory-index" in pack["omitted"]


def test_an_index_over_the_packs_budget_is_dropped_never_cut():
    prof = profile()
    m = manifest()
    m["budget_chars"] = 1
    pack, _ = assemble_pack(m, inputs(), profile=prof, memory_index=index_of(prof))
    assert not any(s["name"] == "memory-index" for s in pack["sections"])
    assert "memory" not in pack  # what was not shown cannot be cited


def test_memory_index_needs_a_profile_that_sets_it():
    with pytest.raises(SpecError):
        assemble_pack(manifest(), inputs(), profile=profile(index=False), memory_index={})


def test_load_takes_only_this_profiles_file_within_the_bound(tmp_path):
    prof = profile()
    path = IndexFiles(tmp_path, store(prof, some())).renew(prof)
    assert load(path, prof)["memory"]
    with pytest.raises(AgentError, match="another profile"):
        load(path, profile(index={"max_entries": 5}))
    (tmp_path / "link").symlink_to(path)
    with pytest.raises(AgentError):
        load(tmp_path / "link", prof)
    path.write_bytes(b" " * (size_bound(25000, 200) + 1))
    with pytest.raises(AgentError, match="size bound"):
        load(path, prof)


# ------------------------------------------------------------ what the controller is held to


def test_the_golden_file_and_bounds():
    """``fixtures/memory_index/``: the file's form and size bound, for the controller's tests."""
    assert serialise(doc_of(profile(), some())) == (GOLDEN / "profile-reader.json").read_text()
    for case in json.loads((GOLDEN / "bounds.json").read_text()):
        assert size_bound(case["max_bytes"], case["max_entries"]) == case["bound"]


# ------------------------------------------------------------ a purged value never stays


def held(tmp_path, owner="reader"):
    return tmp_path / f"profile-{owner}.json"


def test_an_older_render_cannot_land_after_a_newer_one(tmp_path, monkeypatch):
    prof = profile()
    old, new = store(prof, [record("a", "PURGED-VALUE", 1)]), store(prof, [record("b", "B", 1)])
    read, go = threading.Event(), threading.Event()
    real = memory_index.render

    def slow(st, p):
        doc = real(st, p)
        if st is old:  # read, not yet written
            read.set()
            go.wait(10)
        return doc

    monkeypatch.setattr(memory_index, "render", slow)
    older = threading.Thread(target=IndexFiles(tmp_path).renew, args=(prof, old))
    older.start()
    assert read.wait(10)
    newer = threading.Thread(target=IndexFiles(tmp_path).renew, args=(prof, new))
    newer.start()
    newer.join(0.5)
    go.set()
    older.join(10)
    newer.join(10)
    assert "PURGED-VALUE" not in held(tmp_path).read_text()


def two_owners(prof):
    """``prof`` and a second owner, both holding the value ``SHARED``."""
    b = backend(prof, [record("a", "SHARED", 1)])
    backend({"id": "profile:zulu"}, [record("a", "SHARED", 1)], into=b)
    return b


def test_a_render_stalled_past_the_wait_cannot_put_a_purged_value_back(tmp_path, monkeypatch):
    prof = profile()
    b = backend(prof, [record("a", "SHARED", 1)])
    st = MemoryStore(b, now=lambda: T0)
    read, go = threading.Event(), threading.Event()
    real = memory_index.render

    def stalls_once(s, p):
        doc = real(s, p)
        if not read.is_set():  # the first render has read the store and not yet written
            read.set()
            go.wait(10)
        return doc

    monkeypatch.setattr(memory_index, "render", stalls_once)
    monkeypatch.setattr(memory_index, "LOCK_WAIT", 0.2)
    stalled = threading.Thread(target=IndexFiles(tmp_path).renew, args=(prof, st))
    stalled.start()
    assert read.wait(10)
    admin = MemoryAdmin(b, now=lambda: T0, index=IndexFiles(tmp_path))
    with pytest.raises(MemoryAdminError, match="a render was running"):
        admin.purge(prof["id"], digest("SHARED"), "leak", by=operator(tmp_path))
    go.set()
    stalled.join(10)
    assert "SHARED" not in held(tmp_path).read_text()


@pytest.mark.parametrize(
    "command",
    [
        ["retract", uid(1), "--reason", "r", "--confirm", "x"],
        ["review", "profile:reader"],
        ["lift", uid(1), "--reason", "r"],
        ["restamp", "profile:reader", "--reason", "r"],
    ],
    ids=["retract", "review", "lift", "restamp"],
)
def test_every_apply_must_say_where_the_index_is(tmp_path, monkeypatch, capsys, command):
    state = tmp_path / "memory.json"
    backend(
        profile(),
        [record("a", "SHARED", 1)],
        into=FileBackend(state, deny_path=tmp_path / "memory-deny.json"),
    )
    monkeypatch.setattr(cli, "DEFAULT_OPERATORS", str(operators_file(tmp_path)))
    monkeypatch.setattr(cli, "_owner", lambda path: RUNTIME_UID)
    monkeypatch.setattr(cli, "check_root_owned", lambda *a, **k: [])
    before = state.read_bytes()
    with trusted(tmp_path):
        got = cli.main([*command, "--state", str(state), "--apply"])
    assert got == 1 and "--index-dir DIR, or --no-index" in capsys.readouterr().err
    assert state.read_bytes() == before


def test_a_purge_that_fails_part_way_still_renders_what_it_purged(tmp_path, monkeypatch):
    prof = profile()
    b = two_owners(prof)
    files = IndexFiles(tmp_path, profiles=[prof])
    files.renew(prof, MemoryStore(b, now=lambda: T0))
    held(tmp_path, "zulu").write_text("SHARED")
    real = b.transact

    def second_fails(owner, fn):
        if owner == "profile:zulu":
            raise OSError("disk")
        return real(owner, fn)

    monkeypatch.setattr(b, "transact", second_fails)
    admin = MemoryAdmin(b, now=lambda: T0, index=files)
    with pytest.raises(OSError, match="disk"):
        admin.purge("*", digest("SHARED"), "leak", by=operator(tmp_path))
    assert "SHARED" not in held(tmp_path).read_text() and not held(tmp_path, "zulu").exists()


def test_a_rerun_of_a_purge_renders_its_targets(tmp_path):
    prof = profile()
    b = backend(prof, [record("a", "SHARED", 1)])
    IndexFiles(tmp_path).renew(prof, MemoryStore(b, now=lambda: T0))
    who = operator(tmp_path)
    MemoryAdmin(b, now=lambda: T0).purge(prof["id"], digest("SHARED"), "leak", by=who)
    assert "SHARED" in held(tmp_path).read_text()  # that run had no index
    again = MemoryAdmin(b, now=lambda: T0, index=IndexFiles(tmp_path))
    assert again.purge(prof["id"], digest("SHARED"), "leak", by=who)["purged"] == []
    assert not held(tmp_path).exists()


def test_a_purge_that_cannot_remove_a_file_fails_and_does_the_others(tmp_path):
    prof = profile()
    b = two_owners(prof)
    held(tmp_path).mkdir()  # cannot be unlinked
    held(tmp_path, "zulu").write_text("SHARED")
    admin = MemoryAdmin(b, now=lambda: T0, index=IndexFiles(tmp_path))
    with pytest.raises(MemoryAdminError, match="profile:reader"):
        admin.purge("*", digest("SHARED"), "leak", by=operator(tmp_path))
    assert not held(tmp_path, "zulu").exists()


@pytest.mark.parametrize(
    "flags, code",
    [([], 1), (["--no-index"], 0), (["--index-dir", "{}"], 0),
     (["--index-dir", "{}/absent"], 1), (["--index-dir", "{}", "--no-index"], 1)],
)  # fmt: skip
def test_a_purge_must_say_where_the_index_is(tmp_path, monkeypatch, capsys, flags, code):
    prof = profile()
    state = tmp_path / "memory.json"
    b = backend(
        prof,
        [record("a", "SHARED", 1)],
        into=FileBackend(state, deny_path=tmp_path / "memory-deny.json"),
    )
    held(tmp_path).write_text("SHARED")
    monkeypatch.setattr(cli, "DEFAULT_OPERATORS", str(operators_file(tmp_path)))
    monkeypatch.setattr(cli, "_owner", lambda path: RUNTIME_UID)
    monkeypatch.setattr(cli, "check_root_owned", lambda *a, **k: [])
    argv = ["purge", prof["id"], digest("SHARED"), "--reason", "leak", "--state", str(state)]
    with trusted(tmp_path):
        got = cli.main([*argv, "--apply", *(f.format(tmp_path) for f in flags)])
    assert got == code, capsys.readouterr().err
    left = json.dumps(b.load(prof["id"]))
    assert ("SHARED" in left) == bool(code)  # a refusal purges nothing
    assert held(tmp_path).exists() == (flags[:1] != ["--index-dir"] or bool(code))


def test_render_tries_every_profile_and_leaves_no_file_for_a_failed_one(tmp_path, capsys):
    prof = profile()
    policy, lock, compiled, state, deny = cli_files(tmp_path, prof)
    bad = tmp_path / "bad.profile.json"
    bad.write_text(json.dumps({**dict(prof), "id": "profile:zulu"}))  # not the reviewed digest
    held(tmp_path, "zulu").write_text("OLD")
    argv = ["render", "--profile", str(bad), "--profile", str(compiled)]
    argv += ["--policy", str(policy), "--lock", str(lock), "--state", str(state), "--no-dispatch"]
    assert memory_index.main([*argv, "--deny", str(deny), "--out", str(tmp_path)]) == 1
    assert "z is up" in held(tmp_path).read_text() and not held(tmp_path, "zulu").exists()
    assert "failed: " + str(bad) in capsys.readouterr().err


def test_a_dispatch_block_that_is_not_the_compiled_profiles_fails_the_render(tmp_path, capsys):
    prof = profile()
    policy, lock, compiled, state, deny = cli_files(tmp_path, prof)
    named = ["--profile", str(compiled), "--policy", str(policy), "--lock", str(lock)]
    assert memory_index.main(["block", *named]) == 0
    printed = capsys.readouterr().out
    out = tmp_path / "index"
    out.mkdir(mode=0o755)
    argv = ["render", *named, "--state", str(state), "--deny", str(deny), "--out", str(out)]
    dispatch = tmp_path / "reader.yaml"
    argv += ["--dispatch", str(dispatch)]

    def rendered(text):
        dispatch.write_text(text)
        code = memory_index.main(argv)
        return code, capsys.readouterr().err

    assert rendered("local_only: true\n" + printed)[0] == 0
    for old, new, why in [
        (prof["digest"], "sha256:" + "0" * 64, "digest differ"),
        ('ceiling: "', 'ceiling: "x', "ceiling differ"),
        ("max_entries: ", "max_entries: 1", "max_entries differ"),
        ('"profile:reader"', '"profile:zulu"', "names no rendered profile"),
        ("  memory_index:", "  other:", "has no prompt_context.memory_index"),
    ]:
        code, err = rendered("local_only: true\n" + printed.replace(old, new))
        assert code == 1 and why in err, (why, err)
    code, err = rendered(printed)  # its ceiling is above what a cloud model may be sent
    assert code == 1 and "needs local_only" in err
    assert rendered("local_only: true\n")[0] == 1
    dispatch.unlink()
    assert memory_index.main(argv) == 1 and "not read" in capsys.readouterr().err


def test_the_tail_leaves_out_what_a_transcript_or_an_older_mark_taints(tmp_path):
    later = "2026-01-14T00:00:00.000000Z"
    hyp = {"rung": "hypothesis", "kind": None, "at": later, "hyp_since": later}
    seen = "01900000-0000-7000-8000-00000000aaaa"
    records = [
        record("marked", "M", 1, **hyp),
        record("marked", "M", 2, op="verify", **hyp),
        record("seen", "S", 3, closure=[seen], **hyp),
        record("clean", "C", 4, **hyp),
    ]
    prof = profile(reads_untrusted=False, index={"tail": "keys"})
    b = backend(prof, records)
    stored = b.load(prof["id"])
    stored["exposure"] = {TRANSCRIPT_PREFIX + seen: {"rendered": [uid(9)], "memory": []}}
    b.transact(prof["id"], lambda _old, _deny: stored)
    reach = {"deny_id": "deny:t", "owner": prof["id"], "scope": "analyst", "key": "marked"}
    b.transact_deny(lambda d: {"log": [{
        "op": "retract", "deny_id": "deny:t", "at": "2026-01-12T00:00:00.000000Z",
        "source": uid(9), "revision": "all", "name": uid(9), "reason": "r", "by": "op",
    }], "reach": [{**reach, "rev_from": 1, "rev": 1}]})  # fmt: skip
    text = render(MemoryStore(b, now=lambda: T0), prof)["text"]
    assert text.splitlines()[1:] == ["- analyst/clean"]


def test_check_does_not_collapse_a_dotdot(tmp_path):
    (tmp_path / "real").mkdir(mode=0o755)
    (tmp_path / "open" / "sub").mkdir(parents=True)
    (tmp_path / "open").chmod(0o777)
    (tmp_path / "link").symlink_to(tmp_path / "open" / "sub")
    assert any("'..'" in p for p in check(tmp_path / "link" / "..", os.getuid()))


def test_a_hook_writes_nothing_into_an_untrusted_directory(tmp_path, caplog):
    out = tmp_path / "index"
    out.mkdir()
    prof = profile()
    (out / "profile-reader.json").write_text("stale")
    out.chmod(0o777)
    with caplog.at_level(logging.ERROR):
        IndexFiles(out).refresh(prof, store(prof, some()))
    assert not list(out.iterdir()) and "not trusted" in caplog.text


def test_the_next_render_removes_what_a_killed_write_left(tmp_path):
    prof = profile()
    mine = tmp_path / ".profile-reader.json.123.0011aabb.tmp"
    others = [tmp_path / n for n in (".profile-reader.json.bak", ".profile-zulu.json.1.0011aabb.tmp",
                                     "profile-reader.json.1.0011aabb.tmp")]  # fmt: skip
    for p in (mine, *others):
        p.write_text("VALUE")
    IndexFiles(tmp_path).renew(prof, store(prof, some()))
    assert not mine.exists() and all(p.exists() for p in others)
