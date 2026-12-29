# SPDX-License-Identifier: Apache-2.0
"""The reference store: Markdown files, the change journal, conflicts, hand-edit checks, uids,
the strategy seam, events and the MOP-only completion reading."""

import datetime as dt
import itertools
from pathlib import Path

import pytest

from conformance.fakes.project_store import RECORDS, FakeProjectStore
from homelabnext.events.envelope import event_problems
from homelabnext.identity import is_uid
from homelabnext.projects import (
    Conflict,
    InvalidField,
    InvalidTransition,
    MarkdownBackend,
    ProjectStore,
    markdown_store,
    strategy_records,
)
from homelabnext.projects.events import change_event, change_events
from homelabnext.projects.markdown import parse_item, render_item
from homelabnext.projects.measures import completion_reading
from homelabnext.projects.model import Change
from homelabnext.projects.store import MemoryBackend

REPO = Path(__file__).resolve().parents[2]
EXAMPLE_STRATEGY = REPO / "examples/strategy"
EPOCH = dt.datetime(2026, 10, 1, tzinfo=dt.UTC)


def clock():
    ticks = itertools.count()
    return lambda: EPOCH + dt.timedelta(milliseconds=next(ticks))


def store(path, **kw):
    return ProjectStore(MarkdownBackend(path), records=lambda: RECORDS, clock=clock(), **kw)


def by_code(root=EXAMPLE_STRATEGY):
    """legacy code (aliases.yml, history only) -> the record, to name records in assertions"""
    import yaml

    codes = yaml.safe_load((Path(root) / "aliases.yml").read_text())["aliases"]
    recs = {r.uid: r for r in strategy_records(root)}
    return {code: recs[uid] for code, uid in codes.items() if uid in recs}


# --- the Markdown files ----------------------------------------------------------------------------


def test_one_file_per_item_named_by_uid_and_round_trips(tmp_path):
    s = store(tmp_path)
    p = s.create("project", "Edge move", external_key="edge", description="Why we move it.")
    step = s.create("step", "Build the guest", project=p.uid, due="2026-12-01")
    s.link(step.uid, RECORDS[0], "supports")
    files = sorted(f.name for f in tmp_path.glob("*.md"))
    assert files == sorted([f"{p.uid}.md", f"{step.uid}.md"])
    text = (tmp_path / f"{step.uid}.md").read_text()
    assert text.startswith(f"---\nuid: {step.uid}\nkind: step\n")
    assert parse_item(text, "x.md")["links"] == [{"relation": "supports", "target": RECORDS[0]}]
    again = store(tmp_path)
    assert again.get(p.uid).description == "Why we move it." and again.get(step.uid).version == 2


def test_no_lock_file_and_no_journal_until_the_first_write(tmp_path):
    s = store(tmp_path)
    assert s.list() == [] and sorted(tmp_path.iterdir()) == []
    s.create("task", "x")
    assert [p.name for p in tmp_path.iterdir() if p.is_dir()] == [".changes"]
    assert not list(tmp_path.rglob("*lock*"))


def test_a_concurrent_writer_is_a_conflict_and_nothing_is_written(tmp_path):
    a, b = store(tmp_path), store(tmp_path)
    t = a.create("task", "shared")
    a.update(t.uid, 1, title="first writer")
    stale = {**parse_item((tmp_path / f"{t.uid}.md").read_text(), "x"), "title": "second"}
    with pytest.raises(Conflict):
        b.backend.write([(stale, 1)], [])  # read at version 1, the file is at 2
    assert b.get(t.uid).title == "first writer"
    with pytest.raises(Conflict):
        b.backend.write([({**stale, "version": 1}, None)], [])  # a create over an existing file


def test_the_journal_is_append_only_and_its_names_strictly_grow(tmp_path):
    frozen = lambda: EPOCH  # noqa: E731  every write in the same microsecond
    s = ProjectStore(MarkdownBackend(tmp_path), records=lambda: RECORDS, clock=frozen)
    cur = s.changes_since(None).cursor
    t = s.create("task", "t")
    for n in range(3):
        s.update(t.uid, n + 1, title=f"t{n}")
    names = sorted(p.name for p in (tmp_path / ".changes").glob("*.json"))
    assert len(names) == 4 and len({n.split("-", 1)[0] for n in names}) == 4
    got = s.changes_since(cur)
    assert [c.version for c in got.changes] == [1, 2, 3, 4]
    assert s.changes_since(got.cursor).changes == ()
    with pytest.raises(InvalidField):
        s.changes_since("not-a-cursor")


class Crash(BaseException):
    """The process dying at an exact point."""


def _crash_after_the_item_write(monkeypatch):
    """Die at the first journal step that follows an item file's replacement."""
    from homelabnext.projects import markdown as md

    real = md.atomic_write_text
    wrote = []

    def write(path, *a, **kw):
        if wrote:
            raise Crash
        real(path, *a, **kw)
        wrote.extend([path] if str(path).endswith(".md") else [])

    def publish(*_a):
        raise Crash

    monkeypatch.setattr(md, "atomic_write_text", write)
    monkeypatch.setattr(md, "_publish", publish, raising=False)


def test_a_crash_after_the_item_write_still_journals_the_change(tmp_path, monkeypatch):
    s = store(tmp_path)
    t = s.create("task", "t")
    cur = s.changes_since(None).cursor
    with monkeypatch.context() as m:
        _crash_after_the_item_write(m)
        with pytest.raises(Crash):
            s.update(t.uid, 1, title="renamed")
    assert store(tmp_path).get(t.uid).version == 2  # the item changed ...
    got = store(tmp_path).changes_since(cur)  # ... so a cursor reader sees the change
    assert [(c.uid, c.version, c.title) for c in got.changes] == [(t.uid, 2, "renamed")]
    assert not list((tmp_path / ".changes").glob("*.pending"))


def test_a_crash_before_the_item_write_journals_nothing(tmp_path, monkeypatch):
    from homelabnext.projects import markdown as md

    s = store(tmp_path)
    t = s.create("task", "t")
    cur = s.changes_since(None).cursor
    real = md.atomic_write_text

    def write(path, *a, **kw):
        if str(path).endswith(".md"):
            raise Crash
        real(path, *a, **kw)

    with monkeypatch.context() as m:
        m.setattr(md, "atomic_write_text", write)
        with pytest.raises(Crash):
            s.update(t.uid, 1, title="never")
    again = store(tmp_path)
    assert again.changes_since(cur).changes == ()  # no entry for a change that never happened
    again.update(t.uid, 1, title="real")
    got = again.changes_since(cur)
    assert [(c.version, c.title) for c in got.changes] == [(2, "real")]


def test_an_unreadable_journal_entry_is_reported(tmp_path):
    s = store(tmp_path)
    cur = s.changes_since(None).cursor
    s.create("task", "t")
    [entry] = sorted((tmp_path / ".changes").glob("*.json"))
    entry.write_text("{not json")
    assert s.changes_since(cur).changes == ()
    assert s.backend.journal_problems == [f".changes/{entry.name}: not a journal entry (JSONDecodeError)"]  # fmt: skip


def test_check_reports_every_rule_a_hand_edit_breaks(tmp_path):
    s = store(tmp_path)
    p = s.create("project", "P")
    a = s.create("step", "a", project=p.uid)
    b = s.create("task", "b")
    assert s.check() == []

    def edit(uid, **fields):
        f = tmp_path / f"{uid}.md"
        doc = parse_item(f.read_text(), f.name)
        f.write_text(render_item({**doc, **fields}))

    edit(a.uid, status="done")  # finished without a result; project still open
    edit(b.uid, links=[{"relation": "supports", "target": "01890000-0000-7000-8000-000000000000"}])
    (tmp_path / "notes.md").write_text("not an item\n")
    (tmp_path / "01890000-0000-7000-8000-00000000000f.md").write_text(
        render_item({**parse_item((tmp_path / f"{b.uid}.md").read_text(), "x")})
    )  # a copy under another name
    problems = "\n".join(s.check() + s.backend.problems)
    assert "a finished step needs a result and a date" in problems
    assert "every step and task is finished, so the project must be closed" in problems
    assert "resolves to no record" in problems
    assert "notes.md: no front-matter" in problems
    assert "the file is named <uid>.md for its uid" in problems


def test_an_open_task_holds_its_project_open_and_check_agrees(tmp_path):
    """Rule 3 counts a project's tasks as well as its steps: no auto-close and no manual close
    over an open task (which check() would then report), and check() does not ask for a
    project with an open task to be closed."""
    s = store(tmp_path)
    p = s.create("project", "P")
    a = s.create("step", "a", project=p.uid)
    t = s.create("task", "t", project=p.uid)
    s.close(a.uid, "the only step")
    assert s.get(p.uid).status == "open" and s.check() == []
    with pytest.raises(InvalidTransition, match="unfinished task"):
        s.close(p.uid, "early")
    s.close(t.uid, "the task too")
    closed = s.get(p.uid)
    assert closed.status == "closed" and closed.result.startswith("all 1 steps finished")
    assert s.check() == []


def test_check_wants_a_closed_project_to_carry_its_result_and_date(tmp_path):
    s = store(tmp_path)
    p = s.create("project", "P")
    s.close(p.uid, "nothing to do after all")
    assert s.check() == []
    f = tmp_path / f"{p.uid}.md"
    f.write_text(render_item({**parse_item(f.read_text(), f.name), "result": None}))
    assert s.check() == [f"{p.uid}: a finished project needs a result and a date"]


def test_check_reports_cycles_and_orphans_written_by_hand(tmp_path):
    s = store(tmp_path)
    x, y = s.create("task", "x"), s.create("task", "y")
    s.link(x.uid, y.uid, "precedes")
    f = tmp_path / f"{y.uid}.md"
    doc = parse_item(f.read_text(), f.name)
    f.write_text(render_item({**doc, "links": [{"relation": "precedes", "target": x.uid}], "project": x.uid}))  # fmt: skip
    problems = "\n".join(s.check())
    assert "blocks and precedes links form a cycle" in problems
    assert "names project" in problems and "which does not exist" in problems


def test_check_applies_the_write_paths_link_and_parent_rules_to_hand_edits(tmp_path):
    """A dependency target must be a step or task, and a parent a step or task of the same
    project: the write path refuses both, and check() reports them in a file edited by hand."""
    s = store(tmp_path)
    p, q = s.create("project", "P"), s.create("project", "Q")
    a = s.create("step", "a", project=p.uid)
    other = s.create("step", "other", project=q.uid)
    assert s.check() == []
    f = tmp_path / f"{a.uid}.md"
    doc = parse_item(f.read_text(), f.name)
    f.write_text(render_item({**doc, "links": [{"relation": "blocks", "target": q.uid}], "parent": other.uid}))  # fmt: skip
    problems = s.check()
    assert f"{a.uid}: blocks {q.uid}: both ends must be existing steps or tasks" in problems
    assert f"{a.uid}: parent {other.uid}: parent must be in the same project" in problems


def test_parse_item_refuses_malformed_files():
    for text, why in (
        ("---\nuid: x\n", "not closed"),
        ("---\n- a\n---\n", "not a mapping"),
        ("---\nuid: x\nkind: task\ntitle: t\nstatus: todo\nversion: 0\n---\n", "positive integer"),
        (
            "---\nuid: x\nkind: task\ntitle: t\nstatus: todo\nversion: 1\ncolour: red\n---\n",
            "unknown field",
        ),
        ("---\nuid: x\nuid: y\n---\n", "not YAML"),
        (
            "---\nuid: x\nkind: task\ntitle: t\nstatus: todo\nversion: 1\nlinks: [a]\n---\n",
            "links is a list",
        ),
    ):
        with pytest.raises(ValueError, match=why):
            parse_item(text, "f.md")


# --- the strategy seam ------------------------------------------------------------------------------


def test_the_seam_yields_uids_types_parents_links_and_computed_labels():
    recs = by_code()
    assert {"SO-001", "OO-001", "TO-001", "TT-001", "CCIR-001", "MOP-001", "RFI-002"} <= set(recs)
    assert all(is_uid(r.uid) for r in recs.values())
    assert recs["TO-001"].parent_uid == recs["OO-001"].uid and recs["SO-001"].parent_uid is None
    assert recs["TO-001"].as_dict()["type"] == "TO"
    assert ("serves", recs["CCIR-001"].uid) in recs["FFIR-001"].links
    assert recs["MOP-001"].parent_uid == recs["OO-001"].uid  # a measure's parent: its objective
    assert ("raised_by", recs["PIR-001"].uid) in recs["RFI-002"].links
    assert recs["SO-001"].label == "SO 1" and recs["OO-001"].label.startswith("OO 1.")


def test_records_resolve_from_uid_label_or_legacy_code_with_a_warning():
    from homelabnext.identity.aliases import LegacyRecordCode
    from homelabnext.projects import resolve_record

    oo = by_code()["OO-001"]
    assert resolve_record(oo.uid, EXAMPLE_STRATEGY) == oo.uid
    assert resolve_record(oo.label.replace(" ", "  "), EXAMPLE_STRATEGY) == oo.uid
    with pytest.warns(LegacyRecordCode):
        assert resolve_record("OO-001", EXAMPLE_STRATEGY) == oo.uid
    assert resolve_record("OO 9.9", EXAMPLE_STRATEGY) == "OO 9.9"


@pytest.mark.static
def test_the_example_projects_link_to_example_records_and_pass_check():
    s = markdown_store(REPO / "examples/projects", strategy=EXAMPLE_STRATEGY, create=False)
    assert s.check() == [] and s.backend.problems == []
    assert {i.kind for i in s.list()} == {"project", "step", "task"}


# --- events -------------------------------------------------------------------------------------------


def test_events_validate_and_dedupe_by_uid_and_version():
    s = FakeProjectStore()
    t = s.create("task", "t")
    s.link(t.uid, RECORDS[0], "supports")
    cs = s.changes_since("0")
    items = {i.uid: i for i in s.list()}
    evs = change_events([*cs.changes, *cs.changes], items=items)
    assert len(evs) == 2 and all(event_problems(e) == [] for e in evs)
    assert "links" not in evs[0]["data"] and evs[1]["data"]["links"][0]["relation"] == "supports"
    assert evs[0]["id"] == change_event(cs.changes[0])["id"]  # a pure function of uid + version


@pytest.mark.parametrize(
    "example",
    sorted((REPO / "schemas/events/examples").glob("project.changed*.json")),
    ids=lambda p: p.name,
)
def test_every_project_changed_example_has_the_subject_change_event_builds(example):
    """A step's or task's subject is its project (``project:<data.project>``), a project's (or
    a loose task's) its own uid: the rule of homelabnext.projects.events.change_event."""
    import json

    ev = json.loads(example.read_text())
    d = ev["data"]
    assert event_problems(ev) == []
    ch = Change(d["uid"], d["kind"], d["version"], d["op"], d["status"], d.get("title", ""), d.get("project"), ev["time"], ref=d.get("ref"))  # fmt: skip
    built = change_event(ch, origin=d["origin"], lock_version=d["version"] - 1)
    assert ev["subject"] == built["subject"] == f"project:{d.get('project') or d['uid']}"


def test_openproject_events_are_keyed_by_work_package_version():
    ch = Change("01890000-0000-7000-8000-000000000001", "task", 3, "updated", "todo", "t", None, "2026-01-01T00:00:03Z", ref="wp:42")  # fmt: skip
    a = change_event(ch, origin="openproject", lock_version=2)
    b = change_event(Change(**{**ch.__dict__, "title": "renamed"}), origin="openproject", lock_version=2)  # fmt: skip
    assert a["id"] == b["id"] and a["source"] == "svc:openproject" and event_problems(a) == []
    with pytest.raises(ValueError):
        change_event(Change(**{**ch.__dict__, "ref": None}), origin="openproject", lock_version=2)


# --- MOP readings -----------------------------------------------------------------------------------


def test_completion_feeds_a_mop_and_never_a_moe():
    recs = by_code()
    objective = recs["OO-001"].uid
    s = ProjectStore(
        FakeProjectStore().backend, records=lambda: [objective], clock=clock()
    )  # links to the real objective uid
    a, b, c = (s.create("task", n) for n in "abc")
    for t in (a, b, c):
        s.link(t.uid, objective, "supports")
    s.close(a.uid, "done")
    s.update(c.uid, 2, status="cancelled", result="dropped")
    reading = completion_reading(s.list(), recs["MOP-001"], now=EPOCH)
    assert reading["value"] == 50.0 and reading["sample"] == 2
    with pytest.raises(ValueError, match="activity_never_moe"):
        completion_reading(s.list(), recs["MOE-001"], now=EPOCH)
    empty = completion_reading([], recs["MOP-001"], now=EPOCH)
    assert "finding" in empty and "value" not in empty


@pytest.mark.parametrize("enforce", ["error", "warn", "off"])
def test_a_moe_reading_follows_the_doctrine_rule(enforce):
    """completion_reading reads activity_never_moe from the doctrine instead of hard-coding it:
    error refuses a MOE, warn reads it with a warning, off reads it silently."""
    import warnings

    from homelabnext.strategy.doctrine import Doctrine

    recs = by_code()
    d = Doctrine()
    d.rules["activity_never_moe"]["enforce"] = enforce
    moe = recs["MOE-001"]
    if enforce == "error":
        with pytest.raises(ValueError, match="activity_never_moe"):
            completion_reading([], moe, now=EPOCH, doctrine=d)
        return
    with warnings.catch_warnings(record=True) as got:
        warnings.simplefilter("always")
        reading = completion_reading([], moe, now=EPOCH, doctrine=d)
    assert reading["sample"] == 0 and "finding" in reading
    warned = [str(w.message) for w in got if "activity_never_moe" in str(w.message)]
    assert len(warned) == (1 if enforce == "warn" else 0), warned


@pytest.mark.parametrize("make", [lambda tmp: MemoryBackend(), lambda tmp: MarkdownBackend(tmp)])
def test_the_feed_read_a_page_at_a_time_gives_every_change_once(make, tmp_path):
    s = ProjectStore(make(tmp_path))
    cursor = s.changes_since(None).cursor
    made = [s.create("task", f"page {n}").uid for n in range(5)]
    pages = []
    while not pages or len(pages[-1].changes) == 2:
        pages.append(s.changes_page(pages[-1].cursor if pages else cursor, 2))
    assert [len(p.changes) for p in pages] == [2, 2, 1]
    assert [c.uid for p in pages for c in p.changes] == made
    assert s.changes_page(pages[-1].cursor, 2).changes == ()
    for bad in ((None, 2), (cursor, 0), (cursor, "2")):
        with pytest.raises(InvalidField):
            s.changes_page(*bad)
