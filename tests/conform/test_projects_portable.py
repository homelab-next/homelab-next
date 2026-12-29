# SPDX-License-Identifier: Apache-2.0
"""The projects adapter's export and import (feature ``portable``) against the loopback
stand-in."""

from __future__ import annotations

import json

import pytest

from conformance.fakes.openproject_api import TOKEN, FakeOpenProject, _Error, recorded_setup
from conformance.fakes.portable import PortableProjectStore
from homelabnext.conform.adapters import openproject as adapter
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest
from homelabnext.projects import Conflict, ProjectsError
from homelabnext.projects.openproject import (
    OpenProjectBackend,
    OpenProjectConfig,
    openproject_store,
)
from homelabnext.projects.openproject.client import ApiError

ENV = {"HNX_SECRET_OPENPROJECT_API_TOKEN": TOKEN}
ON = {"portable": True, "disposable": True, "export_ceiling": "red"}


@pytest.fixture
def servers():
    made: list[FakeOpenProject] = []

    def server(**kw):
        made.append(FakeOpenProject(**kw).start())
        return made[-1]

    yield server
    for srv in made:
        srv.stop()


def _store(srv, **kw):
    """The adapter's portable store on ``srv``, the Strategy records seeded once."""
    cfg = OpenProjectConfig(base_url=srv.url)
    client = cfg.client(env=ENV, sleep=lambda _s: None)
    plain = openproject_store(cfg, client=client)
    st = plain.backend.setup
    if not plain.records():
        for uid in adapter.RECORDED_RECORDS:
            links = {
                "type": {"href": f"/api/v3/types/{st.types['SO']}"},
                "status": {"href": f"/api/v3/statuses/{st.statuses['Active']}"},
            }
            body = {"subject": "record", "customField3": uid, "_links": links}
            client.post(f"/api/v3/projects/{st.strategy_project}/work_packages", body)
    store = adapter.PortableProjects(plain.backend, records=plain.backend.strategy_uids)
    settings = {"disposable": True, "export_ceiling": "red", **kw}
    adapter.guards(
        store,
        settings["disposable"],
        settings.get("allow_removal", False),
        settings.get("allow_empty_export", False),
        settings["export_ceiling"],
    )
    return store


def _fill(s):
    p = s.create("project", "Upgrade", description="two\n\nparagraphs")
    a = s.create("step", "First", project=p.uid, assignee="profile:responder", due="2026-12-01")
    b = s.create("step", "Second", project=p.uid)
    sub = s.create("step", "Sub", project=p.uid, parent=a.uid)
    t = s.create("task", "Loose", external_key="ext-1")
    s.link(b.uid, t.uid, "precedes")
    s.link(a.uid, b.uid, "blocks")
    s.link(a.uid, s.records()[0], "supports")
    s.close(sub.uid, "done")
    return p, a, b, sub, t


def _held(s):
    return {i.uid: i for i in s.list()}


def _exported(s, tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir()
    return d, s.export(d, "object-tree")


def _hand(tmp_path, docs, name="hand"):
    d = tmp_path / name
    (d / "items").mkdir(parents=True)
    for doc in docs:
        (d / "items" / f"{doc['uid']}.json").write_text(json.dumps(doc), encoding="utf-8")
    meta = {"schema": "homelabnext.projects/1", "uid_count": len(docs)}
    (d / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return d, build_manifest(d, "projects", "object-tree")


def _docs(d):
    return [json.loads(p.read_text()) for p in sorted((d / "items").iterdir())]


def _meddle(srv, hook):
    """``hook(method, path, body)`` before each request of ``srv``; then the stand-in's answer."""
    real = srv.handle

    def handle(method, path, q, body):
        hook(method, path, body)
        return real(method, path, q, body)

    srv.handle = handle
    return lambda: setattr(srv, "handle", real)


def test_the_projects_suite_passes_with_the_portable_checks():
    res = run_checks(load_suite("projects"), lambda: adapter.make(recorded_fake=True, **ON))
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []
    assert len(res) == len(load_suite("projects").specs)


def test_it_is_off_unless_the_target_sets_it():
    s = adapter.make(recorded_fake=True, portable="yes")
    try:
        assert s.features == frozenset() and not hasattr(s, "export")
    finally:
        s.close()
    with pytest.raises(ValueError, match="disposable"):
        adapter.make(recorded_fake=True, scratch_projects=["lab"])


def test_everything_comes_back_in_another_instance_across_pages(servers, tmp_path):
    one, two = _store(servers(max_page=2)), _store(servers(max_page=2))
    _p, a, b, _sub, t = _fill(one)
    before = _held(one)
    assert [(x.relation, x.target) for x in before[b.uid].links] == [("precedes", t.uid)]
    d, manifest = _exported(one, tmp_path)
    assert two.import_(d, manifest) == len(manifest["files"]) == len(before) + 1
    assert _held(two) == before
    assert not two.check()
    # the board goes on: one version per change, and a stale one is refused
    again = two.update(a.uid, before[a.uid].version, title="After")
    assert again.version == before[a.uid].version + 1 == two.get(a.uid).version
    with pytest.raises(Conflict):
        two.update(a.uid, before[a.uid].version, title="Stale")
    with pytest.raises(Exception, match="blocked by"):
        two.close(b.uid, "early")


def test_an_older_export_restores_versions_and_a_second_run_writes_nothing(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    p, _a, b, _sub, t = _fill(s)
    before = _held(s)
    d, manifest = _exported(s, tmp_path)
    cursor = s.changes_since(None).cursor
    s.update(t.uid, before[t.uid].version, title="Changed")
    s.unlink(b.uid, t.uid, "precedes")
    s.link(t.uid, b.uid, "precedes")  # the same pair, the other way round
    new = s.create("step", "Child of the new", project=p.uid, parent=b.uid)
    s.import_(d, manifest)
    assert _held(s) == before and new.uid not in _held(s)
    feed = {c.uid: c.version for c in s.changes_since(cursor).changes}
    assert feed[t.uid] == before[t.uid].version
    writes = srv.writes()
    s.import_(d, manifest)
    assert srv.writes() == writes


def test_a_lost_relation_is_not_reported_as_done(servers, tmp_path, monkeypatch):
    one, two = _store(servers()), _store(servers())
    _fill(one)
    d, manifest = _exported(one, tmp_path)
    monkeypatch.setattr(two.backend, "relate", lambda *a: None)
    with pytest.raises(ProjectsError, match="does not read as the export"):
        two.import_(d, manifest)


@pytest.mark.parametrize("status", [409, 429, 503])
def test_an_import_that_stops_is_finished_by_running_it_again(servers, tmp_path, status):
    one, srv = _store(servers()), servers()
    two = _store(srv)
    _fill(one)
    d, manifest = _exported(one, tmp_path)
    writes = []

    def fail(method, path, body):
        if method in ("POST", "PATCH"):
            writes.append(path)
            if len(writes) == 3:
                raise _Error(status, "Fake", "stopped")

    undo = _meddle(srv, fail)
    with pytest.raises((ApiError, Conflict)):
        two.import_(d, manifest)
    undo()
    assert 0 < len(_held(two)) < len(_held(one))
    two.import_(d, manifest)
    assert _held(two) == _held(one)


def test_a_write_that_landed_before_the_error_is_not_made_twice(servers, tmp_path):
    one, srv = _store(servers()), servers()
    two = _store(srv)
    _fill(one)
    d, manifest = _exported(one, tmp_path)

    def landed(method, path, body):
        if method == "POST" and path.endswith("/work_packages"):
            undo()
            srv.fail_after_next(1, 503)

    undo = _meddle(srv, landed)
    with pytest.raises(ApiError):
        two.import_(d, manifest)
    two.import_(d, manifest)
    assert _held(two) == _held(one) and len(two.backend.packages) == len(_held(one))


def test_a_rate_limit_on_a_read_is_retried(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    _fill(s)
    srv.fail_next(2, 429)
    _d, manifest = _exported(s, tmp_path)
    assert len(manifest["files"]) == len(_held(s)) + 1


def test_a_store_in_use_keeps_what_the_export_does_not_hold(servers, tmp_path):
    srv = servers()
    s = _store(srv, disposable=False)
    _fill(s)
    d, manifest = _exported(s, tmp_path)
    extra = s.create("task", "Since")
    writes = srv.writes()
    with pytest.raises(ImportRefused, match="allow_removal"):
        s.import_(d, manifest)
    assert srv.writes() == writes and extra.uid in _held(s)
    s.allow_removal = True
    s.import_(d, manifest)
    assert extra.uid not in _held(s)


def test_what_is_not_an_item_is_counted_and_never_deleted(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    _fill(s)
    st = s.backend.setup
    by_hand = s.backend.client.post(
        f"/api/v3/projects/{st.work_project}/work_packages",
        {
            "subject": "note",
            "_links": {
                "type": {"href": f"/api/v3/types/{st.types['Task']}"},
                "status": {"href": f"/api/v3/statuses/{st.statuses['To do']}"},
            },
        },
    )
    d, manifest = _exported(s, tmp_path)
    assert json.loads((d / "meta.json").read_text())["other_work_packages"] == 1
    extra = s.create("task", "Above the note")
    wp = srv.wps[by_hand["id"]]
    wp["_links"]["parent"] = {"href": f"/api/v3/work_packages/{s.backend.wp_of(extra.uid)}"}
    writes = srv.writes()
    with pytest.raises(ImportRefused, match="not an item"):
        s.import_(d, manifest)
    assert srv.writes() == writes
    wp["_links"]["parent"] = {"href": None}
    s.import_(d, manifest)
    assert by_hand["id"] in srv.wps


def test_what_openproject_cannot_hold_is_refused_before_the_first_write(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    _fill(s)
    d, _ = _exported(s, tmp_path)
    docs = {x["title"]: x for x in _docs(d)}
    first, nothing = docs["First"]["uid"], "01890000-0000-7000-8000-000000000000"

    def changed(title, **fields):
        return [{**x, **fields} if x["title"] == title else x for x in docs.values()]

    def links(*pairs):
        return sorted(
            ({"relation": r, "target": t} for r, t in pairs),
            key=lambda x: (x["relation"], x["target"]),
        )

    cases = {
        "one link between two": changed("Second", links=links(("precedes", first))),
        "its parent": changed("Sub", links=links(("blocks", first))),
        "sync-strategy": changed("Loose", links=links(("serves", docs["Loose"]["uid"]))),
        "does not hold": changed("Loose", links=links(("blocks", nothing))),
        "form a cycle": changed("First", parent=docs["Sub"]["uid"]),
        "work items": changed("Loose", status="waiting"),
        "parent and project": changed("Loose", parent=docs["First"]["uid"]),
        "missing": changed("Loose", project=nothing),
    }
    writes = srv.writes()
    for n, (why, wanted) in enumerate(cases.items()):
        src, manifest = _hand(tmp_path, wanted, f"hand{n}")
        with pytest.raises(ImportRefused, match=why):
            s.import_(src, manifest)
    assert srv.writes() == writes


def test_a_relation_the_contract_does_not_show_is_left_and_blocks_its_pair(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    _p, a, b, _sub, _t = _fill(s)
    d, manifest = _exported(s, tmp_path)
    s.unlink(a.uid, b.uid, "blocks")
    ends = (s.backend.wp_of(a.uid), s.backend.wp_of(b.uid))
    s.backend.client.post(
        f"/api/v3/work_packages/{ends[0]}/relations",
        {"type": "includes", "_links": {"to": {"href": f"/api/v3/work_packages/{ends[1]}"}}},
    )
    writes = srv.writes()
    with pytest.raises(ImportRefused, match="does not show"):
        s.import_(d, manifest)
    assert srv.writes() == writes


def test_an_export_never_drops_an_item_silently(servers, tmp_path):
    srv = servers()
    s = _store(srv)
    *_, t = _fill(s)
    wp = srv.wps[s.backend.wp_of(t.uid)]
    wp["_links"]["status"] = {"href": "/api/v3/statuses/999"}
    d = tmp_path / "bad"
    d.mkdir()
    with pytest.raises(ProjectsError, match="could restore"):
        s.export(d, "object-tree")
    assert not list(d.iterdir())
    other = next(w for w in srv.wps.values() if w["subject"] == "First")
    wp["customField3"] = other["customField3"]
    with pytest.raises(ProjectsError, match="two work packages"):
        s.export(d, "object-tree")


def test_the_reference_stores_export_imports_and_back(servers, tmp_path):
    ref = PortableProjectStore()
    ref._records = lambda: adapter.RECORDED_RECORDS
    _fill(ref)
    s = _store(servers())
    d, manifest = _exported(ref, tmp_path, "ref")
    s.import_(d, manifest)
    assert _held(s) == _held(ref)
    back, manifest = _exported(s, tmp_path, "back")
    ref.import_(back, manifest)
    assert _held(s) == _held(ref)


def test_scratch_projects_give_each_subject_an_empty_one(servers, tmp_path, monkeypatch):
    setup = recorded_setup()
    lab = setup["projects"]["lab"]
    setup["projects"]["lab2"] = {**lab, "id": 4, "identifier": "lab2"}
    srv = servers(setup=setup)
    _store(srv).create("task", "left over")
    monkeypatch.setenv("HNX_SECRET_OPENPROJECT_API_TOKEN", TOKEN)
    cfg = tmp_path / "openproject.yml"
    cfg.write_text(f"base_url: {srv.url}\n", encoding="utf-8")
    settings = {"config": str(cfg), "scratch_projects": ["lab", "lab2"], **ON}
    a = adapter.make(**settings)
    assert not a.list()
    a.create("task", "mine")
    b = adapter.make(**settings)
    assert not b.list() and len(a.list()) == 1
    with pytest.raises(ValueError, match="in use"):
        adapter.make(**settings)
    a.close()
    b.close()
    res = run_checks(load_suite("projects"), lambda: adapter.make(**settings))
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []


def _keeps_what_it_holds(monkeypatch):
    monkeypatch.setattr(OpenProjectBackend, "delete", lambda self, path: None)


def _drops_links(monkeypatch):
    cls = adapter.PortableProjects
    monkeypatch.setattr(cls, "_add_relations", lambda self, wanted: None)


def _ignores_the_slot(monkeypatch):
    real = adapter.read_export

    def slotless(store, src, manifest, limits):
        return real(store, src, {**manifest, "slot": "projects"}, limits)

    monkeypatch.setattr(adapter, "read_export", slotless)


@pytest.mark.parametrize(
    ("break_it", "check"),
    [
        (_keeps_what_it_holds, "import-restores-every-record"),
        (_drops_links, "import-restores-into-a-second-store"),
        (_ignores_the_slot, "import-refuses-another-slots-manifest"),
    ],
)
def test_the_checks_see_a_broken_adapter(monkeypatch, break_it, check):
    break_it(monkeypatch)
    res = run_checks(
        load_suite("projects"), lambda: adapter.make(recorded_fake=True, **ON), only=[check]
    )
    assert [r.status for r in res] == ["fail"]


@pytest.mark.parametrize(
    "wrong",
    [
        {"version": "abc"},
        {"version": True},
        {"version": 1.5},
        {"version": [1]},
        {"seen": 7},
        {"seen": False},
        {"created": 7},
        {"created": ["then"]},
        {"lock": "1"},
        {"lock": True},
        {"lock": [1]},
        {"updated": 5},
        {"updated": True},
        {"updated": [0, "then"]},
        {"due": 3},
        {"due": True},
    ],
    ids=json.dumps,
)
def test_a_hand_edited_state_field_stops_no_read(servers, wrong):
    srv = servers()
    s = _store(srv)
    *_, t = _fill(s)
    before = _held(s)
    cursor = s.changes_since(None).cursor
    wp = srv.wps[s.backend.wp_of(t.uid)]
    state = json.loads(wp["customField7"]["raw"]) | wrong
    wp["customField7"] = {"format": "markdown", "raw": json.dumps(state)}
    wp["updatedAt"] = "2027-01-01T00:00:00Z"
    held = _held(s)
    assert set(held) == set(before) and held[t.uid].title == before[t.uid].title
    assert all(held[u] == before[u] for u in before if u != t.uid)
    assert [c.uid for c in s.changes_since(cursor).changes] == [t.uid]
    again = s.update(t.uid, held[t.uid].version, title="Still writable")
    assert s.get(t.uid).title == "Still writable" and s.get(t.uid).version == again.version


def _by_hand(wp, subject):
    wp["subject"], wp["lockVersion"] = subject, wp["lockVersion"] + 1


@pytest.mark.parametrize("rewritten", [False, True])
def test_each_hand_edit_is_one_version_more(servers, rewritten):
    srv = servers()
    s = _store(srv)
    t = s.create("task", "Loose")
    if rewritten:
        t = s.update(t.uid, t.version, title="Rewritten")
    wp = srv.wps[s.backend.wp_of(t.uid)]
    _by_hand(wp, "renamed by hand")
    assert s.get(t.uid).version == t.version + 1
    _by_hand(wp, "renamed again")  # the caller has read the first edit, not this one
    assert s.get(t.uid).version == t.version + 2
    with pytest.raises(Conflict):
        s.update(t.uid, t.version + 1, title="stale")
    assert s.get(t.uid).title == "renamed again"
    assert s.update(t.uid, t.version + 2, title="on").version == t.version + 3


def test_a_state_without_a_usable_lock_counts_a_hand_edit_once(servers):
    srv = servers()
    s = _store(srv)
    t = s.create("task", "Loose")
    wp = srv.wps[s.backend.wp_of(t.uid)]
    state = json.loads(wp["customField7"]["raw"])
    del state["lock"]
    wp["customField7"] = {"format": "markdown", "raw": json.dumps(state)}
    wp["lockVersion"] += 5
    assert s.get(t.uid).version == t.version  # the digest matches: lockVersion does not count
    _by_hand(wp, "renamed by hand")
    assert s.get(t.uid).version == t.version + 1


def test_a_move_of_the_products_own_changes_no_unedited_item(servers):
    srv = servers()
    s = _store(srv)
    p = s.create("project", "Parent")
    a = s.create("step", "A", project=p.uid)
    wid = s.backend.wp_of(a.uid)
    before = srv.wps[wid]["lockVersion"]
    s.create("step", "Child", project=p.uid, parent=a.uid, due="2027-01-09")
    assert srv.wps[wid]["lockVersion"] > before and s.get(a.uid).version == a.version


@pytest.mark.parametrize("on", ["second read", "patch"])
def test_an_edit_made_while_an_item_is_written_is_a_conflict(servers, on):
    srv = servers()
    s = _store(srv)
    a, b = s.create("task", "a"), s.create("task", "b")
    wid = s.backend.wp_of(a.uid)
    path, reads = f"/api/v3/work_packages/{wid}", []

    def edit(method, at, body):
        if at != path:
            return
        reads.extend([1] if method == "GET" else [])
        due = method == "PATCH" if on == "patch" else method == "GET" and len(reads) == 2
        if due:
            _by_hand(srv.wps[wid], "by a person")

    undo = _meddle(srv, edit)

    def write():
        if on == "patch":  # no relation is written, so there is one read
            s.update(a.uid, a.version, title="by an agent")
        else:
            s.link(a.uid, b.uid, "precedes", version=a.version)

    with pytest.raises(Conflict):
        write()
    undo()
    assert s.get(a.uid).title == "by a person"


def test_what_the_product_does_by_itself_changes_no_item(servers):
    """A child gives its parent dates, a follows relation touches its successor, a weekend is not
    a working day: none of it is a change of an item."""
    srv = servers()
    s = _store(srv)
    p = s.create("project", "Dated", due="2026-12-05")  # a Saturday
    a = s.create("step", "A", project=p.uid, due="2027-01-09")
    b = s.create("step", "B", project=p.uid)
    assert (a.version, b.version, s.get(p.uid).version) == (1, 1, 1)
    assert srv.wps[s.backend.wp_of(p.uid)]["dueDate"] == "2027-01-09"
    assert s.get(p.uid).due == "2026-12-05" and s.get(a.uid).due == "2027-01-09"
    s.link(b.uid, a.uid, "precedes")
    assert (s.get(a.uid).version, s.get(b.uid).version) == (1, 2)
    renamed = s.update(p.uid, 1, title="Still dated")
    assert renamed.version == 2 and s.get(p.uid).due == "2026-12-05"


def test_an_item_an_earlier_release_wrote_reads_as_it_did(servers):
    srv = servers()
    s = _store(srv)
    t = s.create("task", "old")
    wp = srv.wps[s.backend.wp_of(t.uid)]
    wp["customField7"] = {"format": "markdown", "raw": '{"order": null}'}
    wp["lockVersion"] = 4
    assert s.get(t.uid).version == 5
    assert s.update(t.uid, 5, title="new").version == 6 == s.get(t.uid).version


def test_on_a_server_two_links_between_one_pair_are_refused_and_nothing_is_written(servers):
    srv = servers()
    s = _store(srv)
    a, b = s.create("task", "a"), s.create("task", "b")
    s.link(a.uid, b.uid, "precedes")
    before = _held(s)
    with pytest.raises(ApiError, match="circular dependency"):
        s.link(a.uid, b.uid, "blocks")
    assert _held(s) == before
