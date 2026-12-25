# SPDX-License-Identifier: Apache-2.0
"""The hub's messages by category (ADR-0065 decision 7): what is sent, to which topic, how loud,
and what the hub has no sender for."""

from __future__ import annotations

import copy
import json
import os
import stat
import subprocess
import sys
from argparse import Namespace

import pytest
import yaml
from status_helpers import T0, spec
from test_status_views import VIEWS

from homelabnext.notify import Notifier
from homelabnext.status import cli, hud, load_views, messages, products
from homelabnext.status.mapping import Draft
from homelabnext.status.person_store import PersonStore, Settings
from homelabnext.status.scheduler import SourceResult
from homelabnext.status.views import ViewsError, views_problems

ALERTS = {"builtin": products.ALERTS_BUILTIN}


def site_views(**sources):
    return {
        "messages": {
            "change_category": "alarms",
            "categories": {
                "alarms": {"title": "Alarms", "level": "loud"},
                "checks": {"title": "Checks", "level": "quiet", "topic": "lab-checks"},
                "cards": {"title": "Cards", "level": "loud", "hub_sends": False},
            },
        },
        "sources": sources
        or {
            "alerts": {"category": "alarms"},
            "jobs": {"category": "checks"},
            "cards": {"category": "cards"},
            "heat": {"no_switch": "gpu-temperature"},
            "ups": {"category": "alarms"},
        },
    }


SPECS = [
    spec("alerts", mapping=ALERTS),
    spec("jobs"),
    spec("cards"),
    spec("heat"),
    spec("ups-a", kind="poll-nut", mapping={"ups": "a"}),
]


# ---------------------------------------------------------------- the example views with categories
CATEGORIES = {
    "decisions": {"title": "Decisions", "level": "loud"},
    "alarms": {"title": "Alarms", "level": "loud"},
    "cards": {"title": "Graphics card failures", "level": "loud", "hub_sends": False},
    "security": {"title": "Security alerts", "level": "loud"},
    "hardware": {"title": "Hardware", "level": "loud"},
    "checks": {"title": "Backups and checks", "level": "quiet"},
    "data": {"title": "Data and logs", "level": "quiet"},
    "agents": {"title": "Agents you sent", "level": "quiet"},
    "brief": {"title": "Daily brief", "level": "off"},
}
#: source id to category; a source not named here is ``data``
SOURCE_CATEGORIES = {
    "agent-push": "agents",
    "agent-spool": "agents",
    "approvals": "decisions",
    "automation-executions": "checks",
    "invariants": "checks",
    "job-runs": "checks",
    "metrics-alerts": "alarms",
    "metrics-targets": "alarms",
    "notify-health": "alarms",
    "orchestrator-queues": "agents",
    "orchestrator-runs": "agents",
    "proposals": "decisions",
    "uptime-monitors": "alarms",
}


def categorised(tmp_path, registry, specs):
    """The example views plus a ``messages`` block and a category for every registered source,
    as a site writes them: ``(path, loaded document)``."""
    doc = yaml.safe_load(VIEWS.read_text())
    doc["messages"] = {"change_category": "alarms", "categories": copy.deepcopy(CATEGORIES)}
    doc["sources"] = {s.id: {"category": SOURCE_CATEGORIES.get(s.id, "data")} for s in specs}
    path = tmp_path / "categorised-views.yml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return path, load_views(path, registry, specs)


class Outbox:
    def __init__(self):
        self.sent = []
        self.down = False

    def send(self, message):
        if self.down:
            raise OSError("no route")
        self.sent.append(message)


@pytest.fixture
def outbox():
    return Outbox()


@pytest.fixture
def world(make_hub, clock, outbox):
    """``(read(source, {item: state}), run(people=()) -> messages sent)``."""
    hub = make_hub(SPECS)
    notifier = Notifier(outbox, hub.store, clock=clock, namespace="messages")
    views = site_views()

    def read(sid, items, **flags):
        drafts = tuple(
            Draft(item=i, state=s, summary=f"{i} reads {s}", **flags) for i, s in items.items()
        )
        hub.record(SourceResult(sid, drafts))

    def run(people=(), views=views):
        before = len(outbox.sent)
        messages.send(hub, views, notifier, people)
        return outbox.sent[before:]

    return read, run


# ---------------------------------------------------------------- on a change only
def test_one_message_in_and_one_when_it_is_over(world):
    read, run = world
    read("jobs", {"backup": "ok"})
    assert run() == []
    read("jobs", {"backup": "fail"})
    (m,) = run()
    assert (m.topic, m.effective_priority) == ("lab-checks", 2)
    assert (m.title, m.body) == ("svc-a / backup", "backup reads fail. Open the hub.")
    assert run() == []
    read("jobs", {"backup": "ok"})
    (over,) = run()
    assert over.topic == "lab-checks" and over.title == "Over: svc-a / backup"
    assert run() == []


def test_an_item_its_source_no_longer_reports_is_over_and_an_unknown_one_is_held(world):
    read, run = world
    read("jobs", {"backup": "fail", "drill": "fail"})
    assert len(run()) == 2
    read("jobs", {"backup": "unknown", "drill": "fail"})
    assert run() == []
    read("jobs", {"backup": "fail"})
    (m,) = run()
    assert "no longer reported" in m.body


def test_a_stale_source_is_one_message_and_its_items_are_held(world, clock):
    read, run = world
    read("jobs", {"backup": "fail"})
    assert len(run()) == 1
    clock.advance(10_000)
    sent = [m for m in run() if "jobs" in m.body]
    assert [m.topic for m in sent] == ["lab-checks"] and "backup" not in sent[0].body


# ---------------------------------------------------------------- off, quiet, loud, night
@pytest.mark.parametrize("level, priority", [("quiet", 2), ("loud", 4)])
def test_quiet_is_2_and_loud_is_4(world, level, priority):
    read, run = world
    read("jobs", {"backup": "fail"})
    (m,) = run([Settings(1, {"checks": level})])
    assert m.effective_priority == priority


def test_off_is_not_sent_and_is_sent_once_switched_on_again(world):
    read, run = world
    read("jobs", {"backup": "fail"})
    off = [Settings(1, {"checks": "off"})]
    assert run(off) == []
    assert len(run()) == 1


def test_what_ends_while_off_is_not_told_later(world):
    read, run = world
    read("jobs", {"backup": "fail"})
    assert len(run()) == 1
    read("jobs", {"backup": "ok"})
    assert run([Settings(1, {"checks": "off"})]) == []
    assert run() == []


def test_the_loudest_saved_setting_counts(world):
    read, run = world
    read("jobs", {"backup": "fail"})
    (m,) = run([Settings(1, {"checks": "off"}), Settings(1, {"checks": "loud"})])
    assert m.effective_priority == 4


@pytest.mark.parametrize(
    "start, end, night",
    [
        ("22:00", "06:00", False),
        ("00:00", "23:59", True),
        ("", "", False),
        ("23:00", "22:00", True),
    ],
)
def test_night_hours_turn_loud_into_quiet(start, end, night):
    person = Settings(1, {}, start, end)
    got = messages.effective(site_views(), [person], T0)
    assert got["alarms"] == ("quiet" if night else "loud")
    assert got["checks"] == "quiet"


# ---------------------------------------------------------------- what the hub has no sender for
def test_the_hub_has_no_sender_for_the_three_alarms(world):
    """The dead-man and the card temperature as alerts, a card over its temperature as a source's
    reading, and mains power lost as a UPS on battery and as an alert: nothing is sent."""
    read, run = world
    read(
        "alerts",
        {
            "Watchdog": "fail",
            "GpuTemperatureCritical:node-a": "fail",
            "UpsOnBattery:alpha": "fail",
            "UpsLowBattery": "fail",
            "GpuTemperatureCritical@1a2b3c4d": "fail",
            "UpsOnBattery@5e6f7a8b": "fail",
        },
    )
    read("heat", {"node-a": "fail"})
    read("cards", {"node-a": "fail"})
    read("ups-a", {"status": "fail"}, flags=("OB", "LB"))
    assert run() == []


def test_the_rest_of_an_alerts_source_and_a_ups_on_line_power_are_sent(world):
    read, run = world
    read("alerts", {"DiskFull:node-a": "fail"})
    read("ups-a", {"status": "fail"}, flags=("OL", "RB"))
    assert sorted(m.topic for m in run()) == ["hub-alarms", "hub-alarms"]


def test_a_source_without_a_category_is_sent_and_said(world, capsys):
    read, run = world
    read("jobs", {"backup": "fail"})
    (m,) = run(views=site_views(alerts={"category": "alarms"}))
    assert m.topic == "hub-alarms"
    assert "source 'jobs' has no category" in capsys.readouterr().err


# ---------------------------------------------------------------- a change of settings
def test_each_change_of_settings_is_one_loud_message(tmp_path, clock, outbox):
    store = PersonStore(tmp_path / "p.sqlite", clock=clock)
    assert messages.announce(store, site_views(), outbox) == 0
    store.save("operator", Settings(0, {"alarms": "off"}), "operator changed: Alarms off.")
    outbox.down = True
    with pytest.raises(OSError):
        messages.announce(store, site_views(), outbox)
    outbox.down = False
    assert messages.announce(store, site_views(), outbox) == 1
    assert messages.announce(store, site_views(), outbox) == 0
    (m,) = outbox.sent
    assert (m.topic, m.effective_priority) == ("hub-alarms", 4)
    assert m.body == "operator changed: Alarms off."


# ---------------------------------------------------------------- shadow
def collect_args(tmp_path, registry, specs, **kw):
    base = {
        "views": str(categorised(tmp_path, registry, specs)[0]),
        "person_store": str(tmp_path / "p.sqlite"),
        "messages": "shadow",
        "messages_shadow": str(tmp_path / "shadow.jsonl"),
        "notify_ceiling": "red",
        "notify_topic": None,
        "notify_pairs_dir": None,
    }
    return Namespace(**{**base, **kw})


def test_shadow_writes_what_would_be_sent_and_sends_nothing(
    tmp_path, clock, registry, specs, make_hub, monkeypatch
):
    def never(*a, **k):
        raise AssertionError("shadow built a real sender")

    monkeypatch.setattr(cli, "_topic_sender", never)
    hub = make_hub(specs)
    hub.record(SourceResult("job-runs", (Draft("backup", "fail", "the run failed"),)))
    PersonStore(tmp_path / "p.sqlite", clock=clock).save(
        "operator", Settings(0, {"security": "off"}), "operator changed it."
    )
    args = collect_args(tmp_path, registry, specs)
    assert cli._messages(args, registry, specs, hub, clock) == 0
    rows = [json.loads(x) for x in (tmp_path / "shadow.jsonl").read_text().splitlines()]
    assert {(r["topic"], r["priority"]) for r in rows} >= {("hub-checks", 2), ("hub-alarms", 4)}
    assert cli._messages(args, registry, specs, hub, clock) == 0
    assert len((tmp_path / "shadow.jsonl").read_text().splitlines()) == len(rows)


LIMIT = 2000


def record(path, clock, monkeypatch):
    """A shadow sender with a small limit, and a send of one numbered message."""
    monkeypatch.setattr(messages, "SHADOW_MAX_BYTES", LIMIT, raising=False)
    sender = messages.ShadowSender(path, clock)

    def send(n, body="x" * 100):
        sender.send(Namespace(topic="t", effective_priority=2, title=f"m{n}", body=body))

    return send


def titles(path):
    text = path.read_text()
    assert text.endswith("\n")
    return [json.loads(x)["title"] for x in text.splitlines()]


def test_the_shadow_record_keeps_its_newest_half(tmp_path, clock, monkeypatch):
    path = tmp_path / "shadow.jsonl"
    send = record(path, clock, monkeypatch)
    send(0)
    path.chmod(0o640)
    was = path.stat()
    n = 0
    while path.stat().st_ino == was.st_ino and n < 50:
        reading, before = path.open(), path.read_text()
        n += 1
        send(n)
        if path.stat().st_ino == was.st_ino:
            reading.close()
    with reading:  # opened before the cut: the old file, whole, with the line that was added
        old = reading.read()
    assert old.startswith(before) and len(old) > LIMIT and old.endswith("\n")
    kept, now = titles(path), path.stat()
    assert kept == [f"m{i}" for i in range(n - len(kept) + 1, n + 1)]
    assert LIMIT // 2 - 250 < now.st_size <= LIMIT // 2
    assert (stat.S_IMODE(now.st_mode), now.st_uid, now.st_gid) == (0o640, was.st_uid, was.st_gid)
    assert os.listdir(tmp_path) == ["shadow.jsonl"]


def test_a_shadow_line_longer_than_half_the_limit_is_kept(tmp_path, clock, monkeypatch):
    path = tmp_path / "shadow.jsonl"
    send = record(path, clock, monkeypatch)
    for n in range(5):
        send(n)
    send(5, "y" * LIMIT)
    assert titles(path) == ["m5"]


def test_a_linked_shadow_record_stays_a_link(tmp_path, clock, monkeypatch):
    path = tmp_path / "shadow.jsonl"
    path.symlink_to(tmp_path / "real.jsonl")
    send = record(path, clock, monkeypatch)
    for n in range(30):
        send(n)
    assert path.is_symlink() and path.stat().st_size <= LIMIT
    assert titles(path)[-1] == "m29"


def test_a_cut_that_fails_keeps_every_line_and_is_said_once(tmp_path, clock, monkeypatch, capsys):
    path = tmp_path / "shadow.jsonl"
    send = record(path, clock, monkeypatch)

    def refused(*a, **k):
        raise PermissionError("refused")

    monkeypatch.setattr(os, "replace", refused)
    for n in range(30):
        send(n)
    assert titles(path) == [f"m{i}" for i in range(30)]
    assert os.listdir(tmp_path) == ["shadow.jsonl"]
    assert capsys.readouterr().err.count("cannot shorten") == 1


@pytest.mark.parametrize(
    "mode, uid, gid, cut",
    [(0o600, 0, 1, True), (0o640, 0, 1, False), (0o600, 1, 0, False)],
    ids=["a group without a right", "a group with a right", "another owner"],
)
def test_a_shadow_record_of_another_owner_or_group(
    tmp_path, clock, monkeypatch, mode, uid, gid, cut
):
    """The new file is this process's, with the directory's group; ``chown`` is never called
    (the collector's unit kills the process that does)."""
    path = tmp_path / "shadow.jsonl"
    send = record(path, clock, monkeypatch)
    send(0)
    path.chmod(mode)
    real = os.stat

    def other(target, *a, **k):
        got = real(target, *a, **k)
        if os.fspath(target) != os.path.realpath(path):
            return got
        fields = list(got)
        fields[4], fields[5] = got.st_uid + uid, got.st_gid + gid
        return os.stat_result(fields)

    def chown(*a, **k):
        raise AssertionError("chown called")

    monkeypatch.setattr(os, "stat", other)
    for name in ("chown", "fchown", "lchown"):
        monkeypatch.setattr(os, name, chown)
    for n in range(1, 30):
        send(n)
    assert (len(titles(path)) < 30) is cut
    assert titles(path)[-1] == "m29"


def test_a_failure_to_write_fails_the_run_and_is_tried_again(
    tmp_path, clock, registry, specs, make_hub
):
    hub = make_hub(specs)
    hub.record(SourceResult("job-runs", (Draft("backup", "fail", "the run failed"),)))
    args = collect_args(
        tmp_path, registry, specs, messages_shadow=str(tmp_path / "no" / "such.jsonl")
    )
    assert cli._messages(args, registry, specs, hub, clock) == 1
    args = collect_args(tmp_path, registry, specs)
    assert cli._messages(args, registry, specs, hub, clock) == 0
    assert "the run failed" in (tmp_path / "shadow.jsonl").read_text()


@pytest.mark.parametrize(
    "flags",
    [
        ["--messages", "shadow"],
        ["--messages", "shadow", "--views", str(VIEWS)],
        ["--messages", "on"],
    ],
)
def test_collect_needs_the_views_and_the_shadow_file(tmp_path, flags, capsys):
    from test_status_views_preview import REGISTRY

    argv = ["collect", "--registry", str(REGISTRY), "--state", str(tmp_path / "s.json"), *flags]
    assert cli.main(argv) == 2
    assert "needs --" in capsys.readouterr().err


# ---------------------------------------------------------------- the views check
def test_a_category_for_every_source_satisfies_the_views_check(tmp_path, registry, specs):
    _, doc = categorised(tmp_path, registry, specs)
    assert messages.problems(doc, specs) == []


@pytest.mark.parametrize(
    "change, problem",
    [
        (lambda d: d["sources"].pop("job-runs"), "'job-runs' has no category"),
        (lambda d: d["sources"].update({"job-runs": {"category": "nope"}}), "is not a category"),
        (lambda d: d["sources"].update({"gone": {"category": "data"}}), "unknown status source"),
        (lambda d: d["messages"].update(change_category="cards"), "does not send"),
        (lambda d: d["messages"].update(change_category="nope"), "is not a category"),
        (lambda d: d.pop("messages"), "needs the messages block"),
        (lambda d: d["sources"].update({"job-runs": {}}), "schema: sources/job-runs"),
        (
            lambda d: d["sources"].update({"job-runs": {"no_switch": "disk"}}),
            "schema: sources/job-runs",
        ),
    ],
)
def test_the_views_check_refuses(tmp_path, registry, specs, change, problem):
    doc = categorised(tmp_path, registry, specs)[1]
    change(doc)
    assert any(problem in p for p in views_problems(doc, registry, specs))


def test_a_source_that_is_an_alarm_without_a_switch_needs_no_category(tmp_path, registry, specs):
    doc = categorised(tmp_path, registry, specs)[1]
    doc["sources"]["job-runs"] = {"no_switch": "mains-power"}
    assert views_problems(doc, registry, specs) == []


def test_a_source_generated_per_ups_takes_the_templates_category():
    views = site_views(ups={"category": "alarms"})
    assert messages.problems(views, [SPECS[-1]]) == []


def test_require_messages_fails_a_views_file_without_categories(tmp_path, registry, capsys):
    from test_status_views_preview import REGISTRY

    doc = yaml.safe_load(VIEWS.read_text())
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    argv = ["views", "check", str(path), "--registry", str(REGISTRY)]
    assert cli.main(argv) == 0
    assert cli.main([*argv, "--require-messages"]) == 1
    assert "no messages block" in capsys.readouterr().err
    with pytest.raises(ViewsError):
        load_views(tmp_path / "views.yml", registry, [spec("nobody")])


# ---------------------------------------------------------------- the section says off
class Off:
    def __init__(self, *cids):
        self.cids = set(cids)

    def off(self):
        return self.cids


def test_a_section_says_which_of_its_categories_are_off(tmp_path, registry, specs, clock, make_hub):
    from homelabnext.status import build_status

    views = categorised(tmp_path, registry, specs)[1]
    doc = build_status(make_hub(specs).snapshot(), views, registry, specs)
    site = hud.HudSite(views, specs, clock=clock)
    plain = site.root("", doc, "operator")[2]
    assert b"Messages off" not in plain and b"/settings" not in plain
    site.messages = Off()
    on = site.root("", doc, "operator")[2].decode()
    assert "Messages off" not in on and '<a href="/settings">' in on
    site.messages = Off("alarms")
    html = site.root("", doc, "operator")[2].decode()
    assert html.count("Messages off: Alarms.") == 1


# ---------------------------------------------------------------- when something is broken
def test_an_unreadable_store_sends_every_kind_loud(tmp_path, clock, registry, specs, make_hub):
    hub = make_hub(specs)
    hub.record(SourceResult("job-runs", (Draft("backup", "fail", "the run failed"),)))
    (tmp_path / "p.sqlite").write_bytes(b"not a database, " * 100)
    assert cli._messages(collect_args(tmp_path, registry, specs), registry, specs, hub, clock) == 1
    rows = [json.loads(x) for x in (tmp_path / "shadow.jsonl").read_text().splitlines()]
    assert rows and {r["priority"] for r in rows} == {4}


def test_a_change_that_cannot_be_told_does_not_hold_back_an_alert(
    tmp_path, clock, registry, specs, make_hub, monkeypatch
):
    def broken(*a, **k):
        raise OSError("read-only store")

    monkeypatch.setattr(messages, "announce", broken)
    PersonStore(tmp_path / "p.sqlite", clock=clock).save("operator", Settings(), "a change")
    hub = make_hub(specs)
    hub.record(SourceResult("job-runs", (Draft("backup", "fail", "the run failed"),)))
    assert cli._messages(collect_args(tmp_path, registry, specs), registry, specs, hub, clock) == 1
    assert "the run failed" in (tmp_path / "shadow.jsonl").read_text()


def test_what_a_mode_that_is_off_remembers_is_dropped(world, make_hub):
    read, run = world
    read("jobs", {"backup": "fail"})
    assert len(run()) == 1
    hub = make_hub(SPECS)
    messages.forget_others(hub.store, "messages")
    assert run() == []
    messages.forget_others(hub.store, None)
    assert len(run()) == 1


def test_a_store_left_with_a_journal_by_a_killed_writer_still_reads(tmp_path, clock):
    path = tmp_path / "p.sqlite"
    store = PersonStore(path, clock=clock)
    store.save("operator", Settings(0, {"alarms": "off"}), "one")
    # a writer that dies with its pages spilled to the file leaves the journal to roll back
    code = (
        "import os, sqlite3, sys\n"
        "db = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "db.execute('PRAGMA cache_size=1')\n"
        "db.execute('BEGIN IMMEDIATE')\n"
        "db.executemany('INSERT INTO notify_changes(at, actor, text) VALUES (?, ?, ?)',\n"
        "               [('t', 'a', 'x' * 4000)] * 50)\n"
        "os._exit(0)\n"
    )
    subprocess.run([sys.executable, "-c", code, str(path)], check=True)
    assert (tmp_path / "p.sqlite-journal").exists()
    assert store.get("operator").levels == {"alarms": "off"}
    assert [t for _, t in store.unannounced()] == ["one"]


# ---------------------------------------------------------------- a thing that disappears
def test_what_disappears_while_off_says_nothing_then_or_later(world):
    read, run = world
    read("alerts", {"HighCpu:web-1": "fail", "HighCpu:web-2": "fail"})
    assert len(run()) == 2
    read("alerts", {"HighCpu:web-2": "fail"})  # an alert that ended is no longer listed
    assert run([Settings(1, {"alarms": "off"})]) == []
    assert run() == []


def test_what_disappears_is_named_like_the_rest_on_its_category_s_topic(world):
    read, run = world
    read("jobs", {"backup": "fail"})
    assert len(run()) == 1
    read("jobs", {})
    (m,) = run()
    assert (m.title, m.body) == (
        "Over: svc-a / backup",
        "It is no longer reported. Open the hub.",
    )
    assert m.topic == "lab-checks"


def test_a_source_that_is_gone_from_the_hub_counts_as_the_change_category(make_hub, clock, outbox):
    hub = make_hub(SPECS)
    notifier = Notifier(outbox, hub.store, clock=clock, namespace="messages")
    hub.record(SourceResult("jobs", (Draft("backup", "fail", "the run failed"),)))
    messages.send(hub, site_views(), notifier, ())
    del hub.specs["jobs"]
    off = [Settings(1, {"alarms": "off"})]
    before = len(outbox.sent)
    messages.send(hub, site_views(), notifier, off)
    messages.send(hub, site_views(), notifier, ())
    assert outbox.sent[before:] == []
