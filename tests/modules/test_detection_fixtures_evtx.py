# SPDX-License-Identifier: Apache-2.0
"""Recorded-event fixtures (homelabnext.detections.evtx, ``hnx detections fixtures run-evtx``):
event-log records through the compiled rules, with no engine and no host. The tests name no
product: the backend is the registry's one compiled backend, and the records are invented here
(the public tree carries no recorded file; a site's own tree does)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from homelabnext.detections import evtx, lint
from homelabnext.detections.adapters import UnsupportedConstruct, get_backend
from homelabnext.detections.cli import main
from homelabnext.detections.runner import compiled_backends
from homelabnext.detections.sigma import load_rules

#: the backend that evaluates its own artefact; named by the registry, not here
_COMPILED = compiled_backends()
assert _COMPILED, "no registered backend evaluates what it compiles"
BACKEND = _COMPILED[0]
SLUG = "planted-dump"
DET = f"det:{SLUG}"
MONITOR = evtx.SYSTEM_MONITOR_CHANNEL
NS = "http://schemas.microsoft.com/win/2004/08/events/event"

BINDINGS = """\
logsources:
  - name: windows-process-creation
    match: {product: windows, category: process_creation}
    parent: {if_group: process_creation_base}
    fields:
      Image: win.eventdata.image
      CommandLine: win.eventdata.commandLine
  - name: windows-logon
    match: {product: windows, service: security}
    parent: {if_group: logon_base}
    fields:
      LogonType: win.eventdata.logonType
"""


def record(channel=MONITOR, event_id=1, number=7, **data) -> str:
    """One event's XML, as the reader hands it over."""
    body = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in data.items())
    return (
        f'<Event xmlns="{NS}"><System><Provider Name="example-provider" Guid="{{0}}"/>'
        f"<EventID>{event_id}</EventID><EventRecordID>{number}</EventRecordID>"
        f"<Channel>{channel}</Channel><Computer>host.example.test</Computer></System>"
        f"<EventData>{body}</EventData></Event>"
    )


DUMP = record(
    Image=r"C:\Windows\System32\rundll32.exe",
    CommandLine=r"rundll32 comsvcs.dll, MiniDump 1 x.dmp full",
)
BENIGN = record(Image=r"C:\Windows\System32\notepad.exe", CommandLine="notepad", number=8)


def plant_rule(root: Path, slug: str, logsource: str, detection: str) -> None:
    d = root / "sigma" / "credential-access"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{slug}.yml").write_text(
        f"title: planted\nlogsource: {logsource}\nlevel: low\n"
        f"tags: [attack.credential_access, attack.t1003.001]\ndetection:\n{detection}",
        encoding="utf-8",
    )


def write_map(root: Path, samples: list[dict]) -> Path:
    path = root / evtx.DIR / evtx.MAP_NAME
    path.write_text(json.dumps({"schema": evtx.MAP_SCHEMA, "samples": samples}), encoding="utf-8")
    return path


def plant_sample(root: Path, name: str, must_fire: list[str], records: int = 1, **extra) -> dict:
    """A stand-in file (the records come from the test's reader) and its map entry; ``run``
    sets ``records`` to what its reader will hand over."""
    f = root / evtx.DIR / "corpus" / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(name.encode())
    digest = hashlib.sha256(name.encode()).hexdigest()
    entry = {"path": f"corpus/{name}", "sha256": digest, "records": records}
    return {**entry, "must_fire": must_fire, **extra}


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "detections"
    (root / "mappings").mkdir(parents=True)
    (root / "mappings" / f"{BACKEND}.yml").write_text(BINDINGS, encoding="utf-8")
    plant_rule(
        root,
        SLUG,
        "{product: windows, category: process_creation}",
        "  selection:\n    Image|endswith: '\\rundll32.exe'\n    CommandLine|contains: MiniDump\n"
        "  condition: selection\n",
    )
    return root


def run(root: Path, records: dict[str, list[str]], samples: list[dict]) -> evtx.EvtxReport:
    samples = [{**s, "records": len(records.get(Path(s["path"]).name) or "x")} for s in samples]
    fixture_map = evtx.load_map(write_map(root, samples))
    return evtx.run_evtx(
        root, fixture_map, load_rules(root), BACKEND, reader=lambda p: records[p.name]
    )


# --- one record, as the engine's decoder names and stores it ---------------------------------


def test_a_record_is_reshaped_to_the_decoders_names_and_stored_form():
    ev = evtx.event_from_xml(record(Image=r"C:\a\b.exe", CommandLine='x "q" <y> & z', number=42))
    assert ev["win.system.providerName"] == "example-provider"
    assert ev["win.system.providerGuid"] == "{0}"
    assert ev["win.system.eventID"] == "1" and ev["win.system.eventRecordID"] == "42"
    assert ev["win.system.channel"] == MONITOR
    # event data: first letter lowered, backslashes doubled, quotes and XML characters escaped
    assert ev["win.eventdata.image"] == r"C:\\a\\b.exe"
    assert ev["win.eventdata.commandLine"] == r"x \"q\" &lt;y&gt; &amp; z"


@pytest.mark.parametrize("xml", ["<Event", "<Other/>", f'<Event xmlns="{NS}"/>'])
def test_what_is_not_an_event_is_refused(xml):
    with pytest.raises(ValueError, match="not event XML"):
        evtx.event_from_xml(xml)


def test_unnamed_and_empty_data_are_left_out():
    xml = record().replace("<EventData>", '<EventData><Data>loose</Data><Data Name="Empty"/>')
    assert not [k for k in evtx.event_from_xml(xml) if k.startswith("win.eventdata.")]


@pytest.mark.parametrize(
    "logsource, channel, event_id, want",
    [
        ({"product": "windows", "category": "process_creation"}, MONITOR, 1, True),
        ({"product": "windows", "category": "process_creation"}, MONITOR, 3, False),
        ({"product": "windows", "category": "process_creation"}, "Security", 1, False),
        ({"product": "Windows", "category": "registry_event"}, MONITOR, 14, True),
        ({"product": "windows", "service": "security"}, "Security", 4624, True),
        ({"product": "windows", "service": "security"}, "System", 4624, False),
        # a service decides by channel, whatever category stands beside it
        ({"product": "windows", "service": "security", "category": "x"}, "Security", 1, True),
        # the system-monitor service beside a known category needs the category's event id too
        (
            {"product": "windows", "service": "sysmon", "category": "process_creation"},
            MONITOR,
            7,
            False,
        ),
        (
            {"product": "windows", "service": "sysmon", "category": "process_creation"},
            MONITOR,
            1,
            True,
        ),
        ({"product": "windows", "service": "sysmon"}, MONITOR, 7, True),
        ({"product": "windows", "category": "no_such_category"}, MONITOR, 1, None),
        ({"product": "windows", "service": "no-such-service"}, "Security", 1, None),
        ({"product": "linux", "service": "security"}, "Security", 1, None),
    ],
)
def test_the_logsource_admits_a_record_by_channel_and_event_id(logsource, channel, event_id, want):
    ev = evtx.event_from_xml(record(channel=channel, event_id=event_id))
    assert evtx.logsource_admits(logsource, ev) is want


# --- the verdicts ------------------------------------------------------------------------------


def test_a_rule_that_fires_on_a_record_is_caught(tree):
    rep = run(tree, {"a.evtx": [BENIGN, DUMP]}, [plant_sample(tree, "a.evtx", [DET])])
    (v,) = rep.verdicts
    assert (v.det_id, v.outcome) == (DET, evtx.CAUGHT)
    assert f"record 7 ({MONITOR} event 1)" in v.detail
    assert rep.by_det() == {DET: evtx.CAUGHT} and rep.exit_code == 0
    assert rep.render().splitlines()[-1].startswith("RESULT: ok")


def test_a_rule_that_stays_silent_is_missed_and_fails_the_run(tree):
    rep = run(tree, {"a.evtx": [BENIGN]}, [plant_sample(tree, "a.evtx", [DET])])
    (v,) = rep.verdicts
    assert v.outcome == evtx.MISSED and "1 record(s) its logsource admits" in v.detail
    assert rep.exit_code == 1 and "RESULT: MISSED" in rep.render()


def test_a_matching_record_the_logsource_does_not_admit_does_not_count(tree):
    """The same fields on another channel, or under another event id, are not this rule's
    telemetry: the engine would never hand them to it."""
    elsewhere = [DUMP.replace(MONITOR, "Security"), DUMP.replace("<EventID>1<", "<EventID>5<")]
    sample = plant_sample(tree, "a.evtx", [DET])
    rep = run(tree, {"a.evtx": [*elsewhere, BENIGN]}, [sample])
    assert rep.verdicts[0].outcome == evtx.MISSED and rep.exit_code == 1


def test_a_rule_that_was_never_asked_is_unscorable_not_missed(tree):
    """No record of the file is the rule's telemetry (another channel, or the map's event_ids
    left none): the rule did not stay silent, it was never asked."""
    sample = plant_sample(tree, "a.evtx", [DET])
    rep = run(tree, {"a.evtx": [DUMP.replace(MONITOR, "Security")]}, [sample])
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE and rep.exit_code == 100
    assert "never asked" in rep.verdicts[0].detail
    narrowed = plant_sample(tree, "a.evtx", [DET], event_ids=[4688])
    (v,) = run(tree, {"a.evtx": [DUMP]}, [narrowed]).verdicts
    assert v.outcome == evtx.UNSCORABLE and "after the map's event_ids" in v.detail


def test_a_rule_no_engine_is_sent_is_unscorable_and_a_lint_problem(tree):
    path = tree / "sigma" / "credential-access" / f"{SLUG}.yml"
    path.write_text(path.read_text() + "status: deprecated\n", encoding="utf-8")
    sample = plant_sample(tree, "a.evtx", [DET])
    (v,) = run(tree, {"a.evtx": [DUMP]}, [sample]).verdicts
    assert v.outcome == evtx.UNSCORABLE and "not shipped" in v.detail
    (p,) = evtx.lint_evtx_fixtures(tree, load_rules(tree))
    assert p.endswith(f"must_fire {DET} is never shipped (status deprecated)")


def test_a_file_that_cannot_be_read_for_its_digest_is_unscorable(tree, monkeypatch):
    sample = plant_sample(tree, "a.evtx", [DET])

    def denied(path):
        raise PermissionError("denied")

    monkeypatch.setattr(evtx, "_digest", denied)
    assert run(tree, {}, [sample]).verdicts[0].detail == "the file cannot be read (denied)"
    assert "cannot be read (denied)" in evtx.lint_evtx_fixtures(tree, load_rules(tree))[0]


def test_event_ids_narrow_the_records_that_count(tree):
    plant_rule(
        tree,
        "planted-logon",
        "{product: windows, service: security}",
        "  selection:\n    LogonType: 3\n  condition: selection\n",
    )
    failed = record(channel="Security", event_id=4625, LogonType=3)
    ok = record(channel="Security", event_id=4624, LogonType=3, number=9)
    det = "det:planted-logon"
    # without event_ids the failed logon would do; with them only the success counts
    assert run(tree, {"a.evtx": [failed]}, [plant_sample(tree, "a.evtx", [det])]).exit_code == 0
    narrowed = plant_sample(tree, "a.evtx", [det], event_ids=[4624])
    quiet = record(channel="Security", event_id=4624, LogonType=2)
    assert run(tree, {"a.evtx": [failed, quiet]}, [narrowed]).verdicts[0].outcome == evtx.MISSED
    (v,) = run(tree, {"a.evtx": [failed, ok]}, [narrowed]).verdicts
    assert v.outcome == evtx.CAUGHT and "record 9 (Security event 4624)" in v.detail


def test_one_det_id_over_several_samples_is_missed_if_any_sample_misses(tree):
    samples = [plant_sample(tree, "a.evtx", [DET]), plant_sample(tree, "b.evtx", [DET])]
    rep = run(tree, {"a.evtx": [DUMP], "b.evtx": [BENIGN]}, samples)
    assert [v.outcome for v in rep.verdicts] == [evtx.CAUGHT, evtx.MISSED]
    assert rep.by_det() == {DET: evtx.MISSED} and rep.exit_code == 1


# --- could not measure is not a miss -----------------------------------------------------------


def test_a_changed_file_is_unscorable_and_never_read(tree):
    sample = plant_sample(tree, "a.evtx", [DET])
    (tree / evtx.DIR / "corpus" / "a.evtx").write_bytes(b"another file")
    rep = run(tree, {}, [sample])  # the reader has nothing: it must not be asked
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE and "sha256" in rep.verdicts[0].detail
    assert rep.exit_code == 100 and "COULD NOT MEASURE" in rep.render()


def test_a_missing_file_is_unscorable(tree):
    sample = plant_sample(tree, "a.evtx", [DET])
    (tree / evtx.DIR / "corpus" / "a.evtx").unlink()
    rep = run(tree, {}, [sample])
    assert (rep.verdicts[0].outcome, rep.verdicts[0].detail) == (
        evtx.UNSCORABLE,
        "the file is missing",
    )


def test_a_silent_rule_beside_an_unreadable_record_is_unscorable_not_missed(tree):
    """The record that could not be read may be the one the rule fires on."""
    sample = plant_sample(tree, "a.evtx", [DET])
    rep = run(tree, {"a.evtx": [BENIGN, "<Event"]}, [sample])
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE
    assert (
        "1 record(s) could not be read (first: record #2: not event XML" in rep.verdicts[0].detail
    )
    # a rule that did fire is caught all the same
    assert run(tree, {"a.evtx": [DUMP, "<Event"]}, [sample]).exit_code == 0


def test_a_file_the_reader_cannot_open_or_that_holds_no_record_is_unscorable(tree):
    sample = plant_sample(tree, "a.evtx", [DET])
    fixture_map = evtx.load_map(write_map(tree, [sample]))

    def broken(path):
        raise OSError("bad header")

    rep = evtx.run_evtx(tree, fixture_map, load_rules(tree), BACKEND, reader=broken)
    assert (
        rep.verdicts[0].outcome == evtx.UNSCORABLE
        and "OSError: bad header" in rep.verdicts[0].detail
    )
    rep = run(tree, {"a.evtx": ["<Event"]}, [sample])
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE
    assert (
        "no readable record in the file (first: record #1: not event XML" in rep.verdicts[0].detail
    )


def test_a_read_shorter_than_the_reviewed_file_is_unscorable_not_missed(tree):
    """A reader that stops early without an error must not turn the unread part into a miss."""
    sample = plant_sample(tree, "a.evtx", [DET], records=3)
    fixture_map = evtx.load_map(write_map(tree, [sample]))
    rep = evtx.run_evtx(tree, fixture_map, load_rules(tree), BACKEND, reader=lambda p: [BENIGN])
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE and rep.exit_code == 100
    assert "read 1 record(s), the reviewed file holds 3" in rep.verdicts[0].detail


def test_a_silent_rule_on_a_record_with_payload_not_reshaped_is_unscorable(tree):
    """UserData, an unnamed or nested Data, a repeated name: the rule was not shown all of it."""
    sample = plant_sample(tree, "a.evtx", [DET])
    for odd in (
        BENIGN.replace("</EventData>", "</EventData><UserData><X>1</X></UserData>"),
        BENIGN.replace("<EventData>", "<EventData><Data>loose</Data>"),
        BENIGN.replace("<EventData>", '<EventData><Data Name="N"><Deep>1</Deep></Data>'),
        BENIGN.replace("<EventData>", '<EventData><Data Name="Image">first</Data>'),
    ):
        assert evtx.event_from_xml(odd).partial
        (v,) = run(tree, {"a.evtx": [odd]}, [sample]).verdicts
        assert v.outcome == evtx.UNSCORABLE and "does not reshape" in v.detail
    assert not evtx.event_from_xml(BENIGN).partial
    # a rule that fires on what was reshaped is caught all the same
    loose = DUMP.replace("<EventData>", "<EventData><Data>loose</Data>")
    assert run(tree, {"a.evtx": [loose]}, [sample]).exit_code == 0


def test_a_reader_that_fails_midway_is_unscorable_even_if_a_record_matched(tree):
    """A half-read file is not the reviewed evidence."""
    sample = plant_sample(tree, "a.evtx", [DET])
    fixture_map = evtx.load_map(write_map(tree, [sample]))

    def midway(path):
        yield DUMP
        raise RuntimeError("chunk 2 is damaged")

    rep = evtx.run_evtx(tree, fixture_map, load_rules(tree), BACKEND, reader=midway)
    assert (
        rep.verdicts[0].outcome == evtx.UNSCORABLE
        and "chunk 2 is damaged" in rep.verdicts[0].detail
    )


def test_a_missing_reader_stops_the_whole_run(tree):
    fixture_map = evtx.load_map(write_map(tree, [plant_sample(tree, "a.evtx", [DET])]))

    def absent(path):
        raise evtx.EvtxReaderMissing("no reader")

    with pytest.raises(evtx.EvtxReaderMissing):
        evtx.run_evtx(tree, fixture_map, load_rules(tree), BACKEND, reader=absent)


def test_the_real_reader_says_which_package_is_missing(tree, monkeypatch):
    monkeypatch.setitem(sys.modules, "Evtx", None)
    with pytest.raises(evtx.EvtxReaderMissing, match="python-evtx"):
        list(evtx.read_evtx(tree / "a.evtx"))


def test_rules_that_cannot_be_scored_say_why(tree):
    plant_rule(
        tree,
        "planted-unbound-field",
        "{product: windows, category: process_creation}",
        "  selection:\n    ParentImage|endswith: x.exe\n  condition: selection\n",
    )
    plant_rule(
        tree,
        "planted-unmodelled",
        "{product: windows, category: process_creation, service: odd-channel}",
        "  selection:\n    Image|endswith: rundll32.exe\n  condition: selection\n",
    )
    dets = ["det:gone", "det:planted-unbound-field", "det:planted-unmodelled", DET]
    rep = run(tree, {"a.evtx": [DUMP]}, [plant_sample(tree, "a.evtx", dets)])
    by = {v.det_id: v for v in rep.verdicts}
    assert by["det:gone"].detail == "no rule with this id in the tree"
    assert "no engine name in binding" in by["det:planted-unbound-field"].detail
    # a service this module has no channel for is not answered by the category beside it
    assert by["det:planted-unmodelled"].outcome == evtx.UNSCORABLE
    assert "not modelled" in by["det:planted-unmodelled"].detail
    assert by[DET].outcome == evtx.CAUGHT
    assert rep.exit_code == 100  # nothing missed, and not everything measured


def test_a_logsource_the_header_cannot_answer_is_unscorable(tree):
    (tree / "mappings" / f"{BACKEND}.yml").write_text(
        BINDINGS + "  - name: windows-odd\n    match: {product: windows, category: odd_category}\n"
        "    parent: {if_group: odd_base}\n    fields: {Image: win.eventdata.image}\n",
        encoding="utf-8",
    )
    plant_rule(
        tree,
        "planted-odd",
        "{product: windows, category: odd_category}",
        "  selection:\n    Image|endswith: rundll32.exe\n  condition: selection\n",
    )
    rep = run(tree, {"a.evtx": [DUMP]}, [plant_sample(tree, "a.evtx", ["det:planted-odd"])])
    assert rep.verdicts[0].outcome == evtx.UNSCORABLE and "not modelled" in rep.verdicts[0].detail


def test_a_tree_without_bindings_scores_nothing(tree):
    (tree / "mappings" / f"{BACKEND}.yml").unlink()
    rep = run(tree, {"a.evtx": [DUMP]}, [plant_sample(tree, "a.evtx", [DET])])
    assert (
        rep.verdicts[0].outcome == evtx.UNSCORABLE
        and "no logsource bindings" in rep.verdicts[0].detail
    )


def test_malformed_bindings_are_a_bad_input_not_a_verdict(tree):
    (tree / "mappings" / f"{BACKEND}.yml").write_text("logsources: [{name: X}]\n")
    with pytest.raises(evtx.EvtxFixtureError, match="mappings/"):
        run(tree, {"a.evtx": [DUMP]}, [plant_sample(tree, "a.evtx", [DET])])
    (tree / "mappings" / f"{BACKEND}.yml").write_text("logsources: [")
    with pytest.raises(evtx.EvtxFixtureError, match="mappings/"):
        run(tree, {"a.evtx": [DUMP]}, [plant_sample(tree, "a.evtx", [DET])])


def test_a_miss_outranks_an_unscorable_in_the_exit_code(tree):
    samples = [plant_sample(tree, "a.evtx", [DET, "det:gone"])]
    rep = run(tree, {"a.evtx": [BENIGN]}, samples)
    assert rep.by_det() == {DET: evtx.MISSED, "det:gone": evtx.UNSCORABLE} and rep.exit_code == 1


def test_an_empty_report_measured_nothing():
    assert evtx.EvtxReport(BACKEND).exit_code == 100


# --- the map -----------------------------------------------------------------------------------

GOOD = {"path": "corpus/a.evtx", "sha256": "0" * 64, "records": 3, "must_fire": [DET]}


@pytest.mark.parametrize(
    "doc, why",
    [
        ({"schema": "other/v1", "samples": [GOOD]}, "schema must be"),
        ({"schema": evtx.MAP_SCHEMA, "samples": []}, "non-empty list"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [GOOD], "extra": 1}, "a mapping of"),
        ({"schema": evtx.MAP_SCHEMA, "source": {"repo": 1}, "samples": [GOOD]}, "'source'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [GOOD, GOOD]}, "listed twice"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "rule_id": 5}]}, "a mapping of"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "path": "a.json"}]}, "an .evtx file"),
        (
            {"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "path": "../a.evtx"}]},
            "must stay under",
        ),
        (
            {"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "path": "/tmp/a.evtx"}]},
            "must stay under",
        ),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "sha256": "ABC"}]}, "'sha256'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "must_fire": []}]}, "'must_fire'"),
        (
            {"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "must_fire": ["900001"]}]},
            "'must_fire'",
        ),
        (
            {"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "must_fire": [DET, DET]}]},
            "'must_fire'",
        ),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "event_ids": ["4624"]}]}, "'event_ids'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "event_ids": [True]}]}, "'event_ids'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "note": " "}]}, "'note'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "records": 0}]}, "'records'"),
        ({"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "records": "3"}]}, "'records'"),
        (
            {
                "schema": evtx.MAP_SCHEMA,
                "samples": [{k: v for k, v in GOOD.items() if k != "records"}],
            },
            "'records'",
        ),
    ],
)
def test_a_malformed_map_is_refused(tmp_path, doc, why):
    path = tmp_path / evtx.MAP_NAME
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(evtx.EvtxFixtureError, match=why):
        evtx.load_map(path)


def test_an_unreadable_or_non_yaml_map_is_refused(tmp_path):
    with pytest.raises(evtx.EvtxFixtureError, match="cannot be read"):
        evtx.load_map(tmp_path / "absent.yml")
    bad = tmp_path / evtx.MAP_NAME
    bad.write_text("samples: [", encoding="utf-8")
    with pytest.raises(evtx.EvtxFixtureError, match="not YAML"):
        evtx.load_map(bad)


def test_a_sample_path_that_leaves_the_map_directory_through_a_link_is_refused(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    base = tmp_path / "in"
    base.mkdir()
    (base / "link").symlink_to(outside, target_is_directory=True)
    path = base / evtx.MAP_NAME
    doc = {"schema": evtx.MAP_SCHEMA, "samples": [{**GOOD, "path": "link/a.evtx"}]}
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(evtx.EvtxFixtureError, match="must stay under"):
        evtx.load_map(path)


# --- lint: what can be checked without reading a record ----------------------------------------


def test_lint_is_silent_without_the_directory_and_on_a_good_one(tree):
    assert evtx.lint_evtx_fixtures(tree, load_rules(tree)) == []
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    assert evtx.lint_evtx_fixtures(tree, load_rules(tree)) == []


def test_lint_names_every_fault_of_the_corpus(tree):
    plant_rule(
        tree,
        "planted-elsewhere",
        "{product: linux, service: auditd}",
        "  selection:\n    Image|endswith: x\n  condition: selection\n",
    )
    changed = plant_sample(tree, "changed.evtx", [DET])
    gone = plant_sample(tree, "gone.evtx", ["det:no-such-rule", "det:planted-elsewhere"])
    plant_sample(tree, "unlisted.evtx", [DET])
    (tree / evtx.DIR / "corpus" / "changed.evtx").write_bytes(b"edited")
    (tree / evtx.DIR / "corpus" / "gone.evtx").unlink()
    write_map(tree, [changed, gone])
    probs = evtx.lint_evtx_fixtures(tree, load_rules(tree))
    assert probs == [
        f"{evtx.DIR}/corpus/changed.evtx: sha256 is not the one in {evtx.MAP_NAME}",
        f"{evtx.DIR}/corpus/gone.evtx: listed in {evtx.MAP_NAME} and missing",
        f"{evtx.DIR}/corpus/gone.evtx: must_fire det:no-such-rule has no rule",
        f"{evtx.DIR}/corpus/gone.evtx: must_fire det:planted-elsewhere is not a Windows rule",
        f"{evtx.DIR}/corpus/unlisted.evtx: not listed in {evtx.MAP_NAME}",
    ]
    # the tree's own lint carries them
    assert set(probs) <= set(lint.lint_rules(tree))


def test_lint_reports_a_fixtures_path_that_is_not_a_directory(tree):
    (tree / evtx.DIR).write_text("a file", encoding="utf-8")
    assert evtx.lint_evtx_fixtures(tree, load_rules(tree)) == [f"{evtx.DIR}: not a directory"]


def test_lint_reports_an_unlisted_file_whatever_its_case_and_a_map_that_is_not_text(tree):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    (tree / evtx.DIR / "corpus" / "B.EVTX").write_bytes(b"x")
    (p,) = evtx.lint_evtx_fixtures(tree, load_rules(tree))
    assert p == f"{evtx.DIR}/corpus/B.EVTX: not listed in {evtx.MAP_NAME}"
    (tree / evtx.DIR / evtx.MAP_NAME).write_bytes(b"\xff\xfe\x00bad")
    assert "not YAML" in evtx.lint_evtx_fixtures(tree, load_rules(tree))[0]


def test_lint_reports_a_directory_with_no_or_a_bad_map(tree):
    (tree / evtx.DIR).mkdir()
    (p,) = evtx.lint_evtx_fixtures(tree, load_rules(tree))
    assert p.startswith(f"{evtx.DIR}: ") and "cannot be read" in p
    (tree / evtx.DIR / evtx.MAP_NAME).write_text("schema: nope\n", encoding="utf-8")
    assert "schema must be" in evtx.lint_evtx_fixtures(tree, load_rules(tree))[0]


# --- the command -------------------------------------------------------------------------------


@pytest.fixture
def reader(monkeypatch):
    """The command's reader, replaced: file name -> its records."""
    records: dict[str, list[str]] = {}
    monkeypatch.setattr(evtx, "read_evtx", lambda p: records[p.name])
    return records


def cli(tree: Path, *args: str) -> int:
    named = [] if "--backend" in args else ["--backend", BACKEND]
    return main(["--root", str(tree), "fixtures", "run-evtx", *named, *args])


def test_the_command_reports_caught_and_exits_zero(tree, reader, capsys, tmp_path):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    reader["a.evtx"] = [DUMP]
    out = tmp_path / "report.json"
    assert cli(tree, "--out", str(out)) == 0
    text = capsys.readouterr().out
    assert f"caught {DET}" in text and "1 caught, 0 missed, 0 unscorable of 1 det id(s)" in text
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["schema"] == evtx.REPORT_SCHEMA and doc["exit_code"] == 0
    assert doc["detections"] == {DET: "caught"}
    assert doc["verdicts"][0]["sample"] == "corpus/a.evtx"


def test_the_command_exits_one_on_a_miss(tree, reader, capsys):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    reader["a.evtx"] = [BENIGN]
    assert cli(tree) == 1
    assert f"missed {DET}" in capsys.readouterr().out


def test_the_command_takes_a_map_elsewhere(tree, reader, tmp_path):
    sample = plant_sample(tree, "a.evtx", [DET])
    elsewhere = tree / evtx.DIR / "other-map.yml"
    elsewhere.write_text(
        json.dumps({"schema": evtx.MAP_SCHEMA, "samples": [sample]}), encoding="utf-8"
    )
    reader["a.evtx"] = [DUMP]
    assert cli(tree, "--map", str(elsewhere)) == 0


def test_the_command_cannot_measure_without_the_reader(tree, capsys, monkeypatch):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    monkeypatch.setitem(sys.modules, "Evtx", None)
    assert cli(tree) == 100
    assert "could not measure" in capsys.readouterr().err


def test_the_command_refuses_a_bad_map_and_an_unknown_backend(tree, capsys):
    assert cli(tree) == 2  # no map at all
    assert "cannot be read" in capsys.readouterr().err
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    assert cli(tree, "--backend", "no-such-backend") == 2
    assert "cannot evaluate what it compiles" in capsys.readouterr().err


def test_the_command_never_leaves_with_the_miss_code_on_a_crash(tree, reader, capsys, monkeypatch):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])

    def crash(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(evtx, "run_evtx", crash)
    assert cli(tree) == 100
    assert "could not measure: RuntimeError: boom" in capsys.readouterr().err


def test_the_command_cannot_measure_when_the_report_cannot_be_written(tree, reader, capsys):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    reader["a.evtx"] = [DUMP]
    assert cli(tree, "--out", str(tree / "no-such-dir" / "report.json")) == 100
    assert "could not write" in capsys.readouterr().err


def test_a_report_that_cannot_be_written_keeps_a_miss_a_miss(tree, reader, capsys):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    reader["a.evtx"] = [BENIGN]
    assert cli(tree, "--out", str(tree / "no-such-dir" / "report.json")) == 1


def test_the_command_refuses_a_rule_file_it_cannot_load(tree, reader, capsys):
    write_map(tree, [plant_sample(tree, "a.evtx", [DET])])
    (tree / "sigma" / "credential-access" / "broken.yml").write_text("title: [", encoding="utf-8")
    assert cli(tree) == 2


# --- regressions a green suite would otherwise hide ---------------------------------------------


@pytest.mark.parametrize("error", [re.error("bad pattern"), UnsupportedConstruct("raw line")])
def test_a_compiled_rule_that_cannot_be_read_is_unscorable_and_the_run_goes_on(
    tree, monkeypatch, error
):
    plant_rule(
        tree,
        "planted-other",
        "{product: windows, category: process_creation}",
        "  selection:\n    Image|endswith: notepad.exe\n  condition: selection\n",
    )
    backend = get_backend(BACKEND)
    real = backend.evaluate

    def evaluate(artifact, event):
        if artifact.det_id == DET:
            raise error
        return real(artifact, event)

    monkeypatch.setattr(backend, "evaluate", evaluate, raising=False)
    samples = [plant_sample(tree, "a.evtx", [DET, "det:planted-other"])]
    rep = run(tree, {"a.evtx": [BENIGN]}, samples)
    by = {v.det_id: v for v in rep.verdicts}
    assert by[DET].outcome == evtx.UNSCORABLE and "cannot be read here" in by[DET].detail
    assert by["det:planted-other"].outcome == evtx.CAUGHT
    assert rep.exit_code == 100


@pytest.mark.parametrize(
    "outcomes, want",
    [
        ((evtx.MISSED, evtx.CAUGHT), evtx.MISSED),
        ((evtx.CAUGHT, evtx.MISSED), evtx.MISSED),
        ((evtx.UNSCORABLE, evtx.CAUGHT), evtx.UNSCORABLE),
        ((evtx.CAUGHT, evtx.UNSCORABLE), evtx.UNSCORABLE),
        ((evtx.MISSED, evtx.UNSCORABLE), evtx.MISSED),
        ((evtx.UNSCORABLE, evtx.MISSED), evtx.MISSED),
    ],
)
def test_the_worst_outcome_of_a_det_id_wins_in_either_order(outcomes, want):
    rep = evtx.EvtxReport(BACKEND)
    rep.verdicts = [evtx.Verdict(DET, f"{i}.evtx", o, "x") for i, o in enumerate(outcomes)]
    assert rep.by_det() == {DET: want}
    assert rep.render().splitlines()[0] == f"{want} {DET}"
    counts = {evtx.CAUGHT: 0, evtx.MISSED: 0, evtx.UNSCORABLE: 0, want: 1}
    assert (
        f"{counts[evtx.CAUGHT]} caught, {counts[evtx.MISSED]} missed, "
        f"{counts[evtx.UNSCORABLE]} unscorable of 1 det id(s)"
    ) in rep.render()


def test_a_whole_header_is_reshaped_to_the_decoders_names():
    xml = f"""<Event xmlns="{NS}">
      <System>
        <Provider Name="example-provider" Guid="{{1-2}}"/>
        <EventID Qualifiers="16384">4624</EventID>
        <Version>2</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>
        <Keywords>0x8020000000000000</Keywords>
        <TimeCreated SystemTime="2026-01-02T03:04:05.000Z"/>
        <EventRecordID>99</EventRecordID>
        <Correlation/>
        <Execution ProcessID="4" ThreadID="8"/>
        <Channel>Security</Channel>
        <Computer>host.example.test</Computer>
        <Security UserID="S-1-5-18"/>
      </System>
      <EventData>
        <Data Name="LogonType">3</Data>
      </EventData>
    </Event>"""
    ev = evtx.event_from_xml(xml)
    assert dict(ev) == {
        "win.system.providerName": "example-provider",
        "win.system.providerGuid": "{1-2}",
        "win.system.eventID": "4624",
        "win.system.version": "2",
        "win.system.level": "0",
        "win.system.task": "12544",
        "win.system.opcode": "0",
        "win.system.keywords": "0x8020000000000000",
        "win.system.systemTime": "2026-01-02T03:04:05.000Z",
        "win.system.eventRecordID": "99",
        "win.system.processID": "4",
        "win.system.threadID": "8",
        "win.system.channel": "Security",
        "win.system.computer": "host.example.test",
        "win.system.securityUserID": "S-1-5-18",
        "win.eventdata.logonType": "3",
    }
    assert not ev.partial
    assert evtx.logsource_admits({"product": "windows", "service": "security"}, ev) is True


def test_payload_not_reshaped_on_a_record_the_rule_is_never_shown_does_not_excuse_a_miss(tree):
    odd = record(channel="Security", event_id=4624).replace(
        "</EventData>", "</EventData><UserData><X>1</X></UserData>"
    )
    rep = run(tree, {"a.evtx": [BENIGN, odd]}, [plant_sample(tree, "a.evtx", [DET])])
    assert rep.verdicts[0].outcome == evtx.MISSED and rep.exit_code == 1


def test_a_rule_awaiting_its_source_is_scored(tree):
    """It is compiled today and ships the day its source is enrolled: a recorded file proves the
    port ahead of that day."""
    path = tree / "sigma" / "credential-access" / f"{SLUG}.yml"
    path.write_text(path.read_text() + "hnx_source: awaiting-source\n", encoding="utf-8")
    (rule,) = load_rules(tree)
    assert rule.awaiting_source and not rule.deployable
    sample = plant_sample(tree, "a.evtx", [DET])
    assert run(tree, {"a.evtx": [DUMP]}, [sample]).verdicts[0].outcome == evtx.CAUGHT
    assert evtx.lint_evtx_fixtures(tree, load_rules(tree)) == []


def test_sample_paths_resolve_against_the_map_wherever_it_is(tree, reader, tmp_path):
    site = tmp_path / "site"
    (site / "corpus").mkdir(parents=True)
    (site / "corpus" / "a.evtx").write_bytes(b"elsewhere")
    digest = hashlib.sha256(b"elsewhere").hexdigest()
    sample = {"path": "corpus/a.evtx", "sha256": digest, "records": 1, "must_fire": [DET]}
    (site / "map.yml").write_text(
        json.dumps({"schema": evtx.MAP_SCHEMA, "samples": [sample]}), encoding="utf-8"
    )
    assert not (tree / evtx.DIR).exists()
    reader["a.evtx"] = [DUMP]
    out = tmp_path / "report.json"
    assert cli(tree, "--map", str(site / "map.yml"), "--out", str(out)) == 0
    assert json.loads(out.read_text())["verdicts"][0]["sample"] == "corpus/a.evtx"


def test_with_several_compiled_backends_the_command_asks_which(tree, capsys, monkeypatch):
    from homelabnext.detections import cli as det_cli

    monkeypatch.setattr(det_cli, "compiled_backends", lambda: ["one", "two"])
    assert main(["--root", str(tree), "fixtures", "run-evtx"]) == 2
    assert "name one backend with --backend: one, two" in capsys.readouterr().err
