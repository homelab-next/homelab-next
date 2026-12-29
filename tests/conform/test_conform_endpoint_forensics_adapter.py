# SPDX-License-Identifier: Apache-2.0
"""The ``endpoint-forensics`` adapter on the module's program with a hand-made stand-in of the
server: what is sent, what is refused and what is made of replies the suite does not cover.
Synthetic values only."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from conformance.fakes.endpoint_forensics_api import RecordedEndpointForensics
from conformance.protocols.endpoint_forensics import (
    EndpointForensicsError,
    HuntLost,
    KeyConflict,
    NotAllowed,
    NotInHunt,
    TooMany,
    UnknownHunt,
)
from homelabnext.conform.adapters.endpoint_forensics import ProgramEndpointForensics, make

CLIENT = "C.000000000000000a"


@pytest.fixture
def subject():
    made = RecordedEndpointForensics()
    yield made
    made.close()


def test_the_hunt_is_the_catalogues_artifacts_under_the_keys_digest_never_the_key(subject):
    first, second = [a.name for a in subject.catalogue()][:2]
    hunt = subject.start_hunt([second, first, second], key="case-7")
    assert hunt.artifacts == (first, second) and hunt.started
    (sent,) = [q for q in subject.server.queries if "hunt(description=" in q]
    assert f"artifacts=['{first}', '{second}']" in sent and "case-7" not in sent


def _multi(subject):
    return next(a for a in subject.catalogue() if len(a.sources) > 1)


def _keys(subject) -> list[dict]:
    return json.loads(_record(subject).read_text())["entries"]


def _record(subject):
    return Path(subject._settings["state_dir"]) / "hunt-keys.json"


def _starts(subject) -> int:
    return subject.server.started


def test_results_are_one_sources_rows_and_every_read_is_bounded(subject):
    entry = _multi(subject)
    hunt = subject.start_hunt([entry.name], key="k").hunt_id
    for i, source in enumerate(entry.sources[:2]):
        subject.server.results[(hunt, f"{entry.name}/{source}")] = [
            {"ClientId": CLIENT, "n": i}
        ] * 2
    page = subject.results(hunt, entry.name, source=entry.sources[1])
    assert [r.data["n"] for r in page.rows] == [1, 1] and page.next_offset is None
    assert all(" LIMIT " in q for q in subject.server.queries if "FROM hunt_results" in q)
    with pytest.raises(NotAllowed):
        subject.results(hunt, entry.name)  # an artifact with sources names one


def test_a_source_the_server_did_not_run_is_an_error(subject):
    entry = _multi(subject)
    hunt = subject.start_hunt([entry.name], key="k").hunt_id
    subject.server.hunts[hunt]["artifact_sources"] = [f"{entry.name}/{entry.sources[0]}"]
    assert subject.results(hunt, entry.name, source=entry.sources[0]).rows == ()
    with pytest.raises(NotInHunt):
        subject.results(hunt, entry.name, source=entry.sources[1])


def test_only_the_modules_own_hunts_are_answered(subject):
    name, source = subject.catalogue()[0].name, subject.catalogue()[0].sources[0]
    row = {"state": "NEW_STATE", "artifacts": [name], "artifact_sources": [f"{name}/{source}"]}
    subject.server.hunts["H.BYHAND01"] = {"hunt_id": "H.BYHAND01", **row}
    subject.server.hunts["H.CYCLE001"] = {
        "hunt_id": "H.CYCLE001", "hunt_description": "hnx-baseline 2026-01-01T00:00:00Z", **row,
    }  # fmt: skip
    assert subject.hunt_state("H.CYCLE001").state == "unknown"
    assert not subject.results("H.CYCLE001", name, source=source).settled
    for hunt in ("H.BYHAND01", "H.NOTTHERE"):
        with pytest.raises(UnknownHunt):
            subject.hunt_state(hunt)
        with pytest.raises(UnknownHunt):
            subject.results(hunt, name, source=source)


def test_fewer_rows_than_the_server_counts_is_a_failure_at_the_end_of_a_source(subject):
    name, source = subject.catalogue()[0].name, subject.catalogue()[0].sources[0]
    hunt = subject.start_hunt([name], key="k").hunt_id
    subject.server.says[(hunt, f"{name}/{source}")] = 2
    with pytest.raises(EndpointForensicsError, match=r"counts 2 rows .* and 0 were read"):
        subject.results(hunt, name, source=source)
    subject.server.results[(hunt, f"{name}/{source}")] = [{"ClientId": CLIENT, "n": 0}]
    with pytest.raises(EndpointForensicsError, match="and 1 were read"):
        subject.results(hunt, name, source=source)
    subject.server.says[(hunt, f"{name}/{source}")] = 9
    subject.server.results[(hunt, f"{name}/{source}")] *= 3
    # not at the end yet: nothing to compare
    assert subject.results(hunt, name, source=source, limit=2).next_offset == 2
    with pytest.raises(EndpointForensicsError, match="and 3 were read"):
        subject.results(hunt, name, source=source, offset=2, limit=2)


def test_a_source_listed_with_no_count_of_its_own_is_some(subject):
    entry = _multi(subject)
    hunt = subject.start_hunt([entry.name], key="k").hunt_id
    name = f"{entry.name}/{entry.sources[0]}"
    subject.server.results[(hunt, name)] = [{"ClientId": CLIENT, "n": 0}] * 2
    stand_in = subject.server
    real = stand_in._flows
    # as listed among a flow's artifacts with results, with no query of its own
    stand_in._flows = lambda h: [{**f, "stats": []} for f in real(h)]
    assert subject.results(hunt, entry.name, source=entry.sources[0]).counted == "some"
    stand_in._flows = lambda h: []
    assert subject.results(hunt, entry.name, source=entry.sources[0]).counted is None


def test_the_rows_are_read_by_the_full_name_through_the_cycles_function(subject):
    entry = _multi(subject)
    hunt = subject.start_hunt([entry.name], key="k").hunt_id
    subject.results(hunt, entry.name, source=entry.sources[0])
    (asked,) = [q for q in subject.server.queries if "FROM hunt_results" in q]
    assert f"artifact='{entry.name}/{entry.sources[0]}'" in asked and "source=" not in asked
    subject._program.read_rows = lambda *a: []
    subject.server.says[(hunt, f"{entry.name}/{entry.sources[0]}")] = 1
    with pytest.raises(EndpointForensicsError, match="and 0 were read"):
        subject.results(hunt, entry.name, source=entry.sources[0])


def test_a_query_error_the_server_prints_and_exits_zero_on_is_a_failure(subject):
    name, source = subject.catalogue()[0].name, subject.catalogue()[0].sources[0]
    hunt = subject.start_hunt([name], key="k").hunt_id
    stand_in = subject.server

    def noisy(argv):
        rc, out, _ = stand_in(argv)
        if "hunt_results" not in argv[-3]:
            return rc, out, ""
        return rc, "", "[INFO] 2026-01-01T00:00:00Z hunt_results: x \n"

    subject._program.docker_runner = noisy
    with pytest.raises(EndpointForensicsError, match="query error"):
        subject.results(hunt, name, source=source)


def test_a_query_that_times_out_is_an_error_not_a_traceback(subject):
    def slow(argv):
        raise subprocess.TimeoutExpired(argv, 300)

    subject._program.docker_runner = slow
    with pytest.raises(EndpointForensicsError, match="TimeoutExpired"):
        subject.clients()


def test_a_server_that_lists_nothing_starts_no_second_hunt(subject):
    name = subject.catalogue()[0].name
    subject.start_hunt([name], key="k")
    subject.server.hunts.clear()
    with pytest.raises(HuntLost):
        subject.start_hunt([name], key="k")
    assert _starts(subject) == 1


def test_a_hunt_the_server_lists_and_the_record_does_not_is_adopted(subject):
    first, second = [a.name for a in subject.catalogue()][:2]
    hunt = subject.start_hunt([first], key="k")
    _record(subject).unlink()
    with pytest.raises(KeyConflict):
        subject.start_hunt([second], key="k")
    again = subject.start_hunt([first], key="k")
    assert (again.hunt_id, again.started) == (hunt.hunt_id, False) and _starts(subject) == 1
    assert [e["hunt_id"] for e in _keys(subject)] == [hunt.hunt_id]


def test_a_reordered_catalogue_is_still_the_same_artifacts(subject, tmp_path):
    names = [a.name for a in subject.catalogue()][:2]
    hunt = subject.start_hunt(names, key="k")
    doc = yaml.safe_load(Path(subject._settings["catalog"]).read_text())
    doc["artifacts"].reverse()
    other = tmp_path / "catalog.yml"
    other.write_text(yaml.safe_dump(doc))
    subject._config.write_text(json.dumps({**subject._settings, "catalog": str(other)}))
    assert subject.start_hunt(names, key="k").hunt_id == hunt.hunt_id


def test_old_entries_leave_the_record_only_when_the_server_lost_their_hunt(subject):
    name = subject.catalogue()[0].name
    kept = subject.start_hunt([name], key="a").hunt_id
    gone = subject.start_hunt([name], key="b").hunt_id
    lately = subject.start_hunt([name], key="c").hunt_id
    old = 1.0  # long past 90 days
    entries = [
        {**e, "starts": [old] if e["hunt_id"] != lately else e["starts"]} for e in _keys(subject)
    ]
    doc = json.loads(_record(subject).read_text())
    _record(subject).write_text(json.dumps({**doc, "entries": entries}))
    del subject.server.hunts[gone], subject.server.hunts[lately]
    new = subject.start_hunt([name], key="d").hunt_id
    assert [e["hunt_id"] for e in _keys(subject)] == [kept, lately, new]


def test_the_day_limit_counts_the_records_last_day_and_not_the_cycle(subject):
    name = subject.catalogue()[0].name
    subject.server.hunts["H.CYCLE001"] = {
        "hunt_id": "H.CYCLE001", "hunt_description": "hnx-baseline now",
    }  # fmt: skip
    for n in range(6):
        subject.start_hunt([name], key=f"k{n}")
    with pytest.raises(TooMany):
        subject.start_hunt([name], key="k6")
    doc = json.loads(_record(subject).read_text())
    doc["entries"][0]["starts"] = [doc["entries"][0]["starts"][0] - 86401]
    _record(subject).write_text(json.dumps(doc))
    assert subject.start_hunt([name], key="k6").started


def test_a_record_that_cannot_be_read_starts_nothing(subject):
    name = subject.catalogue()[0].name
    subject.start_hunt([name], key="k")
    _record(subject).write_text("{")
    with pytest.raises(EndpointForensicsError):
        subject.start_hunt([name], key="k2")
    assert _starts(subject) == 1


def test_a_dead_server_fails_every_call_that_needs_it(subject):
    name = subject.catalogue()[0].name
    subject.down()
    for call in (
        subject.clients,
        lambda: subject.start_hunt([name], key="k"),
        lambda: subject.hunt_state("H.ABCDEF01"),
        lambda: subject.results("H.ABCDEF01", name, source=subject.catalogue()[0].sources[0]),
    ):
        with pytest.raises(EndpointForensicsError, match="connection refused"):
            call()
    assert subject.hunts_started() == 0


def test_an_artifact_that_reads_as_an_option_is_refused_not_obeyed(subject):
    with pytest.raises(NotAllowed):
        subject.start_hunt(["--config=/etc/other.json"], key="k")
    assert subject.reached() == 0


@pytest.mark.parametrize(
    ("rc", "out"),
    [(0, ""), (0, "not json"), (0, "[]"), (1, "{}"), (0, "{}"), (1, '{"error": "failed"}')],
)
def test_a_program_that_gives_no_answer_is_an_error(rc, out):
    adapter = ProgramEndpointForensics("/opt/x/program", runner=lambda argv: (rc, out))
    with pytest.raises(EndpointForensicsError):
        adapter.clients()


def test_the_program_is_run_with_its_config_and_the_api_call():
    seen = []

    def runner(argv):
        seen.append(list(argv))
        return 0, json.dumps({"clients": [], "total": 0, "cut": False})

    ProgramEndpointForensics("/opt/x/program", config="/etc/x.json", runner=runner).clients(limit=5)
    assert seen == [["/opt/x/program", "--config", "/etc/x.json", "api", "clients", "--limit=5"]]


def test_a_missing_program_is_an_error_and_a_relative_one_is_refused(tmp_path):
    with pytest.raises(EndpointForensicsError, match="could not be run"):
        make(program=str(tmp_path / "absent")).clients()
    for cfg in ({}, {"program": "relative"}, {"program": "/x", "url": "y"}):
        with pytest.raises(ValueError):
            make(**cfg)


def test_the_setting_named_config_is_the_programs_config_file():
    made = make(program="/opt/x/program", config="/etc/x.json")
    assert made._argv == ["/opt/x/program", "--config", "/etc/x.json", "api"]
    assert make(program="/opt/x/program")._argv == ["/opt/x/program", "api"]


def _hunt_reply_lost(subject, *, listed=True):
    """The server starts the hunt and the reply never comes (``listed=False``: and its list does
    not show the hunt yet)."""
    stand_in = subject.server

    def lossy(argv):
        rc, out, err = stand_in(argv)
        if "hunt(description=" in argv[-3]:
            return 1, "", "the connection was lost"
        return rc, "" if not listed and "FROM hunts()" in argv[-3] else out, err

    subject._program.docker_runner = lossy


def test_a_record_that_cannot_be_written_starts_nothing(subject, monkeypatch):
    def full(*args, **kw):
        raise OSError("no space left")

    monkeypatch.setattr(subject._program, "atomic_write", full)
    name = subject.catalogue()[0].name
    for key in ("a", "b", "a", "c"):
        with pytest.raises(EndpointForensicsError, match="no space left"):
            subject.start_hunt([name], key=key)
    assert _starts(subject) == 0


def test_a_lost_reply_retried_is_one_hunt_and_is_adopted_at_the_limit(subject):
    name = subject.catalogue()[0].name
    subject.allow(1)
    _hunt_reply_lost(subject)
    with pytest.raises(EndpointForensicsError, match="connection was lost"):
        subject.start_hunt([name], key="k")
    assert _keys(subject)[0]["hunt_id"] == ""  # pending
    again, third = (subject.start_hunt([name], key="k") for _ in range(2))
    assert (again.hunt_id, again.started) == (third.hunt_id, False) and _starts(subject) == 1
    assert _keys(subject)[0]["hunt_id"] == again.hunt_id
    with pytest.raises(TooMany):
        subject.start_hunt([name], key="other")


def test_a_retry_the_server_cannot_answer_is_a_new_try_that_counts(subject):
    name = subject.catalogue()[0].name
    subject.allow(1)
    _hunt_reply_lost(subject, listed=False)
    with pytest.raises(EndpointForensicsError, match="connection was lost"):
        subject.start_hunt([name], key="k")
    for _ in range(2):
        with pytest.raises(TooMany):
            subject.start_hunt([name], key="k")
    assert _starts(subject) == 1
    subject.allow(2)
    with pytest.raises(EndpointForensicsError, match="connection was lost"):
        subject.start_hunt([name], key="k")
    assert len(_keys(subject)[0]["starts"]) == 2 and _starts(subject) == 2


def test_a_start_time_in_the_future_counts(subject):
    name = subject.catalogue()[0].name
    subject.allow(1)
    subject.start_hunt([name], key="k")
    doc = json.loads(_record(subject).read_text())
    doc["entries"][0]["starts"] = [4_000_000_000]
    _record(subject).write_text(json.dumps(doc))
    with pytest.raises(TooMany):
        subject.start_hunt([name], key="other")


#: the forms the real 0.77.1 image logged (2026-12-28), with made-up times, and near misses
@pytest.mark.parametrize(
    ("line", "is_error"),
    [
        ("[INFO] 2026-01-01T00:00:00Z ERROR:Plugin nosuchplugin not found.  ", True),
        ('[INFO] 2026-01-01T00:00:00Z VQL Error: 1:1: unexpected token "SELEC". ', True),
        ("[INFO] 2026-01-01T00:00:00Z hunts: Unexpected arg nosucharg ", True),
        ("[INFO] 2026-01-01T00:00:00Z clients: PermissionDenied: Permission denied: [X] ", True),
        (
            "[INFO] 2026-01-01T00:00:00Z execve: PermissionDenied: Permission denied: [EXECVE] ",
            True,
        ),
        ("[ERROR] 2026-01-01T00:00:00Z the datastore is gone", True),
        ("[INFO] 2026-01-01T00:00:00Z Starting query execution. ", False),
        ("[INFO] 2026-01-01T00:00:00Z Time 0: : Sending response part 0 2 B (0 rows). ", False),
        ("[INFO] 2026-01-01T00:00:00Z a row of the last run said ERROR: disk full", False),
        ("[WARNING] 2026-01-01T00:00:00Z the artifact quotes [ERROR] in a row", False),
    ],
)
def test_only_a_line_that_is_an_error_stops_a_read(subject, line, is_error):
    stand_in = subject.server

    def noisy(argv):
        rc, out, _ = stand_in(argv)
        return rc, out, line + "\n"

    subject._program.docker_runner = noisy
    if is_error:
        with pytest.raises(EndpointForensicsError, match="query error"):
            subject.clients()
    else:
        assert subject.clients().total == 0


def test_the_contracts_reads_ask_for_the_log_without_which_errors_are_silent(subject):
    seen, stand_in = [], subject.server

    def watch(argv):
        seen.append(argv)
        return stand_in(argv)

    subject._program.docker_runner = watch
    name = subject.catalogue()[0].name
    hunt = subject.start_hunt([name], key="k").hunt_id
    subject.clients()
    subject.hunt_state(hunt)
    assert {"-v" in a for a in seen if "FROM" in a[-3] and "hunt(" not in a[-3]} == {True}


def test_a_catalogue_that_is_not_yaml_is_an_error_not_a_traceback(subject, tmp_path):
    bad = tmp_path / "catalog.yml"
    bad.write_text("artifacts: [")
    subject._config.write_text(json.dumps({**subject._settings, "catalog": str(bad)}))
    with pytest.raises(EndpointForensicsError, match="refused by the program"):
        subject.catalogue()
