# SPDX-License-Identifier: Apache-2.0
"""F-15: every deploy emits a what-changed event, built from the changelog section it ships."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from homelabnext.events import (
    EventError,
    FakeForwarder,
    FakeForwarderServer,
    Publisher,
    validate_event,
)
from homelabnext.events.cli import main
from homelabnext.events.deploy import (
    EVENT_TYPE,
    ChangelogError,
    changes_from_changelog,
    deploy_changed_event,
    emit_deploy_changed,
)
from homelabnext.state import StateStore

REPO = Path(__file__).resolve().parents[2]
T = "2026-01-01T00:00:00Z"
CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Not released yet.

## [0.2.0] - 2026-01-01

### Added

- Enrichment of event envelopes
  with asset owner and criticality.
- A second addition.

### Fixed

- Publisher resends a lost acknowledgement.

## [0.1.0] - 2025-12-01

### Added

- First release.
"""


def test_changes_come_from_the_version_section():
    assert changes_from_changelog(CHANGELOG, "0.2.0") == [
        {
            "kind": "added",
            "summary": "Enrichment of event envelopes with asset owner and criticality.",
        },
        {"kind": "added", "summary": "A second addition."},
        {"kind": "fixed", "summary": "Publisher resends a lost acknowledgement."},
    ]
    assert changes_from_changelog(CHANGELOG, "0.1.0") == [
        {"kind": "added", "summary": "First release."}
    ]


@pytest.mark.parametrize(
    "text, version",
    [
        (CHANGELOG, "9.9.9"),  # no section: the deploy is refused
        ("## [1.0.0]\n\nnothing listed\n", "1.0.0"),  # empty section
        ("## [1.0.0]\n\n### Improved\n\n- x\n", "1.0.0"),  # not a Keep a Changelog heading
    ],
)
def test_changelog_problems_refuse_the_event(text, version):
    with pytest.raises(ChangelogError):
        changes_from_changelog(text, version)


def test_a_breaking_heading_is_a_change_marked_as_breaking():
    text = "## [1.0.0]\n\n### Breaking\n\n- A renamed setting.\n\n### Fixed\n\n- A fix.\n"
    assert changes_from_changelog(text, "1.0.0") == [
        {"kind": "changed", "summary": "Breaking: A renamed setting."},
        {"kind": "fixed", "summary": "A fix."},
    ]


def test_long_summaries_are_clipped():
    text = "## [1.0.0]\n\n### Changed\n\n- " + "word " * 300 + "\n"
    (c,) = changes_from_changelog(text, "1.0.0")
    assert len(c["summary"]) == 500
    assert c["summary"].endswith("...")


def _event(**kw):
    args = {
        "component": "svc:lake-query",
        "to_version": "0.2.0",
        "from_version": "0.1.0",
        "changes": changes_from_changelog(CHANGELOG, "0.2.0"),
        "source": "svc:release-pipeline",
        "environment": "lab",
        "time": T,
    }
    args.update(kw)
    return deploy_changed_event(**args)


def test_event_is_valid_and_its_id_is_the_deploy_identity():
    ev = _event()
    validate_event(ev)
    assert ev["type"] == EVENT_TYPE
    assert ev["subject"] == "svc:lake-query"
    assert ev["data"]["deploy_id"] == "svc-lake-query-0.2.0-lab"
    assert _event()["id"] == ev["id"]  # a retried deploy step: same id
    assert _event(environment="prod")["id"] != ev["id"]
    with pytest.raises(EventError):
        _event(changes=[])  # a deploy that changed nothing is not a what-changed event
    with pytest.raises(EventError):
        _event(component="https://pkg.example.internal/x")


def test_emit_publishes_once(tmp_path):
    fwd = FakeForwarder()
    pub = Publisher(fwd, StateStore(tmp_path / "s.json"), sleep=lambda s: None)
    ev, res = emit_deploy_changed(pub, **{"component": "pkg:homelabnext", "to_version": "0.2.0",
                                          "changes": [{"kind": "added", "summary": "x"}],
                                          "source": "svc:release-pipeline", "time": T})  # fmt: skip
    assert res.status == "sent"
    assert fwd.ids == [ev["id"]]
    _, again = emit_deploy_changed(pub, **{"component": "pkg:homelabnext", "to_version": "0.2.0",
                                           "changes": [{"kind": "added", "summary": "x"}],
                                           "source": "svc:release-pipeline", "time": T})  # fmt: skip
    assert again.status == "duplicate"
    assert fwd.ids == [ev["id"]]


def test_cli_writes_and_publishes(tmp_path, capsys):
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(CHANGELOG)
    out = tmp_path / "out" / "deploy.json"
    with FakeForwarderServer() as srv:
        rc = main(
            ["deploy-changed", "--component", "pkg:homelabnext", "--to", "0.2.0", "--from",
             "0.1.0", "--changelog", str(cl), "--source", "svc:release-pipeline", "--time", T,
             "--out", str(out), "--forwarder", srv.url, "--state", str(tmp_path / "st.json")]
        )  # fmt: skip
        assert rc == 0
        ev = json.loads(out.read_text())
        validate_event(ev)
        assert srv.fake.ids == [ev["id"]]
    assert len(ev["data"]["changes"]) == 3
    assert "changelog" not in ev["data"]  # an absolute path is not recorded


def test_cli_refuses_a_version_without_a_section(tmp_path, capsys):
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(CHANGELOG)
    rc = main(["deploy-changed", "--component", "pkg:homelabnext", "--to", "3.0.0",
               "--changelog", str(cl), "--source", "svc:release-pipeline", "--time", T])  # fmt: skip
    assert rc == 1
    assert "no '## [3.0.0]' section" in capsys.readouterr().err


@pytest.mark.static
def test_repo_changelog_yields_an_event_for_the_current_version(capsys):
    from homelabnext import __version__

    rc = main(["deploy-changed", "--component", "pkg:homelabnext", "--to", __version__,
               "--changelog", str(REPO / "CHANGELOG.md"), "--source", "svc:release-pipeline",
               "--time", T])  # fmt: skip
    assert rc == 0
    validate_event(json.loads(capsys.readouterr().out))


@pytest.mark.static
def test_the_release_workflow_emits_the_event():
    """The deploy path of the package is the release workflow: it must build the event."""
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())
    steps = wf["jobs"]["build"]["steps"]
    runs = [s.get("run", "") for s in steps]
    emit = [i for i, r in enumerate(runs) if "events deploy-changed" in r]
    assert emit, "release.yml build job does not emit the deploy.changed event"
    checksums = next(i for i, s in enumerate(steps) if s.get("name") == "checksums")
    assert emit[0] < checksums  # the event is checksummed and attached with the SBOM
    release = " ".join(s.get("run", "") for s in wf["jobs"]["github-release"]["steps"])
    assert "deploy-changed.json" in release


NEVER = "http://127.0.0.1:9"  # no-raw-endpoint: allow never contacted (refused while parsing)


@pytest.mark.parametrize("bad", ["0", "-1", "0.5", "nan", "inf", "1e306", "soon"])
def test_cli_refuses_a_retention_that_is_not_a_sane_number_of_hours(tmp_path, capsys, bad):
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(CHANGELOG)
    out = tmp_path / "deploy.json"
    with pytest.raises(SystemExit) as exc:  # refused while parsing: nothing written yet
        main(["deploy-changed", "--component", "pkg:homelabnext", "--to", "0.2.0",
              "--changelog", str(cl), "--source", "svc:release-pipeline", "--time", T,
              "--out", str(out), "--forwarder", NEVER, "--state",
              str(tmp_path / "st.json"), f"--retain-hours={bad}"])  # fmt: skip
    assert exc.value.code == 2 and not out.exists()
    assert "--retain-hours" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["0", "nan", "inf", "0.01"])
def test_status_ingest_refuses_the_same_retentions(tmp_path, capsys, bad):
    from homelabnext.status.cli import main as status_main

    rc = status_main(["ingest", "--agents", str(tmp_path / "agents.yml"), f"--publish-retain-hours={bad}"])  # fmt: skip
    assert rc == 2 and "--publish-retain-hours" in capsys.readouterr().err


def test_cli_auth_flush_and_requeue_recover_from_a_401(tmp_path, monkeypatch):
    """A forwarder that wants a credential: the first run stays pending (exit 1), the same
    state flushed with ``--auth`` delivers."""
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(CHANGELOG)
    st = str(tmp_path / "st.json")
    base = ["--component", "pkg:homelabnext", "--to", "0.2.0", "--from", "0.1.0",
            "--changelog", str(cl), "--source", "svc:release-pipeline", "--time", T]  # fmt: skip
    monkeypatch.setenv("HNX_SECRET_EVENTS_TOKEN", "Bearer good")
    with FakeForwarderServer(require_auth="Bearer good") as srv:
        args = ["deploy-changed", *base, "--forwarder", srv.url, "--state", st]
        assert main(args) == 1
        assert srv.fake.ids == []
        flush = ["flush", "--forwarder", srv.url, "--state", st]
        assert main(flush) == 1  # still no credential
        assert main([*flush, "--auth", "secret:events-token"]) == 0
        assert len(srv.fake.ids) == 1
        assert main([*args, "--auth", "secret:events-token"]) == 0  # already sent: no new call
        assert len(srv.fake.ids) == 1


def test_cli_requeue_makes_a_rejected_event_pending(tmp_path):
    from homelabnext.events import build_event

    fwd = FakeForwarder()
    fwd.reject_next = 1
    from tests.events.test_events import TASK

    ev = build_event("homelabnext.task.queued", "svc:siem", TASK, dedupe_key="k", time=T)
    st = tmp_path / "s.json"
    pub = Publisher(fwd, StateStore(st), sleep=lambda s: None)
    assert pub.publish(ev).status == "rejected"
    assert main(["requeue", "--state", str(st)]) == 0
    assert Publisher(fwd, StateStore(st)).pending_ids() == [ev["id"]]


def _cl_args(tmp_path):
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(CHANGELOG)
    return ["--component", "pkg:homelabnext", "--to", "0.2.0", "--from", "0.1.0",
            "--changelog", str(cl), "--source", "svc:release-pipeline", "--time", T]  # fmt: skip


@pytest.mark.parametrize("cmd", ["flush", "deploy-changed"])
def test_cli_never_prints_a_secret_that_is_not_a_valid_header_value(
    tmp_path, monkeypatch, capsys, cmd
):
    """A secret holding a newline must neither reach http.client (whose error echoes the value)
    nor appear in the output; the event stays pending."""
    monkeypatch.setenv("HNX_SECRET_EVENTS_TOKEN", "Bearer good\nSUPERSECRET-123")
    st = str(tmp_path / "st.json")
    with FakeForwarderServer() as srv:
        first = ["deploy-changed", *_cl_args(tmp_path), "--forwarder", srv.url, "--state", st]
        assert main([*first, "--auth", "secret:events-token"]) == 1
        if cmd == "flush":
            flush = ["flush", "--forwarder", srv.url, "--state", st]
            assert main([*flush, "--auth", "secret:events-token"]) == 1
        assert srv.fake.ids == []
    out = capsys.readouterr()
    assert "SUPERSECRET" not in out.err + out.out
    assert len(Publisher(FakeForwarder(), StateStore(st)).pending_ids()) == 1


def _ref(name: str) -> str:
    """``secret:<name>``, built so the leak scan does not read a test name as a keyed value."""
    return "secret:" + name


@pytest.mark.parametrize(
    "ref",
    [
        *map(_ref, ["/etc/hostname", "../x", "a/../b", "a//b", "Events-Token", ""]),
        "events-token",
    ],
)
def test_cli_auth_accepts_only_a_secret_reference(tmp_path, ref, capsys):
    with FakeForwarderServer() as srv:
        args = ["flush", "--forwarder", srv.url, "--state", str(tmp_path / "s.json")]
        assert main([*args, "--auth", ref]) == 1
    assert "--auth must be secret:<name>" in capsys.readouterr().err


def test_cli_auth_takes_a_nested_secret_reference(tmp_path):
    """A documented nested name (events/broker) is a subdirectory of ``--secrets-dir``."""
    from homelabnext.events.publisher import Publisher
    from homelabnext.state import StateStore

    st = tmp_path / "s.json"
    sec = tmp_path / "secrets"
    (sec / "events").mkdir(parents=True)
    (sec / "events" / "broker").write_text("Bearer good\n")
    with FakeForwarderServer(require_auth="Bearer good") as srv:
        args = ["--forwarder", srv.url, "--state", str(st), "--secrets-dir", str(sec)]
        assert main(["flush", *args, "--auth", "secret:events/broker"]) == 0
    assert Publisher(FakeForwarder(), StateStore(st)).pending_ids() == []


def test_secret_lookup_reads_a_nested_name_and_refuses_one_that_escapes(tmp_path):
    from homelabnext.status.agents.config import secret_lookup

    other = tmp_path / "elsewhere"
    other.write_text("leak")
    d = tmp_path / "d"
    (d / "sub").mkdir(parents=True)
    (d / "ok").write_text("v\n")
    (d / "sub" / "ok").write_text("w\n")
    (d / "out").symlink_to(other)
    lookup = secret_lookup(env={}, secrets_dir=d)
    assert lookup(_ref("ok")) == "v"
    assert lookup(_ref("sub/ok")) == "w"
    assert lookup(_ref(str(other))) is None  # absolute
    assert lookup(_ref("/abs")) is None
    assert lookup(_ref("../x")) is None
    assert lookup(_ref("../elsewhere")) is None
    assert lookup(_ref("sub/../ok")) is None  # any '..' part, even one that stays inside
    assert lookup(_ref("out")) is None  # a symlink that resolves outside the directory
    assert lookup(_ref("sub")) is None  # a directory is not a secret
    assert lookup(_ref("")) is None
    (d / "inside").symlink_to(d / "sub" / "ok")
    assert lookup(_ref("inside")) == "w"  # a symlink that stays inside is followed


def test_secret_lookup_never_follows_a_symlink_swapped_in_after_the_check(tmp_path, monkeypatch):
    """The resolved path is opened component by component with O_NOFOLLOW: a swap between the
    containment check and the open makes the read fail closed, not read the swapped-in target."""
    import os

    from homelabnext.status.agents import config

    other = tmp_path / "elsewhere"
    other.write_text("leak")
    d = tmp_path / "d"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "ok").write_text("w\n")
    real_open = os.open

    def swap_then_open(path, flags, *a, **k):
        if path == "ok" and k.get("dir_fd") is not None:
            (d / "sub" / "ok").unlink()
            (d / "sub" / "ok").symlink_to(other)
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(config.os, "open", swap_then_open)
    assert config.secret_lookup(env={}, secrets_dir=d)(_ref("sub/ok")) is None


def test_cli_auth_secret_that_cannot_be_decoded_keeps_the_event_pending(tmp_path, capsys):
    from homelabnext.events.publisher import Publisher
    from homelabnext.state import StateStore

    st = tmp_path / "s.json"
    sec = tmp_path / "secrets"
    sec.mkdir()
    (sec / "events-token").write_bytes(b"Bearer \xff\xfe")
    with FakeForwarderServer() as srv:
        args = ["--forwarder", srv.url, "--state", str(st), "--secrets-dir", str(sec)]
        first = ["deploy-changed", *_cl_args(tmp_path), *args]
        assert main([*first, "--auth", _ref("events-token")]) == 1
        assert srv.fake.ids == []
    assert "pending" in capsys.readouterr().err
    recs = StateStore(st).items().values()
    (rec,) = [r for r in recs if isinstance(r, dict) and "status" in r]
    assert rec["status"] == "pending"
    assert "cannot be read (UnicodeDecodeError)" in rec["error"]
    assert len(Publisher(FakeForwarder(), StateStore(st)).pending_ids()) == 1
