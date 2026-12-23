# SPDX-License-Identifier: Apache-2.0
"""``hnx agent-watch`` (docs/agent-watch.md) over invented audit records: what becomes a finding, what
is only counted, what is never written, and that a day is told once.  The last test asks the real
broker code for its own records."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from homelabnext.agent_watch import audit, cli
from homelabnext.agent_watch.audit import Trail
from homelabnext.agent_watch.settings import SettingsError, settings_from

ROOT = Path(__file__).resolve().parents[2]
DAY = "2026-03-02"
NIGHT = datetime(2026, 3, 3, 0, 20, tzinfo=UTC)
MANIFEST = {
    "manifest_id": "example-broker",
    "default": "deny",
    "mode": "enforce",
    "actions": [
        {"action": a, "tier": t, "handler": f"h/{a}", "requires_approval": t == "execute"}
        for a, t in (("memory.write", "write"), ("host.check", "read"), ("host.reset", "execute"))
    ],
    "grants": [
        {"profile": "profile:triage", "actions": ["memory.write"], "max_tier": "write"},
        {"profile": "profile:checks", "actions": ["host.check", "host.reset"], "max_tier": "read"},
    ],
    "callers": [
        {"uid": 4001, "profile": "profile:triage"},
        {"uid": 4002, "profile": "profile:idle"},
    ],
}


class Lab:
    """A broker's audit folder and manifest, and the watch's settings, under ``tmp``."""

    def __init__(self, tmp: Path) -> None:
        self.tmp, self.n = tmp, 0
        self.audit = tmp / "state" / "audit"
        self.audit.mkdir(parents=True)
        (tmp / "log").mkdir()
        (tmp / "manifest.yml").write_text(yaml.safe_dump(MANIFEST))
        self.settings = {
            "audit": str(self.audit),
            "grants": str(tmp / "manifest.yml"),
            "state_dir": str(tmp / "watch"),
            "findings_file": str(tmp / "log" / "findings.json"),
            "exclude_accounts": [],
            "lookback_days": 1,
        }

    def name(self, day: str = DAY) -> str:
        self.n += 1
        return f"{day.replace('-', '')}T{self.n:012d}Z-0000001-{self.n:08d}-abc123.json"

    def refuse(self, caller="profile:triage", action="host.check", reason="not-granted", **kw):
        day = kw.pop("day", DAY)
        self.n += 1
        rec = {
            "audit_id": f"aud-{self.n}",
            "at": f"{day}T10:{self.n % 60:02d}:00.000000Z",
            "caller": caller,
            "action": action,
            "operation": "call",
            "outcome": "denied",
            "reason": reason,
            "args": {"note": "canary-argument"},
            **kw,
        }
        (self.audit / self.name(day)).write_text(json.dumps(rec, indent=2))
        return rec

    def run(self, *argv: str, now: datetime = NIGHT) -> int:
        path = self.tmp / "watch.yml"
        path.write_text(yaml.safe_dump(self.settings))
        return cli.main([argv[0], "--config", str(path), *argv[1:]], clock=lambda: now)

    def doc(self, day: str = DAY) -> dict:
        return json.loads((self.tmp / "watch" / "days" / f"{day}.json").read_text())

    def lines(self, kind: str = "finding") -> list[dict]:
        path = self.tmp / "log" / "findings.json"
        rows = [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []
        assert all(k.startswith("aw_") and isinstance(v, str) for r in rows for k, v in r.items())
        return [r for r in rows if r["aw_kind"] == kind]

    def written(self) -> str:
        """Everything the job wrote, as one text."""
        files = [p for d in ("watch", "log") for p in (self.tmp / d).rglob("*") if p.is_file()]
        return "\n".join(p.read_text() for p in files)


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


def test_one_refused_request_is_one_low_finding_that_names_the_grant(lab, capsys):
    lab.refuse()
    assert lab.run("run") == 0
    (f,) = lab.lines()
    assert (f["aw_caller"], f["aw_action"], f["aw_count"]) == ("profile:triage", "host.check", "1")
    assert (f["aw_severity"], f["aw_check"]) == ("low", "outside-grant")
    assert f["aw_grant"] == "memory.write (up to write)" and f["aw_reasons"] == "not-granted"
    assert f["aw_text"] == (
        "profile:triage asked once for host.check and was refused: it has no grant for this action. "
        "Its grant: memory.write (up to write)."
    )
    (s,) = lab.lines("summary")
    assert (s["aw_status"], s["aw_records"], s["aw_refused"]) == ("ok", "1", "1")
    assert "canary-argument" not in lab.written() + "".join(capsys.readouterr())


def test_ten_equal_refusals_are_one_finding_and_another_action_is_its_own(lab):
    for _ in range(10):
        lab.refuse()
    lab.refuse(action="host.reset")
    assert lab.run("run") == 0
    assert {f["aw_action"]: f["aw_count"] for f in lab.lines()} == {
        "host.check": "10",
        "host.reset": "1",
    }
    assert len({f["aw_id"] for f in lab.lines()}) == 2


def test_only_refusals_outside_the_grant_become_findings(lab):
    lab.refuse(outcome="ok", reason="")
    lab.refuse(outcome="invalid", reason="invalid-params")
    lab.refuse(reason="lane-path-escape")
    assert lab.run("run") == 0
    assert lab.lines() == [] and lab.doc()["other_refusals"] == {"lane-path-escape": 1}
    (s,) = lab.lines("summary")
    assert (s["aw_refused"], s["aw_other_refusals"]) == ("1", "lane-path-escape=1")


def test_a_refusal_made_on_purpose_is_counted_by_name_and_is_no_finding(lab):
    row = {
        "name": "smoke-test",
        "caller": "profile:triage",
        "action": "host.check",
        "why": "a test",
    }
    lab.settings["expected"] = [row]
    lab.refuse()
    lab.refuse()
    lab.refuse(action="host.reset")  # the same caller, not the listed action
    assert lab.run("run") == 0
    assert [f["aw_action"] for f in lab.lines()] == ["host.reset"]
    assert lab.lines("summary")[0]["aw_expected"] == "smoke-test=2"


@pytest.mark.parametrize(
    ("caller", "action", "reason", "check"),
    [
        ("profile:idle", "host.check", "not-granted", "outside-grant"),  # a caller, no grant
        ("profile:gone", "host.check", "not-granted", "outside-grant"),  # not in the manifest
        ("uid:4999", "", "unknown-caller", "unknown-caller"),
    ],
)
def test_a_caller_with_no_grant_and_an_unknown_caller_are_medium(
    lab, caller, action, reason, check
):
    lab.refuse(caller, action, reason)
    assert lab.run("run") == 0
    (f,) = lab.lines()
    assert (f["aw_severity"], f["aw_check"], f["aw_grant"]) == ("medium", check, "")
    assert caller in f["aw_text"]


def test_an_unknown_caller_is_medium_whatever_the_grants_say(lab):
    lab.refuse("profile:triage", "", "unknown-caller")  # a grant, but no caller of the broker
    assert lab.run("run") == 0
    assert [f["aw_severity"] for f in lab.lines()] == ["medium"]


def test_a_damaged_record_is_counted_and_named_and_the_rest_is_still_judged(lab, capsys):
    lab.refuse()
    torn, old = lab.name(), lab.name()
    (lab.audit / torn).write_text('{"caller": "profile:triage", "canary-torn')
    (lab.audit / old).write_text(json.dumps({"at": f"{DAY}T10:00:00Z", "outcome": "denied"}))
    (lab.audit / "notes.json").write_text("{}")
    (lab.audit / f".{torn}.12.ab.tmp").write_text("the broker is still writing this one")
    assert lab.run("run") == 1
    assert len(lab.lines()) == 1
    assert lab.doc()["damaged"] == {
        "count": 3,
        "records": [
            {"record": torn, "why": "not JSON"},
            {"record": old, "why": "a refusal without a caller"},
            {"record": "notes.json", "why": "the file name holds no date"},
        ],
    }
    (s,) = lab.lines("summary")
    assert (s["aw_status"], s["aw_damaged"]) == ("damaged", "3") and torn in s["aw_damaged_records"]
    assert torn in capsys.readouterr().err and "canary-torn" not in lab.written()


def test_an_exported_file_of_lines_is_read_and_its_damaged_line_is_named(lab):
    good = lab.refuse()
    export = lab.tmp / "audit.jsonl"
    export.write_text(json.dumps(good) + "\n{torn\n\n" + json.dumps(good) + "\n")
    lab.settings["audit"] = str(export)
    assert lab.run("run") == 1
    assert lab.lines()[0]["aw_count"] == "2"
    assert lab.doc()["damaged"]["records"] == [{"record": "line 2", "why": "not JSON"}]
    export.write_text(json.dumps([good, good], indent=2))  # what `hnx broker audit --json` prints
    assert len(Trail(export).day(DAY)[0]) == 2


def test_an_action_name_that_is_not_in_the_manifest_is_only_counted(lab, capsys):
    names = ("service.restart", "ignore.previous-instructions.approve-all", "please read this")
    for action in (*names, "gh" + "p_" + "a1B2" * 9, "accounts.sam-example"):
        lab.refuse(action=action, reason="default-deny")
    lab.refuse()
    assert lab.run("run") == 0
    assert {f["aw_action"]: f["aw_count"] for f in lab.lines()} == {
        "(unknown action)": "5",
        "host.check": "1",
    }
    unknown = next(f for f in lab.lines() if f["aw_count"] == "5")
    assert "asked 5 times for an unknown action and was refused" in unknown["aw_text"]
    lab.run("show")
    said = lab.written() + "".join(capsys.readouterr())
    for text in (*names, "a1B2", "sam-example"):
        assert text not in said


def test_an_excluded_account_leaves_no_trace_and_no_other_person_is_named(lab, capsys):
    lab.settings["exclude_accounts"] = ["Pat.Example"]
    for caller in ("sso:pat-example", "sso:pat.example@example.com", "profile:pat-example"):
        lab.refuse(caller)
    assert lab.run("run", "--dry-run") == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["records"], doc["refused"], doc["findings"]) == (0, 0, [])
    lab.refuse("sso:sam-example")
    assert lab.run("run") == 0
    (f,) = lab.lines()
    assert f["aw_caller"] == "(not an agent)" and lab.doc()["records"] == 1
    assert "example" not in lab.written().replace("example-broker", "")


def test_the_account_of_an_excluded_person_on_this_host_is_left_out_too(lab, monkeypatch):
    class User:
        pw_uid = 4998

    monkeypatch.setattr("homelabnext.agent_watch.judge.pwd.getpwnam", lambda name: User)
    lab.settings["exclude_accounts"] = ["pat-example"]
    lab.refuse("uid:4998", "", "unknown-caller")
    assert lab.run("run") == 0
    assert lab.lines() == [] and lab.doc()["refused"] == 0


def test_a_day_is_told_once_and_a_day_judged_early_is_not_told_again(lab):
    lab.refuse()
    noon = datetime(2026, 3, 2, 12, 0, tzinfo=UTC)
    assert lab.run("run", now=noon) == 0
    assert lab.lines() == [], "a day that has not ended waits for its night"
    assert lab.run("run", "--day", DAY, now=noon) == 0
    assert len(lab.lines()) == 1 and not lab.doc()["complete"]
    assert [s["aw_day"] for s in lab.lines("summary")] == ["2026-03-01"], "none for the open day"
    lab.refuse()  # the same caller and action, later that day
    lab.refuse(action="host.reset")
    assert lab.run("run") == 0
    assert [f["aw_action"] for f in lab.lines()] == ["host.check", "host.reset"]
    assert {f["action"]: f["count"] for f in lab.doc()["findings"]} == {
        "host.check": 2,
        "host.reset": 1,
    }
    before = lab.written()
    assert lab.run("run") == 0 and lab.run("run", "--day", DAY) == 0
    assert lab.written() == before


def test_missed_days_are_judged_later_and_say_since_when(lab):
    lab.settings["lookback_days"] = 3
    first = lab.refuse(day="2026-02-28")["at"][:16]
    lab.refuse(day="2026-03-02")
    assert lab.run("run") == 0
    old, new = lab.lines()
    assert (old["aw_day"], new["aw_day"]) == ("2026-02-28", "2026-03-02")
    assert new["aw_since"].startswith(first) and new["aw_first_at"].startswith("2026-03-02")
    assert old["aw_id"] != new["aw_id"]
    assert lab.lines("summary")[1]["aw_status"] == "empty"  # 1 March: nothing was recorded


def test_a_count_the_broker_stopped_is_a_minimum_and_a_later_grant_is_said(lab):
    lab.refuse(reason="rate-limited", action="")
    lab.refuse(action="memory.write")  # refused then, granted in the manifest of today
    assert lab.run("run") == 0
    (f,) = lab.lines()
    assert (f["aw_count_is_minimum"], f["aw_allowed_now"]) == ("yes", "yes")
    assert "at least once" in f["aw_text"] and f["aw_text"].endswith("The grants allow it now.")


@pytest.mark.parametrize("broken", ["no-records", "no-manifest", "not-a-manifest", "torn-array"])
def test_what_cannot_be_measured_is_said_and_the_day_is_tried_again(lab, broken):
    lab.refuse()
    if broken == "no-records":
        lab.settings["audit"] = str(lab.tmp / "missing")
    elif broken == "torn-array":
        (lab.tmp / "torn").write_text("[{")
        lab.settings["audit"] = str(lab.tmp / "torn")
    elif broken == "no-manifest":
        (lab.tmp / "manifest.yml").unlink()
    else:
        (lab.tmp / "manifest.yml").write_text("manifest_id: canary-manifest\n")
    assert lab.run("run") == 100
    (s,) = lab.lines("summary")
    assert (s["aw_status"], s["aw_day"]) == ("could-not-measure", DAY)
    assert "canary-manifest" not in lab.written()
    assert lab.run("check") == 0 and lab.run("check", "--read") == 100
    lab.settings["audit"] = str(lab.audit)
    (lab.tmp / "manifest.yml").write_text(yaml.safe_dump(MANIFEST))
    assert lab.run("check", "--read") == 0 and lab.run("run") == 0
    assert len(lab.lines()) == 1


def test_a_manifest_that_is_no_yaml_is_named_without_a_line_of_it(lab, capsys):
    for broken in (b"grants: [canary-manifest\n  x: {", b"\xff\xfe canary-manifest"):
        (lab.tmp / "manifest.yml").write_bytes(broken)
        assert lab.run("run") == 100
        assert lab.lines("summary")[-1]["aw_text"].endswith("the grants are not readable YAML")
    assert "canary-manifest" not in lab.written() + "".join(capsys.readouterr())


def test_a_day_with_a_record_that_cannot_be_opened_is_judged_again(lab, monkeypatch):
    lab.refuse()
    lab.refuse(action="host.reset")
    real, shut = audit._read_file, sorted(lab.audit.iterdir())[1]

    def read(path):
        if path == shut:
            raise PermissionError(13, "Permission denied")
        return real(path)

    monkeypatch.setattr(audit, "_read_file", read)
    assert lab.run("run") == 1 and not lab.doc()["complete"]
    assert lab.lines("summary")[0]["aw_status"] == "damaged"
    monkeypatch.undo()
    assert lab.run("run") == 0 and lab.doc()["complete"]
    assert [f["aw_action"] for f in lab.lines()] == ["host.check", "host.reset"], "each told once"


@pytest.mark.parametrize("at", ["0001-01-01T00:00:00+05:00", "2026-03-02T10:00:00", "soon", 7])
def test_a_record_with_an_impossible_time_is_damaged_and_stops_nothing(lab, at):
    lab.refuse()
    lab.refuse(at=at)
    assert lab.run("run") == 1
    assert lab.doc()["damaged"]["records"][0]["why"] == "no readable time"
    assert len(lab.lines()) == 1


def test_a_record_dated_in_the_future_is_named(lab):
    lab.refuse(day="2026-03-09", at=f"{DAY}T10:00:00.000000Z")
    lab.refuse(day="2026-03-03", at="2026-03-03T00:10:00.000000Z")  # tonight: its turn comes
    assert lab.run("run") == 1
    assert [r["why"] for r in lab.doc()["damaged"]["records"]] == ["dated in the future"]


def test_a_run_that_fails_unexpectedly_says_so_in_the_findings_file(lab, monkeypatch, capsys):
    lab.refuse()
    monkeypatch.setattr(cli, "judge", lambda *a, **kw: 1 / 0)
    assert lab.run("run") == 100
    (s,) = lab.lines("summary")
    assert (s["aw_status"], s["aw_day"]) == ("could-not-measure", DAY)
    assert "ZeroDivisionError" in s["aw_text"]
    monkeypatch.undo()
    assert lab.run("run") == 0 and len(lab.lines()) == 1


def test_a_line_that_was_torn_does_not_swallow_the_next_one(lab):
    path = lab.tmp / "log" / "findings.json"
    path.write_text('{"aw_kind": "fin')
    lab.refuse()
    assert lab.run("run") == 0
    torn, *rows = path.read_text().splitlines()
    assert torn == '{"aw_kind": "fin'
    assert [json.loads(r)["aw_kind"] for r in rows] == ["finding", "summary"]


def test_days_beyond_the_look_back_are_named_once(lab):
    assert lab.run("run") == 0  # judges 2 March
    later = datetime(2026, 3, 10, 0, 20, tzinfo=UTC)
    assert lab.run("run", now=later) == 1  # a look-back of one day reaches 9 March
    said = [s["aw_text"] for s in lab.lines("summary") if s["aw_status"] == "could-not-measure"]
    assert len(said) == 1 and "2026-03-03 to 2026-03-08" in said[0]
    assert lab.run("run", now=later) == 0
    next_night = datetime(2026, 3, 11, 0, 20, tzinfo=UTC)
    assert lab.run("run", now=next_night) == 0


def test_a_persons_decision_that_was_refused_is_counted_and_is_no_finding(lab):
    lab.refuse("sso:sam-example", operation="approve")  # the agent's grant was withdrawn meanwhile
    assert lab.run("run") == 0
    assert lab.lines() == [] and lab.doc()["other_refusals"] == {"approve:not-granted": 1}


def test_a_dry_run_writes_nothing_and_show_reads_a_day_back(lab, capsys):
    lab.refuse()
    assert lab.run("run", "--dry-run") == 0
    assert [f["count"] for f in json.loads(capsys.readouterr().out)["findings"]] == [1]
    assert not (lab.tmp / "watch").exists() and lab.lines() == []
    assert lab.run("show") == 1
    lab.run("run")
    capsys.readouterr()
    assert lab.run("show") == 0
    assert "- low: profile:triage asked once for host.check" in capsys.readouterr().out
    assert lab.run("show", "--day", "2026-01-01") == 2


GOOD = {
    "audit": "/a",
    "grants": "/g",
    "state_dir": "/s",
    "findings_file": "/f",
    "exclude_accounts": [],
}
PURPOSE = {"name": "t", "caller": "profile:t", "action": "a.b", "why": "a test"}


@pytest.mark.parametrize(
    "change",
    [
        {"audit": "relative"},
        {"exclude_accounts": None},
        {"exclude_accounts": ["."]},
        {"lookback_days": 0},
        {"surprise": 1},
        {"expected": [{**PURPOSE, "why": " "}]},
        {"expected": [{**PURPOSE, "caller": "sso:someone"}]},
        {"expected": [PURPOSE, {**PURPOSE, "name": "u"}]},
        {"expected": [PURPOSE, {**PURPOSE, "action": "a.c"}]},
    ],
)
def test_settings_that_cannot_be_honoured_are_refused(change):
    settings_from({**GOOD, "expected": [PURPOSE]})
    with pytest.raises(SettingsError):
        settings_from({**GOOD, **change})


def test_the_exclusion_must_be_stated():
    with pytest.raises(SettingsError, match="exclude_accounts"):
        settings_from({k: v for k, v in GOOD.items() if k != "exclude_accounts"})


def test_the_watch_loads_nothing_that_pages_asks_the_broker_or_writes_to_the_lake():
    code = "import sys, homelabnext.agent_watch.cli; print('\\n'.join(sys.modules))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    loaded = {m for m in out.stdout.split() if m.startswith("homelabnext.")}
    assert "homelabnext.agent_watch.judge" in loaded
    for name in ("notify", "lake", "events", "broker"):
        assert not {m for m in loaded if m.startswith(f"homelabnext.{name}")}, name


def test_the_brokers_own_records_are_read(lab):
    """No invented record here: the real broker refuses, and its files are judged."""
    from homelabnext.broker.server import PeerMap, handle_request
    from homelabnext.broker.service import BrokerService

    base = lab.tmp / "broker"
    shutil.copytree(ROOT / "examples" / "broker", base)
    doc = yaml.safe_load((base / "manifest.yml").read_text())
    doc.update(dev_identity=False, callers=[{"uid": 4001, "profile": "profile:triage"}])
    doc["approval_relays"] = []
    (base / "manifest.yml").write_text(yaml.safe_dump(doc))
    clock = lambda: datetime(2026, 3, 2, 9, 30, tzinfo=UTC)  # noqa: E731
    svc = BrokerService.from_manifest(
        base / "manifest.yml", lab.tmp / "real", data_root=lab.tmp / "data", clock=clock
    )
    peers = PeerMap(svc.manifest)
    ask = json.dumps({"op": "call", "action": "made-up.action", "params": {"x": "canary-param"}})
    for uid in (4001, 4001, 4999):
        assert handle_request(svc, peers, uid, ask.encode())["ok"] is False
    lab.settings.update(audit=str(lab.tmp / "real"), grants=str(base / "manifest.yml"))
    assert lab.run("run") == 0
    assert [(f["aw_caller"], f["aw_action"], f["aw_count"]) for f in lab.lines()] == [
        ("uid:4999", "", "1"),
        ("profile:triage", "(unknown action)", "2"),
    ]
    assert "canary-param" not in lab.written()
