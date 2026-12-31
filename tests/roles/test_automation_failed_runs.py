# SPDX-License-Identifier: Apache-2.0
"""The automation module's failed-run feed: which runs become audit events, what they carry, where
the next pass starts, and what the role installs."""

import importlib.util
import io
import json
import os
import sys
import urllib.error
import urllib.parse
from datetime import UTC, datetime

import pytest
import yaml
from rolerun import run_role
from test_automation_role import (
    DEFAULTS,
    GROUP,
    GUEST,
    ID,
    ROLE,
    ROLE_DIR,
    SECRET_VALUES,
    SECRETS,
    _fake,
    _render,
    pv,
    ref,
    v,
)

from homelabnext.agent_audit.rows import row_from_event
from homelabnext.registry.model import secret_env_name

PROGRAM = next((ROLE_DIR / "files").glob("*failed_runs.py"))
_spec = importlib.util.spec_from_file_location("failed_runs_feed", PROGRAM)
feed = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(feed)
NOW = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
TOKEN = "ghp_" + "Ab1" * 12
ENV = {"HNX_SECRET_T_ENGINE": "engine-key-value", "HNX_SECRET_T_INGEST": "ingest-key-value"}


def encode(value):
    return urllib.parse.quote(json.dumps(value), safe="")


def ex(eid, status="succeeded", *, action="pack.flow", parent=None, result=None, at=0,
       rule=None, task=None, params=None):  # fmt: skip
    doc = {
        "id": eid,
        "status": status,
        "action": {"ref": action},
        "start_timestamp": f"2026-01-10T11:00:{at:02d}.000000Z",
        "end_timestamp": f"2026-01-10T11:01:{at:02d}.000000Z",
        "context": {"user": "someone"},
        "parameters": params or {},
        "result": result or {},
    }
    if parent:
        doc["parent"] = parent
    if task:
        doc["context"]["orquesta"] = {"task_name": task}
    if rule:
        doc["rule"] = {"ref": rule}
    return doc


def step(eid, parent, outcome, reason, at=1):
    state = encode({"calls": [{"result": outcome, "reason": reason}], "steps": {}})
    return ex(eid, action=feed.STEP_ACTION, parent=parent, task="submit", at=at,
              result={"result": {"result": outcome, "state": state, "skipped": False}})  # fmt: skip


def events(*docs, **kw):
    return feed.events_of(docs, host="guest", **kw)


def test_successful_runs_and_quiet_admissions_make_nothing():
    admit = ex("a2", action=feed.ADMIT_ACTION, parent="a1",
               result={"result": {"admitted": False, "reason": "coalesced"}})  # fmt: skip
    assert events(ex("a1"), admit, step("a3", "a1", "shadow", "shadow-mode")) == []


@pytest.mark.parametrize("status", ["failed", "timeout", "abandoned"])
def test_a_bad_run_names_its_step_and_reason(status):
    top = ex("b1", status, rule="pack.on_x", params={"event": "e", "n": 1},
             result={"errors": [{"message": "Execution failed", "task_id": "admit"}]})  # fmt: skip
    child = ex("b2", "failed", parent="b1", task="admit", at=1,
               result={"stderr": "Traceback\nImportError: no module"})  # fmt: skip
    [event] = events(top, child)
    assert event["event_id"] == feed.UID + "b1" and event["correlation_id"] == "b1"
    assert event["actor"] == {"type": "rule", "id": "pack.on_x"}
    assert event["action"]["outcome"] == status
    block = event[feed.SOURCE]
    assert block["failed_step"] == "admit" and block["failed_step_run"] == "b2"
    assert block["reason"].endswith("ImportError: no module")
    assert block["parameter_names"] == ["event", "n"] and "parameters" not in block


def test_a_refused_step_is_a_row_of_its_run_unless_the_reason_is_by_design():
    docs = (ex("c1"), step("c2", "c1", "denied", "not-allowed"))
    [event] = events(*docs)
    assert event["action"]["outcome"] == "denied"
    assert event[feed.SOURCE]["reason"] == "not-allowed"
    assert event[feed.SOURCE]["failed_step"] == "submit"
    assert event["actor"] == {"type": "user", "id": "someone"}
    assert events(*docs, ignore=["not-allowed"]) == []


def test_an_invalid_event_is_a_refusal():
    admit = ex("d2", action=feed.ADMIT_ACTION, parent="d1",
               result={"result": {"admitted": False, "reason": "invalid-event",
                                  "problems": ["not encoded"]}})  # fmt: skip
    [event] = events(ex("d1"), admit)
    assert "not encoded" in event[feed.SOURCE]["reason"]


def test_an_unfinished_run_waits_and_a_child_without_its_run_is_left():
    assert events(ex("e1", "running"), ex("e2", "failed", parent="e1")) == []
    assert events(ex("e3", "failed", parent="gone")) == []


def test_the_reason_is_screened_before_it_is_cut_and_the_ids_are_not():
    text = "x" * 495 + f" token={TOKEN}"
    rid = "65f0a1b2c3d4e5f6a7b8c9d0"
    [event] = events(ex(rid, "failed", result={"error": text}, params={"password": "hunter22"}))
    assert TOKEN[:8] not in json.dumps(event) and "hunter22" not in json.dumps(event)
    assert len(event[feed.SOURCE]["reason"]) <= feed.REASON_MAX
    assert event[feed.SOURCE]["run"] == rid and "REDACTED" not in event[feed.SOURCE]["run"]
    assert "REDACTED" not in event[feed.SOURCE]["parameters_hash"]
    row = row_from_event(event, tlp="amber")
    assert row["uid"] == feed.UID + rid and row["source_app"] == feed.SOURCE
    assert "attack_technique_id" not in row_from_event(
        events(ex("f1", "failed", action="pack.bash"))[0], tlp="amber"
    )


class Answer(io.BytesIO):
    def __init__(self, body=b"", status=200):
        super().__init__(body)
        self.status = status


class Both:
    """The engine's listing and the receiver."""

    def __init__(self, executions, answer=202, engine=200):
        self.executions, self.answer, self.engine = executions, answer, engine
        self.posted, self.queries = [], []

    def open(self, req, timeout):
        if req.get_method() == "GET":
            assert req.get_header(feed.KEY_HEADER.capitalize()) == "engine-key-value"
            self.queries.append(dict(urllib.parse.parse_qsl(req.full_url.split("?")[1])))
            if self.engine != 200:
                raise urllib.error.HTTPError(req.full_url, self.engine, "no", {}, io.BytesIO())
            offset = int(self.queries[-1]["offset"])
            return Answer(json.dumps(self.executions[offset : offset + feed.PAGE]).encode())
        if self.answer != 202:
            raise urllib.error.HTTPError(req.full_url, self.answer, "no", {}, io.BytesIO())
        assert req.get_header("X-api-key") == "ingest-key-value"
        self.posted.append(json.loads(req.data))
        return Answer(status=202)


def once(tmp_path, peer, said):
    feed.run(url="https://engine.example.com", key="secret:t/engine",
             ingest_url="https://audit.example.com/api/v1/audit/ingest",
             ingest_key="secret:t/ingest", state_file=tmp_path / "state.json", env=ENV,
             opener=peer, now=NOW, say=said.append, host="guest")  # fmt: skip
    return json.loads((tmp_path / "state.json").read_text())


def test_the_first_pass_reads_the_window_and_a_second_one_sends_nothing_again(tmp_path):
    many = [ex(f"ok{n}") for n in range(feed.PAGE)] + [ex("bad", "failed", at=59)]
    peer, said = Both(many), []
    state = once(tmp_path, peer, said)
    assert peer.queries[0]["timestamp_gt"].startswith("2025-12-11T12:00:00")
    assert [q["offset"] for q in peer.queries] == ["0", str(feed.PAGE)]
    assert [e["event_id"] for e in peer.posted] == [feed.UID + "bad"]
    assert state["since"].startswith("2026-01-10T11:00:00")
    once(tmp_path, peer, said)
    assert len(peer.posted) == 1 and said[-1] == "sent 0"


def test_no_failed_run_is_a_normal_result(tmp_path):
    peer, said = Both([ex("ok")]), []
    once(tmp_path, peer, said)
    assert "1 run(s)" in said[0] and "0 failed or refused" in said[0] and peer.posted == []


def test_an_unfinished_run_holds_the_next_start_back(tmp_path):
    slow = dict(ex("slow", "running"), start_timestamp="2026-01-09T06:00:00.000000Z")
    assert once(tmp_path, Both([slow]), [])["since"].startswith("2026-01-09T05:00:00")


def test_an_engine_that_cannot_be_read_fails(tmp_path):
    with pytest.raises(feed.FeedError, match="HTTP 401"):
        once(tmp_path, Both([], engine=401), [])
    assert not (tmp_path / "state.json").exists()


def test_a_receiver_away_is_tolerated_a_few_passes_and_the_start_is_kept(tmp_path):
    peer = Both([ex("bad", "failed")], answer=503)
    for _ in range(feed.TOLERATED):
        state = once(tmp_path, peer, [])
    assert state["since"].startswith("2025-12-11") and state["sent"] == {}
    with pytest.raises(feed.FeedError, match="not been reached"):
        once(tmp_path, peer, [])


def test_a_receiver_that_refuses_fails(tmp_path):
    with pytest.raises(feed.FeedError, match="HTTP 401"):
        once(tmp_path, Both([ex("bad", "failed")], answer=401), [])


# ----------------------------------------------------------------------------- the role

INGEST = "secret:audit/ingest-key"
URL = "https://audit.example.com/api/v1/audit/ingest"


def _feed(tmp_path, **kw) -> dict:
    (tmp_path / "units").mkdir(exist_ok=True)
    values = {
        v("failed_runs_enabled"): True,
        v("failed_runs_python"): sys.executable,
        v("failed_runs_ingest_url"): URL,
        v("failed_runs_ingest_ref"): INGEST,
        v("failed_runs_script"): str(tmp_path / "libexec" / "feed"),
        v("failed_runs_conf_dir"): str(tmp_path / "feed"),
        v("unit_dir"): str(tmp_path / "units"),
        v("last_run_dir"): str(tmp_path / "last-run"),
        v("last_run_group"): GROUP,
        v("last_run_writer"): str(tmp_path / "libexec" / "hnx-last-run"),
        **kw,
    }
    return pv(tmp_path, **values)


def test_the_role_installs_the_program_the_timer_and_owner_only_keys(tmp_path):
    assert DEFAULTS[v("failed_runs_enabled")] is False
    env = {**SECRETS, secret_env_name(INGEST): _fake("ingest")}
    r = run_role(tmp_path, ROLE, "failed_runs", _feed(tmp_path), env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "libexec" / "feed").read_bytes() == PROGRAM.read_bytes()
    keys = tmp_path / "feed" / "secrets.env"
    assert keys.stat().st_mode & 0o777 == 0o600 and _fake("ingest") in keys.read_text()
    assert SECRET_VALUES["status-token"] in keys.read_text() and _fake("ingest") not in r.stdout
    assert len(list((tmp_path / "units").iterdir())) == 2


def _systemctl(tmp_path, state: str, start: int = 0) -> dict:
    """PATH with a systemctl that logs its calls, says ``state`` and ends a start with ``start``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cli = bin_dir / "systemctl"
    cli.write_text(
        f"""#!/bin/sh
echo "$*" >> {tmp_path}/calls
case "$1" in
  is-failed) echo {state} ;;
  start) exit {start} ;;
  show) printf 'LoadState=loaded\\nActiveState=active\\nUnitFileState=enabled\\nResult=exit-code\\n' ;;
esac
"""
    )
    cli.chmod(0o755)
    return {"PATH": f"{bin_dir}:{os.environ['PATH']}"}


@pytest.mark.parametrize("state, start, code, starts", [
    ("inactive", 0, 0, 1),  # nothing failed: the second install starts nothing
    ("failed", 0, 0, 2),  # a pass fell into this role's restart of the stack: repeated
    ("failed", 1, 2, 1),  # and it fails again: the install says so
])  # fmt: skip
def test_an_install_repeats_a_failed_pass(tmp_path, state, start, code, starts):
    env = {
        **SECRETS,
        secret_env_name(INGEST): _fake("ingest"),
        **_systemctl(tmp_path, state, start),
    }
    given = _feed(tmp_path, **{v("start"): True})
    r = run_role(tmp_path, ROLE, "failed_runs", given, env=env)
    assert r.returncode == code, r.stdout + r.stderr
    if code == 0:  # the first install starts the new unit once, the second only a failed one
        r = run_role(tmp_path, ROLE, "failed_runs", given, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert (
        sum(c.startswith("start ") and c.endswith("failed-runs.service") for c in calls) == starts
    )


def test_the_role_refuses_a_receiver_without_tls(tmp_path):
    plain = _feed(tmp_path, **{v("failed_runs_ingest_url"): URL.replace("https", "http")})
    r = run_role(tmp_path, ROLE, "failed_runs", plain, env=SECRETS)
    assert r.returncode != 0 and not (tmp_path / "feed").exists()


@pytest.mark.static
def test_the_unit_reads_with_the_status_key_and_carries_no_secret():
    values = {
        v("failed_runs_conf_dir"): "/etc/feed", v("last_run_writer"): "/w", v("last_run_dir"): "/r",
        v("last_run_group"): "root", v("failed_runs_oncalendar"): "hourly", v("bind"): GUEST,
        v("port"): 9101, v("status_key_ref"): ref("status-token"), v("failed_runs_ingest_url"): URL,
        v("failed_runs_ingest_ref"): INGEST, v("failed_runs_days"): 30,
        v("failed_runs_ignore_reasons"): ["by-design"],
    }  # fmt: skip
    service, timer = (next((ROLE_DIR / "templates").glob(f"*failed-runs.{k}.j2")).name
                      for k in ("service", "timer"))  # fmt: skip
    unit = _render(service, **values)
    for must in ("DynamicUser=yes", "EnvironmentFile=/etc/feed/secrets.env", "--ignore-reason by-design",
                 f"--key-secret {ref('status-token')}", f"--job timer:{ID}/"):  # fmt: skip
        assert must in unit, must
    assert not any(value.strip() in unit for value in SECRET_VALUES.values())
    command = unit[unit.index("ExecStart=") : unit.index("ExecStopPost=")]
    lines = [x for x in command.splitlines() if x]  # ansible trims the template tags' own lines
    assert all(x.endswith("\\") for x in lines[:-1])  # one command, every line joined
    assert "OnCalendar=hourly" in _render(timer, **values)
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    assert any(t.get("ansible.builtin.include_tasks") == "failed_runs.yml" for t in tasks)
