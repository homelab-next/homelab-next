# SPDX-License-Identifier: Apache-2.0
"""A rollout task's ``environment:`` in sudo's log line and the audit watch: the sidecar takes the
values out before any row is made (``become_env.py``).  Every host and value here is invented."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

MODULE_CODE = (
    Path(__file__).resolve().parents[2] / "modules" / "vector" / "roles" / "vector" / "files"
)
sys.path.insert(0, str(MODULE_CODE))

from hnx_modules.vector import become_env, sidecar

from homelabnext.logpipeline import RuntimeTable, SourceTable

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
MARK = "BECOME-SUCCESS-abcdefgh"
HEAD = "Dec 22 02:04:01 web-1 sudo[4242]:  deploy : "
COMMAND = HEAD + "PWD=/home/deploy ; USER=root ; COMMAND=/bin/sh -c "
SECRET = "Zq9invented"

#: (what stands between ``echo MARK ; `` and the program, the names in it)
FORMS = {
    "plain": (f"DB_PWD={SECRET} API='{SECRET} b' ", ["DB_PWD", "API"]),
    "embedded-quote": (f"""A='it'"'"'s {SECRET}' B='' """, ["A", "B"]),
    "json-value": (f"""SPEC='{{"k": "{SECRET} v"}}' """, ["SPEC"]),
}


def quoted_by_ansible(env: str) -> str:
    return f"'echo {MARK} ; " + env.replace("'", """'"'"'""") + "/usr/bin/python3'"


def quoted_by_sudo(env: str) -> str:
    return f"'echo {MARK} ; " + env.replace("\\", "\\\\").replace("'", "\\'") + "/usr/bin/python3'"


def unquoted(env: str) -> str:
    return f"echo {MARK} ; {env}/usr/bin/python3"


def clean(event, marked=None):
    return become_env.clean(event, marked or become_env.Marked(), NOW.timestamp())


@pytest.mark.parametrize("quoting", [quoted_by_ansible, quoted_by_sudo, unquoted])
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("escapes", [0, 1, 2])
def test_each_assignment_keeps_its_name_and_loses_its_value(quoting, form, escapes):
    env, names = FORMS[form]
    text = COMMAND + quoting(env)
    for _ in range(escapes):
        text = json.dumps({"message": text})
    out = clean({"full_log": text})["full_log"]
    assert SECRET not in out
    for name in names:
        assert f"{name}={become_env.HIDDEN}" in out
    assert "/usr/bin/python3" in out and "USER=root" in out and "PWD=/home/deploy" in out


def test_the_rest_of_the_command_is_exactly_as_it_was_and_twice_is_once():
    event = {"full_log": COMMAND + quoted_by_ansible(f"A='{SECRET} b' C=1 ")}
    out = clean(event)
    want = COMMAND + f"'echo {MARK} ; A=[hidden] C=[hidden] /usr/bin/python3'"
    assert out == {"full_log": want} and clean(out) == out


def test_every_string_at_any_depth_is_cleaned():
    line = f"echo {MARK} ; cd /srv && DB_PWD={SECRET} /tmp/script"
    event = {
        "full_log": line,
        "previous_output": line + "\n" + line,
        "data": {"command": line, "audit": {"execve": {"a2": line}}, "l": [[line]]},
        "n": 7,
    }
    out = clean(event)
    assert SECRET not in json.dumps(out) and out["n"] == 7
    assert out["data"]["command"] == f"echo {MARK} ; cd /srv && DB_PWD=[hidden] /tmp/script"


@pytest.mark.parametrize(
    "tail",
    [f"A='{SECRET} and", f"""A='"'"'x {SECRET}""", f"A=\\'x {SECRET}", f"A=' {SECRET}", "A="],
)
def test_a_value_cut_in_the_middle_takes_the_rest_of_the_string(tail):
    for head in ("'echo ", "echo "):
        out = clean({"full_log": COMMAND + head + f"{MARK} ; " + tail})["full_log"]
        assert SECRET not in out and out.endswith("A=[hidden]")


@pytest.mark.parametrize("case", [str.upper, str.lower])
def test_a_hex_run_with_the_marker_is_replaced_whole(case):
    run = case(f"/bin/sh\0-c\0echo {MARK} ; DB_PWD={SECRET} python3".encode().hex())
    out = clean({"full_log": f"type=PROCTITLE proctitle={run} x=1", "data": {"a7": run}})
    assert out["full_log"] == f"type=PROCTITLE proctitle={become_env.HIDDEN_HEX} x=1"
    assert out["data"]["a7"] == become_env.HIDDEN_HEX
    other = {"full_log": "a2=" + b"echo an ordinary command line".hex()}
    assert clean(other) == other


def more(text: str, pid: int = 4242, host: str = "web-1") -> dict:
    return {"full_log": f"Dec 22 02:04:01 {host} sudo[{pid}]:  deploy : (command continued) {text}"}


def test_the_continued_lines_of_a_marked_process_lose_their_text():
    marked = become_env.Marked()
    clean({"full_log": COMMAND + quoted_by_ansible("A=1 ")}, marked)
    out = clean(more(f"{SECRET} B={SECRET}' /usr/bin/python3"), marked)["full_log"]
    assert out.endswith("(command continued) [hidden]") and SECRET not in out
    # not another process, host, or the same process long after
    for other in (more("tail -n 5", pid=4243), more("tail -n 5", host="web-2")):
        assert clean(other, marked) == other
    later = NOW + timedelta(hours=1)
    assert become_env.clean(more("tail -n 5"), marked, later.timestamp()) == more("tail -n 5")


def test_a_continued_line_of_another_process_loses_only_secret_looking_values():
    text = (
        f"DB_PWD={SECRET} X_PW='{SECRET} b' HNX_APIPW={SECRET} HNX_KEY={SECRET} "
        f"""HNX_SPEC=\\'{{"k": "{SECRET}"}}\\' HNX_LOGINS='"'"'{SECRET}'"'"' API_TOKEN={SECRET} """
        "PWD=/home/deploy LIMIT=5 primary_key: id rsync -a /a /b"
    )
    out = clean(more(text))["full_log"]
    assert SECRET not in out
    assert out.endswith("PWD=/home/deploy LIMIT=5 primary_key: id rsync -a /a /b")
    assert "HNX_LOGINS=[hidden]" in out


def test_a_line_that_marks_later_in_the_same_event_counts():
    event = {
        "previous_output": more(SECRET)["full_log"],
        "full_log": COMMAND + quoted_by_ansible("A=1 "),
    }
    assert SECRET not in json.dumps(clean(event))


def test_the_table_of_processes_is_bounded():
    marked = become_env.Marked(size=3)
    for pid in range(10):
        marked.add(("h", str(pid), "u"), 0.0)
    assert [marked.has(("h", str(p), "u"), 1.0) for p in (6, 7, 9)] == [False, True, True]


def test_an_event_without_the_phrases_is_the_same_object():
    event = {"full_log": "sshd: Accepted publickey for deploy", "data": {"x": ["DB_PWD=1"]}}
    assert clean(event) is event


# ---------------------------------------------------------------- through the sidecar
ROUTES = {
    "vector/siem-archives": {"kind": "siem", "observe": "agent"},
    "vector/syslog-udp": {"kind": "syslog", "observe": "peer"},
    "vector/sensor-stream": {"kind": "sensor", "observe": "recorded"},
}


def rows(envelope, counters=None, marked=None, now=NOW) -> list[dict]:
    cfg = sidecar.load_config({"schema": sidecar.CONFIG_SCHEMA, "routes": ROUTES})
    out = sidecar.handle_line(
        json.dumps(envelope), cfg, RuntimeTable(), SourceTable(), now, counters, marked
    )
    return [json.loads(line) for line in out]


def alert(full_log: str, **data) -> dict:
    return {
        "timestamp": "2026-11-22T11:00:00.000+0000",
        "agent": {"id": "007", "name": "web-1", "ip": "192.0.2.7"},
        "rule": {"id": "5402", "level": 3, "description": "Successful sudo"},
        "full_log": full_log,
        "data": data,
    }


def envelopes() -> list[dict]:
    line = COMMAND + quoted_by_sudo(f"DB_PWD={SECRET} ")
    execve = {"audit": {"execve": {"a0": "sh", "a1": f"echo {MARK} ; T={SECRET} x"}, "exe": "/s"}}
    return [
        {"route": "vector/siem-archives", "line": json.dumps(alert(line))},
        {"route": "vector/siem-archives", "line": json.dumps(alert("x", **execve))},
        {"route": "vector/syslog-udp", "line": line, "peer": "192.0.2.7"},
        {"route": "vector/sensor-stream", "event": {"note": line}},
        {"route": "vector/sensor-stream", "line": line},  # not JSON: archived unparsed
    ]


@pytest.mark.parametrize("n", range(5))
def test_no_row_of_any_source_holds_a_value(n):
    out = rows(envelopes()[n])
    assert out and SECRET not in json.dumps(out) and "[hidden]" in json.dumps(out)


def test_the_row_ids_are_those_of_the_cleaned_event_and_a_replay_gives_them_again():
    first, second = (rows(envelopes()[0]) for _ in range(2))
    assert [r["row"]["uid"] for r in first] == [r["row"]["uid"] for r in second]
    other = json.loads(envelopes()[0]["line"].replace(SECRET, "another"))
    assert rows({"route": "vector/siem-archives", "event": other}) == first


def test_the_sidecar_remembers_a_process_from_line_to_line():
    marked = become_env.Marked()
    rows(envelopes()[2], marked=marked)
    env = {"route": "vector/syslog-udp", "line": more(SECRET)["full_log"], "peer": "192.0.2.7"}
    assert SECRET not in json.dumps(rows(env, marked=marked))


def test_an_event_that_cannot_be_cleaned_is_withheld_counted_and_still_a_row(monkeypatch, capsys):
    def broken(*args):
        raise RecursionError(SECRET)

    monkeypatch.setattr(become_env, "clean", broken)
    counters = sidecar.Counters()
    env = {"route": "vector/siem-archives", "event": alert(SECRET, note=SECRET)}
    env["event"]["labels"] = {"hnx_tlp": "green"}
    out = rows(env, counters)
    text = json.dumps(out) + capsys.readouterr().err
    assert SECRET not in text and "RecursionError" in text
    raw = out[0]["row"]
    assert raw["full_log"] == "[hidden: this event could not be cleaned]"
    assert raw["agent_name"] == "web-1" and raw["rule_id"] == "5402"
    assert raw["labels"]["hnx_tlp"] == "red"
    assert counters["vector/siem-archives"]["hide_failed"] == 1
