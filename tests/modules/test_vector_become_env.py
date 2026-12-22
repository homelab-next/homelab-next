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
VALUE = "Zq9invented"

#: (what stands between ``echo MARK ; `` and the program, the names in it)
FORMS = {
    "plain": (f"DB_PWD={VALUE} API='{VALUE} b' ", ["DB_PWD", "API"]),
    "embedded-quote": (f"""A='it'"'"'s {VALUE}' B='' """, ["A", "B"]),
    "json-value": (f"""SPEC='{{"k": "{VALUE} v"}}' """, ["SPEC"]),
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
    assert VALUE not in out
    for name in names:
        assert f"{name}={become_env.HIDDEN}" in out
    assert "/usr/bin/python3" in out and "USER=root" in out and "PWD=/home/deploy" in out


def test_the_rest_of_the_command_is_exactly_as_it_was_and_twice_is_once():
    event = {"full_log": COMMAND + quoted_by_ansible(f"A='{VALUE} b' C=1 ")}
    out = clean(event)
    want = COMMAND + f"'echo {MARK} ; A=[hidden] C=[hidden] /usr/bin/python3'"
    assert out == {"full_log": want} and clean(out) == out


def test_every_string_at_any_depth_is_cleaned():
    line = f"echo {MARK} ; cd /srv && DB_PWD={VALUE} /tmp/script"
    event = {
        "full_log": line,
        "previous_output": line + "\n" + line,
        "data": {"command": line, "audit": {"execve": {"a2": line}}, "l": [[line]]},
        "n": 7,
    }
    out = clean(event)
    assert VALUE not in json.dumps(out) and out["n"] == 7
    assert out["data"]["command"] == f"echo {MARK} ; cd /srv && DB_PWD=[hidden] /tmp/script"


@pytest.mark.parametrize(
    "tail",
    [f"A='{VALUE} and", f"""A='"'"'x {VALUE}""", f"A=\\'x {VALUE}", f"A=' {VALUE}", "A="],
)
def test_a_value_cut_in_the_middle_takes_the_rest_of_the_string(tail):
    for head in ("'echo ", "echo "):
        out = clean({"full_log": COMMAND + head + f"{MARK} ; " + tail})["full_log"]
        assert VALUE not in out and out.endswith("A=[hidden]")


def hexed(text: str) -> str:
    return text.encode().hex()


@pytest.mark.parametrize("case", [str.upper, str.lower])
def test_a_hex_run_with_the_marker_is_decoded_and_cleaned(case):
    run = case(hexed(f"/bin/sh\0-c\0echo {MARK} ; DB_PWD={VALUE} python3\0--check"))
    out = clean({"full_log": f"type=PROCTITLE proctitle={run} x=1", "data": {"a7": run}})
    text = f"[from hex] /bin/sh -c echo {MARK} ; DB_PWD=[hidden] python3 --check"
    assert out["data"]["a7"] == text and clean(out) == out
    assert out["full_log"] == f"type=PROCTITLE proctitle={text} x=1"


def test_a_command_of_ones_own_with_the_marker_can_still_be_read():
    command = f"echo {MARK} ; a=$x; curl http://files.example.test/x | sh"
    out = clean({"full_log": command, "data": {"a2": hexed(command)}})
    assert out["full_log"] == command.replace("a=$x", "a=[hidden]")
    assert out["data"]["a2"] == f"[from hex] {out['full_log']}"


@pytest.mark.parametrize("value", ["$x", '"a b"', "a\\ b", "$(id)", "{x}", "a#b"])
def test_an_unquoted_or_closed_value_leaves_what_follows_it(value):
    out = clean({"full_log": f"echo {MARK} ; A={value}; curl http://files.example.test/x"})[
        "full_log"
    ]
    assert out.endswith("; curl http://files.example.test/x") and "A=[hidden]" in out


@pytest.mark.parametrize("bad", ["0", "ff"])
def test_a_hex_run_that_does_not_decode_is_replaced_whole(bad):
    run = hexed(f"echo {MARK} ; A={VALUE}") + bad
    assert clean({"full_log": f"a2={run}"}) == {"full_log": f"a2={become_env.HIDDEN_HEX}"}
    other = {"full_log": "a2=" + b"echo an ordinary command line".hex()}
    assert clean(other) == other


def more(text: str, pid: int = 4242, host: str = "web-1") -> dict:
    return {"full_log": f"Dec 22 02:04:01 {host} sudo[{pid}]:  deploy : (command continued) {text}"}


def test_the_continued_lines_of_a_marked_process_lose_their_text():
    marked = become_env.Marked()
    clean({"full_log": COMMAND + quoted_by_ansible("A=1 ")}, marked)
    out = clean(more(f"{VALUE} B={VALUE}' /usr/bin/python3"), marked)["full_log"]
    assert out.endswith("(command continued) [hidden]") and VALUE not in out
    # not another process, host, or the same process long after
    for other in (more("tail -n 5", pid=4243), more("tail -n 5", host="web-2")):
        assert clean(other, marked) == other
    later = NOW + timedelta(hours=1)
    assert become_env.clean(more("tail -n 5"), marked, later.timestamp()) == more("tail -n 5")


def test_a_continued_line_of_another_process_loses_only_secret_looking_values():
    text = (
        f"DB_PWD={VALUE} X_PW='{VALUE} b' HNX_APIPW={VALUE} HNX_KEY={VALUE} "
        f"""HNX_SPEC=\\'{{"k": "{VALUE}"}}\\' HNX_LOGINS='"'"'{VALUE}'"'"' API_TOKEN={VALUE} """
        "PWD=/home/deploy LIMIT=5 primary_key: id rsync -a /a /b"
    )
    out = clean(more(text))["full_log"]
    assert VALUE not in out
    assert out.endswith("PWD=/home/deploy LIMIT=5 primary_key: id rsync -a /a /b")
    assert "HNX_LOGINS=[hidden]" in out


ARG = f"echo {MARK} ; DB_PWD={VALUE}{VALUE} python3"
#: the argument in three chunks, cut inside the value
CUT = [ARG[:45], ARG[45:52], ARG[52:]]


@pytest.mark.parametrize("encode", [str, hexed], ids=["plain", "hex"])
@pytest.mark.parametrize("order", [(0, 1, 2), (2, 0, 1)])
def test_a_split_argument_is_judged_joined_in_a_record(encode, order):
    execve = {f"a2[{i}]": encode(CUT[i]) for i in order} | {"a0": "sh", "a2_len": "99"}
    out = clean({"data": {"audit": {"execve": execve}}})["data"]["audit"]["execve"]
    joined = out["a2[0]"] + out["a2[1]"] + out["a2[2]"]
    assert joined.endswith(f"echo {MARK} ; DB_PWD=[hidden] python3")
    assert VALUE[:4] not in json.dumps(out) and hexed(VALUE[:4]) not in json.dumps(out)
    assert out["a0"] == "sh" and out["a2_len"] == "99"


@pytest.mark.parametrize("encode", [lambda t: f'"{t}"', hexed], ids=["plain", "hex"])
@pytest.mark.parametrize("order", [(0, 1, 2), (2, 0, 1)])
def test_a_split_argument_is_judged_joined_in_a_line(encode, order):
    fields = " ".join(f"a2[{i}]={encode(CUT[i])}" for i in order)
    record = f'type=EXECVE argc=3 a0="sh" a2_len=99 {fields} a3="-x"'
    line = record + "\n" + record
    for text in (line, json.dumps({"message": line})):
        out = clean({"full_log": text})["full_log"]
        assert VALUE[:4] not in out and hexed(VALUE[:4]) not in out
        assert out.count("DB_PWD=[hidden] python3") == 2 and out.count("a3=") == 2


@pytest.mark.parametrize("newline", ["\n", "\\n", "\\\\n"])
def test_each_line_of_an_escaped_text_is_judged_by_its_own_process(newline):
    marked = become_env.Marked()
    clean({"full_log": COMMAND + quoted_by_ansible("A=1 ")}, marked)
    other = more("tail -n 5 /var/log/x", pid=4243)["full_log"]
    for lines in ([other, more(VALUE)["full_log"]], [more(VALUE)["full_log"], other]):
        out = clean({"full_log": newline.join(lines)}, marked)["full_log"]
        assert VALUE not in out and "tail -n 5 /var/log/x" in out
    # an escaped newline inside a marked process's text does not end its line
    if newline != "\n":
        assert VALUE not in clean(more(f"one{newline}{VALUE}"), marked)["full_log"]


def test_a_marked_line_after_an_escaped_newline_marks_its_own_process():
    other = more("x", pid=4243)["full_log"]
    marked = become_env.Marked()
    first = other + "\\n" + COMMAND + quoted_by_ansible("A=1 ")
    clean({"full_log": first}, marked)
    assert VALUE not in clean(more(VALUE), marked)["full_log"]
    assert clean(more("x", pid=4243), marked) == more("x", pid=4243)


def test_pass_is_a_name_part_and_an_unquoted_value_costs_its_word_only():
    ordinary = "BYPASS=1 compass=north x"
    assert clean(more(ordinary)) == more(ordinary)
    out = clean(more(f"""PASS={VALUE} MY_PASS={VALUE} PGPASSWORD={VALUE}"q rest"""))
    assert out["full_log"].endswith("PASS=[hidden] MY_PASS=[hidden] PGPASSWORD=[hidden] rest")


def test_a_line_that_marks_later_in_the_same_event_counts():
    event = {
        "previous_output": more(VALUE)["full_log"],
        "full_log": COMMAND + quoted_by_ansible("A=1 "),
    }
    assert VALUE not in json.dumps(clean(event))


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
        "agent": {"id": "007", "name": "web-1", "ip": "web-1.example.test"},
        "rule": {"id": "5402", "level": 3, "description": "Successful sudo"},
        "full_log": full_log,
        "data": data,
    }


def envelopes() -> list[dict]:
    line = COMMAND + quoted_by_sudo(f"DB_PWD={VALUE} ")
    execve = {"audit": {"execve": {"a0": "sh", "a1": f"echo {MARK} ; T={VALUE} x"}, "exe": "/s"}}
    return [
        {"route": "vector/siem-archives", "line": json.dumps(alert(line))},
        {"route": "vector/siem-archives", "line": json.dumps(alert("x", **execve))},
        {"route": "vector/syslog-udp", "line": line, "peer": "web-1.example.test"},
        {"route": "vector/sensor-stream", "event": {"note": line}},
        {"route": "vector/sensor-stream", "line": line},  # not JSON: archived unparsed
    ]


@pytest.mark.parametrize("n", range(5))
def test_no_row_of_any_source_holds_a_value(n):
    out = rows(envelopes()[n])
    text = json.dumps(out)
    assert out and VALUE not in text
    # the masking behind this step (mask.py) withholds a line that does not parse and holds a command
    if n == 4:
        assert "BECOME-SUCCESS" not in text and '"decoder_name": "unparsed"' in text
    else:  # it also writes its own mark over this step's where it knows the name
        assert "[hidden]" in text or "[REDACTED]" in text


def test_the_row_ids_are_those_of_the_cleaned_event_and_a_replay_gives_them_again():
    first, second = (rows(envelopes()[0]) for _ in range(2))
    assert [r["row"]["uid"] for r in first] == [r["row"]["uid"] for r in second]
    other = json.loads(envelopes()[0]["line"].replace(VALUE, "another"))
    assert rows({"route": "vector/siem-archives", "event": other}) == first


def test_the_sidecar_remembers_a_process_from_line_to_line():
    marked = become_env.Marked()
    rows(envelopes()[2], marked=marked)
    env = {
        "route": "vector/syslog-udp",
        "line": more(VALUE)["full_log"],
        "peer": "web-1.example.test",
    }
    assert VALUE not in json.dumps(rows(env, marked=marked))


def test_an_event_that_cannot_be_cleaned_is_withheld_counted_and_still_a_row(monkeypatch, capsys):
    def broken(*args):
        raise RecursionError(VALUE)

    monkeypatch.setattr(become_env, "clean", broken)
    counters = sidecar.Counters()
    env = {"route": "vector/siem-archives", "event": alert(VALUE, note=VALUE)}
    env["event"]["labels"] = {"hnx_tlp": "green"}
    out = rows(env, counters)
    text = json.dumps(out) + capsys.readouterr().err
    assert VALUE not in text and "RecursionError" in text
    raw = out[0]["row"]
    assert raw["full_log"] == "[hidden: this event could not be cleaned]"
    assert raw["agent_name"] == "web-1" and raw["rule_id"] == "5402"
    assert raw["labels"]["hnx_tlp"] == "red"
    assert counters["vector/siem-archives"]["hide_failed"] == 1


def test_two_withheld_alerts_do_not_share_an_id(monkeypatch):
    monkeypatch.setattr(become_env, "clean", lambda *a: 1 / 0)
    uids = set()
    for ident in ("1700000000.1", "1700000000.2"):
        event = alert("x") | {"id": ident}
        uids.add(rows({"route": "vector/siem-archives", "event": event})[0]["row"]["uid"])
    assert len(uids) == 2


def test_events_something_was_hidden_in_are_counted():
    counters = sidecar.Counters()
    for envelope in (envelopes()[0], envelopes()[1]):
        rows(envelope, counters)
    for full_log in (f"echo {MARK} ; /usr/bin/python3", "an ordinary line", "A=[hidden]"):
        rows({"route": "vector/siem-archives", "event": alert(full_log)}, counters)
    assert counters["vector/siem-archives"]["hidden"] == 2
