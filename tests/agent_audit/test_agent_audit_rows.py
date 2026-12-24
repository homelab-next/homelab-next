# SPDX-License-Identifier: Apache-2.0
"""The flat row of one agent audit event (synthetic events only)."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime

import pytest

from homelabnext.agent_audit.rows import RAW_MAX, canonical_json, row_from_event
from homelabnext.made_id import MADE_ID

NOW = datetime(2026, 12, 1, 8, 30, tzinfo=UTC)


def event(**more) -> dict:
    ev = {
        "schema_version": 1,
        "event_id": "ev-0001",
        "session_id": "sess-1",
        "correlation_id": "corr-1",
        "timestamp_utc": "2026-12-01T07:15:30.250000+00:00",
        "host_id": "host-a.example.test",
        "source": {"tier": "A", "app": "claude", "adapter": "hook"},
        "actor": {"type": "agent", "id": "agent-1", "role": "builder"},
        "action": {"type": "tool_call", "outcome": "success", "reason": ""},
        "model": {"id": "model-x", "provider": "provider-y"},
        "tool": {"name": "Bash", "qualified": "Bash", "command": "ls -la"},
        "mcp": {"server_id": "srv-1"},
        "tool_policy": {
            "rule_id": "rule-9",
            "action": "allow",
            "mode": "enforce",
            "blocked": False,
        },
    }
    ev.update(more)
    return ev


def test_the_row_holds_the_flat_columns_the_tag_and_the_event():
    row = row_from_event(event(), "amber", now=NOW)
    assert row == {
        "uid": "ev-0001",
        "time": "2026-12-01T07:15:30.250000Z",
        "tlp": "amber",
        "session_id": "sess-1",
        "correlation_id": "corr-1",
        "source_app": "claude",
        "host_id": "host-a.example.test",
        "actor_type": "agent",
        "actor_id": "agent-1",
        "action_type": "tool_call",
        "action_outcome": "success",
        "tool_name": "Bash",
        "tool_qualified": "Bash",
        "mcp_server": "srv-1",
        "model_id": "model-x",
        "attack_tactic_id": "TA0002",
        "attack_tactic": "Execution",
        "attack_technique_id": "T1059.004",
        "attack_technique": "Unix Shell",
        "policy_rule_id": "rule-9",
        "policy_action": "allow",
        "policy_blocked": False,
        "raw_data": canonical_json(event()),
    }
    assert json.loads(row["raw_data"]) == event()


def test_a_missing_event_id_gives_the_hash_of_the_canonical_json():
    ev = event()
    del ev["event_id"]
    row = row_from_event(ev, "amber", now=NOW)
    assert row["uid"] == hashlib.sha256(canonical_json(ev).encode()).hexdigest()
    # the same event, its keys in another order, is the same row
    shuffled = dict(reversed(list(ev.items())))
    assert row_from_event(shuffled, "amber", now=NOW)["uid"] == row["uid"]
    other = {**ev, "session_id": "sess-2"}
    assert row_from_event(other, "amber", now=NOW)["uid"] != row["uid"]


def test_an_event_id_given_as_none_is_the_hash():
    for absent in ("", None):
        row = row_from_event(event(event_id=absent), "amber", now=NOW)
        assert len(row["uid"]) == 64


@pytest.mark.parametrize(
    "bad",
    ["   ", " ev-1", "ev-1\n", "ev\x00", "ev\x7f", "ev\x85", "ev\ud800", "x" * 129, 42, 0, [],
     "x-" + "a" * 40],
)  # fmt: skip
def test_a_malformed_event_id_keeps_the_row_under_a_made_id_and_says_so(bad, caplog):
    row = row_from_event(event(event_id=bad), "amber", now=NOW)
    assert MADE_ID.fullmatch(row["uid"]) and json.loads(row["raw_data"])["event_id_made"] is True
    assert row["uid"] in caplog.text
    row["raw_data"].encode("utf-8")  # it can be stored
    assert row_from_event(event(event_id=bad), "amber", now=NOW)["uid"] == row["uid"]
    other = row_from_event(event(event_id=bad, session_id="other"), "amber", now=NOW)
    assert other["uid"] != row["uid"]


def test_the_longest_and_the_unusual_well_formed_ids_are_kept_as_they_are():
    for good in ("x" * 128, "f47ac10b-58cc-4372-a567-0e02b2c3d479", "s-1:42", "a b/\u00e9#1"):
        assert row_from_event(event(event_id=good), "amber", now=NOW)["uid"] == good


def test_the_time_is_utc_whatever_the_offset_and_the_receive_time_fills_a_gap():
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00+02:00"), "red")["time"] == (
        "2026-12-01T07:00:00.000000Z"
    )
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00Z"), "red")["time"].startswith(
        "2026-12-01T09:00:00"
    )
    assert row_from_event(event(timestamp_utc="2026-12-01T09:00:00"), "red")["time"].startswith(
        "2026-12-01T09:00:00"
    )  # no offset: UTC
    for bad in ("yesterday", "", None, 12):
        assert row_from_event(event(timestamp_utc=bad), "red", now=NOW)["time"] == (
            "2026-12-01T08:30:00.000000Z"
        )


def test_absent_and_malformed_parts_are_left_out_not_refused():
    row = row_from_event({"event_id": "e", "source": "claude", "tool": [1], "actor": None}, "green")
    assert set(row) == {"uid", "time", "tlp", "raw_data"}
    assert (
        row_from_event({"tool_policy": {"blocked": "yes"}}, "green").get("policy_blocked") is None
    )
    assert row_from_event({"tool_policy": {"blocked": True}}, "green")["policy_blocked"] is True


def test_a_tag_the_event_carries_is_kept():
    own = {"tactic_id": "TA0001", "tactic": "Initial Access", "technique_id": "T1190",
           "technique": "Exploit Public-Facing Application"}  # fmt: skip
    ev = event(tool={"qualified": "Bash", "mitre": own})
    row = row_from_event(ev, "amber", now=NOW)
    assert row["attack_technique_id"] == "T1190" and row["attack_tactic"] == "Initial Access"


def test_an_untagged_tool_has_no_attack_columns():
    row = row_from_event(event(tool={"qualified": "some.unknown"}), "amber", now=NOW)
    assert not any(k.startswith("attack_") for k in row)


def test_long_values_are_cut_to_their_columns_and_the_raw_event_to_its_limit():
    row = row_from_event(event(session_id="s" * 1000, note="n" * (RAW_MAX + 10)), "amber", now=NOW)
    assert len(row["session_id"]) == 256
    assert len(row["raw_data"]) == RAW_MAX


def test_the_label_must_be_canonical():
    for good in ("clear", "green", "amber", "amber+strict", "red"):
        assert row_from_event(event(), good, now=NOW)["tlp"] == good
    for bad in ("", "AMBER", "white", "tlp:red", None):
        with pytest.raises(ValueError, match="canonical"):
            row_from_event(event(), bad, now=NOW)


def test_the_event_must_be_an_object():
    with pytest.raises(TypeError):
        row_from_event([1], "amber")  # type: ignore[arg-type]


def test_non_ascii_survives_in_the_raw_event():
    row = row_from_event(event(note="café"), "amber", now=NOW)
    assert "café" in row["raw_data"]


# ---------------------------------------------------------------- credentials never reach the row

# made up at run time, so no line of this file looks like a credential
MIXED = "".join(
    f"{a}{b}{n}" for a, b, n in zip("QwErTyUiOpAs", "zXcVbNmLkJhG", "739152846037", strict=True)
)
HEX64 = hashlib.sha256(b"a synthetic value").hexdigest()
HEX32 = HEX64[:32]


def _cmd(text: str, **more) -> dict:
    return {
        "event_id": "ev-1",
        "session_id": "0f3c2d1e-session",
        "tool": {"name": "Bash", "arguments": {"command": text}},
        **more,
    }


@pytest.mark.parametrize(
    "text, value",
    [
        (f'KEY="{MIXED}"; curl -H "X-API-Key: $KEY" host', MIXED),
        (f"API={HEX32} ./run", HEX32),
        (f"TOK='{HEX32}'", HEX32),
        (f'read -s -p "" KEY <<< "{HEX32}"', HEX32),
        (f"curl -H 'Authorization: <redacted> {HEX32}' host", HEX32),
        (f"grep -l {MIXED} *.env", MIXED),
        (f"curl -s https://cal.example.com/calendar/{HEX64}", HEX64),
        (f"curl -s https://cal.example.com/{HEX64}.ics", HEX64),
        (f"mysql --password {MIXED}", MIXED),
        (f"https://user:{MIXED}@git.example.com/x", MIXED),
    ],
)
def test_a_credential_in_a_command_line_is_not_in_the_row(text, value):
    row = row_from_event(_cmd(text), "amber")
    assert value not in json.dumps(row)
    assert "[REDACTED:" in row["raw_data"]
    json.loads(row["raw_data"])


def test_a_value_found_once_is_replaced_everywhere_in_the_event():
    event = _cmd(f"KEY='{HEX32}'", error=f"login with {HEX32} failed", tags=[f"x {HEX32} y"])
    assert HEX32 not in json.dumps(row_from_event(event, "amber"))


def test_a_field_named_like_a_credential_is_replaced_whole():
    row = row_from_event(_cmd("ls", config={"password": "two words"}), "amber")
    assert "two words" not in row["raw_data"]


@pytest.mark.parametrize(
    "text",
    [
        "git show " + HEX32 + HEX32[:8],
        "sha256=" + HEX64,
        "COMMIT=" + HEX32 + HEX32[:8],
        "docker pull example@sha256:" + HEX64,
        "export TOKEN=$(cat /run/token)",
        "ansible-playbook -i inventory/lab.yml site.yml --limit web-01",
        "max_tokens=4096 token_count=12",
        "ssh admin@web-01.example.com 'systemctl status example'",
    ],
)
def test_hashes_commands_and_addresses_stay_readable(text):
    raw = json.loads(row_from_event(_cmd(text), "amber")["raw_data"])
    assert raw["tool"]["arguments"]["command"] == text


def test_the_ids_and_the_uid_are_those_of_the_event_as_received():
    event = _cmd(f"KEY={HEX32}", correlation_id="c-1")
    row = row_from_event(event, "amber")
    assert (row["uid"], row["session_id"], row["correlation_id"]) == (
        "ev-1",
        "0f3c2d1e-session",
        "c-1",
    )
    assert json.loads(row["raw_data"])["session_id"] == "0f3c2d1e-session"
    del event["event_id"]
    assert row_from_event(event, "amber")["uid"] == row_from_event(event, "amber")["uid"]


def test_a_long_hostile_text_is_screened_in_linear_time():
    started = time.perf_counter()
    for piece in ("K=", "a=b/", "<redacted> ", "https://", "Aa1", "/"):
        row_from_event(_cmd(piece * (200_000 // len(piece))), "amber")
    assert time.perf_counter() - started < 30
