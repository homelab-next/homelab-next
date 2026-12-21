# SPDX-License-Identifier: Apache-2.0
"""PARLEY's settings: closed at every level, loopback only, the key a file and never a value."""

from __future__ import annotations

import copy

import pytest
import yaml
from parley_fakes import HOST, KEY, LOOP, key_file

from homelabnext.parley.settings import SettingsError, load_settings, read_api_key

GOOD = {
    "listen_host": LOOP,
    "listen_port": 8765,
    "user": "operator",
    "llm": {
        "service": "gateway",
        "model": "parley",
        "api_key_file": "KEYFILE",
        "tlp_ceiling": "red",
    },
    "servers": {
        "cases": {
            "url": f"http://{LOOP}:9201/mcp",
            "case_text": True,
            "tools": ["iris_list_cases"],
        },
        "orchestration": {
            "url": f"http://{LOOP}:9202/mcp",
            "tools": ["orch_queue_now", "orch_running"],
        },
    },
    "tts": {"service": "parley-tts", "voice": "example"},
    "limits": {"max_tool_calls": 4, "tool_timeout_s": 2.5},
}


def write(tmp_path, doc, name="parley.yml"):
    p = tmp_path / name
    p.write_text(yaml.safe_dump(doc))
    return p


def good(tmp_path):
    doc = copy.deepcopy(GOOD)
    doc["llm"]["api_key_file"] = key_file(tmp_path)
    return doc


def test_a_good_file_loads_and_the_key_comes_from_its_file_only(tmp_path):
    s = load_settings(write(tmp_path, good(tmp_path)))
    assert (s.listen_host, s.listen_port, s.llm.service, s.llm.model) == (
        LOOP,
        8765,
        "gateway",
        "parley",
    )
    assert [(g.name, g.tools, g.case_text) for g in s.servers] == [
        ("cases", ("iris_list_cases",), True),
        ("orchestration", ("orch_queue_now", "orch_running"), False),
    ]
    assert (s.tts.service, s.tts.voice) == ("parley-tts", "example")
    assert (s.limits.max_tool_calls, s.limits.tool_timeout_s, s.limits.max_rounds) == (4, 2.5, 3)
    assert read_api_key(s) == KEY
    assert KEY not in str(s.llm)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(extra=1),
        lambda d: d["llm"].update(temperature=0),
        lambda d: d["llm"].update(api_key="sk-inline"),
        lambda d: d["servers"]["cases"].update(token="x"),
        lambda d: d["tts"].update(engine="x"),
        lambda d: d["limits"].update(max_cheese=1),
    ],
)
def test_an_unknown_key_is_refused_at_every_level(tmp_path, mutate):
    doc = good(tmp_path)
    mutate(doc)
    with pytest.raises(SettingsError, match="unknown setting"):
        load_settings(write(tmp_path, doc))


def test_tts_keys_are_reserved_not_required_and_checked(tmp_path):
    doc = good(tmp_path)
    del doc["tts"]
    assert load_settings(write(tmp_path, doc)).tts.service is None
    doc["tts"] = {"voice": "cloned voice with spaces"}
    with pytest.raises(SettingsError, match=r"tts\.voice"):
        load_settings(write(tmp_path, doc))
    doc["tts"] = {"service": 5}
    with pytest.raises(SettingsError, match=r"tts\.service"):
        load_settings(write(tmp_path, doc))


@pytest.mark.parametrize(
    ("path", "value", "why"),
    [
        (("listen_host",), HOST, "loopback"),
        (("listen_host",), "0.0.0.0", "loopback"),
        (("listen_port",), 80, "listen_port"),
        (("user",), "two words", "user"),
        (("llm", "service"), "Has Space", "llm.service"),
        (("llm", "service"), f"http://{HOST}", "llm.service"),
        (("llm", "model"), "", "llm.model"),
        (("llm", "tlp_ceiling"), "purple", "TLP"),
        (("servers", "cases", "url"), f"http://{HOST}:9201/mcp", "loopback"),
        (("servers", "cases", "url"), f"https://{LOOP}:9201/mcp", "servers.cases.url"),
        (("servers", "cases", "url"), f"http://user:pw@{LOOP}:9201/mcp", "servers.cases.url"),
        (("servers", "cases", "tools"), [], "tools"),
        (("servers", "cases", "tools"), ["Delete Case"], "tools"),
        (("servers", "cases", "tools"), ["orch_running"], "repeats"),
        (("servers", "cases", "case_text"), "yes", "case_text"),
        (("limits", "max_tool_calls"), 99, "max_tool_calls"),
        (("limits", "tool_timeout_s"), True, "tool_timeout_s"),
        (("limits", "max_rounds"), 2.5, "max_rounds"),
    ],
)
def test_unsafe_or_malformed_values_are_refused(tmp_path, path, value, why):
    doc = good(tmp_path)
    node = doc
    for k in path[:-1]:
        node = node[k]
    node[path[-1]] = value
    with pytest.raises(SettingsError, match=why):
        load_settings(write(tmp_path, doc))


def test_a_required_key_missing_or_a_non_mapping_is_refused(tmp_path):
    for key in ("listen_host", "listen_port", "llm", "servers"):
        doc = good(tmp_path)
        del doc[key]
        with pytest.raises(SettingsError, match="required"):
            load_settings(write(tmp_path, doc))
    p = tmp_path / "list.yml"
    p.write_text("- a\n- b\n")
    with pytest.raises(SettingsError, match="mapping"):
        load_settings(p)
    with pytest.raises(SettingsError, match="cannot be read"):
        load_settings(tmp_path / "missing.yml")


def test_the_key_file_must_be_owner_only_and_one_token_and_the_message_holds_no_key(tmp_path):
    s = load_settings(write(tmp_path, good(tmp_path)))
    path = s.llm.api_key_file
    from pathlib import Path

    # group-readable is already too open: the check is owner-only, not "not world-readable"
    Path(path).chmod(0o640)
    with pytest.raises(SettingsError, match="0600") as e:
        read_api_key(s)
    assert KEY not in str(e.value)
    Path(path).chmod(0o600)
    open(path, "w").write("two tokens\n")  # noqa: SIM115
    with pytest.raises(SettingsError, match="one token") as e2:
        read_api_key(s)
    assert "tokens" not in str(e2.value).replace("not one token", "")


def test_the_speech_settings_are_checked_and_default_to_speed_one_and_300_ms(tmp_path):
    doc = good(tmp_path)
    doc["tts"] = {"service": "parley-tts"}
    s = load_settings(write(tmp_path, doc))
    assert (s.tts.speed, s.tts.pause_ms, s.tts.timeout_s) == (1.0, 300, 10.0)
    assert s.talk.key == "Space" and s.talk.max_talk_s == 30 and s.talk.idle_close_s == 900
    assert s.stt is None
    ok = {"service": "parley-tts", "speed": 1.25, "pause_ms": 0, "timeout_s": 5}
    doc["tts"] = ok
    t = load_settings(write(tmp_path, doc)).tts
    assert (t.speed, t.pause_ms, t.timeout_s) == (1.25, 0, 5.0)
    for bad in (
        {"speed": 0.4}, {"speed": 2.5}, {"speed": "fast"}, {"pause_ms": -1},
        {"pause_ms": 2.5}, {"timeout_s": 0}, {"engine": "other"},
    ):  # fmt: skip
        doc["tts"] = {**ok, **bad}
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, doc))


def test_the_stt_and_talk_settings_are_checked(tmp_path):
    doc = good(tmp_path)
    stt = {"model_dir": "/srv/models/stt", "revision": "a" * 40}
    doc["stt"], doc["talk"] = stt, {"key": "KeyT", "max_talk_s": 10}
    s = load_settings(write(tmp_path, doc))
    assert s.stt.revision == "a" * 40 and s.stt.device == "cpu" and s.talk.key == "KeyT"
    for bad in (
        {"revision": "main"}, {"model_dir": "relative"}, {"model_dir": "/a/../b"},
        {"device": "tpu"}, {"hub": "x"},
    ):  # fmt: skip
        doc["stt"] = {**stt, **bad}
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, doc))
    doc["stt"] = stt
    for bad in ({"key": "a b"}, {"key": 5}, {"max_talk_s": 0}, {"idle_close_s": 1}, {"x": 1}):
        doc["talk"] = bad
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, doc))
