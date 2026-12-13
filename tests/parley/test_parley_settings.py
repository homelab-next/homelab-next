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
    "tts": {"service": "kokoro", "voice": "example"},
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
    assert (s.tts.service, s.tts.voice) == ("kokoro", "example")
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
