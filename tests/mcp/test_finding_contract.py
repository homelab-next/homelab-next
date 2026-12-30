# SPDX-License-Identifier: Apache-2.0
"""``hnx vault mcp`` holds a finding to the caller's acceptance contract before it writes it.

The examples are the file that the controller's own verifier is tested with
(``orchestrator/internal/accept/finding_rows_test.go``), so the two cannot drift apart."""

from __future__ import annotations

import ipaddress
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext import finding_contract, notevault_mcp

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "orchestrator/internal/accept/testdata/finding_rows.json").read_text())[
    "cases"
]
BY_ID = {c["id"]: c for c in CASES}
ME = os.getuid()
LOOP = str(ipaddress.IPv4Address(0x7F000001))


def parsed(contract):
    return finding_contract.parse(
        contract, contract["agent_key"], notevault_mcp._ITEM_FIELDS, notevault_mcp.ITEMS_KEYS
    )


def settings_doc(tmp_path, contract, contracts=None):
    """Write the contracts file beside the settings; return (settings, that file)."""
    agent = contract["agent_key"]
    if contracts is None:
        file = tmp_path / f"{agent}.yml"
        file.write_text(yaml.safe_dump(contract))
        contracts = {agent: str(file)}
    named = tmp_path / "contracts.yml"
    named.write_text(yaml.safe_dump(contracts))
    for name in ("snapshot", "outbox"):
        (tmp_path / name).mkdir(exist_ok=True)
    lane = {"findings_prefix": "agents/findings/x/", "writable": ["agents/findings/x/"]}
    doc = {
        "root": str(tmp_path),
        "listen_host": LOOP,
        "listen_port": 9999,
        "callers": [{"user": "u", "agent": agent, "lanes": {"real": lane}}],
    }
    return doc, str(named)


def load(tmp_path, both):
    doc, contracts = both
    path = tmp_path / "settings.yml"
    path.write_text(yaml.safe_dump(doc))
    return notevault_mcp.load_settings(path, contracts)


def server(tmp_path, contract):
    vault = notevault_mcp.Vault(load(tmp_path, settings_doc(tmp_path, contract)))
    agent = contract["agent_key"]
    lane = vault.s.callers[0].lanes["real"]
    return vault, notevault_mcp.Scope(agent, "real", lane)


def call(vault, scope, method, params=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return notevault_mcp.handle_message(vault, scope, msg)["result"]


def write(vault, scope, args):
    result = call(vault, scope, "tools/call", {"name": "write_finding", "arguments": args})
    # a refusal is no MCP error: the agent runtime pauses a server after three of those
    text = result["content"][0]["text"]
    return result.get("isError", False), json.loads(text) if text.startswith("{") else text


def notes(tmp_path):
    return sorted((tmp_path / "outbox").rglob("*.md"))


def test_there_are_examples_of_both_kinds():
    assert {bool(c["fails"]) for c in CASES} == {True, False}


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_server_judges_as_the_controller_does(tmp_path, case):
    contract = parsed(case["contract"])
    failed = {p.check for p in contract.problems(case["front_matter"])}
    assert failed == set(case["fails"])
    vault, scope = server(tmp_path, case["contract"])
    error, out = write(vault, scope, case["args"])
    assert not error, out
    if case["fails"]:
        assert out["written"] is False
        assert out["refused"].startswith("NOTHING WAS WRITTEN")
        assert notes(tmp_path) == []
    else:
        front = yaml.safe_load((tmp_path / "outbox" / out["path"]).read_text().split("---\n")[1])
        for key in ("type", "agent", "date", "time"):
            del front[key]
        assert front == case["front_matter"]


@pytest.mark.parametrize(
    ("case", "says"),
    [
        (
            "state-left-out-a-reason-on-every-row",
            "rows 1 (alert-1), 2 (alert-2): `state` is missing (the next step: close, ignore, "
            "act or look; state is none of close, ignore when verdict is real or unknown)",
        ),
        ("state-put-into-the-reason", "row 1 (a1b2c3d4e5f6): `state` is missing"),
        ("name-and-state-in-no-row", "rows 1, 2, 3: `name` is missing"),
        ("verdict-outside-the-set", "`verdict` is 'harmless'; allowed: benign, real, unknown"),
        ("real-suggested-for-close", "row 1 (alert-1): rule urgent-stays-open: state is none of"),
        ("no-list-at-all", 'send items_key "items" and items'),
        ("the-wrong-list", 'send items_key "guests" and items'),
        ("too-few-rows", "at least 1 row(s)"),
        ("escalate-not-allowed", "`escalate` is 'true'; allowed: false"),
    ],
)
def test_the_answer_names_the_row_the_field_and_what_is_expected(tmp_path, case, says):
    vault, scope = server(tmp_path, BY_ID[case]["contract"])
    assert says in write(vault, scope, BY_ID[case]["args"])[1]["refused"]


def test_a_key_the_tool_does_not_write_is_named_with_what_is_missing(tmp_path, capsys):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    row = {"name": "p", "verdict": "build", "suggestion": "session"}
    refused = write(vault, scope, {**case["args"], "items": [row]})[1]["refused"]
    assert "`state` is missing" in refused and "`suggestion`: is no row key" in refused
    log = capsys.readouterr().err
    assert "suggestion" not in log and "unknown-key" in log


def test_a_corrected_finding_is_written_in_the_same_run(tmp_path):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    assert write(vault, scope, case["args"])[1]["written"] is False
    good = {"name": "a1b2c3d4e5f6", "verdict": "build", "state": "session"}
    out = write(vault, scope, {**case["args"], "items": [good]})[1]
    assert [str(p.relative_to(tmp_path / "outbox")) for p in notes(tmp_path)] == [out["path"]]


def front_of(tmp_path, rel):
    text = (tmp_path / "outbox" / rel).read_text()
    head, body = text.removeprefix("---\n").split("\n---\n\n", 1)
    return yaml.safe_load(head), body


def clocked(vault, at=datetime(2026, 1, 2, 3, 0, tzinfo=UTC)):
    clock = [at]
    vault._now = lambda: clock[0]
    return clock


def test_the_third_refusal_writes_the_finding_as_sent(tmp_path, capsys):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    for _ in range(2):
        assert write(vault, scope, case["args"])[1]["written"] is False
    assert not notes(tmp_path)
    error, out = write(vault, scope, case["args"])
    assert not error and out["written"] is True and out["fits"] is False and out["path"]
    front, body = front_of(tmp_path, out["path"])
    # the line is a header key: the body opens as the agent wrote it
    assert front["contract_misfit"].startswith("Rows do not fit the contract: ")
    assert "`state`" in front["contract_misfit"] and "\n" not in front["contract_misfit"]
    assert body == case["args"]["body"] + "\n"
    assert [r.get("state") for r in front["items"]] == [
        r.get("state") for r in case["args"]["items"]
    ]
    log = capsys.readouterr().err.splitlines()
    assert [line.split(" agent=")[0] for line in log] == [
        "hnx vault mcp: finding refused",
        "hnx vault mcp: finding refused",
        "hnx vault mcp: finding written although it does not fit",
    ]
    assert [line.rsplit(" ", 1)[1] for line in log] == ["n=1", "n=2", "n=3"]
    assert "host-" not in "".join(log)


def test_at_most_three_reasons_go_into_the_finding(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    args = {**case["args"], "status": "s", "items": [{"name": "x" * 1000, "verdict": "no"}]}
    for _ in range(3):
        out = write(vault, scope, args)[1]
    line = front_of(tmp_path, out["path"])[0]["contract_misfit"]
    assert line.count("; `") + line.count("; row") <= 2 and len(line) < 700


def test_rows_the_tool_cannot_write_are_kept_as_sent(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    row = {"name": "host-a", "suggestion": "look \ud800", "measured_at": "yesterday"}
    for rows in ([row], ["not a row"]):
        args = {**case["args"], "items": rows}
        for _ in range(3):
            out = write(vault, scope, args)[1]
        front = front_of(tmp_path, out["path"])[0]
        assert out["fits"] is False and "items" not in front
        assert json.loads(front["rows_as_sent"]) == rows


def test_large_rows_the_tool_cannot_write_are_not_cut(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    rows = [{"name": "\u00e9" * 100 + str(i), "suggestion": "\u00fc" * 100} for i in range(150)]
    for _ in range(3):
        out = write(vault, scope, {**case["args"], "items": rows})[1]
    assert json.loads(front_of(tmp_path, out["path"])[0]["rows_as_sent"]) == rows


def test_a_written_finding_starts_the_count_again(tmp_path):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    rows = [{**r, "state": "person"} for r in case["args"]["items"]]
    for _ in range(2):
        write(vault, scope, case["args"])
    assert "fits" not in write(vault, scope, {**case["args"], "items": rows})[1]
    assert [write(vault, scope, case["args"])[1]["written"] for _ in range(3)] == [
        False,
        False,
        True,
    ]
    assert write(vault, scope, case["args"])[1]["written"] is False


def test_a_new_initialize_does_not_start_the_count_again(tmp_path):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    for _ in range(2):
        write(vault, scope, case["args"])
    call(vault, scope, "initialize")  # another run of the same agent may be starting
    assert write(vault, scope, case["args"])[1]["written"] is True


def test_another_agents_count_is_its_own(tmp_path):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    vault.s.contracts["other-agent"] = vault.s.contracts[scope.agent]
    other = notevault_mcp.Scope("other-agent", scope.lane, scope.lane_scope)
    for _ in range(2):
        write(vault, scope, case["args"])
    assert write(vault, other, case["args"])[1]["written"] is False
    assert write(vault, scope, case["args"])[1]["written"] is True
    assert write(vault, other, case["args"])[1]["written"] is False
    assert write(vault, other, case["args"])[1]["written"] is True


@pytest.mark.parametrize(("minutes", "written"), [(29, True), (31, False)])
def test_refusals_are_forgotten_after_half_an_hour(tmp_path, minutes, written):
    case = BY_ID["state-put-into-the-reason"]
    vault, scope = server(tmp_path, case["contract"])
    clock = clocked(vault)
    for _ in range(2):
        write(vault, scope, case["args"])
    clock[0] += timedelta(minutes=minutes)
    assert write(vault, scope, case["args"])[1]["written"] is written


def test_the_tool_says_what_this_caller_must_send(tmp_path):
    vault, scope = server(tmp_path, BY_ID["good-rows"]["contract"])
    tools = {t["name"]: t for t in call(vault, scope, "tools/list")["tools"]}
    tool = tools["write_finding"]
    assert "EVERY row has, each under its own key: name, measured_at" in tool["description"]
    assert "state" in tool["inputSchema"]["properties"]["items"]["items"]["required"]
    assert "items" in tool["inputSchema"]["required"]
    row = tool["inputSchema"]["properties"]["items"]["items"]["properties"]
    assert row["verdict"]["enum"] == ["ok", "bad", "not_measured"]


def row_form(tmp_path, contract):
    vault, scope = server(tmp_path, contract)
    tools = {t["name"]: t for t in call(vault, scope, "tools/list")["tools"]}
    tool = tools["write_finding"]
    return tool["inputSchema"]["properties"]["items"]["items"]["required"], tool["description"]


def test_the_form_asks_for_what_a_rule_asks_for(tmp_path):
    """A model fills in what the form calls required: a time only a rule asked for was left out."""
    required, text = row_form(tmp_path, BY_ID["good-rows"]["contract"])
    assert required == ["name", "measured_at", "state", "verdict", "not_measured_reason"]
    assert "has no value for last_ok, age_h leaves the key out" in text


def test_the_form_leaves_open_what_a_rule_wants_null(tmp_path):
    rows = {
        "id": "rows",
        "kind": "front_matter",
        "list": "items",
        "item_fields": ["name", "last_ok", "age_h", "verdict", "not_measured_reason"],
        "row_rules": [
            {"id": "a", "iff_null": ["age_h", "last_ok"]},
            {
                "id": "b",
                "when": {"field": "verdict", "in": ["ok"]},
                "require": {"field": "last_ok", "not_null": True},
            },
            {
                "id": "c",
                "when": {"field": "verdict", "in": ["never"]},
                "require": {"field": "last_ok", "null": True},
            },
        ],
    }
    contract = {**BY_ID["good-rows"]["contract"], "checks": [rows]}
    required, text = row_form(tmp_path, contract)
    assert required == ["name", "verdict"]
    assert "measured_at, last_ok, age_h, not_measured_reason leaves the key out" in text


def test_the_tool_of_a_caller_without_a_contract_is_as_before(tmp_path):
    doc = settings_doc(tmp_path, BY_ID["good-rows"]["contract"], contracts={})
    vault = notevault_mcp.Vault(load(tmp_path, doc))
    scope = notevault_mcp.Scope("health-checker", "real", vault.s.callers[0].lanes["real"])
    tools = {t["name"]: t for t in call(vault, scope, "tools/list")["tools"]}
    assert "CONTRACT" not in tools["write_finding"]["description"]
    assert "items" not in tools["write_finding"]["inputSchema"]["required"]
    args = {"title": "t", "status": "anything", "body": "b", "items": [{"verdict": "ok"}]}
    assert write(vault, scope, args)[1]["path"]


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        (None, "cannot be read"),
        ("agent_key: [", "cannot be read"),
        ("", "a contract has only"),
        ("agent_key: other\nchecks: []\n", "agent_key is not"),
        ("agent_key: health-checker\nchecks: []\n", "at least one check"),
        ("agent_key: health-checker\nchecks: [{id: a, kind: novel}]\n", "one of the kinds"),
        (
            "agent_key: health-checker\n"
            "checks: [{id: a, kind: front_matter, list: items, item_fields: [name], max_age: 1}]\n",
            "a key its kind does not have",
        ),
        (
            "agent_key: health-checker\n"
            "checks: [{id: a, kind: front_matter, list: items, item_fields: [owner]}]\n",
            "a field the tool has not",
        ),
        (
            "agent_key: health-checker\n"
            "checks: [{id: a, kind: front_matter, list: items, item_fields: [name], "
            "row_rules: [{id: r, require: {field: name, matches: x}}]}]\n",
            "a field and one test",
        ),
    ],
)
def test_a_missing_or_broken_contract_stops_the_start(tmp_path, text, needle):
    file = tmp_path / "c.yml"
    if text is not None:
        file.write_text(text)
    contract = BY_ID["good-rows"]["contract"]
    doc = settings_doc(tmp_path, contract, contracts={"health-checker": str(file)})
    with pytest.raises(notevault_mcp.SettingsError, match=needle):
        load(tmp_path, doc)


@pytest.mark.parametrize(
    ("contracts", "needle"),
    [
        ([], "the settings are a mapping"),
        ({"nobody": "/x"}, "is no caller"),
        ({"health-checker": "relative.yml"}, "absolute path"),
    ],
)
def test_the_contracts_file_is_checked(tmp_path, contracts, needle):
    doc = settings_doc(tmp_path, BY_ID["good-rows"]["contract"], contracts=contracts)
    with pytest.raises(notevault_mcp.SettingsError, match=needle):
        load(tmp_path, doc)


def raw_contract(tmp_path, text):
    """A server for ``health-checker`` whose contract is this YAML, as a person writes it."""
    file = tmp_path / "raw.yml"
    file.write_text("agent_key: health-checker\nmode: shadow\nchecks:\n" + text)
    both = settings_doc(tmp_path, BY_ID["good-rows"]["contract"], {"health-checker": str(file)})
    vault = notevault_mcp.Vault(load(tmp_path, both))
    lane = vault.s.callers[0].lanes["real"]
    return vault, notevault_mcp.Scope("health-checker", "real", lane)


_LIST = "- {id: r, kind: front_matter, list: items, item_fields: [name, state, verdict], "


def test_yes_no_on_and_off_are_words_as_the_verifier_reads_them(tmp_path):
    text = (
        "- {id: f, kind: finding, values: {status: [on, off]}}\n"
        + _LIST
        + "verdict_one_of: [yes, no], row_rules: [{id: s, require: {field: state, not_in: [off]}}]}\n"
    )
    vault, scope = raw_contract(tmp_path, text)
    args = {"title": "t", "status": "on", "body": "b"}
    row = {"name": "a", "state": "off", "verdict": "yes"}
    assert "rule s" in write(vault, scope, {**args, "items": [row]})[1]["refused"]
    assert write(vault, scope, {**args, "items": [{**row, "state": "idle"}]})[1]["path"]


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        (_LIST + "row_rules: [{id: s, require: {field: state, null: false}}]}\n", "one test"),
        (_LIST + "verdict_one_of: [OK]}\n", "no row may have"),
        (_LIST + "min_items: 300}\n", "above 200"),
        ("- {id: f, kind: finding, required_front_matter: [owner]}\n", "never has the key"),
        (_LIST + "min_items: 1, min_items: 0}\n", "cannot be read"),
    ],
)
def test_a_contract_that_could_never_be_met_stops_the_start(tmp_path, text, needle):
    with pytest.raises(notevault_mcp.SettingsError, match=needle):
        raw_contract(tmp_path, text)


def test_a_required_list_is_missed_by_name(tmp_path):
    vault, scope = raw_contract(
        tmp_path, "- {id: f, kind: finding, required_front_matter: [items]}\n"
    )
    out = write(vault, scope, {"title": "t", "status": "clean", "body": "b"})[1]
    assert "`items` is missing" in out["refused"]


def test_a_value_the_tool_cannot_write_is_a_refusal_too_not_an_error(tmp_path, capsys):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    row = {**case["args"]["items"][0], "measured_at": "2026-01-02 03:04:05"}
    for _ in range(2):
        error, out = write(vault, scope, {**case["args"], "items": [row]})
        assert not error and "items[0].measured_at is an ISO-8601" in out["refused"]
    assert notes(tmp_path) == [] and "03:04:05" not in capsys.readouterr().err


def test_the_environment_variable_names_the_contracts(tmp_path, monkeypatch):
    doc, named = settings_doc(tmp_path, BY_ID["good-rows"]["contract"])
    path = tmp_path / "settings.yml"
    path.write_text(yaml.safe_dump(doc))
    assert not notevault_mcp.load_settings(path).contracts
    monkeypatch.setenv("HNX_VAULT_CONTRACTS", named)
    assert list(notevault_mcp.load_settings(path).contracts) == ["health-checker"]


def test_the_first_refusal_names_what_the_contract_and_the_tool_both_reject(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    one, two = case["args"]["items"]
    rows = [
        {k: v for k, v in one.items() if k != "measured_at"},
        {**two, "state": "x" * 251, "age_h": [1]},
    ]
    refused = write(vault, scope, {**case["args"], "items": rows})[1]["refused"]
    assert "row 1 (host-a): rule measured-has-timestamp: measured_at needs a value" in refused
    assert (
        "row 2 (engine-a): items[1].state is one line of at most 240 characters, "
        "no control characters (length sent: 251)"
    ) in refused
    assert "row 2 (engine-a): items[1].age_h is a string, number" in refused
    # the attempts are as before: the third is written
    assert write(vault, scope, {**case["args"], "items": rows})[1]["written"] is False
    assert write(vault, scope, {**case["args"], "items": rows})[1]["written"] is True


def test_many_of_one_kind_do_not_hide_the_other_and_the_list_is_capped(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    row = case["args"]["items"][0]
    rows = [{**row, "name": f"host-{i}", "state": "x" * (241 + i)} for i in range(20)]
    del rows[0]["measured_at"]
    rows += [{**row, "name": f"long-{i}", "last_ok": "today"} for i in range(2)]
    refused = write(vault, scope, {**case["args"], "items": rows})[1]["refused"]
    assert "rule measured-has-timestamp" in refused
    assert "(length sent: 241)" in refused and "(length sent: 260)" not in refused
    assert "- and 13 more kinds of problem" in refused
    short = [{**row, "name": f"host-{i}", "last_ok": "today"} for i in range(2)]
    refused = write(vault, scope, {**case["args"], "items": short})[1]["refused"]
    assert "rows 1 (host-0), 2 (host-1): `last_ok` is an ISO-8601 UTC timestamp" in refused


def test_a_verdict_the_contract_refuses_is_named_once(tmp_path):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    row = {**case["args"]["items"][0], "verdict": "Not OK"}
    refused = write(vault, scope, {**case["args"], "items": [row]})[1]["refused"]
    assert "`verdict` is 'Not OK'; allowed" in refused and "lowercase slug" not in refused


def test_without_a_contract_the_error_names_every_row_value_too(tmp_path):
    doc = settings_doc(tmp_path, BY_ID["good-rows"]["contract"], contracts={})
    vault = notevault_mcp.Vault(load(tmp_path, doc))
    scope = notevault_mcp.Scope("health-checker", "real", vault.s.callers[0].lanes["real"])
    args = {"title": "t", "status": "s", "body": "b"}
    rows = [{"name": "a", "state": "x" * 300}, {"name": "b", "verdict": "No", "colour": 1}]
    error, text = write(vault, scope, {**args, "items": rows})
    assert error and notes(tmp_path) == []
    assert "items[0].state is one line of at most 240" in text and "(length sent: 300)" in text
    assert "items[1] has an unknown key 'colour'" in text
    assert "items[1].verdict is a lowercase slug" in text
    many = [{"name": "a", "last_ok": "today"}] * 12
    assert write(vault, scope, {**args, "items": many})[1].endswith("; and 4 more")
    error, text = write(vault, scope, {**args, "title": "t" * 500})
    assert error and text.endswith("characters (length sent: 500)")


def test_rows_over_the_byte_limit_are_said_with_their_size(tmp_path, monkeypatch):
    case = BY_ID["good-rows"]
    vault, scope = server(tmp_path, case["contract"])
    monkeypatch.setattr(notevault_mcp, "ITEMS_BYTES_MAX", 100)
    refused = write(vault, scope, case["args"])[1]["refused"]
    assert "items render to at most 100 bytes; these render to " in refused


@pytest.mark.parametrize(
    ("rules", "row", "or_null"),
    [
        ("", {"verdict": "ok"}, True),
        ("{id: t, require: {field: measured_at, not_null: true}}", {"verdict": "ok"}, False),
        (
            "{id: t, when: {field: verdict, in: [ok]}, require: {field: measured_at, not_null: true}}",
            {"verdict": "ok"},
            False,
        ),
        (
            "{id: t, when: {field: verdict, in: [ok]}, require: {field: measured_at, not_null: true}}",
            {"verdict": "never"},
            True,
        ),
        ("{id: t, iff_null: [measured_at, age_h]}", {"verdict": "ok", "age_h": 3}, False),
        ("{id: t, iff_null: [measured_at, age_h]}", {"verdict": "ok"}, True),
    ],
)
def test_a_refused_timestamp_offers_null_only_where_the_contract_takes_it(
    tmp_path, rules, row, or_null
):
    vault, scope = raw_contract(tmp_path, _LIST + f"row_rules: [{rules}]}}\n")
    rows = [{"name": "a", "state": "up", **row, "measured_at": "today"}]
    out = write(vault, scope, {"title": "t", "status": "clean", "body": "b", "items": rows})[1]
    text = "items[0].measured_at is an ISO-8601 UTC timestamp (…Z)"
    assert text in out["refused"]
    assert (f"{text} or null" in out["refused"]) is or_null
