# SPDX-License-Identifier: Apache-2.0
"""The lake MCP server's checked lookups (``list_lookups``, ``run_lookup``), against a fake engine.

Pinned: without the setting nothing changes; a caller sees and calls only what it was granted; a
value is checked and bound, never text; the window is the server's; a faulty folder stops the start.
The folder here is invented.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_lake_mcp_http import LOOP, Engine

from homelabnext.lake import lookups as lookups_mod
from homelabnext.lake import mcp_http
from homelabnext.lake.client_errors import QueryTimeout
from homelabnext.lake.mcp_tools import (
    LOOKUP_TOOLS,
    TOOLS,
    LakeReader,
    SettingsError,
    load_settings,
)

NOW = datetime(2026, 3, 10, 12, 30, 45, 999, tzinfo=UTC)

TYPES = """\
kind: types
types:
  - {id: account, title: Account name, pattern: '[a-z][a-z0-9_.-]{0,31}'}
  - {id: number, title: Number, pattern: '\\d{1,6}'}
  - {id: text, title: Any text, pattern: '(?s).*'}
  - {id: source, title: A source, pattern: 'lake', recognise: false}
"""
SOURCE = """\
kind: source
id: lake
title: Events
connector: example-engine
tables: []
"""
SIGNINS = (
    "SELECT host FROM soc.events WHERE user_name = {value} AND regexp_like(host, '^a{1,3}$') "
    "AND time >= {window.from} AND time < {window.to}"
)
WINDOWED = "time >= {window.from} AND time < {window.to}"


def pivot(name, query, **over):
    base = {
        "id": name,
        "title": f"Title of {name}",
        "answers": f"what {name} answers",
        "from": "account",
        "to": "account",
        "source": "lake",
        "needs_window": True,
        "empty_means": "not-seen",
        "yields": {"host": "account"},
        "query": query,
    }
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def pivots():
    return [
        pivot("signins_of_account", SIGNINS),
        pivot(
            "new_reports",
            f"SELECT count(*) AS n FROM cti.reports WHERE {WINDOWED}",
            **{"from": "source", "to": "source", "profile": True},
        ),
        pivot(
            "note_search",
            f"SELECT n FROM soc.events WHERE note = {{value}} AND {WINDOWED}",
            **{"from": "text"},
        ),
    ]


def folder(tmp_path: Path, items=None, types=TYPES, source=SOURCE) -> Path:
    root = tmp_path / "lookups"
    (root / "sources").mkdir(parents=True, exist_ok=True)
    (root / "types.yaml").write_text(types)
    (root / "sources" / "lake.yaml").write_text(source)
    doc = {"kind": "pivots", "pivots": pivots() if items is None else items}
    (root / "pivots.yaml").write_text(json.dumps(doc))
    return root


def config(tmp_path: Path, root: Path | None, lookups=None, **over) -> Path:
    cred = tmp_path / "reader-password"
    cred.write_text("pw" * 4 + "\n")
    cred.chmod(0o600)
    d = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": "lake_ro",
        "schemas": ["soc", "cti"],
        "credential_file": str(cred),
        "listen_host": LOOP,
        "listen_port": 9811,
        **over,
    }
    if root is not None:
        d["lookups"] = {"folder": str(root), **(lookups or {})}
    path = tmp_path / "s.yml"
    path.write_text(json.dumps(d))
    return path


def reader(tmp_path: Path, engine=None, lookups=None, items=None, **over) -> LakeReader:
    s = load_settings(config(tmp_path, folder(tmp_path, items), lookups, **over))
    return LakeReader(engine or Engine(), s, clock=lambda: NOW)


def rpc(lake, method, params=None, allow=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return mcp_http.handle_message(lake, msg, allow=allow)


def tool(lake, name, args, allow=None):
    reply = rpc(lake, "tools/call", {"name": name, "arguments": args}, allow)
    res = reply["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def run(lake, lookup="signins_of_account", allow=None, **args):
    return tool(lake, "run_lookup", {"id": lookup, **args}, allow)


def names(lake, allow=None):
    return [t["name"] for t in rpc(lake, "tools/list", allow=allow)["result"]["tools"]]


CALLERS = [
    {"user": "hunter", "schemas": ["soc", "cti"], "lookups": True},
    {"user": "soc-only", "schemas": ["soc"], "lookups": True},
    {"user": "plain", "schemas": ["soc", "cti"]},
    {"user": "off", "schemas": ["soc", "cti"], "lookups": False},
]


def allows(lake):
    return {c.user: c.allow for c in lake.settings.callers}


# ------------------------------------------------------------ off, and who has it


def test_without_the_setting_the_server_is_as_before(tmp_path, capsys):
    off = LakeReader(Engine(), load_settings(config(tmp_path, None)))
    listed = rpc(off, "tools/list")
    assert names(off) == list(mcp_http.HTTP_TOOLS) == list(TOOLS)
    unknown = rpc(off, "tools/call", {"name": "run_lookup", "arguments": {"id": "x"}})
    assert unknown["error"] == {"code": -32602, "message": "unknown tool"}
    on = reader(tmp_path, callers=CALLERS)
    for user in ("plain", "off"):
        allow = allows(on)[user]
        assert json.dumps(rpc(on, "tools/list", allow=allow)) == json.dumps(listed)
        for name in LOOKUP_TOOLS:
            params = {"name": name, "arguments": {}}
            assert rpc(on, "tools/call", params, allow) == rpc(
                on, "tools/call", {"name": "no_such_tool", "arguments": {}}, allow
            )
    assert on.engine.sent == []
    assert "signins_of_account" not in capsys.readouterr().err


def test_a_caller_with_the_flag_and_every_caller_without_callers_has_the_two_tools(tmp_path):
    on = reader(tmp_path, callers=CALLERS)
    assert names(on, allows(on)["hunter"]) == [*TOOLS, *LOOKUP_TOOLS]
    open_ = reader(tmp_path)
    assert names(open_) == [*TOOLS, *LOOKUP_TOOLS]
    err, data = tool(open_, "list_lookups", {})
    assert not err and len(data["lookups"]) == 3


def test_list_lookups_shows_only_what_the_callers_tables_cover(tmp_path):
    on = reader(
        tmp_path,
        lookups={"max_days": 14, "windows": {"signins_of_account": {"default": 2, "max": 3}}},
        callers=CALLERS,
    )
    _, data = tool(on, "list_lookups", {}, allows(on)["soc-only"])
    assert [x["id"] for x in data["lookups"]] == ["signins_of_account", "note_search"]
    assert data["lookups"][0] == {
        "id": "signins_of_account",
        "title": "Title of signins_of_account",
        "answers": "what signins_of_account answers",
        "value": {"type": "account", "title": "Account name"},
        "days": {"default": 2, "max": 3},
    }
    assert data["lookups"][1]["days"] == {"default": 1, "max": 14}
    _, data = tool(on, "list_lookups", {}, allows(on)["hunter"])
    assert data["lookups"][1]["id"] == "new_reports" and data["lookups"][1]["value"] is None


def test_a_hidden_lookup_is_refused_by_id_in_the_words_for_no_lookup(tmp_path, capsys):
    on = reader(tmp_path, callers=CALLERS)
    soc = allows(on)["soc-only"]
    err, hidden = run(on, "new_reports", soc)
    assert err and hidden.startswith("refused: no lookup with that id; the nearest are ")
    assert "cti." not in hidden and "new_reports" not in hidden
    err, typo = run(on, "signin_of_acount", soc, value="ada")
    assert err and "the nearest are signins_of_account" in typo
    assert on.engine.sent == []
    lines = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert [(x["reason"], x.get("lookup")) for x in lines] == [
        ("table_not_allowed", "new_reports"),
        ("unknown_lookup", None),  # the client's own text is not written
    ]


# ------------------------------------------------------------ one call


def test_the_value_and_the_window_are_bound_and_the_answer_says_the_window(tmp_path, capsys):
    on = reader(tmp_path)
    err, data = run(on, value="ada", days=3)
    assert not err
    assert data["lookup"] == "signins_of_account"
    assert (data["since"], data["until"]) == ("2026-03-07T12:30:45Z", "2026-03-10T12:30:45Z")
    assert data["row_count"] == 10 and data["truncated"] is False and data["query_id"] == "q1"
    sql, args = on.engine.sent[-1]
    assert sql == (
        "SELECT host FROM soc.events WHERE user_name = ? AND regexp_like(host, '^a{1,3}$') "
        "AND time >= from_iso8601_timestamp(?) AND time < from_iso8601_timestamp(?)"
    )
    assert args == ["ada", "2026-03-07T12:30:45Z", "2026-03-10T12:30:45Z"]
    line = json.loads(capsys.readouterr().err)
    assert (line["tool"], line["outcome"], line["rows"]) == ("run_lookup", "ok", 10)
    assert line["lookup"] == "signins_of_account" and "ada" not in json.dumps(line)


def test_the_servers_row_limit_holds(tmp_path):
    err, data = run(reader(tmp_path, max_rows=4), value="ada")
    assert not err and data["row_count"] == 4 and data["truncated"] is True and data["cut_off"]
    note = data["cut_off"]["note"]
    assert "Ask for fewer days" in note and "ORDER BY" not in note and "SELECT" not in note


def test_a_lookup_out_of_time_says_what_its_caller_can_change(tmp_path):
    class Slow(Engine):
        def execute(self, *_a, **_k):
            raise QueryTimeout("ran past its limit")

    err, text = run(reader(tmp_path, Slow()), value="ada")
    assert err and "Ask for fewer days." in text and "explain" not in text


@pytest.mark.parametrize(
    "value",
    ["ada'", "'; DROP TABLE x --", "ada\nbob", "ada ", "a" * 10_240, "7ada", "", 7, ["ada"]],
)
def test_a_value_that_is_not_of_the_type_is_refused(tmp_path, value):
    on = reader(tmp_path)
    err, text = run(on, value=value)
    assert err and "Account name (type account)" in text
    assert on.engine.sent == []


def test_a_wide_type_still_binds_quotes_and_refuses_long_and_control_text(tmp_path):
    on = reader(tmp_path)
    bad = "'; DROP TABLE x --"
    err, _ = run(on, "note_search", value=bad)
    assert not err
    sql, args = on.engine.sent[-1]
    assert "DROP" not in sql and args[0] == bad
    for value in ("a\nb", "a\x00", "a\x85", "\ud800", "a" * 513):
        err, text = run(on, "note_search", value=value)
        assert err and "at most 512 characters" in text, repr(value)
    assert not run(on, "note_search", value="a" * 512)[0]


def test_digits_of_a_pattern_are_ascii(tmp_path):
    on = reader(tmp_path, items=[pivot("by_number", SIGNINS, **{"from": "number"})])
    assert not run(on, "by_number", value="12")[0]
    assert run(on, "by_number", value="\u0661\u0662")[0]  # Arabic-Indic digits


def test_a_profile_lookup_takes_no_value(tmp_path):
    on = reader(tmp_path)
    err, text = run(on, "new_reports", value="ada")
    assert err and "takes no value" in text and on.engine.sent == []
    err, _ = run(on, "new_reports", value="")
    assert not err and len(on.engine.sent[-1][1]) == 2


@pytest.mark.parametrize("days,since", [(0, "08"), (1, "09"), (3, "07")])
def test_days_within_the_window(tmp_path, days, since):
    on = reader(tmp_path, lookups={"windows": {"signins_of_account": {"default": 2, "max": 3}}})
    err, data = run(on, value="ada", days=days)
    assert not err and data["since"] == f"2026-03-{since}T12:30:45Z"


@pytest.mark.parametrize("days", [4, -1, True, "3", 1.0, [1]])
def test_days_outside_the_window_are_refused_with_the_largest(tmp_path, days):
    on = reader(tmp_path, lookups={"windows": {"signins_of_account": {"default": 2, "max": 3}}})
    err, text = run(on, value="ada", days=days)
    assert err and "from 1 to 3, or 0 for 2" in text and on.engine.sent == []


def test_no_argument_beyond_the_three(tmp_path):
    err, text = run(reader(tmp_path), value="ada", sql="SELECT 1")
    assert err and text == "the arguments are not this tool's; it takes: id, value, days"


def test_stdio_has_the_tools_only_with_the_setting(tmp_path):
    pytest.importorskip("mcp")
    import anyio

    from homelabnext.lake.mcp_tools import build_server

    async def tools(lake):
        return [t.name for t in await build_server(lake).list_tools()]

    off = LakeReader(Engine(), load_settings(config(tmp_path, None)))
    assert anyio.run(tools, off) == list(TOOLS)
    assert anyio.run(tools, reader(tmp_path)) == [*TOOLS, *LOOKUP_TOOLS]


# ------------------------------------------------------------ a faulty setting or folder


def refused(tmp_path, message, items=None, lookups=None, root=None, **over):
    root = root or folder(tmp_path, items)
    with pytest.raises(SettingsError) as err:
        load_settings(config(tmp_path, root, lookups, **over))
    assert message in str(err.value), str(err.value)
    return str(err.value)


@pytest.mark.parametrize(
    "query,reason",
    [
        (f"SELECT 1 FROM soc.e WHERE {WINDOWED}", "needs {value}"),
        (f"SELECT 1 FROM soc.e WHERE a = '{{value}}' AND {WINDOWED}", "{value} stands inside"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}} -- {WINDOWED}", "stands inside"),
        (f'SELECT "{{value}}" FROM soc.e WHERE {WINDOWED}', "{value} stands inside"),
        ("SELECT 1 FROM soc.e WHERE a = {value} AND t >= {window.from}", "needs {window.to}"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}} AND b = :b AND {WINDOWED}", ":name"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}} AND b = {{other}} AND {WINDOWED}", "brace"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}}x AND {WINDOWED}", "runs into"),
        (f"DELETE FROM soc.e WHERE a = {{value}} AND {WINDOWED}", "only a SELECT"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}} AND {WINDOWED}; SELECT 2", "one statement"),
        (f"SELECT 1 FROM soc.e WHERE a = {{value}} AND {WINDOWED} AND b = 'x", "unterminated"),
        (f"SELECT 1 FROM e WHERE a = {{value}} AND {WINDOWED}", "schema.table"),
        (f"SELECT 1 FROM ops.e WHERE a = {{value}} AND {WINDOWED}", "table ops.e is not in"),
        (f"SELECT 1 FROM x.soc.e WHERE a = {{value}} AND {WINDOWED}", "table soc.e is not in"),
    ],
)
def test_a_faulty_query_stops_the_start(tmp_path, query, reason):
    text = refused(tmp_path, reason, items=[pivot("bad", query)])
    assert "pivots.yaml: lookup bad: " in text


@pytest.mark.parametrize(
    "over,reason",
    [
        ({"source": "other"}, "names no file"),
        ({"needs_window": None}, "needs_window is true"),
        ({"profile": False}, "profile is true or absent"),
        ({"profile": True}, "takes no {value}"),
        ({"from": "nothing"}, "from names no type"),
        ({"title": 3}, "title and answers are text"),
        ({"query": None}, "query is required"),
    ],
)
def test_a_faulty_lookup_stops_the_start(tmp_path, over, reason):
    item = pivot("bad", SIGNINS, **{k: v for k, v in over.items() if v is not None})
    for key, value in over.items():
        if value is None:
            del item[key]
    assert "lookup bad: " in refused(tmp_path, reason, items=[item])


@pytest.mark.parametrize(
    "file,text,reason",
    [
        ("types.yaml", "kind: other\ntypes: []\n", "types.yaml: the kind of this file is 'types'"),
        ("types.yaml", "kind: types\ntypes: {}\n", "types is a list"),
        ("types.yaml", "kind: types\ntypes: [{id: 'a b'}]\n", "has an id"),
        ("types.yaml", "kind: types\ntypes: [{id: a, pattern: '('}]\n", "does not compile"),
        ("types.yaml", "kind: types\ntypes: [{id: a}]\n", "title and pattern are text"),
        ("types.yaml", "kind: types\nkind: types\n", "not YAML"),
        ("sources/lake.yaml", "kind: source\nid: a b\n", "a source has an id"),
        ("sources/more.yaml", SOURCE, "more.yaml: lake: listed twice"),
        ("sources/more.yaml", "kind: inventory\n", "the kind of this file is 'source'"),
        ("pivots.yaml", "kind: pivot\n", "the kind of this file is 'pivots'"),
        ("pivots.yaml", "#" * (lookups_mod.MAX_FILE_BYTES + 1), "larger than"),
    ],
)
def test_a_faulty_file_stops_the_start(tmp_path, file, text, reason):
    root = folder(tmp_path)
    (root / file).write_text(text)
    refused(tmp_path, reason, root=root)


def test_a_missing_file_twice_the_same_id_and_too_many(tmp_path):
    root = folder(tmp_path)
    (root / "types.yaml").unlink()
    refused(tmp_path, "types.yaml: not a file", root=root)
    refused(tmp_path, "signins_of_account: listed twice", items=pivots() + pivots()[:1])
    many = [pivot(f"p{i}", SIGNINS) for i in range(lookups_mod.MAX_LOOKUPS + 1)]
    refused(tmp_path, "more than 200 lookups", items=many)


@pytest.mark.parametrize(
    "lookups,reason",
    [
        ({"folder": "relative"}, "absolute path"),
        ({"other": 1}, "lookups is {folder"),
        ({"max_days": 0}, "max_days is an integer"),
        ({"max_days": True}, "max_days is an integer"),
        ({"windows": []}, "windows is"),
        ({"windows": {"nothing": {"default": 1, "max": 1}}}, "names no lookup"),
        ({"windows": {"new_reports": {"default": 3, "max": 2}}}, "default <= max"),
        ({"windows": {"new_reports": {"default": 1, "max": 32}}}, "max <= 31"),
        ({"windows": {"new_reports": {"default": 0, "max": 2}}}, "1 <= default"),
        ({"windows": {"new_reports": {"max": 2}}}, "{default, max}"),
    ],
)
def test_a_faulty_setting_stops_the_start(tmp_path, lookups, reason):
    refused(tmp_path, reason, lookups=lookups)


def test_the_callers_flag_is_a_boolean_and_needs_the_setting(tmp_path):
    bad = [{"user": "a", "schemas": ["soc"], "lookups": "yes"}]
    refused(tmp_path, "lookups is true or false", callers=bad)
    with pytest.raises(SettingsError, match="a caller is"):
        load_settings(config(tmp_path, None, callers=CALLERS[:1]))


@pytest.mark.parametrize("on", [False, True])
def test_check_says_how_many_lookups_the_server_took(tmp_path, monkeypatch, capsys, on):
    from homelabnext.lake import cli as lake_cli
    from homelabnext.lake import mcp_tools

    monkeypatch.setattr(mcp_tools, "engine_for", lambda s: Engine())
    monkeypatch.setattr("homelabnext.mcp.server.sdk_missing", lambda: False)
    path = config(tmp_path, folder(tmp_path) if on else None)
    assert lake_cli.main(["mcp", "--config", str(path), "--check"]) == 0
    s = load_settings(path)
    tables = len(LakeReader(Engine(), s).list_tables()["tables"])
    before = (
        f"hnx lake mcp: ok, signed in as lake-mcp, {tables} table(s) in lake_ro.{{soc,cti}}; "
        "MCP SDK present"
    )
    assert capsys.readouterr().out == before + ("; 3 lookup(s)" if on else "") + "\n"
