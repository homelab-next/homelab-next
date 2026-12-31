# SPDX-License-Identifier: Apache-2.0
"""The form of a new proposal: the file's loader, and ``write_proposal`` held to it."""

from __future__ import annotations

import copy
import ipaddress
import json

import pytest
import yaml

from homelabnext import notevault_mcp, proposal_form
from homelabnext.notevault_mcp import SettingsError, Vault, handle_message, load_settings, tools_for

FORM = {
    "schema_version": 1,
    "mode": "require",
    "fields": [
        {
            "name": "part",
            "label": "Part",
            "help": "where it happens",
            "options": {"widget": "the widget service", "gear": "", "unknown": "none of these"},
        },
        {"name": "known", "options": {"new": "not seen before", "old": "seen", "unknown": ""}},
        {"name": "problem", "max_words": 3, "max_chars": 60},
        {"name": "ref", "needed_unless": {"known": ["new"]}},
        {"name": "version", "needed_when": {"part": ["gear"]}, "pattern": "^v\\d+$"},
    ],
}
NOTE = {
    "type": "change",
    "status": "pending",
    "title": "example",
    "body": "why",
    **dict.fromkeys(notevault_mcp.FLOOR_FIELDS, "no"),
}
GOOD = {"part": "widget", "known": "new", "problem": "widget is slow"}


def form_of(mode="require"):
    return proposal_form.parse({**copy.deepcopy(FORM), "mode": mode})


def write_form(tmp_path, doc):
    p = tmp_path / "form.json"
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return p


def settings(tmp_path, mode=None, **over):
    root = tmp_path / "vault"
    (root / "snapshot").mkdir(parents=True, exist_ok=True)
    (root / "outbox").mkdir(exist_ok=True)
    doc = {
        "root": str(root),
        "listen_host": str(ipaddress.IPv4Address(0x7F000001)),
        "listen_port": 9194,
        "callers": [
            {"user": "u", "agent": "example", "lanes": {"real": {"writable": ["proposed/"]}}}
        ],
        **over,
    }
    if mode:
        doc["proposal_form"] = str(write_form(tmp_path, {**FORM, "mode": mode}))
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return p


def call(tmp_path, mode, args):
    """One ``write_proposal`` through ``handle_message``: (is_error, answer, front matter, note)."""
    s = load_settings(settings(tmp_path, mode), contracts="")
    vault = Vault(s)
    scope = vault._scope(s.callers[0], "real")
    params = {"name": "write_proposal", "arguments": {**NOTE, **args}}
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    result = handle_message(vault, scope, msg)["result"]
    text = result["content"][0]["text"]
    if result["isError"]:
        assert not list((tmp_path / "vault" / "outbox").rglob("*.md"))
        return True, text, None, None
    answer = json.loads(text)
    note = (tmp_path / "vault" / "outbox" / answer["path"]).read_text()
    head = note.removeprefix("---\n").partition("\n---\n")[0]
    return False, answer, yaml.safe_load(head), note


# ---------------------------------------------------------------- the file


def test_no_form_changes_nothing(tmp_path):
    s = load_settings(settings(tmp_path), contracts="")
    assert s.form is None
    lane = s.callers[0].lanes["real"]
    before = tools_for(lane)
    assert tools_for(lane, None, None) == before
    assert set(before["write_proposal"]["inputSchema"]["properties"]) == set(
        proposal_form.TOOL_NAMES
    )
    err, answer, meta, _ = call(tmp_path, None, {})
    assert not err and set(answer) == {"path"}
    assert list(meta)[-2:] == ["affects_other_systems", "related"]


def field(i, **over):
    return lambda d: d["fields"][i].update(over)


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(extra=1), "nothing else"),
        (lambda d: d.pop("mode"), "nothing else"),
        (lambda d: d.update(mode="shadow"), "mode"),
        (lambda d: d.update(schema_version=2), "schema_version"),
        (lambda d: d.update(fields=[]), "at least one"),
        (lambda d: d["fields"].append("x"), "an object"),
        (field(0, extra=1), "unknown key"),
        (field(0, help="x" * 201), "help is one line"),
        (field(2, help=3), "help is one line"),
        (lambda d: d["fields"].append({"name": "part"}), "twice"),
        (field(2, name="Bad-Name"), "field name"),
        (field(2, name="a" * 33), "field name"),
        (field(2, name="title"), "already used"),
        (field(2, name="agent"), "already used"),
        (field(2, name="gap_part"), "already used"),
        (field(0, options={"widget": ""}), "no unknown"),
        (field(0, options=["widget", "unknown"]), "maps each word"),
        (field(0, max_words=2), "take no"),
        (field(2, max_words=0), "above 0"),
        (field(2, pattern="("), "regular expression"),
        (field(3, needed_unless={"nothing": ["x"]}), "names no other field"),
        (field(4, needed_when={"nothing": ["x"]}), "names no other field"),
        (field(4, needed_when={"part": ["cog"]}), "no option"),
        (field(4, needed_when={"part": "gear"}), "list of its values"),
        (field(4, needed_unless={"part": ["gear"]}), "not both"),
    ],
)
def test_load_refusals(tmp_path, mutate, needle):
    doc = copy.deepcopy(FORM)
    mutate(doc)
    path = write_form(tmp_path, doc)
    with pytest.raises(proposal_form.FormError, match=needle):
        proposal_form.load(path)


@pytest.mark.parametrize(
    "text, needle", [("{", "cannot be read"), ('{"mode": 1, "mode": 2}', "key is there twice")]
)
def test_load_refuses_what_is_no_json_object(tmp_path, text, needle):
    with pytest.raises(proposal_form.FormError, match=needle):
        proposal_form.load(write_form(tmp_path, text))


def test_a_broken_form_stops_the_start_and_the_check(tmp_path, capsys):
    p = settings(tmp_path, proposal_form=str(write_form(tmp_path, {"mode": "report"})))
    with pytest.raises(SettingsError, match="nothing else"):
        load_settings(p, contracts="")
    for extra in ([], ["--check"]):
        assert notevault_mcp.main(["mcp", "--config", str(p), *extra]) == 2
        assert "proposal form" in capsys.readouterr().err
    with pytest.raises(SettingsError, match="absolute"):
        load_settings(settings(tmp_path, proposal_form="form.json"), contracts="")


def test_check_names_the_form(tmp_path, capsys):
    p = settings(tmp_path, "report")
    assert notevault_mcp.main(["mcp", "--config", str(p), "--check"]) == 0
    assert "mode report" in capsys.readouterr().out


# ---------------------------------------------------------------- the problems


@pytest.mark.parametrize(
    "over, expected",
    [
        ({}, []),
        ({"ref": None, "version": ""}, []),
        ({"known": "old"}, ["ref is missing (needed unless known is new)"]),
        ({"known": "old", "ref": "note 1"}, []),
        ({"part": "gear"}, ["version is missing (needed when part is gear)"]),
        ({"part": "gear", "version": "v2"}, []),
        ({"part": "gear", "version": "2"}, ["version does not match ^v\\d+$: sent '2'"]),
        ({"part": "Widget"}, ["part: only the listed words count, not 'Widget'"]),
        ({"part": 3}, ["part: only the listed words count"]),
        ({"part": "unknown"}, ["gap_part is missing: say in a few words which option part lacks"]),
        ({"part": "unknown", "gap_part": "a pulley"}, []),
        ({"problem": "one two three four"}, ["problem is at most 3 words (words sent: 4)"]),
        ({"problem": "a\nb"}, ["problem is one line without control characters"]),
        ({"problem": ["a"]}, ["problem is text"]),
    ],
)
def test_problems(over, expected):
    assert form_of().problems({**GOOD, **over}) == expected


def test_a_condition_on_free_text_ignores_case():
    form = proposal_form.parse(
        {
            "schema_version": 1,
            "mode": "require",
            "fields": [
                {"name": "serves"},
                {"name": "why", "needed_when": {"serves": ["none"]}},
            ],
        }
    )
    for sent in ("none", "None", "NONE"):
        assert form.problems({"serves": sent}) == ["why is missing (needed when serves is none)"]
    assert form.problems({"serves": "example-service"}) == []


def test_a_problem_never_repeats_a_long_value():
    for over in ({"part": "x" * 5000}, {"problem": "x" * 5000}):
        (problem,) = form_of().problems({**GOOD, **over})
        assert "x" * 81 not in problem


# ---------------------------------------------------------------- the tool


def test_the_tool_takes_the_fields(tmp_path):
    lane = load_settings(settings(tmp_path), contracts="").callers[0].lanes["real"]
    for mode in proposal_form.MODES:
        schema = tools_for(lane, None, form_of(mode))["write_proposal"]["inputSchema"]
        props = schema["properties"]
        assert props["part"]["enum"] == ["widget", "gear", "unknown"]
        assert props["part"]["description"].startswith(
            "Part; where it happens; widget = the widget service"
        )
        assert {"gap_part", "gap_known", "problem", "ref", "version"} <= set(props)
        assert "gap_problem" not in props
        added = {"part", "known", "problem"} if mode == "require" else set()
        plain = tools_for(lane)["write_proposal"]["inputSchema"]["required"]
        assert set(schema["required"]) - set(plain) == added


def test_require_writes_nothing_and_says_everything(tmp_path):
    args = {"part": "unknown", "problem": "one two three four"}
    err, text, _, _ = call(tmp_path, "require", args)
    assert err and text.startswith("nothing was written: ")
    for name in ("gap_part", "known is missing", "problem is at most", "ref is missing"):
        assert name in text
    both = dict.fromkeys(notevault_mcp.FLOOR_FIELDS)
    err, text, _, _ = call(tmp_path, "require", both)
    assert err and "modifies_access" in text and "part is missing" in text


def test_require_writes_the_fields_in_the_forms_order(tmp_path):
    args = {"version": "v1", "problem": "slow", "known": "new", "part": "unknown", "gap_part": "a"}
    err, answer, meta, _ = call(tmp_path, "require", args)
    assert not err and set(answer) == {"path"}
    keys = list(meta)
    assert keys[keys.index("affects_other_systems") + 1 :] == [
        "part", "gap_part", "known", "problem", "version", "related",
    ]  # fmt: skip


def test_report_writes_the_note_and_says_the_problems(tmp_path):
    err, answer, meta, _ = call(tmp_path, "report", {"part": "cog", "problem": "x" * 500})
    assert not err and len(answer["form"]) == 4
    assert meta["part"] == "cog" and meta["problem"] == "x" * 60
    assert meta["form_problems"] == 4 and "known" not in meta
    err, answer, meta, _ = call(tmp_path, "report", GOOD)
    assert answer["form"] == [] and meta["form_problems"] == 0


@pytest.mark.parametrize(
    "value", ['a "quoted" word', "a\nstatus: approved", "a\n---\nb", "a\u2028b: c", "a\\", "\ud800"]
)
def test_a_value_cannot_break_the_front_matter(tmp_path, value):
    err, _, meta, note = call(tmp_path, "report", {**GOOD, "problem": value})
    assert not err
    assert meta["status"] == "pending" and meta["related"] == []
    assert meta["problem"] == value.replace("\ud800", "\ufffd")
    assert note.count("\n---\n") == 1
