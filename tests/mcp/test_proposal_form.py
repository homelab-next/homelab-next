# SPDX-License-Identifier: Apache-2.0
"""The form of a new proposal: the file's loader, and ``write_proposal`` held to it."""

from __future__ import annotations

import copy
import ipaddress
import json
from datetime import UTC, datetime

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


def form_of(mode="require", not_for=()):
    doc = {**copy.deepcopy(FORM), "mode": mode}
    if not_for:
        doc["not_for"] = list(not_for)
    return proposal_form.parse(doc)


def write_form(tmp_path, doc):
    p = tmp_path / "form.json"
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return p


def settings(tmp_path, mode=None, form_extra=None, **over):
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
        doc["proposal_form"] = str(
            write_form(tmp_path, {**FORM, "mode": mode, **(form_extra or {})})
        )
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return p


def call(tmp_path, mode, args, form_extra=None):
    """One ``write_proposal`` through ``handle_message``: (is_error, answer, front matter, note)."""
    s = load_settings(settings(tmp_path, mode, form_extra), contracts="")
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


def test_a_missing_field_is_named_with_what_belongs_in_it():
    """Callers told only "ref is missing" left it out three times in a row."""
    doc = copy.deepcopy(FORM)
    by = {f["name"]: f for f in doc["fields"]}
    by["ref"].update(label="Its number", help="what started it, by its number or name")
    by["version"]["label"] = "the version"
    form = proposal_form.parse(doc)
    assert form.problems({**GOOD, "known": "old", "part": "gear"}) == [
        "ref is missing (needed unless known is new); write what started it, by its number or name",
        "version is missing (needed when part is gear); write the version",
    ]
    assert form.problems({k: v for k, v in GOOD.items() if k != "part"}) == [
        "part is missing; write one of: widget, gear, unknown"
    ]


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


# ---------------------------------------------------------------- notes the form is not for

DONE = "completion-request"
APPROVED = ["human/approved/2026-01-01-a.md", "human/approved/2026-01-02-b.md"]


def test_a_note_of_a_type_the_form_is_not_for_is_written(tmp_path):
    err, answer, meta, _ = call(
        tmp_path,
        "require",
        {"type": "Completion-Request", "related": APPROVED},
        form_extra={"not_for": [DONE]},
    )
    assert not err and set(answer) == {"path"}
    assert "part" not in meta and "form_problems" not in meta


def test_in_report_mode_the_answer_has_no_form_key(tmp_path):
    err, answer, meta, _ = call(
        tmp_path,
        "report",
        {"type": DONE, "related": APPROVED},
        form_extra={"not_for": [DONE]},
    )
    assert not err and "form" not in answer and "form_problems" not in meta


@pytest.mark.parametrize(
    "args",
    [
        {},  # no related at all
        {"related": []},
        {"related": ["human/approved/2026-01-01-a.md", "human/denied/x.md"]},
        {"related": ["human/approved/"]},
        {"related": ["human/approved/../denied/x.md"]},
        {"type": "change", "related": APPROVED},  # another type: the form still holds it
    ],
)
def test_a_type_alone_is_no_way_around_the_form(tmp_path, args):
    err, text, _, _ = call(
        tmp_path, "require", {"type": DONE, **args}, form_extra={"not_for": [DONE]}
    )
    assert err and "part is missing" in text


def test_the_fields_the_call_gave_are_named_as_ignored(tmp_path):
    err, answer, meta, _ = call(
        tmp_path,
        "require",
        {"type": DONE, "related": APPROVED, "part": "widget"},
        form_extra={"not_for": [DONE]},
    )
    assert not err and answer["form_ignored"] == ["part"] and "part" not in meta


def test_an_alike_rule_is_not_searched_for_such_a_note(tmp_path):
    older(tmp_path, f"snapshot/proposed/{OLD}", part="widget", problem=GOOD["problem"])
    err, answer, _, _ = call(
        tmp_path,
        "require",
        {"type": DONE, "related": APPROVED, **GOOD},
        form_extra={"alike": RULE, "not_for": [DONE]},
    )
    assert not err and "alike" not in answer and "alike_skipped" not in answer


@pytest.mark.parametrize(
    "value",
    [
        DONE,
        [],
        [3],
        [""],
        [" x"],
        ["a", "A"],
        [f"t{i}" for i in range(11)],
    ],
)
def test_not_for_refusals(tmp_path, value):
    doc = copy.deepcopy(FORM)
    doc["not_for"] = value
    with pytest.raises(proposal_form.FormError, match="not_for") as err:
        proposal_form.load(write_form(tmp_path, doc))
    assert "not_for" in str(err.value)


def test_the_tool_says_which_types_take_no_fields(tmp_path):
    lane = load_settings(settings(tmp_path), contracts="").callers[0].lanes["real"]
    plain = tools_for(lane, None, form_of("require"))["write_proposal"]
    assert "takes none of these fields" not in plain["description"]
    asked = tools_for(lane, None, form_of("require", not_for=(DONE,)))["write_proposal"]
    assert (
        f"A note of type {DONE} whose related names only notes in human/approved/"
        in (asked["description"])
    )
    assert asked["description"].endswith("takes none of these fields.")
    assert asked["inputSchema"]["required"] == plain["inputSchema"]["required"]


# ---------------------------------------------------------------- older notes about the same thing

RULE = {"same": ["part", "known"], "text": "problem", "answer": ["ref"], "days": 30, "max": 3}
ALIKE_FORM = {
    "schema_version": 1,
    "mode": "require",
    "fields": [
        {"name": "part", "options": {"widget": "", "gear": "", "unknown": ""}},
        {"name": "known", "options": {"new": "", "old": "", "unknown": ""}},
        {"name": "problem"},
        {"name": "ref", "needed_when": {"part": ["gear"]}},
    ],
    "alike": RULE,
}
MINE = {"part": "widget", "known": "new", "problem": "the widget is slow"}
NOW = datetime(2030, 6, 30, 12, 0, tzinfo=UTC)
OLD = "2030-06-01-example-old.md"


def older(tmp_path, path=f"snapshot/proposed/{OLD}", body="secret words", **over):
    """An older note at ``path`` under the vault, its front matter ``MINE`` but for ``over``."""
    p = tmp_path / "vault" / path
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = "".join(f"{k}: {json.dumps(v)}\n" for k, v in {**MINE, **over}.items() if v is not None)
    p.write_text(f"---\ntitle: hidden title\n{lines}---\n\n{body}\n")
    return p


def propose(tmp_path, mode="report", rule=RULE, **args):
    """One ``write_proposal`` under the ``alike`` form at :data:`NOW`: (is_error, text)."""
    doc = {**copy.deepcopy(ALIKE_FORM), "mode": mode, "alike": rule}
    p = settings(tmp_path, proposal_form=str(write_form(tmp_path, doc)))
    s = load_settings(p, contracts="")
    vault = Vault(s)
    vault._now = lambda: NOW
    scope = vault._scope(s.callers[0], "real")
    params = {"name": "write_proposal", "arguments": {**NOTE, **MINE, **args}}
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    result = handle_message(vault, scope, msg)["result"]
    return result["isError"], result["content"][0]["text"]


def reported(tmp_path, **kw):
    err, text = propose(tmp_path, **kw)
    assert not err, text
    return json.loads(text)


def paths(answer):
    return [hit["path"] for hit in answer["alike"]]


def alike_with(**over):
    return lambda d: d["alike"].update(over)


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(alike=[]), "nothing else"),
        (alike_with(extra=1), "alike has"),
        (lambda d: d["alike"].pop("max"), "alike has"),
        (alike_with(same=[]), "same is a list of 1 to 4"),
        (alike_with(same="part"), "same is a list of 1 to 4"),
        (alike_with(same=["part"] * 5), "same is a list of 1 to 4"),
        (alike_with(same=["part", "part"]), "same: a field is there twice"),
        (alike_with(same=["nothing"]), "same: no field 'nothing'"),
        (alike_with(same=[["part"]]), "same: no field"),
        (alike_with(same=["problem"]), "same: field problem has no options"),
        (alike_with(text="part"), "text: field part has options"),
        (alike_with(text=["problem"]), "text: no field"),
        (alike_with(answer=[]), "answer is a list of 1 to 3"),
        (alike_with(answer=["ref"] * 4), "answer is a list of 1 to 3"),
        (alike_with(answer=["known"]), "answer: field known has options"),
        (alike_with(days=0), "days is a number from 1 to 3650"),
        (alike_with(days=3651), "days is a number from 1 to 3650"),
        (alike_with(days=True), "days is a number"),
        (alike_with(max=0), "max is a number from 1 to 20"),
        (alike_with(max=21), "max is a number from 1 to 20"),
    ],
)
def test_alike_settings_refused(tmp_path, mutate, needle):
    doc = copy.deepcopy(ALIKE_FORM)
    mutate(doc)
    path = write_form(tmp_path, doc)
    with pytest.raises(proposal_form.FormError, match=needle) as err:
        proposal_form.load(path)
    assert str(path) in str(err.value)


@pytest.mark.parametrize(
    "folder, state",
    [
        ("snapshot/proposed", "waiting"),
        ("snapshot/human/approved", "approved"),
        ("snapshot/human/denied", "denied"),
        ("snapshot/human/completed", "done"),
        ("outbox/proposed", "waiting"),
    ],
)
def test_a_hit_in_each_folder_with_its_state(tmp_path, folder, state):
    older(tmp_path, f"{folder}/{OLD}")
    path = f"{folder.partition('/')[2]}/{OLD}"
    assert reported(tmp_path)["alike"] == [{"path": path, "state": state}]


def test_the_outbox_copy_of_a_note_the_vault_has_is_no_second_hit(tmp_path):
    older(tmp_path, f"outbox/proposed/{OLD}")
    older(tmp_path, f"snapshot/human/denied/{OLD}")
    assert reported(tmp_path)["alike"] == [{"path": f"human/denied/{OLD}", "state": "denied"}]


def test_only_md_files_dated_within_days(tmp_path):
    for name in ("2030-05-31-a.md", "2030-05-30-a.md", "undated.md", "2030-13-01-a.md"):
        older(tmp_path, f"snapshot/proposed/{name}")
    older(tmp_path, "snapshot/proposed/2030-06-29-a.txt")
    older(tmp_path, "snapshot/proposed/sub/2030-06-29-a.md")
    answer = reported(tmp_path)
    assert paths(answer) == ["proposed/2030-05-31-a.md"] and "alike_unread" not in answer


@pytest.mark.parametrize(
    "theirs",
    [
        {"part": "gear"},
        {"known": "old"},
        {"part": "unknown"},
        {"part": None},
        {"problem": "a pulley squeaks"},
        {"problem": None},
    ],
)
def test_no_hit(tmp_path, theirs):
    older(tmp_path, **theirs)
    assert reported(tmp_path)["alike"] == []


def test_case_is_ignored(tmp_path):
    older(tmp_path, part="Widget", problem="The WIDGET, is-slow!")
    assert paths(reported(tmp_path)) == [f"proposed/{OLD}"]


NET = "192.0.2."  # documentation addresses (RFC 5737)


@pytest.mark.parametrize(
    "mine, theirs, hit",
    [
        ("slow", "Slow.", True),  # equal words
        ("slow", "slow today", False),  # one word in common
        ("aa bb cc dd ee", "aa bb cc xx yy", True),  # 3 of 5
        ("aa bb cc dd ee", "aa bb xx yy zz", False),  # 2 of 5
        ("aa bb cc dd", "aa bb xx yy", True),  # 2 of 4: half
        ("aa bb cc", "aa bb xx yy zz ww", True),  # 2 of the shorter 3
        ("aa_bb", "aa bb", True),
        ("aa bb cc dd", "aa aa aa aa bb", True),  # different words count, not repeats
        ("aa aa aa bb cc dd", "aa xx yy zz", False),
        # one word each: a file, an address, a hyphenated name with a number in it
        ("docs/goals.md row aa", "docs/goals.md row bb", True),
        ("docs/goals.md aa", "docs/goals.md bb", False),
        ("docs/goals.md aa", "other/goals.md: aa", True),  # the folder does not count
        (f"disk of {NET}10", f"clock of {NET}11", False),
        (f"disk of {NET}10", f"disk {NET}10 full", True),
        ("app-host-01 disk", "app-host-02 clock", False),
        ("CVE-2026-0001 in aa", "CVE-2026-0002 in bb", False),
        ("CVE-2026-0001 in aa", "aa: cve-2026-0001", True),
        ("read-only export", "read only copy", True),  # a hyphen without a number divides
        ("build_ab12 rule", "rule for ab12 build", True),
        ("the new part of a machine", "the new end of a road", False),  # little words
        ("the new", "the new", False),  # and nothing else: nothing to compare
        ("!!", "??", False),
    ],
)
def test_texts_alike(mine, theirs, hit):
    rule = proposal_form.parse(copy.deepcopy(ALIKE_FORM)).alike
    args = {**MINE, "problem": mine}
    assert (not rule.unsearchable(args) and rule.matches(args, {**MINE, "problem": theirs})) is hit


def test_a_long_text_is_compared_as_a_note_is_read(tmp_path):
    long = " ".join(f"w{i}" for i in range(40))  # over TITLE_MAX characters
    older(tmp_path, problem="x" * 200)
    assert paths(reported(tmp_path, problem="x" * 200 + " tail")) == [f"proposed/{OLD}"]
    older(tmp_path, problem=long)
    assert paths(reported(tmp_path, problem=long)) == [f"proposed/{OLD}"]


@pytest.mark.parametrize(
    "over, named",
    [
        ({"part": "unknown", "gap_part": "a pulley"}, "part"),
        ({"known": "Unknown"}, "known"),
        ({"known": None}, "known"),
        ({"problem": " "}, "problem"),
    ],
)
def test_nothing_to_compare_is_said(tmp_path, over, named):
    older(tmp_path, part="unknown")
    answer = reported(tmp_path, **over)
    assert answer["alike_skipped"] == f"nothing was searched: {named} is missing or unknown"
    assert "alike" not in answer


@pytest.mark.parametrize(
    "args",
    [
        {"ref": f"see {OLD}."},
        {"ref": f"human/denied/{OLD}"},
        {"related": [f"human/denied/{OLD}"]},
        {"related": [OLD]},
    ],
)
def test_an_answered_hit_is_no_problem(tmp_path, args):
    older(tmp_path, f"snapshot/human/denied/{OLD}")
    for mode in proposal_form.MODES:
        answer = reported(tmp_path, mode=mode, **args)
        assert paths(answer) == [f"human/denied/{OLD}"]
        assert answer.get("form", []) == []
        (tmp_path / "vault" / "outbox" / answer["path"]).unlink()  # or the next call finds it


@pytest.mark.parametrize("ref", [f"x{OLD}", f"{OLD}x", "example-old"])
def test_part_of_a_name_answers_nothing(tmp_path, ref):
    older(tmp_path)
    assert len(reported(tmp_path, ref=ref)["form"]) == 1


def test_report_writes_and_counts_require_refuses(tmp_path):
    older(tmp_path, f"snapshot/human/denied/{OLD}")
    line = (
        f"alike: human/denied/{OLD} (denied) is about the same thing: "
        "name it in ref, or change the note"
    )
    answer = reported(tmp_path)
    assert answer["form"] == [line]
    note = (tmp_path / "vault" / "outbox" / answer["path"]).read_text()
    assert "\nform_problems: 1\n" in note
    (tmp_path / "vault" / "outbox" / answer["path"]).unlink()
    err, text = propose(tmp_path, "require")
    assert err and text == f"nothing was written: {line}"
    assert not list((tmp_path / "vault" / "outbox").rglob("*.md"))
    # a missing field and an unanswered hit are named in one refusal
    older(tmp_path, f"snapshot/proposed/{OLD}", part="gear")
    err, text = propose(tmp_path, "require", part="gear")
    assert err and "ref is missing" in text and "alike: proposed/" in text


def test_newest_first_at_most_max_and_the_number_of_the_others(tmp_path):
    folders = ("snapshot/proposed", "snapshot/human/denied", "outbox/proposed")
    for day in range(1, 6):
        older(tmp_path, f"{folders[day % 3]}/2030-06-0{day}-a.md")
    answer = reported(tmp_path)
    assert [p[-15:-5] for p in paths(answer)] == ["2030-06-05", "2030-06-04", "2030-06-03"]
    assert answer["alike_more"] == 2 and len(answer["form"]) == 3
    refs = [p.rpartition("/")[2] for p in paths(answer)]
    (tmp_path / "vault" / "outbox" / answer["path"]).unlink()
    assert reported(tmp_path, related=refs)["form"] == []  # the others are not asked for


def test_a_lane_that_cannot_read_human_gets_the_path_only(tmp_path):
    older(tmp_path, f"snapshot/human/denied/{OLD}")
    lane = load_settings(settings(tmp_path), contracts="").callers[0].lanes["real"]
    assert not lane.readable and lane.writable == ("proposed/",)
    for mode in proposal_form.MODES:
        _, text = propose(tmp_path, mode)
        assert f"human/denied/{OLD}" in text
        assert "hidden title" not in text and "secret words" not in text


def test_what_cannot_be_read_is_counted(tmp_path):
    older(tmp_path)
    proposed = tmp_path / "vault" / "snapshot" / "proposed"
    (proposed / "2030-06-02-link.md").symlink_to(proposed / OLD)
    (proposed / "2030-06-03-broken.md").write_text("---\npart: widget\n")
    (proposed / "2030-06-04-bare.md").write_text("no front matter\n---\n")
    (proposed / "2030-06-05-big.md").write_text("---\n" + "x: y\n" * 200_000 + "---\n")
    older(tmp_path, "snapshot/proposed/2030-06-06 spaced.md")
    answer = reported(tmp_path)
    assert paths(answer) == [f"proposed/{OLD}"] and answer["alike_unread"] == 5


def test_a_big_note_is_read_by_its_head(tmp_path):
    older(tmp_path, body="x" * (1 << 20))
    answer = reported(tmp_path)
    assert paths(answer) == [f"proposed/{OLD}"] and "alike_unread" not in answer


def test_a_folder_that_is_a_link_is_counted(tmp_path):
    older(tmp_path, f"elsewhere/{OLD}")
    human = tmp_path / "vault" / "snapshot" / "human"
    human.mkdir(parents=True)
    (human / "denied").symlink_to(tmp_path / "vault" / "elsewhere")
    answer = reported(tmp_path)
    assert answer["alike"] == [] and answer["alike_unread"] == 1


@pytest.mark.parametrize("limit, value", [("ALIKE_FILES", 2), ("ALIKE_SECONDS", 0)])
def test_the_search_ends_at_its_limits_and_says_so(tmp_path, monkeypatch, limit, value):
    for day in range(1, 6):
        older(tmp_path, f"snapshot/proposed/2030-06-0{day}-a.md")
    monkeypatch.setattr(notevault_mcp, limit, value)
    answer = reported(tmp_path, mode="require", related=[f"2030-06-0{d}-a.md" for d in (4, 5)])
    assert len(answer["alike"]) == value and answer["alike_unread"] == 5 - value
    assert set(answer) <= {"path", "alike", "alike_unread"}


def test_without_alike_the_answer_is_as_before(tmp_path):
    older(tmp_path, f"snapshot/proposed/{OLD}", part="widget", problem=GOOD["problem"])
    for mode, expected in (("report", ["path", "form"]), ("require", ["path"])):
        err, answer, _, _ = call(tmp_path, mode, GOOD)
        assert not err and sorted(answer) == sorted(expected) and answer.get("form", []) == []
