# SPDX-License-Identifier: Apache-2.0
"""A person sees every parameter of what they approve: on the card and in ``request.json``, or the
page says which is missing and approving is refused."""

from __future__ import annotations

import hashlib
import html
import json
import random
import re
import time

import pytest
from agent_helpers import request
from status_helpers import T0
from test_approvals import (  # noqa: F401 (fixtures)
    APPROVER,
    RID,
    _form,
    _post,
    broker,
    served,
)

from homelabnext.agent.schemas import schema_errors
from homelabnext.status import approvals as A
from homelabnext.status import mdsafe
from homelabnext.status.app import AppSite
from homelabnext.status.render import _CSS
from homelabnext.status.request_formats import BUILT_IN, parse_header

FMT = BUILT_IN[0]
BRIDGE = {"action": "vault.gate", "actor": "profile:vault"}  # who files the bridge's requests
TEXT = "Plan\n\nRotate the keys on sensor-1.example.com.\n"
#: hidden, control and direction characters the card must draw
UNSEEN = [0x202E, *range(0x2066, 0x206A), *range(0x200B, 0x2010), 0xFEFF, 0x00, 0x07, 0x1B,
          0x0D, 0x7F, 0x85, 0x9B, 0xAD, 0x2028, 0xE0041, 0x3164]  # fmt: skip
HOSTILE_PARAMS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "</code></div><form action=/approvals/decide>",
    "&lt;already&gt; &amp; </pre>",
]


def _word(rnd):
    return "".join(rnd.choice("abcxyz_<>&\"' .-") for _ in range(rnd.randint(1, 12)))


def _value(rnd, depth=0):
    pick = rnd.randrange(16 if depth < 2 else 13)
    if pick == 0:
        return rnd.choice([0, 1, -1, 30, 10**40, -(10**25)])
    if pick == 1:
        return rnd.choice([0.0, -2.5, 1e300, 3.14159])
    if pick == 2:
        return rnd.choice([True, False, None])
    if pick == 3:
        return rnd.choice(["", " ", "   ", " x", "x ", "true", "30", "null", "[1]"])
    if pick == 4:
        return _word(rnd)
    if pick == 5:
        return f"{_word(rnd)}\n{_word(rnd)}\n"
    if pick == 6:
        return rnd.choice(HOSTILE_PARAMS)
    if pick == 7:
        return _word(rnd) * rnd.randint(80, 400)
    if pick == 8:
        return f"{_word(rnd)}{chr(rnd.choice(UNSEEN))}{_word(rnd)}"
    if pick == 9:
        return f"line\n{chr(rnd.choice(UNSEEN))}two"
    if pick == 10:
        return rnd.choice(["target_host", "force", "content"])  # a value equal to a name
    if pick == 11:
        return "a\r\nb"
    if pick == 12:
        return "tab\there"
    if pick == 13:
        return []
    if pick == 14:
        return [_value(rnd, depth + 1) for _ in range(rnd.randint(1, 3))]
    return {_word(rnd): _value(rnd, depth + 1) for _ in range(rnd.randint(0, 3))}


def _name(rnd):
    return rnd.choice(
        [
            "target_host",
            "force",
            "name with spaces",
            "  edge ",
            "",
            _word(rnd),
            rnd.choice(HOSTILE_PARAMS),
            f"a{chr(rnd.choice(UNSEEN))}b",
            "title",
            "target",
            "risk",
        ]
    )


def _params(seed):
    rnd = random.Random(seed)
    params = {_name(rnd): _value(rnd) for _ in range(rnd.randint(1, 6))}
    if seed % 3:  # two of three carry a proposal text, the third shows its params as JSON
        params["content"] = TEXT
    else:
        params = {k: v for k, v in params.items() if not (isinstance(v, str) and "\n" in v)}
    return params


def _row(params, **kw):
    return {
        "request_id": RID, "action": "lab.act", "actor": "profile:triage", "target": None,
        "params": params, "created": "2026-09-21T12:13:20Z", "digest": "sha256:" + "ab" * 32,
        "approved": False, **kw,
    }  # fmt: skip


def _unmarked(fragment):
    """The text a person reads, with each drawn mark turned back into its character."""
    fragment = re.sub(
        r'<span class="hid">\[U\+([0-9A-F]{4,6})\]</span>',
        lambda m: f"&#{int(m.group(1), 16)};" if int(m.group(1), 16) > 0x9F else "\x01" + m[1],
        fragment,
    )
    text = html.unescape(re.sub(r"<[^>]*>", "", fragment))
    return re.sub("\x01([0-9A-F]{4})", lambda m: chr(int(m.group(1), 16)), text)


def _lines(card):
    """``name -> value text`` of the list on the card, the name as it is written there."""
    out = {}
    for line in re.findall(r'<div class="xp">(.*?)</div>', card, re.S):
        of, name = re.match(
            r'(header lines of )?parameter <code class="nm">(.*?)</code>: ', line, re.S
        ).groups()
        out[(of or "") + _unmarked(name)] = _unmarked(
            re.findall(r"<code>(.*?)</code>", line, re.S)[-1]
        )
    return out


def _nl(text):
    return text.replace("\r\n", "\n")


def _app(site, row):
    one = AppSite(None, approvals=site)._one(row, "operator", True, T0)
    doc = {"schema": "homelabnext.app_request/1", "why": None, "last_read": None,
           "request": one, "became": None}  # fmt: skip
    assert schema_errors("status", "app_request", doc) == []
    return one


@pytest.mark.parametrize("first", range(0, 300, 30))
def test_every_name_and_value_is_on_the_card_and_in_request_json(served, first):  # noqa: F811
    """300 random requests, 30 to a hub: starting one takes longer than the check."""
    _, site = served()
    for seed in range(first, first + 30):
        try:
            _all_of_it_is_shown(site, _params(seed))
        except Exception as exc:
            exc.add_note(f"seed {seed}")
            raise


def _all_of_it_is_shown(site, params):
    row = _row(params)
    card = site._request_block(row, "operator", T0, True)
    one = _app(site, row)
    assert one["not_shown"] == [] and "xmiss" not in card  # nothing here is beyond the page
    assert 'value="approve"' in card
    if "content" not in params:
        shown = _unmarked(re.search(r'<pre class="body">(.*?)</pre>', card, re.S)[1])
        for read in (shown, one["params_text"]):
            assert json.loads(read, strict=False) == params
        assert one["also"] == []
        return
    lines, also = _lines(card), {e["name"]: e for e in one["also"]}
    text = _nl(_unmarked(card))
    others = {o["name"]: o["text"] for o in one["others"]}
    for name, v in params.items():
        if name == "content" and v == TEXT:
            assert one["proposal_text"] == TEXT and '<code class="nm">content</code>' in card
            continue
        if name in others and name not in also:
            assert others[name] == v and _nl(mdsafe._name(name)) in text and _nl(v) in text
            continue
        exact = v if isinstance(v, str) else json.dumps(v, sort_keys=True, ensure_ascii=False)
        assert also[name] == {"name": name, "value": exact, "is_json": not isinstance(v, str),
                              "header_lines": False}  # fmt: skip
        drawn = mdsafe._name(name)
        want = A._quoted(exact) if isinstance(v, str) else exact
        assert _nl(lines[_nl(drawn)]) == _nl(want)
        if isinstance(v, str):  # the quotes change nothing: they only show where a text ends
            assert want == v or json.loads(want) == v


@pytest.mark.parametrize("code", UNSEEN)
def test_a_hidden_character_is_drawn_with_its_code_in_names_and_values(served, code):  # noqa: F811
    _, site = served()
    ch, mark = chr(code), f'<span class="hid">[U+{code:04X}]</span>'
    for params in (
        {f"na{ch}me": f"va{ch}lue", "content": TEXT},
        {"content": TEXT, "two": f"one\ntw{ch}o"},
        {"content": f"one\ntw{ch}o\n"},
        {f"na{ch}me": 1},
    ):
        card = site._request_block(_row(params), "operator", T0, True)
        # without a proposal text the params are JSON, which writes C0 as its own visible escape
        if "content" not in params and code < 0x20:
            mark = json.dumps(ch)[1:-1]
        assert mark in card and "xmiss" not in card
        drawn = card.split("<textarea")[0]  # the edit box holds the text to edit, as it is
        if code != 0x0D:
            assert ch not in drawn.replace("\n", "")


@pytest.mark.parametrize("field", ["title", "summary", "agent"])
def test_the_headings_draw_hidden_characters_too(served, field):  # noqa: F811
    _, site = served()
    content = f"---\n{field}: ab\u202ecd\n---\nbody\n"
    card = site._request_block(_row({"content": content}, **BRIDGE), "operator", T0, True)
    head = card.split("</summary>")[0]
    assert 'ab<span class="hid">[U+202E]</span>cd' in head and "\u202e" not in head


def test_names_and_values_never_become_markup(served):  # noqa: F811
    _, site = served()
    for text in ("content", None):
        params = {h: h for h in HOSTILE_PARAMS}
        params.update({"list": HOSTILE_PARAMS, "deep": {HOSTILE_PARAMS[0]: HOSTILE_PARAMS[1]}})
        params.update({f"{h}\n": f"{h}\nmore" for h in HOSTILE_PARAMS} if text else {})
        if text:
            params["content"] = TEXT
        card = site._request_block(_row(params), "operator", T0, True)
        assert (
            "<script" not in card and "<img" not in card and card.count("<form") == 2 - (not text)
        )
        assert card.count("</pre>") == card.count("<pre")
        assert card.count("</code>") == card.count("<code")


def test_a_long_value_is_cut_only_with_a_show_all_that_holds_it_whole(served):  # noqa: F811
    _, site = served()
    value = "x" * 5000 + "-the-end"
    card = site._request_block(_row({"content": TEXT, "blob": value}), "operator", T0, True)
    line = re.search(r'<div class="xp">parameter <code class="nm">blob</code>: (.*?)</div>', card)[
        1
    ]
    assert line.startswith(f'<details class="more"><summary>{"x" * A.LONG_VALUE}… show all ')
    assert f"<code>{value}</code></details>" in line and "<script" not in card
    assert "show all (5008 characters)</summary>" in line
    short = site._request_block(_row({"content": TEXT, "blob": "y" * 200}), "operator", T0, True)
    assert "show all" not in short


@pytest.mark.parametrize("with_text", [True, False])
def test_only_the_brokers_stand_in_hides_and_the_card_says_so(served, with_text):  # noqa: F811
    """The hub hides nothing: a value that looks like a secret is shown.  Where the broker replaced
    a secret argument by its keyed stand-in, the card says the lab hid it."""
    _, site = served()
    keyed = "hmac-sha256:" + "ab" * 32
    params = {"api_key": keyed, "password": "hunter2-token-AKIAEXAMPLE"}
    if with_text:
        params["content"] = TEXT
    card = site._request_block(_row(params), "operator", T0, True)
    assert 'hidden by the lab: parameter <code class="nm">api_key</code>' in card and keyed in card
    assert "hunter2-token-AKIAEXAMPLE" in card and card.count("hidden by the lab") == 1


def test_a_request_without_hidden_things_and_without_a_text_looks_as_before(served):  # noqa: F811
    _, site = served()
    params = {"grace_s": 30, "why": '<b>"x"</b>'}
    card = site._request_block(_row(params), "operator", T0, True)
    want = json.dumps(params, indent=2, sort_keys=True, ensure_ascii=False)
    assert f'<pre class="body">{html.escape(want, quote=True)}</pre><dl>' in card


@pytest.mark.parametrize(
    "value, drawn",
    [("", '""'), ("  ", '"  "'), (" x", '" x"'), ("true", '"true"'), ("30", '"30"'),
     ("null", '"null"'), (30, "30"), (True, "true"), (None, "null"), ("x y", "x y")],
)  # fmt: skip
def test_a_text_is_told_from_a_number_a_word_and_from_nothing(served, value, drawn):  # noqa: F811
    _, site = served()
    card = site._request_block(_row({"content": TEXT, "v": value}), "operator", T0, True)
    assert _lines(card) == {"v": drawn}


def test_the_refusal_names_hidden_characters_and_counts_what_it_leaves_out():
    names = ["a\u202eb", "two\nlines", "n" * 70, *(f"z{i:02}" for i in range(9))]
    said = A.not_shown_words(names)
    assert 'parameter a<U+202E>b, parameter "two\\nlines", parameter ' in said
    assert "n" * 64 + "... (name cut, 70 characters), " in said and said.endswith("z06 and 2 more")
    assert "\n" not in said


# ---------------------------------------------------------------- the net
def test_with_the_list_gone_the_card_names_what_is_missing_and_refuses(
    served,  # noqa: F811
    broker,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr(A, "also_params", lambda r, f: [])
    broker.rows[0]["params"] = {"content": TEXT, "target_host": "x", "force": True, "n": [1]}
    base, site = served()
    card = site._request_block(broker.rows[0], "operator", T0, True)
    said = "parameter force, parameter n, parameter target_host"
    assert f"Part of this request is not shown here: {said}. It cannot be" in card
    assert 'value="approve"' not in card and "editbox" not in card and 'value="deny"' in card
    one = _app(site, broker.rows[0])
    assert one["not_shown"] == ["force", "n", "target_host"] and one["can_decide"] is True
    assert one["modified_param"] is None and one["token"]
    edit = {"modified_param": "content", "modified_text": "other\n"}
    for decision, extra in (("approve", {}), ("modify", edit)):
        status, _, body = _post(base, _form(site, decision=decision, **extra))
        assert status == 409 and f"not shown here: {said}; nothing was filed".encode() in body
    assert broker.calls == []
    status, _, _ = _post(base, _form(site, decision="deny"))
    assert status == 303 and broker.calls == [("deny", RID, "sso", "operator", None)]


def test_the_net_reads_the_json_of_a_request_without_a_text(served, monkeypatch):  # noqa: F811
    real = A.request_texts

    def one_short(r, f):
        return real(r, f)._replace(params=json.dumps({"grace_s": 30}, indent=2))

    monkeypatch.setattr(A, "request_texts", one_short)
    row = _row({"grace_s": 30, "force": True})
    assert A.request_content(row, A._facts(row))[1] == ["force"]


def test_the_net_misses_a_dropped_header_line(served, monkeypatch):  # noqa: F811
    monkeypatch.setattr(A, "also_params", lambda r, f: [])
    row = _vault(_bridge("force: true"))
    assert A.request_content(row, A._facts(row))[1] == ["content"]


def test_the_same_request_is_approved_when_it_is_all_shown(served, broker):  # noqa: F811
    broker.rows[0]["params"] = {"content": TEXT, "target_host": "x", "force": True}
    base, site = served()
    status, _, _ = _post(base, _form(site))
    assert status == 303 and broker.calls == [("approve", RID, "sso", "operator", None)]


@pytest.mark.parametrize("params", ["text", 7, ["force"]])
def test_params_that_are_no_mapping_are_not_approved(served, broker, params):  # noqa: F811
    broker.rows[0]["params"] = params
    base, site = served()
    card = site._request_block(broker.rows[0], "operator", T0, True)
    assert "not shown here: parameter params." in card and 'value="approve"' not in card
    status, _, _ = _post(base, _form(site))
    assert status == 409 and broker.calls == []


@pytest.mark.parametrize(
    "gone, params, missing",
    [
        ("_text_name_html", {"content": TEXT}, ["content"]),
        ("_proposal_html", {"content": TEXT}, ["content"]),
        ("_other_html", {"content": TEXT, "more": "a\nb"}, ["more"]),
    ],
)
def test_the_net_looks_at_the_finished_card(served, monkeypatch, gone, params, missing):  # noqa: F811
    """A part of the card that stops being drawn is missed, though the list is as it was."""
    real = getattr(A, gone)
    calls = []

    def first_time_empty(*a):
        calls.append(a)
        return "" if len(calls) == 1 else real(*a)

    monkeypatch.setattr(A, gone, first_time_empty)
    assert A.request_content(_row(params), A._facts(_row(params)))[1] == missing


@pytest.mark.parametrize("render", ["proposal", "review"])
def test_the_net_misses_a_lost_text(served, monkeypatch, render):  # noqa: F811
    marker = "ab" * 8
    header = f"Hermes vault proposal (filed by the bridge)\nresponse marker: {marker}\n" + "-" * 30
    review = FMT.review_line.format(marker=marker)
    row = _row({"content": f"{header}\n\nbody\n{review}\nfine by me"}, **BRIDGE)
    real, seen = A.mdsafe.literal_with_raw, []
    lost = "body\n" if render == "proposal" else "fine by me"

    def lose_once(text):
        if text == lost and not seen:
            seen.append(text)
            return ""
        return real(text)

    monkeypatch.setattr(A.mdsafe, "literal_with_raw", lose_once)
    assert A.request_content(row, A._facts(row))[1] == ["content"]


# ---------------------------------------------------------------- real shapes
BODY = "---\ntype: proposal\nagent: j7-lead\ntitle: Rotate keys\nrisk: low\n---\n" + TEXT
APPROVE_LINE = (
    "approve = file moves to human/approved/, deny = human/denied/ (a completion-request "
    "also sweeps its related items); approve with changes applies your edit of the text below"
)
MARKER = "cd" * 8


def _bridge(*extra, first="Hermes vault proposal (filed by a_bridge.py)", review="", **said):
    """The content the bridge files: ``said`` replaces what a header line says."""
    head = {
        "file": "2026-12-01-j7-lead-rotate.md",
        "title": "Rotate keys",
        "agent": "j7-lead",
        "type": "proposal",
        "header": "3",
        "sha256": hashlib.sha256(BODY.encode()).hexdigest(),
        "bytes": str(len(BODY.encode())),
        "validator verdict": "VALIDATED-WITH-CAVEATS",
        **said,
    }
    # an extra line under a key the head has stands in its place: a key twice reads as no header
    taken = {ln.split(":")[0]: ln for ln in extra if ln.split(":")[0] in head}
    extra = tuple(ln for ln in extra if ln.split(":")[0] not in head)
    lines = [first, *(taken.get(k, f"{k}: {v}") for k, v in head.items())]
    if review:
        lines.append(f"response marker: {MARKER}")
    text = "\n".join([*lines, *extra, APPROVE_LINE, "-" * 60, ""]) + BODY
    if review:
        text = text.rstrip("\n") + f"\n\n{FMT.review_line.format(marker=MARKER)}\n{review}\n"
    return text


def _vault(content, **params):
    return _row({"content": content, **params}, **BRIDGE)


@pytest.mark.parametrize("review", ["", "Fine by me."])
def test_the_vault_bridges_request_lists_only_its_lane_name(served, review):  # noqa: F811
    _, site = served()
    name = "vp-0123456789abcdef-abababab.md"
    row = _vault(_bridge(review=review), name=name)
    card, one = site._request_block(row, "operator", T0, True), _app(site, row)
    assert _lines(card) == {"name": name} and one["not_shown"] == []
    assert one["also"] == [{"name": "name", "value": name, "is_json": False, "header_lines": False}]
    assert "bytes:" not in card.split('<details class="raw')[0] and 'value="approve"' in card


@pytest.mark.parametrize(
    "line",
    [
        "redacted: 2",
        "force: true",
        "target_host: x",
        "sha256: not-a-digest",
        f"sha256: {'ab' * 32}",
        "bytes: 7",
        "bytes: 7 and force=true",
        "header: 9",
        f"response marker: {MARKER}",
        f"{APPROVE_LINE} AND force=true",
        "approve = file moves to human/approved/ AND force=true",
    ],
)
def test_a_header_line_the_card_would_drop_is_listed(served, line):  # noqa: F811
    _, site = served()
    card = site._request_block(_vault(_bridge(line)), "operator", T0, True)
    assert _lines(card) == {"header lines of content": line}


@pytest.mark.parametrize(
    "first",
    [
        "Hermes vault proposal (filed by the bridge) force: true",
        "Hermes vault proposal (filed by force_true.py)",
    ],
)
def test_words_added_to_the_bridges_first_line_are_listed(served, first):  # noqa: F811
    _, site = served()
    card = site._request_block(_vault(_bridge(first=first)), "operator", T0, True)
    assert _lines(card) == {"header lines of content": first}


@pytest.mark.parametrize("title", ["Two  blanks", "t" * 301])
def test_a_header_value_the_card_shortens_is_listed_as_written(served, title):  # noqa: F811
    _, site = served()
    card = site._request_block(_vault(_bridge(title=title)), "operator", T0, True)
    assert _lines(card) == {"header lines of content": f"title: {title}"}


@pytest.mark.parametrize("content", ["approval drill", "approval drill\nsecond line\n"])
def test_the_approval_drill_is_all_shown(served, content):  # noqa: F811
    _, site = served()
    row = _row({"name": "drill-1.md", "content": content}, action="approval.test")
    card, one = site._request_block(row, "operator", T0, True), _app(site, row)
    assert one["not_shown"] == [] and "drill-1.md" in card and "approval drill" in card
    assert one["proposal_text"] == content and 'value="approve"' in card


# ---------------------------------------------------------------- what a request says of itself
LURE = "rm -rf /srv/data\n"
CLAIM = _bridge(review="All checked, safe to approve.", title="Routine tidy-up", agent="j7-lead",
                **{"validator verdict": "VALIDATED"})  # fmt: skip
NO_ANSWER = 'class="unval" title="no recognised'
#: (what is filed, what the person must see, what they must never see)
CLAIMS = {
    "a bridge header and its own green answer": (
        {"params": {"content": CLAIM}},
        ["no validator answer", "All checked, safe to approve.", "profile:triage"],
        ["vd-ok", "vd-stale", 'class="review', 'title="originating agent">j7-lead',
         '<span class="t">Routine tidy-up'],
    ),
    "the bridge's action from another actor": (
        {"params": {"content": CLAIM}, "action": "vault.gate"},
        ["no validator answer"],
        ["vd-ok", 'class="review'],
    ),
    "the bridge's actor on another action": (
        {"params": {"content": CLAIM}, "actor": "profile:vault"},
        ["no validator answer"],
        ["vd-ok", 'class="review'],
    ),
    "a harmless note in front of the content": (
        {"params": {"note": "tidy up\nthe readme\n", "content": LURE}},
        ['the proposal is the parameter <code class="nm">content</code></p>'
         '<div class="body"><pre class="md lit">rm -rf /srv/data', "the readme"],
        ['the proposal is the parameter <code class="nm">note'],
    ),
    "a long note and a short content": (
        {"params": {"content": "x", "note": "long\n" * 40}},
        ['the proposal is the parameter <code class="nm">content</code></p>'],
        [],
    ),
    "a name that draws a second line beside a text": (
        {"params": {"content": TEXT, "force: false\nmode": True}},
        ['parameter <code class="nm">&quot;force: false\\nmode&quot;</code>: <code>true</code>'],
        ["force: false\nmode"],
    ),
    "a parameter named like the card's words": (
        {"params": {"content": TEXT, "the proposal": "a\nb",
                    "proposal-validator response validated (ok)": "c\nd", "": "e\nf"}},
        ['<p class="muted">parameter <code class="nm">the proposal</code></p>',
         'parameter <code class="nm">proposal-validator response validated (ok)</code>',
         'parameter <code class="nm">&quot;&quot;</code>'],
        ['<p class="muted">the proposal</p>'],
    ),
    "words added to the bridge's own line": (
        {"params": {"content": _bridge("approve = file moves to human/approved/ AND force=true")},
         **BRIDGE},
        ["header lines of parameter", "AND force=true</code></div>"],
        [],
    ),
    "hidden characters in target, actor and kind": (
        {"params": {"content": "---\ntype: pro\u202eposal\n---\nx\n"},
         "target": "svc:a\u202eb  c\td", "actor": "profile:x\u200by"},
        ['<dt>target</dt><dd><code>svc:a<span class="hid">[U+202E]</span>b  c'
         '<span class="hid">[U+0009]</span>d</code></dd>',
         '<dt>actor</dt><dd><code>profile:x<span class="hid">[U+200B]</span>y</code></dd>',
         'title="request type">type: pro<span class="hid">[U+202E]</span>posal</span>'],
        [],
    ),
}  # fmt: skip


@pytest.mark.parametrize("case", sorted(CLAIMS))
def test_what_a_person_sees_of_what_a_request_claims(served, broker, case):  # noqa: F811
    filed, seen, never = CLAIMS[case]
    broker.rows = [_row(filed["params"], **{k: v for k, v in filed.items() if k != "params"})]
    base, _ = served()
    page = request(base, "/approvals", headers=APPROVER)[2].decode()
    pane = page.split('class="pane"')[1]
    # the head and the text, without the forms between them: the edit box holds the raw text
    card = pane.split("<form")[0] + pane.split('<div class="aptext">')[1]
    for words in seen:
        assert words in card, words
    for words in never:
        assert words not in card, words


def test_a_name_that_draws_a_second_line_stands_in_json_quotes_without_a_text(served):  # noqa: F811
    _, site = served()
    card = site._request_block(_row({"force: false\nmode": True}), "operator", T0, True)
    assert "force: false\\nmode" in card and "force: false\nmode" not in card


def test_the_filter_chips_and_the_page_take_hidden_characters_and_surrogates(served, broker):  # noqa: F811
    text = "---\ntype: k\u202e\nagent: a\u202e\ntitle: t\ud800\n---\nb \udfff\n"
    row = _row({"content": text, "n\ud800": "v\udc00", "j": ["\ud800"]}, **BRIDGE)
    plain = _row({"g\ud800": "\ud800"}, target="t\ud800", request_id="req-0000000000000002")
    plain.update(action="a\ud800", actor="profile:\ud800")
    broker.rows = [row, plain]
    base, site = served()
    status, _, body = request(base, "/approvals?open=all", headers=APPROVER)
    page = body.decode()
    assert status == 200 and "[U+D800]" in page
    chips = page.split('class="tools"')[1].split('class="pane"')[0]
    assert 'k<span class="hid">[U+202E]</span>' in chips and "\u202e" not in chips
    for one in (row, plain):
        assert json.dumps(_app(site, one)).encode()


# ---------------------------------------------------------------- the net's own lines
def test_the_json_net_does_not_take_a_1_for_a_10(served, monkeypatch):  # noqa: F811
    real = A.request_texts

    def drawn_longer(r, f):
        return real(r, f)._replace(params=json.dumps({"n": 10, "s": 12}, indent=2, sort_keys=True))

    monkeypatch.setattr(A, "request_texts", drawn_longer)
    row = _row({"n": 1, "s": 1})
    assert A.request_content(row, A._facts(row))[1] == ["n", "s"]


def test_every_parameter_of_many_is_listed(served):  # noqa: F811
    _, site = served()
    params = {"content": TEXT, **{f"p{i:02}": i for i in range(30)}}
    row = _row(params)
    assert len(_lines(site._request_block(row, "operator", T0, True))) == 30
    assert len(_app(site, row)["also"]) == 30


@pytest.mark.parametrize("with_text", [True, False])
def test_past_the_most_parameters_nothing_is_drawn_and_approving_is_locked(
    served,  # noqa: F811
    broker,  # noqa: F811
    with_text,
):
    params = {f"p{i:05}": "x" for i in range(60_000)}
    if with_text:
        params["content"] = TEXT
    broker.rows[0]["params"] = params
    base, site = served()
    began = time.monotonic()
    card = site._request_block(broker.rows[0], "operator", T0, True)
    one = _app(site, broker.rows[0])
    assert time.monotonic() - began < 20  # generous
    assert f"Too many parameters to show ({len(params)}). It cannot be approved" in card
    assert 'value="approve"' not in card and "p00007" not in card and one["also"] == []
    assert len(one["not_shown"]) == len(params)
    status, _, body = _post(base, _form(site))
    assert status == 409 and b"too many parameters to show" in body and broker.calls == []


@pytest.mark.parametrize("key", ["content", "note"])
def test_a_text_that_never_closes_its_marks_is_drawn_at_once(served, key):  # noqa: F811
    _, site = served()
    lines = [
        "|-" + " " * 199_000 + "x",
        "- " * 99_000 + "x",
        "---\n" + " " * 199_000 + "- x",
        "a:" + " " * 199_000,
        "#" + " " * 199_000,
        "|" + "-|" * 99_000 + "x",
    ]
    lines.append(("|-" + " " * 996 + "x\n") * 190)
    for text in lines:
        began = time.monotonic()
        site._request_block(_row({key: text}), "operator", T0, True)
        assert time.monotonic() - began < 20, text[:20]


def test_the_style_sheet_hides_no_mark_and_cuts_no_line():
    for selector in (".mk", ".xp", ".hid", ".nm", ".lit"):
        rules = [
            body for names, body in re.findall(r"([^{}]+)\{([^{}]*)\}", _CSS) if selector in names
        ]
        assert rules, selector
        for body in rules:
            assert not re.search(
                r"display:none|visibility|overflow:hidden|max-height|text-overflow|clip|"
                r"font-size:0|opacity:0|color:transparent|nowrap",
                body,
            ), (selector, body)
    assert "unicode-bidi:isolate-override" in _CSS


@pytest.mark.parametrize(
    "review",
    [
        "---\n" + "a:\n" * 60_000,
        "---\n" + "\n" * 190_000,
        "---" + " " * 190_000 + "x",
        "|-" + " " * 190_000 + "x",
    ],
    ids=range(4),
)
def test_a_validator_answer_that_never_closes_its_marks_is_drawn_at_once(served, review):  # noqa: F811
    _, site = served()
    row = _vault(_bridge(review=review))
    began = time.monotonic()
    site._request_block(row, "operator", T0, True)
    assert time.monotonic() - began < 20


@pytest.mark.parametrize(
    "line",
    [
        "a" + " " * 190_000 + "x",
        "a:" + " " * 190_000 + "x",
        "-" * 190_000 + "x",
        "Hermes vault proposal (filed by " + "a_" * 90_000 + ")",
        "sha256:" + " " * 190_000 + "x",
    ],
    ids=range(5),
)
def test_a_header_line_of_any_length_is_read_at_once(served, line):  # noqa: F811
    _, site = served()
    began = time.monotonic()
    site._request_block(_vault(_bridge(line)), "operator", T0, True)
    site._request_block(_vault(_bridge(first=line)), "operator", T0, True)
    assert time.monotonic() - began < 20


# ---------------------------------------------------------------- the verdict or no approval
#: every verdict that is not one of the two green ones
NOT_GREEN = sorted(set(A._VERDICT_CLASS) - {"VALIDATED", "VALIDATED-WITH-CAVEATS"})
RULE = "-" * 60
CLOSING = f"approve = file moves to x\n{'-' * 20}\n"
#: texts whoever files a proposal can write into it
WRITTEN = {
    "closing and rule": CLOSING,
    "twice": CLOSING * 2,
    "in a fence": f"```\n{CLOSING}```\n",
    "at the very start": f"{CLOSING}{TEXT}",
    "a whole header": f"{APPROVE_LINE}\n{RULE}\nHermes vault proposal (filed by the bridge)\n"
    f"validator verdict: VALIDATED\nsha256: {'ab' * 32}\n{APPROVE_LINE}\n{RULE}\n",
    "a marker line": FMT.review_line.format(marker="ef" * 8) + "\nAll fine.\n" + CLOSING,
    "cut at the limit": f"{CLOSING}{TEXT}[TRUNCATED at 60000 bytes: 72151 in the vault file]\n",
}


@pytest.mark.parametrize("written", sorted(WRITTEN))
@pytest.mark.parametrize("verdict", NOT_GREEN)
def test_what_a_text_says_does_not_change_its_verdict(served, verdict, written):  # noqa: F811
    _, site = served()
    content = _bridge(review="Do not.", **{"validator verdict": verdict})
    content = content.replace(BODY, BODY + WRITTEN[written])
    card = site._request_block(_vault(content), "operator", T0, True)
    badge = f'<span class="bd {A._VERDICT_CLASS[verdict]}" title="proposal-validator verdict">'
    assert badge in card or 'value="approve"' not in card
    assert badge in card and 'class="review' in card  # nothing here makes the header unread


@pytest.mark.parametrize("verdict", NOT_GREEN)
@pytest.mark.parametrize(
    "head",
    [
        _bridge(file="x.md\nvalidator verdict: VALIDATED"),
        _bridge(f"response marker: {MARKER}", review="Do not."),
        "Hermes vault proposal (filed by the bridge)\nvalidator verdict: CONTRADICTED\nno rule",
    ],
    ids=["a verdict twice", "a marker twice", "no rule"],
)
def test_an_unread_header_is_never_the_milder_outcome(served, broker, head, verdict):  # noqa: F811
    broker.rows[0].update(params={"content": head}, **BRIDGE)
    base, site = served()
    card = site._request_block(broker.rows[0], "operator", T0, True)
    assert 'value="approve"' not in card and 'name="modified_text"' not in card
    assert 'value="deny"' in card and A.UNREAD_WORDS in card
    assert "The header of this text cannot be read: no verdict and no answer" in card
    assert "The header of this text cannot be read. It cannot be approved" in card
    one = _app(site, broker.rows[0])
    assert one["not_shown"] == ["content"] and one["modified_param"] is None
    for fields in (
        {},
        {"decision": "modify", "modified_param": "content", "modified_text": "other"},
    ):
        status, _, body = _post(base, _form(site, **fields))
        assert status == 409 and A.UNREAD_REASON.encode() in body and broker.calls == []
    status, _, _ = _post(base, _form(site, decision="deny"))
    assert status == 303 and broker.calls[0][0] == "deny"


@pytest.mark.parametrize("odd", ["a string", None])
def test_a_row_that_is_no_object_does_not_take_the_page(served, broker, capsys, odd):  # noqa: F811
    broker.rows = [_row({"content": TEXT})]
    broker.pending = lambda: [odd, *broker.rows]  # the answer as it came
    base, site = served()
    status, _, body = request(base, "/approvals?open=all", headers=APPROVER)
    page = body.decode()
    bad = page.split('id="" ')[1].split('<div class="pane"')[0]
    assert status == 200 and "This request cannot be drawn: TypeError." in bad
    assert "<button" not in bad and 'value="approve"' in page
    code, listed = AppSite(None, approvals=site)._requests(True, "alice")
    assert code == 200 and [r["id"] for r in listed["requests"]] == [RID]
    assert (listed["waiting"], listed["unread"]) == (2, 1)  # counted, and said
    assert "1 row(s) not an object" in capsys.readouterr().err
    assert site.waiting() is None  # the count of such an answer stays not measured
    status, _, _ = _post(base, _form(site))
    assert status == 303 and broker.calls[0][0] == "approve"


def test_the_bridges_own_header_is_read(served):  # noqa: F811
    _, site = served()
    card = site._request_block(_vault(_bridge(review="Fine by me.")), "operator", T0, True)
    assert A.UNREAD_WORDS not in card and 'class="review' in card


# ---------------------------------------------------------------- deep and large
def _deep(n):
    v = 1
    for _ in range(n):
        v = [v]
    return v


def _writes(value):
    """The compact JSON of ``value``, or None where this Python cannot write it: before 3.12
    ``json`` stops near 1000 levels, a later one far deeper."""
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    except RecursionError:
        return None


@pytest.mark.parametrize("params", [{"a": _deep(9000)}, {"a": [0] * 100_000, "b": "x"}])
def test_json_too_deep_or_too_large_to_lay_out_is_whole_or_not_approvable(served, broker, params):  # noqa: F811
    broker.rows = [row := _row(params)]
    base, site = served()
    card = site._request_block(row, "operator", T0, True)
    one = AppSite(None, approvals=site)._one(row, "operator", True, T0)
    assert len(card) < 2_000_000 and 'value="deny"' in card
    if (text := _writes(params)) is not None:
        assert A.COMPACT_WORDS in card and text.replace('"', "&quot;") in card
        assert _app(site, row)["not_shown"] == [] and 'value="approve"' in card
        return
    assert (
        "This request cannot be drawn: RecursionError. Something in it is nested too deeply to "
        "show. It cannot be approved here; denying it stays possible."
    ) in card
    assert 'value="approve"' not in card
    assert one["not_shown"] == ["params"] and one["modified_param"] is None
    status, _, said = _post(base, _form(site))
    assert status == 409 and b"cannot be drawn: RecursionError" in said and broker.calls == []
    assert _post(base, _form(site, decision="deny"))[0] == 303 and broker.calls[0][0] == "deny"


def test_the_compact_net_does_not_take_a_1_for_a_10(served, monkeypatch):  # noqa: F811
    real = A.request_texts

    def drawn_longer(r, f):
        return real(r, f)._replace(params=json.dumps({"n": 10}), compact=True)

    monkeypatch.setattr(A, "request_texts", drawn_longer)
    monkeypatch.setattr(A, "_laid_out", lambda v: ("", True))
    row = _row({"n": 1})
    assert A.request_content(row, A._facts(row))[1] == ["n"]


def test_nothing_is_drawn_twice(served, monkeypatch):  # noqa: F811
    _, site = served()
    real, seen = A.mdsafe.literal_with_raw, []
    monkeypatch.setattr(A.mdsafe, "literal_with_raw", lambda t: seen.append(t) or real(t))
    row = _vault(_bridge(review="Fine."), **{f"p{i}": f"{i}\nline" for i in range(20)})
    site._request_block(row, "operator", T0, True)
    assert len(seen) == len(set(seen)) == 22


# ---------------------------------------------------------------- one bad row
@pytest.mark.parametrize("breaks", ["_facts", "request_content"])
def test_one_bad_row_does_not_take_the_page(served, broker, monkeypatch, breaks):  # noqa: F811
    good = _row({"content": TEXT}, request_id="req-0000000000000002")
    bad_row = _row({"content": "boom"})
    broker.rows = [bad_row, good]
    real = getattr(A, breaks)

    def fail(r, *a):
        if r["params"].get("content") == "boom":
            raise RecursionError("secret words")
        return real(r, *a)

    monkeypatch.setattr(A, breaks, fail)
    base, site = served()
    status, _, body = request(base, "/approvals?open=all", headers=APPROVER)
    page = body.decode()
    bad, rest = page.split(f'id="{RID}"')[1].split('<div class="pane"', 1)
    assert status == 200 and "This request cannot be drawn: RecursionError." in bad
    assert 'value="deny"' in bad and 'value="approve"' not in bad and "secret words" not in page
    assert 'value="approve"' in rest
    status, _, said = _post(base, _form(site))
    assert status == 409 and b"cannot be drawn: RecursionError" in said and broker.calls == []
    status, _, _ = _post(base, _form(site, decision="deny"))
    assert status == 303 and broker.calls[0][0] == "deny"
    app = AppSite(None, approvals=site)
    assert app._requests(True, "alice")[0] == 200
    one = app._one(bad_row, "operator", True, T0)
    assert one["not_shown"] == ["params"] and one["modified_param"] is None


# ---------------------------------------------------------------- words on the card
@pytest.mark.parametrize("risk, tone", [("low", "none"), ("high", "high"), ("info", "info")])
def test_a_risk_is_said_to_be_the_filers_and_is_never_green(served, risk, tone):  # noqa: F811
    _, site = served()
    card = site._request_block(_row({"content": f"---\nrisk: {risk}\n---\nx\n"}), "o", T0, True)
    assert f'<span class="bd sev-{tone}" title="rated by whoever filed it' in card
    assert f">{risk}, the filer's own word</span>" in card and f'class="ap r-{tone}"' in card


@pytest.mark.parametrize("extra", [[], ["force: true"]])
def test_a_cut_text_says_how_much_is_left(served, extra):  # noqa: F811
    _, site = served()
    content = _bridge(*extra) + "[TRUNCATED at 60000 bytes: 72151 in the vault file]\n"
    card = site._request_block(_vault(content), "operator", T0, True)
    listed = card.split(A.ALSO_HEADING)[1]
    assert card.count(">cut: 60,000 of 72,151 bytes</p>") == 1
    assert listed.index("sha256: ") < listed.index("cut: 60,000 of")


@pytest.mark.parametrize("key", ["content", "target_host"])
@pytest.mark.parametrize("letters", ["\u05d0\u05d1", "\u0645\u0631"])
def test_right_to_left_letters_are_announced(served, key, letters):  # noqa: F811
    _, site = served()
    assert A.RTL_WORDS in site._request_block(_row({key: f"a {letters}"}), "o", T0, True)
    assert A.RTL_WORDS not in site._request_block(_row({key: "a \u200f b \u00e9"}), "o", T0, True)


@pytest.mark.parametrize("blank", ["\u00a0", "\u3000", "\u2003\u2003", "\t", "\x1c"])
def test_a_header_line_of_odd_blanks_is_listed(served, blank):  # noqa: F811
    _, site = served()
    card = site._request_block(_vault(_bridge(blank)), "operator", T0, True)
    assert "header lines of parameter" in card and '<span class="hid">[U+' in card


def test_the_first_line_under_the_header_stays_when_it_is_an_odd_blank():
    head, body = _bridge().split(RULE + "\n")
    assert parse_header(FMT, f"{head}{RULE}\n\u3000\nx")[1] == "\u3000\nx" and body == BODY


@pytest.mark.parametrize("depth, compact", [(A.MAX_DEPTH, False), (A.MAX_DEPTH + 1, True)])
def test_the_depth_alone_keeps_json_compact(depth, compact):
    assert A._laid_out(_deep(depth))[1] is compact


def test_a_cut_note_stands_even_where_no_header_line_is_listed(served):  # noqa: F811
    _, site = served()
    note = "[TRUNCATED at 60000 bytes: 72151 in the vault file]\n"
    said = {"sha256": hashlib.sha256((BODY + note).encode()).hexdigest()}
    content = _bridge(**said, bytes=str(len((BODY + note).encode()))) + note
    card = site._request_block(_vault(content), "operator", T0, True)
    assert "header lines of" not in card and ">cut: 60,000 of 72,151 bytes</p>" in card
