# SPDX-License-Identifier: Apache-2.0
"""The Approvals page as the old approvals board: colour coding by risk and kind, filters, sort and
expand through the query string, an Edit-before-approving box beside Approve and Deny (and no bulk
approve), hostile text inert, WCAG AA colour tokens, and a page that works on a phone -- every one
of them a plain link or form that works with the page's one small script off."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import quote

import pytest
from agent_helpers import HOSTILE, request
from status_helpers import T0
from test_approvals import APPROVER, VIEWER, _form, _post, broker, served  # noqa: F401

from homelabnext.status.model import iso
from homelabnext.status.render import _CSS

LONG = (
    "---\ntype: proposal\nagent: j7-lead\nseverity: high\ntitle: Rotate the sensor keys\n"
    "summary: keys older than 90 days\n---\n# Plan\n\n| host | age |\n|---|---|\n| a | 91 |\n\n"
    "```\nsudo rotate --all\n```\n\n- step one\n- step two\n"
)


def _row(n, *, text=None, age=300, action="proposal.file", actor="profile:j7", **extra):
    return {
        "request_id": f"req-{n:016x}",
        "action": action,
        "actor": actor,
        "target": "lane:proposals",
        "params": {"name": f"p{n}.md", "content": text} if text else {"grace_s": n},
        "created": iso(T0 - age),
        "digest": "sha256:" + f"{n:02x}" * 32,
        "approved": False,
        **extra,
    }


def _fm(**kw):
    head = "".join(f"{k}: {v}\n" for k, v in kw.items())
    return f"---\n{head}---\nbody text\n"


@pytest.fixture
def board(broker):  # noqa: F811
    broker.rows = [
        _row(1, text=LONG, age=100000),
        _row(
            2,
            text=_fm(
                type="completion-request", agent="example-writer", risk="low", title="Close A"
            ),
            actor="example-writer",
        ),
        _row(
            3,
            text=_fm(type="escalation", agent="soc", severity="critical", title="Bad"),
            age=900,
            actor="soc",
        ),
        _row(
            4,
            text=_fm(type="request-for-support", agent="soc", title="Need help"),
            age=5000,
            actor="soc",
        ),
        _row(5, action="service.restart", age=400000),
        _row(
            6,
            text=_fm(type="proposal", agent="j7-lead", risk="medium", title="M"),
            age=60,
            actor="j7-lead",
        ),
    ]
    return broker


@pytest.fixture
def rated(broker):  # noqa: F811
    broker.rows = [
        _row(1, text=_fm(type="proposal", agent="a", severity="info", title="I")),
        _row(2, text=_fm(type="proposal", agent="a", severity="Informational", title="I2")),
        _row(3, text=_fm(type="proposal", agent="a", risk="moderate", title="M"), actor="soc"),
        _row(4, text=_fm(type="proposal", agent="a", title="none given")),
        _row(5, text=_fm(type="proposal", agent="a", severity="banana", title="B")),
    ]
    return broker


def _get(base, query="", headers=APPROVER):
    status, hdrs, body = request(base, "/approvals" + query, headers=headers)
    assert status == 200
    return body.decode(), hdrs


def _markup(html: str) -> str:
    """The page without its one inline script: what a browser with scripting off is left with."""
    head, _, rest = html.partition("<script>")
    return head + rest.partition("</script>")[2]


def test_risk_and_kind_are_colour_coded_from_the_requests_own_fields(served, board):  # noqa: F811
    base, _ = served()
    html, _ = _get(base)
    card = lambda n: html.split(f'id="req-{n:016x}"')[1].split('<div class="pane"')[0]  # noqa: E731
    assert 'class="ap r-high"' in card(1) and ">high, the filer's own word</span>" in card(
        1
    ).replace("&#x27;", "'")
    assert "kind-done" in card(2) and 'class="ap r-none"' in card(2)  # their "low" is not green
    assert "sev-low" not in card(2) and ">low, the filer" in card(2)
    assert "sev-critical" in card(3) and "kind-esc" in card(3)
    assert "kind-sup" in card(4) and "sev-" not in card(4) and "unrated" not in card(4)
    assert "r-none" in card(5) and "kind-act" in card(5) and "service.restart" in card(5)
    assert "kind-prop" in card(6) and "sev-medium" in card(6)
    assert "Rotate the sensor keys" in card(1) and "keys older than 90 days" in card(1)
    assert "no validator answer" in card(1)  # not the bridge's filing
    assert 'class="age-3"' in card(5) and 'class="age-1"' in card(1)  # 4.6d red, 1.1d amber
    assert "Needs your approval" in html and '<span class="cnt" data-total="6">6</span>' in html


def test_long_markdown_renders_tables_and_code_safely_and_cards_expand_by_query(served, board):  # noqa: F811
    base, _ = served()
    html, _ = _get(base)
    assert "<details>" in html and "<details open>" not in html  # collapsed by default
    assert ' style="' not in html  # the page's own policy blocks an inline style
    assert '<span class="mk">|</span> host <span class="mk">|</span> age' in html
    assert "<code>sudo rotate --all</code>" in html
    assert '<span class="mk">-</span> step one' in html and "show raw" in html
    opened, _ = _get(base, "?open=all")
    assert opened.count("<details open>") == 6 and "collapse all" in opened
    one, _ = _get(base, "?request=req-0000000000000003")
    assert one.count("<details open>") == 1


@pytest.mark.parametrize("query", ["", "?open=all", "?request=req-0000000000000002"])
@pytest.mark.parametrize("risk", ["critical", "high", "medium", "low", "info", None])
def test_approve_and_deny_stand_under_the_title_and_the_text_below_them(served, board, query, risk):  # noqa: F811
    text = f"---\ntitle: {'a long title ' * 15}\n{f'severity: {risk}' if risk else 'x: y'}\n---\n{LONG * 30}"
    c = _card(_vget(served, board, [_row(1), _row(2, text=text)], query), 2)
    order = ["</summary></details>", 'value="deny"', 'value="approve"', '<div class="aptext">']
    assert [c.count(mark) for mark in order] == [1] * 4  # one set of buttons
    head, _deny, _approve, end = (c.index(mark) for mark in order)
    assert head < _deny < _approve < end and "sudo rotate --all" not in c[:head]
    assert "sudo rotate --all" in c[end:] and "<dl>" in c[end:] and "<form" not in c[end:]


def test_filters_and_sort_by_query_string(served, board):  # noqa: F811
    base, _ = served()
    ids = lambda h: re.findall(r'<div class="pane" id="(req-\w+)"', h)  # noqa: E731
    assert len(ids(_get(base)[0])) == 6
    html, _ = _get(base, "?risk=critical")
    assert (
        ids(html) == ["req-0000000000000003"]
        and '<span class="cnt" data-total="6">1 of 6</span>' in html
    )
    assert ids(_get(base, "?risk=unrated")[0]) == [f"req-{n:016x}" for n in (4, 5)]
    assert ids(_get(base, "?kind=completion-request")[0]) == ["req-0000000000000002"]
    assert ids(_get(base, "?agent=soc")[0]) == [f"req-{n:016x}" for n in (3, 4)]
    assert ids(_get(base, "?sort=oldest")[0])[0] == "req-0000000000000005"
    assert ids(_get(base, "?sort=newest")[0])[0] == "req-0000000000000006"
    assert ids(_get(base, "?sort=risk")[0])[:2] == [f"req-{n:016x}" for n in (3, 1)]
    none, _ = _get(base, "?risk=critical&agent=j7-lead")
    assert "no request matches" in none and ids(none) == []
    # junk values are ignored, never reflected
    junk, _ = _get(base, '?risk="><script>&kind=zz&sort=zz&refresh=1')
    assert len(ids(junk)) == 6 and "<script" not in _markup(junk)
    assert 'http-equiv="refresh"' not in junk
    # chips keep the other selections and are escaped hrefs
    html, _ = _get(base, "?risk=high&sort=risk")
    assert 'href="/approvals?risk=high&amp;sort=risk&amp;open=all"' in html
    assert '<b class="on sev-high">high 1</b>' in html


def test_auto_refresh_is_opt_in_and_bounded(served, board):  # noqa: F811
    base, _ = served()
    assert 'http-equiv="refresh"' not in _get(base)[0]
    on = _get(base, "?refresh=30")[0]
    # a poll by the page's script; a reload only for a browser without it
    assert '<noscript><meta http-equiv="refresh" content="30"></noscript>' in on
    assert 'data-poll="30"' in on


def test_edit_box_beside_approve_deny_no_bulk_approve_no_params_section(served, board):  # noqa: F811
    base, _ = served()
    html = _markup(_get(base)[0])
    assert "no edit-then-approve" not in html and "disabled" not in html
    assert 'type="checkbox"' not in html and "<h4>" not in html and "params" not in html
    assert "<script" not in html and "onclick" not in html
    assert html.count('name="decision" value="approve"') == 6
    assert html.count('name="decision" value="deny"') == 6
    assert html.count('placeholder="reason / note (optional)"') == 6
    # a card with proposal text can be edited; the plain action (no text body) has nothing to edit
    assert html.count("Edit before approving") == 5 and html.count("Approve with changes") == 5
    assert html.count('name="decision" value="modify"') == 5
    assert html.count('<textarea name="modified_text"') == 5


def test_each_card_is_its_own_form_with_its_own_token_and_digest(served, board):  # noqa: F811
    base, site = served()
    html, _ = _get(base)
    forms = re.findall(r'<form class="act".*?</form>', html, re.S)
    assert len(forms) == 6
    for f in forms:
        rid = re.search(r'name="request_id" value="([^"]+)"', f).group(1)
        dig = re.search(r'name="digest" value="([^"]+)"', f).group(1)
        tok = re.search(r'name="token" value="([^"]+)"', f).group(1)
        assert site.token_ok(tok, rid, dig, "operator")
    assert _post(base, _form(site, rid="req-0000000000000002", digest="sha256:" + "02" * 32,
                             decision="deny", note="not now"))[0] == 303  # fmt: skip
    assert (
        board.calls[-1][:2] == ("deny", "req-0000000000000002") and board.calls[-1][-1] == "not now"
    )


def test_an_armed_request_has_a_badge_and_no_form_and_a_viewer_has_no_forms(served, board):  # noqa: F811
    board.rows[0]["approval_state"] = "valid"
    base, _ = served()
    html, _ = _get(base)
    assert "approved, not yet run" in html and html.count('<form class="act"') == 5
    assert "waiting for the bridge to apply it" in html  # a plain-words line, not buttons
    assert ids_with_state(_get(base, "?state=approved")[0]) == ["req-0000000000000001"]
    viewer, _ = _get(base, headers=VIEWER)
    assert "<form" not in viewer and "bd sev-high" in viewer


def ids_with_state(h):
    return re.findall(r'<div class="pane" id="(req-\w+)"', h)


def test_hostile_text_in_every_field_stays_inert(served, board):  # noqa: F811
    board.rows = [
        _row(
            9,
            text=_fm(type=HOSTILE, agent=HOSTILE, severity="high", title=HOSTILE, summary=HOSTILE)
            + HOSTILE
            + "\n| a |\n|---|\n| "
            + HOSTILE
            + " |\n",
            actor=HOSTILE,
            action=HOSTILE,
        )
    ]
    base, _ = served()
    for q in ("", "?open=all", f"?kind={quote(HOSTILE)}", f"?agent={quote(HOSTILE)}"):
        html, _ = _get(base, q)
        assert "<script" not in _markup(html) and "<img" not in html and HOSTILE not in html
    html, _ = _get(base)
    assert "&lt;script&gt;" in html
    assert 'class="bd kind-act"' in html  # an unknown, hostile kind gets the neutral colour
    assert not re.search(r'class="[^"]*[<>"\s]sev-[^"]*<', html)


def test_the_one_script_is_hash_allowed_and_the_page_has_its_viewport(served, board):  # noqa: F811
    base, _ = served()
    html, hdrs = _get(base)
    csp = hdrs["Content-Security-Policy"]
    assert html.count("<script") == 1 and "<script" not in _markup(html)
    assert "script-src 'sha256-" in csp and "unsafe" not in csp
    assert "form-action 'self'" in csp
    assert re.search(
        r"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">", html
    )


# ---- tokens, contrast, phone ------------------------------------------------------------------
def _rgb(h):
    return [int(h[i : i + 2], 16) for i in (1, 3, 5)]


def _lum(rgb):
    c = [x / 255 for x in rgb]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(a, b):
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _over(fg, a, bg):
    return [round(f * a + b * (1 - a)) for f, b in zip(fg, bg, strict=True)]


def _vars():
    out = {}
    for m in re.finditer(r":root\{([^}]*)\}", _CSS):
        out.update(re.findall(r"--([a-z-]+):(#[0-9a-f]{6})", m.group(1)))
    return out


@pytest.mark.static
def test_every_badge_and_button_colour_is_wcag_aa_on_its_actual_background():
    t = _vars()
    bg, panel, amber = _rgb(t["bg"]), _rgb(t["panel"]), _rgb("#fbbf24")
    surfaces = [bg, panel, _over(amber, 0.06, panel), _over(amber, 0.06, bg)]
    rules = re.findall(
        r"\.([\w-]+)\{color:var\(--([\w-]+)\);background:rgba\((\d+),(\d+),(\d+),([\d.]+)\)", _CSS
    )
    names = {r[0] for r in rules}
    for needed in ("sev-critical", "sev-high", "sev-medium", "sev-low", "sev-info", "sev-none", "kind-prop",
                   "kind-done", "kind-esc", "kind-sup", "kind-act", "cnt", "armed",
                   "vd-sky", "vd-stale", "vd-warn"):  # fmt: skip
        assert needed in names, needed
    for name, var, r, g, b, a in rules:
        fg = _rgb(t[var])
        for surface in surfaces:
            tint = _over([int(r), int(g), int(b)], float(a), surface)
            assert _ratio(fg, tint) >= 4.5, (name, surface, _ratio(fg, tint))
    # the four risk colours are four different hues, none a status colour reused for another risk
    risk = [t[f"ap-{k}"] for k in ("crit", "high", "med", "low")]
    assert len(set(risk)) == 4
    for var in ("ap-amber", "ap-note", "ap-crit", "ap-low"):
        for surface in surfaces:
            assert _ratio(_rgb(t[var]), surface) >= 4.5, var


@pytest.mark.static
def test_state_words_are_wcag_aa_on_the_panel_and_a_card_wears_its_colour():
    t = _vars()
    for var in ("ok", "warn", "fail", "unknown", "mute"):
        assert _ratio(_rgb(t[var]), _rgb(t["panel"])) >= 4.5, var
    # the colour comes after the border shorthand, which would reset it to grey
    base = _CSS.index(".hcard,.cpc{display:block")
    for state in ("ok", "warn", "fail", "stale"):
        assert _CSS.index(f".hcard.{state},.cpc.{state},.hchip.{state}{{border-left-color:") > base


@pytest.mark.static
def test_the_phone_layout_is_one_column_with_big_tap_targets():
    phone = _CSS.split("@media (max-width:40rem){", 1)[1]
    assert "flex-direction:column" in phone
    for want in ("min-height:3.25rem", "min-height:3rem", "font-size:1rem"):
        assert want in phone
    assert "<script" not in _CSS


# ---- the readable card: title / agent / type / verdict from the bridge header -----------------
def _bridge(file, body, *, verdict="validated", extra=""):
    return (
        "Hermes vault proposal (filed by the bridge)\n"
        f"file:   {file}\n{extra}sha256: {hashlib.sha256(body.encode()).hexdigest()}\n"
        f"bytes:  {len(body.encode())}\n"
        f"validator verdict: {verdict}\n"
        "approve = file moves to human/approved/, deny = human/denied/; reply by re-proposing, "
        "there is no edit\n" + "-" * 60 + "\n\n" + body
    )


def _vrow(n, content, **kw):
    r = _row(n, actor="profile:vault", action="vault.gate", **kw)
    r["params"] = {"name": f"vp-{n:016x}-abcd1234.md", "content": content}
    return r


def _card(html, n):
    return html.split(f'id="req-{n:016x}"')[1].split('<div class="pane"')[0]


def _vget(served, board, rows, query=""):  # noqa: F811
    board.rows = rows
    base, _ = served()
    return _get(base, query)[0]


V2 = _bridge(
    "2026-11-15-example-analyst-evidence-for-t1.md",
    "---\ntype: completion-request\nagent: example-analyst\ntitle: Evidence for T1\n---\n## Ask\n\nbody **text**\n",
    extra="title:   Header title wins\nagent:   header-agent\ntype:    escalation\n",
)


def test_v2_header_title_agent_type_are_the_card_header(served, board):  # noqa: F811
    c = _card(_vget(served, board, [_vrow(1, V2)]), 1)
    assert '<span class="t">Header title wins</span>' in c
    assert '<span class="bd agent" title="originating agent">header-agent</span>' in c
    assert 'class="bd kind-esc" title="request type">escalation</span>' in c
    assert (
        "profile:vault" not in c.split("</summary>")[0]
        and "vault.gate" not in c.split("</summary>")[0]
    )
    assert "<strong>text</strong>" in c or "<b>text</b>" in c or "text" in c
    # the bridge header block is gone from the body; the file name is in the footer, once
    body = c.split('<div class="aptext">')[1].split("<dl>")[0]
    assert "sha256:" not in body and "Hermes vault proposal" not in c
    assert "<dt>file</dt><dd><code>2026-11-15-example-analyst-evidence-for-t1.md</code>" in c
    assert 'class="rid"' in c and "req-0000000000000001" in c


OLD_NAMES = [
    ("2026-11-15-example-writer-evidence-for-t1098-004-spot-check-e7-30-two-hosts.md", "example-writer",
     "Evidence for t1098-004 spot check e7-30 two hosts"),
    ("2026-10-28-example-writer-example-writer-batch-close.md", "example-writer",
     "Example writer batch close"),
    ("2026-10-29-example-writer.md", "example-writer", "vault.gate lane:proposals"),
    ("2026-11-02-example-writers-rotate-keys.md", "example-writer", "Example writers rotate keys"),
    ("2026-11-19-newbot-do-a-thing.md", "example-writer", "Newbot do a thing"),
]  # fmt: skip


@pytest.mark.parametrize("fname, agent, title", OLD_NAMES)
def test_a_request_without_a_title_takes_it_from_the_file_name(
    served,  # noqa: F811
    board,
    fname,
    agent,
    title,
):
    text = _bridge(fname, f"---\nagent: {agent}\n---\nplain body\n")
    c = _card(_vget(served, board, [_vrow(1, text)]), 1)
    assert f'originating agent">{agent}</span>' in c
    assert f'<span class="t">{title}</span>' in c
    assert 'request type">proposal</span>' in c  # no type anywhere: the default


@pytest.mark.parametrize("fname, title", [
    ("2026-11-15-example-writer-evidence-for-t1.md", "Example writer evidence for t1"),
    ("2026-11-19-newbot-do-a-thing.md", "Newbot do a thing"),
])  # fmt: skip
def test_nobody_is_named_when_the_request_does_not_say_who_wrote_it(
    served,  # noqa: F811
    board,
    fname,
    title,
):
    """A file name does not show where an agent's name ends, so the card shows all of it and no agent."""
    c = _card(_vget(served, board, [_vrow(1, _bridge(fname, "plain body\n"))]), 1)
    assert "originating agent" not in c
    assert f'<span class="t">{title}</span>' in c


def test_old_request_prefers_front_matter_and_handles_an_empty_agent_field(served, board):  # noqa: F811
    fm = '---\ntype: proposal\nsubtype: completion-request\nagent: \ntitle: "Close RFS-6"\n---\nbody\n'
    c = _card(
        _vget(served, board, [_vrow(1, _bridge("2026-11-12--completion-request-rfs-6.md", fm))]), 1
    )
    assert '<span class="t">Close RFS-6</span>' in c and "kind-done" in c
    assert "originating agent" not in c  # none known: no chip, never 'profile:vault'
    c = _card(
        _vget(
            served,
            board,
            [_vrow(1, _bridge("2026-11-12-example-lead-x.md", "---\nagent: custom-bot\n---\nb\n"))],
        ),
        1,
    )
    assert 'originating agent">custom-bot</span>' in c  # not the name in the file name


@pytest.mark.parametrize(
    "verdict, cls, label",
    [
        ("VALIDATED", "vd-ok", "validated"),
        ("validated", "vd-ok", "validated"),
        ("VALIDATED-WITH-CAVEATS", "vd-caveat", "validated with caveats"),
        ("CONTRADICTED", "vd-bad", "contradicted"),
        ("NOT-URGENT", "vd-sky", "not urgent"),
        ("STALE", "vd-stale", "stale"),
        ("SCOPE-MISMATCH", "vd-warn", "scope mismatch"),
        ("DUPLICATE", "vd-warn", "duplicate"),
        ("SUPERSEDED", "vd-warn", "superseded"),
        ("duplicate", "vd-warn", "duplicate"),
        ("validated with caveats", "vd-caveat", "validated with caveats"),
    ],
)
def test_verdict_badge_colours(served, board, verdict, cls, label):  # noqa: F811
    c = _card(
        _vget(served, board, [_vrow(1, _bridge("2026-11-15-j7-lead-x.md", "b", verdict=verdict))]),
        1,
    )
    # these cards carry no validator answer: a validated word is amber and says so
    if cls in ("vd-ok", "vd-caveat"):
        cls, label = "vd-stale", f"{label}, grounding not recorded"
    assert f'<span class="bd {cls}" title="proposal-validator verdict">{label}</span>' in c
    assert "unvalidated" not in c


@pytest.mark.parametrize(
    "verdict", ["unvalidated", "SOMETHING-NEW", "STALE-ISH", "", "validated-ish", "<b>x</b>"]
)
def test_unknown_or_missing_verdict_stays_dashed_grey_never_green(served, board, verdict):  # noqa: F811
    c = _card(
        _vget(served, board, [_vrow(1, _bridge("2026-11-15-j7-lead-x.md", "b", verdict=verdict))]),
        1,
    )
    head = c.split("</summary>")[0]
    assert (
        'class="unval"' in head
        and "vd-ok" not in head
        and "vd-caveat" not in head
        and "vd-bad" not in head
        and "vd-sky" not in head
        and "vd-stale" not in head
        and "vd-warn" not in head
    )
    assert "<b>x</b>" not in c


def test_verdict_and_light_green_are_distinct_and_aa_in_css():
    assert ".vd-ok{" in _CSS and ".vd-caveat{" in _CSS and ".vd-bad{" in _CSS
    assert ".vd-sky{" in _CSS and ".vd-stale{" in _CSS and ".vd-warn{" in _CSS
    t = _vars()
    assert t["ap-low"] != t["vd-lite"]


def test_body_is_the_proposal_rendered_with_its_front_matter_and_a_raw_toggle(served, board):  # noqa: F811
    c = _card(_vget(served, board, [_vrow(1, _bridge("2026-11-15-j7-lead-x.md", LONG))]), 1)
    assert '<pre class="md lit"><span class="mk">---</span>' in c and "<b>agent:</b>" in c
    assert "<code>sudo rotate --all</code>" in c and "show raw" in c
    assert "<h4>" not in c and "params" not in c and "Modify" not in c
    assert c.count("Hermes vault proposal") == 0 and "bytes:" not in c


def test_hostile_text_in_header_and_body_is_inert(served, board):  # noqa: F811
    content = _bridge(
        "2026-11-15-" + HOSTILE.replace(" ", "-") + ".md",
        "---\ntitle: " + HOSTILE + "\n---\n" + HOSTILE + "\n",
        verdict=HOSTILE,
        extra=f"title:   {HOSTILE}\nagent:   {HOSTILE}\ntype:    {HOSTILE}\n",
    )
    for q in ("", "?open=all"):
        html = _vget(served, board, [_vrow(1, content)], q)
        assert "<script" not in _markup(html) and "<img" not in html and HOSTILE not in html
    assert "&lt;script&gt;" in html


def test_a_request_with_no_text_body_still_shows_its_params(served, board):  # noqa: F811
    c = _card(_vget(served, board, [_row(5, action="service.restart")]), 5)
    assert "grace_s" in c and "service.restart" in c and "no validator answer" in c


def test_eight_verdicts_map_to_six_classes_and_no_unknown_word_is_green():
    from homelabnext.status.approvals import _VERDICT_CLASS, verdict_badge

    assert len(_VERDICT_CLASS) == 8
    assert len(set(_VERDICT_CLASS.values())) == 6
    for word in ("STALE-ISH", "MAYBE", "", "validated-ish", "OK"):
        assert "vd-ok" not in verdict_badge(word)


def test_info_and_alias_spellings_are_ratings_not_unrated(served, rated):  # noqa: F811
    """`severity: info` (what most agents write) is a rating: only a missing or unknown one is
    unrated (2026-12-21: eight `info` proposals showed under "unrated")."""
    base, _ = served()
    ids = lambda h: re.findall(r'<div class="pane" id="(req-\w+)"', h)  # noqa: E731
    assert ids(_get(base, "?risk=info")[0]) == [f"req-{n:016x}" for n in (1, 2)]
    assert ids(_get(base, "?risk=medium")[0]) == ["req-0000000000000003"]
    assert ids(_get(base, "?risk=unrated")[0]) == [f"req-{n:016x}" for n in (4, 5)]
