# SPDX-License-Identifier: Apache-2.0
"""The Approvals page as the old approvals board: colour coding by risk and kind, filters, sort and
expand through the query string, the honest limits (no Modify, no bulk approve), hostile text
inert, WCAG AA colour tokens, and a page that works on a phone -- all without a script."""

from __future__ import annotations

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
        _row(2, text=_fm(type="completion-request", agent="pm-agent", risk="low", title="Close A")),
        _row(
            3, text=_fm(type="escalation", agent="soc", severity="critical", title="Bad"), age=900
        ),
        _row(4, text=_fm(type="request-for-support", agent="soc", title="Need help"), age=5000),
        _row(5, action="service.restart", age=400000),
        _row(6, text=_fm(type="proposal", agent="j7-lead", risk="medium", title="M"), age=60),
    ]
    return broker


def _get(base, query="", headers=APPROVER):
    status, hdrs, body = request(base, "/approvals" + query, headers=headers)
    assert status == 200
    return body.decode(), hdrs


def test_risk_and_kind_are_colour_coded_from_the_requests_own_fields(served, board):  # noqa: F811
    base, _ = served()
    html, _ = _get(base)
    card = lambda n: html.split(f'id="req-{n:016x}"')[1].split('<div class="pane"')[0]  # noqa: E731
    assert 'class="ap r-high"' in card(1) and '<span class="bd sev-high">high</span>' in card(1)
    assert "sev-low" in card(2) and "kind-done" in card(2)
    assert "sev-critical" in card(3) and "kind-esc" in card(3)
    assert "sev-none" in card(4) and "kind-sup" in card(4) and "unrated" in card(4)
    assert "r-none" in card(5) and "kind-act" in card(5) and "service.restart" in card(5)
    assert "kind-prop" in card(6) and "sev-medium" in card(6)
    assert "Rotate the sensor keys" in card(1) and "keys older than 90 days" in card(1)
    assert "unvalidated" in card(1)
    assert 'class="age-3"' in card(5) and 'class="age-1"' in card(1)  # 4.6d red, 1.1d amber
    assert "Needs your approval" in html and '<span class="cnt">6</span>' in html


def test_long_markdown_renders_tables_and_code_safely_and_cards_expand_by_query(served, board):  # noqa: F811
    base, _ = served()
    html, _ = _get(base)
    assert "<details>" in html and "<details open>" not in html  # collapsed by default
    assert "<table><thead><tr><th>host</th><th>age</th>" in html
    assert "<pre><code>sudo rotate --all</code></pre>" in html
    assert "<li>step one</li>" in html and "show raw" in html
    opened, _ = _get(base, "?open=all")
    assert opened.count("<details open>") == 6 and "collapse all" in opened
    one, _ = _get(base, "?request=req-0000000000000003")
    assert one.count("<details open>") == 1


def test_filters_and_sort_by_query_string(served, board):  # noqa: F811
    base, _ = served()
    ids = lambda h: re.findall(r'<div class="pane" id="(req-\w+)"', h)  # noqa: E731
    assert len(ids(_get(base)[0])) == 6
    html, _ = _get(base, "?risk=critical")
    assert ids(html) == ["req-0000000000000003"] and '<span class="cnt">1 of 6</span>' in html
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
    assert len(ids(junk)) == 6 and "<script" not in junk and 'http-equiv="refresh"' not in junk
    # chips keep the other selections and are escaped hrefs
    html, _ = _get(base, "?risk=high&sort=risk")
    assert 'href="/approvals?risk=high&amp;sort=risk&amp;open=all"' in html
    assert '<b class="on sev-high">high 1</b>' in html


def test_auto_refresh_is_opt_in_and_bounded(served, board):  # noqa: F811
    base, _ = served()
    assert 'http-equiv="refresh"' not in _get(base)[0]
    assert '<meta http-equiv="refresh" content="30">' in _get(base, "?refresh=30")[0]


def test_the_honest_limits_modify_is_disabled_and_there_is_no_bulk_approve(served, board):  # noqa: F811
    base, _ = served()
    html, _ = _get(base)
    assert html.count('<button type="button" class="btn" disabled') == 6
    assert "no edit-then-approve" in html and 'type="checkbox"' not in html
    assert "<script" not in html and "onclick" not in html
    assert html.count('name="decision" value="approve"') == 6
    assert html.count('name="decision" value="deny"') == 6
    assert html.count('placeholder="reason / note (optional)"') == 6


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
                             decision="deny", note="not now"))[0] == 200  # fmt: skip
    assert (
        board.calls[-1][:2] == ("deny", "req-0000000000000002") and board.calls[-1][-1] == "not now"
    )


def test_an_armed_request_has_a_badge_and_no_form_and_a_viewer_has_no_forms(served, board):  # noqa: F811
    board.rows[0]["approval_state"] = "valid"
    base, _ = served()
    html, _ = _get(base)
    assert "approved, not yet run" in html and html.count('<form class="act"') == 5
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
        assert "<script" not in html and "<img" not in html and HOSTILE not in html
    html, _ = _get(base)
    assert "&lt;script&gt;" in html
    assert 'class="bd kind-act"' in html  # an unknown, hostile kind gets the neutral colour
    assert not re.search(r'class="[^"]*[<>"\s]sev-[^"]*<', html)


def test_the_page_stays_scriptless_with_the_hubs_csp(served, board):  # noqa: F811
    base, _ = served()
    html, hdrs = _get(base)
    assert "<script" not in html and "script" not in hdrs["Content-Security-Policy"]
    assert "form-action 'self'" in hdrs["Content-Security-Policy"]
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
    for needed in ("sev-critical", "sev-high", "sev-medium", "sev-low", "sev-none", "kind-prop",
                   "kind-done", "kind-esc", "kind-sup", "kind-act", "cnt", "armed"):  # fmt: skip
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
def test_the_phone_layout_is_one_column_with_big_tap_targets():
    phone = _CSS.split("@media (max-width:40rem){", 1)[1]
    assert "flex-direction:column" in phone
    for want in ("min-height:3.25rem", "min-height:3rem", "font-size:1rem"):
        assert want in phone
    assert "<script" not in _CSS
