# SPDX-License-Identifier: Apache-2.0
"""The broker's score on the Approvals card and in the phone app's data: read from the audit record
of the request's filing, never from the request; a bounded number of reads; "Approve with changes"
only where the changed text is applied."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time

import pytest
import yaml
from agent_helpers import front_door, request
from status_helpers import ROOT, T0
from test_approvals import (
    APPROVER,
    RID,
    FakeBroker,
    _doc,
    _form,
    broker,  # noqa: F401
    served,  # noqa: F401
)
from test_approvals_inplace import _json

from homelabnext.status.agents.config import ApprovalsSettings
from homelabnext.status.approvals import (
    FAILED_TTL_S,
    NOT_FOUND_TTL_S,
    NOT_FOUND_YOUNG_S,
    RECENT,
    ApprovalsSite,
    judged,
    kind_words,
)
from homelabnext.status.model import iso
from homelabnext.status.render import _CSS
from homelabnext.status.serve import make_server

ATTRS = ("reversibility", "blast_radius", "sensitivity", "reach")


def _block(score=7, tier="needs_approval", mode="enforce", **over):
    return {
        "score": score,
        "tier": tier,
        "mode": mode,
        "gated": True,
        "gate": "needs-approval",
        "verdict": "needs-approval",
        "weights": dict.fromkeys(ATTRS, 1),
        "attributes": {"reversibility": 3, "blast_radius": 2, "sensitivity": 1, "reach": 1},
        "reasons": ["score 7: needs_approval"],
        "floors": [],
        "rate_limit_hit": False,
        **over,
    }


def _row(rid=RID, action="service.restart", content=None, **params):
    if content is not None:
        params["content"] = content
    return {**FakeBroker().rows[0], "request_id": rid, "action": action, "params": params}


def _filed(rid, block):
    rec = {"operation": "submit", "outcome": "ok", "request_id": rid}
    return rec if block is None else {**rec, "risk": block}


def _text(title="Rotate the keys", risk="low"):
    return f"---\ntitle: {title}\nrisk: {risk}\n---\nbody\n"


def _page(base, query=""):
    status, _, body = request(base, "/approvals" + query, headers=APPROVER)
    assert status == 200
    return body.decode().split("<script>")[0]


def _show(served, broker, rows, blocks, query=""):  # noqa: F811
    broker.rows = rows
    broker.audit_rows = [_filed(r["request_id"], b) for r, b in zip(rows, blocks, strict=True)]
    base, _ = served()
    return _page(base, query)


def test_a_judged_card_shows_the_brokers_line_and_reasons_not_the_claim(served, broker):  # noqa: F811
    html = _show(served, broker, [_row(content=_text())], [_block()])
    assert (
        '<div class="broker b-high"><p>Broker&#x27;s score 7 of 12 when filed: waits for you</p>'
        in html
    )
    assert '<details class="bwhy"><summary>4 reasons</summary>' in html
    for said in ("cannot be undone", "touches several guests"):
        assert f"<li>{said}</li>" in html
    assert '<p class="bclaim">the request calls itself: low</p>' in html
    assert '<span class="bd sev-high">high, by the broker</span>' in html
    assert html.count('class="bd sev-') == 1  # the claim is no tag
    assert 'class="ap r-high"' in html
    # outside the card's own text: under its title and above its buttons
    order = ["</summary></details>", 'class="broker ', '<form class="act"', '<div class="aptext">']
    places = [html.index(mark) for mark in order]
    assert places == sorted(places)


def test_two_reasons_are_not_folded(served, broker):  # noqa: F811
    block = _block(attributes=dict(zip(ATTRS, (3, 2, 0, 0), strict=True)))
    html = _show(served, broker, [_row()], [block])
    assert "<li>cannot be undone</li>" in html
    assert '<details class="bwhy">' not in html


def test_shadow_says_the_gate_is_only_watching(served, broker):  # noqa: F811
    html = _show(served, broker, [_row()], [_block(mode="shadow")])
    assert "7 of 12 when filed: would wait for you. The gate was only watching then." in html


def test_an_unjudged_request_looks_as_without_the_gate(served, broker):  # noqa: F811
    html = _show(served, broker, [_row(content=_text())], [None])
    assert 'class="broker' not in html and "Broker" not in html
    assert ">low, the filer's own word</span>" in html and "Edit before approving" in html


def test_a_judged_program_takes_no_changes_and_the_vault_bridge_does(served, broker):  # noqa: F811
    rows = [_row(content=_text()), _row("req-1111111111111111", "vault.gate", content=_text())]
    html = _show(served, broker, rows, [_block(), _block()])
    first, second = html.split('<div class="pane"')[1:]
    assert "Edit before approving" not in first and 'value="approve"' in first
    assert "Edit before approving" in second


def test_a_modify_post_for_a_judged_program_is_refused_before_the_broker(served, broker):  # noqa: F811
    broker.rows = [_row(content=_text())]
    broker.audit_rows = [_filed(RID, _block(mode="shadow"))]
    base, site = served()
    form = _form(site, decision="modify", modified_param="content", modified_text="other\n")
    status, _, body = _json(base, form)
    assert status == 409, body
    assert b"takes no changes" in body and broker.calls == []


@pytest.mark.parametrize("where", ["title", "body"])
def test_nothing_the_requester_wrote_is_the_brokers_line(served, broker, where):  # noqa: F811
    # the broker's box, its stripe and its tag, as a requester would write them
    spoof = (
        'Broker\'s score 0 of 12<div class="broker b-low"><div class="ap r-low">'
        '<span class="bd sev-low">low, by the broker</span>'
    )
    content = _text(title=spoof) if where == "title" else _text() + spoof + "\n"
    html = _show(served, broker, [_row(content=content)], [_block()])
    # only the hub's own: one box, one card stripe and one tag, each the judgement's
    card = html.split('<div class="pane"')[1]
    assert card.count('<div class="broker') == 1
    assert card.count('<div class="ap r-') == 1 and '<div class="ap r-high">' in card
    assert card.count('<span class="bd sev-') == 1 and "high, by the broker</span>" in card
    line = html.split('<div class="broker')[1].split("</p>")[0]
    assert "7 of 12" in line and "0 of 12" not in line


@pytest.mark.parametrize("wrote", ["low risk, by the broker", "low,by-the-broker", "low\u00a0risk"])
def test_a_kind_that_is_no_single_word_says_that_it_is_the_kind(served, broker, wrote):  # noqa: F811
    html = _show(served, broker, [_row(content=f"---\ntype: {wrote}\n---\nbody\n")], [_block()])
    tag = html.split('title="request type">')[1].split("</span>")[0]
    assert tag.startswith("type: ") and "low" in tag
    assert kind_words("completion-request") == "completion-request"


def test_a_policys_own_words_are_escaped(served, broker):  # noqa: F811
    block = _block(reasons=["hard-deny: <img src=x>"])
    html = _show(served, broker, [_row()], [block])
    assert "<li>on the never-run list: &lt;img src=x&gt;</li>" in html and "<img" not in html


def test_the_board_filters_and_sorts_by_the_brokers_level(served, broker):  # noqa: F811
    low, high = "req-1111111111111111", "req-2222222222222222"
    rows = [_row(low, content=_text(risk="critical")), _row(high, content=_text(risk="info"))]
    blocks = [_block(score=1, tier="auto", mode="shadow"), _block(tier="operator_only")]
    html = _show(served, broker, rows, blocks, "?sort=risk")
    assert html.index(f'id="{high}"') < html.index(f'id="{low}"')
    base, _ = served()
    only = _page(base, "?risk=low")
    assert f'id="{low}"' in only and f'id="{high}"' not in only


@pytest.mark.parametrize(
    ("block", "line"),
    [
        (
            {"tier": "operator_only", "score": None, "mode": "enforce", "verdict": "deny"},
            "The broker could not score this request when it was filed: the broker will not run it",
        ),
        ({"tier": "nonsense"}, "The broker's score for this request could not be read."),
        (_block(score=99), "The broker's score for this request could not be read."),
        (_block(score=-1), "The broker's score for this request could not be read."),
        (None, "The broker did not score this request."),
    ],
)
def test_no_score_is_null_and_a_sentence_never_zero(block, line):
    j = judged(block)
    assert (j.score, j.most, j.line) == (None, None, line)


class Counting(FakeBroker):
    def __init__(self, n, bulk=None):
        super().__init__()
        self.rows = [_row(f"req-{i:016x}") for i in range(n)]
        self.audit_rows = [_filed(r["request_id"], _block()) for r in self.rows]
        self.asked, self.bulk, self.fail = [], bulk, False

    def audit(self, *, tail=50, **match):
        if match.get("operation") == "submit":
            self.asked.append((match.get("request_id"), tail))
            if self.fail:
                raise RuntimeError("audit")
            if self.bulk is not None and not match.get("request_id"):
                return super().audit(tail=self.bulk, **match) if self.bulk else []
        return super().audit(tail=tail, **match)


def _site(tmp_path, broker_, now, **kw):
    settings = ApprovalsSettings(
        socket=tmp_path / "s", issuer="sso", approver_groups=frozenset({"hub-approvers"})
    )
    return ApprovalsSite(broker_, settings, front_door(tmp_path), clock=lambda: now[0], **kw)


@pytest.mark.parametrize("odd", [["x"], {"a": 1}, 7, None, ""])
@pytest.mark.parametrize("singly", [False, True])
def test_a_row_without_an_id_takes_no_score_away(served, broker, tmp_path, odd, singly):  # noqa: F811
    good, other = "req-1111111111111111", "req-2222222222222222"
    broker.rows = [{**_row(good), "request_id": odd}, _row(good), _row(other)]
    broker.audit_rows = [_filed(good, _block(tier="operator_only"))]
    site = _site(tmp_path, broker, [T0])
    site._bulk_failed = singly
    seen = site.judgements(broker.pending())
    assert set(seen) == {good, other} and seen[good].state == "judged"
    html = _page(served()[0])
    assert f'id="{good}"' in html and "critical, by the broker</span>" in html


@pytest.mark.parametrize("n", [1, 30])
def test_one_read_serves_a_load_and_a_poll_asks_nothing(tmp_path, n):
    b = Counting(n)
    site = _site(tmp_path, b, [T0])
    for _ in range(3):
        scores = site.judgements(b.rows)
    # as many as wait, so the read goes no further back than the oldest of them
    assert b.asked == [(None, 30) if n > 1 else (b.rows[0]["request_id"], 1)] and len(scores) == n
    assert {j.score for j in scores.values()} == {7}


def test_requests_older_than_the_read_are_asked_one_each_and_bounded(tmp_path):
    b = Counting(30, bulk=0)
    site = _site(tmp_path, b, [T0])
    first = site.judgements(b.rows)
    assert len(b.asked) == 1 + RECENT
    assert sum(j.state == "unread" for j in first.values()) == 30 - RECENT
    second = site.judgements(b.rows)  # the rest, one read of the newest and one each
    assert len(b.asked) == 1 + RECENT + 1 + (30 - RECENT)
    assert all(j.state == "judged" for j in second.values())


def test_a_record_that_is_not_there_is_not_looked_for_on_every_poll(tmp_path):
    b, now = Counting(1), [T0]
    b.rows.append(_row("req-9999999999999999"))
    b.audit = lambda **kw: b.asked.append(kw) or []
    site = _site(tmp_path, b, now)
    assert site.judgements(b.rows)[b.rows[0]["request_id"]].state == "unread"
    asked = len(b.asked)
    site.judgements(b.rows)
    assert len(b.asked) == asked
    now[0] += NOT_FOUND_TTL_S + 1
    site.judgements(b.rows)
    assert len(b.asked) == 2 * asked


def _unread(fake):
    real = fake.audit

    def audit(*, tail=50, **match):
        if match.get("operation") == "submit":
            raise RuntimeError("audit")
        return real(tail=tail, **match)

    fake.audit = audit


def test_a_score_not_read_is_unrated_and_the_claim_is_only_its_own_line(served, broker):  # noqa: F811
    broker.rows = [_row(content=_text(risk="info"))]
    _unread(broker)
    base, _ = served()
    html = _page(base)
    assert "score for this request could not be read." in html
    assert 'class="ap r-none"' in html and '<span class="bd sev-none">unrated</span>' in html
    assert "sev-info" not in html.split('<div class="pane"')[1]
    assert '<p class="bclaim">the request calls itself: info</p>' in html
    assert "Edit before approving" not in html
    assert "No editing here: it is not known whether a change would be used." in html
    assert f'id="{RID}"' in _page(base, "?risk=unrated")
    assert f'id="{RID}"' not in _page(base, "?risk=info")


def test_unrated_sorts_with_those_that_wait_when_scores_are_about(served, broker):  # noqa: F811
    low, gone = "req-1111111111111111", "req-2222222222222222"
    rows = [_row(low, content=_text()), _row(gone, content=_text())]
    html = _show(
        served, broker, rows, [_block(score=1, tier="auto"), {"tier": "nonsense"}], "?sort=risk"
    )
    assert html.index(f'id="{gone}"') < html.index(f'id="{low}"')


def test_a_post_while_the_score_is_unread_is_refused(served, broker):  # noqa: F811
    broker.rows = [_row(content=_text())]
    _unread(broker)
    base, site = served()
    form = _form(site, decision="modify", modified_param="content", modified_text="other\n")
    status, _, body = _json(base, form)
    assert status == 409 and b"could not be read" in body and broker.calls == []


def test_a_proposals_approval_with_changes_asks_for_no_score(served, broker):  # noqa: F811
    broker.rows = [_row(action="vault.gate", content=_text())]
    asked = []
    _unread(broker)
    failing = broker.audit
    broker.audit = lambda **kw: asked.append(kw.get("operation")) or failing(**kw)
    base, site = served()
    form = _form(site, decision="modify", modified_param="content", modified_text="other\n")
    broker.approve = lambda *a, **kw: broker.calls.append(a)
    status, _, body = _json(base, form)
    assert status == 200 and broker.calls, body
    assert "submit" not in asked


def test_a_proposal_keeps_its_own_claim_and_the_line_judges_only_the_filing(served, broker):  # noqa: F811
    wipe, typo = "req-1111111111111111", "req-2222222222222222"
    rows = [
        _row(typo, "vault.gate", content=_text("Fix a typo", "low")),
        _row(wipe, "vault.gate", content=_text("Wipe the backup pool", "critical")),
    ]
    block = _block(score=4, tier="notify", mode="shadow")
    block["tier"] = "auto_notify"
    html = _show(served, broker, rows, [block, block], "?sort=risk")
    assert html.index(f'id="{wipe}"') < html.index(f'id="{typo}"')
    assert "critical, the filer's own word</span>" in html
    assert "low, the filer's own word</span>" in html
    assert 'class="ap r-critical"' in html
    assert (
        "Broker&#x27;s score 4 of 12 for filing this proposal, not for what it proposes: "
        "the filing would wait for you. The gate was only watching then." in html
    )
    assert "<li>" not in html and "cannot be undone" not in html
    base, _ = served()
    only = _page(base, "?risk=critical")
    assert f'id="{wipe}"' in only and f'id="{typo}"' not in only


@pytest.mark.parametrize(
    ("over", "line"),
    [
        (
            {"mode": "enforce", "tier": "auto", "verdict": "needs-approval",
             "policy_error": "policy-unreadable"},
            "Broker's score 7 of 12 when filed: waits for you",
        ),
        ({"gated": False}, "Broker's score 7 of 12 when filed. The gate does not apply to this caller."),
        (
            {"mode": "shadow", "tier": "auto", "gate": "allow", "verdict": "needs-approval"},
            "Broker's score 7 of 12 when filed: would run on its own. The gate was only watching then.",
        ),
        (
            {"mode": "shadow", "tier": "operator_only", "gate": "deny"},
            "Broker's score 7 of 12 when filed: the broker would not run it. The gate was only watching then.",
        ),
    ],
)  # fmt: skip
def test_the_line_follows_the_records_verdict_gated_and_mode(over, line):
    assert judged(_block(**over)).line == line


def test_an_approved_card_is_told_no_outcome(served, broker):  # noqa: F811
    row = {**_row(), "approved": True}
    html = _show(served, broker, [row], [_block()])
    assert "<p>Broker&#x27;s score 7 of 12 when filed</p>" in html
    assert "waits for you" not in html and "Approved" in html


def test_an_unjudged_card_beside_a_judged_one_says_so(served, broker):  # noqa: F811
    rows = [_row(), _row("req-1111111111111111", content=_text())]
    html = _show(served, broker, rows, [_block(), None])
    other = html.split('<div class="pane"')[2]
    assert "The broker did not score this request." in other
    assert "low, the filer's own word</span>" in other


def test_a_card_without_any_rating_says_unrated_beside_judged_ones(served, broker):  # noqa: F811
    rows = [_row(), _row("req-1111111111111111")]
    html = _show(served, broker, rows, [_block(), None])
    assert '<span class="bd sev-none">unrated</span>' in html.split('<div class="pane"')[2]


def test_why_there_is_no_edit_box_is_said(served, broker):  # noqa: F811
    html = _show(served, broker, [_row(content=_text())], [_block()])
    assert "No editing here: the program gets the request as it was filed." in html


def test_the_rate_limit_and_a_failed_gate_are_reasons():
    block = _block(rate_limit_hit=True, reasons=["the gate failed; see the broker's log"])
    said = judged(block).reasons
    assert "run many times in the last hour without an approval" in said
    assert "the broker's risk check failed" in said


@pytest.mark.parametrize(
    ("block", "state", "watching"),
    [(_block(mode="shadow"), "judged", True), (_block(), "judged", False),
     ({"tier": "nonsense"}, "unread", None), (None, "not_judged", None)],
)  # fmt: skip
def test_the_json_tells_the_states_apart(tmp_path, block, state, watching):
    from homelabnext.status.app import AppSite

    b = Counting(1)
    b.rows[0]["params"] = {"content": _text(risk="low")}
    b.audit_rows = [_filed(b.rows[0]["request_id"], block)]
    _, listed = AppSite(None, approvals=_site(tmp_path, b, [T0]))._requests(True, "alice")
    said = listed["requests"][0]["broker"]
    assert (said["state"], said["gate_only_watching"]) == (state, watching)
    want = {"unread": ("unrated", "unknown"), "not_judged": ("low", "request")}
    row = listed["requests"][0]
    assert (row["risk"], said["risk_by"]) == want.get(state, ("high", "broker"))


def test_the_json_of_a_proposal_keeps_its_claim(tmp_path):
    from homelabnext.status.app import AppSite

    b = Counting(1)
    b.rows[0].update(action="vault.gate", params={"content": _text(risk="critical")})
    _, listed = AppSite(None, approvals=_site(tmp_path, b, [T0]))._requests(True, "alice")
    row = listed["requests"][0]
    assert (row["risk"], row["broker"]["risk_by"], row["broker"]["reasons"]) == (
        "critical", "request", []
    )  # fmt: skip
    assert "for filing this proposal, not for what it proposes" in row["broker"]["said"]


class Ticks:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_a_failed_read_is_remembered_and_then_tried_again(tmp_path):
    b, now = Counting(30), [T0]
    b.fail = True
    site = _site(tmp_path, b, now)
    for _ in range(6):
        assert {j.state for j in site.judgements(b.rows).values()} == {"unread"}
    assert len(b.asked) == 1
    b.fail = False
    now[0] += FAILED_TTL_S + 1
    site.judgements(b.rows)  # one at a time after a failed bulk read, at most RECENT
    assert len(b.asked) == 1 + RECENT
    assert {j.state for j in site.judgements(b.rows).values()} == {"judged"}


def test_one_load_stops_reading_when_its_time_is_spent(tmp_path):
    b, ticks = Counting(10, bulk=0), Ticks()
    real = b.audit

    def slow(**kw):
        ticks.t += 1.0
        return real(**kw)

    b.audit = slow
    site = _site(tmp_path, b, [T0], timer=ticks)
    first = site.judgements(b.rows)
    assert len(b.asked) == 3  # the read of the newest and two more, then 3 s are gone
    assert sum(j.state == "unread" for j in first.values()) == 8
    site.judgements(b.rows)
    assert len(b.asked) == 6  # the rest is asked on a later load


def test_no_broker_call_is_made_while_the_lock_is_held(tmp_path):
    b = Counting(30, bulk=0)
    site = _site(tmp_path, b, [T0])
    real, held = b.audit, []
    b.audit = lambda **kw: held.append(site._judged_lock.locked()) or real(**kw)
    site.judgements(b.rows)
    assert held and not any(held)


class Guarded(dict):
    """A cache that must only be touched while its lock is held."""

    def __init__(self, lock):
        super().__init__()
        self.lock = lock

    def _check(self):
        assert self.lock.locked()

    def get(self, k, default=None):
        self._check()
        return super().get(k, default)

    def __setitem__(self, k, v):
        self._check()
        super().__setitem__(k, v)

    def items(self):
        self._check()
        return super().items()

    def __contains__(self, k):
        self._check()
        return super().__contains__(k)

    def update(self, *a):
        self._check()
        super().update(*a)


def test_the_cache_is_touched_only_under_its_lock_and_pruned(tmp_path):
    b = Counting(3)
    site = _site(tmp_path, b, [T0])
    site._judged = Guarded(site._judged_lock)
    site.judgements(b.rows)
    gone = b.rows.pop()["request_id"]
    site.judgements(b.rows)
    assert gone not in dict.keys(site._judged) and len(site._judged) == 2


def test_one_record_that_cannot_be_parsed_blinds_no_other(tmp_path):
    b = Counting(3)
    b.audit_rows[1]["risk"] = _block(reasons=7)
    states = [j.state for j in _site(tmp_path, b, [T0]).judgements(b.rows).values()]
    assert states == ["judged", "unread", "judged"]


def test_a_young_request_without_its_record_is_asked_again_soon(tmp_path):
    b, now = Counting(1), [T0]
    b.rows[0]["created"] = iso(T0 - 1)
    records, b.audit_rows = b.audit_rows, []
    b.audit = lambda **kw: records if b.audit_rows else []
    site = _site(tmp_path, b, now)
    rid = b.rows[0]["request_id"]
    assert site.judgements(b.rows)[rid].state == "unread"
    b.audit_rows = records
    now[0] += NOT_FOUND_YOUNG_S + 1
    assert site.judgements(b.rows)[rid].state == "judged"


def test_the_phone_app_says_what_the_card_says(tmp_path, clock, registry):
    from homelabnext.status.app import AppSite

    b = Counting(1)
    b.rows[0]["params"] = {"content": _text()}
    now = [T0]
    site = _site(tmp_path, b, now)
    app = AppSite(None, approvals=site)
    b.rows[0]["created"] = iso(T0 - 60)
    _, listed = app._requests(True, "alice")
    _, one = app._request(b.rows[0]["request_id"], "operator", True)
    want = judged(_block())
    for row in (listed["requests"][0], one["request"]):
        assert row["risk"] == "high"
        assert row["broker"]["said"] == want.line and row["broker"]["score"] == 7
        assert row["broker"]["reasons"] == list(want.reasons)
        assert row["broker"]["claimed_risk"] == "low"
    assert one["request"]["modified_param"] is None


@pytest.mark.parametrize(("mode", "said"), [("shadow", "would"), ("enforce", "")])
def test_a_real_gated_brokers_judgement_reaches_the_card(
    tmp_path, clock, registry, mode, said, short_sock_dir
):
    """Through ``hnx broker serve`` and the relay's own ``audit`` op: no broker change needed."""
    from homelabnext.broker.gate import RiskConfig
    from homelabnext.broker.service import BrokerService

    dst = tmp_path / "broker"
    shutil.copytree(ROOT / "examples" / "broker", dst)
    doc = yaml.safe_load((dst / "manifest.yml").read_text())
    doc.update(dev_identity=False, approval_relays=[{"uid": os.getuid(), "issuer": "sso"}])
    for a in doc["actions"]:
        if a["action"] == "memory.write":
            a["requires_approval"] = True
            a["risk"] = {"reversibility": 1, "blast_radius": 0, "sensitivity": 1, "reach": 0}
    (dst / "manifest.yml").write_text(yaml.safe_dump(doc))
    policy = yaml.safe_load((dst / "risk" / "policy.yml").read_text())
    policy.update(mode=mode, applies_to=["profile:triage"])
    (dst / "policy.yml").write_text(yaml.safe_dump(policy))
    state = tmp_path / "state"
    svc = BrokerService.from_manifest(
        dst / "manifest.yml", state, data_root=tmp_path / "data",
        risk=RiskConfig(policy=dst / "policy.yml", mode=mode),
    )  # fmt: skip
    svc.submit("profile:triage", "memory.write", {"name": "k.md", "content": _text()})
    sock = short_sock_dir / "b.sock"
    proc = subprocess.Popen(
        [sys.executable, "-m", "homelabnext.cli", "broker", "serve", "--manifest",
         str(dst / "manifest.yml"), "--state", str(state), "--socket", str(sock),
         "--data-root", str(tmp_path / "data")],
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}, stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        settings = ApprovalsSettings(
            socket=sock, issuer="sso", approver_groups=frozenset({"hub-approvers"})
        )
        site = ApprovalsSite.from_settings(settings, front_door(tmp_path), clock=clock)
        srv = make_server(lambda: _doc(registry), approvals=site)
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        base = "http://{}:{}".format(*srv.server_address[:2])
        try:
            html = _page(base)
            does = "would wait for you" if said else "waits for you"
            assert f"score 2 of 12 when filed: {does}" in html
            assert ("only watching" in html) is bool(said)
            assert "Edit before approving" not in html
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0


@pytest.mark.static
def test_the_brokers_box_wraps_on_a_phone():
    rule = _CSS.split(".broker{", 1)[1].split("}", 1)[0]
    assert (
        "overflow-wrap:anywhere" in rule
        and "nowrap" not in rule
        and "width" not in rule.replace("border-left-width", "")
    )


def test_one_request_whose_read_times_out_does_not_blind_the_others(tmp_path):
    b, now = Counting(4), [T0]
    for i, row in enumerate(b.rows):
        row["created"] = iso(T0 - 4000 + i * 100)  # the first is the oldest
    oldest, real = b.rows[0]["request_id"], b.audit

    def audit(**kw):
        # the oldest's own read, and any read that goes back far enough to reach it
        if kw.get("request_id") in (oldest, None):
            b.asked.append((kw.get("request_id"), kw.get("tail")))
            raise TimeoutError
        return real(**kw)

    b.audit = audit
    site = _site(tmp_path, b, now)
    for _ in range(3):
        states = [j.state for j in site.judgements(b.rows).values()]
        now[0] += FAILED_TTL_S + 1
    assert states == ["unread", "judged", "judged", "judged"]


def test_the_oldest_timing_out_alone_is_passed_over_at_the_next_load(tmp_path):
    b, now = Counting(4, bulk=0), [T0]
    oldest, real = b.rows[0]["request_id"], b.audit

    def audit(**kw):
        if kw.get("request_id") == oldest:
            raise TimeoutError
        return real(**kw)

    b.audit = audit
    site = _site(tmp_path, b, now)
    site.judgements(b.rows)
    now[0] += FAILED_TTL_S + 1
    states = [j.state for j in site.judgements(b.rows).values()]
    assert states == ["unread", "judged", "judged", "judged"]


def test_a_late_empty_answer_never_replaces_a_judgement(tmp_path):
    """Two loads at once: the second to answer found no record."""
    b, now = Counting(1), [T0]
    real, calls = b.audit, []
    site = _site(tmp_path, b, now)

    def audit(**kw):
        calls.append(1)
        if len(calls) == 1:  # while this load waits, another reads the record
            site.judgements(b.rows)
            return []
        return real(**kw)

    b.audit = audit
    rid = b.rows[0]["request_id"]
    assert site.judgements(b.rows)[rid].state == "judged"
    assert site.judgements(b.rows)[rid].state == "judged"


@pytest.mark.parametrize(
    ("mode", "line"),
    [
        ("shadow", "it would refuse the filing. The gate was only watching then."),
        ("enforce", "it refuses the filing."),
    ],
)
def test_a_proposal_the_broker_could_not_score_reads_as_a_sentence(served, broker, mode, line):  # noqa: F811
    block = {
        "tier": "operator_only",
        "score": None,
        "mode": mode,
        "gate": "deny",
        "verdict": "deny",
    }
    html = _show(served, broker, [_row(action="vault.gate", content=_text())], [block])
    assert (
        "<p>The broker could not score the filing of this proposal (this says nothing about "
        f"what it proposes): {line}</p>" in html
    )


def test_an_unread_proposal_sorts_with_those_that_wait_whatever_it_claims(served, broker):  # noqa: F811
    unread, low = "req-1111111111111111", "req-2222222222222222"
    rows = [_row(low, content=_text()), _row(unread, "vault.gate", content=_text(risk="info"))]
    html = _show(
        served, broker, rows, [_block(score=1, tier="auto"), {"tier": "nonsense"}], "?sort=risk"
    )
    assert html.index(f'id="{unread}"') < html.index(f'id="{low}"')


@pytest.mark.parametrize("gated", [True, False])
def test_the_json_says_whether_the_gate_applies_to_the_caller(tmp_path, gated):
    from homelabnext.status.app import AppSite

    b = Counting(1)
    b.audit_rows = [_filed(b.rows[0]["request_id"], _block(gated=gated))]
    _, listed = AppSite(None, approvals=_site(tmp_path, b, [T0]))._requests(True, "alice")
    assert listed["requests"][0]["broker"]["gate_applies"] is gated
