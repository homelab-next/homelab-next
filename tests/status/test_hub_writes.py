# SPDX-License-Identifier: Apache-2.0
"""The hub's writes (ADR-0065): the closed list, the one door and the message settings."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.parse

import pytest
from agent_helpers import front_door, request
from status_helpers import T0
from test_approvals import APPROVER, DIGEST, KEY, RID, SETTINGS, VIEWER, FakeBroker
from test_hub_messages import categorised

from homelabnext.status import build_status, door, views
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.model import iso
from homelabnext.status.person_store import PersonStore, Settings, StoreError
from homelabnext.status.serve import make_server
from homelabnext.status.settings_page import SettingsSite

SEE_OTHER = 303
FORM = "application/x-www-form-urlencoded"
EVE = {**APPROVER, "X-Auth-Request-Preferred-Username": "second"}


@pytest.fixture
def doc_views(tmp_path, registry, specs):
    return categorised(tmp_path, registry, specs)[1]


@pytest.fixture
def hub_at(tmp_path, clock, registry, doc_views):
    """``start(settings=True, mode="shadow") -> (base, approvals, site, broker)``."""
    servers = []

    def start(settings=True, mode="shadow"):
        broker = FakeBroker()
        fd = front_door(tmp_path)
        approvals = ApprovalsSite(broker, SETTINGS, fd, clock=clock, key=KEY)
        store = PersonStore(tmp_path / "person.sqlite", clock=clock)
        site = SettingsSite(approvals, store, doc_views, mode=mode) if settings else None
        snap = {"now": iso(T0), "observations": [], "sources": []}
        srv = make_server(
            lambda: build_status(snap, doc_views, registry, [], approvals=True),
            approvals=approvals,
            settings=site,
        )
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}", approvals, site, broker

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def log_lines(tmp_path):
    path = tmp_path / "access.jsonl"
    if not path.exists():
        path = next(tmp_path.glob("**/*access*"))
    return [json.loads(x) for x in path.read_text().splitlines()]


def fields(site, user="operator", revision=0, **change):
    out = {f"level.{c}": site.views["messages"]["categories"][c]["level"] for c in _ours(site)}
    out.update(night_start="", night_end="", revision=str(revision))
    out["token"] = site.approvals.door().item_token(door.NOTIFY, "notify", str(revision), user)
    out.update({k.replace("__", "."): v for k, v in change.items()})
    return out


def _ours(site):
    from homelabnext.status import messages

    return messages.switchable(site.views)


def post(base, form, headers=APPROVER, *, origin="same", ctype=FORM, path=door.NOTIFY):
    h = {**headers, "Content-Type": ctype}
    if origin == "same":
        h["Origin"] = base
    elif origin is not None:
        h["Origin"] = origin
    body = form if isinstance(form, bytes) else urllib.parse.urlencode(form).encode()
    return request(base, path, method="POST", headers=h, body=body)


# ---------------------------------------------------------------- the closed list
def test_the_list_of_writes_is_these_eight():
    assert door.WRITES == (
        "/approvals/decide",
        "/item/dismiss",
        "/item/undo",
        "/item/dispatch",
        "/settings/notify",
        "/memory/pick",
        "/question/answer",
        "/alert/close",
    )


def every_route():
    roots = {
        *views.RELEASED_ROUTES,
        *views.WITHHELD_ROUTES,
        *views.PRIVATE_ROUTES,
        *views.PAGE_PANELS.values(),
        *door.WRITES,
        "/app/home",
        "/app/item/dismiss",
        "/app/settings/notify",
        "/settings/notify/",
        "/settings/other",
        "/approvals/decide/",
        "/item",
        "/nothing-here",
    }
    return sorted(roots)


@pytest.mark.parametrize("settings", [True, False])
def test_every_post_but_a_listed_and_served_one_is_405(hub_at, settings):
    base, *_ = hub_at(settings=settings)
    served = {door.DECIDE, door.NOTIFY} if settings else {door.DECIDE}
    for route in every_route():
        for path in (route, f"{route}?x=1"):
            status = post(base, b"", path=path)[0]
            assert (status != 405) is (route in served), (path, status)


@pytest.mark.parametrize("path", [door.DECIDE, door.NOTIFY])
def test_a_get_of_a_write_is_405(hub_at, path):
    base, *_ = hub_at()
    assert request(base, path, headers=APPROVER)[0] == 405


# ---------------------------------------------------------------- the door of a settings change
def test_a_change_is_saved_named_and_logged(hub_at, tmp_path):
    base, _, site, _ = hub_at()
    form = fields(site, level__data="off", night_start="22:00", night_end="06:00")
    status, headers, _ = post(base, form)
    assert status == SEE_OTHER and headers["Location"] == "/settings?flash=saved"
    mine = site.store.get("operator")
    assert mine.revision == 1 and mine.levels["data"] == "off"
    assert (mine.night_start, mine.night_end) == ("22:00", "06:00")
    assert [t for _, t in site.store.unannounced()] == [
        "operator changed the message settings: Data and logs quiet to off; "
        "night hours now 22:00 to 06:00 UTC."
    ]
    line = log_lines(tmp_path)[-1]
    assert (line["view"], line["outcome"], line["user"]) == ("settings-notify", "ok", "operator")
    assert form["token"] not in (tmp_path / "person.sqlite").read_bytes().decode("latin-1")
    assert form["token"] not in json.dumps(log_lines(tmp_path))


def test_the_same_settings_again_write_nothing(hub_at):
    base, _, site, _ = hub_at()
    status, headers, _ = post(base, fields(site))
    assert status == SEE_OTHER and headers["Location"] == "/settings?flash=unchanged"
    assert site.store.get("operator").revision == 0 and site.store.unannounced() == []


def test_a_stale_revision_is_409_and_nothing_is_written(hub_at):
    base, _, site, _ = hub_at()
    assert post(base, fields(site, level__data="off"))[0] == SEE_OTHER
    status, _, body = post(base, fields(site, level__data="loud"))
    assert status == 409 and b"this changed, reload" in body
    assert site.store.get("operator").levels["data"] == "off"
    assert len(site.store.unannounced()) == 1


def test_the_person_is_the_front_doors_and_each_has_their_own(hub_at):
    base, _, site, _ = hub_at()
    assert post(base, fields(site, user="second", level__data="off"), EVE)[0] == SEE_OTHER
    assert site.store.get("second").revision == 1
    assert site.store.get("operator").revision == 0


@pytest.mark.parametrize(
    "headers, origin, ctype, code, reason",
    [
        (VIEWER, "same", FORM, 403, "not an approver through the front door"),
        ({}, "same", FORM, 403, "not an approver through the front door"),
        (
            {**APPROVER, "X-Auth-Request-Preferred-Username": "Operator"},
            "same",
            FORM,
            403,
            "username is not a canonical approver subject",
        ),
        (APPROVER, None, FORM, 403, "no Origin or Referer"),
        (APPROVER, "https://evil.example", FORM, 403, "host not allowed"),
        ({**APPROVER, "Sec-Fetch-Site": "cross-site"}, "same", FORM, 403, "cross-site request"),
        (APPROVER, "same", "text/plain", 415, "not a form"),
    ],
)
def test_the_door_refuses(hub_at, tmp_path, headers, origin, ctype, code, reason):
    base, _, site, _ = hub_at()
    before = len(log_lines(tmp_path)) if list(tmp_path.glob("**/*access*")) else 0
    status, _, body = post(
        base, fields(site, level__data="off"), headers, origin=origin, ctype=ctype
    )
    assert status == code and reason in body.decode()
    assert site.store.get("operator").revision == 0
    lines = log_lines(tmp_path)
    assert len(lines) == before + 1
    assert (lines[-1]["outcome"], lines[-1]["reason"]) == ("refused", reason)


@pytest.mark.parametrize(
    "change, code, reason",
    [
        ({"extra": "1"}, 400, "unexpected or repeated"),
        ({"revision": "x"}, 400, "malformed revision"),
        ({"level.data": "shout"}, 400, "a level is"),
        ({"night_start": "22:00"}, 400, "night hours need"),
        ({"night_start": "22:00", "night_end": "22:00"}, 400, "night hours need"),
        ({"night_start": "25:00", "night_end": "06:00"}, 400, "a night hour is"),
        ({"token": "1.fake0deadbeef"}, 403, "reload the page and try again"),
        ({"token": ""}, 403, "reload the page and try again"),
    ],
)
def test_a_bad_form_is_refused(hub_at, change, code, reason):
    base, _, site, _ = hub_at()
    status, _, body = post(base, {**fields(site, level__data="off"), **change})
    assert status == code and reason in body.decode()
    assert site.store.get("operator").revision == 0


def test_a_missing_field_and_a_large_body_are_refused(hub_at):
    base, _, site, _ = hub_at()
    form = fields(site, level__data="off")
    del form["token"]
    assert post(base, form)[0] == 400
    assert post(base, b"a=" + b"x" * 5000)[0] == 413


@pytest.mark.parametrize(
    "route, item, occurrence, user",
    [
        (door.DECIDE, "notify", "0", "operator"),
        (door.NOTIFY, "other", "0", "operator"),
        (door.NOTIFY, "notify", "1", "operator"),
        (door.NOTIFY, "notify", "0", "second"),
    ],
)
def test_a_token_is_bound_to_route_item_occurrence_and_person(
    hub_at, route, item, occurrence, user
):
    base, approvals, site, _ = hub_at()
    token = approvals.door().item_token(route, item, occurrence, user)
    status = post(base, {**fields(site, level__data="off"), "token": token})[0]
    assert status == 403 and site.store.get("operator").revision == 0


def test_an_item_token_is_not_signed_with_the_approvals_key(hub_at, clock):
    base, _, site, _ = hub_at()
    forged = door.mint(KEY, int(clock()), door.NOTIFY, "notify", "0", "sso", "operator")
    assert post(base, {**fields(site, level__data="off"), "token": forged})[0] == 403


@pytest.mark.parametrize(
    "one, other",
    [
        (("a\nb", "c"), ("a", "b\nc")),
        (("a", "b\noperator"), ("a\nb", "operator")),
    ],
)
def test_no_two_things_share_a_token(hub_at, one, other):
    gate = hub_at()[1].door()
    token = gate.item_token(door.NOTIFY, *one, "operator")
    assert gate.item_token_ok(token, door.NOTIFY, *one, "operator")
    assert not gate.item_token_ok(token, door.NOTIFY, *other, "operator")


def test_the_bytes_of_a_decision_token_are_unchanged(hub_at):
    """An open approval form stays good over an update of the hub."""
    approvals = hub_at()[1]
    signed = "\n".join(("1000", RID, DIGEST, approvals.settings.issuer, "operator"))
    want = hmac.new(approvals._key, signed.encode("utf-8"), hashlib.sha256).hexdigest()
    assert approvals._mac(1000, RID, DIGEST, "operator") == want


def test_an_old_token_is_refused(hub_at, clock):
    base, _, site, _ = hub_at()
    form = fields(site, level__data="off")
    clock.advance(door.TOKEN_TTL_S + 1)
    assert post(base, form)[0] == 403


def test_a_decision_token_still_decides(hub_at):
    base, approvals, _, broker = hub_at()
    form = {
        "request_id": RID,
        "digest": DIGEST,
        "decision": "approve",
        "token": approvals.token(RID, DIGEST, "operator"),
    }
    assert post(base, form, path=door.DECIDE)[0] == SEE_OTHER
    assert broker.calls == [("approve", RID, "sso", "operator", None)]


def test_refusals_of_a_stranger_are_rate_limited(hub_at, tmp_path):
    base, _, site, _ = hub_at()
    for _ in range(30):
        assert post(base, fields(site), {})[0] == 403
    assert len(log_lines(tmp_path)) == 10


# ---------------------------------------------------------------- the page
def test_the_page_has_the_form_for_an_approver_and_none_for_a_viewer(hub_at):
    base, *_ = hub_at()
    status, headers, body = request(base, "/settings", headers=APPROVER)
    html = body.decode()
    assert status == 200 and f'action="{door.NOTIFY}"' in html
    assert "<script" not in html and "style=" not in html
    assert "form-action 'self'" in headers["Content-Security-Policy"]
    assert "Three alarms have no switch here:" in html
    for name in ("metrics server gone silent", "card over its temperature", "mains power lost"):
        assert name in html
    assert "only writes down what it would send" in html
    assert 'name="level.cards"' not in html and "Sent without the hub" in html
    status, _, body = request(base, "/settings", headers=VIEWER)
    assert status == 200 and "<form" not in body.decode()


def test_a_stranger_gets_no_page(hub_at):
    base, *_ = hub_at()
    assert request(base, "/settings")[0] == 403


def test_a_get_never_writes(hub_at, tmp_path):
    base, *_ = hub_at()
    assert request(base, "/settings", headers=APPROVER)[0] == 200
    assert request(base, "/settings?flash=saved", headers=APPROVER)[0] == 200
    assert not (tmp_path / "person.sqlite").exists()


def test_an_unreadable_store_is_said_and_refuses_the_write(hub_at, tmp_path):
    base, _, site, _ = hub_at()
    (tmp_path / "person.sqlite").write_bytes(b"not a database, " * 100)
    status, _, body = request(base, "/settings", headers=APPROVER)
    assert status == 200 and "cannot be read" in body.decode() and "<form" not in body.decode()
    assert post(base, fields(site, level__data="off"))[0] == 503
    with pytest.raises(StoreError):
        site.store.people()


def test_without_the_store_there_is_no_page(hub_at):
    base, *_ = hub_at(settings=False)
    assert request(base, "/settings", headers=APPROVER)[0] == 404


def test_the_public_page_does_not_change_by_one_byte(hub_at):
    with_settings, *_ = hub_at()
    without, *_ = hub_at(settings=False)
    for path in ("/", "/index.html", "/status.json"):
        assert request(with_settings, path)[2] == request(without, path)[2], path


def test_a_saved_change_checks_the_revision_in_the_store_itself(tmp_path, clock):
    """Two processes on one file: the second writer of a revision is refused."""
    from homelabnext.status.person_store import Changed

    a = PersonStore(tmp_path / "p.sqlite", clock=clock)
    b = PersonStore(tmp_path / "p.sqlite", clock=clock)
    a.save("operator", Settings(0, {"alarms": "off"}), "one")
    with pytest.raises(Changed):
        b.save("operator", Settings(0, {"alarms": "quiet"}), "two")
    assert b.get("operator").levels == {"alarms": "off"}
    assert [t for _, t in b.unannounced()] == ["one"]
