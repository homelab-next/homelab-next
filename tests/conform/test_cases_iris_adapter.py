# SPDX-License-Identifier: Apache-2.0
"""The ``cases`` adapter on the case store's API (``adapters/cases_iris.py``) on the recorded stand-in of the product's API: the ``cases`` suite passes with ``--strict``, the
severity is resolved by name (the product's numbers are not in severity order), a wrong key is a
contract error and never a product failure, and a settings mistake is refused without echoing a value."""

from __future__ import annotations

import pytest

from conformance.fakes import iris_api as fake_api
from conformance.protocols.cases import CasesError, InvalidTransition, NotFound
from homelabnext.conform import testing
from homelabnext.conform.adapters import cases_iris as cases
from homelabnext.conform.registry import load_suite


@pytest.fixture
def store():
    s = cases.make_recorded()
    yield s
    s.close()


def test_the_cases_suite_passes_strict_on_the_recorded_stand_in(monkeypatch):
    monkeypatch.setenv("HNX_CONFORM_TARGET", "cases-iris")
    # export and import are off unless the target sets ``portable`` (test_cases_portable.py)
    optional = {s.id for s in load_suite("cases").specs if "portable" in s.requires}
    for check in testing.check_ids("cases"):
        if check not in optional:
            testing.assert_check("cases", check)
    testing.assert_enough_executed("cases")


def test_severity_is_resolved_by_name_not_by_number(store):
    assert fake_api.SEVERITIES["Medium"] == 1 and fake_api.SEVERITIES["Low"] == 4
    for name in ("low", "medium", "high", "critical"):
        a = store.create_alert("sensor", f"t-{name}", name)
        assert store.get_alert(a.id).severity == name


def test_a_wrong_key_is_a_contract_error():
    fake = fake_api.FakeIris().start()
    try:
        bad = cases.IrisCases(fake.url, token=lambda: "not-the-key")
        with pytest.raises(CasesError):
            bad.create_alert("s", "t", "low")
    finally:
        fake.stop()


def test_a_dedup_key_is_matched_exactly_though_the_tag_filter_is_a_substring_match(store):
    a = store.create_alert("s", "one", "low", dedup_key="k")
    b = store.create_alert("s", "two", "low", dedup_key="k2")
    assert a.id != b.id and store.create_alert("s", "again", "low", dedup_key="k").id == a.id


def test_find_alerts_gives_every_alert_of_exactly_that_key_newest_first_closed_ones_too(store):
    first = store.create_alert("s", "one", "low", dedup_key="k")
    store.create_alert("s", "other", "low", dedup_key="k2")
    store.dismiss(first.id, "benign")
    second = store.create_alert("s", "two", "low", dedup_key="k")
    found = store.find_alerts("k")
    assert [(a.id, a.status) for a, _ in found] == [(second.id, "new"), (first.id, "dismissed")]
    assert all(made.startswith("20") and "T" in made for _, made in found)
    assert store.find_alerts("absent") == []


def test_find_alerts_leaves_out_an_alert_that_only_carries_the_tag():
    """The product's tag filter is a substring match and a person can copy a tag."""
    with fake_api.FakeIris() as fake:
        store = cases.IrisCases(fake.url, token=lambda: fake_api.TOKEN)
        mine = store.create_alert("s", "mine", "low", dedup_key="k")
        other = store.create_alert("s", "other", "low", dedup_key="k2")
        rows = {str(row["alert_id"]): row for row in fake._alerts.values()}
        rows[other.id]["alert_tags"] = rows[mine.id]["alert_tags"]
        assert [a.id for a, _ in store.find_alerts("k")] == [mine.id]


def test_an_alert_is_untouched_until_another_account_writes_and_only_then_closed():
    with fake_api.FakeIris() as fake:
        store = cases.IrisCases(fake.url, token=lambda: fake_api.TOKEN)
        mine = store.create_alert("s", "mine", "low", dedup_key="k")
        store.create_alert("s", "mine", "low", dedup_key="k")  # its own count is no touch
        theirs = store.create_alert("s", "theirs", "low", dedup_key="k2")
        fake._noted(fake._alerts[int(theirs.id)], "updated alert", user=3)
        assert [(a.id, key) for a, key, _ in store.untouched_alerts("s")] == [(mine.id, "k")]
        for n in range(100):  # more than one page of the product's list
            store.create_alert("s", "mine", "low", dedup_key=f"p{n}")
        assert len(store.untouched_alerts("s")) == 101
        assert store.close_untouched(theirs.id, "s", "over") is False
        assert store.close_untouched(mine.id, "other", "over") is False
        assert store.close_untouched(mine.id, "s", "over") is True
        assert (
            store.get_alert(mine.id).reason == "over" and store.get_alert(theirs.id).status == "new"
        )


def test_the_resolution_is_kept_and_is_not_a_note(store):
    case = store.promote(store.create_alert("s", "t", "low").id)
    store.add_note(case.id, "analyst", "looked")
    closed = store.set_status(case.id, "closed", resolution="benign scanner")
    assert closed.resolution == "benign scanner" and closed.notes == (("analyst", "looked"),)
    assert store.set_status(case.id, "open").resolution is None


def test_ids_that_are_not_numbers_are_not_found_without_a_call(store):
    with pytest.raises(NotFound):
        store.get_case("../../manage/cases/1")
    assert fake_api.FakeIris is not None


def test_settings_are_checked_and_a_credential_must_be_a_reference(monkeypatch):
    with pytest.raises(ValueError, match="unknown setting"):
        cases.make(base_url="https://case.example.internal", credential="secret:x/y", nope=1)
    with pytest.raises(ValueError, match="secret name"):
        cases.make(base_url="https://case.example.internal", credential="a-literal-value")
    monkeypatch.delenv("HNX_ENDPOINT_CASE_MANAGEMENT", raising=False)
    with pytest.raises(ValueError, match="no endpoint"):
        cases.make(credential="secret:x/y")


DETAILS = {"time": "2026-01-01T00:00:00Z", "host": "app-01", "user": "svc", "rule": "40101",
           "level": "12", "detection": "det:x", "reference": "siem:2026-01-01:1.2"}  # fmt: skip


def test_an_annotated_alert_says_when_where_who_and_which_record(store):
    a = store.create_alert("s", "Login", "high", dedup_key="k")
    store.annotate(a.id, DETAILS)
    doc = store._raw_alert(a.id)
    assert doc["alert_source_event_time"] == "2026-01-01T00:00:00"
    assert doc["alert_context"]["hnx_host"] == "app-01"
    assert doc["alert_context"]["hnx_event_ref"] == "siem:2026-01-01:1.2"
    assert doc["alert_context"]["hnx_count"] == 1
    assert doc["alert_description"] == (
        "2026-01-01T00:00:00Z, host app-01, user svc, rule 40101, level 12, ref siem:2026-01-01:1.2: Login"
    )


def test_a_repeat_keeps_the_first_events_details_and_moves_the_last_time(store):
    a = store.create_alert("s", "Login", "high", dedup_key="k")
    store.annotate(a.id, DETAILS)
    store.create_alert("s", "Login", "high", dedup_key="k")
    store.annotate(a.id, {**DETAILS, "time": "2026-01-02T00:00:00Z", "reference": "siem:later"})
    doc = store._raw_alert(a.id)
    assert doc["alert_context"]["hnx_event_ref"] == "siem:2026-01-01:1.2"
    assert doc["alert_context"]["hnx_last_seen"] == "2026-01-02T00:00:00Z"
    assert "2 events, last 2026-01-02T00:00:00Z" in doc["alert_description"]


def test_an_alert_that_repeated_before_it_had_details_gets_no_first_time(store):
    a = store.create_alert("s", "Login", "high", dedup_key="k")
    store.create_alert("s", "Login", "high", dedup_key="k")
    store.annotate(a.id, DETAILS)
    doc = store._raw_alert(a.id)
    assert "hnx_first_seen" not in doc["alert_context"]
    assert "alert_source_event_time" not in doc


def test_an_older_event_arriving_late_does_not_move_the_last_time_back(store):
    a = store.create_alert("s", "Login", "high", dedup_key="k")
    store.annotate(a.id, {**DETAILS, "time": "2026-01-02T00:00:00Z"})
    store.annotate(a.id, DETAILS)
    assert store._raw_alert(a.id)["alert_context"]["hnx_last_seen"] == "2026-01-02T00:00:00Z"


def test_an_alert_of_a_closed_reopened_or_merged_case_stays_promoted(store):
    """The product closes a case's alerts with it and makes them Merged when it is reopened."""
    closed, reopened, merged, noise = (store.create_alert("s", t, "low") for t in "abcd")
    case, other = store.promote(closed.id), store.promote(reopened.id)
    store._ok("POST", f"/alerts/merge/{merged.id}", {"target_case_id": int(case.id)})
    store.dismiss(noise.id, "noise")
    store.set_status(case.id, "closed", resolution="done")
    store.set_status(other.id, "closed", resolution="done")
    store.set_status(other.id, "open")
    linked = [closed.id, reopened.id, merged.id]
    for ident, held in zip(linked, (case, other, case), strict=True):
        a = store.get_alert(ident)
        assert (a.status, a.case_id, a.reason) == ("promoted", held.id, None)
        assert store.promote(ident).id == held.id
        with pytest.raises(InvalidTransition):
            store.dismiss(ident, "late")
    assert [a.id for a in store.list_alerts("promoted")] == linked
    assert [a.id for a in store.list_alerts("dismissed")] == [noise.id]
    assert store.list_alerts("new") == []


@pytest.mark.parametrize("status", [None, "new"])
def test_a_list_holds_every_alert_though_many_share_one_time(status):
    with fake_api.FakeIris() as fake:
        store = cases.IrisCases(fake.url, token=lambda: fake_api.TOKEN)
        made = [store.create_alert("s", f"t{i}", "low").id for i in range(250)]
        for row in fake._alerts.values():
            row["alert_source_event_time"] = "2026-12-29T00:00:00"
        assert [a.id for a in store.list_alerts(status)] == made
