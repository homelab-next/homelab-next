# SPDX-License-Identifier: Apache-2.0
"""The ``threat-intel`` adapter on its stand-in: what it sends, the labels, the cursor
and what it refuses.  Synthetic values only."""

from __future__ import annotations

from pathlib import Path

import pytest

from conformance.fakes.threat_intel_api import KEY, RecordedIntel
from conformance.protocols.threat_intel import (
    InvalidMark,
    ThreatIntelError,
    TooManyMatches,
    normalise,
)
from conformance.suites._util import ip
from homelabnext import stix, tlp
from homelabnext.conform.adapters.threat_intel import (
    CLOCK_PATH,
    SEARCH_PATH,
    PlatformIntel,
    SecondTooLarge,
    make,
)
from tests.modules.threat_intel_module import MID


def provider() -> str:
    return MID


@pytest.fixture
def intel():
    made = []

    def build(**settings):
        made.append(RecordedIntel(**settings))
        return made[-1]

    yield build
    for s in made:
        s.close()


def walk(s, mark=None, limit=1000):
    seen = []
    for _ in range(100):
        page = s.changed_since(mark, limit=limit)
        seen += page.indicators
        mark = page.mark
        if not page.more:
            return seen, mark
    raise AssertionError("no end")


def test_only_the_search_and_the_version_call_are_made_and_no_write_method_exists(intel):
    s = intel()
    s.api.put("domain", "a.example.com", at=s.now() - 9)
    walk(s)
    s.lookup("a.example.com", type="domain")
    s.export_stix()
    assert {r["path"] for r in s.api.requests} == {SEARCH_PATH, CLOCK_PATH}
    assert all(r.get("method") != "POST" or r["path"] == SEARCH_PATH for r in s.api.requests)
    assert not [
        n for n in dir(PlatformIntel) if n.startswith(("add", "edit", "delete", "put", "tag"))
    ]


@pytest.mark.parametrize(
    ("tags", "honour", "sighted", "want"),
    [
        ((), False, False, "red"),
        (("tlp:clear",), False, False, "red"),
        (("tlp:clear",), True, False, "clear"),
        (("tlp:clear", "tlp:amber"), True, False, "amber"),
        ((), True, False, "red"),
        (("tlp:no-such",), True, False, "red"),
        (("tlp:clear",), True, True, "red"),
    ],
)
def test_labels(intel, tags, honour, sighted, want):
    s = intel(honour_item_labels=honour)
    s.api.put("domain", "a.example.com", at=s.now() - 9, tags=tags, sighted=sighted)
    assert [i.tlp for i in walk(s)[0]] == [want]


def test_an_account_that_is_shown_no_withdrawn_record_is_refused_for_a_walk(intel):
    s = intel()
    s.api.put("domain", "a.example.com", at=s.now() - 9)
    s.api.perm_sync = False
    for read in (s.changed_since, s.export_stix):
        with pytest.raises(ThreatIntelError, match="perm_sync"):
            read()
    assert [i.value for i in s.lookup("a.example.com", type="domain")] == ["a.example.com"]


def test_a_label_on_a_tag_that_is_not_exportable_counts(intel):
    s = intel(honour_item_labels=True)
    s.api.put(
        "domain",
        "a.example.com",
        at=s.now() - 9,
        tags=("tlp:clear",),
        hidden_tags=("tlp:red",),
    )
    assert [i.tlp for i in walk(s)[0]] == ["red"]


def test_a_mail_address_the_platform_lower_cased_is_found(intel):
    s = intel()
    s.api.put("email-src", "Person@example.com", at=s.now() - 9)
    found = s.lookup("Person@Example.com", type="email")
    assert [i.value for i in found] == ["person@example.com"]


def test_a_name_the_old_idna_codec_would_change_is_refused():
    for name in ("fa\u00df.example.com", "\u03c3\u03c2.example.com", "a\u200db.example.com"):
        with pytest.raises(ValueError, match="not a domain"):
            normalise("domain", name)
    assert normalise("domain", "xn--fa-hia.example.com") == "xn--fa-hia.example.com"


def test_a_stricter_tag_is_kept_over_a_looser_declaration(intel):
    s = intel(declared_tlp="green")
    s.api.put("domain", "a.example.com", at=s.now() - 9, tags=("tlp:amber+strict",))
    s.api.put("domain", "b.example.com", at=s.now() - 8)
    assert [i.tlp for i in walk(s)[0]] == ["amber+strict", "green"]


@pytest.mark.parametrize("limit", [2, 3, 5])
def test_one_second_of_many_rows_is_walked_whole_and_rows_leaving_it_skip_none(intel, limit):
    s = intel()
    at = s.now() - 4000
    uuids = [s.api.put("domain", f"h{n}.example.com", at=at) for n in range(17)]
    first = s.changed_since(limit=limit)
    second = s.changed_since(first.mark, limit=limit)
    for gone in uuids[:limit]:  # already given, then removed: the pages shift back
        s.api.remove(gone)
    rest, _ = walk(s, second.mark, limit=limit)
    got = {i.value for i in [*first.indicators, *second.indicators, *rest]}
    assert got == {f"h{n}.example.com" for n in range(17)}


def disturbed(s, at_request: set[int], how: str) -> tuple[set[str], set[str]]:
    """Walk 12 rows of one second in pages of 3, changing the platform before the searches named:
    a row already returned is edited or removed.  Returns ``(returned, must have been)``."""
    at = s.now() - 4000
    rows = {s.api.put("domain", f"h{n}.example.com", at=at): f"h{n}.example.com" for n in range(12)}
    got: set[str] = set()
    calls, changed = [0], set()

    def meddle():
        calls[0] += 1
        if calls[0] not in at_request:
            return
        for ident, value in rows.items():
            if ident not in changed and value in got:
                changed.add(ident)
                if how == "remove":
                    s.api.remove(ident)
                else:
                    s.api.change(ident, at=s.now() + 5, value=f"new-{value}")
                return

    s.api.before_search = meddle
    mark, more = None, True
    while more:
        page = s.changed_since(mark, limit=3)
        got |= {i.value for i in page.indicators}
        mark, more = page.mark, page.more
        assert calls[0] < 60, "no end"
    s.api.before_search = None
    got |= {i.value for i in walk(s, mark, limit=3)[0]}
    edited = {f"new-{rows[i]}" for i in changed} if how == "edit" else set()
    return got, set(rows.values()) | edited


@pytest.mark.parametrize("how", ["edit", "remove"])
@pytest.mark.parametrize("at_request", [*range(2, 9), "every"])
def test_a_row_leaving_a_second_between_any_two_requests_loses_none(intel, how, at_request):
    wanted_requests = set(range(1, 60)) if at_request == "every" else {at_request}
    got, want = disturbed(intel(), wanted_requests, how)
    assert want <= got, sorted(want - got)


def test_more_rows_of_one_time_than_the_bound_is_an_error_and_none_is_skipped(intel):
    s = intel(max_second=4)
    for n in range(6):
        s.api.put("domain", f"h{n}.example.com", at=s.now() - 4000)
    first = s.changed_since(limit=2)
    assert len(first.indicators) == 2
    with pytest.raises(SecondTooLarge, match="max_second"):
        s.changed_since(first.mark, limit=2)


def test_the_walk_is_by_time_whatever_order_the_records_were_made_in(intel):
    s = intel()
    for n, age in enumerate((10, 4000, 500, 9000, 70)):
        s.api.put("domain", f"h{n}.example.com", at=s.now() - age)
    assert [i.value for i in walk(s, limit=2)[0]] == [f"h{n}.example.com" for n in (3, 1, 2, 4, 0)]


def test_a_sighting_is_asked_for_and_makes_the_record_red(intel):
    s = intel(declared_tlp="clear")
    s.api.put("domain", "a.example.com", at=s.now() - 9, sighted=True)
    s.api.put("domain", "b.example.com", at=s.now() - 8)
    assert [i.tlp for i in walk(s)[0]] == ["red", "clear"]
    assert [i.tlp for i in s.lookup("a.example.com", type="domain")] == ["red"]


@pytest.mark.parametrize("nested", [False, True])
def test_the_events_tags_are_asked_for_and_the_strictest_wins(intel, nested):
    s = intel(declared_tlp="clear")
    s.api.nested_event_tags = nested
    s.api.put("domain", "a.example.com", at=s.now() - 9, event_tags=("tlp:amber",))
    s.api.put(
        "domain", "b.example.com", at=s.now() - 8, tags=("tlp:red",), event_tags=("tlp:green",)
    )
    assert [i.tlp for i in walk(s)[0]] == ["amber", "red"]


@pytest.mark.parametrize("limit", [2, 10])
def test_a_result_limit_of_the_accounts_role_below_ours_is_refused(intel, limit):
    s = intel()
    for n in range(12):
        s.api.put("domain", f"h{n}.example.com", at=s.now() - 100 + n)
    s.api.put("domain", "h0.example.com", at=s.now() - 9)
    s.api.role_limit = 1
    with pytest.raises(ThreatIntelError, match="result limit"):
        walk(s, limit=limit)
    with pytest.raises(ThreatIntelError, match="result limit"):
        s.lookup("h0.example.com", type="domain")


def test_a_late_commit_within_the_settle_window_is_read_again(intel):
    s = intel(settle_s=600)
    s.api.put("domain", "a.example.com", at=s.now() - 10)
    _, mark = walk(s)
    s.api.put("domain", "late.example.com", at=s.now() - 200)  # an earlier time than the mark's
    assert {"late.example.com"} <= {i.value for i in walk(s, mark)[0]}


def test_an_old_time_beyond_the_window_is_the_stated_limit(intel):
    s = intel()
    s.api.put("domain", "a.example.com", at=s.now() - 10)
    _, mark = walk(s)
    s.api.put("domain", "old.example.com", at=s.now() - 90_000)
    assert {"old.example.com"}.isdisjoint(i.value for i in walk(s, mark)[0])
    assert {"old.example.com"} <= {i.value for i in walk(s)[0]}  # a walk from the start finds it


def test_composites_split_and_bad_values_are_counted_not_returned(intel):
    s = intel()
    s.api.put("domain|ip", f"a.example.com|{ip(7)}", at=s.now() - 9)
    s.api.put("ip-dst|port", f"{ip(3, 1)}|443", at=s.now() - 8)
    s.api.put("filename|md5", "x.bin|" + "A" * 32, at=s.now() - 7)
    s.api.put("sha256", "not-a-hash", at=s.now() - 6)
    page = s.changed_since()
    assert [(i.type, i.value) for i in page.indicators] == [
        ("domain", "a.example.com"),
        ("ip", ip(7)),
        ("ip", ip(3, 1)),
        ("md5", "a" * 32),
    ]
    assert page.skipped == 1
    assert [i.type for i in s.lookup(ip(7), type="ip")] == ["ip"]


def test_a_lookup_over_its_bound_is_an_error_never_a_short_answer(intel):
    s = intel()
    for _ in range(201):
        s.api.put("domain", "a.example.com", at=s.now() - 9)
    with pytest.raises(TooManyMatches):
        s.lookup("a.example.com", type="domain")


@pytest.mark.parametrize(
    "broken",
    [
        {"uuid": "x"},
        {"timestamp": "soon"},
        {"id": None},
        {"Tag": "tlp:clear"},
        {"type": "comment"},
    ],
)
def test_a_reply_of_an_unknown_shape_is_refused_without_quoting_it(intel, broken):
    s = intel()
    s.api.put("domain", "secretvalue.example.com", at=s.now() - 9)
    search = s.api.search
    s.api.search = lambda body: [{**r, **broken} for r in search(body)]
    with pytest.raises(ThreatIntelError) as err:
        s.changed_since()
    assert "secretvalue" not in str(err.value) and KEY not in str(err.value)


def test_more_rows_than_asked_and_a_refused_key_are_errors(intel):
    s = intel()
    s.api.search = lambda body: [{}] * (body["limit"] + 1)
    with pytest.raises(ThreatIntelError, match="more rows"):
        s.changed_since(limit=2)
    other = PlatformIntel(s.api.url, token=lambda: "wrong")
    with pytest.raises(ThreatIntelError, match="HTTP 403") as err:
        other.changed_since()
    assert "wrong" not in str(err.value)


def test_marks_are_refused_when_foreign_or_ahead(intel):
    s = intel()
    for mark in ("", "m1.1.2.3", "seq:1", s.future_mark()):
        with pytest.raises(InvalidMark):
            s.changed_since(mark)


def test_no_endpoint_and_a_plain_http_key_are_refused(monkeypatch):
    monkeypatch.delenv("HNX_ENDPOINT_THREAT_INTEL", raising=False)
    with pytest.raises(LookupError):
        make()
    with pytest.raises(ValueError, match="plaintext"):
        PlatformIntel("http://intel.example.com", token=lambda: KEY)
    with pytest.raises(ValueError, match="unknown setting"):
        make(base_url="https://intel.example.com", colour="red")


@pytest.mark.parametrize(
    ("type_", "value", "want"),
    [
        ("domain", "A.Example.COM.", "a.example.com"),
        ("ip", "2001:DB8::0001", "2001:db8::1"),
        ("ip", f"{ip(0)}/24", f"{ip(0)}/24"),
        ("email", "Person@Example.COM", "Person@example.com"),
    ],
)
def test_normalise(type_, value, want):
    assert normalise(type_, value) == want


def test_the_stix_markings_read_back_as_their_labels():
    for label in tlp.LABELS:
        assert tlp.stix_marking_label(stix.marking(label)["id"]).value == label


def test_the_modules_target_passes_the_suite_with_nothing_skipped():
    from homelabnext.conform import run_capability

    target = str(Path(__file__).parents[2] / "modules" / provider() / "conformance" / "target.yml")
    run = run_capability("threat-intel", target)
    assert run.results and all(r.status == "pass" for r in run.results), [
        r.to_dict() for r in run.results if r.status != "pass"
    ]
