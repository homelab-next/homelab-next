# SPDX-License-Identifier: Apache-2.0
"""``threat-intel``: read a platform's indicators without losing one.

The contract only reads, so a subject under this suite also carries the seeding hooks of
:mod:`conformance.fakes.threat_intel` (``add``, ``edit``, ``delete``, ``now``, ``future_mark``).
The fake and a recorded stand-in have them; a live platform does not and is not a target.  Each
check gives its records distinct times unless equal times are what it asks about.
"""

from __future__ import annotations

from conformance.fakes.threat_intel import (
    BoundaryIntel,
    EqualTimeIntel,
    FakeThreatIntel,
    FutureMarkIntel,
    LoosenedLabelIntel,
    NoDeletedIntel,
    PartialMatchIntel,
    UnboundedIntel,
    UnmarkedExportIntel,
)
from conformance.protocols.threat_intel import MAX_LIMIT, InvalidMark
from homelabnext import stix
from homelabnext.conform.core import Mutant, Suite

from ._util import ip, raises, uniq

SUITE = Suite(
    "threat-intel",
    "looking up indicators, listing what changed since a mark and exporting STIX, read-only",
    "conformance.protocols.threat_intel:ThreatIntelPlatform",
    tier="extended",
    version="1.0.1",
)


def _name() -> str:
    return f"{uniq('h')}.example.com"


def _seed(s, count: int, *, same_time: bool = False) -> list[str]:
    base = s.now() - 3600
    return [s.add("domain", _name(), at=base + (0 if same_time else n)) for n in range(count)]


def _walk(s, mark=None, *, limit: int = 100):
    """Every record from ``mark`` to the end of the walk, and the last mark."""
    seen = []
    for _ in range(50):
        page = s.changed_since(mark, limit=limit)
        assert len(page.indicators) <= limit, "a page is longer than its limit"
        seen += page.indicators
        mark = page.mark
        if not page.more:
            return seen, mark
    raise AssertionError("the walk did not end in 50 pages")


@SUITE.check("lookup-exact", "a lookup finds its value in the type's form, and no other value")
def _(s):
    tail = _name()
    ident = s.add("domain", tail, at=s.now() - 60)
    s.add("domain", f"www.{tail}", at=s.now() - 59)
    found = s.lookup(tail.upper() + ".", type="domain")
    assert [r.id for r in found] == [ident], f"{len(found)} record(s), not the one asked for"
    assert found[0].value == tail and found[0].type == "domain" and not found[0].deleted
    assert not s.lookup(_name(), type="domain"), "an unknown value was found"


@SUITE.check("lookup-refuses-bad-input", "a value that is not one of its type is a ValueError")
def _(s):
    for value, type_ in (
        ("", "domain"),
        ("%", "domain"),
        ("!x.example.com", "domain"),
        ("abc", "sha256"),
        ("a b", "url"),
        (ip(1), "no-such-type"),
    ):
        raises(lambda v=value, t=type_: s.lookup(v, type=t), "bad lookup", ValueError)


@SUITE.check("pages-lose-nothing", "a walk in small pages returns every record, and then ends")
def _(s):
    ids = _seed(s, 7)
    seen, mark = _walk(s, limit=2)
    missing = set(ids) - {r.id for r in seen}
    assert not missing, f"{len(missing)} of 7 records were never returned"
    late = s.add("domain", _name(), at=s.now() - 30)
    again, _mark = _walk(s, mark, limit=2)
    assert late in {r.id for r in again}, "a record added after the walk was not returned"


@SUITE.check(
    "equal-times-lose-nothing",
    "records of one second are all returned across pages, one arriving after the walk included",
)
def _(s):
    ids = _seed(s, 5, same_time=True)
    seen, mark = _walk(s, limit=2)
    missing = set(ids) - {r.id for r in seen}
    assert not missing, f"{len(missing)} of 5 records of one second were never returned"
    late = s.add("domain", _name(), at=s.now() - 3600)
    again, _mark = _walk(s, mark, limit=2)
    assert late in {r.id for r in again}, "a later record of the same second was not returned"


@SUITE.check("edits-are-returned", "a record edited after a mark is returned again")
def _(s):
    ids = _seed(s, 2)
    _seen, mark = _walk(s)
    value = _name()
    s.edit(ids[0], value, at=s.now() - 5)
    again, _mark = _walk(s, mark)
    assert (ids[0], value) in {(r.id, r.value) for r in again}, "the edit was not returned"


@SUITE.check("deletions-are-returned", "a withdrawn record is returned as deleted, and revoked")
def _(s):
    ids = _seed(s, 2)
    value = _walk(s)[0][0].value
    _seen, mark = _walk(s)
    s.delete(ids[0], at=s.now() - 5)
    again, _mark = _walk(s, mark)
    assert any(r.id == ids[0] and r.deleted for r in again), "the deletion was not returned"
    assert not s.lookup(value, type="domain"), "a withdrawn record is still found"
    objects = s.export_stix(mark).bundle["objects"]
    assert any(o.get("revoked") for o in objects), "the export does not revoke it"


@SUITE.check("unknown-marks-are-refused", "a foreign or future mark is refused, never empty")
def _(s):
    _seed(s, 1)
    for mark in (s.future_mark(), "no-such-mark"):
        raises(lambda m=mark: s.changed_since(m), "bad mark", InvalidMark)


@SUITE.check(
    "limit-bounds-a-page", "a page holds at most its limit; a limit outside 2.. is refused"
)
def _(s):
    _seed(s, 3)
    assert len(s.changed_since(None, limit=2).indicators) <= 2, "a page is longer than its limit"
    for limit in (0, -1, 1, MAX_LIMIT + 1):
        raises(lambda n=limit: s.changed_since(None, limit=n), "bad limit", ValueError)


@SUITE.check(
    "labels-are-not-loosened",
    "a record with no label or a looser one takes the declared red; a sighted one is red",
)
def _(s):
    base = s.now() - 3600
    ids = [
        s.add("domain", _name(), at=base),
        s.add("domain", _name(), at=base + 1, labels=["tlp:clear"]),
        s.add("domain", _name(), at=base + 2, labels=["tlp:amber", "tlp:green"]),
        s.add("domain", _name(), at=base + 3, labels=["tlp:no-such"]),
        s.add("domain", _name(), at=base + 4, labels=["tlp:clear"], sighted=True),
    ]
    got = {r.id: r.tlp for r in _walk(s)[0]}
    assert {got.get(i) for i in ids} == {"red"}, f"labels {sorted(map(str, got.values()))}"


@SUITE.check(
    "export-is-marked-stix", "the export is STIX 2.1 with a TLP marking on every indicator"
)
def _(s):
    s.add("ip", ip(7), at=s.now() - 60)
    s.add("url", "https://example.com/a'b\\c", at=s.now() - 59)
    out = s.export_stix()
    assert out.bundle["type"] == "bundle" and out.mark and not out.more
    objects = out.bundle["objects"]
    found = [o for o in objects if o["type"] == "indicator"]
    assert {o["pattern"] for o in found} == {
        stix.pattern("ip", ip(7)),
        stix.pattern("url", "https://example.com/a'b\\c"),
    }, "the patterns are not the two records"
    red = stix.marking("red")["id"]
    assert all(o.get("object_marking_refs") == [red] for o in found), "an indicator is unmarked"
    assert red in {o["id"] for o in objects}, "the bundle lacks the marking definition"


def make_fake():
    return FakeThreatIntel()


MUTANTS = {
    "time-only-mark": Mutant(
        EqualTimeIntel, "equal-times-lose-nothing", "the mark is a time: its second is skipped"
    ),
    "mark-past-the-page": Mutant(
        BoundaryIntel, "pages-lose-nothing", "the mark passes the first record of the next page"
    ),
    "future-mark-reads-empty": Mutant(
        FutureMarkIntel, "unknown-marks-are-refused", "a mark ahead of the platform reads empty"
    ),
    "deletions-vanish": Mutant(
        NoDeletedIntel, "deletions-are-returned", "a deleted record just disappears"
    ),
    "tag-loosens-label": Mutant(
        LoosenedLabelIntel, "labels-are-not-loosened", "a record's tag replaces the declaration"
    ),
    "partial-match": Mutant(PartialMatchIntel, "lookup-exact", "a lookup matches substrings"),
    "limit-ignored": Mutant(
        UnboundedIntel, "limit-bounds-a-page", "a limit outside the bound is accepted"
    ),
    "export-unmarked": Mutant(
        UnmarkedExportIntel, "export-is-marked-stix", "the export carries no TLP marking"
    ),
}
