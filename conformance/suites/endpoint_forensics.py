# SPDX-License-Identifier: Apache-2.0
"""``endpoint-forensics``: only the catalogue's artifacts are hunted, once per key, and no error
reads as an empty answer.

The contract only reads and starts a hunt, so a subject under this suite also carries the seeding
hooks of :mod:`conformance.fakes.endpoint_forensics`.  The fake and a recorded stand-in have them;
a live server does not and is not a target.
"""

from __future__ import annotations

from dataclasses import fields

from conformance.fakes.endpoint_forensics import (
    AlwaysSettledEndpointForensics,
    AnyArtifactEndpointForensics,
    AnyBoundsEndpointForensics,
    AnyKeyEndpointForensics,
    DownReadsEmptyEndpointForensics,
    EmptyNotRunEndpointForensics,
    FakeEndpointForensics,
    LateRefusalEndpointForensics,
    MergedSourcesEndpointForensics,
    NoCutEndpointForensics,
    PersonalEndpointForensics,
    RestartsLostEndpointForensics,
    SharedCountHiddenEndpointForensics,
    SilentDropEndpointForensics,
    SilentLastOffsetEndpointForensics,
    SourceBlindEndpointForensics,
    TwiceEndpointForensics,
    UnboundedPageEndpointForensics,
    UnknownHuntEmptyEndpointForensics,
    UnlimitedEndpointForensics,
    WidenedEndpointForensics,
)
from conformance.protocols.endpoint_forensics import (
    MAX_CLIENTS,
    MAX_OFFSET,
    MAX_PAGE_BYTES,
    MAX_ROWS,
    Client,
    EndpointForensicsError,
    HuntLost,
    KeyConflict,
    NotAllowed,
    NotInHunt,
    TooMany,
    UnknownHunt,
)
from homelabnext.conform.core import Mutant, Suite

from ._util import raises, uniq

SUITE = Suite(
    "endpoint-forensics",
    "the fleet, and hunts from an allow-listed catalogue, one hunt per key",
    "conformance.protocols.endpoint_forensics:EndpointForensics",
    tier="extended",
    version="1.0.0",
)

_A, _B = "C.000000000000000a", "C.000000000000000b"
_OUTSIDE = "Example.Sys.RunsACommand"
_NO_HUNT = "H.NOSUCHHUNT"


def _first(s) -> str:
    return s.catalogue()[0].name


def _source(s, name: str) -> str:
    sources = next(a for a in s.catalogue() if a.name == name).sources
    return sources[0] if sources else ""


def _hunt(s, count: int = 0, pad: int = 0) -> tuple[str, str]:
    name = _first(s)
    hunt_id = s.start_hunt([name], key=uniq("k")).hunt_id
    if count:
        s.rows(hunt_id, name, [{"ClientId": _A, "n": i, "pad": "x" * pad} for i in range(count)])
    return hunt_id, name


def _page(s, hunt_id: str, artifact: str, **kw):
    kw.setdefault("source", _source(s, artifact))
    return s.results(hunt_id, artifact, **kw)


def _walk(s, hunt_id: str, artifact: str, limit: int) -> list:
    pages, offset = [], 0
    while offset is not None:
        page = _page(s, hunt_id, artifact, offset=offset, limit=limit)
        assert page.offset == offset and len(page.rows) <= limit, "not the page asked for"
        assert page.next_offset is None or page.next_offset > offset, "the walk stands still"
        pages.append(page)
        offset = page.next_offset
    return pages


@SUITE.check("fleet-is-listed", "each client's id and when it was last seen, and nothing else")
def _(s):
    s.client(_B, None)
    s.client(_A, 1_700_000_000)
    fleet = s.clients()
    assert fleet.clients == (Client(_A, 1_700_000_000), Client(_B, None)), f"{fleet.clients}"
    assert (fleet.total, fleet.cut) == (2, False)
    assert [f.name for f in fields(fleet.clients[0])] == ["client_id", "last_seen"]


@SUITE.check("a-cut-fleet-says-so", "a list cut at the limit says so and how many there are")
def _(s):
    s.client(_A, 1)
    s.client(_B, 2)
    fleet = s.clients(limit=1)
    assert (len(fleet.clients), fleet.total, fleet.cut) == (1, 2, True), f"{fleet}"


@SUITE.check("the-catalogue-is-stated", "the catalogue names each artifact once")
def _(s):
    names = [a.name for a in s.catalogue()]
    assert names and len(names) == len(set(names)), f"{names}"


@SUITE.check(
    "outside-the-catalogue-is-refused",
    "an artifact outside the catalogue is refused and nothing reaches the server",
)
def _(s):
    good, hunt = _first(s), _hunt(s)[0]
    reached, started = s.reached(), s.hunts_started()
    for names in ([_OUTSIDE], [good, _OUTSIDE]):
        raises(lambda n=names: s.start_hunt(n, key=uniq("k")), "outside", NotAllowed)
    raises(lambda: s.results(hunt, _OUTSIDE), "results outside", NotAllowed)
    raises(lambda: s.results(hunt, good, source="NoSuchSource"), "another source", NotAllowed)
    assert s.reached() == reached, "a refused call reached the server"
    assert s.hunts_started() == started


@SUITE.check("one-hunt-per-key", "the same key and artifacts answer with the same hunt")
def _(s):
    name, key = _first(s), uniq("k")
    first = s.start_hunt([name], key=key)
    again = s.start_hunt([name], key=key)
    assert first.started and not again.started, "the repeat says it started one"
    assert again.hunt_id == first.hunt_id and s.hunts_started() == 1, "a second hunt"
    other = s.start_hunt([name], key=uniq("k"))
    assert other.hunt_id != first.hunt_id and s.hunts_started() == 2


@SUITE.check("a-reused-key-conflicts", "the same key with other artifacts starts nothing")
def _(s):
    names = [a.name for a in s.catalogue()]
    key = uniq("k")
    s.start_hunt(names[:1], key=key)
    raises(lambda: s.start_hunt(names[:2], key=key), "another set", KeyConflict)
    assert s.hunts_started() == 1


@SUITE.check(
    "a-widened-artifact-starts-nothing",
    "an artifact the server now defines as needing more is refused",
)
def _(s):
    name = _first(s)
    s.widen(name)
    raises(lambda: s.start_hunt([name], key=uniq("k")), "widened", NotAllowed)
    assert not s.hunts_started(), "a hunt started"


@SUITE.check("hunt-state-is-said", "a hunt runs, then stops; its artifacts are named")
def _(s):
    hunt_id, name = _hunt(s)
    state = s.hunt_state(hunt_id)
    assert (state.hunt_id, state.state, state.artifacts) == (hunt_id, "running", (name,))
    s.finish(hunt_id)
    assert s.hunt_state(hunt_id).state == "stopped"


@SUITE.check("an-unknown-hunt-is-an-error", "a hunt the server does not have is never empty")
def _(s):
    name = _first(s)
    raises(lambda: s.hunt_state(_NO_HUNT), "state", UnknownHunt)
    raises(lambda: _page(s, _NO_HUNT, name), "results", UnknownHunt)


@SUITE.check("results-are-paged", "the pages hold every row once and say where the next starts")
def _(s):
    hunt_id, name = _hunt(s, 5)
    pages = _walk(s, hunt_id, name, 2)
    assert [r.data["n"] for p in pages for r in p.rows] == list(range(5)), "rows lost"
    assert [r.client_id for r in pages[0].rows] == [_A, _A]
    assert pages[0].next_offset == 2 and pages[-1].next_offset is None
    assert not any(p.cut for p in pages), "nothing was cut"
    past = _page(s, hunt_id, name, offset=99)
    assert not past.rows and past.next_offset is None


@SUITE.check(
    "a-page-is-bounded", "a page holds no more than the byte bound, and every cut is stated"
)
def _(s):
    hunt_id, name = _hunt(s, 3, pad=MAX_PAGE_BYTES // 2 - 200)
    pages = _walk(s, hunt_id, name, 10)
    assert [len(p.rows) for p in pages] == [2, 1], f"{[len(p.rows) for p in pages]}"
    assert not any(p.too_large for p in pages)
    hunt_id, name = _hunt(s, 1, pad=MAX_PAGE_BYTES)
    page = _page(s, hunt_id, name)
    assert (len(page.rows), page.too_large, page.next_offset) == (0, 1, None), "not stated"


@SUITE.check("bounds-are-refused", "a call outside the bounds is a ValueError and sends nothing")
def _(s):
    name, hunt_id = _first(s), _hunt(s)[0]
    reached = s.reached()
    for call in (
        lambda: s.clients(limit=0),
        lambda: s.clients(limit=MAX_CLIENTS + 1),
        lambda: s.start_hunt([], key="k"),
        lambda: s.start_hunt([name], key=""),
        lambda: s.start_hunt([name], key="a key"),
        lambda: s.hunt_state("H.x'); SELECT"),
        lambda: _page(s, hunt_id, name, limit=MAX_ROWS + 1),
        lambda: _page(s, hunt_id, name, offset=-1),
        lambda: _page(s, hunt_id, name, offset=MAX_OFFSET + 1),
    ):
        raises(call, "bounds", ValueError)
    assert s.reached() == reached, "a refused call was sent"


@SUITE.check("a-dead-server-is-an-error", "a server that cannot be read gives no empty answer")
def _(s):
    s.down()
    raises(s.clients, "clients", EndpointForensicsError)


@SUITE.check("a-sourced-artifact-has-its-rows", "rows under a named source arrive under its name")
def _(s):
    name, source = next((a.name, a.sources[0]) for a in s.catalogue() if a.sources)
    hunt_id = s.start_hunt([name], key=uniq("k")).hunt_id
    s.rows(hunt_id, name, [{"ClientId": _A, "n": i} for i in range(2)], source)
    page = s.results(hunt_id, name, source=source)
    assert [(r.source, r.data["n"]) for r in page.rows] == [(source, 0), (source, 1)], "rows lost"


@SUITE.check(
    "a-shared-count-says-so", "the end of a source says whether its own count was compared"
)
def _(s):
    name, sources = next((a.name, a.sources) for a in s.catalogue() if len(a.sources) > 1)
    hunt_id = s.start_hunt([name], key=uniq("k")).hunt_id
    for source in sources[:2]:
        s.rows(hunt_id, name, [{"ClientId": _A, "n": i} for i in range(3)], source)
    first = s.results(hunt_id, name, source=sources[0], limit=2)
    assert first.counted is None, "a page before the end claims a comparison"
    last = s.results(hunt_id, name, source=sources[0], offset=first.next_offset, limit=2)
    assert last.counted == "source", f"{last.counted}"
    s.merge(name)
    shared = s.results(hunt_id, name, source=sources[0])
    assert shared.counted == "some", f"a shared count reads {shared.counted}"


@SUITE.check("sources-are-paged-alone", "offsets count within one source, whatever another gets")
def _(s):
    name, sources = next((a.name, a.sources) for a in s.catalogue() if len(a.sources) > 1)
    hunt_id = s.start_hunt([name], key=uniq("k")).hunt_id
    s.rows(hunt_id, name, [{"ClientId": _A, "n": i} for i in range(4)], sources[1])
    first = s.results(hunt_id, name, source=sources[1], limit=2)
    s.rows(hunt_id, name, [{"ClientId": _A, "n": 90 + i} for i in range(3)], sources[0])
    then = s.results(hunt_id, name, source=sources[1], offset=first.next_offset, limit=2)
    got = [r.data["n"] for p in (first, then) for r in p.rows]
    assert got == [0, 1, 2, 3] and then.next_offset is None, f"{got}"
    assert {r.source for r in then.rows} == {sources[1]}


@SUITE.check("a-running-hunt-is-not-settled", "a page says whether its hunt still runs")
def _(s):
    hunt_id, name = _hunt(s, 2)
    assert not _page(s, hunt_id, name).settled, "a running hunt reads settled"
    s.finish(hunt_id)
    assert _page(s, hunt_id, name).settled


@SUITE.check("not-in-the-hunt-is-an-error", "an artifact the hunt did not run is never empty")
def _(s):
    hunt_id = _hunt(s)[0]
    other = s.catalogue()[1].name
    raises(lambda: _page(s, hunt_id, other), "not run", NotInHunt)


@SUITE.check("the-last-offset-says-cut", "rows past the last offset are said to be cut")
def _(s):
    hunt_id, name = _hunt(s, MAX_OFFSET + 2)
    before = _page(s, hunt_id, name, offset=MAX_OFFSET - 1, limit=1)
    assert (before.next_offset, before.cut) == (MAX_OFFSET, False)
    last = _page(s, hunt_id, name, offset=MAX_OFFSET, limit=1)
    assert (len(last.rows), last.next_offset, last.cut) == (1, None, True), "not stated"


@SUITE.check("a-lost-hunt-is-not-restarted", "a key whose hunt is gone starts no second one")
def _(s):
    name, key = _first(s), uniq("k")
    s.forget(s.start_hunt([name], key=key).hunt_id)
    raises(lambda: s.start_hunt([name], key=key), "lost", HuntLost)
    assert s.hunts_started() == 1, "a second hunt"


@SUITE.check("hunts-are-limited", "past the day's limit no hunt starts")
def _(s):
    name, key = _first(s), uniq("k")
    s.allow(1)
    first = s.start_hunt([name], key=key)
    raises(lambda: s.start_hunt([name], key=uniq("k")), "over the limit", TooMany)
    assert s.hunts_started() == 1, "a hunt past the limit"
    assert s.start_hunt([name], key=key).hunt_id == first.hunt_id, "a repeat starts nothing"
    s.allow(0)
    raises(lambda: s.start_hunt([name], key=uniq("k")), "switched off", TooMany)
    assert s.hunts_started() == 1


def make_fake():
    return FakeEndpointForensics()


MUTANTS = {
    "personal-data": Mutant(PersonalEndpointForensics, "fleet-is-listed", "a host name is added"),
    "cut-hidden": Mutant(NoCutEndpointForensics, "a-cut-fleet-says-so", "a part reads whole"),
    "any-artifact": Mutant(
        AnyArtifactEndpointForensics,
        "outside-the-catalogue-is-refused",
        "any artifact is hunted",
    ),
    "refuses-late": Mutant(
        LateRefusalEndpointForensics,
        "outside-the-catalogue-is-refused",
        "the server is asked, then the refusal",
    ),
    "hunts-twice": Mutant(TwiceEndpointForensics, "one-hunt-per-key", "the key is not looked up"),
    "key-taken": Mutant(
        AnyKeyEndpointForensics, "a-reused-key-conflicts", "any artifacts answer to a key"
    ),
    "widened-hunted": Mutant(
        WidenedEndpointForensics,
        "a-widened-artifact-starts-nothing",
        "the server's definition is not read",
    ),
    "unknown-reads-empty": Mutant(
        UnknownHuntEmptyEndpointForensics,
        "an-unknown-hunt-is-an-error",
        "no hunt reads as no rows",
    ),
    "cut-silent": Mutant(SilentDropEndpointForensics, "results-are-paged", "no next offset"),
    "unbounded-page": Mutant(
        UnboundedPageEndpointForensics, "a-page-is-bounded", "rows of any size"
    ),
    "source-blind": Mutant(
        SourceBlindEndpointForensics,
        "a-sourced-artifact-has-its-rows",
        "a named source reads as no rows",
    ),
    "shared-count-hidden": Mutant(
        SharedCountHiddenEndpointForensics,
        "a-shared-count-says-so",
        "a shared count reads as the source's own",
    ),
    "sources-merged": Mutant(
        MergedSourcesEndpointForensics, "sources-are-paged-alone", "one list for every source"
    ),
    "always-settled": Mutant(
        AlwaysSettledEndpointForensics,
        "a-running-hunt-is-not-settled",
        "a running hunt reads settled",
    ),
    "not-run-reads-empty": Mutant(
        EmptyNotRunEndpointForensics, "not-in-the-hunt-is-an-error", "not run reads as no rows"
    ),
    "last-offset-silent": Mutant(
        SilentLastOffsetEndpointForensics, "the-last-offset-says-cut", "the rest is not said"
    ),
    "lost-restarts": Mutant(
        RestartsLostEndpointForensics, "a-lost-hunt-is-not-restarted", "a second hunt starts"
    ),
    "unlimited": Mutant(UnlimitedEndpointForensics, "hunts-are-limited", "no limit is held"),
    "any-bounds": Mutant(AnyBoundsEndpointForensics, "bounds-are-refused", "limits are clamped"),
    "down-reads-empty": Mutant(
        DownReadsEmptyEndpointForensics, "a-dead-server-is-an-error", "an outage reads as no fleet"
    ),
}
