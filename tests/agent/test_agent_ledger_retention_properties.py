# SPDX-License-Identifier: Apache-2.0
"""A property of the fleet ledger's fold (ADR-0035 decision 5, ADR-0048 decision 1): a feed read a
page at a time leaves the same ledger as the same feed read at once."""

from __future__ import annotations

import pytest
from hypothesis import example, given
from hypothesis import strategies as st
from test_agent_ledger_retention import NOW, _apply, _made

from homelabnext.agent.ledger import Feed, fold
from homelabnext.projects.model import Change
from tests.hypothesis_profiles import PROFILE

STEPS = st.lists(
    st.tuples(st.integers(0, 3), st.sampled_from(["todo", "done", "cancelled"])), max_size=10
)
CUTS = st.lists(st.integers(0, 10), max_size=4)
#: an item made and closed on the second page, its first state on neither
LATE = [(1, "todo"), (2, "done")]


def _feed(steps):
    """One change per step, two hours apart; an item is made with its first change."""
    uids: dict[int, str] = {}
    versions: dict[int, int] = {}
    feed = []
    for hour, (n, status) in enumerate(steps):
        at = f"2027-01-15T{2 * hour:02d}:00:00"
        uid = uids.setdefault(n, _made(n, f"{at}+00:00"))
        versions[n] = versions.get(n, 0) + 1
        feed.append(Change(uid, "task", versions[n], "updated", status, at=f"{at}.000000Z"))
    return feed


def _ledger_of(pages):
    entries: dict[str, str] = {}
    for i, records in enumerate(pages):
        more = i + 1 < len(pages)
        _apply(entries, fold(entries, now=NOW, projects=Feed(records, f"p-{i}", more)))
    return {k: v for k, v in entries.items() if not k.startswith("cursor-")}


def check(steps, cuts, read=_ledger_of):
    feed = _feed(steps)
    at = sorted(min(c, len(feed)) for c in cuts)
    pages = [feed[a:b] for a, b in zip([0, *at], [*at, len(feed)], strict=True)]
    assert read(pages) == _ledger_of([feed])


@PROFILE
@given(steps=STEPS, cuts=CUTS)
@example(steps=LATE, cuts=[1])
def test_any_split_of_a_feed_into_pages_gives_the_same_ledger(steps, cuts):
    check(steps, cuts)


def test_the_property_can_fail():
    """Against a reader that takes every page for the whole feed."""

    def each_page_alone(pages):
        found: dict[str, str] = {}
        for records in pages:
            found.update(_ledger_of([records]))
        return found

    check([(1, "todo"), (1, "done"), (1, "todo"), (1, "done")], [2])
    with pytest.raises(AssertionError):
        check([(1, "todo"), (1, "done"), (1, "todo"), (1, "done")], [2], each_page_alone)
