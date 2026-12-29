# SPDX-License-Identifier: Apache-2.0
"""The agent page's rows of memory passes (ADR-0050 plan step 7): none yet, a pass, a refused
pass, and that only a signed-in person sees them."""

import pytest
from agent_helpers import AUTHORIZED, Headers, front_door
from status_helpers import VIEWS

from homelabnext.agent import memory_report
from homelabnext.status import build_status, load_views
from homelabnext.status.agents import ActivityStore, memorypass
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.serve import LOOPBACK

SIZE = {"index_bytes": 0, "source_bytes": 0, "partial": False, "unmeasured": 0}


def event(refusal=None, *, reasons=None, size=SIZE, headroom=None):
    counts = {"reasons": reasons or {}, "suggested": 0, "pending": 2, "expired": 0,
              "headroom": headroom if headroom is not None else {"analyst": 40},
              "size_ratio": size}  # fmt: skip
    return memory_report.build(
        profile_id="profile:reader", run_id="a" * 32, trace_id=None, counts=counts, left_out=(),
        refusal=refusal, time="2026-01-15T10:00:00Z",
    )  # fmt: skip


def row(made):
    return dict(zip(memorypass.HEAD, memorypass.cells(made), strict=True))


def test_no_pass_yet_is_said_in_words(tmp_path):
    html = memorypass.section(tmp_path)
    assert "No memory pass yet." in html and "<table" not in html


def test_a_record_that_cannot_be_read_is_not_no_pass(tmp_path):
    assert "could not be read" in memorypass.section(tmp_path / "missing")
    (tmp_path / "reader.json").write_text("{}")
    html = memorypass.section(tmp_path)
    assert "not read" in html and "No memory pass yet" not in html


def test_a_pass_shows_its_counts_and_what_was_not_measured(tmp_path):
    made = event(reasons={"confirmed": 1, "merged": 2}, headroom={})
    got = row(made)
    assert (got["Report"], got["Changes"]) == ("applied", "confirmed 1, merged 2")
    assert (got["Pending"], got["Size ratio"], got["Headroom"]) == (
        "2",
        "not measured",
        "not measured",
    )
    memory_report.keep(made, tmp_path)
    assert "profile:reader" in memorypass.section(tmp_path)


def test_a_refused_pass_names_its_class():
    got = row(event("pending-full"))
    assert (got["Report"], got["Changes"]) == ("refused: pending-full", "none")


@pytest.mark.parametrize(
    ("size", "said"),
    [
        ((50, 200, 0), "0.25"),
        ((50, 200, 3), "0.25 (partial: 3 cited names not measured)"),
        ((1, 10_000, 0), "under 0.01"),
        ((50, 0, 2), "not measured (2 cited names could not be)"),
    ],
)
def test_the_size_ratio_in_words(size, said):
    index, source, left = size
    assert memorypass.size_words(
        {"index_bytes": index, "source_bytes": source, "partial": left > 0, "unmeasured": left}
    ) == said  # fmt: skip


def test_the_agent_page_shows_the_rows_to_a_signed_in_person_alone(tmp_path, clock, registry):
    memory_report.keep(event(), tmp_path)
    site = AgentSite(
        ActivityStore(tmp_path / "activity.db", clock=clock),
        front_door=front_door(tmp_path),
        clock=clock,
        memory_passes=str(tmp_path),
    )
    snap = {"now": "2026-01-15T10:00:00Z", "observations": [], "sources": []}
    doc = build_status(snap, load_views(VIEWS), registry, [])

    def page(headers):
        return site.pages.handle(
            "/agents", {}, doc, site.authorize(LOOPBACK, Headers(headers))
        )[2].decode()  # fmt: skip

    assert "Memory passes" in page(AUTHORIZED)
    assert "Memory passes" not in page({}) and "profile:reader" not in page({})
