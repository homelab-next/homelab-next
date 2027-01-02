# SPDX-License-Identifier: Apache-2.0
"""What a sent agent found, on the page of the item (homelabnext/status/found.py): the answer of the
run the hub started and of no other, why there is none in plain words, and an agent's text that is
text and nothing else.  The hub, the sender and the app as in test_hub_send."""

from __future__ import annotations

import html
import json
import re

import pytest
from test_app_script import drive, in_jsdom
from test_hub_send import AGENT, ITEM_ID, SOURCE, VIEWER, make, rig, short  # noqa: F401
from test_hub_send_app import READING, answers
from test_hud import d, text_of

from homelabnext.paths import ResourceNotFound
from homelabnext.status import found
from homelabnext.status.dismiss import item_id
from homelabnext.status.found import CANNOT, FILE, NO_FOLDER, NOT_YET, WHY, Answers
from homelabnext.status.model import iso

HEAD = "What it found"
NOTHING = re.compile(r"nothing (was )?found|found nothing", re.I)
HOSTILE = (
    '</pre><script>window.pwned=1</script><img src=x onerror=alert(1)> [here](https://evil.example)'
    " https://evil.example javascript:alert(1) \u202egnp.exe"
)  # fmt: skip


@pytest.fixture
def hub(rig, tmp_path):  # noqa: F811
    """The rig with a delivered record; ``hub.record(...)`` writes it, read just now."""
    folder = tmp_path / "agent-answers"
    folder.mkdir()
    rig.site.answers = Answers(folder)

    def record(*rows, read_at=None, agent=AGENT, **over):
        now = rig.lab.clock()
        doc = {
            "schema": "homelabnext.agent_answers/1",
            "agent": agent,
            "read_at": read_at or iso(now),
            "answers": list(rows),
            **over,
        }
        (folder / FILE).write_text(json.dumps(doc))

    def here(run_id="run-0", title="The fan stood still.", text="Dust.\nClean it.", cut=False):
        at = iso(rig.lab.clock())
        return {"run_id": run_id, "state": "here", "written_at": at, "title": title,
                "text": text, "cut": cut}  # fmt: skip

    def ended(outcome="completed"):
        at = iso(rig.lab.clock())
        rig.jobs.append({"run_id": "run-0", "outcome": outcome, "finished_at": at})

    rig.record, rig.here, rig.ended, rig.folder = record, here, ended, folder
    return rig


def part(page):
    """The words of the part "What it found", or "" where the page has none."""
    if HEAD not in page:
        return ""
    said = page[page.index(f"<b>{HEAD}</b>") :]
    return text_of(said[: said.index('<dl class="facts">')])


def same_words(hub, said):
    """The page and the app's data say ``said``, and no answer."""
    assert said in part(hub.page())
    got = hub.reading()["found"]
    assert got["said"] == said and got["title"] is got["text"] is got["written"] is None
    assert not NOTHING.search(said.replace("does not say that it found nothing", ""))


# ---------------------------------------------------------------- the answer
def test_the_answer_of_this_run_stands_under_the_line(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here("run-7", "of another run", "another text"), hub.here())
    page = hub.page()
    assert page.index("it needs your hands") < page.index(HEAD) < page.index('<dl class="facts">')
    said = part(page)
    assert "The fan stood still." in said and "Written " in said and "ago)" in said
    assert "In the agent\u2019s own words. Advice, not a decision." in said
    folded = re.search(r"<details><summary>The whole answer</summary>.*?</details>", page, re.S)[0]
    assert "Dust.\nClean it." in folded and "<code>run-0</code>" in folded
    assert "another" not in page
    got = hub.reading()["found"]
    assert (got["run"], got["title"], got["text"]) == ("run-0", "The fan stood still.", "Dust.\nClean it.")  # fmt: skip


def test_it_is_there_before_the_report_of_the_end_and_after_the_item_is_ok(hub):
    hub.send()
    hub.record(hub.here())
    page = hub.page()
    assert f"{AGENT} is on it" in page and "The fan stood still." in part(page)
    hub.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    page = hub.page()
    assert "Solved: it reads OK again." in page and "The fan stood still." in part(page)
    assert hub.reading()["found"]["title"] == "The fan stood still."


def test_the_home_page_and_its_data_say_nothing_of_it(hub, monkeypatch):
    hub.send()
    hub.ended()
    hub.record(hub.here())
    monkeypatch.setattr(Answers, "of", lambda *a, **k: pytest.fail("read for the home page"))
    assert "The fan stood still" not in hub.now_page()
    assert "found" not in json.dumps(hub.lanes())


def test_an_earlier_sends_answer_is_not_shown_for_a_new_failure(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here())
    fails_again(hub)
    page = hub.page()
    assert "Send an agent" in page and HEAD not in page
    assert "found" not in hub.reading()


def fails_again(hub):
    """OK long enough for the next failure to be a new one, and that failure."""
    (spec,) = [x for x in hub.lab.specs if x.id == SOURCE]
    for _ in range(5):
        hub.lab.clock.t += spec.interval_s
        hub.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    hub.lab.clock.t += 60
    hub.lab.rec(SOURCE, d(ITEM_ID, "fail", "again"))


def test_an_earlier_answer_is_not_shown_while_that_agent_still_counts_as_at_work(hub):
    """No report of the end has arrived: the page still says that the agent is on it, and what it
    found was about the failure before this one."""
    hub.send()
    hub.record(hub.here())
    fails_again(hub)
    page = hub.page()
    assert f"{AGENT} is on it" in page and HEAD not in page and "fan stood" not in page
    assert "found" not in hub.reading()


def test_solved_shows_no_answer_when_the_item_failed_again_since(hub):
    hub.send()
    hub.record(hub.here())
    fails_again(hub)
    hub.lab.clock.t += 60
    hub.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    page = hub.page()
    assert "Solved" not in page and HEAD not in page
    assert "send" not in hub.reading() and "found" not in hub.reading()


def test_solved_goes_by_the_episode_where_the_hub_keeps_items(hub):
    ident, items = item_id(hub.key()), {}
    hub.site.episodes = lambda: items
    items[ident] = ("open", 1)
    hub.send()
    hub.record(hub.here())
    hub.lab.rec(SOURCE, d(ITEM_ID, "ok", "fine"))
    for row, shown in ((("cleared", 1), True), (("closed", 1), True), (("closed", 2), False)):
        items[ident] = row
        assert (HEAD in hub.page(), "found" in hub.reading()) == (shown, shown), row
    items.clear()  # the store does not know the item: whose failure it was cannot be said
    assert HEAD not in hub.page()


def test_an_agents_text_is_text(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here(title=HOSTILE, text=HOSTILE))
    page = hub.page()
    assert "<script>window" not in page and "<img" not in page and "evil.example" in page
    box = page[page.index('<div class="hcard found">') :]
    box = box[: box.index("</div>")]
    assert "<a " not in box and "\u202e" not in box and "&lt;U+202E&gt;" in box
    assert html.escape("</pre><script>") in box
    assert "\u202e" not in hub.reading()["found"]["text"]


def test_a_cut_answer_says_so(hub):
    hub.send()
    hub.record(hub.here(cut=True))
    assert "The answer was longer; the rest is in the agent\u2019s own note." in part(hub.page())


# ---------------------------------------------------------------- none, and why
@pytest.mark.parametrize("state", ["working", "none", "unclear", "unreadable"])
def test_why_there_is_none(hub, state):
    hub.send()
    row = {"run_id": "run-0", "state": state}
    if state == "unreadable":
        row["written_at"] = iso(hub.lab.clock())
    hub.record(row)
    hub.ended()
    same_words(hub, WHY[state])


def test_no_word_of_it_while_the_agent_is_at_work(hub):
    hub.send()
    for write in (lambda: None, lambda: hub.record({"run_id": "run-0", "state": "working"})):
        write()
        assert HEAD not in hub.page() and "found" not in hub.reading()


@pytest.mark.parametrize(
    ("spoil", "said"),
    [
        (lambda p: p.unlink(), "no record of its answers has arrived at this hub."),
        (lambda p: p.write_text("{"), "the record of its answers cannot be read."),
        (lambda p: p.write_text("{}"), "the record of its answers cannot be read."),
        (lambda p: p.write_bytes(b"\xff"), "the record of its answers cannot be read."),
        (lambda p: (p.rename(p.with_name("x")), p.symlink_to("x")),
         "the record of its answers cannot be read."),
    ],
    ids=["missing", "half", "empty", "bytes", "a link"],
)  # fmt: skip
def test_a_record_that_cannot_be_read(hub, capfd, spoil, said):
    hub.send()
    hub.ended()
    hub.record(hub.here(text="private words"))
    spoil(hub.folder / FILE)
    same_words(hub, f"{CANNOT}: {said}")
    err = capfd.readouterr().err
    assert ("agent answers: " in err) == ("cannot be read" in said) and "private" not in err


def test_a_hub_without_its_schema_does_not_say_that_no_record_arrived(hub, monkeypatch, capfd):
    def gone():
        raise ResourceNotFound("schemas directory", ["here"])

    hub.send()
    hub.ended()
    hub.record(hub.here())
    monkeypatch.setattr(found, "_validator", gone)
    same_words(hub, f"{CANNOT}: the record of its answers cannot be read.")
    assert "agent answers: _Bad" in capfd.readouterr().err


def test_a_record_of_two_answers_for_one_run_or_from_the_future_is_not_believed(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here(), hub.here(title="another"))
    same_words(hub, f"{CANNOT}: the record of its answers cannot be read.")
    hub.record(hub.here(), read_at=iso(hub.lab.clock() + 3600))
    same_words(hub, f"{CANNOT}: the record of its answers cannot be read.")


def test_a_record_that_is_old_says_since_when_but_keeps_what_is_final(hub):
    hub.send()
    hub.ended()
    old = iso(hub.lab.clock() - 7200)
    hub.record({"run_id": "run-0", "state": "working"}, read_at=old)
    clock = f"{old[11:16]}Z (2h 0m ago)"
    same_words(hub, f"{CANNOT}: the record of its answers has not been renewed since {clock}.")
    hub.record(read_at=old)
    same_words(hub, f"{CANNOT}: the record of its answers has not been renewed since {clock}.")
    hub.record({"run_id": "run-0", "state": "none"}, read_at=old)
    same_words(hub, WHY["none"])
    hub.record(hub.here(), read_at=old)
    assert "The fan stood still." in part(hub.page())


def test_a_run_the_record_does_not_name(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here("run-7"))
    same_words(hub, NOT_YET)  # asked for in this minute
    site = hub.site.answers
    now = hub.lab.clock()
    said = site.of("run-0", agent=AGENT, sent_at=now - 3600, working=False, now=now)
    assert said.said == f"{CANNOT}: the record of its answers does not name this run."


def test_another_agents_record_is_not_this_ones(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here(), agent="another-agent")
    same_words(hub, f"{CANNOT}: this hub does not get the answers of {AGENT}.")


# ---------------------------------------------------------------- a record of several agents
def several(hub, *rows, agents=(AGENT, "another-agent")):
    hub.record(*rows)
    doc = json.loads((hub.folder / FILE).read_text())
    del doc["agent"]
    (hub.folder / FILE).write_text(json.dumps(doc | {"agents": list(agents)}))


def test_of_several_agents_only_the_one_that_was_sent_is_shown(hub):
    hub.send()
    hub.ended()
    several(hub, hub.here() | {"agent": AGENT})
    assert "The fan stood still." in part(hub.page())
    # the run under another agent's name is not this agent's answer
    several(hub, hub.here() | {"agent": "another-agent"})
    same_words(hub, NOT_YET)
    several(hub, hub.here() | {"agent": "another-agent"}, agents=["another-agent"])
    same_words(hub, f"{CANNOT}: this hub does not get the answers of {AGENT}.")


def test_a_folder_its_host_could_not_read_is_not_said_to_hold_an_answer(hub):
    hub.send()
    hub.ended()
    several(hub, {"run_id": "run-0", "agent": AGENT, "state": "unreadable"})
    same_words(hub, NO_FOLDER)


def test_a_record_of_one_agent_from_before_is_still_read(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here())
    assert "agents" not in json.loads((hub.folder / FILE).read_text())
    assert "The fan stood still." in part(hub.page())


# ---------------------------------------------------------------- off, and who sees it
def test_without_the_folder_the_pages_are_as_they_were(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here())
    page, reading = hub.page(), hub.reading()
    card = page[page.index('<div class="hcard found">') :]
    card = card[: card.index("</details></div>") + len("</details></div>")]
    assert HEAD in card and reading.pop("found")
    hub.site.answers = None
    # nothing else on the page or in the app's data depends on it
    assert hub.page() == page.replace(card, "") and hub.reading() == reading


def test_who_may_look_sees_the_answer_as_the_line_above_it(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here())
    assert "The fan stood still." in part(hub.page(headers=VIEWER))
    assert hub.reading(VIEWER)["found"]["title"] == "The fan stood still."


# ---------------------------------------------------------------- the app
@in_jsdom
def test_the_app_draws_the_summary_and_folds_the_rest(hub):
    hub.send()
    hub.ended()
    hub.record(hub.here(title="It was the fan.", text=HOSTILE))
    seen = drive(answers(hub), ["click", f"Check failed: {ITEM_ID}"], "look")[-1]
    view = seen["view"]
    assert view.index("it needs your hands") < view.index(HEAD) < view.index("It was the fan.")
    assert "Written " in view and "Advice, not a decision." in view
    assert "The whole answer" in view and "From the run that this send started: run-0" in view
    assert "<script>window.pwned=1</script>" in view  # drawn as words


@in_jsdom
def test_the_app_says_why_there_is_none(hub):
    hub.send()
    hub.ended()
    hub.record({"run_id": "run-0", "state": "none"})
    given = answers(hub)
    assert given[READING]["doc"]["readings"][0]["found"]["title"] is None
    view = drive(given, ["click", f"Check failed: {ITEM_ID}"], "look")[-1]["view"]
    assert WHY["none"] in view and "The whole answer" not in view
