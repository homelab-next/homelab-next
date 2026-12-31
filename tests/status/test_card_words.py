# SPDX-License-Identifier: Apache-2.0
"""A card of the start page says one plain sentence; the full text stays behind it."""

import types

import pytest
from test_lab_map import NET

from homelabnext.status import card_words as C
from homelabnext.status import hud_words as W
from homelabnext.status.products import ALERTS_BUILTIN
from homelabnext.status.start_page import _CSS, _plain, _whole_words

HOSTS = {f"{NET}10": "core-a", f"{NET}11": "data-b"}
PINNED = [
    "{one} container is not on its approved version for over a day: {what}.",
    "{count} containers are not on their approved version for over a day: {what}.",
    "A container is not on its approved version for over a day.",
]


NO_LIMIT = W.Limit(None)


def card(
    summary="",
    *,
    builtin="invariants-results",
    red=None,
    state="fail",
    value=None,
    limit=NO_LIMIT,
    name="Check failed: Containers run their pinned image (K-1)",
    sentence="what the check found",
    title="Containers run their pinned image",
    on=(),
):
    """``(the card's words, its title attribute)``."""
    item = types.SimpleNamespace(title=name, sentence=sentence, kind="status", key="s/m/K-1")
    reading = types.SimpleNamespace(
        key="s/m/K-1",
        source="s",
        item="K-1",
        state=state,
        name=name,
        sentence=sentence,
        value_text="",
    )
    ctx = types.SimpleNamespace(
        names=types.SimpleNamespace(text=str, hosts=HOSTS),
        readings={"s/m/K-1": reading},
        specs={"s": types.SimpleNamespace(mapping={"builtin": builtin})},
        obs=[{"source": "s", "module": "m", "item": "K-1", "summary": summary, "value": value}],
        limits={"s": limit},
        details={},
        source_words=lambda sid: {"red": red or {}},
        source_title=lambda sid: "Disk space",
        item_title=lambda sid, k: title,
    )
    return _plain(item, ctx, on), _whole_words(item, ctx)


def test_a_check_says_its_sentence_and_keeps_evidence_and_id_behind_it():
    raw = "fail at 2026-01-02T03:04:05+00:00: [exit 1] 1 container(s) off: data-b web-web-proxy-1"
    said, whole = card(raw, red={"K-1": PINNED})
    assert said == "One container is not on its approved version for over a day: web-proxy."
    assert whole.startswith("Containers run their pinned image") or "Check failed" in whole
    assert "data-b web-web-proxy-1" in whole and whole.endswith("id K-1")


def test_a_placeholder_that_cannot_be_filled_takes_the_next_form():
    said, _ = card("[exit 1] the list could not be taken", red={"K-1": PINNED})
    assert said == "A container is not on its approved version for over a day."
    three = "[exit 1] 3 off their pin: data-b a, data-b b, data-b c"
    assert card(three, red={"*": PINNED})[0].endswith("for over a day: a, b and 1 more.")


def test_a_check_without_a_sentence_is_never_its_bare_title():
    said, _ = card("[exit 1] no")
    assert said == "Not so right now: Containers run their pinned image."
    said, _ = card("x = 2 (want eq 0)", name="2 things are loose", sentence="Check: nothing is")
    assert said == "2 things are loose."


@pytest.mark.parametrize(
    "summary, count",
    [
        ("hnx_things = 2 (want eq 0)", 2),
        ("fail at T: [exit 1] 9 of 18 had no note", 9),
        ("[exit 1] in under 99 of 100 checks", None),
        ("[exit 1] 98.5% of them", None),
    ],
)
def test_the_number_a_check_found(summary, count):
    assert C.found_count(summary) == count


@pytest.mark.parametrize(
    "summary, names",
    [
        ("off: data-b web-web-proxy-1", "web-proxy"),
        ("off: index-server-1, b, c and 4 more", "index-server-1, b and 5 more"),
        ("below target: first 98.5% of 135, second 97.8% of 135", ""),
        ("no list here", ""),
        ("off: " + "a" * 300, ""),  # cut by the mapper: the last name may be half a name
    ],
)
def test_the_names_the_evidence_lists(summary, names):
    assert C.listed(summary, set(HOSTS.values())) == names


@pytest.mark.parametrize(
    "value, limit, builtin, forms, said",
    [
        (
            85,
            W.Limit("celsius", 85, 92),
            "",
            "The card is at {value}, over its {line} warning line.",
            "The card is at 85 \u00b0C, over its 85 \u00b0C warning line.",
        ),
        (93, W.Limit("percent", 80, 90), "", None, "Disk space: 93 %, over its 90 % limit."),
        (
            122400,
            W.Limit("seconds", 108000, 259200),
            "table-snapshot-age",
            None,
            "The newest data is 1 day 10 hours old.",
        ),
        (70, W.Limit("percent", 80, 90), "", None, ""),
        (None, W.Limit("percent", 80), "", None, ""),
    ],
)
def test_a_number_over_its_line(value, limit, builtin, forms, said):
    state = "fail" if value == 93 else "warn"
    assert C.number_words(value, limit, state, builtin, "Disk space", forms or ()) == said


def test_an_alarm_drops_the_machine_its_card_names_and_is_cut_at_a_word():
    summary = "The clock of data-b is not set on core-a " + "for a very long while " * 8
    said, whole = card(
        builtin=ALERTS_BUILTIN, name="Clock", sentence=summary.strip(), on=["core-a"]
    )
    assert "core-a" not in said and "data-b" in said
    assert len(said) <= C.SHORT and said.endswith("\u2026") and not said[:-1].endswith(" ")
    assert whole == summary.strip()


def test_two_lines_on_every_width():
    assert "-webkit-line-clamp:2" in _CSS and "line-clamp:unset" not in _CSS


def test_every_sentence_ends_with_a_period():
    assert C.ended("a: b;") == "a: b." and C.ended("done!") == "done!" and C.ended("") == ""
    assert card("[exit 1] no")[0].endswith(".")


@pytest.mark.parametrize(
    "summary, said",
    [
        (
            "The last run of the sync job a-to-b on data-b failed; see its log",
            "The copy job a-to-b went wrong last time.",
        ),
        ("data-b could not be asked; see its log", "A copy job went wrong last time."),
    ],
)
def test_an_alarms_sentence_is_the_sites_and_keeps_the_name_it_is_of(summary, said):
    forms = ["The copy job {job} went wrong last time.", "A copy job went wrong last time."]
    assert C.alarm_words(forms, summary, "data-b") == said


def test_an_alarms_placeholders_come_from_its_reading():
    summary = "web-1 port 8080 and /srv/data: nothing; more"
    forms = "{start} on {host} has {port} and {path}"
    assert C.alarm_words(forms, summary, "data-b") == "web-1 on data-b has 8080 and /srv/data"


def test_an_alarm_without_a_sentence_stops_at_the_semicolon():
    summary = "data-b restarted and nothing ordered it; read the journal"
    said, whole = card(builtin=ALERTS_BUILTIN, name="Restart", sentence=summary, on=["data-b"])
    assert said == "Restarted and nothing ordered it." and whole == summary


@pytest.mark.parametrize(
    "full, said",
    [
        (
            'Trial "Sweep": 1 of 333 runs failed in the last 7 days',
            'The automation rule in trial "Sweep" failed 1 of 333 times in 7 days.',
        ),
        (
            "nightly: 2 of the newest 90 runs failed in the last day",
            'The automation rule in trial "nightly" failed 2 of the newest 90 times in a day.',
        ),
    ],
)
def test_a_rule_in_trial_is_a_sentence(full, said):
    assert C.trial_words(full) == said


@pytest.mark.parametrize(
    "kind, said",
    [("sync", "The copy job data-x went wrong."), ("gc", "The clean-up job data-x went wrong.")],
)
def test_two_alarms_of_one_name_stay_apart_by_their_kind_of_job(kind, said):
    forms = ["The copy job {sync_job} went wrong.", "The clean-up job {gc_job} went wrong."]
    assert C.alarm_words(forms, f"The last run of the {kind} job data-x broke", "") == said


# -- a sentence is said only of what was found ------------------------------------------------------

OFF = [
    {"has": "off their pin", "say": "{count} containers are off their pin."},
    "Look at the pins.",
]


@pytest.mark.parametrize(
    "evidence, said",
    [
        ("2 container(s) off their pin: a; b", "2 containers are off their pin."),
        ("2 kept entry(ies) without a running container: a; b", "Look at the pins."),
    ],
)
def test_a_sentence_with_a_condition_needs_its_evidence(evidence, said):
    assert card(evidence, red={"K-1": OFF})[0] == said


@pytest.mark.parametrize(
    "line",
    [
        "time() - max(x_export_timestamp_seconds) = 20000 (want max 7200)",
        "min(x_read_ok) = 0 (want eq 1)",
        "max(x_hosts_total) = 0 (want min 1)",
        "count(x_series) = 0 (want min 1)",
        "cannot measure: the query returned no series",
    ],
)
def test_a_line_that_measures_the_measurement_says_so(line):
    said, _ = card(line, red={"K-1": "A machine is off."}, name="x")
    assert said == "This could not be measured lately: containers run their pinned image."


@pytest.mark.parametrize(
    "line, said",
    [
        ("max(x_hosts_off_pin) = 1 (want eq 0)", "A machine is off."),
        ("time() - max(x_commit_timestamp_seconds) = 9000 (want max 7200)", "A machine is off."),
        # the line holds: which part failed cannot be told
        (
            "max(x_hosts_off_pin) = 0 (want eq 0)",
            "Not so right now: Containers run their pinned image.",
        ),
    ],
)
def test_a_line_that_measures_the_thing_keeps_the_sentence(line, said):
    assert card(line, red={"K-1": "A machine is off."})[0] == said


RUN = [
    {"has": "x_last_success", "say": "The run has not worked in the last 3 hours."},
    "The run is not working.",
]


@pytest.mark.parametrize(
    "line, said",
    [
        # an age that is the check's own subject, said by the site for just that finding
        (
            "time() - max(x_last_success_check_timestamp_seconds) = 10801 (want max 10800)",
            "The run has not worked in the last 3 hours.",
        ),
        # another line of the same check that measures the measurement
        (
            "time() - max(x_export_timestamp_seconds) = 9000 (want max 7200)",
            "This could not be measured lately: containers run their pinned image.",
        ),
        # nothing was read: not even that finding is known
        (
            "cannot measure: max(x_last_success_check_timestamp_seconds) returned no series",
            "This could not be measured lately: containers run their pinned image.",
        ),
    ],
)
def test_an_age_that_is_the_checks_own_subject_is_its_finding(line, said):
    assert card(line, red={"K-1": RUN})[0] == said


@pytest.mark.parametrize("dots", ["...", "\u2026"])
def test_half_a_name_at_the_cut_of_a_summary_is_not_said(dots):
    forms = ["The scheduled job {job} has not worked.", "A scheduled job has not worked."]
    cut = f"on box-a the scheduled job nightly-offs{dots}"
    assert C.alarm_words(forms, cut, "") == "A scheduled job has not worked."
    whole = f"the scheduled job nightly-offsite did not en{dots}"
    assert C.alarm_words(forms, whole, "") == "The scheduled job nightly-offsite has not worked."


def test_a_count_of_one_is_small_within_a_sentence():
    assert C.fill("The column is off by {one} item.", {"one": "One"}).endswith("off by one item.")
    assert C.fill("{one} item is off.", {"one": "One"}) == "One item is off."


def test_a_name_and_an_acronym_keep_their_capital_after_the_colon():
    assert C.unmeasured_words("GitHub is read").endswith(": GitHub is read.")


@pytest.mark.parametrize(
    "read, summary, value",
    [
        ("fan {fan} has stopped", "data-b fan SYS FAN1 has stopped", "SYS FAN1"),
        ("volume {volume} is", "box volume Volume 1 is 91 % full", "Volume 1"),
        ("sensor {fan}", "board sensor CPU0 Temp: critical", "CPU0 Temp"),
    ],
)
def test_a_value_with_a_space_stays_whole(read, summary, value):
    name = read[read.index("{") + 1 : read.index("}")]
    forms = [{"read": read, "say": f"Look at {{{name}}}."}, "Look."]
    assert C.alarm_words(forms, summary, "") == f"Look at {value}."
    assert C.alarm_words(forms, "nothing of the kind", "") == "Look."


def test_names_are_listed_from_either_separator():
    assert C.listed("2 off: web-one; web-two", ()) == "web-one, web-two"


def test_a_form_too_long_when_filled_gives_way_to_a_shorter_one():
    forms = ["Off their pin: {what}.", "Off their pin."]
    assert C.fill(forms, {"what": "x" * C.SHORT}) == "Off their pin."
