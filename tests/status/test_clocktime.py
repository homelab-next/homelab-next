# SPDX-License-Identifier: Apache-2.0
"""``--time-zone``: what a person reads on the start page and the Lab map page."""

import zoneinfo

import pytest

from homelabnext.status import cli
from homelabnext.status.clocktime import LocalClock
from homelabnext.status.model import parse_iso

WINTER = parse_iso("2026-01-02T17:36:05Z")
SUMMER = parse_iso("2026-07-02T17:36:05Z")


def test_utc_is_written_as_before():
    clock = LocalClock()
    assert clock.now_words(WINTER) == "17:36 UTC" and clock.seconds(WINTER) == "17:36:05"
    assert clock.started(WINTER) == "17:36:05 UTC"
    assert clock.said("since 14:02Z", WINTER) == "since 14:02Z"


def test_a_zone_turns_every_time_and_knows_summer_time():
    clock = LocalClock("America/Chicago")
    assert clock.now_words(WINTER) == "11:36 AM CST"
    assert clock.now_words(SUMMER) == "12:36 PM CDT"
    assert clock.started(WINTER) == "11:36:05 AM CST"
    assert clock.said("since 14:02Z (3h ago)", WINTER) == "since 8:02 AM CST (3h ago)"
    assert clock.said("2026-07-02 01:00Z", WINTER) == "2026-07-01 8:00 PM CDT"
    # a time of day later than now was yesterday's
    spring = parse_iso("2026-03-08T12:00:00Z")
    assert clock.said("23:00Z", spring) == "5:00 PM CST"
    kept = 'value="2026-01-02T17:36:05Z" M4 0Z 99:99Z'
    assert clock.said(kept, WINTER) == kept
    assert "11:36:05 AM CST" in clock.said("<title>first 2026-01-02T17:36:05Z</title>", WINTER)
    tip = 'title="first 2026-01-02T17:36:05Z, at 2026-07-02T17:36:05+00:00"'
    assert clock.said(tip, WINTER) == (
        'title="first 2026-01-02 11:36:05 AM CST, at 2026-07-02 12:36:05 PM CDT"'
    )


@pytest.mark.parametrize("name", ["Mars/Olympus", "", "America", "../etc/passwd"])
def test_an_unknown_zone_is_a_clear_error_and_never_utc(name):
    with pytest.raises(ValueError, match="not a time zone"):
        LocalClock(name)


def test_the_hub_does_not_start_with_it(capsys):
    assert cli.main(["serve", "--time-zone", "Mars/Olympus"]) == 2
    assert "not a time zone" in capsys.readouterr().err


def test_a_machine_without_zone_data_says_so(monkeypatch):
    def gone(name):
        raise zoneinfo.ZoneInfoNotFoundError(name)

    monkeypatch.setattr("homelabnext.status.clocktime.ZoneInfo", gone)
    with pytest.raises(ValueError, match="tzdata"):
        LocalClock("America/Chicago")
    assert LocalClock().zone is None
