# SPDX-License-Identifier: Apache-2.0
"""The clock a person reads on the start page and the Lab map page (``--time-zone``).  Records,
files, JSON and logs stay UTC; only what these two pages show is turned into the zone."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

__all__ = ["LocalClock"]

#: a time the hub writes for a person: ``14:02Z``, ``2026-01-02 14:02Z``
_SAID = re.compile(r"(?<![\w:.+-])(?:(\d{4}-\d\d-\d\d) )?([01]\d|2[0-3]):([0-5]\d)Z(?!\w)")
#: a tool tip, and the record's own form of a time inside one
_TIP = re.compile(r'title="[^"]*"|<title>[^<]*</title>')
_STAMP = re.compile(r"(?<!\d)(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|\+00:00)")


class LocalClock:
    def __init__(self, name: str = "UTC") -> None:
        """``name``: an IANA zone name.  ``ValueError`` for one this machine does not know."""
        self.zone: tzinfo | None = None  # None: UTC, written as the hub always has
        if name == "UTC":
            return
        try:
            self.zone = ZoneInfo(name)
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError(
                f"{name!r} is not a time zone this machine knows: give an IANA name such as "
                "America/Chicago, and the machine needs its zone data (tzdata)"
            ) from exc

    def _local(self, t: float) -> datetime:
        return datetime.fromtimestamp(t, self.zone or UTC)

    def day(self, t: float) -> date:
        """The day of ``t`` in the zone."""
        return self._local(t).date()

    def now_words(self, t: float) -> str:
        """``17:36 UTC``; in a zone ``12:36 PM CST``."""
        at = self._local(t)
        return f"{at:%-I:%M %p %Z}" if self.zone else f"{at:%H:%M} UTC"

    def seconds(self, t: float) -> str:
        """A time of day with seconds: ``17:36:05``; in a zone ``12:36:05 PM``."""
        at = self._local(t)
        return f"{at:%-I:%M:%S %p}" if self.zone else f"{at:%H:%M:%S}"

    def started(self, t: float) -> str:
        at = self._local(t)
        return f"{self.seconds(t)} {at:%Z}" if self.zone else f"{self.seconds(t)} UTC"

    def _stamp(self, m: re.Match[str]) -> str:
        try:
            at = datetime.fromisoformat(f"{m[1]}T{m[2]}+00:00").astimezone(self.zone)
        except ValueError:
            return m[0]
        return f"{at:%Y-%m-%d %-I:%M:%S %p %Z}"

    def said(self, page: str, now: float) -> str:
        """``page`` with every ``HH:MMZ`` in it, and every full time in a tool tip, turned into
        the zone.  Links and form values keep the record's form.  Summer time is that of the
        day named, else of the last time the clock showed it before ``now``."""
        if self.zone is None:
            return page
        today = datetime.fromtimestamp(now, UTC)

        def turn(m: re.Match[str]) -> str:
            try:
                day = datetime.strptime(m[1], "%Y-%m-%d").date() if m[1] else today.date()
            except ValueError:
                return m[0]
            at = datetime(day.year, day.month, day.day, int(m[2]), int(m[3]), tzinfo=UTC)
            if not m[1] and at > today + timedelta(minutes=1):
                at -= timedelta(days=1)
            local = at.astimezone(self.zone)
            date = f"{local:%Y-%m-%d} " if m[1] else ""
            return f"{date}{local:%-I:%M %p %Z}"

        page = _TIP.sub(lambda m: _STAMP.sub(self._stamp, m[0]), page)
        return _SAID.sub(turn, page)
