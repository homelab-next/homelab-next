# SPDX-License-Identifier: Apache-2.0
"""Plain names for the ids a reading carries, for the signed-in pages only.

A backup source names a guest by its number (``vm/101``), a metrics source names a host by its
address and port and the invariants name a criterion by its id (``X-01``).  The hub is
already given the files that hold the names: the registry (hosts), the guest directory and the
invariants register.  :class:`Names` looks an item up in them.  A thing it does not know keeps its
id: a name is never guessed, and a file that cannot be read costs the names, never the page.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from pathlib import Path

_GUEST = re.compile(r"(?:vm|ct)/([0-9]{1,9})")
_ADDRESS = re.compile(
    r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.]*[0-9])(:9100(?![0-9]))?"
)


class Names:
    """``guests``: guest number to name; ``hosts``: address to host name; ``criteria``: called per
    page, criterion id to title (the register changes under a running hub); ``broken``: the same
    for the words of a criterion that does not hold (its ``broken`` field); ``seats``: the same for
    who takes one that does not hold."""

    def __init__(
        self,
        *,
        guests: Mapping[int, str] | None = None,
        hosts: Mapping[str, str] | None = None,
        criteria: Callable[[], Mapping[str, str]] | None = None,
        broken: Callable[[], Mapping[str, str]] | None = None,
        seats: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        self.guests, self.hosts = dict(guests or {}), dict(hosts or {})
        self._criteria, self._broken, self._seats = criteria, broken, seats

    @staticmethod
    def _read(register: Callable[[], Mapping[str, str]] | None) -> Mapping[str, str]:
        if register is None:
            return {}
        try:
            return register()
        except Exception:  # an unreadable register costs the words, never the page
            return {}

    def criteria(self) -> Mapping[str, str]:
        return self._read(self._criteria)

    def broken(self) -> Mapping[str, str]:
        return self._read(self._broken)

    def seats(self) -> Mapping[str, str]:
        return self._read(self._seats)

    def text(self, value: str) -> str:
        """``value`` with every known host address replaced by the host's name.  The port of the
        host's own metrics exporter (9100) says nothing more, so it goes with the address."""

        def sub(m: re.Match[str]) -> str:
            return self.hosts.get(m.group(1), m.group(0))

        return _ADDRESS.sub(sub, value)

    def label(self, item: str, criteria: Mapping[str, str]) -> str | None:
        """The plain name of one item, or None when none is known."""
        if m := _GUEST.fullmatch(item):
            return self.guests.get(int(m.group(1)))
        if title := criteria.get(item):
            return title
        named = self.text(item)
        return named if named != item else None


def guest_names(directory: str | Path | None) -> dict[int, str]:
    """Guest number to guest name from a guest directory.  A number two guests share is left out
    (the hub cannot tell which one a backup means), and so is an unreadable directory."""
    if not directory:
        return {}
    from homelabnext.compute.loader import load_guests

    try:
        guests, _problems = load_guests(directory)
    except Exception:
        return {}
    out: dict[int, str] = {}
    twice: set[int] = set()
    for g in guests:
        vmid = (g.raw.get("placement") or {}).get("vmid")
        if not isinstance(vmid, int):
            continue
        if vmid in out:
            twice.add(vmid)
        out[vmid] = g.id.removeprefix("guest:")
    return {k: v for k, v in out.items() if k not in twice}
