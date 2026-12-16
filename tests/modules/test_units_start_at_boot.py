# SPDX-License-Identifier: Apache-2.0
"""A long-running unit a role installs starts again after a reboot: without an ``[Install]``
section systemd calls it ``static``, ``enabled: true`` reports success and changes nothing,
and the service stays down after the next restart of the host."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
#: a oneshot is started by its timer; an instance template (``name@``) by its socket
ONESHOT = re.compile(r"^Type=oneshot\b", re.M)
INSTALL = re.compile(r"^\[Install\]\s*\n(?:.*\n)*?WantedBy=\S", re.M)


def long_running() -> list[Path]:
    found = [
        *ROOT.glob("modules/*/roles/*/templates/*.service.j2"),
        *ROOT.glob("ansible/roles/*/templates/*.service.j2"),
    ]
    return [p for p in sorted(found) if "@" not in p.name and not ONESHOT.search(p.read_text())]


def test_every_long_running_unit_is_wanted_at_boot() -> None:
    units = long_running()
    assert len(units) > 3
    assert [str(p.relative_to(ROOT)) for p in units if not INSTALL.search(p.read_text())] == []
