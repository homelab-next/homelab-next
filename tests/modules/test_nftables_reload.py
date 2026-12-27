# SPDX-License-Identifier: Apache-2.0
"""A module's firewall unit that is ``PartOf=nftables.service`` is reloaded with it too.

``PartOf=`` passes on a stop and a restart, not a reload; a reload of nftables whose file flushes
everything would drop the module's table and leave it dropped."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_every_unit_part_of_nftables_is_reloaded_with_it():
    part = {
        p: p.read_text().splitlines()
        for p in (ROOT / "modules").glob("*/roles/*/templates/*.j2")
        if "PartOf=nftables.service" in p.read_text().splitlines()
    }
    assert len(part) >= 5, "the glob found too little to mean anything"
    missing = [
        str(p.relative_to(ROOT))
        for p, lines in part.items()
        if "ReloadPropagatedFrom=nftables.service" not in lines
    ]
    assert missing == []
