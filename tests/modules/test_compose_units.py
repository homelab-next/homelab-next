# SPDX-License-Identifier: Apache-2.0
"""A unit that runs ``docker compose up`` in the foreground (today the two model-server modules) must not be "failed"
after a planned stop, and must still fail on anything else.  Measured with systemd 257 and Docker Compose 5.6.1: ``systemctl stop``
ends ``compose up`` with 130 whatever the container's own code is; a container that ends by itself hands its code through."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = sorted(
    p
    for p in ROOT.glob("modules/*/roles/*/templates/*.service.j2")
    if "--abort-on-container-exit" in p.read_text(encoding="utf-8")
)


def _values(template: Path, key: str) -> list[str]:
    lines = template.read_text(encoding="utf-8").splitlines()
    return [
        word
        for line in lines
        if line.startswith(f"{key}=")
        for word in line.split("=", 1)[1].split()
    ]


def test_both_units_are_looked_at():
    assert len(TEMPLATES) >= 2


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.name)
def test_only_the_code_of_a_planned_stop_counts_as_success(template):
    # not 137 (killed, out of memory) and not 143 (the container was told to end by somebody else)
    assert _values(template, "SuccessExitStatus") == ["130"]
    # without this a container that leaves with 130 on its own would stay down, silently
    assert _values(template, "RestartForceExitStatus") == ["130"]
    assert _values(template, "Restart") == ["on-failure"]
