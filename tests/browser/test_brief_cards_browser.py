# SPDX-License-Identifier: Apache-2.0
"""The daily brief's page in a browser: a card opens without a script and fits a phone."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "brief"), str(HERE.parent / "status")]

from brief_rig import END, D, H, Lake
from test_brief_page import briefs, get
from test_maps_browser import _node

PATH = "/srv/shared/projects/2026/quarterly/attachments/archive/a-file-with-no-space-at-all.tar"


def week() -> Lake:
    """Invented hosts and alerts."""
    lake = Lake()
    for i, host in enumerate(["web-1.example.com", "files.example.com", "web-1.example.com"]):
        lake.finding(
            host,
            END - H - i * H,
            rule="52502",
            sev=4,
            techs=("T1204",),
            title=f"Virus found: Example.Test-Signature at {PATH} (inside: sheet-{i % 2}.xls)",
        )
    for host in ("db-1.example.com", "web-1.example.com", "web-2.example.com", "web-3.example.com"):
        lake.finding(host, END - H, rule="5551", sev=3, title="System running out of memory")
        lake.finding(host, END - D - H, rule="5551", sev=3, title="System running out of memory")
    for host in ("db-1.example.com", "web-1.example.com", "files.example.com"):
        for i in range(2):
            lake.sent(host, END - i * D - H)
    return lake


def test_a_card_opens_in_a_browser_without_script(tmp_path):
    node, env = _node()
    page = tmp_path / "brief.html"
    page.write_text(get(briefs(tmp_path, lake=week())), encoding="utf-8")
    shots = os.environ.get("HNX_APP_SHOTS")
    cmd = [node, str(HERE / "brief_cards_smoke.mjs"), page.as_uri(), *([shots] if shots else [])]
    run = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=90)
    assert run.returncode == 0, run.stderr
    got = json.loads(run.stdout.strip().splitlines()[-1])
    if "skip" in got:
        pytest.skip(got["skip"])
    assert len(got["views"]) == 6
    for v in got["views"]:
        assert "Show the alerts" in v["closed"] and "Hide the alerts" in v["opened"], v
        assert v["open"] and v["others"] == 1 and PATH in v["selected"], v
        assert v["page"] <= v["width"] and v["small"] == 0, v
