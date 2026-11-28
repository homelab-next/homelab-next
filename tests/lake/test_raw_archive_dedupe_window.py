# SPDX-License-Identifier: Apache-2.0
"""raw_archive bounds its content-key lookup to a 48-hour window (operator decision 2026-11-28): a write looks for a
row's uid only among rows within 48 h of the batch's own time range, so the lookup reads days of the table, not all
of it. Cost, accepted: an event redelivered more than 48 h after its first copy (an event with no parseable time
takes its receive time, which the uid does not include) is stored twice -- a duplicate, never a loss."""

import json
from pathlib import Path

import pytest

from homelabnext.lake.tables import schema_from_json

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas/raw_archive.v1.json"


@pytest.mark.static
def test_raw_archive_lookup_window_is_48_hours():
    s = schema_from_json(json.loads(SCHEMA.read_text(encoding="utf-8")))
    assert s.name == "raw_archive"
    assert s.dedupe_window_hours == 48
