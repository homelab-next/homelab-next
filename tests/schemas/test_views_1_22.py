# SPDX-License-Identifier: Apache-2.0
"""status/views 1.22 (additive): the phone app's words for this hub (``app``)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.status.views import ViewsError, load_views

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.21", "1.22")
}
EXAMPLE = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())


def test_1_22_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.21"], FROZEN["1.22"]) == []
    assert sc.is_additive(FROZEN["1.22"], CURRENT) == []
    assert set(FROZEN["1.22"]["properties"]) - set(FROZEN["1.21"]["properties"]) == {"app"}


@pytest.mark.parametrize(
    ("app", "key"),
    [
        ({"name": "x" * 41}, "app/name"),
        ({"short_name": "thirteen char"}, "app/short_name"),
        ({"reach_hint": "Turn on <b>the VPN</b>"}, "app/reach_hint"),
        ({"reach_hint": "two\nlines"}, "app/reach_hint"),
        ({"name": ""}, "app/name"),
        ({"name": "   "}, "app/name"),
        ({"name": "half a character \ud800"}, "app/name"),
        ({"adress": "x"}, "adress"),
        ({}, "app"),
    ],
)
def test_a_wrong_word_stops_the_hub_and_names_the_key(tmp_path, app, key):
    doc = copy.deepcopy(EXAMPLE)
    doc["app"] = app
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ViewsError) as err:
        load_views(path, None, None)
    assert key in str(err.value)
