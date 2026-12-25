# SPDX-License-Identifier: Apache-2.0
"""status/views 1.26 (additive): ``security`` on a source, the word that takes Dismiss away."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.registry.model import load
from homelabnext.status import load_views, messages, sources_from_registry
from homelabnext.status.views import ViewsError

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/status/views.schema.json").read_text())
FROZEN = {
    v: json.loads((ROOT / f"schemas/_frozen/{v}/status/views.schema.json").read_text())
    for v in ("1.25", "1.26")
}
EXAMPLE = yaml.safe_load((ROOT / "examples/status/views.yml").read_text())
REGISTRY = load(ROOT / "examples/services.yml")
SPECS = sources_from_registry(REGISTRY)


def test_1_26_is_frozen_and_additive():
    assert sc.is_additive(FROZEN["1.25"], FROZEN["1.26"]) == []
    assert sc.is_additive(FROZEN["1.26"], CURRENT) == []


def load_doc(tmp_path, entry):
    doc = copy.deepcopy(EXAMPLE)
    doc["sources"] = {"metrics-alerts": entry}
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    return load_views(path, REGISTRY, SPECS)


@pytest.mark.parametrize("word", [True, False, ["RetroSighting"]])
def test_a_source_says_whether_it_is_security(tmp_path, word):
    doc = load_doc(tmp_path, {"security": word})
    assert messages.security_problems(doc, SPECS) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"security": "yes"},
        {},
        {"category": "a"},
        {"secure": True},
        {"security": []},
        {"security": [1]},
    ],
)
def test_a_wrong_word_stops_the_hub(tmp_path, entry):
    with pytest.raises(ViewsError):
        load_doc(tmp_path, entry)


def test_the_example_views_pass_the_check_the_role_runs_with_the_item_store():
    assert (
        messages.security_problems(
            load_views(ROOT / "examples/status/views.yml", REGISTRY, SPECS), SPECS
        )
        == []
    )


def test_without_categories_a_misspelt_source_is_still_refused(tmp_path):
    doc = copy.deepcopy(EXAMPLE)
    doc["sources"] = {"metrics-alrts": {"security": True}}
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ViewsError) as err:
        load_views(path, REGISTRY, SPECS)
    assert any("unknown status source" in p for p in err.value.problems)
