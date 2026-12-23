# SPDX-License-Identifier: Apache-2.0
"""The searxng settings file's ``engines`` entries (modules/searxng): engines switched off and
engines switched on are both merged by name into the product's default set."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, StrictUndefined

ROLE = Path(__file__).resolve().parents[2] / "modules" / "searxng" / "roles" / "searxng"


def settings(**over):
    # a settings file, never a web page
    env = Environment(  # noqa: S701
        undefined=StrictUndefined, trim_blocks=True, keep_trailing_newline=True
    )
    env.filters["to_json"] = json.dumps
    values = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    values.update({"searxng_secret_value": "x" * 32, **over})
    text = (ROLE / "templates" / "settings.yml.j2").read_text()
    return yaml.safe_load(env.from_string(text).render(**values))


def test_by_default_no_engine_is_named():
    assert "engines" not in settings()


@pytest.mark.parametrize(
    "off,on,want",
    [
        ([], ["bing"], [{"name": "bing", "disabled": False, "inactive": False}]),
        (["qwant"], [], [{"name": "qwant", "disabled": True}]),
        (
            ["qwant"],
            ["bing"],
            [
                {"name": "qwant", "disabled": True},
                {"name": "bing", "disabled": False, "inactive": False},
            ],
        ),
    ],
)
def test_named_engines_are_switched_off_and_on(off, on, want):
    assert settings(searxng_engines_disabled=off, searxng_engines_enabled=on)["engines"] == want
