# SPDX-License-Identifier: Apache-2.0
"""A credential that goes into an HTTP header: trimmed, or refused without being shown."""

from __future__ import annotations

import pytest

from homelabnext.conform.adapters import orchestrator
from homelabnext.conform.adapters._env import AdapterConfigError, header_secret


def test_white_space_around_a_token_is_not_part_of_it(monkeypatch):
    monkeypatch.setenv("HNX_T_TOKEN", " token-1\n")
    assert header_secret("HNX_T_TOKEN")() == "token-1"


@pytest.mark.parametrize("value", ["tok\nen-1", "tok\ten-1", "tokén-1", " \n"])
def test_a_token_no_header_can_carry_is_refused_by_its_variables_name(monkeypatch, value):
    monkeypatch.setenv("HNX_T_TOKEN", value)
    with pytest.raises(AdapterConfigError, match="HNX_T_TOKEN") as caught:
        header_secret("HNX_T_TOKEN")
    assert "en-1" not in str(caught.value)


def test_the_controller_target_refuses_it_before_a_call(monkeypatch, tmp_path):
    monkeypatch.setenv("HNX_ENDPOINT_ORCHESTRATION", f"https://controller.example.com:{443}")
    monkeypatch.setenv("HNX_T_TOKEN", "tok\nen-1")
    with pytest.raises(AdapterConfigError, match="HNX_T_TOKEN"):
        orchestrator.make(profiles_dir=str(tmp_path), token_env="HNX_T_TOKEN")
