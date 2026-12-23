# SPDX-License-Identifier: Apache-2.0
"""Fixtures for the status hub tests (fakes live in ``status_helpers``)."""

from __future__ import annotations

import app_driver
import pytest
from status_helpers import REGISTRY, Clock, FakeHttp

from homelabnext.registry.model import load
from homelabnext.state import StateStore
from homelabnext.status import StatusHub, sources_from_registry


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def http() -> FakeHttp:
    return FakeHttp()


@pytest.fixture
def registry():
    return load(REGISTRY)


@pytest.fixture
def specs(registry):
    return sources_from_registry(registry)


@pytest.fixture
def make_hub(tmp_path, clock):
    def make(specs, **kw):
        return StatusHub(specs, StateStore(tmp_path / "state.json", clock=clock), clock=clock, **kw)

    return make


@pytest.fixture(scope="session", autouse=True)
def _the_app_driver_ends_with_the_session():
    """The phone app's tests share one node process per worker, and so do those of the Approvals
    page's script (app_driver.py)."""
    yield
    app_driver.SHARED.close()
    app_driver.OUTCOME.close()
