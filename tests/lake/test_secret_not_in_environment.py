# SPDX-License-Identifier: Apache-2.0
"""A password read from a credential file stays inside the process: it reaches the engine client
as an argument and is never put into the environment, which every child process inherits."""

from __future__ import annotations

import base64
import os

import pytest
from fake_lab import FakeLab

from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.conform.adapters.lake import make_clients
from homelabnext.lake import cli, defence_cli, mcp_tools
from homelabnext.retro import engine as retro_engine

PASSWORD = "made-up-password-0123456789"


@pytest.fixture
def lab():
    with FakeLab() as fl:
        yield fl


@pytest.fixture
def live(tmp_path, monkeypatch, lab):
    """A ``lake`` settings section with its owner-only credential file, both endpoints a
    stand-in on loopback; nothing is sent."""
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", lab.url)
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_CATALOG", lab.url)
    monkeypatch.setenv("LAB_WAREHOUSE", "lab")
    # an environment of the test's own: whatever a failing run writes into it goes with the test
    monkeypatch.setattr(os, "environ", dict(os.environ))
    cred = tmp_path / "password"
    cred.write_text(PASSWORD + "\n", encoding="utf-8")
    cred.chmod(0o600)
    return {
        "domain": "example.test",
        "warehouse": "lab",
        "catalog": "lake",
        "credential_file": str(cred),
        "endpoint": lab.url,
    }


def _mcp(live):
    settings = mcp_tools.Settings(
        endpoint=live["endpoint"],
        user="analyzer:mcp",
        catalog="lake",
        schemas=("soc",),
        credential_file=live["credential_file"],
    )
    return mcp_tools.engine_for(settings)


def _census(live):
    return cli.open_engine(
        live, credential_ref="secret:source-census/reader-password", default_user="analyzer:x"
    )._engine


def _defence(live):
    return defence_cli._Engine(live, PASSWORD, 60.0, ValueError)._engine


def _retro(live):
    return retro_engine.open_engine(live, deadline_s=60)._client


@pytest.mark.parametrize("open_client", [_mcp, _census, _defence, _retro])
def test_the_password_signs_in_and_stays_out_of_the_environment(live, open_client):
    before = dict(os.environ)
    client = open_client(live)
    header = client._auth()
    assert base64.b64decode(header.removeprefix("Basic ")).decode().endswith(":" + PASSWORD)
    assert dict(os.environ) == before
    assert not any(PASSWORD in value for value in os.environ.values())


@pytest.mark.parametrize(
    "kwargs",
    [
        {"password_reader": lambda: PASSWORD},  # which secret it is goes unsaid
        {"password_reader": PASSWORD, "credential": "secret:a/b"},  # a value, not a reader
        {"password_reader": lambda: PASSWORD, "credential": PASSWORD},  # a value as the name
    ],
)
def test_a_password_reader_is_refused_without_quoting_the_value(live, kwargs):
    with pytest.raises(AdapterConfigError) as refused:
        make_clients(domain="example.test", warehouse="lab", **kwargs)
    assert PASSWORD not in str(refused.value)
