# SPDX-License-Identifier: Apache-2.0
"""Hardening of two developer tools (security findings B-F15 and B-F18)."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def register():
    return _load("catalog_register_tool", "tools/migrate/catalog_register.py")


@pytest.fixture(scope="module")
def orch():
    return _load("orchestration_conformance_tool", "tools/orchestration_conformance.py")


# --- B-F18: a bearer token never goes over plaintext http off loopback -------------------------
@pytest.mark.parametrize(
    "url", ["http://catalog.example.net:8181", "http://203.0.113.7:8181"]
)  # no-raw-endpoint: allow test data
def test_a_token_over_plaintext_http_to_a_remote_host_is_refused(register, url):
    with pytest.raises(ValueError, match="plaintext"):
        register.Catalog(url, "tok")


@pytest.mark.parametrize(
    "url, token",
    [
        ("http://127.0.0.1:8181", "tok"),  # no-raw-endpoint: allow loopback
        ("http://localhost:8181", "tok"),
        ("https://catalog.example.net", "tok"),
        ("http://catalog.example.net:8181", None),  # no credential, nothing to protect
    ],
)
def test_loopback_https_and_tokenless_catalogs_are_accepted(register, url, token):
    assert register.Catalog(url, token).base == url


def test_the_catalog_opener_follows_no_redirect_and_no_proxy(register):
    cat = register.Catalog("https://catalog.example.net", "tok", ca_file=None)
    names = {type(h).__name__ for h in cat.opener.handlers}
    assert "ProxyHandler" not in names  # an empty ProxyHandler({}) registers nothing: no proxy
    assert "HTTPRedirectHandler" not in names  # replaced by the no-redirect handler


def test_ca_file_is_an_option(register):
    assert (
        register._args(
            [
                "plan",
                "--url",
                "https://x",
                "--warehouse",
                "w",
                "--source-db",
                "a",
                "--ca-file",
                "ca.pem",
            ]
        ).ca_file
        == "ca.pem"
    )


# --- B-F15: --work must be the caller's own, private directory ---------------------------------
def test_a_missing_work_directory_is_fine(orch, tmp_path):
    assert orch.work_problem(tmp_path / "new") is None


def test_a_private_own_work_directory_is_fine(orch, tmp_path):
    d = tmp_path / "w"
    d.mkdir(mode=0o700)
    assert orch.work_problem(d) is None


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o702, 0o722])
def test_a_group_or_world_writable_work_directory_is_refused(orch, tmp_path, mode):
    d = tmp_path / "w"
    d.mkdir()
    os.chmod(d, mode)
    assert "writable" in (orch.work_problem(d) or "")


def test_a_work_directory_owned_by_someone_else_is_refused(orch, tmp_path, monkeypatch):
    d = tmp_path / "w"
    d.mkdir(mode=0o700)
    me = os.geteuid()
    monkeypatch.setattr(orch.os, "geteuid", lambda: me + 1)
    assert "owned by" in (orch.work_problem(d) or "")


def test_a_symlinked_work_directory_is_refused(orch, tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    assert orch.work_problem(link) is not None


def test_run_and_restart_refuse_an_untrusted_work_directory(orch, tmp_path, capsys):
    d = tmp_path / "w"
    d.mkdir()
    os.chmod(d, 0o777)
    assert orch.cmd_restart(d) == 2
    if orch.linux_only() is None:
        assert orch.cmd_run(Path("/bin/true"), d, [], False, None) == 2
    assert "refusing --work" in capsys.readouterr().err
