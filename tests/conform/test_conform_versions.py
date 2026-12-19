# SPDX-License-Identifier: Apache-2.0
"""ADR-0041 step 2: a suite and its protocol carry versions, and the harness runs at one."""

from __future__ import annotations

import json
import sys
import types
from typing import Protocol, runtime_checkable

import pytest

from homelabnext.conform import Suite, run_capability
from homelabnext.conform.cli import main
from homelabnext.conform.core import run_checks
from homelabnext.conform.report import build_report
from homelabnext.conform.testing import satisfies_protocol
from homelabnext.conform.versions import (
    minors,
    parse,
    protocol_members_at,
    validate,
)

PROTO_MODULE = "hnx_fixture_versioned_protocol"


@runtime_checkable
class Store(Protocol):
    def put(self, key: str) -> None: ...
    def get(self, key: str) -> str: ...
    def delete(self, key: str) -> None: ...  # added at 1.1
    def old_get(self, key: str) -> str: ...  # removed at 2.0


Store.__module__ = PROTO_MODULE


@pytest.fixture
def proto_module(monkeypatch):
    mod = types.ModuleType(PROTO_MODULE)
    mod.Store = Store
    mod.SINCE = {"Store.delete": "1.1"}
    mod.UNTIL = {"Store.old_get": "2.0"}
    monkeypatch.setitem(sys.modules, PROTO_MODULE, mod)
    return mod


def _suite(version: str = "1.1.0") -> Suite:
    s = Suite("fixture", "a fixture", f"{PROTO_MODULE}:Store", version=version)
    s.check("base", "present at every minor")(lambda subject: None)
    s.check("added", "arrives at 1.1", since="1.1")(lambda subject: None)
    s.check("retired", "removed at 2.0", until="2.0")(lambda subject: None)
    s.check(
        "raised",
        "SHOULD at 1.0, MUST at 1.1",
        severity="must",
        severity_since={"should": "1.0", "must": "1.1"},
    )(lambda subject: (_ for _ in ()).throw(AssertionError("no")))
    return s


def _ids(results):
    return [r.check for r in results]


def test_a_check_since_1_1_is_not_run_at_1_0_and_is_run_at_1_1(proto_module):
    s = _suite()
    assert "added" not in _ids(run_checks(s, object, contract_version="1.0"))
    assert "added" in _ids(run_checks(s, object, contract_version="1.1"))


def test_a_check_until_2_0_runs_at_1_1_and_not_at_2_0(proto_module):
    s = _suite("2.0.0")
    s.check("v2", "arrives at 2.0", since="2.0")(lambda subject: None)
    assert "retired" in _ids(run_checks(s, object, contract_version="1.1"))
    assert "retired" not in _ids(run_checks(s, object, contract_version="2.0"))


def test_a_severity_raised_at_1_1_is_should_at_1_0_and_must_at_1_1(proto_module):
    s = _suite()
    at_10 = {r.check: r for r in run_checks(s, object, contract_version="1.0")}
    at_11 = {r.check: r for r in run_checks(s, object, contract_version="1.1")}
    assert at_10["raised"].severity == "should" and not at_10["raised"].ok
    assert at_11["raised"].severity == "must" and not at_11["raised"].ok
    assert s._specs["raised"].severity_at("1.0") == "should"
    assert s._specs["raised"].severity_at("1.3") == "must"


def test_a_subject_without_a_member_added_at_1_1_passes_at_1_0_and_fails_at_1_1(proto_module):
    class Old:
        def put(self, key): ...
        def get(self, key): ...
        def old_get(self, key): ...

    s = _suite()
    assert satisfies_protocol(Old(), s, "1.0")
    assert not satisfies_protocol(Old(), s, "1.1")


def test_a_member_removed_at_2_0_is_not_required_at_2_0(proto_module):
    class New:
        def put(self, key): ...
        def get(self, key): ...
        def delete(self, key): ...

    s = _suite("2.0.0")
    assert not satisfies_protocol(New(), s, "1.1")
    assert protocol_members_at(proto_module, "2.0") == {"Store.put", "Store.get", "Store.delete"}
    assert "Store.old_get" in protocol_members_at(proto_module, "1.1")


def test_protocol_members_naming_nothing_are_refused(proto_module):
    proto_module.SINCE = {"Store.typo": "1.1"}
    with pytest.raises(ValueError, match="name no member"):
        protocol_members_at(proto_module, "1.1")


def test_a_version_above_the_suite_or_that_no_since_names_is_refused(proto_module):
    s = _suite("1.3.0")
    with pytest.raises(ValueError, match="above"):
        validate(s, "1.4")
    with pytest.raises(ValueError, match="no check or protocol member names"):
        validate(s, "1.2")
    validate(s, "1.1")
    assert minors(s) == ["1.0", "1.1"]
    with pytest.raises(ValueError):
        run_checks(s, object, contract_version="1.2")
    with pytest.raises(ValueError, match=r"MAJOR\.MINOR"):
        validate(s, "1.1.0")


def test_a_selection_of_a_check_not_live_at_the_version_is_refused(proto_module):
    with pytest.raises(ValueError, match=r"do not run at contract 1\.0"):
        run_checks(_suite(), object, only=["added"], contract_version="1.0")


def test_bad_tags_are_refused_when_declared():
    s = Suite("fixture", "a fixture")
    with pytest.raises(ValueError):
        s.check("x", "x", since="1")
    with pytest.raises(ValueError, match="above since"):
        s.check("y", "y", since="1.2", until="1.1")
    with pytest.raises(ValueError, match="newest of severity_since"):
        s.check("z", "z", severity="should", severity_since={"should": "1.0", "must": "1.2"})
    with pytest.raises(ValueError, match="only raise"):
        s.check("w", "w", severity="should", severity_since={"must": "1.0", "should": "1.2"})
    assert parse("2.3.4") == (2, 3)


def test_every_suite_still_defaults_to_1_0_0_tags():
    s = Suite("fixture", "a fixture")
    s.check("a", "a")(lambda subject: None)
    assert s.version == "1.0.0"
    (spec,) = s.specs
    assert (spec.since, spec.until, spec.severity_at("1.0")) == ("1.0", None, "must")


def test_the_run_and_the_report_carry_the_three_fields():
    run = run_capability("secrets", "fake")
    doc = run.to_dict()
    assert doc["contract_version"] == "1.0"
    assert doc["suite_version"] == "1.0.0"
    assert doc["suite_digest"] and doc["provenance"]["suite_sha256"]
    assert doc["suite_digest"] != doc["provenance"]["suite_sha256"]  # closure, not the file
    entry = build_report(None, "fake", mutants=False, capabilities=["secrets"])["capabilities"][
        "secrets"
    ]
    assert (entry["contract_version"], entry["suite_version"]) == ("1.0", "1.0.0")
    assert entry["suite_digest"] == doc["suite_digest"]


def test_cli_contract_version(capsys):
    assert main(["run", "secrets", "--contract-version", "1.0", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["runs"][0]["contract_version"] == "1.0"


@pytest.mark.parametrize("bad", ["1.1", "2.0", "1", "x"])
def test_cli_a_version_above_the_suite_or_unnamed_exits_2(bad, capsys):
    assert main(["run", "secrets", "--contract-version", bad]) == 2
    assert "hnx conform:" in capsys.readouterr().err


def test_the_default_version_is_the_suites_newest(monkeypatch):
    from homelabnext.conform import runner
    from homelabnext.conform.registry import load_suite

    real = load_suite("secrets")
    monkeypatch.setattr(runner, "load_suite", lambda *_a, **_k: real)
    monkeypatch.setattr(real, "version", "1.0.7")
    assert run_capability("secrets", "fake").contract_version == "1.0"
