# SPDX-License-Identifier: Apache-2.0
"""Who names a major of a contract, what the loader says of a deprecated or removed version, and
``hnx conform versions consumers`` (ADR-0041 decision 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from homelabnext.conform import cli
from homelabnext.conform.consumers import Consumer, consumers
from homelabnext.modules import claims

ROOT = Path(__file__).resolve().parents[2]


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


@pytest.fixture
def places(tmp_path) -> Path:
    _write(
        tmp_path,
        "modules/a/module.yml",
        'kind: core\nrequires:\n  capabilities:\n    - {cap: cap:agent-runtime, version: "1.2"}\n',
    )
    _write(
        tmp_path,
        "examples/modules/b/module.yml",
        'prefers:\n  capabilities:\n    - {cap: cap:agent-runtime, version: ">=1.0"}\n'
        "provides:\n  slots:\n    agent-runtime: {conformance: {target: t.yml}}\n",
    )
    _write(
        tmp_path,
        "conformance/targets/c.yml",
        'capabilities:\n  agent-runner: {versions: ["1.0", "2.0"]}\n',
    )
    _write(tmp_path, "compose/x/targets/d.yml", "capabilities:\n  agent-runner: {adapter: a:b}\n")
    _write(
        tmp_path, "conformance/targets/e.yml", "capabilities:\n  agent-runner: {builtin: fake}\n"
    )
    return tmp_path


def test_every_kind_of_place_is_a_consumer(places):
    found = {(c.kind, c.path, c.version) for c in consumers(places, "agent-runner", 1)}
    assert found == {
        ("core requires", "modules/a/module.yml", "1.2"),
        ("prefers", "examples/modules/b/module.yml", ">=1.0"),  # in doubt, it counts
        ("claim", "examples/modules/b/module.yml", "1.0"),  # read as 1.0
        ("target claim", "conformance/targets/c.yml", "1.0"),
        ("target claim", "compose/x/targets/d.yml", ""),
    }
    two = {c.path for c in consumers(places, "agent-runner", 2)}
    assert "modules/a/module.yml" not in two and "conformance/targets/c.yml" in two


def test_a_file_that_cannot_be_read_counts(tmp_path):
    _write(tmp_path, "modules/a/module.yml", "requires: [\n")
    assert consumers(tmp_path, "secrets", 1) == [Consumer("modules/a/module.yml", "unreadable", "")]


def test_the_command_lists_them_and_exits_1(places, capsys):
    args = ["--root", str(places), "versions", "consumers", "agent-runner", "--major"]
    assert cli.main([*args, "1", "--json"]) == 1
    rows = json.loads(capsys.readouterr().out)["consumers"]
    assert {r["kind"] for r in rows} == {"core requires", "prefers", "claim", "target claim"}
    assert (
        cli.main([*args, "3"]) == 1
    )  # the constraint that cannot be read and the binding with no version
    capsys.readouterr()


_MOD = {
    "id": "asker",
    "requires": {"capabilities": [{"cap": "cap:secrets", "version": "1.0"}]},
    "prefers": {"capabilities": [{"cap": "cap:secrets", "version": "1.0"}]},
    "provides": {"slots": {"secrets": {"contract_versions": ["1.0"]}}},
}


@pytest.mark.parametrize(
    ("status", "problems", "warnings"), [("live", 0, 0), ("deprecated", 0, 3), ("removed", 3, 0)]
)
def test_a_version_on_its_way_out_is_warned_of_then_refused(
    status, problems, warnings, monkeypatch
):
    lock = {"1.0": {"status": status, "deprecated_in": "0.2.0"}}
    monkeypatch.setattr(claims, "lock_of", lambda cap, root=None: lock)
    got = claims.lifecycle(_MOD)
    assert (len(got[0]), len(got[1])) == (problems, warnings)


def test_nothing_in_this_tree_is_deprecated_or_removed():
    for path in (ROOT / "conformance/versions").glob("*.json"):
        held = json.loads(path.read_text(encoding="utf-8"))["versions"]
        assert {e["status"] for e in held.values()} == {"live"}, path.name
