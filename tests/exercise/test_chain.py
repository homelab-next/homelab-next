# SPDX-License-Identifier: Apache-2.0
"""The chain file: what the loader refuses, and why (ADR-0064, decision 4)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from homelabnext.exercise import chain

ROOT = Path(__file__).resolve().parents[2]
WHOAMI = "bd527b63-9f9e-46e0-9816-b8434d2b8989"


def stock(**kw):
    return {
        "ability": WHOAMI,
        "technique": "T1033",
        "tactic": "discovery",
        "platform": "linux",
        "local_only": True,
    } | kw


def defined(**kw):
    d = {"name": "a marker", "command": "touch /tmp/marker", "cleanup": "rm -f /tmp/marker"}
    d |= kw
    return {
        "define": d,
        "technique": "T1053.003",
        "tactic": "persistence",
        "platform": "linux",
        "local_only": True,
    }


def doc(*steps, **kw):
    return {
        "schema": chain.SCHEMA,
        "id": "range-basics",
        "title": "t",
        "step_timeout_seconds": 60,
        "run_timeout_seconds": 600,
        "steps": list(steps) or [stock(), defined()],
    } | kw


def load(tmp_path, document):
    p = tmp_path / "chain.yml"
    p.write_text(yaml.safe_dump(document))
    return chain.load_chain(p)


def test_a_good_chain_loads(tmp_path):
    c = load(tmp_path, doc())
    assert [s.command for s in c.steps] == ["whoami", "touch /tmp/marker"]
    assert c.steps[0].cleanup == "" and c.steps[1].cleanup == "rm -f /tmp/marker"


def without(step, key):
    return {k: v for k, v in step.items() if k != key}


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (doc(extra=1), "extra"),
        (doc(stock(note="x")), "note"),
        (doc(stock(ability="0" * 8 + "-0000-0000-0000-" + "0" * 12)), "not on the allow list"),
        (doc(stock(technique="T1057")), "allow list says T1033"),
        (doc(stock(tactic="impact")), "allow list says discovery"),
        (doc(stock(), stock()), "named twice"),
        (doc(stock(local_only=False)), "local_only"),
        (doc(without(stock(), "local_only")), "local_only"),
        (doc(without(stock(), "technique")), "technique"),
        (doc(stock(platform="windows")), "platform"),
        (doc(stock(define=defined()["define"])), "valid"),
        (doc({k: v for k, v in stock().items() if k != "ability"}), "steps.0"),
        (doc({**defined(), "define": {"name": "x", "command": "true"}}), "cleanup"),
        (doc(defined(cleanup="")), "cleanup"),
        (doc(defined(cleanup="   ")), "cleanup"),
        (doc(defined(command="curl #{server}")), "command"),
        (doc(defined(cleanup="echo #{paw}")), "cleanup"),
        (doc(defined(command="a\nb")), "command"),
        (doc(steps=[]), "steps"),
        (doc(steps=[defined()] * 11), "steps"),
        (doc(step_timeout_seconds=601), "step_timeout_seconds"),
        (doc(run_timeout_seconds=3601), "run_timeout_seconds"),
    ],
)
def test_refused_with_the_reason(tmp_path, document, reason):
    with pytest.raises(chain.ChainError, match=reason):
        load(tmp_path, document)


def test_the_shipped_example_loads():
    assert chain.load_chain(ROOT / "schemas/exercise/examples/chain.range.yml").steps


def test_the_allow_list_is_for_the_release_the_module_pins():
    defaults = ROOT / "modules/caldera/roles/caldera/defaults/main.yml"
    assert yaml.safe_load(defaults.read_text())["caldera_version"] == chain.RELEASE


def test_a_number_too_long_to_read_is_refused_like_the_rest(tmp_path):
    p = tmp_path / "chain.yml"
    p.write_text("step_timeout_seconds: " + "9" * 5000 + "\n")
    with pytest.raises(chain.ChainError):
        chain.load_chain(p)
