# SPDX-License-Identifier: Apache-2.0
"""An observable gives a check no recorded input: ``fixture_arg`` or ``input_args``, however the
command is written (docs/scripts.md, "Recorded inputs")."""

from __future__ import annotations

from pathlib import Path

import pytest

from homelabnext.scripts.catalog import build, tracked_files
from homelabnext.scripts.header import validate
from homelabnext.scripts.run import recorded_input_option

ROOT = Path(__file__).resolve().parents[2]
CAT = build(ROOT, tracked_files(ROOT))
DRILLS = "modules/core-recovery/checks/recovery-drills.py"


@pytest.mark.parametrize(
    ("observable", "word"),
    [
        ("hnx scripts run core-recovery/recovery-drills --records /tmp/r.json", "--records"),
        (
            "hnx scripts run core-recovery/recovery-drills --registry=/tmp/s.yml",
            "--registry=/tmp/s.yml",
        ),
        ("hnx scripts run core-recovery/recovery-drills --guests f", "--guests"),
        ("hnx scripts run core-recovery/end-of-life --today 2020-01-01", "--today"),
        ("hnx scripts run core-recovery/end-of-life --table t.yml", "--table"),
        ("hnx scripts run core-recovery/end-of-life --pins /tmp/x", "--pins"),
    ],
)
def test_the_checks_other_inputs_are_refused(observable, word):
    assert recorded_input_option(CAT, observable) == word


@pytest.mark.parametrize(
    "observable",
    [
        f'sh -c "python3 {DRILLS} --records r.json"',
        f"bash -c \"true && bash -c 'python3 {DRILLS} --records r.json'\"",
        "cd modules/core-recovery && python3 checks/recovery-drills.py --records r.json",
        "cd /srv/checkout/modules/core-recovery/checks && ./recovery-drills.py --records r.json",
        'sh -c "cd modules/core-recovery/checks; python3 recovery-drills.py --records r.json"',
    ],
)
def test_a_quoted_command_and_a_path_after_cd_are_read(observable):
    assert recorded_input_option(CAT, observable) == "--records"


def test_what_a_live_run_is_given_is_not_refused():
    for observable in (
        "hnx scripts run core-recovery/recovery-drills --criterion restores",
        "hnx scripts run core-recovery/end-of-life --site lab/modules.yml",
        "cd tools && python3 leak_scan.py --groups secret .",
    ):
        assert recorded_input_option(CAT, observable) is None, observable


def test_every_check_with_such_an_option_names_it():
    named = {e["path"]: e.get("input_args", []) for e in CAT.entries}
    assert named[DRILLS] == ["--records", "--registry", "--guests"]
    for path, option in (
        ("tools/schema_check.py", "--root"),
        ("tools/no_raw_endpoints.py", "--allowlist"),
        ("tools/yaml_loader_lint.py", "--allowlist"),
        ("tools/coverage_floor.py", "--json"),
    ):
        assert option in named[path], path


def test_input_args_is_a_list_of_options_of_a_check():
    head = {
        "id": "x-check",
        "kind": "check",
        "purpose": "Fail when x is wrong.",
        "owner": "platform",
    }
    head |= {
        "trigger": ["manual"],
        "inputs": "the x file",
        "outputs": "one line",
        "exit": {"0": "ok", "1": "no"},
    }
    assert not validate({**head, "input_args": ["--records"]})
    assert validate({**head, "input_args": ["records"]})
    assert validate({**head, "kind": "tool", "exit": {"0": "ok"}, "input_args": ["--records"]})
