# SPDX-License-Identifier: Apache-2.0
"""LL-615 (2026-11-30): a role whose validation reads ``mapping.keys()`` in iteration order
passes its tests and fails on the first real apply, because inventory rendering sorts mapping
keys alphabetically and ``json.dumps`` preserves insertion order.  thermal_guard was the first
instance (fix: PR #771); the general control feeds every role test the inventory-rendered form
of its mapping inputs, which is what ``--hnx-sort-role-inputs`` (and ``make test-role-keyorder``,
and CI's ``test-role-keyorder`` job) does.

These tests prove the mechanism works, not the thermal_guard role specifically:

* ``test_rolerun_sort_mappings_flag_sort_keys_the_json_vars`` -- the unit on the writer: the flag
  recursively alphabetizes every mapping in the extra-vars JSON (what Ansible reads back).
* ``test_mechanism_catches_a_real_mapping_key_order_dependency`` -- a minimal demo role whose
  validation iterates ``item.thresholds.keys()`` in mapping order (exactly thermal_guard's old
  bug shape).  Run against a correctly-written ladder in warn/cool/shed/halt INSERTION order it
  passes (today's harness); re-run with the flag on and the same ladder sorts to cool/halt/shed/
  warn and the check fails -- the exact signature of a key-order dependency.  No production role
  is reverted to prove this, so the test is self-contained."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import rolerun
from rolerun import _invocation, run_role

# ----------------------------------------------------------------- the writer: extra_vars JSON


def test_rolerun_sort_mappings_flag_sort_keys_the_json_vars(tmp_path, monkeypatch):
    """With the flag off, the JSON vars file keeps insertion order; with it on, every mapping is
    alphabetised (recursively).  The role tests write the file; Ansible reads it back."""
    extra = {
        "zeta": 1,
        "alpha": {"zz": 0, "aa": 1, "mm": {"y": 1, "x": 2}},
        "middle": [{"b": 1, "a": 2}],  # a list of dicts: thermal_guard_sources is this shape
    }

    monkeypatch.setattr(rolerun, "SORT_MAPPINGS", False)
    _invocation(tmp_path, "needrestart", "config", extra)
    unsorted = (tmp_path / "vars.json").read_text()
    # the first top-level key keeps its author order, as does the nested mapping
    assert unsorted.index('"zeta"') < unsorted.index('"alpha"')
    assert unsorted.index('"zz"') < unsorted.index('"aa"')
    assert unsorted.index('"y"') < unsorted.index('"x"')  # the list-of-dicts item too

    monkeypatch.setattr(rolerun, "SORT_MAPPINGS", True)
    _invocation(tmp_path, "needrestart", "config", extra)
    sort = (tmp_path / "vars.json").read_text()
    # alphabetised at every level: the two injected keys (ansible_python_interpreter,
    # hnx_registry_file) now come first; alpha < middle < zeta; the list's items are sorted too
    assert sort.index('"alpha"') < sort.index('"middle"') < sort.index('"zeta"')
    assert sort.index('"aa"') < sort.index('"mm"') < sort.index('"zz"')
    assert sort.index('"x"') < sort.index('"y"')
    # the JSON still parses to the same values (sort_keys never changes values)
    assert json.loads(unsorted) == json.loads(sort)


# ----------------------------------------------------------------- the demo role: real catch

_DEMO_VALIDATE = """\
# A minimal validation shaped like thermal_guard's pre-#771 check: iterate the thresholds
# mapping, compare each value to the previous one and assert the ladder is increasing.  In the
# tests' dict insertion order (warn 85, cool 88, shed 92, halt 96) it passes; against the
# inventory-rendered order (cool 88, halt 96, shed 92, warn 85) it fails.
- name: ensure every source's threshold ladder is increasing (in mapping key order)
  ansible.builtin.assert:
    that:
      - item.thresholds.values() | list == item.thresholds.values() | map('float') | list | sort
    fail_msg: >-
      {{ item.name }}: ladder not increasing in mapping order:
      {{ item.thresholds.values() | list }}
  loop: "{{ demo_sources }}"
  loop_control:
    label: "{{ item.name }}"
"""


def _write_demo_role(tmp_path: Path) -> Path:
    """Create ``tmp_path/roles/demo_keyorder/`` with one tasks file (``validate``), returning the
    role's absolute path so ``run_role`` can resolve it without changing ``ANSIBLE_ROLES_PATH``
    (an absolute role name is already the pattern tests/roles/test_caddy_role.py uses)."""
    root = tmp_path / "roles" / "demo_keyorder"
    (root / "tasks").mkdir(parents=True)
    (root / "tasks" / "validate.yml").write_text(textwrap.dedent(_DEMO_VALIDATE))
    return root


def _ladder(**thresholds) -> dict:
    """One demo source with a ``thresholds`` mapping; the caller controls its insertion order."""
    return {"name": "sensor", "thresholds": thresholds}


@pytest.mark.slow  # two ansible-playbook invocations (~2 s each)
def test_mechanism_catches_a_real_mapping_key_order_dependency(tmp_path, monkeypatch):
    """The point of the mechanism: the same input passes without the flag and fails with it
    when the role iterates mapping keys in their own order.  The demo role above is exactly
    thermal_guard's pre-PR-#771 bug shape; no production role is reverted."""
    role_dir = _write_demo_role(tmp_path)
    # the ladder a real inventory would carry, authored in stage order (warn < cool < shed < halt).
    # In that insertion order, values list is [85, 88, 92, 96]: increasing.  Sorted alphabetically
    # the mapping becomes {cool: 88, halt: 96, shed: 92, warn: 85} -> [88, 96, 92, 85]: NOT
    # increasing, so the role's own check fires -- the catch.
    extra = {"demo_sources": [_ladder(warn=85, cool=88, shed=92, halt=96)]}

    # 1) flag off: the test's insertion order survives, the role is happy (false green: what
    #    LL-615 reproduces)
    monkeypatch.setattr(rolerun, "SORT_MAPPINGS", False)
    r1 = run_role(tmp_path, str(role_dir), "validate", extra)
    assert r1.returncode == 0, (
        "without sorting, the demo role must pass (its check reads mapping order); "
        f"got rc={r1.returncode}\nstdout:\n{r1.stdout}\nstderr:\n{r1.stderr}"
    )

    # 2) flag on: the mapping reaches the role in alphabetical order (what production shows),
    #    the key-order dependency is exposed, the role fails -- the mechanism caught it
    monkeypatch.setattr(rolerun, "SORT_MAPPINGS", True)
    r2 = run_role(tmp_path, str(role_dir), "validate", extra)
    assert r2.returncode != 0, (
        "with sorting on, the demo role must fail (its check is now against the inventory-"
        f"rendered order); rc={r2.returncode} means the mechanism did not catch it\n"
        f"stdout:\n{r2.stdout}\nstderr:\n{r2.stderr}"
    )
    assert "not increasing in mapping order" in (r2.stdout + r2.stderr), (
        "the mechanism caught a failure, but the failure message was not the demo role's own: "
        f"something else regressed\nstdout:\n{r2.stdout}\nstderr:\n{r2.stderr}"
    )


# ----------------------------------------------------------------- the env-var surface


def test_sort_mappings_default_follows_hnx_sort_role_inputs_env(tmp_path):
    """``HNX_SORT_ROLE_INPUTS=1`` in the environment flips ``SORT_MAPPINGS`` on module import, so
    a one-off ``HNX_SORT_ROLE_INPUTS=1 pytest tests/roles/<file>`` does what the make target and
    CI's ``test-role-keyorder`` job do, without the plugin flag."""
    # a fresh Python import of rolerun with the env set reads True; without it, False
    src = "import os, rolerun; print(rolerun.SORT_MAPPINGS)"
    on = subprocess.run(
        [sys.executable, "-c", src],
        env={**__import__("os").environ, "HNX_SORT_ROLE_INPUTS": "1"},
        cwd=Path(rolerun.__file__).parent,
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    off = subprocess.run(
        [sys.executable, "-c", src],
        env={k: v for k, v in __import__("os").environ.items() if k != "HNX_SORT_ROLE_INPUTS"},
        cwd=Path(rolerun.__file__).parent,
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    assert on.stdout.strip() == "True", on.stdout + on.stderr
    assert off.stdout.strip() == "False", off.stdout + off.stderr
