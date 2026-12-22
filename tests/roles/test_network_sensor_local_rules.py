# SPDX-License-Identifier: Apache-2.0
"""The signature network sensor's role (found by its slot, see tests/modules/network_sensor_module.py):
its ``<id>_local_rules`` var lets a site carry its own rules alongside the fetched ruleset. The role
refuses a non-string entry, a newline in a rule (which would smuggle a second rule on one line) and a
rule past 4 KiB. The template renders each entry on its own line, and the main config template only
lists ``local.rules`` in ``rule-files`` when the list is non-empty — so sites that never set it stay
byte-identical."""

from __future__ import annotations

from pathlib import Path

import jinja2
import pytest
import yaml

from tests.modules.network_sensor_module import MID, ROLE_DIR, var

LOCAL = var("local_rules")
P_LOCAL = var("local")
DEFAULTS = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8"))
VALIDATE = (ROLE_DIR / "tasks" / "validate.yml").read_text(encoding="utf-8")
MAIN_TPL = ROLE_DIR / "templates" / f"{MID}.yaml.j2"


@pytest.mark.static
def test_default_is_empty_list():
    assert DEFAULTS[LOCAL] == []


@pytest.mark.static
def test_validate_refuses_non_string_newline_and_oversize():
    assert f"{LOCAL} | reject('string') | list | length == 0" in VALIDATE
    assert f"{LOCAL} | select('search', '[\\n\\r]') | list | length == 0" in VALIDATE
    assert f"{LOCAL} | map('length') | select('gt', 4096) | list | length == 0" in VALIDATE


def _render(template: Path, ctx: dict) -> str:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(template.parent)),
        keep_trailing_newline=True,
        autoescape=jinja2.select_autoescape(default=False),  # rules are plain text, not HTML
    )
    return env.get_template(template.name).render(ctx)


@pytest.mark.static
def test_local_rules_template_renders_one_rule_per_line():
    rules = [
        'alert dns $HOME_NET any -> any any (msg:"a"; dns.query; content:"a.example"; endswith; sid:9000001; rev:1;)',
        'alert dns $HOME_NET any -> any any (msg:"b"; dns.query; content:"b.example"; endswith; sid:9000002; rev:1;)',
    ]
    out = _render(ROLE_DIR / "templates" / "local.rules.j2", {LOCAL: rules})
    body = [line for line in out.splitlines() if line and not line.startswith("#")]
    assert body == rules


@pytest.mark.static
def test_main_config_lists_local_rules_only_when_non_empty():
    empty = _render(MAIN_TPL, _min_ctx(local=[]))
    non_empty = _render(MAIN_TPL, _min_ctx(local=["alert ..."]))
    assert "local.rules" not in empty
    assert "local.rules" in non_empty


def _min_ctx(local: list[str]) -> dict:
    """Enough context to render the main config template for the rule-files assertion: the role's
    defaults, the capture interfaces and the local-rules list."""
    ctx = dict(DEFAULTS)
    ctx[LOCAL] = local
    ctx[var("capture_interfaces")] = ["eth0"]
    ctx.setdefault(var("runtime_dir"), "/run/sensor")
    ctx.setdefault(var("pid_file"), "/run/sensor/sensor.pid")
    return ctx


# --- the validate asserts, evaluated for real ---------------------------------------------------------

MAIN = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8"))
GOOD_RULE = 'alert dns $HOME_NET any -> any any (msg:"a"; dns.query; content:"a.example"; sid:9000001; rev:1;)'


def _local_conditions() -> list[str]:
    tasks = yaml.safe_load(VALIDATE)
    asserts = [t["ansible.builtin.assert"] for t in tasks if "ansible.builtin.assert" in t]
    conds = [c for a in asserts for c in a["that"] if LOCAL in c]
    assert conds, "the validate task has no local-rules condition"
    return conds


def _passes(value) -> bool:
    """Evaluate every local-rules condition of validate.yml the way the assert does (in order, stopping
    at the first false one), with Ansible's own templar."""
    # here and not at module level: the other tests of this file read the role's YAML only and run without
    # ansible.  "ansible.errors", not "ansible": the repo's own ansible/ dir also imports as "ansible"
    pytest.importorskip("ansible.errors")
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar, trust_as_template

    templar = Templar(loader=DataLoader(), variables={LOCAL: value})
    for cond in _local_conditions():
        if not templar.evaluate_conditional(trust_as_template(cond)):
            return False
    return True


@pytest.mark.static
@pytest.mark.parametrize(
    "value",
    [GOOD_RULE, "alert", {"a": GOOD_RULE}, 5, None],
    ids=["string", "bare-word", "dict", "int", "none"],
)
def test_validate_refuses_a_value_that_is_not_a_list(value):
    assert not _passes(value)


@pytest.mark.static
@pytest.mark.parametrize(
    "entry", ["", "   ", "\t", "#", "  #", "# comment", "#alert dns any any -> any any (sid:1;)"]
)
def test_validate_refuses_empty_blank_and_comment_only_entries(entry):
    assert not _passes([GOOD_RULE, entry])


@pytest.mark.static
@pytest.mark.parametrize(
    "value",
    [[], [GOOD_RULE], [GOOD_RULE + " # trailing note is part of a real rule line"]],
    ids=["empty", "one-rule", "rule-with-trailing-hash"],
)
def test_validate_accepts_real_rules(value):
    assert _passes(value)


# --- the local rules are tested, restored on a failed gate, and reloaded when changed -------------------


def _walk(tasks):
    for t in tasks:
        yield t
        for key in ("block", "rescue", "always"):
            if key in t:
                yield from _walk(t[key])


def _task(name_part: str, tasks=None) -> dict:
    found = [t for t in _walk(tasks or MAIN) if name_part in t.get("name", "")]
    assert len(found) == 1, (name_part, [t["name"] for t in found])
    return found[0]


def _block_with_rescue() -> dict:
    return next(t for t in MAIN if "rescue" in t)


@pytest.mark.static
def test_local_rules_task_registers_and_is_inside_the_gated_block():
    task = _task("Write the local rules file")
    assert task["register"] == P_LOCAL
    assert task in list(_walk(_block_with_rescue()["block"])), (
        "written after the gate block opens, before the gate"
    )


@pytest.mark.static
def test_changed_local_rules_leave_the_reload_marker_the_reload_step_reads():
    mark = _task("Mark a rules reload as pending")
    assert f"{P_LOCAL} is changed" in str(mark["when"])
    thresholds_mark = _task("Mark a threshold reload as pending")
    assert mark["ansible.builtin.copy"]["dest"] == thresholds_mark["ansible.builtin.copy"]["dest"]
    reload_step = _task("Reload the rules, which re-reads")
    assert reload_step["ansible.builtin.command"]["argv"][-1] == "reload-rules"
    # a stopped sensor is never started by a rules change, and a restart already loaded the rules
    guard = " ".join(reload_step["when"])
    assert f"{var('was_active')}.rc" in guard and f"{var('conf')} is not changed" in guard


@pytest.mark.static
def test_failed_gate_restores_local_rules_from_the_pre_render_backup():
    keep = _task("Keep the previous local rules")
    restore = _task("Restore the previous local rules", _block_with_rescue()["rescue"])
    assert keep["ansible.builtin.copy"]["dest"] == restore["ansible.builtin.copy"]["src"]
    assert keep["ansible.builtin.copy"]["dest"].endswith("local.rules.hnx-prev")
    assert restore["ansible.builtin.copy"]["dest"].endswith("/rules/local.rules")
    assert P_LOCAL in restore["when"]
    # the backup is taken before the render
    names = [t["name"] for t in _block_with_rescue()["block"]]
    assert names.index(keep["name"]) < names.index("Write the local rules file")
    # a file the run created is removed again, and the reload marker is cleared
    removed = _task("Remove local rules that did not exist", _block_with_rescue()["rescue"])
    assert removed["ansible.builtin.file"]["state"] == "absent"
    clear = _task("Clear the reload marker this run set", _block_with_rescue()["rescue"])
    assert P_LOCAL in clear["when"]


@pytest.mark.static
def test_rescue_keeps_a_reload_marker_an_earlier_run_left_and_local_rules_follow_enroll():
    clear = _task("Clear the reload marker this run set", _block_with_rescue()["rescue"])
    assert f"not {var('marker_before')}.stat.exists" in clear["when"]
    names = [t["name"] for t in _block_with_rescue()["block"]]
    assert names.index("Write the local rules file") > names.index(
        "Generate HOME_NET from the enrolled guests (tested with the whole configuration)"
    )


@pytest.mark.static
def test_validate_refuses_a_non_string_element():
    assert not _passes([GOOD_RULE, 5])
    assert not _passes([None])


@pytest.mark.static
def test_gate_order_and_guards_of_the_local_rules_tasks():
    block = _block_with_rescue()["block"]
    names = [t["name"] for t in block]
    gate = next(i for i, t in enumerate(block) if "deploy gate" in t["name"])
    assert names.index("Write the local rules file") < gate
    assert names.index(
        "Mark a rules reload as pending (removed only by a successful reload)"
    ) > names.index("Write the local rules file")
    would = _task("Would the local rules change")
    write = _task("Write the local rules file")
    assert would["check_mode"] is True
    assert would["ansible.builtin.template"]["dest"] == write["ansible.builtin.template"]["dest"]
    assert write["when"] == would["when"] == f"{LOCAL} | length > 0"
    keep = _task("Keep the previous local rules")
    assert keep["ansible.builtin.copy"]["remote_src"] is True
    assert sorted(keep["when"]) == sorted(
        [f"{P_LOCAL}_prev.stat.exists", f"{P_LOCAL}_would is changed", "not ansible_check_mode"]
    )


@pytest.mark.static
def test_rescue_tasks_are_guarded_and_remote():
    rescue = _block_with_rescue()["rescue"]
    restore = _task("Restore the previous local rules", rescue)
    assert restore["ansible.builtin.copy"]["remote_src"] is True
    # failed_when: false would make the result never "failed" and silence the fail message's warning
    assert restore["ignore_errors"] is True and "failed_when" not in restore
    for clause in (f"{P_LOCAL} is defined", f"{P_LOCAL} is changed", f"{P_LOCAL}_prev.stat.exists"):
        assert clause in restore["when"]
    assert f"not {P_LOCAL}_prev.stat.exists" not in restore["when"]
    removed = _task("Remove local rules that did not exist", rescue)
    assert removed["ansible.builtin.file"]["path"].endswith("/rules/local.rules")
    assert f"{P_LOCAL} is changed and not {P_LOCAL}_prev.stat.exists" in removed["when"]
    fail = rescue[-1]["ansible.builtin.fail"]["msg"]
    assert f"{P_LOCAL}_restore" in fail and "FAILED" in fail


@pytest.mark.static
def test_reload_step_is_gated_on_the_marker_and_clears_it():
    pending = _task("Look for a threshold reload still pending")
    mark = _task("Mark a rules reload as pending")
    assert pending["ansible.builtin.stat"]["path"] == mark["ansible.builtin.copy"]["dest"]
    outer = next(t for t in MAIN if t.get("name", "").startswith("Apply the thresholds"))
    assert outer["when"] == f"{pending['register']}.stat.exists"
    reload_step = _task("Reload the rules, which re-reads")
    guard = reload_step["when"]
    assert guard[:2] == [f"{MID}_service_manage | bool", f"{MID}_reload | bool"]
    assert f"({MID}_was_active.rc | default(1)) == 0" in guard
    clear = _task("Clear the pending threshold reload")
    assert clear["ansible.builtin.file"]["state"] == "absent"
    assert clear["ansible.builtin.file"]["path"] == mark["ansible.builtin.copy"]["dest"]
    warn = _task("Warn that a needed rules reload was not applied")
    assert f"{pending['register']}.stat.exists" in warn["when"]
