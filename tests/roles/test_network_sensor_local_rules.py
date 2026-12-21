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
