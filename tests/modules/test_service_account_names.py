# SPDX-License-Identifier: Apache-2.0
"""No module's default service account is named like an agent: role ``agent_users`` takes every
account and group ``hnx-agent-*`` for an AI agent and stops the controller's deploy at one that
can do more than an agent may."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "hnx-agent-"
# not an account of a module's own service: the login it uses on another host, an agent's on purpose
AGENT_LOGIN = re.compile(r"_broker_ssh_user$")


def _defaults():
    """``(module, variable, value)`` of every account or group name a module's role sets, a name
    built from the instance id rendered with the module's own id."""
    for path in sorted(ROOT.glob("modules/*/roles/*/[dv]*/main.yml")):
        module = path.relative_to(ROOT / "modules").parts[0]
        for key, value in (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).items():
            if re.search(r"_(user|group)$", key) and isinstance(value, str):
                yield module, key, re.sub(r"\{\{ *\w+_logical_id *\}\}", module, value)


def test_the_prefix_is_the_one_the_audit_reads():
    audit = ROOT / "ansible/roles/agent_users/library/agent_users_audit.py"
    assert f"default: {PREFIX}," in audit.read_text(encoding="utf-8")


def test_no_module_service_account_starts_with_the_agent_prefix():
    found = list(_defaults())
    assert ("agent-facts", "agent_facts_user", "hnx-facts") in found  # the scan reads the files
    bad = [f for f in found if f[2].startswith(PREFIX) and not AGENT_LOGIN.search(f[1])]
    assert bad == []


def test_the_one_agent_login_is_still_there_to_be_excepted():
    logins = [key for _, key, value in _defaults() if value.startswith(PREFIX)]
    assert len(logins) == 1 and AGENT_LOGIN.search(logins[0])
