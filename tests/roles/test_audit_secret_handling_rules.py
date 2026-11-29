# SPDX-License-Identifier: Apache-2.0
"""Repository rules from the 2026-11 audit: a credential never goes on a command line, and a
transient key file is never created in a world-listable directory."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.static
def test_the_cache_password_is_not_on_the_healthcheck_command_line():
    """F9: ``valkey-cli -a "$REDIS_PASSWORD"`` ran every 10 s, with the password in
    /proc/<pid>/cmdline, which any local user can read."""
    files = [
        p for p in ROOT.glob("modules/*/roles/*/tasks/app.yml") if "REDIS_PASSWORD" in p.read_text()
    ]
    assert files, "the cache role's app tasks were not found"
    text = "".join(p.read_text() for p in files)
    assert "valkey-cli -a" not in text and "redis-cli -a" not in text
    assert 'REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli' in text


@pytest.mark.static
def test_the_tailnet_auth_key_is_written_inside_a_private_directory():
    """F71: the key was written to a fixed path in /run (0755) and chmodded afterwards, so there
    was a window in which another local user could open it."""
    (join,) = [
        p
        for p in ROOT.glob("ansible/roles/*_node/tasks/join.yml")
        if "node_key_file" in p.read_text()
    ]
    tasks = yaml.safe_load(join.read_text())
    block = next(t for t in tasks if "block" in t)["block"]
    names = [t["name"] for t in block]
    assert names.index("Make a private directory for the transient auth key") < names.index(
        "Write the auth key to a transient file only root can read"
    )
    mk = next(t for t in block if "ansible.builtin.tempfile" in t)["ansible.builtin.tempfile"]
    assert mk["state"] == "directory"  # mkdtemp: created 0700
    write = next(t for t in block if "ansible.builtin.copy" in t)["ansible.builtin.copy"]
    assert write["dest"].startswith("{{ node_key_dir.path }}/") and write["mode"] == "0600"
