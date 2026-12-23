# SPDX-License-Identifier: Apache-2.0
"""The agent-runner suite's working directory."""

import stat

from conformance.suites.agent_runner import World


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_a_world_shared_with_other_accounts_is_sticky(tmp_path, monkeypatch):
    for base, want in ((str(tmp_path), 0o1777), ("", 0o700)):
        monkeypatch.setenv("HNX_CONFORM_WORLD_DIR", base)
        world = World()
        try:
            assert _mode(world.tmp) == want
        finally:
            world.close()
