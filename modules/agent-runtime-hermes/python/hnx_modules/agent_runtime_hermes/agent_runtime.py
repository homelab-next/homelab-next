# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-adapter
#   kind: tool
#   purpose: Give a launcher the argv and exit classes of the agent runtime provider's runner body.
#   owner: platform
#   trigger: [manual]
#   inputs: the runtime's interpreter and unpacked tree, as paths
#   outputs: the body's argv and its exit-class table
#   exit:
#     "0": not run as a program; the slot's adapter imports it
"""What a launcher needs to run this provider's runner body (ADR-0051 decision 11): its argv and
the exit statuses it classifies. The body itself is ``runtime/runner_body.py`` beside this tree,
a standard-library script that runs as ``python3 -I`` and imports nothing of the repository.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

MODULE = Path(__file__).resolve().parents[3]
BODY = MODULE / "runtime" / "runner_body.py"
PLUGIN = MODULE / "runtime" / "plugin" / "hnx-usage"
#: the body's own table (tests hold the two, the manifest's target and this equal)
EXIT_CLASSES = {69: "BackendFault", 75: "ConcurrencyLimited", 1: "TurnFailed"}


def body_argv(python: str, tree: str, *, usage_plugin: bool = True) -> list[str]:
    """The body's argv for a runtime installed at ``python`` (its environment's interpreter) and
    ``tree`` (its unpacked, patched source). ``usage_plugin=False`` is upstream as shipped."""
    argv = ["/usr/bin/python3", "-I", str(BODY), "--python", python, "--tree", tree]
    return argv if usage_plugin else [*argv, "--no-usage-plugin"]


def make(*, python: str, tree: str, **_: Any) -> dict[str, Any]:
    """The slot's adapter: the provider's body and exit classes for the site's install."""
    return {"body": body_argv(python, tree), "exit_classes": dict(EXIT_CLASSES)}
