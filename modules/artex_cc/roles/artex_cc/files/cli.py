# SPDX-License-Identifier: Apache-2.0
"""Role-internal entrypoint: serve the ARTEX-CC scope tools as an MCP server over stdio.

Invoked by the systemd unit ``artex-cc.service``; not a ``homelabnext`` CLI subcommand.
Later pull requests add the rest of the ARTEX-CC design surface (``range_build``,
``caldera_operation_run``, ``atomic_run``, ``stratus_detonate``, ``range_teardown``,
``rule_audit``) alongside these two scope tools.

Usage::

    python {{ artex_cc_data_root }}/cli.py mcp --scope-file /etc/hnx-artex-cc/scope.yml

The ``--check`` subflag loads the scope file and prints one line per class, then exits (no
server). Used by the role's health hook.
"""

from __future__ import annotations

import argparse
import sys

import mcp_tools


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="artex-cc", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser(
        "mcp",
        help="serve the scope tools as an MCP server over stdio",
        description=mcp_tools.INSTRUCTIONS,
    )
    m.add_argument("--scope-file", required=True, help="path to the scope.yml to load")
    m.add_argument(
        "--check",
        action="store_true",
        help="load the scope file and print one line per class, then exit (no server)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "mcp":
        mcp_argv = ["--scope-file", args.scope_file]
        if args.check:
            mcp_argv.append("--check")
        return mcp_tools.main(mcp_argv)
    return 2


if __name__ == "__main__":
    sys.exit(main())
