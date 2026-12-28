#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: facts-sources
#   kind: check
#   purpose: Fail when a source of the agent-facts server answers with facts missing or too old.
#   owner: platform
#   trigger: [manual]
#   invariant: [agent-facts/every-source-measured]
#   inputs: the facts server's settings and what they name (snapshot, repository, controller, fleet record)
#   outputs: one line per granted tool
#   fixture_arg: --fixture
#   exit:
#     "0": every granted tool measured its sources
#     "1": a source answered, and a fact is not there or is older than it may be
#     "2": the settings are missing or refused
#     "100": could not measure (a source could not be asked)
"""``hnx facts mcp --check`` as an invariant criterion (ADR-0049 decision 7).

``--fixture DIR`` judges a recorded input and reads nothing else: ``DIR/input.json`` names the
time (``now``) and the granted ``tools``, ``DIR/record.json`` is the fleet record and
``DIR/snapshot/`` the vault snapshot.  The repository and the controller are not recorded, so a
tool that needs one could not measure.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

from homelabnext import facts_mcp

COULD_NOT_MEASURE = 100


def recorded(folder: Path) -> int:
    folder = folder.resolve()
    doc = json.loads((folder / "input.json").read_text(encoding="utf-8"))
    now = datetime.datetime.fromisoformat(doc["now"].replace("Z", "+00:00"))
    tools = tuple(doc["tools"])
    if not tools or not set(tools) <= set(facts_mcp.TOOL_NAMES):
        raise ValueError("input.json: tools names the server's tools")
    absent = str(folder / "not-recorded")
    settings = facts_mcp.Settings(
        listen_host="",
        listen_port=0,
        notes_root=str(folder),
        repo=absent,
        profiles_dir="not-recorded/",
        schedule_file="not-recorded",
        guests_dir="not-recorded/",
        controller_url="",
        token_file=absent,
        callers=(facts_mcp.Caller("control", "control", tools),),
        fleet_record_file=str(folder / "record.json"),
    )
    print(f"CONTROL recorded input {folder}: not the live sources")
    return facts_mcp.check(settings, facts_mcp.Facts(settings, now=lambda: now), mark="CONTROL ")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="facts-sources", description=__doc__.split("\n")[0])
    ap.add_argument("--config", help="the facts server's settings file")
    ap.add_argument("--fixture", type=Path, help="a recorded input instead of the live sources")
    args = ap.parse_args(argv)
    if not (args.config or args.fixture):
        ap.error("--config or --fixture")
    try:
        if args.fixture:
            return recorded(args.fixture)
        return facts_mcp.check(facts_mcp.load_settings(args.config))
    except facts_mcp.SettingsError as exc:
        print(f"facts-sources: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"facts-sources: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE


if __name__ == "__main__":
    sys.exit(main())
