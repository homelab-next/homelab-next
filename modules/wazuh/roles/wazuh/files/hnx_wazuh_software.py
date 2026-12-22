#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: wazuh-software-inventory
#   kind: tool
#   purpose: Write the software (product, version) and browser extensions (browser, id, name, version) of named SIEM agents as node-exporter textfile metrics, from the manager's own inventory, so "is the installed version fixed" and "is this extension installed" can be answered.
#   owner: platform
#   trigger: [timer:wazuh/hnx-wazuh-software, role:wazuh]
#   installs_to: /usr/local/libexec/homelabnext/hnx-wazuh-software
#   inputs: "--compose-file FILE --out FILE [--owner USER] --agent NAME [--agent NAME ...] [--product PATTERN ...]; runs docker compose exec to read the manager's agent databases read-only"
#   outputs: "the metrics file (atomic rename, 0600); one line on stdout with counts"
#   exit:
#     "0": every named agent's inventory was written
#     "1": the manager could not be read, or a named agent is unknown or has no inventory (the others are written; nothing stale is kept)
#     "2": usage error or an unsafe output path
"""The wazuh role's software inventory metrics (modules/wazuh/README.md, "Software inventory").

The manager keeps each agent's syscollector inventory in one SQLite database per agent.  This reads
the named agents' programs, operating system and browser extensions there (read-only) and writes them
as ``siem_software_info`` and ``siem_browser_extension_info``.  A program is written only if its name
matches a ``--product`` pattern, and an extension only if its browser's program name does (none given:
neither); the others are counted, never named.  Only names, versions, extension ids
and the browser's name are selected: no user, profile or path column is read.  The strings come from
the endpoint, so they are data: control characters are dropped, each is cut to a bound and escaped.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PYTHON = "/var/ossec/framework/python/bin/python3"
MAX_VALUE = 160
MAX_ROWS = 5000  # per agent and kind
#: the manager's browser_name -> the browser's program name, which the patterns are matched against.
#: A value not listed (the Internet Explorer helper objects, among others) is never written.
BROWSERS = {
    "brave": "Brave",
    "chrome": "Google Chrome",
    "chromium": "Chromium",
    "edge": "Microsoft Edge",
    "firefox": "Mozilla Firefox",
    "opera": "Opera",
    "vivaldi": "Vivaldi",
}

#: runs inside the manager container; the agent names are its arguments, one JSON document out
READER = r"""
import json, sqlite3, sys

def ro(path):
    return sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=30)

def rows(db, sql):
    try:
        return db.execute(sql).fetchall()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc):
            return []
        raise

known = {n: (i, seen) for i, n, seen in ro("/var/ossec/queue/db/global.db").execute(
    "select id, name, last_keepalive from agent")}
def read(num):
    db = ro("/var/ossec/queue/db/%03d.db" % int(num))
    # the strings are the endpoint's: one bad byte must not lose its whole inventory
    db.text_factory = lambda raw: raw.decode("utf-8", "replace")
    return {
        "programs": rows(db, "select distinct name, version from sys_programs"),
        "os": rows(db, "select os_name, os_version from sys_osinfo"),
        "extensions": rows(db, "select distinct browser_name, package_id, package_name,"
                               " package_version, package_enabled from sys_browser_extensions"),
    }

out = {}
for name in sys.argv[1:]:
    if name not in known:
        continue
    num, seen = known[name]
    try:  # one agent's unreadable database leaves that agent out, not all of them
        out[name] = {"seen": seen, **read(num)}
    except sqlite3.Error as exc:
        print("an agent database cannot be read: %s" % type(exc).__name__, file=sys.stderr)
print(json.dumps(out))
"""


def clean(value: object) -> str:
    text = "".join(c for c in str("" if value is None else value) if c.isprintable()).strip()
    return text[:MAX_VALUE]


def label(value: object) -> str:
    return clean(value).replace("\\", "\\\\").replace('"', '\\"')


def series(name: str, labels: list[tuple[str, object]], value: object = 1) -> str:
    body = ",".join(f'{k}="{label(v)}"' for k, v in labels)
    return f"{name}{{{body}}} {value}"


def matches(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def render(
    agents: list[str], data: dict, now: float, products: list[str]
) -> tuple[str, list[str], dict[str, int]]:
    """The metrics text, the agents that have no inventory, and the series counts."""
    software: set[str] = set()
    extensions: set[str] = set()
    read, seen, left_out, missing = [], [], [], []
    dropped = 0
    for agent in agents:
        got = data.get(agent) or {}
        programs = [(n, v) for n, v in got.get("programs") or [] if clean(n)]
        if not programs:  # an endpoint always has programs: none means they were not measured
            missing.append(agent)
            continue
        wanted = [(n, v) for n, v in programs if matches(clean(n), products)]
        found = got.get("extensions") or []
        kept = [e for e in found if (b := BROWSERS.get(clean(e[0]))) and matches(b, products)]
        unnamed = len(programs) - len(wanted) + len(found) - len(kept)
        left_out.append(series("siem_software_left_out", [("agent", agent)], unnamed))
        dropped += unnamed
        for name, version in [*wanted[:MAX_ROWS], *((got.get("os") or [])[:1])]:
            software.add(
                series(
                    "siem_software_info",
                    [("agent", agent), ("product", name), ("version", version)],
                )
            )
        for browser, ext_id, name, version, enabled in kept[:MAX_ROWS]:
            # some engines' entries carry no id (a browser helper object): the name stands in
            extensions.add(
                series(
                    "siem_browser_extension_info",
                    [
                        ("agent", agent),
                        ("browser", browser),
                        ("extension_id", clean(ext_id) or clean(name)),
                        ("name", name),
                        ("version", version),
                        ("enabled", "no" if str(enabled) == "0" else "yes"),
                    ],
                )
            )
        read.append(
            series("siem_software_inventory_read_timestamp_seconds", [("agent", agent)], int(now))
        )
        if isinstance(got.get("seen"), int | float):
            seen.append(
                series(
                    "siem_software_inventory_agent_seen_timestamp_seconds",
                    [("agent", agent)],
                    int(min(got["seen"], now)),
                )
            )
    lines: list[str] = []
    for name, helptext, values in (
        ("siem_software_info", "Software the SIEM agent reports installed.", sorted(software)),
        (
            "siem_browser_extension_info",
            "Browser extensions the agent reports.",
            sorted(extensions),
        ),
        (
            "siem_software_left_out",
            "Programs and extensions that no product pattern allows (not written).",
            left_out,
        ),
        (
            "siem_software_inventory_read_timestamp_seconds",
            "When the inventory was last read.",
            read,
        ),
        (
            "siem_software_inventory_agent_seen_timestamp_seconds",
            "When the agent last reported.",
            seen,
        ),
    ):
        lines += [f"# HELP {name} {helptext}", f"# TYPE {name} gauge", *values]
    counts = {"software": len(software), "extensions": len(extensions), "left_out": dropped}
    return "\n".join(lines) + "\n", missing, counts


def read_manager(compose_file: str, agents: list[str], timeout: int = 120) -> dict:
    argv = ["docker", "compose", "-f", compose_file, "exec", "-T", "manager", PYTHON, "-I", "-"]
    done = subprocess.run(
        [*argv, *agents], input=READER, capture_output=True, text=True, timeout=timeout, check=True
    )
    data = json.loads(done.stdout)
    if not isinstance(data, dict):
        raise ValueError("the manager's reply is not a mapping")
    return data


def write_atomic(out: Path, text: str, owner: str | None = None) -> None:
    out = out.resolve()
    if len(out.parts) < 4 or out.suffix != ".prom":
        raise ValueError(f"refusing an unsafe output path: {out}")
    fd, tmp = tempfile.mkstemp(prefix=".hnx-software-", dir=out.parent)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        if owner:
            shutil.chown(tmp, user=owner)  # mkstemp made it 0600: only its owner reads it
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--compose-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument(
        "--owner", default=None, help="user that owns the file and reads it (mode 0600)"
    )
    ap.add_argument("--agent", action="append", required=True, help="a SIEM agent's name")
    ap.add_argument(
        "--product",
        action="append",
        default=[],
        help="shell-style pattern (case-sensitive, whole name) of a program to write, and of a browser whose extensions are written; none: neither",
    )
    args = ap.parse_args(argv)
    try:
        data = read_manager(args.compose_file, args.agent)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # the old file stays: its read timestamp tells a reader how old it is
        said = str(getattr(exc, "stderr", "") or "").strip().splitlines()
        why = f"{type(exc).__name__} {clean(said[-1]) if said else ''}".strip()
        print(f"cannot read the manager's inventory: {why}", file=sys.stderr)
        return 1
    text, missing, counts = render(args.agent, data, time.time(), args.product)
    try:
        write_atomic(Path(args.out), text, args.owner)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(
        f"software={counts['software']} extensions={counts['extensions']} "
        f"left_out={counts['left_out']} agents={len(args.agent)}"
    )
    if missing:
        print(f"{len(missing)} named agent(s) have no inventory", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
