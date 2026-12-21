# SPDX-License-Identifier: Apache-2.0
"""The broker handler behind ``checks.run`` and ``checks.probe``: runs one allowlisted, read-only check.

An agent asks the broker to run one of the lab's ``bin/checks`` scripts (a site's own scripts that
read one thing and change nothing).  The agent never writes a command line: it names a ``check`` and
gives ``args``, a typed object, and this module builds the argument list.  Two layers judge the
request:

1. the broker validates ``params`` against the handler document's ``params_schema``, which is
   generated from :data:`CHECKS` (one ``oneOf`` branch per check, every argument a pattern, an enum
   or a bounded number; nothing is free text; no shell metacharacter, no leading ``-``);
2. this module then checks every value that names something of the site (a host, a URL, a
   repository, a resolver, a DNS suffix, a switch) against the site's allowlist file, which the
   site owns (``HNX_CHECKS_ALLOWLIST``, default ``/etc/hnx-checks/allowlist.yml``).

The script runs with an argument list, never a shell, with ``--json`` when it has one, a small
fixed environment and a timeout.  The answer is one JSON document: ``check``, ``status`` (``ok``,
``problem``, ``not-measured``, ``usage-error``, ``error``, or ``refused`` when the allowlist said
no), ``exit``, ``result`` (the script's own JSON), ``stderr`` and ``truncated``.  An ``ok`` is only given for a
measurement: exit 0 with no readable JSON, or a result cut to fit, is ``not-measured``; a missing script
or a Python traceback is ``error``.  A script's exit 3
("could not measure") is ``not-measured``: a verdict about the check, never about the system.  The
handler itself exits 0 for every one of these so the caller receives the document; it exits 1 only
when it cannot work at all (no allowlist, an action it does not serve).

A check runs either here (the allowlist's local runner list) or on a seat over SSH (``runners.seat``): a seat
reaches the hypervisors, the broker host does not.  The seat is reached with a key whose login
runs a forced command, and the request travels as JSON on that command's stdin, so no remote shell
ever sees an argument.  Adding a check: add a :class:`Check` here (every argument typed, a risk
score), regenerate the handler documents (``python -m homelabnext.checks_run --write-docs DIR``),
list the check under a runner in the site's allowlist, and have the operator merge the score
(docs/broker.md, "Read-only checks").
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: the cap on the document this handler prints (the handler document's max_output_bytes is 64 KiB)
OUTPUT_CAP = 60_000
STDERR_CAP = 2_000
DEFAULT_ALLOWLIST = "/etc/hnx-checks/allowlist.yml"

#: the broker action -> the class of checks it serves
ACTIONS = {"checks.run": "run", "checks.probe": "probe"}

# --- argument shapes --------------------------------------------------------------------------
HOST = r"^[a-z0-9][a-z0-9.-]{0,62}$(?!\n)"
WORD = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$(?!\n)"
UNIT = r"^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,99}$(?!\n)"
LITERAL = r"^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,79}$(?!\n)"
CHECKNAME = r"^[A-Za-z0-9][A-Za-z0-9 ._()/:-]{0,99}$(?!\n)"
URL = r"^https?://[A-Za-z0-9][A-Za-z0-9._-]{0,100}(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]{0,200})?$(?!\n)"
REPO = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$(?!\n)"
DNSNAME = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$(?!\n)"
ADDR = r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,60}$(?!\n)"
LOGICAL = r"^[A-Za-z0-9][A-Za-z0-9._\[\]-]{0,59}=[A-Za-z0-9._-]{0,60}$(?!\n)"


def _s(pattern: str, **extra: Any) -> dict[str, Any]:
    return {"type": "string", "pattern": pattern, **extra}


def _i(lo: int, hi: int) -> dict[str, Any]:
    return {"type": "integer", "minimum": lo, "maximum": hi}


def _arr(item: dict[str, Any], hi: int, lo: int = 1) -> dict[str, Any]:
    return {"type": "array", "items": item, "minItems": lo, "maxItems": hi, "uniqueItems": True}


@dataclass(frozen=True)
class Arg:
    """One argument: its schema, how it reaches the script, and which allowlist set bounds it."""

    name: str
    schema: dict[str, Any]
    #: None: positional; else the option (``--since``)
    flag: str | None = None
    #: the allowlist key a value must belong to (see _members), or None for no membership test
    member: str | None = None
    required: bool = False
    #: a boolean option: the flag alone when true
    switch: bool = False
    #: a list written after one flag (``--expect a b``) instead of repeated or positional
    after_flag: bool = False
    #: a list joined with commas into one option value (``--hosts a,b``)
    joined: bool = False


@dataclass(frozen=True)
class Check:
    name: str
    risk: tuple[
        int, int, int, int
    ]  # reversibility, blast radius, sensitivity, reach (ADR-0054 order)
    klass: str  # "run" or "probe"
    args: tuple[Arg, ...]
    why: str
    json_flag: bool = True
    #: sets of argument names of which exactly one must be present
    exactly_one: tuple[tuple[str, ...], ...] = ()

    def script(self, allow: Mapping[str, Any] | None = None) -> str:
        """The script's file name: the site's ``scripts`` map when it renames one, else ``<name>.py``."""
        return str(((allow or {}).get("scripts") or {}).get(self.name, self.name + ".py"))


_HOSTS = Arg("hosts", _arr(_s(HOST), 8), member="host", required=True)

CHECKS: dict[str, Check] = {
    c.name: c
    for c in (
        Check(
            "pr-state",
            (0, 0, 0, 0),
            "run",
            (
                Arg("prs", _arr(_i(1, 999999), 5), required=True),
                Arg("repo", _s(REPO), flag="--repo", member="repo"),
                Arg("require_green", {"type": "boolean"}, flag="--require-green", switch=True),
            ),
            "state and check results of pull requests",
        ),
        Check(
            "ci-failed-log",
            (0, 0, 1, 0),
            "run",
            (
                Arg("pr", _i(1, 999999), flag="--pr"),
                Arg("run", _i(1, 99999999999), flag="--run"),
                Arg("job", _i(1, 99999999999), flag="--job"),
                Arg("repo", _s(REPO), flag="--repo", member="repo"),
                Arg("check", _s(CHECKNAME), flag="--check"),
                Arg("lines", _i(1, 200), flag="--lines"),
                Arg("grep", _s(LITERAL), flag="--grep"),
            ),
            "the failed part of a CI log (log text can name hosts)",
            exactly_one=(("pr", "run", "job"),),
        ),
        Check(
            "unit-state",
            (0, 0, 1, 0),
            "run",
            (
                Arg("host", _s(HOST), member="host", required=True),
                Arg("units", _arr(_s(UNIT), 10), required=True),
                Arg("since", _s(r"^[0-9]{1,3}[smhd]$(?!\n)"), flag="--since"),
                Arg("lines", _i(0, 20), flag="--lines"),
                Arg("user", {"type": "boolean"}, flag="--user", switch=True),
                Arg("expect", {"enum": ["active", "inactive"]}, flag="--expect"),
            ),
            "systemd unit state and its warning lines",
        ),
        Check(
            "gpu-state",
            (0, 0, 0, 0),
            "run",
            (
                _HOSTS,
                Arg("expect", _i(0, 16), flag="--expect"),
                Arg("max_temp", _i(30, 120), flag="--max-temp"),
                Arg("apps", {"type": "boolean"}, flag="--apps", switch=True),
            ),
            "GPU count, temperature and compute processes",
        ),
        Check(
            "register-grep",
            (0, 0, 1, 0),
            "run",
            (
                Arg("patterns", _arr(_s(LITERAL), 5)),
                Arg("id", _s(r"^[A-Z]{1,4}-[0-9]{1,4}(\.[0-9]{1,2})?$(?!\n)"), flag="--id"),
                Arg(
                    "register",
                    {"enum": ["lessons", "runbooks", "kanban", "invariants", "all"]},
                    flag="--register",
                ),
                Arg("max", _i(1, 50), flag="--max"),
            ),
            "the lab's registers (private lab notes, never secrets)",
            json_flag=False,
            exactly_one=(("patterns", "id"),),
        ),
        Check(
            "docker-state",
            (0, 0, 1, 0),
            "run",
            (
                Arg("host", _s(HOST), member="host", required=True),
                Arg("name", _s(LITERAL), flag="--name"),
                Arg("logs", _s(WORD), flag="--logs"),
                Arg("tail", _i(1, 200), flag="--tail"),
                Arg("grep", _s(LITERAL), flag="--grep"),
                Arg("expect", _arr(_s(WORD), 20), flag="--expect", after_flag=True),
            ),
            "containers on a host, optionally one log tail",
        ),
        Check(
            "host-health",
            (0, 0, 0, 0),
            "run",
            (
                _HOSTS,
                Arg("max_disk_pct", _i(50, 99), flag="--max-disk-pct"),
                Arg("max_inode_pct", _i(50, 99), flag="--max-inode-pct"),
            ),
            "disk, inodes, load, memory of hosts",
        ),
        Check(
            "pve-vm",
            (0, 0, 2, 0),
            "run",
            (
                Arg(
                    "hosts",
                    _arr(_s(HOST), 4),
                    flag="--hosts",
                    member="pve_host",
                    required=True,
                    joined=True,
                ),
                Arg("vmids", _arr(_i(100, 999999999), 10, lo=0)),
                Arg("lxc", {"type": "boolean"}, flag="--lxc", switch=True),
                Arg("fw", {"type": "boolean"}, flag="--fw", switch=True),
            ),
            "VM and container lists and configs; the firewall file of one VM (firewall rules)",
        ),
        Check(
            "http-health",
            (0, 0, 0, 0),
            "run",
            (
                Arg("urls", _arr(_s(URL), 8), member="url", required=True),
                Arg("status", _i(100, 599), flag="--status"),
                Arg("contains", _s(LITERAL), flag="--contains"),
                Arg("json_eq", _s(LOGICAL), flag="--json-eq"),
            ),
            "GET of allowlisted internal health URLs; never a token, never --insecure",
        ),
        Check(
            "deploy-lock-status",
            (0, 0, 0, 0),
            "run",
            (
                Arg("resources", _arr(_s(WORD), 10, lo=0)),
                Arg("max_minutes", _i(1, 60), flag="--max-minutes"),
            ),
            "who holds the deploy lock (reads the deploy seat's lock files)",
        ),
        Check(
            "dns-lookup",
            (0, 0, 0, 0),
            "run",
            (
                Arg("name", _s(DNSNAME), member="dns_name", required=True),
                Arg(
                    "type",
                    {"enum": ["A", "AAAA", "PTR", "CNAME", "TXT", "MX", "SRV", "NS"]},
                    flag="--type",
                ),
                Arg("expect", _s(WORD), flag="--expect"),
                Arg(
                    "server", _arr(_s(ADDR), 4), flag="--server", member="resolver", after_flag=True
                ),
            ),
            "a DNS answer from the lab resolvers, for names under the site's suffixes",
        ),
        Check(
            "storage-state",
            (0, 0, 1, 0),
            "run",
            (
                Arg("host", _s(HOST), member="pve_host", required=True),
                Arg("pool", _s(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$(?!\n)"), flag="--pool"),
                Arg("max_pct", _i(50, 99), flag="--max-pct"),
            ),
            "ZFS pools and storage use on a hypervisor",
        ),
        Check(
            "agent-state",
            (0, 0, 1, 0),
            "run",
            (
                _HOSTS,
                Arg("max_age", _i(30, 3600), flag="--max-age"),
            ),
            "security agent connection state and keep-alive age",
        ),
        Check(
            "hostkey-check",
            (0, 0, 0, 0),
            "run",
            (
                _HOSTS,
                Arg("port", _i(1, 65535), flag="--port"),
            ),
            "scanned SSH host keys against the site's known_hosts",
        ),
        Check(
            "client-table",
            (0, 0, 2, 0),
            "run",
            (
                Arg("query", _s(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$(?!\n)"), required=True),
                Arg("limit", _i(1, 50), flag="--limit"),
            ),
            "the network controller's client table (who is on the network)",
        ),
        Check(
            "switch-port",
            (0, 0, 2, 0),
            "run",
            (
                Arg(
                    "switch",
                    _s(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$(?!\n)"),
                    member="switch",
                    required=True,
                ),
                Arg("port_idx", _i(1, 96), required=True),
                Arg(
                    "expect_native",
                    _s(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$(?!\n)"),
                    flag="--expect-native",
                ),
                Arg(
                    "expect_tagged",
                    _s(r"^[A-Za-z0-9][A-Za-z0-9 ._,-]{0,63}$(?!\n)"),
                    flag="--expect-tagged",
                ),
            ),
            "a switch port's VLAN configuration",
        ),
        Check(
            "port-probe",
            (1, 1, 0, 0),
            "probe",
            (
                Arg("from_host", _s(HOST), member="host", required=True),
                Arg("target", _s(ADDR), member="target", required=True),
                Arg("port", _i(1, 65535)),
                Arg("proto", {"enum": ["tcp", "icmp"]}, flag="--proto"),
            ),
            "one TCP connect or ping from a host to a target (the only check that sends traffic)",
        ),
    )
}


def action_risk(action: str) -> dict[str, int]:
    """The risk block an action declares: the worst of each attribute over its checks."""
    klass = ACTIONS[action]
    rows = [c.risk for c in CHECKS.values() if c.klass == klass]
    r, b, s, x = (max(col) for col in zip(*rows, strict=True))
    return {"reversibility": r, "blast_radius": b, "sensitivity": s, "reach": x}


# --- the handler document's params_schema -----------------------------------------------------
def _args_schema(c: Check) -> dict[str, Any]:
    props = {a.name: a.schema for a in c.args}
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": props,
        "required": [a.name for a in c.args if a.required],
    }
    if c.exactly_one:
        schema["allOf"] = [{"oneOf": [{"required": [n]} for n in group]} for group in c.exactly_one]
    return schema


def params_schema(action: str) -> dict[str, Any]:
    klass = ACTIONS[action]
    mine = [c for c in CHECKS.values() if c.klass == klass]
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "check": {
                "enum": [c.name for c in mine],
                "description": "the allowlisted check to run",
            },
            "args": {"type": "object", "description": "the check's typed arguments (see oneOf)"},
        },
        "required": ["check", "args"],
        "oneOf": [
            {
                "properties": {"check": {"const": c.name}, "args": _args_schema(c)},
                "required": ["check", "args"],
            }
            for c in mine
        ],
    }


def handler_doc(action: str, digest: str) -> dict[str, Any]:
    klass = ACTIONS[action]
    names = ", ".join(c.name for c in CHECKS.values() if c.klass == klass)
    return {
        "action": action,
        "audit": True,
        "description": (
            f"Run one allowlisted read-only check of the site's bin/checks ({names}) with typed "
            "arguments and return its JSON, at most 64 KiB; exit 3 (could not measure) is status "
            "not-measured. Values naming hosts, URLs, repositories or resolvers must also be in the "
            "site's allowlist. "
            + (
                "Sends one connection attempt or ping; changes nothing."
                if klass == "probe"
                else "Changes nothing."
            )
        ),
        "handler": "handlers/checks-run.sh",
        "handler_digest": digest,
        "idempotent": True,
        "max_output_bytes": 65536,
        "params_schema": params_schema(action),
        "requires_approval": False,
        "secrets": [],
        "tier": "read",
        "timeout_s": 120,
    }


# --- the second layer: the site's allowlist ---------------------------------------------------
def load_allowlist(path: str | Path) -> dict[str, Any]:
    from homelabnext._yaml import safe_load

    data = safe_load(Path(path).read_text("utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("the allowlist must be a mapping with version: 1")
    runners = data.get("runners") or {}
    seat = runners.get("seat") or {} if isinstance(runners, dict) else None
    if (
        not isinstance(runners, dict)
        or not isinstance(seat, dict)
        or not isinstance(runners.get("local") or [], list)
    ):
        raise ValueError("runners must be a mapping with a local list and a seat mapping")
    if (seat.get("checks") or []) and not (isinstance(seat.get("target"), str) and seat["target"]):
        raise ValueError("runners.seat.target is required when seat checks are listed")
    if isinstance(seat.get("target"), str) and seat["target"].startswith("-"):
        raise ValueError("runners.seat.target must not start with a dash")
    for key in ("fixed", "scripts", "env_pass"):
        if not isinstance(data.get(key) or {}, dict):
            raise ValueError(f"{key} must be a mapping")
    return data


def _members(kind: str, allow: Mapping[str, Any]) -> set[str] | None:
    """The values a membership kind admits; None for dns_name (a suffix test, not a set)."""

    def s(key: str) -> set[str]:
        return {str(v) for v in allow.get(key) or []}

    if kind == "host":
        return (s("hosts") | s("pve_hosts")) - {"local"}
    if kind == "pve_host":
        return s("pve_hosts") - {"local"}
    if kind == "target":
        return (s("hosts") | s("pve_hosts") | s("targets")) - {"local"}
    if kind == "url":
        return s("urls")
    if kind == "repo":
        return s("repos")
    if kind == "resolver":
        return s("resolvers")
    if kind == "switch":
        return s("switches")
    if kind == "dns_name":
        return None
    raise KeyError(kind)


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else [value]


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _scalar_problems(a: Arg, v: Any) -> list[str]:
    """The second layer on one value, whatever the first layer did: its type, range and pattern, no control
    character, and nothing that starts with ``-`` unless it travels as ``--flag=value``."""
    sch = a.schema.get("items", a.schema)
    kind = sch.get("type")
    if "enum" in sch:
        return [] if v in sch["enum"] and type(v) is str else [f"{a.name}: not an allowed value"]
    if kind == "boolean":
        return [] if type(v) is bool else [f"{a.name}: must be true or false"]
    if kind == "integer":
        if type(v) is not int:  # a float (1.0) or a bool is not an integer here
            return [f"{a.name}: must be an integer"]
        if not sch["minimum"] <= v <= sch["maximum"]:
            return [f"{a.name}: out of range"]
        return []
    if kind == "string":
        if type(v) is not str or _CONTROL.search(v) or not re.search(sch["pattern"], v):
            return [f"{a.name}: not an allowed value"]
        if v.startswith("-") and (a.flag is None or a.after_flag):
            return [f"{a.name}: must not start with a dash"]
        return []
    return [f"{a.name}: unsupported type"]  # pragma: no cover


def judge(check: Check, args: Mapping[str, Any], allow: Mapping[str, Any]) -> list[str]:
    """Why the allowlist (or the second layer) refuses these arguments; empty when it admits them."""
    problems: list[str] = []
    for a in check.args:
        if a.name not in args:
            continue
        v = args[a.name]
        listy = a.schema.get("type") == "array"
        if listy != isinstance(v, list):
            problems.append(f"{a.name}: wrong shape")
            continue
        if listy and not a.schema["minItems"] <= len(v) <= a.schema["maxItems"]:
            problems.append(f"{a.name}: wrong number of items")
            continue
        for item in _values(v):
            problems += _scalar_problems(a, item)
    if problems:
        return problems
    for a in check.args:
        if a.name not in args or a.member is None:
            continue
        for v in _values(args[a.name]):
            if a.member == "dns_name":
                suffixes = [str(x).lower() for x in allow.get("dns_suffixes") or []]
                name = str(v).lower().rstrip(".")
                if not any(name == x or name.endswith("." + x) for x in suffixes):
                    problems.append(f"{a.name}: {v} is not under an allowlisted DNS suffix")
            elif str(v) not in (_members(a.member, allow) or set()):
                problems.append(f"{a.name}: {v} is not in the allowlist")
    for group in check.exactly_one:
        present = [n for n in group if n in args]
        if len(present) != 1:
            problems.append("give exactly one of " + ", ".join(group))
    for a in check.args:
        if a.required and a.name not in args:
            problems.append(f"{a.name}: required")
    unknown = set(args) - {a.name for a in check.args}
    if unknown:
        problems.append("unknown arguments: " + ", ".join(sorted(unknown)))
    return problems


def build_argv(
    check: Check, args: Mapping[str, Any], fixed: tuple[str, ...] | list[str] = ()
) -> list[str]:
    """The script's arguments (after the script path): positionals, scalar options, the site's fixed
    arguments, then the list options that swallow what follows them (``--expect a b``)."""
    out: list[str] = []
    for a in check.args:
        if a.flag is None and a.name in args:
            out += [str(v) for v in _values(args[a.name])]
    if check.json_flag:
        out.append("--json")
    tail: list[str] = []
    for a in check.args:
        if a.flag is None or a.name not in args:
            continue
        v = args[a.name]
        if a.switch:
            if v is True:
                out.append(a.flag)
        elif a.joined:
            out.append(f"{a.flag}={','.join(str(x) for x in v)}")
        elif a.after_flag:
            tail += [a.flag, *[str(x) for x in v]]
        else:
            out.append(f"{a.flag}={v}")
    return out + [str(x) for x in fixed] + tail


# --- running ----------------------------------------------------------------------------------
Runner = Callable[[list[str], Mapping[str, str], float, str | None], tuple[int, str, str]]


#: the most bytes read from one stream of a script: a larger output is cut off by killing the script
READ_LIMIT = 4_000_000


def _default_runner(
    argv: list[str], env: Mapping[str, str], timeout: float, stdin: str | None
) -> tuple[int, str, str]:
    """Run ``argv`` (never a shell), read at most READ_LIMIT bytes of each stream, decode with replacement."""
    import threading

    def decode(b: bytes) -> str:
        return b.decode("utf-8", errors="replace")

    try:
        p = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
        )
    except FileNotFoundError:
        return 3, "", f"{argv[0]}: not found"
    except (OSError, UnicodeError) as e:
        return 3, "", f"could not start: {type(e).__name__}: {e}"
    bufs: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    over = threading.Event()

    def pump(stream: Any, key: str) -> None:
        while chunk := stream.read(65536):
            room = READ_LIMIT - len(bufs[key])
            bufs[key] += chunk[: max(room, 0)]
            if len(chunk) > room:
                over.set()
                p.kill()
                return

    threads = [
        threading.Thread(target=pump, args=(p.stdout, "out"), daemon=True),
        threading.Thread(target=pump, args=(p.stderr, "err"), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        if stdin is not None and p.stdin is not None:
            try:
                p.stdin.write(stdin.encode("utf-8"))
                p.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        rc = p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        for t in threads:
            t.join(2)
        tail = (
            decode(bytes(bufs["err"]))[-300:].strip() or decode(bytes(bufs["out"]))[-300:].strip()
        )
        return 3, "", f"timed out after {timeout:g}s" + (f"; last output: {tail}" if tail else "")
    for t in threads:
        t.join(5)
    out, err = decode(bytes(bufs["out"])), decode(bytes(bufs["err"]))
    if over.is_set():
        return 3, "", f"output over {READ_LIMIT} bytes, script stopped; " + err[-300:].strip()
    return rc, out, err


STATUS = {0: "ok", 1: "problem", 2: "usage-error", 3: "not-measured"}


def _clip(text: str, n: int) -> str:
    """Keep the tail: the end of an error is the part that says what went wrong."""
    return text if len(text) <= n else "..." + text[-n:]


def _document(check: str, rc: int, out: str, err: str, as_json: bool) -> dict[str, Any]:
    status = STATUS.get(rc, "error")
    stderr = err.strip()
    doc: dict[str, Any] = {
        "check": check,
        "status": status,
        "exit": rc,
        "result": None,
        "stderr": _clip(stderr, STDERR_CAP),
        "stderr_truncated": len(stderr) > STDERR_CAP,
        "truncated": False,
    }
    if rc == 1 and "Traceback (most recent call last)" in err:
        doc["status"] = "error"  # a crash is not a finding
        doc["note"] = "the script crashed (a Python traceback is in stderr)"
    body = out.strip()
    parsed: Any = None
    parsed_ok = False
    if as_json and body:
        with contextlib.suppress(ValueError):
            parsed, parsed_ok = json.loads(body), True
    if as_json and rc == 0 and not (parsed_ok and parsed is not None):
        doc["status"] = "not-measured"  # exit 0 with nothing readable is not a measurement
        doc["parse_error"] = True
        doc["note"] = (
            "the script printed no JSON" if not body else "the script's output is not JSON"
        )
        if body:
            doc["result"] = {"text": body}
    elif parsed_ok and parsed is not None:
        doc["result"] = parsed
    elif body:
        doc["result"] = {"text": body}
    if len(json.dumps(doc)) > OUTPUT_CAP:
        room = max(OUTPUT_CAP - len(json.dumps({**doc, "result": None})) - 200, 0)
        doc["result"] = {"text": _clip(body, room)} if room else None
        doc["truncated"] = True
        while len(json.dumps(doc)) > OUTPUT_CAP and doc["result"]:
            doc["result"]["text"] = doc["result"]["text"][: len(doc["result"]["text"]) // 2]
        if rc == 0 and doc["status"] == "ok":
            doc["status"] = "not-measured"  # a cut result cannot back an ok
            doc["note"] = "the result was cut to fit the answer limit"
    return doc


def run_check(
    action: str,
    params: Mapping[str, Any],
    allow: Mapping[str, Any],
    *,
    runner: Runner = _default_runner,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    klass = ACTIONS[action]
    name = params.get("check")
    args = params.get("args")
    check = CHECKS.get(name) if isinstance(name, str) else None
    if check is None or check.klass != klass or not isinstance(args, dict):
        return {
            "check": name,
            "status": "refused",
            "problems": [f"{name!r} is not served by {action}"],
        }
    runners = allow.get("runners") or {}
    local = {str(x) for x in runners.get("local") or []}
    seat = runners.get("seat") or {}
    seat_checks = {str(x) for x in seat.get("checks") or []}
    if name not in local and name not in seat_checks:
        return {
            "check": name,
            "status": "refused",
            "problems": ["the allowlist gives this check no runner"],
        }
    problems = judge(check, args, allow)
    if problems:
        return {"check": name, "status": "refused", "problems": problems}
    env_in = dict(base_env if base_env is not None else os.environ)
    argv = build_argv(check, args, (allow.get("fixed") or {}).get(name, []))
    timeout = 90.0
    if name in local:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": env_in.get("LANG", "C.UTF-8"),
            "HOME": env_in.get("HOME", "/nonexistent"),
            "TMPDIR": env_in.get("TMPDIR", "/tmp"),
        }
        passed = (allow.get("env_pass") or {}).get(name) or []
        env.update(
            {
                k: env_in[k]
                for k in map(str, passed)
                if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", k) and k in env_in
            }
        )
        script = str(
            Path(str(allow.get("checks_dir", "/opt/hnx-checks/bin/checks"))) / check.script(allow)
        )
        if not Path(script).is_file():
            return {
                "check": name,
                "status": "error",
                "exit": None,
                "result": None,
                "stderr": f"script not found: {check.script(allow)}",
                "stderr_truncated": False,
                "truncated": False,
            }
        rc, out, err = runner([sys.executable or "python3", script, *argv], env, timeout, None)
    else:
        known = str(seat.get("known_hosts", "/etc/hnx-checks/seat_known_hosts"))
        ssh = [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={known}",
            "-i",
            str(seat.get("identity", "/etc/hnx-checks/seat_key")),
            "--",
            str(seat["target"]),
        ]
        env = {"PATH": "/usr/bin:/bin", "HOME": env_in.get("HOME", "/nonexistent")}
        rc, out, err = runner(ssh, env, timeout + 10, json.dumps({"check": name, "argv": argv}))
        if rc == 255:
            last = err.strip().splitlines()[-1:] or ["connection failed"]
            rc, err = 3, "seat unreachable: " + last[0]
        elif rc == 64:  # the seat's forced command (or the target's) refused the request
            return {
                "check": name,
                "status": "refused",
                "exit": 64,
                "problems": [
                    "the seat refused the request: "
                    + (_clip(err.strip(), 300) or "no reason given")
                ],
            }
    return _document(name, rc, out, err, check.json_flag)


def main(
    argv: list[str] | None = None,
    *,
    stdin: Any = None,
    stdout: Any = None,
    env: Mapping[str, str] | None = None,
    runner: Runner = _default_runner,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    environ = os.environ if env is None else env
    if args[:1] == ["--write-docs"]:
        return write_docs(Path(args[1]))
    out = stdout or sys.stdout
    action = environ.get("HNX_BROKER_ACTION", "")
    if action not in ACTIONS:
        print(f"checks-run: this handler does not serve {action!r}", file=sys.stderr)
        return 1
    try:
        params = json.load(stdin or sys.stdin)
        allow = load_allowlist(environ.get("HNX_CHECKS_ALLOWLIST", DEFAULT_ALLOWLIST))
        if not isinstance(params, dict):
            raise ValueError("the params must be a JSON object")
        doc = run_check(action, params, allow, runner=runner, base_env=environ)
    except Exception as e:
        print(f"checks-run: {type(e).__name__}: {e}", file=sys.stderr)
        json.dump(
            {
                "check": None,
                "status": "error",
                "exit": None,
                "result": None,
                "stderr": f"the handler could not work: {type(e).__name__}: {str(e)[:300]}",
                "stderr_truncated": False,
                "truncated": False,
            },
            out,
        )
        out.write("\n")
        return 1
    json.dump(doc, out)
    out.write("\n")
    return 0


def write_docs(directory: Path) -> int:
    """Regenerate the two handler documents next to checks-run.sh (digest from the program's bytes)."""
    import hashlib

    digest = "sha256:" + hashlib.sha256((directory / "checks-run.sh").read_bytes()).hexdigest()
    for action, fname in (
        ("checks.run", "checks-run.handler.json"),
        ("checks.probe", "checks-probe.handler.json"),
    ):
        (directory / fname).write_text(
            json.dumps(handler_doc(action, digest), indent=2, sort_keys=True) + "\n", "utf-8"
        )
    return 0


__all__ = [
    "ACTIONS",
    "CHECKS",
    "Arg",
    "Check",
    "action_risk",
    "build_argv",
    "handler_doc",
    "judge",
    "main",
    "params_schema",
    "run_check",
    "write_docs",
]

if __name__ == "__main__":
    sys.exit(main())
