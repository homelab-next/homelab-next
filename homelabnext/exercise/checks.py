# SPDX-License-Identifier: Apache-2.0
"""Detection checks: one harmless technique on one listed test guest, then did the SIEM alert?

The catalogue (:data:`CHECKS`) is closed: the commands are here, not in a settings file, and each
one removes what it made.  The site's checks file says only *where* (``targets``, empty by
default; for the listed-name lookup also which name, resolver and sensor) and *which engine rules*
it claims for each check (``expect``; an empty list claims none, so the check must come out
``missed``: the negative control).  The listed-name lookup may have several entries, each with its
own id, name and claim; one run asks for one of them.  An entry's rule ``level`` is what the site
states (nothing here reads the rules): above ``max_level`` a run needs ``allow_high_level``.

This is not the chain guard of :mod:`.guard`: a chain runs abilities that a file names, so it
needs an isolated range guest; a check can only be one of the entries below.  It still refuses
(:func:`assert_listed`) a target that is not on the list, not a live guest record with that
address, without a test tag, or with any protected tag.

Every run is marked: the file name or DNS name it uses is ``hnx-validation-<run id>``, so the
alert shows that it is a test.  The refused sign-in cannot carry a name, so it is marked by a
loopback source address made from the run id (:func:`token`).  Nothing is suppressed; the rules see the same event.  Scoring is
:func:`~.score.score` over the alerts read from the SIEM manager's alert file.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import shlex
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader
from homelabnext.state import atomic_write_text

from . import guard
from .record import RunRecord, StepRecord, write_record
from .score import Finding, Findings, Telemetry, score

__all__ = [
    "CHECKS",
    "SCHEMA",
    "TEST_TAGS",
    "CheckError",
    "ChecksFile",
    "assert_listed",
    "load_checks",
    "report",
    "run_check",
]  # fmt: skip

SCHEMA = "hnx-detection-checks/v1"
#: a listed guest must also carry one of these, so a production guest cannot be listed by mistake
TEST_TAGS = frozenset({"staging", guard.LAB_TAG})
WINDOW_MINUTES = 60
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_SSH = re.compile(r"[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.-]*\Z")
_PATH = re.compile(r"/[A-Za-z0-9_./-]+\Z")
#: a read that never gets past the window's end is given up this long after it
_GIVE_UP = timedelta(minutes=15)
#: the account name the refused sign-in asks for: one that attack tooling tries, and that must not exist
SSH_USER = "claude"
#: a rule with an hourly alert threshold would read a second run as a miss
QUIET = {"dns-listed-name": timedelta(hours=1)}
#: the check that asks for a name of the site's ``listed_dns``
LISTED = "dns-listed-name"
_DOMAIN = re.compile(r"(?=.{4,190}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
#: the job's clock against the manager's: the marker is unique, so an earlier start admits nothing else
_SKEW = timedelta(seconds=60)


class CheckError(Exception):
    """The run is refused, or could not be set up.  Nothing was executed."""


@dataclass(frozen=True)
class Check:
    technique: str
    tactic: str
    path: str  # the file it creates and removes ("" for none); ``{m}`` is the marker
    dirs: tuple[str, ...] = ()  # folders made for that file and removed, outermost first
    sudo: bool = True  # False: run as the SSH login user, without sudo


CHECKS: dict[str, Check] = {
    "cron-file": Check("T1053.003", "persistence", "/etc/cron.d/{m}"),
    "systemd-unit": Check("T1543.002", "persistence", "/etc/systemd/system/{m}.service"),
    "profile-script": Check("T1546.004", "persistence", "/etc/profile.d/{m}.sh"),
    "dns-reserved": Check("T1071.004", "command-and-control", ""),
    "user-shell-start": Check("T1546.004", "persistence", "/home/{m}/.profile", ("/home/{m}",)),
    "authorized-key": Check(
        "T1098.004",
        "persistence",
        "/home/{m}/.ssh/authorized_keys",
        ("/home/{m}", "/home/{m}/.ssh"),
    ),
    "service-env-file": Check("T1574.006", "persistence", "/etc/default/{m}"),
    "udev-rule": Check("T1546.017", "persistence", "/etc/udev/rules.d/{m}.rules"),
    "kernel-module-list": Check("T1547.006", "persistence", "/etc/modules-load.d/{m}.conf"),
    "ssh-refused": Check("T1110.001", "credential-access", ""),
    "dns-listed-name": Check("T1071.004", "command-and-control", ""),
    "inline-python": Check("T1059.006", "execution", "", sudo=False),
    "download-to-shell": Check("T1059.004", "execution", "", sudo=False),
    "interactive-shell": Check("T1059.004", "execution", "", sudo=False),
    "decoded-to-shell": Check("T1140", "defense-evasion", "", sudo=False),
    "staged-binary": Check("T1105", "command-and-control", "/dev/shm/{m}", sudo=False),
    "shadow-read": Check("T1003.008", "credential-access", "", sudo=False),
    "log-removed": Check("T1070.002", "defense-evasion", "/var/log/{m}.log"),
}


@dataclass(frozen=True)
class ListedDns:
    name: str  # a name one of the site's DNS rules lists
    resolver: str  # the site's own resolver, by private IPv4 address
    sensor: str  # the SIEM agent that sees the question, so whose alerts count
    id: str = ""  # tells the entries of a list apart; "" for the single mapping
    expect: tuple[str, ...] | None = None  # the entry's claim; None: ``expect[LISTED]``
    level: int | None = None  # the claimed rule's level, as the site states it
    max_level: int | None = None  # the entry's limit, else the file's
    single_results: bool = False  # its results go on under the single mapping's key, without id

    @property
    def key(self) -> str:
        """The entry part of a result's key."""
        return "" if self.single_results else self.id


def ssh_source(marker: str) -> str:
    """The loopback address the refused sign-in comes from: it is what tells one run from another."""
    h = hashlib.sha256(marker.encode()).digest()
    return f"127.{1 + h[0] % 254}.{h[1]}.{1 + h[2] % 254}"


def token(name: str, marker: str) -> str:
    """The text an alert must hold to be this run's."""
    return f"from {ssh_source(marker)} port " if name == "ssh-refused" else marker


#: one question, flags zero: "recursion desired" is off, so the resolver answers from what it holds
_LOOKUP = r"""python3 - <<'PY'
import os, socket, struct
name, server, port = {name!r}, {server!r}, 53
labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
query = os.urandom(2) + struct.pack(">5H", 0, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.connect((server, port))
    s.send(query)
    reply = s.recv(512)
print(f"rcode={{reply[3] & 15}} answers={{int.from_bytes(reply[6:8], 'big')}}")
PY
"""


def _ssh_refused(marker: str) -> str:
    """One sign-in with no key and no password, from the target to itself.  It fails unless sshd
    said no, so an sshd that was never reached is not read as a miss."""
    options = (
        "BatchMode=yes",
        "PreferredAuthentications=none",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null",
        "ConnectTimeout=10",
    )
    flags = " ".join(f"-o {o}" for o in options)
    return (
        f"! getent passwd {SSH_USER} >/dev/null || exit 65\n"
        f"out=$(timeout 30 ssh -F /dev/null -b {ssh_source(marker)} {flags} "
        f"-4 {SSH_USER}@localhost true 2>&1) || true\n"
        "case $out in *'Permission denied'*) ;; *) exit 66 ;; esac\n"
    )


def _check_marker(marker: str) -> None:
    if not marker or any(bad in marker for bad in ("/", "\0", "\n", "\r", "..")):
        raise CheckError("marker holds a path separator, traversal or line break")


def _paths(name: str, marker: str) -> tuple[str, list[str]]:
    """The quoted file and, deepest first, the quoted folders of a check that makes a file."""
    _check_marker(marker)
    check = CHECKS[name]
    dirs = [shlex.quote(d.format(m=marker)) for d in reversed(check.dirs)]
    return shlex.quote(check.path.format(m=marker)), dirs


def _command_line(name: str, marker: str) -> str | None:
    """The one-line body of a command check, or None for the older file, DNS and SSH checks."""
    qm = shlex.quote(marker)
    if name == "inline-python":
        prog = shlex.quote(f"print({json.dumps(marker)})")
        return f"command -v python3 >/dev/null || exit 67; python3 -c {prog}\n"
    if name == "download-to-shell":
        cmd = shlex.quote(f"curl -s file:///dev/null | sh # {marker}")
        return f"command -v curl >/dev/null || exit 67; sh -c {cmd}\n"
    if name == "interactive-shell":
        cmd = shlex.quote(f"true # {marker}")
        return f"command -v bash >/dev/null || exit 67; bash -i -c {cmd} 2>/dev/null\n"
    if name == "decoded-to-shell":
        b64 = base64.b64encode(f": {qm}".encode()).decode("ascii")
        cmd = shlex.quote(f"echo {shlex.quote(b64)} | base64 -d | sh # {marker}")
        return f"command -v base64 >/dev/null || exit 67; sh -c {cmd}\n"
    if name == "staged-binary":
        q, _ = _paths(name, marker)
        undo = shlex.quote(f"rm -f -- {q}")
        return (
            f"trap {undo} EXIT; trap 'exit 1' INT TERM HUP; "
            f"cp -- /usr/bin/true {q}; {q}; rm -- {q}; trap - EXIT\n"
        )
    if name == "shadow-read":
        return (
            '[ "$(id -u)" -ne 0 ] || exit 65; command -v grep >/dev/null || exit 67; '
            f"out=$(LC_ALL=C grep -c {qm} /etc/shadow 2>&1) || true; "
            "case $out in *'Permission denied'*) ;; *) exit 66 ;; esac\n"
        )
    if name == "log-removed":
        q, _ = _paths(name, marker)
        undo = shlex.quote(f"rm -f -- {q}")
        note = shlex.quote(f"# hnx detection check {marker}: removes itself")
        return (
            f"trap {undo} EXIT; trap 'exit 1' INT TERM HUP; set -C; "
            f"printf '%s\\n' {note} > {q}; rm -- {q}; trap - EXIT\n"
        )
    return None


def script(name: str, marker: str, host: str, dns: ListedDns | None = None) -> str:
    """The shell text run on the target (as root when ``Check.sudo`` is true, else as the login
    user).  It first checks that it is on ``host``.  Any file or folder it makes is removed on
    exit; a persistence file holds one comment line and is never enabled, loaded or run."""
    _check_marker(marker)
    head = f'set -eu\n[ "$(hostname -s)" = {shlex.quote(host)} ] || exit 64\n'
    if name == "ssh-refused":
        return head + _ssh_refused(marker)
    if name == "dns-listed-name":
        if dns is None:
            raise CheckError("the checks file has no listed_dns")
        return head + _LOOKUP.format(name=f"{marker}.{dns.name}", server=dns.resolver)
    line = _command_line(name, marker)
    if line is not None:
        return head + line
    if name == "dns-reserved":  # .invalid is reserved (RFC 2606): the lookup can only fail
        return head + f"getent hosts {shlex.quote(f'{marker}.invalid')} >/dev/null 2>&1 || true\n"
    q, dirs = _paths(name, marker)
    undo = f"rm -f -- {q}"
    make = ""
    if dirs:
        undo += f"; rmdir -- {' '.join(dirs)} 2>/dev/null || true"
        make = f"mkdir -- {' '.join(reversed(dirs))}\n"
    note = shlex.quote(f"# hnx detection check {marker}: removes itself")
    return head + (
        f"set -C\ntrap {shlex.quote(undo)} EXIT\ntrap 'exit 1' INT TERM HUP\n{make}"
        f"printf '%s\\n' {note} > {q}\nsleep 5\n"
    )


#: how the script and the runner's own removal are started, as root (``Check.sudo``) or as the
#: login user.  The script and paths go in on standard input, never on a command line: ``sudo``
#: logs its command line, and an alert on that log would hold the marker and pass for the technique
RUN = "sudo -n sh -s"
USER_RUN = "sh -s"
CLEANUP = "sudo -n sh -eu -s"
USER_CLEANUP = "sh -eu -s"


def cleanup_script(name: str, marker: str) -> str:
    """The runner's own removal, after the script, and the look that nothing is left."""
    q, dirs = _paths(name, marker)
    if not dirs:
        return f"rm -f -- {q}\ntest ! -e {q}\n"
    return f"rm -f -- {q}\nrmdir -- {' '.join(dirs)} 2>/dev/null || true\ntest ! -e {dirs[-1]}\n"


#: run on the manager: the alerts of one agent appended to the alert file since ``offset``; only
#: ids, times and rule ids leave the host, never the event text
READER = r"""
import json, os, sys
path, inode, offset, agent, marker = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
with open(path, "rb") as f:
    st = os.fstat(f.fileno())
    rotated = offset >= 0 and (st.st_ino != inode or st.st_size < offset)
    pos = st.st_size if offset < 0 else 0 if rotated else offset
    f.seek(pos)
    alerts, last = [], None
    for line in f:
        if not line.endswith(b"\n"):
            break
        pos += len(line)
        last = line
        if agent.encode() not in line:
            continue
        try:
            d = json.loads(line)
            if d["agent"]["name"] != agent:
                continue
            alerts.append({"id": str(d["id"]), "t": d["timestamp"], "rule": str(d["rule"]["id"]),
                           "marker": marker.encode() in line})
        except (ValueError, KeyError, TypeError):
            continue
    try:
        newest = json.loads(last)["timestamp"] if last else None
    except (ValueError, KeyError, TypeError):
        newest = None
print(json.dumps({"inode": st.st_ino, "offset": pos, "rotated": rotated, "newest": newest, "alerts": alerts}))
"""


@dataclass(frozen=True)
class ChecksFile:
    targets: dict[str, str]  # guest name -> address
    expect: dict[str, tuple[str, ...]]  # check -> engine rule ids
    manager: str  # user@host of the SIEM manager
    alerts_file: str
    listed_dns: tuple[ListedDns, ...] = ()


def load_checks(path: str | Path) -> ChecksFile:
    try:
        doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=UniqueKeyStrDateLoader)
        required = {"schema", "targets", "expect", "manager"}
        if set(doc) - {"listed_dns", "max_level"} != required or doc["schema"] != SCHEMA:
            raise CheckError(
                f"checks file: keys are schema ({SCHEMA}), targets, expect, manager "
                "and optionally listed_dns, max_level"
            )
        targets = {str(t["name"]): str(t["address"]) for t in doc["targets"]}
        expect = {str(k): tuple(str(r) for r in v) for k, v in doc["expect"].items()}
        ssh, alerts = str(doc["manager"]["ssh"]), str(doc["manager"]["alerts_file"])
        limit = _level(doc, "max_level")
        dns: tuple[ListedDns, ...] = ()
        if "listed_dns" in doc:
            raw = doc["listed_dns"]
            many = isinstance(raw, list)
            if many and (not raw or LISTED in expect):
                raise CheckError(
                    f"checks file: a listed_dns list is not empty, and its entries hold the "
                    f"claims (no expect.{LISTED})"
                )
            dns = tuple(_entry(d, many, limit) for d in (raw if many else [raw]))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, TypeError, KeyError, AttributeError) as e:
        raise CheckError(f"checks file unreadable: {type(e).__name__}: {e}") from None
    if len(targets) != len(doc["targets"]) or not all(_NAME.match(n) for n in targets):
        raise CheckError("checks file: a target name is repeated or not a host name")
    unknown = sorted(set(expect) - set(CHECKS))
    claims = [*expect.values(), *(d.expect for d in dns if d.expect is not None)]
    if unknown or not all(r.isdigit() for rules in claims for r in rules):
        raise CheckError(f"checks file: expect maps a known check to rule ids; unknown: {unknown}")
    if not _SSH.match(ssh) or not _PATH.match(alerts):
        raise CheckError("checks file: manager.ssh is user@host and alerts_file an absolute path")
    for d in dns:
        _assert_dns(d)
    if len({d.id for d in dns}) != len(dns) or len({d.name for d in dns}) != len(dns):
        raise CheckError("checks file: a listed_dns id or name is repeated")
    if sum(d.single_results for d in dns) > 1:
        raise CheckError("checks file: listed_dns has single_results on one entry at most")
    return ChecksFile(targets, expect, ssh, alerts, dns)


def _level(doc: dict[str, Any], key: str) -> int | None:
    if key not in doc:
        return None
    value = doc[key]
    if type(value) is not int or value < 0:
        raise CheckError(f"checks file: {key} is a whole number, 0 or more")
    return value


def _entry(d: dict[str, Any], many: bool, limit: int | None) -> ListedDns:
    """One ``listed_dns`` mapping.  A misspelt key is refused: it could be the level limit."""
    needed = {"name", "resolver", "sensor"} | ({"id", "expect"} if many else set())
    allowed = needed | {"level", "max_level"} | ({"single_results"} if many else set())
    if not needed <= set(d) <= allowed:
        raise CheckError(
            f"checks file: a listed_dns entry has {', '.join(sorted(needed))} and optionally "
            f"{', '.join(sorted(allowed - needed))}"
        )
    ident, claim, single = "", None, False
    if many:
        ident, single = str(d["id"]), d.get("single_results", False)
        if not _NAME.match(ident) or not isinstance(single, bool):
            raise CheckError(
                "checks file: a listed_dns id is a short slug, single_results true or false"
            )
        if not isinstance(d["expect"], list):
            raise CheckError("checks file: a listed_dns entry's expect is a list of rule ids")
        claim = tuple(str(r) for r in d["expect"])
    own, level = _level(d, "max_level"), _level(d, "level")
    top = limit if own is None else own
    if top is not None and level is None:  # a forgotten level would turn the limit off
        raise CheckError(
            f"checks file: listed_dns entry {ident or d['name']}: max_level is set, state its level"
        )
    return ListedDns(
        str(d["name"]), str(d["resolver"]), str(d["sensor"]), ident, claim, level, top, single
    )


def _assert_dns(dns: ListedDns) -> None:
    """The question must stay inside: a private resolver, not the guest's own loopback stub (which
    would ask on with recursion, unseen by the sensor)."""
    try:
        a = ipaddress.IPv4Address(dns.resolver)
    except ValueError:
        a = None
    if a is None or not a.is_private or a.is_loopback or a.is_unspecified or a.is_link_local:
        raise CheckError("checks file: listed_dns.resolver is a private IPv4 address, not loopback")
    if not _DOMAIN.match(dns.name) or not _NAME.match(dns.sensor):
        raise CheckError(
            "checks file: listed_dns.name is a lower-case domain, sensor an agent name"
        )


def assert_listed(name: str, checks: ChecksFile, inventory: guard.Inventory) -> str:
    """The address to connect to, or :class:`CheckError`.  No option weakens this."""
    address = checks.targets.get(name)
    if address is None:
        raise CheckError(f"{name} is not on the target list")
    found = [g for g in inventory.guests if g.name == name]
    if len(found) != 1:
        raise CheckError(f"{name} is not one guest record")
    g = found[0]
    tags = {t.lower() for t in g.tags}
    if g.raw.get("status", "live") != "live" or address not in g.addresses:
        raise CheckError(f"{name}: not live, or the listed address is not the guest's")
    if not tags & TEST_TAGS:
        raise CheckError(f"{name}: carries no test tag ({', '.join(sorted(TEST_TAGS))})")
    bad = tags & guard.protected_tags(inventory.extra_protected)
    if bad:
        raise CheckError(f"{name}: carries the protected tag {', '.join(sorted(bad))}")
    ip = ipaddress.ip_address(address)
    if any(ip.version == n.version and ip in n for n in inventory.exclusions or ()):
        raise CheckError(f"{name}: {address} is inside scope.exclude.offensive")
    return address


#: ``(destination, command, stdin text) -> (exit code, stdout)``
Remote = Callable[[str, str, str], tuple[int, str]]


def ssh_remote(options: Sequence[str] = ()) -> Remote:
    def run(dest: str, command: str, text: str) -> tuple[int, str]:
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", *options, dest, command]
        try:
            p = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return 255, ""
        return p.returncode, p.stdout

    return run


def _now() -> datetime:
    return datetime.now(UTC)


def _pick(checks: ChecksFile, name: str, entry: str | None) -> ListedDns | None:
    """The ``listed_dns`` entry this run asks for, or None for a check that asks for none."""
    if name != LISTED:
        if entry is not None:
            raise CheckError(f"only {LISTED} has entries")
        return None
    if not checks.listed_dns:
        raise CheckError("the checks file has no listed_dns: nothing to look up")
    ids = ", ".join(d.id for d in checks.listed_dns if d.id)
    if entry is None:
        if len(checks.listed_dns) > 1:
            raise CheckError(f"listed_dns has several entries, say which: {ids}")
        return checks.listed_dns[0]
    for d in checks.listed_dns:
        if d.id and d.id == entry:
            return d
    raise CheckError(f"no listed_dns entry {entry!r} (there are: {ids or 'none with an id'})")


def _last(state: str | Path, name: str, entry: str, target: str) -> Path:
    return Path(state) / "-".join(filter(None, ("last", name, entry, target)))


def run_check(
    name: str,
    target: str,
    checks: ChecksFile,
    inventory: guard.Inventory,
    state: str | Path,
    *,
    started_by: str,
    window: timedelta = timedelta(minutes=WINDOW_MINUTES),
    poll: float = 60.0,
    remote: Remote | None = None,
    now: Callable[[], datetime] = _now,
    sleep: Callable[[float], None] = time.sleep,
    entry: str | None = None,
    allow_high_level: bool = False,
) -> dict[str, Any]:
    """Run one check and wait up to ``window`` for its alert.  Returns (and stores) the result."""
    if name not in CHECKS:
        raise CheckError(f"no such check: {name}")
    dns = _pick(checks, name, entry)
    claim = dns.expect if dns and dns.expect is not None else checks.expect.get(name)
    if claim is None:
        raise CheckError(f"the checks file says nothing of {name} (an empty list claims no rule)")
    if window <= timedelta(0):
        raise CheckError("the window is longer than nothing")
    address = assert_listed(target, checks, inventory)
    over = dns and None not in (dns.level, dns.max_level) and dns.level > dns.max_level
    if over and not allow_high_level:
        raise CheckError(
            f"{name}: the claimed rule's level {dns.level} is above max_level "
            f"{dns.max_level}; say --allow-high-level to run it"
        )
    key = dns.key if dns else ""
    last = _last(state, name, key, target)
    quiet = QUIET.get(name)
    if quiet:  # this entry, and any other that claims one of the same rules
        shared = [
            _last(state, name, d.key, target)
            for d in checks.listed_dns
            if dns and set(claim) & set(d.expect or ())
        ]
        for p in (last, *shared):
            if p.exists():
                before = datetime.fromisoformat(p.read_text(encoding="utf-8").strip())
                if now() - before < quiet:
                    raise CheckError(
                        f"{name} ran on {target} under {quiet} ago: it would read missed"
                    )
    watched = dns.sensor if dns else target  # whose alerts count
    remote = remote or ssh_remote()
    check, expect = CHECKS[name], set(claim)
    run_id = f"{now():%Y%m%dt%H%M%S}-{secrets.token_hex(3)}"
    marker = f"hnx-validation-{run_id}"
    where = {"inode": 0, "offset": -1}

    def read() -> dict[str, Any] | None:
        inode, offset = str(where["inode"]), str(where["offset"])
        args = [checks.alerts_file, inode, offset, watched, token(name, marker)]
        code, out = remote(
            checks.manager, shlex.join(["sudo", "-n", "python3", "-", *args]), READER
        )
        try:
            got = json.loads(out) if code == 0 else None
        except ValueError:
            got = None
        if got:
            where.update(inode=got["inode"], offset=got["offset"])
        return got

    if read() is None:  # no way to see the answer: do not ask the question
        raise CheckError("cannot read the manager's alert file: nothing was run")

    dest = f"ansible@{address}"
    text = script(name, marker, target, dns)
    path = check.path.format(m=marker)
    runs = Path(state) / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    started = now()

    def record(status: str, exec_status: str, finished: datetime) -> RunRecord:
        step = StepRecord(1, check.tactic, check.technique, name, name, target, started - _SKEW, finished,
                          exec_status, command=text)  # fmt: skip
        rec = RunRecord(run_id, f"check:{name}", hashlib.sha256(text.encode()).hexdigest(), "", "",
                        started_by, started, finished, (f"guest:{target}",), "passed", (), status,
                        1, (step,))  # fmt: skip
        write_record(rec, runs / f"{run_id}.json")
        return rec

    record("stopped", "not_run", started)  # on disk before anything happens on the target
    if name in QUIET:
        atomic_write_text(last, started.isoformat() + "\n")
    shell = RUN if check.sudo else USER_RUN
    clean_shell = CLEANUP if check.sudo else USER_CLEANUP
    code, out, cleanup = 255, "", "none"
    try:
        code, out = remote(dest, shell, text)
    finally:
        if path:  # again, whatever happened, and then look: the script's own trap is not trusted
            gone, _ = remote(dest, clean_shell, cleanup_script(name, marker))
            cleanup = "clean" if gone == 0 else "NOT VERIFIED: look for " + path
    finished = now()
    rec = record(*(("finished", "success") if code == 0 else ("failed", "not_run")), finished)

    def at(a: dict[str, Any]) -> datetime:
        return datetime.fromisoformat(a["t"]).astimezone(UTC)

    alerts: dict[str, dict[str, Any]] = {}
    newest: datetime | None = None
    lost = False
    end = finished + window
    while code == 0:
        sleep(poll)
        got = read()
        if got:
            lost |= got["rotated"]  # the old file's last lines were never read
            alerts.update({a["id"]: a for a in got["alerts"]})
            if got["newest"]:
                seen = datetime.fromisoformat(got["newest"]).astimezone(UTC)
                newest = seen if newest is None else max(newest, seen)
        if any(a["marker"] and a["rule"] in expect and at(a) <= end for a in alerts.values()):
            break
        if (newest is not None and newest >= end) or now() >= end + _GIVE_UP:
            break

    # only an alert that names our marker is ours; the site's claim says which rule covers the
    # technique, whatever MITRE ids the rule itself carries
    rows = tuple(
        Finding(
            a["id"], a["rule"], target, at(a), (check.technique,) if a["rule"] in expect else ()
        )
        for a in alerts.values()
        if a["marker"]
    )
    hits = [r.time for r in rows if r.detection_id in expect and r.time <= end]
    grace = window
    if hits:  # caught: the window can close at the alert, no need to wait it out
        grace = max(timedelta(0), min(hits) - finished)
        newest = max(newest or finished, finished + grace)
    elif lost:
        newest = None  # the file rotated: the alert may be in the old one, so no miss
    sent = sum(1 for a in alerts.values() if started - _SKEW <= at(a) <= end)
    scored = rec
    if hits and min(hits) < rec.steps[0].started_at:  # a slow manager clock; the marker is ours
        scored = replace(rec, steps=(replace(rec.steps[0], started_at=min(hits)),))
    # this check watched the alert file itself: ``newest`` is its own proof of having caught up, so
    # the scorer is asked without its lake waiting rules
    telemetry = Telemetry({(target, 1): sent}, {(target, 1): 1})
    end = finished + grace
    step = score(
        scored, Findings(rows), telemetry,
        now=end, grace=grace, slack=timedelta(0), settle=timedelta(0),
    ).steps[0]  # fmt: skip
    verdict, seen_rules = step.verdict, list(step.detection_ids)
    if verdict != "not_run" and (newest is None or newest < end):
        verdict, seen_rules = "not_yet", []
    seconds = None
    if verdict == "caught":
        seconds = max(0.0, (min(hits) - started).total_seconds())
    result = {
        "run_id": run_id,
        "check": name,
        **({"entry": key} if key else {}),
        "technique": check.technique,
        "target": target,
        "claimed_rules": sorted(expect),
        "started_at": started.isoformat(timespec="seconds"),
        "scored_at": now().isoformat(timespec="seconds"),
        "window_minutes": window.total_seconds() / 60,
        "verdict": verdict,
        "rules_seen": seen_rules,
        "seconds_to_alert": seconds,
        "cleanup": cleanup,
        "marker": marker,
        "observer": watched,
    }
    if dns:  # what the resolver said: "refused, no answer" is how it shows it did not ask on
        result["answer"] = out.strip()[:100]
    atomic_write_text(runs / f"{run_id}.result.json", json.dumps(result, indent=2) + "\n")
    return result


#: verdicts that are an answer; the others could not measure and count neither way
_SCORED = ("caught", "seen_other", "missed")


def report(state: str | Path) -> dict[str, Any]:
    """The newest answer per check (and ``listed_dns`` entry) and target, the score, and each miss as a gap entry.  A later
    catch closes a gap; a run that could not measure changes nothing.  Writes ``gaps.json``."""
    results = []
    for p in Path(state).glob("runs/*.result.json"):
        results.append(json.loads(p.read_text(encoding="utf-8")))
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in sorted(results, key=lambda r: r["run_id"]):
        key = (r["check"], r.get("entry", ""), r["target"])
        if r["verdict"] in _SCORED or key not in rows or rows[key]["verdict"] not in _SCORED:
            rows[key] = r
    table = [rows[k] for k in sorted(rows)]
    gaps = [
        {k: r[k] for k in ("technique", "check", "target", "claimed_rules", "started_at", "run_id")}
        | ({"entry": r["entry"]} if "entry" in r else {})
        | {"why": "no rule claimed" if not r["claimed_rules"] else "the claimed rule did not alert"}
        for r in table
        if r["verdict"] in ("missed", "seen_other")
    ]
    out = {
        "caught": sum(r["verdict"] == "caught" for r in table),
        "scored": sum(r["verdict"] in _SCORED for r in table),
        "rows": table,
        "gaps": gaps,
    }
    Path(state).mkdir(parents=True, exist_ok=True)
    atomic_write_text(Path(state) / "gaps.json", json.dumps(gaps, indent=2) + "\n")
    return out
