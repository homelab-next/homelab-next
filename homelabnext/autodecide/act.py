# SPDX-License-Identifier: Apache-2.0
"""``hnx vault auto-decide act``: pass the policy's yes on to the broker, for detection rules only.

One run asks the broker what waits, judges each ``vault.gate`` request with the evaluator
(:func:`.evaluate.evaluate`, the verdict's age, stamps and floor required) and approves the ones it
returns ``approve`` and ``enforceable`` for, as the broker's approver ``policy:<subject>``
(ADR-0069).  It never denies or changes anything, and whatever is unclear stays waiting for a
person.  It refuses to start unless the policy is in ``enforce`` with ``approve_detection`` alone.

The ledger (JSON lines, mode 0600) holds each outcome, never proposal text.  The off file stops
every run; this command writes it itself when a person reversed one of its approvals, twice had
decided first, or an approval could not be recorded, and only a person removes it."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext.broker import POLICY_ISSUER, request_header
from homelabnext.broker.client import MAX_RESPONSE_BYTES, BrokerClient
from homelabnext.events.health import write_textfile

from .backtest import _BANNER
from .evaluate import VERDICT_LANE, evaluate, is_detection, proposal_sha256
from .frontmatter import parse_blocks
from .policy import PolicyError, load_policy
from .report import clean
from .shadow import SAFE_NAME, _open_own, _read_note

__all__ = ["MAX_GIVEN", "MAX_ROWS", "Refused", "RelayCommandClient", "act", "policy_digest"]

#: the most waiting requests judged in one run
MAX_ROWS = 50
#: how often one (file, text) is approved: the second for an approval that expired unused
MAX_GIVEN = 2
TIMEOUT_S = 60.0
ACTION = "vault.gate"
GROUP = "approve_detection"
#: the approval states in which a request is waiting and nothing on it stands
WAITING = ("none", "expired")
PERSON_DECIDED = "approval-person-decided"
_SHA = re.compile(r"[0-9a-f]{64}")


class Refused(ValueError):
    """The command does not start."""


class RelayCommandClient(BrokerClient):
    """A broker on another host: one run of ``command`` (an ``ssh -T`` to the broker host's forced
    stdio relay) per request, the request on its stdin and the answer on its stdout."""

    def __init__(self, command: list[str], *, timeout_s: float = TIMEOUT_S):
        super().__init__("relay-command", timeout_s=timeout_s)
        self.command = list(command)

    def _roundtrip(self, data: bytes) -> bytes:
        try:
            done = subprocess.run(
                self.command, input=data, capture_output=True, timeout=self.timeout_s, check=False
            )
            if done.returncode != 0:
                raise OSError(f"the relay command exited {done.returncode}")
            if len(done.stdout) > MAX_RESPONSE_BYTES:
                raise OSError("response too large")
        except (OSError, subprocess.TimeoutExpired) as exc:
            # the type or our own words only: a command line may name a host or a key file
            why = str(exc) if type(exc) is OSError else type(exc).__name__
            err = BrokerError(f"relay command: {why}")
            err.reason = "transport-error"  # type: ignore[attr-defined]
            raise err from None
        return done.stdout


def policy_digest(data: bytes) -> str:
    """What the broker's manifest names as ``policy_digest``: the sha256 of the policy file."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_policy(path: Path) -> tuple[dict[str, Any], str]:
    """``(policy, digest)`` of one and the same content of the file."""
    data = path.read_bytes()
    policy = load_policy(path)
    if path.read_bytes() != data:
        raise Refused("the policy file changed while it was read")
    return policy, policy_digest(data)


def _lane(policy: Mapping[str, Any]) -> str:
    return (policy.get("verdict") or {}).get("lane") or VERDICT_LANE


def check(policy: Mapping[str, Any], vault: Path, ledger: Path, off: Path, metrics) -> None:
    """Why this command may not run, as :class:`Refused`."""
    if policy.get("mode") != "enforce":
        raise Refused("the policy mode is not enforce")
    groups = policy.get("enforce") or {}
    if not groups.get(GROUP):
        raise Refused(f"the policy does not switch {GROUP} on")
    if others := sorted(g for g, on in groups.items() if on and g != GROUP):
        raise Refused(f"this command knows {GROUP} only, and {others[0]} is on too")
    lane = Path(_lane(policy))
    if lane.is_absolute() or ".." in lane.parts:
        raise Refused("the verdict lane is not a directory below the vault")
    if not (vault / "proposed").is_dir():
        raise Refused("the vault has no proposed/ directory")
    roots = [p.resolve() for p in (vault, vault / "proposed", vault / lane, vault / "human")]
    mine = [("--ledger", ledger), ("--ledger", _lock_path(ledger)), ("--off", off)]
    if metrics is not None:
        mine.append(("--metrics", metrics))
    for option, path in mine:
        # both where it is and where it leads
        places = (path.resolve(), path.parent.resolve() / path.name)
        if any(p.is_relative_to(root) for p in places for root in roots):
            raise Refused(f"the {option} file must not be inside the vault")


def _lock_path(ledger: Path) -> Path:
    return ledger.with_name(ledger.name + ".lock")


def is_off(off: Path) -> bool:
    """True when the off file is there, or when that cannot be told."""
    try:
        os.lstat(off)
    except FileNotFoundError:
        # a missing folder is not an answer: the switch could not be set there either
        return not off.parent.is_dir()
    except OSError:
        return True
    return True


def _read_ledger(path: Path) -> list[dict[str, Any]]:
    """Every row; a line that cannot be read stops the run, since what was approved is then not
    known."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    rows = []
    for line in data.split(b"\n"):
        if not line:
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            row = None
        if not isinstance(row, dict) or not isinstance(row.get("outcome"), str):
            raise ValueError("the ledger has a line that cannot be read")
        rows.append(row)
    if data and not data.endswith(b"\n"):
        raise ValueError("the ledger ends inside a line")
    return rows


def _key(row: Mapping[str, Any]) -> tuple:
    """What makes a row new.  A held proposal is written once per (file, sha, verdict sha, code);
    a refusal once for each reason and policy, though it is asked again."""
    names = ["outcome", "file", "sha256", "verdict_sha256", "code", "reason"]
    if row.get("outcome") == "refused":
        names.append("policy_digest")
    return (*(row.get(k) for k in names), None if row.get("file") else row.get("request"))


def _given(row: Mapping[str, Any]) -> bool:
    """An approval that was, or may have been, filed."""
    return row["outcome"] == "approved" or bool(row.get("sent"))


class _Run:
    def __init__(self, *, vault, policy, digest, subject, ledger, off, client, clock, dry, out):
        self.vault, self.policy, self.digest = vault, policy, digest
        self.subject, self.ledger, self.off = subject, ledger, off
        self.client, self.clock, self.dry, self.out = client, clock, dry, out
        self.rows = _read_ledger(ledger)
        self.seen = {_key(r) for r in self.rows}

    def say(self, line: str) -> None:
        print(clean(("dry run: " if self.dry else "") + line), file=self.out)

    def write(self, outcome: str, *, once: bool = True, **fields: Any) -> None:
        row = {
            "at": self.clock().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "outcome": outcome,
            "policy_digest": self.digest,
            **fields,
        }
        if self.dry or (once and _key(row) in self.seen):
            return
        line = (json.dumps(row, sort_keys=True) + "\n").encode("ascii")
        fd = _open_own(self.ledger, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(fd, line) != len(line):
                raise OSError("the ledger could not be written in full")
            os.fsync(fd)
        finally:
            os.close(fd)
        self.rows.append(row)
        self.seen.add(_key(row))

    # ---------------------------------------------------------------- the self-trip
    def set_off(self, why: str) -> None:
        self.say(f"off: {why}")
        if self.dry:
            return
        try:
            fd = os.open(self.off, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            return
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(why + "\n")

    def _reversed(self, name: str, sha: str) -> bool:
        """``human/denied/`` holds this file with the approved text (the dashboard's banner
        aside), or holds it and cannot be read."""
        path = self.vault / "human" / "denied" / name
        try:
            os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        text = _read_note(path)
        if text is None:
            return True
        bare = _BANNER.sub("", text)
        texts = [text, bare, bare.lstrip("\n")]
        texts += [t.rstrip("\n") + "\n" * n for t in texts for n in range(4)]
        return any(proposal_sha256(t) == sha for t in texts)

    def tripped(self) -> bool:
        """Set the off file for what the ledger and the vault show; True when it was set.  What a
        trip was about is written down, so that it does not trip again once a person removed the
        file."""
        done = {(r.get("file"), r.get("sha256")) for r in self.rows if r["outcome"] == "tripped"}
        found: list[tuple[str, str]] = []
        why = ""
        for row in self.rows:
            pair = (row.get("file"), row.get("sha256"))
            if _given(row) and pair not in done and pair not in found and self._reversed(*pair):
                found.append(pair)
                why = f"a person denied {pair[0]}, which this command approved"
        if not found:
            beaten = {
                (r.get("file"), r.get("sha256"))
                for r in self.rows
                if r["outcome"] == "refused" and r.get("reason") == PERSON_DECIDED
            } - done
            if len(beaten) >= 2:
                found = sorted(beaten)
                why = "twice a person had decided what this command went to approve"
        if not found:
            return False
        self.set_off(why)  # first: if it cannot be written, the next run finds the same again
        for name, sha in found:
            self.write("tripped", file=name, sha256=sha, reason=why)
        return True

    # ---------------------------------------------------------------- one request
    def waiting(self) -> list[dict[str, Any]]:
        return [
            r
            for r in self.client.pending()
            if r.get("action") == ACTION and r.get("approval_state") in WAITING
        ]

    def judge(self, row: Mapping[str, Any]) -> tuple[str, dict[str, Any], Any]:
        """``(code, what is known of it, the decision)``; the code is "" for an approval."""
        facts: dict[str, Any] = {"request": row["request_id"]}
        params = row.get("params")
        header = request_header(params.get("content")) if isinstance(params, Mapping) else None
        if header is None:
            return "header", facts, None

        def once(key: str) -> str | None:
            said = [v for k, v in header if k == key]
            return said[0] if len(said) == 1 else None

        name, sha = once("file"), once("sha256")
        label = once("validator verdict")
        if name is None or not SAFE_NAME.fullmatch(name):
            return "name", facts, None
        facts["file"] = name
        if sha is None or not _SHA.fullmatch(sha) or not label:
            return "header", facts, None
        facts["sha256"] = sha
        if any(k == "redacted" for k, _ in header):
            return "redacted", facts, None  # the person is shown other text than the file's
        applies = self.policy.get("applies_to") or {}
        said = {
            "action": row.get("action"),
            "filed_by": row.get("actor"),
            "header_version": once("header"),
        }
        if any(str(v) != said.get(k) for k, v in applies.items()):
            return "not-applicable", facts, None
        ptext = _read_note(self.vault / "proposed" / name)
        if ptext is None:
            return "unreadable", facts, None
        if proposal_sha256(ptext) != sha:
            return "sha-header", facts, None
        vtext = _read_note(self.vault / _lane(self.policy) / name)
        if vtext is None:
            return "no-verdict", facts, None
        facts["verdict_sha256"] = proposal_sha256(vtext)
        try:
            d = evaluate(
                self.policy,
                ptext,
                vtext,
                proposal_name=name,
                card_label=label,
                now=self.clock(),
                stamps="require",
                floor="require",
            )
            detection = is_detection(parse_blocks(ptext)[0], name)
        except Exception as exc:  # one odd note must not stop the others; its type only
            print(f"auto-decide act: {type(exc).__name__} on {name}", file=sys.stderr)
            return "judge-error", facts, None
        if d.decision != "approve" or not d.enforceable:
            return d.code or f"would-{d.decision}", facts, d
        if not detection:  # whatever class the policy's rule names
            return "not-detection", facts, d
        return "", facts, d

    def approve(self, row: Mapping[str, Any], facts: dict[str, Any], d: Any) -> str:
        """``approved``, ``refused``, ``held`` or ``gone``.  A broker that is gone raises."""
        name, sha = facts["file"], facts["sha256"]
        mine = [r for r in self.rows if (r.get("file"), r.get("sha256")) == (name, sha)]
        if any(r.get("reason") == PERSON_DECIDED for r in mine):
            code = "person-decided"
        elif sum(map(_given, mine)) >= MAX_GIVEN:
            code = "given-up"
        else:
            code = ""
        if code:
            self.hold(code, facts)
            return "held"
        if is_off(self.off):
            return "gone"
        now = {r["request_id"]: r for r in self.waiting()}.get(row["request_id"])
        if now is None or any(now.get(k) != row.get(k) for k in ("digest", "params", "actor")):
            self.say(f"no longer waiting: {name}")
            return "gone"
        if self.dry:
            self.say(f"would approve {name} (rule {d.rule})")
            return "approved"
        block = {
            "digest": self.digest,
            "rule": d.rule,
            "text_sha256": "sha256:" + sha,
            "verdict_sha256": "sha256:" + facts["verdict_sha256"],
        }
        try:
            self.client.approve(
                row["request_id"], POLICY_ISSUER, self.subject, note=d.note, policy=block
            )
        except (Denied, InvalidArguments) as exc:
            reason = str(getattr(exc, "reason", "") or "invalid")[:80]
            self.say(f"refused {name}: {reason}")
            self.write("refused", reason=reason, **facts)
            return "refused"
        except BrokerError as exc:
            # it may have been filed: counted as given
            reason = str(getattr(exc, "reason", "") or "broker-error")[:80]
            self.write("error", once=False, reason=reason, sent=True, **facts)
            raise
        try:
            self.write("approved", once=False, rule=d.rule, **facts)
        except (OSError, ValueError):
            self.set_off(f"the approval of {name} could not be written to the ledger")
            raise
        self.say(f"approved {name} (rule {d.rule})")
        return "approved"

    def hold(self, code: str, facts: Mapping[str, Any]) -> None:
        self.say(f"held {facts.get('file') or facts['request']}: {code}")
        self.write("held", code=code, **facts)

    def run(self) -> int:
        if self.tripped():
            return 0
        rows = self.waiting()
        judged = {r.get("request") for r in self.rows}
        new = [r for r in rows if r["request_id"] not in judged]
        old = [r for r in rows if r["request_id"] in judged]
        if old:  # turn them, so that more than a run's worth all come round again
            start = int(self.clock().timestamp() // 60) % len(old)
            old = old[start:] + old[:start]
        batch = (new + old)[:MAX_ROWS]
        count = dict.fromkeys(("approved", "refused", "held", "gone"), 0)
        for row in batch:
            code, facts, d = self.judge(row)
            if code:
                self.hold(code, facts)
                got = "held"
            else:
                got = self.approve(row, facts, d)
            count[got] += 1
            # a refusal for a person's word may be the second
            if got == "refused" and self.tripped():
                break
            if is_off(self.off):
                break
        left = len(rows) - len(batch)
        self.say(
            "auto-decide act: "
            + " ".join(f"{k}={v}" for k, v in count.items())
            + f" next-time={left}"
        )
        return 0


def _metrics(path: Path, rows: list[dict[str, Any]], off: bool, now: datetime) -> None:
    lines = []
    for name, kind, value in (
        ("approved_total", "counter", sum(r["outcome"] == "approved" for r in rows)),
        ("held_total", "counter", sum(r["outcome"] == "held" for r in rows)),
        ("last_run_timestamp_seconds", "gauge", int(now.timestamp())),
        ("off", "gauge", int(off)),
    ):
        full = f"hnx_vault_auto_decide_{name}"
        lines += [f"# TYPE {full} {kind}", f"{full} {value}"]
    write_textfile(path, "\n".join(lines) + "\n")


def act(
    *,
    vault: Path,
    policy: Mapping[str, Any],
    digest: str,
    subject: str,
    ledger: Path,
    off: Path,
    client: BrokerClient,
    dry_run: bool = False,
    metrics: Path | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    out: Any = None,
) -> int:
    """One run: 0 done (or off), 1 the broker or the ledger failed.  Raises :class:`Refused` when
    it may not start."""
    out = out or sys.stdout
    check(policy, vault, ledger, off, metrics)

    def measure(is_it_off: bool) -> None:
        if metrics is not None and not dry_run:
            _metrics(metrics, _read_ledger(ledger), is_it_off, clock())

    lock = None
    try:
        if is_off(off):
            print(f"auto-decide act: off ({clean(str(off))}), nothing done", file=out)
            try:
                measure(True)
            except (OSError, ValueError) as exc:  # off is off, whatever the ledger says
                print(f"auto-decide act: metrics not written: {clean(str(exc))}", file=sys.stderr)
            return 0
        if not dry_run:
            lock = _open_own(_lock_path(ledger), os.O_RDWR)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("auto-decide act: another run holds the lock, nothing done", file=out)
                return 0
        run = _Run(
            vault=vault,
            policy=policy,
            digest=digest,
            subject=subject,
            ledger=ledger,
            off=off,
            client=client,
            clock=clock,
            dry=dry_run,
            out=out,
        )
        code = run.run()
        measure(is_off(off))
        return code
    except (BrokerError, OSError, ValueError) as exc:
        print(f"auto-decide act: {clean(str(exc))}", file=sys.stderr)
        return 1
    finally:
        if lock is not None:
            os.close(lock)


def add_parser(sub: Any) -> None:
    a = sub.add_parser("act", allow_abbrev=False, help="approve what the policy lets through")
    a.add_argument("--policy", type=Path, required=True)
    a.add_argument("--print-digest", action="store_true", help="the manifest's policy_digest")
    a.add_argument("--vault", type=Path)
    a.add_argument("--subject", help="the manifest's policy approver")
    a.add_argument("--ledger", type=Path, help="JSONL, appended to; not in the vault")
    a.add_argument("--off", type=Path, help="while this file exists nothing is done")
    a.add_argument("--socket", help="the broker's socket, or a link to it")
    a.add_argument(
        "--relay-command",
        nargs=argparse.REMAINDER,
        help="the command that reaches the broker's stdio relay; the last option",
    )
    a.add_argument("--dry-run", action="store_true", help="approve and write nothing")
    a.add_argument("--metrics", type=Path, help="a textfile-collector file")


def main(args: argparse.Namespace) -> int:
    try:
        policy, digest = read_policy(args.policy)
        if args.print_digest:
            print(digest)
            return 0
        missing = [n for n in ("vault", "subject", "ledger", "off") if not getattr(args, n)]
        if missing:
            raise Refused("act needs " + ", ".join(f"--{n}" for n in missing))
        command = args.relay_command
        if bool(args.socket) == bool(command):
            raise Refused("exactly one of --socket and --relay-command")
        if command and any(word.startswith("--") for word in command):
            # it would have gone to the command: --dry-run lost that way would approve
            raise Refused("--relay-command is the last option")
        client = (
            RelayCommandClient(command)
            if command
            else BrokerClient(args.socket, timeout_s=TIMEOUT_S)
        )
        return act(
            vault=args.vault,
            policy=policy,
            digest=digest,
            subject=args.subject,
            ledger=args.ledger,
            off=args.off,
            client=client,
            dry_run=args.dry_run,
            metrics=args.metrics,
        )
    except PolicyError as exc:
        why = "; ".join(exc.problems)
    except (Refused, OSError) as exc:
        why = str(exc)
    print(f"hnx vault auto-decide: {clean(' '.join(why.split()))}", file=sys.stderr)
    return 2
