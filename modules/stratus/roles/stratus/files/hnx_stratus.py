#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: stratus-wrapper
#   kind: tool
#   purpose: Operator-started control validation of the lab's own cloud detections with the pinned Stratus Red Team CLI, behind an account-and-region guard and a technique allowlist, always cleaning up, one JSON result record per run.
#   owner: operator
#   trigger: [role:stratus]
#   inputs: "the module's JSON settings (HNX_STRATUS_CONFIG, default /etc/hnx/stratus/stratus.json) and a dedicated AWS profile in a file only the service user can read"
#   outputs: one JSON result record per run in the results directory, the CLI's own output on stderr, a reason on stderr when a run is refused
#   installs_to: /usr/local/bin/hnx-stratus
#   exit:
#     "0": "done (a run: warm-up, run and cleanup all succeeded)"
#     "1": "the run failed or timed out (its cleanup still ran), or check-clean found a technique not cleaned up"
#     "2": "usage or settings error, or run as another user"
#     "3": "the technique is not on the allowlist"
#     "4": "the run was fine but its cleanup failed (the technique is not clean)"
#     "5": "the guard refused: the credentials do not resolve to exactly the allowed account and region"
#     "6": "another run holds the lock"
#     "7": "the CLI's status could not be read"
"""``hnx-stratus list | status | run <technique> | cleanup <technique>`` (modules/stratus README).

The wrapper exists to make three things true that the bare CLI does not enforce:

* **Only the lab's own account.** Before every ``run`` and ``cleanup`` the wrapper asks the cloud
  for the caller's identity through a dedicated named profile and refuses unless the account is
  exactly the configured one and the profile's region is exactly the configured one.
* **Only techniques the operator listed.** The allowlist is empty by default: nothing is runnable.
* **Always cleaned up.** ``run`` warms the technique up, runs it, and then cleans it up in a
  ``finally`` that also covers SIGTERM and SIGINT, so a failure or a kill never leaves the
  prerequisites standing. The outcome of both halves is written to one result record.

The cloud credentials are never read, logged or put on a command line: the profile's files are
named in the environment handed to the CLI, and that environment carries no other AWS variable
(so an instance role or a stray key in the caller's shell cannot widen the scope).
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import pwd
import re
import signal
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_CONFIG = "/etc/hnx/stratus/stratus.json"
TECHNIQUE_RE = re.compile(r"^aws\.[a-z0-9-]+\.[a-z0-9-]+\Z")
ANY_TECHNIQUE_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9-]+)+\Z")
ACCOUNT_RE = re.compile(r"^[0-9]{12}\Z")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]\Z")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
SCHEMA = "hnx-stratus-result/1"
CLEAN = "COLD"

EXIT_FAILED, EXIT_USAGE, EXIT_NOT_ALLOWED, EXIT_CLEANUP, EXIT_GUARD, EXIT_LOCKED, EXIT_STATUS = (
    1,
    2,
    3,
    4,
    5,
    6,
    7,
)


class Refused(Exception):
    """A refusal with its exit code and a clear reason."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class Interrupted(BaseException):
    """SIGTERM or SIGINT: unwinds through the ``finally`` that cleans up."""


def now() -> datetime:
    return datetime.now(UTC)


def stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path: str) -> dict:
    try:
        cfg = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise Refused(EXIT_USAGE, f"hnx-stratus: cannot read the settings {path}: {exc}") from None
    if not isinstance(cfg, dict):
        raise Refused(EXIT_USAGE, f"hnx-stratus: {path} is not a JSON object")
    problems = []
    if not ACCOUNT_RE.match(str(cfg.get("account", ""))):
        problems.append("account must be exactly 12 digits")
    if not REGION_RE.match(str(cfg.get("region", ""))):
        problems.append("region is not a region name")
    if not PROFILE_RE.match(str(cfg.get("profile", ""))) or cfg.get("profile") == "default":
        problems.append("profile must be a dedicated named profile, never 'default'")
    allow = cfg.get("allowlist", [])
    if not isinstance(allow, list) or [t for t in allow if not TECHNIQUE_RE.match(str(t))]:
        problems.append("allowlist must be a list of aws.<tactic>.<technique> ids")
    for key in ("results_dir", "home", "stratus_bin", "aws_bin", "credentials_file", "config_file"):
        if not str(cfg.get(key, "")).startswith("/"):
            problems.append(f"{key} must be an absolute path")
    if problems:
        raise Refused(EXIT_USAGE, "hnx-stratus: invalid settings: " + "; ".join(problems))
    return cfg


def check_user(cfg: dict) -> None:
    want = cfg.get("user", "")
    if not want:
        return
    have = pwd.getpwuid(os.geteuid()).pw_name
    if have != want:
        raise Refused(
            EXIT_USAGE,
            f"hnx-stratus: run as the service user ({want}), not {have}: sudo -u {want} hnx-stratus ...",
        )


def cli_env(cfg: dict) -> dict:
    """The only environment the CLIs get: one profile, one region, no instance-role fallback."""
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": cfg["home"],
        "LANG": "C.UTF-8",
        "AWS_PROFILE": cfg["profile"],
        "AWS_SHARED_CREDENTIALS_FILE": cfg["credentials_file"],
        "AWS_CONFIG_FILE": cfg["config_file"],
        "AWS_REGION": cfg["region"],
        "AWS_DEFAULT_REGION": cfg["region"],
        "AWS_EC2_METADATA_DISABLED": "true",
        "STRATUS_CONFIG_PATH": cfg.get("stratus_config", ""),
    }


def guard(cfg: dict) -> str:
    """Refuse unless the profile is in the allowed region and resolves to the allowed account."""
    env = cli_env(cfg)
    aws = cfg["aws_bin"]
    try:
        reg = subprocess.run(
            [aws, "configure", "get", "region", "--profile", cfg["profile"]],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        ident = subprocess.run(
            [
                aws,
                "sts",
                "get-caller-identity",
                "--profile",
                cfg["profile"],
                "--region",
                cfg["region"],
                "--output",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(
            EXIT_GUARD, f"hnx-stratus: guard: cannot ask the cloud who this is: {exc}"
        ) from None
    region = reg.stdout.strip()
    if reg.returncode != 0 or region != cfg["region"]:
        raise Refused(
            EXIT_GUARD,
            f"hnx-stratus: guard: the profile's region is {region or 'unset'}, "
            f"not the allowed {cfg['region']}: refusing",
        )
    if ident.returncode != 0:
        raise Refused(
            EXIT_GUARD,
            f"hnx-stratus: guard: sts get-caller-identity failed (exit {ident.returncode}): refusing",
        )
    try:
        account = str(json.loads(ident.stdout)["Account"])
    except (ValueError, KeyError, TypeError):
        raise Refused(
            EXIT_GUARD, "hnx-stratus: guard: no account in the identity answer: refusing"
        ) from None
    if account != cfg["account"]:
        raise Refused(
            EXIT_GUARD,
            f"hnx-stratus: guard: the credentials are for account {account}, "
            f"not the allowed {cfg['account']}: refusing",
        )
    return account


def stratus(cfg: dict, args: list[str], timeout: int) -> tuple[str, int | None]:
    """Run the CLI with its output on our stderr. Returns (outcome, exit code)."""
    try:
        proc = subprocess.run(
            [cfg["stratus_bin"], *args],
            env=cli_env(cfg),
            stdout=2,  # the CLI's output goes to our stderr (file descriptor 2), unbuffered
            stderr=2,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "timeout", None
    except OSError as exc:
        print(f"hnx-stratus: cannot start the CLI: {exc}", file=sys.stderr)
        return "failed", None
    return ("ok" if proc.returncode == 0 else "failed"), proc.returncode


def parse_status(text: str) -> dict[str, str]:
    """``technique id -> status`` from the CLI's table (an id cell, a status cell last)."""
    rows = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if (
            len(cells) >= 2
            and ANY_TECHNIQUE_RE.match(cells[0])
            and re.fullmatch(r"[A-Z]+", cells[-1])
        ):
            rows[cells[0]] = cells[-1]
    return rows


def read_status(cfg: dict) -> dict[str, str]:
    try:
        proc = subprocess.run(
            [cfg["stratus_bin"], "status"],
            env=cli_env(cfg),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(EXIT_STATUS, f"hnx-stratus: cannot read the CLI's status: {exc}") from None
    if proc.returncode != 0:
        raise Refused(EXIT_STATUS, f"hnx-stratus: the CLI's status failed (exit {proc.returncode})")
    return parse_status(proc.stdout)


def write_record(cfg: dict, record: dict) -> Path:
    results = Path(cfg["results_dir"])
    results.mkdir(parents=True, exist_ok=True)
    base = f"{record['started_utc'].replace(':', '')}-{record['technique']}"
    for n in range(100):
        path = results / (f"{base}.json" if n == 0 else f"{base}-{n}.json")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
        return path
    raise Refused(EXIT_USAGE, "hnx-stratus: cannot name a result record")


def lock(cfg: dict):
    Path(cfg["results_dir"]).mkdir(parents=True, exist_ok=True)
    fh = open(Path(cfg["results_dir"]) / ".lock", "w")  # noqa: SIM115 - held for the process
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise Refused(EXIT_LOCKED, "hnx-stratus: another run or cleanup is in progress") from None
    return fh


def require_allowed(cfg: dict, technique: str) -> None:
    if not TECHNIQUE_RE.match(technique):
        raise Refused(EXIT_USAGE, f"hnx-stratus: {technique!r} is not a technique id")
    if technique not in cfg.get("allowlist", []):
        raise Refused(
            EXIT_NOT_ALLOWED,
            f"hnx-stratus: {technique} is not on the allowlist (stratus_allowed_techniques): refusing",
        )


def _raise_interrupted(signum, _frame):
    raise Interrupted(signal.Signals(signum).name)


def cmd_run(cfg: dict, technique: str) -> int:
    require_allowed(cfg, technique)
    account = guard(cfg)
    held = lock(cfg)  # noqa: F841 - released at exit
    started = now()
    outcome, detail, cleanup_outcome = "failed", "", "not-run"
    old = {s: signal.signal(s, _raise_interrupted) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        for step in ("warmup", "detonate"):
            result, code = stratus(cfg, [step, technique], int(cfg.get("run_timeout_s", 1800)))
            if result != "ok":
                outcome = "timeout" if result == "timeout" else "failed"
                detail = f"{step} {'timed out' if result == 'timeout' else f'exit {code}'}"
                break
        else:
            outcome = "succeeded"
    except Interrupted as sig:
        outcome, detail = "interrupted", f"signal {sig}"
    finally:
        # the cleanup is not interruptible: a second signal must not leave the technique standing
        for s in old:
            signal.signal(s, signal.SIG_IGN)
        result, code = stratus(cfg, ["cleanup", technique], int(cfg.get("cleanup_timeout_s", 1800)))
        cleanup_outcome = {"ok": "ok", "timeout": "timeout"}.get(result, "failed")
        for s, handler in old.items():
            signal.signal(s, handler)
    ended = now()
    record = {
        "schema": SCHEMA,
        "technique": technique,
        "account": account,
        "region": cfg["region"],
        "started_utc": stamp(started),
        "ended_utc": stamp(ended),
        "outcome": outcome,
        "cleanup_outcome": cleanup_outcome,
        "detail": detail,
    }
    path = write_record(cfg, record)
    print(f"hnx-stratus: {technique}: run {outcome}, cleanup {cleanup_outcome}; record {path}")
    if outcome != "succeeded":
        return EXIT_FAILED
    return 0 if cleanup_outcome == "ok" else EXIT_CLEANUP


def cmd_cleanup(cfg: dict, technique: str) -> int:
    require_allowed(cfg, technique)
    account = guard(cfg)
    held = lock(cfg)  # noqa: F841
    started = now()
    result, _code = stratus(cfg, ["cleanup", technique], int(cfg.get("cleanup_timeout_s", 1800)))
    outcome = {"ok": "ok", "timeout": "timeout"}.get(result, "failed")
    write_record(
        cfg,
        {
            "schema": SCHEMA,
            "technique": technique,
            "account": account,
            "region": cfg["region"],
            "started_utc": stamp(started),
            "ended_utc": stamp(now()),
            "outcome": "not-run",
            "cleanup_outcome": outcome,
            "detail": "operator cleanup",
        },
    )
    print(f"hnx-stratus: {technique}: cleanup {outcome}")
    return 0 if outcome == "ok" else EXIT_CLEANUP


def cmd_status(cfg: dict, check_clean: bool) -> int:
    rows = read_status(cfg)
    dirty = {t: s for t, s in rows.items() if s != CLEAN}
    for tech, state in sorted(dirty.items()):
        print(f"{tech} {state}")
    if not dirty:
        print("clean: no technique has anything standing")
    if check_clean and dirty:
        print(
            f"hnx-stratus: {len(dirty)} technique(s) not cleaned up: "
            "hnx-stratus cleanup <technique> for each",
            file=sys.stderr,
        )
        return EXIT_FAILED
    return 0


def cmd_list(cfg: dict, every: bool) -> int:
    if every:
        return 0 if stratus(cfg, ["list", "--platform", "aws"], 120)[0] == "ok" else EXIT_FAILED
    allow = cfg.get("allowlist", [])
    for tech in allow:
        print(tech)
    if not allow:
        print("(the allowlist is empty: nothing is runnable)", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx-stratus", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list", help="the allowlisted techniques (--all: every AWS technique)")
    p.add_argument("--all", action="store_true")
    p = sub.add_parser("status", help="what is not cleaned up (--check-clean: exit 1 if anything)")
    p.add_argument("--check-clean", action="store_true")
    for name in ("run", "cleanup"):
        p = sub.add_parser(name)
        p.add_argument("technique")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(os.environ.get("HNX_STRATUS_CONFIG", DEFAULT_CONFIG))
        check_user(cfg)
        if args.cmd == "list":
            return cmd_list(cfg, args.all)
        if args.cmd == "status":
            return cmd_status(cfg, args.check_clean)
        if args.cmd == "run":
            return cmd_run(cfg, args.technique)
        return cmd_cleanup(cfg, args.technique)
    except Refused as r:
        print(r.message, file=sys.stderr)
        return r.code


if __name__ == "__main__":
    sys.exit(main())
