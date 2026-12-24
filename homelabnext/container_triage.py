# SPDX-License-Identifier: Apache-2.0
"""Deterministic Docker container crash triage.

Call :func:`diagnose_container` with one ``docker inspect`` object (or its one-item
list) and the log tail. The pure function returns a JSON-serialisable diagnosis.
For files, run ``python -m homelabnext.container_triage INSPECT.json LOG.txt``.

Log signatures (case-insensitive) identify JVM metaspace, heap and other OOMs;
connection refused, name resolution and no route startup failures; address/port
conflicts; permission denial; invalid or missing configuration; disk exhaustion;
and healthcheck failure. Inspect state separately identifies an OOM kill and an
unhealthy container. Exit zero with restarts but no signature is only a clean
exit loop, never an inferred cause. When signatures overlap, the fixed priority
below selects the strongest diagnosis and ``also_matched`` reports the rest.
Evidence retains only matching lines and redacts credentials before returning: what the
screener (:mod:`homelabnext.agent.screen`) calls a secret, plus any bearer word and any long
hex or base64 run.  Addresses and names stay, because a diagnosis needs them.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext.agent.screen import SECRET_TYPES, Screener

_SIGNATURES: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "jvm_oom_metaspace",
        (re.compile(r"(?:java\.lang\.)?OutOfMemoryError\s*:\s*Metaspace", re.I),),
    ),
    (
        "jvm_oom_heap",
        (
            re.compile(
                r"(?:java\.lang\.)?OutOfMemoryError\s*:\s*(?:Java heap space|GC overhead limit exceeded)",
                re.I,
            ),
        ),
    ),
    (
        "jvm_oom_other",
        (
            re.compile(
                r"(?:java\.lang\.)?OutOfMemoryError\b(?!\s*:\s*(?:Metaspace|Java heap space|GC overhead limit exceeded))",
                re.I,
            ),
        ),
    ),
    (
        "dependency_refused",
        (
            re.compile(r"connection refused", re.I),
            re.compile(
                r"(?:unknown host|name or service not known|temporary failure in name resolution|could not resolve|name resolution failure)",
                re.I,
            ),
            re.compile(r"no route to host", re.I),
        ),
    ),
    (
        "port_in_use",
        (re.compile(r"(?:address|port) already in use|bind\(\).*address already in use", re.I),),
    ),
    ("permission_denied", (re.compile(r"permission denied|operation not permitted", re.I),)),
    (
        "config_error",
        (
            re.compile(
                r"(?:invalid|missing|required).{0,50}(?:configuration|config|file|environment variable|env var)",
                re.I,
            ),
            re.compile(r"(?:configuration|config).{0,50}(?:invalid|missing|not found|error)", re.I),
            re.compile(r"(?:yaml|json).{0,40}(?:parse|syntax|decode) error", re.I),
            re.compile(r"(?:no such file or directory|file not found)", re.I),
        ),
    ),
    ("disk_full", (re.compile(r"(?:no space left on device|disk is full|filesystem full)", re.I),)),
    (
        "healthcheck_failing_not_crashing",
        (re.compile(r"health(?:check)? (?:probe )?(?:failed|failing|unhealthy)", re.I),),
    ),
)

_JVM_OOM_CLASSES = ["jvm_oom_metaspace", "jvm_oom_heap", "jvm_oom_other"]
_PRIORITY = (
    _JVM_OOM_CLASSES
    + ["oom_killed"]
    + [name for name, _ in _SIGNATURES if name not in _JVM_OOM_CLASSES]
    + ["clean_exit_restart_loop", "unknown"]
)
# Stricter than the screener, for log evidence: any bearer word, however short, and any long
# hex or base64 run.
_BEARER = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+")
_BLOB = re.compile(r"\b(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+/]{40,}={0,2})\b")
# What follows a secret key is redacted whatever it looks like. The screener passes over values
# that read as placeholders and ends one at a bracket or a semicolon; in evidence both can be a
# password. After "=" everything up to a space goes; a quoted value is the screener's.
_ASSIGNED = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key)=(?!>)\s*)(?![\"'])[^\s]+"
)
_LABELLED = re.compile(r"(?i)(\b(?:password|secret|token)\s*:\s*)[^\s,;\"']+[^\s,;]*")
# one part of a file path: a lower-case or capitalised word, perhaps numbered, or a number
_PATH_PART = re.compile(r"[a-z]{1,24}\d{0,4}|[A-Z][a-z]{1,23}\d{0,4}|\d{1,12}|")


def _inspect_object(inspect_data: Any) -> Mapping[str, Any]:
    if isinstance(inspect_data, list):
        inspect_data = inspect_data[0] if inspect_data else {}
    return inspect_data if isinstance(inspect_data, Mapping) else {}


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _safe_text(value: Any, limit: int = 120) -> str | None:
    if not isinstance(value, str):
        return None
    return value[:limit]


def _blob(match: re.Match[str]) -> str:
    """A long run is redacted, unless it reads as a path (every part between slashes a word)."""
    parts = match[0].split("/")
    if len(parts) > 2 and all(_PATH_PART.fullmatch(part) for part in parts):
        return match[0]
    return "[REDACTED]"


def _redact(line: str) -> str:
    """The whole line redacted, then cut: a cut first could split a secret from what marks it."""
    # the agents' screener, credential types only: addresses and names are what a diagnosis needs
    spans = Screener(types=SECRET_TYPES).find(line)
    for start, end, _type, _value in reversed(spans):
        line = f"{line[:start]}[REDACTED]{line[end:]}"
    line = _ASSIGNED.sub(r"\1[REDACTED]", line)
    line = _LABELLED.sub(r"\1[REDACTED]", line)
    line = _BEARER.sub(r"\1[REDACTED]", line)
    return _BLOB.sub(_blob, line)[:300]


def _matches(log_text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    lines = log_text.splitlines()
    for name, patterns in _SIGNATURES:
        hits = [line for line in lines if any(pattern.search(line) for pattern in patterns)]
        if hits:
            found[name] = [_redact(line) for line in hits[:5]]
    return found


def diagnose_container(inspect_data: Any, log_text: str | None) -> dict[str, Any]:
    """Classify a Docker inspect payload and log tail without performing I/O.

    ``log_text`` None: the log was not read, so nothing is concluded from what is not in it.
    """
    obj = _inspect_object(inspect_data)
    state = obj.get("State") if isinstance(obj.get("State"), Mapping) else {}
    host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
    policy = host.get("RestartPolicy") if isinstance(host.get("RestartPolicy"), Mapping) else {}
    health_obj = state.get("Health") if isinstance(state.get("Health"), Mapping) else {}
    raw_health = health_obj.get("Status")
    health = raw_health if raw_health in {"healthy", "unhealthy", "starting"} else "none"
    restart_count = _int_or_none(obj.get("RestartCount"))
    exit_code = _int_or_none(state.get("ExitCode"))
    oom_killed = state.get("OOMKilled") if isinstance(state.get("OOMKilled"), bool) else None
    memory_limit = _int_or_none(host.get("Memory"))
    restart_policy = _safe_text(policy.get("Name"))
    facts = {
        "restart_count": restart_count,
        "exit_code": exit_code,
        "oom_killed": oom_killed,
        "restart_policy": restart_policy,
        "memory_limit_bytes": memory_limit if memory_limit and memory_limit > 0 else None,
        "started_at": _safe_text(state.get("StartedAt")),
        "finished_at": _safe_text(state.get("FinishedAt")),
        "health": health,
    }

    log_read = isinstance(log_text, str)
    matches = _matches(log_text) if log_read else {}
    evidence_by_class = dict(matches)
    memory_evidence = bool(facts["memory_limit_bytes"])
    if oom_killed is True:
        evidence_by_class["oom_killed"] = ["inspect: State.OOMKilled=true"]
    elif exit_code == 137 and memory_evidence:
        evidence_by_class["oom_killed"] = ["inspect: ExitCode=137 with a configured memory limit"]

    if health == "unhealthy" and state.get("Running") is True:
        evidence_by_class.setdefault("healthcheck_failing_not_crashing", []).append(
            "inspect: State.Health.Status=unhealthy while container is running"
        )
    if (
        exit_code == 0
        and oom_killed is not True
        and restart_count is not None
        and restart_count > 0
        and log_read
        and not matches
    ):
        evidence_by_class["clean_exit_restart_loop"] = [
            "inspect: ExitCode=0 with RestartCount greater than zero; no known log signature"
        ]

    # Explicit JVM diagnostics outrank inspect flags. Remaining ties use a stable order.
    matched = [name for name in _PRIORITY if name in evidence_by_class]
    if matched:
        diagnosis = matched[0]
        confidence = (
            "high"
            if diagnosis in {"jvm_oom_metaspace", "jvm_oom_heap", "jvm_oom_other", "oom_killed"}
            else "medium"
        )
        evidence = evidence_by_class[diagnosis][:5]
        also_matched = matched[1:]
    else:
        diagnosis, confidence, evidence, also_matched = "unknown", "low", [], []

    checks = {
        "jvm_oom_metaspace": "Review the JVM startup options and confirm the metaspace limit against workload needs.",
        "jvm_oom_heap": "Review JVM heap sizing and the container memory budget together.",
        "jvm_oom_other": "Review the JVM memory settings and the full OutOfMemoryError context.",
        "oom_killed": "Check container memory pressure and correlate the kill with host memory events.",
        "dependency_refused": "Check that the named dependency is reachable and accepting connections during startup.",
        "port_in_use": "Identify which process owns the configured listening port.",
        "permission_denied": "Check the process user and permissions on the reported path or operation.",
        "config_error": "Check the referenced configuration, required files, and environment settings.",
        "disk_full": "Check free space and inode availability on the affected filesystem.",
        "healthcheck_failing_not_crashing": "Inspect the healthcheck command and its recent failure output.",
        "clean_exit_restart_loop": "Check the entrypoint and restart policy because the process exits successfully.",
        "unknown": "Review the complete logs and runtime events; the available evidence does not identify a cause.",
    }
    changes = {
        "jvm_oom_metaspace": "Raise the JVM `-XX:MaxMetaspaceSize` setting in jvm.config to fit the loaded classes.",
        "jvm_oom_heap": "Review the JVM `-Xmx` setting in jvm.config against the container memory limit.",
        "port_in_use": "Change the configured listen port or remove the conflicting port binding.",
        "permission_denied": "Correct the configured user or filesystem permissions for the denied path.",
        "config_error": "Correct the named configuration key, file path, or required environment setting.",
        "disk_full": "Increase the affected volume capacity or adjust the configured data retention limit.",
    }
    result = {
        "class": diagnosis,
        "confidence": confidence,
        "evidence": evidence,
        "facts": facts,
        "suggested_check": checks[diagnosis],
        "suggested_change": changes.get(diagnosis),
        "needs_human": diagnosis
        in {"unknown", "jvm_oom_other", "dependency_refused", "oom_killed"},
    }
    if also_matched:
        result["also_matched"] = also_matched
    return result


def main() -> int:
    """Read inspect JSON and log tail files, then print the diagnosis as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inspect_json", type=Path)
    parser.add_argument("log_tail", type=Path)
    args = parser.parse_args()
    inspect_data = json.loads(args.inspect_json.read_text(encoding="utf-8"))
    log_text = args.log_tail.read_text(encoding="utf-8")
    print(json.dumps(diagnose_container(inspect_data, log_text), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
