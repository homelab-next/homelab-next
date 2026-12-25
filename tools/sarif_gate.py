#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: sarif-gate
#   kind: tool
#   purpose: Fail when CodeQL reports an error-level or medium-and-up security result that tools/codeql.baseline.json does not hold.
#   owner: maintainers
#   trigger: [ci:codeql/analyze, script:allowlist-ratchet]
#   inputs: the SARIF files of a directory; tools/codeql.baseline.json (--baseline); the analysed language (--language)
#   outputs: one line per new result (rule, severity, path:line, message, fingerprint) and per stale baseline entry
#   exit:
#     "0": no new result and no stale entry
#     "1": a new result, or a stale baseline entry
#     "2": could not judge (no or unreadable SARIF, a failed analysis, a result with no fingerprint, a bad baseline)
"""Gate: a new static-analysis result fails the change (ADR-0048, decision 2).

A result counts when its level is ``error`` or its ``security-severity`` is 4.0 or more.  It is
identified by rule id, path and ``partialFingerprints.primaryLocationLineHash``, so a moved line is
not new.  A result the SARIF marks as suppressed counts like any other, and its line says so.

``--language`` limits the stale check to that language's rules (each CodeQL run reads one
language); without it every baseline entry must occur.

Whatever this cannot read is an error, never a pass.  CI runs the base commit's copy of this file.

Usage:
  python tools/sarif_gate.py SARIF_DIR --baseline tools/codeql.baseline.json [--language python]
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: security-severity from which a result fails, whatever its level (CodeQL's "medium")
THRESHOLD = 4.0
LEVELS = {"none", "note", "warning", "error"}
#: the matrix language and the prefix of its rule ids
PREFIXES = {"python": "py/", "actions": "actions/", "go": "go/"}
FIELDS = ("rule", "path", "fingerprint", "reason")
#: the fingerprint of a result about a whole file, which has no line to hash
WHOLE_FILE = "file"


class GateError(Exception):
    """The gate cannot judge (exit 2)."""


@dataclass(frozen=True)
class Result:
    rule: str
    path: str
    fingerprint: str
    line: int
    level: str
    severity: float | None
    message: str
    suppressed: bool

    @property
    def key(self) -> tuple[str, str, str]:
        return self.rule, self.path, self.fingerprint

    @property
    def fails(self) -> bool:
        return self.level == "error" or (self.severity is not None and self.severity >= THRESHOLD)


def _need(value: Any, kind: type, what: str) -> Any:
    if not isinstance(value, kind):
        raise GateError(f"{what}: missing or not a {kind.__name__}")
    return value


def _get(obj: dict, key: str, kind: type, what: str) -> Any:
    """``obj[key]`` of the given type, or an empty one when the key is absent."""
    return _need(obj[key], kind, f"{what}.{key}") if key in obj else kind()


def _text(value: Any, what: str) -> str:
    if not _need(value, str, what).strip():
        raise GateError(f"{what}: empty")
    return value


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise GateError(f"{path}: unreadable: {exc}") from None


def _severity(obj: dict, what: str) -> float | None:
    value = _get(obj, "properties", dict, what).get("security-severity")
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = math.nan
    if not math.isfinite(number):
        raise GateError(f"{what}: security-severity {value!r} is not a number")
    return number


def _rules(run: dict, where: str) -> dict[str, list[dict]]:
    """Every rule the run describes, by id: the driver's and each extension's."""
    tool = _need(run.get("tool"), dict, f"{where}.tool")
    components = [_need(tool.get("driver"), dict, f"{where}.tool.driver")]
    components += _get(tool, "extensions", list, f"{where}.tool")
    rules: dict[str, list[dict]] = {}
    for component in components:
        _need(component, dict, f"{where}: a tool component")
        for rule in _get(component, "rules", list, f"{where}.tool"):
            _need(rule, dict, f"{where}: a rule")
            rules.setdefault(_text(rule.get("id"), f"{where}: a rule's id"), []).append(rule)
    return rules


def _result(raw: Any, run: dict, rules: dict[str, list[dict]], where: str) -> Result:
    _need(raw, dict, where)
    ref = _get(raw, "rule", dict, where)
    rule = _text(raw.get("ruleId") or ref.get("id"), f"{where}: ruleId")
    if rule not in rules:
        raise GateError(
            f"{where}: rule {rule} is not described in the run, its severity is unknown"
        )
    where = f"{where} ({rule})"

    locations = _need(raw.get("locations"), list, f"{where}.locations")
    if not locations:
        raise GateError(f"{where}: no location")
    first = _need(locations[0], dict, f"{where}.locations[0]")
    physical = _need(first.get("physicalLocation"), dict, f"{where}: physicalLocation")
    artifact = _need(physical.get("artifactLocation"), dict, f"{where}: artifactLocation")
    uri = artifact.get("uri")
    if uri is None:  # named by its index in the run's artifacts
        index = artifact.get("index")
        artifacts = _get(run, "artifacts", list, where)
        if isinstance(index, int) and 0 <= index < len(artifacts):
            entry = _need(artifacts[index], dict, f"{where}: an artifact")
            uri = _get(entry, "location", dict, where).get("uri")
    path = _text(uri, f"{where}: the path")
    line = _get(physical, "region", dict, where).get("startLine", 0)
    _need(line, int, f"{where}: startLine")

    level = raw.get("level")
    if level is None:
        for described in rules[rule]:
            default = _get(described, "defaultConfiguration", dict, where).get("level")
            if default is not None:
                level = default
                break
        else:
            level = "warning"
    if not isinstance(level, str) or level not in LEVELS:
        raise GateError(f"{where}: unknown level {level!r}")
    found = [_severity(o, where) for o in (raw, *rules[rule])]
    severity = max((s for s in found if s is not None), default=None)

    suppressions = _get(raw, "suppressions", list, where)
    suppressed = any(
        _need(s, dict, f"{where}: a suppression").get("status") in (None, "accepted")
        for s in suppressions
    )
    message = str(_get(raw, "message", dict, where).get("text", "")).strip()
    fingerprint = _get(raw, "partialFingerprints", dict, where).get("primaryLocationLineHash")
    if fingerprint is None and not line:
        fingerprint = WHOLE_FILE  # the action computes no line hash for a result without a line
    elif not isinstance(fingerprint, str) or not fingerprint or fingerprint == WHOLE_FILE:
        raise GateError(f"{where} at {path}:{line}: no primaryLocationLineHash fingerprint")
    return Result(
        rule,
        path,
        fingerprint,
        line,
        level,
        severity,
        message.splitlines()[0] if message else "",
        suppressed,
    )


def read_sarif(directory: Path) -> list[Result]:
    """Every result of every ``*.sarif`` file under ``directory``."""
    if not directory.is_dir():
        raise GateError(f"{directory}: not a directory, so there is no SARIF to judge")
    files = sorted(directory.rglob("*.sarif"))
    if not files:
        raise GateError(f"{directory}: no SARIF file")
    results: list[Result] = []
    for path in files:
        doc = _need(_load(path), dict, str(path))
        if doc.get("version") != "2.1.0":
            raise GateError(f"{path}: not SARIF 2.1.0")
        runs = _need(doc.get("runs"), list, f"{path}: runs")
        if not runs:
            raise GateError(f"{path}: no run")
        for number, run in enumerate(runs):
            where = f"{path.name}: runs[{number}]"
            _need(run, dict, where)
            for call in _get(run, "invocations", list, where):
                if (
                    _need(call, dict, f"{where}: an invocation").get("executionSuccessful")
                    is not True
                ):
                    raise GateError(f"{where}: the analysis did not succeed (executionSuccessful)")
            rules = _rules(run, where)
            for index, raw in enumerate(_need(run.get("results"), list, f"{where}.results")):
                results.append(_result(raw, run, rules, f"{where}.results[{index}]"))
    return results


def read_baseline(path: Path) -> list[dict[str, str]]:
    doc = _load(path)
    if not isinstance(doc, dict) or set(doc) != {"results"} or not isinstance(doc["results"], list):
        raise GateError(f'{path}: expected {{"results": [...]}}')
    seen = set()
    for index, entry in enumerate(doc["results"]):
        where = f"{path}: results[{index}]"
        if not isinstance(entry, dict) or set(entry) != set(FIELDS):
            raise GateError(f"{where}: expected exactly {', '.join(FIELDS)}")
        for field in FIELDS:
            _text(entry[field], f"{where}: {field}")
        if not entry["rule"].startswith(tuple(PREFIXES.values())):
            raise GateError(f"{where}: rule {entry['rule']} is of no analysed language")
        key = (entry["rule"], entry["path"], entry["fingerprint"])
        if key in seen:
            raise GateError(f"{where}: listed twice")
        seen.add(key)
    return doc["results"]


def _one_line(text: str) -> str:
    return " ".join(text.splitlines())


def describe(r: Result) -> str:
    severity = r.level if r.severity is None else f"{r.level}, security-severity {r.severity:g}"
    note = " (suppressed in the SARIF, counted all the same)" if r.suppressed else ""
    return _one_line(
        f"{r.rule} [{severity}] {r.path}:{r.line}: {r.message} [fingerprint {r.fingerprint}]{note}"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("sarif_dir", type=Path)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--language", choices=sorted(PREFIXES))
    args = ap.parse_args(argv)
    try:
        baseline = read_baseline(args.baseline)
        results = read_sarif(args.sarif_dir)
    except GateError as exc:
        print(f"sarif_gate: error: {_one_line(str(exc))}")
        return 2
    known = {(e["rule"], e["path"], e["fingerprint"]) for e in baseline}
    new = [r for r in results if r.fails and r.key not in known]
    occurring = {r.key for r in results}
    prefix = PREFIXES.get(args.language, "")
    stale = sorted(k for k in known - occurring if k[0].startswith(prefix))
    for r in new:
        print(f"new: {describe(r)}")
    for rule, path, fingerprint in stale:
        print(
            _one_line(
                f"stale: {rule} {path} [fingerprint {fingerprint}]: it no longer occurs, "
                "remove its baseline entry"
            )
        )
    print(f"sarif_gate: {len(results)} result(s) read, {len(new)} new, {len(stale)} stale")
    return 1 if new or stale else 0


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(errors="backslashreplace")
    raise SystemExit(main())
