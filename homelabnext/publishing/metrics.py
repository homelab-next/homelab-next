# SPDX-License-Identifier: Apache-2.0
"""What a run leaves for the metrics service: a node-exporter textfile.

Numbers and gate rule names only: never an item's name, a file's name or a matched text.  A run that
ends before its report (a configuration error, a crash) writes nothing, so the age of the last run
is what shows it.  Three values outlive a run and are kept beside the other state: the last run
without a technical failure, the start of the current unbroken refusal and the notice's failed sends.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections import Counter
from collections.abc import Mapping, Set
from pathlib import Path

STATE_FILE = "run-metrics.json"
_LABEL = re.compile(r"[^a-z0-9-]")


def _previous(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return {
            k: float(doc.get(k, 0))
            for k in ("last_success", "refusing_since", "notice_send_failures")
        }
    except (OSError, ValueError, TypeError, AttributeError):
        return {"last_success": 0.0, "refusing_since": 0.0, "notice_send_failures": 0.0}


def _replace(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o644)  # the exporter runs as its own user
            fh.write(text)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def write(
    out: Path,
    state_dir: Path,
    *,
    now: float,
    refused: Mapping[str, Set[str]],
    failed: int,
    notice_failed: bool,
    absent: int = 0,
) -> None:
    """``refused``: item -> the names of the gate rules that refused it in this run."""
    state_path = state_dir / STATE_FILE
    state = _previous(state_path)
    if not failed:
        state["last_success"] = now
    # a run with a technical failure or an absent source may not have judged everything: it never
    # ends a refusal
    if refused:
        state["refusing_since"] = state["refusing_since"] or now
    elif not failed and not absent:
        state["refusing_since"] = 0.0
    state["notice_send_failures"] += int(notice_failed)
    by_rule = Counter(_LABEL.sub("-", rule) for rules in refused.values() for rule in rules)
    lines: list[str] = []

    def metric(name: str, kind: str, help_: str, samples: list[tuple[str, float]]) -> None:
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} {kind}")
        lines.extend(f"{name}{labels} {value:.0f}" for labels, value in samples)

    metric(
        "hnx_publishing_last_run_timestamp_seconds",
        "gauge",
        "End of the last run that reached its report.",
        [("", now)],
    )
    metric(
        "hnx_publishing_last_success_timestamp_seconds",
        "gauge",
        "End of the last run without a technical failure (a refusal is not one); 0: none yet.",
        [("", state["last_success"])],
    )
    metric(
        "hnx_publishing_refusing_since_timestamp_seconds",
        "gauge",
        "Since when every run has had a refused item; 0: nothing is refused.",
        [("", state["refusing_since"])],
    )
    metric(
        "hnx_publishing_items_refused",
        "gauge",
        "Items the gate refused in the last run.",
        [("", len(refused))],
    )
    if by_rule:
        metric(
            "hnx_publishing_items_refused_by_rule",
            "gauge",
            "Items refused in the last run, by gate rule (one item can be refused by several).",
            [(f'{{rule="{rule}"}}', n) for rule, n in sorted(by_rule.items())],
        )
    metric(
        "hnx_publishing_items_failed",
        "gauge",
        "Items or sources the last run could not handle for a technical reason.",
        [("", failed)],
    )
    metric(
        "hnx_publishing_sources_absent",
        "gauge",
        "Configured source directories that were not there in the last run.",
        [("", absent)],
    )
    metric(
        "hnx_publishing_notice_send_failed",
        "gauge",
        "1: the last run had a notice to send and could not.",
        [("", int(notice_failed))],
    )
    metric(
        "hnx_publishing_notice_send_failures_total",
        "counter",
        "Notices that could not be sent.",
        [("", state["notice_send_failures"])],
    )
    _replace(state_path, json.dumps(state, sort_keys=True) + "\n")
    _replace(out, "\n".join(lines) + "\n")
