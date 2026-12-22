# SPDX-License-Identifier: Apache-2.0
"""The settings of the risk scorer: one YAML or JSON file, read strictly.

An unknown key, in any section, is refused with its name (a typo must not silently fall back to a
default).  Every value that is left out takes the default of the dataclass that uses it
(:class:`~homelabnext.risk.intake.IntakeConfig`, :class:`~homelabnext.risk.score.Settings`, the
limits of :func:`~homelabnext.risk.coverage.judge`).  The file holds no secret: the lake password is
a file, named here, that only its owner may read.

.. code-block:: yaml

    lake:                      # as the source census
      domain: lake.example.com
      warehouse: lakehouse
      catalog: iceberg_ro
      namespace: soc           # optional
      user: risk-score         # optional
      credential_file: /etc/hnx-modules/risk-score/credentials/reader-password
      ca_file: /etc/ssl/lake-ca.pem   # optional
    state_dir: /var/lib/hnx-modules/risk-score/state     # holds ledger.db
    expected: /etc/hnx-modules/risk-score/expected.yml
    intake:                    # all optional
      min_severity: 2
      history_hours: 168
      overlap_hours: 3
      span_hours: 6            # 1 to 6
      max_spans: 12
      max_rows: 20000
      unattributed_rules: ["product:rule"]
    coverage:                  # all optional
      silence_hours: 6
      stale_minutes: 60
      max_unlisted: 50
    expected_change:           # optional section; absent, nothing here is read or changed
      applies_file: /var/lib/hnx-modules/risk-score/applies.jsonl   # absolute; required in it
      lag_hours: 13            # how late the integrity scan may report a change
      margin_minutes: 5        # an apply counts from this long before it started
      min_hosts: 2             # hosts with the same change (2 or more)
      max_rows: 20000          # per statement; more is an error and nothing is expected
      live_paths: [/etc/cron.d]   # absolute prefixes the sensor reports at once (default: none)
      live_lag_minutes: 15     # condition 1's lag for a live path
      never_paths: [/etc/ssh]  # never expected (default: the account, sudo, ssh and pam files)
    score:                     # all optional
      confidence: 0.5
      rule_confidence: {"product:rule": 0.2}
      rule_weight: {"product:rule": 10}
      weights: {1: 5, 2: 15, 3: 30, 4: 60, 5: 90}        # by severity; merged over the defaults
      half_life_hours: {discovery: 12}                    # by tactic; merged over the defaults
      technique_cap: 100
      tactic_cap: 120
      # also: technique_others_share, default_half_life_hours, long_window_after_hours,
      # long_window_factor, minimum_points, breadth_floor, breadth_step, breadth_maximum
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext._cliargs import load_doc

from .expected import ExpectedChangeConfig
from .intake import IntakeConfig, IntakeError
from .pairs import PairsConfig
from .score import DEFAULT_HALF_LIFE_HOURS, DEFAULT_WEIGHTS, Settings

__all__ = ["RiskSettings", "SettingsError", "load_settings", "settings_from"]

WINDOWS = (24, 168)
_TOP = {
    "lake",
    "state_dir",
    "expected",
    "intake",
    "coverage",
    "score",
    "expected_change",
    "process_pairs",
}
_EXPECTED_CHANGE = {
    "applies_file",
    "lag_hours",
    "margin_minutes",
    "min_hosts",
    "max_rows",
    "live_paths",
    "live_lag_minutes",
    "never_paths",
}
_PAIRS = {
    "process_keys",
    "learn_days",
    "max_pairs_per_host",
    "backfill_days",
    "days_per_run",
    "max_rows",
}
_LAKE = {"domain", "warehouse", "catalog", "namespace", "user", "credential_file", "ca_file"}
_LAKE_REQUIRED = ("domain", "warehouse", "catalog", "credential_file")
_INTAKE = {
    "min_severity",
    "history_hours",
    "overlap_hours",
    "span_hours",
    "max_spans",
    "max_rows",
    "unattributed_rules",
}
_COVERAGE = {"silence_hours", "stale_minutes", "max_unlisted"}
_SCORE_NUMBERS = (
    "confidence",
    "default_half_life_hours",
    "long_window_after_hours",
    "long_window_factor",
    "minimum_points",
    "technique_cap",
    "technique_others_share",
    "tactic_cap",
    "breadth_floor",
    "breadth_step",
    "breadth_maximum",
)
_SCORE = {*_SCORE_NUMBERS, "rule_confidence", "rule_weight", "weights", "half_life_hours"}


class SettingsError(ValueError):
    """The settings file is not one this code accepts."""


@dataclass(frozen=True)
class RiskSettings:
    lake: Mapping[str, Any]  # as the source census reads it
    state_dir: Path
    expected: Path
    intake: IntakeConfig
    silence_hours: float
    stale_minutes: float
    max_unlisted: int
    score: Settings
    expected_change: ExpectedChangeConfig | None = None  # None: the feature is off
    process_pairs: PairsConfig | None = None  # None: the feature is off

    @property
    def catalog(self) -> str:
        return str(self.lake["catalog"])

    @property
    def ledger_path(self) -> Path:
        return self.state_dir / "ledger.db"

    @property
    def score_digest(self) -> str:
        """A short fingerprint of every number the score depends on; a run records it, so a
        later ``explain`` can say that the settings changed since a stored value was made."""
        s = self.score
        doc = {k: getattr(s, k) for k in (*_SCORE_NUMBERS, "rule_confidence", "rule_weight")}
        doc["weight_by_severity"] = {str(k): v for k, v in sorted(s.weight_by_severity.items())}
        doc["half_life_hours"] = dict(sorted(s.half_life_hours.items()))
        doc["rule_confidence"] = dict(sorted(s.rule_confidence.items()))
        doc["rule_weight"] = dict(sorted(s.rule_weight.items()))
        if self.expected_change is not None:  # a ledger without the section keeps its digest
            doc["expected_change"] = self.expected_change.digest_doc()
        return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()[:16]


def _section(doc: Mapping[str, Any], name: str, allowed: set[str]) -> Mapping[str, Any]:
    value = doc.get(name, {})
    if not isinstance(value, Mapping):
        raise SettingsError(f"settings: {name} is a mapping")
    unknown = sorted(map(str, set(value) - allowed))
    if unknown:
        raise SettingsError(f"settings: unknown key(s) in {name}: {', '.join(unknown)}")
    return value


def _number(where: str, value: Any, *, integer: bool = False) -> Any:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise SettingsError(f"settings: {where} is a number")
    if integer and (isinstance(value, float) and not value.is_integer()):
        raise SettingsError(f"settings: {where} is a whole number")
    return int(value) if integer else float(value)


def _text(where: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SettingsError(f"settings: {where} is text")
    return value


def _rule_map(where: str, value: Any) -> dict[str, float]:
    if not isinstance(value, Mapping):
        raise SettingsError(f"settings: {where} is a mapping of rule to number")
    return {_text(f"{where} key", k): _number(f"{where}[{k!r}]", v) for k, v in value.items()}


def _lake(doc: Mapping[str, Any]) -> dict[str, Any]:
    lake = dict(_section(doc, "lake", _LAKE))
    for need in _LAKE_REQUIRED:
        if need not in lake:
            raise SettingsError(f"settings: lake.{need} is required")
    return {k: _text(f"lake.{k}", v) for k, v in lake.items()}


def _score(doc: Mapping[str, Any]) -> Settings:
    raw = _section(doc, "score", _SCORE)
    kw: dict[str, Any] = {k: _number(f"score.{k}", raw[k]) for k in _SCORE_NUMBERS if k in raw}
    for key in ("rule_confidence", "rule_weight"):
        if key in raw:
            kw[key] = _rule_map(f"score.{key}", raw[key])
    if "weights" in raw:
        if not isinstance(raw["weights"], Mapping):
            raise SettingsError("settings: score.weights is a mapping of severity to number")
        weights = dict(DEFAULT_WEIGHTS)
        for k, v in raw["weights"].items():
            try:
                sev = int(k)
            except (TypeError, ValueError):
                raise SettingsError(
                    f"settings: score.weights key {k!r} is a severity 1 to 5"
                ) from None
            if not 1 <= sev <= 5 or str(sev) != str(k):
                raise SettingsError(f"settings: score.weights key {k!r} is a severity 1 to 5")
            weights[sev] = _number(f"score.weights[{k}]", v)
        kw["weight_by_severity"] = weights
    if "half_life_hours" in raw:
        given = _rule_map("score.half_life_hours", raw["half_life_hours"])
        bad = sorted(set(given) - set(DEFAULT_HALF_LIFE_HOURS))
        if bad:
            raise SettingsError(f"settings: score.half_life_hours: not a tactic: {', '.join(bad)}")
        kw["half_life_hours"] = {**DEFAULT_HALF_LIFE_HOURS, **given}
    try:
        return Settings(**kw)
    except ValueError as exc:
        raise SettingsError(f"settings: score: {exc}") from None


def _expected_change(doc: Mapping[str, Any]) -> ExpectedChangeConfig | None:
    if "expected_change" not in doc:
        return None
    raw = _section(doc, "expected_change", _EXPECTED_CHANGE)
    if "applies_file" not in raw:
        raise SettingsError("settings: expected_change.applies_file is required")
    kw: dict[str, Any] = {
        "applies_file": Path(_text("expected_change.applies_file", raw["applies_file"]))
    }
    for k in ("lag_hours", "margin_minutes", "live_lag_minutes"):
        if k in raw:
            kw[k] = _number(f"expected_change.{k}", raw[k])
    for k in ("min_hosts", "max_rows"):
        if k in raw:
            kw[k] = _number(f"expected_change.{k}", raw[k], integer=True)
    for k in ("live_paths", "never_paths"):
        if k in raw:
            if not isinstance(raw[k], list):
                raise SettingsError(f"settings: expected_change.{k} is a list of absolute paths")
            kw[k] = tuple(_text(f"expected_change.{k} entry", p) for p in raw[k])
    try:
        return ExpectedChangeConfig(**kw)
    except ValueError as exc:
        raise SettingsError(f"settings: expected_change: {exc}") from None


def _process_pairs(doc: Mapping[str, Any]) -> PairsConfig | None:
    if "process_pairs" not in doc:
        return None
    raw = _section(doc, "process_pairs", _PAIRS)
    kw: dict[str, Any] = {
        k: _number(f"process_pairs.{k}", raw[k], integer=True)
        for k in _PAIRS - {"process_keys"}
        if k in raw
    }
    if "process_keys" in raw:
        if not isinstance(raw["process_keys"], list):
            raise SettingsError("settings: process_pairs.process_keys is a list of audit rule keys")
        kw["process_keys"] = tuple(
            _text("process_pairs.process_keys entry", k) for k in raw["process_keys"]
        )
    try:
        return PairsConfig(**kw)
    except ValueError as exc:
        raise SettingsError(f"settings: process_pairs: {exc}") from None


def settings_from(doc: Any) -> RiskSettings:
    """:class:`RiskSettings` from a parsed document; anything unknown or malformed is refused."""
    if not isinstance(doc, Mapping):
        raise SettingsError("settings: the file is a mapping")
    unknown = sorted(map(str, set(doc) - _TOP))
    if unknown:
        raise SettingsError(f"settings: unknown key(s): {', '.join(unknown)}")
    for need in ("state_dir", "expected"):
        if need not in doc:
            raise SettingsError(f"settings: {need} is required")
    lake = _lake(doc)
    raw = _section(doc, "intake", _INTAKE)
    kw: dict[str, Any] = {
        k: _number(f"intake.{k}", raw[k], integer=True)
        for k in _INTAKE - {"unattributed_rules"}
        if k in raw
    }
    if "unattributed_rules" in raw:
        rules = raw["unattributed_rules"]
        if not isinstance(rules, list):
            raise SettingsError("settings: intake.unattributed_rules is a list of rule keys")
        kw["unattributed_rules"] = frozenset(
            _text("intake.unattributed_rules entry", r) for r in rules
        )
    try:
        intake = IntakeConfig(catalog=lake["catalog"], **kw)
    except (IntakeError, ValueError) as exc:
        raise SettingsError(f"settings: intake: {exc}") from None
    cov = _section(doc, "coverage", _COVERAGE)
    silence = _number("coverage.silence_hours", cov.get("silence_hours", 6))
    stale = _number("coverage.stale_minutes", cov.get("stale_minutes", 60))
    max_unlisted = _number("coverage.max_unlisted", cov.get("max_unlisted", 50), integer=True)
    if silence <= 0 or stale <= 0 or max_unlisted < 0:
        raise SettingsError("settings: coverage limits are positive")
    return RiskSettings(
        lake=lake,
        state_dir=Path(_text("state_dir", doc["state_dir"])),
        expected=Path(_text("expected", doc["expected"])),
        intake=intake,
        silence_hours=silence,
        stale_minutes=stale,
        max_unlisted=max_unlisted,
        score=_score(doc),
        expected_change=_expected_change(doc),
        process_pairs=_process_pairs(doc),
    )


def load_settings(path: str | Path) -> RiskSettings:
    """Read and check the settings file at ``path`` (YAML, or JSON when it ends in ``.json``)."""
    return settings_from(load_doc(str(path), SettingsError))
