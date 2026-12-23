# SPDX-License-Identifier: Apache-2.0
"""The settings of the agent watch: one YAML or JSON file, read strictly.

An unknown key, in any section, is refused with its name.

.. code-block:: yaml

    audit: /var/lib/hnx-broker/state/audit      # the broker's records: a folder, or an exported file
    grants: /etc/hnx-broker/manifest.yml        # the broker's manifest
    state_dir: /var/lib/hnx-modules/agent-watch # holds days/, one document a day
    findings_file: /var/log/hnx-agent-watch/findings.json   # JSON lines, for the SIEM agent
    exclude_accounts: []       # required: accounts of people this job never writes about
    lookback_days: 30          # optional: how far back a day that was not judged is judged
    expected:                  # optional: refusals that a test makes on purpose
      - name: smoke-test       # counted under this name, never a finding
        caller: profile:smoke
        action: smoke.refused
        why: The smoke test proves that an action without a grant is refused.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext._cliargs import load_doc

__all__ = ["Expected", "SettingsError", "WatchSettings", "load_settings", "settings_from"]

_PATHS = ("audit", "grants", "state_dir", "findings_file")
_KEYS = {*_PATHS, "exclude_accounts", "lookback_days", "expected"}
_EXPECTED_KEYS = {"name", "caller", "action", "why"}
_SLUG = re.compile(r"[a-z][a-z0-9-]{0,62}")
_CALLER = re.compile(r"(profile|svc):[a-z][a-z0-9-]{0,119}|uid:[0-9]{1,10}")


class SettingsError(ValueError):
    """The settings file cannot be used."""


@dataclass(frozen=True)
class Expected:
    """A refusal that is made on purpose; ``action`` is empty for an unknown caller."""

    name: str
    caller: str
    action: str
    why: str


@dataclass(frozen=True)
class WatchSettings:
    audit: Path
    grants: Path
    state_dir: Path
    findings_file: Path
    exclude_accounts: tuple[str, ...]
    lookback_days: int = 30
    expected: tuple[Expected, ...] = ()

    @property
    def days_dir(self) -> Path:
        return self.state_dir / "days"


def _known(doc: Any, allowed: set[str], what: str) -> Mapping[str, Any]:
    if not isinstance(doc, Mapping):
        raise SettingsError(f"{what} is not a mapping")
    unknown = sorted(str(k) for k in doc if k not in allowed)
    if unknown:
        raise SettingsError(f"{what}: unknown key {', '.join(unknown)}")
    return doc


def _expected(doc: Any, what: str) -> Expected:
    row = _known(doc, _EXPECTED_KEYS, what)
    if not all(isinstance(row.get(k), str) for k in _EXPECTED_KEYS):
        raise SettingsError(f"{what}: name, caller, action and why are texts, all four required")
    if not _SLUG.fullmatch(row["name"]):
        raise SettingsError(f"{what}: name is a short lower-case name")
    if not _CALLER.fullmatch(row["caller"]):
        raise SettingsError(f"{what}: caller is profile:NAME, svc:NAME or uid:NUMBER")
    if not row["why"].strip():
        raise SettingsError(f"{what}: why says what makes this refusal on purpose")
    return Expected(row["name"], row["caller"], row["action"], row["why"].strip())


def settings_from(doc: Any) -> WatchSettings:
    top = _known(doc, _KEYS, "settings")
    for key in _PATHS:
        if not isinstance(top.get(key), str) or not Path(top[key]).is_absolute():
            raise SettingsError(f"{key} is an absolute path")
    # required, so that nobody forgets the question: a site with nobody to leave out writes []
    accounts = top.get("exclude_accounts")
    if not isinstance(accounts, list) or not all(
        isinstance(a, str) and any(c.isalnum() for c in a) for a in accounts
    ):
        raise SettingsError("exclude_accounts is a list of account names, required (may be empty)")
    days = top.get("lookback_days", 30)
    if type(days) is not int or not 1 <= days <= 400:
        raise SettingsError("lookback_days is a whole number from 1 to 400")
    rows = top.get("expected", [])
    if not isinstance(rows, list):
        raise SettingsError("expected is a list")
    expected = tuple(_expected(r, f"expected[{i}]") for i, r in enumerate(rows))
    for what, seen in (
        ("name", [e.name for e in expected]),
        ("caller and action", [(e.caller, e.action) for e in expected]),
    ):
        if len(set(seen)) != len(seen):
            raise SettingsError(f"expected: the same {what} is listed twice")
    return WatchSettings(
        **{key: Path(top[key]) for key in _PATHS},
        exclude_accounts=tuple(a.strip() for a in accounts),
        lookback_days=days,
        expected=expected,
    )


def load_settings(path: str | Path) -> WatchSettings:
    return settings_from(load_doc(str(path), SettingsError))
