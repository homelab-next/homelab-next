# SPDX-License-Identifier: Apache-2.0
"""The settings of the daily brief: one YAML or JSON file, read strictly.

An unknown key, in any section, is refused with its name.  The file holds no secret: the lake
password is a file, named here, that only its owner may read.

.. code-block:: yaml

    lake:
      domain: lake.example.com
      warehouse: lakehouse
      catalog: iceberg_ro
      namespace: soc           # optional
      user: daily-brief        # optional
      credential_file: /etc/hnx-modules/daily-brief/credentials/reader-password
      ca_file: /etc/ssl/lake-ca.pem   # optional
    state_dir: /var/lib/hnx-modules/daily-brief      # holds briefs/
    window_end_hour: 12        # optional; the brief covers the 24 hours that end here (UTC)
    fired: {bar: 3, max_rows: 20000, show: 50, stale_hours: 6,     # all optional
            private_hosts: [host-x]}   # their findings are counted; titles are not copied
    blind_spots:               # all optional
      max_names: 2000
      stale_hours: 2           # no event from anyone for this long before the end is stale
      not_covered:             # written by the operator; shown as theirs
        - "Router logs arrive as plain syslog."
    notices:                   # optional; lines of "Needs you" from the metrics service
      url: http://metrics.example.com      # http or https, no login
      items:                   # at most 8
        - {name: late-backups, query: 'backup_late == 1', label: job, text: Backups late}
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext._cliargs import load_doc

__all__ = [
    "BlindConfig",
    "BriefSettings",
    "FiredConfig",
    "Notice",
    "NoticeConfig",
    "SettingsError",
    "load_settings",
]

MAX_NOT_COVERED = 10
MAX_NOTICES = 8


class SettingsError(ValueError):
    """The settings file cannot be used."""


@dataclass(frozen=True)
class FiredConfig:
    bar: int = 3
    max_rows: int = 20000
    show: int = 50
    stale_hours: int = 6
    #: hosts whose findings are counted and named, but whose titles are never copied
    private_hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class BlindConfig:
    max_names: int = 2000
    stale_hours: int = 2
    not_covered: tuple[str, ...] = ()


@dataclass(frozen=True)
class Notice:
    name: str
    query: str
    label: str
    text: str


@dataclass(frozen=True)
class NoticeConfig:
    url: str = ""
    items: tuple[Notice, ...] = ()


@dataclass(frozen=True)
class BriefSettings:
    lake: Mapping[str, Any]
    state_dir: Path
    window_end_hour: int = 12
    fired: FiredConfig = field(default_factory=FiredConfig)
    blind: BlindConfig = field(default_factory=BlindConfig)
    notices: NoticeConfig = field(default_factory=NoticeConfig)

    @property
    def briefs_dir(self) -> Path:
        return self.state_dir / "briefs"


def _section(doc: Any, name: str, allowed: set[str]) -> Mapping[str, Any]:
    if not isinstance(doc, Mapping):
        raise SettingsError(f"{name} is not a mapping")
    unknown = sorted(str(k) for k in doc if k not in allowed)
    if unknown:
        raise SettingsError(f"{name}: unknown key {', '.join(unknown)}")
    return doc


def _int(doc: Mapping[str, Any], key: str, default: int, lo: int, hi: int, name: str) -> int:
    value = doc.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise SettingsError(f"{name}.{key} is a whole number from {lo} to {hi}")
    return value


def _url(value: Any) -> str:
    try:
        parts = urllib.parse.urlsplit(value)
        ok = (
            value.isascii()
            and value.isprintable()
            and not any(c in value for c in " @?#\\")
            and parts.scheme in ("http", "https")
            and bool(parts.hostname)
            and parts.port != 0  # reading the port also refuses one that is no number
        )
    except (AttributeError, TypeError, ValueError):
        ok = False
    if not ok:
        raise SettingsError("notices.url is an http or https address without a login or a query")
    return value


def _line(doc: Mapping[str, Any], key: str, limit: int, name: str) -> str:
    value = doc.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise SettingsError(f"{name}.{key} is 1 to {limit} characters")
    return value.strip()


def _notices(doc: Any) -> NoticeConfig:
    top = _section(doc, "notices", {"url", "items"})
    items = top.get("items", [])
    if not isinstance(items, list) or len(items) > MAX_NOTICES:
        raise SettingsError(f"notices.items is a list of at most {MAX_NOTICES}")
    found = []
    for i, raw in enumerate(items):
        where = f"notices.items[{i}]"
        item = _section(raw, where, {"name", "query", "label", "text"})
        notice = Notice(
            name=_line(item, "name", 40, where),
            query=_line(item, "query", 2000, where),
            label=_line(item, "label", 100, where),
            text=_line(item, "text", 120, where),
        )
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", notice.name):
            raise SettingsError(f"{where}.name is lower-case letters, digits and hyphens")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", notice.label):
            raise SettingsError(f"{where}.label is a label name")
        if not notice.text.isprintable():
            raise SettingsError(f"{where}.text is one printable line")
        if notice.name in (n.name for n in found):
            raise SettingsError(f"{where}.name is used twice")
        found.append(notice)
    url = _url(top.get("url")) if found or "url" in top else ""
    return NoticeConfig(url, tuple(found))


def settings_from(doc: Any) -> BriefSettings:
    top = _section(
        doc,
        "settings",
        {"lake", "state_dir", "window_end_hour", "fired", "blind_spots", "notices"},
    )
    lake = _section(
        top.get("lake"),
        "lake",
        {"domain", "warehouse", "catalog", "namespace", "user", "credential_file", "ca_file"},
    )
    for key in ("domain", "warehouse", "catalog", "credential_file"):
        if not isinstance(lake.get(key), str) or not lake[key]:
            raise SettingsError(f"lake.{key} is required")
    state = top.get("state_dir")
    if not isinstance(state, str) or not Path(state).is_absolute():
        raise SettingsError("state_dir is an absolute path")
    fired = _section(
        top.get("fired", {}),
        "fired",
        {"bar", "max_rows", "show", "stale_hours", "private_hosts"},
    )
    private = fired.get("private_hosts", [])
    if not isinstance(private, list) or not all(isinstance(x, str) and x for x in private):
        raise SettingsError("fired.private_hosts is a list of host names")
    blind = _section(
        top.get("blind_spots", {}), "blind_spots", {"max_names", "not_covered", "stale_hours"}
    )
    lines = blind.get("not_covered", [])
    if (
        not isinstance(lines, list)
        or len(lines) > MAX_NOT_COVERED
        or not all(isinstance(x, str) and 0 < len(x.strip()) <= 300 for x in lines)
    ):
        raise SettingsError(
            f"blind_spots.not_covered is at most {MAX_NOT_COVERED} lines of 1 to 300 characters"
        )
    return BriefSettings(
        lake=dict(lake),
        state_dir=Path(state),
        window_end_hour=_int(top, "window_end_hour", 12, 0, 23, "settings"),
        fired=FiredConfig(
            bar=_int(fired, "bar", 3, 1, 6, "fired"),
            max_rows=_int(fired, "max_rows", 20000, 1, 200000, "fired"),
            show=_int(fired, "show", 50, 1, 50, "fired"),
            stale_hours=_int(fired, "stale_hours", 6, 1, 24, "fired"),
            private_hosts=tuple(private),
        ),
        blind=BlindConfig(
            max_names=_int(blind, "max_names", 2000, 1, 100000, "blind_spots"),
            not_covered=tuple(x.strip() for x in lines),
            stale_hours=_int(blind, "stale_hours", 2, 1, 24, "blind_spots"),
        ),
        notices=_notices(top.get("notices", {})),
    )


def load_settings(path: str | Path) -> BriefSettings:
    return settings_from(load_doc(str(path), SettingsError))
