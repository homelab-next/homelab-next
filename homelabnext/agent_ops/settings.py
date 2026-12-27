# SPDX-License-Identifier: Apache-2.0
"""The settings of ``agent-ops``: one YAML or JSON file, read strictly. Secrets are names
(``secret:<name>``), delivered in their variables; ``env_file`` (owner-only) may hold those."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import load_doc

from .judge import Limits

__all__ = ["Settings", "SettingsError", "load_env", "load_settings", "settings_from"]

_SECTIONS = {
    "lake": {"domain", "warehouse", "catalog", "user", "password_secret", "ca_file"},
    "gateway": {"url", "key", "ca_file", "allow_plaintext"},
    "controller": {"url", "token", "ca_file", "allow_plaintext"},
    "events": {
        "stream", "subject_prefix", "api_prefix", "user", "password_secret", "ca_file",
        "allow_plaintext",
    },
}  # fmt: skip
_TOP = {
    *_SECTIONS, "broker_audit", "profiles_dir", "schema_dir", "env_file", "measure_from",
    "run_binding_required_from", "gateway_tag_prefix", "settle_s", "window_s", "lookback_s", "tlp",
}  # fmt: skip
_DAY = re.compile(r"\d{4}-\d\d-\d\d")
_ENV = re.compile(r"(HNX_[A-Z0-9_]+)=(.*)")
TLP = ("green", "amber", "amber+strict", "red")


class SettingsError(ValueError):
    """The settings cannot be used."""


@dataclass(frozen=True)
class Settings:
    lake: Mapping[str, Any]
    gateway: Mapping[str, Any]
    controller: Mapping[str, Any]
    events: Mapping[str, Any]
    broker_audit: Path
    profiles_dir: Path
    schema_dir: Path
    env_file: Path | None
    limits: Limits
    lookback_s: int
    tlp: str


def _known(doc: Any, allowed: set[str], what: str) -> Mapping[str, Any]:
    if not isinstance(doc, Mapping):
        raise SettingsError(f"{what} is not a mapping")
    unknown = sorted(str(k) for k in doc if k not in allowed)
    if unknown:
        raise SettingsError(f"{what}: unknown key {', '.join(unknown)}")
    return doc


def _day(value: Any, what: str) -> str:
    text = value.isoformat() if isinstance(value, date) else value
    try:
        if not isinstance(text, str) or not _DAY.fullmatch(text):
            raise ValueError
        date.fromisoformat(text)
    except ValueError:
        raise SettingsError(f"{what} is a day, YYYY-MM-DD") from None
    return text


def _seconds(top: Mapping[str, Any], key: str, default: int) -> int:
    value = top.get(key, default)
    if type(value) is not int or not 60 <= value <= 30 * 86400:
        raise SettingsError(f"{key} is a whole number of seconds, 60 to 30 days")
    return value


def limits_from(top: Mapping[str, Any]) -> Limits:
    since = _day(top.get("measure_from"), "measure_from")
    binding = top.get("run_binding_required_from")
    prefix = top.get("gateway_tag_prefix", "")
    if not isinstance(prefix, str):
        raise SettingsError("gateway_tag_prefix is a text")
    return Limits(
        measure_from=datetime.fromisoformat(since).replace(tzinfo=UTC),
        window_s=_seconds(top, "window_s", 86400),
        settle_s=_seconds(top, "settle_s", 3600),
        binding_from=_day(binding, "run_binding_required_from") if binding else None,
        tag_prefix=prefix,
    )


def settings_from(doc: Any) -> Settings:
    top = _known(doc, _TOP, "settings")
    sections = {name: _known(top.get(name), keys, name) for name, keys in _SECTIONS.items()}
    for name, needed in (
        ("lake", ("domain", "warehouse", "catalog", "password_secret")),
        ("gateway", ("url",)),
        ("controller", ("url", "token")),
    ):
        for key in needed:
            if not isinstance(sections[name].get(key), str) or not sections[name][key]:
                raise SettingsError(f"{name}.{key} is required")
    paths = {}
    for key in ("broker_audit", "profiles_dir", "schema_dir", "env_file"):
        value = top.get(key)
        if value is None and key == "env_file":
            paths[key] = None
        elif not isinstance(value, str) or not Path(value).is_absolute():
            raise SettingsError(f"{key} is an absolute path")
        else:
            paths[key] = Path(value)
    tlp = top.get("tlp", "red")
    if tlp not in TLP:
        raise SettingsError(f"tlp is one of {', '.join(TLP)} (a span is never clear)")
    return Settings(
        **sections,
        **paths,
        limits=limits_from(top),
        lookback_s=_seconds(top, "lookback_s", 2 * 86400),
        tlp=tlp,
    )


def load_settings(path: str | Path) -> Settings:
    return settings_from(load_doc(str(path), SettingsError))


def load_env(path: Path, env: dict[str, str] | None = None) -> None:
    """Add the ``HNX_*=value`` lines of an owner-only file to the environment."""
    env = os.environ if env is None else env
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            if stat.S_IMODE(os.fstat(handle.fileno()).st_mode) & 0o077:
                raise SettingsError("env_file is readable by others: refused")
            lines = handle.read(65536).splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise SettingsError(f"env_file cannot be read ({type(exc).__name__})") from None
    for line in lines:
        match = _ENV.fullmatch(line.strip())
        if match:
            env.setdefault(match[1], match[2].strip().strip('"'))
