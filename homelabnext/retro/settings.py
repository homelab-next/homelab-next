# SPDX-License-Identifier: Apache-2.0
"""The settings of the retro job, loaded and checked.

One YAML or JSON file with closed key sets at every level: an unknown key is an error naming it.
Every bound has a hard ceiling in code; a setting above its ceiling is refused, never clamped.
The defaults are starting notes, not gates: the owner sets the real numbers at deployment.
``hnx retro sweep`` reads the same file and uses the ``lake`` and ``retro`` sections only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from math import ceil
from typing import Any
from urllib.parse import urlsplit

from homelabnext._cliargs import load_doc

from .batch import worst_case
from .indicators import Ignore
from .intake import KIND_OF_TYPE
from .model import DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS, RetroError

__all__ = [
    "CEILINGS",
    "CREDENTIAL_REF",
    "DEFAULTS",
    "DEFAULT_USER",
    "JOB_RETRO_KEYS",
    "LAKE_KEYS",
    "LAKE_REQUIRED",
    "SWEEP_RETRO_KEYS",
    "IntelSettings",
    "RunSettings",
    "load_settings",
    "read_sections",
]

CREDENTIAL_REF = "secret:retro-hunt/reader-password"
DEFAULT_USER = "retro-hunt"
LAKE_KEYS = frozenset(
    {
        "domain",
        "warehouse",
        "catalog",
        "read_catalog",
        "namespace",
        "user",
        "credential_file",
        "ca_file",
    }
)
LAKE_REQUIRED = ("domain", "warehouse", "catalog", "credential_file")
#: what ``hnx retro sweep`` reads (a person's own search)
SWEEP_RETRO_KEYS = frozenset(
    {"lookback_days", "span_days", "max_rows", "chunk_size", "ignore_domains", "ignore_networks"}
)
_JOB_ONLY = frozenset(
    {
        "statement_deadline_s", "batch_size", "max_statements_per_run", "max_runtime_s",
        "max_indicators_per_day", "max_pages_per_run", "max_entities",
        "first_days", "overlap_hours", "search_timeout_s",
    }
)  # fmt: skip
JOB_RETRO_KEYS = SWEEP_RETRO_KEYS | _JOB_ONLY
INTEL_KEYS = frozenset({"url", "key_file", "ca_file", "types"})
TOP_KEYS = frozenset({"lake", "retro", "intel", "state_dir", "baseline", "metrics_file"})

DEFAULTS: dict[str, int] = {
    "lookback_days": DEFAULT_LOOKBACK_DAYS,
    "span_days": 7,
    "statement_deadline_s": 300,
    "batch_size": 2000,
    "chunk_size": 200,
    "max_statements_per_run": 400,
    "max_runtime_s": 3000,
    "max_indicators_per_day": 20_000,
    "max_pages_per_run": 50,
    "max_entities": 50,
    "first_days": 0,
    "overlap_hours": 12,
    "search_timeout_s": 60,
}
#: the most each bound may be set to; a setting above it is refused
CEILINGS: dict[str, int] = {
    "lookback_days": MAX_LOOKBACK_DAYS,
    "span_days": 31,
    "statement_deadline_s": 900,
    "batch_size": 5000,
    "chunk_size": 400,
    "max_statements_per_run": 2000,
    "max_runtime_s": 6 * 3600,
    "max_indicators_per_day": 200_000,
    "max_pages_per_run": 500,
    "max_entities": 500,
    "first_days": 30,
    "overlap_hours": 168,
    "search_timeout_s": 600,
}
#: the least each bound may be set to, where that is not 1
_LEAST = {"first_days": 0}


@dataclass(frozen=True)
class IntelSettings:
    url: str
    key_file: str
    ca_file: str
    types: tuple[str, ...]


@dataclass(frozen=True)
class RunSettings:
    lake: Mapping[str, Any]
    intel: IntelSettings
    state_dir: str
    lookback_days: int
    span_days: int
    statement_deadline_s: int
    batch_size: int
    chunk_size: int
    max_statements_per_run: int
    max_runtime_s: int
    max_indicators_per_day: int
    max_pages_per_run: int
    max_entities: int
    #: how far back the first run reads the platform (0: it only sets the mark)
    first_days: int
    #: how far before its mark each walk starts, for attributes that arrive with an older time
    overlap_hours: int
    search_timeout_s: int
    ignore: Ignore = field(default_factory=Ignore)
    #: a textfile for the host exporter (the run's hits and its last good run); empty: none
    metrics_file: str = ""

    @property
    def catalog(self) -> str:
        return self.lake["catalog"]

    @property
    def read_catalog(self) -> str:
        return self.lake.get("read_catalog") or self.lake["catalog"]


def read_sections(path: str, *, allowed_top: frozenset[str] = TOP_KEYS):
    """The file's sections ``(lake, retro, rest)``, each a mapping, with unknown keys refused."""
    doc = load_doc(path, RetroError)
    if not isinstance(doc, dict):
        raise RetroError("settings: a mapping")
    extra = sorted(map(str, set(doc) - allowed_top))
    if extra:
        raise RetroError(f"settings: unknown key(s): {', '.join(extra)}")
    lake, retro = doc.get("lake") or {}, doc.get("retro") or {}
    if not isinstance(lake, dict) or not isinstance(retro, dict):
        raise RetroError("settings: lake and retro are mappings")
    bad = sorted(map(str, set(lake) - LAKE_KEYS))
    if bad:
        raise RetroError(f"settings: unknown key(s) in lake: {', '.join(bad)}")
    missing = [k for k in LAKE_REQUIRED if not lake.get(k)]
    if missing:
        raise RetroError(f"settings: lake.{missing[0]} is required")
    return lake, retro, doc


def _bound(retro: Mapping[str, Any], key: str) -> int:
    v = retro.get(key, DEFAULTS[key])
    least = _LEAST.get(key, 1)
    if type(v) is not int or v < least:
        raise RetroError(f"settings: retro.{key} is a whole number, at least {least}")
    if v > CEILINGS[key]:
        raise RetroError(f"settings: retro.{key} is {v}; the most it may be is {CEILINGS[key]}")
    return v


def _text(section: Mapping[str, Any], key: str, where: str) -> str:
    v = section.get(key)
    if not isinstance(v, str) or not v.strip():
        raise RetroError(f"settings: {where}.{key} is required")
    return v


def load_settings(path: str) -> RunSettings:
    """The job's settings; raises :class:`~.model.RetroError` naming the first problem."""
    lake, retro, doc = read_sections(path)
    bad = sorted(map(str, set(retro) - JOB_RETRO_KEYS))
    if bad:
        raise RetroError(f"settings: unknown key(s) in retro: {', '.join(bad)}")
    intel = doc.get("intel")
    if not isinstance(intel, dict):
        raise RetroError("settings: intel is required (a mapping)")
    bad = sorted(map(str, set(intel) - INTEL_KEYS))
    if bad:
        raise RetroError(f"settings: unknown key(s) in intel: {', '.join(bad)}")
    url = _text(intel, "url", "intel")
    if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
        raise RetroError("settings: intel.url is an https URL")
    types = intel.get("types")
    if not isinstance(types, list) or not types or not all(isinstance(t, str) for t in types):
        raise RetroError("settings: intel.types is a list of platform types")
    unmapped = [t for t in types if t not in KIND_OF_TYPE]
    if unmapped:
        raise RetroError(
            f"settings: intel.types: no kind for {', '.join(sorted(unmapped))}; "
            f"the types read are {', '.join(sorted(KIND_OF_TYPE))}"
        )
    if len(set(types)) != len(types):
        raise RetroError("settings: intel.types names a type twice")
    state_dir = _text(doc, "state_dir", "settings").strip()
    ignore = Ignore(retro.get("ignore_domains") or (), retro.get("ignore_networks") or ())
    metrics_file = doc.get("metrics_file") or ""
    if not isinstance(metrics_file, str):
        raise RetroError("settings: metrics_file is a path")
    s = RunSettings(
        metrics_file=metrics_file,
        lake=dict(lake),
        intel=IntelSettings(
            url, _text(intel, "key_file", "intel"), _text(intel, "ca_file", "intel"), tuple(types)
        ),
        state_dir=state_dir,
        ignore=ignore,
        **{k: _bound(retro, k) for k in DEFAULTS},
    )
    _check_budget(s, types)
    return s


def _check_budget(s: RunSettings, types: list[str]) -> None:
    """One batch must fit in one run, and in one day; refuse with the two numbers."""
    spans = ceil(s.lookback_days / s.span_days)
    for kind in sorted({KIND_OF_TYPE[t] for t in types}):
        need = worst_case(kind, spans=spans, batch_size=s.batch_size, chunk_size=s.chunk_size)
        if s.max_statements_per_run < need:
            raise RetroError(
                f"settings: retro.max_statements_per_run is {s.max_statements_per_run}, but one "
                f"batch of {kind} needs up to {need} statements ({spans} spans); raise it or lower "
                "batch_size, lookback_days or raise span_days"
            )
    if s.max_indicators_per_day < s.batch_size:
        raise RetroError(
            f"settings: retro.max_indicators_per_day is {s.max_indicators_per_day}, below one "
            f"batch ({s.batch_size}); no batch could ever start"
        )
