# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-config
#   kind: tool
#   purpose: Read and check the memory-files configuration.
#   owner: platform
#   trigger: [manual]
#   inputs: the configuration file
#   outputs: the checked configuration, or a refusal
#   exit:
#     "0": imported
"""The configuration file (the form is in the module's README; an example is in ``examples/``).

A message here never repeats a value or a key out of the file: ``--config`` may be pointed at the
wrong file, and that file may be a memory.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from homelabnext._paths import escape
from homelabnext._yaml import UniqueKeyLoader

from .sources import DEFAULT_EXCLUDE, KINDS, LOADED, SourceConfig, check_outside_roots

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_CALLS_PER_MINUTE = 20
DEFAULT_PAGE_MAX_BYTES = 2 * 1024 * 1024
MIN_PAGE_MAX_BYTES = 4096
MAX_PAGE_MAX_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_CONFIG_BYTES = 1024 * 1024
_SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_KEYS = {
    "state_dir",
    "key_file",
    "max_file_bytes",
    "role_table",
    "gateway_url",
    "allow_plaintext",
    "calls_per_minute",
    "page_max_bytes",
    "decided_dir",
    "sources",
}
_SOURCE_KEYS = {
    "id",
    "kind",
    "path",
    "paths",
    "glob",
    "loaded",
    "managed_by",
    "exclude",
    "receives",
}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    sources: tuple[SourceConfig, ...]
    state_dir: Path
    key_file: Path
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    #: the site's model role table; only ``screen`` needs it
    role_table: Path | None = None
    #: the gateway that serves that table; only ``screen`` sends anything to it
    gateway_url: str | None = None
    #: send over plain http to another host (a gateway listening without TLS)
    allow_plaintext: bool = False
    #: the most requests ``screen`` sends in any 60 seconds
    calls_per_minute: int = DEFAULT_CALLS_PER_MINUTE
    #: the most bytes ``page`` answers with
    page_max_bytes: int = DEFAULT_PAGE_MAX_BYTES
    #: decided proposal notes and holds; only ``take-out`` and ``put-back`` need it
    decided_dir: Path | None = None

    @property
    def taken_dir(self) -> Path:
        """The private store of what is taken out. It holds text and is not rebuilt."""
        return self.state_dir / "taken"

    @property
    def index_file(self) -> Path:
        return self.state_dir / "index.sqlite"


def _path(value: Any, base: Path, where: str) -> str:
    if not isinstance(value, str) or not value or "\0" in value:
        raise ConfigError(f"{where}: a path is expected")
    return os.path.normpath(base / os.path.expanduser(value))


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where}: a list of strings is expected")
    return tuple(value)


def _source(raw: Any, base: Path, n: int) -> SourceConfig:
    where = f"source {n}"
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{where}: a mapping is expected")
    sid = raw.get("id")
    if not isinstance(sid, str) or not _SOURCE_ID.fullmatch(sid):
        raise ConfigError(f"{where}: id is lower-case letters, digits, - and _ (at most 32)")
    where = f"source {sid}"
    if set(raw) - _SOURCE_KEYS:
        raise ConfigError(f"{where}: an unknown key")
    kind = raw.get("kind")
    if kind not in KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(KINDS)}")
    loaded = raw.get("loaded")
    if loaded is not None and loaded not in LOADED:
        raise ConfigError(f"{where}: loaded must be one of {', '.join(LOADED)}")
    managed_by = raw.get("managed_by")
    if managed_by is not None and (not isinstance(managed_by, str) or not managed_by):
        raise ConfigError(f"{where}: managed_by is a text")
    pattern = raw.get("glob", "**/*.md")
    if not isinstance(pattern, str) or pattern.startswith("/") or ".." in pattern.split("/"):
        raise ConfigError(f"{where}: glob is a pattern below path")
    path, paths = None, ()
    if kind == "files":
        if "path" in raw or not raw.get("paths"):
            raise ConfigError(f"{where}: kind files takes paths, not path")
        paths = tuple(_path(p, base, where) for p in _strings(raw["paths"], where))
    else:
        if "paths" in raw:
            raise ConfigError(f"{where}: kind {kind} takes path, not paths")
        path = _path(raw.get("path"), base, where)
    exclude = _strings(raw["exclude"], where) if "exclude" in raw else DEFAULT_EXCLUDE
    receives, senders = _receives(raw, base, where, path, paths)
    return SourceConfig(
        sid, kind, path, paths, pattern, loaded, managed_by, exclude, receives, senders
    )


def _receives(
    raw: Mapping[str, Any], base: Path, where: str, path: str | None, paths: tuple[str, ...]
) -> tuple[str | None, tuple[str, ...]]:
    """(the file that takes sent entries, who may send) of a source; whether the file exists
    and the source reads it is checked when it is used."""
    if "receives" not in raw:
        return None, ()
    value = raw["receives"]
    if not isinstance(value, Mapping) or set(value) != {"file", "from"}:
        raise ConfigError(f"{where}: receives takes file and from")
    if "managed_by" in raw:
        raise ConfigError(f"{where}: a source that a deploy writes (managed_by) cannot receive")
    senders = _strings(value["from"], f"{where}: receives.from")
    if not senders:
        raise ConfigError(f"{where}: receives.from names no source")
    if path is None:
        file = _path(value["file"], base, f"{where}: receives.file")
        if file not in paths or any(c in file for c in "*?["):
            raise ConfigError(f"{where}: receives.file is one of paths, with no wildcard")
        return file, senders
    name = value["file"]
    bad = not isinstance(name, str) or not name or "\0" in name
    if bad or name.startswith(("/", "~")) or ".." in name.split("/"):
        raise ConfigError(f"{where}: receives.file is a file below path")
    return os.path.normpath(os.path.join(path, name)), senders


def load_config(file: str | Path) -> Config:
    """Read and check ``file``; relative paths in it are relative to its folder."""
    p = Path(file)
    try:
        with p.open("rb") as f:
            data = f.read(_MAX_CONFIG_BYTES + 1)
        if len(data) > _MAX_CONFIG_BYTES:
            raise ConfigError("the configuration file is too large")
        raw = yaml.load(data.decode("utf-8"), Loader=UniqueKeyLoader)
    except OSError as exc:
        raise ConfigError(f"cannot read the configuration file: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError("the configuration file is not UTF-8") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        at = f" (line {mark.line + 1})" if mark else ""
        raise ConfigError(f"the configuration file is not valid YAML{at}") from None
    if not isinstance(raw, Mapping):
        raise ConfigError("the configuration file is not a mapping")
    if set(raw) - _KEYS:
        raise ConfigError("the configuration file has an unknown key")
    listed = raw.get("sources")
    if not isinstance(listed, list) or not listed:
        raise ConfigError("no sources configured")
    base = p.resolve().parent
    sources = tuple(_source(s, base, n) for n, s in enumerate(listed, 1))
    if len({s.id for s in sources}) != len(sources):
        raise ConfigError("source ids must be unique")
    ids = {s.id for s in sources}
    for s in sources:
        if set(s.receives_from) - (ids - {s.id}):
            raise ConfigError(f"source {s.id}: receives.from names itself or an unknown source")
    state_dir = Path(_path(raw.get("state_dir"), base, "state_dir"))
    key_file = (
        Path(_path(raw["key_file"], base, "key_file"))
        if "key_file" in raw
        else state_dir / "site.key"
    )
    limit = raw.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)
    if type(limit) is not int or not 0 < limit <= MAX_FILE_BYTES:
        raise ConfigError(f"max_file_bytes is a number from 1 to {MAX_FILE_BYTES}")
    index = state_dir / "index.sqlite"
    problems = check_outside_roots(sources, state_dir, key_file)
    # a link in the state folder must not lead the index or the key into a scanned one
    problems += check_outside_roots(sources, index.resolve().parent, key_file.resolve())
    # a link must not lead the store of text into a scanned folder
    taken = (state_dir / "taken").resolve()
    problems += check_outside_roots(sources, taken, key_file.resolve())
    if problems:
        raise ConfigError("; ".join(sorted(set(problems))))
    table = Path(_path(raw["role_table"], base, "role_table")) if "role_table" in raw else None
    url, plain = raw.get("gateway_url"), raw.get("allow_plaintext", False)
    if url is not None and not isinstance(url, str):
        raise ConfigError("gateway_url is a URL")
    if type(plain) is not bool:
        raise ConfigError("allow_plaintext is true or false")
    rate = raw.get("calls_per_minute", DEFAULT_CALLS_PER_MINUTE)
    if type(rate) is not int or rate < 1:
        raise ConfigError("calls_per_minute is a whole number from 1")
    most = raw.get("page_max_bytes", DEFAULT_PAGE_MAX_BYTES)
    if type(most) is not int or not MIN_PAGE_MAX_BYTES <= most <= MAX_PAGE_MAX_BYTES:
        raise ConfigError(
            f"page_max_bytes is a number from {MIN_PAGE_MAX_BYTES} to {MAX_PAGE_MAX_BYTES}"
        )
    decided = None
    if "decided_dir" in raw:
        decided = Path(_path(raw["decided_dir"], base, "decided_dir"))
        # whoever can write an approved note there can have a memory removed
        for src in sources:
            for root in src.roots():
                inside = escape(root, decided, absolute=True) is None
                if inside or escape(decided, root, absolute=True) is None:
                    raise ConfigError(f"decided_dir and source {src.id} overlap")
    return Config(sources, state_dir, key_file, limit, table, url, plain, rate, most, decided)
