# SPDX-License-Identifier: Apache-2.0
"""Checked lookups: fixed queries of the lake MCP server, read at start from a folder.

The folder has the form of the PATH tool (``types.yaml``, ``pivots.yaml``, ``sources/*.yaml``).
A caller names a lookup and a value; the query text is the folder's, the value and the time window
are bound parameters. :func:`load_lookups` holds the whole folder to the server's checks and
raises :class:`LookupsError` at the first fault; :meth:`Lookups.bind` holds one call to its
lookup's type and window. See docs/mcp-lake.md.
"""

from __future__ import annotations

import difflib
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyLoader

from .readonly import QueryRefused, _skeleton, select_only
from .sqlparams import named_params
from .tablerefs import referenced_tables

__all__ = [
    "MAX_FILE_BYTES",
    "MAX_LOOKUPS",
    "MAX_VALUE",
    "Lookup",
    "Lookups",
    "LookupsError",
    "load_lookups",
]

MAX_LOOKUPS = 200
MAX_FILE_BYTES = 256 * 1024
MAX_VALUE = 512
#: the longest window a setting can allow, and the one it allows when it says nothing
MAX_DAYS = 366
DEFAULT_MAX_DAYS = 31
_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
#: a folder's placeholders, and what each becomes (the engine binds every ``:name``)
_PLACEHOLDERS = {
    "{value}": ":value",
    "{window.from}": "from_iso8601_timestamp(:since)",
    "{window.to}": "from_iso8601_timestamp(:until)",
}


class LookupsError(ValueError):
    """The ``lookups`` setting or its folder is faulty."""


@dataclass(frozen=True)
class Lookup:
    id: str
    title: str
    answers: str
    sql: str
    tables: tuple[tuple[str, str], ...]
    default_days: int
    max_days: int
    # the value's type; all None for a profile lookup, which takes no value
    type_id: str | None = None
    type_title: str | None = None
    pattern: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Lookups:
    items: Mapping[str, Lookup]

    def visible(self, permits: Callable[[str, str], bool] | None) -> list[Lookup]:
        """The lookups whose every table ``permits`` (None: all of them)."""
        return [
            x
            for x in self.items.values()
            if permits is None or all(permits(s, t) for s, t in x.tables)
        ]

    def described(self, permits: Callable[[str, str], bool] | None) -> list[dict[str, Any]]:
        return [
            {
                "id": x.id,
                "title": x.title,
                "answers": x.answers,
                "value": None if x.type_id is None else {"type": x.type_id, "title": x.type_title},
                "days": {"default": x.default_days, "max": x.max_days},
            }
            for x in self.visible(permits)
        ]

    def bind(
        self,
        lookup_id: Any,
        value: Any,
        days: Any,
        permits: Callable[[str, str], bool] | None,
        now: datetime,
    ) -> tuple[Lookup, dict[str, str]]:
        """The lookup and its parameters for one call, else :class:`QueryRefused` saying what is
        allowed. A lookup the caller may not see is refused in the words used for no lookup."""
        seen = {x.id: x for x in self.visible(permits)}
        if not isinstance(lookup_id, str) or lookup_id not in seen:
            near = difflib.get_close_matches(str(lookup_id)[:64], list(seen), n=5, cutoff=0.0)
            raise QueryRefused(
                "no lookup with that id; "
                + (f"the nearest are {', '.join(near)}" if near else "there is none you may run"),
                "table_not_allowed" if lookup_id in self.items else "unknown_lookup",
            )
        found = seen[lookup_id]
        params: dict[str, str] = {}
        value = "" if value is None else value
        if found.pattern is None:
            if value != "":
                raise QueryRefused("this lookup takes no value", "params")
        else:
            if not (
                isinstance(value, str)
                and len(value) <= MAX_VALUE
                and not any(unicodedata.category(c) in ("Cc", "Cs") for c in value)
                and found.pattern.fullmatch(value)
            ):
                raise QueryRefused(
                    f"the value of {found.id} is one {found.type_title} (type {found.type_id}), "
                    f"at most {MAX_VALUE} characters",
                    "params",
                )
            params["value"] = value
        days = 0 if days is None else days
        if type(days) is not int or not 0 <= days <= found.max_days:
            raise QueryRefused(
                f"days is a whole number from 1 to {found.max_days}, or 0 for {found.default_days}",
                "params",
            )
        until = now.astimezone(UTC).replace(microsecond=0)
        since = until - timedelta(days=days or found.default_days)
        params["since"] = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        params["until"] = until.strftime("%Y-%m-%dT%H:%M:%SZ")
        return found, params


def _read(path: Path, kind: str) -> Mapping[str, Any]:
    """One file of the folder: a mapping of the ``kind`` expected there, within the size limit."""
    try:
        if not path.is_file():
            raise LookupsError(f"{path}: not a file")
        with path.open("rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise LookupsError(f"{path}: cannot read: {exc.strerror or exc}") from None
    if len(raw) > MAX_FILE_BYTES:
        raise LookupsError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
    try:
        doc = yaml.load(raw.decode("utf-8"), Loader=UniqueKeyLoader)
    except (UnicodeDecodeError, yaml.YAMLError):
        raise LookupsError(f"{path}: not YAML (UTF-8, no key twice)") from None
    if not isinstance(doc, Mapping) or doc.get("kind") != kind:
        raise LookupsError(f"{path}: the kind of this file is {kind!r}")
    return doc


def _entries(path: Path, kind: str, key: str) -> dict[str, Mapping[str, Any]]:
    """The list ``key`` of a file, by id."""
    items = _read(path, kind).get(key)
    if not isinstance(items, list):
        raise LookupsError(f"{path}: {key} is a list")
    out: dict[str, Mapping[str, Any]] = {}
    for item in items:
        name = item.get("id") if isinstance(item, Mapping) else None
        if not isinstance(name, str) or not _ID.fullmatch(name):
            raise LookupsError(f"{path}: every entry of {key} has an id of {_ID.pattern}")
        if name in out:
            raise LookupsError(f"{path}: {name}: listed twice")
        out[name] = item
    return out


def _sources(folder: Path) -> set[str]:
    """The ids of ``sources/*.yaml``."""
    out: set[str] = set()
    paths = sorted((folder / "sources").glob("*.yaml"))
    if len(paths) > MAX_LOOKUPS:
        raise LookupsError(f"{folder / 'sources'}: more than {MAX_LOOKUPS} files")
    for path in paths:
        name = _read(path, "source").get("id")
        if not isinstance(name, str) or not _ID.fullmatch(name):
            raise LookupsError(f"{path}: a source has an id of {_ID.pattern}")
        if name in out:
            raise LookupsError(f"{path}: {name}: listed twice")
        out.add(name)
    return out


def _sql(
    query: Any, takes_value: bool, catalog: str, schemas: Sequence[str]
) -> tuple[str, tuple[tuple[str, str], ...]]:
    """A folder's query as the server runs it, and the tables it reads; :class:`LookupsError`
    with the reason alone."""
    if not isinstance(query, str):
        raise LookupsError("query is required")
    if named_params(query):
        raise LookupsError("the query already has :name parameters")
    try:
        bare = _skeleton(query)
    except QueryRefused as exc:
        raise LookupsError(str(exc)) from None
    for mark in _PLACEHOLDERS:
        if query.count(mark) != bare.count(mark):
            raise LookupsError(f"{mark} stands inside a string, a quoted name or a comment")
    for mark in ("{window.from}", "{window.to}"):
        if mark not in query:
            raise LookupsError(f"the query needs {mark}")
    if ("{value}" in query) != takes_value:
        raise LookupsError(
            "the query needs {value}" if takes_value else "a profile lookup takes no {value}"
        )
    text = query
    for mark, put in _PLACEHOLDERS.items():
        text = text.replace(mark, put)
    try:
        text = select_only(text)
        left = _skeleton(text)
        if "{" in left or "}" in left:
            raise LookupsError("an unknown placeholder, or a brace outside a string")
        wanted = {"since", "until"} | ({"value"} if takes_value else set())
        if set(named_params(text)) != wanted:
            raise LookupsError("a placeholder runs into the text beside it")
        relations = referenced_tables(text)
    except QueryRefused as exc:
        raise LookupsError(str(exc)) from None
    for rel in relations:
        if rel.catalog not in (None, catalog) or rel.schema not in schemas:
            raise LookupsError(
                f"table {rel.schema}.{rel.table} is not in the settings' catalog and schemas"
            )
    return text, tuple(dict.fromkeys((r.schema, r.table) for r in relations))


def _lookup(
    item: Mapping[str, Any],
    types: Mapping[str, tuple[str, re.Pattern[str]]],
    sources: set[str],
    window: tuple[int, int],
    catalog: str,
    schemas: Sequence[str],
) -> Lookup:
    """One entry of ``pivots.yaml``; :class:`LookupsError` with the reason alone."""
    source = item.get("source")
    if not isinstance(source, str) or source not in sources:
        raise LookupsError("source names no file of sources/")
    if item.get("needs_window") is not True:
        raise LookupsError("needs_window is true")
    if "profile" in item and item["profile"] is not True:
        raise LookupsError("profile is true or absent")
    title, answers = item.get("title", item["id"]), item.get("answers", "")
    if not isinstance(title, str) or not isinstance(answers, str):
        raise LookupsError("title and answers are text")
    takes_value = "profile" not in item
    value: dict[str, Any] = {}
    if takes_value:
        kind = item.get("from")
        if not isinstance(kind, str) or kind not in types:
            raise LookupsError("from names no type of types.yaml")
        value = {"type_id": kind, "type_title": types[kind][0], "pattern": types[kind][1]}
    sql, tables = _sql(item.get("query"), takes_value, catalog, schemas)
    return Lookup(item["id"], title, answers, sql, tables, *window, **value)


def _windows(raw: Any, max_days: int) -> dict[str, tuple[int, int]]:
    if not isinstance(raw, Mapping):
        raise LookupsError("lookups: windows is {id: {default, max}}")
    out: dict[str, tuple[int, int]] = {}
    for name, item in raw.items():
        if not (
            isinstance(item, Mapping)
            and set(item) == {"default", "max"}
            and all(type(v) is int for v in item.values())
            and 1 <= item["default"] <= item["max"] <= max_days
        ):
            raise LookupsError(
                f"lookups: windows: {str(name)[:64]}: {{default, max}} with "
                f"1 <= default <= max <= {max_days}"
            )
        out[name] = (item["default"], item["max"])
    return out


def load_lookups(raw: Any, catalog: str, schemas: Sequence[str]) -> Lookups:
    """The ``lookups`` setting (``{folder, max_days?, windows?}``) and its folder, checked."""
    if not isinstance(raw, Mapping) or not {"folder"} <= set(raw) <= {
        "folder",
        "max_days",
        "windows",
    }:
        raise LookupsError("lookups is {folder, max_days?, windows?}")
    if not isinstance(raw["folder"], str) or not raw["folder"].startswith("/"):
        raise LookupsError("lookups: folder is an absolute path")
    folder = Path(raw["folder"])
    max_days = raw.get("max_days", DEFAULT_MAX_DAYS)
    if type(max_days) is not int or not 1 <= max_days <= MAX_DAYS:
        raise LookupsError(f"lookups: max_days is an integer from 1 to {MAX_DAYS}")
    windows = _windows(raw.get("windows", {}), max_days)

    types: dict[str, tuple[str, re.Pattern[str]]] = {}
    path = folder / "types.yaml"
    for name, item in _entries(path, "types", "types").items():
        title, pattern = item.get("title", name), item.get("pattern")
        if not isinstance(title, str) or not isinstance(pattern, str):
            raise LookupsError(f"{path}: type {name}: title and pattern are text")
        try:
            # ASCII: \d, \w and \b mean what they mean to the folder's own checker
            types[name] = (title, re.compile(pattern, re.ASCII))
        except re.error as exc:
            raise LookupsError(f"{path}: type {name}: pattern does not compile: {exc}") from None

    sources = _sources(folder)
    path = folder / "pivots.yaml"
    pivots = _entries(path, "pivots", "pivots")
    if len(pivots) > MAX_LOOKUPS:
        raise LookupsError(f"{path}: more than {MAX_LOOKUPS} lookups")
    unknown = sorted(str(n)[:64] for n in set(windows) - set(pivots))
    if unknown:
        raise LookupsError(f"lookups: windows names no lookup of {path}: {', '.join(unknown)}")
    out: dict[str, Lookup] = {}
    for name, item in pivots.items():
        window = windows.get(name, (1, max_days))
        try:
            out[name] = _lookup(item, types, sources, window, catalog, schemas)
        except LookupsError as exc:
            raise LookupsError(f"{path}: lookup {name}: {exc}") from None
    return Lookups(out)
