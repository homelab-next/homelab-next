# SPDX-License-Identifier: Apache-2.0
"""The record file of a lane of ``hnx vault mcp`` (docs/mcp-vault.md, "A record file"): one file,
one size, one shape, records only added. The settings declare it, the server holds each record to
it; nothing here reads or writes a file.

A shape is a mapping of field name to ``{type, ...}``: ``integer`` (``min`` and ``max``), ``date``
(``YYYY-MM-DD``, not after today), ``text`` (one line of at most ``max`` characters) and ``choice``
(``one_of``). Every record has every field; one that is ``nullable`` may be null. ``rules`` are the
row rules of an acceptance contract (:mod:`homelabnext.finding_contract`).

The file's name says how a record is written: ``.jsonl`` is one JSON object a line, ``.yml`` and
``.yaml`` the same line as an item of one YAML list.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from homelabnext import finding_contract

#: what the server writes into each record itself
STAMPS = ("written_at", "agent")
#: records one call may add
PER_CALL = 20
#: how a line of the file starts, by the end of its name
STARTS = {".jsonl": "", ".yml": "- ", ".yaml": "- "}
FIELDS_MAX = 20
TEXT_MAX = 1000
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_NOT_ONE_LINE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff\ufffe\uffff]")
_COMMON = {"type", "nullable", "about"}
_KEYS = {"integer": {"min", "max"}, "date": set(), "text": {"max"}, "choice": {"one_of"}}


class ShapeError(ValueError):
    """The settings describe no usable record file."""


@dataclass(frozen=True)
class RecordFile:
    path: str
    max_bytes: int
    fields: Mapping[str, Mapping[str, Any]]
    rules: tuple[Mapping[str, Any], ...] = ()

    def problems(self, row: Any, today: date) -> list[str]:
        """Why ``row`` is not a record of this file; empty when it is one."""
        if not isinstance(row, Mapping):
            return ["a record is an object"]
        out = [f"`{str(k)[:60]}` is not a field of a record" for k in row if k not in self.fields]
        for name, spec in self.fields.items():
            if name not in row:
                out.append(f"`{name}` is missing")
            elif not _fits(spec, row[name], today):
                out.append(f"`{name}` is {_wanted(spec)}")
        if not out:
            out = [
                finding_contract.rule_text(r)
                for r in self.rules
                if not finding_contract.holds(r, row)
            ]
        return out

    def line(self, row: Mapping[str, Any], agent: str, now: datetime) -> bytes:
        """The one line of the file for ``row``, a record without problems."""
        stamped = {"written_at": f"{now.astimezone(UTC):%Y-%m-%dT%H:%M:%S}Z", "agent": agent}
        # not escaped to ASCII: a YAML reader does not join the two halves of an escaped emoji
        text = json.dumps({**stamped, **{f: row[f] for f in self.fields}}, ensure_ascii=False)
        return f"{STARTS[_ending(self.path)]}{text}\n".encode()

    def schema(self) -> dict[str, Any]:
        """The JSON schema of one record, for the tool's input."""
        return {
            "type": "object",
            "additionalProperties": False,
            "properties": {name: _schema(spec) for name, spec in self.fields.items()},
            "required": list(self.fields),
        }

    def describe(self) -> str:
        fields = "; ".join(f"{name}: {_wanted(spec)}" for name, spec in self.fields.items())
        rules = "".join(f"; {finding_contract.rule_text(r)}" for r in self.rules)
        return f"EVERY record has each field ({fields}){rules}."


def _ending(path: str) -> str:
    return next((end for end in STARTS if path.endswith(end)), "")


def _wanted(spec: Mapping[str, Any]) -> str:
    text = {
        "integer": lambda: f"a whole number from {spec['min']} to {spec['max']}",
        "date": lambda: "a date YYYY-MM-DD, not after today",
        "text": lambda: f"one line of at most {spec['max']} characters",
        "choice": lambda: f"one of {', '.join(spec['one_of'])}",
    }[spec["type"]]()
    return f"{text}, or null" if spec.get("nullable") else text


def _fits(spec: Mapping[str, Any], value: Any, today: date) -> bool:
    if value is None:
        return bool(spec.get("nullable"))
    if spec["type"] == "integer":
        return type(value) is int and spec["min"] <= value <= spec["max"]
    if not isinstance(value, str):
        return False
    if spec["type"] == "choice":
        return value in spec["one_of"]
    if spec["type"] == "text":
        return bool(value.strip()) and len(value) <= spec["max"] and not _NOT_ONE_LINE.search(value)
    try:
        return bool(_DATE.fullmatch(value)) and date.fromisoformat(value) <= today
    except ValueError:
        return False


def _schema(spec: Mapping[str, Any]) -> dict[str, Any]:
    kind = "integer" if spec["type"] == "integer" else "string"
    out: dict[str, Any] = {"type": [kind, "null"] if spec.get("nullable") else kind}
    if spec["type"] == "integer":
        out |= {"minimum": spec["min"], "maximum": spec["max"]}
    elif spec["type"] == "text":
        out["maxLength"] = spec["max"]
    elif spec["type"] == "choice":
        out["enum"] = [*spec["one_of"], *([None] if spec.get("nullable") else [])]
    if about := spec.get("about"):
        out["description"] = about
    return out


def _field(name: Any, spec: Any) -> Mapping[str, Any]:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ShapeError(f"a field name is [a-z][a-z0-9_]{{0,63}}, not {name!r}")
    if name in STAMPS:
        raise ShapeError(f"the server sets {name}: it is no field")
    if not isinstance(spec, Mapping) or spec.get("type") not in _KEYS:
        raise ShapeError(f"field {name}: type is one of {', '.join(_KEYS)}")
    kind = spec["type"]
    if unknown := sorted(map(str, set(spec) - _COMMON - _KEYS[kind])):
        raise ShapeError(f"field {name}: unknown key(s) {unknown} for a {kind}")
    if type(spec.get("nullable", False)) is not bool:
        raise ShapeError(f"field {name}: nullable is true or false")
    if not isinstance(spec.get("about", ""), str):
        raise ShapeError(f"field {name}: about is text")
    low, high, words = spec.get("min"), spec.get("max"), spec.get("one_of")
    if kind == "integer" and not (type(low) is int and type(high) is int and low <= high):
        raise ShapeError(f"field {name}: min and max are whole numbers, min first")
    if kind == "text" and not (type(high) is int and 1 <= high <= TEXT_MAX):
        raise ShapeError(f"field {name}: max is a number of characters, at most {TEXT_MAX}")
    if kind == "choice" and not (
        isinstance(words, list) and words and all(isinstance(w, str) and w for w in words)
    ):
        raise ShapeError(f"field {name}: one_of is a list of words")
    return dict(spec)


def _rule(raw: Any, fields: Mapping[str, Any]) -> Mapping[str, Any]:
    try:
        rule = finding_contract.check_rule(raw)
    except finding_contract.ContractError as exc:
        raise ShapeError(str(exc)) from None
    named = rule.get("iff_null") or [
        part["field"] for part in (rule.get("when"), rule["require"]) if part
    ]
    if set(named) - set(fields):
        raise ShapeError(f"row rule {rule['id']} names no field of the record")
    return rule


def parse(raw: Any, path: str, max_total: int) -> RecordFile:
    """The record file that ``raw`` declares at ``path`` (checked by the caller)."""
    if not isinstance(raw, Mapping) or not (
        {"path", "max_bytes", "fields"} <= set(raw) <= {"path", "max_bytes", "fields", "rules"}
    ):
        raise ShapeError("record_file is {path, max_bytes, fields, rules?}")
    if not _ending(path):
        raise ShapeError("path ends .jsonl, .yml or .yaml")
    size = raw["max_bytes"]
    if type(size) is not int or not 1024 <= size <= max_total:
        raise ShapeError(f"max_bytes is a whole number from 1024 to {max_total}")
    fields = raw["fields"]
    if not isinstance(fields, Mapping) or not 1 <= len(fields) <= FIELDS_MAX:
        raise ShapeError(f"fields is a mapping of 1 to {FIELDS_MAX} fields")
    shape = {name: _field(name, spec) for name, spec in fields.items()}
    rules: Sequence[Any] = raw.get("rules", [])
    if not isinstance(rules, list):
        raise ShapeError("rules is a list")
    return RecordFile(path, size, shape, tuple(_rule(r, shape) for r in rules))
