# SPDX-License-Identifier: Apache-2.0
"""The part of an agent's acceptance contract that ``hnx vault mcp`` can hold a finding to before it
writes it (docs/mcp.md, "A finding that does not fit its contract").

The contract is the controller's own file (``orchestrator/internal/accept``, the one that judges the
run afterwards); nothing is listed a second time here. What is known when ``write_finding`` is
called is applied, with the meaning the Go verifier gives it: a ``finding`` check's
``required_front_matter`` and ``values`` for the keys the tool writes, and a ``front_matter`` check's
list, ``min_items``, ``item_fields``, ``verdict_one_of`` and ``row_rules``. The answer's last line,
the number of findings and ``consistency`` need the run's end and stay the controller's.
``orchestrator/internal/accept/testdata/finding_rows.json`` holds examples that the tests of both
read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: the front-matter keys of a finding that the caller decides
FINDING_KEYS = ("title", "status", "severity", "escalate")
#: the front-matter keys ``write_finding`` writes for every finding, and the lists it may write
_ALWAYS = ("type", "agent", "date", "time")
_LISTS = ("items", "guests")
_WRITTEN = frozenset((*FINDING_KEYS, *_ALWAYS, *_LISTS))
_COMMON = {"id", "kind", "message", "what"}
#: the keys of each check kind: the Go loader's closed set (``kindFields`` in contract.go)
_KIND_KEYS = {
    "finding": {"min", "max", "count", "path_prefix", "required_front_matter", "values"},
    "answer_last_line": {"in", "one_of"},
    "front_matter": {
        "of",
        "required",
        "list",
        "min_items",
        "item_fields",
        "item_types",
        "verdict_one_of",
        "consistency",
        "row_rules",
    },
    "consistency": {"rules"},
    "answer_field": {"field", "one_of", "line_matches", "no_line_matches"},
}
_TOP_KEYS = {"schema_version", "agent_key", "system", "mode", "shadow_from", "checks"}
#: ``item_types`` texts that only name a type: they say nothing about what belongs in the field
_BARE_TYPES = {"string", "number", "boolean", "integer"}
_NAMES_SHOWN = 8
_PROBLEMS_SHOWN = 8


class ContractError(ValueError):
    """The contract file is missing, broken or asks for something the tool cannot write."""


@dataclass(frozen=True)
class Problem:
    check: str
    kind: str  # a short token for the log: missing, value, rule, list, too-few, not-a-row
    field: str  # a field name of the contract, or the rule's id
    text: str  # what is expected, from the contract
    row: int | None = None  # from 0; None: the finding's own fields or its list


@dataclass(frozen=True)
class Contract:
    agent: str
    checks: tuple[Mapping[str, Any], ...]

    def _of(self, kind: str) -> list[Mapping[str, Any]]:
        return [c for c in self.checks if c["kind"] == kind]

    def list_checks(self) -> list[Mapping[str, Any]]:
        return [c for c in self._of("front_matter") if "list" in c]

    @property
    def list_name(self) -> str | None:
        return next((c["list"] for c in self.list_checks()), None)

    def values(self, key: str) -> list[Any] | None:
        """The values a ``finding`` check allows for ``key``, or None."""
        return next(
            (c["values"][key] for c in self._of("finding") if key in c.get("values", {})), None
        )

    def row_fields(self) -> list[str]:
        return list(dict.fromkeys(f for c in self.list_checks() for f in c["item_fields"]))

    def verdicts(self) -> list[str] | None:
        return next(
            (c["verdict_one_of"] for c in self.list_checks() if "verdict_one_of" in c), None
        )

    def field_text(self, field: str) -> str:
        """The contract's own words for a row field (``item_types``), '' when it only names a type."""
        for c in self.list_checks():
            text = str(c.get("item_types", {}).get(field, ""))
            if text and text not in _BARE_TYPES:
                return text
        return ""

    # -- judging

    def takes_null(self, field: str, row: Mapping[str, Any]) -> bool:
        """Whether no row rule that names ``field`` refuses ``row`` with that field null."""
        nulled = {**row, field: None}
        return all(
            holds(rule, nulled)
            for c in self.list_checks()
            for rule in c.get("row_rules", [])
            if field in (rule.get("iff_null") or [(rule.get("require") or {}).get("field")])
        )

    def wants_a_value(self, field: str) -> bool:
        """Whether a row rule asks for ``field`` (under some verdict) and none asks for its null: a
        row can then always carry it, and the tool's form asks for it in every row."""
        rules = [r for c in self.list_checks() for r in c.get("row_rules", [])]
        needs = [r["require"] for r in rules if r.get("require", {}).get("field") == field]
        return any(n.get("not_null") for n in needs) and not (
            any(n.get("null") for n in needs) or any(field in r.get("iff_null", ()) for r in rules)
        )

    def problems(self, front: Mapping[str, Any]) -> list[Problem]:
        """What the controller would reject in a finding with this front matter."""
        out: list[Problem] = []
        for c in self._of("finding"):
            for key in c.get("required_front_matter", []):
                if key in (*FINDING_KEYS, *_LISTS) and front.get(key) is None:
                    out.append(Problem(c["id"], "missing", key, "it is required"))
            for key, allowed in c.get("values", {}).items():
                if key in FINDING_KEYS and (key not in front or not _among(front[key], allowed)):
                    text = f"allowed: {_listed(allowed)}"
                    out.append(Problem(c["id"], "value", key, text))
        for c in self._of("front_matter"):
            if "list" not in c:
                out += [
                    Problem(c["id"], "missing", k, "it is required")
                    for k in c["required"]
                    if k in (*FINDING_KEYS, *_LISTS) and front.get(k) is None
                ]
                continue
            out += self._rows(c, front)
        return out

    def _rows(self, c: Mapping[str, Any], front: Mapping[str, Any]) -> list[Problem]:
        check, name = c["id"], c["list"]
        rows = front.get(name)
        if not isinstance(rows, list):
            about = c.get("what") or c.get("message") or ""
            text = f'send items_key "{name}" and items (a list of rows)'
            return [Problem(check, "list", name, f"{text}. {about}".strip())]
        out: list[Problem] = []
        if len(rows) < c.get("min_items", 0):
            text = f"at least {c['min_items']} row(s), one per thing judged"
            out.append(Problem(check, "too-few", name, text))
        for i, row in enumerate(rows):
            if not isinstance(row, Mapping):
                out.append(Problem(check, "not-a-row", name, "a row is an object", i))
                continue
            for field in c["item_fields"]:
                if field not in row:
                    out.append(Problem(check, "missing", field, self._expected(c, field), i))
            verdicts = c.get("verdict_one_of")
            if verdicts and "verdict" in row and _go_str(row["verdict"]) not in verdicts:
                out.append(Problem(check, "value", "verdict", f"allowed: {_listed(verdicts)}", i))
            for rule in c.get("row_rules", []):
                if not holds(rule, row):
                    out.append(Problem(check, "rule", rule["id"], rule_text(rule), i))
        return out

    def _expected(self, c: Mapping[str, Any], field: str) -> str:
        if field == "verdict" and c.get("verdict_one_of"):
            return f"allowed: {_listed(c['verdict_one_of'])}"
        text = self.field_text(field)
        for rule in c.get("row_rules", []):
            if (rule.get("require") or {}).get("field") == field and "not_in" in rule["require"]:
                text = f"{text}; {rule_text(rule)}" if text else rule_text(rule)
        return text or "every row has it"

    # -- what the model is told

    def describe(self) -> str:
        """The contract's demands on a finding, for the tool's description. '' when there are none."""
        parts = []
        for key in FINDING_KEYS:
            if (allowed := self.values(key)) is not None:
                parts.append(f"{key} is one of {_listed(allowed)}")
        for c in self.list_checks():
            rows = f'items_key "{c["list"]}", items required'
            if c.get("min_items"):
                rows += f" with at least {c['min_items']} row(s)"
            parts.append(rows)
            fields = []
            for f in c["item_fields"]:
                if f == "verdict" and c.get("verdict_one_of"):
                    fields.append(f"verdict (one of {_listed(c['verdict_one_of'])})")
                else:
                    text = self.field_text(f)
                    fields.append(f"{f} ({text})" if text else f)
            parts.append(f"EVERY row has, each under its own key: {', '.join(fields)}")
            parts += [rule_text(r) for r in c.get("row_rules", [])]
        if not parts:
            return ""
        return (
            " YOUR CONTRACT, a finding that does not fit it is not written (correct what the answer "
            f"names and send it again): {'; '.join(parts)}."
        )

    def unwritable_keys(self) -> list[str]:
        """Front-matter keys the contract asks of a finding that ``write_finding`` never writes."""
        asked = []
        for c in self.checks:
            if c["kind"] == "finding":
                asked += [*c.get("required_front_matter", []), *c.get("values", {})]
            elif c["kind"] == "front_matter":
                asked += c.get("required", [])
        return sorted({str(k) for k in asked} - _WRITTEN)


def _go_str(v: Any) -> str:
    """``fmt.Sprint`` of a value as the Go verifier reads it from the front matter."""
    if v is None:
        return "<nil>"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e6:
        return str(int(v))
    return str(v)


def _among(v: Any, allowed: Sequence[Any]) -> bool:
    return any(_go_str(a) == _go_str(v) for a in allowed)


def holds(rule: Mapping[str, Any], row: Mapping[str, Any]) -> bool:
    """``RowRule.holds`` of verify.go: an absent field reads as null."""
    if "iff_null" in rule:
        a, b = rule["iff_null"]
        return (row.get(a) is None) == (row.get(b) is None)
    when = rule.get("when")
    if when and (row.get(when["field"]) is None or not _among(row[when["field"]], when["in"])):
        return True
    need = rule["require"]
    value = row.get(need["field"])
    if need.get("not_null"):
        return value is not None
    if need.get("null"):
        return value is None
    return value is None or not _among(value, need["not_in"])


def _listed(values: Sequence[Any]) -> str:
    return ", ".join(_go_str(v) if v != "" else '""' for v in values)


def rule_text(rule: Mapping[str, Any]) -> str:
    if "iff_null" in rule:
        return f"{rule['iff_null'][0]} and {rule['iff_null'][1]} are null together or not at all"
    need, when = rule["require"], rule.get("when")
    if need.get("not_null"):
        text = f"{need['field']} needs a value"
    elif need.get("null"):
        text = f"{need['field']} is null"
    else:
        text = f"{need['field']} is none of {_listed(need['not_in'])}"
    return (
        f"{text} when {when['field']} is {' or '.join(map(_go_str, when['in']))}" if when else text
    )


def _label(rows: Sequence[Any], i: int) -> str:
    name = rows[i].get("name") if isinstance(rows[i], Mapping) else None
    if not isinstance(name, str) or not name.strip():
        return str(i + 1)
    return f"{i + 1} ({' '.join(name.split())[:60]})"


def _some(labels: Sequence[str]) -> str:
    more = len(labels) - _NAMES_SHOWN
    text = ", ".join(labels[:_NAMES_SHOWN])
    return f"{text} and {more} more" if more > 0 else text


def explain(front: Mapping[str, Any], problems: Sequence[Problem]) -> str:
    """One line per kind of problem, naming the rows, the field and what is expected."""
    groups: dict[tuple[str, str, str], list[int]] = {}
    for p in problems:
        groups.setdefault((p.kind, p.field, p.text), [])
        if p.row is not None:
            groups[(p.kind, p.field, p.text)].append(p.row)
    rows = next((v for v in front.values() if isinstance(v, list)), [])
    lines = []
    # counted apart, so that many of the contract's problems never hide a value that cannot be written
    values = [g for g in groups.items() if g[0][0] == "bad-value"]
    others = [g for g in groups.items() if g[0][0] != "bad-value"]
    shown = others[:_PROBLEMS_SHOWN] + values[:_PROBLEMS_SHOWN]
    for (kind, fld, text), at in shown:
        where = ""
        if at:
            where = f"row{'s' if len(at) > 1 else ''} {_some([_label(rows, i) for i in at])}: "
        if kind == "bad-value":
            if not fld:
                what = text
            else:  # one row keeps the tool's own name for the place
                what = f"items[{at[0]}].{fld} {text}" if len(at) == 1 else f"`{fld}` {text}"
        elif kind == "missing":
            what = f"`{fld}` is missing ({text})"
        elif kind == "value":
            got = ""
            if not at:
                got = f" is {_go_str(front.get(fld))[:60]!r}"
            elif len(at) == 1:
                got = f" is {_go_str(rows[at[0]].get(fld))[:60]!r}"
            else:
                got = " is not allowed"
            what = f"`{fld}`{got}; {text}"
        elif kind == "rule":
            what = f"rule {fld}: {text}"
        else:
            what = f"`{fld}`: {text}"
        lines.append(f"- {where}{what}")
    if len(groups) > len(shown):
        lines.append(f"- and {len(groups) - len(shown)} more kinds of problem")
    if any(k == "missing" and any(i is not None for i in at) for (k, _, _), at in groups.items()):
        lines.append(
            "Each value goes under its own key: do not put what belongs in a missing field into "
            "not_measured_reason or another field."
        )
    return "\n".join(lines)


def check_rule(rule: Any) -> dict[str, Any]:
    if not isinstance(rule, Mapping) or set(rule) - {
        "id",
        "message",
        "when",
        "require",
        "iff_null",
    }:
        raise ContractError("a row rule has only id, message, when, require and iff_null")
    out = dict(rule)
    if not isinstance(out.get("id"), str):
        raise ContractError("a row rule has an id")
    if "iff_null" in out:
        names = out["iff_null"]
        if not (
            isinstance(names, list) and len(names) == 2 and all(isinstance(n, str) for n in names)
        ) or ("when" in out or "require" in out):
            raise ContractError(f"row rule {out['id']}: iff_null names two fields and stands alone")
        return out
    when, need = out.get("when"), out.get("require")
    if when is not None and not (
        isinstance(when, Mapping)
        and set(when) == {"field", "in"}
        and isinstance(when["field"], str)
        and isinstance(when["in"], list)
    ):
        raise ContractError(f"row rule {out['id']}: when is a field and a list in")
    if not isinstance(need, Mapping):
        raise ContractError(f"row rule {out['id']}: require or iff_null is needed")
    # YAML reads the bare key `null:` as a null key; it is the field it names (as in Go)
    need = {"null" if k is None else k: v for k, v in need.items()}
    tests = set(need) - {"field"}
    if (
        not isinstance(need.get("field"), str)
        or len(tests) != 1
        or not tests <= {"not_null", "null", "not_in"}
        or any(need[t] is not True for t in tests if t != "not_in")
    ):
        raise ContractError(f"row rule {out['id']}: require is a field and one test")
    if "not_in" in tests and not isinstance(need["not_in"], list):
        raise ContractError(f"row rule {out['id']}: not_in is a list")
    out["require"] = need
    return out


def parse(doc: Any, agent: str, row_fields: Sequence[str], list_names: Sequence[str]) -> Contract:
    """The contract in ``doc`` for ``agent``. A key this server does not know is an error, never
    silently "no rule"; so is a row field or a list that the tool cannot write."""
    if not isinstance(doc, Mapping) or set(doc) - _TOP_KEYS:
        raise ContractError("a contract has only " + ", ".join(sorted(_TOP_KEYS)))
    if doc.get("agent_key") != agent:
        raise ContractError(f"agent_key is not {agent!r}")
    checks = doc.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ContractError("checks is a list with at least one check")
    out = []
    for c in checks:
        if not isinstance(c, Mapping) or c.get("kind") not in _KIND_KEYS:
            raise ContractError(f"a check has one of the kinds {', '.join(sorted(_KIND_KEYS))}")
        if not isinstance(c.get("id"), str) or set(c) - _COMMON - _KIND_KEYS[c["kind"]]:
            raise ContractError(f"check {c.get('id')!r}: no id, or a key its kind does not have")
        c = dict(c)
        if c["kind"] == "finding":
            if not isinstance(c.get("required_front_matter", []), list) or not (
                isinstance(c.get("values", {}), Mapping)
                and all(isinstance(v, list) for v in c.get("values", {}).values())
            ):
                raise ContractError(
                    f"check {c['id']}: required_front_matter or values is malformed"
                )
        elif c["kind"] == "front_matter" and ("list" in c or "item_fields" in c):
            fields = c.get("item_fields")
            if c.get("list") not in list_names:
                raise ContractError(f"check {c['id']}: the tool writes no list but {list_names}")
            if not isinstance(fields, list) or not fields or set(fields) - set(row_fields):
                raise ContractError(f"check {c['id']}: item_fields names a field the tool has not")
            if type(c.get("min_items", 0)) is not int:
                raise ContractError(f"check {c['id']}: min_items is a number")
            if not isinstance(c.get("item_types", {}), Mapping):
                raise ContractError(f"check {c['id']}: item_types is a mapping")
            verdicts = c.get("verdict_one_of", [])
            if not isinstance(verdicts, list) or not all(isinstance(v, str) for v in verdicts):
                raise ContractError(f"check {c['id']}: verdict_one_of is a list of words")
            c["row_rules"] = [check_rule(r) for r in c.get("row_rules") or []]
        elif c["kind"] == "front_matter" and not isinstance(c.get("required"), list):
            raise ContractError(f"check {c['id']}: required is a list")
        out.append(c)
    contract = Contract(agent, tuple(out))
    if len({c["list"] for c in contract.list_checks()}) > 1:
        raise ContractError("two lists are asked for; one finding carries one")
    return contract


def _yaml_as_go_reads_it(text: str) -> Any:
    """``text`` with the verifier's reading (yaml.v3, YAML 1.2): ``yes``, ``no``, ``on`` and ``off``
    are words, a date is text, a key set twice is an error."""
    import yaml

    from homelabnext._yaml import UniqueKeyLoader

    class Loader(UniqueKeyLoader):
        pass

    dropped = ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp")
    Loader.yaml_implicit_resolvers = {
        first: [(tag, rx) for tag, rx in found if tag not in dropped]
        for first, found in UniqueKeyLoader.yaml_implicit_resolvers.items()
    }
    Loader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )
    return yaml.load(text, Loader=Loader)


def load(path: str, agent: str, row_fields: Sequence[str], list_names: Sequence[str]) -> Contract:
    """:func:`parse` of the file ``path``; :class:`ContractError` names the file, never its content."""
    import yaml

    try:
        doc = _yaml_as_go_reads_it(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ContractError(f"contract {path} cannot be read ({type(exc).__name__})") from None
    try:
        return parse(doc, agent, row_fields, list_names)
    except ContractError as exc:
        raise ContractError(f"contract {path}: {exc}") from None
    except (TypeError, KeyError, AttributeError) as exc:
        raise ContractError(f"contract {path} is malformed ({type(exc).__name__})") from None
