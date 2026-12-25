# SPDX-License-Identifier: Apache-2.0
"""Which tables a read-only statement names: the check behind a per-caller table allowlist.

:func:`referenced_tables` reads one statement that :func:`~.readonly.select_only` has already
accepted and returns every relation it reads as ``(catalog or None, schema, table)``, so that a
server can compare them with what one caller may read. It tokenises the statement the way the
engine does (literals, comments and quoted identifiers are skipped or unquoted properly, never
searched as text) and finds a relation only where SQL can put one: after ``FROM``, after ``JOIN``,
after a comma in a ``FROM`` list, after ``TABLE`` (the query form ``TABLE schema.name``), and at the
start of a parenthesised relation. A subquery, a CTE
body, a scalar subquery and a join are therefore all seen, whatever the spelling of a name
(``"Soc"."events"``, ``soc . events``, ``lake.soc.events``).

It fails closed: anything it cannot be sure of is a :class:`~.readonly.QueryRefused`, never a
guess. That covers a name that is not ``schema.table`` (and is not a ``WITH`` name), a table
function (``FROM TABLE(...)``, anything but ``UNNEST``), a unicode-escaped identifier
(``U&"..."``), a back-quoted identifier, a character outside the SQL the lake's queries use, and
unbalanced parentheses. The engine's own access rules stay the control; this decides which of the
tables the account may read one caller may.

A ``WITH`` name is visible everywhere, as an unqualified name, so a statement that reuses a real
table's name for a CTE cannot reach the table through it: a real table is only ever named
``schema.table``, and a one-part name is a CTE or is refused.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from .readonly import QueryRefused
from .sqlparams import line_comment_end

__all__ = ["Relation", "referenced_tables"]

#: a clause that ends the ``FROM`` list of the SELECT it is in
_ENDS = frozenset(
    {
        "SELECT", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION",
        "INTERSECT", "EXCEPT", "WINDOW", "QUALIFY", "VALUES",
    }
)  # fmt: skip
#: functions whose argument list has its own ``FROM`` that is not a relation
_EXPR_FROM = frozenset({"EXTRACT", "SUBSTRING", "TRIM", "OVERLAY"})
_SPACE = " \t\n\r\f\v"
_OPERATORS = "+-*/%<>=!|&^~[]?"
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?")


@dataclass(frozen=True)
class Relation:
    """One table a statement reads: ``catalog`` is None for a ``schema.table`` name."""

    catalog: str | None
    schema: str
    table: str


@dataclass(frozen=True)
class _Tok:
    kind: str  # word, quoted, lit, param, punct, op
    text: str


def _tokens(sql: str) -> Iterator[_Tok]:
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch in _SPACE:
            i += 1
        elif sql.startswith("--", i):
            i = line_comment_end(sql, i)
        elif sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            if end < 0:
                raise QueryRefused("an unterminated comment", kind="unparsed")
            i = end + 2
        elif ch in ("'", '"'):
            if ch == '"' and sql[max(i - 2, 0) : i].lower() == "u&":
                raise QueryRefused(
                    "a unicode-escaped identifier is not accepted here", kind="unparsed"
                )
            j, parts = i + 1, []
            while True:
                if j >= n:
                    raise QueryRefused(
                        "an unterminated quoted literal or identifier", kind="unparsed"
                    )
                if sql[j] == ch:
                    if j + 1 < n and sql[j + 1] == ch:
                        parts.append(ch)
                        j += 2
                        continue
                    break
                parts.append(sql[j])
                j += 1
            yield _Tok("quoted" if ch == '"' else "lit", "".join(parts))
            i = j + 1
        elif m := _WORD.match(sql, i):
            yield _Tok("word", m.group())
            i = m.end()
        elif ch.isdigit() or (ch == "." and i + 1 < n and sql[i + 1].isdigit()):
            m = _NUMBER.match(sql, i)
            if m is None or (m.end() < n and (sql[m.end()].isalpha() or sql[m.end()] == "_")):
                raise QueryRefused("a number that is followed by letters", kind="unparsed")
            yield _Tok("lit", m.group())
            i = m.end()
        elif ch == ":":
            if sql.startswith("::", i):
                yield _Tok("op", "::")
                i += 2
            elif m := _WORD.match(sql, i + 1):
                yield _Tok("param", m.group())
                i = m.end()
            else:
                yield _Tok("op", ":")
                i += 1
        elif ch in "(),.":
            yield _Tok("punct", ch)
            i += 1
        elif ch in _OPERATORS:
            yield _Tok("op", ch)
            i += 1
        else:
            raise QueryRefused(
                "a character this server does not read in a statement", kind="unparsed"
            )


@dataclass
class _Frame:
    """One level of parentheses: whether its ``FROM`` list is open and a relation is due next."""

    in_from: bool = False
    expect: bool = False
    expr_from: bool = False


def _ctes(toks: list[_Tok]) -> set[str]:
    """The ``WITH`` names: ``name [(columns)] AS (`` after ``WITH``, ``RECURSIVE`` or a comma."""
    names: set[str] = set()
    for i, tok in enumerate(toks):
        if tok.kind not in ("word", "quoted") or i == 0:
            continue
        before = toks[i - 1]
        if not (
            (before.kind == "word" and before.text.upper() in ("WITH", "RECURSIVE"))
            or (before.kind == "punct" and before.text == ",")
        ):
            continue
        j = i + 1
        if j < len(toks) and toks[j].text == "(" and toks[j].kind == "punct":
            depth = 0
            while j < len(toks):
                if toks[j].kind == "punct":
                    depth += toks[j].text == "("
                    depth -= toks[j].text == ")"
                if depth == 0:
                    break
                j += 1
            j += 1
        if (
            j + 1 < len(toks)
            and toks[j].kind == "word"
            and toks[j].text.upper() == "AS"
            and toks[j + 1].kind == "punct"
            and toks[j + 1].text == "("
        ):
            names.add(tok.text.lower())
    return names


def referenced_tables(sql: str) -> list[Relation]:
    """Every relation ``sql`` (one accepted SELECT) reads, in order of appearance, names folded to
    lower case as the engine folds them; :class:`~.readonly.QueryRefused` for anything unsure."""
    toks = list(_tokens(sql))
    ctes = _ctes(toks)
    stack = [_Frame()]
    found: list[Relation] = []
    i = 0
    while i < len(toks):
        tok = toks[i]
        frame = stack[-1]
        prev = toks[i - 1] if i else None
        word = tok.text.upper() if tok.kind == "word" else ""
        if tok.kind == "punct" and tok.text == "(":
            inner = _Frame()
            if frame.expect:  # a subquery or a parenthesised join: a relation is due inside too
                inner.in_from = inner.expect = True
                frame.expect = False
            elif prev is not None and prev.kind == "word" and prev.text.upper() in _EXPR_FROM:
                inner.expr_from = True
            stack.append(inner)
        elif tok.kind == "punct" and tok.text == ")":
            if len(stack) == 1:
                raise QueryRefused("unbalanced parentheses", kind="unparsed")
            if stack.pop().expect:
                raise QueryRefused("a relation was expected after FROM or JOIN", kind="unparsed")
            stack[-1].expect = False
        elif frame.expect:
            if word == "LATERAL":
                pass
            elif word in _ENDS or word == "WITH":  # a subquery opening: (SELECT ...), (WITH ...)
                frame.expect = frame.in_from = False
            elif tok.kind in ("word", "quoted"):
                parts = [tok]
                while (
                    i + 2 < len(toks)
                    and toks[i + 1].kind == "punct"
                    and toks[i + 1].text == "."
                    and toks[i + 2].kind in ("word", "quoted")
                ):
                    parts.append(toks[i + 2])
                    i += 2
                call = i + 1 < len(toks) and toks[i + 1].kind == "punct" and toks[i + 1].text == "("
                if call:
                    if not (len(parts) == 1 and tok.kind == "word" and word == "UNNEST"):
                        raise QueryRefused("a table function is not accepted here", kind="unparsed")
                else:
                    names = [p.text.lower() for p in parts]
                    if len(names) == 1:
                        if names[0] not in ctes:
                            raise QueryRefused(
                                f"table {names[0][:64]!r} is not named schema.table (and is not "
                                "a WITH name)",
                                kind="unqualified_table",
                            )
                    elif len(names) == 2:
                        found.append(Relation(None, names[0], names[1]))
                    elif len(names) == 3:
                        found.append(Relation(names[0], names[1], names[2]))
                    else:
                        raise QueryRefused("a table name has at most three parts", kind="unparsed")
                frame.expect = False
            else:
                raise QueryRefused("a relation was expected after FROM or JOIN", kind="unparsed")
        elif word == "TABLE":  # the query form TABLE schema.name reads a relation too
            frame.expect = True
        elif word == "FROM":
            distinct = prev is not None and prev.kind == "word" and prev.text.upper() == "DISTINCT"
            if not (distinct or frame.expr_from):
                frame.in_from = frame.expect = True
        elif word == "JOIN":
            frame.in_from = frame.expect = True
        elif word in _ENDS:
            frame.in_from = False
        elif tok.kind == "punct" and tok.text == "," and frame.in_from:
            frame.expect = True
        i += 1
    if len(stack) != 1:
        raise QueryRefused("unbalanced parentheses", kind="unparsed")
    if stack[0].expect:
        raise QueryRefused("a relation was expected after FROM or JOIN", kind="unparsed")
    return found
