# SPDX-License-Identifier: Apache-2.0
"""Append-only tables of one namespace on the engine: their DDL and one-row inserts.

``run(sql)`` executes one statement and returns its rows (the caller's signed-in engine client).
A subclass names its tables in :attr:`TableStore.tables`; values are written only as literals
(:func:`~homelabnext.lake.defence_graph.literal`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, ClassVar

from .defence_graph import DefenceGraphError, _cell, _q

__all__ = ["TableStore"]


class TableStore:
    #: table name to its columns, ``(name, type)``
    tables: ClassVar[Mapping[str, tuple[tuple[str, str], ...]]] = {}
    #: values a row has when it gives none
    defaults: ClassVar[Mapping[str, str]] = {}

    def __init__(self, run: Callable[[str], list[dict[str, Any]]], *, write: str, namespace: str):
        self._run = run
        self.write_name, self.ns_name = write, namespace
        self.write, self.namespace = _q(write), _q(namespace)

    def table(self, name: str) -> str:
        if name not in self.tables:
            raise DefenceGraphError(f"not a table of this store: {name!r}")
        return f"{self.write}.{self.namespace}.{_q(name)}"

    def ddl(self) -> list[str]:
        out = []
        for name, cols in self.tables.items():
            body = ", ".join(f"{_q(c)} {t}" for c, t in cols)
            out.append(
                f"CREATE TABLE IF NOT EXISTS {self.table(name)} ({body}) WITH (format = 'PARQUET')"
            )
        return out

    def ensure(self) -> None:
        for sql in self.ddl():
            self._run(sql)

    def insert(self, name: str, row: Mapping[str, Any]) -> None:
        table = self.table(name)
        cols = self.tables[name]
        full = {**self.defaults, **row}
        unknown = sorted(set(full) - {c for c, _ in cols})
        if unknown:
            raise DefenceGraphError(f"{name}: not a column: {', '.join(unknown)}")
        values = ", ".join(_cell(full.get(c), t) for c, t in cols)
        self._run(f"INSERT INTO {table} ({', '.join(_q(c) for c, _ in cols)}) VALUES ({values})")
