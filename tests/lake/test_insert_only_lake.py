# SPDX-License-Identifier: Apache-2.0
"""``InsertOnlyLake``: writes through the query engine alone (no catalog), on the loopback fake."""

from __future__ import annotations

from dataclasses import replace

import fake_lab
import pytest
from fake_lab import FakeLab, parse_using

from conformance.suites._lake import auth_row
from homelabnext.conform.adapters.lake import make_insert_lake, make_lake
from homelabnext.lake import LakeError, SchemaMismatch, UnknownTable
from homelabnext.lake.errors import WriteNotSupported
from homelabnext.lake.tables import Column, load_schemas

T = "authentication"


@pytest.fixture
def lab(monkeypatch):
    with FakeLab() as fl:
        monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", fl.url)
        yield fl


def made(lab, ns="t_ns"):
    """The tables, made by an administrator (the ledger mode), and the record of it forgotten."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("HNX_ENDPOINT_LAKE_CATALOG", lab.url)
        make_lake(
            namespace=ns, user="admin", warehouse="w", domain="example.invalid", ensure=False
        ).ensure_tables()
    lab.statements.clear()
    lab.auth.clear()


def writer(ns="t_ns", **kw):
    return make_insert_lake(namespace=ns, user="w", domain="example.invalid", **kw)


def sent(lab):
    return [parse_using(s)[0] for s in lab.statements]


def keys():
    found = writer().query(f"SELECT uid, count(*) AS n FROM {T} GROUP BY uid ORDER BY uid")
    return {r["uid"]: r["n"] for r in found}


def test_it_appends_the_missing_rows_and_asks_for_nothing_but_select_and_insert(lab):
    made(lab)
    lake = writer()
    res = lake.write_batch(T, [auth_row("a"), auth_row("b")], idempotency_key="1")
    assert (res.rows_written, res.rows_skipped, res.replayed, res.snapshot_id) == (
        2,
        0,
        False,
        None,
    )
    res = lake.write_batch(T, [auth_row("a"), auth_row("c")], idempotency_key="2")
    assert (res.rows_written, res.rows_skipped) == (1, 1)
    res = lake.write_batch(T, [auth_row("a")], idempotency_key="1")
    assert (res.rows_written, res.rows_skipped, res.replayed) == (0, 1, False)
    statements = sent(lab)
    assert {s.split()[0] for s in statements} == {"SHOW", "SELECT", "INSERT"}
    assert all(f'."t_ns"."{T}"' in s for s in statements)  # one table, nothing else
    assert all(path.startswith("/v1/statement") for _, path, _ in lab.auth)  # never the catalog


def test_a_missing_table_is_said_before_a_row_is_sent(lab):
    made(lab)
    with pytest.raises(UnknownTable):
        writer(ns="other_ns").write_batch(T, [auth_row("a")], idempotency_key="1")
    assert not any(s.startswith("INSERT") for s in sent(lab))


@pytest.mark.parametrize(
    "change, said",
    [
        (lambda c: (*c, Column("added", "string")), "missing column: added"),
        (
            lambda c: tuple(replace(x, type="long") if x.name == "uid" else x for x in c),
            "uid bigint",
        ),
        (lambda c: c[:-1], "unexpected column"),
    ],
)
def test_a_table_that_differs_takes_no_row(lab, change, said):
    made(lab)
    mine = load_schemas()[T]
    other = replace(mine, columns=change(mine.columns))
    names = {c.name for c in other.columns}
    row = {k: v for k, v in auth_row("a").items() if k in names}
    if "bigint" in said:
        row["uid"] = 1
    with pytest.raises(SchemaMismatch, match=said):
        writer(schemas=[other]).write_batch(T, [row], idempotency_key="1")
    assert any(s.startswith("SHOW") for s in sent(lab))
    assert not any(s.startswith("INSERT") for s in sent(lab))


def test_what_needs_the_catalog_is_refused(lab):
    lake = writer()
    for call in (
        lake.ensure_tables,
        lake.list_tables,
        lambda: lake.describe(T),
        lambda: lake.expire_snapshots(T),
        lambda: lake.write_batch(T, [auth_row("a")], idempotency_key="1", source="s"),
    ):
        with pytest.raises(WriteNotSupported, match="catalog"):
            call()
    assert lab.statements == [] and lab.auth == []


# ---------------------------------------------------------------- the answer that was lost
def test_a_statement_that_ran_and_lost_its_answer_is_not_stored_twice(lab):
    made(lab)
    lab.proxy_errors["INSERT"] = [504]
    with pytest.raises(LakeError, match="HTTP 504"):
        writer().write_batch(T, [auth_row("a")], idempotency_key="1")
    res = writer().write_batch(T, [auth_row("a")], idempotency_key="1")
    assert res.rows_written == 0 and keys() == {"a": 1}


def held_back(lab, monkeypatch):
    """The first INSERT is taken and not yet run, and its caller gets no answer.  Returns the
    call that commits it."""
    real, held = lab._statement, []

    def statement(h, text, proxy_error=None):
        if "INSERT INTO" in text and not held:
            held.append((h.headers.get(fake_lab.HEADER + "Schema"), text))
            return lab._proxy_error(h, 504)
        return real(h, text, proxy_error)

    monkeypatch.setattr(lab, "_statement", statement)

    def commit():
        ((ns, text),) = held
        lab._run(ns, text, "late")
        held.clear()
        held.append(None)

    return commit


def test_a_late_commit_before_the_retry_reads_is_not_stored_twice(lab, monkeypatch):
    made(lab)
    commit = held_back(lab, monkeypatch)
    with pytest.raises(LakeError):
        writer().write_batch(T, [auth_row("a")], idempotency_key="1")
    commit()
    assert writer().write_batch(T, [auth_row("a")], idempotency_key="1").rows_written == 0
    assert keys() == {"a": 1}


def test_a_late_commit_between_the_retrys_guard_and_its_commit_shows_as_one_key_twice(
    lab, monkeypatch
):
    """The window that stays: the guard reads a snapshot and takes no lock."""
    made(lab)
    commit = held_back(lab, monkeypatch)
    with pytest.raises(LakeError):
        writer().write_batch(T, [auth_row("a")], idempotency_key="1")
    guard, late = fake_lab._guard_hit, [commit]

    def guard_then_commit(*args):
        found = guard(*args)
        if late:
            late.pop()()
        return found

    monkeypatch.setattr(fake_lab, "_guard_hit", guard_then_commit)
    writer().write_batch(T, [auth_row("a")], idempotency_key="1")
    assert keys() == {"a": 2}
