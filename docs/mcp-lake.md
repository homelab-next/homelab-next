---
summary: "The lake MCP server over HTTP: per-caller table allowlists, what each tool allows, how query is checked, explain, and cut-off answers."
summary_of: outline:sha256:2c27bf8380111fb4
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The lake MCP server: per-caller table allowlists

`hnx lake mcp --config FILE --http` serves the read-only lake tools (`list_tables`,
`describe_table`, `query`, `explain`; see the module docstring of `homelabnext/lake/mcp_tools.py`) over
streamable HTTP. Without more, every caller that may reach the port reads every table of the
settings' `schemas`: the host firewall is the only fence. With **`callers`** each caller reads
only its own tables, enforced in the server by the caller's OS user, not by a prompt.

```yaml
schemas: [soc, cti]
callers:
  - user: example-hunter-user          # the OS user that owns the connecting socket
    schemas: [soc]                     # every table of these schemas
  - user: example-analyst-user
    schemas: [cti]
    tables: [soc.alerts]               # and these single tables, schema.table
```

* **Who is asking.** The same fact the vault server uses ([mcp](mcp.md)): for each request the
  server finds the connecting socket's own entry in `/proc/net/tcp` and `/proc/net/tcp6`, reads its
  uid and maps it to a user name (`homelabnext._mcp_serve.socket_owner_user`). No entry, more than one,
  a uid with no name, or a user that is not in `callers` is a bare HTTP 403: nothing is
  sent to the engine and the refusal never lists the callers. Only a caller on the same host can be
  identified.
* **Settings.** `callers` is a non-empty list of `{user, schemas?, tables?}` with at least one
  of `schemas` or `tables`. A user is listed once. Every schema (and the schema of every table) must
  be one of the settings' `schemas`, and a table is `schema.table` in plain lower-case names;
  anything else is refused at load. `callers` is a setting of the network form: the stdio form has no
  socket, so `hnx lake mcp` without `--http` refuses settings that have it rather than ignore it.
  `--check` reports how many callers there are.
* **Without `callers`** nothing changes: no login, no check, the same answers as before.
* **`list_tables`** lists only the caller's tables (`schemas` shows the schemas that hold one); a
  `schema` argument for a schema with none of them is refused.
* **`describe_table`** answers only for a table the caller may read; a bare name is looked up among
  the caller's tables. A table outside the list is refused before the engine is asked.
* **`query`** is first held to the existing read-only gate (`select_only`: one SELECT, no write
  word), then every table the statement reads must be one the caller may read, or the statement is
  refused before a byte reaches the engine, naming the table (never the statement).

## How `query` finds the tables

`homelabnext/lake/tablerefs.py` tokenises the statement the way the engine does (literals, comments
and quoted identifiers are never searched as text, so `'FROM cti.indicators'` in a string is data) and
takes a relation wherever SQL can put one: after `FROM`, after `JOIN`, after a comma in a `FROM` list,
after `TABLE` (the query form `TABLE schema.name`) and at the start of a parenthesised relation. A
join, a CTE body, a subquery in `FROM`, `WHERE` or the select list, a `UNION` branch and a
quoted, upper-case or spaced name (`"CTI"."Indicators"`, `cti . indicators`, `cti/**/./**/indicators`)
all reach the same check. Names fold to lower case as the engine folds them.

A relation is `schema.table` or `catalog.schema.table`; the catalog must be the settings' own. The
schema must be one of the settings' `schemas` (so `information_schema` and `system` are never
reachable by a caller), and the table must be covered by the caller's `schemas` or `tables`.
It **fails closed**: a one-part name that is not a `WITH` name, a table function (anything but
`UNNEST`), a unicode-escaped (`U&"..."`) or back-quoted identifier, a character outside the SQL the
lake's queries use, and unbalanced parentheses are all refused, never guessed. A `WITH` name is an
unqualified name, so a CTE that reuses a table's name cannot reach it: a real table is only ever named
`schema.table`.

The engine's own access rules (the reader account, a read-only catalog) remain the control; this
decides which of the tables the account may read each caller may.

## `explain`: what a query would read

`explain(sql, params)` takes the same single `SELECT` as `query`, refused the same way, and answers
what the engine's `EXPLAIN (TYPE IO, FORMAT JSON)` says about it, without running it:

```json
{"catalog": "lake_ro", "tables": [{"table": "soc.events", "rows": 52000000, "bytes": 9100000000,
  "filters": [{"column": "host", "values": ["= web1.test"]}],
  "hint": "this reads the whole table; add a condition on time"}]}
```

Here 52,000,000 is what the scan reads to find the rows of one host, not how many rows match.
`rows` is the engine's estimate of what a scan reads after whole files are left out; `bytes` is an
estimate of its size in memory, not in storage. Both are of the scan, never of the result, and are
`"unknown"` unless `explain_sizes` is on and the engine gives them. `filters` are the value ranges
the engine limits a scan to. `hint` is there when no time column is bounded and the estimate is
`large_rows` or more; without a size it is there too, in other words. The time column is the one the
lake's pinned schema names; for another table, any of its timestamp columns. A `LIMIT` without
`ORDER BY` may stop before the whole table is read. When `query` runs out of time, its error names
`explain`.

**Sizes are off by default.** The estimates come from table statistics, which count every row.
Switch `explain_sizes` on only where the server's account sees every row, so that a size gives
nothing away. Where the engine puts a row filter on that account (a TLP ceiling below red), a size
would tell a caller how many rows are there above the ceiling. A column mask hides no row. The
module's variables are `lake_mcp_explain_sizes` and `lake_mcp_explain_large_rows`. An older release
refuses a settings file with these keys: before going back to one, unset both variables and deploy.

It never passes the engine's answer on, and it says less than the engine does:

* Every table the statement names must be one `list_tables` shows this caller, also without
  `callers`. A table that does not exist and a hidden one are refused in the same words (`query`
  passes a missing table of a readable schema to the engine, which says it does not exist).
* Columns are those `describe_table` shows; a filter on any other name is left out.
* A statement that reads a view is not sent to the engine: its plan would name and size the tables
  behind it. A materialized view is listed as a base table, so it is sent. Whenever a plan holds a
  table the statement does not name, the answer is a `note` and everything `"unknown"`.
* An engine error is passed on when it is about the statement's own text (a syntax error, a column
  or function that cannot be resolved, a type mismatch). A timeout and an engine that cannot be
  reached are said as such. Of any other, only the engine's error name.

## A cut-off answer

`query` answers `truncated: true` when the server's `max_rows` cut the result, and also when the
statement's own `LIMIT` (or `FETCH FIRST`) at its end was reached (`LIMIT 1`, the "is there one"
probe, excepted). `cut_off.note` says it in words and how to read the rest: page by time, not by
`OFFSET`. For a statement with an outer `ORDER BY` the server then runs one `count(*)` over the
statement without its limit (at most 20 s) and gives `cut_off.total_rows`; a count that equals the
rows returned means nothing was cut. Without `ORDER BY` there is no count (the engine may have
stopped after a few files), and `total_rows` is null, as it is when the count fails. With an outer
`GROUP BY` there is no count either (it would run the aggregate again); the note only says that
there may be more groups.
