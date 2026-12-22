---
summary: "The lake MCP server over HTTP: per-caller table allowlists, what each tool allows, how query is checked, and how a cut-off answer is said."
summary_of: outline:sha256:e5cc3faaa3b21a36
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The lake MCP server: per-caller table allowlists

`hnx lake mcp --config FILE --http` serves the read-only lake tools (`list_tables`,
`describe_table`, `query`; see the module docstring of `homelabnext/lake/mcp_tools.py`) over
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
