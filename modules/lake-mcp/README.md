

https://github.com/user-attachments/assets/12ceba6a-e80c-4f74-9761-536451a7d66a

<!-- SPDX-License-Identifier: Apache-2.0 -->
# lake-mcp: the read-only lake MCP server

`hnx lake mcp` (`homelabnext/lake/mcp_tools.py`, catalog id `hnx-lake`,
`examples/mcp/hnx-lake.yml`) is how an agent reads the lake (ADR-0030: reads go through a
read-only MCP server, actions through the broker). This module installs it on a guest the site
picks and lets a client start it over SSH stdio with a key that can run nothing else.

## What it serves

| Tool | Does |
|---|---|
| `list_tables(schema?)` | the tables of the allowed schemas (`information_schema`), as `schema.table` |
| `describe_table(table)` | one table's columns, types and nullability |
| `query(sql, params?, max_rows?)` | ONE `SELECT` (or `WITH ... SELECT`) with `:name` parameters bound by the engine; at most `max_rows` rows (`truncated` says when there were more; the query is cancelled), a client deadline and the engine's own `query_max_execution_time` |
| `explain(sql, params?)` | what that `SELECT` would read (tables, filters, estimated rows and bytes), without running it ([docs](../../docs/mcp-lake.md)) |

Every tool is a read (`classes: [read]`, `readOnlyHint`). Nothing a tool call carries picks the
account, the endpoint, the catalog or a credential.

## Why it cannot write

Three layers, outermost first:

1. **The gate** (`homelabnext/lake/readonly.py`, `select_only`): the first keyword is `SELECT` or
   `WITH`; one statement (a `;` outside a literal or comment is refused); no bare write verb
   anywhere (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `CREATE`, `DROP`, `ALTER`, `CALL`, `EXECUTE`,
   `GRANT`, `TRUNCATE`, ...: a column of such a name is quoted). `SHOW`, `EXPLAIN` (whose `ANALYZE`
   form runs its statement) and session statements are refused too. Nothing refused is sent.
2. **Its own reader**: the server signs in as the account `lake_mcp_lake_user` with its own
   password (`secret:lake-mcp/reader-password`, an owner-only file on the guest; the client never
   sees it). The engine's access rules give that account `SELECT` on the schemas the site names
   and nothing else, and an unknown user nothing at all.
3. **A read-only catalog** (`lake_mcp_catalog`): point it at a catalog the engine itself holds
   read-only (modules/trino `trino_reader_catalog`, `iceberg.security=read-only`). That refuses
   every write AND every table procedure (`ALTER TABLE ... EXECUTE`), whoever asks; the engine's
   file rules alone never see a table procedure, so a read grant on a writable catalog is not
   enough to rule them out.

## Checked lookups (off by default)

Set `lake_mcp_lookups_src` to a folder on the control machine (absolute path) with the site's
`types.yaml`, `pivots.yaml` and `sources/*.yaml` ([format](../../docs/mcp-lake.md)). The role places
them in `lookups/` of the settings' directory and writes the `lookups` setting;
`lake_mcp_lookups_max_days` and `lake_mcp_lookups_windows` pass through. Health compares the number
`--check` reports with the number placed. Empty the source to remove the setting and the folder. A
release without checked lookups is refused before anything changes.

## The SSH stdio placement

The client (an agent's MCP configuration) runs `ssh -i <key> <account>@<guest>`, and the guest's
`authorized_keys` line for that key is

```
restrict,command="/opt/hnx/bin/hnx lake mcp --config /etc/hnx-modules/lake-mcp/lake-mcp.yml"[,from="<client>"] <key>
```

`restrict` turns off the pty, port, agent and X11 forwarding and the user rc; the forced command
ignores whatever the client asks to run. So the client's machine needs a route to the guest's SSH
port only, not to the query engine, and the key opens nothing but the server.

## The optional network form (streamable HTTP)

An agent runner that is granted network MCP servers only (ADR-0051 decision 7) cannot start a
server over SSH. `hnx lake mcp --config <settings> --http` serves the very same four tools over
streamable HTTP, the way `hnx metrics mcp` and `hnx clients mcp` do: standard library only (no
`mcp` extra), `POST` on one path (default `/mcp`) with a JSON body of at most 64 KiB, a request
carrying `Origin` (a browser) refused, no batch, no session. It is **off by default**.

All three no-write layers are unchanged, because the tools are the same code: the gate refuses
anything but one `SELECT` through HTTP exactly as through stdio, the server signs in as the same
reader account from the same owner-only password file (an HTTP client never holds a credential
and cannot pick the account, endpoint or catalog), and the catalog is the engine's read-only one.
Rows are bounded by `max_rows`, the engine client's byte and time limits and the 64 KiB request.
Up to `concurrent_reads` tool calls (4; 1 to 16, in the server's settings file, which the role leaves
at the default) run at once, each on its own engine client. With more than one, a caller (its OS user
with `callers`, else its client address) runs at most one less than that; a further call waits. The row,
byte and time limits are per call, so the engine and this host may carry that many at once. The
listener has no login of its own, so **who may connect is the firewall's**: the role writes an
nftables table that accepts the declared clients to the port and
drops every other source, and the server binds one plain address, never `0.0.0.0` or `::`.

The settings file gains `listen_host`, `listen_port` and `path` (the stdio form ignores them;
`--http` without `listen_host` and `listen_port` is a usage error, exit 2). `--check --http` also
reports the address it would listen on.

To enable it the overlay sets, in `group_vars/mod_lake_mcp_server.yml`:

| Variable | Meaning |
|---|---|
| `lake_mcp_http_enable` | `true` to install the network form (default `false`) |
| `lake_mcp_http_listen_host` | the one address of this host the server binds (required; no default) |
| `lake_mcp_http_listen_port` | the TCP port, 1024-65535 (required; no default) |
| `lake_mcp_http_clients` | the client addresses or CIDRs admitted to the port (required, at least one) |
| `lake_mcp_http_path` | the URL path (default `/mcp`) |

The role then writes `lake-mcp-http-<id>.service` (the restricted reader account; no new
privilege, private `/tmp`, read-only system and home, no devices or kernel access, IP sockets
only, a syscall filter) and `lake-mcp-http-<id>-firewall.service` (loads the admission table,
and the server unit requires it), and health checks both units' files and that the server is
active. Setting `lake_mcp_http_enable` back to `false` stops and removes the units and the table.
The SSH stdio path (keys, forced command) is unchanged and independent.

The catalog entry an agent runner is granted is a network kind (a URL and the declared address
of this listener), declared in the overlay's controller catalog; this module only provides the
server.

## What the overlay adds

- a placement: `slots`/`features` selection of `lake-mcp` with its `server` role on a guest that
  can reach the `lake-query` endpoint and runs the runtime release **with the `mcp` extra**
  (role `hnx_runtime`, `hnx_runtime_extras` including `mcp`);
- `group_vars/mod_lake_mcp_server.yml`: `lake_mcp_catalog` (required), `lake_mcp_schemas`
  (required), `lake_mcp_authorized_keys` (the client's public key), `lake_mcp_ssh_from` (the
  client's address), `lake_mcp_ca_ref` (the lab CA, when the engine's certificate is private),
  and `lake_mcp_lake_user` when the engine account is not `lake-mcp`;
- the secret `lake-mcp/reader-password` (a generated password) and its bcrypt line in the
  engine's password file;
- the engine's access rules: `SELECT` for that account on exactly the schemas it may read, on
  the read-only catalog, and no other privilege;
- nothing in the firewall for the engine: the server runs beside the engine's other readers.

## Health

`health` checks the files and modes, that every key line is restricted to the forced command, and
runs `hnx lake mcp --config <settings> --check` as the service account: it signs in, lists the
allowed tables and exits (0 ok, 2 bad settings or no MCP SDK, 100 the engine could not be read).

## Lifecycle

No data of its own: `backup`, `export` and `restore` say so; `upgrade` proves the installed
release answers `hnx lake mcp` and records it; `remove` deletes the keys first, then the settings
and the credential.
