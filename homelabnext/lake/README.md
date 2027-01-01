# homelabnext.lake

Query, catalog and idempotent write for the lake capabilities (`lake-query`, `lake-catalog`).
`import homelabnext.lake` needs only the standard library; heavy dependencies are the `lake`
extra (`pip install 'homelabnext[lake]'` = duckdb, pyarrow, pyiceberg with SQL catalog and
`pyiceberg-core`) and the `trino` extra, imported lazily with a clear `MissingExtra` error.

## Interface (`protocol.py`)

```python
class LakeClient(Protocol):          # LakeQuery + LakeWriter + the rest
    def query(self, sql, params=None) -> list[dict]
    def named(self, name, params=None) -> list[dict]
    def describe(self, table) -> TableInfo            # columns, key, row_count, committed marks
    def write_batch(self, table, rows, *, idempotency_key, source=None, high_water=None, expect_source=None) -> WriteResult
    def write(self, table, rows, *, batch_id) -> int  # interfaces.md alias
    def list_tables(self) -> list[str]
```

| Implementation | Needs | Use |
|---|---|---|
| `FakeLake` | stdlib (sqlite3) | unit tests, the second implementation for the swap kit |
| `DuckDBLake` | duckdb, pyarrow | read-only parity reference over Arrow tables |
| `IcebergLake` | pyiceberg, pyarrow, duckdb | catalog-backed read/write (SQL catalog locally, REST via the registry) |
| `TrinoLake` | trino, SERVER | `lake-query` client: UTC session, TLS verified, no remote plaintext |
| `CassetteLake` | stdlib | replays recorded results; `compare()` is the parity primitive |

SQL is a portable subset (`:name` parameters; joins, group/having/order/limit, CTE, CASE,
COALESCE, ROUND, LIKE, IN; timestamps compared with `'YYYY-MM-DD HH:MM:SS'` UTC literals). Struct
field access and engine-specific functions are outside it. Results are compared through
`normalize_result_rows`.

The two expressions library code needs beyond the subset, a struct field and the UTC date of a
timestamp, come from `dialect.py`: each adapter that runs SQL declares `sql_dialect`
(`json-text` for `FakeLake`, whose SQLite stores structs as JSON text; `struct` for every adapter
over native struct columns), and only `CeilingReader.count_by` uses it. `CassetteLake` declares
none, so a grouped read on it is refused rather than replayed in some other engine's SQL.

## Idempotent write: commit, then checkpoint (`checkpoint.py`)

Encodes a real incident: a writer committed a batch, crashed before saving its read offset and,
restarted, replayed a rotated log tail from the stale offset, duplicating every row.

1. The lake commit is first, the checkpoint second, so a crash leaves the checkpoint behind the
   lake, never ahead of it.
2. The batch id, source and high-water mark are stored **inside the lake commit** (Iceberg
   snapshot summary `hnx.batch-id`, `hnx.source`, `hnx.high-water`; a ledger row committed in the
   same transaction in `FakeLake`). The checkpoint (a `homelabnext.state` file: atomic, locked,
   versioned; the older `{"version": 1, "sources"}` file is still read) records the committed
   batch id, snapshot id and position. `Ingestor.start()` sees a lake mark newer than the checkpoint and fast-forwards.
3. If the tail is read again anyway (lost checkpoint, expired snapshots, different batching),
   rows whose content key (`uid`) already exist are skipped. Replay is idempotent.

### Content-key lookup

The content key is looked up over the **whole table** by default: a `uid` stored with another
`time` (a re-emitted finding, an event re-delivered without a time of its own, which the log
pipeline stamps with its receive time) is still found and skipped. Equal keys do not imply equal
times in the shipped tables (the pipeline's `uid` is a digest of the event without its receive
time), so no time range may bound that lookup unless the key itself holds the time column, where
`IcebergLake` and `TrinoRestLake` bound it to the batch's range (exact).

`TrinoRestLake`'s server-side guard (`INSERT ... WHERE NOT EXISTS`, which makes a re-sent
statement append nothing) is bounded to **each statement's own** time range (its rows' min and max
time, one second either side, as typed `TIMESTAMP ... UTC` literals), so the engine reads only those
day partitions. That changes nothing a write can store: a replayed statement finds its own rows in
its own range; a key stored at another time is the whole-table lookup's to find; the only other
row the guard could catch is one a concurrent writer of the same table added in between, which
the one-writer assumption already excludes. A statement with a row that has no time keeps the
unbounded guard.

A table named in `TrinoRestLake`'s `dedupe_lookup_off` skips the lookup altogether (ADR-0053): it is
replay-safe only while a re-sent row keeps its `time` (a stable key with a changed time is stored twice)
and the table has one writer host (the guard is not a uniqueness guarantee across writers; `host`,
recorded in each batch ledger entry, only lets a run observe another host's recent batch). Every other table keeps the lookup.

`x-lake.dedupe_window_hours: N` (an integer >= 0, unset in every shipped schema) opts a table into
a bounded lookup too: a key is looked for only among the stored rows whose time is within `N` hours
of the batch's own range. That is **not** the same deduplication: a row whose `uid` is stored more
than `N` hours away is appended a second time. Set it only for a table whose writers re-deliver
within `N` hours (or never), and say so where it is set.

A batch id is bound to the source that committed it (`errors.check_replay_source`, every
adapter). A write is judged by the source it claims: its `expect_source` when given, else its
`source`. It replays only a batch committed under exactly that source; one committed under
another source, or under none (a legacy ledger entry without a source included), raises
`BatchSourceMismatch` and writes nothing, so no writer can make a sourced writer's batch replay
by committing its id first. A write naming both `source` and a different `expect_source` is refused
(`errors.claimed_source`). `expect_source` separates judging from marking: the dual-write queue
re-sends an older parked batch with `source=None` (so the mark never moves back) and
`expect_source` set to its source, so another writer's batch under that id is a refusal it
reports, not a silent replay. A fresh commit with `source=None` is recorded without a mark,
whatever `expect_source` says; so if such a mark-less commit lands and the batch is later re-sent
with its source, that re-send fails loudly by design. A write that claims no source at all is not
judged and replays as before: such a writer can only drop its own rows.

One writer per `(table, source)` is assumed.

## Safety rules

* Whole batch validated before any write; naive timestamps, unknown columns, wrong types refused.
* Every row carries its TLP label (ADR-0033 decision 5): a table with the `tlp` column (every OCSF
  table from 1.1) refuses a batch with any row whose label is missing or not one of the five
  canonical spellings. The writer normalises with `homelabnext.tlp` first; the lake stores one
  spelling. A log-pipeline event becomes a row through `rows.row_from_event(event, schema)`: the
  row's `tlp` is the event's `labels.hnx_tlp`, never the event's own `tlp` field, and an event
  without a canonical `hnx_tlp` is refused. The column is optional in the schema, so a row stored before it existed stays valid.
  `tables.row_label` reads only a canonical stored value as its label; a row without one, or with
  any other value (an alternate spelling such as `white` or `Green` that a writer bypassing the
  lake stored, a damaged value), is `red`. Until the backfill below has run, a swap cannot
  shadow-start from a lake whose rows predate the column: the copy is refused, as any write
  without a label is.
* The one-off TLP backfill of rows stored before the column (ADR-0033 decision 5) is a plan, never
  an execution: `backfill.plan` (and `hnx modules tlp-backfill`, from render's
  `tlp-sources.json`) prints the statements in order. It adds the column, labels a row by its
  recorded source's declaration only where a human has recorded that its items carried no labels
  of their own (`--items-carried-no-labels <route>`; every other source's rows are `red`, as an
  item's own label, possibly stricter, was never stored),
  gives every other row the strictest source's label, and touches only rows still unlabelled, so a
  second run changes nothing.
* Reading at a TLP ceiling (ADR-0033 decision 6): `ceiling.CeilingReader(lake, ceiling, schemas)`
  builds its own `SELECT` (validated columns, `where` values bound as parameters, a bounded
  `LIMIT`), adds the ceiling's row filter and checks each returned row's label, so a row above the
  ceiling, unlabelled or with a non-canonical label never comes back below `red`. Raw `query` and
  `named` are refused below `red`; a table without a `tlp` column is `red` only. A consumer gets
  its reader from `ceiling.reader_for(lake, reader, tlp_readers, schemas)`, at its declared
  ceiling (a reader with no declaration is refused); reading at `red` needs a `RedGrant` (who and
  why), and code outside this package runs raw SQL only through `raw_query`/`raw_named` with one
  (the swap and parity tools hold theirs; `tests/lake/test_lake_read_boundary.py` enforces it).
  `CeilingReader.count_by(table, entity, values, *, since, until, time_column="time", where=None,
  limit=10000)` is the bounded grouped read (ADR-0036 decision 4): rows with
  `since <= time_column < until`, counted per entity, values, UTC day and stored label, returned
  as `GroupCount(entity, values, day, label, count)`. Column refs are dotted paths into the
  table's schema (`dst_endpoint.port`); keys are scalars that are not timestamps; a row whose
  entity or a value is null is not counted; `where` is equality with bound values. The ceiling's
  filter is in the query and each group's label is checked again; more groups than `limit`
  (at most 100,000) raise `TooManyGroups`, never a truncated answer. With no values it counts
  per entity (or, with no entity either, per day: a table's history); `only_entities` and
  `skip_entities` (at most 1,000 bound values) keep or drop entities; keys come back as their
  column's type, whatever the engine returned. `CeilingReader.cardinality(table, entity, values,
  *, since, until, above, ...)` names the entities with more than `above` distinct value tuples
  (one row each, however many values), so a noisy entity can be set aside before a per-value
  read. The query engine's
  own row filters for every other reader come from `hnx modules render` (`lake-access.json`).
* The read-only lake MCP server (`mcp_tools.py`, `hnx lake mcp`, catalog id `hnx-lake`,
  `modules/lake-mcp`) hands an agent `list_tables`, `describe_table`, `query` and `explain`. `readonly.select_only`
  refuses anything but one `SELECT` (or `WITH ... SELECT`) before it is sent (no `;` outside a
  literal, no bare write verb such as `INSERT`, `CALL`, `ALTER` or `EXECUTE`, no `SHOW` or `EXPLAIN`);
  parameters are `:name`, bound by the engine; the engine client's `max_rows` cancels the query
  past the cap and `deadline` past the time limit, and the session carries the engine's own
  `query_max_execution_time`. It signs in as its own reader, so the engine's access rules (and, for
  a lake, a catalog the engine holds read-only) are the control and the gate only the first line.
  It reads at `red`: its reader is the operator's, through a key only the operator holds.
  `hnx lake mcp --config F --http` (`mcp_http.py`) serves the same four tools over streamable HTTP
  (standard library only, one plain `listen_host:listen_port` from the settings, `Origin` refused,
  64 KiB request bound, reads serialised) for a runner that is granted network servers only; the gate,
  the reader account and the read-only catalog are the stdio form's, unchanged, and who may connect is
  the host firewall's (`modules/lake-mcp`, off by default).
* An existing table that differs from the generated schema raises `SchemaMismatch`; nothing is written.
* Endpoints come from `homelabnext.registry`; an unset endpoint raises `EndpointNotConfigured`.
  There is no literal default.

## The defence graph (`defence_graph.py`, `hnx lake defence-graph`)

ADR-0056 decision 3: seven tables in the `blue` namespace that answer, for a threat lead or an
alert, *is the affected thing ours, do we collect telemetry that would show it, does a rule watch
it*. A deterministic job (no model) builds them from one site inputs file
(`homelabnext.blue.defence_graph_inputs/v1`, [the fictional example](../../examples/blue/defence-graph-inputs.json))
and four reads of the lake.

| Table | One row per | Read it for |
|---|---|---|
| `exposure` | service on an asset | `reach` (`internet`, `wan_forwarded`, `cross_vlan`, `vlan_local`, `host_local`, `unknown`), `version` with `version_source` (`live:<how>`, `declared`, `unknown`), `auth`, `agent_input`, `item` (the name a lead's stack match carries) |
| `telemetry_source` | log source on an asset, plus one per event table (`kind: lake_table`) | `status` (the census's: `ok`, `stale`, `learning`, ...), `last_seen`, `normal_cadence_s`, `lake_lag_s` |
| `rule_coverage` | shipped detection | `techniques`, `needs_decoder` / `needs_source_kind` (`needs_resolved` false: unresolved, counted as any SIEM agent source), `live_sources`, `fires_30d` (findings of 30 days that carry one of the rule's `native_ids` as `finding_uid`, or its id as `detection_id`, each once; 0: its numbers were looked for and not seen; null: no findings were read, or it has no number and none carries its id), `last_fired` |
| `coverage_gap` | host asset x technique | `state`: `covered`, `rule_no_source`, `source_no_rule`, `blind`; `missing` (the need no source meets), `stale_sources` |
| `lead_gap` | threat lead (`matches_our_stack`) x affected asset x technique | the same state for the lead's own techniques; `match_kind` `exact`, `related` (judged by rules of the same parent technique) or `none` |
| `exercise` | technique x check x test guest | what the last recorded `hnx exercise check` answered (`verdict` caught, missed or seen_other), `checked_at`, claimed `rules`; from the inputs' `exercises` |
| `build` | completed build | the freshness check; history (never pruned by a build) |

Three optional lists in the inputs keep the graph to what can exist. Without them nothing changes.

| List | Row | Effect |
|---|---|---|
| `need_only_on` | `{decoder, assets}`: the only assets a source of this decoder can exist on; `[]`: the site does not have the product | elsewhere a rule that needs the decoder is no rule for the asset, so it is not `rule_no_source`. A network source of that decoder still counts for every asset |
| `class_members` | `{asset_id: "class:x", members}`: the hosts of a class | in `lead_gap` the class is `covered` only when every member is; else the worst of the others: `blind`, `rule_no_source`, `source_no_rule` |
| `techniques_outside` | technique ids that happen outside anything the site could observe (exact ids, a parent does not cover its sub-techniques) | no `lead_gap` row for them; a lead with only these is one row per asset with `technique` empty |

Every row carries `build_id`, `snapshot_date`, `built_at`, `source` and `tlp` (`amber`: posture never
leaves the lab). A table holds the rows of the **latest build only**: a build inserts its rows,
records itself in `build`, then deletes older builds' rows, so a plain `SELECT` is the current graph;
a reader that must never see two builds at once filters on the newest `build.build_id`.

What it does not hide:

* **A row nobody can source is `source: unknown`**, never omitted (an exposure row with no declared
  provenance, a log source from a sender the inputs do not name, a lead's stack item no exposure row
  names: `asset_id: unknown`).
* **A lake writer that is behind is one finding, not every source stale.** A source is judged by the
  census's own cadence rule at the event table's high-water mark; the table's lag behind the clock is
  on every source row (`lake_lag_s`) and is its own row, `stale` past its bound.
* **Whose telemetry a source is, is stated.** A source belongs to the asset its agent name or an
  alias names; `source_rules` in the inputs (a match on `agent_name`, `location` or `decoder_name`)
  set its kind, or name the asset of a relayed source whose agent is only the relay.
* **Versions say where they came from.** `version_probes` in the inputs are unauthenticated GETs
  (`defence_probes.py`: a JSON path, a one-group pattern or a response header; no redirect, no
  credential, bounded reply). A probed version wins and is `live:http`; a difference from the
  declared one is printed as `version drift:` and kept in the build row. No probe, or one that did
  not answer: the declared version, `declared`; neither: `unknown`.
* **A machine people use has many versions.** `software_inventory` in the inputs
  (`{asset_id, item, url, product, version, key}`) reads a Prometheus instant query, for example the
  SIEM's `siem_software_info` or `siem_browser_extension_info` ([wazuh](../../modules/wazuh/README.md)),
  and writes one `exposure` row per series under the named item (`version_source` `live:inventory`),
  so the planner's note lists what is installed. A declared row of that item goes
  when it had no version; one with a version stays beside the inventory. A query that fails or answers nothing adds a note and leaves the declared rows as they were. Filter the
  query on the read and agent-seen timestamps so that old figures are not shown as current.
* **A network sensor observes every asset** (`scope: network`). Which networks it really mirrors
  is not modelled yet.

`hnx lake defence-graph build --config FILE [--dry-run] [--out DIR]` exits 0 when built, 2 on bad
settings or inputs, 100 when it could not build. `hnx lake defence-graph fresh --config FILE` is the
lab check: 0 when the newest completed build is younger than `max_age_hours` (26), 1 when older or
absent, 100 when the lake could not be read. Settings: the header of `defence_cli.py`. The builder
signs in as its own engine user, which owns the `blue` namespace and reads the census table, the
findings table and the threat-lead table through a read-only catalog where the site has one.

"Internet-reachable assets with no telemetry" is one query:

```sql
SELECT DISTINCT asset_id FROM blue.coverage_gap WHERE asset_reach = 'internet' AND asset_live_sources = 0
```

## The blue planner (`blue_planner.py`, `hnx lake blue-planner`)

ADR-0056 decisions 5 and 14, phase 3: one case per new threat lead, answered from the lab's own
data in a fixed order. *Exposed?* The lead's `lead_gap` rows and the `exposure` rows of the assets
they name; no affected asset closes the case `not_applicable`. *Seen?* The coverage state of each
asset and technique. *Happened?* Read-only counts over the last 30 days of the event tables for the
lead's concrete observables. Then the outcome: a detection draft, an exposure or telemetry fix, a
review of hunt hits, or nothing. A note asks first whether an affected version runs and for the vendor's
fix when the lead has a CVE id, then for a review of hits, a rule, and missing telemetry.

| Verdict | When | A proposal note |
|---|---|---|
| `not_applicable` | the lead does not match the stack, or its matches name no known asset | no |
| `covered` | every asset and technique is `covered` and no hunt hit | no |
| `gap_known` | a state is `source_no_rule` and nothing is left to decide: no detection draft, no `rule_no_source` or `blind`, no CVE id, no affected host service without a version, and no hunt hit. The gap stays in the graph for whoever writes rules | no |
| `gap_proposed` | a state is `rule_no_source`, `source_no_rule` or `blind`, no hunt hit, and not `gap_known` | yes |
| `inconclusive` | a hunt hit, a hunt that did not fit the budget, or a state this version does not know | yes |

What it does not do, and does not hide:

* **It proposes; it never changes anything.** The only writes are the note in the outbox
  (`proposals.dir`), the case row (`planner_case`) and the run row (`planner_run`). No rule is
  deployed and no rule id is chosen.
* **A lead is taken once.** A lead with a `planner_case` row is never judged again, and a note for
  the same lead already in the outbox is never written twice (the lead id is in the file name). A
  run files at most `proposals.max_per_run` notes; the leads past it wait for the next run.
* **A lead is asked again.** With `again: {max_per_run: N}` the end of a run takes the newest N
  leads whose note names a gap (not those judged on this very build) and reads their `lead_gap` rows on the newest build: none open is
  `gap_closed` (the covering rules are the proof), else `gap_open`; no row is not measured, never
  closed. A changed answer is one more case row (`trigger_kind` `again`); a closed gap that opens
  again is `came_back`. The graph keeps only its newest build, so the proof usually lists every
  covered row.
* **A lead's text is untrusted.** It was extracted from web pages. It is cut, stripped of control
  characters and quoted in the note; in SQL it is only ever an escaped literal; it reaches a model
  only in a delimited data block, and the model's reply is accepted only as one bounded JSON object
  with the allowed keys.
* **A hit is not a finding of compromise.** Observables are patterns read from free text. A case
  with hits is `inconclusive` and asks for a review; this version never says
  `suspected_compromise` and never pages.
* **A zero says how much it covers.** Each hunt is listed with its query; each table is listed with
  the rows and the oldest row it really holds in the window, and an empty or short table is named.
* **A word of an article is not an indicator.** A domain ends in a top-level domain that exists
  (`tlds.py`, a snapshot in the repository) and is not written like a product or a file
  (`Engine.IO`, `torch.save`, `index.md`); a file name has a file ending, so a code identifier is none; well-known
  public sites and the sites the lead cites are never the attacker's. A sentence of advice to the
  defender ("check ...", "do not ...") and the telemetry notes give only defanged names, addresses
  and hashes. With nothing left there is no detection draft and no model call: the note says so.
* **Our own infrastructure is not an indicator.** `hunt.ignore_domains` and `hunt.ignore_networks`
  (site data), private addresses, and the sites a lead merely cites are left out and listed.
* **Could not measure is not a pass.** A stale defence graph, an unreadable lake or a hunt that
  could not be run ends the run with 100, and no case is recorded for a lead that was not fully
  judged. A lead newer than the defence graph's build waits for the next build.

A hit in `vulnerability_finding` says where it is (the host or an image) and which package. Kernel
header files (`linux-libc-dev`, and header or build packages inside an image) are listed and never
counted: a container uses its host's kernel. A kernel case also reads the rows of the kernel each
machine runs (`linux-image-*` of the machine itself, newest day per machine) and says on how many of
the machines that send such rows the flaw is open, and whether a fix is available. For a machine
that sends none, and when no machine does, it says "running kernel: not measured here".

`hnx lake blue-planner run --config FILE [--dry-run] [--out DIR] [--lead ID] [--limit N]`;
`hnx lake blue-planner fresh --config FILE` is the lab check (the newest completed run is younger
than `max_age_hours`, 14). Settings: the header of `blue_planner_cli.py` and
[the fictional example](../../examples/blue/blue-planner-settings.yml). The optional `model` block
names the site's own gateway (address, role and key file are site data); without it, or when the
call fails or the reply is refused, the detection draft is the template's and the note says so.

`proposals.form` (optional) names the site's form for proposals ([docs/mcp.md](../../docs/mcp.md), "A form
for proposals") and what to write in its fields: a note then carries the fields of its first ask and
`form_problems`, the number of things the form finds wrong with them. The planner files the note either
way. The texts and words are site data; the settings are described in `planner_form.py`.
