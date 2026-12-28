---
summary: 'Orchestration telemetry: job finished event, trace and budget formats, privacy, data flow, turn sources, hub page, export, fleet record, paging, advice.'
summary_of: outline:sha256:6d103d8b4f749c0b
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Orchestration telemetry

What each agent job of the [LLM orchestrator](orchestration-controller.md)
([[orchestration-controller]]) cost and how it went, so orchestration can be tuned from real data:
token and turn budgets, prompt ordering for cache hits, model routing, admission. The decision is
[ADR-0025](adr/0025-orchestration-telemetry.md).

Two sources, joined by a tag:

| Source | Grain | How it reaches the hub |
|---|---|---|
| the controller (it sees the task input and the final answer) | one record per job | the event `homelabnext.agent.job.finished` on the bus |
| the [LLM gateway](llm-gateway.md) ([[llm-gateway]]), its own per-call log | one record per model call (turn) | read through a turn-source adapter, joined by `gateway_tag` |

Per-tool-call records from first-party MCP servers may come later as a third source.

**Requires and prefers.** The feature *requires* the events capability (the bus) and the
orchestration controller emitting `agent.job.finished`. It *prefers* an inference gateway with a
turn source (the `inference` capability's `turn-records` feature); without one
(`--turn-source none`, or jobs on a direct backend) it shows per-job data only, and the page and
the rollup say "no gateway data" instead of zeros. A later module manifest transcribes this as
`requires:` and `prefers:`.

## The contract: `homelabnext.agent.job.finished` 1.0

Schema: `schemas/events/agent.job.finished.schema.json` (frozen baseline under
`schemas/_frozen/1.0/events/`, examples and negatives beside it; the generated publisher and
consumer contract tests cover it like every type, [events](events.md) ([[events]])).

The controller emits it once per job reaching a terminal state, through its durable outbox, in
the same transaction as the terminal transition, with `source` set to its service id and an `id`
derived from the run id (a re-send is a duplicate). Which service id the hub accepts is
configuration: `hnx orchestration --source svc:NAME` (repeatable) or `HNX_ORCHESTRATION_SOURCE`
(comma-separated), default both of the controller's sources, `svc:orchestrator` and, for the
one-release overlap of ADR-0026 decision 16, the private controller's `svc:llm-orchestrator`; every other
source is refused. `agent.job.failed` is still emitted for
failures; `finished` is the usage record of every outcome.

| Field | Type | Meaning |
|---|---|---|
| `run_id` | string | the controller's run id |
| `profile` | `profile:<id>` | `profile:` + the run's agent key |
| `profile_revision` | string or null | |
| `lane` | `real` \| `shadow` | a shadow run's answer is recorded, never delivered |
| `outcome` | `completed` \| `failed` \| `cancelled` \| `timeout` | `timeout` = a failure of class timeout, deadline or budget; a cancel is `cancelled` with class `cancelled`; everything else is `failed` |
| `failure_class` | string or null | the controller's failure class (`capacity`, `stall`, `timeout`, `backend-down`, `handler-error`, `deadline`, `cancelled`, `turn-cap`, `budget`, `resource-limit`, `rejected`, `unknown`); null exactly when `completed`. `rejected` (an enforce-mode acceptance contract rejected a clean run, `docs/orchestration-controller.md`) is outcome `failed` and never resubmitted. `resource-limit` (ADR-0051 operator decision 10: an OOM kill of the run's unit or its usage stream's bound) is outcome `failed` and never resubmitted |
| `retry_of_run_id` | string or null | |
| `auto_retry_scheduled` | boolean | as `agent.job.failed` 1.1 |
| `local_attempts` | integer >= 0 | |
| `cloud_fallback_used` | boolean | |
| `backend` | string or null | the logical backend name as the controller emits it (1 to 64 of `A-Za-z0-9._-`; a leading dot or digit is fine); no `:` or `/`, so never a URL or host:port |
| `model` | string or null | opaque: the usage file's model, else the request's (a vLLM model path is possible); the turn record's `model` rule (below): no whitespace, URL or mail address. The controller sends null when its value fails the rule |
| `queued_at`, `finished_at` | date-time | |
| `started_at` | date-time or null | null for a job that never started |
| `queue_wait_s`, `wall_s` | number >= 0 or null | null for a job that never started |
| `input_bytes` | integer >= 0 | size of the task description plus the request body |
| `output_bytes` | integer >= 0 or null | size of the delivered result; null when empty |
| `usage` | object or null | the usage file's `input_tokens`, `output_tokens`, `reasoning_tokens`, `cache_read_tokens`, `api_calls` (integers) and `cost_usd`; each null = unknown, which is not 0. Null when there is no usage file |
| `turn_exit_reason` | string or null | from the usage file |
| `tools` | array, optional | `[{name, calls}]` when the controller has them; omitted otherwise |
| `gateway_tag` | string | an optional prefix (at most 64 of `A-Za-z0-9._:/-`, never a comma) followed by the run id |

Every field but `tools` is always present (null when unknown). Evolution is additive.

## Trace ids, run tokens and budgets (ADR-0047)

The LLM gateway verifies run tokens for the keys that are bound to them and records the trace
([llm-gateway.md](llm-gateway.md#run-tokens)); the controller mints them
([orchestration-controller.md](orchestration-controller.md#run-traces-tokens-and-budgets)). Both are
off until a site configures them.

- **Trace.** One run has one trace id, carried as a W3C `traceparent`. Parsing is strict: version
  `00`, lower-case hex, no all-zero id.
- **Run token.** `hnxrun1.<claims>.<HMAC-SHA256>` binds a trace and a budget to a run, one per
  verifier. The code is `homelabnext/orchestration/trace.py`; the Go package
  `orchestrator/internal/trace` and any other implementation are held to
  `conformance/fixtures/run_token_vectors.json` and `trace_context_vectors.json`, whose test keys
  are public. Their `description`s state the claims, their limits, the order of the checks and the
  refusal codes. A token may be 60 seconds "from the future" (`iat`); it is refused from `exp` on,
  which already holds the 60-second grace after the run's deadline.
- **Recalls.** `agent.job.finished` 1.4 may carry `recall`, the incident recall the run belongs to; the run span's name is then
  `recall:<name>` (ADR-0047 decision 12). An export with it is `orchestration_export` 1.4: update a deployed consumer of 1.3
  before recalls are switched on.
- **Memory passes.** `agent.job.finished` 1.5 may carry `purpose: consolidate`: the run was a memory pass, so its answer is
  no answer of the agent's. Its usage counts as any run's. An export with it is `orchestration_export` 1.5. A consumer of 1.4
  refuses the record: update it before a pass is started. The controller publishes no `agent.job.started` and no `agent.job.failed` for a pass:
  their readers take them for the agent's own run, so a failed pass is neither resubmitted nor paged. Its finished record states
  the failure.
- **Records.** `agent.job.finished` 1.3 may carry `trace_id`, `parent_trace_id` and `budget` (the
  budget that was spent). A turn record may carry `trace_id`, `span_id`, `parent_span_id`,
  `trace_verified` and `tool_calls`, all five or none. A span row is
  `schemas/telemetry/agent_span.schema.json` (a draft). All hold names and numbers only.
- **Budgets.** A profile may state `max_cost_usd`, `wrap_up_tools` and `wrap_up_calls`. The
  compiler refuses one above the ceiling policy, and refuses a profile that leaves out one the
  policy caps.

## The privacy rule: names and numbers, never text

Neither source may carry a prompt, task text, tool input or output or model output, the same rule
as `agent.activity`'s summary tier ([status](status.md) ([[status]]) section 6):

- the event schema closes every object (`additionalProperties: false`), so a text field cannot
  ride along; the negatives `carries-task-text`, `usage-carries-prompt` and `tool-carries-input`
  prove it;
- sizes are byte counts, never content;
- a turn is the **neutral turn record** (`TURN_FIELDS` in `conformance/protocols/inference.py`):
  the gateway's id of the call, the matched tag, start time, duration, time to first token,
  model role (the alias asked for, ADR-0007), model, call type, status, HTTP error code, token
  counts, cache-read tokens, cache hit, cost. The adapter reduces its gateway's record to it (of
  the own gateway's usage record, the key alias, owner, served role, TLP verdict, error word and
  any other field are dropped, and a name the record would refuse is null rather than kept), and
  the store refuses any record with another field or a value of
  the wrong kind (`turn_problems`), so a new adapter cannot widen what is kept. `call_type` is the
  gateway's own name for the kind of call (the own gateway: `chat` or `embedding`): opaque, per
  gateway, for display and grouping only. The names follow one rule, `is_name`, which the
  record and every adapter share. `model` is up to 512 of `A-Za-z0-9._:/@-`, and may start with
  `/` (a vLLM path), `./` (llama-server's `-m ./models/x.gguf`; never `..`) or a drive letter
  (`C:/models/x.gguf`), or hold `//` (`hosted_vllm//models/x`), `@` before a version
  (`model@v1.2`, `claude-sonnet@vertex.v2`) and `:` (`ollama:llama3`, a Bedrock ARN).
  `model_role` and `call_type` are up to 128 of the same characters, start with a letter or a
  digit, and never hold `//`. Neither ever holds whitespace, a control character, `+`, a URL
  scheme (`:/` after two or more characters, so `https://` and `https:/x`), an IPv4 address as a
  token of its own (a dotted quad alone or after `x:`; a version such as `v1.0.0.1` is fine), a
  `host:port/`, or a mail address (`@` and a dotted domain whose last label is letters,
  `alice@example.com`, `bob@example.com.`). `alice@corp` is accepted: a single label after `@`
  cannot be told from a deployment-qualified alias such as `sonnet@vertex`. The job record's
  `model` takes the same rule, so the controller sends `model: null` when its value fails it (the
  record is kept and the name is unknown); a value that fails it is otherwise poison and costs the
  whole record. A pattern cannot refuse every disguise; it refuses what a careless source
  emits. What remains is an identifier-shaped channel: words joined by `_`, `.`, `-` or `/`
  (`the_prompt_was_...`) pass, up to 512 characters per job and 768 per turn, as they do in
  `run_id`, `gateway_tag` and `tools[].name`; refusing them would refuse real names
  (`together_ai`, `Q4_K_M`, dotted versions). The producers are the pinned controller and the
  operator's gateway, not an adversary. The tests plant forbidden values (all fictional) and check
  that neither the store file nor the page holds them.

## Data flow

```
controller ── outbox ──▶ bus: homelabnext.agent.job.finished
                              │  hnx orchestration consume   (durable pull, one pass per timer)
                              ▼
                     telemetry store (SQLite) ◀── hnx orchestration turns ── turn source (the gateway's
                              │                    (jobs not yet settled,   per-call log, by adapter)
                              │                     joined by gateway_tag)
                              ├──▶ hub page /orchestration      (hnx status serve --orchestration-source FILE)
                              └──▶ hnx orchestration report     (rollup JSON: the engine's input)
```

- **Consume** (`homelabnext.orchestration.bus.drain`): a durable pull consumer
  (`hnx-orchestration-telemetry`) on the type's subject. Stored or a duplicate: `ack`. Poison (not
  JSON, which includes `NaN`, `Infinity` and a number no float holds such as `1e999`, a string
  holding a lone surrogate such as `"\ud800"`, invalid, another type, an envelope attribute the
  envelope schema does not declare (a CloudEvents extension, which would be free text beside the
  closed `data`), a `subject` that is not the run id, or a `dataschema` other than the type's own `$id` (the schema pins it), a source other than the configured controller's, an id reused with
  another body, a second record for a run under another id, a record whose `gateway_tag` another
  run already holds (the tag must name one job, or two jobs' turns would merge), a timestamp the pattern accepts but
  the calendar does not, such as `2026-02-30`, times out of order by more than a second (queued
  after started or finished, started after finished: the controller stamps all three from one
  clock, so only a wall-clock step between two stamps inverts them), a time before 2000 (a zero
  time behind a parse error, not a job's), a time more than a day ahead of the store's clock (never
  purged, and holding its tag for good), or a job queued more than the retention before it
  finished (older than anything the store keeps)). A long job is not poison: the controller bounds
  neither queue wait nor run time (no wall-clock ceiling; a queued job survives restarts and holds,
  and one cancelled in the queue still reports)): `term`, so the bus's dead-letter stream is the
  quarantine; only the id and the reason are logged. A body nested so deep that it parses but
  cannot be re-encoded is poison too. Anything else (a store failure, SQLite or the disk, or the
  environment: `jsonschema` missing, a schema file half-written by a deploy, a `$ref` that
  resolves to nothing): `nack` and the pass stops. The event schemas are loaded and their `$ref`s
  resolved, and the store must take a write (the exclusive lock a commit needs, which waits for
  readers too, and a journal write, rolled back), before the first fetch, so a broken environment
  or a store outage (locked for more than a second, by a writer or by a reader stuck in a
  transaction: the probe waits 1 s, not the store's 10 s busy timeout, since hub reads queue
  behind it while it waits; read-only, a disk that refuses the journal) fails `consume` up front (exit 2) with nothing
  fetched. That is what keeps an outage from dead-lettering valid records: JetStream counts an
  attempt for every delivery it hands out, so fetching into a dead store would spend one attempt of
  every fetched record per pass, and the fifth such pass would dead-letter them all. An outage that
  begins inside a pass costs only the batch in hand one attempt. `max_deliver` (5) stays finite:
  the bus protocol takes a positive count, and poison is always `term`-ed, so it bounds retries
  only. The consumer's NATS user needs the same pull-consumer grant shape as the
  StackStorm bridge's, on `<prefix>.homelabnext.agent.job.finished`; publishing on
  `homelabnext.agent.job.>` stays the controller's alone. **`consume` creates no durable**
  (`provision=False`): the events bus role's provisioner creates it, so declare it in
  `events_bus_durables`, with the start and the attempt count the consumer assumes, or both are
  lost: `replay_s: 604800` (seven days back, the CLI's `REPLAY_S`; without it the durable starts at
  `new` and every record the controller published before it existed is never seen) and
  `max_deliver: 5` (the `drain` default above):

  ```yaml
  events_bus_durables:
    - {stream: HNX_BROKER, durable: hnx-orchestration-telemetry, user: hnx-orchestration,
       filter: "<prefix>.homelabnext.agent.job.finished", ack_wait: 30, max_deliver: 5,
       replay_s: 604800}
  ```

  A durable that does not exist is a configuration error: `consume` exits 2 and names the
  provisioner. On the events bus role the user lives in an account of its own (homelab-next #360
  round 5, docs/broker.md "The bus ACL"), so pass `--events-api-prefix JS.<account>.API`
  (`JS.HNX.API` for the role's default account).
- **Ingest** (`hnx orchestration ingest FILE|-`): the same consumer over a JSON-lines file, for a
  backfill or a replay of the outbox.
- **Turns** (`hnx orchestration turns --turn-source ...`): for every job whose turns are not
  settled, read the turn source over windows covering the jobs (from start time less two minutes to finish
  time plus two, since no turn happens while a job is queued, around the finish only for a job
  that never started, and never earlier than the retention cutoff; merged when within an hour, but cut into windows of at most an hour so a week of replay
  or a backlog after an outage never becomes one window over all the gateway's traffic), oldest
  first; keep the turns that carry a job's tag, and rewrite them by the call's id. A
  job is settled ten minutes after it finished (a gateway may write its log in batches), as soon
  as the last window it overlaps has been read; a failed read stops the pass but keeps what was
  read and settled before it, and the next pass starts from the jobs still unsettled. A record
  the source gives that is no turn record is dropped and counted (`N refused`, exit 3, where an
  unreadable gateway is exit 1: under a oneshot unit both mark the pass failed, so an
  `OnFailure=` alert can tell data loss from an outage by the code), and the
  rest of its window is stored and settled: failing the window would read the same record, and
  fail, on every later pass.
- **Retention**: 90 days by default (`--retention-days`, a finite 1 to 3650: every read window is bounded by it), by finish time and turn start time. A
  record that arrives already older than that (a late replay, an old backfill) is counted
  `expired` by `consume` and `ingest`: acknowledged and not stored, neither processed nor poison.
- **One job per tag, on an older store**: the tag's index is unique. A store an earlier release
  wrote may hold two jobs with one tag; every `hnx orchestration` command then refuses to open it
  (exit 2), naming how many tags are shared and the statement that keeps, of each tag's jobs
  inside retention, the one received first (expired jobs are purged, and committed, before the
  count, and the statement deletes any left; it never keeps an expired job, which the next open
  would purge, leaving the tag with none), rather than choosing which job to drop.

### Turn sources: the slot and its adapters

`hnx orchestration turns` reads through the turn source `--turn-source` names (else
`HNX_ORCHESTRATION_TURN_SOURCE`): `none` (no gateway data: nothing is read or settled, so a
source chosen later still reads the jobs inside retention), or an adapter factory
`package.module:factory`, the `adapter:` form of a conformance target. The adapter options are
`--gateway-url` (passed as `base_url`), `--key` (a `secret:` name), `--ca-file` and
`--allow-plaintext`, and any other option an adapter takes is `--turn-source-option KEY=VALUE`
(repeatable). Which adapter fills the slot is site configuration,
but the code is not: the module must be under `homelabnext.conform.adapters` or a site package
declared with `--turn-source-namespace PACKAGE` (repeatable, else
`HNX_ORCHESTRATION_TURN_SOURCE_NAMESPACES`, comma-separated; none by default; never a
standard-library package or `homelabnext`), checked before anything is imported, and any failure
of the import is a configuration error (exit 2). The factory must be one the module declares in
`TURN_SOURCES` and defines itself, so a helper an adapter imports (a URL opener, a secret
reader) is never called from a flag. A declaration is `{"make": {"secrets": [...], "options":
{name: type}}}`, both keys optional (anything else, or a malformed one, is exit 2). With
`options`, the factory takes only those options, each converted to its type (`str`, `int`,
`float`, `bool`: `true`/`false`, or `secret`: a `secret:` name only); the shipped adapter types
all of its own. Every option, the flags included, gets the same checks: no value may be a URL
with userinfo (`--gateway-url` too); `key` (`--key`) and every option declared secret take only
a `secret:` name; and an option the factory does not type whose name holds a credential stem as
a whole `_` segment (`api_key`, `db_pwd`, `refresh_token`, `bearer`, `cookie`, `jwt`, `otp`,
`sig`, `dsn`, `pem`, `pass`; `apikey` and `password` anywhere) takes only a `secret:` name too,
and the error names the stem. `monkey`, `max_tokens`, `author`, `session_id` or `cert_path` are
no credentials; an adapter that takes a plain option a stem would catch types it `str`. The factory returns a
`TurnSource` (`turns(start, end, tags)`, neutral turn records), and the `inference` suite's
`turn-records` checks prove an adapter: every turn is exactly the neutral record, carries only
the tags asked for, started in the window, and keeps its id across reads. Swapping the gateway is
a new adapter plus those checks, with no change to the hub.

| Adapter (`--turn-source`) | Gateway | Read path |
|---|---|---|
| `homelabnext.conform.adapters.gateway_usage:make` | the lab's own gateway (ADR-0038) | `GET /v1/usage` with the telemetry reader's key (below) |

The adapter's checks run against a loopback fake of that API serving a recorded-shape fixture
(`tests/conform/test_conform_gateway_usage_turn_source.py`). The own gateway's target
(`targets/inference-own-gateway.yml`) also runs them on a real binary: it sends tagged calls of
the run, served and refused, then reads them back ([LLM gateway](llm-gateway.md), "Running the
suite against the lab's own gateway"). The lab-in-a-box's target
(`targets/inference-gateway.yml`) skips them: its spec has no telemetry reader.

#### The lab's own gateway: `GET /v1/usage` with the telemetry reader's key

The own gateway (ADR-0038 decision 6) writes one usage record per admission decision past the key
and `model` checks, and serves them over `GET /v1/usage?start=<unix>&end=<unix>&tag=<tag>` to the
telemetry reader's key (the rendered `gateway.json`'s `telemetry_reader`; default
`secret:llm-gateway/key-telemetry-reader`). The gateway also lets its admin key
read the route, but the adapter refuses the admin key (also under its old name, `master-key`) by the variable it is delivered in, so the
hub never holds a key that can call every model. Callers tag a request with one `X-HNX-Tag` header
field (the turn record's `gateway_tag` pattern).

- **One read per tag**, `[start, end]` in whole seconds, `end` included. The gateway returns the
  earliest 10000 records by time and `truncated: true` when more matched; the adapter asks again
  from the last record's second and drops the turn ids it has already seen. A truncated page that
  ends in the second it began (more than 10000 records in one second) cannot be paged by time and
  is an error, as is a window of more than `max_pages` (100) pages.
- **The mapping.** `turn_id`, `gateway_tag`, `ts` (to whole seconds), `duration_ms`, `ttft_ms`,
  `model_role`, `call_type` (`chat` or `embedding`), the token counts and `cost_usd` as recorded.
  `model` is the **deployment** that served the call (`<role>-<n>`, which names one backend and
  model id of `gateway.json`): the record's own `model` is always the requested alias, and the
  backend id never leaves the gateway. A call no deployment served has a null `model`. `status` is
  `success` for a 2xx, else `failure` with the HTTP status as `error_code` (`403`, `429`, `502`).
  `cache_read_tokens` and `cache_hit` are null when the upstream reported no cache figure. The key
  alias and owner, the served role, `stream`, `fallbacks`, `usage_estimated`, the TLP verdict and
  the contract's error word are never read out.
- **Transport and settings.** The reader refuses, when it is built, the admin key by the variable
  it is delivered in (so no other spelling of its name gets past), a literal key, credentials in
  the URL, plain http to anything but loopback (unless `--allow-plaintext`), a `timeout` (the wait
  for each page request, `--turn-source-option timeout=<seconds>`, default 15) outside
  0 < t <= 600 seconds and a `max_pages` below 1, so a bad value exits 2 at startup. It follows no
  redirect and uses no proxy.
- **`count`.** Refusals are aggregated to at most one record per second per identical refusal,
  with a `count` (ADR-0038 amendment, R17). The turn record has no count and the hub counts turns,
  so a record of `count` *n* becomes *n* turns, `<turn_id>` then `<turn_id>.2` to `<turn_id>.<n>`
  (stable across reads). A refusal has no tokens or cost, so this adds turns, never spend. A
  key's overflow record (`aggregated_overflow: true`) carries no tag, so no job's turns include it.

#### Tagging

- The controller puts the job's `gateway_tag` in each session's spec, and the agent runtime sends
  it with every model request of the job as `X-HNX-Tag: <gateway_tag>`. The gateway records it in
  the call's usage record.
- Only jobs routed through a gateway whose turn source is read have turns. A job on a direct
  backend or a cloud provider has none: the page shows **no gateway data**, never zeros, and the rollup's turn sums
  are null.

## The hub page

`hnx status serve --orchestration-source FILE` adds the Orchestration page (menu entry `panel:
orchestration`, views schema 1.9). The hub does not open the telemetry store
([ADR-0040](adr/0040-modules-are-replaceable-by-construction.md) decision 2): the store's owner
writes a **status source**, one JSON file (`homelabnext.orchestration.status-source/1`: the job
records and neutral turn records of the last 1 to 90 days, names and numbers only), with
`hnx orchestration status-source --db DB --out FILE [--days N]` on a timer. The file is replaced
whole, so the hub never reads half of it, and the hub re-reads it when it changes. A test fails if
any status code path opens a SQLite file outside its own state directory.

`--orchestration DB` (the store itself) stays for one release as a deprecated alias: it prints a
deprecation note, opens the store read-only through the orchestration package (not the hub's own
code), and goes with the store's journal-mode accommodation for a foreign reader. Giving both flags
is refused.

- **By profile and backend** (and lane): jobs, outcomes, p50/p95 wall time and queue wait, tokens
  in/out, cache-read share, cost, retries and auto-retries, cloud fallbacks, input vs output size
  (p50), gateway turns (or "no gateway data"). An unknown count or cost is shown as `?` or "(n
  unknown)", never folded into a zero.
- **Trend by day**: per day and profile, jobs, completed, not completed, wall p50, tokens, cost.
- **Latest jobs**, each linking to `/orchestration/job?run=<run id>`: the job's record, its tool
  counts and its gateway turns (model role, model, status, tokens, cache read, time to first
  token, duration, cost), with the gateway's token sums beside the usage file's.

Filters (`profile`, `backend`, `lane`, `outcome`, `days` 1..90) narrow everything. The hub
opens the store read-only (SQLite `mode=ro`): it creates, migrates and purges nothing, and a path
that is not an existing store stops `hnx status serve` at start (exit 2) instead of serving an
empty page; `hnx orchestration` is the only writer. A request the store cannot answer once the
hub is up (a lock held past the busy timeout, a record that cannot be encoded) is a 500 page naming
the exception's type, never a dropped connection.

**Files and users.** The store is one file. Its writers (`hnx orchestration consume`, `ingest`,
`turns`: one-shot timer passes) keep a rollback journal (`journal_mode=DELETE`, set on every
open), not WAL: `<db>-journal` exists only while a write is in flight, or after a crashed write
until the next pass rolls it back, and there is never a `-wal` or `-shm`. A WAL reader has to
create `-wal` and `-shm` beside the database: without write access to the directory it cannot
open the store at all, and with it the files it leaves are the reader's, which locks the writer
out. A rollback-journal reader creates nothing, so the deployment is:

- the writers run as one user that owns the store's directory (`0755`) and the database
  (`0644`);
- the hub runs as that user, or as another user that can read the database: in a group the file
  belongs to (`0640`, the directory `0750` and setgid so a recreated store keeps the group), or
  as world-readable above. The hub needs no write access to the file or the directory.

A reader that arrives during a write waits for it (SQLite's busy timeout, 10 s; the passes'
transactions are short). A store a WAL writer left (an earlier release) is refused by the hub
with SQLite's reason rather than read, since reading it would create the files above; the next
writer pass converts it. Any other SQLite failure at start (a lock held past the timeout, a crashed
write's journal only a writer may roll back) is reported with SQLite's own message, also exit 2;
"not a telemetry store" is kept for a file that is no SQLite database or has no store's tables.

## Export and import

`hnx orchestration export --db DB [--out FILE]` writes the whole store as JSON lines,
`homelabnext.orchestration.export/1`, reading it read-only as the hub does (nothing is created,
migrated or purged). `--out` is written whole (a temporary file beside it, mode `0600`, then
renamed over it), and is refused when it is the store itself under any spelling, or a symlink:

```
{"schema": "homelabnext.orchestration.export/1", "kind": "header", "sources": ["svc:llm-orchestrator"], "retention_days": 90, "exported_at": "2026-01-01T06:00:00Z"}
{"schema": "homelabnext.orchestration.export/1", "kind": "job", "event": {...}, "turns_settled_at": "2026-01-01T00:20:00Z"}
{"schema": "homelabnext.orchestration.export/1", "kind": "turn", "turn": {...}}
```

Each line validates against `schemas/status/orchestration_export.schema.json` (header, job or
turn, each closed; the rollup has no schema yet, see below). The first line is a header naming the store it came from: the job sources it took, its
retention and when it was exported. An import does not need it; it is only read to explain a job
refused for its source (an export from a store with another `--source` is refused job by job,
with both stores' sources in the reason). A header whose sources are not service ids, or whose
retention or time is not one, is refused, so nothing of it is printed. A job line carries the `agent.job.finished` envelope as consumed (the store keeps it beside the
record) and when its turns settled; a turn line carries the neutral turn record. Jobs come first,
oldest finish first, then turns. `hnx orchestration import --db DB FILE|-` loads it through the
same paths as the live writers: a job goes through the consumer, so the same id and body is a
`duplicate` and a foreign, invalid, conflicting or non-finite record is refused as poison, and one
older than retention is `expired`; a turn is refused unless it is exactly the neutral record and
its tag joins a job already in the store (jobs come first, so the export's own jobs count), and
the same record again is a `duplicate`, while the same `turn_id` with another body is refused:
an import never rewrites a stored turn (its cost or its job). A turn start or a `turns_settled_at` more than a day
ahead of the store's clock is refused too. A refused line is reported with its line number (exit 1)
and does not stop the rest. That makes a store movable (another host, a rebuilt hub) and keeps
history across a swap of the gateway or the controller, since neither line names a product. A
job that a store before exports kept without its envelope exports with `event: null`, which an
import refuses rather than inventing one; so is a turn written before the turn record's last
rename, and an envelope an earlier build kept that the consumer now refuses (an extension, a
free subject). The export still writes them, counts them on stderr and exits 1, so a move of a pilot
store does not lose them silently.

## Paging on an agent's verdict

The telemetry above is names and numbers; an agent's *answer* is text, and the one place it lives is
the controller's job record. An agent on the runner has no notification tool, and no event carries
its answer, so a verdict that must reach the operator is read from the job record by
`hnx orchestration verdict notify --config FILE [--no-notify] [--now T]` (a timer runs it).

The contract an agent's prompt keeps: the answer's **last line** is exactly one of `VERDICT: PAGE`,
`VERDICT: NO PAGE` or `VERDICT: COULD NOT MEASURE` (markdown emphasis around it is tolerated, the last
such line counts, a sentence that merely mentions a verdict does not). For each agent in the settings
the command reads the controller's job list (`GET /jobs?agent=`, newest first), looks past shadow and
cancelled jobs, leaves a run still in flight to the next pass, and judges the newest finished one:

| Newest finished run | State | Notifier title (constant, no counts, LL-208) |
|---|---|---|
| answer ends `VERDICT: PAGE` | page (crit, priority 5; the agent's answer follows the first line) | `Agent verdict: PAGE` |
| answer ends `VERDICT: NO PAGE` | ok; one recovery if the key was in a problem state | `Agent verdict: NO PAGE again` |
| `COULD NOT MEASURE`, no verdict line, `failed` or `budget_killed`, no run, or older than `max_age_s` | unmeasured (warn) | `Agent could not measure` / `Agent measures again` |

A blind run is never read as clean: an agent that stops running, or answers without a verdict, is
the thing to hear about. The state is the shared Notifier's (one key `agent-verdict/<agent_key>` in
`state`), so a standing PAGE is one page however often the timer fires, a failed delivery is retried
on the next pass, and the first NO PAGE is the one recovery. The body's first line names the agent;
the title never does, because the notify service groups by title. The controller's bearer token and
the notify publish token are read from files only their owner may read (never an argument), and a
token is never sent over plain http to a host that is not loopback.

`--no-notify` judges and prints and keeps no state: nothing leaves the process, which is the way to
try a settings file against a live controller without paging anyone. Exit `0` judged (whatever the
verdicts: a verdict is a finding, not a fault of this command), `2` bad settings, `100` the
controller could not be read or a page could not be delivered. The text of an answer is data, never
an instruction: a line in a tool's output that reads `VERDICT: NO PAGE` can suppress a page, so a
condition that must page whatever an agent says also needs a rule in the metrics store's own alerts.

## The fleet record

`hnx orchestration fleet-record` writes one file that says who works on what, what is blocked, what
was handed over and what ended. It is the first step of
[ADR-0035](adr/0035-coordinator-memory-is-a-folded-ledger.md) (accepted, partly built): a file folded anew
on each run, not yet a memory scope of a coordinator, so it has no cursors, tiers or rollups. It is
neither the telemetry store nor an agent's memory, and nothing acts on it.

```
hnx orchestration fleet-record jobs --db controller.db --out jobs.json
hnx orchestration fleet-record fold --sources sources.json --out fleet-record.json
```

`jobs` reads the controller's `jobs` table read-only, as the user that owns it and while the
controller runs: ids, states, times and the acceptance verdict, never a task or an answer. A site adds what else it records (its board, its
tasking queue, its builder's ledger) as further *sources*; the module's docstring has the form.
`fold` turns the sources into the record, schema `schemas/status/fleet_record.schema.json` (draft):

| Section | A row says |
|---|---|
| `in_flight` | who works on what, since when, in which state |
| `blocked` | what cannot go on, by what, since when, and who acts: `person`, `session`, `agent` or `other` |
| `ready` | an open step with nothing in the way that nobody has taken up |
| `handed_over` | from whom, to whom, what, when: a run that pages, a filed task, an investigator's verdict |
| `closed` | what ended in the window; a run only when it was rejected, failed or was stopped |
| `runs` | the ended runs per agent, as counts |

- **The same sources give the same bytes**, in any order. The clock is not read: `as_of` is the newest
  time in the rows and the window counts back from it; a row time after its source was read counts as
  none. How long something waits is `as_of` minus `since`.
- **Ids, fixed words, agent names and times, nothing else.** A reader that wants the title of
  `PRJ-012.3` asks the board. An id or name of another form is replaced by a short digest and a word
  outside its list by `other`, so a text written into a row's name does not get through, and the row
  still shows.
- **It says how old it is.** `read_at` has the time each source was read, or last could be. A stopped
  timer or a failing run leaves the old file behind: when the newest of these times is more than
  30 minutes ago, a reader must treat the whole record as not current and say so. `as_of` does not
  tell this, since on a quiet day it is old in a new file too.
- **Not read is not empty.** A section names each of its sources that could not be read under
  `not_measured`, with the time it was last read. When none was read its `rows` are null.
- **Bounded**: 300 rows and 64 KiB. The oldest closed work goes first, work in flight last; `cut`
  counts what went.
- **What may not be shown is left out by whoever writes the sources**, before the fold. The record
  cannot tell, and so cannot hint, that something is missing.

## What a sent agent found

`hnx orchestration agent-answers` makes the record that the status hub shows an answer from
([status.md](status.md), "Send an agent"): what the agents wrote in the runs that the hub asked for. It
is two steps, for two users, because each needs a right the other must not have:

```sh
hnx orchestration agent-answers runs --db controller.db --agent KEY --out runs.json
hnx orchestration agent-answers record --runs runs.json --findings DIR --out agent-answers.json
```

For several agents, give `--agent` once for each, and `--findings AGENT=DIR` once for each:

```sh
hnx orchestration agent-answers runs --db controller.db --agent KEY --agent KEY2 --out runs.json
hnx orchestration agent-answers record --runs runs.json --findings KEY=DIR --findings KEY2=DIR2 --out agent-answers.json
```

An agent of the runs without a folder, or a folder without an agent, is an error that names it, and
nothing is written. A plain `--findings DIR` serves runs of one agent.

- `runs` reads the controller's `jobs` table: when each run of those agents started and ended in the last
  14 days, and the ids of those the hub asked for (their idempotency key has the sender's form,
  `homelabnext.status.dispatch.sent_key`). No task, no answer, no other agent; of a run that somebody
  else asked for only the times. Runs in the shadow lane are left out: they write into another folder.
- `record` reads that and each agent's own findings folder. Give its user those folders and nothing else.

**Which run a note belongs to is not the agent's word.** A note belongs to a run when it was written
between the start and the end of that run, by the controller's times and the file's, and while no other
run of the same agent was at work (runs of another agent change nothing). The last note of the run is the answer; if another run was at work when it
was written, there is none to show, also when an earlier one was sure. A retry of the controller's own
answers for the run it repeats. This holds where the controller and the server that writes the notes
share a clock. That server puts its own time into each note, and a note whose file has another one (a
copy that was put back later) is not shown, nor is a file with a second name (a hard link). In a lane that
files verdicts the second verdict on one proposal takes the place of the first: it belongs to the later
run, and the earlier one has no note any more. A run that began before the 14 days is named no more, since
one that was at work beside it may be missing from the list.

The record (`homelabnext.agent_answers/1`, `schemas/status/agent_answers.schema.json`) holds the newest
40 runs, of all its agents together, each with one word: `working`, `here`, `none`, `unclear` (two runs overlapped), `unreadable`. The
text is screened for credentials and personal data (`homelabnext.agent.screen`), addresses are left out,
and it is cut at 12000 characters. A name in plain words is not recognised. Its `read_at` is the time the
runs were read, so a record that nobody renews can be told. A step that fails writes nothing, says why and
exits 1.

One case differs, with several agents: when the folder of one cannot be read, `record` still writes the
record. That agent's ended runs are `unreadable`, without a time of writing; the command names the agent
on stderr and exits 1 after it has written.

A record of one agent names it once (`agent`). A record of several names them (`agents`) and each answer
its own (`agent`). A hub from before this form cannot read a record of several (its schema allows no new
field), and says so on the page: update the hub before the host that writes the record is given a second
agent.

## What the recommendation engine will consume

`hnx orchestration report --db DB [--days N]` prints the rollup (`homelabnext.orchestration.rollup/1`,
`homelabnext.orchestration.model`): per profile, backend and lane, the job counts by outcome and
failure class, distributions (p50, p95 and n) of wall time, queue wait, input and output tokens per
job, API calls per job and gateway turns per job, token sums, cache-read share, cost, retries,
fallbacks, sizes, and the per-turn latency figures; plus the per-day trend (by UTC day). Every sum
(tokens, cost, output size, the gateway turns' tokens and cost, each day's tokens and cost) is over
the known values only, carries its own count of the values left out (`jobs_unknown.<sum>`,
`turns_unknown.<sum>`), and is `null` when no value is known: unknown is never folded into 0. The
full shape is in `homelabnext.orchestration.model`'s docstring. Until the first release the shape
of `rollup/1` may still change in place (nothing consumes it yet); after it, it evolves additively
and an incompatible change takes `rollup/2`. The engine (`hnx orchestration recommend`, a later step) turns rules over that
input into broker proposals (`proposal.created`) with the evidence attached:

| Rule | Reads |
|---|---|
| per-profile token and turn budgets | `tokens_per_job.*.p95`, `api_calls_per_job.p95`, `turns.per_job.p95` |
| prompt prefix ordering for cache hits | `cache_read_share`, per-turn `cache_read_tokens` |
| model routing, checked against golden evals | outcomes and cost per backend and lane (shadow vs real) |
| admission prediction | `queue_wait_s`, `wall_s` per profile and backend |
| regression alarms | the `days` trend |

Shadow first: the engine records what it would propose; filing proposals is an explicit config
flip; nothing is ever applied automatically.
