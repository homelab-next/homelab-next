---
summary: 'The read-only MCP server over this checkout (hnx mcp serve), its security model, and the tool servers for the broker, notes (with a proposal form) and cases.'
summary_of: outline:sha256:59a6733063f19c28
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# MCP server: the repository as structured answers

`hnx mcp serve` is a read-only [Model Context Protocol](https://modelcontextprotocol.io) server
over this checkout, so an agent asks for a capability's contract, a schema or the context for a
task and gets JSON built from the source of truth, instead of reading and re-parsing prose. It
speaks **stdio only**: there is no network listener. Code: `homelabnext/mcp/`
(`catalog.py` the tools, `scope.py` the profile scope, `server.py` the SDK binding).

```
pip install 'homelabnext[mcp]'          # the official mcp SDK (1.x or 2.x)
hnx mcp serve [--root CHECKOUT] [--registry FILE] [--scope-from-profile PROFILE.json --policy POLICY --lock LOCK]
hnx mcp tools                           # what each tool answers (no SDK needed)
hnx mcp call context_for --args '{"task_text": "...", "allowed": ["doc:docs/", "cap:"]}'
hnx mcp call outline --args '{"id_or_path": "docs/graph.md", "allowed": ["doc:docs/"]}'
hnx mcp call section --args '{"id_or_path": "docs/graph.md", "heading": "...", "allowed": ["doc:docs/"]}'
```

A client configuration starts it as a subprocess. Do not write that configuration by hand: the
server is the `hnx-catalog` record of the [MCP catalog](mcp-catalog.md) ([[mcp-catalog]]), and
`hnx mcp catalog render --profile build/profile.json --client claude-code --policy policy.yml`
writes the entry, with `--scope-from-profile` pointing at the profile (its absolute path: render
refuses a relative `profile_file`, which would resolve in the client's working directory) and `--policy`/`--lock` at
the deployed ceiling policy and lock (render refuses a profile `hnx agent verify --policy` would
refuse, and the server verifies it again at start against the same policy and lock).
`hnx mcp call` runs the same handler in-process, without the SDK, for scripts and debugging.

## Tools

Every result is one JSON text block: compact, keys sorted, deterministic for a given checkout,
and at most 262,144 characters (`MAX_RESULT_CHARS`). A list that would not fit loses its trailing
items and the result says so (`"truncated": {"dropped": N, "reason": "result size cap"}`). A
refused call is an MCP tool error with the reason.

| Tool | Answers | Built from |
|---|---|---|
| `list_capabilities()` | every capability: purpose, operations, MUST/SHOULD counts, fake, adapters, services | `homelabnext.sop.capabilities.summary_data` |
| `get_contract(capability)` | operations (signature, params with types and defaults, returns, raises, docstring), data shapes (field tables), constants, errors, schemas, checks (id, level, assertion, requires), features, mutants, adapters with recorded product limits, providing and depending services | `contract_data`, the model the [capability pages](capabilities/README.md) ([[capabilities/README\|capabilities]]) are rendered from |
| `get_schema(id_or_path)` | one JSON Schema, by graph id (`schema:schemas/...`), path (with or without `schemas/`), `$id` URL or `family/name` (`agent/profile`) | `schemas/` |
| `find_services(capability=None, tag=None)` | registry services: name, capability, impl, owner, tags, depends_on, mcp; names only | `examples/services.yml` (or `--registry`) |
| `related(ids_or_paths, depth=2, budget=25, include_inactive=False)` | the ranked graph neighbourhood, seeds, ids that resolved to nothing; a record is named by its node id (`lesson:<uid>`) or its bare uid, and a legacy code (`lesson:LL-001`) resolves through the alias map with a deprecation warning (ADR-0019) | [knowledge graph](graph.md) ([[graph]]) |
| `context_for(task_text, allowed, paths=[], kinds=[], budget=10, detail="summary")` | ranked hits, relation before keywords, each with its summary (`summary_source`) and sha256 digest; `detail: "full"` adds the snippet and the content | the [`context`](capabilities/context.md) ([[capabilities/context\|context]]) reference store over the graph |
| `outline(id_or_path, allowed)` | one document's level 1: id, path, title, summary, `summary_source`, chars, digest and every heading (level, title, slug, heading path, chars) | the same store; `homelabnext/context/levels.py` |
| `section(id_or_path, heading, allowed, outline_digest=None, offset=0, limit=None)` | one document's level 2: the section a slug or full heading path names exactly, with its subsections, chars and digest, paged (`next_offset`) and refused when the document changed since the outline | the same store; `homelabnext/context/levels.py` |
| `lessons_due(today=None)` | the lesson review's due list by action: each row's record by uid (`id`) and computed number (`label`, `LL 3`), the uids its reason names (`refs`), and `labels` (uid -> number) | `hnx registers review` ([[registers]]) |
| `terms()` | the project's terms and scope: auditing, audit review, auditing tool, internal assessment, the authorized scope, how threat vocabulary is used | `homelabnext/agent/terms.md`, the [terms](terms.md) ([[terms]]) page's source and every session pack's `terms` section |
| `invariants_status()` | the invariants page's verdict, counts and `all_hold`, and per criterion: statement, status (the page's: `deferred`, `server` or `untested` without a committed result), checked_at, remediation when not passing | `examples/registers/invariants.results.json`, judged by `homelabnext.registers.render` |

`context_for` is the main tool. Its seeds are the graph nodes defined by `paths` (the files the
task edits) and the ids and names the text mentions (`seeds_for`); the store ranks documents
related to them above keyword matches and never returns a retired, superseded or incorporated
record. `kinds: []` means every kind.

## Documents in levels

Context is authored Markdown and YAML in git (ADR-0028), served in levels so a pack carries only
what the task opens, and nothing is stored, summarised or embedded anywhere else
([ADR-0032](adr/0032-agent-context-is-authored-markdown-in-levels.md)):

| Level | Tool | What comes back |
|---|---|---|
| L0 | `context_for` (default `detail: "summary"`) | per hit: id, kind, title, path, score, digest, `summary` and `summary_source`; no content |
| L1 | `outline` | the document's summary, size, digest and heading outline with each section's size |
| L2 | `section` | one section, its own heading through the next heading of the same or a higher level |

* **The summary** is the front-matter `summary:` an author wrote and a review covered
  (`summary_source: "authored"`; lessons and runbooks, lesson schema 2.1 and runbook 2.2, and
  any docs page with front-matter). The generated capability and system pages carry a summary
  their generator derived, marked `summary_generated: true`: it is served as `"generated"`
  (nobody wrote or reviewed it) and `hnx registers summaries` counts those apart. Without one, a Markdown document gets its first prose
  paragraph (`"first-paragraph"`): a block that starts as a quote, a list, a table, HTML or an
  image is skipped; prose before the first `##` heading wins, else the first under `## Context`
  (an ADR's), else the first anywhere; links become their text, wiki-links their label, and
  emphasis, code marks and tags are dropped; it is cut at the last sentence end within 160
  characters, else at a word with `…`. A node the indexer built from attributes (a capability, a
  service, a check) gets its first line, plus its plain attributes when that line is a bare name
  (`"synthesized"`). Anything else is `""` (`"none"`). A summary is one line of at most 160
  characters: `hnx registers summaries` fails a malformed or missing one, and an authored page summary
  whose `summary_of` outline digest is absent or stale ([registers](registers.md), [[registers]]).
* **Headings** are ATX headings (`#` to `######`) outside the front-matter, fenced code (a
  ```` ``` ```` or `~~~` fence; an unclosed fence runs to the end), HTML comments and raw
  `<pre>`, `<script>`, `<style>` and `<details>` blocks (from the opening tag at a line start to
  the first line with the closing tag; nesting is not tracked, and other raw HTML is not
  interpreted). **Setext headings** (text underlined with `===` or `---`) are not headings here:
  their text stays paragraph text. A line ends at `\n` only: `\r`, `\v`, `\f`, `\x1c`-`\x1e`,
  `\x85`, U+2028 and U+2029 are text inside a line, so none can start a hidden heading. An empty
  heading (`#` alone) is not listed but ends the section before it; text before the first heading
  (the preamble) is not a section (`context_for` with `detail: "full"` returns it).
* **Titles, slugs and paths.** A title is the heading's visible text (inline markup reduced as
  for summaries). A slug is that text lower-cased with each run of characters other than
  letters, digits and `_` made one `-`. A repeated slug is qualified by its parent's slug
  (`unreleased/added`) and, if that is taken too, counted (`added~2`); a plain slug never holds
  `/` or `~`, so it cannot collide with a qualified or counted one. The heading path is the
  titles from the top down joined by `/` (`/`, `~` and `\` in a title escaped with `\`); a
  document's sole leading H1 is its title and not a segment (`Context`, not
  `ADR-0032: .../Context`); a repeated path gets `~2`, `~3` ... on its last segment.
  **A slug or path is valid only for the outline it came from, and `outline_digest` is how to
  pin it**: pass that outline's `digest` as `section`'s `outline_digest` and a document edited
  since is refused instead of served wrong.
* **A section is named exactly**, by its slug or its full heading path: no case folding, no
  prefix and no fuzzy match. An unknown name, or one that is one heading's slug and another's
  path, is a tool error listing the document's slugs (never repeating the name sent).
* **Sizes, digests and paging.** `chars` is the document's or the section's length in characters
  and `digest` the sha256 of all of it; a pack that cites a digest can be checked against the
  checkout. `context_for`'s full content is capped at 32,768 characters
  (`MAX_HIT_CONTENT_CHARS`; `content_truncated` and `content_chars` then say so). A section is
  read `offset` characters in, at most `limit` (default and ceiling 32,768) at a time; when more
  follows, `truncated: true` and `next_offset` say where to continue.
* **Bounds.** The parser reads at most 1 MiB and 100,000 lines of a document, a heading title
  from at most 2,048 characters of its line, and a front-matter block of at most 64 KiB; it is
  linear in what it reads, and parses are memoised per content digest (at most 128 documents
  and about 64 MiB; the memo keeps headings and the derived summary, never the text). Past the bound an
  outline lists the headings it read with `parse_truncated: true` and `parsed_chars`.
* **Clean text, raw content.** Every title, slug, path and derived summary has control and
  line-separator characters (Unicode Cc, Zl, Zp) turned into spaces and invisible format
  characters (Cf: bidi overrides, zero-width characters, the BOM; Cs) removed, so a document
  cannot hide escape codes or reordered text in the names and summaries a model reads. An
  authored summary holding one is refused by the lint and the record validation, and is not
  served as authored. **Content is not cleaned:** a section's `content` (and `context_for`'s
  full `content`) is the raw document text, byte for byte what `digest` covers, so an escape
  sequence, a bidi override or a zero-width character in the document is in it too. Treat
  content as untrusted data, as for every tool here.
* **Scope.** `outline` and `section` take the same mandatory `allowed` as `context_for`, narrowed
  the same way by `--scope-from-profile`. A document is named by its id (`doc:docs/graph.md`,
  `lesson:<uid>`, a bare uid or a legacy code, without the legacy code's deprecation warning,
  which would otherwise say the record exists) or its repo-relative path, and one outside the
  scope is refused with exactly the message of one that does not exist
  (`no such document in scope`). A path that defines several in-scope records (a register row
  file) is refused: name one by id.

**Behaviour change:** `context_for` used to return every hit's content. It now defaults to
`detail: "summary"` (an explicit `null` is the default too); pass `"detail": "full"` for the old
answer (plus the two summary fields).
No caller in this repository read the content: the context-pack assembler builds packs from
the graph, not from this tool.

Example (trimmed):

```
$ hnx mcp call context_for --args '{"task_text": "add an adapter for the context capability",
    "paths": ["conformance/protocols/context.py"], "allowed": ["cap:", "doc:docs/"], "budget": 3}'
{"detail":"summary","hits":[{"digest":"99ec33d3...","id":"cap:context","kind":"cap","path":"",
  "score":3.261642857,"summary":"scoped retrieval for agents: ...","summary_source":"synthesized",
  "title":"scoped retrieval ..."},
  {"id":"doc:docs/capabilities/context.md","kind":"doc","score":2.99,"summary_source":"first-paragraph",...},
  {"id":"doc:docs/conformance.md","kind":"doc","score":1.99,"summary":"A capability is *replaceable* ...",...}],
 "scope":["cap:","doc:docs/"],"scoped_by":null,"seeds":["cap:context"]}

$ hnx mcp call outline --args '{"id_or_path": "examples/registers/lessons/<uid>.md", "allowed": ["lesson:"]}'
{"chars":1376,"digest":"35f57f47...","headings":[{"chars":168,"level":2,"path":"Symptom","slug":"symptom",
  "title":"Symptom"},...,{"chars":107,"level":2,"path":"Links","slug":"links","title":"Links"}],
 "id":"lesson:<uid>","path":"examples/registers/lessons/<uid>.md",
 "summary":"A silent renewal failure let the proxy certificate expire; ...","summary_source":"authored",
 "title":"Certificate expired on the internal reverse proxy"}

$ hnx mcp call section --args '{"id_or_path": "lesson:<uid>", "heading": "root-cause", "allowed": ["lesson:"]}'
{"chars":154,"content":"## Root cause\n\nNothing measured certificate lifetime ...","digest":"...",
 "heading":"Root cause","id":"lesson:<uid>","offset":0,"slug":"root-cause"}
```

## A refused call leaves a line in the journal

The `repo`, `vault`, `tasking`, `library`, `facts` and `ghidra` servers write one JSON line to
stderr for every tool call that did not end well: `event` (`tool_call_refused`), `server`,
`caller`, `tool` (a tool the server has, else `unknown`), `outcome` (`refused`, or `failed` for an
unexpected error), `at` (source file and line), `in` (the function around it, the same from one
release to the next) and `ms`. It holds nothing the caller or a file wrote. A call that ends well
leaves no such line, and neither does an ordinary answer that says `written: false`. The servers
with no named caller write none; the [lake server](mcp-lake.md) has its own line.

## Security model

* **Read-only by construction.** The tool list is exactly the eleven tools above (`TOOLS`; a test
  pins it against an allowlist, and every tool carries `readOnlyHint`, not destructive, not
  open-world). No tool writes, runs a command or opens a connection; there is no shell, no
  generic file read and no fetch. The server runs stdio only.
* **Nothing outside the checkout.** A caller-supplied path is repo-relative: an absolute path,
  `..`, `~`, a backslash or a control character is refused, and so is a path through a symbolic
  link. Only `get_schema` reads a file a caller names, and only a `.json` file under `schemas/`;
  `outline` and `section` resolve a path to a knowledge-graph node and serve its indexed content.
  Every other answer comes from the sources the documentation generators read.
* **Scope is mandatory for content.** `context_for`, `outline` and `section` refuse a call
  without `allowed` (a list of exact ids or namespaces ending in `:` or `/`, as in the `context`
  contract; no wildcard).
* **A profile bounds the server, and a call cannot widen it.** `--scope-from-profile` takes a
  compiled agent profile ([agent profiles](agent.md), [[agent]]) and needs `--policy` and `--lock`.
  The profile must verify against them (schema, the reader rule, grants within the policy's
  ceiling, digest and the lock's reviewed digest; `verify_profile`): checked only against the
  ceiling stored in the file, a profile that whoever can write the file widened, with its digest
  recomputed, would widen the server's scope. It must also be **granted
  this server** (`hnx-catalog` in `grants.mcp`), or the server does not start. Its scope is
  derived from its grants: the profile node; per granted capability `cap:<x>`, `check:<x>/` and
  `doc:docs/capabilities/<x>.md`; per granted MCP server `mcp:<m>`; and every registry service
  providing a granted capability or exposing a granted server, with its system page. A call's
  `allowed` is then **intersected** with that scope: an entry the grant does not cover is dropped,
  and a wider namespace is replaced by the granted entries inside it (`cap:` against a grant of
  `cap:lake-query` gives `cap:lake-query`); `outline` and `section` refuse a document outside the
  result exactly like a missing one. `related` is computed over the in-scope nodes only, so
  nothing outside is returned or related through, and an out-of-scope seed reads like an unknown
  one. The catalog tools are bounded the same way: `list_capabilities`, `get_contract`,
  `find_services` and `lessons_due` return only in-scope capabilities, services (also in
  `depends_on`, providers and consumers) and lesson or runbook records, and an out-of-scope
  capability reads like an unknown one. `get_schema`, `invariants_status` and `terms` describe the
  repository's public contracts and are not scoped. Without `--scope-from-profile` every tool
  sees everything, as before.
* **Registered like any other MCP server.** `hnx-catalog` is a record of the
  [MCP catalog](mcp-catalog.md) (`examples/mcp/hnx-catalog.yml`): first-party origin, stdio,
  every tool classed `read`, `implements: [cap:context]`. Its classes are derived from that
  record, so a profile may grant it, a reader profile included, and the compiler,
  `hnx agent verify` and `hnx agent lint` judge it like every other grant. A test holds the
  record's tool list equal to `TOOLS`. It is not a row in `examples/services.yml`: the registry
  describes network services with an address and a port, and a stdio server has neither.
* **Untrusted text.** Tool outputs return repository content: what git holds is trusted-repo
  content, but it is still data, and a client should fence it like any other context. `task_text`
  is only split into words for matching; it is never interpreted, executed or used as a path, and
  it is not echoed back (refusal messages never repeat it).

The server loads the checkout's sources on first use and keeps them for its lifetime: restart it
to see later edits.

## The resolver-statistics server (`hnx dns mcp`)

`hnx dns mcp --config FILE [--check]` serves what a DNS resolver itself counted, so an agent can
set the resolver's own totals against what the log pipeline saw (two vantage points: a standing
gap is expected, a change in the ratio is the finding). It speaks streamable HTTP like
`hnx metrics mcp` and `hnx clients mcp` (standard library only; `POST` on one path, default
`/mcp`, JSON body of at most 64 KiB, a request carrying `Origin` refused, no batch, no session;
one explicit bind address, never `0.0.0.0` or `::`), because an agent runner granted network MCP
servers only cannot start one over SSH.

* `technitium_query_stats(node, type?, start?, end?)`: one `GET` of the Technitium dashboard
  statistics (`/api/dashboard/stats/get`) for a configured node: the totals, the main chart's
  series and the top clients, domains and blocked domains, trimmed and capped (`max_list`,
  default 25, and `max_points`, default 400). `node` is an enum of the configured names.
  `type` is `LastHour` (default), `LastDay`, `LastWeek`, `LastMonth` or `Custom`; `Custom`
  needs `start` and `end` in ISO-8601 UTC, `end` after `start` and not in the future, and a span
  of at most `max_window_hours` (default 168, seven days). Anything else is refused before a
  request is made.
* `list_nodes()`: the configured names only.

The settings (YAML) hold `nodes` (`{name, url, token_file, ca_file?, server_name?,
allow_plain_http?}`: `name` is `a-z0-9-`, up to 32 characters; `url` is `https://host[:port]`;
plain `http://<address>[:port]` only with `allow_plain_http: true` on a literal private address and
no `ca_file` or `server_name`, a LAN-only opt-in for a resolver whose web service has no TLS, where
the token crosses the LAN in clear), `listen_host`, `listen_port`, `path`, `timeout_s`, `max_window_hours`, `max_list`,
`max_points` and `max_bytes`. A tool call picks a node name, a window and a type; never a URL, a
path or a token. Each token is read once at start from an owner-only file (mode `0600`) and is
never printed: it is sent in an `Authorization: Bearer` header, never in the URL, and no error
carries the URL. No
redirect is followed and no proxy is used; TLS is verified (system roots, or `ca_file` plus
`server_name`). Technitium answers HTTP 200 for a refused token, so only JSON `status: ok` is
success. Give each token to a dedicated user whose only permission is *Dashboard: view*.

`--check` makes one `LastHour` read per node and prints one `ok` line each: exit 0 when all
answer, 100 when a node could not be read (the others are still reported), 2 for bad settings
or a token file that is missing or readable by others.

## The scoped vault server (`hnx vault mcp`)

`hnx vault mcp --config FILE [--check]` lets an agent run on the **same host** read and write a tree
of Markdown notes inside a scope its settings give that agent, and nowhere else. It speaks streamable
HTTP like the servers above (`POST` on a configured path, JSON body of at most 64 KiB, a request
carrying `Origin` refused, no batch, no session, one explicit bind address, never `0.0.0.0` or `::`).

**Who is asking.** There is no token. For each request the server takes the accepted socket's peer and
local address, finds the client's own ESTABLISHED entry in `/proc/net/tcp` / `/proc/net/tcp6` (local
address = the peer, remote address = the server; IPv4-mapped addresses handled), reads its uid, maps
it to a user name and finds that user in `callers`. No entry, more than one, or a user that is not a
caller is a bare HTTP 403. The kernel attests the owner, as
`SO_PEERCRED` does for a unix socket, so only same-host callers can be identified and a remote peer
never matches. A process that can run as the agent's OS user can act as that agent: the scope fences
agents from each other, not an account from itself.

* `read_vault_file(path, offset?, limit?)`: at most `read_max_bytes` (default 24000, cap 64000) per
  call; a cut answer says `truncated` and gives `next_offset`. A missing file is an error. The
  caller's own file in `outbox/` (for a path it may write) is preferred over `snapshot/`. More
  tools: [mcp-vault](mcp-vault.md).
* `list_vault_files(prefix, order?, offset?, limit?)`: `prefix` is a directory ending `/`; the
  names directly under it (`dir/` first, then files), the union of both trees, newest first by
  default, paged (at most `list_max`, default 200, per call), with `total` and `next_offset`; for
  `proposed/` the snapshot's alone, with marks in `outbox_only` for proposals that are only in the
  outbox; details in [mcp-vault](mcp-vault.md).
* `write_finding(title, status, body, severity?, escalate?, items?, items_key?)`: creates
  `<findings_prefix><YYYY-MM-DD-HHMM>-<agent>.md` (UTC) with frontmatter `type`, `agent`, `date`,
  `time`, `status`, `severity`, `escalate`, `title`. Title at most 200 characters, body at most 64000
  bytes. `items` (at most 200 objects) adds a per-item list to the front matter under `items_key`
  (`items`, the default, or `guests`), the list the controller's acceptance contracts read. A row has
  only `name`, `measured_at`, `last_ok`, `age_h`, `state`, `verdict`, `not_measured_reason`; a value
  is a one-line string of at most 240 characters, a number, a boolean or null; `measured_at` and
  `last_ok` are ISO-8601 UTC (`...Z`) or null; `verdict` is a lowercase slug. Any other key, a nested
  value, a control character or more than 64000 rendered bytes is refused; strings are written
  double-quoted, so a row cannot add a field. A row that leaves out `measured_at`, `last_ok`, `age_h`
  or `not_measured_reason` gets null there (not counted in the 64000), and the answer's `note` says
  which keys and in how many rows; `name`, `state` and `verdict` are never filled in. An acceptance
  contract reads such a null as "no value", so a rule that asks for one still rejects the row.
  **A finding that does not fit its contract** is refused, twice. The environment variable
  `HNX_VAULT_CONTRACTS` names a YAML file `{agent: contract file}`: the acceptance contract of each
  agent, the same file the controller judges the run with. It is no setting on purpose: a release
  that does not know it serves as before, so the two can be rolled out and back in any order. What is
  known at the call is applied with the verifier's meaning (`finding.required_front_matter` and
  `values`; a list's `min_items`, `item_fields`, `verdict_one_of`, `row_rules`); the answer's last
  line, the number of findings and `consistency` stay the controller's. The mode (`shadow`,
  `enforce`) does not matter here. The answer is an ordinary result, `{written: false, refused}`,
  not an MCP error, because an agent runtime may pause a server after a few errors in a row; it
  names rows, fields and what is expected. It also names, in the same answer, every row value the
  tool cannot write (too long, with the limit and the length sent; a wrong type; a bad time), so that
  one correction can settle all of them. Each of the two sorts is cut after eight lines, with "and N
  more". Without a contract the error names them too. A finding is never lost over this: the third refusal of
  one agent, with no more than 30 minutes between one and the next (counted in the server's memory over all its lanes and overlapping
  runs; a written finding or a restart starts at zero) writes it as sent. The answer is then
  `{path, written: true, fits: false}`, and the header key `contract_misfit` holds one line, "Rows do
  not fit the contract: ...", with at most three of the reasons. It is a header key so that the body
  opens as the agent wrote it. Rows the tool cannot write as front matter (an unknown key, a nested
  value) are then kept as one JSON line in `rows_as_sent`, and there is no `items` list. The
  controller judges that finding as any other. Each refusal, and each such write, is one line in
  the server's log (agent, lane, check and field names, no contents). The tool's description and schema say the same demands for that caller. A named
  file that is missing, broken, has a key this server does not know, or asks for a row field the
  tool could never satisfy stops the server at start (run `--check` with the variable set to see
  it first). An agent not named is treated as without contracts.
  The examples `orchestrator/internal/accept/testdata/finding_rows.json` are tested by both.
* `write_verdict(proposal, verdict, body, severity?, duplicate_of?, superseded_by?, new_items?)`: only for a lane with `verdicts: true` (which
  then has no `write_finding`); files `<findings_prefix><proposal>` with a `verdict:` line, and
  replaces the lane's own earlier verdict on that proposal, stamps `proposal_sha256` and `written_at`, refuses a DUPLICATE without an existing `duplicate_of`, and is bound to the text that was read (the whole proposal is read with `read_vault_file` first); see [mcp-vault](mcp-vault.md).
* `list_proposals_waiting()`: only for a lane with `proposals: true`; the notes of `proposed/`, newest
  first, with the label of each one's verdict; see [mcp-vault](mcp-vault.md). `listen_loopback: true`
  also binds the loopback address on the same port.
* `append_records(records)`: only for a lane with a `record_file`; adds records of a declared shape to
  that one file; see [mcp-vault](mcp-vault.md).
* `write_proposal(type, status, title, body, modifies_access, deletes_existing, affects_other_systems,
  severity?, related?)` (the three are `yes`, `no` or `unsure`; a call without them is refused): only for a lane whose `writable`
  covers `proposed/`; creates `proposed/<YYYY-MM-DD>-<agent>-<slug>.md` (frontmatter `type`,
  `producer_tier: local`, `status`, `agent`, `date`, `time`, `severity`, `title`, `related`, at most
  50 clean relative paths).

A name already taken (in `outbox/` or `snapshot/`) gets `-2`, `-3`: a note is never overwritten (the one exception is a verdict lane's own `write_verdict`).
A write tool is listed only to a lane that may use it.

Settings (YAML): `root` (holds `snapshot/`, the read-only copy kept by an external sync that the
server never writes, and `outbox/`, everything the server writes), `listen_host`, `listen_port`,
`read_max_bytes`, `list_max`, `timeout_s`, `callers` and `paths`:

```yaml
root: /var/lib/example-vault
listen_host: "<one explicit address>"   # never 0.0.0.0 or ::
listen_port: 9194
callers:
  - user: example-agent-user      # the OS user that owns the connecting socket
    agent: example                # [a-z0-9][a-z0-9_-]{0,63}; never "claude" or "claude-*"
    lanes:
      real:
        findings_prefix: agents/findings/example/
        writable: [agents/findings/example/, proposed/]
        readable: [shared/notes.md, shared/approved/]
      shadow:
        findings_prefix: agents/findings/example-shadow/
        writable: [agents/findings/example-shadow/]
        readable: [shared/notes.md]
paths: {/mcp: real, /mcp-shadow: shadow}   # URL path -> lane; default {"/mcp": "real"}
```

Scope rules: a path is relative and cleaned; `..`, an empty path, a hidden segment (starting `.`),
NUL and backslash are refused. An entry covers a path when equal, or, for a directory entry (ends
`/`), a prefix; an entry without `/` is one exact file; no globs. `writable` implies `readable`.
No writable entry may be under `human/` (case-insensitive) and `findings_prefix` must be under
`agents/findings/` and listed in `writable`; settings that break either are refused at load, as are
unknown keys and a duplicated user or agent. Every component of every path is opened relative to its
parent with `O_NOFOLLOW`: symlinks, files with more than one hard link and special files are refused
on read, list and write, and a note is created with `O_CREAT|O_EXCL` (`0600`, new directories
`0750`) in `outbox/` only.

`--check` verifies `root/snapshot` and `root/outbox` are plain directories (not links) and the outbox
is writable by this user, then prints one `ok` line per caller: exit 0, 100 for a missing or
unwritable tree, 2 for bad settings.

### A form for proposals

The setting `proposal_form: /etc/example/form.json` makes `write_proposal` take named fields, so that
two proposals can be compared field by field. Without it nothing changes. The file is JSON:

```json
{"schema_version": 1, "mode": "report", "fields": [
  {"name": "part", "options": {"widget": "the widget service", "unknown": "none of these"}},
  {"name": "problem", "max_words": 15},
  {"name": "ticket", "needed_when": {"part": ["widget"]}, "pattern": "T-[0-9]+"}]}
```

A field is always needed unless it has `needed_when` (ANY named field has a named value) or
`needed_unless` (values compared without case). `label` and `help` (at most 200) describe it. With
`options` (which must hold `unknown`) only those words count, and `unknown` asks for `gap_<name>`:
what the list lacks. Free text is one line, at most `max_chars` (200), with optional `max_words` and
`pattern` (full match). Mode `require`: a call with problems writes nothing and names them all, a
missing field with its words or its `help` (else `label`), so say there what belongs in it. Mode
`report`: the note is written, the answer lists them in `form`, and refused text is kept (cut at its
limit). Given fields go into the front matter; `report` adds `form_problems: <number>`. A broken file
stops the start and `--check`. A release without the setting does not start with it.

**Notes the form is not for.** The optional key `"not_for": ["completion-request"]` names note types
the form is not asked of, and it takes 1 to 10 texts. The form is skipped only when the note's `type`
is one of them (case ignored) AND every item of its `related` names a note in `human/approved/`: a
type alone is the writer's own word, so what it refers to has to say the same. Such a note is then
written as without a form, and if the call gave form fields the answer names them in `form_ignored`
instead of writing them. A release without this key refuses such a file.

**Older notes about the same thing.** With the optional key `alike` the server does that search itself:

```json
"alike": {"same": ["kind", "system"], "text": "thing", "answer": ["known_ref"], "days": 365, "max": 5}
```

All five are needed: `same` 1 to 4 fields with options, `text` one field without, `answer` 1 to 3
fields without, `days` 1 to 3650, `max` 1 to 20. A release without this key refuses such a file.
Searched: each `.md` directly in `proposed/`, `human/approved/`, `human/denied/` and `human/completed/`
of the snapshot and in the outbox's `proposed/`, whose name starts with a date within `days`. Only
the front matter is read (at most 16 KiB). A hit has every `same` field equal (case ignored, none
`unknown`) and a `text` with the same words, or with at least two words in common that are half of
those of the shorter one. A file (without its folders), an address and a hyphenated name with a number
in it count as one word; little words such as "the" and "new" do not count. The answer has `alike`:
path and state (`waiting`, `approved`, `denied`, `done`), newest first, at most `max`, and `alike_more`
for the rest. A hit shown there whose file name is in no `answer` field and not in `related` is one
more problem (`report` counts it, `require` refuses). A missing or `unknown` field to compare gives `alike_skipped` and no search. `alike_unread`
counts what could not be read (a link, a broken note, a folder) or was left after 20,000 notes or 5 s;
that alone refuses nothing. **Your choice when you set `alike`:** every caller that writes proposals
gets the path and state of a hit, also in `human/` folders it may not read. No content is told, but
a file name usually carries the title's words.

## The case-management server (`hnx cases mcp`)

`hnx cases mcp --config FILE [--check]` lets an agent read a DFIR-IRIS instance's alert queue and
cases. Streamable HTTP like `hnx dns mcp` (standard library only; `POST` on one path, default
`/mcp`, a request carrying `Origin` refused, no batch, no session; one explicit bind address, never
`0.0.0.0` or `::`). **It is read-only: there is no write tool and no mode that adds one.** Every
call is one `GET`.

* `iris_list_alerts(page?, per_page?, status_id?, sort?, source?)`: compact rows (id, title,
  severity, status, source, creation time, linked case ids), never the raw payload. `per_page` is
  1-200 (default 50), `status_id` defaults to 2, `sort` is `asc` (oldest first, default) or `desc`.
* `iris_get_alert(alert_id, include_content?)`: one alert; `alert_source_content` only with
  `include_content`, capped at `content_cap` bytes with a marker.
* `iris_earlier_outcomes(rule?, host?, program?, limit?)`: how earlier alerts like one ended. At least
  one of the first three, compared exactly with what alert-intake wrote on each closed alert
  (`alert_context.hnx_rule`, `hnx_host`, `hnx_process`). The answer counts the matches per outcome,
  splits them by what was the same (`by_match`), and holds up to `limit` alerts (10, at most 25), the
  closest and newest first: id, time, rule, host, program, outcome, `decided_by` and the note cut to
  300 characters. `decided_by` is `the intake`, `an agent` (the note starts with its signature,
  `Claude`) or `unknown`: the product records only the account, so an unsigned closing is never
  called a person's. Owner and history are not requested; a note is free text and is returned as it
  was written. `coverage` says what it did not see:
  the closed alerts in the store and those read (at most 1000, `cut_short` when there are more), how
  many had no outcome, and how many do not say the asked field at all. A page that cannot be read
  makes the call an error, never "nothing found". Alerts that became a case are not in it, and the
  program is a file name only (several, joined by a comma, when the event named several). An earlier
  outcome is a hint, never a ruling.
* `iris_list_cases(limit?)`: the newest cases (id, name, open and close date, state, owner).
* `iris_list_case_iocs`, `iris_list_case_assets`, `iris_list_case_timeline`,
  `iris_list_case_notes(case_id, limit?)` (note ids and titles) and `iris_get_case_note(case_id,
  note_id)` (title and content, capped at `content_cap`).

Every integer is checked (a positive whole number within bounds) and an unknown argument is
refused before any request. The settings (YAML) hold `url` (`https://host[:port]`), `token_file`,
`ca_file?`, `server_name?`, `listen_host`, `listen_port`, `path`, `timeout_s` (20), `max_bytes`
(4 MiB) and `content_cap` (16384); unknown keys are refused. The token is read once at start from
an owner-only file (mode `0600`) and sent only in an `Authorization: Bearer` header, never in a URL,
log, error or result. No redirect is followed, no proxy is used, and TLS is verified (system roots,
or `ca_file` plus `server_name`). An answer that is not `status: success` is an error, never an
empty list. Alert and note text comes from outside the lab: treat it as data.

`--check` makes one alerts read (`per_page` 1) and prints `hnx cases mcp: ok (...)`: exit 0 when it
answers, 100 when it could not be read, 2 for bad settings or a token file that is missing or
readable by others.

## The orchestrator-status server (`hnx orchestration mcp`)

Read-only job-queue status over the orchestration controller's API, on a `read`-scope token: [mcp-orchestration](mcp-orchestration.md).

## The backup-recoverability server (`hnx backups mcp`)

Read-only backup recoverability over the Proxmox VE and Proxmox Backup Server APIs: [mcp-backups](mcp-backups.md).

`hnx repo mcp` (read-only git mirror, per-caller file grants): [mcp-repo](mcp-repo.md).

`hnx library mcp` (one family library, read-only, from a pinned copy, listed tools only): [mcp-library](mcp-library.md).

`hnx ghidra mcp` (read-only static-analysis results of lab-owned files, untrusted content): [mcp-ghidra](mcp-ghidra.md).

## The broker's tool server (`hnx-broker`)

`hnx mcp serve` only reads. The package has two more first-party MCP servers: Code Mode's
search server, `hnx codemode mcp --index DIR --socket PATH` (`hnx-codemode`: `codemode_search`
and `codemode_describe` over the generator's index, read-only; [Code Mode](codemode.md),
[[codemode]]), and the broker's,
`hnx broker mcp --socket PATH` ([broker](broker.md), [[broker]]): stdio as well, built on the same
SDK plumbing (`homelabnext/mcp/server.py`: `new_server`, `hints`, `register`, `tool_error`), but
its tools *act*, through a running broker that authenticates the MCP process by its uid:
`broker_actions`, `broker_call`, `broker_submit`, `broker_status`, `broker_run`, `broker_cancel`,
`broker_pending`, `memory_write`, `finding_write`, `proposal_file`. No tool takes an identity. It
is the catalog record `examples/mcp/hnx-broker.yml` (each tool classed: `read`, `record-write`
or `exec`; `broker_submit` and `broker_run` need approval) with `acts_via: broker`: its acting
tools are broker calls, so it is the one acting server any profile may hold without an exception
(the catalog check ties the record's tools to the ones `mcp_tools.py` registers, and no other
record may claim `acts_via: broker`)
(agents act only through the broker, [ADR-0030](adr/0030-agents-act-only-through-the-broker.md),
[[agent]] G-13). A profile grants it in `grants.mcp`, with `cap:broker` for an `execute` or
`privileged` tier, and the reader rule refuses it to any profile that reads untrusted content. Split such an agent into a reader (with `hnx-catalog`) and an
actor (with `hnx-broker`).
