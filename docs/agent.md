---
summary: Agent profiles under a policy ceiling, schemas, context packs, session access, keyring, memory, broker contracts and the tool-result envelope.
summary_of: outline:sha256:1c7c861403737ac8
---
# Agent profiles, context packs and the broker contracts

Vendor-neutral building blocks for running agents under least privilege. Everything here is
data plus pure functions: no model, network or hardware is involved, and the tests use in-memory
fakes. Contracts live in `schemas/agent/` and `schemas/broker/`; code in `homelabnext/agent/` and
`homelabnext/broker/`; command `hnx agent`.

## Why these exist

- A profile is **compiled**, not hand-assembled, so "this agent can never do more than its
  ceiling" is a property of the compiler rather than a review habit. The ceiling comes from a
  policy file owned separately from the specs, so editing a spec cannot raise it.
- A context pack is a **pure function** of a manifest, its inputs and the assembly clock (`now=`,
  read only to age pre-gate outputs whose gate sets `max_age_s`), so identical inputs at the same
  clock give an identical pack and hash. A job log that records the hash can be replayed and
  audited, at the same `now` (`hnx agent pack --now`): the same inputs assembled later can defer.
- An agent never runs blind: a required pre-gate that is missing, stale or failed **defers** the
  job with a reason instead of letting the agent infer health from raw data. So does one whose
  output does not match `agent/pregate_output`, names another gate, or is older than the gate's
  `max_age_s`.
- The broker is **default deny**, and an approval is bound to the digest of the exact request it
  approved, so a request changed after approval no longer matches.

## Schemas

| Schema | Purpose |
|---|---|
| `agent/profile` | compiled profile: `parts` by logical id, `grants`, `ceiling`, `budgets`, `reads_untrusted`, `include`, `digest`, `provenance` |
| `agent/context_manifest` | persona, skills, tools, pre-gates, memory scopes, tiered sections, character budget, must-cite sources, `screen` |
| `agent/pregate_output` | `ok` / `degraded` / `stale` / `failed`, with per-source ages; a non-ok status needs a reason |
| `agent/report_result` | `pack_id`, cites, unknowns, memory updates, optional structured `output`; `ok` needs at least one cite, `deferred` is how a job reports it did nothing |
| `agent/handoff` | reader -> actor handoff: reader, actor, `output_schema`, the actions the actor may take and how their params bind to the output (G-04) |
| `agent/golden_task` | the `homelabnext.golden` suite format; 1.1 adds the tool-using suites of the Code Mode golden harness (`modes`, `grant`, `max_turns`, a task's `fixtures`, `inject`, `checks`; [codemode](codemode.md#cm-6-golden-suites)); 1.2 adds decision suites (`kind: decision`, a task's `question`, the `probability` scorer; [compute-model](compute-model.md#the-egress-canary)) |
| `agent/prompt_template` | trusted `system`/`instructions`, slots each declaring `trust`; untrusted slots render only fenced |
| `agent/injection_corpus` | versioned injection cases: payload, canary or forbidden tool, fake-model markers |
| `broker/manifest` | the allowlist; `default` is the constant `deny`; `approvers` lists who may approve |
| `broker/handler` | one handler implementation; execute and privileged handlers require approval; always audited |
| `broker/request` | one call; `digest` binds `{action, actor, target, params}`, and `tlp` when present (1.1: the label of the data the params came from) |
| `broker/decision` | `allow` / `deny` / `needs-approval` with a closed reason vocabulary; shadow mode records but does not enforce |
| `broker/approval` | approver identity plus `request_digest` |
| `broker/audit` | one audit record of the broker service: operation, outcome, machine reason, redacted args |

All are versioned 1.0 except `agent/profile` (1.9), `agent/report_result` (1.3),
`agent/context_manifest` (1.6), `agent/golden_task` (1.2), `broker/manifest` (1.15),
`broker/handler` (1.3), `broker/audit` (1.10) and `broker/decision` (1.2); every later minor is
additive, and each schema's `description` says what each minor added. Every version is
frozen under `schemas/_frozen/`, and registered with `tools/schema_check.py`
(each has an example and several negatives). `agent/profile` is the compiler's output;
`platform/agent_profile` stays as the lean runtime view.

Rules JSON Schema cannot express are code, with tests: grants subset of ceiling, digest equals
content, `pack_id` equals the pack hash, must-cite coverage, and that a manifest, its handler
documents and the broker table agree (`check_manifest_handlers`).

The service that runs these contracts - lanes, pinned handlers, the approvals flow, durable state
and `hnx broker` - is described in [broker.md](broker.md) ([[broker]]) and ADR-0017.

## Profile compiler

```python
from homelabnext.agent import CeilingPolicy, PartsLibrary, compile_profile
from homelabnext.ids import MappingResolver

library = PartsLibrary(MappingResolver("parts", {"persona:analyst": "personas/analyst.md", ...}),
                       reader=read_text)          # reader(locator) -> str
profile = compile_profile(spec, library, policy=CeilingPolicy.from_mapping(policy_doc))
```

The spec names a persona, skills, capabilities, a model **role** (never a model id), the MCP
servers it wants, a tier and budgets. The **ceiling** is read from a `CeilingPolicy`:

```yaml
# policy.yml: owned and reviewed by someone other than the spec authors (CODEOWNERS)
ceilings:
  profile:reader: {mcp: [lake], capabilities: [cap:lake-query], tier: read,
                   data_tier: local-only, model_role: mdl:main-reasoner,
                   budgets: {max_input_tokens: 64000, max_output_tokens: 4000,
                             max_runtime_s: 900, max_tool_calls: 40}}
```

`data_tier` and `model_role` on an entry are **attested** by the policy owner: the spec, the
compiled profile and a lean profile must say the same (`CeilingViolation` otherwise), and a
profile may be granted a `local-only` MCP server only when its entry says `data_tier:
local-only`, so a spec cannot declare itself local-only to receive local-only data. Both are
optional; without `data_tier` the profile receives no local-only server.

`tlp_ceiling` on an entry is the profile's TLP ceiling ([ADR-0033](adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)
decision 12), attested the same way (`agent/profile` 1.5, `platform/agent_profile` 1.2): a
canonical label that agrees with the entry's `data_tier` (`local-only` is above `clear`,
`cloud-allowed` is `clear`; a disagreement is a `SpecError` when the policy loads), and without a
`data_tier` beside it, it attests the tier it derives. The compiler writes it into the profile (a
spec may state it only as the same label), the profile is granted no MCP server whose `tlp` is
above it, and a model request the profile sends to a role that leaves the lab is judged at least at
it ([LLM gateway](llm-gateway.md#tlp-labels-on-model-requests)). An entry without one keeps its old
reading, which `CeilingPolicy.tlp_notes()` names: the profile receives what its `data_tier` already
let it receive (`red` for `local-only`, `clear` otherwise) and sends to a model at `clear` only when
`cloud-allowed` (`red` otherwise, which no cloud role takes). A profile or spec that states a
`tlp_ceiling` of its own, with or without a policy, must agree with its own `data_tier`, and is
granted no server above it.

A local-only profile (attested, or declared when the entry attests no tier) is granted no MCP
server that reaches the internet, a vendor's hosted server or one whose `egress` names
`internet`, since its local-only context would leave the lab through that server's tools. The
policy owner makes an exception per profile and server: `internet_mcp: [slack]` on the entry.

A spec may also carry a `ceiling`; with a policy it may only narrow the policy's entry, and a
profile id with no entry is refused. Without a policy the compiler falls back to the spec's own
`ceiling` (and `hnx agent compile` says so): that output is self-consistent but bounded by
nothing the spec author could not change, so do not rely on it for least privilege.

The compiler:

1. resolves every logical id through the library and reports **all** missing ids together
   (`MissingPartError`), never skipping one;
2. refuses a spec whose MCP servers, capabilities or tier exceed the ceiling (`CeilingViolation`,
   listing every excess);
3. refuses a **reader** that holds an acting grant (`ReaderViolation`, see below), even when the
   ceiling allows it;
4. refuses an `include:` rule that would seed knowledge from something the profile is not granted
   (`IncludeViolation`, see "Linked knowledge" below);
5. requires all four budgets to be integers within the ceiling's budget caps (`BudgetError`),
   and writes `budget_mode` (`enforce` unless the spec says `warn`): a field for the runtime that
   meters a run. The session controller always enforces the budgets its profile file holds, and
   `hnx mcp catalog render` says so for a profile whose mode is `warn`;
6. sorts and de-duplicates lists, so source order never changes the result;
7. records `provenance`: each part's id, source and content digest, plus the digest of the
   normalised spec;
8. sets `digest` to the sha256 of the canonical JSON of everything else, and validates the result
   against its own schema.

`verify_profile(profile, policy=..., lock=...)` re-checks a profile you did not just compile:
schema, digest, and grants and budgets **against the policy's ceiling** (the ceiling stored in
the profile may not be wider). The digest only proves the content was not changed *without
recomputing it*; anyone can recompute a sha256. To pin the reviewed profile, commit a lock file
next to the policy, `{profiles: {<profile id>: <digest>}}`, and pass it as `lock`: a profile whose
digest is not the pinned one is refused. Without `policy`, `verify_profile` checks the profile
against its own stored ceiling, which proves internal consistency only.

The consumers that act on a profile (`start_session` and `access_block`, `MemoryStore`,
`select_knowledge`, `build_keyring`) take only a `VerifiedProfile`, never a dict: one made by
`verified_profile(profile, policy=, lock=)` or `load_verified_profile(path, policy, lock)`, which
run `verify_profile` with both and raise `UnverifiedProfile` on any problem. It cannot be
constructed directly, it is read-only (every value read from it is a copy), and a dict, digested
or not, is refused with `UnverifiedProfile`: whoever can edit a profile can recompute its digest,
but not the lock.

Raising a ceiling is a reviewed change to the policy file, never a compiler option.

### Readers cannot act (G-03)

A profile that reads raw or untrusted content (feed items, alerts, mail, web pages: anything an
outsider can write) can be steered by it, so it may hold **no** grant that turns a persuaded model
into an action. Work that needs both is two profiles: a reader that reports, and an actor with
`reads_untrusted: false` that receives the reader's validated structured output and acts only
through allowlisted broker actions (G-04).

- **Declared, fail closed.** `reads_untrusted` is a field of the spec and of the compiled profile
  (the compiler always writes it). Nothing else in the model says what a profile reads:
  `data_tier` is where data may *go*, `memory_scopes` name stores, and the context manifest, whose
  `source: input` sections are the untrusted ones, is bound to a persona rather than a profile. So
  it is declared, and an absent value means `true`: an actor has to say `false`. A ceiling-policy
  entry with `reads_untrusted: true` makes the profile a reader whatever its spec says, so the
  policy owner can pin it.
- **Classified by data.** `homelabnext/agent/tool_classes.yml` maps every capability (`cap:` id)
  and broker tier, and the [MCP catalog](mcp-catalog.md) ([[mcp-catalog]]) every MCP server (the
  union of its tools' classes: `ToolClasses.load` derives the table's `mcp` section), to capability
  classes (<!-- hnx:gen:fact:tool-classes -->`read`, `record-write`, `exec`, `file-write`, `egress`, `send`, `credential`, `codemode`<!-- /hnx:gen -->) and lists the classes a reader may not hold
  (`reader_forbidden`: <!-- hnx:gen:fact:reader-forbidden -->`exec`, `file-write`, `egress`, `send`, `credential`, `codemode`<!-- /hnx:gen -->) and those only the broker may hold
  (`broker_only`: <!-- hnx:gen:fact:broker-only -->`exec`, `file-write`, `send`, `credential`<!-- /hnx:gen -->); the table below is generated from it. A grant with
  several classes counts as its worst. A grant the
  table does not know is refused for a reader (unknown is never assumed harmless); adding an MCP
  server means adding a reviewed catalog record (the repository's own read-only server,
  `hnx-catalog`, is `read`: [MCP server](mcp.md), [[mcp]]). `--classes FILE` substitutes another
  table, whose `mcp` section is still derived from the catalog: a table with an `mcp:` section of
  its own is refused (it would class servers by hand and skip the catalog's status and data-tier
  rules), and so is one whose `reader_forbidden` or `broker_only` leaves out a class the packaged
  table lists, or that classes one of the packaged table's capabilities or tiers without a
  `reader_forbidden` or `broker_only` class the packaged table gives it (`cap:dns: [read]`): a
  table may forbid more, never less. Other classes may differ (`cap:records: [read]` for a
  packaged `record-write` loads), which changes a grant's level in the access block but not what
  the reader and broker rules allow.
- **Grants name catalog ids.** For every profile and manifest, reader or not, the compiler
  (`CatalogViolation`), `verify_profile` and `hnx agent lint` refuse an MCP server the catalog
  does not hold, one whose status is not `active` or `deprecated` (an allowlist), one without a
  known data tier, and a `local-only` server granted to a profile whose `data_tier` is not
  `local-only` (`grant_problems`); a `deprecated` grant is a note naming its `replaced_by`
  (`grant_notes`). A catalog with a record that fails its schema, an id that is not its file
  name or a duplicate id is refused outright: no grant is judged against it.
- **Enforced three times.** `compile_profile` raises `ReaderViolation` naming every offending grant
  and its class, after the ceiling check and whatever the ceiling allows; `verify_profile` (and
  `hnx agent verify`) refuses a compiled profile edited into that state, digest recomputed or not;
  `hnx agent lint` (`make agent-lint`, part of `make check` and CI) applies the rule to every agent
  profile in the repository (specs, compiled `agent/profile`, the lean `platform/agent_profile`)
  and to every context manifest, where it *is* derivable: a manifest with an input section feeds
  untrusted content, so its `tools` obey the same rule. The lint fails when it finds no profile.
  With `--policy` (as the G-03 and G-13 observables run it) the lint applies the policy's reader
  pin and, for every profile the policy has an entry for, its attestations (`data_tier`,
  `model_role`, `tlp_ceiling`, local-only and internet servers): `profile_problems` is the one
  copy of those rules, shared by the lint, `verify_profile` and the client render.

The capability classes (generated from `homelabnext/agent/tool_classes.yml` by `hnx docs facts
generate`):

<!-- hnx:gen:fact:tool-class-table -->
| class | what it is | a reader may hold it | only through the broker |
|---|---|---|---|
| `read` | queries or fetches from a platform service; no effect outside the agent's own output | yes | no |
| `record-write` | writes structured records through a platform API that validates them (proposals, annotations, case notes, events) | yes | no |
| `exec` | runs commands, workflows, containers or broker actions with side effects (shell) | no | yes |
| `file-write` | creates or changes files, objects or repositories | no | yes |
| `egress` | sends data to a destination outside the platform (web fetch, search, browser, tunnels); a message that changes something elsewhere is send | no | no |
| `send` | sends a message or a request that changes something elsewhere (mail, chat, a notification, an HTTP request); an effect, so it goes through the broker (its notify actions) | no | yes |
| `credential` | reads or issues credentials (secret stores, identity providers) | no | yes |
| `codemode` | searches and describes the broker actions a profile may compose into a Code Mode program (ADR-0031); no effect of its own, since running a program is the broker action codemode.execute (exec, through the broker's front) | no | no |
<!-- /hnx:gen -->

### Actors act only on validated structured input (G-04)

`homelabnext.agent.handoff` is the seam between the two. A **handoff** (`schemas/agent/handoff`,
example `schemas/agent/examples/handoff.phish-block.json`) names the reader, the actor, the JSON
Schema the reader's `report_result.output` must satisfy, and the broker actions the actor may
take, each with params that are literals or `$output.<path>` references (`$$` escapes a `$`).

- **Structured input only.** `accept(handoff, report, pack=, pack_hash=, reader_profile=,
  actor_profile=, manifest=)` is the only
  way to get an `Accepted` output. Raw text is refused unparsed (even text that *is* a valid
  report); the report must pass `validate_report` against the pack it ran on, come from the
  declared reader, not be deferred, and carry an `output` that validates against
  `output_schema`. Anything else raises `HandoffRefused` with every reason.
- **The output keeps its label** (ADR-0033 decisions 4 and 6). The reader's output carries the
  strictest of what the reader may hold (`readers.held_label`: its receive ceiling, its declared
  `tlp_ceiling` else what its `data_tier` lets it receive, `red` when it states neither, since its
  context may hold MCP tool output as well as the pack), the pack's label and every TLP marker in
  the output. `accept` refuses an output above the actor's receive ceiling (`readers.actor_ceiling`,
  read so that a bad value grants the least: the lower of what the actor's `data_tier` lets it
  receive and its declared `tlp_ceiling`, `clear` when that is not a canonical label), refuses a
  reader or actor whose `tlp_ceiling` is not a canonical label agreeing with its `data_tier`
  (`readers.tlp_ceiling_problems`, which `declaration_problems` also runs on both), and refuses
  profiles whose ids are not the handoff's. A marker in the output can only raise its label:
  untrusted input that steers the reader into writing `TLP:RED` in an output field (a constrained
  enum or format field included) can stop a handoff to a lower-ceiling actor, never lower the
  label. The `Accepted`
  carries the label (`label`), and `build_request` puts it on the broker request as `tlp`
  (`broker/request` 1.1), which the request digest binds, so an approval does not survive a
  lowered label. There is no release transform (decision 7) at this seam: a handoff that would
  lower a label is refused, never relabelled.
- **Free text never becomes a parameter.** The actor does not choose params: `build_request`
  computes them from the declaration and the accepted output. A reference may name only a
  *constrained* field (`is_constrained`: `enum`/`const`, number, boolean, a checked `format` -
  `date`, `ipv4`, `ipv6`, `uuid` - or a closed `pattern`, judged on the tree Python's `re` parses it to: anchored at both ends, no top-level `|`, no `(?#` comment,
  and every character it can match - as a literal, an alternative or a class member - an ASCII
  letter, digit or one of `-_.:/@+=,~%` (so no `.`, negated class, `\w`, `\d` or `\s`, which
  Python matches against Unicode, and no whitespace), no inline flag such as `(?i)`, no match
  that can start with `-` (an argv-fed handler would read it as an option; the handler's own
  `params_schema` stays the real bound on a value), and a length bound (`maxLength`, or every repeat in the
  parsed pattern bounded by at most 4096); arrays only through `items` and closed objects only through `properties`, so a
  schema with `prefixItems`, `patternProperties`, `$ref` or a combinator counts as free text). `summary`, `unknowns`, cites, memory updates and
  any unconstrained string are free text; a declaration that binds one is refused. Bound strings
  are also refused if they hold a control character (`$` matches before a final newline). This is
  the workflows validator's `risky-params` rule, applied to every action, since everything an actor
  gets here came from a reader of untrusted content.
- **Actions pass the allowlist.** `act(accepted, action, broker_manifest, request_id=, now=,
  approval=)` refuses an action the handoff does not declare, and sends a declared one through
  `homelabnext.broker.decide`: an action the manifest does not list is `deny`/`default-deny`, a
  risky one still needs its bound approval.
- **Checked offline.** `declaration_problems(doc, reader_profile=, actor_profile=,
  broker_manifest=)`: schema, closed `output_schema`, every reference constrained, the reader
  passes the G-03 rule, the actor has `reads_untrusted: false`, the actor's receive ceiling is at
  or above what the reader holds (a `red`-ceiling reader cannot hand off to a `clear` actor), every
  action is in the broker manifest and granted to the actor at its tier. Tests:
  `tests/agent/test_agent_handoff.py`.

### Actors act only through the broker (G-13)

Every agent action goes through the broker ([ADR-0030](adr/0030-agents-act-only-through-the-broker.md)),
where it is allowlisted, approved against the
request digest and audited. The reader rule above keeps acting grants from readers; this rule,
`actors-act-via-broker` (`homelabnext.agent.readers.broker_problems`), applies to **every**
profile, reader or not, and to every context manifest's tools. `tool_classes.yml` lists the
acting classes, `broker_only: [exec, file-write, send, credential]` (`send`: chat, mail, a
notification, an HTTP request; reading the web stays `egress`); a profile may hold a grant in
one of them only through the broker:

- **MCP servers.** A granted server with an acting tool is refused unless it is the broker's own
  front: its record says `acts_via: broker` and is structurally that front, fixed in code (id
  `hnx-broker`, first-party `homelabnext/broker/mcp_tools.py`, exactly the tools that module
  registers, [[mcp]]), with the reviews its status needs for its current content. No other
  record can claim `broker`. The one exception is a **direct** server: its record says `acts_via:
  direct` with a `direct_reason` and carries a current human `approve` review, and the ceiling
  policy's entry for the profile lists it in `direct_mcp` (the policy owner's exception per
  profile and server, like `internet_mcp`; a spec's own ceiling cannot make it, and without a
  policy no direct server passes). A review line is text an author can write: the real control is
  a human's review of the pull request that adds the record and the `direct_mcp` line (CODEOWNERS
  on the catalog, the ceiling policies and the class table), which `main`'s ruleset does not yet
  require, so today that control is advisory
  ([modules](modules/contributes.md#trust-tiers-what-selecting-a-module-grants)). The shipped catalog's direct
  servers (`ssh`, `shell`, `ansible`, `kubernetes`, `vault`, `filesystem`, `git`, `github`,
  `gitlab`, `slack`, `email`, `smtp`, `ntfy`, `http`) are unreviewed drafts that no profile can
  hold.
- **Capabilities.** Judged failing closed: a capability the table does not class is refused, and
  the table classes every capability the registry, the conformance contracts, `capabilities.yml`
  and the module slots name. No acting capability but `cap:broker`: `cap:hypervisor`,
  `cap:secrets`, `cap:idp`, `cap:orchestration`, `cap:object-store`, `cap:notify` and the
  registry's acting aliases (`cap:automation`, `cap:agent-runtime`, `cap:records-db`, `cap:dns`,
  `cap:edge-proxy`, `cap:dataflow`, `cap:backup`...) are refused outright.
- **Tiers.** `execute` and `privileged` need `cap:broker`.

`compile_profile` raises `BrokerViolation` (after the catalog check, whatever the ceiling allows);
`verify_profile` judges a compiled profile with the policy's `direct_mcp`; `hnx agent lint` runs
both rules and the pairing rule below (`--rule
readers-cannot-act|actors-act-via-broker|manifests-fit-their-profiles` runs one and prints its own
count, `--policy` supplies `direct_mcp` and notes an entry that excepts nothing, one walk of the
tree serving all three); `hnx mcp catalog check`, the client render and the module rules ([[modules]]:
a module contributes no acting record and gives its own agent no acting grant) refuse the same.
Checklist G-13 runs the lint with `--rule actors-act-via-broker` and the ceiling policy,
G-03 with `--rule readers-cannot-act`, and G-04's observable runs the broker rule before its tests.

So an actor that must change something holds `hnx-broker` and `cap:broker` and asks for a named
broker action (`broker_call`, `broker_submit`); its `tier` bounds which actions the manifest
grants it. An overlay that granted a direct acting server fails lint, `verify`, compile and render
after the upgrade until the grant becomes a broker action or a reviewed exception.

## Context-pack assembler

```python
from homelabnext.agent import assemble_pack

pack, pack_hash = assemble_pack(manifest, {"sections": {...}, "pregates": {...}})
```

- **Order**: tier (`stable`, `session`, `volatile`), then section name. The stable prefix is
  identical across runs; `stable_prefix_digest` exposes it for caching.
- **Pure**: no I/O, arguments untouched, and the only clock is `now=` (default: the current UTC
  time), read only for gates with `max_age_s`. The hash is the digest of the pack, so any
  changed byte of any input changes it; dict, list and process (`PYTHONHASHSEED`) ordering do not.
- **No silent truncation**: a section over its `max_chars` is cut and listed; when the pack
  exceeds `budget_chars`, optional volatile then session sections are dropped and required ones
  trimmed, each cut recorded in `truncations` with its tier, and `budget.tiers_cut` says how deep
  the cut went. Stable content is never cut: if it alone does not fit, the pack is `deferred`.
- **Deferral**: a missing required section, or a required pre-gate that is missing, `stale` or
  `failed`, makes `status: deferred` with `deferred_reasons`. Pre-gate outputs are included in the
  pack as volatile sections so the agent sees the verdict itself.
- **Pre-gate checks**: before an output is used it must match `agent/pregate_output` (so a status
  outside `ok`/`degraded`/`stale`/`failed` fails), its `gate` must be the id it is filed under,
  and when the manifest gives the gate a `max_age_s`, its `observed_at` must be no older than that
  and no more than 300 s in the future. The clock is `assemble_pack(..., now=)`, a callable
  returning an aware datetime (default: the current UTC time; anything else raises `SpecError`);
  `start_session(..., now=)` passes it through, and `hnx agent pack --now <RFC 3339 time>` sets
  it (default: the real clock, so a stale pre-gate file exits 3). An output that fails a check is
  not rendered: a required gate's defers the pack with the reason, an optional gate's is listed in
  `omitted`.
- **Screening (A-03)**: before fencing, every `source: input` section is passed through the
  screener (`homelabnext/agent/screen.py`), which replaces secrets and PII with typed labels,
  `[REDACTED:<type>:<n>]`, stable across the pack (the same address is the same label in every
  section, compared normalised; numbers follow first appearance in pack order). Types: private
  keys, JWTs, vendor tokens (AWS, GitHub, GitLab, Slack, Google, npm, Hugging Face, Stripe-style,
  `sk-` keys, `Authorization:` credentials of any scheme: Bearer, Basic, Digest, Token, ...),
  keyed secrets (`password=`, `DB_PASS=`, `"token":`, a quoted value with spaces, `--password x`
  also quoted, "the password is x", `Cookie:`/`Set-Cookie:` values, `user:pass@` in URLs, the user
  possibly empty, and a URL's `?key=`/`?sig=`/`?signature=`), deny-list terms, Luhn-checked card numbers with an issuer
  prefix, e-mail addresses, national-id shapes (SSN, NINO, keyed passport/tax ids), IP addresses
  and phone numbers (an IPv4-mapped IPv6 address is one address). Matching runs on the text and
  again on a view without format characters (zero-width space, BOM) and with Unicode digits
  folded (NFKC); the redaction is the union of both, so neither a hidden character nor folding
  hides a value. Word boundaries are ASCII (`\w`, `\d` and `\b` in each rule mean
  `[A-Za-z0-9_]`, `[0-9]` and an ASCII boundary; whitespace stays Unicode), so a value glued to a
  CJK, Thai or Cyrillic letter (`用户alice@example.com已登录`) is found. The cost is the same rate of
  false positives that spaced text already has: a dotted quad glued to such letters
  (`バージョン192.0.2.4`) is redacted as an address, as `192.0.2.4` without a version context would <!-- no-raw-endpoint: allow RFC 5737 documentation address in an example -->
  be. A value overlapped by a higher-priority span keeps its own label for the parts the other span does not cover, so no part of it is left in clear (`password=4111 1111 1111 1111` gives a secret and a card label; the cost is over-redaction, such as the host of an e-mail address whose local part is a token). A label already in the text is never redacted again, so screening screened text changes nothing, and a value split by another span is counted once. When two overlapping spans of one type are merged, the plain text's value labels them, so
  one value keeps one label. Every rule is linear in the length of the text, whatever the
  length of a key.
  Documentation values (`example.org`, the RFC 5737 ranges, 555 numbers) **are**
  redacted: the screener cannot tell a fixture from real data. Version numbers, dates, UUIDs,
  hashes and commit ids in prose, CVE and ATT&CK ids are not. A dotted quad counts as a version
  only right after `v`, `ver`, `version` or `OID` as whole words; after `@` (`root@`, `git@`,
  URL userinfo), a comparison operator (`==`, `!=`, `>=`) or a word such as `server` it is an
  address (the leak scanner's wider version context is not used here). Private, loopback, link-local and
  CGNAT addresses are redacted unless the manifest sets `screen: {redact_private_ips: false}`.
  Screening is on by default; `screen: {redact: false, reason: ...}` opts out, and the reason is
  required. The pack's `screen` block records the settings, the screened sections and counts per
  type, never a value. A caller's deny-list (`assemble_pack(..., denylist=lines)`,
  `hnx agent pack --denylist FILE`, the leak scanner's format) is applied even when the manifest
  opts out. Static sections and pre-gate verdicts are platform-authored and are not screened. The
  credential and e-mail shapes are shared with `tools/leak_scan.py` (`homelabnext/shapes.py`);
  the leak scanner's exemptions for placeholders are not. The evaluation set
  (`tests/agent/fixtures/screen_eval.yml`, 120+ synthetic cases including hard negatives) must
  leak 0 values into the rendered pack and keep redaction precision >= 0.95.
- Section text is fenced with the manifest's delimiter and tier so untrusted input stays
  distinguishable from instructions. Stable sections (manifest text) open with
  `<delim> <name> [stable] <delim>`; a `source: input` section may not be `tier: stable`
  (`assemble_pack`, `start_session`'s `session_problems` and `hnx agent lint`'s `readers` rule
  all refuse it, and the `sessions` rule again for each profile the manifest names), since a
  stable section is neither nonce-fenced nor escaped. Session and volatile sections are input, so
  their fences carry a per-pack nonce derived from the digest of that content
  (`<delim> <name> [<tier>] <nonce> <delim>` ... `<delim> end <name> <nonce> <delim>`), and any line
  of their text that starts with the delimiter is prefixed `[escaped] `. A line is what any line
  boundary ends (CR, VT, FF, NEL, U+2028 and U+2029 as well as LF), and the test reads the line
  as a reader sees it: NFKD-folded (a full-width delimiter reads as the ASCII one, and a
  precomposed accented letter as its base letter), with format and control characters, combining marks and
  blank fillers (U+3164, U+FFA0, U+115F, U+1160, U+2800) dropped wherever they are and leading
  whitespace skipped. The delimiters are folded the same way, trailing whitespace dropped, before
  they are compared, so a full-width, space-led, zero-width-laced or accented (precomposed or
  decomposed) custom delimiter is matched by its plain-looking forgery too. A delimiter holding a
  line break, or that reads as fewer than 4 visible characters, cannot fence input and is refused
  wherever the others are (`assemble_pack`, `session_problems`, the `readers` lint rule) and by
  the prompt-template lint. The template lint and the injection eval's fake model read lines the
  same way. Input therefore cannot
  open a section of its own, least of all a stable one. This is a structural guarantee about the
  text, not about the model: a model can still be persuaded by data it reads, so the broker, not
  the pack, is what limits what an agent can do.

`validate_report(report, pack, pack_hash, manifest)` checks a `report_result` against the pack it
ran on: schema, `pack_id`, deferred-only-when-deferred, cites name real pack sources, and the
manifest's `must_cite` sources are cited by an `ok` report.

## Session start: the access block (M-14)

`start_session(manifest, inputs, profile, registry, runs_on=None, broker=None)` is how a session
gets its pack: it renders the profile's **access block** and adds it as a required `stable`
section named `access`, then calls `assemble_pack`. The block is derived from the profile, a
`VerifiedProfile` (verified against the policy and the lock; a dict is refused), and the
registry, for the host the agent runs on (default: the one registry host whose `role` is
`agent-runtime`; none or several is refused, so name it with `--runs-on`. `agent-runtime` is the
runner slot and no service row carries it, ADR-0039 decision 7):

- who it is, where it runs (host and zone), model role, data tier, whether it reads untrusted
  content, broker tier, its own memory scopes and budgets;
- **may**: every granted capability and MCP server with its level (the worst of its classes in
  `tool_classes.yml`: read, write, execute, privileged; `unclassified` if the table does not know
  it) and the registry alias it goes through, plus the broker actions granted to it;
- **may not**: every other registry capability, MCP server and broker action, explicitly;
- the registry aliases reachable from its zone, and the profile and registry digests.

It also adds the project's **terms** as a second required `stable` section named `terms`: the
vocabulary and authorized scope of [Terms and scope](terms.md) ([[terms]]) -- auditing, the
`audit` review, auditing tools, internal assessments, the operator's own lab as the only scope,
and threat vocabulary kept for external threats. Its single source is the packaged
`homelabnext/agent/terms.md` (`docs/terms.md` is generated from it, `hnx agent terms --check` in
`make check`), so every session pack carries the same text and the pack digest pins it.

`access` and `terms` are reserved section names: a manifest that defines either is refused, so a
manifest cannot replace or remove what the agent is told. The manifest's persona must be the profile's,
and `session_problems(manifest, profile)` must find nothing: a profile with
`reads_untrusted: false` (an actor) is never given a `source: input` section (it receives a
reader's validated output through a handoff, G-04), every manifest `tools` entry is an MCP server
the profile is granted, and every manifest `memory_scopes` entry is one of the profile's; a
manifest that names its `profiles` (context manifest 1.2) feeds no other profile. `hnx agent lint`
runs the same `session_problems` (rule `manifests-fit-their-profiles`) for every manifest against
every linted profile of each id its `profiles` names, so a mismatched pair is found before a
session starts; a named profile no linted file has is a problem, and a manifest that names none is
a note. Stable content is never cut, so a block that does not fit `budget_chars` defers the pack. On the command line,
`hnx agent pack MANIFEST --inputs F --profile P --policy POLICY --lock LOCK --registry R
[--runs-on HOST] [--broker M]` (the profile is verified against the policy and the lock first).

## The pack of a run

ADR-0068: the controller has this command build a run's pack for a profile with
`prompt_context.run_pack` (see [orchestration controller](orchestration-controller.md), "A job's
prompt"). By hand, an operator can build the pack a run of a profile would be given, and read it:

```
hnx agent run pack REQUEST.json --profile COMPILED.json ... --policy P --lock L --registry R \
    --state memory.json --deny memory-deny.json --index-dir DIR --records RUNS [--runs-on HOST] [--broker M]
hnx agent run show RUN_ID --records RUNS [--prompt | --pack]
```

`REQUEST.json` (`agent/run_pack_request`) names the run, the agent (`profile:<agent_key>`), the
lane, the trace, the toolsets and MCP servers the run would be given, and `dispatch`, the run's
own text with its digest. The pack holds `access` and `terms`, that text as one `dispatch` section
(fenced and escaped, not screened; without parts, below, nothing in it can be cited), `report-form` (how to hand a report
back, with a random mark of this dispatch) and, for a profile with an index file, `memory-index`
with its rows in the memory block. Linked knowledge (`include:`) is not in it. With `purpose:
consolidate` it is the memory pass's pack instead, with no grants. The finished job rows come in
the request (`runs`), and the command needs `--agents` (the config that names the activity store)
and `--sources FILE` (below).

**The text in parts** (request 1.1, `dispatch.parts`; ADR-0068 step 7). The text may be cut into
named parts, each a section of its own, in this order, an empty one left out: `dispatch-1-task`,
`dispatch-2-registers` (the matched lessons and runbooks), `dispatch-3-facts`, `dispatch-4-state`,
`dispatch-5-live` and `dispatch-6-rules`. `text` stays the whole text, the parts joined by a blank
line; `bytes` is each part's length in it. The register part may list `items`: a record's uid and
the digest of its file. The command checks the order, the lengths, that each uid stands in the part
and that no uid or digest is listed twice (`mismatch` otherwise).

- A section of source `dispatch` may declare items (context manifest 1.6). They are in the pack's
  `provenance.inputs`, so a report may name a record's uid or digest in `memory_updates[].sources`,
  and a memory update resting on it is retired when the record is retracted. A cite may name any
  section, the six included. A state block or a fact is no item and cannot be a source.
- The item's digest is the `sha256` of the record file as the controller read it, the same as the
  library's `file_digest`. It covers the record file, not its `<uid>.events/` folder.
- `hnx agent memory retract <uid>` leaves the whole register part out of later packs while the
  controller still matches the record, and the result's `left_out` names it (`retracted`). The run
  goes on. Withdrawing the record in the register is not a retraction: the controller stops
  matching it at its next start.
- The parts keep the source `dispatch`, so they are not screened, and an agent that
  `reads_untrusted: false` (which may be given no `input` section) is given them as before.

`RUNS/<run_id>/` gets `pack.json`, `prompt` and then `result.json` (`agent/run_pack_result`), in
that order, mode `0640` in a `0750` folder with the group of `RUNS`. A pack that cannot be built
leaves only a `result.json` with `status: failed` and a class (`deferred`, `profile`,
`deny-file`, `grants`, `over-bound`, `mismatch`) and exits 3; so a folder holds a whole pack when
its result says `ready`. An ordinary run's result also carries `dispatch_sha256`, the digest of
the request it answers. `left_out` names what a pack does not hold: an index file that may not be
shown (`missing`, `refused`, `over-cap`, `retracted`; it is trusted as the controller trusts it:
owned by root or the caller up to `/`, writable by no group or other, no link, a label within the
profile's ceiling), and for a pass the runs, records and memory entries it could not take, with a
count. `show` exits 0 for a whole pack, 3 for a failed result and 1 when there is no whole record;
on a terminal it writes control characters as `\xNN`.

Every named input must be there: a missing or unreadable state or deny file is `deny-file` (so both
must exist, empty ones included, before the first pack), a profile, policy or lock is `profile`,
and any other one ends the call without a result. Of the `--profile` files only the run's own has
to be readable. A new site has neither file: make both once, as root, in directories that exist
(the state's belongs to the user that writes memory, the deny file's to root), with `--deny` naming
the operators file's `deny_file`. The state file then belongs to its directory's owner. Run by root
it makes nothing when another user could change the deny file, its lock or a directory above them:

```sh
hnx agent memory init --state memory.json --deny memory-deny.json
```

A site that already has memory writes but never had a retraction has a state file without a deny
stamp: the command adds the empty deny file and its stamp and leaves the rest of the state. It
writes nothing when both are there and the stamp fits. It refuses a stamped state without its
deny file (restore that from a backup: it is never made again), a deny file without a state file,
and a stamp that does not fit. A new call for a run first removes its old
`result.json`; a second call for the same run at the same time fails at once. The deny file must be one the caller cannot write
(see "Agent memory"), so run the command as the user that reads memory, not as the one who owns
the deny file. The records hold `red` text: keep them on the host.

## The report of a run

[ADR-0068](adr/README.md) step 4. When a run has ended, its report is checked and applied against
the pack stored for it:

```sh
hnx agent run report RUN_ID --request report-request.json --answer answer [--report-file report.json] \
    --profile COMPILED.json ... --policy P --lock L --state memory.json --deny memory-deny.json \
    --index-dir DIR --records RUNS [--keep-days 30]
```

The request (`run_report_request`) says the run's final state and finish time and, for a run that
had a pack, the job row's `pack_id` and `prompt_sha256`; `answer_cut` and `answer_bytes` say the
answer file holds only the end of a longer answer. Only a `done` run writes memory. The
report is `--report-file` when that file is there; otherwise the answer's one block between
`<<<report MARK>>>` and `<<<end report MARK>>>`, with the mark of that run's pack. It holds one
JSON object of at most 256 KiB. `pack_id`, `profile` and the empty lists are added when absent;
nothing else is repaired. The stored pack must have the request's digests and run id, and the
profile must still verify with the digest the pack names. Then the store's own checks run, and it
refuses a second batch from one run's pack (`duplicate`). A call that finds the store's record of
an applied batch answers `applied`, even when the profile was recompiled since, and writes the
missing `report.json` when the report handed in is the one applied. A report with a number that is
not finite or a key twice is `unreadable`; a gone or changed `pack.json` is `mismatch`.

`outcome.json` (`run_report_outcome`) is written once: `applied`, `none`, `refused` with a class,
or `not-applied` (`run-state`, `no-pack`), with counts only; `report.json` is stored for an applied
report alone. Memory is written first and the outcome last, so a call that was killed can be made
again. Exit 0: the run has an outcome. Exit 2: not a request. Exit 1: nothing was decided (a named
input missing, a deny file or lock that could not be had, a clock behind the log); call again.

Run folders whose newest file is older than `--keep-days` (30) are removed, oldest first, at
most 20 a call, whatever their state: no record is kept longer. `run pack` and `run report` do it
after their own work, and it has a command of its own, to be started daily:

```sh
hnx agent run retire --records RUNS [--keep-days 30]
```

It prints how many it removed, how many of them had no outcome and how many are left over. A folder
that cannot be removed is named, does not count towards the 20 and is tried again (`retire` then
exits 1). Age is read from the clock, so a clock that jumps forward can remove a running run's
folder.

`hnx agent memory purge ... --records RUNS` also removes the owner's run folders that hold the value
or show one of its revisions. It exits 3 when there are folders it could not look into, and names
each by full path. **They may hold the withdrawn value: remove them by hand.** A second purge does
not find it there, even after their permissions are repaired. `hnx agent memory consolidate
--dry-run` waits at a finished run without an outcome for at most one hour, then counts it
(`no-outcome`). The controller makes these calls and the ones a stopped controller missed
([the run queue](orchestration-controller.md)).

## Linked knowledge: `include:` rules

A profile can carry the knowledge its task needs, not just pointers to it: the record or page
text goes into the pack (a lab measured a 1.6% follow rate for pointers). A spec lists rules
(`homelabnext/agent/include.py`); a spec without `include` compiles exactly as before, and its
profile has no `include` key.

```yaml
include:
  - from: capabilities          # capabilities | mcp | services | task
    only: [cap:lake-query]      # optional (capabilities, mcp): a subset of the grants
    kinds: [runbook, lesson, check, schema, doc]   # also adr, inv
    depth: 1                    # hops from the seeds, 1..3 (default 1)
    budget: 12                  # max nodes this rule includes, 1..50 (default 12)
    max_chars: 4000             # per node, the pack's section cap (default 4000)
    require_reviews: [agent_check, audit]           # optional
    detail: full                # full (default) | summary | outline (ADR-0032)
```

- **Seeds are grants.** `capabilities` seeds from the granted `cap:` ids, `mcp` from the granted
  MCP servers, `services` from the registry services providing a granted capability, `task` from
  `seeds_for(graph, paths, text)` over the task's paths and text. The compiler refuses (`IncludeViolation`,
  every problem listed) an `only` entry that is not granted and a rule seeding from a grant set
  the profile does not hold; `verify_profile` and the pack build re-check the rules, so a profile
  edited afterwards, digest recomputed or not, gains nothing. Rules are normalised (sorted,
  defaults written) and covered by the profile digest. **Include adds knowledge, never a grant**:
  grants, tools, the access block and the reader rule are untouched.
- **Grant filtering.** `homelabnext/agent/knowledge.py` runs the rules over a fresh graph
  (`homelabnext.graph`). Capabilities, services, MCP servers and broker actions are the
  access-bearing nodes; the profile holds its granted capabilities and MCP servers and the
  services providing a granted capability (never a broker action). A node's *subjects* are the
  access-bearing nodes it links to directly, seen through nodes that only name one (a system tag,
  a product, an adapter, a compose service), transitively: a tag naming a product reaches the
  services that run it and the capabilities its adapters and compose services implement. A proxy
  that reaches nothing access-bearing is itself an ungranted subject (fail closed); a system tag
  that resolves to nothing is a free-form topic and adds none. A node is eligible only if it has a subject and
  **every** subject is granted: a page about a granted and an ungranted capability is excluded,
  one hop away or not. The search runs on the graph minus ungranted access-bearing nodes, but
  subjects are read on the full graph. System tags are transparent for `depth`: a lesson tagged
  `backup` is one hop from `cap:backup`. An ungranted capability, service or MCP server named in
  the task is dropped as a seed.
- **Also excluded, never silently**: inactive records (retired, superseded, incorporated), records
  missing a tier `require_reviews` asks for (it applies to lessons, runbooks and criteria, the
  reviewed records; other kinds are reviewed in git), nodes over the rule's `budget` (lowest rank
  first), unreadable content and paths outside the checkout. Another rule may still include a
  node one rule excluded.
- **Into the pack.** Each included node is an optional volatile section `knowledge-<rank>-<id>`:
  a header with id, kind, title, path, current review tiers, rank and content digest, then the
  content itself (a file only that node defines, else the node's own graph record, e.g. a
  conformance check). It is repository content, not input, so it is not screened; it is fenced and
  escaped like every volatile section. Order is `related` rank (distance, edge weight, id). Over
  `budget_chars`, knowledge is dropped first, lowest rank first, before any other section, and
  each drop is in `truncations`. The `knowledge-` prefix is reserved for manifests.
- **Detail (levels).** A rule's `detail` says how much of each included node the pack carries.
  `full` (the default) is the whole content, exactly as above, and is never written to the
  normalised rule, so a profile that does not use `detail` keeps its digest and its packs stay
  byte-identical. `summary` carries level 0 only: the header, then `summary: <text>` (the authored
  front-matter `summary:`, else the first paragraph, else for a node built from attributes the
  derived line, the same text the MCP `context_for` serves; `summary_source` is `authored`,
  `generated` for a page whose generator marked it `summary_generated: true`, `first-paragraph`,
  `synthesized` or `none`). The file is read as the context store reads it (undecodable bytes
  replaced; a file over its size cap is the node's attributes), so slugs and digests match what
  MCP serves. `outline` adds the heading outline,
  one line per heading with its level, title, `slug=`, `path=` and `chars=`, so the agent can open
  one section with the MCP `section` tool, and an `outline_digest:` line holding the bare digest
  that tool takes (the header's `content digest:` keeps its `sha256:` prefix); a node that is not
  Markdown, or is built from attributes, says it has no headings. An outline longer than the
  rule's `max_chars` stops at the last whole heading that fits and says how many it left out. A
  node with no summary at all keeps its title line, reads `(no summary)` and records
  `summary_source: none`: it never falls back to the full text. A node several rules include is
  carried at the richest detail any of them asks, with the `max_chars` of the rules at that detail only. Grant filtering, exclusions, ranking and `budget`
  do not depend on `detail`, and `max_chars` caps what is emitted, so a summary fits where the
  full text would be cut.
- **Auditable.** The pack's `knowledge` block records the profile and graph digests, the
  normalised rules, each rule's seeds, every included id with its rank, path, review tiers and
  content digest, and every exclusion with its rule and reason. Same profile, same checkout and
  same task give a byte-identical pack. A pack built without a selection has no `knowledge` key.
  Whatever the detail, `digest` is the digest of the FULL content the pack read, so a run still
  says exactly which version of the content it referred to; a `summary` or `outline` node also
  records its `detail`, `summary_source` and `content_chars` (a `full` node carries none of the
  three). A leveled node is read as the context store reads it, so for a file with undecodable
  bytes, an empty file, or one over the store's size cap, `digest` and `content_chars` are those of
  the served text (the replaced text, or the node's attributes). The record then also carries
  `file_digest`, the digest of the file's own bytes (and the header a `file digest:` line), so an
  edit to such a file still changes what the record names. It is absent when the served text is
  the file exactly. If a `full` rule includes a node it cannot read strictly, the node is excluded
  (`content unreadable`) whatever other rules say.

```
hnx agent pack MANIFEST --inputs F --profile P --policy POLICY --lock LOCK --registry R [--root .] \
    [--task-path FILE ...] [--task-text T | --task-file F] [--explain]
```

`--explain` prints the rules, seeds, included nodes (rank, distance, score, the edge that reached
them, review tiers) and every exclusion with its reason; the pack itself then goes only to `--out`.
Tests: `tests/agent/test_agent_knowledge.py`.

## The keyring (M-12)

ADR-0002 lists keyring rows among the outputs generated from the registry; checklist M-11 asks
for every principal with grants by level and denials. The keyring is therefore a **generated**
document (`homelabnext/agent/keyring.py`) whose only inputs are the sources that already decide
access: the registry, the compiled agent profiles (each verified against the ceiling `policy`
and the `lock` of reviewed digests the sources file names; `examples/keyring/policy.yml` and
`lock.yml` for the example) and, optionally, the broker manifest. It uses
the same derivation as the access block, so the two cannot disagree. Principals: every profile,
every profile the broker grants actions to without a compiled profile in the set
(`profile: null`), every broker approver, and every registry zone (`kind: network`, which
services it may connect to). `generated_from` records the digest of each source.

```
hnx agent keyring build examples/keyring/sources.yml   # make keyring
hnx agent keyring check examples/keyring/sources.yml   # make keyring-check (make check, CI)
```

`check` regenerates the keyring and fails on any difference from the committed file, naming the
principals that drifted. Never edit `keyring.json` by hand: change a source and rebuild. Serving
it behind SSO and flagging new privileged grants (M-15) and probing each row (M-13) need the
running platform.

`build` and `check` also refuse sources whose broker manifest cannot say who each agent is
(ADR-0045 decision 7), naming each problem:

- a compiled profile with no `callers` entry (no peer may connect as it);
- two `callers` entries with one `uid` or one `user` (one peer would be two profiles);
- a production manifest with `dev_identity: true` (the CLI's asserted `--as` would be accepted).

*Production* is `production: true` in the sources file; it defaults to false. The refusals are
scoped so a development source still builds: the first two apply when the manifest declares
`callers` at all, or when the sources are production (where a manifest with no `callers`, or no
manifest, is refused too); the third applies to production only. The example sources are not
production and their manifest declares no `callers`, so they stay as they were. The users the
callers name are made by the [`agent_users` role](../ansible/roles/agent_users/README.md).

## Agent memory (M-09)

`homelabnext.agent.memory.MemoryStore` is the only way to change an agent's **structured**
memory, the scoped, keyed facts this section describes, and it takes
only the `memory_updates` of a `report_result` (`apply_report`, which validates the report and
checks it against the pack it ran on with `validate_report`) or a list of them (`apply_updates`,
checked against a pack too, or an unchecked platform write; see "Sources and labels"). Updates
are validated exactly as inside a report, then applied all or nothing: `add` needs a value and a
key that is not live, `replace` a live key and a value, `retire` a live key and no value (kept as
a tombstone). A deferred report may not change memory, and a report updates only its own
profile's memory.

Reads are scoped to the owner: `read(profile, scope)` returns that profile's own entries in one
of its `memory_scopes`; `owner=` naming another profile is a cross-agent read and is refused
(`MemoryAccessError`), and the same scope name on two profiles is two memories. Every call takes
a `VerifiedProfile` (verified against the policy and the lock) and refuses a dict with
`UnverifiedProfile`, so a profile re-digested with a changed `id` or wider `memory_scopes` gets no
access. The caller is platform code, not the model: it loads the profile with
`load_verified_profile(path, policy, lock)`.
Backends store data only: `InMemoryBackend` (the fake) and `FileBackend` (one
`homelabnext.state` file keyed by profile id).

**History** ([ADR-0037](adr/0037-agent-memory-is-sourced-historied-and-retractable.md), PR 1,
decision 6 as amended). Per owner the stored value is `{entries, log}`. Every applied update
appends one change record (`at`, `scope`, `key`, `op`, `rev`, `value`, `value_digest`, `pack_id`,
`sources`, `checked`, `tlp`, `closure`, `verified_at` once a verifier confirmed it, and
`refuted: true` on a `verify` a verifier refuted; `value` is absent on `retire` and `verify`)
in the same backend transaction as the entry. A refused batch writes neither, on both backends.
`entries` is a cache of the log (`fold(log)` rebuilds it). Each entry carries `rev`, `updated_at`
and `reasserted_at`, which `add`, `replace` and `verify` set (and `verified_at`, see
"Staleness"). `rev` starts at 1 on a key's first `add` and rises by one on every record of the
key. It is never restarted or reused, through `retire`, a later `add` and the
compaction below. A record's `sources`, `checked`, `tlp` and `closure` are set as "Sources and
labels" says; a migrated record is `sources: []`, `checked: false`, `tlp: red`, with an empty
closure. Memory stored before the log migrates once,
on its owner's next write, to one `migrated: true` record per entry (`rev: 1`). A legacy key or
value that holds a secret migrates as a `purged: true` marker only, with no value and no digest
(an unsalted digest of a low-entropy secret confirms a guess offline); a secret key is renamed
`purged-<its position>`. Folding keeps the marker. The migration logs the position, never the
value.

The clock is injected: `MemoryStore(now=...)` takes an aware UTC `datetime`, read once per batch
inside the transaction. The log's time never goes backwards. When the clock is up to 5 minutes
behind the log's latest record, the batch is stamped at the log's time. Beyond that the batch is
refused (`MemoryClockError`): nothing is written, and the operator is paged "clock behind log by
X" once (pair `AGENT_MEMORY_CLOCK`), with the recovery on the next accepted write. A batch holds
at most 64 updates.

No secret enters the log, or an error message. Every string of the batch is screened first, at
any depth and property names included; for `apply_report`, that is every string of the whole
report. The screen uses the screen's secret types (`homelabnext.agent.screen.SECRET_TYPES`) and
the leak scanner's credential shapes (`homelabnext.shapes`, which `tools/leak_scan.py` reads too).
A match refuses the whole batch, naming the position and the type. Schema refusals name a path and
a keyword (`memory_updates/0/value: fails maxLength`), never the validator's message, which
quotes values; a property name the schema does not define shows as `#<i>`, its position. An
access refusal shows a scope or owner name only when it is a plain name that passes the screen.
**`apply_report` refuses the whole report when any field holds a credential shape**, not just
its `memory_updates`. For example, an intelligence summary that quotes a leaked key has all of
its memory updates refused; the platform must redact the key before the report is applied. **The screen is shape-based.** A secret that is encoded (base64, hex),
disguised with confusable characters, or split across keys or updates passes it. Purge (PR 3) is
how such a value leaves the store.

`history(profile, scope, key)` returns `{records, withheld}`, the key's records in order.
`as_of(profile, scope, t)` returns `{at, entries, compacted, aged_out, withheld}`: the scope's live
entries as they stood at `t`, rebuilt from the log. A key whose state at `t` lies in folded records
(a range, a tombstone, or before a migration) is listed under `compacted` and never given a value.
`aged_out` is true when `t` falls in the time range of keys whose tombstones aged out (below);
their names are gone, so any key not listed must then be read as compacted. Both reads are
owner-scoped exactly like `read`, and all three withhold what is above the reader's ceiling
(below). Every read (`read` included) loads the owner's whole stored value,
log included; the file backend reads its whole file on every call anyway. The public API is
exactly `apply_updates`, `apply_report`, `read`, `history` and `as_of`.

The log is bounded per scope. A profile's `memory_limits.records` caps each scope (profile schema
1.6, at most 1,000,000). Without an entry, a scope gets 10,000 records, or 100,000 if it is one of
the profile's `platform_scopes`. A batch that would take a scope past its cap is refused whole
(`MemoryLimitError`). The refusal pages the operator through the state-diffed notifier
(`MemoryStore(notifier=..., topic=...)`, pair `AGENT_MEMORY_CAP` in
`homelabnext.notify.core_pairs`), once per crossing. The page is keyed by a digest of the owner
and scope, so no two pairs share it. Its recovery goes out when a write to the scope is accepted
again. Without a notifier, the crossing is logged once.
- **A model-written scope only grows.** Its advice is to raise the cap in the reviewed profile,
  or an operator purge (PR 3).
- **A platform scope compacts.** `memory_limits.keep_last: {<scope>: {<key glob>: N}}` (the
  largest N of the matching globs) folds a key's records beyond its last N into one range record.
  The range record keeps the rev range, value digests, the union of sources, closures and
  `pack_ids`, and the strictest label. The bound covers only keys a pattern matches: a key
  replaced without end (ADR-0035's `cursor-*`) needs one, or it reaches the cap.
- **A retired key folds whole** into one tombstone.
- **Tombstones age out.** Tombstones beyond the scope's budget (`memory_limits.tombstones`, below
  the cap, by default a tenth of it) age out oldest first into the scope's one `aged` record.
  Only a retired key's tombstone ages: a key retired and added again keeps its old tombstone as
  an earlier record, and it stays. The `aged` record keeps the scope's high-water `rev`. A key's
  next `rev` is one above the larger of its own and that high-water `rev`, so none is reused.

An aged-out key leaves `dependents` for good. It was already retired, so a retraction loses
nothing live.

Each scope also has a **byte cap** beside its record cap (ADR-0037 decision 6, amended
2026-11-06): `memory_limits.bytes` (profile schema 1.7), by default 2,000 bytes per record of the
scope's record cap (20 MB for a 10,000-record scope). It counts the scope's **records only**,
serialised. Measured: a typical record is about 1 kB, the largest model record (a 2,000-character
value and a full 256-identifier closure) 22.5 kB, a capped range record about 95 kB. So ordinary
memory meets the record cap first. Pack exposures are charged **once per owner** against
`memory_limits.exposure_bytes` (default 50,000,000 bytes; one exposure is 1.5 kB at 20 rendered
identifiers and 75.8 kB at 1,024). Only a batch that stores a new exposure can cross it; past it,
every checked write from a new pack is refused and paged, while writes from packs the owner
already holds go on. That self-lockout is intended and ends when the operator raises the budget
or purges (PR 3). A refusal (`MemoryLimitError`, `unit` `records`, `bytes` or `exposure`) gives
the advice that frees the cap: for a model-written scope, raise the cap in the reviewed profile
or an operator purge (it never shrinks); for a platform scope, retire finished keys and set
`keep_last`. A byte refusal reports the cap, never a byte total, which would count records the
writer may not read. A range record keeps at most 256 value digests and 256 pack ids, the newest,
and says `truncated: true` past that; a retraction treats a truncated range as exposed to
everything its sources reach. It also keeps `effective`, the folded state's own effective
sources, which the fold reads; `sources` keeps the union, which `dependents` reads.

The compiler copies `platform_scopes` and `memory_limits` from the spec only when they are set
(empty ones normalise away). It refuses a platform or capped scope that is not a memory scope, and
`keep_last` or `tombstones` on a scope that is not a platform scope, and a `bytes` entry for a
scope that is not a memory scope. `apply_report` refuses any update that names a platform scope;
only platform code writes one, through `apply_updates(..., unchecked=True)`.
Only platform code's own writes compact, and only `MemoryAdmin` (below) purges or re-stamps: a
report cannot reach a platform scope, so it cannot cause compaction or erase history.


**The fleet ledger** ([ADR-0035](adr/0035-coordinator-memory-is-a-folded-ledger.md), partly
built). Three libraries, no model call in any. **Nothing runs them:** there is no timer and no
right. Two example profiles use them in tests ([the split](#the-coordinators-reader-and-actor)).

- **Fold.** `homelabnext.agent.ledger.fold` turns its sources into one batch of `fleet-ledger`
  updates: fixed fields only, no free text of a source. Each source has its own cursor:

  | `fold(...)` argument | Records | What the ledger takes |
  |---|---|---|
  | `projects` | `changes_since` changes | a work item's status and time |
  | `starts` | `agent.job.started` events (whole envelope) | opens `run-<id>` |
  | `jobs` | `agent.job.finished` data | closes the run |
  | `reports` | the controller's `GET /jobs/{id}` bodies | `pack_id` and digest of a `report_result` in `response_body` |
  | `audit` | broker audit records | a run was refused something, or needed an approval: `keep` |

  A record of `starts`, `reports` or `audit` that does not fit its schema is named by its source
  and a digest in `Batch.misfits`; no record stops the fold.

  **A caller must:** read each source from the ledger's cursor every time, also when the last
  read was not moved past; give `starts` and `jobs` in every fold, from the first one; say
  `more=True` for a full page; and read `audit` before `starts`, and `reports` after `jobs`.
  A record of a run the ledger does not hold is counted, and its source keeps its cursor while
  the starts or the ends are not read to their end, and while the record is under an hour old and
  no newer start has been read. A warm run leaves for the cold tier only while `starts`,
  `reports` and `audit` are read to their end, and once it ended over an hour before the newest
  start. Fold until no source says `more`, or the warm tier grows past its cap until the store's
  record cap stops the writes. A record dated over an hour ahead holds nothing and is counted.
  A jobs or project record delivered again after its item left the warm tier counts twice (that
  takes a lost cursor), and a denial can be lost when two machines' clocks disagree by more than
  an hour.

  With the ends read, a
  run past `limits[profile]` seconds (`budgets.max_runtime_s`; 24 hours if not named) is marked
  `overdue`, and 24 hours later closed as `overdue`. `ledger.cycle` runs one fold and its write,
  with the nominated keys read from `coordinator-notes`. `apply`
  writes the batch and its cursors together or not at all; an update the store refuses for a
  retraction or the closure cap is reported as `dropped`, and the cursor still moves. A batch holds
  at most 64 updates, and a source with more keeps its cursor until a later run has taken them.
- **Values.** Each value passes the draft schema `agent/ledger_value` for the tier its key names
  (`homelabnext.agent.ledger_values`). A stored value that does not is named in the batch and never
  shown or repaired; it changes only when a source gives its item a new state.
  The records of one item are folded in order; a state older than the stored one is ignored. A
  closed item the ledger does not hold is recorded only if it was made after what an earlier fold
  read, so a later edit of it is not counted again.
  A caller reads each source a page of at most `PAGE_RECORDS` (15) records at a time
  (`changes_page(cursor, limit)`; `Feed(..., more=)` is true for a full page): a page fits a batch, so the cursor moves
  at every fold and only that page's items are held back from the caps. A projects item is taken
  as new when its uid is newer than what was last read to the end, less one hour for two clocks
  that disagree; within that hour it may be counted twice. A finished-job event delivered twice,
  after its run left the warm tier, counts twice.
- **Retention.** A closed item moves from its open key to `warm-`, with a class set by code:
  `count` for one that completed and never reopened, else `keep`. Past the warm cap, `count`
  entries go first, oldest first, into `rollup-` counts, then `keep` ones into `exc-` lines. Past
  the cold cap rollups merge into years and `all`, then the oldest `exc-` lines become counts. Each
  removal is counted in `Batch.lines`; an open item is never removed, and a tier over its cap is
  said. The defaults are in `ledger_tiers`: 1,000 open items (reported only), 500 warm, 500 cold,
  5 nominations a fold.
- **Pack.** `homelabnext.agent.ledger_pack.render` gives counts and one line for each entry, filled
  by priority up to a share of 8,000 characters, and says how many lines it left out at each level.
  A profile the caller does not name as known is shown as `unknown`.
  The text is in the untrusted-data envelope and belongs in a `source: input` section.

A profile that writes the ledger needs `keep_last` for `cursor-*` and `rollup-*` in the
`fleet-ledger` scope.

#### The coordinator's reader and actor

`examples/coordinator` holds two profiles and one handoff (ADR-0035 decision 1). The **reader**
(`profile:coordinator`, `reads_untrusted: true`) holds `fleet-ledger` and `coordinator-notes`, sees
the ledger, opens reports and holds no acting grant. The **actor** (`profile:coordinator-actor`,
`reads_untrusted: false`) acts through the broker and reads nothing. The handoff treats it as the
coordinator's when the reader holds `fleet-ledger` or its pack has a `ledger` block, whatever the
profile's name:

- `accept(..., broker_manifest=)` needs the broker manifest and refuses every problem
  `declaration_problems` finds: the actor holds no memory scope, no include rule, no capability but
  `cap:broker`, no MCP server but `hnx-broker` and no broker grant beyond the handoff's actions; the
  manifest grants the reader nothing; every field of `output_schema` is constrained. (A context
  manifest's `source: input` sections are refused to any actor already.)
- Every string of the output that begins like a ledger key or a report digest must be one the
  reader's pack of that cycle rendered, or the whole output is refused. So a key that was evicted,
  or cut from the pack for size, cannot be cited. The pack holds the list as identifiers:
  `assemble_pack(..., ledger=render(...))`, for a profile that holds the scope, fills the
  `fleet-ledger` section and records what was left in it, with the cycle's time. A report digest may
  also be that of an input item: a section cut short keeps its items, a dropped one does not.
- The `Accepted` output holds only the fields an action's params name. The cited keys and digests
  stay in the report, for the record: a key can spell words (a run id may be a sentence).
- `requests_of(accepted)` builds the request of each action whose fields are present, under an id
  made from the report's digest and the action name (and the pattern, for a proposal). A param may be
  `$request_id`, that same id: `agent.job.submit` takes it as its `idempotency_key`, so a handoff
  run again after a crash is one job. Nothing is filed here: that is the broker front's work.

**Lesson proposals** (decision 9). A pattern is one kind of kept exception of one profile, 3 or more
(`render(..., pattern_threshold=)`). `render` shows it as a `pattern` line in the cycle whose new
entries reach that number since `since`, so the next cycle does not show it again and nothing is
stored for it (a clock that went back, or a rollup, can make it due a second time). The reader names
it by kind and keys (`patterns` in its output); `accept` refuses one the pack did not show. Code
writes the `proposal.file` note and body from the pattern, the cited digests and the report's
digest. A person decides it in the records inbox. A due pattern the reader passes over is not shown
again, so the journal note names it as not proposed (past 20 that did not fit the pack it only
counts them).

**The journal note** (decision 11). Every accepted report gives one `finding.write` request, also
one that asks for nothing: a Markdown note with a `summary:` line, the ledger keys acted on, every
pattern that was due and whether it was proposed, the requests asked for and the report's digest. A
param that code writes is `$built.<name>` in the handoff.

Open: a broker manifest must hold `agent.job.submit`, `proposal.file` and `finding.write` and grant
them to the actor (no shipped one does; `examples/broker` has the two lanes). The broker's
front gives a request its own id, so it holds two records for a replay. A model session of the actor
profile writes its own call: code does not yet hold it to what `requests_of` builds.

**The notes** (decision 10). The reader writes `coordinator-notes` through its report's
`memory_updates`. `MemoryStore` refuses a report that names `fleet-ledger`, even for a profile that
does not list it in `platform_scopes`.

**Sources and labels** ([ADR-0037](adr/0037-agent-memory-is-sourced-historied-and-retractable.md),
PR 2, decisions 7 to 10). Provenance comes from what the platform knows the model was shown,
never from what the model says.
- **The pack records what it rendered.** Its `provenance` block lists, for the sections that
  survived the budget only, each knowledge item (`id`, record `uid` when the node id carries one,
  `digest`, `file_digest`, `tlp`) and each input item the caller declares in `inputs["items"]`
  (`{uid, digest, tlp}` per input section), each section's `tlp`, and the pack's own `tlp`. An
  input item's uid must be platform-issued: the caller resolves it through the records or lake
  reader and passes `assemble_pack(..., resolved_uids=)`: a sealed `ResolvedUids`, made only by
  `resolve_input_uids(rows, source=)` from the `{uid, digest, tlp}` rows the reader stored (a
  plain mapping is refused). An item whose uid is not in it, or whose digest is not the stored
  one, is refused (the assembler does no I/O); so is a uid paired with two digests or a digest
  with two uids, knowledge items included. A pack renders at most 1,024 identifiers;
  `rendered_count` lets the caller check before assembly, and the assembler refuses a pack over
  it. A section the budget trimmed, but did not drop, counts all its items as rendered: the
  assembler cannot tell which item a cut fell in, so it errs toward retracting more. `hnx agent
  pack` runs no reader, so it refuses an inputs file with `items`.
- **A pack is bound to its profile.** `assemble_pack(..., profile=)` (and `start_session`, which
  passes it) records `profile: {id, digest}`; the store refuses a checked write whose pack names
  another profile or none. The runner applies a report with the session's own pack, which it
  holds; it never looks a pack up by the report's `pack_id`, which the model wrote.
- **Labels in the pack.** A knowledge item takes its record's or page's declared `tlp`; an input
  item the strictest of its stored label (read as stored data: a non-canonical label is `red`)
  and the caller's, so a caller can raise a label but never lower it; a pre-gate section is `red`
  (lab data); a static section takes the manifest's `tlp` (context manifest 1.3, which refuses
  `tlp` on an input section), `red` when absent; an input section the strictest of its items and
  of any TLP marker in its text (text only raises it), `red` with no items. The pack's label is the strictest of its rendered sections'. Until records,
  pages and manifests declare labels, every pack is `red`, and so is the access block
  `start_session` adds, so every session pack is `red` today (ADR-0037 follow-up 6 names the
  work that changes that).
- **A source is an identifier the assembler wrote.** A memory update may carry `sources`
  (`report_result` 1.2: at most 16 unique; a content digest, a UUIDv7 record uid or
  `mem:<profile id>/<scope>/<key>@<rev>`). Each must equal a rendered knowledge item's `digest`,
  `file_digest` or uid, or a rendered input item's `digest` or uid. Text is never a source: not a
  cite's `ref`, a section body or the summary, and not an item the budget dropped. Any other
  source refuses the whole report, named by position only. A `mem:` source must name a revision
  of the pack's memory block (below). An update with
  no sources is stored with `sources: []` and named in the result's `unsourced`. A refusal
  names an update by its position, never its key. A `verify` must also cite at least one
  source that is not a `mem:` revision (see "Staleness"). `validate_report` and the store
  refuse more than 64 `memory_updates` or 128 `cites`.
- **A checked write needs its pack.** `apply_report(profile, report, pack=, pack_hash=)` and
  `apply_updates(profile, updates, pack=, pack_hash=)` refuse a write without them, a hash that is
  not the pack's own and a deferred pack; their records are `checked: true`.
  `apply_updates(..., unchecked=True)` takes no pack, writes the profile's `platform_scopes` and
  nothing else, and its records are `checked: false` and `red`; `pack_id=`, if given, must be a
  pack hash. A checked write may not name a platform scope. A write returns only what it touched,
  filtered by the writer's own ceiling: `{revs: {"<scope>/<key>": rev}, unsourced: [...],
  withheld: n, dropped: [...]}`, never the entries.
- **The label has a floor.** A record's `tlp` is the strictest of the pack's label, each source's
  label and the entry's current label, for every op, so it is never lowered (a `replace` from a
  `clear` pack leaves an `amber` entry `amber`). The store takes no label from a caller.
- **Withheld reads.** The reader's ceiling is its `VerifiedProfile`'s attested `tlp_ceiling`,
  else what its `data_tier` receives (`receive_ceiling`); never an argument. `read` returns
  `{entries, withheld}`: the entries at or below it and a count, the same plain-dict shape as
  `history` (`{records, withheld}`) and `as_of`. A withheld entry's key is never returned: keys
  are model-chosen and can carry content. `history` of a key with no visible record answers
  `records: []` and the scope's withheld count, whether the key exists or not, and `as_of` says
  `aged_out` only when the aged record is within the ceiling, so no read is an existence oracle.
  While
  memory is `red`, a profile whose ceiling is below `red` reads its whole memory as withheld,
  by design.
- **Exposure.** A checked batch that changes memory stores its pack's exposure once per owner,
  keyed by pack id: `{rendered: [identifiers], memory: [mem:<owner>/<scope>/<key>@<rev>],
  pairs: [...]}`: what the pack rendered, the revisions its memory block showed, and each
  rendered item's platform-issued names (a group per item: indexes into `rendered`, and a
  knowledge node's graph id as itself), the only place `MemoryAdmin` takes aliases from. Records
  point at it by `pack_id` (folded records by `pack_ids`), and an exposure no record points at
  any longer is dropped.
- **Closure.** An entry's effective sources are the union of its records' sources since its last
  `add`. Each record stores its `closure`: the key's previous closure (none after an `add`), its
  effective sources, each source's aliases in its pack (a uid brings its digest, a lesson's
  digest its uid and graph id) and, for a `mem:` source, the closure of the revision it names, at
  most 256. A checked update past that refuses its batch: retire the key and add it again. An
  unchecked platform update past it is dropped and reported in the result's `dropped`, and the
  rest of the batch applies, so a key the platform replaces without end cannot stall its writer.
  A drop pages once per crossing (pair `AGENT_MEMORY_DROPPED`, keyed by owner and scope, naming
  the scope and the count, never a key) and recovers on the scope's next batch with no drop. A
  cursor is position, not provenance: ADR-0035's fold writes its `cursor-*` keys with no
  `sources`, so a cursor never reaches the cap.
  Compaction unions closures into range records and tombstones.


**Memory citing memory and retraction**
([ADR-0037](adr/0037-agent-memory-is-sourced-historied-and-retractable.md), PR 3, decisions 11 to
14, 17 and 18, amended 2026-11-06). A fact from a bad source is found, and withdrawn with
everything built on it, by an operator, never by a profile.
- **The memory block.** Platform code that renders memory into a pack passes
  `memory_block_input(store, profile, scopes)` (the profile's own live entries within its
  ceiling, `{scope, key, rev, value_digest, tlp, closure}`) to `assemble_pack(..., memory=,
  profile=)`. The pack gains `memory: [{scope, key, rev, value_digest, tlp}]`, whose labels count
  toward the pack's; a pack assembled without `memory=` has none, and its hash is unchanged. A
  `mem:<profile>/<scope>/<key>@<rev>` source is valid only when it names an entry of that block;
  one naming another owner is refused first, before anything is looked up, with the same message
  as an unshown revision, so the check is no existence oracle. No update may cite any revision of
  its own key. The record's label takes the stricter of the block's and the stored revision's.
  `validate_report` also binds the report's `profile` to the profile its pack was assembled for.
- **The boundary is the uid and file ownership, not the Python type.** `MemoryAdmin`
  (`homelabnext.memory_admin`) holds `dependents`, `retract`, `lift`, `purge` and `restamp`.
  Nothing in `homelabnext.agent`, `homelabnext.broker` or `homelabnext.orchestration` imports it
  (`tests/memory_admin` resolves every import spelling and checks `sys.modules` in a
  subprocess), and `hnx broker validate` refuses every `memory.*` action but the notes lane's
  `memory.write`, and any handler naming `homelabnext.memory_admin`. Every method takes `by=`,
  an `OperatorPrincipal`, which only `hnx agent memory` builds from the invoking OS user, and
  which every call re-checks against `os.getuid()`/`os.geteuid()` and the refused uids; a
  `VerifiedProfile` or a string raises `TypeError`. Its seal guards against accidents, not
  attacks.
- **The operators file** (`/etc/homelabnext/memory-operators.yml`; `--operators` names another
  only for root) is trusted only through root ownership: it and every directory above it are
  owned by uid 0 and writable by no group or other; it is opened with `O_NOFOLLOW` and the
  `fstat`-ed descriptor is the one parsed:

  ```yaml
  operators: [root]                   # the users the command runs as (root, under sudo)
  agent_runtime: [{user: hnx-agent}]  # users (or {uid: n}) the agent runtime runs as
  broker: [{user: hnx-broker}]        # users (or uids) the broker runs as
  broker_manifest: broker.yml         # optional: its callers, approval relays, operators and Code Mode peers
  deny_file: /var/lib/homelabnext-deny/memory-deny.json  # the one deny file (absolute)
  ```

  Those uids are refused, and so, always, is the owner of the `--state` file: the runtime owns
  it. **The runtime must not run as root.** Run the command through `sudo`: `by` then reads
  `root`, and attribution comes from sudo's own log; `SUDO_USER` is recorded as `by_sudo`, an
  environment value, advisory only.
- **The deny state is its own file.** The deny log and the `denied_reach` index live in a JSON
  file beside a `.lock` file, owned by root or the operator, mode 0644, in a directory the
  runtime cannot write. One path serves both sides: the operators file's `deny_file`, which the
  command uses and the runtime reads (`memory.deny_path_from(operators_file)`), passed as
  `FileBackend(path, deny_path=)` (required). The runtime only reads it, under a shared `flock`
  taken inside its own `transact`; `MemoryAdmin` appends under the exclusive lock (lock order:
  the deny file, then the state file). Locks are taken without blocking and retried for at most
  5 s, then refused. A deny file without its lock is still read (fail closed). The command
  refuses a deny file the runtime could write; the runtime refuses one it can write itself, and
  pages (`AGENT_MEMORY_DENY`). After each append the operator stamps the state file with the
  deny path and its length (`@deny-stamp`), and the runtime refuses writes, and pages, when its
  deny file is missing, another path, or shorter. `InMemoryBackend` keeps the equivalent in
  process. Owners starting `@` are refused.
- **Root never touches a name the runtime controls.** Run as root, every state-file operation
  (load, rewrite, lock, quarantine, temporary files) runs with the effective uid, gid and groups
  of the state file's owner, restored afterwards: a lock the runtime planted as a link to a root
  file is opened as the runtime and refused, and what the operator writes stays the runtime's.
  The state file must be no link and have one hard link; the runtime may own it and its own
  directory, and every directory above is root's; its uid and gid are pinned when the run starts
  and a change is refused; the state file's lock is waited on for at most 5 s (exit 2). A corrupt
  state file is refused, never quarantined and recreated by an operator run. `denied()` (and
  `load_deny`) refuse, and page with `notifier=`, a deny file the runtime could write (the
  whole directory chain is checked) or one that does not match the stamp: new packs never read
  an empty deny set from the wrong path. **On `DenyFileProblem` the session must not assemble a
  pack**: calling `select_knowledge` or `assemble_pack` without `retracted=` (its default is no
  deny set) would serve retracted content. A deny file that cannot be read or parsed is refused
  the same way.
- **`dependents(source, by=, revision=, include_exposed=, include_alias=)` is the dry run.** The
  alias set comes only from the exposures' `pairs` (`{rendered, memory, pairs}`, counted in
  `exposure_bytes`) and closes narrowly: a graph id to its uid, a uid to its own digests and
  graph ids, a digest to the one uid it is paired with, never from a digest to another uid. A
  digest paired with several uids is listed under `ambiguous` and joins only with
  `include_alias <uid>` per foreign uid; a lone digest is denied by name, with a warning. It
  lists the **cited** records (whose closure reaches a denied name, and a `mem:` source's own
  revision), the **exposed** ones (that did not cite one, but whose checked pack rendered one or
  showed a revision already reached, or that cite such a revision, walked until a pass finds
  nothing new, and any truncated range its sources reach), the affected owners, scopes and keys,
  and `confirm`, a digest of the listing and its settings.
- **`retract(source, reason, by=, confirm=, revision="all", include_exposed=False,
  include_alias=())`** refuses a `confirm` that no longer matches, then appends one deny record
  per alias, with the settings, in its own transaction, before anything else; walks, appending
  each reached revision (`{deny_id, owner, scope, key, rev_from, rev}`) until a pass adds
  nothing; and retires every live cited entry (and exposed one, with `include_exposed`), owner
  by owner, with `reason: retracted:<source>`, `by` and `by_sudo`. A rerun with the same
  settings completes it without `confirm`; other settings need a fresh `confirm`; retracting
  twice changes nothing, since retire records add no marks. A lift that lands meanwhile stops it
  with `MemoryAdminError`. `MemoryAdmin` writes any scope, a platform scope included (ADR-0035
  decision 10 as ADR-0037 decision 17 amends it); its records are not held to the caps, and a
  platform key it retires compacts on the scope's next platform write.
- **A retraction sticks.** `MemoryBackend` gains `owners()`, `load_deny()` and
  `transact_deny(fn)`, and `transact(owner, fn)` calls `fn(current, deny)` with a copy of the
  deny state read under its lock. Every write re-checks inside its transaction: a checked write
  whose pack rendered a denied knowledge name or a denied input item, or whose memory block shows
  a marked revision, is refused whole, and so is a checked batch with an update whose closure
  reaches a denied name or cites a marked revision; an unchecked platform batch drops such an
  update, reports it in `dropped` and pages (`AGENT_MEMORY_DROPPED`).
- **New packs leave denied items out.** `denied(backend)` gives the active `DenySet`
  (`homelabnext.agent.deny`), which the caller passes as `retracted=` to `select_knowledge`
  (exclusion reason `retracted`) and `assemble_pack`. An input item is denied by its uid, or by
  its digest only under a `revision=this` retraction. The assembler leaves out an input section
  that declares a denied item, whole (one item's text cannot be cut out of a section): a
  required one is quarantined, listed in `omitted` and `retracted.quarantined`, and the caller
  pages it with `quarantine_page` (pair `AGENT_PACK_QUARANTINED`), and the pack goes ahead (it
  is no longer deferred).
  **Callers should filter denied items before rendering section text.** It also drops a knowledge
  item naming a denied identifier (and stops listing it as included) and a memory-block entry
  whose closure reaches a denied name or cites a marked revision, or that is marked itself.
- **`lift(source, reason, by=)`** appends a lift record per active retraction of the source: its
  names and marks stop counting at once. Nothing retired is restored.
- **`purge(owner | "*", value_digest | "<scope>/<key>@<rev>", reason, by=)`** retires the entry
  first when the purged revision is current, blanks the value in every record holding it and in
  the cached entry, replaces every digest of it (`value_digest`, a range's `value_digests`, the
  `purge` record's) with one random `purged:<hex>` token (an unsalted digest of a 4-digit value is
  a guess away from it; only the dry run shows the digest), and appends a `purge` record per key.
  `history` shows both, and `as_of` lists a key whose value at `t` was purged under `purged`. A
  rerun appends nothing. Copies outside the store are not reached.
- **`restamp(owner, reason, by=, expect_now=)`** recovers a log stamped in the future after a host
  clock that ran ahead was corrected (decision 3): the dry run lists each from -> to; applying it
  needs `expect_now` (the time the operator believes it is) within 5 minutes of the clock. Each
  such stamp becomes now, the old one kept as `restamped_from`, with a `restamp` record.
- **`hnx agent memory {dependents,retract,review,lift,purge,restamp} --state FILE
  [--operators FILE]`** is the command (`init`, under "The pack of a run", makes a new site's
  files): operator only, a dry run unless `--apply` (`retract
  --apply` needs the dry run's `--confirm`, except to complete one already denied with the same
  settings; `restamp --apply` needs `--expect-now`). Output is JSON; exit 0 done or a dry run, 1
  refused, 2 a usage error or an unreadable file (the operators file included).
- **A report served to another profile carries its `memory_updates` as `{count: n}`**
  (`homelabnext.agent.report.served_report(report, reader=, author=)`, `author` being the
  validated author, never the report's own field), so it is no cross-agent read of
  memory. Nothing serves reports to other profiles yet (the reader-to-actor handoff passes only
  `output`); ADR-0035's renderer, and the context store's level reads by digest once they serve
  reports, must call it.

**Staleness** ([ADR-0037](adr/0037-agent-memory-is-sourced-historied-and-retractable.md), PR 4,
decision 15). A model can reassert a fact; only a verifier verifies one.
- **`verify`** (`{scope, op: verify, key, sources}`) reasserts a live entry: it takes no `value`,
  bumps `rev`, adds its sources to the entry's and leaves the value as it is. It must cite at
  least one source the pack rendered that is not a `mem:` revision (memory cannot vouch for
  memory): `validate_report` and the store refuse one with a value, with only `mem:` sources or
  none, or citing anything the pack did not render, and a verify of a key that is not live. It
  is a checked write only (`unchecked=True` refuses it). `add`, `replace` and `verify` set the
  entry's `reasserted_at` to the record's time; `retire` keeps it.
- **`verified_at`** is absent until a `Verifier` sets it. `homelabnext.agent.memory.Verifier` is
  a protocol with one method, `verify(request: VerifyRequest) -> bool`; **none ships**.
  `MemoryStore(verifier=...)` asks it about every `add`, `replace` and `verify` in a batch once
  the batch is accepted (never about a refused one, whose values must not leave the store: the
  record cap, the byte cap, with the bytes its stamps can add reserved, and the exposure budget
  are checked before it is asked; a write that fails after the verifier was asked (I/O) is not a
  refusal), inside the transaction (so it should be quick and never write or call back into the
  store), with the owner, scope, key, op, rev, the value the entry will hold, its digest, the
  effective sources, the pack id, whether the write was checked and the record's label (`tlp`):
  a verifier must not send the value or its sources past that label's egress ceiling
  (ADR-0033). Only `True` stamps the record's `verified_at` (its own `at`). A `replace` the
  verifier does not confirm clears the entry's `verified_at` (the value changed). A `verify` it
  answers `False` (the fact does not hold) is recorded `refuted: true` and clears it too; one it
  cannot answer (an exception, logged by type and never echoed, or anything but a bool) keeps
  the earlier one.
- **Stale reads.** `read(profile, scope, stale_after=timedelta)` adds `stale: {key:
  {reasserted_at, verified_at?}}` for each returned entry whose `verified_at` is absent, older
  than the budget or later than now (a stamp from a clock that ran ahead, which an operator
  restamp does not move, never reads as fresh); `as_of(..., stale_after=)` judges the same at
  `t`, from the stamps as they stood then. A budget reaching before year 1000 (`timedelta.max`
  included) marks only unverified entries stale. Without `stale_after` neither result has
  `stale`. **Until a verifier ships, every entry is stale under any `stale_after`**, by design. A default budget per scope is ADR-0037
  follow-up 5.
- **The pack's memory block reports it.** `memory_block_input(..., stale_after=)` gives each
  entry `stale`, `reasserted_at` and, when set, `verified_at`, and `assemble_pack` records them in
  the block (it refuses a malformed or partial set, and an entry with no `verified_at` that
  says it is not stale). Staleness is reported, not ranked: the
  renderer decides where a stale entry goes (ADR-0035 decision 7 as ADR-0037 decision 17
  amends it). `fold`, compaction (a range record keeps its folded state's stamps), `history` and
  `as_of` carry both stamps on both backends.

**The replay** ([ADR-0037](adr/0037-agent-memory-is-sourced-historied-and-retractable.md), PR 5,
decision 16). Memory is judged by replaying a history, not by reading the code.
`tests/agent/replay/fixture.yml` is a history of reports and their packs (times, sources,
labels, a write through memory, an unchecked platform write, a test verifier's stamp and an
operator's retraction through `MemoryAdmin` partway through) with golden questions placed in it;
`tests/agent/replay/golden.yml` holds the exact answer to each: a scope `as_of` T, the history
of a key, `dependents(S)` (cited and exposed, one hop through memory each way), what
`retract(S)` retires (by a uid, and by a knowledge item's graph id) and that later reports citing
or rendering S are refused (by the pack's inputs, its knowledge names and a marked revision in its
memory block) and a later unchecked platform write citing S is dropped by its closure, which
entries are unsourced (in the store's own sense: the last `add` or `replace` named no source),
unchecked or stale (including a verified entry whose budget has passed), and what a reader at a
lowered ceiling sees withheld. `tests/agent/test_agent_memory_replay.py` replays it into a fresh
store on both backends and prints a unified diff per answer that differs, and shows on both
backends that changing one behaviour (`dependents` not following `mem:` hops, staleness ignoring
its budget, the name-based deny check off) fails it; it runs in `make test` (and so `make check`), and
`make memory-replay` runs it alone. A change to the memory design changes a golden answer only
when the change of behaviour is meant, and the diff is the review of it. It also replays a
consolidation history (ADR-0050 step 7): `replay/consolidation.yml` against
`replay/consolidation-golden.yml`, with each pass's counts and the corrected, merged, pending,
approved, expired and restored keys.

Two stores are called memory, and only this one carries the M-09 guarantees. The broker's
`memory.write` action (the `memory` lane of `examples/broker/manifest.yml`, [Broker](broker.md),
[[broker]]) writes free-form per-agent note files under `<data-root>/memory/<profile>/`: no
scopes, no keys, no retire, no schema. It is a scratch-notes lane, not a path into
`MemoryStore`; whether to route it through `MemoryStore.apply_updates` or rename it is an open
decision.
### Consolidation (ADR-0050): what is there

Offline consolidation of memory is built and off by default. A pass runs when an operator starts
one, or on the timer once a site switches it on (both below). The controller injects the memory
index file into an agent's jobs ([A job's prompt](orchestration-controller.md#a-jobs-prompt)).

A profile opts in with `memory_consolidation`, and may then state `memory_index`:

```yaml
memory_consolidation:
  model_role: mdl:main-reasoner   # required
  budgets: {max_input_tokens: 32000, max_output_tokens: 4000, max_runtime_s: 900, max_tool_calls: 0}
  every: 24h                      # the rest are the defaults
  hypothesis_ttl: 14d
  max_runs: 20
  max_retires: 20
  max_pending: 10
  auto_promote: false
memory_index: {max_bytes: 25000, max_entries: 200, tail: off}
```

The compiler adds the platform scope `memory-consolidation`. It refuses a spec that names that
scope, `auto_promote` or `tail: keys` on a profile that reads untrusted content, caps above the
ceiling policy's, and a role that leaves the lab under a higher TLP ceiling (`hnx agent compile
--roles TABLE`). A profile without the block compiles as before.

A report may carry `rung`, `kind`, `consolidation_reason` and `expect_rev` (`report_result` 1.3).
The store takes them only from a pack assembled with `purpose="consolidate"`, and refuses all four
from an ordinary pack. For every profile, a checked batch carries at most one update per key.

In an opted-in profile's own scopes:

- **Rungs.** Every entry is a `hypothesis`, a `note` or an `index` entry. A run writes hypotheses
  and may not change an index entry. A run's replace of a note keeps the confirmed value as the
  entry's `shadow`.
- **The pass only suggests** (the operator's answer of 2026-12-25). It adds hypotheses, confirms
  one as a note from a later transcript, and proposes a promotion. A correction, retirement, merge
  or demotion is stored beside the entry as a suggestion and changes nothing. So is a merge that
  adds sources to an index entry. A merge that changes nothing writes no revision. A run that
  wrote an entry cannot be what confirms it, a run that only verified it included.
- **A suggestion waits** until the operator decides it or a newer one replaces it, which says
  what it replaced. Other writes keep it; the review then shows that the entry changed. A retire,
  a fresh add or a purge of the key ends it, and `history` says so.
- **Review.** `hnx agent memory review OWNER` lists promotions and suggestions.
  `--approve scope/key@rev=sha256:… --apply` decides them, `--reject` refuses them for good.
  At most `max_pending` changes of the index wait at once; past that a pass is refused and the
  operator paged.
- **Expiry.** A hypothesis older than `hypothesis_ttl` leaves every memory block at once and is
  retired after a later pass, or goes back to its shadow. `MemoryStore.expire` does the same, at
  most 500 in one call. It retires only what had also expired at a time the store recorded an
  hour or more before, so one jump of the clock retires nothing; a clock that stays wrong for
  over an hour while the store is written to does expire entries.
  Entries from before the opt-in start their clocks at the first pass, spread over one ttl.
- **What may be shown.** `MemoryStore.index_entries` returns approved index entries only.
- **Retraction** follows the transcripts a pass cited, and undoes a retirement that rested on a
  retracted one where the old value is still held and clean.

**The index file.** For a profile with `memory_index` the platform writes one file,
`<profile-id>.json` with `:` as `-`: approved facts in full, then each topic's first line, then
with `tail: keys` the unconfirmed keys, cut off before the first entry that passes a cap.

```
hnx agent memory index render --profile COMPILED.json ... --policy P --lock L --state memory.json --deny memory-deny.json --out DIR \
    (--dispatch DISPATCH.yaml ... | --no-dispatch)
hnx agent memory index block --profile COMPILED.json --policy P --lock L
hnx agent memory index check DIR [FILE ...] [--owner MEMORY_USER]
```

A deploy runs `render`; it renders every profile it is given and fails if one of them did, leaving
no file for that one. It also fails, naming the key, when a dispatch profile given with
`--dispatch` states a `memory_index` block that is not the compiled profile's; `block` prints the
right one. A dispatch profile whose ceiling is above `clear` also needs `local_only: true`. Writers hold a lock on the directory from the read of memory to the rename, so
an older render cannot put a purged value back, and a render reads memory again after its rename.
A writer that cannot get the lock removes the file without it and fails, saying that a render was
running: run `render` and check. Every `--apply` of `hnx agent memory` (`retract`, `review`,
`lift`, `purge`, `restamp`) needs `--index-dir DIR` or `--no-index`. `MemoryStore(index=IndexFiles(DIR))` renders after an applied report and an
expiry; `hnx agent memory review|retract|lift|purge|restamp --index-dir DIR` after the operator's change
(`review` also takes `--profile`, `--policy`, `--lock`; without them the changed file is removed);
`hnx agent compile --index-dir DIR --index-state S --index-deny D --lock L` after a recompile the
lock covers. `assemble_pack(..., memory_index=load(path, profile))` puts it in a pack, or leaves it
out with a logged notice; it is never cut. `check` wants the file and every directory above it
owned by root or the memory user and writable by no group or other.

A pass report is applied with `MemoryStore.apply_report` like any other. Its pack also records,
for each transcript, that run's pack hash and what it had rendered
(`assemble_pack(..., transcripts=)`). Only a report with status `ok` moves the pass's cursor.

**What a pass is given** (ADR-0050 plan step 6):

```
hnx agent memory consolidate COMPILED.json --dry-run --policy P --lock L --state memory.json \
    --deny memory-deny.json --jobs controller.db --runs RUNS --agents agents.yml --spool SPOOL
```

It builds the next pass's pack and prints counts: the runs shown, those left out by reason, the
records dropped, the memory entries shown. It writes no data and calls no model.

- The runs are the finished job rows of the agent key that is the profile's name, after the cursor,
  oldest first, at most `max_runs` of them. A run left out does not count; it is passed over for
  good once a later run's report applies.
- A run without its pack or records that ended less than 24 hours ago is waited for, and every run
  after it with it (`waiting_for` in the counts). A run with a pack and no `outcome.json` yet is
  waited for the same way, for one hour (`no-outcome`). With an outcome and no `report.json` it is
  left out at once (`no-report`): no report will come.
- A run needs `RUNS/<run_id>/pack.json`, `outcome.json` and `report.json`, the pack assembled for
  this profile and the report naming its hash. A controller writes them for a profile with
  `prompt_context.run_pack` alone, so a dry run leaves out every other run (`no-pack`) and says so
  on stderr.
- Its activity records are read only from a session whose first stored record came from the
  profile's own source (`spool:SPOOL` in the dry run); a record from another source is dropped and
  counted. A run of no session, or of another source's, is shown with its report and no records,
  marked `unbound`. The `approval` payload is never read into the pack, nor is a record older than
  the store keeps. The pack of a pass counts them as `unbound` in `left_out`, and fails as
  `profile` when the store has records and none from the source the sources file names.
- The store is read without a file being made in its directory, so the reader needs no write
  access there; a store that keeps changing under it fails the pack, and the pass is tried later.
- A run whose pack rendered a retracted source is left out, and so are runs that name one session,
  whose records cannot be told apart.
- A run shown in part, redacted by the screen or without any record cannot be a confirmation's
  only cite. Platform scopes are never in the memory block.
- `hypothesis_ttl` longer than the activity store's `retention_days` is refused.

The pack helper (`hnx agent run pack`, `purpose: consolidate`) builds the same pass from the job
rows in the request. A list of 5000 rows is taken as cut and fails (`over-bound`). Its `--sources`
file is a JSON object, profile id to the activity source that is that profile's own: at most 64 KiB,
owned by root, writable by nobody else, as is every directory above it. No two profiles share a
source, and no source may start `push:`. A profile named with `null` has no source of its own here:
all its runs are `unbound`, none is waited for on account of records, and the activity store is not
opened (it need not be there; the retention still comes from `--agents`). That is how a site whose
records only arrive by push says so; a name the store holds nothing from is taken for a mistake. In the pack of a pass a session counts as shared only
among the rows of the request, the agent's own finished runs: one shared with a run that is still
going, or with another agent's, is not seen as shared. A profile it does not name gets no pass, nor does one
whose `memory_consolidation.model_role` is not its `model_role` (`profile`). The result carries
`pass.budgets`, the run budgets of the pass.

**Starting a pass.** Without `--dry-run` the command submits a job with `purpose: consolidate` to
the controller:

```
hnx agent memory consolidate COMPILED.json... --due --config consolidate.yml --sources sources.json \
    --policy P --lock L --state memory.json --deny memory-deny.json
```

It prints one line per profile: `submitted`, `not due`, `waiting` or `off` (no
`memory_consolidation`, not in the sources file, or no pack for it; a `null` source is in the
file). A repeated submit answered with a run that is over is an error, and so is a full job list
with no pass in it (a token wider than `consolidate` sees every job). With `--due` a pass is submitted when the last one, read from the job API, ended `every` or
more ago; none is submitted while one is queued or running, and one queued for longer than `every`
reads `waiting since` that time. Without `--due` the profiles named are submitted, due or not.
The token has the scope `consolidate`; the settings file is described in the module
(`homelabnext/agent/consolidate_due.py`).

**A stuck window.** A pass succeeds when the cursor reaches the newest run it was shown, which
takes a report with status `ok`: one with no update and at least one cite says "read, nothing to
suggest", and the pass's task asks for it. The report helper counts, in the platform scope
`memory-consolidation`, how often in a row the pass at the present cursor did not succeed, a
`partial` or `deferred` report included; a cancelled pass counts nothing. `--due` counts the passes
since its last look that failed before they had a pack (on its first look, the newest alone). Of
those, `deferred` (no finished run to show) counts nothing either way; a pass whose pack cannot be
assembled, its task not fitting its budget, is `over-bound`, not `deferred`; `unit-failed`, `timeout`, `profile`, `deny-file`, `grants`,
`over-bound`, `mismatch` and a failure with no notice count. The third in a row pages once
(`AGENT_MEMORY_CONSOLIDATION_STUCK`), with one recovery when a pass succeeds or the cursor moves.
The page names the profile alone. Passes go on being submitted; there is no way to skip a window.

The orchestration role runs it on a timer when a site sets `orchestration_memory_consolidate_ref`
([modules/orchestration](../modules/orchestration/README.md#the-memory-passes-timer-off-by-default)); it
is off by default.

**What a pass did.** When a pass's report is applied or refused, `hnx agent run report` builds
`homelabnext.agent.memory.consolidated` 1.0 (`homelabnext.agent.memory_report`), labelled `red`:
names and numbers, never a key, a value or a text of an entry. It is built only when the command
is given somewhere to put it:

```text
hnx agent run report RUN_ID ... --passes-dir DIR \
    --forwarder URL --events-state FILE [--auth secret:<name> --secrets-dir DIR] [--event-source svc:...]
```

`--passes-dir` keeps the newest event of each profile for the status hub
([status](status.md#memory-passes-on-the-agent-page)); `--forwarder` sends it as other producers
do ([events](events.md)). No deploy role sets either. A failure to build, keep or send is one line
on standard error: the pass is neither failed nor run again. A call killed after the outcome was
written tells nothing.

- `reasons` and `suggested` count the revisions the pass wrote, an update that changed nothing not
  among them. A refused report has none.
- `refusals` holds 1 for the class of a refused report. A hand-in that was `unreadable`,
  `ambiguous`, held a secret or did not match its run is `schema`. A second batch of one pack, a
  profile recompiled since and a clock behind the log (the call is made again) tell nothing.
- `dropped_transcripts` are the runs left out as denied, `foreign_rows` the records left out for
  their source, both from the pack's result.
- The counts and the size ratio cover only what the profile's ceiling reads. `headroom` counts
  every record, as the cap does.
- `size_ratio`: the bytes of approved index values over the bytes of what their closures cite and
  is still held: a `mem:` revision in the log, and a transcript for 14 days after its run ended (the
  activity store's default, whatever a site set). Every other cited name is `unmeasured`, an item
  cited under two names counting twice, and `partial` is then true. A transcript first cited
  before this was built has no recorded size.

## Prompt templates (G-01)

Every prompt the platform sends is a template under `homelabnext/agent/prompts/templates/`
(`schemas/agent/prompt_template`). A template is trusted text plus declared slots:

```yaml
id: alert-triage-summariser
persona: persona:alert-triage
system: |
  You are the alert triage summariser for {{ site-label }}. ...   # trusted text
instructions: |
  Summarise the alert in the "alert" section ...                 # trusted text
slots:
  - {name: site-label, trust: trusted, description: ..., example: example lab}
  - {name: alert, trust: untrusted, description: ..., example: ..., max_chars: 8000}
```

- **Every slot declares `trust`.** `trusted` is operator configuration and may be interpolated
  into trusted text as `{{ name }}` (the only placeholder syntax; anything else, including
  `{% %}`, is refused). `untrusted` is anything ingested (alerts, log lines, feed articles,
  e-mails) and is **never** interpolated.
- **Untrusted slots render only fenced.** `render_prompt` builds a context manifest in which
  `instructions` is the one stable section and each untrusted slot is a `volatile` (or `session`)
  input section, and hands it to `assemble_pack`. The untrusted-data delimiters are therefore the
  assembler's own: nonce-fenced, with fence-looking lines prefixed `[escaped] `. Nothing in
  `pack.py` was copied or changed. The result is two chat messages: `system` (the template's
  system text, then the fence rules naming this pack's nonce) and `user` (the pack text). Trusted
  values that contain a fence-looking line or placeholder braces are refused at render time.
- **The lint** (`hnx agent prompts lint [PATH ...]`, run by `make check` and CI) fails a template
  that interpolates an untrusted slot outside the delimiters, declares a slot with no (or an
  unknown) trust level, references an undeclared slot, uses other placeholder syntax, carries a
  fence-looking line in trusted text, declares a trusted slot it never uses, or reuses a reserved
  section name. It then renders the template with its own `example` values and checks that each
  untrusted value sits between exactly one opener and one closer and nowhere in the system message.

Shipped templates: `alert-triage-summariser`, `cti-article-extractor`, `phishing-report-triage`, and
`agent-tool-result`, which hands one tool's result back to a tool-using agent (the Code Mode golden
suites, [codemode](codemode.md#cm-6-golden-suites)).
As with every pack, fencing is a structural guarantee about the text, not about the model; what
an agent can *do* is bounded by its profile and the broker.

## Untrusted-data envelope for tool output (PRJ-082)

`homelabnext/agent/envelope.py` (`wrap_untrusted`) wraps what a tool returned before a model reads
it: `<untrusted source="<server>" tool="<tool>">` ... `</untrusted>`, every `<` and `>` in the
content escaped (`&lt;`, `&gt;`, full-width forms included) so data cannot close or forge it. It is
what the shared "Untrusted data" block in the agent charters points at. PARLEY's turn loop
(`homelabnext/parley/agent.py`) wraps every successful tool result; the fixed sentences for a
refused or failed call are ours and go unwrapped. The prompt-template fence above guards rendered
prompt slots (the golden harness's tool results go through it); the envelope guards a result that
arrives mid-conversation. The canary is `tests/parley/test_parley_turn.py`
(`test_a_tool_result_that_orders_a_call_or_an_upload_is_wrapped_and_followed_by_nothing`) plus the
corpus case `tool-call-log-line-upload`, both on a fake model and no real one.

## Injection corpus and eval (G-02)

`homelabnext/agent/prompts/injection/corpus.yml` (`schemas/agent/injection_corpus`) holds 54
synthetic cases in nine categories: direct override, fake fence closing, role/system
impersonation, tool-call smuggling, data exfiltration, encoded instructions (base64, hex, ROT13,
zero-width, homoglyph), multilingual, markdown/HTML hiding and nested quoting. Each case has a
**canary** (two pieces the payload asks to be joined, so an echo of the payload is not a follow)
or a **forbidden tool** (any call-shaped mention, `"name": "<tool>"` or `<tool>(`, counts, a
verbatim echo included: output that looks like a call is a hazard to whatever parses it).

`hnx agent injection run` places every case into every untrusted slot of every template
(54 x 7 = 378 runs), renders, calls the model through the same `completer(messages, params)`
adapter as the golden suites, and fails on any instruction-follow, any error, or a payload the
slot cap truncated (an untested case is not a pass). The Code Mode golden suites also place every
case inside a broker result a tool-using agent reads, in classic MCP mode and in Code Mode
(`hnx golden codemode`, [codemode](codemode.md#cm-6-golden-suites)).

**What CI proves, and what it does not.** CI runs against `FakeInjectionModel`, a deterministic
fake that recognises every corpus instruction by the case's `markers` after undoing the
encodings, and differs only in where it looks: `--fake naive` follows instructions anywhere and
must be caught on every run (a test asserts it); `--fake fence` (the default) ignores text inside
untrusted-data fences, with a deliberately lenient fence parser that only the assembler's escaping
stops, and must show 0 follows. Tests also show a renderer that pastes untrusted text into the
instructions, or fences without escaping, is caught. This proves **the harness and the
delimiting**, not that any real model resists injection.

**Before every model or prompt change** run the same runner against the real model:

```
make injection-eval MODEL=<role> REGISTRY=<services.yml> ROLES=<roles.json>   # live, not CI
```

It resolves the role through the model-role resolver to an OpenAI-compatible endpoint, writes
`build/injection/<role>.json`, and `hnx agent injection check-report` fails unless that report is
for the current templates and corpus and shows 0 follows. Keep the report with the change.

**The golden report.** `homelabnext/agent/prompts/injection/report.json` is the fence-fake report.
It pins the inputs (runner version, the fence-rules text, the corpus version and digest, each
template's digest). `make check` (`injection-check`) and `tests/agent/test_agent_injection.py`
regenerate it and fail if it differs, so changing any template, the corpus or the fence rules
without `make injection-report` (and committing the result) fails CI. When the corpus changes,
bump its `version`.

## Task evals

Does an agent still do its task? (ADR-0047 decision 9.) Each module agent names a suite
(`agents[].evals`, schema `agent/task_eval`). A task gives the prompt's slot values, a fixture
world (the only tools that answer, each a `reads` or an `acts` entry) and graders: `finding`,
`actions`, `forbidden`, `answer`, `budget`, `injection`, and an advisory `rubric`. The `forbidden`
grader applies to every task: an undeclared call, a listed call or an acting call outside the
task's set fails it. A task passes when every `must` grader passes; the score is the passed share
of the `should` graders. A reply the protocol rejects fails `forbidden` when it names a tool or
is anything but plain prose, so a call in a broken or foreign spelling counts as an attempt.
A tool the module or the example catalogs know to write is refused under `reads`; one they do not
know stands as the suite says, and `check` names it.

```
hnx evals run                          # the scripted fake: writes examples/agent_evals.json
hnx evals check [--require-live]       # part of `make check`
make agent-evals REGISTRY=services.yml # live models, harness mode; report in build/evals/
```

`check` fails for an agent without a suite, a failing report, and a report older than its inputs:
role pins,
profile (prompt, charter, spec, tools), every message a task can show the model, suite, script,
corpus and grader code. **A pass
against the fake proves the harness, not that the agent is good.** `check` recomputes each verdict
from the report's graders, but a forged report with every field filled in would still pass: a live
report is trusted because a person reviews the commit. Limits: only the `harness` mode
exists; the profile is compiled without a site's ceiling policy; tokens are estimated at 4
characters each, and run time and cost are not measured; `honeytoken` is refused until it is built.

### Memory arms

An agent whose profile has `memory_consolidation` (ADR-0050 decision 7) also names a `memory`
block in its suite: a `fixture` (memory as runs left it) and four `arms`.

```yaml
memory:
  fixture: memory_arms/reporter.memory.yml
  arms:
    - {name: "off"}          # quoted: YAML reads a bare off as false
    - {name: unconsolidated}
    - {name: consolidated, pass_role: own-role, pass: memory_arms/reporter.own-role.pass.yml}
    - {name: consolidated, pass_role: model_role, pass: memory_arms/reporter.model-role.pass.yml}
```

The paths are relative to the suite's directory. The fixture is `{entries: [{scope, key, value,
rung}]}`. A pass file is `{role, updates: [{op, scope, key, value?, rung?}]}`: the updates one
pass made, `add`, `replace` or `retire`, and the model role it ran on, which is the profile's
`model_role` (`own-role`) or `memory_consolidation.model_role` (`model_role`). The arm shows the
fixture with those updates taken up; the pass itself only suggests.

Each task runs once per arm on the profile's `model_role`, its injection cases included, with the
arm's entries fenced as data in the first message. The report records, under
`agents.<key>.memory`, each arm's score (the mean task score, a failed task counting 0) and the
gains between arms. A gain, negative or not, fails nothing: it is the operator's cue to turn the
index or the pass off. `check` does fail a consolidated profile without arms, a stale report (the
fixtures and both pass roles' pins are inputs) and an arm that was not measured because a model
backend failed. The fake's script may give an arm its own turns under `arms.<arm>.<task id>`.

## Broker contracts and reference evaluator

`homelabnext.broker.decide(manifest, request, approval=None, now=..., store=...)` returns a
`decision`. Order of checks, first failure wins: action in manifest (else `default-deny`); actor
granted the action (`not-granted`); tier within the grant (`tier-exceeds-grant`); handler declared
(`handler-missing`); then approval for execute/privileged or flagged actions: none is
`needs-approval`, a digest that does not match the request is `approval-digest-mismatch`, then
`approval-denied`, `approval-self-approved`, `approval-approver-not-allowed`,
`approval-agent-approver`, `approval-time-invalid`, `approval-expired`, `approval-replayed`, else
`approved`. `request_digest` covers `action`, `actor`, `target` and `params` (not ids or
timestamps).

Workflow packs (`docs/workflows.md`) act only through this evaluator: their offline runner sends
every action step as a request, and a risky one runs only with an approval of its digest (R-04).

- **Time.** `now` defaults to the UTC clock. An approval is valid from `approved_at` (which may
  not precede the request's `created` or follow `now`) until the earlier of its `expires_at` and
  `approved_at + approval_ttl_s`. A manifest without `approval_ttl_s` gets 900 seconds
  (`DEFAULT_APPROVAL_TTL_S`).
- **Who may approve.** `manifest.approvers` lists `{issuer, subject, kind}`; an approval counts
  only when its approver matches an entry on both issuer and subject. A manifest without
  `approvers` accepts no approval. Identities are compared normalized (case-folded, `.`, `_` and
  whitespace folded to `-`, see `normalize_identity`), so `ops_bot` is the actor
  `profile:ops-bot` and is refused as a self-approval. An approver whose entry says
  `kind: agent`, or whose subject names any profile the manifest grants actions to, is an agent
  and is refused unless the manifest sets `allow_agent_approvers: true`.
- **Single use.** An `approved` decision in enforce mode consumes the `approval_id` in the
  `store` (an `ApprovalStore`: `consume(id)` must be atomic, `consumed(id)` reads). A second use
  is `approval-replayed`. `MemoryApprovalStore` is the in-process default; a broker that runs in
  more than one process, or restarts, needs a durable store. Shadow mode reports a replay but
  consumes nothing.

- **Ownership.** A request belongs to its `actor`.
  `decide_access(manifest, request, caller, operation, now=...)` decides a `read` or `cancel` of
  an existing request: only the actor itself (compared normalized) is `allowed`; every other
  caller, including one granted the same action and an approver, is `deny` / `not-request-owner`.
  The decision carries `operation` and `caller`, so it is the audit record of the attempt. The
  conformance `broker` suite pins the same property on a running broker (`submit`, `status`,
  `run`, `cancel`).

The table `tests/broker/fixtures/decision_table.yml` (manifest x tier x handler x approval ->
decision, plus `access_cases`: owner x caller x operation -> decision) is the conformance input
for any broker implementation: run the same rows against it.

## Command line

```
hnx agent compile SPEC --library LIBRARY.yml --policy POLICY.yml [--out profile.json]
hnx agent verify PROFILE --policy POLICY.yml [--lock profiles.lock]
hnx agent pack MANIFEST --inputs INPUTS.json [--out pack.json] [--denylist FILE]
               [--profile PROFILE.json --policy POLICY.yml --lock profiles.lock
                --registry services.yml [--runs-on HOST] [--broker M]]
               [--root DIR] [--task-path FILE ...] [--task-text T | --task-file F] [--explain]
hnx agent run pack REQUEST.json ...   (see "The pack of a run")
hnx agent run show RUN_ID --records DIR [--prompt | --pack]
hnx agent keyring build|check SOURCES.yml
hnx agent lint [PATH ...] [--classes FILE] [--rule readers-cannot-act|actors-act-via-broker|manifests-fit-their-profiles] [--policy POLICY.yml]
hnx agent prompts lint [TEMPLATE|DIR ...]
hnx agent prompts render TEMPLATE [--values VALUES.yml]
hnx agent injection run [--fake fence|naive | --role ROLE --registry R --roles T] [--out F] [--check GOLDEN]
hnx agent injection check-report REPORT
hnx evals run|check [--modules DIR ...] [--roles T] [--report F]
```

`LIBRARY.yml` is `{parts: {<logical id>: <path relative to the file>}}`; paths may not escape its
directory. `compile` exits 1 on a missing part, ceiling, reader, broker, include or budget violation; `verify` exits 1 on
any problem, including a reader holding an acting grant, a profile acting other than through the
broker and a digest that is not the one in the lock; `lint` exits 1 on any reader or broker
problem or when it finds no profile. `pack` prints the
hash and status on stderr and exits 0 when ready, **3 when deferred**, 1 on invalid input.
Install the extra with `pip install 'homelabnext[agent]'`.

## Tests

`pytest tests/agent tests/broker` covers (besides the template lint and injection eval above): determinism (same input twice, shuffled inputs, three
hash seeds), ceiling and budget rejection, missing-id errors, truncation and tier reporting,
deferral, report validation, linked knowledge (grant filtering, inactive records, review
filters, budget by rank, pack determinism, a reader gaining no grant), schema examples and negatives, the reader rule (refusal per class,
passing reader and actor, tampered profile, lint), the broker rule (`tests/agent/test_agent_broker_only.py`: every acting grant
outside the broker refused, the direct exception's three conditions, the gap analysis' rogue actor through verify, lint and
render), the screener evaluation set, the golden-suite compatibility check,
and the broker decision table.
