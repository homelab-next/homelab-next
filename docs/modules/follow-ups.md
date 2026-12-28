---
summary: 'Module manifest reference: prerequisite record changes, the migration path, per-slot contract follow-ups, each follow-up''s status, follow-up ADRs, open items.'
summary_of: outline:sha256:88e7a9c112c56143
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: record changes, migration and follow-ups

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0027](../adr/0027-feature-and-provider-modules.md), accepted).

## Prerequisite record changes

| Record | Change | State |
|---|---|---|
| `platform/capability` 1.1 | the slot registry fields above; derived `implementations` | **draft schema** `platform/slot` 1.0 holds the fields and rules; `examples/modules/slots.yml` is validated against it; capability stays 1.0 until the collector pilot has run |
| `platform/swap_record` 1.2 | above | **draft schema** `platform/module_swap` 1.1 holds the additions and their rules; the record stays 1.1 until the collector pilot has run |
| `platform/module_selection` 1.0 | above | **draft schema** (the three example profiles are its examples) |
| `platform/interface` 1.0 | the owned interface record (inline in the owner's manifest) | **draft schema**: the shape of a manifest `interfaces:` entry, generated from it and changing with it until the collector pilot has run; no standalone loader; `gate` on the definition and on the gate's consuming entry |
| `platform/lake_table` 1.0 | owner, schema, retention, maintenance, freshness | **draft schema** |
| `registers/invariant` 1.1 | ids `^[A-Z]-NN$` **or** `<module id>/<slug>`, never a pillar letter in a module | specified |
| `platform/service` 2.7 | status source `module` renamed `group`, `module` kept as a deprecated alias for one minor | specified |
| `platform/role_interface` 1.1 | `tasks/import.yml`; `provides`/`requires` optional and derived from the manifest (hooks kept) | specified |
| `platform/guest` | several modules per guest (today one `capability` per guest) | follow-up |

## Migration path (no code moves in this draft)

1. Product-shaped code in core packages (about 28 adapter-shaped files) moves to provider modules
   one slot at a time behind the existing contract: lake, projects, automation, detection backends,
   status collectors (renamed to slot kinds), the front-door, metrics, identity and gateway
   renderers, serving engines, compute and network targets, notify senders, the conformance
   adapters, the secrets lookup's backend. Standard-contract slots first.
2. Contracts that import from adapters (`inference.py`, `classifier.py`) are inverted first.
3. Hard-coded selections become `provider_for(slot, instance)`.
4. Central lists become contributions; new entry-point groups are added as each lands (generators,
   status collectors, compute targets, network adapters, detection backends, serving engines, MCP
   clients, conformance adapters, capabilities), never promised in the schema first.
5. Agents: each feature agent's definition sites collapse into its block; staff agents into
   `core-staff`; the runtime dependency moves behind `agent-runtime`.
6. Pilots: the external data collector, then a greenfield module, then the sandbox (the first real
   interface). The schema is frozen when the ADR is accepted after the pilot.

## Contract follow-ups (per slot)

| Slot | Follow-up |
|---|---|
| `events` | State the contract over CloudEvents with bus semantics as features. |
| `dns` | The DNS protocol and RFC 2136 as the contract, zone files as export; promote `dns`, `edge` and `backup` from extended suites. |
| `idp` | OIDC (discovery, JWKS, introspection). |
| `edge` | It is the front door and a privileged slot. `modules/caddy` provides it against the extended suite (`conformance/protocols/edge.py`, which the slot registry names as its contract), with the human review tier; the suite still becomes a full contract (TLS served, the auth proxy's 403 for a user outside the allowed groups, upstream mTLS). |
| `secrets` | Keep the semantics, add a neutral encrypted export. |
| `notify` | The `Sender`/`Message.click` contract is ntfy-shaped (one product's priorities, tags and click actions); state it over neutral fields with product mapping in providers. The 100+ files that name the product are migration-path work. |
| `lake-catalog` | The Iceberg REST catalog as the contract. |
| `records` | "Markdown files with front matter and relative links". |
| `inference`, `fast-classifier` | Result types out of the adapters; generic load and parse-error signals; a classifier error field named by the contract, not by one product; decision-spec tiers named by `fast-classifier` **instance**, never by product. |
| `orchestration` | Neutral JSONL job records (a superset of the job-finished record), neutral session fields. |
| `agent-runtime` | New slot: dispatch with prompt, tool grant and deadline; usage, exit reason, session id. |
| every suite | A MUST that tests field **meanings** in the boundary format; semantic differences become features a dependant can require. |
| provisional slots | `metrics`, `siem-source`, `hot-index`, `soar`, `ioc-enrichment`, `remote-admin`, `exposure-management`, `static-hosting`, `tunnel`, `network-sensor`, `compute`, `network`, `status`, `mcp-catalog`, `agent-runtime`: start from Prometheus, OCSF, STIX/TAXII, SARIF. |

Out of scope here: merging the several "product store" MCP servers into one mechanism (one
mechanism, one server) belongs to the MCP catalog.

## The follow-ups: each one's status

Each item below is a follow-up before the ADR can be accepted, or is listed as deferred. Most are
now implemented (a schema, a generator or a check, named in the item): items 4 to 10 are, and items
1 to 3 are implemented as draft schemas and rules, with folding into the released records waiting
for the collector pilot. What remains is stated in each item as "Not done" or "waits for the pilot": the
standalone interface loader (3), a provider that proves import validation (7), a run at a real
lab's deploy (9), and the slot-level export/import round trip with a slot-keyed X-07 (listed at the
end of this section, and in [`data:` and lifecycle safety](data.md#data-and-lifecycle-safety)). The
sections marked **specified, not implemented** on these pages are the ones that still
exist in no form.

1. **Capability descriptor 1.1**: the fields and rules exist as the draft `platform/slot` 1.0, and `slots.yml` is validated against it; folding them into the descriptor waits for the pilot.
2. **Swap record 1.2**: `legs`, `selection_diff` and `dependants.report` are defined in the draft
   `platform/module_swap` 1.1 and one swap is driven through its rules end to end in a test;
   folding it into the swap record and the swap kit (`hnx swap`) waits for the pilot.
3. **`platform/interface` 1.0**: the shape of a manifest `interfaces:` entry, published as a draft
   schema generated from the manifest's definition (it changes with it until the collector pilot has run,
   then only with a version bump); `gate: true` on the definition and on the gate's consuming entry, with the
   rules that the gate module owns the interface and never provides it (see
   [Interfaces: one owner](slots.md#interfaces-one-owner-platforminterface-10-a-draft-schema)). Not done:
   a loader for standalone records (the shape has no owner field), and any check on an interface
   nobody marks as a gate.
4. **Trust-tier grants**: implemented as site rules (`homelabnext.modules.rules.site_problems`, see
   [Trust tiers](contributes.md#trust-tiers-what-selecting-a-module-grants)): `grants.units` for a unit that runs
   as root or opts out of hardening, `grants.shared_config` for edge or idp config,
   `grants.upstreams` for a broker, idp or remote-admin upstream, and `grants.cloud_models` for a
   required model role whose prompts can leave the lab (`leaves_lab` on a binding, model roles
   1.3). An upstream is judged by what it reaches on the site, through a fallback or an instance;
   a contributed agent's model role is one its module requires. Each grant names only what a
   selected module uses, or it is refused as stale. The site rules take the units, rows and role
   table as required inputs, so none is skipped; the loader passes them. The per-field review tier
   for in-tree manifests is implemented as a classification and a code-owner check
   (`homelabnext.modules.review_tier`, `hnx modules review-tier`, run in CI; see
   [Trust tiers](contributes.md#trust-tiers-what-selecting-a-module-grants)); the approval itself is the pull
   request's code-owner review as of the base, so it is only as strong as the branch ruleset that
   requires it: today's ruleset requires the CI checks but no review, and with the `*` owner line
   it would be near-vacuous even if it did.
5. **Supply chain**: implemented (see [Supply chain](supply-chain.md#supply-chain)); the loader runs the check.
6. **The egress generator**: implemented (see [Egress and publishing](egress.md#egress-and-publishing));
   `hnx modules render` writes it for a site that checks clean.
7. **Import validation**: implemented as a library, a draft schema and the `migration` suite (see
   [`data:` and lifecycle safety](data.md#data-and-lifecycle-safety)); no provider proves it until its
   slot protocol gains `export` and `import_`.
8. **Footprint limits**: implemented for fleet units and data roots (see
   [Footprint and resources](slots.md#footprint-and-resources)); `hnx modules render` writes them.
9. **The loader**: implemented (see [What the loader checks](loader.md#what-the-loader-checks)):
   discovery with the overlay-shadowing refusal, schema validation first, every rule with every
   input, uniqueness against the core's own names (reserved ids, registry service rows, the core
   MCP catalog's ids, the keyring's agent keys, the core's OCSF tables and their namespace, and
   the core's notify pair titles), the supply chain, and the two-way check against an inventory
   of what runs, recovery pairs included; `hnx modules check|render`, run over the example lab in
   `make gates` and CI, and at deploy time by the private overlay's deploy workflow (`--deploy`,
   before the deploy, and again after it against the fleet units gathered from the hosts by role
   `module_census` and `hnx modules gather`; see
   [The loader at deploy time](loader-deploy.md#the-loader-at-deploy-time)). Not done: it has not run at a real
   lab's deploy yet; service rows are not gathered by name (a gathered inventory names them in
   `not_gathered` and judges each by what its host listens on); the agents come from the running
   broker, the MCP servers from the installed client configurations, the lake tables from the
   catalog on its own host (where the overlay names one) and the recovery pairs from the notifiers'
   records. The core's own
   units are read from its roles and generators, so a running unit that is no module's or the
   core's is a problem.
10. **The product-name lint**: implemented (see [The product-name lint](name-lint.md#the-product-name-lint-rule-1));
    the core's existing product names are a baseline that only shrinks.
11. **The slot-level round trip** (ADR-0027 decision 8): not done. Only the migration protocol
    has `export` and `import_` (`conformance/protocols/migration.py`); no stateful slot's protocol
    does, there is no MUST round-trip check per slot, and X-07 is not slot-keyed. See
    [`data:` and lifecycle safety](data.md#data-and-lifecycle-safety).

## Follow-up ADRs

Pieces of the old lab that no ADR owns yet. The operator decided on 2026-11-08 that each gets an
ADR of its own before it is ported
([ADR-0049](../adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md), "Out of
scope"). Until each ADR is written, its timers or flows are `undecided` rows on the cutover ledger
([ADR-0043](../adr/0043-the-cutover-is-a-ledger-per-service.md)).

| Follow-up | What the ADR must decide | State |
|---|---|---|
| Risk-based alerting | the engine's scoring, beside ADR-0036's first-seen analyzer and the decide cascade | not written |
| The external CTI pipeline | its ingest, extraction and publishing, and what it may publish | not written |
| The interactive-session runbook gate | the successor of the gate that hands a session its runbook before it acts | not written |

The live 24-hour dataflow page is not a follow-up: it is retired, a `retire` row on the ledger.

## Open questions

The operator answered the twelve questions of the first draft provisionally (2026-10-23), and
question 13 since; this draft applies those answers, and the operator may override any of them.

| # | Question | Provisional answer, as applied |
|---|---|---|
| 1 | ADR number | **0027**: 0025 is orchestration telemetry (merged); 0026 (the orchestrator component) was held by planned work then; it has since been written |
| 2 | Selection schema | its own **`platform/module_selection` 1.0** (specified above) |
| 3 | Core components | **`kind: core`**, also the home of the staff agents and core consumers |
| 4 | Module criterion ids | **`<module>/<slug>`**, registers/invariant 1.1; the examples no longer use placeholders |
| 5 | Inline records | `lake_tables` promoted to **`platform/lake_table`** (draft schema); `notify_pairs` stays inline as **the notifier's only source** |
| 6 | Slot declarations | **capability descriptor 1.1** as a prerequisite (stage, formats, stateful + export formats, provisional, required in core; implementations derived) |
| 7 | External hosts | **deferred to the pilot**; `kind: external` is placement and footprint only |
| 8 | Exclusive resources | **named on the site host** (`gpu0`), requested by kind with `exclusive: true` |
| 9 | Status `module` field | renamed **`group`** in service 2.7 with a deprecated alias (spec only) |
| 10 | Where modules live | **`modules/<id>/`** and overlay **`lab/modules/<id>/`**, `hnx_modules` namespace package, no shadowing |
| 11 | Licence probes | **warn at 30 days, page the owner at 7, red on expiry** (**specified, not implemented**: no probe reads `licence.expires` yet) |
| 12 | Reviews | manifests **join the review policy**; human approval for credentials, control plane, data grants, egress and privileged slots |
| 13 | Where the site's network scope lives | in the **private overlay's selection** (`scope:` in `lab/modules.yml`); the public repository holds the schema, documentation-range examples and the enforcement ([the network scope](network-scope.md#the-network-scope); decided 2026-10-23) |

Still open:

- **The licence-expiry probe** (decision 11): specified, not implemented. No invariant, rule or
  timer reads `licence.expires`; build it as an invariant before relying on it.
- **Downtime migrations and derived-data rebuilds.** Some swaps need ordered downtime, and some data
  is rebuilt rather than exported (an embedder swap invalidates every vector, which must be
  re-embedded from the source records). Candidate fields: `migration.downtime: true` and
  `dataset.rebuild_from: <dataset>`, with the swap record gating on the rebuild's completion.
- **The ntfy-shaped notify contract**: the follow-up above needs its own design before notify
  providers become modules.
- **Which layer-1 slots are strictly required** once revision 3's carve-down applies: the draft
  marks secrets, idp, edge, dns, backup, notify, events, broker, orchestration, records,
  agent-runtime and inference as required, and the lake as optional (single-box falls back to the
  hot index).
- **Contracts for privileged slots that lack one** (`edge` has only an extended suite): the slot
  registry names it as the contract, so `modules/caddy` provides `edge` against it, privileged
  (always a conformance run and the human review tier); promoting it to a full contract stays open.
- **The loader's own trust boundary**: whether module code runs in-process (as specified) or in a
  sandboxed worker for third-party origins.
- The `contributions` decommission plane runs ([decommission audit](../decommission.md)), but
  firewall rules and secrets have no read adapter, no role runs the SSO and DNS adapters, and
  dashboards and alert rules have no carrier, so those kinds are `SKIP`.
- **The lake catalog's image has no release feed or CVE tracking** (`modules/iceberg-rest`): it is
  a build of the Apache Iceberg main branch (commit `b0df3ca`, 2026-04-29) that the project
  published only as `:latest`, run in the old lab as the project's testing "fixture" server and
  pinned here by digest so the build that wrote the SQLite catalog is the one that reads it.
  Nothing watches it (`tools/pin_freshness.py` has no source for it, and an untagged digest is
  invisible to a tag-based scanner), and the digest can leave the registry (the role's
  `iceberg_rest_image_archive` loads a `docker save` of it). Open: a scheduled image scan of the
  running digest (the lab's vulnerability scanner reading the compose project's image id), a
  recorded decision per advisory for the server and its bundled libraries, and the move to a
  database-backed catalog with sign-in, after which the SQLite file and this pin retire.
- **Readers of the lake can run table procedures** (`modules/trino`): measured on Trino 484, a
  read-only user with file-based access rules succeeds with `ALTER TABLE ... EXECUTE` `optimize`,
  `optimize_manifests`, `expire_snapshots`, `remove_orphan_files` and `drop_extended_stats` (the
  file rules do not govern table procedures; `add_files` is disabled and `add_files_from_table`
  needs INSERT). The retention floors bound the damage. The mechanism that closes it is the
  connector's `iceberg.security=read-only`, which refuses every write and procedure: the role can
  render a second read-only catalog (`trino_reader_catalog`), but readers still say `iceberg`, so
  moving them (their clients, the lake adapter's `trino_catalog`, and the rules denying them the
  writable catalog) is open, with the writers and the maintenance user keeping `iceberg`.
- **ADR-0049, accepted with parts not built** (2026-12-19): decision 7's criterion mechanism
  (the criteria in `tools/criterion_observable.allow.yml` move to `hnx scripts run` or an own plugin); positive controls for the module criteria in `tools/positive_control.allow.yml`; the three intel
  contracts of step 11; the family-by-family port of step 14; a criterion that runs the manager
  error burst clusterer; criteria from the sensor modules; the move of the SIEM agent role, the
  sensor enroll role and the SIEM backend out of the core into their modules (steps 6a and 10);
  and, for endpoint forensics (step 12), the broker handlers of the three acting actions, the
  `endpoint_forensics.hunts` lake table and a run of the adapter against a site's server.
